use crate::DesktopSession;
use sbc_core::notify::{DeliveryOutcome, DesktopUpgradeMessage};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

struct SingleFlightWorker {
    in_flight: Arc<AtomicBool>,
    timeout: Duration,
}

struct Flight(Arc<AtomicBool>);
impl Drop for Flight {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl SingleFlightWorker {
    fn new(timeout: Duration) -> Self {
        Self {
            in_flight: Arc::default(),
            timeout,
        }
    }

    fn run(
        &self,
        session: DesktopSession,
        work: impl FnOnce(Instant) -> DeliveryOutcome + Send + 'static,
    ) -> DeliveryOutcome {
        if session != DesktopSession::Interactive {
            return DeliveryOutcome::Skipped;
        }
        if self
            .in_flight
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return DeliveryOutcome::Failed("desktop notification still in flight".into());
        }
        // Move the guard into the closure so a failed spawn or unwinding also releases it.
        let flight = Flight(self.in_flight.clone());
        let deadline = Instant::now() + self.timeout;
        let (tx, rx) = mpsc::sync_channel(1);
        if let Err(err) = std::thread::Builder::new()
            .name("sbc-winrt-toast".into())
            .spawn(move || {
                let result = work(deadline);
                drop(flight);
                let _ = tx.send(result);
            })
        {
            return DeliveryOutcome::Failed(err.to_string());
        }
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                DeliveryOutcome::Failed("desktop notification timed out".into())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                DeliveryOutcome::Failed("desktop notification worker stopped".into())
            }
        }
    }
}

const NOT_FOUND: i32 = 0x80070490u32 as i32;

trait ToastBackend {
    fn enabled(&self) -> Result<bool, i32>;
    fn show(&self, msg: &DesktopUpgradeMessage) -> Result<(), String>;
}

fn deliver(
    backend: &impl ToastBackend,
    msg: &DesktopUpgradeMessage,
    deadline: Instant,
) -> DeliveryOutcome {
    let failed = |code: i32| DeliveryOutcome::Failed(format!("Toast Setting failed: {code:#010x}"));
    match backend.enabled() {
        // Windows 24H2 can create the settings entry only on first Show.
        Ok(true) | Err(NOT_FOUND) => (),
        Ok(false) => return DeliveryOutcome::Skipped,
        Err(code) => return failed(code),
    }
    if Instant::now() >= deadline {
        return DeliveryOutcome::Failed("desktop notification timed out".into());
    }
    if let Err(err) = backend.show(msg) {
        return DeliveryOutcome::Failed(err);
    }
    match backend.enabled() {
        Ok(true) => DeliveryOutcome::Accepted,
        Ok(false) => DeliveryOutcome::Skipped,
        Err(code) => failed(code),
    }
}

#[cfg(windows)]
pub use native::WindowsDesktopNotifier;

#[cfg(windows)]
mod native {
    use super::*;
    use crate::windows::{session, toast_identity::WINDOWS_TOAST_AUMID};
    use sbc_core::notify::{DesktopNotifier, Locale, format_desktop_upgrade_message};
    use sbc_core::update::UpgradeNotice;
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{
        NotificationSetting, ToastNotification, ToastNotificationManager, ToastNotifier,
    };
    use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize};
    use windows::core::{HSTRING, Result as WinResult};

    pub struct WindowsDesktopNotifier {
        worker: SingleFlightWorker,
        aumid: String,
        locale: Locale,
    }

    impl WindowsDesktopNotifier {
        pub(crate) fn new() -> Self {
            Self {
                worker: SingleFlightWorker::new(Duration::from_secs(5)),
                aumid: WINDOWS_TOAST_AUMID.into(),
                locale: crate::detect_system_locale(),
            }
        }
    }

    impl DesktopNotifier for WindowsDesktopNotifier {
        fn notify_upgrade(&self, notice: &UpgradeNotice) -> DeliveryOutcome {
            let Some(msg) = format_desktop_upgrade_message(notice, self.locale) else {
                return DeliveryOutcome::Skipped;
            };
            let aumid = self.aumid.clone();
            self.worker.run(session::probe(), move |deadline| {
                send(&aumid, &msg, deadline)
            })
        }
    }

    struct Apartment;
    impl Apartment {
        fn initialize() -> WinResult<Option<Self>> {
            // SAFETY: only success (including S_FALSE) creates a guard. An existing
            // apartment of a different kind belongs to the caller.
            #[allow(unsafe_code)]
            let result = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
            match result {
                Ok(()) => Ok(Some(Self)),
                Err(err) if err.code() == RPC_E_CHANGED_MODE => Ok(None),
                Err(err) => Err(err),
            }
        }
    }
    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: balances one successful RoInitialize on this same thread.
            #[allow(unsafe_code)]
            unsafe {
                RoUninitialize()
            };
        }
    }

    fn send(aumid: &str, msg: &DesktopUpgradeMessage, deadline: Instant) -> DeliveryOutcome {
        let _apartment = match Apartment::initialize() {
            Ok(guard) => guard,
            Err(err) => return DeliveryOutcome::Failed(err.to_string()),
        };
        // Consume restricted error information before leaving the apartment.
        match ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(aumid)) {
            Ok(notifier) => deliver(&notifier, msg, deadline),
            Err(err) => DeliveryOutcome::Failed(err.to_string()),
        }
    }

    fn toast(msg: &DesktopUpgradeMessage) -> WinResult<ToastNotification> {
        let doc = XmlDocument::new()?;
        doc.LoadXml(&HSTRING::from(r#"<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>"#))?;
        let texts = doc.GetElementsByTagName(&HSTRING::from("text"))?;
        for (index, value) in [(0, &msg.summary), (1, &msg.body)] {
            let text = doc.CreateTextNode(&HSTRING::from(value.as_str()))?;
            texts.Item(index)?.AppendChild(&text)?;
        }
        ToastNotification::CreateToastNotification(&doc)
    }

    impl ToastBackend for ToastNotifier {
        fn enabled(&self) -> Result<bool, i32> {
            self.Setting()
                .map(|setting| setting == NotificationSetting::Enabled)
                .map_err(|err| err.code().0)
        }
        fn show(&self, msg: &DesktopUpgradeMessage) -> Result<(), String> {
            toast(msg)
                .and_then(|toast| self.Show(&toast))
                .map_err(|e| e.to_string())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::windows::toast_identity::{
            WindowsToastIdentity, toast_aumid_subkey, toast_notifications_settings_subkey,
        };
        use crate::windows::win32::{
            NotifyKind, RegValue, RegValueKind, WindowsRegistry, native::NativeWindowsRegistry,
        };
        use std::time::{SystemTime, UNIX_EPOCH};
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{
            HKEY_CURRENT_USER, KEY_READ, RegCloseKey, RegOpenKeyExW,
        };

        fn exists(key: &str) -> bool {
            let key: Vec<_> = key.encode_utf16().chain([0]).collect();
            let mut handle = std::ptr::null_mut();
            // SAFETY: HKCU is predefined, key is terminated, handle is writable.
            #[allow(unsafe_code)]
            let status =
                unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, key.as_ptr(), 0, KEY_READ, &mut handle) };
            if status == ERROR_FILE_NOT_FOUND {
                return false;
            }
            assert_eq!(status, ERROR_SUCCESS);
            // SAFETY: the successful open above returned an owned handle.
            #[allow(unsafe_code)]
            unsafe {
                RegCloseKey(handle)
            };
            true
        }

        struct Disposable(String);
        impl Disposable {
            fn identity(&self) -> WindowsToastIdentity<NativeWindowsRegistry> {
                WindowsToastIdentity::for_aumid(NativeWindowsRegistry, &self.0)
            }
        }
        impl Drop for Disposable {
            fn drop(&mut self) {
                let _ = ToastNotificationManager::History()
                    .and_then(|history| history.ClearWithId(&HSTRING::from(self.0.as_str())));
                let _ = self.identity().unregister();
            }
        }

        #[test]
        fn interactive_toast_reaches_history_and_uninstall_preserves_siblings() {
            let session = session::probe();
            if ["GITHUB_ACTIONS", "CI"]
                .iter()
                .any(|key| std::env::var(key).as_deref() == Ok("true"))
            {
                assert_eq!(
                    session,
                    DesktopSession::Interactive,
                    "Windows CI requires an interactive desktop for toast coverage"
                );
            }
            if session != DesktopSession::Interactive {
                return;
            }
            let _apartment = Apartment::initialize().unwrap();
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let target = Disposable(format!("io.sbc.test.{}.{nonce}", std::process::id()));
            let sibling = Disposable(format!("{}.sibling", target.0));
            sibling.identity().register().unwrap();
            let marker = RegValue {
                text: "test".into(),
                kind: RegValueKind::String,
            };
            NativeWindowsRegistry
                .apply_values(
                    &toast_notifications_settings_subkey(&sibling.0),
                    &[("Marker".into(), Some(marker))].into(),
                    NotifyKind::None,
                )
                .unwrap();
            target.identity().register().unwrap();
            let notifier = WindowsDesktopNotifier {
                aumid: target.0.clone(),
                ..WindowsDesktopNotifier::new()
            };
            let notice = UpgradeNotice {
                sbc_version: Some("0.7.1".into()),
                sing_box_version: None,
            };
            assert_eq!(notifier.notify_upgrade(&notice), DeliveryOutcome::Accepted);
            let id = HSTRING::from(target.0.as_str());
            let history = ToastNotificationManager::History().unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                let items = history.GetHistoryWithId(&id).unwrap();
                if items.Size().unwrap() > 0 {
                    let doc = items.GetAt(0).unwrap().Content().unwrap();
                    assert!(
                        doc.GetXml()
                            .unwrap()
                            .to_string_lossy()
                            .contains("sbc 0.7.1")
                    );
                    break;
                }
                assert!(Instant::now() < deadline, "toast missing from History");
                std::thread::sleep(Duration::from_millis(200));
            }
            history.ClearWithId(&id).unwrap();

            let disabled = Disposable(format!("{}.disabled", target.0));
            disabled.identity().register().unwrap();
            let off = RegValue {
                text: "0".into(),
                kind: RegValueKind::DWord,
            };
            NativeWindowsRegistry
                .apply_values(
                    &toast_notifications_settings_subkey(&disabled.0),
                    &[("Enabled".into(), Some(off))].into(),
                    NotifyKind::None,
                )
                .unwrap();
            let disabled_notifier = WindowsDesktopNotifier {
                aumid: disabled.0.clone(),
                ..WindowsDesktopNotifier::new()
            };
            assert_eq!(
                disabled_notifier.notify_upgrade(&notice),
                DeliveryOutcome::Skipped
            );
            let items = history
                .GetHistoryWithId(&HSTRING::from(disabled.0.as_str()))
                .unwrap();
            assert_eq!(items.Size().unwrap(), 0);
            disabled.identity().unregister().unwrap();
            target.identity().unregister().unwrap();
            for key in [toast_aumid_subkey, toast_notifications_settings_subkey] {
                assert!(!exists(&key(&target.0)));
                assert!(!exists(&key(&disabled.0)));
                assert!(exists(&key(&sibling.0)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DesktopSession::*;
    use std::cell::RefCell;

    #[test]
    fn timed_out_work_stays_single_flight_until_it_finishes() {
        let worker = SingleFlightWorker::new(Duration::from_millis(200));
        for session in [Headless, Unknown("station".into())] {
            assert_eq!(worker.run(session, |_| panic!()), DeliveryOutcome::Skipped);
            assert!(!worker.in_flight.load(Ordering::Acquire));
        }
        let (release, wait) = mpsc::channel();
        let start = Instant::now();
        let outcome = worker.run(Interactive, move |_| {
            wait.recv().unwrap();
            DeliveryOutcome::Accepted
        });
        assert_eq!(
            outcome,
            DeliveryOutcome::Failed("desktop notification timed out".into())
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(
            worker.run(Interactive, |_| panic!()),
            DeliveryOutcome::Failed("desktop notification still in flight".into())
        );
        release.send(()).unwrap();
        while worker.in_flight.load(Ordering::Acquire) {
            assert!(start.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            worker.run(Interactive, |_| DeliveryOutcome::Accepted),
            DeliveryOutcome::Accepted
        );
    }

    struct Mock {
        settings: RefCell<std::vec::IntoIter<Result<bool, i32>>>,
        show: Option<Result<(), String>>,
    }
    impl ToastBackend for Mock {
        fn enabled(&self) -> Result<bool, i32> {
            self.settings.borrow_mut().next().unwrap()
        }
        fn show(&self, _: &DesktopUpgradeMessage) -> Result<(), String> {
            self.show.clone().expect("unexpected Show")
        }
    }

    fn message() -> DesktopUpgradeMessage {
        DesktopUpgradeMessage {
            summary: "sbc".into(),
            body: "upgrade".into(),
        }
    }

    #[test]
    fn slow_setting_cannot_show_a_stale_toast() {
        struct SlowSetting;
        impl ToastBackend for SlowSetting {
            fn enabled(&self) -> Result<bool, i32> {
                std::thread::sleep(Duration::from_millis(20));
                Ok(true)
            }
            fn show(&self, _: &DesktopUpgradeMessage) -> Result<(), String> {
                panic!("Show called after deadline")
            }
        }
        let deadline = Instant::now() + Duration::from_millis(10);
        assert_eq!(
            deliver(&SlowSetting, &message(), deadline),
            DeliveryOutcome::Failed("desktop notification timed out".into())
        );
    }

    #[test]
    fn only_first_setting_may_be_missing_and_only_enabled_is_accepted() {
        let check = |settings: Vec<_>, show| {
            let backend = Mock {
                settings: RefCell::new(settings.into_iter()),
                show,
            };
            let outcome = deliver(
                &backend,
                &message(),
                Instant::now() + Duration::from_secs(5),
            );
            assert_eq!(backend.settings.borrow().len(), 0);
            outcome
        };
        assert_eq!(
            check(vec![Err(NOT_FOUND), Ok(true)], Some(Ok(()))),
            DeliveryOutcome::Accepted
        );
        assert_eq!(check(vec![Ok(false)], None), DeliveryOutcome::Skipped);
        assert_eq!(
            check(vec![Ok(true), Ok(false)], Some(Ok(()))),
            DeliveryOutcome::Skipped
        );
        assert!(matches!(
            check(vec![Err(-1)], None),
            DeliveryOutcome::Failed(_)
        ));
        assert!(matches!(
            check(vec![Ok(true), Err(NOT_FOUND)], Some(Ok(()))),
            DeliveryOutcome::Failed(_)
        ));
        assert_eq!(
            check(vec![Ok(true)], Some(Err("Show".into()))),
            DeliveryOutcome::Failed("Show".into())
        );
    }
}
