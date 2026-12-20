use sbc_core::notify::{
    DeliveryOutcome, DesktopNotifier, DesktopUpgradeMessage, Locale, format_desktop_upgrade_message,
};
use sbc_core::update::UpgradeNotice;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zbus::address::transport::{Unix, UnixSocket};
use zbus::{DBusError, Error, Variant, connection::Builder};

const SERVICE: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const BUS: &str = "org.freedesktop.DBus";

fn session_address(
    mut getenv: impl FnMut(&str) -> Option<OsString>,
    exists: impl FnOnce(&Path) -> bool,
    uid: u32,
) -> Option<String> {
    if let Some(addr) = getenv("DBUS_SESSION_BUS_ADDRESS").filter(|s| !s.is_empty()) {
        return addr.into_string().ok();
    }
    // An explicit runtime directory confines us to that session, even if its bus is absent.
    let dir = getenv("XDG_RUNTIME_DIR")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("/run/user/{uid}").into());
    let path = PathBuf::from(dir).join("bus");
    exists(&path).then(|| Unix::new(UnixSocket::File(path)).to_string())
}

pub struct LinuxDesktopNotifier {
    locale: Locale,
}

impl LinuxDesktopNotifier {
    pub(crate) fn new() -> Self {
        Self {
            locale: crate::detect_system_locale(),
        }
    }
}

impl DesktopNotifier for LinuxDesktopNotifier {
    fn notify_upgrade(&self, notice: &UpgradeNotice) -> DeliveryOutcome {
        let Some(msg) = format_desktop_upgrade_message(notice, self.locale) else {
            return DeliveryOutcome::Skipped;
        };
        let address = session_address(
            |k| std::env::var_os(k),
            Path::exists,
            rustix::process::geteuid().as_raw(),
        );
        let has_display = ["DISPLAY", "WAYLAND_DISPLAY"]
            .iter()
            .any(|key| std::env::var_os(key).is_some_and(|v| !v.is_empty()));
        deliver(address, has_display, &msg, Duration::from_secs(5))
    }
}

fn deliver(
    address: Option<String>,
    has_display: bool,
    msg: &DesktopUpgradeMessage,
    timeout: Duration,
) -> DeliveryOutcome {
    let Some(address) = address else {
        return DeliveryOutcome::Skipped;
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => return DeliveryOutcome::Failed(e.to_string()),
    };
    let result = runtime.block_on(async {
        tokio::time::timeout(timeout, notify(&address, has_display, msg)).await
    });
    runtime.shutdown_background();
    match result {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(e)) if unavailable(&e) => DeliveryOutcome::Skipped,
        Ok(Err(e)) => DeliveryOutcome::Failed(e.to_string()),
        Err(_) => DeliveryOutcome::Failed("desktop notification timed out".into()),
    }
}

fn unavailable(error: &Error) -> bool {
    let name = match error {
        Error::Connection(e, _) | Error::InputOutput(e) => {
            return matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound);
        }
        Error::MethodError(name, ..) => name.as_str(),
        Error::FDO(e) => &e.name(),
        _ => return false,
    };
    matches!(
        name,
        "org.freedesktop.DBus.Error.ServiceUnknown" | "org.freedesktop.DBus.Error.NameHasNoOwner"
    ) || name.starts_with("org.freedesktop.DBus.Error.Spawn.")
}

async fn notify(
    address: &str,
    has_display: bool,
    msg: &DesktopUpgradeMessage,
) -> zbus::Result<DeliveryOutcome> {
    // Only connection attempts may fail over. Never replay Notify on another bus.
    let mut addresses = address.split(';').filter(|a| !a.is_empty()).peekable();
    let connection = loop {
        let Some(addr) = addresses.next() else {
            return Ok(DeliveryOutcome::Skipped);
        };
        match Builder::address(addr).build().await {
            Ok(connection) => break connection,
            Err(err) if addresses.peek().is_none() => return Err(err),
            Err(_) => continue,
        }
    };
    // Pin a headless call to the current owner so its exit cannot activate a GUI.
    let destination = if has_display {
        SERVICE.to_owned()
    } else {
        let reply = connection
            .call_method(
                Some(BUS),
                "/org/freedesktop/DBus",
                Some(BUS),
                "GetNameOwner",
                &SERVICE,
            )
            .await?;
        reply.body().deserialize::<String>()?
    };
    let reply = connection
        .call_method(
            Some(destination.as_str()),
            PATH,
            Some(SERVICE),
            "Notify",
            &(
                "sbc",
                0u32,
                "",
                &msg.summary,
                &msg.body,
                &[] as &[&str],
                HashMap::<&str, Variant<'_>>::new(),
                -1i32,
            ),
        )
        .await?;
    Ok(match reply.body().deserialize::<u32>()? {
        0 => DeliveryOutcome::Failed("notification daemon returned zero id".into()),
        _ => DeliveryOutcome::Accepted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    #[test]
    fn address_priority_escaping_and_missing_bus() {
        let explicit = session_address(|_| Some("unix:abstract=test".into()), |_| panic!(), 42);
        assert_eq!(explicit.as_deref(), Some("unix:abstract=test"));
        let runtime = |k: &str| (k == "XDG_RUNTIME_DIR").then(|| "/tmp/a b,;%".into());
        let escaped = session_address(runtime, |_| true, 42).unwrap();
        assert_eq!(
            escaped.to_ascii_lowercase(),
            "unix:path=/tmp/a%20b%2c%3b%25/bus"
        );
        let absent = session_address(runtime, |path| path.starts_with("/run"), 42);
        assert_eq!(absent, None);
        assert_eq!(
            session_address(|_| None, |_| true, 42).as_deref(),
            Some("unix:path=/run/user/42/bus")
        );
        assert_eq!(
            deliver(absent, true, &message(), Duration::ZERO),
            DeliveryOutcome::Skipped
        );
    }

    fn message() -> DesktopUpgradeMessage {
        DesktopUpgradeMessage {
            summary: "sbc 有新版".into(),
            body: "sbc 0.7.1。请在终端运行 `sbc upgrade`，升级时网络可能短暂中断。".into(),
        }
    }

    struct Bus(Child);
    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct Mock;
    #[zbus::interface(name = "org.freedesktop.Notifications")]
    impl Mock {
        #[allow(clippy::too_many_arguments)]
        async fn notify(
            &self,
            app: &str,
            replaces: u32,
            icon: &str,
            summary: &str,
            body: &str,
            actions: Vec<String>,
            hints: HashMap<String, zbus::OwnedVariant>,
            expire: i32,
            #[zbus(header)] header: zbus::message::Header<'_>,
        ) -> u32 {
            assert_eq!(
                (app, replaces, icon, summary, expire),
                ("sbc", 0, "", message().summary.as_str(), -1)
            );
            assert!(actions.is_empty() && hints.is_empty());
            match body {
                "linger" => {
                    assert!(header.destination().unwrap().as_str().starts_with(':'));
                    42
                }
                "zero" => 0,
                "hang" => std::future::pending().await,
                _ => {
                    assert_eq!(body, message().body);
                    42
                }
            }
        }
    }

    #[tokio::test]
    async fn isolated_session_bus_delivery_and_linger() {
        let dir = tempfile::tempdir().unwrap();
        let socket = Unix::new(UnixSocket::File(dir.path().join("bus")));
        // No activation directories: even a failed lookup cannot launch a real desktop service.
        let config = dir.path().join("bus.conf");
        std::fs::write(
            &config,
            format!(
                r#"<busconfig><type>session</type><listen>{socket}</listen>
            <apparmor mode="disabled"/><auth>EXTERNAL</auth>
            <policy context="default"><allow user="*"/><allow own="*"/>
            <allow send_destination="*"/><allow receive_sender="*"/></policy></busconfig>"#
            ),
        )
        .unwrap();
        let mut bus = Bus(Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap());
        let mut printed = String::new();
        BufReader::new(bus.0.stdout.take().unwrap())
            .read_line(&mut printed)
            .unwrap();
        assert!(printed.starts_with("unix:path="));
        let address = session_address(
            |key| (key == "XDG_RUNTIME_DIR").then(|| dir.path().into()),
            Path::exists,
            42,
        )
        .unwrap();
        let send = |display, msg, timeout| {
            let addr = address.clone();
            tokio::task::spawn_blocking(move || deliver(Some(addr), display, &msg, timeout))
        };
        let timeout = Duration::from_secs(3);
        for display in [false, true] {
            assert_eq!(
                send(display, message(), timeout).await.unwrap(),
                DeliveryOutcome::Skipped
            );
        }
        let _server = Builder::address(address.as_str())
            .serve_at(PATH, Mock)
            .name(SERVICE)
            .build()
            .await
            .unwrap();
        for display in [true, false] {
            assert_eq!(
                send(display, message(), timeout).await.unwrap(),
                DeliveryOutcome::Accepted
            );
        }
        let body = |s: &str| DesktopUpgradeMessage {
            body: s.into(),
            ..message()
        };
        let missing = Unix::new(UnixSocket::File(dir.path().join("missing")));
        let addresses = format!("{missing};;{address}");
        assert_eq!(
            tokio::task::spawn_blocking(move || deliver(
                Some(addresses),
                false,
                &body("linger"),
                timeout
            ))
            .await
            .unwrap(),
            DeliveryOutcome::Accepted
        );
        assert_eq!(
            send(true, body("zero"), timeout).await.unwrap(),
            DeliveryOutcome::Failed("notification daemon returned zero id".into())
        );
        let start = Instant::now();
        assert_eq!(
            send(false, body("hang"), Duration::from_millis(200))
                .await
                .unwrap(),
            DeliveryOutcome::Failed("desktop notification timed out".into())
        );
        assert!(start.elapsed() < timeout);
        drop(bus);
        assert_eq!(
            send(true, message(), timeout).await.unwrap(),
            DeliveryOutcome::Skipped
        );
    }
}
