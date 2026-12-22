//! Best-effort reminders, independent of the update writer and client state.
use crate::paths::{
    FileLock, Layout, has_uninstall_sentinel, remove_if_present, write_file_atomic_in_existing_dir,
};
use crate::storage::{CaptureMode, ClientStorage, UpgradeMode};
use crate::trust::SubscriptionLink;
use crate::update::UpgradeNotice;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const DESKTOP_NOTIFY_COOLDOWN_SECS: u64 = 7 * 24 * 3600;
pub const TERMINAL_HINT_COOLDOWN_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Accepted,
    Skipped,
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    Zh,
    En,
}

pub fn parse_unix_locale<F: FnMut(&str) -> Option<String>>(mut getenv: F) -> Locale {
    for key in ["LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"] {
        let Some(value) = getenv(key).filter(|v| !v.is_empty()) else {
            continue;
        };
        let tag = if key == "LANGUAGE" {
            value.split(':').find(|s| !s.is_empty()).unwrap_or_default()
        } else {
            &value
        };
        // Even C and POSIX override all lower-priority preferences.
        let language = tag.split(['.', '@', '_', '-']).next().unwrap_or_default();
        return if language.eq_ignore_ascii_case("zh") {
            Locale::Zh
        } else {
            Locale::En
        };
    }
    Locale::En
}

pub fn locale_from_windows_lang_id(lang_id: u16) -> Locale {
    if lang_id & 0x03ff == 0x04 {
        Locale::Zh
    } else {
        Locale::En
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopUpgradeMessage {
    pub summary: String,
    pub body: String,
}

pub fn sanitize_version_text(raw: &str) -> Option<String> {
    let mut chars = raw.chars().peekable();
    let mut clean = String::new();
    let mut space = false;
    let mut remaining = 32;
    while let Some(c) = chars.next() {
        // Remove the entire ANSI CSI sequence, not just its escape byte.
        if c == '\u{9b}' || (c == '\x1b' && chars.next_if_eq(&'[').is_some()) {
            chars.find(|c| ('@'..='~').contains(c));
            continue;
        }
        if c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            continue;
        }
        if c.is_whitespace() {
            space = !clean.is_empty();
            continue;
        }
        if space {
            if remaining < 2 {
                break;
            }
            clean.push(' ');
            remaining -= 1;
            space = false;
        }
        clean.push(c);
        remaining -= 1;
        if remaining == 0 {
            break;
        }
    }
    (!clean.is_empty()).then_some(clean)
}

/// Shared component labels and safe version text for notifications and the TUI.
pub fn upgrade_components(
    notice: &UpgradeNotice,
) -> impl Iterator<Item = (&'static str, String)> + '_ {
    [
        ("sbc", &notice.sbc_version),
        ("sing-box", &notice.sing_box_version),
    ]
    .into_iter()
    .filter_map(|(name, version)| {
        let version = sanitize_version_text(version.as_deref()?)?;
        // Malformed state must not turn a version into a link or notification markup.
        (!version.contains([':', '/', '@', '<', '>', '&'])).then_some((name, version))
    })
}

fn component_labels(notice: &UpgradeNotice, locale: Locale) -> Option<String> {
    let labels: Vec<_> = upgrade_components(notice)
        .map(|(name, version)| format!("{name} {version}"))
        .collect();
    (!labels.is_empty()).then(|| {
        labels.join(match locale {
            Locale::Zh => "、",
            Locale::En => ", ",
        })
    })
}

pub fn format_terminal_upgrade_hint(notice: &UpgradeNotice, locale: Locale) -> Option<String> {
    let components = component_labels(notice, locale)?;
    Some(match locale {
        Locale::Zh => format!("发现可用更新：{components}（运行 `sbc upgrade` 更新）"),
        Locale::En => format!("sbc update available: {components} (run `sbc upgrade`)"),
    })
}

pub fn format_desktop_upgrade_message(
    notice: &UpgradeNotice,
    locale: Locale,
) -> Option<DesktopUpgradeMessage> {
    let components = component_labels(notice, locale)?;
    let (summary, body) = match locale {
        Locale::Zh => (
            "发现可用更新",
            format!("{components}。请在终端运行 `sbc upgrade` 更新，连接可能短暂中断。"),
        ),
        Locale::En => (
            "sbc update available",
            format!(
                "{components}. Run `sbc upgrade` in your terminal; the connection may drop briefly."
            ),
        ),
    };
    Some(DesktopUpgradeMessage {
        summary: summary.into(),
        body,
    })
}

pub trait DesktopNotifier: Send + Sync {
    fn notify_upgrade(&self, notice: &UpgradeNotice) -> DeliveryOutcome;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoopDesktopNotifier;

impl DesktopNotifier for NoopDesktopNotifier {
    fn notify_upgrade(&self, _: &UpgradeNotice) -> DeliveryOutcome {
        DeliveryOutcome::Skipped
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopNotifyOutcome {
    NoUpdate,
    Notified,
    Suppressed,
    Skipped,
    Busy,
    Failed(String),
    ReceiptError(String),
}

pub fn current_unix_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub fn installation_present(layout: &Layout) -> bool {
    layout.config.is_dir()
        && layout.data.is_dir()
        && layout.state_file().is_file()
        && !has_uninstall_sentinel(layout)
}

fn ensure_runtime_dir_under_existing_data(layout: &Layout) -> Result<bool, String> {
    let dir = layout.runtime_dir();
    match fs::create_dir(&dir) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("secure reminder directory: {e}"))?;
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("create reminder directory: {e}")),
    }
}

fn has_versions(notice: &UpgradeNotice) -> bool {
    notice.sbc_version.is_some() || notice.sing_box_version.is_some()
}

fn pending_notice(storage: &ClientStorage) -> Result<Option<UpgradeNotice>, String> {
    Ok(storage
        .load_state()?
        .pending_upgrade
        .as_ref()
        .map(UpgradeNotice::from)
        .filter(has_versions))
}

fn current_desktop_target(storage: &ClientStorage) -> Option<(String, Option<UpgradeNotice>)> {
    if !installation_present(storage.layout()) {
        return None;
    }
    let cfg = storage.load_config().ok()?;
    if cfg.capture_mode == CaptureMode::Off || cfg.schedules.upgrade_mode == UpgradeMode::Off {
        return None;
    }
    let creds = storage.load_credentials().ok()??;
    let link = SubscriptionLink::parse(creds.subscription_link.expose_secret()).ok()?;
    Some((link.link_id(), pending_notice(storage).ok()?))
}

/// Called after the manual update releases the writer lock. A newer check may
/// already have published a target, so never clear based on the old snapshot.
pub fn clear_desktop_receipt_if_unpending(storage: &ClientStorage) {
    let layout = storage.layout();
    let path = layout.desktop_notify_receipt_file();
    if !path.is_file() || !installation_present(layout) {
        return;
    }
    let Ok(Some(_lock)) = FileLock::try_acquire_in_existing_dir(&layout.desktop_notify_lock_file())
    else {
        return;
    };
    if let Ok(None) = pending_notice(storage) {
        let _ = remove_if_present(&path);
    }
}

#[derive(Serialize, Deserialize)]
struct DesktopReceipt {
    link_id: String,
    sbc_version: Option<String>,
    sing_box_version: Option<String>,
    notified_at_unix: i64,
}

impl DesktopReceipt {
    fn matches(&self, link_id: &str, target: &UpgradeNotice) -> bool {
        self.link_id == link_id
            && self.sbc_version == target.sbc_version
            && self.sing_box_version == target.sing_box_version
    }
}

#[derive(Serialize, Deserialize)]
struct TerminalHintReceipt {
    shown_at_unix: i64,
}

fn read_receipt(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read reminder receipt: {e}")),
    }
}

fn save_receipt(layout: &Layout, path: &Path, receipt: &impl Serialize) -> Result<bool, String> {
    let bytes = serde_json::to_vec(receipt).map_err(|e| e.to_string())?;
    if !installation_present(layout) {
        return Ok(false);
    }
    match write_file_atomic_in_existing_dir(path, &bytes, 0o600) {
        Ok(()) => Ok(true),
        Err(_) if !installation_present(layout) => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn reconcile_desktop_notification(
    storage: &ClientStorage,
    link_id: &str,
    notice: Option<&UpgradeNotice>,
    now_unix: i64,
    notifier: &dyn DesktopNotifier,
) -> DesktopNotifyOutcome {
    use DesktopNotifyOutcome::*;
    let layout = storage.layout();
    if !installation_present(layout) {
        return Skipped;
    }
    match ensure_runtime_dir_under_existing_data(layout) {
        Ok(true) => (),
        Ok(false) => return Skipped,
        Err(e) => return ReceiptError(e),
    }
    let _lock = match FileLock::try_acquire_in_existing_dir(&layout.desktop_notify_lock_file()) {
        Ok(Some(lock)) => lock,
        Ok(None) => return Busy,
        Err(e) => return ReceiptError(e),
    };
    let expected = notice.filter(|n| has_versions(n));
    let still_current = || {
        current_desktop_target(storage)
            .is_some_and(|(id, pending)| id == link_id && pending.as_ref() == expected)
    };
    if !still_current() {
        return Skipped;
    }
    let path = layout.desktop_notify_receipt_file();
    let Some(target) = expected else {
        return match remove_if_present(&path) {
            Ok(_) => NoUpdate,
            Err(e) => ReceiptError(e),
        };
    };
    let save = |outcome| {
        let receipt = DesktopReceipt {
            link_id: link_id.into(),
            sbc_version: target.sbc_version.clone(),
            sing_box_version: target.sing_box_version.clone(),
            notified_at_unix: now_unix,
        };
        match save_receipt(layout, &path, &receipt) {
            Ok(true) => outcome,
            Ok(false) => Skipped,
            Err(e) => ReceiptError(e),
        }
    };
    let bytes = match read_receipt(&path) {
        Ok(bytes) => bytes,
        Err(e) => return ReceiptError(e),
    };
    if let Some(bytes) = bytes {
        if let Ok(previous) = serde_json::from_slice::<DesktopReceipt>(&bytes)
            && previous.matches(link_id, target)
        {
            if now_unix < previous.notified_at_unix {
                return save(Suppressed);
            }
            if now_unix.saturating_sub(previous.notified_at_unix)
                < DESKTOP_NOTIFY_COOLDOWN_SECS as i64
            {
                return Suppressed;
            }
        } else {
            // A different target ends the previous window even if delivery fails.
            let _ = remove_if_present(&path);
        }
    }
    match notifier.notify_upgrade(target) {
        DeliveryOutcome::Accepted if still_current() => save(Notified),
        DeliveryOutcome::Accepted => {
            // A manual withdrawal could not take our receipt lock during delivery.
            if let Ok(Some(bytes)) = read_receipt(&path)
                && let Ok(previous) = serde_json::from_slice::<DesktopReceipt>(&bytes)
                && previous.matches(link_id, target)
            {
                let _ = remove_if_present(&path);
            }
            Skipped
        }
        DeliveryOutcome::Skipped => Skipped,
        DeliveryOutcome::Failed(e) => Failed(e),
    }
}

fn terminal_last_shown(layout: &Layout) -> Result<Option<i64>, String> {
    Ok(read_receipt(&layout.terminal_hint_receipt_file())?
        .and_then(|bytes| serde_json::from_slice::<TerminalHintReceipt>(&bytes).ok())
        .map(|r| r.shown_at_unix))
}

fn terminal_hint_due(last: Option<i64>, now: i64) -> bool {
    last.is_none_or(|last| {
        now < last || now.saturating_sub(last) >= TERMINAL_HINT_COOLDOWN_SECS as i64
    })
}

pub fn is_terminal_hint_due_readonly(layout: &Layout, now_unix: i64) -> bool {
    installation_present(layout)
        && terminal_last_shown(layout).is_ok_and(|last| terminal_hint_due(last, now_unix))
}

pub fn try_claim_terminal_hint(layout: &Layout, now_unix: i64) -> Result<bool, String> {
    if !installation_present(layout) || !ensure_runtime_dir_under_existing_data(layout)? {
        return Ok(false);
    }
    let Some(_lock) = FileLock::try_acquire_in_existing_dir(&layout.terminal_hint_lock_file())?
    else {
        return Ok(false);
    };
    let last = terminal_last_shown(layout)?;
    if !terminal_hint_due(last, now_unix) {
        return Ok(false);
    }
    let saved = save_receipt(
        layout,
        &layout.terminal_hint_receipt_file(),
        &TerminalHintReceipt {
            shown_at_unix: now_unix,
        },
    )?;
    Ok(saved && last.is_none_or(|last| now_unix >= last))
}

#[cfg(test)]
mod tests {
    use super::*;
    use DesktopNotifyOutcome::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn locale_respects_explicit_overrides_and_primary_language() {
        let parse = |values: [&str; 4]| {
            parse_unix_locale(|key| {
                let index = ["LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"]
                    .iter()
                    .position(|k| *k == key)?;
                Some(values[index].into())
            })
        };
        use Locale::*;
        assert_eq!(parse(["C", "zh", "zh", "zh"]), En);
        assert_eq!(parse(["", "POSIX", "zh", "zh"]), En);
        assert_eq!(parse(["", "zh_CN.UTF-8", "en", "en"]), Zh);
        assert_eq!(parse(["", "", "::zh-Hant:en", "en"]), Zh);
        assert_eq!(parse(["", "", "en_US:zh", "zh"]), En);
        assert_eq!(parse(["", "", "", "ZH@foo"]), Zh);
        assert_eq!(parse(["", "", "", "zho"]), En);
        assert_eq!(parse_unix_locale(|_| None), En);
        for id in [0x0804, 0x0404, 0x0c04] {
            assert_eq!(locale_from_windows_lang_id(id), Zh);
        }
        assert_eq!(locale_from_windows_lang_id(0x0409), En);
    }

    #[test]
    fn desktop_text_contains_only_clean_versions_and_upgrade_advice() {
        assert_eq!(
            sanitize_version_text("  \x1b[31m0.7\x1b[0m\n\u{202e}  \u{200f} β  ").as_deref(),
            Some("0.7 β")
        );
        assert_eq!(
            sanitize_version_text(&"版".repeat(40)),
            Some("版".repeat(32))
        );
        assert_eq!(sanitize_version_text("\u{061c}\u{200e}\u{2066}\0 "), None);
        let mut notice = UpgradeNotice {
            sbc_version: None,
            sing_box_version: None,
        };
        assert_eq!(format_desktop_upgrade_message(&notice, Locale::En), None);
        notice.sbc_version = Some("https://example.invalid/sub/secret".into());
        notice.sing_box_version = Some("<a href='secret'>1.14.4</a>".into());
        assert_eq!(format_desktop_upgrade_message(&notice, Locale::Zh), None);
        notice.sbc_version = Some(" 0.7.1 ".into());
        notice.sing_box_version = Some("\u{2069}".into());
        let message = |notice: &UpgradeNotice, locale| {
            format_desktop_upgrade_message(notice, locale).unwrap()
        };
        assert_eq!(
            message(&notice, Locale::Zh).body,
            "sbc 0.7.1。请在终端运行 `sbc upgrade` 更新，连接可能短暂中断。"
        );
        notice.sing_box_version = Some("1.14.4".into());
        let zh = message(&notice, Locale::Zh);
        assert_eq!(zh.summary, "发现可用更新");
        assert_eq!(
            zh.body,
            "sbc 0.7.1、sing-box 1.14.4。请在终端运行 `sbc upgrade` 更新，连接可能短暂中断。"
        );
        let en = message(&notice, Locale::En);
        assert_eq!(en.summary, "sbc update available");
        assert_eq!(
            en.body,
            "sbc 0.7.1, sing-box 1.14.4. Run `sbc upgrade` in your terminal; the connection may drop briefly."
        );
        notice.sbc_version = None;
        assert_eq!(
            message(&notice, Locale::En).body,
            "sing-box 1.14.4. Run `sbc upgrade` in your terminal; the connection may drop briefly."
        );
    }

    struct Mock<F>(F);
    impl<F: Fn() -> DeliveryOutcome + Send + Sync> DesktopNotifier for Mock<F> {
        fn notify_upgrade(&self, _: &UpgradeNotice) -> DeliveryOutcome {
            (self.0)()
        }
    }

    fn set_link(storage: &ClientStorage, host: &str) -> String {
        let url = format!("https://{host}/sub/Gs7Ne0JyRFlItsrdAAky8w");
        let id = SubscriptionLink::parse(&url).unwrap().link_id();
        storage
            .save_credentials(&crate::storage::CredentialsStore {
                subscription_link: url.into(),
                local_proxy_auth: None,
                clash_api_port: 19091,
                clash_api_secret: "fixture".into(),
                tun_api_secret: "tun".into(),
            })
            .unwrap();
        id
    }

    fn set_pending(storage: &ClientStorage, notice: Option<&UpgradeNotice>) {
        let pending_upgrade = notice.map(|n| crate::storage::PendingUpgrade {
            sbc_version: n.sbc_version.clone(),
            sing_box_version: n.sing_box_version.clone(),
            checked_at: "2026-01-01T00:00:00Z".into(),
        });
        storage
            .save_state(&crate::storage::ClientState {
                pending_upgrade,
                ..Default::default()
            })
            .unwrap();
    }

    fn fixture(test: impl FnOnce(&ClientStorage, &str)) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "sbc-reminder-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let layout = Layout::in_dir(&root);
        fs::create_dir_all(&layout.data).unwrap();
        let storage = ClientStorage::new(layout);
        storage
            .save_config(&crate::storage::ClientConfig {
                capture_mode: CaptureMode::Proxy,
                ..Default::default()
            })
            .unwrap();
        let id = set_link(&storage, "one.example");
        set_pending(&storage, Some(&target(true, false)));
        test(&storage, &id);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn chinese_core_only_update_names_only_sing_box() {
        let notice = target(false, true);
        assert_eq!(
            format_terminal_upgrade_hint(&notice, Locale::Zh).unwrap(),
            "发现可用更新：sing-box 1.14.4（运行 `sbc upgrade` 更新）"
        );
        let message = format_desktop_upgrade_message(&notice, Locale::Zh).unwrap();
        assert_eq!(message.summary, "发现可用更新");
        assert_eq!(
            message.body,
            "sing-box 1.14.4。请在终端运行 `sbc upgrade` 更新，连接可能短暂中断。"
        );
    }

    #[test]
    fn terminal_hint_uses_only_safe_components() {
        let mut notice = target(true, true);
        assert_eq!(
            format_terminal_upgrade_hint(&notice, Locale::Zh).unwrap(),
            "发现可用更新：sbc 0.7.1、sing-box 1.14.4（运行 `sbc upgrade` 更新）"
        );
        notice.sbc_version = Some("\x1b[31m\u{202e}\n".into());
        notice.sing_box_version = Some("1.14.4\n".into());
        assert_eq!(
            format_terminal_upgrade_hint(&notice, Locale::En).unwrap(),
            "sbc update available: sing-box 1.14.4 (run `sbc upgrade`)"
        );
        notice.sing_box_version = Some("https://example.com".into());
        assert!(format_terminal_upgrade_hint(&notice, Locale::Zh).is_none());
    }

    fn target(sbc: bool, core: bool) -> UpgradeNotice {
        UpgradeNotice {
            sbc_version: sbc.then(|| "0.7.1".into()),
            sing_box_version: core.then(|| "1.14.4".into()),
        }
    }

    #[cfg(unix)]
    fn assert_private(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn private_desktop_receipts_survive_restart_and_clock_rollback() {
        for notice in [target(true, false), target(false, true), target(true, true)] {
            fixture(|storage, id| {
                let layout = storage.layout();
                set_pending(storage, Some(&notice));
                let path = layout.desktop_notify_receipt_file();
                let calls = AtomicUsize::new(0);
                let check = |now| {
                    reconcile_desktop_notification(
                        storage,
                        id,
                        Some(&notice),
                        now,
                        &Mock(|| {
                            calls.fetch_add(1, Ordering::Relaxed);
                            DeliveryOutcome::Accepted
                        }),
                    )
                };
                assert_eq!(check(100), Notified);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    assert_private(&path);
                    let dir = fs::metadata(layout.runtime_dir()).unwrap();
                    assert_eq!(dir.permissions().mode() & 0o777, 0o700);
                }
                let receipt: serde_json::Value =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                assert_eq!(
                    receipt,
                    serde_json::json!({
                        "link_id":id, "sbc_version":notice.sbc_version,
                        "sing_box_version":notice.sing_box_version, "notified_at_unix":100
                    })
                );
                assert_eq!(check(100 + 604_799), Suppressed);
                assert_eq!(check(100 + 604_800), Notified);
                assert_eq!(check(50), Suppressed);
                assert_eq!(check(50 + 604_799), Suppressed);
                assert_eq!(check(50 + 604_800), Notified);
                fs::write(&path, "{").unwrap();
                assert_eq!(check(50 + 604_801), Notified);
                assert_eq!(calls.load(Ordering::Relaxed), 4);
            });
        }
    }

    #[test]
    fn only_continuously_pending_accepted_targets_are_suppressed() {
        fixture(|storage, id| {
            let layout = storage.layout();
            let a = target(true, false);
            let b = target(true, true);
            let accept = Mock(|| DeliveryOutcome::Accepted);
            let check = |notice| {
                set_pending(storage, notice);
                reconcile_desktop_notification(storage, id, notice, 0, &accept)
            };
            assert_eq!(check(Some(&a)), Notified);
            assert_eq!(check(Some(&b)), Notified);
            assert_eq!(check(Some(&a)), Notified);
            let empty = target(false, false);
            for withdrawn in [None, Some(&empty)] {
                assert_eq!(check(withdrawn), NoUpdate);
                assert!(!layout.desktop_notify_receipt_file().exists());
                assert_eq!(check(Some(&a)), Notified);
            }
            for (delivery, expected) in [
                (DeliveryOutcome::Skipped, Skipped),
                (
                    DeliveryOutcome::Failed("test".into()),
                    Failed("test".into()),
                ),
            ] {
                set_pending(storage, Some(&b));
                assert_eq!(
                    reconcile_desktop_notification(
                        storage,
                        id,
                        Some(&b),
                        1,
                        &Mock(|| delivery.clone())
                    ),
                    expected
                );
                assert!(!layout.desktop_notify_receipt_file().exists());
                assert_eq!(check(Some(&a)), Notified);
            }
            let other = set_link(storage, "two.example");
            assert_eq!(
                reconcile_desktop_notification(storage, id, Some(&a), 1, &accept),
                Skipped
            );
            assert_eq!(
                reconcile_desktop_notification(storage, &other, Some(&a), 1, &accept),
                Notified
            );
            let _lock = FileLock::acquire(&layout.desktop_notify_lock_file()).unwrap();
            assert_eq!(
                reconcile_desktop_notification(
                    storage,
                    &other,
                    Some(&a),
                    2,
                    &Mock(|| panic!("busy"))
                ),
                Busy
            );
        });
    }

    #[test]
    fn receipt_io_cannot_recreate_removed_data() {
        fixture(|storage, _| {
            let layout = storage.layout();
            assert!(installation_present(layout));
            fs::remove_dir(&layout.data).unwrap();
            assert!(!ensure_runtime_dir_under_existing_data(layout).unwrap());
            assert!(
                FileLock::try_acquire_in_existing_dir(&layout.desktop_notify_lock_file())
                    .unwrap()
                    .is_none()
            );
            assert!(
                write_file_atomic_in_existing_dir(
                    &layout.terminal_hint_receipt_file(),
                    b"{}",
                    0o600
                )
                .is_err()
            );
            assert!(!layout.data.exists());
        });
    }

    #[test]
    fn stale_checks_and_disabled_schedules_leave_current_receipt_alone() {
        fixture(|storage, id| {
            let a = target(true, false);
            let accept = Mock(|| DeliveryOutcome::Accepted);
            assert_eq!(
                reconcile_desktop_notification(storage, id, Some(&a), 0, &accept),
                Notified
            );
            let path = storage.layout().desktop_notify_receipt_file();
            let original = fs::read(&path).unwrap();
            let skip = |notice| {
                assert_eq!(
                    reconcile_desktop_notification(
                        storage,
                        id,
                        notice,
                        604_800,
                        &Mock(|| panic!("stale"))
                    ),
                    Skipped
                );
                assert_eq!(fs::read(&path).unwrap(), original);
            };
            skip(None);
            let b = target(false, true);
            skip(Some(&b));
            clear_desktop_receipt_if_unpending(storage);
            assert_eq!(fs::read(&path).unwrap(), original);
            for (capture, mode) in [
                (CaptureMode::Proxy, UpgradeMode::Off),
                (CaptureMode::Off, UpgradeMode::Check),
            ] {
                let mut cfg = storage.load_config().unwrap();
                cfg.capture_mode = capture;
                cfg.schedules.upgrade_mode = mode;
                storage.save_config(&cfg).unwrap();
                skip(Some(&a));
            }
        });
    }

    #[test]
    fn withdrawal_during_delivery_invalidates_even_an_existing_receipt() {
        fixture(|storage, id| {
            let a = target(true, false);
            let path = storage.layout().desktop_notify_receipt_file();
            for repeat in [false, true] {
                set_pending(storage, Some(&a));
                if repeat {
                    assert_eq!(
                        reconcile_desktop_notification(
                            storage,
                            id,
                            Some(&a),
                            0,
                            &Mock(|| DeliveryOutcome::Accepted)
                        ),
                        Notified
                    );
                }
                let withdraw = Mock(|| {
                    set_pending(storage, None);
                    clear_desktop_receipt_if_unpending(storage);
                    assert_eq!(path.exists(), repeat);
                    DeliveryOutcome::Accepted
                });
                assert_eq!(
                    reconcile_desktop_notification(storage, id, Some(&a), 604_800, &withdraw),
                    Skipped
                );
                assert!(!path.exists());
                assert!(storage.load_state().unwrap().pending_upgrade.is_none());
            }
        });
    }

    #[test]
    fn terminal_claim_is_shared_and_readonly_probe_never_claims() {
        fixture(|storage, _| {
            let layout = storage.layout();
            let due = |now| is_terminal_hint_due_readonly(layout, now);
            let claim = |now| try_claim_terminal_hint(layout, now).unwrap();
            assert!(due(0));
            assert!(!layout.runtime_dir().exists());
            let lock = FileLock::acquire(&layout.terminal_hint_lock_file()).unwrap();
            assert!(due(0));
            assert!(!claim(0));
            drop(lock);
            assert!(claim(0));
            let path = layout.terminal_hint_receipt_file();
            #[cfg(unix)]
            assert_private(&path);
            assert!(!due(86_399) && !claim(86_399));
            assert!(due(86_400) && claim(86_400));
            assert!(due(10));
            assert!(!claim(10));
            assert!(!due(10));
            assert!(claim(86_410));
            fs::write(path, "bad").unwrap();
            assert!(due(86_411) && claim(86_411));
        });
    }

    #[test]
    fn reminders_do_not_resurrect_an_uninstalling_or_absent_installation() {
        fixture(|storage, id| {
            let layout = storage.layout();
            let check = || {
                assert!(!is_terminal_hint_due_readonly(layout, 0));
                assert!(!try_claim_terminal_hint(layout, 0).unwrap());
                assert_eq!(
                    reconcile_desktop_notification(
                        storage,
                        id,
                        Some(&target(true, true)),
                        0,
                        &Mock(|| panic!("absent"))
                    ),
                    Skipped
                );
                assert!(!layout.runtime_dir().exists());
            };
            for dir in [&layout.data, &layout.config] {
                let sentinel = dir.join(".sbc-uninstall-test");
                fs::write(&sentinel, "").unwrap();
                check();
                fs::remove_file(sentinel).unwrap();
            }
            fs::remove_file(layout.state_file()).unwrap();
            check();
            fs::remove_dir_all(&layout.config).unwrap();
            fs::remove_dir(&layout.data).unwrap();
            check();
            assert!(!layout.config.exists() && !layout.data.exists());
        });
        // Unix permits removing the runtime directory while its lock is held.
        #[cfg(unix)]
        fixture(|storage, id| {
            let layout = storage.layout();
            let uninstall = Mock(|| {
                fs::remove_dir_all(&layout.config).unwrap();
                fs::remove_dir_all(&layout.data).unwrap();
                DeliveryOutcome::Accepted
            });
            assert_eq!(
                reconcile_desktop_notification(
                    storage,
                    id,
                    Some(&target(true, false)),
                    0,
                    &uninstall
                ),
                Skipped
            );
            assert!(!layout.config.exists() && !layout.data.exists());
        });
    }
}
