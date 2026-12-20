//! Per-user HKCU Toast AUMID registration invoked on Windows install and uninstall.
use super::win32::{NotifyKind, RegValue, RegValueKind, WindowsRegistry};

pub const WINDOWS_TOAST_AUMID: &str = "io.sbc.client";
pub const WINDOWS_TOAST_DISPLAY_NAME: &str = "sbc";

pub fn toast_aumid_subkey(aumid: &str) -> String {
    format!(r"Software\Classes\AppUserModelId\{aumid}")
}

pub fn toast_notifications_settings_subkey(aumid: &str) -> String {
    format!(r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\{aumid}")
}

pub struct WindowsToastIdentity<R: WindowsRegistry> {
    registry: R,
    aumid_key: String,
    settings_key: String,
}

impl<R: WindowsRegistry> WindowsToastIdentity<R> {
    pub fn new(registry: R) -> Self {
        Self::for_aumid(registry, WINDOWS_TOAST_AUMID)
    }

    pub(crate) fn for_aumid(registry: R, aumid: &str) -> Self {
        Self {
            registry,
            aumid_key: toast_aumid_subkey(aumid),
            settings_key: toast_notifications_settings_subkey(aumid),
        }
    }

    pub fn register(&self) -> Result<(), String> {
        let display = RegValue {
            text: WINDOWS_TOAST_DISPLAY_NAME.into(),
            kind: RegValueKind::ExpandString,
        };
        self.registry.apply_values(
            &self.aumid_key,
            &[("DisplayName".into(), Some(display))].into(),
            NotifyKind::None,
        )
    }

    pub fn unregister(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        for key in [&self.aumid_key, &self.settings_key] {
            if let Err(err) = self.registry.delete_subkey(key) {
                errors.push(format!("HKCU\\{key}: {err}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::win32::tests::MemRegistry;

    fn populate(identity: &WindowsToastIdentity<MemRegistry>) {
        identity.register().unwrap();
        let read = |key: &str| {
            identity
                .registry
                .read_values(key, &["DisplayName"])
                .unwrap()
        };
        assert!(read(&identity.settings_key).is_empty());
        let display = read(&identity.aumid_key)["DisplayName"].clone();
        assert_eq!(display.text, "sbc");
        assert_eq!(display.kind, RegValueKind::ExpandString);
        identity
            .registry
            .apply_values(
                &identity.settings_key,
                &[("Marker".into(), Some(display))].into(),
                NotifyKind::None,
            )
            .unwrap();
    }

    #[test]
    fn removes_both_leaves_independently_and_preserves_siblings() {
        let aumid = r"Software\Classes\AppUserModelId\io.sbc.client";
        let settings =
            r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\io.sbc.client";
        for denied in [None, Some(aumid), Some(settings)] {
            let mut reg = MemRegistry::default();
            reg.deny_delete = denied.map(String::from);
            let identity = WindowsToastIdentity::new(reg.clone());
            let sibling = WindowsToastIdentity::for_aumid(reg.clone(), "other");
            populate(&identity);
            populate(&sibling);
            assert_eq!(*reg.notifications.lock().unwrap(), [NotifyKind::None; 4]);
            let result = identity.unregister();
            if let Some(key) = denied {
                let err = result.unwrap_err();
                assert!(err.contains(key) && err.contains("access denied"));
            } else {
                result.unwrap();
                identity.unregister().unwrap();
            }
            let present = |key: &str| {
                !reg.read_values(key, &["DisplayName", "Marker"])
                    .unwrap()
                    .is_empty()
            };
            assert_eq!(present(aumid), denied == Some(aumid));
            assert_eq!(present(settings), denied == Some(settings));
            assert!(present(&sibling.aumid_key) && present(&sibling.settings_key));
        }
    }
}
