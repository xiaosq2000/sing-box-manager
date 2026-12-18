//! Per-user HKCU Toast AUMID registration invoked on Windows install and uninstall.
use super::win32::{NotifyKind, RegValue, RegValueKind, WindowsRegistry};

pub const WINDOWS_TOAST_AUMID: &str = "io.sbc.client";
pub const WINDOWS_TOAST_DISPLAY_NAME: &str = "sbc";

pub fn toast_aumid_subkey(aumid: &str) -> String {
    format!(r"Software\Classes\AppUserModelId\{aumid}")
}

pub struct WindowsToastIdentity<R: WindowsRegistry> {
    registry: R,
    key: String,
}

impl<R: WindowsRegistry> WindowsToastIdentity<R> {
    /// Bind registration and removal to the client’s fixed AUMID leaf.
    pub fn new(registry: R) -> Self {
        Self {
            registry,
            key: toast_aumid_subkey(WINDOWS_TOAST_AUMID),
        }
    }

    pub fn register(&self) -> Result<(), String> {
        let display = RegValue {
            text: WINDOWS_TOAST_DISPLAY_NAME.into(),
            kind: RegValueKind::ExpandString,
        };
        self.registry.apply_values(
            &self.key,
            &[("DisplayName".into(), Some(display))].into(),
            NotifyKind::None,
        )
    }

    pub fn unregister(&self) -> Result<(), String> {
        self.registry.delete_subkey(&self.key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::win32::tests::MemRegistry;

    fn assert_registered<R: WindowsRegistry>(identity: &WindowsToastIdentity<R>) {
        let values = identity
            .registry
            .read_values(&identity.key, &["DisplayName"])
            .unwrap();
        assert_eq!(
            values["DisplayName"],
            RegValue {
                text: "sbc".into(),
                kind: RegValueKind::ExpandString
            }
        );
    }

    #[test]
    fn registers_only_display_name_and_removes_only_our_leaf() {
        let reg = MemRegistry::default();
        let identity = WindowsToastIdentity::new(reg.clone());
        assert_eq!(
            identity.key,
            r"Software\Classes\AppUserModelId\io.sbc.client"
        );
        identity.register().unwrap();
        assert_registered(&identity);
        assert_eq!(*reg.notifications.lock().unwrap(), [NotifyKind::None]);
        let sibling = WindowsToastIdentity {
            registry: reg.clone(),
            key: toast_aumid_subkey("other"),
        };
        sibling.register().unwrap();
        identity.unregister().unwrap();
        identity.unregister().unwrap();
        assert!(
            reg.read_values(&identity.key, &["DisplayName"])
                .unwrap()
                .is_empty()
        );
        assert_registered(&sibling);
    }

    #[cfg(windows)]
    #[test]
    fn disposable_aumid_deletes_leaf_but_preserves_sibling() {
        use crate::windows::win32::native::NativeWindowsRegistry;
        use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, KEY_READ, RegOpenKeyExW};
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let disposable = |suffix| WindowsToastIdentity {
            registry: NativeWindowsRegistry,
            key: toast_aumid_subkey(&format!(
                "io.sbc.test.{}.{nonce}.{suffix}",
                std::process::id()
            )),
        };
        let identity = disposable("target");
        let sibling = disposable("sibling");
        sibling.register().unwrap();
        identity.register().unwrap();
        assert_registered(&identity);
        identity.unregister().unwrap();
        let key: Vec<_> = identity.key.encode_utf16().chain([0]).collect();
        let mut handle = std::ptr::null_mut();
        // SAFETY: HKCU is predefined, key is NUL-terminated and handle is writable.
        #[allow(unsafe_code)]
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, key.as_ptr(), 0, KEY_READ, &mut handle) };
        assert_eq!(status, ERROR_FILE_NOT_FOUND);
        identity.unregister().unwrap();
        assert_registered(&sibling);
        sibling.unregister().unwrap();
    }
}
