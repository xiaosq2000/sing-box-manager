//! Native Win32 Registry, WinInet, Environment broadcast, and Job Object adapters
//! via `windows-sys` (zero PowerShell settings calls).
//!
//! All policy logic (`WindowsEnvironment` and `WindowsInternetProxy`) operates over the
//! mockable [`WindowsRegistry`] trait so cross-platform unit tests run on every OS, while
//! Windows-hosted tests exercise real disposable `HKCU` subkeys and Win32 Job Objects.

use std::collections::BTreeMap;

use sbm_config::LocalProxyAuth;
use sbm_model::percent_encode_component;

use crate::shell::NO_PROXY;

/// WinInet per-user proxy registry subkey under `HKCU`.
pub const INTERNET_SETTINGS_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// Per-user environment registry subkey under `HKCU`.
pub const ENVIRONMENT_KEY: &str = "Environment";

/// Windows WinInet bypass list matching desktop/shell semantics.
pub const WINDOWS_PROXY_OVERRIDE: &str = "localhost;127.*;::1;host.docker.internal;<local>";

/// Registry value kind supported for WinInet & Environment settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegValueKind {
    String,
    ExpandString,
    DWord,
}

/// Typed value stored in or read from the Windows Registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegValue {
    pub text: String,
    pub kind: RegValueKind,
}

/// Change notification kind broadcast after mutating Registry keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyKind {
    DesktopWinInet,
    Environment,
    None,
}

/// Abstraction over `HKCU` Registry read/apply + OS change notifications.
pub trait WindowsRegistry: Send + Sync {
    fn read_values(
        &self,
        subkey: &str,
        names: &[&str],
    ) -> Result<BTreeMap<String, RegValue>, String>;

    /// Apply changes where `Some(val)` sets a value and `None` deletes it.
    fn apply_values(
        &self,
        subkey: &str,
        changes: &BTreeMap<String, Option<RegValue>>,
        notify: NotifyKind,
    ) -> Result<(), String>;
}

/// Detected state of Windows system proxy or user environment proxy variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinProxyState {
    Off,
    On,
    Other,
}

/// Per-user Windows WinInet system proxy controller (`HKCU\...\Internet Settings`).
pub struct WindowsInternetProxy<R: WindowsRegistry> {
    pub registry: R,
    pub key: String,
}

impl<R: WindowsRegistry> WindowsInternetProxy<R> {
    pub fn new(registry: R) -> Self {
        Self {
            registry,
            key: INTERNET_SETTINGS_KEY.to_string(),
        }
    }

    pub fn state(&self, port: u16) -> Result<WinProxyState, String> {
        let vals = self
            .registry
            .read_values(&self.key, &["ProxyEnable", "ProxyServer", "AutoConfigURL"])?;
        if vals
            .get("AutoConfigURL")
            .is_some_and(|v| !v.text.trim().is_empty())
        {
            return Ok(WinProxyState::Other);
        }
        if vals.get("ProxyEnable").map(|v| v.text.as_str()) != Some("1") {
            return Ok(WinProxyState::Off);
        }
        let expected = format!("127.0.0.1:{port}");
        if vals.get("ProxyServer").map(|v| v.text.as_str()) == Some(expected.as_str()) {
            Ok(WinProxyState::On)
        } else {
            Ok(WinProxyState::Other)
        }
    }

    pub fn enable(&self, port: u16) -> Result<(), String> {
        let mut changes = BTreeMap::new();
        changes.insert(
            "ProxyServer".to_string(),
            Some(RegValue {
                text: format!("127.0.0.1:{port}"),
                kind: RegValueKind::String,
            }),
        );
        changes.insert(
            "ProxyOverride".to_string(),
            Some(RegValue {
                text: WINDOWS_PROXY_OVERRIDE.to_string(),
                kind: RegValueKind::String,
            }),
        );
        changes.insert(
            "ProxyEnable".to_string(),
            Some(RegValue {
                text: "1".to_string(),
                kind: RegValueKind::DWord,
            }),
        );
        self.registry
            .apply_values(&self.key, &changes, NotifyKind::DesktopWinInet)
    }

    pub fn disable(&self) -> Result<(), String> {
        let mut changes = BTreeMap::new();
        changes.insert(
            "ProxyEnable".to_string(),
            Some(RegValue {
                text: "0".to_string(),
                kind: RegValueKind::DWord,
            }),
        );
        self.registry
            .apply_values(&self.key, &changes, NotifyKind::DesktopWinInet)
    }
}

const WIN_ENV_NAMES: [&str; 7] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "FTP_PROXY",
    "SOCKS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "Path",
];

/// Compute the `HKCU\Environment` proxy entries for `127.0.0.1:<port>`.
pub fn windows_env_proxy_values(
    port: u16,
    auth: Option<&LocalProxyAuth>,
) -> BTreeMap<String, RegValue> {
    let authority = match auth {
        Some(creds) if !creds.username.is_empty() => format!(
            "{}:{}@127.0.0.1:{port}",
            percent_encode_component(&creds.username),
            percent_encode_component(creds.password.expose_secret()),
        ),
        _ => format!("127.0.0.1:{port}"),
    };
    let mut vals = BTreeMap::new();
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY"] {
        vals.insert(
            name.to_string(),
            RegValue {
                text: format!("http://{authority}"),
                kind: RegValueKind::String,
            },
        );
    }
    vals.insert(
        "SOCKS_PROXY".to_string(),
        RegValue {
            text: format!("socks5://{authority}"),
            kind: RegValueKind::String,
        },
    );
    vals.insert(
        "NO_PROXY".to_string(),
        RegValue {
            text: NO_PROXY.to_string(),
            kind: RegValueKind::String,
        },
    );
    vals
}

/// Per-user Windows `HKCU\Environment` controller (proxy vars + case-preserving `Path` edit).
pub struct WindowsEnvironment<R: WindowsRegistry> {
    pub registry: R,
    pub key: String,
}

impl<R: WindowsRegistry> WindowsEnvironment<R> {
    pub fn new(registry: R) -> Self {
        Self {
            registry,
            key: ENVIRONMENT_KEY.to_string(),
        }
    }

    /// Validate ownership without changing registry values or notifying applications.
    pub fn check_enable(
        &self,
        wanted: &BTreeMap<String, RegValue>,
        previous: Option<&BTreeMap<String, RegValue>>,
    ) -> Result<(), String> {
        let current = self.registry.read_values(&self.key, &WIN_ENV_NAMES)?;
        for name in &WIN_ENV_NAMES[..6] {
            if let Some(cur) = current.get(*name)
                && !cur.text.is_empty()
            {
                let matches_wanted = wanted.get(*name).is_some_and(|w| w.text == cur.text);
                let matches_prev = previous
                    .and_then(|p| p.get(*name))
                    .is_some_and(|p| p.text == cur.text);
                if !matches_wanted && !matches_prev {
                    return Err(format!(
                        "Windows user variable {name} belongs to another proxy; clear it before running `sbc on`"
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn enable(
        &self,
        wanted: &BTreeMap<String, RegValue>,
        previous: Option<&BTreeMap<String, RegValue>>,
    ) -> Result<(), String> {
        self.check_enable(wanted, previous)?;
        let changes: BTreeMap<String, Option<RegValue>> = wanted
            .iter()
            .map(|(k, v)| (k.clone(), Some(v.clone())))
            .collect();
        self.registry
            .apply_values(&self.key, &changes, NotifyKind::Environment)
    }

    /// Move `sbc`-owned variables from `old_port` to `new_port` (or remove them when `new_port == 0`).
    pub fn move_or_clear(
        &self,
        old_port: u16,
        new_port: u16,
        auth: Option<&LocalProxyAuth>,
    ) -> Result<(), String> {
        let current = self.registry.read_values(&self.key, &WIN_ENV_NAMES)?;
        let old = windows_env_proxy_values(old_port, auth);
        let next = if new_port > 0 {
            windows_env_proxy_values(new_port, auth)
        } else {
            BTreeMap::new()
        };

        let mut changes: BTreeMap<String, Option<RegValue>> = BTreeMap::new();
        for (name, old_val) in &old {
            if name == "NO_PROXY" {
                continue;
            }
            if current.get(name).is_some_and(|c| c.text == old_val.text) {
                if new_port == 0 {
                    changes.insert(name.clone(), None);
                } else if let Some(nv) = next.get(name) {
                    changes.insert(name.clone(), Some(nv.clone()));
                }
            }
        }
        if new_port == 0
            && !changes.is_empty()
            && current.get("NO_PROXY").is_some_and(|c| c.text == NO_PROXY)
        {
            changes.insert("NO_PROXY".to_string(), None);
        }
        if changes.is_empty() {
            return Ok(());
        }
        self.registry
            .apply_values(&self.key, &changes, NotifyKind::Environment)
    }

    /// Add or remove `cli_dir` in `HKCU\Environment\Path`, preserving `REG_EXPAND_SZ` and other entries.
    pub fn update_path(&self, cli_dir: &str, add: bool) -> Result<(), String> {
        let current = self.registry.read_values(&self.key, &["Path"])?;
        let existing = current.get("Path");
        let target_norm = normalize_win_path_entry(cli_dir);

        let mut parts: Vec<String> = Vec::new();
        let mut found = false;
        if let Some(val) = existing
            && !val.text.is_empty()
        {
            for part in val.text.split(';') {
                if normalize_win_path_entry(part) == target_norm {
                    found = true;
                    if !add {
                        continue;
                    }
                }
                parts.push(part.to_string());
            }
        }
        if (add && found) || (!add && !found) {
            return Ok(());
        }
        if add {
            parts.push(cli_dir.to_string());
        }

        let joined = parts.join(";");
        let mut changes = BTreeMap::new();
        if !add && joined.is_empty() {
            changes.insert("Path".to_string(), None);
        } else {
            let kind = existing
                .map(|v| v.kind)
                .unwrap_or(RegValueKind::ExpandString);
            changes.insert("Path".to_string(), Some(RegValue { text: joined, kind }));
        }
        self.registry
            .apply_values(&self.key, &changes, NotifyKind::Environment)
    }

    pub fn state(&self, port: u16, auth: Option<&LocalProxyAuth>) -> Result<WinProxyState, String> {
        let current = self.registry.read_values(&self.key, &WIN_ENV_NAMES)?;
        let wanted = windows_env_proxy_values(port, auth);
        let mut found = false;
        for name in &WIN_ENV_NAMES[..5] {
            if let Some(cur) = current.get(*name)
                && !cur.text.is_empty()
            {
                if wanted.get(*name).is_none_or(|w| w.text != cur.text) {
                    return Ok(WinProxyState::Other);
                }
                found = true;
            }
        }
        Ok(if found {
            WinProxyState::On
        } else {
            WinProxyState::Off
        })
    }
}

fn normalize_win_path_entry(entry: &str) -> String {
    entry
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

// ---------------------------------------------------------------------------
// Native Win32 implementation (`windows-sys`)
// ---------------------------------------------------------------------------

/// Order registry batch keys so `ProxyEnable` is ALWAYS applied last (avoiding activating
/// a stale `ProxyServer` if a subsequent write fails).
pub fn ordered_registry_keys(changes: &BTreeMap<String, Option<RegValue>>) -> Vec<&str> {
    let mut keys: Vec<&str> = changes
        .keys()
        .map(String::as_str)
        .filter(|k| !k.eq_ignore_ascii_case("ProxyEnable"))
        .collect();
    if let Some((k, _)) = changes
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("ProxyEnable"))
    {
        keys.push(k.as_str());
    }
    keys
}

#[cfg(windows)]
pub mod native {
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE,
    };
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ,
        REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteValueW,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
    };

    use super::{NotifyKind, RegValue, RegValueKind, WindowsRegistry};

    fn wide_null(text: &str) -> Vec<u16> {
        OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Native Win32 `HKCU` registry accessor using `advapi32` + `wininet` + `user32`.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct NativeWindowsRegistry;

    impl WindowsRegistry for NativeWindowsRegistry {
        #[allow(unsafe_code)]
        fn read_values(
            &self,
            subkey: &str,
            names: &[&str],
        ) -> Result<BTreeMap<String, RegValue>, String> {
            let mut hkey: HKEY = ptr::null_mut();
            let subkey_w = wide_null(subkey);
            // SAFETY: Valid UTF-16 subkey pointer and stack HKEY out pointer.
            let open_rc = unsafe {
                RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey)
            };
            if open_rc == ERROR_FILE_NOT_FOUND {
                return Ok(BTreeMap::new());
            }
            if open_rc != ERROR_SUCCESS {
                return Err(format!(
                    "RegOpenKeyExW({subkey}) failed with code {open_rc}"
                ));
            }

            let mut out = BTreeMap::new();
            for &name in names {
                let name_w = wide_null(name);
                let mut value_type: u32 = 0;
                let mut byte_len: u32 = 0;
                // SAFETY: Size query with null data pointer.
                let rc = unsafe {
                    RegQueryValueExW(
                        hkey,
                        name_w.as_ptr(),
                        ptr::null_mut(),
                        &mut value_type,
                        ptr::null_mut(),
                        &mut byte_len,
                    )
                };
                if rc == ERROR_FILE_NOT_FOUND {
                    continue;
                }
                if rc != ERROR_SUCCESS {
                    unsafe { RegCloseKey(hkey) };
                    return Err(format!("RegQueryValueExW({name}) failed with code {rc}"));
                }

                let mut buf = vec![0u8; byte_len as usize];
                // SAFETY: `buf` has length `byte_len` bytes.
                let rc = unsafe {
                    RegQueryValueExW(
                        hkey,
                        name_w.as_ptr(),
                        ptr::null_mut(),
                        &mut value_type,
                        buf.as_mut_ptr(),
                        &mut byte_len,
                    )
                };
                if rc != ERROR_SUCCESS {
                    unsafe { RegCloseKey(hkey) };
                    return Err(format!(
                        "RegQueryValueExW({name}) read failed with code {rc}"
                    ));
                }
                buf.truncate(byte_len as usize);

                match value_type {
                    REG_DWORD if buf.len() >= 4 => {
                        let n = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                        out.insert(
                            name.to_string(),
                            RegValue {
                                text: n.to_string(),
                                kind: RegValueKind::DWord,
                            },
                        );
                    }
                    REG_SZ | REG_EXPAND_SZ => {
                        let units: Vec<u16> = buf
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
                        let text = String::from_utf16_lossy(&units[..end]);
                        let kind = if value_type == REG_EXPAND_SZ {
                            RegValueKind::ExpandString
                        } else {
                            RegValueKind::String
                        };
                        out.insert(name.to_string(), RegValue { text, kind });
                    }
                    _ => {}
                }
            }
            // SAFETY: `hkey` was opened by RegOpenKeyExW above.
            unsafe { RegCloseKey(hkey) };
            Ok(out)
        }

        #[allow(unsafe_code)]
        fn apply_values(
            &self,
            subkey: &str,
            changes: &BTreeMap<String, Option<RegValue>>,
            notify: NotifyKind,
        ) -> Result<(), String> {
            if changes.is_empty() {
                return Ok(());
            }
            let key_order = super::ordered_registry_keys(changes);
            // Snapshot original typed values so partial write or WinInet notify failure restores cleanly.
            let original = self.read_values(subkey, &key_order)?;
            let apply_batch = |batch: &BTreeMap<String, Option<RegValue>>,
                               order: &[&str]|
             -> Result<(), String> {
                let mut hkey: HKEY = ptr::null_mut();
                let subkey_w = wide_null(subkey);
                // SAFETY: Valid UTF-16 subkey pointer and stack HKEY out pointer.
                let rc = unsafe {
                    RegCreateKeyExW(
                        HKEY_CURRENT_USER,
                        subkey_w.as_ptr(),
                        0,
                        ptr::null(),
                        REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE,
                        ptr::null(),
                        &mut hkey,
                        ptr::null_mut(),
                    )
                };
                if rc != ERROR_SUCCESS {
                    return Err(format!("RegCreateKeyExW({subkey}) failed with code {rc}"));
                }

                let res = (|| -> Result<(), String> {
                    for &name in order {
                        let Some(maybe_val) = batch.get(name) else {
                            continue;
                        };
                        let name_w = wide_null(name);
                        match maybe_val {
                            None => {
                                // SAFETY: Valid open HKEY and NUL-terminated UTF-16 value name.
                                let del_rc = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
                                if del_rc != ERROR_SUCCESS && del_rc != ERROR_FILE_NOT_FOUND {
                                    return Err(format!(
                                        "RegDeleteValueW({name}) failed with code {del_rc}"
                                    ));
                                }
                            }
                            Some(val) => match val.kind {
                                RegValueKind::DWord => {
                                    let num: u32 = val
                                        .text
                                        .parse()
                                        .map_err(|_| format!("invalid DWORD value for {name}"))?;
                                    let bytes = num.to_le_bytes();
                                    // SAFETY: `bytes` points to 4 valid bytes.
                                    let set_rc = unsafe {
                                        RegSetValueExW(
                                            hkey,
                                            name_w.as_ptr(),
                                            0,
                                            REG_DWORD,
                                            bytes.as_ptr(),
                                            bytes.len() as u32,
                                        )
                                    };
                                    if set_rc != ERROR_SUCCESS {
                                        return Err(format!(
                                            "RegSetValueExW({name}) failed with code {set_rc}"
                                        ));
                                    }
                                }
                                RegValueKind::String | RegValueKind::ExpandString => {
                                    let w = wide_null(&val.text);
                                    let raw_type = if val.kind == RegValueKind::ExpandString {
                                        REG_EXPAND_SZ
                                    } else {
                                        REG_SZ
                                    };
                                    // SAFETY: `w` is NUL-terminated UTF-16 buffer of `w.len() * 2` bytes.
                                    let set_rc = unsafe {
                                        RegSetValueExW(
                                            hkey,
                                            name_w.as_ptr(),
                                            0,
                                            raw_type,
                                            w.as_ptr().cast::<u8>(),
                                            (w.len() * 2) as u32,
                                        )
                                    };
                                    if set_rc != ERROR_SUCCESS {
                                        return Err(format!(
                                            "RegSetValueExW({name}) failed with code {set_rc}"
                                        ));
                                    }
                                }
                            },
                        }
                    }
                    Ok(())
                })();

                // SAFETY: `hkey` was opened by RegCreateKeyExW above.
                unsafe { RegCloseKey(hkey) };
                res
            };

            let restore_original = || {
                let mut rollback_map = BTreeMap::new();
                for &name in &key_order {
                    rollback_map.insert(name.to_string(), original.get(name).cloned());
                }
                let rb_order = super::ordered_registry_keys(&rollback_map);
                let _ = apply_batch(&rollback_map, &rb_order);
            };

            if let Err(err) = apply_batch(changes, &key_order) {
                restore_original();
                return Err(err);
            }

            let notify_res = match notify {
                NotifyKind::DesktopWinInet => unsafe {
                    // SAFETY: Null handle notifies system-wide WinInet settings cache.
                    let ok1 = InternetSetOptionW(
                        ptr::null_mut(),
                        INTERNET_OPTION_SETTINGS_CHANGED,
                        ptr::null_mut(),
                        0,
                    );
                    let ok2 = InternetSetOptionW(
                        ptr::null_mut(),
                        INTERNET_OPTION_REFRESH,
                        ptr::null_mut(),
                        0,
                    );
                    if ok1 == 0 || ok2 == 0 {
                        Err("InternetSetOptionW WinInet refresh failed".to_string())
                    } else {
                        Ok(())
                    }
                },
                NotifyKind::Environment => unsafe {
                    let env_w = wide_null("Environment");
                    let mut _result: usize = 0;
                    // SAFETY: Broadcasts WM_SETTINGCHANGE with valid UTF-16 "Environment" string.
                    let _ = SendMessageTimeoutW(
                        HWND_BROADCAST,
                        WM_SETTINGCHANGE,
                        0,
                        env_w.as_ptr() as isize,
                        SMTO_ABORTIFHUNG,
                        5000,
                        &mut _result,
                    );
                    Ok(())
                },
                NotifyKind::None => Ok(()),
            };
            if let Err(err) = notify_res {
                restore_original();
                return Err(err);
            }
            Ok(())
        }
    }

    /// Win32 Job Object binding child `sing-box.exe` lifetime to the supervisor process
    /// via `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub struct WindowsJobObject {
        handle: HANDLE,
    }

    // SAFETY: Win32 kernel Job Object handles are process-global tokens owned exclusively
    // by this struct and may safely be transferred across threads and closed from any thread.
    #[allow(unsafe_code)]
    unsafe impl Send for WindowsJobObject {}

    impl WindowsJobObject {
        #[allow(unsafe_code)]
        pub fn new_kill_on_close() -> Result<Self, String> {
            // SAFETY: Creating an unnamed job object with default security attributes.
            let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if handle.is_null() {
                return Err("CreateJobObjectW returned null".to_string());
            }
            // SAFETY: Zero-initialized POD struct per Win32 documentation.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: Valid job handle and struct size.
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                unsafe { CloseHandle(handle) };
                return Err("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed".to_string());
            }
            Ok(Self { handle })
        }

        /// Assign a raw Windows process `HANDLE` to this Job Object.
        #[allow(unsafe_code)]
        pub fn assign_process_handle(&self, process_handle: HANDLE) -> Result<(), String> {
            // SAFETY: Caller passes a live Win32 process handle.
            let ok = unsafe { AssignProcessToJobObject(self.handle, process_handle) };
            if ok == 0 {
                return Err("AssignProcessToJobObject failed".to_string());
            }
            Ok(())
        }
    }

    impl Drop for WindowsJobObject {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` is owned exclusively by this struct.
                unsafe {
                    CloseHandle(self.handle);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct MemRegistry {
        data: Arc<Mutex<BTreeMap<String, BTreeMap<String, RegValue>>>>,
        notifications: Arc<Mutex<Vec<NotifyKind>>>,
    }

    impl WindowsRegistry for MemRegistry {
        fn read_values(
            &self,
            subkey: &str,
            names: &[&str],
        ) -> Result<BTreeMap<String, RegValue>, String> {
            let guard = self.data.lock().unwrap();
            let mut out = BTreeMap::new();
            if let Some(bucket) = guard.get(subkey) {
                for &n in names {
                    if let Some(v) = bucket.get(n) {
                        out.insert(n.to_string(), v.clone());
                    }
                }
            }
            Ok(out)
        }

        fn apply_values(
            &self,
            subkey: &str,
            changes: &BTreeMap<String, Option<RegValue>>,
            notify: NotifyKind,
        ) -> Result<(), String> {
            let mut guard = self.data.lock().unwrap();
            let bucket = guard.entry(subkey.to_string()).or_default();
            for (k, v) in changes {
                match v {
                    Some(val) => {
                        bucket.insert(k.clone(), val.clone());
                    }
                    None => {
                        bucket.remove(k);
                    }
                }
            }
            self.notifications.lock().unwrap().push(notify);
            Ok(())
        }
    }

    #[test]
    fn wininet_proxy_respects_pac_and_foreign_servers() {
        let reg = MemRegistry::default();
        let inet = WindowsInternetProxy::new(reg.clone());

        assert_eq!(inet.state(1080).unwrap(), WinProxyState::Off);
        inet.enable(1080).unwrap();
        assert_eq!(inet.state(1080).unwrap(), WinProxyState::On);
        assert_eq!(inet.state(2080).unwrap(), WinProxyState::Other);
        assert_eq!(
            *reg.notifications.lock().unwrap(),
            vec![NotifyKind::DesktopWinInet]
        );

        // PAC overrides manual switch detection.
        let mut pac = BTreeMap::new();
        pac.insert(
            "AutoConfigURL".to_string(),
            Some(RegValue {
                text: "http://corp.local/proxy.pac".to_string(),
                kind: RegValueKind::String,
            }),
        );
        reg.apply_values(INTERNET_SETTINGS_KEY, &pac, NotifyKind::None)
            .unwrap();
        assert_eq!(inet.state(1080).unwrap(), WinProxyState::Other);

        let mut map = BTreeMap::new();
        map.insert("ProxyEnable".to_string(), None);
        map.insert("ProxyServer".to_string(), None);
        map.insert("ProxyOverride".to_string(), None);
        assert_eq!(
            ordered_registry_keys(&map),
            vec!["ProxyOverride", "ProxyServer", "ProxyEnable"]
        );

        inet.disable().unwrap();
    }

    #[test]
    fn preflight_rejects_foreign_environment_without_mutating_registry() {
        let reg = MemRegistry::default();
        let env = WindowsEnvironment::new(reg.clone());
        let old = windows_env_proxy_values(1080, None);
        let new = windows_env_proxy_values(9090, None);
        env.enable(&old, None).unwrap();
        env.check_enable(&new, Some(&old)).unwrap();
        assert_eq!(env.state(1080, None).unwrap(), WinProxyState::On);
        let foreign = BTreeMap::from([(
            "ALL_PROXY".to_string(),
            Some(RegValue {
                text: "http://127.0.0.1:12345".into(),
                kind: RegValueKind::String,
            }),
        )]);
        reg.apply_values(ENVIRONMENT_KEY, &foreign, NotifyKind::None)
            .unwrap();
        assert!(
            env.check_enable(&new, Some(&old))
                .unwrap_err()
                .contains("ALL_PROXY")
        );
        assert_eq!(
            reg.read_values(ENVIRONMENT_KEY, &["HTTP_PROXY"]).unwrap()["HTTP_PROXY"],
            old["HTTP_PROXY"]
        );
    }

    #[test]
    fn windows_env_preserves_foreign_proxy_and_expand_string_path() {
        let reg = MemRegistry::default();
        let env_ctl = WindowsEnvironment::new(reg.clone());

        let wanted = windows_env_proxy_values(1080, None);
        env_ctl.enable(&wanted, None).unwrap();
        assert_eq!(env_ctl.state(1080, None).unwrap(), WinProxyState::On);

        // Moving port updates only owned variables.
        env_ctl.move_or_clear(1080, 10808, None).unwrap();
        assert_eq!(env_ctl.state(10808, None).unwrap(), WinProxyState::On);

        // Clearing removes owned variables cleanly.
        env_ctl.move_or_clear(10808, 0, None).unwrap();
        assert_eq!(env_ctl.state(10808, None).unwrap(), WinProxyState::Off);

        // Case-insensitive PATH deduplication preserving ExpandString.
        let mut init = BTreeMap::new();
        init.insert(
            "Path".to_string(),
            Some(RegValue {
                text: r"%USERPROFILE%\bin;C:\Tools".to_string(),
                kind: RegValueKind::ExpandString,
            }),
        );
        reg.apply_values(ENVIRONMENT_KEY, &init, NotifyKind::None)
            .unwrap();

        env_ctl
            .update_path(r"C:\Users\Alice\sbc\cli", true)
            .unwrap();
        env_ctl
            .update_path(r"c:/users/alice/sbc/cli/", true)
            .unwrap(); // idempotent
        let after = reg.read_values(ENVIRONMENT_KEY, &["Path"]).unwrap();
        assert_eq!(after["Path"].kind, RegValueKind::ExpandString);
        assert_eq!(
            after["Path"].text,
            r"%USERPROFILE%\bin;C:\Tools;C:\Users\Alice\sbc\cli"
        );

        env_ctl
            .update_path(r"C:\Users\Alice\sbc\cli", false)
            .unwrap();
        let restored = reg.read_values(ENVIRONMENT_KEY, &["Path"]).unwrap();
        assert_eq!(restored["Path"].text, r"%USERPROFILE%\bin;C:\Tools");
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_disposable_registry_and_job_object_work() {
        let subkey = format!(r"Software\sbc-test-disposable-{}", std::process::id());
        let reg = native::NativeWindowsRegistry;
        let mut inet = WindowsInternetProxy::new(reg);
        inet.key = subkey.clone();

        inet.enable(1080).unwrap();
        assert_eq!(inet.state(1080).unwrap(), WinProxyState::On);
        inet.disable().unwrap();
        assert_eq!(inet.state(1080).unwrap(), WinProxyState::Off);

        // Clean up the disposable HKCU test subkey.
        #[allow(unsafe_code)]
        unsafe {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            let key_w: Vec<u16> = OsStr::new(&subkey)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let _ = windows_sys::Win32::System::Registry::RegDeleteKeyW(
                windows_sys::Win32::System::Registry::HKEY_CURRENT_USER,
                key_w.as_ptr(),
            );
        }

        // Exercise real Win32 Job Object assignment against a live child process.
        {
            use std::os::windows::io::AsRawHandle;
            use std::time::{Duration, Instant};
            let job = native::WindowsJobObject::new_kill_on_close().unwrap();
            let mut child = std::process::Command::new("cmd.exe")
                .args(["/C", "ping -n 15 127.0.0.1 >NUL"])
                .spawn()
                .expect("spawn child for job object test");
            job.assign_process_handle(child.as_raw_handle()).unwrap();
            // Dropping `job` must terminate the 14s child immediately via
            // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (Windows terminates job processes with exit 0).
            let dropped_at = Instant::now();
            drop(job);
            let _status = child.wait().expect("wait terminated child");
            assert!(
                dropped_at.elapsed() < Duration::from_secs(5),
                "expected Win32 Job Object close to terminate child promptly, took {:?}",
                dropped_at.elapsed()
            );
        }
    }
}
