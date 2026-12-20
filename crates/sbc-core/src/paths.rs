//! Consolidated client disk layout, atomic `0600` file writes (with Windows `.old-*`
//! executable retirement), cross-platform exclusive file locking, and uninstall sentinels.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sbm_model::ClientOs;

/// Configure a background child process to never open a Windows console window.
pub fn hide_background_window(cmd: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

/// Format a UTC `SystemTime` as ISO-8601 / RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) without
/// pulling in `chrono`/`iana-time-zone` (which link `-framework CoreFoundation` on macOS).
pub fn format_utc_rfc3339(ts: SystemTime) -> String {
    let secs = ts.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    format_unix_secs_rfc3339(secs)
}

/// Current UTC timestamp formatted as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn now_utc_rfc3339() -> String {
    format_utc_rfc3339(SystemTime::now())
}

/// Howard Hinnant civil-from-days UTC calendar formatter for non-negative Unix seconds.
pub fn format_unix_secs_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Current release platform tag matching `ClientManifest` (`linux-amd64`, `darwin-arm64`, `windows-amd64`, etc.).
pub fn current_platform_tag() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-amd64",
        ("linux", "aarch64") => "linux-arm64",
        ("macos", "x86_64") => "darwin-amd64",
        ("macos", "aarch64") => "darwin-arm64",
        ("windows", "x86_64") => "windows-amd64",
        ("windows", "aarch64") => "windows-arm64",
        _ => "unsupported",
    }
}

/// Real UID of the current process (`0` fallback on non-Unix).
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn current_uid() -> u32 {
    // SAFETY: libc::getuid has no preconditions and always succeeds.
    unsafe { libc::getuid() }
}

/// Real UID placeholder on non-Unix platforms.
#[cfg(not(unix))]
pub fn current_uid() -> u32 {
    0
}

/// Effective UID of the current process (`1000` fallback on non-Unix).
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn current_euid() -> u32 {
    // SAFETY: libc::geteuid has no preconditions and always succeeds.
    unsafe { libc::geteuid() }
}

/// Effective UID placeholder on non-Unix platforms.
#[cfg(not(unix))]
pub fn current_euid() -> u32 {
    1000
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Platform directory layout for `sbc`.
///
/// Base directories and binary paths remain compatible with external integrations:
/// - Linux: `$XDG_CONFIG_HOME/sbc` & `$XDG_DATA_HOME/sbc`
/// - macOS: `~/Library/Application Support/sbc`
/// - Windows: `%LOCALAPPDATA%\sbc` (with executable-relative fallback for S4U tasks)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub config: PathBuf,
    pub data: PathBuf,
    /// `".exe"` on Windows, `""` on Unix.
    pub exe_suffix: String,
}

impl Layout {
    /// Detect the current operating system target.
    pub fn current_os() -> ClientOs {
        if cfg!(target_os = "macos") {
            ClientOs::Darwin
        } else if cfg!(target_os = "windows") {
            ClientOs::Windows
        } else {
            ClientOs::Linux
        }
    }

    /// Resolve the default layout for the current OS and process environment.
    pub fn default_for_current_os() -> Result<Self, String> {
        Self::for_platform(
            Self::current_os(),
            |k| env::var(k).ok(),
            || {
                env::var("HOME")
                    .or_else(|_| env::var("USERPROFILE"))
                    .map(PathBuf::from)
                    .map_err(|_| "cannot find the home directory".to_string())
            },
            || env::current_exe().map_err(|e| e.to_string()),
        )
    }

    /// Deterministic platform layout resolver for unit testing across all 3 OSes.
    pub fn for_platform<G, H, E>(
        os: ClientOs,
        mut getenv: G,
        home: H,
        executable: E,
    ) -> Result<Self, String>
    where
        G: FnMut(&str) -> Option<String>,
        H: FnOnce() -> Result<PathBuf, String>,
        E: FnOnce() -> Result<PathBuf, String>,
    {
        match os {
            ClientOs::Windows => {
                let base =
                    if let Some(local) = getenv("LOCALAPPDATA").filter(|v| !v.trim().is_empty()) {
                        PathBuf::from(local).join("sbc")
                    } else if let Ok(exe) = executable()
                        && let Some(cli_dir) = exe.parent()
                        && cli_dir
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.eq_ignore_ascii_case("cli"))
                        && let Some(root) = cli_dir.parent()
                    {
                        root.to_path_buf()
                    } else {
                        return Err(
                            "cannot find LOCALAPPDATA or executable-relative sbc root".to_string()
                        );
                    };
                Ok(Self {
                    config: base.clone(),
                    data: base,
                    exe_suffix: ".exe".to_string(),
                })
            }
            ClientOs::Darwin => {
                let dir = home()?;
                let base = dir.join("Library").join("Application Support").join("sbc");
                Ok(Self {
                    config: base.clone(),
                    data: base,
                    exe_suffix: String::new(),
                })
            }
            ClientOs::Linux => {
                let dir = home()?;
                let cfg_root = getenv("XDG_CONFIG_HOME")
                    .filter(|v| !v.trim().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| dir.join(".config"));
                let data_root = getenv("XDG_DATA_HOME")
                    .filter(|v| !v.trim().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| dir.join(".local").join("share"));
                Ok(Self {
                    config: cfg_root.join("sbc"),
                    data: data_root.join("sbc"),
                    exe_suffix: String::new(),
                })
            }
        }
    }

    /// Construct a test layout rooted inside `root`.
    pub fn in_dir(root: &Path) -> Self {
        Self {
            config: root.join("config"),
            data: root.join("data"),
            exe_suffix: if cfg!(windows) {
                ".exe".to_string()
            } else {
                String::new()
            },
        }
    }

    pub fn config_file(&self) -> PathBuf {
        self.config.join("config.toml")
    }

    pub fn credentials_file(&self) -> PathBuf {
        self.config.join("credentials.json")
    }

    pub fn state_file(&self) -> PathBuf {
        self.config.join("state.json")
    }

    pub fn env_file(&self) -> PathBuf {
        self.config.join("env.sh")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.data.join("runtime")
    }

    pub fn desktop_notify_receipt_file(&self) -> PathBuf {
        self.runtime_dir().join("upgrade-notify.json")
    }

    pub fn desktop_notify_lock_file(&self) -> PathBuf {
        self.runtime_dir().join("upgrade-notify.lock")
    }

    pub fn terminal_hint_receipt_file(&self) -> PathBuf {
        self.runtime_dir().join("upgrade-hint.json")
    }

    pub fn terminal_hint_lock_file(&self) -> PathBuf {
        self.runtime_dir().join("upgrade-hint.lock")
    }

    pub fn proxy_lock(&self) -> PathBuf {
        self.runtime_dir().join("proxy.lock")
    }

    pub fn runtime_config(&self) -> PathBuf {
        self.runtime_dir().join("sing-box.json")
    }

    pub fn rules_dir(&self) -> PathBuf {
        self.data.join("rules")
    }

    pub fn log_file(&self) -> PathBuf {
        self.data.join("sing-box.log")
    }

    pub fn rotated_log_file(&self) -> PathBuf {
        self.data.join("sing-box.log.1")
    }

    pub fn cli_dir(&self) -> PathBuf {
        self.data.join("cli")
    }

    pub fn sbc_binary(&self) -> PathBuf {
        self.cli_dir().join(format!("sbc{}", self.exe_suffix))
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.data.join("bin")
    }

    pub fn store_dir(&self) -> PathBuf {
        self.data.join("store")
    }

    pub fn core_snapshot_dir(&self, content_id: &str) -> Result<PathBuf, String> {
        if content_id.len() != 64
            || !content_id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("invalid core content ID".into());
        }
        Ok(self.store_dir().join(content_id))
    }

    pub fn core_snapshot_binary(&self, content_id: &str) -> Result<PathBuf, String> {
        Ok(self
            .core_snapshot_dir(content_id)?
            .join(format!("sing-box{}", self.exe_suffix)))
    }

    /// Only for installations without a committed core snapshot.
    pub fn legacy_sing_box_binary(&self) -> PathBuf {
        self.bin_dir().join(format!("sing-box{}", self.exe_suffix))
    }

    /// Compatibility alias for callers inspecting pre-snapshot installations.
    /// Launchers must use ClientStorage::resolve_active_core_binary instead.
    pub fn sing_box_binary(&self) -> PathBuf {
        self.legacy_sing_box_binary()
    }

    pub fn lock_file(&self) -> PathBuf {
        self.data.join("sbc.lock")
    }

    pub fn pid_file(&self) -> PathBuf {
        self.data.join("sing-box.pid")
    }

    pub fn tasks_dir(&self) -> PathBuf {
        self.data.join("tasks")
    }
}

/// Ensure directory `dir` exists with private `0o700` permissions on Unix.
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|err| format!("create directory {}: {err}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("chmod directory {}: {err}", dir.display()))?;
    }
    Ok(())
}

/// Atomically write `data` to `path` via a unique sibling temp file with explicit Unix mode.
///
/// Creates missing parent directories via `create_dir_all` without modifying permissions of
/// existing parent directories (callers provisioning `sbc`-owned private directories must
/// call [`ensure_private_dir`] explicitly).
///
/// On Windows, if renaming over a running executable fails, the active file is retired
/// to a unique `<name>.old-<pid>-<seq>` path so updates and rollbacks remain race-free.
pub fn write_file_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create directory {}: {err}", parent.display()))?;
    }
    write_file_atomic_in_existing_dir(path, data, mode)
}

/// Publish atomically without recreating a removed parent directory.
pub fn write_file_atomic_in_existing_dir(
    path: &Path,
    data: &[u8],
    mode: u32,
) -> Result<(), String> {
    #[cfg(not(unix))]
    let _ = mode;
    let parent = path
        .parent()
        .ok_or_else(|| format!("path has no parent directory: {}", path.display()))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sbc-file");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}-{seq}", std::process::id()));

    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(mode);
    }

    let mut file = open
        .open(&tmp_path)
        .map_err(|err| format!("create temp file {}: {err}", tmp_path.display()))?;
    let write_res = (|| -> Result<(), String> {
        file.write_all(data)
            .map_err(|err| format!("write temp file {}: {err}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|err| format!("sync temp file {}: {err}", tmp_path.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("chmod temp file {}: {err}", tmp_path.display()));
        }
    }

    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        // Never move state/configuration out of the way. Only an in-use
        // Windows executable is allowed the non-atomic retirement fallback.
        #[cfg(windows)]
        {
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
                && retire_and_replace_windows(&tmp_path, path, file_name).is_ok()
            {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "replace {} atomically: {rename_err}",
            path.display()
        ));
    }

    Ok(())
}

/// Remove `path` if present; returns `Ok(false)` when absent.
pub fn remove_if_present(path: &Path) -> Result<bool, String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("remove {}: {err}", path.display())),
    }
}

/// Retire an existing file to a unique `.old-*` sibling before replacing it (Windows).
#[cfg(any(windows, test))]
pub(crate) fn retire_and_replace_windows(
    staged: &Path,
    target: &Path,
    file_name: &str,
) -> Result<PathBuf, String> {
    let parent = target
        .parent()
        .ok_or_else(|| format!("target has no parent: {}", target.display()))?;
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let retired = parent.join(format!("{file_name}.old-{}-{seq}", std::process::id()));
    fs::rename(target, &retired).map_err(|err| {
        format!(
            "retire {} to {}: {err}",
            target.display(),
            retired.display()
        )
    })?;
    if let Err(err) = fs::rename(staged, target) {
        let _ = fs::rename(&retired, target);
        return Err(format!("rename staged into {}: {err}", target.display()));
    }
    Ok(retired)
}

/// Best-effort cleanup of retired `*.old-*` executables inside `dir`.
pub fn cleanup_retired_binaries(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            continue;
        };
        if text.contains(".old-") && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Cross-platform exclusive RAII file lock backed by stdlib `File::lock()`
/// (`flock` on Unix, `LockFileEx` on Windows).
#[derive(Debug)]
pub struct FileLock {
    _file: File,
    path: PathBuf,
}

impl FileLock {
    /// Block until an exclusive lock on `path` is acquired.
    pub fn acquire(path: &Path) -> Result<Self, String> {
        let file = open_lock_file(path)?;
        file.lock()
            .map_err(|err| format!("acquire lock {}: {err}", path.display()))?;
        Ok(Self {
            _file: file,
            path: path.to_path_buf(),
        })
    }

    /// Try to acquire an exclusive lock without blocking. Returns `Ok(None)` if busy.
    pub fn try_acquire(path: &Path) -> Result<Option<Self>, String> {
        Self::try_lock(path, open_lock_file(path)?)
    }

    /// Missing parents, like busy locks, are a reason to skip this attempt.
    pub fn try_acquire_in_existing_dir(path: &Path) -> Result<Option<Self>, String> {
        match open_lock_in_existing_dir(path) {
            Ok(file) => Self::try_lock(path, file),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("open lock file {}: {e}", path.display())),
        }
    }

    fn try_lock(path: &Path, file: File) -> Result<Option<Self>, String> {
        match file.try_lock() {
            Ok(()) => Ok(Some(Self {
                _file: file,
                path: path.to_path_buf(),
            })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(err)) => Err(format!("try-lock {}: {err}", path.display())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

// Release at the guard boundary: Win32 may defer release after CloseHandle,
// and a concurrent Unix fork can keep a duplicate descriptor until exec.
impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self._file.unlock();
    }
}

fn open_lock_file(path: &Path) -> Result<File, String> {
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        ensure_private_dir(parent)?;
    }
    open_lock_in_existing_dir(path)
        .map_err(|err| format!("open lock file {}: {err}", path.display()))
}

fn open_lock_in_existing_dir(path: &Path) -> std::io::Result<File> {
    let mut open = OpenOptions::new();
    open.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    open.open(path)
}

const UNINSTALL_SENTINEL_PREFIX: &str = ".sbc-uninstall-";

pub fn has_uninstall_sentinel(layout: &Layout) -> bool {
    [&layout.config, &layout.data]
        .into_iter()
        .any(|dir| match fs::read_dir(dir) {
            Ok(mut entries) => entries.any(|entry| match entry {
                Ok(entry) => entry
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(UNINSTALL_SENTINEL_PREFIX.as_bytes()),
                Err(_) => true,
            }),
            Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        })
}

/// Locked sentinel file preventing detached Windows self-uninstall from racing a reinstall.
#[derive(Debug)]
pub struct UninstallSentinel {
    _lock: FileLock,
}

impl UninstallSentinel {
    /// Create and lock a unique uninstall sentinel inside `layout.data`.
    pub fn create(layout: &Layout) -> Result<Self, String> {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = layout.data.join(format!(
            "{UNINSTALL_SENTINEL_PREFIX}{}-{seq}",
            std::process::id()
        ));
        let lock = FileLock::acquire(&path)?;
        Ok(Self { _lock: lock })
    }

    pub fn path(&self) -> &Path {
        self._lock.path()
    }
}

/// Remove unlocked uninstall sentinels in `layout.config` and `layout.data` during install.
/// Fails closed if a sentinel directory cannot be read or an existing sentinel cannot be removed.
pub fn clear_uninstall_sentinels(layout: &Layout) -> Result<(), String> {
    for dir in [&layout.config, &layout.data] {
        if !dir.exists() {
            continue;
        }
        let entries = fs::read_dir(dir)
            .map_err(|err| format!("read sentinel dir {}: {err}", dir.display()))?;
        for entry_res in entries {
            let entry = entry_res
                .map_err(|err| format!("iterate sentinel dir {}: {err}", dir.display()))?;
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|s| s.starts_with(UNINSTALL_SENTINEL_PREFIX))
            {
                let _ = remove_if_present(&entry.path())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_rfc3339_timestamps_accurately() {
        assert_eq!(format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");
        // 2026-12-08T14:30:05Z = 1796740205
        assert_eq!(
            format_unix_secs_rfc3339(1_796_740_205),
            "2026-12-08T14:30:05Z"
        );
        // Leap day 2024-02-29T23:59:59Z = 1709251199
        assert_eq!(
            format_unix_secs_rfc3339(1_709_251_199),
            "2024-02-29T23:59:59Z"
        );
    }

    #[test]
    fn resolves_platform_layouts_including_windows_s4u_fallback() {
        let linux = Layout::for_platform(
            ClientOs::Linux,
            |k| match k {
                "XDG_CONFIG_HOME" => Some("/tmp/xdg-cfg".to_string()),
                "XDG_DATA_HOME" => Some("/tmp/xdg-data".to_string()),
                _ => None,
            },
            || Ok(PathBuf::from("/tmp/user")),
            || Err("unused".to_string()),
        )
        .unwrap();
        assert_eq!(linux.config, PathBuf::from("/tmp/xdg-cfg/sbc"));
        assert_eq!(linux.data, PathBuf::from("/tmp/xdg-data/sbc"));
        assert_eq!(
            linux.sbc_binary(),
            PathBuf::from("/tmp/xdg-data/sbc/cli/sbc")
        );

        let mac = Layout::for_platform(
            ClientOs::Darwin,
            |_| None,
            || Ok(PathBuf::from("/Users/alice")),
            || Err("unused".to_string()),
        )
        .unwrap();
        assert_eq!(
            mac.config,
            PathBuf::from("/Users/alice/Library/Application Support/sbc")
        );
        assert_eq!(mac.config, mac.data);

        // Windows S4U scheduled task fallback without LOCALAPPDATA.
        let win = Layout::for_platform(
            ClientOs::Windows,
            |_| None,
            || Err("no home".to_string()),
            || Ok(PathBuf::from("/opt/win/sbc/cli/sbc.exe")),
        )
        .unwrap();
        assert_eq!(win.data, PathBuf::from("/opt/win/sbc"));
        assert_eq!(win.exe_suffix, ".exe");
        assert_eq!(
            win.legacy_sing_box_binary(),
            PathBuf::from("/opt/win/sbc/bin/sing-box.exe")
        );
    }

    #[test]
    fn atomic_write_sets_mode_and_windows_retirement_swaps_cleanly() {
        let root = env::temp_dir().join(format!("sbc-paths-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let file = root.join("sub").join("secret.json");
        write_file_atomic(&file, b"v1", 0o600).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"v1");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            // Existing parent directory permissions must never be clobbered to 0700.
            let shared_dir = root.join("system-like");
            fs::create_dir_all(&shared_dir).unwrap();
            fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o755)).unwrap();
            write_file_atomic(&shared_dir.join("unit.service"), b"unit", 0o644).unwrap();
            let dir_mode = fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o755);
        }

        // Exercise Windows .old-* retirement helper directly on all platforms.
        let staged = root.join("sub").join(".secret.json.staged");
        fs::write(&staged, b"v2").unwrap();
        let retired = retire_and_replace_windows(&staged, &file, "secret.json").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"v2");
        assert_eq!(fs::read(&retired).unwrap(), b"v1");
        assert_eq!(cleanup_retired_binaries(file.parent().unwrap()), 1);
        assert!(!retired.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exclusive_file_lock_blocks_concurrent_try_acquire() {
        let root = env::temp_dir().join(format!("sbc-lock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let new_dir = root.join("fresh-user-dir");
        let lock_path = new_dir.join("sbc.lock");

        let guard = FileLock::acquire(&lock_path).unwrap();
        assert!(FileLock::try_acquire(&lock_path).unwrap().is_none());
        // Model an unrelated child between fork and exec.
        #[cfg(unix)]
        let _inherited = guard._file.try_clone().unwrap();
        drop(guard);
        assert!(FileLock::try_acquire(&lock_path).unwrap().is_some());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let created_mode = fs::metadata(&new_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(created_mode, 0o700);

            // Existing shared directories (such as root-managed /etc/sbc/tun-control) keep 0755.
            let shared_dir = root.join("tun-control");
            fs::create_dir_all(&shared_dir).unwrap();
            fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let _tun_guard = FileLock::acquire(&shared_dir.join("tun.lock")).unwrap();
            let shared_mode = fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(shared_mode, 0o755);
        }

        let _ = fs::remove_dir_all(&root);
    }
}
