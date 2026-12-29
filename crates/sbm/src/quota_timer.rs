//! Workstation-only `systemd --user` timer management for unattended `sbm quota sync --notify`.
//!
//! Architectural invariants:
//! - Strictly workstation-only (Linux `systemd --user`); never invoked on VPS hosts.
//! - Zero secrets in generated unit files (only validated paths + `SOPS_AGE_KEY_FILE` pointer,
//!   plus explicit `UnsetEnvironment=SOPS_AGE_KEY SOPS_AGE_KEY_CMD SSH_AUTH_SOCK`).
//! - Single source of truth: `quota_sync.interval` in `inventory.sops.yaml` drives `OnCalendar`,
//!   `RandomizedDelaySec`, and Portal freshness preflight (`portal_freshness_secs >= 3 * interval`).
//! - Lifecycle mutations are serialized under `quota-timer.lock`, preserve original file modes on
//!   rollback, verify effective `FragmentPath`, and refuse to overwrite or delete unmanaged units
//!   (unless `--adopt` is passed on `install`; `uninstall` never deletes unmanaged units).
//! - `status` and `uninstall` keep working even when `inventory.sops.yaml` cannot be decrypted.
//! - Forward-compatible with pure-Edge fleets (`v0.19+`): validates inline `api_key` on every
//!   node that configures `provider`, without requiring the fleet to have any `provider` node.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::config::{
    QuotaSyncInterval, ServerSettings, generate_hex_secret, is_sops_path, resolve_project_root,
};
use crate::notify;
use crate::quota_alert::{
    self, AlertState, default_alert_lock_path, default_alert_state_path, default_state_dir,
    normalize_inventory_binding, read_alert_state_readonly,
};
use crate::quota_sync::{self, QuotaSyncOptions, SyncOutcome, acquire_file_lock};

pub const SERVICE_UNIT_NAME: &str = "sbm-quota-sync.service";
pub const TIMER_UNIT_NAME: &str = "sbm-quota-sync.timer";
pub const MANAGED_MARKER: &str = "# sbm-managed: quota-sync-timer";
pub const UNIT_SCHEMA_VERSION: u32 = 1;
pub const JOURNAL_HINT: &str = "journalctl --user -u sbm-quota-sync.service -n 10";

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(15);
const SYSTEMCTL_RUN_TIMEOUT: Duration = Duration::from_secs(320);

/// Captured output from invoking `systemctl` or `loginctl`.
#[derive(Debug, Clone, Default)]
pub struct CmdResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdResult {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }
}

/// Platform and `systemd --user` execution boundary for offline cross-platform testing.
pub trait SystemdRunner {
    fn is_linux(&self) -> bool;
    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> Result<CmdResult, String>;
    fn current_user(&self) -> Option<String>;
    fn resolve_binary(&self, name: &str) -> Option<PathBuf>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RealSystemdRunner;

impl SystemdRunner for RealSystemdRunner {
    fn is_linux(&self) -> bool {
        cfg!(target_os = "linux")
    }

    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> Result<CmdResult, String> {
        run_bounded_command(program, args, timeout)
    }

    fn current_user(&self) -> Option<String> {
        env::var("USER")
            .ok()
            .or_else(|| env::var("LOGNAME").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn resolve_binary(&self, name: &str) -> Option<PathBuf> {
        resolve_binary_on_path(name, env::var_os("PATH").as_deref())
    }
}

fn run_bounded_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<CmdResult, String> {
    use std::io::Read;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn {program}: {err}"))?;
    let deadline = Instant::now() + timeout;
    let stdout = child.stdout.take().ok_or("missing stdout")?;
    let stderr = child.stderr.take().ok_or("missing stderr")?;
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    let read_capped = |mut stream: Box<dyn Read + Send>| -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        (&mut stream).take(256 * 1024).read_to_end(&mut buf)?;
        std::io::copy(&mut stream, &mut std::io::sink())?;
        Ok(buf)
    };
    std::thread::spawn(move || {
        let _ = out_tx.send(read_capped(Box::new(stdout)));
    });
    std::thread::spawn(move || {
        let _ = err_tx.send(read_capped(Box::new(stderr)));
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{program} timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait for {program}: {err}"));
            }
        }
    };
    let rem_out = deadline.saturating_duration_since(Instant::now());
    let out_bytes = out_rx
        .recv_timeout(rem_out)
        .map_err(|_| format!("{program} stdout timed out"))?
        .map_err(|e| format!("read {program} stdout: {e}"))?;
    let rem_err = deadline.saturating_duration_since(Instant::now());
    let err_bytes = err_rx
        .recv_timeout(rem_err)
        .map_err(|_| format!("{program} stderr timed out"))?
        .map_err(|e| format!("read {program} stderr: {e}"))?;
    Ok(CmdResult {
        exit_code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
    })
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Resolve an executable on `PATH` while preserving stable lookup symlink directories
/// (such as `/snap/bin/sops`, Homebrew `bin`, or Nix profile `bin`) instead of canonicalizing
/// leaf symlinks into ephemeral Cellar/store targets or `/usr/bin/snap`.
fn resolve_binary_on_path(name: &str, path_env: Option<&OsStr>) -> Option<PathBuf> {
    let paths = path_env?;
    let cwd = env::current_dir().ok();
    for dir in env::split_paths(paths) {
        let abs_dir = if dir.is_absolute() {
            dir
        } else if let Some(ref base) = cwd {
            base.join(dir)
        } else {
            continue;
        };
        let candidate = abs_dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Convert any validated [`QuotaSyncInterval`] to a valid `systemd.time` `OnCalendar` expression.
///
/// Note: `*:0/60` is rejected by `systemd-analyze calendar`; `60m` MUST render as `*:00`.
pub const fn calendar_expr(interval: QuotaSyncInterval) -> &'static str {
    match interval.minutes() {
        5 => "*:0/5",
        6 => "*:0/6",
        10 => "*:0/10",
        12 => "*:0/12",
        15 => "*:0/15",
        20 => "*:0/20",
        30 => "*:0/30",
        60 => "*:00",
        _ => "*:0/15",
    }
}

/// Normalized `systemd-analyze calendar` suffix expected in `TimersCalendar=` for an interval.
fn normalized_calendar_suffix(interval: QuotaSyncInterval) -> String {
    let mins = interval.minutes();
    if mins == 60 {
        "*:00:00".to_string()
    } else {
        format!("*:00/{mins}:00")
    }
}

/// Compute jitter `min(60s, interval / 10)` to spread scheduled polls without eating freshness.
pub const fn randomized_delay_secs(interval: QuotaSyncInterval) -> u64 {
    let tenth = (interval.secs() / 10) as u64;
    if tenth < 60 { tenth } else { 60 }
}

/// Strictly validate a path embedded into systemd unit `ExecStart=` or `Environment=`.
///
/// Rejects relative paths, non-UTF-8 paths, whitespace, quotes, backslashes, control characters,
/// systemd specifiers (`%`), and environment expansion tokens (`$`).
pub fn validate_systemd_path(label: &str, path: &Path) -> Result<String, String> {
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path"));
    }
    let raw = path
        .to_str()
        .ok_or_else(|| format!("{label} must be valid UTF-8"))?;
    if raw.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if raw.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '%' | '$' | '"' | '\'' | '\\' | ';' | '`')
    }) {
        return Err(format!(
            "{label} contains characters unsafe for systemd unit files (whitespace, quotes, control chars, %, $, ;, ` or \\)"
        ));
    }
    Ok(raw.to_string())
}

/// Reject cargo build-tree binaries (`.../target/debug/...` or `.../target/release/...`) so
/// operators do not register ephemeral development builds in persistent systemd units.
pub fn validate_stable_sbm_binary(path: &Path) -> Result<String, String> {
    let rendered = validate_systemd_path("sbm binary path", path)?;
    let components: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str().map(str::to_owned),
            _ => None,
        })
        .collect();
    for pair in components.windows(2) {
        if pair[0] == "target" && matches!(pair[1].as_str(), "debug" | "release") {
            return Err(format!(
                "refusing to register development build binary ({rendered}) in systemd unit; install a stable binary (for example ~/.local/bin/sbm) first"
            ));
        }
    }
    Ok(rendered)
}

/// Build the unit `PATH` strictly from the resolved `sops` and `ssh` directories plus standard
/// system bin dirs (never prepending `sbm`'s parent directory, which is already invoked by
/// absolute path in `ExecStart=` and could otherwise shadow `sops`/`ssh`).
fn build_unit_path_env(sops_binary: &Path, ssh_binary: &Path) -> Result<String, String> {
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_dir = |dir: &Path| -> Result<(), String> {
        let s = validate_systemd_path("PATH directory", dir)?;
        if s.contains(':') {
            return Err(format!("PATH directory contains ':' ({s})"));
        }
        if seen.insert(s.clone()) {
            dirs.push(s);
        }
        Ok(())
    };
    for bin in [sops_binary, ssh_binary] {
        if let Some(parent) = bin.parent().filter(|p| !p.as_os_str().is_empty()) {
            push_dir(parent)?;
        }
    }
    for std_dir in ["/usr/local/bin", "/usr/bin", "/bin"] {
        push_dir(Path::new(std_dir))?;
    }
    Ok(dirs.join(":"))
}

fn same_executable_identity(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Verify that the generated `PATH` resolves `sops` and `ssh` to the exact same executables
/// verified during preflight (preventing accidental shadowing across directories).
fn verify_unit_path_resolution(
    path_env: &str,
    expected_sops: &Path,
    expected_ssh: &Path,
) -> Result<(), String> {
    let os_path = OsStr::new(path_env);
    for (name, expected) in [("sops", expected_sops), ("ssh", expected_ssh)] {
        if !expected.exists() {
            continue;
        }
        let resolved = resolve_binary_on_path(name, Some(os_path)).ok_or_else(|| {
            format!(
                "generated systemd PATH ({path_env}) cannot resolve `{name}` (expected {})",
                expected.display()
            )
        })?;
        if !same_executable_identity(&resolved, expected) {
            return Err(format!(
                "generated systemd PATH shadows `{name}`: resolved {} instead of {}",
                resolved.display(),
                expected.display()
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct QuotaTimerUnitParams {
    pub interval: QuotaSyncInterval,
    pub sbm_binary: PathBuf,
    pub inventory_path: PathBuf,
    pub age_key_path: PathBuf,
    pub sops_binary: PathBuf,
    pub ssh_binary: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedQuotaTimerUnits {
    pub service: String,
    pub timer: String,
    pub calendar: &'static str,
    pub randomized_delay_secs: u64,
    pub path_env: String,
}

/// Deterministically render the managed `sbm-quota-sync.service` and `sbm-quota-sync.timer` units.
pub fn render_timer_units(
    params: &QuotaTimerUnitParams,
) -> Result<RenderedQuotaTimerUnits, String> {
    let sbm_bin = validate_stable_sbm_binary(&params.sbm_binary)?;
    let inventory = validate_systemd_path("inventory path", &params.inventory_path)?;
    let age_key = validate_systemd_path("Age key path", &params.age_key_path)?;
    let _ = validate_systemd_path("sops binary path", &params.sops_binary)?;
    let _ = validate_systemd_path("ssh binary path", &params.ssh_binary)?;
    let path_env = build_unit_path_env(&params.sops_binary, &params.ssh_binary)?;
    verify_unit_path_resolution(&path_env, &params.sops_binary, &params.ssh_binary)?;
    let calendar = calendar_expr(params.interval);
    let delay = randomized_delay_secs(params.interval);

    let service = format!(
        "{MANAGED_MARKER}\n\
         # sbm-schema: {UNIT_SCHEMA_VERSION}\n\
         # sbm-interval: {}\n\
         # sbm-inventory: {inventory}\n\
         # sbm-binary: {sbm_bin}\n\
         # sbm-age-key: {age_key}\n\
         [Unit]\n\
         Description=Sync sbm provider quotas and reconcile enforcement\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         UnsetEnvironment=SOPS_AGE_KEY SOPS_AGE_KEY_CMD SSH_AUTH_SOCK\n\
         Environment=PATH={path_env}\n\
         Environment=SOPS_AGE_KEY_FILE={age_key}\n\
         ExecStart={sbm_bin} --config {inventory} quota sync --notify\n\
         TimeoutStartSec=300\n\
         NoNewPrivileges=yes\n",
        params.interval,
    );

    let timer = format!(
        "{MANAGED_MARKER}\n\
         # sbm-schema: {UNIT_SCHEMA_VERSION}\n\
         # sbm-interval: {}\n\
         # sbm-inventory: {inventory}\n\
         [Unit]\n\
         Description=Sync sbm quotas every {}\n\
         \n\
         [Timer]\n\
         OnCalendar={calendar}\n\
         AccuracySec=15s\n\
         RandomizedDelaySec={delay}s\n\
         Persistent=true\n\
         Unit={SERVICE_UNIT_NAME}\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n",
        params.interval, params.interval,
    );

    Ok(RenderedQuotaTimerUnits {
        service,
        timer,
        calendar,
        randomized_delay_secs: delay,
        path_env,
    })
}

/// Resolve the user systemd unit directory (`$XDG_CONFIG_HOME/systemd/user` or `$HOME/.config/systemd/user`).
pub fn default_user_unit_dir() -> Result<PathBuf, String> {
    default_user_unit_dir_with(|k| env::var(k).ok())
}

pub fn default_user_unit_dir_with<F>(mut getenv: F) -> Result<PathBuf, String>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(xdg) = getenv("XDG_CONFIG_HOME").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(xdg.trim());
        if p.is_absolute() {
            return Ok(p.join("systemd").join("user"));
        }
    }
    if let Some(home) = getenv("HOME").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(home.trim());
        if p.is_absolute() {
            return Ok(p.join(".config").join("systemd").join("user"));
        }
    }
    Err(
        "cannot resolve systemd user unit directory: set an absolute XDG_CONFIG_HOME or HOME"
            .into(),
    )
}

fn default_timer_lock_path() -> Result<PathBuf, String> {
    Ok(default_state_dir()?.join("quota-timer.lock"))
}

/// Resolve the workstation Age private key path (strictly from env/XDG/HOME, never `.env`).
pub fn resolve_age_key_path() -> Result<PathBuf, String> {
    resolve_age_key_path_with(|k| env::var(k).ok())
}

pub fn resolve_age_key_path_with<F>(mut getenv: F) -> Result<PathBuf, String>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(explicit) = getenv("SOPS_AGE_KEY_FILE").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(explicit.trim());
        if !p.is_absolute() {
            return Err(
                "SOPS_AGE_KEY_FILE must be an absolute path for unattended systemd runs".into(),
            );
        }
        return Ok(p);
    }
    if let Some(xdg) = getenv("XDG_CONFIG_HOME").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(xdg.trim());
        if p.is_absolute() {
            return Ok(p.join("sops").join("age").join("keys.txt"));
        }
    }
    if let Some(home) = getenv("HOME").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(home.trim());
        if p.is_absolute() {
            return Ok(p.join(".config").join("sops").join("age").join("keys.txt"));
        }
    }
    Err("cannot resolve SOPS Age key file: set SOPS_AGE_KEY_FILE, XDG_CONFIG_HOME, or HOME".into())
}

/// Validate the exact canonicalized Age private key file that decryption will consume:
/// must exist, be a non-empty regular file, readable by the current user, owned by `euid`,
/// and strictly mode `0600` (or read-only `0400`).
fn validate_age_key_file(path: &Path) -> Result<PathBuf, String> {
    let canonical = fs::canonicalize(path).map_err(|err| {
        format!(
            "SOPS Age private key file not found or unreadable at {}: {err}",
            path.display()
        )
    })?;
    let meta = fs::symlink_metadata(&canonical).map_err(|err| {
        format!(
            "inspect SOPS Age private key {}: {err}",
            canonical.display()
        )
    })?;
    if !meta.file_type().is_file() || meta.len() == 0 {
        return Err(format!(
            "SOPS Age private key path {} must be a non-empty regular file",
            canonical.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return Err(format!(
                "SOPS Age private key {} must be owned by current user (uid {euid})",
                canonical.display()
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if !matches!(mode, 0o600 | 0o400) {
            return Err(format!(
                "SOPS Age private key {} has permissions {:04o}; expected 0600 (run `chmod 600 {}`)",
                canonical.display(),
                mode,
                canonical.display()
            ));
        }
    }
    // Confirm the current process can actually open the key file for reading.
    fs::File::open(&canonical).map_err(|err| {
        format!(
            "SOPS Age private key {} is not readable: {err}",
            canonical.display()
        )
    })?;
    validate_systemd_path("Age key path", &canonical)?;
    Ok(canonical)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstalledUnitMetadata {
    pub managed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbm_binary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_key_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UnitFilesState {
    NotInstalled,
    Managed {
        metadata: InstalledUnitMetadata,
        service_exists: bool,
        timer_exists: bool,
    },
    Unmanaged {
        paths: Vec<PathBuf>,
    },
    Unsafe {
        reason: String,
    },
}

fn parse_unit_metadata(
    service_text: Option<&str>,
    timer_text: Option<&str>,
) -> InstalledUnitMetadata {
    let mut managed = true;
    for text in [service_text, timer_text].into_iter().flatten() {
        if !text.lines().any(|l| l.trim() == MANAGED_MARKER) {
            managed = false;
        }
    }
    let mut interval = None;
    let mut inventory_path = None;
    let mut sbm_binary = None;
    let mut age_key_path = None;
    for text in [service_text, timer_text].into_iter().flatten() {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("# sbm-interval:") {
                if interval.is_none() {
                    interval = Some(v.trim().to_string());
                }
            } else if let Some(v) = trimmed.strip_prefix("# sbm-inventory:") {
                if inventory_path.is_none() {
                    inventory_path = Some(v.trim().to_string());
                }
            } else if let Some(v) = trimmed.strip_prefix("# sbm-binary:") {
                if sbm_binary.is_none() {
                    sbm_binary = Some(v.trim().to_string());
                }
            } else if let Some(v) = trimmed.strip_prefix("# sbm-age-key:")
                && age_key_path.is_none()
            {
                age_key_path = Some(v.trim().to_string());
            }
        }
    }
    InstalledUnitMetadata {
        managed,
        interval,
        inventory_path,
        sbm_binary,
        age_key_path,
    }
}

fn inspect_unit_file(path: &Path) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("inspect unit {}: {err}", path.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink systemd unit: {}", path.display()));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "expected regular file for systemd unit: {}",
                    path.display()
                ));
            }
            if meta.len() > 64 * 1024 {
                return Err(format!("systemd unit {} exceeds 64 KiB", path.display()));
            }
            fs::read_to_string(path)
                .map(Some)
                .map_err(|err| format!("read unit {}: {err}", path.display()))
        }
    }
}

fn inspect_unit_files(unit_dir: &Path) -> UnitFilesState {
    match fs::symlink_metadata(unit_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return UnitFilesState::NotInstalled;
        }
        Err(err) => {
            return UnitFilesState::Unsafe {
                reason: format!("inspect unit directory {}: {err}", unit_dir.display()),
            };
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return UnitFilesState::Unsafe {
                    reason: format!(
                        "systemd unit directory {} is not a real directory",
                        unit_dir.display()
                    ),
                };
            }
        }
    }
    let service_path = unit_dir.join(SERVICE_UNIT_NAME);
    let timer_path = unit_dir.join(TIMER_UNIT_NAME);
    let service = match inspect_unit_file(&service_path) {
        Ok(s) => s,
        Err(reason) => return UnitFilesState::Unsafe { reason },
    };
    let timer = match inspect_unit_file(&timer_path) {
        Ok(t) => t,
        Err(reason) => return UnitFilesState::Unsafe { reason },
    };
    if service.is_none() && timer.is_none() {
        return UnitFilesState::NotInstalled;
    }
    let mut unmanaged = Vec::new();
    if let Some(ref s) = service
        && !s.lines().any(|l| l.trim() == MANAGED_MARKER)
    {
        unmanaged.push(service_path);
    }
    if let Some(ref t) = timer
        && !t.lines().any(|l| l.trim() == MANAGED_MARKER)
    {
        unmanaged.push(timer_path);
    }
    if !unmanaged.is_empty() {
        return UnitFilesState::Unmanaged { paths: unmanaged };
    }
    let metadata = parse_unit_metadata(service.as_deref(), timer.as_deref());
    UnitFilesState::Managed {
        metadata,
        service_exists: service.is_some(),
        timer_exists: timer.is_some(),
    }
}

fn ensure_owned_unit_dir(unit_dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(unit_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(unit_dir)
                .map_err(|e| format!("create unit directory {}: {e}", unit_dir.display()))?;
        }
        Err(err) => {
            return Err(format!(
                "inspect unit directory {}: {err}",
                unit_dir.display()
            ));
        }
        Ok(_) => {}
    }
    let meta = fs::symlink_metadata(unit_dir)
        .map_err(|e| format!("inspect unit directory {}: {e}", unit_dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "refusing non-directory or symlink systemd unit directory: {}",
            unit_dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return Err(format!(
                "refusing systemd unit directory {} owned by uid {} (expected {euid})",
                unit_dir.display(),
                meta.uid()
            ));
        }
    }
    Ok(())
}

struct SavedUnit {
    bytes: Vec<u8>,
    #[cfg_attr(not(unix), allow(dead_code))]
    mode: u32,
}

/// Snapshot an existing regular non-symlink unit file (contents + exact POSIX mode),
/// distinguishing `NotFound` cleanly from read/metadata errors.
fn snapshot_unit_file(path: &Path) -> Result<Option<SavedUnit>, String> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("inspect existing unit {}: {err}", path.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing non-regular or symlink unit file {}",
                    path.display()
                ));
            }
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o777
            };
            #[cfg(not(unix))]
            let mode = 0o644;
            let bytes = fs::read(path)
                .map_err(|err| format!("read existing unit {}: {err}", path.display()))?;
            Ok(Some(SavedUnit { bytes, mode }))
        }
    }
}

/// Atomically write a unit file with an explicit POSIX mode (applied before rename so umask
/// never widens a restored `0600` private unit to `0644`).
fn atomic_write_unit_file_with_mode(
    path: &Path,
    content: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing to overwrite symlink {}", path.display()));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("unit path {} has no parent directory", path.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("unit");
    let suffix = generate_hex_secret(8).unwrap_or_else(|_| "tmp".into());
    let tmp = parent.join(format!(".{name}.{suffix}.tmp"));
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Start with 0o600 and set exact mode explicitly before publishing so private backups
        // are never momentarily world-readable.
        opts.mode(mode & 0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("create temporary unit file {}: {e}", tmp.display()))?;
    if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "write temporary unit file {}: {err}",
            tmp.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(mode & 0o777)) {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "set permissions on temporary unit file {}: {err}",
                tmp.display()
            ));
        }
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("install unit file {}: {err}", path.display()));
    }
    Ok(())
}

fn parse_systemd_properties(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn non_empty_prop(props: &BTreeMap<String, String>, key: &str) -> Option<String> {
    props
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "n/a")
        .map(str::to_owned)
}

fn is_foreign_fragment(fragment_path: Option<&str>, expected_local: &Path) -> bool {
    let Some(raw) = fragment_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let frag = Path::new(raw);
    let canon_frag = fs::canonicalize(frag).unwrap_or_else(|_| frag.to_path_buf());
    let canon_local =
        fs::canonicalize(expected_local).unwrap_or_else(|_| expected_local.to_path_buf());
    canon_frag != canon_local
}

fn query_linger(runner: &dyn SystemdRunner) -> Option<bool> {
    let user = runner.current_user()?;
    let out = runner
        .run(
            "loginctl",
            &["show-user", &user, "-p", "Linger", "--value"],
            SYSTEMCTL_TIMEOUT,
        )
        .ok()?;
    if !out.success() {
        return None;
    }
    match out.stdout.trim().to_ascii_lowercase().as_str() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

fn check_systemd_user_reachable(runner: &dyn SystemdRunner) -> Result<(), String> {
    if !runner.is_linux() {
        return Err(
            "sbm quota timer manages Linux systemd --user units and is only supported on Linux workstations"
                .into(),
        );
    }
    let out = runner
        .run(
            "systemctl",
            &["--user", "show-environment"],
            SYSTEMCTL_TIMEOUT,
        )
        .map_err(|err| {
            format!(
                "systemd --user is not reachable ({err}); ensure a systemd user session is running"
            )
        })?;
    if !out.success() {
        let detail = out.stderr.trim();
        return Err(if detail.is_empty() {
            "systemd --user is not reachable (check XDG_RUNTIME_DIR / DBUS_SESSION_BUS_ADDRESS)"
                .into()
        } else {
            format!("systemd --user is not reachable: {detail}")
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct TimerInstallReport {
    pub unit_dir: String,
    pub service_path: String,
    pub timer_path: String,
    pub interval: String,
    pub calendar: String,
    pub randomized_delay_secs: u64,
    pub required_freshness_secs: i64,
    pub portal_freshness_secs: i64,
    pub alerts_enabled: bool,
    pub adopted: bool,
    pub linger_enabled: Option<bool>,
    pub warnings: Vec<String>,
}

/// Run strict preflight checks and atomically install/update the user systemd timer.
pub fn install(config_arg: Option<&Path>, adopt: bool) -> Result<TimerInstallReport, String> {
    let unit_dir = default_user_unit_dir()?;
    let lock_path = default_timer_lock_path()?;
    let sbm_binary =
        env::current_exe().map_err(|e| format!("resolve current sbm binary path: {e}"))?;
    let sbm_binary = fs::canonicalize(&sbm_binary).unwrap_or(sbm_binary);
    let age_key_path = resolve_age_key_path()?;
    let project_root = resolve_project_root();
    let empty_dotenv = BTreeMap::new();
    let inventory_path =
        ServerSettings::resolve_operator_config_path(config_arg, &project_root, &empty_dotenv)?;
    install_with(
        &RealSystemdRunner,
        &InstallInputs {
            unit_dir: &unit_dir,
            lock_path: &lock_path,
            sbm_binary: &sbm_binary,
            inventory_path: &inventory_path,
            age_key_path: &age_key_path,
            adopt,
            shell_has_inline_age_key: env::var_os("SOPS_AGE_KEY").is_some()
                || env::var_os("SOPS_AGE_KEY_CMD").is_some(),
        },
        notify::test_email_connection,
        |s| {
            quota_sync::run_outcome(
                s,
                QuotaSyncOptions {
                    node: None,
                    dry_run: true,
                    remote_root: crate::provision::DEFAULT_REMOTE_ROOT,
                    lock_path: None,
                    inline_credentials_only: true,
                    strip_ssh_auth_sock: true,
                },
            )
        },
    )
}

struct InstallInputs<'a> {
    unit_dir: &'a Path,
    lock_path: &'a Path,
    sbm_binary: &'a Path,
    inventory_path: &'a Path,
    age_key_path: &'a Path,
    adopt: bool,
    shell_has_inline_age_key: bool,
}

fn check_unmanaged_for_install(
    runner: &dyn SystemdRunner,
    unit_dir: &Path,
    adopt: bool,
) -> Result<bool, String> {
    let service_path = unit_dir.join(SERVICE_UNIT_NAME);
    let timer_path = unit_dir.join(TIMER_UNIT_NAME);
    // Fail closed if systemd cannot report effective FragmentPath ownership.
    let timer_state = query_systemd_timer(runner)?;
    if is_foreign_fragment(timer_state.fragment_path.as_deref(), &timer_path) {
        return Err(format!(
            "systemd already loads {TIMER_UNIT_NAME} from unmanaged path {}; remove it before running `sbm quota timer install`",
            timer_state.fragment_path.as_deref().unwrap_or("unknown")
        ));
    }
    let service_state = query_systemd_service(runner)?;
    if is_foreign_fragment(service_state.fragment_path.as_deref(), &service_path) {
        return Err(format!(
            "systemd already loads {SERVICE_UNIT_NAME} from unmanaged path {}; remove it before running `sbm quota timer install`",
            service_state.fragment_path.as_deref().unwrap_or("unknown")
        ));
    }
    match inspect_unit_files(unit_dir) {
        UnitFilesState::NotInstalled | UnitFilesState::Managed { .. } => Ok(false),
        UnitFilesState::Unsafe { reason } => Err(reason),
        UnitFilesState::Unmanaged { paths } => {
            if !adopt {
                let list = paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(format!(
                    "refusing to overwrite existing unmanaged systemd unit(s): {list}; inspect them and re-run with `--adopt` to let sbm manage them"
                ));
            }
            Ok(true)
        }
    }
}

fn install_with<FEmail, FSync>(
    runner: &dyn SystemdRunner,
    inputs: &InstallInputs<'_>,
    test_email: FEmail,
    dry_run_sync: FSync,
) -> Result<TimerInstallReport, String>
where
    FEmail: FnOnce(&crate::config::EmailNotificationSettings) -> Result<(), notify::DeliveryError>,
    FSync: FnOnce(&ServerSettings) -> SyncOutcome,
{
    // 1. Platform + systemd --user reachability.
    check_systemd_user_reachable(runner)?;

    // 2. Validate sbm binary, SOPS inventory path, exact Age key permissions, and required tools.
    let sbm_bin_canon =
        fs::canonicalize(inputs.sbm_binary).unwrap_or_else(|_| inputs.sbm_binary.to_path_buf());
    validate_stable_sbm_binary(&sbm_bin_canon)?;

    let inv_canon = fs::canonicalize(inputs.inventory_path).map_err(|err| {
        format!(
            "cannot resolve inventory path {}: {err}",
            inputs.inventory_path.display()
        )
    })?;
    if !is_sops_path(&inv_canon) {
        return Err(format!(
            "unattended timer requires a SOPS-encrypted inventory (.sops.yaml/.sops.yml), got {}",
            inv_canon.display()
        ));
    }
    validate_systemd_path("inventory path", &inv_canon)?;
    let age_key_canon = validate_age_key_file(inputs.age_key_path)?;

    let sops_binary = runner.resolve_binary("sops").ok_or_else(|| {
        "cannot locate `sops` binary on PATH; install sops before installing the timer".to_string()
    })?;
    let ssh_binary = runner.resolve_binary("ssh").ok_or_else(|| {
        "cannot locate `ssh` binary on PATH; install OpenSSH client before installing the timer"
            .to_string()
    })?;

    // 3. Decrypt inventory strictly in isolation using ONLY `age_key_canon` (removing shell
    //    `SOPS_AGE_KEY` and `SOPS_AGE_KEY_CMD`) so preflight genuinely proves unattended decrypt.
    let settings = ServerSettings::load_sops_with_isolated_age_key(
        &inv_canon,
        &age_key_canon,
        Some(&sops_binary),
    )?;
    settings.validate_operator()?;

    // 4. Verify inline credentials on every node WITH `provider` (v0.19 forward-compat:
    //    never requires the fleet to have a provider node).
    let missing_inline: Vec<&str> = settings
        .nodes
        .iter()
        .filter_map(|(id, node)| {
            node.provider
                .as_ref()
                .filter(|p| !p.has_inline_api_key())
                .map(|_| id.as_str())
        })
        .collect();
    if !missing_inline.is_empty() {
        return Err(format!(
            "unattended timer requires SOPS inline provider api_key on node(s): {} (api_key_env is disabled in unattended mode)",
            missing_inline.join(", ")
        ));
    }

    // 5. Fast pre-network check for symlinks or unmanaged units (re-verified under lock below).
    let _ = check_unmanaged_for_install(runner, inputs.unit_dir, inputs.adopt)?;

    // 6. Render and validate unit contents + generated PATH resolution before remote calls.
    let rendered = render_timer_units(&QuotaTimerUnitParams {
        interval: settings.quota_sync.interval,
        sbm_binary: sbm_bin_canon,
        inventory_path: inv_canon,
        age_key_path: age_key_canon,
        sops_binary,
        ssh_binary,
    })?;

    // 7. SMTP connectivity preflight (TLS + AUTH + NOOP, zero inbox spam) when alerts are enabled.
    let alerts_enabled = settings.effective_quota_sync_alerts().is_some();
    if alerts_enabled {
        let email_cfg = settings.notifications.email.as_ref().ok_or_else(|| {
            "quota_sync.alerts is enabled but notifications.email is missing".to_string()
        })?;
        test_email(email_cfg).map_err(|err| {
            format!(
                "SMTP preflight failed ({}): {}; fix notifications.email and verify with `sbm notify test`",
                err.kind, err.message
            )
        })?;
    }

    // 8. Clean-env dry-run preflight (SSH_AUTH_SOCK stripped, inline credentials only) +
    //    Portal freshness budget verification (`portal_freshness_secs >= 3 * interval`).
    let required_freshness_secs = settings.provider_freshness_secs();
    let portal_freshness_secs = match dry_run_sync(&settings) {
        SyncOutcome::Completed {
            portal_freshness_secs,
            freshness_drift,
            ..
        } => {
            if freshness_drift || portal_freshness_secs < required_freshness_secs {
                return Err(format!(
                    "Portal freshness budget ({}m) is shorter than required {}m for quota_sync.interval {}; deploy updated Portal config (`sbm deploy`) before installing the timer",
                    portal_freshness_secs / 60,
                    required_freshness_secs / 60,
                    settings.quota_sync.interval,
                ));
            }
            portal_freshness_secs
        }
        SyncOutcome::Failed { failure, .. } => {
            return Err(format!(
                "clean-environment dry-run preflight failed ({}): {}",
                failure.kind, failure.summary
            ));
        }
        SyncOutcome::Skipped(_) => {
            return Err("clean-environment dry-run preflight was skipped unexpectedly".to_string());
        }
    };

    // 9. Collect non-blocking warnings (Linger, inline shell Age key override).
    let linger_enabled = query_linger(runner);
    let mut warnings = Vec::new();
    if linger_enabled == Some(false) {
        warnings.push(
            "systemd user linger is disabled (Linger=no); the timer will stop when you log out — run `sudo loginctl enable-linger \"$USER\"`".to_string(),
        );
    }
    if inputs.shell_has_inline_age_key {
        warnings.push(
            "SOPS_AGE_KEY or SOPS_AGE_KEY_CMD is set in your interactive shell; unattended runs unset them and strictly use SOPS_AGE_KEY_FILE".to_string(),
        );
    }

    // 10. Serialize mutation under `quota-timer.lock`, re-verify unmanaged protection to close
    //     TOCTOU races across preflight, snapshot prior files + modes + enablement, and install
    //     with full transactional rollback on failure.
    let _timer_lock =
        acquire_file_lock(inputs.lock_path, "quota timer", true).map_err(|e| e.into_message())?;
    let adopted = check_unmanaged_for_install(runner, inputs.unit_dir, inputs.adopt)?;
    let prev_timer_state = query_systemd_timer(runner)?;
    let was_enabled = prev_timer_state.unit_file_state == "enabled";
    let was_active = prev_timer_state.active_state == "active";

    ensure_owned_unit_dir(inputs.unit_dir)?;
    let service_path = inputs.unit_dir.join(SERVICE_UNIT_NAME);
    let timer_path = inputs.unit_dir.join(TIMER_UNIT_NAME);
    let prev_service = snapshot_unit_file(&service_path)?;
    let prev_timer = snapshot_unit_file(&timer_path)?;

    let mut wrote_service = false;
    let mut wrote_timer = false;
    let mut ran_enable = false;

    let rollback = |cause: String, wrote_svc: bool, wrote_tmr: bool, did_enable: bool| -> String {
        let mut rb_errs = Vec::new();
        if did_enable && !was_enabled {
            let disable_args: &[&str] = if was_active {
                &["--user", "disable", TIMER_UNIT_NAME]
            } else {
                &["--user", "disable", "--now", TIMER_UNIT_NAME]
            };
            match runner.run("systemctl", disable_args, SYSTEMCTL_TIMEOUT) {
                Ok(out) if out.success() || is_benign_unit_missing(&out.stderr) => {}
                Ok(out) => rb_errs.push(format!("rollback disable failed: {}", out.stderr.trim())),
                Err(e) => rb_errs.push(format!("rollback disable failed: {e}")),
            }
        }
        for (modified, path, prev) in [
            (wrote_svc, &service_path, &prev_service),
            (wrote_tmr, &timer_path, &prev_timer),
        ] {
            if !modified {
                continue;
            }
            let res = match prev {
                Some(saved) => atomic_write_unit_file_with_mode(path, &saved.bytes, saved.mode),
                None => match fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(format!("remove {}: {e}", path.display())),
                },
            };
            if let Err(e) = res {
                rb_errs.push(e);
            }
        }
        if wrote_svc || wrote_tmr || did_enable {
            match runner.run("systemctl", &["--user", "daemon-reload"], SYSTEMCTL_TIMEOUT) {
                Ok(out) if out.success() => {}
                Ok(out) => rb_errs.push(format!(
                    "rollback daemon-reload failed: {}",
                    out.stderr.trim()
                )),
                Err(e) => rb_errs.push(format!("rollback daemon-reload failed: {e}")),
            }
            // Independently restore previous enablement AND previous active state.
            if was_enabled {
                match runner.run(
                    "systemctl",
                    &["--user", "enable", TIMER_UNIT_NAME],
                    SYSTEMCTL_TIMEOUT,
                ) {
                    Ok(out) if out.success() => {}
                    Ok(out) => rb_errs.push(format!(
                        "rollback restore enablement failed: {}",
                        out.stderr.trim()
                    )),
                    Err(e) => rb_errs.push(format!("rollback restore enablement failed: {e}")),
                }
            }
            if was_active {
                match runner.run(
                    "systemctl",
                    &["--user", "start", TIMER_UNIT_NAME],
                    SYSTEMCTL_TIMEOUT,
                ) {
                    Ok(out) if out.success() => {}
                    Ok(out) => rb_errs.push(format!(
                        "rollback restore active timer failed: {}",
                        out.stderr.trim()
                    )),
                    Err(e) => rb_errs.push(format!("rollback restore active timer failed: {e}")),
                }
            } else if did_enable && was_enabled {
                match runner.run(
                    "systemctl",
                    &["--user", "stop", TIMER_UNIT_NAME],
                    SYSTEMCTL_TIMEOUT,
                ) {
                    Ok(out) if out.success() || is_benign_unit_missing(&out.stderr) => {}
                    Ok(out) => {
                        rb_errs.push(format!("rollback stop timer failed: {}", out.stderr.trim()))
                    }
                    Err(e) => rb_errs.push(format!("rollback stop timer failed: {e}")),
                }
            }
        }
        if rb_errs.is_empty() {
            format!("{cause} (previous systemd unit state restored)")
        } else {
            format!(
                "{cause}; rollback also encountered errors: {}",
                rb_errs.join("; ")
            )
        }
    };

    if let Err(err) =
        atomic_write_unit_file_with_mode(&service_path, rendered.service.as_bytes(), 0o644)
    {
        return Err(rollback(err, wrote_service, wrote_timer, ran_enable));
    }
    wrote_service = true;

    if let Err(err) =
        atomic_write_unit_file_with_mode(&timer_path, rendered.timer.as_bytes(), 0o644)
    {
        return Err(rollback(err, wrote_service, wrote_timer, ran_enable));
    }
    wrote_timer = true;

    match runner.run("systemctl", &["--user", "daemon-reload"], SYSTEMCTL_TIMEOUT) {
        Ok(out) if out.success() => {}
        Ok(out) => {
            return Err(rollback(
                format!(
                    "systemctl --user daemon-reload failed (exit {}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
                wrote_service,
                wrote_timer,
                ran_enable,
            ));
        }
        Err(err) => return Err(rollback(err, wrote_service, wrote_timer, ran_enable)),
    }

    ran_enable = true;
    match runner.run(
        "systemctl",
        &["--user", "enable", "--now", TIMER_UNIT_NAME],
        SYSTEMCTL_TIMEOUT,
    ) {
        Ok(out) if out.success() => {}
        Ok(out) => {
            return Err(rollback(
                format!(
                    "systemctl --user enable --now {TIMER_UNIT_NAME} failed (exit {}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
                wrote_service,
                wrote_timer,
                ran_enable,
            ));
        }
        Err(err) => return Err(rollback(err, wrote_service, wrote_timer, ran_enable)),
    }

    Ok(TimerInstallReport {
        unit_dir: inputs.unit_dir.display().to_string(),
        service_path: service_path.display().to_string(),
        timer_path: timer_path.display().to_string(),
        interval: settings.quota_sync.interval.to_string(),
        calendar: rendered.calendar.to_string(),
        randomized_delay_secs: rendered.randomized_delay_secs,
        required_freshness_secs,
        portal_freshness_secs,
        alerts_enabled,
        adopted,
        linger_enabled,
        warnings,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimerHealth {
    Healthy,
    Running,
    Warning,
    Failed,
    NotInstalled,
    Unsupported,
}

impl TimerHealth {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Running => "running",
            Self::Warning => "warning",
            Self::Failed => "failed",
            Self::NotInstalled => "not_installed",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DesiredTimerConfig {
    pub interval: String,
    pub calendar: String,
    pub normalized_calendar_suffix: String,
    pub required_freshness_secs: i64,
    pub alerts_enabled: bool,
    pub inventory_path: String,
}

impl DesiredTimerConfig {
    fn from_settings(settings: &ServerSettings) -> Self {
        let interval = settings.quota_sync.interval;
        let inv = normalize_inventory_binding(settings.config_path.as_deref()).unwrap_or_default();
        Self {
            interval: interval.to_string(),
            calendar: calendar_expr(interval).to_string(),
            normalized_calendar_suffix: normalized_calendar_suffix(interval),
            required_freshness_secs: settings.provider_freshness_secs(),
            alerts_enabled: settings.effective_quota_sync_alerts().is_some(),
            inventory_path: inv,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemdTimerUnitState {
    pub load_state: String,
    pub unit_file_state: String,
    pub active_state: String,
    pub sub_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_path: Option<String>,
    pub need_daemon_reload: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timers_calendar: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_elapse_realtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_trigger: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemdServiceUnitState {
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_path: Option<String>,
    pub need_daemon_reload: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_main_status: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_exit_timestamp: Option<String>,
    pub healthy: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimerStatusReport {
    pub health: TimerHealth,
    pub installed: bool,
    pub managed: bool,
    pub unit_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_metadata: Option<InstalledUnitMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desired: Option<DesiredTimerConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timer: Option<SystemdTimerUnitState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<SystemdServiceUnitState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub systemd_error: Option<String>,
    pub linger_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_state: Option<AlertState>,
    pub alert_state_mismatched_inventory: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_state_error: Option<String>,
    pub drift_reasons: Vec<String>,
    pub issues: Vec<String>,
    pub journal_hint: &'static str,
}

fn try_load_desired(config_arg: Option<&Path>) -> (Option<DesiredTimerConfig>, Option<String>) {
    let project_root = resolve_project_root();
    let empty_dotenv = BTreeMap::new();
    let path = match ServerSettings::resolve_operator_config_path(
        config_arg,
        &project_root,
        &empty_dotenv,
    ) {
        Ok(p) => p,
        Err(err) => return (None, Some(err)),
    };
    let loaded = if is_sops_path(&path) {
        match resolve_age_key_path() {
            Ok(key) if key.is_file() => {
                ServerSettings::load_sops_with_isolated_age_key(&path, &key, None)
            }
            _ => ServerSettings::load_file_with_dotenv(&path, &empty_dotenv),
        }
    } else {
        ServerSettings::load_file_with_dotenv(&path, &empty_dotenv)
    };
    match loaded {
        Ok(settings) => (Some(DesiredTimerConfig::from_settings(&settings)), None),
        Err(err) => (None, Some(err)),
    }
}

fn query_systemd_timer(runner: &dyn SystemdRunner) -> Result<SystemdTimerUnitState, String> {
    let out = runner.run(
        "systemctl",
        &[
            "--user",
            "show",
            TIMER_UNIT_NAME,
            "--property=LoadState,UnitFileState,ActiveState,SubState,FragmentPath,NeedDaemonReload,TimersCalendar,NextElapseUSecRealtime,LastTriggerUSec",
            "--no-pager",
        ],
        SYSTEMCTL_TIMEOUT,
    )?;
    if !out.success() {
        return Err(format!(
            "systemctl --user show {TIMER_UNIT_NAME} failed: {}",
            out.stderr.trim()
        ));
    }
    let props = parse_systemd_properties(&out.stdout);
    let timers_calendar: Vec<String> = out
        .stdout
        .lines()
        .filter_map(|line| line.strip_prefix("TimersCalendar="))
        .map(str::trim)
        .filter(|v| !v.is_empty() && *v != "n/a")
        .map(str::to_owned)
        .collect();
    Ok(SystemdTimerUnitState {
        load_state: props.get("LoadState").cloned().unwrap_or_default(),
        unit_file_state: props.get("UnitFileState").cloned().unwrap_or_default(),
        active_state: props.get("ActiveState").cloned().unwrap_or_default(),
        sub_state: props.get("SubState").cloned().unwrap_or_default(),
        fragment_path: non_empty_prop(&props, "FragmentPath"),
        need_daemon_reload: props
            .get("NeedDaemonReload")
            .is_some_and(|v| v.eq_ignore_ascii_case("yes")),
        timers_calendar,
        next_elapse_realtime: non_empty_prop(&props, "NextElapseUSecRealtime"),
        last_trigger: non_empty_prop(&props, "LastTriggerUSec"),
    })
}

/// Extract the exact `OnCalendar=...` expression inside a systemd `TimersCalendar=` entry,
/// e.g. `{ OnCalendar=*-*-* *:00/15:00 ; next_elapse=... }` -> `Some("*-*-* *:00/15:00")`.
fn parse_timers_calendar_expr(entry: &str) -> Option<&str> {
    let rest = entry.split_once("OnCalendar=")?.1;
    let expr = rest.split(';').next()?.trim().trim_end_matches('}').trim();
    (!expr.is_empty()).then_some(expr)
}

fn timers_calendar_matches_exact(entries: &[String], expected_suffix: &str) -> bool {
    if entries.len() != 1 {
        return false;
    }
    let expected = format!("*-*-* {expected_suffix}");
    parse_timers_calendar_expr(&entries[0]).is_some_and(|expr| expr == expected)
}

fn query_systemd_service(runner: &dyn SystemdRunner) -> Result<SystemdServiceUnitState, String> {
    let out = runner.run(
        "systemctl",
        &[
            "--user",
            "show",
            SERVICE_UNIT_NAME,
            "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,ExecMainExitTimestamp,FragmentPath,NeedDaemonReload",
            "--no-pager",
        ],
        SYSTEMCTL_TIMEOUT,
    )?;
    if !out.success() {
        return Err(format!(
            "systemctl --user show {SERVICE_UNIT_NAME} failed: {}",
            out.stderr.trim()
        ));
    }
    let props = parse_systemd_properties(&out.stdout);
    let load_state = props.get("LoadState").cloned().unwrap_or_default();
    let active_state = props.get("ActiveState").cloned().unwrap_or_default();
    let sub_state = props.get("SubState").cloned().unwrap_or_default();
    let result = props.get("Result").cloned().unwrap_or_default();
    let exec_main_status = props
        .get("ExecMainStatus")
        .and_then(|s| s.parse::<i32>().ok());
    let healthy = is_oneshot_service_healthy(&load_state, &active_state, &result, exec_main_status);
    Ok(SystemdServiceUnitState {
        load_state,
        active_state,
        sub_state,
        result,
        fragment_path: non_empty_prop(&props, "FragmentPath"),
        need_daemon_reload: props
            .get("NeedDaemonReload")
            .is_some_and(|v| v.eq_ignore_ascii_case("yes")),
        exec_main_status,
        last_exit_timestamp: non_empty_prop(&props, "ExecMainExitTimestamp"),
        healthy,
    })
}

/// For `Type=oneshot` services, `LoadState=loaded` + `ActiveState=inactive` + `Result=success`
/// + `ExecMainStatus=0` is healthy; `ActiveState=activating` is running (never completed).
fn is_oneshot_service_healthy(
    load_state: &str,
    active_state: &str,
    result: &str,
    exec_main_status: Option<i32>,
) -> bool {
    if load_state != "loaded" {
        return false;
    }
    if active_state == "activating" {
        return true;
    }
    active_state == "inactive" && result == "success" && exec_main_status == Some(0)
}

/// Inspect local timer units, systemd state, linger, and alert state (works even if inventory
/// cannot be decrypted).
pub fn status(config_arg: Option<&Path>) -> TimerStatusReport {
    let unit_dir = default_user_unit_dir().ok();
    let state_path = default_alert_state_path().ok();
    let (desired, inventory_error) = try_load_desired(config_arg);
    let current_exe = env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)))
        .map(|p| p.to_string_lossy().into_owned());
    status_with(
        &RealSystemdRunner,
        unit_dir.as_deref(),
        state_path.as_deref(),
        desired,
        inventory_error,
        current_exe.as_deref(),
    )
}

fn status_with(
    runner: &dyn SystemdRunner,
    unit_dir: Option<&Path>,
    state_path: Option<&Path>,
    desired: Option<DesiredTimerConfig>,
    inventory_error: Option<String>,
    current_sbm_binary: Option<&str>,
) -> TimerStatusReport {
    if !runner.is_linux() {
        return TimerStatusReport {
            health: TimerHealth::Unsupported,
            installed: false,
            managed: false,
            unit_dir: unit_dir.map(|p| p.display().to_string()),
            installed_metadata: None,
            desired,
            inventory_error,
            timer: None,
            service: None,
            systemd_error: Some("systemd --user timer is only supported on Linux".into()),
            linger_enabled: None,
            alert_state: None,
            alert_state_mismatched_inventory: false,
            alert_state_error: None,
            drift_reasons: Vec::new(),
            issues: vec!["not running on Linux".into()],
            journal_hint: JOURNAL_HINT,
        };
    }

    let (alert_state, alert_state_error) = match state_path {
        Some(p) => match read_alert_state_readonly(p) {
            Ok(st) => (st, None),
            Err(err) => (None, Some(err)),
        },
        None => (None, Some("unable to resolve alert state path".into())),
    };

    let files_state = match unit_dir {
        Some(dir) => inspect_unit_files(dir),
        None => UnitFilesState::Unsafe {
            reason: "unable to resolve systemd user unit directory".into(),
        },
    };

    let mut drift_reasons = Vec::new();
    let mut issues = Vec::new();
    let mut unsafe_install = false;

    let (installed, managed, installed_metadata) = match files_state {
        UnitFilesState::NotInstalled => (false, false, None),
        UnitFilesState::Managed {
            metadata,
            service_exists,
            timer_exists,
        } => {
            if !service_exists {
                issues.push(format!("missing managed {SERVICE_UNIT_NAME}"));
            }
            if !timer_exists {
                issues.push(format!("missing managed {TIMER_UNIT_NAME}"));
            }
            (true, true, Some(metadata))
        }
        UnitFilesState::Unmanaged { paths } => {
            let list = paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            issues.push(format!(
                "unmanaged systemd unit(s) detected: {list} (run `sbm quota timer install --adopt` to take over)"
            ));
            (true, false, None)
        }
        UnitFilesState::Unsafe { reason } => {
            unsafe_install = true;
            issues.push(reason);
            (true, false, None)
        }
    };

    let linger_enabled = query_linger(runner);
    let (timer, service, systemd_error) = if let Err(err) = check_systemd_user_reachable(runner) {
        (None, None, Some(err))
    } else {
        match (query_systemd_timer(runner), query_systemd_service(runner)) {
            (Ok(t), Ok(s)) => (Some(t), Some(s), None),
            (Err(e), _) | (_, Err(e)) => (None, None, Some(e)),
        }
    };

    // Detect foreign effective FragmentPath (e.g. unmanaged unit in /etc/systemd/user).
    let mut foreign_effective_unit = false;
    if let Some(dir) = unit_dir {
        if let Some(ref t) = timer
            && is_foreign_fragment(t.fragment_path.as_deref(), &dir.join(TIMER_UNIT_NAME))
        {
            foreign_effective_unit = true;
            issues.push(format!(
                "effective {TIMER_UNIT_NAME} is loaded from unmanaged path {}",
                t.fragment_path.as_deref().unwrap_or("unknown")
            ));
        }
        if let Some(ref s) = service
            && is_foreign_fragment(s.fragment_path.as_deref(), &dir.join(SERVICE_UNIT_NAME))
        {
            foreign_effective_unit = true;
            issues.push(format!(
                "effective {SERVICE_UNIT_NAME} is loaded from unmanaged path {}",
                s.fragment_path.as_deref().unwrap_or("unknown")
            ));
        }
    }

    if !installed && !foreign_effective_unit && issues.is_empty() {
        return TimerStatusReport {
            health: TimerHealth::NotInstalled,
            installed: false,
            managed: false,
            unit_dir: unit_dir.map(|p| p.display().to_string()),
            installed_metadata: None,
            desired,
            inventory_error,
            timer,
            service,
            systemd_error,
            linger_enabled,
            alert_state,
            alert_state_mismatched_inventory: false,
            alert_state_error,
            drift_reasons,
            issues,
            journal_hint: JOURNAL_HINT,
        };
    }

    // Detect drift between desired inventory, installed unit metadata, and effective systemd state.
    if let (Some(des), Some(meta)) = (&desired, &installed_metadata) {
        if meta.interval.as_deref() != Some(des.interval.as_str()) {
            drift_reasons.push(format!(
                "interval drift: installed {} vs inventory {}",
                meta.interval.as_deref().unwrap_or("unknown"),
                des.interval
            ));
        }
        if let Some(inst_inv) = meta.inventory_path.as_deref()
            && !des.inventory_path.is_empty()
            && inst_inv != des.inventory_path
        {
            drift_reasons.push("inventory path differs from installed unit".into());
        }
        if let (Some(inst_bin), Some(cur_bin)) = (meta.sbm_binary.as_deref(), current_sbm_binary)
            && inst_bin != cur_bin
            && validate_stable_sbm_binary(Path::new(cur_bin)).is_ok()
        {
            drift_reasons.push("installed unit points to a different sbm binary".into());
        }
    }

    // Validate effective systemd schedule & daemon-reload state (catches drop-ins, missing
    // calendars, weekday-only overrides, duplicate calendars, and stale loads).
    if let Some(ref t) = timer {
        if t.need_daemon_reload {
            drift_reasons.push(format!(
                "{TIMER_UNIT_NAME} changed on disk (daemon-reload needed)"
            ));
        }
        if t.load_state == "loaded"
            && let Some(des) = &desired
            && !timers_calendar_matches_exact(&t.timers_calendar, &des.normalized_calendar_suffix)
        {
            drift_reasons.push(format!(
                "effective systemd OnCalendar differs from desired {} ({}) — check unit or drop-ins",
                des.interval, des.calendar
            ));
        }
    }
    if let Some(ref s) = service
        && s.need_daemon_reload
    {
        drift_reasons.push(format!(
            "{SERVICE_UNIT_NAME} changed on disk (daemon-reload needed)"
        ));
    }

    // Validate alert_state inventory binding strictly (missing inventory_path is NOT a match)
    // before attributing health or freshness drift.
    let expected_inventory = installed_metadata
        .as_ref()
        .and_then(|m| m.inventory_path.as_deref())
        .or_else(|| {
            desired
                .as_ref()
                .map(|d| d.inventory_path.as_str())
                .filter(|s| !s.is_empty())
        });
    let alert_state_mismatched_inventory = match (&alert_state, expected_inventory) {
        (Some(st), Some(exp)) => st.inventory_path.as_deref() != Some(exp),
        _ => false,
    };

    if alert_state_mismatched_inventory {
        drift_reasons.push(
            "persisted alert state belongs to a different inventory (will reset on next run)"
                .into(),
        );
    } else if let Some(st) = &alert_state {
        if st.portal_freshness_drift {
            drift_reasons.push(
                "Portal freshness budget is shorter than workstation requirement (deploy Portal)"
                    .into(),
            );
        } else if let (Some(des), Some(observed_fresh)) = (&desired, st.last_portal_freshness_secs)
            && observed_fresh < des.required_freshness_secs
        {
            drift_reasons.push(format!(
                "Portal freshness ({}m) < required {}m for {} interval (deploy Portal)",
                observed_fresh / 60,
                des.required_freshness_secs / 60,
                des.interval
            ));
        }
    }

    let mut has_failure = unsafe_install || foreign_effective_unit;
    let mut has_warning = !drift_reasons.is_empty();

    if !managed {
        has_failure = true;
    }
    if let Some(ref err) = systemd_error {
        has_failure = true;
        issues.push(err.clone());
    }
    if let Some(ref t) = timer {
        if t.load_state != "loaded" {
            has_failure = true;
            issues.push(format!(
                "{TIMER_UNIT_NAME} is not loaded (LoadState={})",
                t.load_state
            ));
        }
        if t.active_state != "active" {
            has_failure = true;
            issues.push(format!(
                "{TIMER_UNIT_NAME} is not active (ActiveState={}, SubState={})",
                t.active_state, t.sub_state
            ));
        }
        if t.unit_file_state != "enabled" {
            has_warning = true;
            issues.push(format!(
                "{TIMER_UNIT_NAME} is not enabled (UnitFileState={})",
                t.unit_file_state
            ));
        }
    }
    let is_running = service
        .as_ref()
        .is_some_and(|s| s.load_state == "loaded" && s.active_state == "activating");
    if let Some(ref s) = service
        && !s.healthy
    {
        has_failure = true;
        issues.push(format!(
            "{SERVICE_UNIT_NAME} unhealthy (LoadState={}, ActiveState={}, Result={}, ExecMainStatus={})",
            s.load_state,
            s.active_state,
            s.result,
            s.exec_main_status
                .map_or_else(|| "none".into(), |c| c.to_string())
        ));
    }
    if linger_enabled == Some(false) {
        has_warning = true;
        issues.push("systemd user linger is disabled (Linger=no)".into());
    }
    if let Some(ref err) = alert_state_error {
        has_warning = true;
        issues.push(format!("alert state unreadable: {err}"));
    }
    if !alert_state_mismatched_inventory && let Some(ref st) = alert_state {
        if st.consecutive_failures > 0 {
            has_failure = true;
            let kind = st.last_failure_kind.map_or("unknown", |k| k.as_str());
            issues.push(format!(
                "{} consecutive sync failure(s) (last kind: {kind})",
                st.consecutive_failures
            ));
        }
        if st.consecutive_busy > 0 {
            has_warning = true;
            issues.push(format!(
                "{} consecutive lock-busy skip(s)",
                st.consecutive_busy
            ));
        }
        if st.pending_recovery.is_some() {
            has_warning = true;
            issues.push("recovery email pending delivery".into());
        }
        if let Some(err_kind) = st.last_delivery_error {
            has_warning = true;
            issues.push(format!("last alert email delivery failed ({err_kind})"));
        }
    }

    let health = if has_failure {
        TimerHealth::Failed
    } else if is_running {
        TimerHealth::Running
    } else if has_warning || !issues.is_empty() {
        TimerHealth::Warning
    } else {
        TimerHealth::Healthy
    };

    TimerStatusReport {
        health,
        installed: installed || foreign_effective_unit,
        managed: managed && !foreign_effective_unit,
        unit_dir: unit_dir.map(|p| p.display().to_string()),
        installed_metadata,
        desired,
        inventory_error,
        timer,
        service,
        systemd_error,
        linger_enabled,
        alert_state,
        alert_state_mismatched_inventory,
        alert_state_error,
        drift_reasons,
        issues,
        journal_hint: JOURNAL_HINT,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TimerRunReport {
    pub systemctl_exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_result: Option<String>,
    pub skipped_busy: bool,
    pub succeeded: bool,
    pub status: TimerStatusReport,
}

/// Trigger one immediate run of `sbm-quota-sync.service` via `systemd --user` and return
/// refreshed status (closes manual-repair false-red gap).
pub fn run_now(config_arg: Option<&Path>) -> Result<TimerRunReport, String> {
    let unit_dir = default_user_unit_dir()?;
    let lock_path = default_timer_lock_path()?;
    let state_path = default_alert_state_path().ok();
    let explicit_inventory = config_arg.and_then(|p| normalize_inventory_binding(Some(p)));
    let (desired, inventory_error) = try_load_desired(config_arg);
    let current_exe = env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)))
        .map(|p| p.to_string_lossy().into_owned());
    run_now_with(
        &RealSystemdRunner,
        &unit_dir,
        &lock_path,
        state_path.as_deref(),
        explicit_inventory.as_deref(),
        desired,
        inventory_error,
        current_exe.as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_now_with(
    runner: &dyn SystemdRunner,
    unit_dir: &Path,
    lock_path: &Path,
    state_path: Option<&Path>,
    explicit_inventory: Option<&str>,
    desired: Option<DesiredTimerConfig>,
    inventory_error: Option<String>,
    current_sbm_binary: Option<&str>,
) -> Result<TimerRunReport, String> {
    check_systemd_user_reachable(runner)?;
    // Serialize against concurrent `install`/`uninstall` so the installed inventory binding
    // cannot be swapped between validation and `systemctl --user start`.
    let _timer_lock =
        acquire_file_lock(lock_path, "quota timer", true).map_err(|e| e.into_message())?;

    let metadata = match inspect_unit_files(unit_dir) {
        UnitFilesState::Managed {
            metadata,
            service_exists: true,
            ..
        } => metadata,
        UnitFilesState::NotInstalled | UnitFilesState::Managed { .. } => {
            return Err(format!(
                "{SERVICE_UNIT_NAME} is not installed; run `sbm quota timer install` first"
            ));
        }
        UnitFilesState::Unmanaged { paths } => {
            let list = paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "refusing to trigger unmanaged unit(s): {list}; run `sbm quota timer install --adopt` first"
            ));
        }
        UnitFilesState::Unsafe { reason } => return Err(reason),
    };

    // Fail closed if systemd cannot confirm effective FragmentPath ownership or has stale unit cache.
    let svc = query_systemd_service(runner)?;
    if is_foreign_fragment(
        svc.fragment_path.as_deref(),
        &unit_dir.join(SERVICE_UNIT_NAME),
    ) {
        return Err(format!(
            "refusing to trigger {SERVICE_UNIT_NAME} loaded from unmanaged path {}",
            svc.fragment_path.as_deref().unwrap_or("unknown")
        ));
    }
    if svc.need_daemon_reload {
        return Err(format!(
            "{SERVICE_UNIT_NAME} changed on disk (NeedDaemonReload=yes); run `sbm quota timer install` or `systemctl --user daemon-reload` before triggering a run"
        ));
    }

    // Reject explicit `--config` targeting a different inventory than the installed service.
    if let (Some(req_inv), Some(inst_inv)) =
        (explicit_inventory, metadata.inventory_path.as_deref())
        && req_inv != inst_inv
    {
        return Err(format!(
            "installed timer is bound to {inst_inv}, not {req_inv}; run `sbm --config {req_inv} quota timer install` to switch inventories"
        ));
    }

    let before_state = state_path.and_then(|p| read_alert_state_readonly(p).ok().flatten());
    let out = runner.run(
        "systemctl",
        &["--user", "start", SERVICE_UNIT_NAME],
        SYSTEMCTL_RUN_TIMEOUT,
    )?;
    let refreshed = status_with(
        runner,
        Some(unit_dir),
        state_path,
        desired,
        inventory_error,
        current_sbm_binary,
    );
    let service_exit_code = refreshed.service.as_ref().and_then(|s| s.exec_main_status);
    let service_result = refreshed.service.as_ref().map(|s| s.result.clone());

    // A synchronous `Type=oneshot` `systemctl start` must finish cleanly in inactive/success/0;
    // active/activating is never treated as completed success.
    let service_completed_ok = refreshed.service.as_ref().is_some_and(|s| {
        s.load_state == "loaded"
            && s.active_state == "inactive"
            && s.result == "success"
            && s.exec_main_status == Some(0)
    });

    // Detect lock-busy / superseded skip (including when an inventory switch leaves foreign-bound
    // alert state unchanged on disk despite exit code 0).
    let installed_inv = metadata.inventory_path.as_deref();
    let skipped_busy = if out.success() {
        match (before_state.as_ref(), refreshed.alert_state.as_ref()) {
            (Some(before), Some(after)) => {
                (after.consecutive_busy > before.consecutive_busy
                    && after.last_applied_seq == before.last_applied_seq)
                    || (installed_inv.is_some() && after.inventory_path.as_deref() != installed_inv)
                    || (before == after)
            }
            (None, Some(after)) => {
                (after.consecutive_busy > 0 && after.last_success_at.is_none())
                    || (installed_inv.is_some() && after.inventory_path.as_deref() != installed_inv)
            }
            _ => false,
        }
    } else {
        false
    };
    let succeeded = out.success() && !skipped_busy && service_completed_ok;

    Ok(TimerRunReport {
        systemctl_exit_code: out.exit_code,
        service_exit_code,
        service_result,
        skipped_busy,
        succeeded,
        status: refreshed,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct TimerUninstallReport {
    pub unit_dir: String,
    pub removed_service: bool,
    pub removed_timer: bool,
    pub purged_alert_state: bool,
}

/// Narrow check matching ONLY genuine systemd "unit not loaded/not found" diagnostics,
/// never bus/D-Bus/filesystem connection errors like `Failed to connect to bus: No such file`.
fn is_benign_unit_missing(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("failed to connect") || lower.contains("bus") || lower.contains("permission")
    {
        return false;
    }
    lower.contains("not loaded")
        || lower.contains("unit file") && lower.contains("does not exist")
        || lower.contains("unit ") && lower.contains("not found")
        || lower.contains("unit ") && lower.contains("does not exist")
}

/// Disable and remove managed `sbm-quota-sync.{service,timer}` units without requiring
/// inventory decryption; refuses to remove or stop unmanaged units.
pub fn uninstall(purge_state: bool) -> Result<TimerUninstallReport, String> {
    let unit_dir = default_user_unit_dir()?;
    let lock_path = default_timer_lock_path()?;
    let state_paths = if purge_state {
        Some((default_alert_state_path()?, default_alert_lock_path()?))
    } else {
        None
    };
    uninstall_with(
        &RealSystemdRunner,
        &unit_dir,
        &lock_path,
        state_paths
            .as_ref()
            .map(|(s, l)| (s.as_path(), l.as_path())),
    )
}

fn uninstall_with(
    runner: &dyn SystemdRunner,
    unit_dir: &Path,
    lock_path: &Path,
    purge_paths: Option<(&Path, &Path)>,
) -> Result<TimerUninstallReport, String> {
    check_systemd_user_reachable(runner)?;
    let _timer_lock =
        acquire_file_lock(lock_path, "quota timer", true).map_err(|e| e.into_message())?;

    let (service_exists, timer_exists) = match inspect_unit_files(unit_dir) {
        UnitFilesState::NotInstalled => {
            // Never touch systemd units from other directories when no managed local files exist;
            // only purge alert state if explicitly requested.
            let purged_alert_state = match purge_paths {
                Some((state_path, alert_lock)) => {
                    quota_alert::purge_alert_state(state_path, alert_lock)?
                }
                None => false,
            };
            return Ok(TimerUninstallReport {
                unit_dir: unit_dir.display().to_string(),
                removed_service: false,
                removed_timer: false,
                purged_alert_state,
            });
        }
        UnitFilesState::Managed {
            service_exists,
            timer_exists,
            ..
        } => (service_exists, timer_exists),
        UnitFilesState::Unmanaged { paths } => {
            let list = paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "refusing to remove unmanaged systemd unit(s): {list}"
            ));
        }
        UnitFilesState::Unsafe { reason } => return Err(reason),
    };

    let service_path = unit_dir.join(SERVICE_UNIT_NAME);
    let timer_path = unit_dir.join(TIMER_UNIT_NAME);

    // Ensure systemd's effective loaded units are NOT shadowed by unmanaged files elsewhere
    // (fail closed if `systemctl show` fails instead of skipping ownership verification).
    let timer_state = if timer_exists {
        let t = query_systemd_timer(runner)?;
        if is_foreign_fragment(t.fragment_path.as_deref(), &timer_path) {
            return Err(format!(
                "refusing to disable {TIMER_UNIT_NAME}: effective unit is unmanaged at {}",
                t.fragment_path.as_deref().unwrap_or("unknown")
            ));
        }
        Some(t)
    } else {
        None
    };
    let service_state = if service_exists {
        let s = query_systemd_service(runner)?;
        if is_foreign_fragment(s.fragment_path.as_deref(), &service_path) {
            return Err(format!(
                "refusing to stop {SERVICE_UNIT_NAME}: effective unit is unmanaged at {}",
                s.fragment_path.as_deref().unwrap_or("unknown")
            ));
        }
        Some(s)
    } else {
        None
    };

    if let Some(ref t) = timer_state
        && (t.load_state != "not-found"
            || t.unit_file_state == "enabled"
            || t.active_state == "active")
    {
        let out = runner.run(
            "systemctl",
            &["--user", "disable", "--now", TIMER_UNIT_NAME],
            SYSTEMCTL_TIMEOUT,
        )?;
        if !out.success() && !is_benign_unit_missing(&out.stderr) {
            return Err(format!(
                "systemctl --user disable --now {TIMER_UNIT_NAME} failed (exit {}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
    }
    if let Some(ref s) = service_state
        && s.load_state != "not-found"
        && s.active_state != "inactive"
    {
        let out = runner.run(
            "systemctl",
            &["--user", "stop", SERVICE_UNIT_NAME],
            SYSTEMCTL_TIMEOUT,
        )?;
        if !out.success() && !is_benign_unit_missing(&out.stderr) {
            return Err(format!(
                "systemctl --user stop {SERVICE_UNIT_NAME} failed (exit {}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
    }

    // Re-validate managed non-symlink unit files immediately before deletion.
    match inspect_unit_files(unit_dir) {
        UnitFilesState::Managed { .. } | UnitFilesState::NotInstalled => {}
        UnitFilesState::Unmanaged { paths } => {
            let list = paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "refusing to remove unmanaged systemd unit(s): {list}"
            ));
        }
        UnitFilesState::Unsafe { reason } => return Err(reason),
    }

    let remove_if_present = |p: &Path| -> Result<bool, String> {
        match fs::remove_file(p) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("remove {}: {e}", p.display())),
        }
    };
    let removed_service = if service_exists {
        remove_if_present(&service_path)?
    } else {
        false
    };
    let removed_timer = if timer_exists {
        remove_if_present(&timer_path)?
    } else {
        false
    };

    let reload = runner.run("systemctl", &["--user", "daemon-reload"], SYSTEMCTL_TIMEOUT)?;
    if !reload.success() {
        return Err(format!(
            "systemctl --user daemon-reload failed after uninstall: {}",
            reload.stderr.trim()
        ));
    }
    if removed_service {
        let _ = runner.run(
            "systemctl",
            &["--user", "reset-failed", SERVICE_UNIT_NAME],
            SYSTEMCTL_TIMEOUT,
        );
    }
    if removed_timer {
        let _ = runner.run(
            "systemctl",
            &["--user", "reset-failed", TIMER_UNIT_NAME],
            SYSTEMCTL_TIMEOUT,
        );
    }

    let purged_alert_state = match purge_paths {
        Some((state_path, alert_lock)) => quota_alert::purge_alert_state(state_path, alert_lock)?,
        None => false,
    };

    Ok(TimerUninstallReport {
        unit_dir: unit_dir.display().to_string(),
        removed_service,
        removed_timer,
        purged_alert_state,
    })
}

/// Lightweight local timer summary for `sbm check` that reuses already-loaded [`ServerSettings`]
/// (zero redundant SOPS decryption) and short-circuits with zero subprocesses when uninstalled.
#[derive(Debug, Clone, Serialize)]
pub struct TimerCheckSummary {
    pub installed: bool,
    pub managed: bool,
    pub health: TimerHealth,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    pub drift_count: usize,
    pub issue_count: usize,
}

pub fn check_summary(settings: &ServerSettings) -> Option<TimerCheckSummary> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let unit_dir = default_user_unit_dir().ok();
    let state_path = default_alert_state_path().ok();
    let current_exe = env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(&p).ok().or(Some(p)))
        .map(|p| p.to_string_lossy().into_owned());
    check_summary_with(
        &RealSystemdRunner,
        settings,
        unit_dir.as_deref(),
        state_path.as_deref(),
        current_exe.as_deref(),
    )
}

fn check_summary_with(
    runner: &dyn SystemdRunner,
    settings: &ServerSettings,
    unit_dir: Option<&Path>,
    state_path: Option<&Path>,
    current_sbm_binary: Option<&str>,
) -> Option<TimerCheckSummary> {
    if !runner.is_linux() {
        return None;
    }
    if let Some(dir) = unit_dir
        && matches!(inspect_unit_files(dir), UnitFilesState::NotInstalled)
    {
        return Some(TimerCheckSummary {
            installed: false,
            managed: false,
            health: TimerHealth::NotInstalled,
            interval: None,
            drift_count: 0,
            issue_count: 0,
        });
    }
    let desired = DesiredTimerConfig::from_settings(settings);
    let st = status_with(
        runner,
        unit_dir,
        state_path,
        Some(desired),
        None,
        current_sbm_binary,
    );
    Some(TimerCheckSummary {
        installed: st.installed,
        managed: st.managed,
        health: st.health,
        interval: st.installed_metadata.and_then(|m| m.interval),
        drift_count: st.drift_reasons.len(),
        issue_count: st.issues.len(),
    })
}

/// Strictly read-only, non-blocking local health warning for `sbm quota status` (non-JSON).
///
/// Short-circuits with zero subprocesses when no local timer files exist.
pub fn local_health_warning(config_arg: Option<&Path>) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let unit_dir = default_user_unit_dir().ok()?;
    if matches!(inspect_unit_files(&unit_dir), UnitFilesState::NotInstalled) {
        return None;
    }
    let report = status(config_arg);
    if !report.installed {
        return None;
    }
    match report.health {
        TimerHealth::Healthy
        | TimerHealth::Running
        | TimerHealth::NotInstalled
        | TimerHealth::Unsupported => None,
        TimerHealth::Warning | TimerHealth::Failed => {
            let reason = report
                .issues
                .first()
                .or_else(|| report.drift_reasons.first())
                .map(String::as_str)
                .unwrap_or("timer needs attention");
            Some(format!(
                "local quota sync timer is {} ({reason}); run `sbm quota timer status`",
                report.health.as_str()
            ))
        }
    }
}

/// Strictly read-only interval-drift reminder printed after a real workstation `sbm deploy`.
///
/// Returns `Some(message)` only on Linux when a local managed timer is installed and its
/// interval differs from the deployed inventory's `quota_sync.interval`.
pub fn local_interval_drift_notice(settings: &ServerSettings) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let unit_dir = default_user_unit_dir().ok()?;
    local_interval_drift_notice_in(&unit_dir, settings)
}

fn local_interval_drift_notice_in(unit_dir: &Path, settings: &ServerSettings) -> Option<String> {
    let UnitFilesState::Managed { metadata, .. } = inspect_unit_files(unit_dir) else {
        return None;
    };
    let installed_interval = metadata.interval.as_deref()?;
    let desired = settings.quota_sync.interval.to_string();
    if installed_interval == desired {
        return None;
    }
    Some(format!(
        "local quota sync timer is still set to {installed_interval} (inventory is {desired}); run `sbm quota timer install` to update it"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quota_sync::{QuotaSyncReport, SyncFailureKind};
    use std::cell::RefCell;

    struct FakeSystemd {
        linux: bool,
        linger: Option<bool>,
        reachable: bool,
        fail_on: Option<&'static str>,
        timer_props: String,
        service_props: String,
        start_exit_code: i32,
        sops_path: PathBuf,
        ssh_path: PathBuf,
        calls: RefCell<Vec<String>>,
    }

    impl FakeSystemd {
        fn healthy() -> Self {
            Self {
                linux: true,
                linger: Some(true),
                reachable: true,
                fail_on: None,
                timer_props: "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=waiting\nNeedDaemonReload=no\nTimersCalendar={ OnCalendar=*-*-* *:00/15:00 ; next_elapse=Tue 2026-12-29 15:00:00 UTC }\nNextElapseUSecRealtime=Tue 2026-12-29 15:00:00 UTC\nLastTriggerUSec=Tue 2026-12-29 14:45:00 UTC\n".into(),
                service_props: "LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nNeedDaemonReload=no\nExecMainStatus=0\nExecMainExitTimestamp=Tue 2026-12-29 14:45:03 UTC\n".into(),
                start_exit_code: 0,
                sops_path: PathBuf::from("/usr/bin/sops"),
                ssh_path: PathBuf::from("/usr/bin/ssh"),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl SystemdRunner for FakeSystemd {
        fn is_linux(&self) -> bool {
            self.linux
        }

        fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout: Duration,
        ) -> Result<CmdResult, String> {
            let joined = format!("{program} {}", args.join(" "));
            self.calls.borrow_mut().push(joined.clone());
            if let Some(needle) = self.fail_on
                && joined.contains(needle)
            {
                return Ok(CmdResult {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: format!("simulated failure on {needle}"),
                });
            }
            if program == "loginctl" {
                return match self.linger {
                    Some(true) => Ok(CmdResult {
                        exit_code: 0,
                        stdout: "yes\n".into(),
                        stderr: String::new(),
                    }),
                    Some(false) => Ok(CmdResult {
                        exit_code: 0,
                        stdout: "no\n".into(),
                        stderr: String::new(),
                    }),
                    None => Ok(CmdResult {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: "unavailable".into(),
                    }),
                };
            }
            if args.contains(&"show-environment") {
                return if self.reachable {
                    Ok(CmdResult::default())
                } else {
                    Ok(CmdResult {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: "Failed to connect to bus".into(),
                    })
                };
            }
            if args.contains(&"show") && args.contains(&TIMER_UNIT_NAME) {
                return Ok(CmdResult {
                    exit_code: 0,
                    stdout: self.timer_props.clone(),
                    stderr: String::new(),
                });
            }
            if args.contains(&"show") && args.contains(&SERVICE_UNIT_NAME) {
                return Ok(CmdResult {
                    exit_code: 0,
                    stdout: self.service_props.clone(),
                    stderr: String::new(),
                });
            }
            if args.contains(&"start") && args.contains(&SERVICE_UNIT_NAME) {
                return Ok(CmdResult {
                    exit_code: self.start_exit_code,
                    stdout: String::new(),
                    stderr: if self.start_exit_code == 0 {
                        String::new()
                    } else {
                        "Job failed".into()
                    },
                });
            }
            Ok(CmdResult::default())
        }

        fn current_user(&self) -> Option<String> {
            Some("operator".into())
        }

        fn resolve_binary(&self, name: &str) -> Option<PathBuf> {
            match name {
                "sops" => Some(self.sops_path.clone()),
                "ssh" => Some(self.ssh_path.clone()),
                _ => Some(PathBuf::from(format!("/usr/bin/{name}"))),
            }
        }
    }

    fn setup_sops_fixture(
        dir: &Path,
        yaml_body: &str,
        key_content: &str,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let bin_dir = dir.join("sbm-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let sbm_bin = bin_dir.join("sbm");
        fs::write(&sbm_bin, "#!/bin/sh\nexit 0\n").unwrap();

        let key_path = dir.join("age-keys.txt");
        fs::write(&key_path, key_content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let inv_path = dir.join("inventory.sops.yaml");
        fs::write(&inv_path, yaml_body).unwrap();
        (sbm_bin, inv_path, key_path)
    }

    #[test]
    fn calendar_expressions_and_rendered_units_validate_for_all_eight_intervals() {
        let cases = [
            ("5m", "*:0/5", 30),
            ("6m", "*:0/6", 36),
            ("10m", "*:0/10", 60),
            ("12m", "*:0/12", 60),
            ("15m", "*:0/15", 60),
            ("20m", "*:0/20", 60),
            ("30m", "*:0/30", 60),
            ("60m", "*:00", 60),
        ];
        let has_analyze =
            resolve_binary_on_path("systemd-analyze", env::var_os("PATH").as_deref()).is_some();

        for (raw, expected_cal, expected_delay) in cases {
            let interval = QuotaSyncInterval::parse(raw).unwrap();
            assert_eq!(calendar_expr(interval), expected_cal);
            assert_eq!(randomized_delay_secs(interval), expected_delay);

            let rendered = render_timer_units(&QuotaTimerUnitParams {
                interval,
                sbm_binary: PathBuf::from("/usr/bin/true"),
                inventory_path: PathBuf::from("/etc/sbm/inventory.sops.yaml"),
                age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
                sops_binary: PathBuf::from("/nonexistent-dir/sops"),
                ssh_binary: PathBuf::from("/nonexistent-dir/ssh"),
            })
            .unwrap();
            assert!(rendered.service.contains(MANAGED_MARKER));
            assert!(rendered.timer.contains(MANAGED_MARKER));
            assert!(
                rendered
                    .service
                    .contains("UnsetEnvironment=SOPS_AGE_KEY SOPS_AGE_KEY_CMD SSH_AUTH_SOCK")
            );
            assert!(rendered.service.contains(
                "ExecStart=/usr/bin/true --config /etc/sbm/inventory.sops.yaml quota sync --notify"
            ));
            assert!(
                rendered
                    .timer
                    .contains(&format!("OnCalendar={expected_cal}"))
            );
            assert!(rendered.timer.contains("AccuracySec=15s"));
            assert!(
                rendered
                    .timer
                    .contains(&format!("RandomizedDelaySec={expected_delay}s"))
            );
            assert!(rendered.timer.contains("Persistent=true"));

            if has_analyze && cfg!(target_os = "linux") {
                let cal_out = Command::new("systemd-analyze")
                    .args(["calendar", expected_cal])
                    .output()
                    .expect("run systemd-analyze calendar");
                assert!(
                    cal_out.status.success(),
                    "systemd-analyze calendar {expected_cal} failed: {}",
                    String::from_utf8_lossy(&cal_out.stderr)
                );
            }
        }

        // Static unit verification with `systemd-analyze --user verify` on Linux.
        if has_analyze && cfg!(target_os = "linux") {
            let dir = env::temp_dir().join(format!(
                "sbm-unit-verify-{}",
                generate_hex_secret(8).unwrap()
            ));
            fs::create_dir_all(&dir).unwrap();
            let rendered = render_timer_units(&QuotaTimerUnitParams {
                interval: QuotaSyncInterval::parse("60m").unwrap(),
                sbm_binary: PathBuf::from("/usr/bin/true"),
                inventory_path: PathBuf::from("/etc/sbm/inventory.sops.yaml"),
                age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
                sops_binary: PathBuf::from("/nonexistent-dir/sops"),
                ssh_binary: PathBuf::from("/nonexistent-dir/ssh"),
            })
            .unwrap();
            let svc = dir.join(SERVICE_UNIT_NAME);
            let tmr = dir.join(TIMER_UNIT_NAME);
            fs::write(&svc, &rendered.service).unwrap();
            fs::write(&tmr, &rendered.timer).unwrap();
            let out = Command::new("systemd-analyze")
                .args(["--user", "verify"])
                .arg(&svc)
                .arg(&tmr)
                .output()
                .expect("run systemd-analyze verify");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success(),
                "systemd-analyze verify failed: {stderr}"
            );
            assert!(
                !stderr.contains("sbm-quota-sync"),
                "systemd-analyze warned about our units: {stderr}"
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn path_validation_rejects_injection_and_dev_binaries() {
        for bad in [
            "relative/path",
            "/tmp/bad%h/sbm",
            "/tmp/bad$USER/sbm",
            "/tmp/has space/sbm",
            "/tmp/has\nnewline/sbm",
            "/tmp/quote\"dir/sbm",
            "/tmp/semi;dir/sbm",
        ] {
            assert!(
                validate_systemd_path("test", Path::new(bad)).is_err(),
                "must reject {bad:?}"
            );
        }
        assert!(
            validate_stable_sbm_binary(Path::new("/srv/repo/target/debug/sbm"))
                .unwrap_err()
                .contains("development build")
        );
        assert!(
            validate_stable_sbm_binary(Path::new("/srv/repo/target/release/sbm"))
                .unwrap_err()
                .contains("development build")
        );
        assert!(validate_stable_sbm_binary(Path::new("/usr/local/bin/sbm")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn path_resolution_preserves_symlinks_and_prevents_sbm_sibling_shadowing() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = env::temp_dir().join(format!("sbm-path-res-{}", generate_hex_secret(8).unwrap()));
        let store_dir = dir.join("store");
        let snap_bin = dir.join("snap-bin");
        let ssh_dir = dir.join("ssh-bin");
        let sbm_dir = dir.join("sbm-dir");
        for d in [&store_dir, &snap_bin, &ssh_dir, &sbm_dir] {
            fs::create_dir_all(d).unwrap();
        }
        let real_sops = store_dir.join("sops-3.9.0");
        fs::write(&real_sops, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&real_sops, fs::Permissions::from_mode(0o755)).unwrap();
        // Symlinked `snap-bin/sops -> store/sops-3.9.0` (analogous to /snap/bin/sops -> /usr/bin/snap)
        let linked_sops = snap_bin.join("sops");
        symlink(&real_sops, &linked_sops).unwrap();

        let real_ssh = ssh_dir.join("ssh");
        fs::write(&real_ssh, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&real_ssh, fs::Permissions::from_mode(0o755)).unwrap();

        // Put a rogue `sops` beside `sbm` in `sbm_dir` — must NOT enter PATH or shadow `snap_bin/sops`!
        let sbm_bin = sbm_dir.join("sbm");
        let rogue_sops = sbm_dir.join("sops");
        for p in [&sbm_bin, &rogue_sops] {
            fs::write(p, "#!/bin/sh\nexit 1\n").unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Non-executable file earlier on PATH is skipped.
        let nonexec_dir = dir.join("nonexec");
        fs::create_dir_all(&nonexec_dir).unwrap();
        fs::write(nonexec_dir.join("sops"), "not executable").unwrap();
        fs::set_permissions(nonexec_dir.join("sops"), fs::Permissions::from_mode(0o644)).unwrap();

        let lookup_path = format!(
            "{}:{}:{}",
            nonexec_dir.display(),
            snap_bin.display(),
            ssh_dir.display()
        );
        let found_sops = resolve_binary_on_path("sops", Some(OsStr::new(&lookup_path))).unwrap();
        assert_eq!(found_sops, linked_sops);

        let rendered = render_timer_units(&QuotaTimerUnitParams {
            interval: QuotaSyncInterval::parse("15m").unwrap(),
            sbm_binary: sbm_bin,
            inventory_path: PathBuf::from("/etc/sbm/inventory.sops.yaml"),
            age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
            sops_binary: found_sops,
            ssh_binary: real_ssh,
        })
        .unwrap();
        assert!(rendered.path_env.contains(&snap_bin.display().to_string()));
        assert!(!rendered.path_env.contains(&sbm_dir.display().to_string()));
        assert!(!rendered.path_env.contains(&store_dir.display().to_string()));

        // Direct shadowing test: if `sops_dir` also contains a different `ssh` executable,
        // `verify_unit_path_resolution` rejects it fail-closed.
        let shadow_ssh = snap_bin.join("ssh");
        fs::write(&shadow_ssh, "#!/bin/sh\nexit 9\n").unwrap();
        fs::set_permissions(&shadow_ssh, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            verify_unit_path_resolution(&rendered.path_env, &linked_sops, &ssh_dir.join("ssh"))
                .unwrap_err()
                .contains("shadows")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oneshot_service_health_requires_loaded_and_treats_inactive_success_as_healthy() {
        assert!(is_oneshot_service_healthy(
            "loaded",
            "inactive",
            "success",
            Some(0)
        ));
        assert!(is_oneshot_service_healthy(
            "loaded",
            "activating",
            "success",
            Some(0)
        ));
        assert!(!is_oneshot_service_healthy(
            "not-found",
            "inactive",
            "success",
            Some(0)
        ));
        assert!(!is_oneshot_service_healthy("loaded", "inactive", "", None));
        assert!(!is_oneshot_service_healthy(
            "loaded",
            "failed",
            "exit-code",
            Some(1)
        ));
        assert!(!is_oneshot_service_healthy(
            "loaded",
            "inactive",
            "timeout",
            Some(0)
        ));
        assert!(!is_oneshot_service_healthy(
            "loaded",
            "inactive",
            "success",
            Some(1)
        ));
    }

    #[test]
    fn status_works_without_decryptable_inventory_and_checks_schedule_reload_and_inventory_binding()
    {
        let dir = env::temp_dir().join(format!(
            "sbm-timer-status-{}",
            generate_hex_secret(8).unwrap()
        ));
        let unit_dir = dir.join("systemd/user");
        fs::create_dir_all(&unit_dir).unwrap();
        let state_path = dir.join("state/quota-sync-alert.json");
        fs::create_dir_all(state_path.parent().unwrap()).unwrap();

        let rendered = render_timer_units(&QuotaTimerUnitParams {
            interval: QuotaSyncInterval::parse("15m").unwrap(),
            sbm_binary: PathBuf::from("/usr/local/bin/sbm"),
            inventory_path: PathBuf::from("/etc/sbm/inventory.sops.yaml"),
            age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
            sops_binary: PathBuf::from("/nonexistent-dir/sops"),
            ssh_binary: PathBuf::from("/nonexistent-dir/ssh"),
        })
        .unwrap();
        fs::write(unit_dir.join(SERVICE_UNIT_NAME), &rendered.service).unwrap();
        fs::write(unit_dir.join(TIMER_UNIT_NAME), &rendered.timer).unwrap();

        // 1. Healthy managed timer even when inventory cannot be decrypted!
        let fake = FakeSystemd::healthy();
        let st = status_with(
            &fake,
            Some(&unit_dir),
            Some(&state_path),
            None,
            Some("sops decryption failed: missing Age key".into()),
            Some("/usr/local/bin/sbm"),
        );
        assert_eq!(st.health, TimerHealth::Healthy);
        assert!(st.installed && st.managed);
        assert!(st.service.as_ref().unwrap().healthy);
        assert!(st.inventory_error.is_some());

        // 2. Drop-in overriding OnCalendar (TimersCalendar != *:00/15:00) + NeedDaemonReload=yes
        //    are caught even when metadata comments still say 15m!
        let mut fake_dropin = FakeSystemd::healthy();
        fake_dropin.timer_props = "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=waiting\nNeedDaemonReload=yes\nTimersCalendar={ OnCalendar=*-*-* *:00/30:00 ; next_elapse=Tue 2026-12-29 15:00:00 UTC }\n".into();
        let st_dropin = status_with(
            &fake_dropin,
            Some(&unit_dir),
            Some(&state_path),
            Some(DesiredTimerConfig {
                interval: "15m".into(),
                calendar: "*:0/15".into(),
                normalized_calendar_suffix: "*:00/15:00".into(),
                required_freshness_secs: 2700,
                alerts_enabled: true,
                inventory_path: "/etc/sbm/inventory.sops.yaml".into(),
            }),
            None,
            Some("/usr/local/bin/sbm"),
        );
        assert_eq!(st_dropin.health, TimerHealth::Warning);
        assert!(
            st_dropin
                .drift_reasons
                .iter()
                .any(|d| d.contains("effective systemd OnCalendar"))
        );
        assert!(
            st_dropin
                .drift_reasons
                .iter()
                .any(|d| d.contains("daemon-reload needed"))
        );

        // 3. Alert state from a DIFFERENT inventory does NOT mark this timer Failed!
        let foreign_alert = AlertState {
            inventory_path: Some("/etc/sbm/other-fleet.sops.yaml".into()),
            consecutive_failures: 5,
            last_failure_kind: Some(SyncFailureKind::PortalTransport),
            portal_freshness_drift: true,
            ..AlertState::default()
        };
        fs::write(&state_path, serde_json::to_vec(&foreign_alert).unwrap()).unwrap();
        let st_mismatch = status_with(
            &fake,
            Some(&unit_dir),
            Some(&state_path),
            None,
            None,
            Some("/usr/local/bin/sbm"),
        );
        assert!(st_mismatch.alert_state_mismatched_inventory);
        assert_eq!(st_mismatch.health, TimerHealth::Warning);
        assert!(
            !st_mismatch
                .issues
                .iter()
                .any(|i| i.contains("5 consecutive sync failure"))
        );

        // 4. Matching-inventory alert state failures mark Failed.
        let matching_alert = AlertState {
            inventory_path: Some("/etc/sbm/inventory.sops.yaml".into()),
            consecutive_failures: 2,
            last_failure_kind: Some(SyncFailureKind::PortalTransport),
            last_portal_freshness_secs: Some(2700),
            portal_freshness_drift: true,
            ..AlertState::default()
        };
        fs::write(&state_path, serde_json::to_vec(&matching_alert).unwrap()).unwrap();
        let mut fake_failed = FakeSystemd::healthy();
        fake_failed.service_props = "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=1\n".into();
        let st_fail = status_with(
            &fake_failed,
            Some(&unit_dir),
            Some(&state_path),
            None,
            None,
            Some("/usr/local/bin/sbm"),
        );
        assert_eq!(st_fail.health, TimerHealth::Failed);
        assert!(!st_fail.service.as_ref().unwrap().healthy);
        assert!(
            st_fail
                .issues
                .iter()
                .any(|i| i.contains("2 consecutive sync failure"))
        );

        // 5. `check_summary_with` short-circuits with ZERO subprocesses when NotInstalled.
        let empty_dir = dir.join("empty-systemd");
        let fake_zero = FakeSystemd::healthy();
        let s30 = ServerSettings::load_from_yaml_str(
            "sing_box_version: 1.14.10\nquota_sync:\n  interval: 30m\nnodes:\n  main:\n    host: main.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n",
            "fixture.yaml",
            None,
        )
        .unwrap();
        let summary = check_summary_with(&fake_zero, &s30, Some(&empty_dir), None, None).unwrap();
        assert!(!summary.installed);
        assert_eq!(summary.health, TimerHealth::NotInstalled);
        assert!(
            fake_zero.calls.borrow().is_empty(),
            "NotInstalled check must run zero subprocesses, ran: {:?}",
            fake_zero.calls.borrow()
        );

        // 6. local_interval_drift_notice_in detects deploy-time interval lag.
        let notice = local_interval_drift_notice_in(&unit_dir, &s30).unwrap();
        assert!(notice.contains("15m") && notice.contains("30m"), "{notice}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn uninstall_protects_absent_foreign_and_failing_disable_then_removes_managed() {
        let dir = env::temp_dir().join(format!(
            "sbm-timer-uninstall-{}",
            generate_hex_secret(8).unwrap()
        ));
        let unit_dir = dir.join("systemd/user");
        fs::create_dir_all(&unit_dir).unwrap();
        let lock_path = dir.join("state/quota-timer.lock");
        let state_path = dir.join("state/quota-sync-alert.json");
        let alert_lock = dir.join("state/quota-sync-alert.lock");
        fs::create_dir_all(state_path.parent().unwrap()).unwrap();
        fs::write(&state_path, "{}").unwrap();

        // 1. NotInstalled uninstall MUST NOT invoke disable/stop/reset-failed!
        let fake_absent = FakeSystemd::healthy();
        let absent_res = uninstall_with(&fake_absent, &unit_dir, &lock_path, None).unwrap();
        assert!(!absent_res.removed_service && !absent_res.removed_timer);
        assert!(
            !fake_absent
                .calls
                .borrow()
                .iter()
                .any(|c| c.contains("disable") || c.contains("stop") || c.contains("reset-failed")),
            "absent uninstall must not touch systemd units: {:?}",
            fake_absent.calls.borrow()
        );

        // 2. Unmanaged local unit MUST NOT be removed.
        fs::write(
            unit_dir.join(SERVICE_UNIT_NAME),
            "[Unit]\nDescription=Manual unit\n",
        )
        .unwrap();
        let err = uninstall_with(
            &FakeSystemd::healthy(),
            &unit_dir,
            &lock_path,
            Some((&state_path, &alert_lock)),
        )
        .unwrap_err();
        assert!(err.contains("unmanaged"), "{err}");
        assert!(unit_dir.join(SERVICE_UNIT_NAME).exists());
        assert!(state_path.exists());

        // Write managed units.
        let rendered = render_timer_units(&QuotaTimerUnitParams {
            interval: QuotaSyncInterval::parse("15m").unwrap(),
            sbm_binary: PathBuf::from("/usr/local/bin/sbm"),
            inventory_path: PathBuf::from("/etc/sbm/inventory.sops.yaml"),
            age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
            sops_binary: PathBuf::from("/nonexistent-dir/sops"),
            ssh_binary: PathBuf::from("/nonexistent-dir/ssh"),
        })
        .unwrap();
        fs::write(unit_dir.join(SERVICE_UNIT_NAME), &rendered.service).unwrap();
        fs::write(unit_dir.join(TIMER_UNIT_NAME), &rendered.timer).unwrap();

        // 3. Foreign FragmentPath (/etc/systemd/user/...) refuses uninstall!
        let mut fake_foreign = FakeSystemd::healthy();
        fake_foreign.timer_props = "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=waiting\nFragmentPath=/etc/systemd/user/sbm-quota-sync.timer\n".into();
        assert!(
            uninstall_with(&fake_foreign, &unit_dir, &lock_path, None)
                .unwrap_err()
                .contains("unmanaged")
        );

        // 4. Failing `disable --now` returns Err and leaves managed files intact.
        let mut fake_disable_fail = FakeSystemd::healthy();
        fake_disable_fail.fail_on = Some("disable --now");
        assert!(
            uninstall_with(&fake_disable_fail, &unit_dir, &lock_path, None)
                .unwrap_err()
                .contains("disable --now")
        );
        assert!(unit_dir.join(SERVICE_UNIT_NAME).exists());
        assert!(unit_dir.join(TIMER_UNIT_NAME).exists());

        // 5. Clean managed uninstall removes both units and purges alert state under lock.
        let fake_ok = FakeSystemd::healthy();
        let res = uninstall_with(
            &fake_ok,
            &unit_dir,
            &lock_path,
            Some((&state_path, &alert_lock)),
        )
        .unwrap();
        assert!(res.removed_service && res.removed_timer && res.purged_alert_state);
        assert!(!unit_dir.join(SERVICE_UNIT_NAME).exists());
        assert!(!unit_dir.join(TIMER_UNIT_NAME).exists());
        assert!(!state_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_now_rejects_mismatched_config_separates_exit_codes_and_detects_busy_skip() {
        let dir =
            env::temp_dir().join(format!("sbm-timer-run-{}", generate_hex_secret(8).unwrap()));
        let unit_dir = dir.join("systemd/user");
        fs::create_dir_all(&unit_dir).unwrap();
        let lock_path = dir.join("state/quota-timer.lock");
        let state_path = dir.join("state/quota-sync-alert.json");
        fs::create_dir_all(state_path.parent().unwrap()).unwrap();
        let fake = FakeSystemd::healthy();

        assert!(
            run_now_with(
                &fake,
                &unit_dir,
                &lock_path,
                Some(&state_path),
                None,
                None,
                None,
                None
            )
            .unwrap_err()
            .contains("not installed")
        );

        let rendered = render_timer_units(&QuotaTimerUnitParams {
            interval: QuotaSyncInterval::parse("15m").unwrap(),
            sbm_binary: PathBuf::from("/usr/local/bin/sbm"),
            inventory_path: PathBuf::from("/etc/sbm/inventory-a.sops.yaml"),
            age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
            sops_binary: PathBuf::from("/nonexistent-dir/sops"),
            ssh_binary: PathBuf::from("/nonexistent-dir/ssh"),
        })
        .unwrap();
        fs::write(unit_dir.join(SERVICE_UNIT_NAME), &rendered.service).unwrap();
        fs::write(unit_dir.join(TIMER_UNIT_NAME), &rendered.timer).unwrap();

        // Explicit `--config` pointing to inventory-b MUST be rejected BEFORE starting service.
        let err_mismatch = run_now_with(
            &fake,
            &unit_dir,
            &lock_path,
            Some(&state_path),
            Some("/etc/sbm/inventory-b.sops.yaml"),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(err_mismatch.contains("bound to"), "{err_mismatch}");
        assert!(
            !fake
                .calls
                .borrow()
                .iter()
                .any(|c| c.contains("start sbm-quota-sync.service"))
        );

        // Stale systemd unit cache (NeedDaemonReload=yes) MUST reject BEFORE starting service.
        let mut fake_reload = FakeSystemd::healthy();
        fake_reload.service_props = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nNeedDaemonReload=yes\nExecMainStatus=0\n".into();
        let err_reload = run_now_with(
            &fake_reload,
            &unit_dir,
            &lock_path,
            Some(&state_path),
            Some("/etc/sbm/inventory-a.sops.yaml"),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(err_reload.contains("NeedDaemonReload"), "{err_reload}");
        assert!(
            !fake_reload
                .calls
                .borrow()
                .iter()
                .any(|c| c.contains("start sbm-quota-sync.service"))
        );

        // Distinct systemctl exit code (1) vs service ExecMainStatus (42).
        let mut fake_fail42 = FakeSystemd::healthy();
        fake_fail42.start_exit_code = 1;
        fake_fail42.service_props = "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=42\n".into();
        let fail_out = run_now_with(
            &fake_fail42,
            &unit_dir,
            &lock_path,
            Some(&state_path),
            Some("/etc/sbm/inventory-a.sops.yaml"),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(!fail_out.succeeded);
        assert_eq!(fail_out.systemctl_exit_code, 1);
        assert_eq!(fail_out.service_exit_code, Some(42));
        assert_eq!(fail_out.service_result.as_deref(), Some("exit-code"));

        // Active/activating service after `systemctl start` MUST NOT report succeeded.
        let mut fake_still_activating = FakeSystemd::healthy();
        fake_still_activating.service_props =
            "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\n"
                .into();
        let act_out = run_now_with(
            &fake_still_activating,
            &unit_dir,
            &lock_path,
            Some(&state_path),
            Some("/etc/sbm/inventory-a.sops.yaml"),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(!act_out.succeeded);

        // Lock-busy skip (systemctl exits 0 while service records consecutive_busy 0 -> 1 without
        // advancing last_success_at) MUST set skipped_busy=true and succeeded=false!
        struct BusyOnStartRunner {
            inner: FakeSystemd,
            state_path: PathBuf,
        }
        impl SystemdRunner for BusyOnStartRunner {
            fn is_linux(&self) -> bool {
                true
            }
            fn run(
                &self,
                program: &str,
                args: &[&str],
                timeout: Duration,
            ) -> Result<CmdResult, String> {
                if args.contains(&"start") && args.contains(&SERVICE_UNIT_NAME) {
                    let busy_state = AlertState {
                        inventory_path: Some("/etc/sbm/inventory-a.sops.yaml".into()),
                        consecutive_busy: 1,
                        ..AlertState::default()
                    };
                    fs::write(&self.state_path, serde_json::to_vec(&busy_state).unwrap()).unwrap();
                }
                self.inner.run(program, args, timeout)
            }
            fn current_user(&self) -> Option<String> {
                self.inner.current_user()
            }
            fn resolve_binary(&self, name: &str) -> Option<PathBuf> {
                self.inner.resolve_binary(name)
            }
        }
        let _ = fs::remove_file(&state_path);
        let busy_runner = BusyOnStartRunner {
            inner: FakeSystemd::healthy(),
            state_path: state_path.clone(),
        };
        let busy_out = run_now_with(
            &busy_runner,
            &unit_dir,
            &lock_path,
            Some(&state_path),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(busy_out.skipped_busy);
        assert!(!busy_out.succeeded);

        // Foreign-bound alert state left untouched by a busy skip MUST also set skipped_busy=true!
        let foreign_state = AlertState {
            inventory_path: Some("/etc/sbm/other-fleet.sops.yaml".into()),
            consecutive_failures: 1,
            ..AlertState::default()
        };
        fs::write(&state_path, serde_json::to_vec(&foreign_state).unwrap()).unwrap();
        let foreign_skip = run_now_with(
            &fake,
            &unit_dir,
            &lock_path,
            Some(&state_path),
            Some("/etc/sbm/inventory-a.sops.yaml"),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(foreign_skip.skipped_busy);
        assert!(!foreign_skip.succeeded);

        let _ = fs::remove_file(&state_path);
        let clean = run_now_with(
            &fake,
            &unit_dir,
            &lock_path,
            Some(&state_path),
            Some("/etc/sbm/inventory-a.sops.yaml"),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(clean.succeeded && !clean.skipped_busy);
        assert_eq!(clean.systemctl_exit_code, 0);
        assert_eq!(clean.service_exit_code, Some(0));

        // Strict calendar matching rejects weekday-only overrides, missing calendars, and duplicates.
        assert!(timers_calendar_matches_exact(
            &["{ OnCalendar=*-*-* *:00/15:00 ; next_elapse=x }".into()],
            "*:00/15:00"
        ));
        assert!(!timers_calendar_matches_exact(
            &["{ OnCalendar=Mon *-*-* *:00/15:00 ; next_elapse=x }".into()],
            "*:00/15:00"
        ));
        assert!(!timers_calendar_matches_exact(&[], "*:00/15:00"));
        assert!(!timers_calendar_matches_exact(
            &[
                "{ OnCalendar=*-*-* *:00/15:00 ; next_elapse=x }".into(),
                "{ OnCalendar=*-*-* *:00/30:00 ; next_elapse=y }".into(),
            ],
            "*:00/15:00"
        ));
        assert!(!is_benign_unit_missing(
            "Failed to connect to bus: No such file or directory"
        ));
        assert!(is_benign_unit_missing(
            "Unit sbm-quota-sync.timer not loaded."
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_preflight_sops_isolation_exact_key_mode_private_rollback_and_pure_edge() {
        use std::os::unix::fs::PermissionsExt;
        let dir = env::temp_dir().join(format!(
            "sbm-timer-install-{}",
            generate_hex_secret(8).unwrap()
        ));
        let unit_dir = dir.join("systemd/user");
        let lock_path = dir.join("state/quota-timer.lock");
        fs::create_dir_all(&unit_dir).unwrap();

        let pure_edge_yaml = "\
sing_box_version: 1.14.10
portal:
  node: main
quota_sync:
  interval: 30m
nodes:
  main:
    host: main.example.com
    ip: 198.51.100.1
    ssh_target: root@main.example.com
    tls:
      enabled: false
  edge1:
    host: edge1.example.com
    ip: 198.51.100.2
    ssh_target: root@edge1.example.com
    access: default
    tls:
      enabled: false
sops:
  age: []
";
        let (sbm_bin, inv_path, key_path) =
            setup_sops_fixture(&dir, pure_edge_yaml, "VALID-AGE-KEY\n");

        // Build mock `sops` that FAILS if SOPS_AGE_KEY or SOPS_AGE_KEY_CMD is set, or if
        // SOPS_AGE_KEY_FILE does not contain VALID-AGE-KEY!
        let mock_bin = dir.join("mock-bin");
        fs::create_dir_all(&mock_bin).unwrap();
        let mock_sops = mock_bin.join("sops");
        fs::write(
            &mock_sops,
            "#!/bin/sh\n\
             if [ -n \"${SOPS_AGE_KEY:-}\" ] || [ -n \"${SOPS_AGE_KEY_CMD:-}\" ]; then\n\
               echo 'leaked interactive age env' >&2; exit 2;\n\
             fi\n\
             grep -q 'VALID-AGE-KEY' \"$SOPS_AGE_KEY_FILE\" || { echo 'wrong key file' >&2; exit 3; }\n\
             awk '/^sops:/{exit} {print}' \"$2\"\n",
        )
        .unwrap();
        fs::set_permissions(&mock_sops, fs::Permissions::from_mode(0o755)).unwrap();
        let mock_ssh = mock_bin.join("ssh");
        fs::write(&mock_ssh, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&mock_ssh, fs::Permissions::from_mode(0o755)).unwrap();

        let make_fake = || {
            let mut f = FakeSystemd::healthy();
            f.sops_path = mock_sops.clone();
            f.ssh_path = mock_ssh.clone();
            f.timer_props =
                "LoadState=not-found\nUnitFileState=\nActiveState=inactive\nSubState=dead\n".into();
            f.service_props =
                "LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=\n".into();
            f
        };

        // 1. Exact Age key mode enforcement: reject 0644, 0700, 0200, 0000; accept 0400 & 0600.
        for bad_mode in [0o644, 0o700, 0o200, 0o000] {
            fs::set_permissions(&key_path, fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = validate_age_key_file(&key_path).unwrap_err();
            assert!(err.contains("expected 0600"), "mode {bad_mode:04o}: {err}");
        }
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(validate_age_key_file(&key_path).is_ok());
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        // 2. Wrong key file MUST fail preflight even if interactive shell had SOPS_AGE_KEY set.
        if env::var_os("SBM_ISOLATED_SOPS_CHILD").is_none() {
            let status = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "quota_timer::tests::install_preflight_sops_isolation_exact_key_mode_private_rollback_and_pure_edge",
                ])
                .env("SBM_ISOLATED_SOPS_CHILD", "1")
                .env("SOPS_AGE_KEY", "INTERACTIVE-KEY-MUST-BE-REMOVED")
                .env("SOPS_AGE_KEY_CMD", "echo must-be-removed")
                .status()
                .unwrap();
            assert!(status.success());
            let _ = fs::remove_dir_all(&dir);
            return;
        }

        let wrong_key = dir.join("wrong-age.txt");
        fs::write(&wrong_key, "WRONG-KEY\n").unwrap();
        fs::set_permissions(&wrong_key, fs::Permissions::from_mode(0o600)).unwrap();
        let err_wrong_key = install_with(
            &make_fake(),
            &InstallInputs {
                unit_dir: &unit_dir,
                lock_path: &lock_path,
                sbm_binary: &sbm_bin,
                inventory_path: &inv_path,
                age_key_path: &wrong_key,
                adopt: false,
                shell_has_inline_age_key: true,
            },
            |_| Ok(()),
            |_| unreachable!(),
        )
        .unwrap_err();
        assert!(err_wrong_key.contains("wrong key file"), "{err_wrong_key}");

        let make_ok_outcome = |portal_fresh: i64, required_fresh: i64| SyncOutcome::Completed {
            report: QuotaSyncReport {
                schema_version: 1,
                dry_run: true,
                observed_at: "2026-12-29T00:00:00Z".into(),
                required_freshness_secs: required_fresh,
                portal_freshness_secs: portal_fresh,
                freshness_drift: portal_fresh < required_fresh,
                nodes: vec![],
            },
            portal_freshness_secs: portal_fresh,
            freshness_drift: portal_fresh < required_fresh,
            order: None,
        };

        // 3. Portal freshness mismatch fails install cleanly.
        assert!(
            install_with(
                &make_fake(),
                &InstallInputs {
                    unit_dir: &unit_dir,
                    lock_path: &lock_path,
                    sbm_binary: &sbm_bin,
                    inventory_path: &inv_path,
                    age_key_path: &key_path,
                    adopt: false,
                    shell_has_inline_age_key: false,
                },
                |_| Ok(()),
                |_| make_ok_outcome(2700, 5400),
            )
            .unwrap_err()
            .contains("Portal freshness budget")
        );

        // 4. Adopted 0600 private manual unit preserves 0600 mode on failed `enable --now`
        //    rollback AND cleans up enablement symlink via `disable --now`!
        let manual_svc = "[Unit]\nDescription=Private manual unit\n";
        let svc_path = unit_dir.join(SERVICE_UNIT_NAME);
        fs::write(&svc_path, manual_svc).unwrap();
        fs::set_permissions(&svc_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut fake_rb = make_fake();
        fake_rb.fail_on = Some("enable --now");
        let err_rb = install_with(
            &fake_rb,
            &InstallInputs {
                unit_dir: &unit_dir,
                lock_path: &lock_path,
                sbm_binary: &sbm_bin,
                inventory_path: &inv_path,
                age_key_path: &key_path,
                adopt: true,
                shell_has_inline_age_key: false,
            },
            |_| Ok(()),
            |_| make_ok_outcome(5400, 5400),
        )
        .unwrap_err();
        assert!(err_rb.contains("restored"), "{err_rb}");
        assert_eq!(fs::read_to_string(&svc_path).unwrap(), manual_svc);
        assert_eq!(
            fs::metadata(&svc_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "private 0600 manual unit must remain 0600 after rollback"
        );
        assert!(!unit_dir.join(TIMER_UNIT_NAME).exists());
        assert!(
            fake_rb
                .calls
                .borrow()
                .iter()
                .any(|c| c.contains("disable --now")),
            "rollback must clean up partial enablement"
        );

        // 5. Clean pure-Edge install with `--adopt` succeeds with isolated SOPS key and Linger=no warning!
        let mut fake_ok = make_fake();
        fake_ok.linger = Some(false);
        let report = install_with(
            &fake_ok,
            &InstallInputs {
                unit_dir: &unit_dir,
                lock_path: &lock_path,
                sbm_binary: &sbm_bin,
                inventory_path: &inv_path,
                age_key_path: &key_path,
                adopt: true,
                shell_has_inline_age_key: true,
            },
            |_| Ok(()),
            |_| make_ok_outcome(5400, 5400),
        )
        .unwrap();
        assert!(report.adopted);
        assert_eq!(report.interval, "30m");
        assert_eq!(report.calendar, "*:0/30");
        assert_eq!(report.linger_enabled, Some(false));
        assert_eq!(report.warnings.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
