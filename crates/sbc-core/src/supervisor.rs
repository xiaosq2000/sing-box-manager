//! Thin single-unit user-space supervisor (`sbc run`, zero custom IPC).
//!
//! Responsibilities:
//! - In `CaptureMode::Off`: exits cleanly immediately (zero idle background processes).
//! - In `CaptureMode::Tun`: runs lightweight jittered `refresh`/`upgrade` timers without
//!   spawning a user-space `sing-box` child.
//! - In `CaptureMode::Proxy`: supervises `sing-box` with `PR_SET_PDEATHSIG(SIGKILL)` on Linux
//!   and Win32 Job Object (`KILL_ON_JOB_CLOSE`) on Windows, exponential backoff capped at 30s,
//!   size-bounded 2 × 2 MiB rotating `sing-box.log`, and jittered maintenance timers.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::watch;

use crate::clash::ClashClient;
use crate::paths::{
    FileLock, Layout, ensure_private_dir, now_utc_rfc3339, remove_if_present, write_file_atomic,
};
use crate::storage::{CaptureMode, ClientState, ClientStorage, MaintenanceSchedules, UpgradeMode};

/// Default per-file log size cap (2 MiB × 2 files = 4 MiB total).
pub const DEFAULT_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum exponential crash-restart backoff.
pub const MAX_CRASH_BACKOFF: Duration = Duration::from_secs(30);

/// Duration a child must survive before resetting exponential crash backoff.
const HEALTHY_UPTIME_RESET: Duration = Duration::from_secs(30);

/// Size-bounded 2-file rotating log writer (`sing-box.log` + `sing-box.log.1`).
#[derive(Debug, Clone)]
pub struct RotatingLog {
    primary: PathBuf,
    rotated: PathBuf,
    max_bytes: u64,
    lock: Arc<Mutex<()>>,
}

impl RotatingLog {
    pub fn new(primary: PathBuf, rotated: PathBuf, max_bytes: u64) -> Self {
        Self {
            primary,
            rotated,
            max_bytes: max_bytes.max(1024),
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn for_layout(layout: &Layout) -> Self {
        Self::new(
            layout.log_file(),
            layout.rotated_log_file(),
            DEFAULT_LOG_MAX_BYTES,
        )
    }

    /// Append one line atomically, rotating `sing-box.log -> sing-box.log.1` when size exceeds `max_bytes`.
    pub fn write_line(&self, line: &str) -> Result<(), String> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| "log lock poisoned".to_string())?;
        if let Some(parent) = self.primary.parent() {
            ensure_private_dir(parent)?;
        }
        let incoming = line.len() as u64 + 1;
        let current_size = fs::metadata(&self.primary).map(|m| m.len()).unwrap_or(0);
        if current_size > 0 && current_size.saturating_add(incoming) > self.max_bytes {
            remove_if_present(&self.rotated)?;
            match fs::rename(&self.primary, &self.rotated) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(format!(
                        "rotate log {} -> {}: {err}",
                        self.primary.display(),
                        self.rotated.display()
                    ));
                }
            }
        }

        let mut open = OpenOptions::new();
        open.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open.mode(0o600);
        }
        let mut file: File = open
            .open(&self.primary)
            .map_err(|err| format!("open log {}: {err}", self.primary.display()))?;
        writeln!(file, "{line}")
            .map_err(|err| format!("write log {}: {err}", self.primary.display()))?;
        Ok(())
    }

    /// Append a timestamped supervisor lifecycle line.
    pub fn write_event(&self, message: &str) {
        let ts = now_utc_rfc3339();
        let _ = self.write_line(&format!("[sbc {ts}] {message}"));
    }
}

/// Read up to the last `max_lines` lines across `sing-box.log.1` and `sing-box.log`.
/// Works even after a crash or when `sbc` is stopped (`CaptureMode::Off`).
pub fn read_log_tail(layout: &Layout, max_lines: usize) -> Result<Vec<String>, String> {
    if max_lines == 0 {
        return Ok(Vec::new());
    }
    let mut lines = Vec::new();
    for path in [layout.rotated_log_file(), layout.log_file()] {
        if !path.is_file() {
            continue;
        }
        let text = fs::read_to_string(&path)
            .map_err(|err| format!("read log {}: {err}", path.display()))?;
        for line in text.lines() {
            lines.push(line.to_string());
        }
    }
    if lines.len() > max_lines {
        let drop_count = lines.len() - max_lines;
        lines.drain(0..drop_count);
    }
    Ok(lines)
}

/// Compute exponential crash backoff capped at 30 seconds (`1s, 2s, 4s, 8s, 16s, 30s`).
pub fn crash_backoff(attempt: u32) -> Duration {
    let shift = attempt.min(5);
    Duration::from_secs(1u64 << shift).min(MAX_CRASH_BACKOFF)
}

/// Apply symmetric percentage jitter (`±pct%`) using a uniform `u16` sample.
pub fn apply_jitter(base: Duration, pct: u8, sample: u16) -> Duration {
    if base.is_zero() || pct == 0 {
        return base;
    }
    let span = (base.as_millis() * u128::from(pct)) / 100;
    if span == 0 {
        return base;
    }
    let ratio = f64::from(sample) / f64::from(u16::MAX); // 0.0..=1.0
    let offset = (ratio * 2.0 - 1.0) * (span as f64);
    let ms = ((base.as_millis() as f64) + offset).max(1.0) as u64;
    Duration::from_millis(ms)
}

/// Sample a random jittered duration (`±pct%`).
pub fn jittered_duration(base: Duration, pct: u8) -> Duration {
    let mut bytes = [0u8; 2];
    let _ = getrandom::getrandom(&mut bytes);
    apply_jitter(base, pct, u16::from_le_bytes(bytes))
}

/// A busy client lock defers a check briefly, not for a whole maintenance interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tick {
    Done,
    RulesNotUpdated,
    Busy,
}

pub trait MaintenanceRunner: Send + Sync {
    fn run_refresh(&self) -> Result<Tick, String>;
    fn run_upgrade_check(&self) -> Result<Tick, String>;
}

/// Default no-op maintenance callbacks for lightweight tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopMaintenance;

impl MaintenanceRunner for NoopMaintenance {
    fn run_refresh(&self) -> Result<Tick, String> {
        Ok(Tick::Done)
    }
    fn run_upgrade_check(&self) -> Result<Tick, String> {
        Ok(Tick::Done)
    }
}

/// Platform child-process lifecycle guard (e.g. Linux PR_SET_PDEATHSIG, Windows Job Object).
pub trait ChildLifecycle: Send + Sync {
    /// Configure platform spawn hooks before spawn.
    fn configure_command(&self, _cmd: &mut Command) {}
    /// The supervisor holds the returned guard until the child exits.
    fn attach_child(&self, _child: &tokio::process::Child) -> Result<Box<dyn Send>, String> {
        Ok(Box::new(()))
    }
}

struct NoopChildLifecycle;
impl ChildLifecycle for NoopChildLifecycle {}

/// Runtime options for [`run_supervisor`].
pub struct SupervisorOptions {
    pub child_lifecycle: Arc<dyn ChildLifecycle>,
    /// Override binary for child-process tests with custom arguments.
    pub binary_override: Option<PathBuf>,
    /// Replace normal synthesis and supervision inputs for child-process tests.
    pub args_override: Option<Vec<String>>,
    /// Override rotating log writer.
    pub log: Option<RotatingLog>,
    /// Maintenance callbacks for jittered refresh/upgrade ticks.
    pub maintenance: Arc<dyn MaintenanceRunner>,
    /// Jitter percentage for timers (default 10%).
    pub jitter_pct: u8,
}

impl SupervisorOptions {
    /// Require both production hooks rather than inheriting no-op test defaults.
    pub fn production(
        maintenance: Arc<dyn MaintenanceRunner>,
        child_lifecycle: Arc<dyn ChildLifecycle>,
    ) -> Self {
        Self {
            child_lifecycle,
            binary_override: None,
            args_override: None,
            log: None,
            maintenance,
            jitter_pct: 10,
        }
    }
}

impl Default for SupervisorOptions {
    fn default() -> Self {
        Self::production(Arc::new(NoopMaintenance), Arc::new(NoopChildLifecycle))
    }
}

/// A receipt is about the supervised child, never about an HTTP download.
/// Callers additionally check the live controller before reporting success.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxySnapshot {
    Applied,
    Pending,
    Failed,
    Unknown,
}

impl ProxySnapshot {
    pub fn label(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Pending => "saved, pending restart",
            Self::Failed => "saved, apply failed",
            Self::Unknown => "saved, unconfirmed",
        }
    }
}

pub fn proxy_pid(layout: &Layout) -> Option<u32> {
    fs::read_to_string(layout.pid_file())
        .ok()?
        .trim()
        .parse()
        .ok()
}

pub fn proxy_snapshot(layout: &Layout, state: &ClientState) -> ProxySnapshot {
    proxy_snapshot_after(layout, state, None)
}

fn proxy_snapshot_after(
    layout: &Layout,
    state: &ClientState,
    prior_pid: Option<u32>,
) -> ProxySnapshot {
    let dir = layout.runtime_dir();
    let Ok(receipt) = fs::read_to_string(dir.join("proxy.snapshot")) else {
        return ProxySnapshot::Unknown;
    };
    // A killed supervisor may leave both files behind, but cannot retain its lock.
    if !matches!(FileLock::try_acquire(&layout.proxy_lock()), Ok(None)) {
        return ProxySnapshot::Unknown;
    }
    let Some((pid, revision)) = receipt.split_once(' ') else {
        return ProxySnapshot::Unknown;
    };
    if state.proxy_revision().as_deref() != Ok(revision) {
        return ProxySnapshot::Pending;
    }
    let current = proxy_pid(layout);
    if prior_pid.is_some() && current == prior_pid {
        return ProxySnapshot::Pending;
    }
    if pid == "failed" {
        return ProxySnapshot::Failed;
    }
    if current.is_some() && pid.parse::<u32>().ok() == current {
        ProxySnapshot::Applied
    } else {
        ProxySnapshot::Unknown
    }
}

/// A service-manager acknowledgement precedes both supervisor preparation
/// (including core hashing) and the child's own startup (including NTP).
/// Old and transient failure receipts are not final while a restart is in flight.
pub async fn wait_proxy_applied(
    layout: &Layout,
    state: &ClientState,
    prior_pid: Option<u32>,
) -> ProxySnapshot {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let snapshot = proxy_snapshot_after(layout, state, prior_pid);
        if snapshot == ProxySnapshot::Applied || tokio::time::Instant::now() >= deadline {
            return snapshot;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

struct Launch {
    binary: PathBuf,
    revision: String,
    controller: ClashClient,
}

impl Launch {
    fn prepare(storage: &ClientStorage, state: &ClientState) -> Result<Self, String> {
        let (_, binary) = storage.verify_runtime(state)?;
        let cfg = storage.load_config()?;
        let creds = storage
            .load_credentials()?
            .ok_or("missing client credentials")?;
        storage.materialize_runtime_config(Layout::current_os(), &cfg, &creds, state)?;
        Ok(Self {
            binary,
            revision: state.proxy_revision()?,
            controller: ClashClient::new(creds.clash_api_port, creds.clash_api_secret),
        })
    }

    fn record(&self, layout: &Layout, status: &str, log: &RotatingLog) {
        let receipt = format!("{status} {}", self.revision);
        if let Err(e) = write_file_atomic(
            &layout.runtime_dir().join("proxy.snapshot"),
            receipt.as_bytes(),
            0o600,
        ) {
            log.write_event(&format!("cannot record proxy snapshot: {e}"));
        }
    }

    /// One source for foreground, service, manual and scheduled changes.
    /// Watch only the commit point, never the individual rule files.
    async fn replacement(&self, storage: &ClientStorage, pid: u32, log: &RotatingLog) -> Self {
        let layout = storage.layout();
        let pid = pid.to_string();
        let mut ready = false;
        let readiness_deadline = Instant::now() + Duration::from_secs(15);
        let mut last = None;
        let mut checked = Instant::now();
        loop {
            if !ready {
                ready = self
                    .controller
                    .wait_ready(Duration::from_secs(3))
                    .await
                    .is_ok();
                // Keep watching for replacement commits during slow startup.
                // A single short probe timeout is not a failed launch.
                if ready {
                    self.record(layout, &pid, log);
                } else if Instant::now() >= readiness_deadline {
                    self.record(layout, "failed", log);
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let modified = fs::metadata(layout.state_file())
                .and_then(|m| m.modified())
                .ok();
            // Occasionally recheck even on filesystems with coarse timestamps.
            if last.is_some() && modified == last && checked.elapsed() < Duration::from_secs(30) {
                continue;
            }
            last = modified;
            checked = Instant::now();
            let next = storage.load_state().and_then(|state| {
                if state.proxy_revision()? == self.revision {
                    return Ok(None);
                }
                Self::prepare(storage, &state).map(Some)
            });
            match next {
                Ok(Some(next)) => return next,
                Ok(None) => {}
                Err(e) => log.write_event(&format!("cannot prepare new proxy snapshot: {e}")),
            }
        }
    }
}

/// Run the thin `sbc run` user-space supervisor until `shutdown` fires or `CaptureMode::Off`.
pub async fn run_supervisor(
    storage: &ClientStorage,
    opts: SupervisorOptions,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let config = storage.load_config()?;
    let log = opts
        .log
        .unwrap_or_else(|| RotatingLog::for_layout(storage.layout()));

    if config.capture_mode == CaptureMode::Off {
        log.write_event("capture mode is off; supervisor exiting cleanly");
        return Ok(());
    }
    // A single queue keeps simultaneous catch-up checks from contending for the client lock.
    let timer = run_maintenance(
        config.schedules,
        storage.load_state()?,
        opts.maintenance,
        log.clone(),
        opts.jitter_pct,
        shutdown.clone(),
    );
    if config.capture_mode == CaptureMode::Tun {
        log.write_event("starting supervisor in lightweight timer-only TUN mode");
        timer.await;
        log.write_event("supervisor stopped (TUN timer mode)");
        return Ok(());
    }
    log.write_event("starting supervisor in Proxy mode");
    let layout = storage.layout();
    let receipt = layout.runtime_dir().join("proxy.snapshot");
    let _owner = FileLock::try_acquire(&layout.proxy_lock())
        .and_then(|owner| owner.ok_or_else(|| "a proxy supervisor is already running".to_string()))
        .and_then(|owner| remove_if_present(&receipt).map(|_| owner))
        .inspect_err(|e| log.write_event(&format!("cannot claim proxy runtime: {e}")))?;
    let managed = opts.args_override.is_none();
    let mut prepared = None;
    let maintenance = tokio::spawn(timer);

    let args = opts.args_override.unwrap_or_else(|| {
        vec![
            "run".to_string(),
            "-D".to_string(),
            storage.layout().data.to_string_lossy().to_string(),
            "-c".to_string(),
            storage
                .layout()
                .runtime_config()
                .to_string_lossy()
                .to_string(),
        ]
    });

    let mut attempt: u32 = 0;
    loop {
        if *shutdown.borrow() {
            break;
        }
        let launch = if managed {
            match prepared
                .take()
                .map(Ok)
                .unwrap_or_else(|| Launch::prepare(storage, &storage.load_state()?))
            {
                Ok(input) => Some(input),
                Err(err) => {
                    log.write_event(&format!("cannot prepare proxy startup: {err}"));
                    maintenance.abort();
                    return Err(err);
                }
            }
        } else {
            None
        };
        let started_at = Instant::now();
        let binary = launch
            .as_ref()
            .map(|input| &input.binary)
            .or(opts.binary_override.as_ref())
            .ok_or("supervisor test arguments require a binary override")?;
        let mut cmd = Command::new(binary);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "linux")]
        cmd.env("LD_LIBRARY_PATH", binary.parent().unwrap());
        #[cfg(target_os = "macos")]
        cmd.env("DYLD_LIBRARY_PATH", binary.parent().unwrap());

        crate::paths::hide_background_window(cmd.as_std_mut());
        opts.child_lifecycle.configure_command(&mut cmd);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                log.write_event(&format!("failed to spawn {}: {err}", binary.display()));
                if let Some(input) = &launch {
                    input.record(layout, "failed", &log);
                }
                let delay = crash_backoff(attempt);
                attempt = attempt.saturating_add(1);
                tokio::select! {
                    _ = tokio::time::sleep(delay) => continue,
                    _ = shutdown.changed() => break,
                }
            }
        };

        let _child_guard = match opts.child_lifecycle.attach_child(&child) {
            Ok(guard) => guard,
            Err(err) => {
                log.write_event(&format!(
                    "failed to attach child lifecycle guard (terminating child): {err}"
                ));
                let _ = child.kill().await;
                let _ = child.wait().await;
                let delay = crash_backoff(attempt);
                attempt = attempt.saturating_add(1);
                tokio::select! {
                    _ = tokio::time::sleep(delay) => continue,
                    _ = shutdown.changed() => break,
                }
            }
        };

        if let Some(pid) = child.id() {
            // Do not carry a previous child's failure into this startup.
            let _ = remove_if_present(&receipt);
            let _ = fs::write(storage.layout().pid_file(), format!("{pid}\n"));
            log.write_event(&format!("started child pid={pid}"));
        }

        let stdout_task = child.stdout.take().map(|out| {
            let log_c = log.clone();
            tokio::spawn(async move { drain_pipe_bounded(out, log_c).await })
        });
        let stderr_task = child.stderr.take().map(|err_io| {
            let log_c = log.clone();
            tokio::spawn(async move { drain_pipe_bounded(err_io, log_c).await })
        });

        let pid = child.id();
        let reload = async {
            match (&launch, pid) {
                (Some(input), Some(pid)) => input.replacement(storage, pid, &log).await,
                _ => std::future::pending().await,
            }
        };
        let exited_normally = tokio::select! {
            status = child.wait() => {
                if let Some(input) = &launch { input.record(layout, "failed", &log); }
                match status {
                    Ok(s) => log.write_event(&format!("child exited with {s}")),
                    Err(e) => log.write_event(&format!("child wait error: {e}")),
                }
                true
            }
            next = reload => {
                prepared = Some(next);
                log.write_event("subscription committed; restarting child");
                let _ = remove_if_present(&receipt);
                let _ = child.kill().await;
                let _ = child.wait().await;
                true
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    log.write_event("shutdown requested; terminating child");
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    false
                } else {
                    true
                }
            }
        };

        // On Windows, close the job before draining pipes inherited by descendants.
        drop(_child_guard);
        if let Some(t) = stdout_task {
            let _ = t.await;
        }
        if let Some(t) = stderr_task {
            let _ = t.await;
        }
        let _ = remove_if_present(&storage.layout().pid_file());

        if !exited_normally || *shutdown.borrow() {
            break;
        }
        if prepared.is_some() {
            attempt = 0;
            continue;
        }

        if started_at.elapsed() >= HEALTHY_UPTIME_RESET {
            attempt = 0;
        }
        let delay = crash_backoff(attempt);
        attempt = attempt.saturating_add(1);
        log.write_event(&format!("restarting child in {}s", delay.as_secs()));
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }

    maintenance.abort();
    let _ = remove_if_present(&receipt);
    log.write_event("supervisor exited cleanly");
    Ok(())
}

/// Only the first tick uses wall time. Subsequent deadlines use the monotonic clock.
fn initial_delay(last: Option<&str>, interval: Duration, now: i64) -> Duration {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    let Some(last) = last.and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok()) else {
        return Duration::ZERO;
    };
    let elapsed = now.saturating_sub(last.unix_timestamp()).max(0) as u64;
    interval.saturating_sub(Duration::from_secs(elapsed))
}

async fn run_maintenance(
    schedules: MaintenanceSchedules,
    state: ClientState,
    maintenance: Arc<dyn MaintenanceRunner>,
    log: RotatingLog,
    jitter_pct: u8,
    mut shutdown: watch::Receiver<bool>,
) {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let first = |enabled: bool, last: Option<&str>, interval: u64| {
        let delay = initial_delay(last, Duration::from_secs(interval), now);
        enabled.then(|| Instant::now().checked_add(delay)).flatten()
    };
    let mut refresh = first(
        schedules.refresh_enabled,
        state.last_refresh_at.as_deref(),
        schedules.refresh_interval_secs,
    );
    let mut upgrade = first(
        schedules.upgrade_mode != UpgradeMode::Off,
        state.last_upgrade_check_at.as_deref(),
        schedules.upgrade_interval_secs,
    );

    drop(state);
    while !*shutdown.borrow() {
        let Some(next) = refresh.into_iter().chain(upgrade).min() else {
            let _ = shutdown.changed().await;
            break;
        };
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep_until(next.into()) => {}
        }
        if *shutdown.borrow() {
            break;
        }
        let is_refresh = refresh == Some(next);
        let (deadline, interval, name) = if is_refresh {
            (&mut refresh, schedules.refresh_interval_secs, "refresh")
        } else {
            (
                &mut upgrade,
                schedules.upgrade_interval_secs,
                "upgrade check",
            )
        };
        let runner = Arc::clone(&maintenance);
        let result = tokio::task::spawn_blocking(move || {
            if is_refresh {
                runner.run_refresh()
            } else {
                runner.run_upgrade_check()
            }
        })
        .await
        .unwrap_or_else(|_| Err("maintenance worker stopped".into()));
        let delay = match result {
            Ok(Tick::Busy) => Duration::from_secs(15),
            other => {
                match other {
                    Ok(Tick::RulesNotUpdated) => log.write_event(
                        "subscription saved; rules not updated (kept trusted local rules)",
                    ),
                    Err(err) => log.write_event(&format!("scheduled {name} failed: {err}")),
                    _ => {}
                }
                jittered_duration(Duration::from_secs(interval), jitter_pct)
            }
        };
        *deadline = Instant::now().checked_add(delay);
    }
}

const MAX_LOG_LINE_BYTES: usize = 64 * 1024;

/// Drain a child stdout/stderr pipe in bounded 8 KiB chunks, flushing lines at `\n` or
/// `MAX_LOG_LINE_BYTES` so an unterminated or giant line never blows memory or log rotation caps.
async fn drain_pipe_bounded<R>(mut reader: R, log: RotatingLog)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut chunk = [0u8; 8192];
    let mut pending = Vec::new();
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                for &b in &chunk[..n] {
                    if b == b'\n' {
                        let line = String::from_utf8_lossy(&pending)
                            .trim_end_matches('\r')
                            .to_string();
                        let _ = log.write_line(&line);
                        pending.clear();
                    } else {
                        pending.push(b);
                        if pending.len() >= MAX_LOG_LINE_BYTES {
                            let line = String::from_utf8_lossy(&pending).to_string();
                            let _ = log.write_line(&line);
                            pending.clear();
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    if !pending.is_empty() {
        let line = String::from_utf8_lossy(&pending)
            .trim_end_matches('\r')
            .to_string();
        let _ = log.write_line(&line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::ClientConfig;

    #[test]
    fn launch_requires_verified_host_core_and_role_objects() {
        let dir = std::env::temp_dir().join(format!("sbc-launch-{}", std::process::id()));
        let storage = crate::state_machine::tests::seeded_storage(&dir);
        let layout = storage.layout();
        let mut state = storage.load_state().unwrap();
        let bare = layout
            .data
            .join("bin")
            .join(format!("sing-box{}", layout.exe_suffix));
        write_file_atomic(&bare, b"untrusted", 0o755).unwrap();
        let core = state.active_core.take();
        let reject = |state: &ClientState, hint: &str| {
            let error = Launch::prepare(&storage, state)
                .err()
                .expect("incomplete launch");
            assert!(error.contains(hint), "{error}");
            assert!(!layout.runtime_config().exists());
        };
        reject(&state, "active_core");
        state.active_core = core;
        let roles = std::mem::take(&mut state.rule_role_digests);
        reject(&state, "sbc refresh");
        state.rule_role_digests = roles;
        let host = state.active_host.take();
        reject(&state, "active_host");
        state.active_host = host;
        fs::write(layout.sbc_binary(), b"corrupt").unwrap();
        reject(&state, "sbc upgrade");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn readiness_receipt_is_bound_to_the_child_and_subscription_not_the_etag() {
        let dir = std::env::temp_dir().join(format!("sbc-receipt-{}", std::process::id()));
        let layout = Layout::in_dir(&dir);
        ensure_private_dir(&layout.runtime_dir()).unwrap();
        let mut state = ClientState::default();
        let launch = Launch {
            binary: layout.core_snapshot_binary(&"a".repeat(64)).unwrap(),
            revision: state.proxy_revision().unwrap(),
            controller: ClashClient::new(0, sbm_model::Secret::from("test")),
        };
        let log = RotatingLog::for_layout(&layout);
        fs::write(layout.pid_file(), "7\n").unwrap();
        launch.record(&layout, "7", &log);
        assert_eq!(proxy_snapshot(&layout, &state), ProxySnapshot::Unknown);
        let lock = FileLock::acquire(&layout.proxy_lock()).unwrap();
        state.etag = Some("new-etag".into());
        assert_eq!(proxy_snapshot(&layout, &state), ProxySnapshot::Applied);
        state.rule_role_digests = sbm_config::REQUIRED_CLIENT_RULE_TAGS
            .map(|tag| (tag.into(), "a".repeat(64)))
            .into();
        assert_eq!(proxy_snapshot(&layout, &state), ProxySnapshot::Pending);
        state.rule_role_digests.clear();
        fs::write(layout.pid_file(), "8\n").unwrap();
        assert_eq!(proxy_snapshot(&layout, &state), ProxySnapshot::Unknown);
        launch.record(&layout, "failed", &log);
        assert_eq!(proxy_snapshot(&layout, &state), ProxySnapshot::Failed);
        drop(lock);
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn restart_waits_for_the_new_owner_even_after_a_transient_failure() {
        let dir = std::env::temp_dir().join(format!("sbc-restart-{}", std::process::id()));
        let layout = Layout::in_dir(&dir);
        ensure_private_dir(&layout.runtime_dir()).unwrap();
        let state = ClientState::default();
        let revision = state.proxy_revision().unwrap();
        let receipt = layout.runtime_dir().join("proxy.snapshot");
        let lock = FileLock::acquire(&layout.proxy_lock()).unwrap();
        fs::write(layout.pid_file(), "7\n").unwrap();
        fs::write(&receipt, format!("7 {revision}")).unwrap();
        // A CLI-only upgrade does not change the revision. Neither the
        // surviving old child nor failed probes at 5s can confirm the restart.
        let prior = proxy_pid(&layout);
        let delay = tokio::time::sleep;
        let startup = async {
            delay(Duration::from_secs(1)).await;
            fs::write(&receipt, format!("failed {revision}")).unwrap();
            delay(Duration::from_secs(6)).await;
            fs::write(layout.pid_file(), "8\n").unwrap();
            delay(Duration::from_secs(6)).await;
            fs::write(&receipt, format!("8 {revision}")).unwrap();
        };
        let start = tokio::time::Instant::now();
        let ((), (observed, elapsed)) = tokio::join!(startup, async {
            let snapshot = wait_proxy_applied(&layout, &state, prior).await;
            (snapshot, start.elapsed())
        });
        assert_eq!(observed, ProxySnapshot::Applied);
        assert!(elapsed >= Duration::from_secs(13));
        assert_eq!(
            wait_proxy_applied(&layout, &state, Some(8)).await,
            ProxySnapshot::Pending
        );
        fs::write(&receipt, format!("failed {revision}")).unwrap();
        assert_eq!(
            wait_proxy_applied(&layout, &state, prior).await,
            ProxySnapshot::Failed
        );
        drop(lock);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rotating_log_rotates_and_preserves_tail_across_files() {
        let dir = std::env::temp_dir().join(format!("sbc-log-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let layout = Layout::in_dir(&dir);
        let log = RotatingLog::new(layout.log_file(), layout.rotated_log_file(), 1024);

        for i in 0..80 {
            log.write_line(&format!("line-{i:03}-abcdefghijklmnopqrstuvwxyz"))
                .unwrap();
        }
        assert!(layout.rotated_log_file().is_file());
        assert!(layout.log_file().is_file());

        let tail = read_log_tail(&layout, 5).unwrap();
        assert_eq!(tail.len(), 5);
        assert!(tail[4].starts_with("line-079"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backoff_and_jitter_stay_within_bounds() {
        assert_eq!(crash_backoff(0), Duration::from_secs(1));
        assert_eq!(crash_backoff(1), Duration::from_secs(2));
        assert_eq!(crash_backoff(4), Duration::from_secs(16));
        assert_eq!(crash_backoff(5), Duration::from_secs(30));
        assert_eq!(crash_backoff(20), Duration::from_secs(30));

        let base = Duration::from_secs(100);
        assert_eq!(apply_jitter(base, 10, 0), Duration::from_secs(90));
        assert_eq!(apply_jitter(base, 10, u16::MAX), Duration::from_secs(110));
    }

    #[test]
    fn initial_tick_accounts_for_offline_time_and_clock_changes() {
        let interval = Duration::from_secs(3600);
        let last = Some("2026-01-01T00:00:00Z");
        let then = 1_767_225_600;
        assert_eq!(initial_delay(None, interval, then), Duration::ZERO);
        assert_eq!(initial_delay(last, interval, then + 7200), Duration::ZERO);
        assert_eq!(
            initial_delay(last, interval, then + 900),
            Duration::from_secs(2700)
        );
        assert_eq!(initial_delay(last, interval, then - 30), interval);
    }

    #[tokio::test]
    async fn overdue_tasks_run_once_in_order_without_collision() {
        struct Recorder(tokio::sync::mpsc::UnboundedSender<&'static str>);
        impl MaintenanceRunner for Recorder {
            fn run_refresh(&self) -> Result<Tick, String> {
                self.0.send("refresh").unwrap();
                Ok(Tick::Done)
            }
            fn run_upgrade_check(&self) -> Result<Tick, String> {
                self.0.send("check").unwrap();
                Ok(Tick::Done)
            }
        }
        let dir = std::env::temp_dir().join(format!("sbc-catchup-{}", std::process::id()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (stop, shutdown) = watch::channel(false);
        let handle = tokio::spawn(run_maintenance(
            MaintenanceSchedules::default(),
            ClientState {
                last_refresh_at: Some("2000-01-01T00:00:00Z".into()),
                ..Default::default()
            },
            Arc::new(Recorder(tx)),
            RotatingLog::for_layout(&Layout::in_dir(&dir)),
            0,
            shutdown,
        ));
        for name in ["refresh", "check"] {
            let item = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap();
            assert_eq!(item, Some(name));
        }
        stop.send(true).unwrap();
        handle.await.unwrap();
        assert_eq!(rx.recv().await, None);
    }

    #[tokio::test]
    async fn supervisor_exits_immediately_in_off_mode_and_runs_timer_only_in_tun_mode() {
        let dir = std::env::temp_dir().join(format!("sbc-sup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let storage = ClientStorage::new(Layout::in_dir(&dir));

        // 1. Off mode returns immediately.
        let mut cfg = ClientConfig {
            capture_mode: CaptureMode::Off,
            ..ClientConfig::default()
        };
        storage.save_config(&cfg).unwrap();
        let (_tx, rx) = watch::channel(false);
        run_supervisor(&storage, SupervisorOptions::default(), rx)
            .await
            .unwrap();

        // 2. Tun mode runs timer-only without spawning a child and exits on shutdown signal.
        cfg.capture_mode = CaptureMode::Tun;
        storage.save_config(&cfg).unwrap();
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn({
            let st = storage.clone();
            async move { run_supervisor(&st, SupervisorOptions::default(), rx).await }
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        tx.send(true).unwrap();
        handle.await.unwrap().unwrap();
        assert!(!storage.layout().pid_file().exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn managed_proxy_switches_core_and_library_path_only_on_state_commit() {
        use crate::storage::AuthMode;
        use crate::store::tests::publish_fixture;

        let dir = std::env::temp_dir().join(format!("sbc-sup-switch-{}", std::process::id()));
        let storage = crate::state_machine::tests::seeded_storage(&dir);
        let layout = storage.layout();
        let mut cfg = storage.load_config().unwrap();
        cfg.capture_mode = CaptureMode::Proxy;
        cfg.auth_mode = AuthMode::Off;
        storage.save_config(&cfg).unwrap();
        let mut creds = storage.load_credentials().unwrap().unwrap();
        creds.clash_api_port = 0; // Never probe an actual controller.
        storage.save_credentials(&creds).unwrap();
        let mut state = storage.load_state().unwrap();

        let publish = |version| {
            let script = format!(
                r#"#!/bin/sh
if [ "$(uname)" = Linux ]; then test "$LD_LIBRARY_PATH" = "${{0%/*}}" || exit 1; fi
echo "{version}:$0" >> "$3/launches"
exec sleep 30
"#
            );
            publish_fixture(layout, script.as_bytes())
        };
        let old = publish("old");
        state.active_core = Some(old.clone());
        storage.save_state(&state).unwrap();
        let (tx, rx) = watch::channel(false);
        let supervisor = tokio::spawn({
            let storage = storage.clone();
            async move { run_supervisor(&storage, SupervisorOptions::default(), rx).await }
        });
        let launches = layout.data.join("launches");
        let wait_for = async |expected: usize| {
            for _ in 0..160 {
                let text = fs::read_to_string(&launches).unwrap_or_default();
                if text.lines().count() >= expected {
                    return text;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("supervisor did not launch {expected} children");
        };
        let first = wait_for(1).await;
        let next = publish("new");
        assert_eq!(
            first,
            format!(
                "old:{}\n",
                layout
                    .core_snapshot_binary(&old.content_id)
                    .unwrap()
                    .display()
            )
        );
        assert_eq!(fs::read_to_string(&launches).unwrap(), first);
        state.active_core = Some(next.clone());
        storage.save_state(&state).unwrap();
        let both = wait_for(2).await;
        tx.send(true).unwrap();
        supervisor.await.unwrap().unwrap();
        assert_eq!(
            both,
            format!(
                "{first}new:{}\n",
                layout
                    .core_snapshot_binary(&next.content_id)
                    .unwrap()
                    .display()
            )
        );
        crate::store::verify_core_snapshot(layout, &old).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    mod lifecycle {
        use super::*;
        use tokio::sync::mpsc;
        use tokio::time::timeout;

        // /proc retains a dead process until its parent actually reaps it.
        fn present(pid: u32) -> bool {
            PathBuf::from(format!("/proc/{pid}")).exists()
        }

        struct Guard(u32, mpsc::UnboundedSender<u32>);

        impl Drop for Guard {
            fn drop(&mut self) {
                assert!(!present(self.0), "guard dropped before child was reaped");
                self.1.send(self.0).unwrap();
            }
        }

        struct Hooks {
            attached: mpsc::UnboundedSender<(u32, Instant)>,
            dropped: mpsc::UnboundedSender<u32>,
            fail: bool,
        }

        impl ChildLifecycle for Hooks {
            fn configure_command(&self, cmd: &mut Command) {
                cmd.arg("30");
            }

            fn attach_child(&self, child: &tokio::process::Child) -> Result<Box<dyn Send>, String> {
                let pid = child.id().unwrap();
                self.attached.send((pid, Instant::now())).unwrap();
                if self.fail {
                    return Err("simulated attachment error".into());
                }
                Ok(Box::new(Guard(pid, self.dropped.clone())))
            }
        }

        async fn exercise(fail: bool) {
            let dir =
                std::env::temp_dir().join(format!("sbc-lifecycle-{}-{fail}", std::process::id()));
            let storage = ClientStorage::new(Layout::in_dir(&dir));
            storage
                .save_config(&ClientConfig {
                    capture_mode: CaptureMode::Proxy,
                    ..ClientConfig::default()
                })
                .unwrap();
            let (attached, mut attempts) = mpsc::unbounded_channel();
            let (dropped, mut drops) = mpsc::unbounded_channel();
            let opts = SupervisorOptions {
                binary_override: Some("/bin/sleep".into()),
                args_override: Some(vec![]),
                child_lifecycle: Arc::new(Hooks {
                    attached,
                    dropped,
                    fail,
                }),
                ..SupervisorOptions::default()
            };
            let (tx, rx) = watch::channel(false);
            let st = storage.clone();
            let task = tokio::spawn(async move { run_supervisor(&st, opts, rx).await });
            let (pid, started) = attempts.recv().await.unwrap();
            let file = storage.layout().pid_file();
            let last_pid = if fail {
                assert!(!file.exists());
                let (retry, when) = attempts.recv().await.unwrap();
                assert!(when.duration_since(started) >= crash_backoff(0));
                assert!(!present(pid));
                assert!(!file.exists());
                assert!(
                    !read_log_tail(storage.layout(), 20)
                        .unwrap()
                        .iter()
                        .any(|line| line.contains("started child pid="))
                );
                retry
            } else {
                assert_eq!(proxy_pid(storage.layout()), Some(pid));
                assert!(present(pid));
                assert!(drops.try_recv().is_err());
                pid
            };
            tx.send(true).unwrap();
            task.await.unwrap().unwrap();
            assert!(!present(last_pid));
            assert!(!file.exists());
            if !fail {
                assert_eq!(drops.recv().await, Some(pid));
            }
            fs::remove_dir_all(dir).unwrap();
        }

        #[tokio::test]
        async fn failed_attachment_reaps_and_backs_off_without_publishing_pid() {
            timeout(Duration::from_secs(10), exercise(true))
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn guard_survives_until_child_is_stopped() {
            timeout(Duration::from_secs(10), exercise(false))
                .await
                .unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_spawns_proxy_child_and_captures_stdout_into_log() {
        let dir = std::env::temp_dir().join(format!("sbc-sup-child-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let storage = ClientStorage::new(Layout::in_dir(&dir));
        let cfg = ClientConfig {
            capture_mode: CaptureMode::Proxy,
            ..ClientConfig::default()
        };
        storage.save_config(&cfg).unwrap();

        let (tx, rx) = watch::channel(false);
        let opts = SupervisorOptions {
            binary_override: Some(PathBuf::from("/bin/sh")),
            args_override: Some(vec![
                "-c".to_string(),
                "echo sbc-child-ready; exec sleep 5".to_string(),
            ]),
            ..SupervisorOptions::default()
        };
        let handle = tokio::spawn({
            let st = storage.clone();
            async move { run_supervisor(&st, opts, rx).await }
        });

        let mut saw_line = false;
        for _ in 0..30 {
            if let Ok(lines) = read_log_tail(storage.layout(), 20)
                && lines.iter().any(|l| l.contains("sbc-child-ready"))
            {
                saw_line = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tx.send(true).unwrap();
        handle.await.unwrap().unwrap();
        assert!(saw_line, "expected child stdout line in sing-box.log");
        assert!(!storage.layout().pid_file().exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
