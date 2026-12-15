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

use crate::paths::{FileLock, Layout, ensure_private_dir, now_utc_rfc3339, remove_if_present};
use crate::portal::{EnvelopeFetch, PortalClient};
use crate::storage::{CaptureMode, ClientStorage, PendingUpgrade, UpgradeMode};
use crate::trust::{SubscriptionLink, trusted_public_keys};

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

/// Maintenance callbacks invoked by `sbc run`'s jittered scheduler loops.
pub trait MaintenanceRunner: Send + Sync {
    fn run_refresh(&self) -> Result<(), String>;
    fn run_upgrade_check(&self) -> Result<(), String>;
}

/// Production maintenance runner backed by [`PortalClient`] and [`ClientStorage`].
///
/// Acquires a non-blocking exclusive lock (`FileLock::try_acquire`) so background ticks
/// never collide with interactive `sbc refresh`/`sbc upgrade`, persists `pending_upgrade`,
/// and sets `active_tun.tun_update_available = true` when updates are available while in TUN mode.
pub struct PortalMaintenanceRunner {
    pub storage: ClientStorage,
    pub portal: PortalClient,
    pub local_sbc_version: String,
    pub trusted_keys: Vec<String>,
}

impl PortalMaintenanceRunner {
    pub fn new(storage: ClientStorage, local_sbc_version: impl Into<String>) -> Self {
        Self {
            storage,
            portal: PortalClient::default(),
            local_sbc_version: local_sbc_version.into(),
            trusted_keys: trusted_public_keys()
                .into_iter()
                .map(str::to_string)
                .collect(),
        }
    }
}

impl MaintenanceRunner for PortalMaintenanceRunner {
    fn run_refresh(&self) -> Result<(), String> {
        let Some(_lock) = FileLock::try_acquire(&self.storage.layout().lock_file())? else {
            return Ok(());
        };
        let Some(creds) = self.storage.load_credentials()? else {
            return Ok(());
        };
        let link = SubscriptionLink::parse(creds.subscription_link.expose_secret())?;
        let mut state = self.storage.load_state()?;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("build maintenance runtime: {err}"))?;
        let (fetch_res, usage_res) = rt.block_on(async {
            let env_r = self
                .portal
                .fetch_envelope(&link, state.etag.as_deref(), &self.local_sbc_version)
                .await;
            let usage_r = self.portal.fetch_usage(&link).await;
            (env_r, usage_r)
        });

        let config = self.storage.load_config()?;
        if let Ok(Some(usage)) = usage_res {
            state.usage = Some(usage);
        }
        match fetch_res? {
            EnvelopeFetch::NotModified => {
                state.last_refresh_at = Some(now_utc_rfc3339());
                self.storage.save_state(&state)?;
            }
            EnvelopeFetch::Updated { envelope, etag } => {
                let mut candidate_state = state.clone();
                candidate_state.envelope = Some(*envelope);
                candidate_state.etag = etag;
                candidate_state.last_refresh_at = Some(now_utc_rfc3339());
                if let Some(tun) = candidate_state.active_tun.as_mut() {
                    tun.tun_update_available = true;
                }
                if config.capture_mode == CaptureMode::Proxy {
                    let rendered = self.storage.synthesize_config(
                        Layout::current_os(),
                        &config,
                        &creds,
                        &candidate_state,
                        false,
                        None,
                    )?;
                    self.storage.write_runtime_config(&rendered)?;
                }
                self.storage.save_state(&candidate_state)?;
            }
        }
        Ok(())
    }

    fn run_upgrade_check(&self) -> Result<(), String> {
        let Some(_lock) = FileLock::try_acquire(&self.storage.layout().lock_file())? else {
            return Ok(());
        };
        let Some(creds) = self.storage.load_credentials()? else {
            return Ok(());
        };
        let link = SubscriptionLink::parse(creds.subscription_link.expose_secret())?;
        let mut state = self.storage.load_state()?;
        let key_refs: Vec<&str> = self.trusted_keys.iter().map(String::as_str).collect();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("build maintenance runtime: {err}"))?;
        let manifest = rt.block_on(self.portal.fetch_verified_manifest(&link, &key_refs))?;

        let new_sbc = state
            .installed_sbc_version
            .as_deref()
            .is_some_and(|v| v != manifest.sbc_version)
            .then(|| manifest.sbc_version.clone());
        let new_sb = state
            .installed_sing_box_version
            .as_deref()
            .is_some_and(|v| v != manifest.sing_box_version)
            .then(|| manifest.sing_box_version.clone());

        if new_sbc.is_some() || new_sb.is_some() {
            state.pending_upgrade = Some(PendingUpgrade {
                sbc_version: new_sbc,
                sing_box_version: new_sb,
                checked_at: now_utc_rfc3339(),
            });
            if let Some(tun) = state.active_tun.as_mut() {
                tun.tun_update_available = true;
            }
        } else {
            state.pending_upgrade = None;
        }
        self.storage.save_state(&state)
    }
}

/// Default no-op maintenance callbacks for lightweight tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopMaintenance;

impl MaintenanceRunner for NoopMaintenance {
    fn run_refresh(&self) -> Result<(), String> {
        Ok(())
    }
    fn run_upgrade_check(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Runtime options for [`run_supervisor`].
pub struct SupervisorOptions {
    /// Override binary to supervise (defaults to `layout.sing_box_binary()`).
    pub binary_override: Option<PathBuf>,
    /// Override arguments passed to the supervised process (defaults to `["run", "-D", <data>, "-c", <runtime_cfg>]`).
    pub args_override: Option<Vec<String>>,
    /// Override rotating log writer.
    pub log: Option<RotatingLog>,
    /// Maintenance callbacks for jittered refresh/upgrade ticks.
    pub maintenance: Arc<dyn MaintenanceRunner>,
    /// Jitter percentage for timers (default 10%).
    pub jitter_pct: u8,
    /// Optional reload trigger restarting the supervised `sing-box` child immediately (zero backoff).
    pub reload: Option<Arc<tokio::sync::Notify>>,
}

impl Default for SupervisorOptions {
    fn default() -> Self {
        Self {
            binary_override: None,
            args_override: None,
            log: None,
            maintenance: Arc::new(NoopMaintenance),
            jitter_pct: 10,
            reload: None,
        }
    }
}

/// Run the thin `sbc run` user-space supervisor until `shutdown` fires or `CaptureMode::Off`.
pub async fn run_supervisor(
    storage: &ClientStorage,
    opts: SupervisorOptions,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    // A foreground supervisor has no service-manager identity. Keep ownership
    // through child backoff too; a free TCP port alone is not evidence of exit.
    let _supervisor = FileLock::try_acquire(&storage.layout().supervisor_lock())?
        .ok_or_else(|| "an sbc supervisor is already running or being reconfigured".to_string())?;
    let config = storage.load_config()?;
    let log = opts
        .log
        .unwrap_or_else(|| RotatingLog::for_layout(storage.layout()));

    match config.capture_mode {
        CaptureMode::Off => {
            log.write_event("capture mode is off; supervisor exiting cleanly");
            return Ok(());
        }
        CaptureMode::Tun => {
            log.write_event("starting supervisor in lightweight timer-only TUN mode");
            run_timer_only_loop(
                &config,
                opts.maintenance,
                &log,
                opts.jitter_pct,
                &mut shutdown,
            )
            .await;
            log.write_event("supervisor stopped (TUN timer mode)");
            return Ok(());
        }
        CaptureMode::Proxy => {
            log.write_event("starting supervisor in Proxy mode");
        }
    }

    // Spawn background jittered maintenance tasks tied to `shutdown`.
    let refresh_task = if config.schedules.refresh_enabled {
        let base = Duration::from_secs(config.schedules.refresh_interval_secs);
        let maint = Arc::clone(&opts.maintenance);
        let log_c = log.clone();
        let mut rx = shutdown.clone();
        let jitter = opts.jitter_pct;
        Some(tokio::spawn(async move {
            loop {
                let wait = jittered_duration(base, jitter);
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {
                        let m = Arc::clone(&maint);
                        let res = tokio::task::spawn_blocking(move || m.run_refresh()).await;
                        if let Ok(Err(err)) = res {
                            log_c.write_event(&format!("scheduled refresh failed: {err}"));
                        }
                    }
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                }
            }
        }))
    } else {
        None
    };

    let upgrade_task = if config.schedules.upgrade_mode != UpgradeMode::Off {
        let base = Duration::from_secs(config.schedules.upgrade_interval_secs);
        let maint = Arc::clone(&opts.maintenance);
        let log_c = log.clone();
        let mut rx = shutdown.clone();
        let jitter = opts.jitter_pct;
        Some(tokio::spawn(async move {
            loop {
                let wait = jittered_duration(base, jitter);
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {
                        let m = Arc::clone(&maint);
                        let res = tokio::task::spawn_blocking(move || m.run_upgrade_check()).await;
                        if let Ok(Err(err)) = res {
                            log_c.write_event(&format!("scheduled upgrade check failed: {err}"));
                        }
                    }
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                }
            }
        }))
    } else {
        None
    };

    let binary = opts
        .binary_override
        .unwrap_or_else(|| storage.layout().sing_box_binary());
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
        let started_at = Instant::now();
        let mut cmd = Command::new(&binary);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "linux")]
        cmd.env("LD_LIBRARY_PATH", storage.layout().bin_dir());
        #[cfg(target_os = "macos")]
        cmd.env("DYLD_LIBRARY_PATH", storage.layout().bin_dir());

        #[cfg(target_os = "linux")]
        #[allow(unsafe_code)]
        unsafe {
            let parent_pid = libc::getpid();
            // SAFETY: prctl(PR_SET_PDEATHSIG, SIGKILL) and getppid() are async-signal-safe;
            // checking getppid() != parent_pid closes the race if the supervisor exited before prctl.
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "supervisor exited before PR_SET_PDEATHSIG registration",
                    ));
                }
                Ok(())
            });
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                log.write_event(&format!("failed to spawn {}: {err}", binary.display()));
                let delay = crash_backoff(attempt);
                attempt = attempt.saturating_add(1);
                tokio::select! {
                    _ = tokio::time::sleep(delay) => continue,
                    _ = shutdown.changed() => break,
                }
            }
        };

        #[cfg(windows)]
        let _win_job = match attach_windows_job(&child) {
            Ok(job) => job,
            Err(err) => {
                log.write_event(&format!(
                    "failed to bind child to Win32 Job Object (terminating child): {err}"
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

        let reload_notify = opts.reload.clone();
        let mut reloaded = false;
        let exited_normally = tokio::select! {
            status = child.wait() => {
                match status {
                    Ok(s) => log.write_event(&format!("child exited with {s}")),
                    Err(e) => log.write_event(&format!("child wait error: {e}")),
                }
                true
            }
            _ = async {
                match &reload_notify {
                    Some(n) => n.notified().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                log.write_event("reload requested; restarting child with updated runtime");
                let _ = child.kill().await;
                let _ = child.wait().await;
                reloaded = true;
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
        if reloaded {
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

    if let Some(t) = refresh_task {
        t.abort();
    }
    if let Some(t) = upgrade_task {
        t.abort();
    }
    log.write_event("supervisor exited cleanly");
    Ok(())
}

async fn run_timer_only_loop(
    config: &crate::storage::ClientConfig,
    maintenance: Arc<dyn MaintenanceRunner>,
    log: &RotatingLog,
    jitter_pct: u8,
    shutdown: &mut watch::Receiver<bool>,
) {
    let refresh_base = if config.schedules.refresh_enabled {
        Some(Duration::from_secs(config.schedules.refresh_interval_secs))
    } else {
        None
    };
    let upgrade_base = if config.schedules.upgrade_mode != UpgradeMode::Off {
        Some(Duration::from_secs(config.schedules.upgrade_interval_secs))
    } else {
        None
    };

    let mut next_refresh =
        refresh_base.map(|b| tokio::time::Instant::now() + jittered_duration(b, jitter_pct));
    let mut next_upgrade =
        upgrade_base.map(|b| tokio::time::Instant::now() + jittered_duration(b, jitter_pct));

    loop {
        if *shutdown.borrow() {
            break;
        }
        let next_wakeup = match (next_refresh, next_upgrade) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        match next_wakeup {
            None => {
                let _ = shutdown.changed().await;
            }
            Some(deadline) => {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {
                        let now = tokio::time::Instant::now();
                        if let (Some(t), Some(base)) = (next_refresh, refresh_base)
                            && now >= t
                        {
                            let m = Arc::clone(&maintenance);
                            if let Ok(Err(err)) = tokio::task::spawn_blocking(move || m.run_refresh()).await {
                                log.write_event(&format!("TUN timer refresh failed: {err}"));
                            }
                            next_refresh = Some(tokio::time::Instant::now() + jittered_duration(base, jitter_pct));
                        }
                        if let (Some(t), Some(base)) = (next_upgrade, upgrade_base)
                            && now >= t
                        {
                            let m = Arc::clone(&maintenance);
                            if let Ok(Err(err)) = tokio::task::spawn_blocking(move || m.run_upgrade_check()).await {
                                log.write_event(&format!("TUN timer upgrade check failed: {err}"));
                            }
                            next_upgrade = Some(tokio::time::Instant::now() + jittered_duration(base, jitter_pct));
                        }
                    }
                    _ = shutdown.changed() => {}
                }
            }
        }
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

#[cfg(windows)]
fn attach_windows_job(
    child: &tokio::process::Child,
) -> Result<crate::win32::native::WindowsJobObject, String> {
    let job = crate::win32::native::WindowsJobObject::new_kill_on_close()?;
    let raw = child
        .raw_handle()
        .ok_or_else(|| "spawned child has no Win32 process handle".to_string())?;
    job.assign_process_handle(raw)?;
    Ok(job)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::ClientConfig;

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
        let notified = tx.send(true);
        handle.await.unwrap().unwrap();
        notified.unwrap();
        assert!(!storage.layout().pid_file().exists());

        let _ = fs::remove_dir_all(&dir);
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
        assert!(
            FileLock::try_acquire(&storage.layout().supervisor_lock())
                .unwrap()
                .is_none()
        );
        tx.send(true).unwrap();
        handle.await.unwrap().unwrap();
        assert!(
            FileLock::try_acquire(&storage.layout().supervisor_lock())
                .unwrap()
                .is_some()
        );
        assert!(saw_line, "expected child stdout line in sing-box.log");
        assert!(!storage.layout().pid_file().exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
