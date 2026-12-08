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

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::watch;

use crate::paths::{Layout, ensure_private_dir, now_utc_rfc3339, remove_if_present};
use crate::storage::{CaptureMode, ClientStorage, UpgradeMode};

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
            let _ = remove_if_present(&self.rotated);
            let _ = fs::rename(&self.primary, &self.rotated);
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
    fn run_upgrade_check(&self, auto_apply: bool) -> Result<(), String>;
}

/// Default no-op maintenance callbacks for lightweight tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopMaintenance;

impl MaintenanceRunner for NoopMaintenance {
    fn run_refresh(&self) -> Result<(), String> {
        Ok(())
    }
    fn run_upgrade_check(&self, _auto_apply: bool) -> Result<(), String> {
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
}

impl Default for SupervisorOptions {
    fn default() -> Self {
        Self {
            binary_override: None,
            args_override: None,
            log: None,
            maintenance: Arc::new(NoopMaintenance),
            jitter_pct: 10,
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
        let auto_apply = config.schedules.upgrade_mode == UpgradeMode::Auto;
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
                        let res = tokio::task::spawn_blocking(move || m.run_upgrade_check(auto_apply)).await;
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
        #[allow(unsafe_code)]
        unsafe {
            // SAFETY: prctl(PR_SET_PDEATHSIG, SIGKILL) is async-signal-safe and ensures
            // sing-box exits immediately if the supervisor is terminated abruptly.
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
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
        let _win_job = attach_windows_job(&child, &log);

        if let Some(pid) = child.id() {
            let _ = fs::write(storage.layout().pid_file(), format!("{pid}\n"));
            log.write_event(&format!("started child pid={pid}"));
        }

        let stdout_task = child.stdout.take().map(|out| {
            let log_c = log.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(out).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = log_c.write_line(&line);
                }
            })
        });
        let stderr_task = child.stderr.take().map(|err_io| {
            let log_c = log.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(err_io).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = log_c.write_line(&line);
                }
            })
        });

        let exited_normally = tokio::select! {
            status = child.wait() => {
                match status {
                    Ok(s) => log.write_event(&format!("child exited with {s}")),
                    Err(e) => log.write_event(&format!("child wait error: {e}")),
                }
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
        Some((
            Duration::from_secs(config.schedules.upgrade_interval_secs),
            config.schedules.upgrade_mode == UpgradeMode::Auto,
        ))
    } else {
        None
    };

    let mut next_refresh =
        refresh_base.map(|b| tokio::time::Instant::now() + jittered_duration(b, jitter_pct));
    let mut next_upgrade =
        upgrade_base.map(|(b, _)| tokio::time::Instant::now() + jittered_duration(b, jitter_pct));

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
                        if let (Some(t), Some((base, auto_apply))) = (next_upgrade, upgrade_base)
                            && now >= t
                        {
                            let m = Arc::clone(&maintenance);
                            if let Ok(Err(err)) = tokio::task::spawn_blocking(move || m.run_upgrade_check(auto_apply)).await {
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

#[cfg(windows)]
fn attach_windows_job(
    child: &tokio::process::Child,
    log: &RotatingLog,
) -> Option<crate::win32::native::WindowsJobObject> {
    let job = match crate::win32::native::WindowsJobObject::new_kill_on_close() {
        Ok(j) => j,
        Err(err) => {
            log.write_event(&format!("win32 job object creation failed: {err}"));
            return None;
        }
    };
    if let Some(raw) = child.raw_handle()
        && let Err(err) = job.assign_process_handle(raw)
    {
        log.write_event(&format!("win32 job assign failed: {err}"));
    }
    Some(job)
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
        tx.send(true).unwrap();
        handle.await.unwrap().unwrap();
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
        tx.send(true).unwrap();
        handle.await.unwrap().unwrap();
        assert!(saw_line, "expected child stdout line in sing-box.log");
        assert!(!storage.layout().pid_file().exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
