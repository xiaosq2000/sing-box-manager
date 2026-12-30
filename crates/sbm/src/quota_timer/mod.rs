//! Workstation systemd user timer for unattended quota sync.

mod systemd;
#[cfg(test)]
mod tests;
mod units;

use crate::config::{ServerSettings, is_sops_path, resolve_project_root};
use crate::notify;
use crate::quota_alert::{
    self, AlertState, default_alert_lock_path, default_alert_state_path,
    normalize_inventory_binding, read_alert_state_readonly,
};
use crate::quota_sync::{self, QuotaSyncOptions, SyncOutcome};
use serde::Serialize;
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use systemd::*;
pub use units::resolve_age_key_path;
use units::*;

pub const SERVICE_UNIT_NAME: &str = "sbm-quota-sync.service";
pub const TIMER_UNIT_NAME: &str = "sbm-quota-sync.timer";
pub const JOURNAL_HINT: &str = "journalctl --user -u sbm-quota-sync.service -n 10";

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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimerHealth {
    Healthy,
    Running,
    Warning,
    Failed,
    #[default]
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
            calendar: calendar_expr(interval),
            normalized_calendar_suffix: normalized_calendar_suffix(interval),
            required_freshness_secs: settings.provider_freshness_secs(),
            alerts_enabled: settings.effective_quota_sync_alerts().is_some(),
            inventory_path: inv,
        }
    }
}

#[derive(Debug, Default, Clone, Serialize)]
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

#[derive(Debug, Default, Clone, Serialize)]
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

#[derive(Debug, Default, Clone, Serialize)]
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

#[derive(Debug, Clone, Serialize)]
pub struct TimerUninstallReport {
    pub unit_dir: String,
    pub removed_service: bool,
    pub removed_timer: bool,
    pub purged_alert_state: bool,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct TimerCheckSummary {
    pub installed: bool,
    pub managed: bool,
    pub health: TimerHealth,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    pub drift_count: usize,
    pub issue_count: usize,
}

fn current_binary() -> Result<PathBuf, String> {
    let path = env::current_exe().map_err(|e| format!("resolve current sbm binary path: {e}"))?;
    Ok(path.canonicalize().unwrap_or(path))
}

fn inventory_path(config: Option<&Path>) -> Result<PathBuf, String> {
    ServerSettings::resolve_operator_config_path(
        config,
        &resolve_project_root(),
        &Default::default(),
    )
}

fn try_load_desired(config: Option<&Path>) -> Result<DesiredTimerConfig, String> {
    let path = inventory_path(config)?;
    let settings = if is_sops_path(&path)
        && let Ok(key) = resolve_age_key_path()
        && key.is_file()
    {
        ServerSettings::load_sops_with_isolated_age_key(&path, &key, None)
    } else {
        ServerSettings::load_file_with_dotenv(&path, &Default::default())
    }?;
    Ok(DesiredTimerConfig::from_settings(&settings))
}

struct InstallInputs<'a> {
    unit_dir: &'a Path,
    sbm_binary: &'a Path,
    inventory_path: &'a Path,
    age_key_path: &'a Path,
    adopt: bool,
    shell_has_inline_age_key: bool,
}

pub fn install(config_arg: Option<&Path>, adopt: bool) -> Result<TimerInstallReport, String> {
    install_with(
        &RealSystemdRunner,
        &InstallInputs {
            unit_dir: &default_user_unit_dir()?,
            sbm_binary: &current_binary()?,
            inventory_path: &inventory_path(config_arg)?,
            age_key_path: &resolve_age_key_path()?,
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

fn install_with(
    runner: &dyn SystemdRunner,
    inputs: &InstallInputs<'_>,
    test_email: impl FnOnce(
        &crate::config::EmailNotificationSettings,
    ) -> Result<(), notify::DeliveryError>,
    dry_run_sync: impl FnOnce(&ServerSettings) -> SyncOutcome,
) -> Result<TimerInstallReport, String> {
    check_systemd_user_reachable(runner)?;
    let dir = inputs.unit_dir;
    let sbm_bin_canon = inputs
        .sbm_binary
        .canonicalize()
        .unwrap_or_else(|_| inputs.sbm_binary.to_path_buf());
    validate_stable_sbm_binary(&sbm_bin_canon)?;
    let inv = inputs.inventory_path.display();
    let inv_canon = inputs
        .inventory_path
        .canonicalize()
        .map_err(|e| format!("cannot resolve inventory path {inv}: {e}"))?;
    if !is_sops_path(&inv_canon) {
        return Err(format!(
            "unattended timer requires a SOPS-encrypted inventory (.sops.yaml/.sops.yml), got {}",
            inv_canon.display()
        ));
    }
    validate_systemd_path("inventory path", &inv_canon)?;
    let age_key_canon = validate_age_key_file(inputs.age_key_path)?;

    let resolve = |name| {
        runner.resolve_binary(name).ok_or_else(|| {
            format!("cannot locate `{name}` binary on PATH; install it before installing the timer")
        })
    };
    let sops_binary = resolve("sops")?;
    let ssh_binary = resolve("ssh")?;
    let settings = ServerSettings::load_sops_with_isolated_age_key(
        &inv_canon,
        &age_key_canon,
        Some(&sops_binary),
    )?;
    settings.validate_operator()?;

    let missing_inline: Vec<_> = settings
        .nodes
        .iter()
        .filter(|(_, n)| n.provider.as_ref().is_some_and(|p| !p.has_inline_api_key()))
        .map(|(id, _)| id.as_str())
        .collect();
    if !missing_inline.is_empty() {
        return Err(format!(
            "unattended timer requires SOPS inline provider api_key on node(s): {} (api_key_env is disabled in unattended mode)",
            missing_inline.join(", ")
        ));
    }

    let timer = query_systemd_timer(runner)?;
    ensure_local_fragment(dir, TIMER_UNIT_NAME, timer.fragment_path.as_deref())?;
    let service = query_systemd_service(runner)?;
    ensure_local_fragment(dir, SERVICE_UNIT_NAME, service.fragment_path.as_deref())?;
    let adopted = if let UnitFilesState::Unmanaged { paths } = inspect_unit_files(dir)? {
        if !inputs.adopt {
            let list = paths.join(", ");
            return Err(format!(
                "refusing to overwrite existing unmanaged systemd unit(s): {list}; inspect them and re-run with `--adopt` to let sbm manage them"
            ));
        }
        true
    } else {
        false
    };
    let rendered = render_timer_units(&QuotaTimerUnitParams {
        interval: settings.quota_sync.interval,
        sbm_binary: sbm_bin_canon,
        inventory_path: inv_canon,
        age_key_path: age_key_canon,
        sops_binary,
        ssh_binary,
    })?;

    let email = settings
        .effective_quota_sync_alerts()
        .and(settings.notifications.email.as_ref());
    if let Some(cfg) = email {
        test_email(cfg).map_err(|err| format!(
            "SMTP preflight failed ({}): {}; fix notifications.email and verify with `sbm notify test`",
            err.kind, err.message
        ))?;
    }
    let required_freshness_secs = settings.provider_freshness_secs();
    let (portal_freshness_secs, drift) = match dry_run_sync(&settings) {
        SyncOutcome::Completed {
            portal_freshness_secs,
            freshness_drift,
            ..
        } => (portal_freshness_secs, freshness_drift),
        SyncOutcome::Failed { failure, .. } => {
            return Err(format!(
                "clean-environment dry-run preflight failed ({}): {}",
                failure.kind, failure.summary
            ));
        }
        SyncOutcome::Skipped(_) => {
            return Err("clean-environment dry-run preflight was skipped unexpectedly".into());
        }
    };
    if drift || portal_freshness_secs < required_freshness_secs {
        return Err(format!(
            "Portal freshness budget ({}m) is shorter than required {}m for quota_sync.interval {}; deploy updated Portal config (`sbm deploy`) before installing the timer",
            portal_freshness_secs / 60,
            required_freshness_secs / 60,
            settings.quota_sync.interval,
        ));
    }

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

    fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let service_path = dir.join(SERVICE_UNIT_NAME);
    let timer_path = dir.join(TIMER_UNIT_NAME);
    atomic_write_unit_file(&service_path, &rendered.service)?;
    atomic_write_unit_file(&timer_path, &rendered.timer)?;
    systemctl(runner, &["--user", "daemon-reload"])?;
    systemctl(runner, &["--user", "enable", "--now", TIMER_UNIT_NAME])?;

    Ok(TimerInstallReport {
        unit_dir: dir.display().to_string(),
        service_path: service_path.display().to_string(),
        timer_path: timer_path.display().to_string(),
        interval: settings.quota_sync.interval.to_string(),
        calendar: rendered.calendar,
        randomized_delay_secs: rendered.randomized_delay_secs,
        required_freshness_secs,
        portal_freshness_secs,
        alerts_enabled: email.is_some(),
        adopted,
        linger_enabled,
        warnings,
    })
}

pub fn status(config: Option<&Path>) -> TimerStatusReport {
    status_with(
        &RealSystemdRunner,
        default_user_unit_dir().ok().as_deref(),
        default_alert_state_path().ok().as_deref(),
        try_load_desired(config),
    )
}

fn status_with(
    runner: &dyn SystemdRunner,
    unit_dir: Option<&Path>,
    state_path: Option<&Path>,
    desired: Result<DesiredTimerConfig, String>,
) -> TimerStatusReport {
    let mut report = TimerStatusReport {
        unit_dir: unit_dir.map(|p| p.display().to_string()),
        journal_hint: JOURNAL_HINT,
        ..Default::default()
    };
    match desired {
        Ok(config) => report.desired = Some(config),
        Err(e) => report.inventory_error = Some(e),
    }
    if !runner.is_linux() {
        report.health = TimerHealth::Unsupported;
        report.systemd_error = Some("systemd --user timer is only supported on Linux".into());
        report.issues.push("not running on Linux".into());
        return report;
    }
    match state_path
        .ok_or_else(|| "unable to resolve alert state path".to_string())
        .and_then(read_alert_state_readonly)
    {
        Ok(state) => report.alert_state = state,
        Err(e) => report.alert_state_error = Some(e),
    }
    let files = unit_dir
        .ok_or_else(|| "unable to resolve systemd user unit directory".to_string())
        .and_then(inspect_unit_files);
    match files {
        Ok(UnitFilesState::NotInstalled) => {}
        Ok(UnitFilesState::Managed {
            metadata,
            service_exists,
            timer_exists,
        }) => {
            report.installed_metadata = Some(metadata);
            if !service_exists {
                report
                    .issues
                    .push(format!("missing managed {SERVICE_UNIT_NAME}"));
            }
            if !timer_exists {
                report
                    .issues
                    .push(format!("missing managed {TIMER_UNIT_NAME}"));
            }
        }
        Ok(UnitFilesState::Unmanaged { paths }) => {
            let list = paths.join(", ");
            report.issues.push(format!("unmanaged systemd unit(s) detected: {list} (run `sbm quota timer install --adopt` to take over)"));
        }
        Err(e) => report.issues.push(e),
    }
    report.managed = report.installed_metadata.is_some();
    report.linger_enabled = query_linger(runner);
    let query = || {
        check_systemd_user_reachable(runner)?;
        Ok((query_systemd_timer(runner)?, query_systemd_service(runner)?))
    };
    match query() {
        Err(e) => report.systemd_error = Some(e),
        Ok((timer, service)) => {
            if let Some(dir) = unit_dir {
                for (name, path) in [
                    (TIMER_UNIT_NAME, &timer.fragment_path),
                    (SERVICE_UNIT_NAME, &service.fragment_path),
                ] {
                    if let Err(e) = ensure_local_fragment(dir, name, path.as_deref()) {
                        report.managed = false;
                        report.issues.push(e);
                    }
                }
            }
            report.timer = Some(timer);
            report.service = Some(service);
        }
    }
    report.installed = report.managed || !report.issues.is_empty();
    if report.installed {
        report.assess();
    }
    report
}

impl TimerStatusReport {
    fn assess(&mut self) {
        let drift = &mut self.drift_reasons;
        let issues = &mut self.issues;
        if let (Some(des), Some(meta)) = (&self.desired, &self.installed_metadata) {
            let installed = meta.interval.as_deref().unwrap_or("unknown");
            if installed != des.interval {
                drift.push(format!(
                    "interval drift: installed {installed} vs inventory {}",
                    des.interval
                ));
            }
            if let Some(inv) = &meta.inventory_path
                && !des.inventory_path.is_empty()
                && inv != &des.inventory_path
            {
                drift.push("inventory path differs from installed unit".into());
            }
            if let Some(bin) = &meta.sbm_binary
                && let Ok(exe) = current_binary()
                && let Ok(current) = validate_stable_sbm_binary(&exe)
                && bin != current
            {
                drift.push("installed unit points to a different sbm binary".into());
            }
        }
        let mut failed = !self.managed || self.systemd_error.is_some();
        issues.extend(self.systemd_error.clone());
        if let Some(t) = &self.timer {
            if t.need_daemon_reload {
                drift.push(format!(
                    "{TIMER_UNIT_NAME} changed on disk (daemon-reload needed)"
                ));
            }
            if t.load_state != "loaded" {
                failed = true;
                issues.push(format!(
                    "{TIMER_UNIT_NAME} is not loaded (LoadState={})",
                    t.load_state
                ));
            } else if let Some(des) = &self.desired
                && !timers_calendar_matches_exact(
                    &t.timers_calendar,
                    &des.normalized_calendar_suffix,
                )
            {
                drift.push(format!(
                    "effective systemd OnCalendar differs from desired {} ({}) — check unit or drop-ins",
                    des.interval, des.calendar
                ));
            }
            if t.active_state != "active" {
                failed = true;
                issues.push(format!(
                    "{TIMER_UNIT_NAME} is not active (ActiveState={}, SubState={})",
                    t.active_state, t.sub_state
                ));
            }
            if t.unit_file_state != "enabled" {
                issues.push(format!(
                    "{TIMER_UNIT_NAME} is not enabled (UnitFileState={})",
                    t.unit_file_state
                ));
            }
        }
        let mut running = false;
        if let Some(s) = &self.service {
            running = s.active_state == "activating";
            if s.need_daemon_reload {
                drift.push(format!(
                    "{SERVICE_UNIT_NAME} changed on disk (daemon-reload needed)"
                ));
            }
            if !s.healthy {
                failed = true;
                let code = s
                    .exec_main_status
                    .map_or_else(|| "none".into(), |c| c.to_string());
                issues.push(format!(
                    "{SERVICE_UNIT_NAME} unhealthy (LoadState={}, ActiveState={}, Result={}, ExecMainStatus={code})",
                    s.load_state, s.active_state, s.result
                ));
            }
        }
        if self.linger_enabled == Some(false) {
            issues.push("systemd user linger is disabled (Linger=no)".into());
        }
        if let Some(err) = &self.alert_state_error {
            issues.push(format!("alert state unreadable: {err}"));
        }
        failed |= self.assess_alerts();
        self.health = if failed {
            TimerHealth::Failed
        } else if running {
            TimerHealth::Running
        } else if self.drift_reasons.is_empty() && self.issues.is_empty() {
            TimerHealth::Healthy
        } else {
            TimerHealth::Warning
        };
    }

    fn assess_alerts(&mut self) -> bool {
        let Some(st) = &self.alert_state else {
            return false;
        };
        let desired = self.desired.as_ref();
        let installed = self
            .installed_metadata
            .as_ref()
            .and_then(|m| m.inventory_path.as_deref());
        let expected = installed.or(desired
            .map(|d| d.inventory_path.as_str())
            .filter(|s| !s.is_empty()));
        let drift = &mut self.drift_reasons;
        if expected.is_some() && st.inventory_path.as_deref() != expected {
            self.alert_state_mismatched_inventory = true;
            drift.push(
                "persisted alert state belongs to a different inventory (will reset on next run)"
                    .into(),
            );
            return false;
        }
        if st.portal_freshness_drift {
            drift.push(
                "Portal freshness budget is shorter than workstation requirement (deploy Portal)"
                    .into(),
            );
        } else if let (Some(des), Some(fresh)) = (desired, st.last_portal_freshness_secs)
            && fresh < des.required_freshness_secs
        {
            drift.push(format!(
                "Portal freshness ({}m) < required {}m for {} interval (deploy Portal)",
                fresh / 60,
                des.required_freshness_secs / 60,
                des.interval
            ));
        }
        let failures = st.consecutive_failures;
        let busy = st.consecutive_busy;
        let issues = &mut self.issues;
        if failures > 0 {
            let kind = st.last_failure_kind.map_or("unknown", |k| k.as_str());
            issues.push(format!(
                "{failures} consecutive sync failure(s) (last kind: {kind})"
            ));
        }
        if busy > 0 {
            issues.push(format!("{busy} consecutive lock-busy skip(s)"));
        }
        if st.pending_recovery.is_some() {
            issues.push("recovery email pending delivery".into());
        }
        if let Some(kind) = st.last_delivery_error {
            issues.push(format!("last alert email delivery failed ({kind})"));
        }
        failures > 0
    }
}

pub fn run_now(config: Option<&Path>) -> Result<TimerRunReport, String> {
    let resolved = config.map(|p| inventory_path(Some(p))).transpose()?;
    run_now_with(
        &RealSystemdRunner,
        &default_user_unit_dir()?,
        default_alert_state_path().ok().as_deref(),
        normalize_inventory_binding(resolved.as_deref()).as_deref(),
        try_load_desired(config),
    )
}

fn run_now_with(
    runner: &dyn SystemdRunner,
    unit_dir: &Path,
    state_path: Option<&Path>,
    explicit_inventory: Option<&str>,
    desired: Result<DesiredTimerConfig, String>,
) -> Result<TimerRunReport, String> {
    check_systemd_user_reachable(runner)?;
    let metadata = match inspect_unit_files(unit_dir)? {
        UnitFilesState::Managed {
            metadata,
            service_exists: true,
            ..
        } => metadata,
        UnitFilesState::Unmanaged { paths } => {
            let list = paths.join(", ");
            return Err(format!(
                "refusing to trigger unmanaged unit(s): {list}; run `sbm quota timer install --adopt` first"
            ));
        }
        _ => {
            return Err(format!(
                "{SERVICE_UNIT_NAME} is not installed; run `sbm quota timer install` first"
            ));
        }
    };

    let svc = query_systemd_service(runner)?;
    ensure_local_fragment(unit_dir, SERVICE_UNIT_NAME, svc.fragment_path.as_deref())?;
    if svc.need_daemon_reload {
        return Err(format!(
            "{SERVICE_UNIT_NAME} changed on disk (NeedDaemonReload=yes); run `sbm quota timer install` or `systemctl --user daemon-reload` before triggering a run"
        ));
    }

    if let Some(req_inv) = explicit_inventory
        && metadata.inventory_path.as_deref() != Some(req_inv)
    {
        let inst_inv = metadata.inventory_path.as_deref().unwrap_or("unknown");
        return Err(format!(
            "installed timer is bound to {inst_inv}, not {req_inv}; run `sbm --config {req_inv} quota timer install` to switch inventories"
        ));
    }

    let out = runner.run(
        "systemctl",
        &["--user", "start", SERVICE_UNIT_NAME],
        SYSTEMCTL_RUN_TIMEOUT,
    )?;
    let status = status_with(runner, Some(unit_dir), state_path, desired);
    let service = status.service.as_ref();
    let completed = service.is_some_and(|s| s.healthy && s.active_state == "inactive");
    let installed = metadata.inventory_path.as_deref();
    let skipped_busy = out.success()
        && status.alert_state.as_ref().is_some_and(|st| {
            st.consecutive_busy > 0
                || (installed.is_some() && st.inventory_path.as_deref() != installed)
        });
    Ok(TimerRunReport {
        systemctl_exit_code: out.exit_code,
        service_exit_code: service.and_then(|s| s.exec_main_status),
        service_result: service.map(|s| s.result.clone()),
        skipped_busy,
        succeeded: out.success() && !skipped_busy && completed,
        status,
    })
}

pub fn uninstall(purge_state: bool) -> Result<TimerUninstallReport, String> {
    let dir = default_user_unit_dir()?;
    let purge = if purge_state {
        Some((default_alert_state_path()?, default_alert_lock_path()?))
    } else {
        None
    };
    uninstall_with(
        &RealSystemdRunner,
        &dir,
        purge.as_ref().map(|(s, l)| (s.as_path(), l.as_path())),
    )
}

fn uninstall_with(
    runner: &dyn SystemdRunner,
    dir: &Path,
    purge_paths: Option<(&Path, &Path)>,
) -> Result<TimerUninstallReport, String> {
    check_systemd_user_reachable(runner)?;
    let (removed_service, removed_timer) = match inspect_unit_files(dir)? {
        UnitFilesState::NotInstalled => (false, false),
        UnitFilesState::Unmanaged { paths } => {
            let list = paths.join(", ");
            return Err(format!(
                "refusing to remove unmanaged systemd unit(s): {list}"
            ));
        }
        UnitFilesState::Managed {
            service_exists,
            timer_exists,
            ..
        } => (service_exists, timer_exists),
    };
    let mut disable = false;
    let mut stop = false;
    if removed_timer {
        let t = query_systemd_timer(runner)?;
        ensure_local_fragment(dir, TIMER_UNIT_NAME, t.fragment_path.as_deref())?;
        disable = t.load_state != "not-found"
            || t.unit_file_state == "enabled"
            || t.active_state == "active";
    }
    if removed_service {
        let s = query_systemd_service(runner)?;
        ensure_local_fragment(dir, SERVICE_UNIT_NAME, s.fragment_path.as_deref())?;
        stop = s.load_state != "not-found" && s.active_state != "inactive";
    }
    if disable {
        systemctl(runner, &["--user", "disable", "--now", TIMER_UNIT_NAME])?;
    }
    if stop {
        systemctl(runner, &["--user", "stop", SERVICE_UNIT_NAME])?;
    }
    let units = [
        (SERVICE_UNIT_NAME, removed_service),
        (TIMER_UNIT_NAME, removed_timer),
    ];
    if removed_service || removed_timer {
        for (name, exists) in units {
            if exists {
                fs::remove_file(dir.join(name)).map_err(|e| format!("remove {name}: {e}"))?;
            }
        }
        systemctl(runner, &["--user", "daemon-reload"])?;
        for (name, exists) in units {
            if exists {
                let _ = systemctl(runner, &["--user", "reset-failed", name]);
            }
        }
    }
    let purged_alert_state = match purge_paths {
        Some((state, lock)) => quota_alert::purge_alert_state(state, lock)?,
        None => false,
    };
    Ok(TimerUninstallReport {
        unit_dir: dir.display().to_string(),
        removed_service,
        removed_timer,
        purged_alert_state,
    })
}

pub fn check_summary(settings: &ServerSettings) -> Option<TimerCheckSummary> {
    check_summary_with(
        &RealSystemdRunner,
        settings,
        default_user_unit_dir().ok().as_deref(),
        default_alert_state_path().ok().as_deref(),
    )
}

fn check_summary_with(
    runner: &dyn SystemdRunner,
    settings: &ServerSettings,
    unit_dir: Option<&Path>,
    state_path: Option<&Path>,
) -> Option<TimerCheckSummary> {
    if !runner.is_linux() {
        return None;
    }
    if let Some(dir) = unit_dir
        && matches!(inspect_unit_files(dir), Ok(UnitFilesState::NotInstalled))
    {
        return Some(TimerCheckSummary::default());
    }
    let desired = DesiredTimerConfig::from_settings(settings);
    let st = status_with(runner, unit_dir, state_path, Ok(desired));
    Some(TimerCheckSummary {
        installed: st.installed,
        managed: st.managed,
        health: st.health,
        interval: st.installed_metadata.and_then(|m| m.interval),
        drift_count: st.drift_reasons.len(),
        issue_count: st.issues.len(),
    })
}

pub fn local_health_warning(config_arg: Option<&Path>) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let unit_dir = default_user_unit_dir().ok()?;
    if matches!(
        inspect_unit_files(&unit_dir),
        Ok(UnitFilesState::NotInstalled)
    ) {
        return None;
    }
    let report = status(config_arg);

    if !report.installed || !matches!(report.health, TimerHealth::Warning | TimerHealth::Failed) {
        return None;
    }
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

pub fn local_interval_drift_notice(settings: &ServerSettings) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let unit_dir = default_user_unit_dir().ok()?;
    local_interval_drift_notice_in(&unit_dir, settings)
}

fn local_interval_drift_notice_in(unit_dir: &Path, settings: &ServerSettings) -> Option<String> {
    let UnitFilesState::Managed { metadata, .. } = inspect_unit_files(unit_dir).ok()? else {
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
