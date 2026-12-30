//! Workstation alerts acquire quota-sync-alert.lock only after quota-sync.lock is released.

use std::io::{ErrorKind, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::{env, fs};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::{EmailNotificationSettings, QuotaSyncAlertSettings, ServerSettings};
use crate::notify::{self, DeliveryError, DeliveryErrorKind, NotificationMessage};
use crate::operator::{atomic_write_private_0600, ensure_owned_private_dir_0700};
use crate::quota_sync::{
    QuotaSyncReport, SkipReason, SyncFailureKind, SyncOutcome, acquire_file_lock,
};

const ALERT_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_ALERT_STATE_BYTES: usize = 64 * 1024;
const BASE_DELIVERY_BACKOFF_SECS: i64 = 15 * 60;

/// Snapshot of a resolved incident waiting for recovery email delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRecovery {
    pub previous_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_failure_at: Option<i64>,
    pub recovered_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertState {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory_path: Option<String>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub consecutive_busy: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_failure_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_kind: Option<SyncFailureKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_alert_sent_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_recovery: Option<PendingRecovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_delivery_attempt_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_delivery_error: Option<DeliveryErrorKind>,
    #[serde(default)]
    pub consecutive_delivery_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_portal_freshness_secs: Option<i64>,
    #[serde(default)]
    pub portal_freshness_drift: bool,
}

impl Default for AlertState {
    fn default() -> Self {
        Self {
            schema_version: ALERT_STATE_SCHEMA_VERSION,
            inventory_path: None,
            consecutive_failures: 0,
            consecutive_busy: 0,
            first_failure_at: None,
            last_failure_at: None,
            last_failure_kind: None,
            last_failure_summary: None,
            last_success_at: None,
            last_alert_sent_at: None,
            pending_recovery: None,
            last_delivery_attempt_at: None,
            last_delivery_error: None,
            consecutive_delivery_failures: 0,
            last_portal_freshness_secs: None,
            portal_freshness_drift: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AlertAction {
    Failure { count: u32, since: i64 },
    Busy(u32),
    Recovery(PendingRecovery),
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertRunSummary {
    pub state_path: String,
    pub action: &'static str,
    pub email_sent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_error: Option<DeliveryErrorKind>,
    pub busy_starved: bool,
    pub superseded: bool,
    pub portal_freshness_drift: bool,
    pub consecutive_failures: u32,
    pub consecutive_busy: u32,
    pub pending_recovery: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_warning: Option<String>,
}

pub fn default_state_dir() -> Result<PathBuf, String> {
    default_state_dir_with(|k| env::var(k).ok())
}

fn default_state_dir_with(getenv: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    #[cfg(not(unix))]
    {
        getenv("LOCALAPPDATA")
            .or_else(|| getenv("APPDATA"))
            .filter(|v| !v.trim().is_empty())
            .map(|v| Path::new(v.trim()).join("sbm"))
            .ok_or_else(|| {
                "cannot resolve alert state directory: set LOCALAPPDATA or APPDATA".into()
            })
    }
    #[cfg(unix)]
    {
        for (key, suffix) in [("XDG_STATE_HOME", "sbm"), ("HOME", ".local/state/sbm")] {
            if let Some(dir) = getenv(key)
                && Path::new(dir.trim()).is_absolute()
            {
                return Ok(Path::new(dir.trim()).join(suffix));
            }
        }
        Err("cannot resolve alert state directory: set an absolute XDG_STATE_HOME or HOME".into())
    }
}

pub fn default_alert_state_path() -> Result<PathBuf, String> {
    Ok(default_state_dir()?.join("quota-sync-alert.json"))
}

pub fn default_alert_lock_path() -> Result<PathBuf, String> {
    Ok(default_state_dir()?.join("quota-sync-alert.lock"))
}

pub fn normalize_inventory_binding(path: Option<&Path>) -> Option<String> {
    let raw = path?;
    let canonical = fs::canonicalize(raw).unwrap_or_else(|_| raw.to_path_buf());
    Some(canonical.to_string_lossy().into_owned())
}

pub fn read_alert_state_readonly(path: &Path) -> Result<Option<AlertState>, String> {
    let name = path.display();
    let read_error = |e| format!("read alert state {name}: {e}");
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(read_error(e)),
    };
    if !file.metadata().map_err(read_error)?.is_file() {
        return Err(format!("alert state {name} is not a regular file"));
    }
    let mut bytes = Vec::new();
    let limit = MAX_ALERT_STATE_BYTES;
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if bytes.len() > limit {
        return Err(format!("alert state {name} exceeds {limit} bytes"));
    }
    let state: AlertState =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse alert state {name}: {e}"))?;
    let version = state.schema_version;
    if version != ALERT_STATE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported alert state schema_version {version} in {name}"
        ));
    }
    Ok(Some(state))
}

fn write_alert_state(path: &Path, state: &AlertState) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_owned_private_dir_0700(parent)?;
    }
    let body =
        serde_json::to_vec_pretty(state).map_err(|e| format!("serialize alert state: {e}"))?;
    let size = body.len();
    if size > MAX_ALERT_STATE_BYTES {
        return Err(format!(
            "refusing to write alert state exceeding {MAX_ALERT_STATE_BYTES} bytes ({size} bytes)"
        ));
    }
    atomic_write_private_0600(path, &body)
}

pub fn purge_alert_state(state_path: &Path, lock_path: &Path) -> Result<bool, String> {
    let _lock = acquire_file_lock(lock_path, "quota alert", true).map_err(|e| e.into_message())?;
    match fs::remove_file(state_path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("remove alert state {}: {e}", state_path.display())),
    }
}

fn busy_threshold(policy: &QuotaSyncAlertSettings) -> u32 {
    policy.failure_threshold.saturating_add(1).max(3)
}

fn delivery_backoff_secs(failures: u32, cooldown: i64) -> i64 {
    if failures == 0 {
        return 0;
    }
    let shift = (failures - 1).min(10);
    (BASE_DELIVERY_BACKOFF_SECS << shift).min(cooldown.max(BASE_DELIVERY_BACKOFF_SECS))
}

fn delivery_backoff_ready(state: &AlertState, cooldown: i64, now: i64) -> bool {
    let delay = delivery_backoff_secs(state.consecutive_delivery_failures, cooldown);
    delay == 0
        || state
            .last_delivery_attempt_at
            .is_none_or(|last| now.saturating_sub(last) >= delay)
}

fn plan_transition(
    prev: &AlertState,
    outcome: &SyncOutcome,
    policy: Option<&QuotaSyncAlertSettings>,
    inventory_id: Option<&str>,
    now: i64,
) -> (AlertState, Option<AlertAction>) {
    let switching = inventory_id.is_some()
        && prev.inventory_path.is_some()
        && prev.inventory_path.as_deref() != inventory_id;
    let mut state = if switching {
        // Contention and local setup errors don't establish a new fleet binding.
        if matches!(outcome, SyncOutcome::Skipped(SkipReason::Busy))
            || matches!(outcome, SyncOutcome::Failed { report: None, failure, .. }
                if failure.kind == SyncFailureKind::Internal)
        {
            return (prev.clone(), None);
        }
        AlertState::default()
    } else {
        prev.clone()
    };
    if state.inventory_path.is_none() {
        state.inventory_path = inventory_id.map(str::to_owned);
    }

    let can_send = policy.is_some();
    let policy = policy.cloned().unwrap_or_default();
    let cooldown = policy.cooldown.secs() as i64;
    let delivery_ready = can_send && delivery_backoff_ready(&state, cooldown, now);
    let incident_due = delivery_ready
        && state
            .last_alert_sent_at
            .is_none_or(|sent| now.saturating_sub(sent) >= cooldown);

    let action = match outcome {
        SyncOutcome::Completed {
            portal_freshness_secs,
            freshness_drift,
            ..
        } => {
            if !can_send || !policy.notify_recovery {
                state.pending_recovery = None;
            } else if state.last_alert_sent_at.is_some() {
                state.pending_recovery.get_or_insert(PendingRecovery {
                    previous_failures: state.consecutive_failures,
                    first_failure_at: state.first_failure_at,
                    recovered_at: now,
                });
            }
            state.consecutive_failures = 0;
            state.consecutive_busy = 0;
            state.first_failure_at = None;
            state.last_failure_at = None;
            state.last_failure_kind = None;
            state.last_failure_summary = None;
            state.last_alert_sent_at = None;
            state.last_success_at = Some(now);
            state.last_portal_freshness_secs = Some(*portal_freshness_secs);
            state.portal_freshness_drift = *freshness_drift;
            state
                .pending_recovery
                .filter(|_| delivery_ready)
                .map(AlertAction::Recovery)
        }
        SyncOutcome::Failed {
            failure,
            portal_freshness_secs,
            freshness_drift,
            ..
        } => {
            if let Some(freshness) = portal_freshness_secs {
                state.last_portal_freshness_secs = Some(*freshness);
                state.portal_freshness_drift = *freshness_drift;
            }
            state.consecutive_busy = 0;
            let count = state.consecutive_failures.saturating_add(1);
            state.consecutive_failures = count;
            let since = *state.first_failure_at.get_or_insert(now);
            state.last_failure_at = Some(now);
            state.last_failure_kind = Some(failure.kind);
            state.last_failure_summary = Some(failure.kind.safe_alert_description().into());
            state.pending_recovery = None;
            (incident_due && count >= policy.failure_threshold)
                .then_some(AlertAction::Failure { count, since })
        }
        SyncOutcome::Skipped(SkipReason::Busy) => {
            state.consecutive_busy = state.consecutive_busy.saturating_add(1);
            (incident_due && state.consecutive_busy >= busy_threshold(&policy))
                .then_some(AlertAction::Busy(state.consecutive_busy))
        }
    };
    (state, action)
}

fn apply_delivery_result(
    state: &mut AlertState,
    action: &AlertAction,
    result: Result<(), DeliveryErrorKind>,
    now: i64,
) {
    state.last_delivery_attempt_at = Some(now);
    state.last_delivery_error = result.err();
    if result.is_err() {
        state.consecutive_delivery_failures = state.consecutive_delivery_failures.saturating_add(1);
        return;
    }
    state.consecutive_delivery_failures = 0;
    match action {
        AlertAction::Recovery(_) => state.pending_recovery = None,
        _ => state.last_alert_sent_at = Some(now),
    }
}

fn site_label(s: &ServerSettings) -> &str {
    let host = s.portal.host.trim();
    if !host.is_empty() && host.parse::<IpAddr>().is_err() {
        host
    } else {
        s.portal_node_id()
    }
}

fn format_timestamp_dual(unix: i64, timezone: &str) -> String {
    let Some(utc) = DateTime::<Utc>::from_timestamp(unix, 0) else {
        return format!("{unix} (unix)");
    };
    let utc_str = utc.format("%Y-%m-%d %H:%M:%S UTC");
    if let Ok(tz) = timezone.parse::<chrono_tz::Tz>() {
        let local = utc.with_timezone(&tz);
        format!("{} ({utc_str})", local.format("%Y-%m-%d %H:%M:%S %Z"))
    } else {
        utc_str.to_string()
    }
}

fn format_duration_human(secs: i64) -> String {
    let secs = secs.max(0);
    match (secs / 3600, secs / 60 % 60) {
        (0, 0) => format!("{secs}s"),
        (0, mins) => format!("{mins}m"),
        (hours, mins) => format!("{hours}h {mins}m"),
    }
}

fn format_report_table(report: &QuotaSyncReport) -> String {
    let mut out = String::from(
        "\nNode          Role    Provider      Ingest         Sync                   Detail\n\
         ------------  ------  ------------  -------------  ---------------------  ------\n",
    );
    for row in &report.nodes {
        let name = row.provider.as_deref().unwrap_or("-");
        let provider = format!("{name} ({})", row.provider_status);
        // Only static drift reasons and allowlisted statuses belong in email.
        let detail = match (row.provider_status, row.ingest_action, row.sync_action) {
            _ if !row.drift_reasons.is_empty() => row.drift_reasons.join(", "),
            _ if row.error.is_none() => "-".into(),
            ("error", _, _) => "provider_error".into(),
            (_, "error", _) => "ingest_error".into(),
            (_, _, "error") => "sync_error".into(),
            _ => "failed".into(),
        };
        out.push_str(&format!(
            "{:<12}  {:<6}  {:<12}  {:<13}  {:<21}  {}\n",
            row.node_id, row.role, provider, row.ingest_action, row.sync_action, detail
        ));
    }
    out
}

pub fn format_test_email(s: &ServerSettings, now: DateTime<Utc>) -> NotificationMessage {
    let site = site_label(s);
    let ts = format_timestamp_dual(now.timestamp(), &s.traffic_stats.timezone);
    NotificationMessage {
        subject: format!("[sbm] Test notification — {site}"),
        body: format!(
            "This is a test notification from sing-box-manager (sbm).\n\n\
             Site:        {site}\nPortal node: {}\nSent at:     {ts}\n\
             Interval:    {} (freshness budget {}m)\n\n\
             If you received this message, SMTP delivery from your workstation is working.\n",
            s.portal_node_id(),
            s.quota_sync.interval,
            s.provider_freshness_secs() / 60,
        ),
    }
}

fn format_alert_email(
    s: &ServerSettings,
    action: &AlertAction,
    outcome: &SyncOutcome,
    now: i64,
) -> NotificationMessage {
    let site = site_label(s);
    let node = s.portal_node_id();
    let timestamp = |at| format_timestamp_dual(at, &s.traffic_stats.timezone);
    let ts = timestamp(now);
    let (subject, body) = match action {
        AlertAction::Failure { count, since } => {
            let first = timestamp(*since);
            let duration = format_duration_human(now.saturating_sub(*since));
            let (kind, summary, table) = match outcome {
                SyncOutcome::Failed {
                    failure, report, ..
                } => (
                    failure.kind.as_str(),
                    failure.kind.safe_alert_description(),
                    report.as_ref().map(format_report_table).unwrap_or_default(),
                ),
                _ => ("unknown", "quota sync failed", String::new()),
            };
            (
                format!("[sbm] Quota sync failed ({count} consecutive) — {site}"),
                format!(
                    "Unattended quota sync has failed {count} consecutive time(s).\n\n\
                     Site:          {site}\nPortal node:   {node}\n\
                     Failure kind:  {kind}\nSummary:       {summary}\n\
                     First failure: {first} ({duration} ago)\nLast attempt:  {ts}\n{table}\n\
                     Recommended checks on the operator workstation:\n\
                     - sbm quota timer status\n\
                     - sbm quota sync --dry-run\n\
                     - sbm billing\n\
                     - sbm quota timer run   (after fixing, to verify and clear alert state)\n"
                ),
            )
        }
        AlertAction::Busy(count) => (
            format!("[sbm] Quota sync blocked by lock ({count} consecutive) — {site}"),
            format!(
                "Unattended quota sync could not acquire quota-sync.lock for {count} consecutive run(s).\n\
                 Another sbm quota sync process may be hung on the operator workstation.\n\n\
                 Site:        {site}\nPortal node: {node}\nObserved at: {ts}\n\n\
                 Recommended checks on the operator workstation:\n\
                 - sbm quota timer status\n\
                 - ps -ef | grep sbm\n\
                 - sbm quota timer run   (after clearing the stuck process)\n"
            ),
        ),
        AlertAction::Recovery(snap) => {
            let recovered = timestamp(snap.recovered_at);
            let outage = snap
                .first_failure_at
                .map(|start| format_duration_human(snap.recovered_at.saturating_sub(start)))
                .unwrap_or_else(|| "unknown".into());
            let prior = match snap.previous_failures {
                0 => format!("duration {outage}"),
                n => format!("{n} consecutive failure(s), duration {outage}"),
            };
            (
                format!("[sbm] Quota sync recovered — {site}"),
                format!(
                    "Quota sync completed successfully.\n\n\
                     Site:           {site}\nPortal node:    {node}\n\
                     Recovered at:   {recovered}\nPrior incident: {prior}\n\n\
                     Verify live enforcement if needed with `sbm quota status`.\n"
                ),
            )
        }
    };
    NotificationMessage { subject, body }
}

pub fn record_and_notify(
    s: &ServerSettings,
    outcome: &SyncOutcome,
    inventory_path: Option<&Path>,
    state_path: Option<&Path>,
    lock_path: Option<&Path>,
) -> Result<AlertRunSummary, String> {
    let state_path = state_path.map_or_else(default_alert_state_path, |p| Ok(p.to_owned()))?;
    let lock_path = lock_path.map_or_else(default_alert_lock_path, |p| Ok(p.to_owned()))?;
    record_and_notify_with(
        s,
        outcome,
        inventory_path,
        &state_path,
        &lock_path,
        || Utc::now().timestamp(),
        notify::send_email,
    )
}

fn record_and_notify_with(
    s: &ServerSettings,
    outcome: &SyncOutcome,
    inventory_path: Option<&Path>,
    state_path: &Path,
    lock_path: &Path,
    clock: impl FnOnce() -> i64,
    deliver: impl FnOnce(&EmailNotificationSettings, &NotificationMessage) -> Result<(), DeliveryError>,
) -> Result<AlertRunSummary, String> {
    let _lock = acquire_file_lock(lock_path, "quota alert", true).map_err(|e| e.into_message())?;
    let now = clock();
    let (prev, state_warning) = match read_alert_state_readonly(state_path) {
        Ok(state) => (state.unwrap_or_default(), None),
        Err(err) => (
            AlertState::default(),
            Some(format!("reset unreadable alert state: {err}")),
        ),
    };
    let binding = normalize_inventory_binding(inventory_path);
    let policy = s.effective_quota_sync_alerts();
    let (mut state, action) =
        plan_transition(&prev, outcome, policy.as_ref(), binding.as_deref(), now);
    let (email_sent, delivery_error) =
        if let (Some(action), Some(email)) = (&action, &s.notifications.email) {
            let msg = format_alert_email(s, action, outcome, now);
            let result = deliver(email, &msg).map_err(|err| {
                eprintln!("sbm quota alert email failed ({}): {err}", err.kind);
                err.kind
            });
            apply_delivery_result(&mut state, action, result, now);
            (result.is_ok(), result.err())
        } else {
            (false, None)
        };

    let bound = binding.is_none() || state.inventory_path == binding;
    if bound {
        write_alert_state(state_path, &state)?;
    }
    Ok(AlertRunSummary {
        state_path: state_path.display().to_string(),
        action: match action {
            Some(AlertAction::Failure { .. }) => "failure_alert",
            Some(AlertAction::Busy(_)) => "busy_alert",
            Some(AlertAction::Recovery(_)) => "recovery_alert",
            None => "none",
        },
        email_sent,
        delivery_error,
        busy_starved: bound
            && state.consecutive_busy >= busy_threshold(&policy.unwrap_or_default()),
        superseded: false,
        portal_freshness_drift: state.portal_freshness_drift,
        consecutive_failures: state.consecutive_failures,
        consecutive_busy: state.consecutive_busy,
        pending_recovery: state.pending_recovery.is_some(),
        state_warning,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AlertCooldown, EmailNotificationSettings, QuotaSyncAlertSettings};
    use crate::quota_sync::{QuotaSyncNodeReport, SyncFailure};
    use sbm_model::Secret;
    use std::path::PathBuf;

    fn sample_settings(host: &str) -> ServerSettings {
        let mut s = ServerSettings::load_from_yaml_str(
            &format!(
                "sing_box_version: 1.14.10\nportal:\n  node: main\n  host: {host}\n  https:\n    mode: off\nnodes:\n  main:\n    host: {host}\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
            ),
            "fixture.yaml",
            None,
        )
        .unwrap();
        s.notifications.email = Some(EmailNotificationSettings {
            host: "smtp.gmail.com".into(),
            port: Some(465),
            tls: None,
            username: "op@gmail.com".into(),
            password: Secret::new("SENTINEL-SMTP-PASS".into()),
            from: Some("op@gmail.com".into()),
            to: vec!["admin@um.edu.mo".into()],
        });
        s
    }

    fn failed_outcome(kind: SyncFailureKind, summary: &str) -> SyncOutcome {
        SyncOutcome::Failed {
            failure: SyncFailure {
                kind,
                summary: summary.into(),
            },
            report: None,
            portal_freshness_secs: Some(2700),
            freshness_drift: false,
        }
    }

    fn ok_outcome(freshness: i64) -> SyncOutcome {
        SyncOutcome::Completed {
            report: QuotaSyncReport {
                schema_version: 1,
                dry_run: false,
                observed_at: "2026-12-28T00:00:00Z".into(),
                required_freshness_secs: 2700,
                portal_freshness_secs: freshness,
                freshness_drift: freshness < 2700,
                nodes: vec![],
            },
            portal_freshness_secs: freshness,
            freshness_drift: freshness < 2700,
        }
    }

    #[test]
    fn threshold_cooldown_recovery_and_pending_recovery_transitions() {
        let policy = QuotaSyncAlertSettings {
            enabled: true,
            failure_threshold: 2,
            cooldown: AlertCooldown::from_secs(6 * 3600).unwrap(),
            notify_recovery: true,
        };
        let inv = Some("/etc/inv.sops.yaml");
        let step = |state: &AlertState, outcome: &SyncOutcome, now| {
            plan_transition(state, outcome, Some(&policy), inv, now)
        };
        let down = failed_outcome(SyncFailureKind::PortalTransport, "down");
        let edge = failed_outcome(SyncFailureKind::NodeSync, "edge");
        let ok = ok_outcome(5400);

        let (st, action) = step(&AlertState::default(), &down, 1000);
        assert!(action.is_none());
        assert_eq!(st.consecutive_failures, 1);
        let (st, action) = step(&st, &ok, 1900);
        assert!(action.is_none());
        assert_eq!(st.consecutive_failures, 0);
        assert_eq!(st.last_portal_freshness_secs, Some(5400));

        let (st, _) = step(&st, &down, 2000);
        let (mut st, action) = step(&st, &down, 2900);
        let alert = action.expect("alert at threshold");
        assert_eq!(
            alert,
            AlertAction::Failure {
                count: 2,
                since: 2000,
            }
        );
        apply_delivery_result(&mut st, &alert, Err(DeliveryErrorKind::Auth), 2900);
        assert!(st.last_alert_sent_at.is_none());
        assert_eq!(st.consecutive_delivery_failures, 1);

        let (st, action) = step(&st, &down, 3200);
        assert!(action.is_none());
        let (mut st, action) = step(&st, &down, 3800);
        apply_delivery_result(
            &mut st,
            &action.expect("retry after 15m backoff"),
            Ok(()),
            3800,
        );
        assert_eq!(st.last_alert_sent_at, Some(3800));
        assert_eq!(st.consecutive_delivery_failures, 0);

        let (st, action) = step(&st, &edge, 3800 + 3600);
        assert!(action.is_none());
        let repeat = 3800 + 6 * 3600;
        let (mut st, action) = step(&st, &edge, repeat);
        apply_delivery_result(
            &mut st,
            &action.expect("repeat after cooldown"),
            Ok(()),
            repeat,
        );

        // Recovery bypasses incident cooldown but retries with the original snapshot.
        let recovered = repeat + 3600;
        let (mut st, action) = step(&st, &ok, recovered);
        let recovery = action.expect("recovery email");
        let snap = PendingRecovery {
            previous_failures: 6,
            first_failure_at: Some(2000),
            recovered_at: recovered,
        };
        assert_eq!(recovery, AlertAction::Recovery(snap));
        assert_eq!(st.consecutive_failures, 0);
        apply_delivery_result(
            &mut st,
            &recovery,
            Err(DeliveryErrorKind::Connect),
            recovered,
        );
        assert_eq!(st.pending_recovery.as_ref(), Some(&snap));
        let (st, action) = step(&st, &ok, recovered + 899);
        assert!(action.is_none());
        let (mut st, action) = step(&st, &ok, recovered + 900);
        assert_eq!(action.as_ref(), Some(&recovery));
        apply_delivery_result(
            &mut st,
            &recovery,
            Err(DeliveryErrorKind::Connect),
            recovered + 900,
        );
        let (st, action) = step(&st, &ok, recovered + 2699);
        assert!(action.is_none());
        let retry = recovered + 2700;
        let (mut st, action) = step(&st, &ok, retry);
        assert_eq!(action.as_ref(), Some(&recovery));
        let s = sample_settings("vpn.example.com");
        let msg = format_alert_email(&s, &recovery, &ok, retry);
        assert!(msg.body.contains("6 consecutive failure(s)"));
        assert!(!msg.body.contains("duration unknown"));
        assert!(
            msg.body
                .contains(&format_timestamp_dual(recovered, &s.traffic_stats.timezone))
        );

        let (silent, action) = plan_transition(&st, &down, None, inv, retry);
        assert!(action.is_none());
        assert_eq!(silent.consecutive_failures, 1);
        assert!(silent.pending_recovery.is_none());
        let (failed, action) = step(&st, &down, retry);
        assert!(failed.pending_recovery.is_none());
        assert!(action.is_none());
        let disabled = QuotaSyncAlertSettings {
            notify_recovery: false,
            ..policy
        };
        let (clean, action) = plan_transition(&st, &ok, Some(&disabled), inv, retry);
        assert!(clean.pending_recovery.is_none() && action.is_none());
        apply_delivery_result(&mut st, &recovery, Ok(()), retry);
        assert!(st.pending_recovery.is_none());
    }

    #[test]
    fn busy_starvation_alerts_inventory_change_resets_and_clock_rewind_is_safe() {
        let policy = QuotaSyncAlertSettings::default();
        let inv_a = Some("/etc/sbm/a.sops.yaml");
        let inv_b = Some("/etc/sbm/b.sops.yaml");
        let busy = SyncOutcome::Skipped(SkipReason::Busy);
        let skip = |st: &AlertState, now| plan_transition(st, &busy, Some(&policy), inv_a, now);
        let (st, action) = skip(&AlertState::default(), 1000);
        assert!(action.is_none());
        let (st, action) = skip(&st, 2000);
        assert!(action.is_none());
        let (mut st, action) = skip(&st, 3000);
        assert_eq!(action, Some(AlertAction::Busy(3)));
        apply_delivery_result(&mut st, &action.unwrap(), Ok(()), 3000);
        let (_, action) = skip(&st, 2000);
        assert!(action.is_none());

        let (switched, action) = plan_transition(
            &st,
            &failed_outcome(SyncFailureKind::PortalTransport, "err"),
            Some(&policy),
            inv_b,
            4000,
        );
        assert_eq!(switched.inventory_path.as_deref(), inv_b);
        assert_eq!(switched.consecutive_busy, 0);
        assert_eq!(switched.consecutive_failures, 1);
        assert!(switched.last_alert_sent_at.is_none() && action.is_none());
    }

    #[test]
    fn email_formatting_redacts_secrets_and_falls_back_from_bare_ip_host() {
        let s_domain = sample_settings("vpn.example.com");
        let report = QuotaSyncReport {
            schema_version: 1,
            dry_run: false,
            observed_at: "2026-12-28T00:00:00Z".into(),
            required_freshness_secs: 2700,
            portal_freshness_secs: 2700,
            freshness_drift: false,
            nodes: vec![QuotaSyncNodeReport {
                node_id: "edge-hk".into(),
                name: "Secret Display Name".into(),
                role: "edge",
                provider: Some("kiwivm".into()),
                provider_status: "error",
                used_bytes: Some(123456),
                plan_total_bytes: Some(999999),
                next_reset_at: Some("2027-01-01T00:00:00Z".into()),
                ingest_action: "skipped",
                sync_action: "error",
                drift_reasons: vec![],
                error: Some("raw root@198.51.100.10 -p 2222 SENTINEL-SSH-LEAK".into()),
            }],
        };
        let outcome = SyncOutcome::Failed {
            failure: SyncFailure {
                kind: SyncFailureKind::NodeSync,
                summary: "raw /secret/remote/root root@198.51.100.10 -p 2222".into(),
            },
            report: Some(report),
            portal_freshness_secs: Some(2700),
            freshness_drift: false,
        };
        let msg = format_alert_email(
            &s_domain,
            &AlertAction::Failure {
                count: 2,
                since: 1_766_900_000,
            },
            &outcome,
            1_766_901_800,
        );
        assert_eq!(
            msg.subject,
            "[sbm] Quota sync failed (2 consecutive) — vpn.example.com"
        );
        let first = format_timestamp_dual(1_766_900_000, &s_domain.traffic_stats.timezone);
        let last = format_timestamp_dual(1_766_901_800, &s_domain.traffic_stats.timezone);
        assert_eq!(
            msg.body,
            format!(
                "Unattended quota sync has failed 2 consecutive time(s).\n\n\
             Site:          vpn.example.com\n\
             Portal node:   main\n\
             Failure kind:  node_sync\n\
             Summary:       one or more nodes failed during quota sync; inspect node status table below\n\
             First failure: {first} (30m ago)\n\
             Last attempt:  {last}\n\n\
             Node          Role    Provider      Ingest         Sync                   Detail\n\
             ------------  ------  ------------  -------------  ---------------------  ------\n\
             edge-hk       edge    kiwivm (error)  skipped        error                  provider_error\n\n\
             Recommended checks on the operator workstation:\n\
             - sbm quota timer status\n\
             - sbm quota sync --dry-run\n\
             - sbm billing\n\
             - sbm quota timer run   (after fixing, to verify and clear alert state)\n"
            )
        );
        for forbidden in [
            "SENTINEL-SMTP-PASS",
            "SENTINEL-SSH-LEAK",
            "198.51.100.10",
            "198.51.100.1",
            "/secret/remote/root",
            "Secret Display Name",
            "123456",
        ] {
            assert!(
                !msg.body.contains(forbidden) && !msg.subject.contains(forbidden),
                "{forbidden}"
            );
        }

        // Bare IP portal.host falls back to portal_node_id in subject and body.
        let s_ip = sample_settings("198.51.100.1");
        let ip_msg = format_test_email(&s_ip, Utc::now());
        assert!(!ip_msg.subject.contains("198.51.100.1"));
        assert!(!ip_msg.body.contains("198.51.100.1"));
        assert!(ip_msg.subject.contains("main"));
    }

    #[test]
    fn record_and_notify_persists_state_handles_corrupt_json_and_purges() {
        let dir = env::temp_dir().join(format!(
            "sbm-alert-state-{}",
            crate::config::generate_hex_secret(8).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state/quota-sync-alert.json");
        let lock_path = dir.join("state/quota-sync-alert.lock");
        let inv = PathBuf::from("/tmp/fixture.sops.yaml");
        let s = sample_settings("vpn.example.com");

        // Corrupt state file produces a warning and recovers cleanly.
        fs::create_dir_all(state_path.parent().unwrap()).unwrap();
        fs::write(&state_path, b"{not json").unwrap();
        let mut sent = Vec::new();
        let r1 = record_and_notify_with(
            &s,
            &failed_outcome(SyncFailureKind::PortalTransport, "down"),
            Some(&inv),
            &state_path,
            &lock_path,
            || 1000,
            |_, m| {
                sent.push(m.subject.clone());
                Ok(())
            },
        )
        .unwrap();
        assert!(r1.state_warning.is_some());
        assert!(!r1.email_sent && sent.is_empty());

        let r2 = record_and_notify_with(
            &s,
            &failed_outcome(SyncFailureKind::PortalTransport, "down"),
            Some(&inv),
            &state_path,
            &lock_path,
            || 1900,
            |_, m| {
                sent.push(m.subject.clone());
                Ok(())
            },
        )
        .unwrap();
        assert!(r2.email_sent && sent.len() == 1);
        let disk = fs::read_to_string(&state_path).unwrap();
        assert!(!disk.contains("SENTINEL-SMTP-PASS"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = fs::metadata(state_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        // Write-side 64 KiB cap refuses oversized alert state before writing.
        let oversized = AlertState {
            inventory_path: Some("x".repeat(MAX_ALERT_STATE_BYTES + 1024)),
            ..AlertState::default()
        };
        assert!(
            write_alert_state(&state_path, &oversized)
                .unwrap_err()
                .contains("exceeding")
        );

        fs::write(&state_path, vec![b' '; MAX_ALERT_STATE_BYTES + 1]).unwrap();
        assert!(
            read_alert_state_readonly(&state_path)
                .unwrap_err()
                .contains("exceeds")
        );
        assert!(purge_alert_state(&state_path, &lock_path).unwrap());
        assert!(!purge_alert_state(&state_path, &lock_path).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_v0_18_0_alert_state_with_legacy_lock_fields() {
        let dir = env::temp_dir().join(crate::config::generate_hex_secret(12).unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("quota-sync-alert.json");
        fs::write(
            &path,
            br#"{
            "schema_version": 1,
            "inventory_path": "/fixture/a.yaml",
            "last_lock_epoch": "abcdef0123456789",
            "last_applied_seq": 42,
            "consecutive_failures": 3,
            "first_failure_at": 1000,
            "last_alert_sent_at": 1900
        }"#,
        )
        .unwrap();
        let state = read_alert_state_readonly(&path).unwrap().unwrap();
        assert_eq!(state.inventory_path.as_deref(), Some("/fixture/a.yaml"));
        assert_eq!(state.consecutive_failures, 3);
        assert_eq!(state.first_failure_at, Some(1000));
        assert_eq!(state.last_alert_sent_at, Some(1900));
        let json = serde_json::to_value(state).unwrap();
        assert!(json.get("last_lock_epoch").is_none());
        assert!(json.get("last_applied_seq").is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn foreign_busy_and_local_failures_preserve_incident_and_pending_recovery() {
        let dir = env::temp_dir().join(crate::config::generate_hex_secret(12).unwrap());
        let path = dir.join("quota-sync-alert.json");
        let lock = dir.join("quota-sync-alert.lock");
        let s = sample_settings("vpn.example.com");
        let inv_a = Path::new("/fixture/a.yaml");
        let inv_b = Path::new("/fixture/b.yaml");
        let record = |inv, outcome: &SyncOutcome| {
            record_and_notify_with(
                &s,
                outcome,
                Some(inv),
                &path,
                &lock,
                || 4000,
                |_, _| panic!("unexpected delivery"),
            )
            .unwrap()
        };
        let active = AlertState {
            inventory_path: normalize_inventory_binding(Some(inv_a)),
            consecutive_failures: 3,
            consecutive_busy: 3,
            first_failure_at: Some(1000),
            last_alert_sent_at: Some(1900),
            ..AlertState::default()
        };
        let (pending, _) = plan_transition(
            &active,
            &ok_outcome(2700),
            s.effective_quota_sync_alerts().as_ref(),
            active.inventory_path.as_deref(),
            3000,
        );
        assert!(pending.pending_recovery.is_some());
        let busy = SyncOutcome::Skipped(SkipReason::Busy);
        for original in [active, pending] {
            let bytes = serde_json::to_vec(&original).unwrap();
            fs::create_dir_all(&dir).unwrap();
            fs::write(&path, &bytes).unwrap();
            for outcome in [
                &busy,
                &failed_outcome(SyncFailureKind::Internal, "lock error"),
            ] {
                let summary = record(inv_b, outcome);
                assert_eq!(summary.action, "none");
                assert!(!summary.busy_starved && !summary.email_sent);
                assert_eq!(serde_json::to_value(summary).unwrap()["superseded"], false);
                assert_eq!(fs::read(&path).unwrap(), bytes);
            }
        }
        // A real post-lock Configuration failure for inventory B switches binding and tracks B.
        let cfg_fail = record(
            inv_b,
            &failed_outcome(SyncFailureKind::Configuration, "missing inline api_key"),
        );
        assert_eq!(cfg_fail.consecutive_failures, 1);
        assert_eq!(
            read_alert_state_readonly(&path)
                .unwrap()
                .unwrap()
                .inventory_path,
            normalize_inventory_binding(Some(inv_b))
        );
        let switched = record(inv_b, &ok_outcome(2700));
        assert!(!switched.pending_recovery);
        let state = read_alert_state_readonly(&path).unwrap().unwrap();
        assert_eq!(
            state.inventory_path,
            normalize_inventory_binding(Some(inv_b))
        );
        assert_eq!(state.last_success_at, Some(4000));

        for count in 1..=3 {
            let summary = record_and_notify_with(
                &s,
                &busy,
                Some(inv_b),
                &path,
                &lock,
                || 5000,
                |_, _| Ok(()),
            )
            .unwrap();
            assert_eq!(summary.consecutive_busy, count);
            assert_eq!(summary.busy_starved, count == 3);
            assert_eq!(summary.email_sent, count == 3);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn state_dir_hardening_tightens_0755_rejects_symlink_and_refuses_missing_home() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        assert!(default_state_dir_with(|_| None).is_err());

        let dir = env::temp_dir().join(format!(
            "sbm-alert-dir-{}",
            crate::config::generate_hex_secret(8).unwrap()
        ));
        let loose_dir = dir.join("loose");
        fs::create_dir_all(&loose_dir).unwrap();
        fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let state_path = loose_dir.join("quota-sync-alert.json");
        let lock_path = loose_dir.join("quota-sync-alert.lock");
        let s = sample_settings("vpn.example.com");
        record_and_notify_with(
            &s,
            &ok_outcome(2700),
            None,
            &state_path,
            &lock_path,
            || 1000,
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(
            fs::metadata(&loose_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let link_dir = dir.join("link-state");
        symlink(&loose_dir, &link_dir).unwrap();
        let err = record_and_notify_with(
            &s,
            &ok_outcome(2700),
            None,
            &link_dir.join("quota-sync-alert.json"),
            &link_dir.join("quota-sync-alert.lock"),
            || 1100,
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert!(err.contains("symlink"), "{err}");

        // Sticky directories (like `/tmp`) are refused without modifying their mode.
        let sticky_dir = dir.join("sticky");
        fs::create_dir_all(&sticky_dir).unwrap();
        fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o1755)).unwrap();
        let sticky_err = record_and_notify_with(
            &s,
            &ok_outcome(2700),
            None,
            &sticky_dir.join("quota-sync-alert.json"),
            &sticky_dir.join("quota-sync-alert.lock"),
            || 1200,
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert!(sticky_err.contains("sticky"), "{sticky_err}");
        assert_eq!(
            fs::metadata(&sticky_dir).unwrap().permissions().mode() & 0o7777,
            0o1755
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
