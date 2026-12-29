//! Deterministic workstation failure-alert state machine, sequential alert locking,
//! atomic private state persistence, and sanitized ops-style email formatting.
//!
//! Locking invariant:
//! - `quota-sync.lock` (owned by `quota_sync`) and `quota-sync-alert.lock` (owned here) are
//!   strictly sequential and NEVER nested: `quota-sync.lock` is released before `process_outcome`
//!   acquires `quota-sync-alert.lock`.

use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::{QuotaSyncAlertSettings, ServerSettings};
use crate::notify::{self, DeliveryError, DeliveryErrorKind, NotificationMessage};
use crate::operator::{atomic_write_private_0600, ensure_owned_private_dir_0700};
use crate::quota_sync::{
    QuotaSyncReport, SkipReason, SyncFailureKind, SyncOutcome, SyncRunOrder, acquire_file_lock,
};

pub const ALERT_STATE_SCHEMA_VERSION: u32 = 1;
pub const MAX_ALERT_STATE_BYTES: usize = 64 * 1024;
const BASE_DELIVERY_BACKOFF_SECS: i64 = 15 * 60;

/// Snapshot of a resolved incident waiting for recovery email delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_lock_epoch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_applied_seq: Option<u64>,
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
            last_lock_epoch: None,
            last_applied_seq: None,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertAction {
    SendFailure {
        consecutive_failures: u32,
        first_failure_at: i64,
    },
    SendBusy {
        consecutive_busy: u32,
    },
    SendRecovery(PendingRecovery),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertPlan {
    pub next_state: AlertState,
    pub action: Option<AlertAction>,
    pub busy_starved: bool,
    pub superseded: bool,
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

/// Resolve the workstation alert state directory (`$XDG_STATE_HOME/sbm` or `$HOME/.local/state/sbm`).
///
/// Fails closed on Unix if neither `XDG_STATE_HOME` nor `HOME` is an absolute path rather than
/// falling back to a shared world-writable temporary directory.
pub fn default_state_dir() -> Result<PathBuf, String> {
    default_state_dir_with(|k| env::var(k).ok())
}

pub fn default_state_dir_with<F>(mut getenv: F) -> Result<PathBuf, String>
where
    F: FnMut(&str) -> Option<String>,
{
    #[cfg(not(unix))]
    {
        if let Some(dir) = getenv("LOCALAPPDATA")
            .or_else(|| getenv("APPDATA"))
            .filter(|v| !v.trim().is_empty())
        {
            return Ok(PathBuf::from(dir.trim()).join("sbm"));
        }
        Err("cannot resolve alert state directory: set LOCALAPPDATA or APPDATA".into())
    }
    #[cfg(unix)]
    {
        if let Some(xdg) = getenv("XDG_STATE_HOME").filter(|v| !v.trim().is_empty()) {
            let p = PathBuf::from(xdg.trim());
            if p.is_absolute() {
                return Ok(p.join("sbm"));
            }
        }
        if let Some(home) = getenv("HOME").filter(|v| !v.trim().is_empty()) {
            let p = PathBuf::from(home.trim());
            if p.is_absolute() {
                return Ok(p.join(".local").join("state").join("sbm"));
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

/// Canonicalize an inventory path consistently with `sbm config use` for state binding.
pub fn normalize_inventory_binding(path: Option<&Path>) -> Option<String> {
    let raw = path?;
    let canonical = fs::canonicalize(raw).unwrap_or_else(|_| raw.to_path_buf());
    Some(canonical.to_string_lossy().into_owned())
}

pub fn read_alert_state_readonly(path: &Path) -> Result<Option<AlertState>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("inspect alert state {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "alert state {} is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_ALERT_STATE_BYTES as u64 {
        return Err(format!(
            "alert state {} exceeds {} bytes",
            path.display(),
            MAX_ALERT_STATE_BYTES
        ));
    }
    let bytes = fs::read(path).map_err(|e| format!("read alert state {}: {e}", path.display()))?;
    if bytes.len() > MAX_ALERT_STATE_BYTES {
        return Err(format!(
            "alert state {} exceeds {} bytes",
            path.display(),
            MAX_ALERT_STATE_BYTES
        ));
    }
    let state: AlertState = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse alert state {}: {e}", path.display()))?;
    if state.schema_version != ALERT_STATE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported alert state schema_version {} in {}",
            state.schema_version,
            path.display()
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
    if body.len() > MAX_ALERT_STATE_BYTES {
        return Err(format!(
            "refusing to write alert state exceeding {} bytes ({} bytes)",
            MAX_ALERT_STATE_BYTES,
            body.len()
        ));
    }
    atomic_write_private_0600(path, &body)
}

/// Remove the alert state file under `quota-sync-alert.lock` (used by `timer uninstall --purge-state`).
pub fn purge_alert_state(state_path: &Path, lock_path: &Path) -> Result<bool, String> {
    let _lock = acquire_file_lock(lock_path, "quota alert", true).map_err(|e| e.into_message())?;
    if !state_path.exists() {
        return Ok(false);
    }
    fs::remove_file(state_path)
        .map_err(|e| format!("remove alert state {}: {e}", state_path.display()))?;
    Ok(true)
}

fn busy_threshold(policy: &QuotaSyncAlertSettings) -> u32 {
    policy.failure_threshold.saturating_add(1).max(3)
}

fn delivery_backoff_secs(consecutive_delivery_failures: u32, cooldown_secs: i64) -> i64 {
    if consecutive_delivery_failures == 0 {
        return 0;
    }
    let shift = (consecutive_delivery_failures - 1).min(10);
    let backoff = BASE_DELIVERY_BACKOFF_SECS.saturating_mul(1i64 << shift);
    backoff.min(cooldown_secs.max(BASE_DELIVERY_BACKOFF_SECS))
}

fn delivery_backoff_ready(state: &AlertState, cooldown_secs: i64, now: i64) -> bool {
    let Some(last_attempt) = state.last_delivery_attempt_at else {
        return true;
    };
    if state.consecutive_delivery_failures == 0 {
        return true;
    }
    let backoff = delivery_backoff_secs(state.consecutive_delivery_failures, cooldown_secs);
    now.saturating_sub(last_attempt) >= backoff
}

/// Pure deterministic state transition for one unattended quota sync run.
///
/// If `policy` is `None` (email alerts disabled or unconfigured), state tracking still records
/// health/freshness timestamps and failure counts, while `action` is always `None`.
pub fn plan_transition(
    prev: &AlertState,
    outcome: &SyncOutcome,
    policy: Option<&QuotaSyncAlertSettings>,
    inventory_id: Option<&str>,
    now: i64,
) -> AlertPlan {
    // Enforce causal ordering BEFORE resetting for an inventory change so a delayed outcome
    // from an earlier inventory can never overwrite newer alert state.
    if let Some(SyncRunOrder { lock_epoch, seq }) = outcome.order()
        && prev.last_lock_epoch.as_deref() == Some(lock_epoch.as_str())
        && prev.last_applied_seq.is_some_and(|last| *seq <= last)
    {
        return AlertPlan {
            next_state: prev.clone(),
            action: None,
            busy_starved: false,
            superseded: true,
        };
    }

    let switching_inventory = prev.inventory_path.as_deref().is_some()
        && inventory_id.is_some()
        && prev.inventory_path.as_deref() != inventory_id;
    // Unordered outcomes (Busy or sequence-less errors) must never switch inventory bindings
    // and erase another inventory's active incident counters or pending recovery.
    if switching_inventory
        && (matches!(outcome, SyncOutcome::Skipped(SkipReason::Busy))
            || (outcome.order().is_none() && prev.last_applied_seq.is_some()))
    {
        return AlertPlan {
            next_state: prev.clone(),
            action: None,
            busy_starved: false,
            superseded: true,
        };
    }

    let mut state = if switching_inventory {
        // Preserve the monotonic ordering watermark across inventory resets.
        AlertState {
            last_lock_epoch: prev.last_lock_epoch.clone(),
            last_applied_seq: prev.last_applied_seq,
            ..AlertState::default()
        }
    } else {
        prev.clone()
    };
    state.schema_version = ALERT_STATE_SCHEMA_VERSION;
    if let Some(id) = inventory_id {
        state.inventory_path = Some(id.to_string());
    }
    if let Some(SyncRunOrder { lock_epoch, seq }) = outcome.order() {
        state.last_lock_epoch = Some(lock_epoch.clone());
        state.last_applied_seq = Some(*seq);
    }

    let effective_policy = policy.cloned().unwrap_or_default();
    let cooldown_secs = effective_policy.cooldown.secs().min(i64::MAX as u64) as i64;
    let can_send = policy.is_some();

    match outcome {
        SyncOutcome::Completed {
            portal_freshness_secs,
            freshness_drift,
            ..
        } => {
            let pending_snapshot = if let Some(existing) = state.pending_recovery.clone() {
                Some(existing)
            } else if state.last_alert_sent_at.is_some() {
                Some(PendingRecovery {
                    previous_failures: state.consecutive_failures,
                    first_failure_at: state.first_failure_at,
                    recovered_at: now,
                })
            } else {
                None
            };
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

            let action = if can_send && effective_policy.notify_recovery {
                if let Some(snap) = pending_snapshot {
                    state.pending_recovery = Some(snap.clone());
                    if delivery_backoff_ready(&state, cooldown_secs, now) {
                        Some(AlertAction::SendRecovery(snap))
                    } else {
                        None
                    }
                } else {
                    state.pending_recovery = None;
                    None
                }
            } else {
                state.pending_recovery = None;
                None
            };
            AlertPlan {
                next_state: state,
                action,
                busy_starved: false,
                superseded: false,
            }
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
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            let first_failure_at = state.first_failure_at.unwrap_or(now);
            state.first_failure_at = Some(first_failure_at);
            state.last_failure_at = Some(now);
            state.last_failure_kind = Some(failure.kind);
            // Persist strictly allowlisted static diagnostics so arbitrary paths/endpoints never
            // reach disk or exceed the 64 KiB state cap.
            state.last_failure_summary = Some(failure.kind.safe_alert_description().to_string());
            // A fresh failure supersedes any pending recovery from an earlier resolved incident.
            state.pending_recovery = None;

            let cooldown_elapsed = state
                .last_alert_sent_at
                .is_none_or(|sent| now.saturating_sub(sent) >= cooldown_secs);
            let action = if can_send
                && state.consecutive_failures >= effective_policy.failure_threshold
                && cooldown_elapsed
                && delivery_backoff_ready(&state, cooldown_secs, now)
            {
                Some(AlertAction::SendFailure {
                    consecutive_failures: state.consecutive_failures,
                    first_failure_at,
                })
            } else {
                None
            };
            AlertPlan {
                next_state: state,
                action,
                busy_starved: false,
                superseded: false,
            }
        }
        SyncOutcome::Skipped(SkipReason::Busy) => {
            state.consecutive_busy = state.consecutive_busy.saturating_add(1);
            let limit = busy_threshold(&effective_policy);
            let busy_starved = state.consecutive_busy >= limit;
            let cooldown_elapsed = state
                .last_alert_sent_at
                .is_none_or(|sent| now.saturating_sub(sent) >= cooldown_secs);
            let action = if can_send
                && busy_starved
                && cooldown_elapsed
                && delivery_backoff_ready(&state, cooldown_secs, now)
            {
                Some(AlertAction::SendBusy {
                    consecutive_busy: state.consecutive_busy,
                })
            } else {
                None
            };
            AlertPlan {
                next_state: state,
                action,
                busy_starved,
                superseded: false,
            }
        }
    }
}

/// Apply the result of an attempted email delivery to the planned state.
pub fn apply_delivery_result(
    state: &mut AlertState,
    action: &AlertAction,
    result: Result<(), DeliveryErrorKind>,
    now: i64,
) {
    state.last_delivery_attempt_at = Some(now);
    match result {
        Ok(()) => {
            state.last_delivery_error = None;
            state.consecutive_delivery_failures = 0;
            match action {
                AlertAction::SendFailure { .. } | AlertAction::SendBusy { .. } => {
                    state.last_alert_sent_at = Some(now);
                }
                AlertAction::SendRecovery(_) => {
                    state.pending_recovery = None;
                }
            }
        }
        Err(kind) => {
            state.last_delivery_error = Some(kind);
            state.consecutive_delivery_failures =
                state.consecutive_delivery_failures.saturating_add(1);
            if let AlertAction::SendRecovery(snap) = action {
                state.pending_recovery = Some(snap.clone());
            }
        }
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
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m")
    } else {
        format!("{secs}s")
    }
}

fn format_report_table(report: &QuotaSyncReport) -> String {
    let mut out = String::from(
        "Node          Role    Provider      Ingest         Sync                   Detail\n",
    );
    out.push_str(
        "------------  ------  ------------  -------------  ---------------------  ------\n",
    );
    for row in &report.nodes {
        let provider = format!(
            "{} ({})",
            row.provider.as_deref().unwrap_or("-"),
            row.provider_status
        );
        // Never interpolate arbitrary error strings into outbound emails; construct details
        // strictly from allowlisted status fields and drift reasons.
        let detail = if !row.drift_reasons.is_empty() {
            row.drift_reasons.join(", ")
        } else if row.error.is_some() {
            if row.provider_status == "error" {
                "provider_error".to_string()
            } else if row.ingest_action == "error" {
                "ingest_error".to_string()
            } else if row.sync_action == "error" {
                "sync_error".to_string()
            } else {
                "failed".to_string()
            }
        } else {
            "-".to_string()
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
            "This is a test notification from sing-box-manager (sbm).\n\
             \n\
             Site:        {site}\n\
             Portal node: {}\n\
             Sent at:     {ts}\n\
             Interval:    {} (freshness budget {}m)\n\
             \n\
             If you received this message, SMTP delivery from your workstation is working.\n",
            s.portal_node_id(),
            s.quota_sync.interval,
            s.provider_freshness_secs() / 60,
        ),
    }
}

pub fn format_alert_email(
    s: &ServerSettings,
    action: &AlertAction,
    outcome: &SyncOutcome,
    now: i64,
) -> NotificationMessage {
    let site = site_label(s);
    let ts = format_timestamp_dual(now, &s.traffic_stats.timezone);
    match action {
        AlertAction::SendFailure {
            consecutive_failures,
            first_failure_at,
        } => {
            let duration = format_duration_human(now.saturating_sub(*first_failure_at));
            let first_ts = format_timestamp_dual(*first_failure_at, &s.traffic_stats.timezone);
            let (kind_str, summary, report) = match outcome {
                SyncOutcome::Failed {
                    failure, report, ..
                } => (
                    failure.kind.as_str(),
                    failure.kind.safe_alert_description(),
                    report.as_ref(),
                ),
                _ => ("unknown", "quota sync failed", None),
            };
            let mut body = format!(
                "Unattended quota sync has failed {consecutive_failures} consecutive time(s).\n\
                 \n\
                 Site:          {site}\n\
                 Portal node:   {}\n\
                 Failure kind:  {kind_str}\n\
                 Summary:       {summary}\n\
                 First failure: {first_ts} ({duration} ago)\n\
                 Last attempt:  {ts}\n",
                s.portal_node_id(),
            );
            if let Some(report) = report {
                body.push('\n');
                body.push_str(&format_report_table(report));
            }
            body.push_str(
                "\nRecommended checks on the operator workstation:\n\
                 - sbm quota timer status\n\
                 - sbm quota sync --dry-run\n\
                 - sbm billing\n\
                 - sbm quota timer run   (after fixing, to verify and clear alert state)\n",
            );
            NotificationMessage {
                subject: format!(
                    "[sbm] Quota sync failed ({consecutive_failures} consecutive) — {site}"
                ),
                body,
            }
        }
        AlertAction::SendBusy { consecutive_busy } => NotificationMessage {
            subject: format!(
                "[sbm] Quota sync blocked by lock ({consecutive_busy} consecutive) — {site}"
            ),
            body: format!(
                "Unattended quota sync could not acquire quota-sync.lock for {consecutive_busy} consecutive run(s).\n\
                 Another sbm quota sync process may be hung on the operator workstation.\n\
                 \n\
                 Site:        {site}\n\
                 Portal node: {}\n\
                 Observed at: {ts}\n\
                 \n\
                 Recommended checks on the operator workstation:\n\
                 - sbm quota timer status\n\
                 - ps -ef | grep sbm\n\
                 - sbm quota timer run   (after clearing the stuck process)\n",
                s.portal_node_id(),
            ),
        },
        AlertAction::SendRecovery(snap) => {
            let recovered_ts = format_timestamp_dual(snap.recovered_at, &s.traffic_stats.timezone);
            let outage = snap
                .first_failure_at
                .map(|start| format_duration_human(snap.recovered_at.saturating_sub(start)))
                .unwrap_or_else(|| "unknown".into());
            let prior = if snap.previous_failures > 0 {
                format!(
                    "{} consecutive failure(s), duration {outage}",
                    snap.previous_failures
                )
            } else {
                format!("duration {outage}")
            };
            NotificationMessage {
                subject: format!("[sbm] Quota sync recovered — {site}"),
                body: format!(
                    "Quota sync completed successfully.\n\
                     \n\
                     Site:           {site}\n\
                     Portal node:    {}\n\
                     Recovered at:   {recovered_ts}\n\
                     Prior incident: {prior}\n\
                     \n\
                     Verify live enforcement if needed with `sbm quota status`.\n",
                    s.portal_node_id(),
                ),
            }
        }
    }
}

/// Record one unattended sync outcome under `quota-sync-alert.lock` and deliver email if due.
///
/// Call strictly AFTER `quota-sync.lock` has been released.
pub fn record_and_notify(
    s: &ServerSettings,
    outcome: &SyncOutcome,
    inventory_path: Option<&Path>,
    state_path: Option<&Path>,
    lock_path: Option<&Path>,
) -> Result<AlertRunSummary, String> {
    let state_path = match state_path {
        Some(p) => p.to_owned(),
        None => default_alert_state_path()?,
    };
    let lock_path = match lock_path {
        Some(p) => p.to_owned(),
        None => default_alert_lock_path()?,
    };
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

fn record_and_notify_with<C, F>(
    s: &ServerSettings,
    outcome: &SyncOutcome,
    inventory_path: Option<&Path>,
    state_path: &Path,
    lock_path: &Path,
    clock: C,
    mut deliver: F,
) -> Result<AlertRunSummary, String>
where
    C: FnOnce() -> i64,
    F: FnMut(
        &crate::config::EmailNotificationSettings,
        &NotificationMessage,
    ) -> Result<(), DeliveryError>,
{
    let _lock = acquire_file_lock(lock_path, "quota alert", true).map_err(|e| e.into_message())?;
    // Capture timestamp strictly after acquiring quota-sync-alert.lock so queued runs do not
    // record pre-wait timestamps.
    let now = clock();
    let mut state_warning = None;
    let prev = match read_alert_state_readonly(state_path) {
        Ok(Some(st)) => st,
        Ok(None) => AlertState::default(),
        Err(err) => {
            state_warning = Some(format!("reset unreadable alert state: {err}"));
            AlertState::default()
        }
    };
    let binding = normalize_inventory_binding(inventory_path);
    let policy = s.effective_quota_sync_alerts();
    let mut plan = plan_transition(&prev, outcome, policy.as_ref(), binding.as_deref(), now);

    if plan.superseded {
        return Ok(AlertRunSummary {
            state_path: state_path.display().to_string(),
            action: "superseded",
            email_sent: false,
            delivery_error: None,
            busy_starved: false,
            superseded: true,
            portal_freshness_drift: plan.next_state.portal_freshness_drift,
            consecutive_failures: plan.next_state.consecutive_failures,
            consecutive_busy: plan.next_state.consecutive_busy,
            pending_recovery: plan.next_state.pending_recovery.is_some(),
            state_warning,
        });
    }

    let mut email_sent = false;
    let mut delivery_error = None;
    let mut action_name = "none";

    if let Some(ref action) = plan.action {
        action_name = match action {
            AlertAction::SendFailure { .. } => "failure_alert",
            AlertAction::SendBusy { .. } => "busy_alert",
            AlertAction::SendRecovery(_) => "recovery_alert",
        };
        if let Some(email_cfg) = s.notifications.email.as_ref() {
            let msg = format_alert_email(s, action, outcome, now);
            match deliver(email_cfg, &msg) {
                Ok(()) => {
                    email_sent = true;
                    apply_delivery_result(&mut plan.next_state, action, Ok(()), now);
                }
                Err(err) => {
                    delivery_error = Some(err.kind);
                    eprintln!(
                        "sbm quota alert email failed ({}): {}",
                        err.kind, err.message
                    );
                    apply_delivery_result(&mut plan.next_state, action, Err(err.kind), now);
                }
            }
        }
    }

    write_alert_state(state_path, &plan.next_state)?;
    Ok(AlertRunSummary {
        state_path: state_path.display().to_string(),
        action: action_name,
        email_sent,
        delivery_error,
        busy_starved: plan.busy_starved,
        superseded: false,
        portal_freshness_drift: plan.next_state.portal_freshness_drift,
        consecutive_failures: plan.next_state.consecutive_failures,
        consecutive_busy: plan.next_state.consecutive_busy,
        pending_recovery: plan.next_state.pending_recovery.is_some(),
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
    use std::sync::{Arc, Barrier};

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
            order: None,
        }
    }

    fn failed_outcome_ordered(
        kind: SyncFailureKind,
        summary: &str,
        epoch: &str,
        seq: u64,
    ) -> SyncOutcome {
        SyncOutcome::Failed {
            failure: SyncFailure {
                kind,
                summary: summary.into(),
            },
            report: None,
            portal_freshness_secs: Some(2700),
            freshness_drift: false,
            order: Some(SyncRunOrder {
                lock_epoch: epoch.into(),
                seq,
            }),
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
            order: None,
        }
    }

    fn ok_outcome_ordered(freshness: i64, epoch: &str, seq: u64) -> SyncOutcome {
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
            order: Some(SyncRunOrder {
                lock_epoch: epoch.into(),
                seq,
            }),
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
        let mut st = AlertState::default();
        let inv = Some("/etc/inv.sops.yaml");

        // Failure #1 below threshold -> no email.
        let p1 = plan_transition(
            &st,
            &failed_outcome(SyncFailureKind::PortalTransport, "down"),
            Some(&policy),
            inv,
            1000,
        );
        assert!(p1.action.is_none());
        assert_eq!(p1.next_state.consecutive_failures, 1);
        st = p1.next_state;

        // Recovery before threshold -> clears count, no recovery email.
        let p_clear = plan_transition(&st, &ok_outcome(5400), Some(&policy), inv, 1900);
        assert!(p_clear.action.is_none());
        assert_eq!(p_clear.next_state.consecutive_failures, 0);
        assert_eq!(p_clear.next_state.last_portal_freshness_secs, Some(5400));
        st = p_clear.next_state;

        // Failure #1 then #2 -> triggers failure alert.
        st = plan_transition(
            &st,
            &failed_outcome(SyncFailureKind::PortalTransport, "down"),
            Some(&policy),
            inv,
            2000,
        )
        .next_state;
        let p2 = plan_transition(
            &st,
            &failed_outcome(SyncFailureKind::PortalTransport, "down"),
            Some(&policy),
            inv,
            2900,
        );
        let act2 = p2.action.clone().expect("alert at threshold");
        assert!(matches!(
            act2,
            AlertAction::SendFailure {
                consecutive_failures: 2,
                first_failure_at: 2000
            }
        ));
        st = p2.next_state;

        // Delivery auth failure -> does NOT advance last_alert_sent_at, activates 15m backoff.
        apply_delivery_result(&mut st, &act2, Err(DeliveryErrorKind::Auth), 2900);
        assert!(st.last_alert_sent_at.is_none());
        assert_eq!(st.consecutive_delivery_failures, 1);
        // 5 minutes later -> suppressed by 15m SMTP retry backoff.
        let p_backoff = plan_transition(
            &st,
            &failed_outcome(SyncFailureKind::PortalTransport, "down"),
            Some(&policy),
            inv,
            2900 + 300,
        );
        assert!(p_backoff.action.is_none());
        st = p_backoff.next_state;
        // 15 minutes later -> retries alert and succeeds.
        let p_retry = plan_transition(
            &st,
            &failed_outcome(SyncFailureKind::PortalTransport, "down"),
            Some(&policy),
            inv,
            2900 + 900,
        );
        let act_retry = p_retry.action.clone().expect("retry after 15m backoff");
        st = p_retry.next_state;
        apply_delivery_result(&mut st, &act_retry, Ok(()), 3800);
        assert_eq!(st.last_alert_sent_at, Some(3800));
        assert_eq!(st.consecutive_delivery_failures, 0);

        // Within 6h cooldown -> muted.
        let p_cool = plan_transition(
            &st,
            &failed_outcome(SyncFailureKind::NodeSync, "edge"),
            Some(&policy),
            inv,
            3800 + 3600,
        );
        assert!(p_cool.action.is_none());
        st = p_cool.next_state;

        // After 6h cooldown -> repeat alert fires.
        let p_repeat = plan_transition(
            &st,
            &failed_outcome(SyncFailureKind::NodeSync, "edge"),
            Some(&policy),
            inv,
            3800 + 6 * 3600,
        );
        let act_rep = p_repeat
            .action
            .clone()
            .expect("repeat alert after cooldown");
        st = p_repeat.next_state;
        apply_delivery_result(&mut st, &act_rep, Ok(()), 3800 + 6 * 3600);

        // Sync recovers, but recovery email delivery fails -> clears failures, retains snapshot!
        let t_rec = 3800 + 7 * 3600;
        let p_rec = plan_transition(&st, &ok_outcome(5400), Some(&policy), inv, t_rec);
        let act_rec = p_rec.action.clone().expect("recovery email");
        let expected_snap = PendingRecovery {
            previous_failures: 6,
            first_failure_at: Some(2000),
            recovered_at: t_rec,
        };
        assert_eq!(act_rec, AlertAction::SendRecovery(expected_snap.clone()));
        st = p_rec.next_state;
        assert_eq!(st.consecutive_failures, 0);
        apply_delivery_result(&mut st, &act_rec, Err(DeliveryErrorKind::Connect), t_rec);
        assert_eq!(st.pending_recovery.as_ref(), Some(&expected_snap));

        // Next clean sync hours later after SMTP recovery retries with the ORIGINAL incident
        // failure count, start time, and recovery timestamp (never losing details or using retry time).
        let t_retry = t_rec + 3 * 3600;
        let p_rec2 = plan_transition(&st, &ok_outcome(5400), Some(&policy), inv, t_retry);
        let act_rec2 = p_rec2.action.clone().expect("retry pending recovery");
        assert_eq!(act_rec2, AlertAction::SendRecovery(expected_snap.clone()));
        let s = sample_settings("vpn.example.com");
        let rec_msg = format_alert_email(&s, &act_rec2, &ok_outcome(5400), t_retry);
        assert!(rec_msg.body.contains("6 consecutive failure(s)"));
        assert!(!rec_msg.body.contains("duration unknown"));
        let expected_rec_ts = format_timestamp_dual(t_rec, &s.traffic_stats.timezone);
        assert!(rec_msg.body.contains(&expected_rec_ts), "{}", rec_msg.body);
        st = p_rec2.next_state;
        apply_delivery_result(&mut st, &act_rec2, Ok(()), t_retry);
        assert!(st.pending_recovery.is_none());

        // New failure while pending_recovery is set cancels stale pending recovery.
        st.pending_recovery = Some(expected_snap);
        let p_new_fail = plan_transition(
            &st,
            &failed_outcome(SyncFailureKind::PortalTransport, "down again"),
            Some(&policy),
            inv,
            t_retry + 1800,
        );
        assert!(p_new_fail.next_state.pending_recovery.is_none());
        assert!(p_new_fail.action.is_none());
    }

    #[test]
    fn busy_starvation_alerts_inventory_change_resets_and_clock_rewind_is_safe() {
        let policy = QuotaSyncAlertSettings::default(); // failure_threshold=2 => busy_threshold=3
        let mut st = AlertState::default();
        let inv_a = Some("/etc/sbm/a.sops.yaml");
        let inv_b = Some("/etc/sbm/b.sops.yaml");

        for i in 1..=2 {
            let p = plan_transition(
                &st,
                &SyncOutcome::Skipped(SkipReason::Busy),
                Some(&policy),
                inv_a,
                1000 * i,
            );
            assert!(!p.busy_starved && p.action.is_none());
            st = p.next_state;
        }
        let p3 = plan_transition(
            &st,
            &SyncOutcome::Skipped(SkipReason::Busy),
            Some(&policy),
            inv_a,
            3000,
        );
        assert!(p3.busy_starved);
        assert!(matches!(
            p3.action,
            Some(AlertAction::SendBusy {
                consecutive_busy: 3
            })
        ));
        st = p3.next_state;
        apply_delivery_result(&mut st, &p3.action.unwrap(), Ok(()), 3000);

        // Clock rewind (now < last_alert_sent_at) stays safely within cooldown without panicking.
        let p_rewind = plan_transition(
            &st,
            &SyncOutcome::Skipped(SkipReason::Busy),
            Some(&policy),
            inv_a,
            2000,
        );
        assert!(p_rewind.action.is_none());

        // Switching inventory resets incident counters cleanly.
        let p_switch = plan_transition(
            &st,
            &failed_outcome(SyncFailureKind::PortalTransport, "err"),
            Some(&policy),
            inv_b,
            4000,
        );
        assert_eq!(p_switch.next_state.consecutive_busy, 0);
        assert_eq!(p_switch.next_state.consecutive_failures, 1);
        assert!(p_switch.next_state.last_alert_sent_at.is_none());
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
            order: None,
        };
        let msg = format_alert_email(
            &s_domain,
            &AlertAction::SendFailure {
                consecutive_failures: 2,
                first_failure_at: 1_766_900_000,
            },
            &outcome,
            1_766_901_800,
        );
        assert!(msg.subject.contains("vpn.example.com"));
        assert!(msg.body.contains("edge-hk"));
        assert!(msg.body.contains("provider_error"));
        assert!(msg.body.contains("sbm quota timer run"));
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

        assert!(purge_alert_state(&state_path, &lock_path).unwrap());
        assert!(!purge_alert_state(&state_path, &lock_path).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sequential_locks_drop_out_of_order_outcomes_under_concurrent_handoff() {
        let dir = env::temp_dir().join(format!(
            "sbm-alert-order-{}",
            crate::config::generate_hex_secret(8).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        let state_path = Arc::new(dir.join("state/quota-sync-alert.json"));
        let lock_path = Arc::new(dir.join("state/quota-sync-alert.lock"));
        let inv = Arc::new(PathBuf::from("/etc/sbm/order.sops.yaml"));
        let s = Arc::new(sample_settings("vpn.example.com"));

        // Case 1: Run A fails (seq=1) but gets delayed; Run B completes (seq=2) and commits first.
        // When A resumes and acquires quota-sync-alert.lock, A MUST be dropped as superseded.
        let b_done = Arc::new(Barrier::new(2));
        let b_done_t = Arc::clone(&b_done);
        let s_a = Arc::clone(&s);
        let sp_a = Arc::clone(&state_path);
        let lp_a = Arc::clone(&lock_path);
        let inv_a = Arc::clone(&inv);

        let handle_a = std::thread::spawn(move || {
            b_done_t.wait();
            record_and_notify_with(
                &s_a,
                &failed_outcome_ordered(
                    SyncFailureKind::PortalTransport,
                    "old fail",
                    "abcd1234",
                    1,
                ),
                Some(&inv_a),
                &sp_a,
                &lp_a,
                || 1100,
                |_, _| Ok(()),
            )
            .unwrap()
        });

        let res_b = record_and_notify_with(
            &s,
            &ok_outcome_ordered(2700, "abcd1234", 2),
            Some(&inv),
            &state_path,
            &lock_path,
            || 1200,
            |_, _| Ok(()),
        )
        .unwrap();
        assert!(!res_b.superseded);
        b_done.wait();
        let res_a = handle_a.join().unwrap();
        assert!(res_a.superseded);
        assert_eq!(res_a.action, "superseded");
        let after_case1 = read_alert_state_readonly(&state_path).unwrap().unwrap();
        assert_eq!(after_case1.consecutive_failures, 0);
        assert_eq!(after_case1.last_applied_seq, Some(2));

        // Case 2: Run C succeeds (seq=3) but gets delayed; Run D fails (seq=4) and commits first.
        // When stale C resumes, it MUST NOT clear D's active failure or send a false recovery.
        let d_done = Arc::new(Barrier::new(2));
        let d_done_t = Arc::clone(&d_done);
        let s_c = Arc::clone(&s);
        let sp_c = Arc::clone(&state_path);
        let lp_c = Arc::clone(&lock_path);
        let inv_c = Arc::clone(&inv);
        let handle_c = std::thread::spawn(move || {
            d_done_t.wait();
            record_and_notify_with(
                &s_c,
                &ok_outcome_ordered(2700, "abcd1234", 3),
                Some(&inv_c),
                &sp_c,
                &lp_c,
                || 1300,
                |_, _| panic!("stale superseded outcome must never send email"),
            )
            .unwrap()
        });

        let res_d = record_and_notify_with(
            &s,
            &failed_outcome_ordered(SyncFailureKind::PortalTransport, "real fail", "abcd1234", 4),
            Some(&inv),
            &state_path,
            &lock_path,
            || 1400,
            |_, _| Ok(()),
        )
        .unwrap();
        assert!(!res_d.superseded);
        d_done.wait();
        let res_c = handle_c.join().unwrap();
        assert!(res_c.superseded);
        let after_case2 = read_alert_state_readonly(&state_path).unwrap().unwrap();
        assert_eq!(after_case2.consecutive_failures, 1);
        assert_eq!(after_case2.last_applied_seq, Some(4));

        // Case 3: Inventory switches (seq=5 commits for inv B), then a delayed outcome from
        // old inv A (seq=4) arrives and MUST be dropped as superseded instead of resetting inv B.
        let inv_b = PathBuf::from("/etc/sbm/other.sops.yaml");
        let res_inv_b = record_and_notify_with(
            &s,
            &ok_outcome_ordered(2700, "abcd1234", 5),
            Some(&inv_b),
            &state_path,
            &lock_path,
            || 1500,
            |_, _| Ok(()),
        )
        .unwrap();
        assert!(!res_inv_b.superseded);
        let delayed_inv_a = record_and_notify_with(
            &s,
            &failed_outcome_ordered(
                SyncFailureKind::PortalTransport,
                "stale inv A",
                "abcd1234",
                4,
            ),
            Some(&inv),
            &state_path,
            &lock_path,
            || 1600,
            |_, _| panic!("delayed old-inventory outcome must not trigger email"),
        )
        .unwrap();
        assert!(delayed_inv_a.superseded);
        let after_case3 = read_alert_state_readonly(&state_path).unwrap().unwrap();
        assert_eq!(
            after_case3.inventory_path.as_deref(),
            Some("/etc/sbm/other.sops.yaml")
        );
        assert_eq!(after_case3.consecutive_failures, 0);
        assert_eq!(after_case3.last_applied_seq, Some(5));

        // Case 4: Unordered outcomes (Busy or sequence-less failure) from old inv A must never
        // switch inventory bindings or reset inv B's state.
        let unordered_busy = record_and_notify_with(
            &s,
            &SyncOutcome::Skipped(SkipReason::Busy),
            Some(&inv),
            &state_path,
            &lock_path,
            || 1650,
            |_, _| panic!("unordered Busy from old inventory must not send email"),
        )
        .unwrap();
        assert!(unordered_busy.superseded);
        let unordered_fail = record_and_notify_with(
            &s,
            &failed_outcome(SyncFailureKind::Internal, "unordered fail"),
            Some(&inv),
            &state_path,
            &lock_path,
            || 1700,
            |_, _| panic!("unordered failure from old inventory must not send email"),
        )
        .unwrap();
        assert!(unordered_fail.superseded);
        let after_case4 = read_alert_state_readonly(&state_path).unwrap().unwrap();
        assert_eq!(
            after_case4.inventory_path.as_deref(),
            Some("/etc/sbm/other.sops.yaml")
        );
        assert_eq!(after_case4.consecutive_failures, 0);
        assert_eq!(after_case4.consecutive_busy, 0);

        let _ = fs::remove_dir_all(&dir);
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
