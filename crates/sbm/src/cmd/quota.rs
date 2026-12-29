use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use sbm::{
    config::ServerSettings,
    quota::{OverrideMode, ResolvedPlanReserve},
    reconcile::{self, Decision, EffectiveRoster, current_cycle_for},
    store::Store,
};
use sbm_ui::{Ui, format_bytes, safe_text};
use serde::Serialize;
use serde_json::json;

#[derive(clap::Subcommand, Debug, Clone)]
pub enum TimerAction {
    /// Run preflight checks and install or update the Linux systemd --user quota sync timer.
    Install {
        /// Adopt existing unmanaged sbm-quota-sync.{service,timer} unit files.
        #[arg(long)]
        adopt: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Inspect installed timer units, systemd status, linger, and alert state.
    Status {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Trigger one immediate run via systemd --user and print refreshed timer status.
    Run {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Disable and remove managed sbm-quota-sync systemd --user units.
    Uninstall {
        /// Also remove the persisted alert state file under lock.
        #[arg(long)]
        purge_state: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Subcommand, Debug, Clone)]
pub enum Action {
    /// Query providers on this workstation and reconcile Portal and Edge enforcement.
    Sync {
        #[arg(long)]
        node: Option<String>,
        #[arg(long)]
        dry_run: bool,
        /// Unattended timer mode: skip `.env`, use SOPS inline credentials only, update alert state, and email on failure/recovery.
        #[arg(long)]
        notify: bool,
        #[arg(long)]
        json: bool,
        #[arg(long,default_value=sbm::provision::DEFAULT_REMOTE_ROOT)]
        remote_root: String,
    },
    /// Install, inspect, run, or uninstall the workstation systemd --user quota sync timer.
    Timer {
        #[command(subcommand)]
        action: TimerAction,
    },
    /// Compare desired policy with enforcement receipts without writing any state.
    Status {
        #[arg(long)]
        node: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Request shared protection until the deadline or billing reset.
    Protect {
        #[arg(long)]
        node: Option<String>,
        /// Provider deadline (YYYY-MM-DD in the billing timezone or RFC3339).
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Override shared protection only; personal quotas still apply.
    Allow {
        #[arg(long)]
        node: Option<String>,
        /// Provider deadline (YYYY-MM-DD in the billing timezone or RFC3339).
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Clear the override for this billing cycle.
    Auto {
        #[arg(long)]
        node: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

pub(super) fn sync(
    cli: &super::Cli,
    node: Option<&str>,
    dry_run: bool,
    notify: bool,
    json: bool,
    remote_root: &str,
) -> Result<(), String> {
    use sbm::{
        quota_alert,
        quota_sync::{self, QuotaSyncOptions, SkipReason, SyncOutcome},
    };
    if cli.remote.is_some() {
        return Err("sbm quota sync always runs locally on the operator workstation (provider API keys never leave the workstation); omit --remote".into());
    }
    if notify {
        if node.is_some() {
            return Err(
                "cannot combine --notify with --node (alerts track full-fleet sync health)".into(),
            );
        }
        if dry_run {
            return Err("cannot combine --notify with --dry-run".into());
        }
    }
    let project_root = super::resolve_project_root();
    // Unattended `--notify` runs never load `.env` and strictly isolate SOPS to SOPS_AGE_KEY_FILE.
    let s = if notify {
        let empty = std::collections::BTreeMap::new();
        let resolved = ServerSettings::resolve_operator_config_path(
            cli.config.as_deref(),
            &project_root,
            &empty,
        )?;
        let loaded = if sbm::config::is_sops_path(&resolved) {
            let age_key = sbm::quota_timer::resolve_age_key_path()?;
            ServerSettings::load_sops_with_isolated_age_key(&resolved, &age_key, None)?
        } else {
            ServerSettings::load_file_with_dotenv(&resolved, &empty)?
        };
        loaded.validate_operator()?;
        loaded
    } else {
        let dotenv = super::load_local_env(&project_root);
        ServerSettings::load_operator(cli.config.as_deref(), &project_root, &dotenv)?
    };
    if !notify {
        let report = quota_sync::run(
            &s,
            QuotaSyncOptions {
                node,
                dry_run,
                remote_root,
                lock_path: None,
                inline_credentials_only: false,
                strip_ssh_auth_sock: false,
            },
        )?;
        print_sync_report(&report, json)?;
        return report.result();
    }

    // Sequential two-lock flow: `run_outcome` releases `quota-sync.lock` before
    // `record_and_notify` acquires `quota-sync-alert.lock`.
    let outcome = quota_sync::run_outcome(
        &s,
        QuotaSyncOptions {
            node: None,
            dry_run: false,
            remote_root,
            lock_path: None,
            inline_credentials_only: true,
            strip_ssh_auth_sock: true,
        },
    );
    let alert_summary =
        quota_alert::record_and_notify(&s, &outcome, s.config_path.as_deref(), None, None);
    let (alert_meta, alert_error) = match &alert_summary {
        Ok(summary) => (Some(summary), None),
        Err(err) => {
            eprintln!("sbm quota alert state error: {err}");
            (None, Some(err.as_str()))
        }
    };

    match &outcome {
        SyncOutcome::Completed { report, .. } => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "outcome": "completed",
                        "report": report,
                        "alert": alert_meta,
                        "alert_error": alert_error,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                print_sync_report(report, false)?;
            }
            if let Some(err) = alert_error {
                return Err(format!(
                    "quota sync completed, but alert state tracking failed: {err}"
                ));
            }
            Ok(())
        }
        SyncOutcome::Failed {
            failure, report, ..
        } => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "outcome": "failed",
                        "failure_kind": failure.kind.as_str(),
                        "error": failure.summary,
                        "report": report,
                        "alert": alert_meta,
                        "alert_error": alert_error,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else if let Some(report) = report {
                print_sync_report(report, false)?;
            }
            if let Some(err) = alert_error {
                Err(format!(
                    "{}; alert state tracking also failed: {err}",
                    failure.summary
                ))
            } else {
                Err(failure.summary.clone())
            }
        }
        SyncOutcome::Skipped(SkipReason::Busy) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "outcome": "skipped",
                        "reason": "busy",
                        "alert": alert_meta,
                        "alert_error": alert_error,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                eprintln!(
                    "sbm quota sync skipped: another quota sync process holds quota-sync.lock"
                );
            }
            if let Some(err) = alert_error {
                return Err(format!(
                    "quota sync skipped (lock busy) and alert state tracking failed: {err}"
                ));
            }
            if alert_meta.is_some_and(|a| a.busy_starved) {
                Err("quota sync repeatedly blocked by quota-sync.lock".into())
            } else {
                Ok(())
            }
        }
    }
}

fn print_sync_report(report: &sbm::quota_sync::QuotaSyncReport, json: bool) -> Result<(), String> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).map_err(|e| e.to_string())?
        );
    } else {
        let rows = report
            .nodes
            .iter()
            .map(|r| {
                let mut details = r.drift_reasons.clone();
                if let Some(err) = r.error.as_deref() {
                    details.push(err)
                }
                vec![
                    safe_text(&r.node_id),
                    if r.name.trim().is_empty() {
                        "-".into()
                    } else {
                        safe_text(&r.name)
                    },
                    r.role.into(),
                    safe_text(&format!(
                        "{} ({})",
                        r.provider.as_deref().unwrap_or("-"),
                        r.provider_status
                    )),
                    r.ingest_action.into(),
                    r.sync_action.into(),
                    safe_text(&details.join(", ")),
                ]
            })
            .collect::<Vec<_>>();
        println!(
            "{}",
            Ui::detect().table(
                &[
                    "Node", "Name", "Role", "Provider", "Ingest", "Sync", "Detail"
                ],
                &rows
            )
        );
        if report.freshness_drift {
            eprintln!(
                "warning: Portal freshness budget ({}m) is shorter than workstation requirement ({}m); deploy updated Portal config or lower quota_sync.interval",
                report.portal_freshness_secs / 60,
                report.required_freshness_secs / 60
            );
        }
    }
    Ok(())
}

fn parse_until(raw: &str, timezone: &str, now: DateTime<Utc>) -> Result<i64, String> {
    const INVALID: &str = "invalid --until value: expected YYYY-MM-DD or RFC3339 timestamp";
    let raw = raw.trim();
    let ts = if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        dt.timestamp()
    } else {
        let date = NaiveDate::parse_from_str(raw, "%Y-%m-%d").map_err(|_| INVALID)?;
        if raw != date.format("%Y-%m-%d").to_string() {
            return Err(INVALID.into());
        }
        let zone = timezone
            .parse::<chrono_tz::Tz>()
            .map_err(|_| format!("invalid timezone {timezone:?}"))?;
        // Some zones skip midnight or repeat it. Never roll a skipped date into tomorrow.
        let midnight = date.and_hms_opt(0, 0, 0).unwrap();
        (0..86400)
            .find_map(|second| {
                zone.from_local_datetime(&(midnight + chrono::Duration::seconds(second)))
                    .earliest()
            })
            .ok_or("no valid local time on --until date")?
            .timestamp()
    };
    if ts <= now.timestamp() {
        return Err("--until must be in the future".into());
    }
    Ok(ts)
}

fn timestamp(unix: i64) -> Option<String> {
    DateTime::from_timestamp(unix, 0).map(|dt| dt.to_rfc3339())
}

fn override_label(
    mode: Option<OverrideMode>,
    expires_at: Option<&str>,
    cycle_end: NaiveDate,
) -> String {
    match (mode, expires_at) {
        (None, _) => "auto".into(),
        (Some(_), Some(end)) => format!("{} until {end}", mode_name(mode)),
        (Some(_), None) => format!("{} through {cycle_end}", mode_name(mode)),
    }
}

fn mode_name(mode: Option<OverrideMode>) -> &'static str {
    match mode {
        Some(OverrideMode::Protect) => "protect",
        Some(OverrideMode::Allow) => "allow",
        None => "auto",
    }
}

pub(super) fn timer(cli: &super::Cli, action: TimerAction, ui: &Ui) -> Result<(), String> {
    use sbm::quota_timer::{self, TimerHealth, TimerStatusReport};
    if cli.remote.is_some() {
        return Err(
            "sbm quota timer always runs locally on the operator workstation (systemd --user); omit --remote"
                .into(),
        );
    }
    let print_status = |st: &TimerStatusReport| {
        let headline = match st.health {
            TimerHealth::Healthy => ui.ok("quota sync timer healthy"),
            TimerHealth::Running => ui.ok("quota sync service currently running"),
            TimerHealth::Warning => ui.warn("quota sync timer warning"),
            TimerHealth::Failed => ui.err("quota sync timer failed"),
            TimerHealth::NotInstalled => ui.warn("quota sync timer is not installed"),
            TimerHealth::Unsupported => ui.warn("quota sync timer is only supported on Linux"),
        };
        println!("{headline}");
        if let Some(ref meta) = st.installed_metadata {
            println!(
                "{}",
                ui.kv(
                    "Installed",
                    &format!(
                        "managed (interval={})",
                        meta.interval.as_deref().unwrap_or("unknown")
                    ),
                    16
                )
            );
        } else if st.installed {
            println!("{}", ui.kv("Installed", "unmanaged", 16));
        }
        if let Some(ref des) = st.desired {
            println!(
                "{}",
                ui.kv(
                    "Desired",
                    &format!(
                        "{} (OnCalendar={}, freshness {}m, alerts {})",
                        des.interval,
                        des.calendar,
                        des.required_freshness_secs / 60,
                        if des.alerts_enabled {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    ),
                    16
                )
            );
        } else if let Some(ref inv_err) = st.inventory_error {
            println!(
                "{}",
                ui.kv(
                    "Desired",
                    &format!("unavailable ({})", safe_text(inv_err)),
                    16
                )
            );
        }
        if let Some(ref t) = st.timer {
            println!(
                "{}",
                ui.kv(
                    "Timer unit",
                    &format!(
                        "{} ({}) / file={}",
                        safe_text(&t.active_state),
                        safe_text(&t.sub_state),
                        safe_text(&t.unit_file_state)
                    ),
                    16
                )
            );
            if let Some(ref next) = t.next_elapse_realtime {
                println!("{}", ui.kv("Next run", &safe_text(next), 16));
            }
        }
        if let Some(ref s) = st.service {
            let exit_desc = s
                .exec_main_status
                .map_or_else(|| "-".into(), |c| c.to_string());
            println!(
                "{}",
                ui.kv(
                    "Service unit",
                    &format!(
                        "{} ({}, result={}, exit={}, {})",
                        safe_text(&s.active_state),
                        safe_text(&s.sub_state),
                        safe_text(&s.result),
                        exit_desc,
                        if s.healthy { "healthy" } else { "unhealthy" }
                    ),
                    16
                )
            );
        }
        if let Some(linger) = st.linger_enabled {
            println!(
                "{}",
                ui.kv(
                    "Linger",
                    if linger {
                        "enabled (yes)"
                    } else {
                        "disabled (no) — run `sudo loginctl enable-linger \"$USER\"`"
                    },
                    16
                )
            );
        }
        if let Some(ref al) = st.alert_state {
            let last_ok = al
                .last_success_at
                .and_then(timestamp)
                .unwrap_or_else(|| "never".into());
            let mut summary = format!(
                "last_success={last_ok}, failures={}, busy={}",
                al.consecutive_failures, al.consecutive_busy
            );
            if let Some(kind) = al.last_failure_kind {
                summary.push_str(&format!(", last_failure={kind}"));
            }
            if al.pending_recovery.is_some() {
                summary.push_str(", pending_recovery=yes");
            }
            if let Some(err) = al.last_delivery_error {
                summary.push_str(&format!(", last_delivery_error={err}"));
            }
            println!("{}", ui.kv("Alert state", &summary, 16));
        }
        for drift in &st.drift_reasons {
            println!("{}", ui.warn(&format!("drift: {}", safe_text(drift))));
        }
        for issue in &st.issues {
            println!("{}", ui.warn(&safe_text(issue)));
        }
        if st.installed {
            println!("{}", ui.kv("Logs", st.journal_hint, 16));
        }
    };

    match action {
        TimerAction::Install { adopt, json } => {
            let report = quota_timer::install(cli.config.as_deref(), adopt)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{}",
                    ui.ok(&format!(
                        "installed and enabled {} ({}, OnCalendar={}, RandomizedDelaySec={}s)",
                        quota_timer::TIMER_UNIT_NAME,
                        report.interval,
                        report.calendar,
                        report.randomized_delay_secs
                    ))
                );
                println!("{}", ui.kv("Service unit", &report.service_path, 16));
                println!("{}", ui.kv("Timer unit", &report.timer_path, 16));
                println!(
                    "{}",
                    ui.kv(
                        "Freshness",
                        &format!(
                            "Portal {}m >= required {}m",
                            report.portal_freshness_secs / 60,
                            report.required_freshness_secs / 60
                        ),
                        16
                    )
                );
                println!(
                    "{}",
                    ui.kv(
                        "Email alerts",
                        if report.alerts_enabled {
                            "enabled (SMTP TLS+AUTH preflight passed)"
                        } else {
                            "disabled"
                        },
                        16
                    )
                );
                for warn in &report.warnings {
                    println!("{}", ui.warn(&safe_text(warn)));
                }
            }
            Ok(())
        }
        TimerAction::Status { json } => {
            let report = quota_timer::status(cli.config.as_deref());
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                print_status(&report);
            }
            Ok(())
        }
        TimerAction::Run { json } => {
            let run_report = quota_timer::run_now(cli.config.as_deref())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&run_report).map_err(|e| e.to_string())?
                );
            } else {
                print_status(&run_report.status);
            }
            if run_report.succeeded {
                Ok(())
            } else if run_report.skipped_busy {
                Err(format!(
                    "{} was skipped because another quota sync held quota-sync.lock; retry once it completes",
                    quota_timer::SERVICE_UNIT_NAME
                ))
            } else {
                let svc_code = run_report
                    .service_exit_code
                    .map_or_else(|| "unknown".into(), |c| c.to_string());
                Err(format!(
                    "{} failed (systemctl exit {}, service exit {}, result {}); inspect `{}`",
                    quota_timer::SERVICE_UNIT_NAME,
                    run_report.systemctl_exit_code,
                    svc_code,
                    run_report.service_result.as_deref().unwrap_or("unknown"),
                    quota_timer::JOURNAL_HINT
                ))
            }
        }
        TimerAction::Uninstall { purge_state, json } => {
            let report = quota_timer::uninstall(purge_state)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{}",
                    ui.ok(&format!(
                        "uninstalled managed quota sync timer units from {} (service_removed={}, timer_removed={}, state_purged={})",
                        report.unit_dir,
                        report.removed_service,
                        report.removed_timer,
                        report.purged_alert_state
                    ))
                );
            }
            Ok(())
        }
    }
}

pub fn run(s: &ServerSettings, action: Action) -> Result<(), String> {
    let (node, mode, until, json) = match action {
        Action::Sync { .. } => return Err("quota sync requires workstation dispatch".into()),
        Action::Timer { .. } => return Err("quota timer requires workstation dispatch".into()),
        Action::Status { node, json } => return status(s, node.as_deref().map(str::trim), json),
        Action::Protect { node, until, json } => (node, Some(OverrideMode::Protect), until, json),
        Action::Allow { node, until, json } => (node, Some(OverrideMode::Allow), until, json),
        Action::Auto { node, json } => (node, None, None, json),
    };
    let id = match node.as_deref() {
        Some(id) => id.trim(),
        None if s.nodes.len() == 1 => s.portal_node_id(),
        None => {
            return Err(format!(
                "multiple nodes configured ({}); specify --node <id>",
                s.nodes.keys().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
    };
    let node = s.node(id).ok_or_else(|| format!("unknown node {id:?}"))?;
    if until.is_some() && !node.is_provider_managed() {
        return Err("--until is only supported for provider-managed nodes; non-provider nodes scope overrides to the configured billing cycle".into());
    }
    let now = Utc::now();
    let cycle = current_cycle_for(s, id, now)?;
    let mut expiry = until
        .as_deref()
        .map(|v| parse_until(v, &s.traffic_stats.timezone, now))
        .transpose()?;
    let mut store = Store::open(&s.database_path)?;
    match mode {
        Some(mode) if node.is_provider_managed() => {
            if expiry.is_none() {
                let obs = store
                    .get_provider_observation(id)?
                    .filter(|o| o.next_reset_unix > now.timestamp())
                    .ok_or_else(|| format!(
                        "no active provider billing cycle observed for node '{id}'; \
                         run 'sbm quota sync --node {id}' first or pass --until <YYYY-MM-DD|RFC3339>"
                    ))?;
                expiry = Some(obs.next_reset_unix);
            }
            store.set_node_quota_override_with_expiry(&cycle, mode, expiry)?;
        }
        Some(mode) => {
            store.set_node_quota_override(&cycle, mode)?;
        }
        None => {
            store.clear_node_quota_override(id, None)?;
        }
    }
    let sync_requested = id == s.portal_node_id();
    if sync_requested {
        super::trigger_sync_or_err(&s.sync_trigger_path, "quota intent saved")?;
    }
    let expires_at = expiry.and_then(timestamp);
    if json {
        println!(
            "{}",
            json!({
                "saved": true,
                "node_id": id,
                "cycle_identity": cycle,
                "override_mode": mode,
                "expires_at_unix": expiry,
                "expires_at": expires_at,
                "sync_requested": sync_requested,
            })
        );
    } else {
        let label = override_label(mode, expires_at.as_deref(), cycle.cycle_end);
        let next = if sync_requested {
            "Portal sync requested".into()
        } else {
            format!(
                "Edge sync required (if running locally, run 'sbm sync --node {id}' on the workstation)"
            )
        };
        println!("Saved {label} for {id}; {next}, enforcement not yet confirmed.");
    }
    Ok(())
}

#[derive(Serialize)]
struct Desired {
    #[serde(flatten)]
    decision: Decision,
    override_expires_at: Option<String>,
    resume_date: Option<NaiveDate>,
}

#[derive(Serialize)]
struct ProviderStatus {
    used_bytes: u64,
    plan_total_bytes: u64,
    next_reset_at: Option<String>,
    observed_at: Option<String>,
    provider_suspended: Option<bool>,
    degraded: bool,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Receipt {
    Portal(reconcile::Execution),
    Edge {
        applied_generation: i64,
        roster_digest: String,
        verification_level: String,
        verified_at: Option<String>,
    },
}

#[derive(Serialize)]
struct PortalFields {
    identity: reconcile::Identity,
    execution: Option<reconcile::Execution>,
    last_observation: Option<reconcile::Observation>,
    observation: &'static str,
    measurement: reconcile::Observation,
}

#[derive(Serialize)]
struct NodeQuotaStatus {
    node_id: String,
    name: String,
    role: &'static str,
    protection_source: &'static str,
    desired: Desired,
    reserve_bytes: Option<u64>,
    threshold_bytes: Option<u64>,
    enforcement: &'static str,
    observation_health: &'static str,
    provider_observation: Option<ProviderStatus>,
    receipt: Option<Receipt>,
    quota_configured: bool,
    #[serde(flatten)]
    portal: Option<PortalFields>,
    #[serde(skip)]
    cycle_end: NaiveDate,
}

impl NodeQuotaStatus {
    fn load(s: &ServerSettings, db: &Store, id: &str, now: DateTime<Utc>) -> Result<Self, String> {
        let node = &s.nodes[id];
        let (decision, policy, obs, node_override, enforcement, receipt, quota_configured, portal) =
            if id == s.portal_node_id() {
                let v = EffectiveRoster::in_snapshot_at(s, db, now)?;
                let enforcement = v.enforcement();
                let receipt = v.receipt.filter(|p| {
                    p.identity.database_identity == v.identity.database_identity
                        && p.identity.node_id == id
                });
                let execution = receipt.as_ref().map(|p| p.execution.clone());
                let portal = PortalFields {
                    identity: v.identity,
                    execution: execution.clone(),
                    last_observation: receipt.map(|p| p.observation),
                    observation: v.observation.health(),
                    measurement: v.observation,
                };
                (
                    v.decision,
                    v.policy,
                    v.provider_observation,
                    v.node_override,
                    enforcement,
                    execution.map(Receipt::Portal),
                    v.quota_configured,
                    Some(portal),
                )
            } else {
                let v = reconcile::load_edge_quota_view(s, db, id, now)?;
                let configured = node.privileged_reserve.is_some()
                    || v.node_override.is_some()
                    || v.provider_observation.is_some();
                let receipt = v.receipt.map(|r| Receipt::Edge {
                    applied_generation: r.applied_generation,
                    roster_digest: r.roster_digest,
                    verification_level: r.verification_level,
                    verified_at: timestamp(r.verified_at_unix),
                });
                (
                    v.decision,
                    v.policy,
                    v.provider_observation,
                    v.node_override,
                    v.enforcement,
                    receipt,
                    configured,
                    None,
                )
            };
        let provider = node.is_provider_managed();
        let provider_observation = obs.filter(|_| provider).map(|o| ProviderStatus {
            used_bytes: o.used_bytes,
            plan_total_bytes: o.plan_total_bytes,
            next_reset_at: timestamp(o.next_reset_unix),
            observed_at: timestamp(o.observed_at_unix),
            provider_suspended: o.provider_suspended,
            degraded: policy.node_degraded,
        });
        let (plan, observation_health) = if provider {
            let plan = provider_observation
                .as_ref()
                .zip(node.privileged_reserve)
                .and_then(|(o, r)| ResolvedPlanReserve::new(o.plan_total_bytes, r).ok());
            let health = match &provider_observation {
                None => "uninitialized",
                Some(o) if o.degraded => "degraded",
                Some(_) => "healthy",
            };
            (plan, health)
        } else {
            let health = match &portal {
                None => "disabled",
                Some(p) if p.measurement.state == reconcile::ObservationState::Uninitialized => {
                    "uninitialized"
                }
                Some(p) => p.observation,
            };
            (s.resolved_local_plan_reserve_for(id)?, health)
        };
        let override_expires_at = node_override
            .filter(|_| policy.active_override.is_some())
            .and_then(|o| o.expires_at_unix)
            .and_then(timestamp);
        Ok(Self {
            node_id: id.into(),
            name: s.redacted_node_name(id, false),
            role: if portal.is_some() { "portal" } else { "edge" },
            protection_source: if provider {
                "provider"
            } else if portal.is_some() {
                "local_meter"
            } else {
                "manual"
            },
            desired: Desired {
                decision,
                override_expires_at,
                resume_date: policy.node_resume_date,
            },
            reserve_bytes: plan.map(|p| p.reserve_bytes()),
            threshold_bytes: plan.map(|p| p.plan_total_bytes() - p.reserve_bytes()),
            enforcement,
            observation_health,
            provider_observation,
            receipt,
            quota_configured,
            portal,
            cycle_end: current_cycle_for(s, id, now)?.cycle_end,
        })
    }

    fn usage(&self) -> String {
        if let Some(o) = &self.provider_observation {
            format!(
                "{} / {}",
                format_bytes(o.used_bytes),
                format_bytes(o.plan_total_bytes)
            )
        } else if self.protection_source == "local_meter"
            && let Some(bytes) = self
                .portal
                .as_ref()
                .and_then(|p| p.measurement.last_known_node_billed_bytes)
        {
            format_bytes(bytes)
        } else {
            "-".into()
        }
    }

    fn name(&self) -> String {
        // Validation fills a missing display name with the node ID.
        if self.name.is_empty() || self.name == self.node_id {
            "-".into()
        } else {
            safe_text(&self.name)
        }
    }

    fn state(&self) -> &'static str {
        if self.desired.decision.node_protected {
            "protected"
        } else {
            "open"
        }
    }

    fn warnings(&self) {
        if self.desired.decision.zero_privileged_warning {
            println!("{}: warning: no effective privileged users", self.node_id);
        }
        if matches!(self.observation_health, "degraded" | "uninitialized") {
            println!(
                "{}: warning: {} observation {}",
                self.node_id, self.protection_source, self.observation_health
            );
        }
        if let Some(p) = &self.portal
            && let Some(reason) = &p.measurement.degraded_reason
        {
            println!("{}: local meter: {}", self.node_id, safe_text(reason));
        }
    }

    fn detail(&self) {
        let d = &self.desired.decision;
        println!(
            "{}  {}  ({}, {})",
            self.node_id,
            self.name(),
            self.role,
            self.protection_source
        );
        println!(
            "desired: {}  automatic protection: {}",
            self.state(),
            d.automatic_protection
        );
        println!(
            "  override: {}",
            override_label(
                d.override_mode,
                self.desired.override_expires_at.as_deref(),
                self.cycle_end
            )
        );
        if d.node_protected
            && let Some(date) = self.desired.resume_date
        {
            println!("  resume date: {date}");
        }
        if let (Some(reserve), Some(threshold)) = (self.reserve_bytes, self.threshold_bytes) {
            println!("  reserve: {reserve} bytes  threshold: {threshold} bytes");
        }
        println!(
            "  suspended IDs: {:?}  personal quota exceeded IDs: {:?}",
            d.suspended_account_ids, d.personal_exceeded_ids
        );
        println!(
            "observation: {}  usage: {}",
            self.observation_health,
            self.usage()
        );
        if let Some(o) = &self.provider_observation {
            println!(
                "  observed at: {}  next_reset: {}  provider suspended: {}",
                o.observed_at.as_deref().unwrap_or("-"),
                o.next_reset_at.as_deref().unwrap_or("-"),
                json!(o.provider_suspended)
            );
        } else if self.protection_source == "local_meter"
            && let Some(p) = &self.portal
        {
            println!(
                "  evaluated at: {}  cycle through {}",
                p.measurement.evaluated_at, self.cycle_end
            );
        }
        println!("enforcement: {}", self.enforcement);
        match &self.receipt {
            Some(Receipt::Portal(e)) => println!(
                "  {}  verified at: {}  instance: {}",
                json!(e.verification_level),
                safe_text(e.verified_at.as_deref().unwrap_or("-")),
                safe_text(e.service_instance.as_deref().unwrap_or("-"))
            ),
            Some(Receipt::Edge {
                applied_generation,
                verification_level,
                verified_at,
                ..
            }) => println!(
                "  {}  verified at: {}  applied generation: {applied_generation}",
                safe_text(verification_level),
                verified_at.as_deref().unwrap_or("-")
            ),
            None => {}
        }
        self.warnings();
    }
}

fn status(s: &ServerSettings, only: Option<&str>, json: bool) -> Result<(), String> {
    if let Some(id) = only
        && s.node(id).is_none()
    {
        return Err(format!("unknown node {id:?}"));
    }
    let nodes = Store::open_read_only(&s.database_path)?.read_snapshot(|db| {
        let now = Utc::now();
        s.nodes
            .keys()
            .filter(|id| only.is_none_or(|target| target == *id))
            .map(|id| NodeQuotaStatus::load(s, db, id, now))
            .collect::<Result<Vec<_>, _>>()
    })?;
    if json {
        let mut report = json!(
            nodes
                .iter()
                .find(|n| n.node_id == only.unwrap_or(s.portal_node_id()))
                .expect("validated node")
        );
        if only.is_none() {
            report["nodes"] = json!(nodes);
        }
        println!("{report}");
    } else if let [node] = nodes.as_slice() {
        node.detail();
    } else {
        let rows = nodes
            .iter()
            .map(|n| {
                vec![
                    safe_text(&n.node_id),
                    n.name(),
                    n.role.into(),
                    n.protection_source.into(),
                    n.state().into(),
                    mode_name(n.desired.decision.override_mode).into(),
                    n.usage(),
                    n.enforcement.into(),
                ]
            })
            .collect::<Vec<_>>();
        println!(
            "{}",
            Ui::detect().table(
                &[
                    "Node",
                    "Name",
                    "Role",
                    "Source",
                    "Desired",
                    "Override",
                    "Usage",
                    "Enforcement"
                ],
                &rows
            )
        );
        for n in &nodes {
            n.warnings();
        }
    }
    Ok(())
}

#[test]
fn deadlines_use_first_valid_local_instant() {
    let now = DateTime::parse_from_rfc3339("2018-01-01T00:00:00Z")
        .unwrap()
        .to_utc();
    for (date, zone, instant) in [
        ("2018-11-04", "America/Sao_Paulo", "2018-11-04T03:00:00Z"),
        ("2018-11-04", "America/Havana", "2018-11-04T04:00:00Z"),
        (" 2018-02-01 ", "Asia/Shanghai", "2018-01-31T16:00:00Z"),
    ] {
        assert_eq!(
            parse_until(date, zone, now),
            parse_until(instant, "UTC", now)
        );
    }
    for bad in [
        "",
        "2018-01-01",
        "yesterday",
        "2018-02-30",
        "+2099-01-1",
        "2099-1-01",
    ] {
        assert!(parse_until(bad, "UTC", now).is_err());
    }
}
