use chrono::Utc;
use sbm::{
    config::ServerSettings,
    quota::OverrideMode,
    reconcile::{EffectiveRoster, current_cycle},
    store::Store,
};
use serde_json::json;

#[derive(clap::Subcommand, Debug, Clone)]
pub enum Action {
    /// Query providers on this workstation and reconcile Portal and Edge enforcement.
    Sync {
        #[arg(long)]
        node: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
        #[arg(long,default_value=sbm::provision::DEFAULT_REMOTE_ROOT)]
        remote_root: String,
    },
    /// Compare current policy with the last root receipt without writing any state.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Request shared protection for the rest of this billing cycle.
    Protect {
        #[arg(long)]
        json: bool,
    },
    /// Override shared protection only; personal quotas still apply.
    Allow {
        #[arg(long)]
        json: bool,
    },
    /// Clear the override for this billing cycle.
    Auto {
        #[arg(long)]
        json: bool,
    },
}

pub(super) fn sync(
    cli: &super::Cli,
    node: Option<&str>,
    dry_run: bool,
    json: bool,
    remote_root: &str,
) -> Result<(), String> {
    use sbm::quota_sync::{self, QuotaSyncOptions};
    use sbm_ui::{Ui, safe_text};
    if cli.remote.is_some() {
        return Err("sbm quota sync always runs locally on the operator workstation (provider API keys never leave the workstation); omit --remote".into());
    }
    let project_root = super::resolve_project_root();
    let dotenv = super::load_local_env(&project_root);
    let s = ServerSettings::load_operator(cli.config.as_deref(), &project_root, &dotenv)?;
    let report = quota_sync::run(
        &s,
        QuotaSyncOptions {
            node,
            dry_run,
            remote_root,
            lock_path: None,
        },
    )?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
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
    }
    report.result()
}

pub fn run(s: &ServerSettings, action: Action) -> Result<(), String> {
    let (mode, json) = match action {
        Action::Sync { .. } => return Err("quota sync requires workstation dispatch".into()),
        Action::Status { json } => return status(s, json),
        Action::Protect { json } => (Some(OverrideMode::Protect), json),
        Action::Allow { json } => (Some(OverrideMode::Allow), json),
        Action::Auto { json } => (None, json),
    };
    let mut store = Store::open(&s.database_path)?;
    let cycle = current_cycle(s, Utc::now())?;
    if let Some(mode) = mode {
        store.set_node_quota_override(&cycle, mode)?;
    } else {
        store.clear_node_quota_override(&cycle.node_id, Some(&cycle))?;
    }
    super::trigger_sync_or_err(&s.sync_trigger_path, "quota intent saved")?;
    if json {
        println!(
            "{}",
            json!({"saved":true,"cycle_identity":cycle,"override_mode":mode,"sync_requested":true})
        )
    } else {
        println!(
            "Saved {} for {} through {}; sync requested, enforcement not yet confirmed.",
            match mode {
                Some(OverrideMode::Protect) => "protect",
                Some(OverrideMode::Allow) => "allow",
                None => "auto",
            },
            cycle.node_id,
            cycle.cycle_end
        )
    }
    Ok(())
}
fn status(s: &ServerSettings, json: bool) -> Result<(), String> {
    let store = Store::open_read_only(&s.database_path)?;
    let view = EffectiveRoster::load(s, &store)?;
    let reserve = s.resolved_plan_reserve()?;
    let threshold = reserve.map(|p| p.plan_total_bytes() - p.reserve_bytes());
    let receipt = view.receipt.as_ref().filter(|p| {
        p.identity.database_identity == view.identity.database_identity
            && p.identity.node_id == view.identity.node_id
    });
    if json {
        let report = json!({
            "identity":view.identity,
            "desired":view.decision,
            "reserve_bytes":reserve.map(|p|p.reserve_bytes()),
            "threshold_bytes":threshold,
            "enforcement":view.enforcement(),
            "execution":receipt.map(|p|&p.execution),
            "last_observation":receipt.map(|p|&p.observation),
            "observation":view.observation.health(),
            "measurement":view.observation,
            "quota_configured":view.quota_configured,
        });
        println!("{report}");
    } else {
        let d = &view.decision;
        let cycle = &view.identity.cycle_identity;
        println!(
            "desired: {} ({} through {})",
            if d.node_protected {
                "protected"
            } else {
                "open"
            },
            cycle.node_id,
            cycle.cycle_end
        );
        println!(
            "  automatic protection: {}  override: {}",
            d.automatic_protection,
            json!(d.override_mode)
        );
        if let Some(plan) = reserve {
            println!(
                "  reserve: {} bytes  threshold: {} bytes",
                plan.reserve_bytes(),
                plan.plan_total_bytes() - plan.reserve_bytes()
            );
        }
        println!(
            "  suspended IDs: {:?}  personal quota exceeded IDs: {:?}",
            d.suspended_account_ids, d.personal_exceeded_ids
        );
        if d.zero_privileged_warning {
            println!("  warning: no effective privileged users");
        }
        println!("enforcement: {}", view.enforcement());
        if let Some(p) = receipt {
            println!(
                "  {}  verified at: {}  instance: {}",
                json!(p.execution.verification_level),
                p.execution.verified_at.as_deref().unwrap_or("unknown"),
                p.execution.service_instance.as_deref().unwrap_or("unknown")
            );
        }
        println!(
            "observation: {} ({})",
            view.observation.health(),
            view.observation.evaluated_at
        );
        if let Some(reason) = &view.observation.degraded_reason {
            println!("  {reason}");
        }
        if let Some(bytes) = view.observation.last_known_node_billed_bytes {
            println!("  last known: {bytes} billed bytes");
        }
    }
    Ok(())
}
