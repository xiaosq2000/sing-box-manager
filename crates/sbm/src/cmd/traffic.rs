use chrono::Utc;
use clap::Subcommand;
use sbm::config::ServerSettings;
use sbm::store::Store;
use sbm::telemetry::{TelemetryStore, intersect_domain_window, telemetry_db_path};
use sbm::time::{billing_cycle_for_date, billing_cycle_for_month, local_date};
use sbm_ui::{Ui, format_bytes};

#[derive(Subcommand)]
pub(super) enum TrafficAction {
    /// Show billing-cycle totals ranked by user.
    Summary {
        #[arg(long)]
        cycle: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show detailed cycle usage and 30-day trend for one user.
    User {
        username: String,
        #[arg(long)]
        json: bool,
    },
    /// Show top domains across all users (requires record_domains = true).
    Domains {
        #[arg(long)]
        cycle: Option<String>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

pub(super) fn run_traffic_command(
    settings: &ServerSettings,
    action: TrafficAction,
    ui: &Ui,
) -> Result<(), String> {
    let store = Store::open_read_only(&settings.database_path)?;
    let telemetry = TelemetryStore::open_read_only(&telemetry_db_path(&settings.database_path))?;
    let now = Utc::now();
    let today = local_date(now, &settings.traffic_stats.timezone)?;

    match action {
        TrafficAction::Summary { cycle, json } => {
            let bounds = match cycle {
                Some(ref m) => billing_cycle_for_month(m, settings.traffic_stats.billing_day)?,
                None => billing_cycle_for_date(today, settings.traffic_stats.billing_day),
            };
            let active = store.account_names()?;
            let list = match &telemetry {
                Some(t) => t.operator_traffic_summary_for_cycle(&active, &bounds)?,
                None => Vec::new(),
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "cycle_month": bounds.cycle_month,
                        "start": bounds.start.to_string(),
                        "end": bounds.end.to_string(),
                        "users": list,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{}",
                    ui.header(&format!(
                        "Traffic Summary ({} .. {})",
                        bounds.start, bounds.end
                    ))
                );
                let rows: Vec<Vec<String>> = list
                    .iter()
                    .map(|u| {
                        vec![
                            u.username.clone(),
                            format_bytes(u.upload_bytes),
                            format_bytes(u.download_bytes),
                            format_bytes(u.total_bytes),
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(&["User", "Upload", "Download", "Total"], &rows)
                );
            }
            Ok(())
        }
        TrafficAction::User { username, json } => {
            let id = store.account_id_by_username(&username)?;
            let (usage, series) = match (&telemetry, id) {
                (Some(t), Some(aid)) => t.read_snapshot(|t| {
                    Ok((
                        t.user_usage_by_id(aid, settings, now)?,
                        t.user_daily_series_by_id(aid, today, 30)?,
                    ))
                })?,
                _ => (
                    TelemetryStore::empty_usage(settings, now)?,
                    TelemetryStore::empty_daily_series(today, 30),
                ),
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "usage": usage,
                        "daily_series": series,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("{}", ui.header(&format!("Traffic · {username}")));
                println!(
                    "{}",
                    ui.kv(
                        "Cycle",
                        &format!(
                            "{} ~ {} ({})",
                            usage.cycle_start, usage.cycle_end, usage.timezone
                        ),
                        10
                    )
                );
                println!("{}", ui.kv("Upload", &format_bytes(usage.upload_bytes), 10));
                println!(
                    "{}",
                    ui.kv("Download", &format_bytes(usage.download_bytes), 10)
                );
                println!(
                    "{}",
                    ui.kv("Billed", &format_bytes(usage.billed_bytes()), 10)
                );
            }
            Ok(())
        }
        TrafficAction::Domains { cycle, limit, json } => {
            let bounds = match cycle {
                Some(ref m) => billing_cycle_for_month(m, settings.traffic_stats.billing_day)?,
                None => billing_cycle_for_date(today, settings.traffic_stats.billing_day),
            };
            let (window, truncated) = intersect_domain_window(bounds.start, bounds.end, today);
            if truncated {
                eprintln!(
                    "note: domain telemetry is retained for 90 days; results for {} .. {} are truncated to the active retention window",
                    bounds.start, bounds.end
                );
            }
            let active = store.account_names()?;
            let rows = match (&telemetry, window) {
                (Some(t), Some((start, end))) => {
                    t.operator_top_domains(&active, start, end, limit)?
                }
                _ => Vec::new(),
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                );
            } else {
                let table_rows: Vec<Vec<String>> = rows
                    .iter()
                    .map(|r| {
                        vec![
                            r.domain.clone(),
                            format_bytes(r.upload_bytes),
                            format_bytes(r.download_bytes),
                            format_bytes(r.total_bytes()),
                            r.connections.to_string(),
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(
                        &["Domain", "Upload", "Download", "Total", "Conns"],
                        &table_rows
                    )
                );
            }
            Ok(())
        }
    }
}
