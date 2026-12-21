use chrono::Utc;
use clap::Subcommand;
use sbm::config::ServerSettings;
use sbm::store::Store;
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
    let now = Utc::now();
    let today = local_date(now, &settings.traffic_stats.timezone)?;

    match action {
        TrafficAction::Summary { cycle, json } => {
            let bounds = match cycle {
                Some(ref m) => billing_cycle_for_month(m, settings.traffic_stats.billing_day)?,
                None => billing_cycle_for_date(today, settings.traffic_stats.billing_day),
            };
            let list = store.operator_traffic_summary_for_cycle(&bounds)?;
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
            let usage = store.user_usage_by_id(id, settings, now)?;
            let series = store.user_daily_series_by_id(id, today, 30)?;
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
            let rows = store.operator_top_domains(bounds.start, bounds.end, limit)?;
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
