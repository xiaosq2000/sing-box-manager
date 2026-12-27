use chrono::Utc;
use clap::Subcommand;
use sbm::config::ServerSettings;
use sbm::store::Store;
use sbm::telemetry::{
    SourcesStatus, TelemetryStore, clamp_query_limit, intersect_domain_window, telemetry_db_path,
};
use sbm::time::{billing_cycle_for_date, billing_cycle_for_month, local_date};
use sbm_ui::{Ui, format_bytes, safe_text};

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
    /// Show top domains across all users or one `--user` (requires record_domains = true).
    Domains {
        /// Restrict top domains to one account username.
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        cycle: Option<String>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Show 7-day rolling source IPs and /24·/48 prefixes (global or for one user).
    Sources {
        /// Optional username for detailed per-IP source breakdown.
        user: Option<String>,
        /// Redact source IPs and /24·/48 prefixes in both table and JSON output.
        #[arg(long)]
        redact: bool,
        /// Emit versioned machine-readable JSON (`schema_version: 1`).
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
    let billing_day = settings.portal_node().effective_billing_day();
    let today = local_date(now, &settings.traffic_stats.timezone)?;

    match action {
        TrafficAction::Summary { cycle, json } => {
            let stats = &settings.traffic_stats;
            let current_bounds = billing_cycle_for_date(today, billing_day);
            let bounds = match cycle {
                Some(m) => billing_cycle_for_month(&m, billing_day)?,
                None => current_bounds.clone(),
            };
            let is_current_cycle = bounds == current_bounds;
            let active = store.account_names()?;
            let (list, portal) = match &telemetry {
                Some(t) => t.read_snapshot(|t| {
                    Ok((
                        t.operator_traffic_summary_for_cycle(&active, &bounds)?,
                        TelemetryStore::portal_cycle_summary(Some(t), &active, settings, &bounds)?,
                    ))
                })?,
                None => (
                    Vec::new(),
                    TelemetryStore::portal_cycle_summary(None, &active, settings, &bounds)?,
                ),
            };
            let node = &portal.node;
            let resume = bounds.resume_date();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "cycle_month": bounds.cycle_month,
                        "start": bounds.start.to_string(),
                        "end": bounds.end.to_string(),
                        "users": list,
                        "timezone": stats.timezone,
                        "is_current_cycle": is_current_cycle,
                        "recomputed_with_current_config": !is_current_cycle,
                        "portal_summary": {
                            "node_id": node.node_id,
                            "billing_multiplier": node.billing_multiplier,
                            "upload_bytes": node.upload_bytes,
                            "download_bytes": node.download_bytes,
                            "raw_bytes": node.raw_bytes,
                            "billed_bytes": node.billed_bytes,
                            "active_billed_bytes": node.active_billed_bytes,
                            "deleted_billed_bytes": node.deleted_billed_bytes,
                            "plan_total_bytes": portal.plan_total_bytes,
                            "quota_percent": portal.quota_percent,
                            "remaining_bytes": portal.remaining_bytes,
                            "resume_date": resume.to_string(),
                        },
                        "portal_users": portal.users,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                let note = if is_current_cycle {
                    ""
                } else if bounds.start > current_bounds.start {
                    " (future cycle; recomputed with current config)"
                } else {
                    " (historical; recomputed with current config)"
                };
                println!(
                    "{}",
                    ui.header(&format!(
                        "Traffic Summary ({} .. {}, {}){note}",
                        bounds.start, bounds.end, stats.timezone
                    ))
                );
                let kv = |key: &str, value: String| println!("{}", ui.kv(key, &value, 12));
                kv(
                    "Scope Node",
                    format!(
                        "{} ({}x)",
                        safe_text(&node.node_id),
                        node.billing_multiplier
                    ),
                );
                let mut total = format!(
                    "Up {} · Down {} · Raw {} · Billed {}",
                    format_bytes(node.upload_bytes),
                    format_bytes(node.download_bytes),
                    format_bytes(node.raw_bytes),
                    format_bytes(node.billed_bytes)
                );
                if node.deleted_billed_bytes > 0 {
                    total.push_str(&format!(
                        " (incl. {} deleted)",
                        format_bytes(node.deleted_billed_bytes)
                    ));
                }
                kv("Total", total);
                if let (Some(cap), Some(pct), Some(rem)) = (
                    portal.plan_total_bytes,
                    portal.quota_percent,
                    portal.remaining_bytes,
                ) {
                    let mut quota = format!(
                        "{} / {} ({pct:.1}%) · Remaining {}",
                        format_bytes(node.billed_bytes),
                        format_bytes(cap),
                        format_bytes(rem)
                    );
                    if is_current_cycle {
                        quota.push_str(&format!(" · Resets {resume}"));
                    }
                    kv("Quota", quota);
                }
                let rows: Vec<Vec<String>> = portal
                    .users
                    .iter()
                    .map(|u| {
                        vec![
                            safe_text(&u.username),
                            format_bytes(u.upload_bytes),
                            format_bytes(u.download_bytes),
                            format_bytes(u.raw_bytes),
                            format_bytes(u.billed_bytes),
                            format!("{:.1}%", u.share_percent),
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(
                        &["User", "Upload", "Download", "Total", "Billed", "Share"],
                        &rows
                    )
                );
                let all_nodes = list
                    .iter()
                    .fold(0u64, |sum, u| sum.saturating_add(u.total_bytes));
                if all_nodes > node.active_raw_bytes {
                    println!(
                        "All nodes (existing accounts): {} raw",
                        format_bytes(all_nodes)
                    );
                }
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
        TrafficAction::Domains {
            user,
            cycle,
            limit,
            json,
        } => {
            let bounds = match cycle {
                Some(ref m) => billing_cycle_for_month(m, billing_day)?,
                None => billing_cycle_for_date(today, billing_day),
            };
            let capped_limit = clamp_query_limit(limit);
            let target_account_id = match user.as_deref() {
                Some(username) => Some(
                    store
                        .account_id_by_username(username)?
                        .ok_or_else(|| format!("account not found: {username}"))?,
                ),
                None => None,
            };
            let (window, truncated) = intersect_domain_window(bounds.start, bounds.end, today);
            if truncated {
                eprintln!(
                    "note: domain telemetry is retained for 90 days; results for {} .. {} are truncated to the active retention window",
                    bounds.start, bounds.end
                );
            }
            let rows = match (&telemetry, window, target_account_id) {
                (Some(t), Some((start, end)), Some(aid)) => {
                    t.user_top_domains_by_id(aid, start, end, capped_limit)?
                }
                (Some(t), Some((start, end)), None) => {
                    let active = store.account_names()?;
                    t.operator_top_domains(&active, start, end, capped_limit)?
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
        TrafficAction::Sources { user, redact, json } => {
            // Single authoritative active-account snapshot for both target resolution and filtering.
            let active = store.account_names()?;
            let target = match user {
                Some(username) => {
                    let aid = active
                        .iter()
                        .find_map(|(&id, name)| (name == &username).then_some(id))
                        .ok_or_else(|| format!("account not found: {username}"))?;
                    Some((aid, username))
                }
                None => None,
            };
            let scope_node = settings.portal_node_id();
            let mut report = TelemetryStore::build_sources_report(
                telemetry.as_ref(),
                &active,
                target,
                scope_node,
                &settings.traffic_stats.timezone,
                today,
                settings.traffic_stats.enabled,
            )?;
            if redact {
                report.apply_redaction();
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                let title = match &report.user {
                    Some(u) => format!("Traffic Sources · {}", safe_text(u)),
                    None => "Traffic Sources".to_string(),
                };
                println!("{}", ui.header(&title));
                println!(
                    "{}",
                    ui.kv("Scope Node", &safe_text(&report.scope_node), 14)
                );
                println!(
                    "{}",
                    ui.kv(
                        "Window",
                        &format!(
                            "{} .. {} ({}, {}d)",
                            report.window_start,
                            report.window_end,
                            report.timezone,
                            report.retention_days
                        ),
                        14,
                    )
                );
                println!(
                    "{}",
                    ui.kv(
                        "Bytes Basis",
                        "raw dataplane bytes (unweighted; excludes billing_multiplier)",
                        14,
                    )
                );
                let status_text = match report.status {
                    SourcesStatus::Ok => {
                        "ok (observations present; traffic_stats.enabled = true)".to_string()
                    }
                    SourcesStatus::NoRecords => {
                        "no_records (traffic_stats.enabled = true; no observations in window)"
                            .to_string()
                    }
                    SourcesStatus::StatsDisabled => {
                        "stats_disabled (traffic_stats.enabled = false)".to_string()
                    }
                    SourcesStatus::NoTelemetry => {
                        "no_telemetry (telemetry database or source table not initialized yet)"
                            .to_string()
                    }
                };
                println!("{}", ui.kv("Status", &status_text, 14));
                if report.redacted {
                    println!("{}", ui.kv("Privacy", "redacted", 14));
                }

                match report.status {
                    SourcesStatus::NoTelemetry => {
                        println!(
                            "{}",
                            ui.warn(&format!(
                                "no source IP telemetry available yet for node '{}'",
                                safe_text(&report.scope_node)
                            ))
                        );
                        return Ok(());
                    }
                    SourcesStatus::NoRecords => {
                        println!(
                            "{}",
                            ui.warn(&format!(
                                "no source IP observations recorded for node '{}' in {} .. {} (collector may not have seen traffic yet or may be paused with --no-collector)",
                                safe_text(&report.scope_node),
                                report.window_start,
                                report.window_end,
                            ))
                        );
                        return Ok(());
                    }
                    SourcesStatus::StatsDisabled if report.users.is_empty() => {
                        println!(
                            "{}",
                            ui.warn("traffic statistics collection is disabled; no retained source IP records in window")
                        );
                        return Ok(());
                    }
                    SourcesStatus::StatsDisabled => {
                        println!(
                            "{}",
                            ui.warn("traffic statistics collection is disabled; showing retained records only")
                        );
                    }
                    SourcesStatus::Ok => {}
                }

                println!(
                    "{}",
                    ui.kv(
                        "Summary",
                        &format!(
                            "{} IPs · {} prefixes ({} /24, {} /48) · Raw {} · {} conns",
                            report.distinct_source_ips,
                            report.distinct_prefixes,
                            report.distinct_ipv4_24_prefixes,
                            report.distinct_ipv6_48_prefixes,
                            format_bytes(report.raw_total_bytes),
                            report.connections,
                        ),
                        14,
                    )
                );

                if let Some(ref entries) = report.sources {
                    let rows: Vec<Vec<String>> = entries
                        .iter()
                        .map(|e| {
                            vec![
                                e.source_ip.clone(),
                                e.prefix.clone(),
                                e.first_seen_date.clone(),
                                e.last_seen_date.clone(),
                                format_bytes(e.raw_upload_bytes),
                                format_bytes(e.raw_download_bytes),
                                format_bytes(e.raw_total_bytes),
                                e.connections.to_string(),
                            ]
                        })
                        .collect();
                    println!(
                        "{}",
                        ui.table(
                            &[
                                "Source IP",
                                "Prefix",
                                "First Seen",
                                "Last Seen",
                                "Raw Up",
                                "Raw Down",
                                "Raw Total",
                                "Conns"
                            ],
                            &rows
                        )
                    );
                } else {
                    let rows: Vec<Vec<String>> = report
                        .users
                        .iter()
                        .map(|u| {
                            vec![
                                u.username.clone(),
                                u.distinct_source_ips.to_string(),
                                u.distinct_ipv4_24_prefixes.to_string(),
                                u.distinct_ipv6_48_prefixes.to_string(),
                                u.distinct_prefixes.to_string(),
                                format_bytes(u.raw_total_bytes),
                                u.connections.to_string(),
                            ]
                        })
                        .collect();
                    println!(
                        "{}",
                        ui.table(
                            &[
                                "User",
                                "IPs",
                                "/24",
                                "/48",
                                "Prefixes",
                                "Raw Total",
                                "Conns"
                            ],
                            &rows
                        )
                    );
                }
            }
            Ok(())
        }
    }
}
