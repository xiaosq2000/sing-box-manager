use std::collections::BTreeSet;

use chrono::Utc;
use sbm::config::ServerSettings;
use sbm::store::Store;
use sbm::telemetry::{
    AccountClientsSummary, ClientEndpointRecord, ClientsReport, ClientsStatus, SourcesStatus,
    TelemetryStore, telemetry_db_path,
};
use sbm_ui::Ui;

use super::traffic::render_source_ip_table;

pub(super) fn run_clients_command(
    settings: &ServerSettings,
    user: Option<String>,
    all: bool,
    redact: bool,
    json: bool,
    ui: &Ui,
) -> Result<(), String> {
    let accounts = Store::open_read_only(&settings.database_path)?.account_metadata()?;
    let telemetry = TelemetryStore::open_read_only(&telemetry_db_path(&settings.database_path))?;
    let mut report = TelemetryStore::build_clients_report(
        telemetry.as_ref(),
        &accounts,
        user.as_deref(),
        all,
        settings.portal_node_id(),
        &settings.traffic_stats,
        Utc::now(),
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
        render(ui, &report);
    }
    Ok(())
}

fn render(ui: &Ui, r: &ClientsReport) {
    let title = r
        .user
        .as_ref()
        .map_or_else(|| "Clients".into(), |u| format!("Clients · {u}"));
    println!("{}", ui.header(&title));
    let kv = |key, value: String| println!("{}", ui.kv(key, &value, 10));
    kv(
        "Clients",
        format!(
            "portal-wide {}d ({} .. {} UTC)",
            r.client_retention_days, r.client_window_start, r.client_window_end
        ),
    );
    kv(
        "Sources",
        format!(
            "{} {}d dataplane ({} .. {}, {})",
            r.scope_node,
            r.source_retention_days,
            r.source_window_start,
            r.source_window_end,
            r.timezone
        ),
    );
    let clients = match r.status {
        ClientsStatus::Ok => "ok",
        ClientsStatus::NoRecords => "no records",
        ClientsStatus::NoTelemetry => "no telemetry",
    };
    let sources = match r.sources_status {
        SourcesStatus::Ok => "ok",
        SourcesStatus::NoRecords => "no records",
        SourcesStatus::NoTelemetry => "no telemetry",
        SourcesStatus::StatsDisabled => "stats disabled (retained records only)",
    };
    kv("Status", format!("clients: {clients} · sources: {sources}"));
    if r.redacted {
        kv("Privacy", "redacted".into());
    }
    if let (Some(user), Some(enabled)) = (&r.user, r.user_enabled) {
        let state = if enabled { "enabled" } else { "disabled" };
        kv("Account", format!("{user} ({state})"));
    }
    if let Some(c) = &r.coverage {
        kv(
            "Coverage",
            format!(
                "{} enabled · {} observed (30d) · {} dataplane-only (7d) · {} idle",
                c.enabled_accounts, c.observed_accounts, c.dataplane_only_accounts, c.idle_accounts
            ),
        );
    }
    if let Some(d) = &r.distribution {
        for (label, counts) in [
            ("sbc", &d.sbc_versions),
            ("Mobile", &d.mobile_clients),
            ("Core", &d.core_versions),
        ] {
            if !counts.is_empty() {
                kv(
                    label,
                    counts
                        .iter()
                        .map(|(k, n)| format!("{k}: {n}"))
                        .collect::<Vec<_>>()
                        .join(" · "),
                );
            }
        }
    }
    if !r.all && r.user.is_none() {
        let headers = ["User", "Clients (30d)", "Core", "7d Sources", "Last Seen"];
        let rows: Vec<_> = r.accounts.iter().map(overview_row).collect();
        println!("{}", ui.table(&headers, &rows));
    } else {
        render_clients(ui, r);
    }
    if let Some(report) = &r.sources {
        let entries = report.sources.as_deref().unwrap_or_default();
        if entries.is_empty() {
            println!("{}", ui.warn(&format!("7d source IPs: {sources}")));
            return;
        }
        println!("{}", render_source_ip_table(ui, entries));
    }
}

fn render_clients(ui: &Ui, r: &ClientsReport) {
    let headers = if r.all {
        ["User", "Client", "Version", "Core", "Last Seen", "Last Sub"]
    } else {
        [
            "Client",
            "Version",
            "Core",
            "First Seen",
            "Last Seen",
            "Last Sub",
        ]
    };
    let mut rows = Vec::new();
    for account in &r.accounts {
        if r.all && account.clients.is_empty() {
            let label = if account.distinct_source_ips > 0 {
                "(unobserved · 7d traffic)"
            } else {
                "(none)"
            };
            rows.push(vec![account.username.clone(), label.into()]);
        }
        for c in &account.clients {
            let mut row = vec![
                c.client_key.clone(),
                value(&c.client_version),
                value(&c.core_version),
            ];
            if r.all {
                row.insert(0, account.username.clone());
            } else {
                row.push(c.first_seen_at.clone());
            }
            row.extend([c.last_seen_at.clone(), value(&c.last_subscription_at)]);
            rows.push(row);
        }
    }
    println!("{}", ui.table(&headers, &rows));
}

fn value(field: &Option<String>) -> String {
    field.as_deref().unwrap_or("—").to_owned()
}

fn overview_row(a: &AccountClientsSummary) -> Vec<String> {
    let clients = if a.clients.is_empty() {
        "unobserved".into()
    } else {
        a.clients
            .iter()
            .map(ClientEndpointRecord::label)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let cores: BTreeSet<_> = a
        .clients
        .iter()
        .filter_map(|c| c.core_version.as_deref())
        .collect();
    let sources = if a.distinct_source_ips == 0 {
        "—".into()
    } else {
        format!(
            "{} IPs / {} pfx",
            a.distinct_source_ips, a.distinct_prefixes
        )
    };
    vec![
        a.username.clone(),
        clients,
        if cores.is_empty() {
            "—".into()
        } else {
            cores.into_iter().collect::<Vec<_>>().join(", ")
        },
        sources,
        value(&a.latest_seen_at),
    ]
}
