//! Purely local workstation read-only VPS provider billing observation (`sbm billing`).
//!
//! Security & architectural invariants:
//! - Strictly read-only vendor API queries on the operator workstation; never forwards over SSH
//!   and never touches VPS files.
//! - Reuses `ReleaseHttpClient` with `max_redirects = 0`, bounded deadlines, and URL query redaction.
//! - Concurrency scheduler works over vendor-opaque `PreparedQuery` + `NodeBillingOutcome` ADT
//!   using a bounded sliding window (`JoinSet`), preserving deterministic node order and converting
//!   task-level failures into per-node error rows rather than dropping the report.

pub mod config;
pub mod kiwivm;

use std::collections::HashMap;
use std::env;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::config::ServerSettings;
use crate::http_client::ReleaseHttpClient;

pub use config::{ProviderAuthError, ProviderAuthSource, ProviderConfig};
pub use kiwivm::KIWIVM_API_BASE;

pub const BILLING_SCHEMA_VERSION: u32 = 1;
const MAX_CONCURRENT_QUERIES: usize = 4;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BillingMetrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspended: Option<bool>,
    pub used_bytes: u64,
    pub plan_total_bytes: u64,
    pub remaining_bytes: u64,
    pub usage_percent: f64,
    pub provider_multiplier: f64,
    pub next_reset_at: String,
    pub next_reset_unix: i64,
}

impl BillingMetrics {
    pub fn into_outcome(self) -> NodeBillingOutcome {
        if self.suspended == Some(true) {
            NodeBillingOutcome::Suspended(self)
        } else {
            NodeBillingOutcome::Ok(self)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NodeBillingOutcome {
    Ok(BillingMetrics),
    Suspended(BillingMetrics),
    Unconfigured,
    Error { error: String },
}

/// Vendor-opaque prepared query executed by the bounded concurrency scheduler.
pub(crate) enum PreparedQuery {
    Kiwivm(kiwivm::KiwivmQuery),
}

impl PreparedQuery {
    pub(crate) async fn execute(
        self,
        http: &ReleaseHttpClient,
        kiwivm_api_base: &str,
    ) -> NodeBillingOutcome {
        match self {
            Self::Kiwivm(query) => kiwivm::execute_query(http, kiwivm_api_base, query).await,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeBillingRow {
    pub node_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(flatten)]
    pub outcome: NodeBillingOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingReport {
    pub schema_version: u32,
    pub observed_at: String,
    #[serde(skip)]
    observed_at_utc: Option<DateTime<Utc>>,
    pub timezone: String,
    pub nodes: Vec<NodeBillingRow>,
}

impl BillingReport {
    pub fn has_errors(&self) -> bool {
        self.nodes
            .iter()
            .any(|row| matches!(row.outcome, NodeBillingOutcome::Error { .. }))
    }

    pub fn observed_at_utc(&self) -> DateTime<Utc> {
        self.observed_at_utc.unwrap_or_else(|| {
            DateTime::parse_from_rfc3339(&self.observed_at)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now())
        })
    }
}

struct PendingTask {
    index: usize,
    node_id: String,
    name: String,
    provider: &'static str,
    query: PreparedQuery,
}

async fn run_bounded_queries<Fut>(
    mut results: Vec<Option<NodeBillingRow>>,
    pending: Vec<PendingTask>,
    run_one: impl Fn(PreparedQuery) -> Fut,
) -> Vec<NodeBillingRow>
where
    Fut: Future<Output = NodeBillingOutcome> + Send + 'static,
{
    let mut pending = pending.into_iter();
    let mut tasks = JoinSet::new();
    // Keep node identity outside the task so even a failed join produces its row.
    let mut inflight = HashMap::new();
    loop {
        for task in pending.by_ref().take(MAX_CONCURRENT_QUERIES - tasks.len()) {
            let id = tasks.spawn(run_one(task.query)).id();
            inflight.insert(id, (task.index, task.node_id, task.name, task.provider));
        }
        let Some(joined) = tasks.join_next_with_id().await else {
            break;
        };
        let (id, outcome) = joined.unwrap_or_else(|err| {
            let error = if err.is_panic() {
                "billing query task panicked unexpectedly"
            } else {
                "billing query task cancelled"
            };
            (
                err.id(),
                NodeBillingOutcome::Error {
                    error: error.into(),
                },
            )
        });
        let (index, node_id, name, provider) = inflight.remove(&id).expect("tracked billing task");
        results[index] = Some(NodeBillingRow {
            node_id,
            name,
            provider: Some(provider.into()),
            outcome,
        });
    }

    results
        .into_iter()
        .map(|slot| slot.expect("every scheduled billing node produces a row"))
        .collect()
}

/// Query authoritative provider billing for all nodes (or one `--node <id>`) on the local workstation.
pub fn query_billing(
    settings: &ServerSettings,
    node_filter: Option<&str>,
) -> Result<BillingReport, String> {
    query_billing_with_options(settings, node_filter, true, false)
}

pub fn query_billing_for_sync(
    settings: &ServerSettings,
    node_filter: Option<&str>,
) -> Result<BillingReport, String> {
    query_billing_with_options(settings, node_filter, false, false)
}

/// Unattended provider billing query that strictly ignores `api_key_env` and reads only SOPS inline keys.
pub fn query_billing_for_sync_inline_only(
    settings: &ServerSettings,
    node_filter: Option<&str>,
) -> Result<BillingReport, String> {
    query_billing_with_options(settings, node_filter, false, true)
}

fn query_billing_with_options(
    settings: &ServerSettings,
    node_filter: Option<&str>,
    require_provider_on_filter: bool,
    inline_only: bool,
) -> Result<BillingReport, String> {
    let http = ReleaseHttpClient {
        timeout: Duration::from_secs(10),
        overall_timeout: Some(Duration::from_secs(15)),
        max_retries: 1,
        max_redirects: 0,
        ..ReleaseHttpClient::default()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("build billing async runtime: {err}"))?;
    let result = rt.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(30),
            query_billing_with(
                settings,
                node_filter,
                &http,
                require_provider_on_filter,
                inline_only,
                KIWIVM_API_BASE,
                move |k| {
                    if inline_only {
                        Err(env::VarError::NotPresent)
                    } else {
                        env::var(k)
                    }
                },
                None,
            ),
        )
        .await
        .unwrap_or_else(|_| Err("provider billing query timed out after 30s".into()))
    });
    // Bound runtime teardown explicitly so a stalled blocking DNS lookup cannot hold
    // quota-sync.lock indefinitely during `Runtime::drop`.
    rt.shutdown_timeout(Duration::from_millis(50));
    result
}

#[allow(clippy::too_many_arguments)]
async fn query_billing_with<F>(
    settings: &ServerSettings,
    node_filter: Option<&str>,
    http: &ReleaseHttpClient,
    require_provider_on_filter: bool,
    inline_only: bool,
    kiwivm_api_base: &str,
    mut getenv: F,
    fixed_observed_at: Option<DateTime<Utc>>,
) -> Result<BillingReport, String>
where
    F: FnMut(&str) -> Result<String, env::VarError>,
{
    let target_ids: Vec<String> = match node_filter {
        Some(raw) => {
            let id = raw.trim();
            let node = settings
                .nodes
                .get(id)
                .ok_or_else(|| format!("unknown node {id:?}"))?;
            if require_provider_on_filter && node.provider.is_none() {
                return Err(format!(
                    "node {id:?} has no provider configured in inventory"
                ));
            }
            vec![id.to_string()]
        }
        None => settings.nodes.keys().cloned().collect(),
    };

    let mut rows = Vec::with_capacity(target_ids.len());
    let mut pending = Vec::new();
    for node_id in target_ids {
        let name = settings.redacted_node_name(&node_id, false);
        let provider = settings.nodes[&node_id].provider.as_ref();
        let outcome = match provider {
            None => NodeBillingOutcome::Unconfigured,
            Some(prov) if inline_only && !prov.has_inline_api_key() => NodeBillingOutcome::Error {
                error: "unattended --notify sync requires SOPS inline provider api_key (api_key_env is disabled)".to_string(),
            },
            Some(prov) => {
                let prepared = if inline_only {
                    prov.prepare_query_with(|_| Err(env::VarError::NotPresent))
                } else {
                    prov.prepare_query_with(&mut getenv)
                };
                match prepared {
                    Ok(query) => {
                        pending.push(PendingTask {
                            index: rows.len(),
                            node_id,
                            name,
                            provider: prov.kind_name(),
                            query,
                        });
                        rows.push(None);
                        continue;
                    }
                    Err(err) => NodeBillingOutcome::Error {
                        error: err.to_string(),
                    },
                }
            }
        };
        rows.push(Some(NodeBillingRow {
            node_id,
            name,
            provider: provider.map(|p| p.kind_name().into()),
            outcome,
        }));
    }

    let http = Arc::new(http.clone());
    let api_base = Arc::new(kiwivm_api_base.to_string());
    let rows = run_bounded_queries(rows, pending, move |query| {
        let h = Arc::clone(&http);
        let base = Arc::clone(&api_base);
        async move { query.execute(&h, &base).await }
    })
    .await;

    let observed_at_utc = fixed_observed_at.unwrap_or_else(Utc::now);
    Ok(BillingReport {
        schema_version: BILLING_SCHEMA_VERSION,
        observed_at: observed_at_utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        observed_at_utc: Some(observed_at_utc),
        timezone: settings.traffic_stats.timezone.clone(),
        nodes: rows,
    })
}

/// Format a positive provider billing multiplier cleanly (`1x`, `3x`, `0.33x`, `0.001x`, `<0.0001x`),
/// never rendering a positive multiplier as `0.00x`.
pub fn format_multiplier(mult: f64) -> String {
    if !mult.is_finite() || mult <= 0.0 {
        return format!("{mult}x");
    }
    if (mult - mult.round()).abs() < 1e-6 && mult >= 1.0 && mult < (u64::MAX as f64) {
        format!("{}x", mult.round() as u64)
    } else if mult >= 0.01 {
        format!("{mult:.2}x")
    } else if mult >= 0.0001 {
        let s = format!("{mult:.4}");
        let trimmed = s.trim_end_matches('0').trim_end_matches('.');
        format!("{trimmed}x")
    } else {
        "<0.0001x".to_string()
    }
}

/// Format `next_reset_unix` in `tz_name` with monotonic elapsed relative duration
/// (`due`, `<1h`, `1h..23h`, `1d..`).
pub fn format_reset_display(next_reset_unix: i64, now: DateTime<Utc>, tz_name: &str) -> String {
    let Some(reset_utc) = DateTime::<Utc>::from_timestamp(next_reset_unix, 0) else {
        return "-".to_string();
    };
    let date_str = match tz_name.parse::<Tz>() {
        Ok(tz) => reset_utc.with_timezone(&tz).format("%Y-%m-%d").to_string(),
        Err(_) => reset_utc.format("%Y-%m-%d").to_string(),
    };
    let delta_secs = reset_utc.timestamp().saturating_sub(now.timestamp());
    let rel = if delta_secs <= 0 {
        "due".to_string()
    } else if delta_secs < 3_600 {
        "<1h".to_string()
    } else if delta_secs < 86_400 {
        format!("{}h", delta_secs / 3_600)
    } else {
        format!("{}d", delta_secs / 86_400)
    };
    format!("{date_str} ({rel})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::Query;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use sbm_model::Secret;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn test_sops_settings(yaml: &str) -> ServerSettings {
        ServerSettings::load_decrypted_sops_yaml_str(
            yaml,
            "inventory.sops.yaml",
            Some(PathBuf::from("/tmp/inventory.sops.yaml")),
        )
        .unwrap()
    }

    #[test]
    fn formatting_precision_and_secret_scrubbing_helpers_handle_boundaries() {
        assert_eq!(format_multiplier(1.0), "1x");
        assert_eq!(format_multiplier(3.0), "3x");
        assert_eq!(format_multiplier(0.33), "0.33x");
        assert_eq!(format_multiplier(0.01), "0.01x");
        assert_eq!(format_multiplier(0.005), "0.005x");
        assert_eq!(format_multiplier(0.001), "0.001x");
        assert_eq!(format_multiplier(0.00001), "<0.0001x");

        // Exact integer byte scaling above 2^53 (no f64 precision loss for 1x or exact integer mult).
        let huge = (1u64 << 53) + 123;
        assert_eq!(kiwivm::scale_bytes(huge, 1.0).unwrap(), huge);
        assert_eq!(kiwivm::scale_bytes(huge, 3.0).unwrap(), huge * 3);
        assert!(kiwivm::scale_bytes(u64::MAX, 2.0).is_err());
        assert!(kiwivm::scale_bytes(1u64 << 63, 2.0).is_err());
        assert_eq!(kiwivm::scale_bytes(1_000_000, 0.33).unwrap(), 330_000);

        // Monotonic elapsed duration + timezone/midnight/DST date formatting.
        let now = DateTime::parse_from_rfc3339("2026-12-25T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            format_reset_display(now.timestamp() - 10, now, "UTC"),
            "2026-12-25 (due)"
        );
        assert_eq!(
            format_reset_display(now.timestamp(), now, "UTC"),
            "2026-12-25 (due)"
        );
        assert_eq!(
            format_reset_display(now.timestamp() + 1, now, "UTC"),
            "2026-12-25 (<1h)"
        );
        assert_eq!(
            format_reset_display(now.timestamp() + 3599, now, "UTC"),
            "2026-12-25 (<1h)"
        );
        assert_eq!(
            format_reset_display(now.timestamp() + 3600, now, "UTC"),
            "2026-12-25 (1h)"
        );
        assert_eq!(
            format_reset_display(now.timestamp() + 86_399, now, "UTC"),
            "2026-12-26 (23h)"
        );
        assert_eq!(
            format_reset_display(now.timestamp() + 86_400, now, "UTC"),
            "2026-12-26 (1d)"
        );
        let in_18d = now.timestamp() + 18 * 86_400 + 3600;
        assert_eq!(
            format_reset_display(in_18d, now, "Asia/Shanghai"),
            "2027-01-12 (18d)"
        );
        // Near-midnight crossing in America/New_York across spring-forward DST (2026-03-08).
        let before_dst = DateTime::parse_from_rfc3339("2026-03-08T04:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            format_reset_display(
                before_dst.timestamp() + 3600,
                before_dst,
                "America/New_York"
            ),
            "2026-03-08 (1h)"
        );
        // Just before midnight in Asia/Shanghai (UTC+8): 15:30Z is 23:30 CST; +1h crosses to next day.
        let near_midnight = DateTime::parse_from_rfc3339("2026-12-25T15:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            format_reset_display(
                near_midnight.timestamp() + 3600,
                near_midnight,
                "Asia/Shanghai"
            ),
            "2026-12-26 (1h)"
        );

        let sec = Secret::new("Top+Secret/Key".to_string());
        let scrubbed = kiwivm::scrub_provider_error(
            "failed for veid 999888 with Top+\x1b[31mSecret/Key and Top%2BSecret%2FKey and Top%2bSecret%2fKey",
            Some(&sec),
            "999888",
        );
        assert!(!scrubbed.contains("Top+Secret/Key"));
        assert!(!scrubbed.contains("Top%2BSecret%2FKey"));
        assert!(!scrubbed.contains("Top%2bSecret%2fKey"));
        assert!(!scrubbed.contains("999888"));
        assert_eq!(
            kiwivm::scrub_optional_text("   ", Some(&sec), "999888"),
            None
        );
    }

    #[test]
    fn billing_report_v1_round_trips_exact_flat_json() {
        let wire = concat!(
            r#"{"schema_version":1,"observed_at":"2027-01-01T00:00:00Z","timezone":"UTC","nodes":["#,
            r#"{"node_id":"a","name":"A","provider":"kiwivm","status":"ok","used_bytes":1,"plan_total_bytes":4,"remaining_bytes":3,"usage_percent":25.0,"provider_multiplier":1.0,"next_reset_at":"2027-01-01T00:00:00Z","next_reset_unix":1798761600},"#,
            r#"{"node_id":"b","name":"B","provider":"kiwivm","status":"suspended","suspended":true,"used_bytes":2,"plan_total_bytes":4,"remaining_bytes":2,"usage_percent":50.0,"provider_multiplier":1.0,"next_reset_at":"2027-01-01T00:00:00Z","next_reset_unix":1798761600},"#,
            r#"{"node_id":"c","name":"C","status":"unconfigured"},"#,
            r#"{"node_id":"d","name":"D","provider":"kiwivm","status":"error","error":"failed"}]}"#,
        );
        let report = serde_json::from_str::<BillingReport>(wire).unwrap();
        assert_eq!(report.schema_version, BILLING_SCHEMA_VERSION);
        assert_eq!(serde_json::to_string(&report).unwrap(), wire);
    }

    #[test]
    fn kiwivm_parser_rejects_missing_error_field_and_preserves_unknown_suspended() {
        // Missing `error` field MUST NOT default to 0 / success.
        let missing_err =
            br#"{"data_counter":100,"plan_monthly_data":1000,"data_next_reset":1799730000}"#;
        let err = kiwivm::parse_and_normalize_body(missing_err, None, "100001").unwrap_err();
        assert!(err.contains("missing required error field"), "got: {err}");

        // Explicit `error: null` MUST also be rejected.
        let null_err = br#"{"error":null,"data_counter":100,"plan_monthly_data":1000,"data_next_reset":1799730000}"#;
        assert!(kiwivm::parse_and_normalize_body(null_err, None, "100001").is_err());

        // Missing or null `suspended` stays `None` (never synthesized as `Some(false)`).
        for payload in [
            br#"{"error":0,"data_counter":100,"plan_monthly_data":1000,"data_next_reset":1799730000}"#.as_slice(),
            br#"{"error":0,"data_counter":100,"plan_monthly_data":1000,"data_next_reset":1799730000,"suspended":null}"#.as_slice(),
        ] {
            let obs = kiwivm::parse_and_normalize_body(payload, None, "100001").unwrap();
            assert_eq!(obs.suspended, None);
            let row = NodeBillingRow {
                node_id: "n".into(), name: "n".into(), provider: Some("kiwivm".into()),
                outcome: obs.into_outcome(),
            };
            let NodeBillingOutcome::Ok(metrics) = &row.outcome else { panic!("expected ok") };
            assert_eq!(metrics.suspended, None);
            assert!(!serde_json::to_string(&row).unwrap().contains("suspended"));
        }

        // Invalid `suspended` type/value is rejected.
        let bad_susp = br#"{"error":0,"data_counter":100,"plan_monthly_data":1000,"data_next_reset":1799730000,"suspended":2}"#;
        assert!(kiwivm::parse_and_normalize_body(bad_susp, None, "100001").is_err());

        // Values above 2^53 with 1x multiplier remain exact through normalization.
        let huge_used = (1u64 << 53) + 7;
        let huge_plan = (1u64 << 53) + 107;
        let huge_json = format!(
            r#"{{"error":0,"data_counter":{huge_used},"plan_monthly_data":{huge_plan},"monthly_data_multiplier":1,"data_next_reset":1799730000,"suspended":false}}"#
        );
        let obs = kiwivm::parse_and_normalize_body(huge_json.as_bytes(), None, "100001").unwrap();
        assert_eq!(obs.used_bytes, huge_used);
        assert_eq!(obs.plan_total_bytes, huge_plan);
        assert_eq!(obs.remaining_bytes, 100);
    }

    #[tokio::test]
    async fn bounded_scheduler_enforces_concurrency_preserves_order_and_isolates_task_panics() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let pending: Vec<PendingTask> = (0..8)
            .map(|i| PendingTask {
                index: i,
                node_id: format!("node-{i}"),
                name: format!("Node {i}"),
                provider: "kiwivm",
                query: PreparedQuery::Kiwivm(kiwivm::KiwivmQuery {
                    veid: format!("{}", 200_000 + i),
                    api_key: Secret::new(format!("secret-{i}")),
                }),
            })
            .collect();

        let active_c = Arc::clone(&active);
        let peak_c = Arc::clone(&peak);
        let rows = run_bounded_queries(vec![None; 8], pending, move |q| {
            let active = Arc::clone(&active_c);
            let peak = Arc::clone(&peak_c);
            async move {
                let idx: usize = match &q {
                    PreparedQuery::Kiwivm(k) => k.veid.parse::<usize>().unwrap() - 200_000,
                };
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(cur, Ordering::SeqCst);
                // Reverse durations so later nodes finish before earlier nodes, while node-2 panics.
                let delay_ms = if idx == 0 { 90 } else { ((8 - idx) as u64) * 5 };
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                if idx == 2 {
                    panic!("simulated task panic with secret-2");
                }
                NodeBillingOutcome::Ok(BillingMetrics {
                    suspended: Some(false),
                    used_bytes: (idx as u64) * 100,
                    plan_total_bytes: 1000,
                    remaining_bytes: 1000 - (idx as u64) * 100,
                    usage_percent: (idx as f64) * 10.0,
                    provider_multiplier: 1.0,
                    next_reset_at: "2027-01-12T05:00:00Z".into(),
                    next_reset_unix: 1_799_730_000,
                })
            }
        })
        .await;

        assert_eq!(rows.len(), 8);
        assert!(
            peak.load(Ordering::SeqCst) <= MAX_CONCURRENT_QUERIES,
            "peak concurrency exceeded limit: {}",
            peak.load(Ordering::SeqCst)
        );
        assert!(
            peak.load(Ordering::SeqCst) >= 2,
            "expected concurrent execution, peak was {}",
            peak.load(Ordering::SeqCst)
        );
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row.node_id, format!("node-{i}"));
            if i == 2 {
                let NodeBillingOutcome::Error { error: msg } = &row.outcome else {
                    panic!("expected error")
                };
                assert!(msg.contains("panicked"));
                assert!(!msg.contains("secret-2"));
            } else {
                let NodeBillingOutcome::Ok(metrics) = &row.outcome else {
                    panic!("expected ok")
                };
                assert_eq!(metrics.used_bytes, (i as u64) * 100);
            }
        }
    }

    #[tokio::test]
    async fn queries_kiwivm_concurrently_scales_multiplier_degrades_partially_and_redacts_secrets()
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let app = Router::new().route(
            "/v1/getServiceInfo",
            get(|Query(q): Query<BTreeMap<String, String>>| async move {
                let veid = q.get("veid").map(String::as_str).unwrap_or("");
                let key = q.get("api_key").map(String::as_str).unwrap_or("");
                match (veid, key) {
                    // Normal node with 0.33x multiplier (both counter & plan scaled).
                    ("100001", "key-env-a") => (
                        StatusCode::OK,
                        r#"{"error":0,"data_counter":300000000000,"plan_monthly_data":1000000000000,"monthly_data_multiplier":0.33,"data_next_reset":1799730000,"suspended":false}"#,
                    )
                        .into_response(),
                    // Suspended node with integer `suspended: 1`.
                    ("100002", "key-sops-b") => (
                        StatusCode::OK,
                        r#"{"error":0,"data_counter":1073741824000,"plan_monthly_data":1073741824000,"monthly_data_multiplier":1,"data_next_reset":1799730000,"suspended":1}"#,
                    )
                        .into_response(),
                    // API error echoing api_key & veid (must be scrubbed!).
                    ("100003", "key-bad-c") => (
                        StatusCode::OK,
                        r#"{"error":700005,"message":"auth failed for 100003 using key-bad-c"}"#,
                    )
                        .into_response(),
                    // Redirect attempt (must be rejected since max_redirects = 0).
                    ("100004", _) => (
                        StatusCode::FOUND,
                        [(http::header::LOCATION, "https://evil.example/steal")],
                        "",
                    )
                        .into_response(),
                    // Malformed JSON.
                    ("100005", _) => (StatusCode::OK, "not-json").into_response(),
                    // Rate-limited HTTP 429.
                    ("100007", _) => (StatusCode::TOO_MANY_REQUESTS, "rate limit").into_response(),
                    // Empty error message -> no spurious "provider query failed" suffix.
                    ("100009", _) => {
                        (StatusCode::OK, r#"{"error":700006,"message":""}"#).into_response()
                    }
                    // Over-quota (> 100%) with omitted monthly_data_multiplier (defaults to 1.0) and omitted suspended.
                    ("100010", _) => (
                        StatusCode::OK,
                        r#"{"error":0,"data_counter":1200,"plan_monthly_data":1000,"data_next_reset":1799730000}"#,
                    )
                        .into_response(),
                    // Zero plan_monthly_data.
                    ("100011", _) => (
                        StatusCode::OK,
                        r#"{"error":0,"data_counter":10,"plan_monthly_data":0,"data_next_reset":1799730000}"#,
                    )
                        .into_response(),
                    // Invalid multiplier <= 0.
                    ("100012", _) => (
                        StatusCode::OK,
                        r#"{"error":0,"data_counter":10,"plan_monthly_data":100,"monthly_data_multiplier":0,"data_next_reset":1799730000}"#,
                    )
                        .into_response(),
                    // Invalid reset timestamp <= 0.
                    ("100013", _) => (
                        StatusCode::OK,
                        r#"{"error":0,"data_counter":10,"plan_monthly_data":100,"data_next_reset":0}"#,
                    )
                        .into_response(),
                    // Tiny multiplier rounds plan_monthly_data to 0.
                    ("100014", _) => (
                        StatusCode::OK,
                        r#"{"error":0,"data_counter":1,"plan_monthly_data":1,"monthly_data_multiplier":0.1,"data_next_reset":1799730000}"#,
                    )
                        .into_response(),
                    // Oversized response body (> 256 KiB cap).
                    ("100015", _) => (
                        StatusCode::OK,
                        "x".repeat(kiwivm::MAX_PROVIDER_API_BYTES + 1024),
                    )
                        .into_response(),
                    _ => (StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
                }
            }),
        );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let yaml = r#"
sing_box_version: 1.14.10
portal:
  node: a_ok
traffic_stats:
  timezone: Asia/Shanghai
nodes:
  a_ok:
    name: lax-a
    host: a.example.com
    ip: 198.51.100.1
    provider:
      type: kiwivm
      veid: "100001"
      api_key_env: KEY_A
      api_key: fallback-unused
    tls:
      enabled: false
  b_susp:
    name: lax-b
    host: b.example.com
    ip: 198.51.100.2
    provider:
      type: kiwivm
      veid: "100002"
      api_key: key-sops-b
    tls:
      enabled: false
  c_apierr:
    name: lax-c
    host: c.example.com
    ip: 198.51.100.3
    provider:
      type: kiwivm
      veid: "100003"
      api_key: key-bad-c
    tls:
      enabled: false
  d_redir:
    name: lax-d
    host: d.example.com
    ip: 198.51.100.4
    provider:
      type: kiwivm
      veid: "100004"
      api_key: key-redir-d
    tls:
      enabled: false
  e_badjson:
    name: lax-e
    host: e.example.com
    ip: 198.51.100.5
    provider:
      type: kiwivm
      veid: "100005"
      api_key: key-json-e
    tls:
      enabled: false
  f_missing_env:
    name: lax-f
    host: f.example.com
    ip: 198.51.100.6
    provider:
      type: kiwivm
      veid: "100006"
      api_key_env: MISSING_ENV_VAR
    tls:
      enabled: false
  g_unconf:
    name: lax-g
    host: g.example.com
    ip: 198.51.100.7
    tls:
      enabled: false
"#;
        let settings = test_sops_settings(yaml);
        let http = ReleaseHttpClient {
            timeout: Duration::from_secs(2),
            overall_timeout: Some(Duration::from_secs(3)),
            max_retries: 0,
            max_redirects: 0,
            ..ReleaseHttpClient::default()
        };
        let now = DateTime::parse_from_rfc3339("2026-12-25T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let base = format!("http://127.0.0.1:{port}");

        let report = query_billing_with(
            &settings,
            None,
            &http,
            true,
            false,
            &base,
            |k| {
                if k == "KEY_A" {
                    Ok("key-env-a".to_string())
                } else {
                    Err(env::VarError::NotPresent)
                }
            },
            Some(now),
        )
        .await
        .unwrap();

        assert_eq!(report.schema_version, BILLING_SCHEMA_VERSION);
        assert_eq!(report.observed_at_utc(), now);
        assert!(report.has_errors());
        assert_eq!(report.nodes.len(), 7);

        // Node a_ok: both used & plan scaled by 0.33; usage_percent = 30.0.
        let NodeBillingOutcome::Ok(a) = &report.nodes[0].outcome else {
            panic!("unexpected outcome for a")
        };
        assert_eq!(a.used_bytes, 99_000_000_000);
        assert_eq!(a.plan_total_bytes, 330_000_000_000);
        assert_eq!(a.remaining_bytes, 231_000_000_000);
        assert_eq!(a.usage_percent, 30.0);
        assert_eq!(a.provider_multiplier, 0.33);
        assert_eq!(a.suspended, Some(false));

        // Node b_susp: suspended = true.
        let NodeBillingOutcome::Suspended(b) = &report.nodes[1].outcome else {
            panic!("unexpected outcome for b")
        };
        assert_eq!(b.suspended, Some(true));
        assert_eq!(b.usage_percent, 100.0);

        // Node c_apierr: error reported, secret & veid scrubbed.
        let NodeBillingOutcome::Error { error: c_err } = &report.nodes[2].outcome else {
            panic!("unexpected outcome for c")
        };
        assert!(c_err.contains("700005"));
        assert!(!c_err.contains("key-bad-c"));
        assert!(!c_err.contains("100003"));

        // Node d_redir: redirect refused without leaking key.
        let NodeBillingOutcome::Error { error: d_err } = &report.nodes[3].outcome else {
            panic!("unexpected outcome for d")
        };
        assert!(d_err.contains("redirects"));
        assert!(!d_err.contains("key-redir-d"));

        // Node e_badjson: invalid JSON handled cleanly.
        assert!(matches!(
            report.nodes[4].outcome,
            NodeBillingOutcome::Error { .. }
        ));
        // Node f_missing_env: unset env var reported cleanly.
        assert!(
            matches!(&report.nodes[5].outcome, NodeBillingOutcome::Error { error } if error.contains("MISSING_ENV_VAR"))
        );
        // Node g_unconf: unconfigured, no error.
        assert_eq!(report.nodes[6].outcome, NodeBillingOutcome::Unconfigured);

        // Serialized JSON report contains zero API keys or veids!
        let json_out = serde_json::to_string(&report).unwrap();
        for secret in [
            "key-env-a",
            "key-sops-b",
            "key-bad-c",
            "key-redir-d",
            "key-json-e",
            "100001",
            "100002",
            "100003",
        ] {
            assert!(!json_out.contains(secret), "JSON leaked {secret}");
        }

        // Single-node --node filter succeeds cleanly when node is configured & healthy.
        let one = query_billing_with(
            &settings,
            Some("a_ok"),
            &http,
            true,
            false,
            &base,
            |k| {
                if k == "KEY_A" {
                    Ok("key-env-a".to_string())
                } else {
                    Err(env::VarError::NotPresent)
                }
            },
            Some(now),
        )
        .await
        .unwrap();
        assert!(!one.has_errors());
        assert_eq!(one.nodes.len(), 1);

        // Unattended inline-only mode ignores api_key_env even if the env var is populated:
        // - f_missing_env (api_key_env only, no inline api_key) is rejected even when env is set.
        // - a_ok (both api_key_env and inline api_key) skips KEY_A and uses inline `fallback-unused`.
        // - b_susp (SOPS inline api_key) succeeds.
        let inline_env_only = query_billing_with(
            &settings,
            Some("f_missing_env"),
            &http,
            false,
            true,
            &base,
            |k| {
                if k == "MISSING_ENV_VAR" {
                    Ok("key-env-a".to_string())
                } else {
                    Err(env::VarError::NotPresent)
                }
            },
            Some(now),
        )
        .await
        .unwrap();
        assert!(matches!(
            &inline_env_only.nodes[0].outcome,
            NodeBillingOutcome::Error { error } if error.contains("SOPS inline provider api_key")
        ));
        let inline_skips_env_override = query_billing_with(
            &settings,
            Some("a_ok"),
            &http,
            false,
            true,
            &base,
            |k| {
                if k == "KEY_A" {
                    Ok("key-env-a".to_string())
                } else {
                    Err(env::VarError::NotPresent)
                }
            },
            Some(now),
        )
        .await
        .unwrap();
        assert!(matches!(
            &inline_skips_env_override.nodes[0].outcome,
            NodeBillingOutcome::Error { .. }
        ));
        let inline_sops_ok = query_billing_with(
            &settings,
            Some("b_susp"),
            &http,
            false,
            true,
            &base,
            |_| Err(env::VarError::NotPresent),
            Some(now),
        )
        .await
        .unwrap();
        assert!(matches!(
            inline_sops_ok.nodes[0].outcome,
            NodeBillingOutcome::Suspended(_)
        ));

        // --node targeting unknown or unconfigured node fails fast.
        assert!(
            query_billing_with(
                &settings,
                Some("missing"),
                &http,
                true,
                false,
                &base,
                |_| Err(env::VarError::NotPresent),
                Some(now),
            )
            .await
            .unwrap_err()
            .contains("unknown node")
        );
        assert!(
            query_billing_with(
                &settings,
                Some("g_unconf"),
                &http,
                true,
                false,
                &base,
                |_| Err(env::VarError::NotPresent),
                Some(now),
            )
            .await
            .unwrap_err()
            .contains("no provider configured")
        );

        // Edge-case matrix (generous HTTP timeout so normal mock assertions never flake under CI load).
        let over_outcome = kiwivm::execute_query(
            &http,
            &base,
            kiwivm::KiwivmQuery {
                veid: "100010".into(),
                api_key: Secret::new("k-over".into()),
            },
        )
        .await;
        match over_outcome {
            NodeBillingOutcome::Ok(obs) => {
                assert_eq!(obs.remaining_bytes, 0);
                assert_eq!(obs.usage_percent, 120.0);
                assert_eq!(obs.provider_multiplier, 1.0);
                assert_eq!(obs.suspended, None);
            }
            other => panic!("expected observed over-quota outcome, got {other:?}"),
        }

        for (veid, expected_substr) in [
            ("100007", "HTTP 429"),
            ("100009", "KiwiVM error 700006"),
            ("100011", "zero plan_monthly_data"),
            ("100012", "invalid monthly_data_multiplier"),
            ("100013", "invalid data_next_reset"),
            ("100014", "scaled plan_monthly_data to zero"),
            ("100015", "exceeded"),
        ] {
            let secret = format!("edge-secret-{veid}");
            let outcome = kiwivm::execute_query(
                &http,
                &base,
                kiwivm::KiwivmQuery {
                    veid: veid.into(),
                    api_key: Secret::new(secret.clone()),
                },
            )
            .await;
            let NodeBillingOutcome::Error { error: msg } = outcome else {
                panic!("veid {veid}: expected failure, got {outcome:?}");
            };
            assert!(
                msg.contains(expected_substr),
                "veid {veid}: expected {expected_substr:?} in {msg:?}"
            );
            assert!(
                !msg.contains(&secret),
                "veid {veid}: leaked secret in {msg:?}"
            );
            assert!(!msg.contains(veid), "veid {veid}: leaked veid in {msg:?}");
            if veid == "100009" {
                assert_eq!(msg, "KiwiVM error 700006");
            }
        }

        srv.abort();
    }

    #[tokio::test]
    async fn kiwivm_timeout_fails_cleanly_without_leaking_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new().route(
            "/v1/getServiceInfo",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                (StatusCode::OK, "{}")
            }),
        );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let timeout_http = ReleaseHttpClient {
            timeout: Duration::from_millis(60),
            overall_timeout: Some(Duration::from_millis(90)),
            max_retries: 0,
            max_redirects: 0,
            ..ReleaseHttpClient::default()
        };
        let secret = "timeout-secret-xyz";
        let outcome = kiwivm::execute_query(
            &timeout_http,
            &format!("http://127.0.0.1:{port}"),
            kiwivm::KiwivmQuery {
                veid: "100008".into(),
                api_key: Secret::new(secret.into()),
            },
        )
        .await;
        let NodeBillingOutcome::Error { error: msg } = outcome else {
            panic!("expected timeout failure, got {outcome:?}");
        };
        assert!(msg.contains("timed out"), "unexpected message: {msg}");
        assert!(!msg.contains(secret));
        assert!(!msg.contains("100008"));

        srv.abort();
    }
}
