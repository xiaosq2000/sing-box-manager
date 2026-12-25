//! Purely local workstation read-only VPS provider billing observation (`sbm billing`).
//!
//! Security & architectural invariants:
//! - Strictly read-only (BandwagonHost KiwiVM `GET /v1/getServiceInfo` only; zero write/control APIs).
//! - Runs strictly on the operator workstation; never forwards over SSH and never touches VPS files.
//! - Reuses `ReleaseHttpClient` with `max_redirects = 0`, bounded deadlines, and URL query redaction.
//! - Defensively scrubs `api_key` and `veid` from all error strings so credentials never leak.

use std::env;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use sbm_model::{Secret, percent_encode_component};
use sbm_ui::safe_text;
use serde::{Deserialize, Serialize};

use crate::config::{ProviderConfig, ServerSettings};
use crate::http_client::ReleaseHttpClient;

pub const BILLING_SCHEMA_VERSION: u32 = 1;
pub const KIWIVM_API_BASE: &str = "https://api.64clouds.com";
const MAX_PROVIDER_API_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_QUERIES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeBillingStatus {
    Ok,
    Suspended,
    Unconfigured,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeBillingRow {
    pub node_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub status: NodeBillingStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspended: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_multiplier: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_reset_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_reset_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingReport {
    pub schema_version: u32,
    pub observed_at: String,
    pub timezone: String,
    pub nodes: Vec<NodeBillingRow>,
}

impl BillingReport {
    pub fn has_errors(&self) -> bool {
        self.nodes
            .iter()
            .any(|row| row.status == NodeBillingStatus::Error)
    }
}

#[derive(Debug, Deserialize)]
struct KiwivmServiceInfo {
    #[serde(default)]
    error: i64,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    data_counter: Option<u64>,
    #[serde(default)]
    plan_monthly_data: Option<u64>,
    #[serde(default)]
    monthly_data_multiplier: Option<f64>,
    #[serde(default)]
    data_next_reset: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_optional_boolish")]
    suspended: Option<bool>,
}

fn deserialize_optional_boolish<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoolishVisitor;
    impl serde::de::Visitor<'_> for BoolishVisitor {
        type Value = Option<bool>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a boolean, 0/1 integer, or null")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(v))
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            match v {
                0 => Ok(Some(false)),
                1 => Ok(Some(true)),
                _ => Err(E::custom("expected 0 or 1 for suspended")),
            }
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            match v {
                0 => Ok(Some(false)),
                1 => Ok(Some(true)),
                _ => Err(E::custom("expected 0 or 1 for suspended")),
            }
        }
    }
    deserializer.deserialize_any(BoolishVisitor)
}

fn scrub_optional_text(raw: &str, secret: Option<&Secret<String>>, veid: &str) -> Option<String> {
    // Strip terminal/ANSI control sequences FIRST so split escapes cannot reassemble a reflected secret.
    let mut msg = safe_text(raw.trim());
    if let Some(sec) = secret {
        let exposed = sec.expose_secret();
        if !exposed.is_empty() {
            msg = msg.replace(exposed, "[redacted]");
            let encoded = percent_encode_component(exposed);
            if encoded != *exposed {
                msg = msg.replace(&encoded, "[redacted]");
                let lower = encoded.to_ascii_lowercase();
                if lower != encoded {
                    msg = msg.replace(&lower, "[redacted]");
                }
            }
        }
    }
    if !veid.is_empty() {
        msg = msg.replace(veid, "[redacted]");
    }
    let clean = msg.trim();
    if clean.is_empty() {
        return None;
    }
    if clean.chars().count() > 160 {
        let truncated: String = clean.chars().take(157).collect();
        Some(format!("{truncated}..."))
    } else {
        Some(clean.to_string())
    }
}

fn scrub_provider_error(raw: &str, secret: Option<&Secret<String>>, veid: &str) -> String {
    scrub_optional_text(raw, secret, veid).unwrap_or_else(|| "provider query failed".to_string())
}

fn scale_bytes(raw: u64, mult: f64) -> Result<u64, String> {
    let rounded = ((raw as f64) * mult).round();
    if !rounded.is_finite() || rounded < 0.0 || rounded >= (u64::MAX as f64) {
        return Err("provider returned out-of-range bandwidth value".to_string());
    }
    Ok(rounded as u64)
}

fn error_row(node_id: String, name: String, provider: &str, err: String) -> NodeBillingRow {
    NodeBillingRow {
        node_id,
        name,
        provider: Some(provider.to_string()),
        status: NodeBillingStatus::Error,
        suspended: None,
        used_bytes: None,
        plan_total_bytes: None,
        remaining_bytes: None,
        usage_percent: None,
        provider_multiplier: None,
        next_reset_at: None,
        next_reset_unix: None,
        error: Some(err),
    }
}

async fn query_kiwivm(
    http: &ReleaseHttpClient,
    api_base: &str,
    node_id: String,
    name: String,
    veid: String,
    api_key: Secret<String>,
) -> NodeBillingRow {
    let encoded_key = percent_encode_component(api_key.expose_secret());
    let url = format!(
        "{}/v1/getServiceInfo?veid={veid}&api_key={encoded_key}",
        api_base.trim_end_matches('/')
    );
    let resp = match http
        .get_bytes(&url, None, Some("application/json"), MAX_PROVIDER_API_BYTES)
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return error_row(
                node_id,
                name,
                "kiwivm",
                scrub_provider_error(&err, Some(&api_key), &veid),
            );
        }
    };
    if !(200..300).contains(&resp.status) {
        return error_row(
            node_id,
            name,
            "kiwivm",
            format!("KiwiVM API returned HTTP {}", resp.status),
        );
    }
    let parsed: KiwivmServiceInfo = match serde_json::from_slice(&resp.body) {
        Ok(v) => v,
        Err(_) => {
            return error_row(
                node_id,
                name,
                "kiwivm",
                "invalid JSON response from KiwiVM API".to_string(),
            );
        }
    };
    if parsed.error != 0 {
        let detail = parsed
            .message
            .as_deref()
            .and_then(|m| scrub_optional_text(m, Some(&api_key), &veid));
        let msg = match detail {
            Some(d) => format!("KiwiVM error {}: {d}", parsed.error),
            None => format!("KiwiVM error {}", parsed.error),
        };
        return error_row(node_id, name, "kiwivm", msg);
    }

    let (Some(raw_used), Some(raw_plan), Some(reset_unix)) = (
        parsed.data_counter,
        parsed.plan_monthly_data,
        parsed.data_next_reset,
    ) else {
        return error_row(
            node_id,
            name,
            "kiwivm",
            "KiwiVM response missing required bandwidth or reset fields".to_string(),
        );
    };
    if raw_plan == 0 {
        return error_row(
            node_id,
            name,
            "kiwivm",
            "KiwiVM returned zero plan_monthly_data".to_string(),
        );
    }
    let mult = parsed.monthly_data_multiplier.unwrap_or(1.0);
    if !mult.is_finite() || mult <= 0.0 {
        return error_row(
            node_id,
            name,
            "kiwivm",
            "KiwiVM returned invalid monthly_data_multiplier".to_string(),
        );
    }
    let Some(reset_dt) = (reset_unix > 0)
        .then(|| DateTime::<Utc>::from_timestamp(reset_unix, 0))
        .flatten()
    else {
        return error_row(
            node_id,
            name,
            "kiwivm",
            "KiwiVM returned invalid data_next_reset timestamp".to_string(),
        );
    };
    // Per official KiwiVM API spec, both `data_counter` and `plan_monthly_data`
    // are scaled by `monthly_data_multiplier`.
    let (used_bytes, plan_total_bytes) =
        match (scale_bytes(raw_used, mult), scale_bytes(raw_plan, mult)) {
            (Ok(u), Ok(p)) => (u, p),
            (Err(e), _) | (_, Err(e)) => return error_row(node_id, name, "kiwivm", e),
        };
    if plan_total_bytes == 0 {
        return error_row(
            node_id,
            name,
            "kiwivm",
            "KiwiVM scaled plan_monthly_data to zero".to_string(),
        );
    }
    let remaining_bytes = plan_total_bytes.saturating_sub(used_bytes);
    let usage_percent = (((raw_used as f64) / (raw_plan as f64)) * 10000.0).round() / 100.0;
    let suspended = parsed.suspended.unwrap_or(false);
    let status = if suspended {
        NodeBillingStatus::Suspended
    } else {
        NodeBillingStatus::Ok
    };

    NodeBillingRow {
        node_id,
        name,
        provider: Some("kiwivm".to_string()),
        status,
        suspended: Some(suspended),
        used_bytes: Some(used_bytes),
        plan_total_bytes: Some(plan_total_bytes),
        remaining_bytes: Some(remaining_bytes),
        usage_percent: Some(usage_percent),
        provider_multiplier: Some(mult),
        next_reset_at: Some(reset_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        next_reset_unix: Some(reset_unix),
        error: None,
    }
}

/// Query authoritative provider billing for all nodes (or one `--node <id>`) on the local workstation.
pub fn query_billing(
    settings: &ServerSettings,
    node_filter: Option<&str>,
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
    rt.block_on(query_billing_with(
        settings,
        node_filter,
        &http,
        KIWIVM_API_BASE,
        |k| env::var(k).ok(),
        Utc::now(),
    ))
}

async fn query_billing_with<F>(
    settings: &ServerSettings,
    node_filter: Option<&str>,
    http: &ReleaseHttpClient,
    kiwivm_api_base: &str,
    mut getenv: F,
    now: DateTime<Utc>,
) -> Result<BillingReport, String>
where
    F: FnMut(&str) -> Option<String>,
{
    let target_ids: Vec<String> = match node_filter {
        Some(raw) => {
            let id = raw.trim();
            let node = settings
                .nodes
                .get(id)
                .ok_or_else(|| format!("unknown node {id:?}"))?;
            if node.provider.is_none() {
                return Err(format!(
                    "node {id:?} has no provider configured in inventory"
                ));
            }
            vec![id.to_string()]
        }
        None => settings.nodes.keys().cloned().collect(),
    };

    enum TaskPlan {
        Ready(NodeBillingRow),
        Kiwivm {
            node_id: String,
            name: String,
            veid: String,
            api_key: Secret<String>,
        },
    }

    let mut plans = Vec::with_capacity(target_ids.len());
    for id in target_ids {
        let node = &settings.nodes[&id];
        let name = settings.redacted_node_name(&id, false);
        let Some(ref provider) = node.provider else {
            plans.push(TaskPlan::Ready(NodeBillingRow {
                node_id: id,
                name,
                provider: None,
                status: NodeBillingStatus::Unconfigured,
                suspended: None,
                used_bytes: None,
                plan_total_bytes: None,
                remaining_bytes: None,
                usage_percent: None,
                provider_multiplier: None,
                next_reset_at: None,
                next_reset_unix: None,
                error: None,
            }));
            continue;
        };
        match provider {
            ProviderConfig::Kiwivm { veid, .. } => match provider.resolve_api_key_with(&mut getenv)
            {
                Ok((api_key, _)) => plans.push(TaskPlan::Kiwivm {
                    node_id: id,
                    name,
                    veid: veid.clone(),
                    api_key,
                }),
                Err(err) => plans.push(TaskPlan::Ready(error_row(id, name, "kiwivm", err))),
            },
        }
    }

    let http = Arc::new(http.clone());
    let api_base = Arc::new(kiwivm_api_base.to_string());
    let mut rows = Vec::with_capacity(plans.len());

    // Run network queries in bounded concurrent batches while preserving deterministic node order.
    let mut iter = plans.into_iter().peekable();
    while iter.peek().is_some() {
        let mut batch = Vec::new();
        let mut inflight = 0usize;
        for plan in iter.by_ref() {
            match plan {
                TaskPlan::Ready(row) => batch.push(Err(row)),
                TaskPlan::Kiwivm {
                    node_id,
                    name,
                    veid,
                    api_key,
                } => {
                    let h = Arc::clone(&http);
                    let base = Arc::clone(&api_base);
                    batch.push(Ok(tokio::spawn(async move {
                        query_kiwivm(&h, &base, node_id, name, veid, api_key).await
                    })));
                    inflight += 1;
                    if inflight >= MAX_CONCURRENT_QUERIES {
                        break;
                    }
                }
            }
        }
        for item in batch {
            match item {
                Err(row) => rows.push(row),
                Ok(handle) => match handle.await {
                    Ok(row) => rows.push(row),
                    Err(err) => {
                        return Err(format!("billing task panicked: {err}"));
                    }
                },
            }
        }
    }

    Ok(BillingReport {
        schema_version: BILLING_SCHEMA_VERSION,
        observed_at: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        timezone: settings.traffic_stats.timezone.clone(),
        nodes: rows,
    })
}

/// Format a provider billing multiplier cleanly (`1x`, `3x`, `0.33x`).
pub fn format_multiplier(mult: f64) -> String {
    if (mult - mult.round()).abs() < 1e-6 && mult >= 1.0 {
        format!("{}x", mult.round() as u64)
    } else {
        format!("{mult:.2}x")
    }
}

/// Format `next_reset_unix` in `tz_name` with compact relative remaining time (`2027-01-12 (18d)`).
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
    } else if delta_secs < 86_400 {
        format!("{}h", (delta_secs + 3599) / 3600)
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
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use tokio::net::TcpListener;

    fn test_settings(yaml: &str) -> ServerSettings {
        ServerSettings::load_from_yaml_str(
            yaml,
            "inventory.sops.yaml",
            Some(PathBuf::from("/tmp/inventory.sops.yaml")),
        )
        .unwrap()
    }

    #[test]
    fn formatting_and_secret_scrubbing_helpers_behave_cleanly() {
        assert_eq!(format_multiplier(1.0), "1x");
        assert_eq!(format_multiplier(3.0), "3x");
        assert_eq!(format_multiplier(0.33), "0.33x");

        let now = DateTime::parse_from_rfc3339("2026-12-25T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let in_18d = now.timestamp() + 18 * 86_400 + 3600;
        assert_eq!(
            format_reset_display(in_18d, now, "Asia/Shanghai"),
            "2027-01-12 (18d)"
        );
        assert_eq!(
            format_reset_display(now.timestamp() + 7200, now, "UTC"),
            "2026-12-25 (2h)"
        );
        assert_eq!(
            format_reset_display(now.timestamp() - 10, now, "UTC"),
            "2026-12-25 (due)"
        );

        let sec = Secret::new("top+secret/key".to_string());
        let scrubbed = scrub_provider_error(
            "failed for veid 999888 with top+\x1b[31msecret/key and top%2Bsecret%2Fkey and top%2bsecret%2fkey",
            Some(&sec),
            "999888",
        );
        assert!(!scrubbed.contains("top+secret/key"));
        assert!(!scrubbed.contains("top%2Bsecret%2Fkey"));
        assert!(!scrubbed.contains("top%2bsecret%2fkey"));
        assert!(!scrubbed.contains("999888"));
        assert_eq!(scrub_optional_text("   ", Some(&sec), "999888"), None);
        assert!(scale_bytes(1u64 << 63, 2.0).is_err());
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
                    // Slow handler triggering timeout.
                    ("100008", _) => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        (StatusCode::OK, "{}").into_response()
                    }
                    // Empty error message -> no spurious "provider query failed" suffix.
                    ("100009", _) => {
                        (StatusCode::OK, r#"{"error":700006,"message":""}"#).into_response()
                    }
                    // Over-quota (> 100%) with omitted monthly_data_multiplier (defaults to 1.0).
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
        let settings = test_settings(yaml);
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
            &base,
            |k| (k == "KEY_A").then(|| "key-env-a".to_string()),
            now,
        )
        .await
        .unwrap();

        assert_eq!(report.schema_version, BILLING_SCHEMA_VERSION);
        assert!(report.has_errors());
        assert_eq!(report.nodes.len(), 7);

        // Node a_ok: both used & plan scaled by 0.33; usage_percent = 30.0.
        let a = &report.nodes[0];
        assert_eq!(a.status, NodeBillingStatus::Ok);
        assert_eq!(a.used_bytes, Some(99_000_000_000));
        assert_eq!(a.plan_total_bytes, Some(330_000_000_000));
        assert_eq!(a.remaining_bytes, Some(231_000_000_000));
        assert_eq!(a.usage_percent, Some(30.0));
        assert_eq!(a.provider_multiplier, Some(0.33));
        assert_eq!(a.suspended, Some(false));

        // Node b_susp: suspended = true.
        let b = &report.nodes[1];
        assert_eq!(b.status, NodeBillingStatus::Suspended);
        assert_eq!(b.suspended, Some(true));
        assert_eq!(b.usage_percent, Some(100.0));

        // Node c_apierr: error reported, secret & veid scrubbed.
        let c = &report.nodes[2];
        assert_eq!(c.status, NodeBillingStatus::Error);
        let c_err = c.error.as_deref().unwrap();
        assert!(c_err.contains("700005"));
        assert!(!c_err.contains("key-bad-c"));
        assert!(!c_err.contains("100003"));

        // Node d_redir: redirect refused without leaking key.
        let d = &report.nodes[3];
        assert_eq!(d.status, NodeBillingStatus::Error);
        let d_err = d.error.as_deref().unwrap();
        assert!(d_err.contains("redirects"));
        assert!(!d_err.contains("key-redir-d"));

        // Node e_badjson: invalid JSON handled cleanly.
        assert_eq!(report.nodes[4].status, NodeBillingStatus::Error);
        // Node f_missing_env: unset env var reported cleanly.
        assert!(
            report.nodes[5]
                .error
                .as_deref()
                .unwrap()
                .contains("MISSING_ENV_VAR")
        );
        // Node g_unconf: unconfigured, no error.
        assert_eq!(report.nodes[6].status, NodeBillingStatus::Unconfigured);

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
            &base,
            |k| (k == "KEY_A").then(|| "key-env-a".to_string()),
            now,
        )
        .await
        .unwrap();
        assert!(!one.has_errors());
        assert_eq!(one.nodes.len(), 1);

        // --node targeting unknown or unconfigured node fails fast.
        assert!(
            query_billing_with(&settings, Some("missing"), &http, &base, |_| None, now)
                .await
                .unwrap_err()
                .contains("unknown node")
        );
        assert!(
            query_billing_with(&settings, Some("g_unconf"), &http, &base, |_| None, now)
                .await
                .unwrap_err()
                .contains("no provider configured")
        );

        // Edge-case matrix: HTTP 429, timeout (zero leak), empty error message, over-quota default 1x,
        // zero plan, non-positive multiplier, invalid reset timestamp, and scaled-to-zero plan.
        let fast_http = ReleaseHttpClient {
            timeout: Duration::from_millis(60),
            overall_timeout: Some(Duration::from_millis(80)),
            max_retries: 0,
            max_redirects: 0,
            ..ReleaseHttpClient::default()
        };
        let over_row = query_kiwivm(
            &fast_http,
            &base,
            "n".into(),
            "n".into(),
            "100010".into(),
            Secret::new("k-over".into()),
        )
        .await;
        assert_eq!(over_row.status, NodeBillingStatus::Ok);
        assert_eq!(over_row.remaining_bytes, Some(0));
        assert_eq!(over_row.usage_percent, Some(120.0));
        assert_eq!(over_row.provider_multiplier, Some(1.0));

        for (veid, expected_substr) in [
            ("100007", "HTTP 429"),
            ("100008", "timed out"),
            ("100009", "KiwiVM error 700006"),
            ("100011", "zero plan_monthly_data"),
            ("100012", "invalid monthly_data_multiplier"),
            ("100013", "invalid data_next_reset"),
            ("100014", "scaled plan_monthly_data to zero"),
        ] {
            let secret = format!("edge-secret-{veid}");
            let row = query_kiwivm(
                &fast_http,
                &base,
                "n".into(),
                "n".into(),
                veid.into(),
                Secret::new(secret.clone()),
            )
            .await;
            assert_eq!(row.status, NodeBillingStatus::Error, "veid {veid}");
            let msg = row.error.as_deref().unwrap();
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
}
