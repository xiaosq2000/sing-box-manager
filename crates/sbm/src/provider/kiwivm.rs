//! BandwagonHost KiwiVM read-only billing adapter (`GET /v1/getServiceInfo`).
//!
//! Security & semantic invariants:
//! - Strictly read-only `GET /v1/getServiceInfo`; never invokes write/control APIs.
//! - Requires explicit `error: 0` in the JSON response (never defaults missing `error` to success).
//! - Keeps `suspended` honest (`None` when omitted/null; `Some(true)`/`Some(false)` when reported).
//! - Scales both `data_counter` and `plan_monthly_data` by `monthly_data_multiplier`,
//!   with exact `u64` integer fast paths for `1.0x` and exact integer multipliers.
//! - Defensively strips ANSI/control sequences before scrubbing raw and percent-encoded secrets/`veid`.

use chrono::{DateTime, Utc};
use sbm_model::{Secret, percent_encode_component};
use sbm_ui::safe_text;
use serde::Deserialize;

use crate::http_client::ReleaseHttpClient;

use super::{BillingObservation, BillingOutcome};

pub const KIWIVM_API_BASE: &str = "https://api.64clouds.com";
pub(crate) const MAX_PROVIDER_API_BYTES: usize = 256 * 1024;

pub(crate) struct KiwivmQuery {
    pub veid: String,
    pub api_key: Secret<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct KiwivmServiceInfoRaw {
    #[serde(default)]
    pub error: Option<i64>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub data_counter: Option<u64>,
    #[serde(default)]
    pub plan_monthly_data: Option<u64>,
    #[serde(default)]
    pub monthly_data_multiplier: Option<f64>,
    #[serde(default)]
    pub data_next_reset: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_optional_boolish")]
    pub suspended: Option<bool>,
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

fn lowercase_percent_hex(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out = String::with_capacity(encoded.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push('%');
            out.push((bytes[i + 1] as char).to_ascii_lowercase());
            out.push((bytes[i + 2] as char).to_ascii_lowercase());
            i += 3;
        } else {
            let ch = encoded[i..].chars().next().expect("valid utf8");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub(crate) fn scrub_optional_text(
    raw: &str,
    secret: Option<&Secret<String>>,
    veid: &str,
) -> Option<String> {
    // Strip terminal/ANSI control sequences FIRST so split escapes cannot reassemble a reflected secret.
    let mut msg = safe_text(raw.trim());
    if let Some(sec) = secret {
        let exposed = sec.expose_secret();
        if !exposed.is_empty() {
            msg = msg.replace(exposed, "[redacted]");
            let encoded = percent_encode_component(exposed);
            if encoded != *exposed {
                msg = msg.replace(&encoded, "[redacted]");
                let lower_hex = lowercase_percent_hex(&encoded);
                if lower_hex != encoded {
                    msg = msg.replace(&lower_hex, "[redacted]");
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

pub(crate) fn scrub_provider_error(
    raw: &str,
    secret: Option<&Secret<String>>,
    veid: &str,
) -> String {
    scrub_optional_text(raw, secret, veid).unwrap_or_else(|| "provider query failed".to_string())
}

/// Scale raw KiwiVM byte counters by `monthly_data_multiplier`, preserving full `u64` precision
/// for `1.0x` and exact integer multipliers and rounding fractional multipliers safely.
pub(crate) fn scale_bytes(raw: u64, mult: f64) -> Result<u64, String> {
    if !mult.is_finite() || mult <= 0.0 {
        return Err("provider returned invalid bandwidth multiplier".to_string());
    }
    if mult == 1.0 {
        return Ok(raw);
    }
    // Exact integer multiplier fast path (`u64::MAX as f64` rounds up to 2^64, so `<` guarantees fit).
    if mult.fract() == 0.0 && mult < (u64::MAX as f64) {
        let factor = mult as u64;
        return raw
            .checked_mul(factor)
            .ok_or_else(|| "provider returned out-of-range bandwidth value".to_string());
    }
    let rounded = ((raw as f64) * mult).round();
    if !rounded.is_finite() || rounded < 0.0 || rounded >= (u64::MAX as f64) {
        return Err("provider returned out-of-range bandwidth value".to_string());
    }
    Ok(rounded as u64)
}

/// Pure semantic validation and normalization of a parsed KiwiVM `getServiceInfo` payload.
pub(crate) fn normalize_service_info(
    parsed: KiwivmServiceInfoRaw,
    api_key: Option<&Secret<String>>,
    veid: &str,
) -> Result<BillingObservation, String> {
    let Some(code) = parsed.error else {
        return Err("KiwiVM response missing required error field".to_string());
    };
    if code != 0 {
        let detail = parsed
            .message
            .as_deref()
            .and_then(|m| scrub_optional_text(m, api_key, veid));
        return Err(match detail {
            Some(d) => format!("KiwiVM error {code}: {d}"),
            None => format!("KiwiVM error {code}"),
        });
    }

    let (Some(raw_used), Some(raw_plan), Some(reset_unix)) = (
        parsed.data_counter,
        parsed.plan_monthly_data,
        parsed.data_next_reset,
    ) else {
        return Err("KiwiVM response missing required bandwidth or reset fields".to_string());
    };
    if raw_plan == 0 {
        return Err("KiwiVM returned zero plan_monthly_data".to_string());
    }
    let mult = parsed.monthly_data_multiplier.unwrap_or(1.0);
    if !mult.is_finite() || mult <= 0.0 {
        return Err("KiwiVM returned invalid monthly_data_multiplier".to_string());
    }
    let Some(reset_dt) = (reset_unix > 0)
        .then(|| DateTime::<Utc>::from_timestamp(reset_unix, 0))
        .flatten()
    else {
        return Err("KiwiVM returned invalid data_next_reset timestamp".to_string());
    };

    // Per official KiwiVM API spec, both `data_counter` and `plan_monthly_data`
    // are scaled by `monthly_data_multiplier`.
    let used_bytes = scale_bytes(raw_used, mult)?;
    let plan_total_bytes = scale_bytes(raw_plan, mult)?;
    if plan_total_bytes == 0 {
        return Err("KiwiVM scaled plan_monthly_data to zero".to_string());
    }
    let remaining_bytes = plan_total_bytes.saturating_sub(used_bytes);
    let usage_percent = (((raw_used as f64) / (raw_plan as f64)) * 10000.0).round() / 100.0;

    Ok(BillingObservation {
        suspended: parsed.suspended,
        used_bytes,
        plan_total_bytes,
        remaining_bytes,
        usage_percent,
        provider_multiplier: mult,
        next_reset_at: reset_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        next_reset_unix: reset_unix,
    })
}

pub(crate) fn parse_and_normalize_body(
    body: &[u8],
    api_key: Option<&Secret<String>>,
    veid: &str,
) -> Result<BillingObservation, String> {
    let parsed: KiwivmServiceInfoRaw = serde_json::from_slice(body)
        .map_err(|_| "invalid JSON response from KiwiVM API".to_string())?;
    normalize_service_info(parsed, api_key, veid)
}

pub(crate) async fn execute_query(
    http: &ReleaseHttpClient,
    api_base: &str,
    query: KiwivmQuery,
) -> BillingOutcome {
    let encoded_key = percent_encode_component(query.api_key.expose_secret());
    let url = format!(
        "{}/v1/getServiceInfo?veid={}&api_key={encoded_key}",
        api_base.trim_end_matches('/'),
        query.veid
    );
    let resp = match http
        .get_bytes(&url, None, Some("application/json"), MAX_PROVIDER_API_BYTES)
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return BillingOutcome::Failed(scrub_provider_error(
                &err,
                Some(&query.api_key),
                &query.veid,
            ));
        }
    };
    if !(200..300).contains(&resp.status) {
        return BillingOutcome::Failed(format!("KiwiVM API returned HTTP {}", resp.status));
    }
    match parse_and_normalize_body(&resp.body, Some(&query.api_key), &query.veid) {
        Ok(obs) => BillingOutcome::Observed(obs),
        Err(err) => BillingOutcome::Failed(err),
    }
}
