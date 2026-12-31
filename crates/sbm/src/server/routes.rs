use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::Utc;
use sbm_config::{ClientNodes, direct_exceptions_from_hosts, synthesize_mobile_tun};
use sbm_crypto::canonical_etag;
use sbm_model::{ENVELOPE_VERSION, PortalOs, PortalViewModel, QuotaStatus, RouteStrategy, Secret};
use sbm_web::render_portal_html;
use serde_json::json;

use super::AppState;
use super::envelope::{SubscriptionDefaults, SubscriptionSnapshot, build_account_envelope};
use super::files::{install_ps1, install_sh, static_or_silent_404, subscription_file};
use super::quota_view::{PortalTraffic, portal_account, portal_traffic, usage_account};
use crate::config::{HttpsMode, ServerSettings};
use crate::store::Store;
use crate::telemetry::{ClientRouteKind, TelemetryStore};
use crate::tls::TlsRuntime;

/// Build the public-facing strictly `GET`-only `axum` router (NO `/health/` route).
///
/// Unmatched paths return silent `404` unless `portal.static_dir` is configured.
pub fn build_public_router(state: AppState) -> Router {
    Router::new()
        .route("/install.sh", get(install_sh))
        .route("/install.ps1", get(install_ps1))
        .route("/sub/{token}", get(subscription))
        .route("/sub/{token}/", get(subscription_page))
        .route("/sub/{token}/usage", get(subscription_usage))
        .route("/sub/{token}/quota", get(subscription_quota))
        .route("/sub/{token}/files/{*path}", get(subscription_file))
        .fallback(static_or_silent_404)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_allowed_host,
        ))
        .with_state(state)
}

/// Build the loopback-only health router (`GET /health/`).
pub fn build_health_router(state: AppState) -> Router {
    Router::new()
        .route("/health/", get(health))
        .with_state(state)
}

/// Build the combined router for loopback-only `https.mode: off` / test deployments.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health/", get(health))
        .route("/install.sh", get(install_sh))
        .route("/install.ps1", get(install_ps1))
        .route("/sub/{token}", get(subscription))
        .route("/sub/{token}/", get(subscription_page))
        .route("/sub/{token}/usage", get(subscription_usage))
        .route("/sub/{token}/quota", get(subscription_quota))
        .route("/sub/{token}/files/{*path}", get(subscription_file))
        .fallback(static_or_silent_404)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_allowed_host,
        ))
        .with_state(state)
}

fn normalize_authority_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next()?
    } else if let Some((h, _port)) = trimmed.rsplit_once(':')
        && !h.contains(':')
    {
        h
    } else {
        trimmed
    };
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    (!normalized.is_empty()).then_some(normalized)
}

fn extract_request_host(req: &Request) -> Option<String> {
    let header_host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(normalize_authority_host);
    let authority_host = req
        .uri()
        .authority()
        .and_then(|a| normalize_authority_host(a.as_str()));
    match (header_host, authority_host) {
        (Some(h), Some(a)) if h == a => Some(h),
        (Some(_), Some(_)) => None,
        (Some(h), None) => Some(h),
        (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

fn is_allowed_host(host: &str, settings: &ServerSettings) -> bool {
    let canonical = settings
        .portal
        .host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == canonical {
        return true;
    }
    if settings.portal.allowed_hosts.is_empty() {
        return matches!(host, "localhost" | "127.0.0.1" | "::1");
    }
    settings
        .portal
        .allowed_hosts
        .iter()
        .any(|allowed| allowed.trim().trim_end_matches('.').to_ascii_lowercase() == host)
}

async fn enforce_allowed_host(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(host) = extract_request_host(&req) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !is_allowed_host(&host, &state.settings) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    next.run(req).await
}

fn canonical_public_origin(settings: &ServerSettings) -> String {
    settings.canonical_public_origin()
}

pub(super) fn private_headers(extra_etag: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Some(etag) = extra_etag
        && let Ok(val) = HeaderValue::from_str(etag)
    {
        headers.insert(header::ETAG, val);
    }
    headers
}

fn matches_etag(headers: &HeaderMap, etag: &str) -> bool {
    let Some(raw) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    raw.split(',').any(|candidate| {
        let trimmed = candidate.trim().trim_start_matches("W/");
        trimmed == "*" || trimmed == etag
    })
}

pub(super) async fn health(State(state): State<AppState>) -> Response {
    let db_ok = state
        .readers
        .read(Store::ping)
        .await
        .inspect_err(|err| eprintln!("sbm health: {err}"))
        .is_ok();
    let tls_status = state
        .tls
        .as_ref()
        .map(TlsRuntime::health_status)
        .unwrap_or_else(|| crate::tls::TlsHealthStatus {
            mode: state.settings.portal.https.mode.as_str().to_string(),
            ready: state.settings.portal.https.mode == HttpsMode::Off,
            cert_not_after: None,
            last_error: None,
        });
    let payload = json!({
        "status": if db_ok { "ok" } else { "not-ready" },
        "db": db_ok,
        "tls_mode": tls_status.mode,
        "tls_ready": tls_status.ready,
        "cert_not_after": tls_status.cert_not_after,
        "tls_last_error": tls_status.last_error,
    });
    if db_ok {
        (StatusCode::OK, private_headers(None), axum::Json(payload)).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            private_headers(None),
            axum::Json(payload),
        )
            .into_response()
    }
}

pub(super) async fn subscription(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
    method: Method,
    req_headers: HeaderMap,
) -> Response {
    let snapshot = match state
        .authenticated(token, move |store, settings, row| {
            SubscriptionSnapshot::load(store, settings, row)
        })
        .await
    {
        Ok(data) => data,
        Err(status) => return status.into_response(),
    };
    let Some(envelope) = build_account_envelope(&state, &snapshot) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let format = query.get("format").map(String::as_str);
    let (body_bytes, mobile_nodes, route_kind) = match format {
        Some("sbc") => {
            let bytes = match serde_json::to_vec(&envelope) {
                Ok(b) => b,
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            (bytes, None, ClientRouteKind::SbcSubscription)
        }
        None | Some("mobile") => {
            if query.contains_key("protocol") {
                return (
                    StatusCode::BAD_REQUEST,
                    private_headers(None),
                    axum::Json(json!({
                        "detail": "Per-protocol mobile profiles are not supported. Import the unified profile from your subscription page."
                    })),
                )
                    .into_response();
            }
            let Ok(effective_nodes) = ClientNodes::mobile(&envelope) else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let mut mobile_envelope = envelope.clone();
            let mut mobile_hosts = Vec::with_capacity(effective_nodes.nodes.len() + 1);
            mobile_hosts.push(state.settings.portal.host.as_str());
            for node in &effective_nodes.nodes {
                mobile_hosts.push(node.host.as_str());
            }
            mobile_envelope.routing.direct_exceptions = direct_exceptions_from_hosts(
                &mobile_hosts,
                &state.settings.routing.direct_domain_suffixes,
            );
            let effective_ids: HashSet<String> = effective_nodes
                .nodes
                .iter()
                .map(|node| node.id.clone())
                .collect();
            mobile_envelope
                .nodes
                .retain(|node| effective_ids.contains(node.id.as_str()));
            let Ok(cfg) = synthesize_mobile_tun(&mobile_envelope) else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let Ok(bytes) = serde_json::to_vec(&cfg) else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let includes_portal = effective_ids.contains(state.settings.portal_node_id());
            (
                bytes,
                includes_portal.then_some(effective_ids),
                ClientRouteKind::MobileSubscription,
            )
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                private_headers(None),
                axum::Json(json!({"detail": "format must be sbc or mobile"})),
            )
                .into_response();
        }
    };

    let etag = canonical_etag(&body_bytes);
    let mut headers = private_headers(Some(&etag));
    if let Some(ids) = mobile_nodes
        && state.settings.traffic_stats.enabled
    {
        let account_id = snapshot.account.id;
        let settings = Arc::clone(&state.settings);
        let now = Utc::now();
        let usage_opt = match state
            .telemetry
            .read_optional(move |t| t.user_usage_for_nodes(account_id, &settings, now, Some(&ids)))
            .await
        {
            Ok(Some(usage)) => Some(usage),
            Ok(None) => TelemetryStore::empty_usage(&state.settings, now).ok(),
            Err(err) => {
                eprintln!("sbm mobile subscription usage degraded: {err}");
                None
            }
        };
        if let Some(usage) = usage_opt
            && let Ok(val) = HeaderValue::from_str(&format!(
                "upload={}; download={}",
                usage.upload_bytes, usage.download_bytes
            ))
        {
            headers.insert("subscription-userinfo", val);
        }
    }

    if method == Method::GET {
        state.observe_client(snapshot.account.id, route_kind, &req_headers);
    }
    if matches_etag(&req_headers, &etag) {
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (StatusCode::OK, headers, body_bytes).into_response()
}

async fn subscription_quota(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    method: Method,
    req_headers: HeaderMap,
) -> Response {
    let mut account = match state.authenticated(token, portal_account).await {
        Ok(data) if data.row.account.enabled => data,
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(status) => return status.into_response(),
    };
    let s = &state.settings;
    let Some(defaults) = account.defaults.take() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let ids = defaults.effective_node_ids;
    let response = match portal_traffic(&state, &account, ids, false, None).await {
        Ok(traffic) => (
            private_headers(None),
            axum::Json(QuotaStatus {
                version: ENVELOPE_VERSION,
                observed_at: account.now.to_rfc3339(),
                timezone: s.traffic_stats.timezone.clone(),
                nodes: traffic.banners.into_iter().map(|b| b.node).collect(),
                shared_usage: traffic.shared_usage,
            }),
        )
            .into_response(),
        Err(err) => {
            eprintln!("sbm subscription quota unavailable: {err}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    };
    if method == Method::GET && response.status() == StatusCode::OK {
        state.observe_client(
            account.row.account.id,
            ClientRouteKind::SbcMetadata,
            &req_headers,
        );
    }
    response
}

pub(super) async fn subscription_usage(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    method: Method,
    req_headers: HeaderMap,
) -> Response {
    if !state.settings.traffic_stats.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut account = match state.authenticated(token, usage_account).await {
        Ok(data) => data,
        Err(status) => return status.into_response(),
    };
    let Some(defaults) = account.defaults.take() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let ids = defaults.effective_node_ids;
    if !account.portal_nodes(&state.settings, &ids) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let response = match portal_traffic(&state, &account, ids, true, None).await {
        Ok(PortalTraffic {
            usage: Some(mut usage),
            banners,
            ..
        }) => {
            usage.quota_protected_nodes = banners.into_iter().map(|b| b.node).collect();
            (StatusCode::OK, private_headers(None), axum::Json(usage)).into_response()
        }
        Ok(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(err) => {
            eprintln!("sbm usage quota unavailable: {err}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    };
    if method == Method::GET && response.status() == StatusCode::OK {
        state.observe_client(
            account.row.account.id,
            ClientRouteKind::SbcMetadata,
            &req_headers,
        );
    }
    response
}

pub(super) async fn subscription_page(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    req_headers: HeaderMap,
) -> Response {
    let mut account = match state.authenticated(token.clone(), portal_account).await {
        Ok(data) => data,
        Err(status) => return status.into_response(),
    };
    let Some(SubscriptionDefaults {
        held,
        default_protocol,
        effective_node_ids,
        default_node_id,
    }) = account.defaults.take()
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let snapshot = &account.row;
    // Preserve the profile-readiness gate without reading any secret values or
    // holding the authentication snapshot while checking deployment metadata.
    let Ok(metadata) = state.readers.read(Store::list_node_secrets).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let available: HashSet<_> = metadata
        .iter()
        .map(|m| (m.node_id.as_str(), m.kind.as_str()))
        .collect();
    for id in state.settings.nodes.keys().filter(|id| {
        state
            .settings
            .account_allows_node(&snapshot.account.node_policy, id)
    }) {
        if crate::store::NodeSecretKind::ALL
            .iter()
            .any(|kind| !available.contains(&(id.as_str(), kind.as_str())))
        {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }

    let traffic = match portal_traffic(
        &state,
        &account,
        effective_node_ids,
        true,
        Some(&default_node_id),
    )
    .await
    {
        Ok(traffic) => traffic,
        Err(e) => {
            eprintln!("sbm portal quota unavailable: {e}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let ua = req_headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let detected_os = PortalOs::detect_from_user_agent(ua);
    let origin = canonical_public_origin(&state.settings);
    let subscription_url = format!("{origin}/sub/{token}");

    let stats_cfg = &state.settings.traffic_stats;
    let traffic_enabled = traffic.usage.is_some();
    let model = PortalViewModel {
        nodes: traffic.nodes,
        contact: state.settings.portal.contact.clone().map(Secret::new),
        quota_banners: traffic.banners,
        username: account.row.account.username,
        origin,
        subscription_url: Secret::new(subscription_url),
        detected_os,
        default_route: RouteStrategy::DEFAULT,
        default_protocol,
        enabled_protocols: held,
        traffic_enabled,
        usage: traffic.usage,
        daily_series: traffic.daily,
        show_user_domains: traffic_enabled
            && stats_cfg.record_domains
            && stats_cfg.show_user_domains,
        top_domains: traffic.domains,
    };

    match render_portal_html(&model) {
        Ok(html) => {
            let mut headers = private_headers(None);
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            (StatusCode::OK, headers, html).into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
