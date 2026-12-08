//! Strictly `GET`-only, 100% read-only HTTP server (`sbm serve` via `axum`).
//!
//! Security invariants:
//! - Zero HTTP write routes (`POST`/`PUT`/`PATCH`/`DELETE`), zero `/admin/`, zero login/CSRF.
//! - Constant-time subscription token lookup across enabled accounts.
//! - `Cache-Control: private, no-store` and `Referrer-Policy: no-referrer` on all `/sub/*` routes.
//! - Manifest-allowlisted `/sub/{token}/files/{*path}` with strict path traversal prevention.
//! - Temporary Phase 1 `?format=sbc` v1 compatibility adapter (retired in Phase 2 M2.3).

use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::Utc;
use sbm_config::{
    LocalClientOptions, default_rule_sets, direct_exceptions_from_host, synthesize_desktop_mixed,
    synthesize_desktop_tun, synthesize_mobile_tun,
};
use sbm_crypto::{canonical_etag, sha256_hex};
use sbm_model::{
    AccountSummary, ClientManifestV2, ClientOs, ENVELOPE_VERSION, EnvelopeV2, NodeSpec,
    NodeTlsSpec, PortalOs, PortalViewModel, Protocol, ReleasePointer, RouteStrategy, RoutingSpec,
    Secret, minimum_sing_box_version, parse_version,
};
use sbm_web::render_portal_html;
use serde_json::json;

use crate::config::ServerSettings;
use crate::store::{AccountRecord, Store};
use crate::time::{billing_cycle_for_date, local_date};

const FALLBACK_INSTALL_SH: &str =
    "#!/bin/sh\necho 'install.sh is not configured on this server' >&2\nexit 1\n";
const FALLBACK_INSTALL_PS1: &str =
    "Write-Error 'install.ps1 is not configured on this server'\nexit 1\n";

/// Shared application state for `sbm serve`.
#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<ServerSettings>,
    pub store: Arc<Mutex<Store>>,
}

/// Build the strictly `GET`-only `axum` router for `sbm serve`.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health/", get(health))
        .route("/install.sh", get(install_sh))
        .route("/install.ps1", get(install_ps1))
        .route("/sub/{token}", get(subscription))
        .route("/sub/{token}/", get(subscription_page))
        .route("/sub/{token}/usage", get(subscription_usage))
        .route("/sub/{token}/files/{*path}", get(subscription_file))
        .with_state(state)
}

fn private_headers(extra_etag: Option<&str>) -> HeaderMap {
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

fn public_origin(headers: &HeaderMap, settings: &ServerSettings) -> String {
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "http" || s == "https")
        .unwrap_or_else(|| "https".to_string());
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .unwrap_or(&settings.deployment.host);
    format!("{scheme}://{host}")
}

fn resolve_release_dir(settings: &ServerSettings) -> Option<PathBuf> {
    let current = settings.releases_root.join("current");
    if current.is_dir() {
        return Some(current);
    }
    if settings
        .releases_root
        .join("client/manifest.json")
        .is_file()
        || settings.releases_root.join("manifest.json").is_file()
    {
        return Some(settings.releases_root.clone());
    }
    None
}

struct ClientReleaseInfo {
    client_dir: PathBuf,
    manifest_sha256: String,
    build_id: String,
    sbc_version: String,
    allowed_paths: Vec<String>,
}

fn load_client_release(settings: &ServerSettings) -> Option<ClientReleaseInfo> {
    let release_dir = resolve_release_dir(settings)?;
    let client_dir = if release_dir.join("client/manifest.json").is_file() {
        release_dir.join("client")
    } else if release_dir.join("manifest.json").is_file() {
        release_dir
    } else {
        return None;
    };
    let manifest_bytes = fs::read(client_dir.join("manifest.json")).ok()?;
    let manifest_sha256 = sha256_hex(&manifest_bytes);

    let mut allowed = vec!["manifest.json".to_string(), "manifest.json.sig".to_string()];

    // Support both ClientManifestV2 and legacy v1 manifest during Phase 1 rollout.
    if let Ok(v2) = serde_json::from_slice::<ClientManifestV2>(&manifest_bytes) {
        for art in &v2.artifacts {
            allowed.push(art.path.clone());
        }
        return Some(ClientReleaseInfo {
            client_dir,
            manifest_sha256,
            build_id: v2.build_id,
            sbc_version: v2.sbc_version,
            allowed_paths: allowed,
        });
    }

    let raw: serde_json::Value = serde_json::from_slice(&manifest_bytes).ok()?;
    if let Some(files) = raw.get("files").and_then(|v| v.as_object()) {
        for name in files.keys() {
            allowed.push(name.clone());
        }
    }
    let sbc_version = raw
        .get("sbc_version")
        .and_then(|v| v.as_str())
        .unwrap_or("2.0.0")
        .to_string();
    let build_id = raw
        .get("build_id")
        .and_then(|v| v.as_str())
        .unwrap_or(&manifest_sha256[..16])
        .to_string();

    Some(ClientReleaseInfo {
        client_dir,
        manifest_sha256,
        build_id,
        sbc_version,
        allowed_paths: allowed,
    })
}

fn authenticate_token(state: &AppState, token: &str) -> Option<AccountRecord> {
    let secret = state.settings.subscription_secret()?;
    let guard = state.store.lock().ok()?;
    guard.find_account_by_token(&secret, token).ok().flatten()
}

fn build_account_envelope_v2(
    state: &AppState,
    account: &AccountRecord,
) -> Option<(EnvelopeV2, Vec<Protocol>, Protocol)> {
    let protocols = {
        let guard = state.store.lock().ok()?;
        guard.build_node_protocols(account, &state.settings).ok()?
    };
    let held = protocols.enabled_protocols();
    if held.is_empty() {
        return None;
    }
    let default_protocol = if held.contains(&state.settings.default_protocol) {
        state.settings.default_protocol
    } else {
        held[0]
    };

    let release_info = load_client_release(&state.settings);
    let min_sb = minimum_sing_box_version(&state.settings.sing_box_version)
        .unwrap_or_else(|_| state.settings.sing_box_version.clone());

    let envelope = EnvelopeV2 {
        version: ENVELOPE_VERSION,
        account: AccountSummary {
            username: account.username.clone(),
        },
        release: ReleasePointer {
            build_id: release_info
                .as_ref()
                .map(|r| r.build_id.clone())
                .unwrap_or_else(|| "dev".to_string()),
            manifest_sha256: release_info
                .as_ref()
                .map(|r| r.manifest_sha256.clone())
                .unwrap_or_default(),
            sbc_version: release_info
                .as_ref()
                .map(|r| r.sbc_version.clone())
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
            minimum_sbc_version: state.settings.minimum_sbc_version.clone(),
            sing_box_version: state.settings.sing_box_version.clone(),
            minimum_sing_box_version: min_sb,
        },
        routing: RoutingSpec {
            default_route: RouteStrategy::DEFAULT,
            default_protocol,
            direct_exceptions: direct_exceptions_from_host(
                &state.settings.deployment.host,
                &state.settings.deployment.direct_domain_suffixes,
            ),
            rule_sets: default_rule_sets(),
        },
        nodes: vec![NodeSpec {
            name: state.settings.deployment.host.clone(),
            host: state.settings.deployment.host.clone(),
            ip: state.settings.deployment.ip.clone(),
            tls: NodeTlsSpec {
                enabled: state.settings.deployment.tls.enabled,
                server_name: state.settings.deployment.tls.server_name.clone(),
            },
            protocols,
        }],
    };

    Some((envelope, held, default_protocol))
}

async fn health(State(state): State<AppState>) -> Response {
    let ok = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.ping().ok())
        .is_some();
    if ok {
        (
            StatusCode::OK,
            private_headers(None),
            axum::Json(json!({"status": "ok"})),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            private_headers(None),
            axum::Json(json!({"status": "not-ready"})),
        )
            .into_response()
    }
}

fn read_install_script(settings: &ServerSettings, filename: &str, fallback: &str) -> String {
    if let Some(dir) = &settings.install_script_dir
        && let Ok(text) = fs::read_to_string(dir.join(filename))
    {
        return text;
    }
    let repo_candidate = Path::new("sing_box_manager/web/client").join(filename);
    fs::read_to_string(repo_candidate).unwrap_or_else(|_| fallback.to_string())
}

async fn install_sh(State(state): State<AppState>) -> Response {
    let body = read_install_script(&state.settings, "install.sh", FALLBACK_INSTALL_SH);
    let mut headers = private_headers(None);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    (StatusCode::OK, headers, body).into_response()
}

async fn install_ps1(State(state): State<AppState>) -> Response {
    let body = read_install_script(&state.settings, "install.ps1", FALLBACK_INSTALL_PS1);
    let mut headers = private_headers(None);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(r#"inline; filename="install.ps1""#),
    );
    (StatusCode::OK, headers, body).into_response()
}

async fn subscription(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
    req_headers: HeaderMap,
) -> Response {
    let Some(account) = authenticate_token(&state, &token) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some((envelope, held, default_protocol)) = build_account_envelope_v2(&state, &account)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let format = query.get("format").map(String::as_str);
    let (body_bytes, include_v1_usage_header) = match format {
        Some("sbc-v2") => {
            let bytes = match serde_json::to_vec(&envelope) {
                Ok(b) => b,
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            (bytes, false)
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
            let Ok(cfg) = synthesize_mobile_tun(&envelope) else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let Ok(bytes) = serde_json::to_vec(&cfg) else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            (bytes, true)
        }
        // Temporary Phase 1 compatibility adapter for Go sbc 1.x (removed in Phase 2 M2.3).
        Some("sbc") => {
            let os = match query.get("os").map(String::as_str) {
                Some("linux") => ClientOs::Linux,
                Some("darwin") => ClientOs::Darwin,
                Some("windows") => ClientOs::Windows,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        private_headers(None),
                        axum::Json(json!({"detail": "os must be one of linux, darwin, windows"})),
                    )
                        .into_response();
                }
            };
            let Some(client_ver) = query.get("sing-box").and_then(|v| parse_version(v)) else {
                return (
                    StatusCode::BAD_REQUEST,
                    private_headers(None),
                    axum::Json(
                        json!({"detail": "sing-box must name the client's sing-box version"}),
                    ),
                )
                    .into_response();
            };
            let min_str = minimum_sing_box_version(&state.settings.sing_box_version)
                .unwrap_or_else(|_| state.settings.sing_box_version.clone());
            if let Some(min_ver) = parse_version(&min_str)
                && client_ver < min_ver
            {
                return (
                    StatusCode::CONFLICT,
                    private_headers(None),
                    axum::Json(json!({
                        "detail": format!("This config needs sing-box {min_str} or later"),
                        "sing_box_minimum": min_str
                    })),
                )
                    .into_response();
            }
            let Ok(cfg_mixed) =
                synthesize_desktop_mixed(&envelope, &LocalClientOptions::defaults_for(os))
            else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let Ok(cfg_tun) = synthesize_desktop_tun(
                &envelope,
                &LocalClientOptions::defaults_for(ClientOs::Linux),
            ) else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let v1_payload = json!({
                "version": 1,
                "default_node": state.settings.deployment.host,
                "default_route": RouteStrategy::DEFAULT.as_str(),
                "default_protocol": default_protocol.as_str(),
                "nodes": [{
                    "name": state.settings.deployment.host,
                    "protocols": held.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
                }],
                "latest": {
                    "sing_box": state.settings.sing_box_version,
                    "sbc": envelope.release.sbc_version,
                },
                "config": cfg_mixed,
                "config_tun": cfg_tun,
            });
            let Ok(bytes) = serde_json::to_vec(&v1_payload) else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            (bytes, true)
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                private_headers(None),
                axum::Json(json!({"detail": "format must be sbc-v2, sbc, or mobile"})),
            )
                .into_response();
        }
    };

    let etag = canonical_etag(&body_bytes);
    let mut headers = private_headers(Some(&etag));
    if include_v1_usage_header
        && state.settings.traffic_stats.enabled
        && let Ok(guard) = state.store.lock()
        && let Ok(usage) = guard.user_usage_v2(&account.username, &state.settings, Utc::now())
        && let Ok(val) = HeaderValue::from_str(&format!(
            "upload={}; download={}",
            usage.upload_bytes, usage.download_bytes
        ))
    {
        headers.insert("subscription-userinfo", val);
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

async fn subscription_usage(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    let Some(account) = authenticate_token(&state, &token) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !state.settings.traffic_stats.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let usage = {
        let Ok(guard) = state.store.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        match guard.user_usage_v2(&account.username, &state.settings, Utc::now()) {
            Ok(u) => u,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    };
    (StatusCode::OK, private_headers(None), axum::Json(usage)).into_response()
}

async fn subscription_page(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    req_headers: HeaderMap,
) -> Response {
    let Some(account) = authenticate_token(&state, &token) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some((_envelope, held, default_protocol)) = build_account_envelope_v2(&state, &account)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let ua = req_headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let detected_os = PortalOs::detect_from_user_agent(ua);
    let origin = public_origin(&req_headers, &state.settings);
    let subscription_url = format!("{origin}/sub/{token}");

    let now = Utc::now();
    let (usage, daily_series, top_domains) = if state.settings.traffic_stats.enabled {
        let Ok(guard) = state.store.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let usage = guard
            .user_usage_v2(&account.username, &state.settings, now)
            .ok();
        let today = local_date(now, &state.settings.traffic_stats.timezone)
            .unwrap_or_else(|_| now.date_naive());
        let daily = guard
            .user_daily_series(&account.username, today, 30)
            .unwrap_or_default();
        let domains = if state.settings.traffic_stats.record_domains
            && state.settings.traffic_stats.show_user_domains
        {
            let cycle = billing_cycle_for_date(today, state.settings.traffic_stats.billing_day);
            guard
                .user_top_domains(
                    &account.username,
                    cycle.start,
                    cycle.end,
                    state.settings.traffic_stats.domain_top_n,
                )
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        (usage, daily, domains)
    } else {
        (None, Vec::new(), Vec::new())
    };

    let model = PortalViewModel {
        username: account.username,
        origin,
        subscription_url: Secret::new(subscription_url),
        detected_os,
        default_route: RouteStrategy::DEFAULT,
        default_protocol,
        enabled_protocols: held,
        traffic_enabled: state.settings.traffic_stats.enabled,
        usage,
        daily_series,
        show_user_domains: state.settings.traffic_stats.record_domains
            && state.settings.traffic_stats.show_user_domains,
        top_domains,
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

fn is_safe_relative_path(path: &str) -> bool {
    let p = Path::new(path);
    !path.is_empty()
        && !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

async fn subscription_file(
    State(state): State<AppState>,
    AxumPath((token, rel_path)): AxumPath<(String, String)>,
) -> Response {
    if authenticate_token(&state, &token).is_none() || !is_safe_relative_path(&rel_path) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(release) = load_client_release(&state.settings) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !release.allowed_paths.iter().any(|p| p == &rel_path) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let full = release.client_dir.join(&rel_path);
    let Ok(bytes) = fs::read(&full) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let media_type = if rel_path == "manifest.json" {
        "application/json"
    } else if rel_path == "manifest.json.sig" {
        "text/plain"
    } else {
        "application/octet-stream"
    };
    let mut headers = private_headers(None);
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    (StatusCode::OK, headers, bytes).into_response()
}
