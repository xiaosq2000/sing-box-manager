//! Strictly `GET`-only, 100% read-only HTTP server (`sbm serve` via `axum`).
//!
//! Security invariants:
//! - Zero HTTP write routes (`POST`/`PUT`/`PATCH`/`DELETE`), zero `/admin/`, zero login/CSRF.
//! - `Host` header validated against `web.allowed_hosts` + canonical `deployment.host`.
//! - Portal links, QR codes, and install commands always use canonical `https://<deployment.host>`.
//! - Constant-time subscription token lookup across enabled accounts (without N+1 credential reads).
//! - `Cache-Control: private, no-store` and `Referrer-Policy: no-referrer` on all `/sub/*` routes.
//! - Manifest-allowlisted `/sub/{token}/files/{*path}` streamed asynchronously with path traversal prevention.
//! - Temporary Phase 1 `?format=sbc` and v1 release manifest adapter (retired in Phase 2 M2.3).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use chrono::Utc;
use hyper::body::{Body as HttpBody, Frame};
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
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncRead, ReadBuf};

use crate::config::ServerSettings;
use crate::store::{AccountRecord, Store};
use crate::time::{billing_cycle_for_date, local_date};

const FALLBACK_INSTALL_SH: &str =
    "#!/bin/sh\necho 'install.sh is not configured on this server' >&2\nexit 1\n";
const FALLBACK_INSTALL_PS1: &str =
    "Write-Error 'install.ps1 is not configured on this server'\nexit 1\n";
const FILE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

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
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_allowed_host,
        ))
        .with_state(state)
}

fn extract_host_name(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::HOST)?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    let host = if let Some(rest) = raw.strip_prefix('[') {
        rest.split(']').next()?
    } else if let Some((h, _port)) = raw.rsplit_once(':')
        && !h.contains(':')
    {
        h
    } else {
        raw
    };
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    (!normalized.is_empty()).then_some(normalized)
}

fn is_allowed_host(host: &str, settings: &ServerSettings) -> bool {
    let canonical = settings
        .deployment
        .host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == canonical {
        return true;
    }
    if settings.web.allowed_hosts.is_empty() {
        return matches!(host, "localhost" | "127.0.0.1" | "::1");
    }
    settings
        .web
        .allowed_hosts
        .iter()
        .any(|allowed| allowed.trim().trim_end_matches('.').to_ascii_lowercase() == host)
}

async fn enforce_allowed_host(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(host) = extract_host_name(req.headers()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !is_allowed_host(&host, &state.settings) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    next.run(req).await
}

fn canonical_public_origin(settings: &ServerSettings) -> String {
    format!("https://{}", settings.deployment.host.trim())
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

#[derive(Debug, Deserialize)]
struct ReleaseMemberEntry {
    arcname: String,
    #[serde(default)]
    src: String,
}

#[derive(Debug, Deserialize)]
struct ReleaseManifestFile {
    #[serde(default)]
    client_members: Vec<ReleaseMemberEntry>,
}

#[derive(Debug, Deserialize)]
struct LegacyClientFileEntry {
    path: String,
}

#[derive(Debug, Deserialize)]
struct LegacyClientManifestV1 {
    version: u32,
    #[serde(default)]
    sbc: Option<String>,
    #[serde(default)]
    sbc_version: Option<String>,
    #[serde(default)]
    build_id: Option<String>,
    files: Vec<LegacyClientFileEntry>,
}

struct ClientReleaseInfo {
    manifest_sha256: String,
    build_id: String,
    sbc_version: String,
    is_legacy_v1: bool,
    files: HashMap<String, PathBuf>,
}

fn load_client_release(settings: &ServerSettings) -> Option<ClientReleaseInfo> {
    let release_dir = resolve_release_dir(settings)?;
    let has_client_subdir = release_dir.join("client/manifest.json").is_file();
    let client_dir = if has_client_subdir {
        release_dir.join("client")
    } else if release_dir.join("manifest.json").is_file() {
        release_dir.clone()
    } else {
        return None;
    };

    let manifest_path = client_dir.join("manifest.json");
    let manifest_bytes = fs::read(&manifest_path).ok()?;
    let manifest_sha256 = sha256_hex(&manifest_bytes);

    let mut files = HashMap::new();
    files.insert("manifest.json".to_string(), manifest_path);
    files.insert(
        "manifest.json.sig".to_string(),
        client_dir.join("manifest.json.sig"),
    );

    // Phase 2 ClientManifestV2 (`version: 2`, `artifacts` relative to `client/`).
    if let Ok(v2) = serde_json::from_slice::<ClientManifestV2>(&manifest_bytes)
        && v2.version == sbm_model::MANIFEST_VERSION
    {
        for art in &v2.artifacts {
            if is_safe_relative_path(&art.path) {
                files.insert(art.path.clone(), client_dir.join(&art.path));
            }
        }
        return Some(ClientReleaseInfo {
            manifest_sha256,
            build_id: v2.build_id,
            sbc_version: v2.sbc_version,
            is_legacy_v1: false,
            files,
        });
    }

    // Phase 1 Go sbc v1 release: strictly require `version == 1`, explicit `files`, and a
    // non-empty `sbc` version so operator server-only release manifests (`manifest_version: 3`)
    // are never misidentified as client downloads.
    let v1: LegacyClientManifestV1 = serde_json::from_slice(&manifest_bytes).ok()?;
    if v1.version != 1 {
        return None;
    }
    let sbc_version = v1.sbc.or(v1.sbc_version).filter(|s| !s.trim().is_empty())?;
    let build_id = v1
        .build_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| manifest_sha256.clone());

    let signed_paths: HashSet<String> = v1
        .files
        .into_iter()
        .map(|entry| entry.path)
        .filter(|p| is_safe_relative_path(p))
        .collect();

    // Reuse release-level manifest.json `client_members` (`arcname -> src`) ONLY for paths
    // authorized by the signed client/manifest.json (`signed_paths` plus manifest/sig).
    let mut storage_map: HashMap<String, PathBuf> = HashMap::new();
    if has_client_subdir {
        let top_manifest_path = release_dir.join("manifest.json");
        if let Ok(top_bytes) = fs::read(&top_manifest_path)
            && let Ok(top) = serde_json::from_slice::<ReleaseManifestFile>(&top_bytes)
        {
            for member in top.client_members {
                let src = if member.src.is_empty() {
                    member.arcname.as_str()
                } else {
                    member.src.as_str()
                };
                if is_safe_relative_path(&member.arcname) && is_safe_relative_path(src) {
                    let target = release_dir.join(src);
                    storage_map.insert(member.arcname, target);
                }
            }
        }
    }

    for signed_path in signed_paths {
        if let Some(mapped) = storage_map.remove(&signed_path) {
            files.insert(signed_path, mapped);
        } else {
            let in_client = client_dir.join(&signed_path);
            let target = if in_client.is_file() {
                in_client
            } else {
                release_dir.join(&signed_path)
            };
            files.insert(signed_path, target);
        }
    }

    Some(ClientReleaseInfo {
        manifest_sha256,
        build_id,
        sbc_version,
        is_legacy_v1: true,
        files,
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
) -> Option<(EnvelopeV2, Vec<Protocol>, Protocol, bool)> {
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
    let is_legacy_v1 = release_info.as_ref().is_some_and(|r| r.is_legacy_v1);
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

    Some((envelope, held, default_protocol, is_legacy_v1))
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
    let Some((envelope, held, default_protocol, _is_legacy_v1)) =
        build_account_envelope_v2(&state, &account)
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
    let Some((_envelope, held, default_protocol, is_legacy_sbc_v1)) =
        build_account_envelope_v2(&state, &account)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let ua = req_headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let detected_os = PortalOs::detect_from_user_agent(ua);
    let origin = canonical_public_origin(&state.settings);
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
        is_legacy_sbc_v1,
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

struct AsyncFileBody {
    file: tokio::fs::File,
    buf: Vec<u8>,
    done: bool,
}

impl AsyncFileBody {
    fn new(file: tokio::fs::File) -> Self {
        Self {
            file,
            buf: vec![0u8; FILE_STREAM_CHUNK_BYTES],
            done: false,
        }
    }
}

impl HttpBody for AsyncFileBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        let mut read_buf = ReadBuf::new(&mut this.buf);
        match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => {
                this.done = true;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    this.done = true;
                    Poll::Ready(None)
                } else {
                    Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(filled)))))
                }
            }
        }
    }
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
    let Some(full) = release.files.get(&rel_path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(file) = tokio::fs::File::open(full).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let content_length = file.metadata().await.ok().map(|m| m.len());

    let media_type = if rel_path == "manifest.json" {
        "application/json"
    } else if rel_path == "manifest.json.sig" {
        "text/plain"
    } else {
        "application/octet-stream"
    };
    let mut headers = private_headers(None);
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    if let Some(len) = content_length
        && let Ok(val) = HeaderValue::from_str(&len.to_string())
    {
        headers.insert(header::CONTENT_LENGTH, val);
    }
    (StatusCode::OK, headers, Body::new(AsyncFileBody::new(file))).into_response()
}
