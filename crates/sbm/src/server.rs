//! Strictly `GET`-only, 100% read-only HTTP server (`sbm serve` via `axum`).
//!
//! Security invariants:
//! - Zero HTTP write routes (`POST`/`PUT`/`PATCH`/`DELETE`), zero `/admin/`, zero login/CSRF.
//! - `Host` header validated against `portal.allowed_hosts` + canonical `portal.host`.
//! - Portal links, QR codes, and install commands always use canonical `https://<portal.host>`.
//! - Constant-time subscription token lookup across enabled accounts (without N+1 credential reads).
//! - `Cache-Control: private, no-store` and `Referrer-Policy: no-referrer` on all `/sub/*` routes.
//! - Manifest-allowlisted `/sub/{token}/files/{*path}` streamed asynchronously with path traversal prevention.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use chrono::Utc;
use hyper::body::{Body as HttpBody, Frame};
use sbm_config::{default_rule_sets, direct_exceptions_from_hosts, synthesize_mobile_tun};
use sbm_crypto::{canonical_etag, sha256_hex};
use sbm_model::{
    AccountSummary, ClientManifest, ENVELOPE_VERSION, Envelope, NodeSpec, NodeTlsSpec, PortalOs,
    PortalViewModel, Protocol, ReleasePointer, RouteStrategy, RoutingSpec, SUPPORTED_PROTOCOLS,
    Secret, minimum_sing_box_version,
};
use sbm_web::render_portal_html;
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncRead, ReadBuf};

use crate::config::{HttpsMode, ServerSettings};
use crate::store::{AccountRecord, AccountWithCredentials, CredentialRecord, NodeSecretSet, Store};
use crate::telemetry::{TelemetryStore, intersect_domain_window, telemetry_db_path};
use crate::time::{billing_cycle_for_date, local_date};
use crate::tls::TlsRuntime;

#[cfg(test)]
mod tests;

const EMBEDDED_INSTALL_SH: &str = include_str!("../../../scripts/client/install.sh");
const EMBEDDED_INSTALL_PS1: &str = include_str!("../../../scripts/client/install.ps1");
const FILE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

type PoolOpener<T> = Arc<dyn Fn() -> Result<Option<T>, String> + Send + Sync>;

/// Only the idle list is locked. Wait for capacity asynchronously, then move
/// one connection and its permit into the blocking job (even on cancellation).
pub struct ReadOnlyPool<T> {
    idle: Arc<Mutex<Vec<T>>>,
    permits: Arc<tokio::sync::Semaphore>,
    acquire_timeout: std::time::Duration,
    opener: PoolOpener<T>,
}

impl<T> Clone for ReadOnlyPool<T> {
    fn clone(&self) -> Self {
        Self {
            idle: Arc::clone(&self.idle),
            permits: Arc::clone(&self.permits),
            acquire_timeout: self.acquire_timeout,
            opener: Arc::clone(&self.opener),
        }
    }
}

pub type ReadOnlyStorePool = ReadOnlyPool<Store>;
pub type ReadOnlyTelemetryPool = ReadOnlyPool<TelemetryStore>;

impl ReadOnlyPool<Store> {
    pub fn open(path: &Path, size: usize) -> Result<Self, String> {
        if size == 0 || size > tokio::sync::Semaphore::MAX_PERMITS {
            return Err("invalid SQLite reader count".into());
        }
        let idle = (0..size)
            .map(|_| Store::open_read_only(path))
            .collect::<Result<_, _>>()?;
        let path_buf = path.to_path_buf();
        Ok(Self {
            idle: Arc::new(Mutex::new(idle)),
            permits: Arc::new(tokio::sync::Semaphore::new(size)),
            acquire_timeout: std::time::Duration::from_secs(5),
            opener: Arc::new(move || Store::open_read_only(&path_buf).map(Some)),
        })
    }
}

impl ReadOnlyPool<TelemetryStore> {
    /// Create a lazy, self-healing read-only pool for the sibling `telemetry.db`.
    ///
    /// Never fails startup if `telemetry.db` does not exist yet; connections are opened on demand
    /// and broken handles are discarded so recovery works without restarting `sbm serve`.
    pub fn open_telemetry(database_path: &Path, size: usize) -> Result<Self, String> {
        if size == 0 || size > tokio::sync::Semaphore::MAX_PERMITS {
            return Err("invalid telemetry SQLite reader count".into());
        }
        let tpath = telemetry_db_path(database_path);
        Ok(Self {
            idle: Arc::new(Mutex::new(Vec::with_capacity(size))),
            permits: Arc::new(tokio::sync::Semaphore::new(size)),
            acquire_timeout: std::time::Duration::from_millis(500),
            opener: Arc::new(move || TelemetryStore::open_read_only(&tpath)),
        })
    }
}

impl<T: Send + 'static> ReadOnlyPool<T> {
    async fn read<R: Send + 'static>(
        &self,
        read: impl FnOnce(&T) -> Result<R, String> + Send + 'static,
    ) -> Result<R, String> {
        self.read_optional(read)
            .await?
            .ok_or_else(|| "SQLite database file is absent".to_string())
    }

    async fn read_optional<R: Send + 'static>(
        &self,
        read: impl FnOnce(&T) -> Result<R, String> + Send + 'static,
    ) -> Result<Option<R>, String> {
        let permit =
            tokio::time::timeout(self.acquire_timeout, self.permits.clone().acquire_owned())
                .await
                .map_err(|_| "SQLite read pool overloaded: timed out waiting for a reader")?
                .map_err(|e| e.to_string())?;
        let idle = self.idle.clone();
        let opener = self.opener.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let cached = idle.lock().expect("idle readers").pop();
            let store = match cached {
                Some(s) => s,
                None => match (opener)()? {
                    Some(s) => s,
                    None => return Ok(None),
                },
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(&store)));
            match result {
                Ok(Ok(val)) => {
                    idle.lock().expect("idle readers").push(store);
                    Ok(Some(val))
                }
                Ok(Err(err)) => Err(err),
                Err(_) => Err("SQLite reader panicked".into()),
            }
        })
        .await
        .map_err(|e| e.to_string())?
    }
}

/// Shared application state for `sbm serve`.
#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<ServerSettings>,
    pub readers: ReadOnlyStorePool,
    pub telemetry: ReadOnlyTelemetryPool,
    pub tls: Option<TlsRuntime>,
}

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
    manifest_version: u64,
    #[serde(default)]
    client_members: Vec<ReleaseMemberEntry>,
}

struct ClientReleaseInfo {
    manifest_sha256: String,
    build_id: String,
    sbc_version: String,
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

    let manifest: ClientManifest = serde_json::from_slice(&manifest_bytes).ok()?;
    if manifest.version != sbm_model::MANIFEST_VERSION {
        return None;
    }

    let mut files = HashMap::new();
    files.insert("manifest.json".to_string(), manifest_path);
    files.insert(
        "manifest.json.sig".to_string(),
        client_dir.join("manifest.json.sig"),
    );

    // Optional release-level `client_members` mapping (`arcname -> src`) for paths staged outside
    // `client/` (such as shared `rules/<hash>.srs` snapshots), strictly allowlisted by `manifest.artifacts`.
    let mut storage_map: HashMap<String, PathBuf> = HashMap::new();
    if has_client_subdir {
        let top_manifest_path = release_dir.join("manifest.json");
        if let Ok(top_bytes) = fs::read(&top_manifest_path)
            && let Ok(top) = serde_json::from_slice::<ReleaseManifestFile>(&top_bytes)
            && top.manifest_version == u64::from(crate::release::RELEASE_MANIFEST_VERSION)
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

    for art in &manifest.artifacts {
        if !is_safe_relative_path(&art.path) {
            continue;
        }
        let target = if let Some(mapped) = storage_map.remove(&art.path) {
            mapped
        } else {
            let in_client = client_dir.join(&art.path);
            if in_client.is_file() {
                in_client
            } else {
                release_dir.join(&art.path)
            }
        };
        files.insert(art.path.clone(), target);
    }

    Some(ClientReleaseInfo {
        manifest_sha256,
        build_id: manifest.build_id,
        sbc_version: manifest.sbc_version,
        files,
    })
}

impl AppState {
    async fn authenticated<T: Send + 'static>(
        &self,
        token: String,
        read: impl FnOnce(&Store, &ServerSettings, AccountWithCredentials) -> Result<T, String>
        + Send
        + 'static,
    ) -> Result<T, StatusCode> {
        let settings = self.settings.clone();
        self.readers
            .read(move |store| {
                store.read_snapshot(|store| {
                    store
                        .find_account_by_token_with_credentials(&token)?
                        .map(|row| read(store, &settings, row))
                        .transpose()
                })
            })
            .await
            .map_err(|err| {
                eprintln!("sbm subscription snapshot unavailable: {err}");
                StatusCode::SERVICE_UNAVAILABLE
            })?
            .ok_or(StatusCode::NOT_FOUND)
    }
}

struct SubscriptionSnapshot {
    account: AccountRecord,
    credentials: Vec<CredentialRecord>,
    secrets: HashMap<String, NodeSecretSet>,
}

impl SubscriptionSnapshot {
    fn load(
        store: &Store,
        settings: &ServerSettings,
        row: AccountWithCredentials,
    ) -> Result<Self, String> {
        let AccountWithCredentials {
            account,
            credentials,
        } = row;
        let mut secrets = HashMap::new();
        for id in settings
            .nodes
            .keys()
            .filter(|id| account.node_policy.allows_node(id))
        {
            let secret = store.get_node_secrets(id)?.ok_or_else(|| {
                format!("missing node_secrets for {id}; initialize with sbm serve or sbm sync")
            })?;
            secrets.insert(id.clone(), secret);
        }
        Ok(Self {
            account,
            credentials,
            secrets,
        })
    }
}

fn build_account_envelope(
    state: &AppState,
    snapshot: &SubscriptionSnapshot,
) -> Option<(Envelope, Vec<Protocol>, Protocol)> {
    let account = &snapshot.account;
    let mut nodes = Vec::new();
    let mut held_set = BTreeSet::new();
    for (node_id, node) in &state.settings.nodes {
        let Some(secrets) = snapshot.secrets.get(node_id) else {
            continue;
        };
        let protocols =
            Store::build_node_protocols(&snapshot.credentials, account, node_id, node, secrets);
        let enabled = protocols.enabled_protocols();
        if enabled.is_empty() {
            continue;
        }
        held_set.extend(enabled);
        let display_name = if node.name.trim().is_empty() {
            node.host.clone()
        } else {
            node.name.clone()
        };
        nodes.push(NodeSpec {
            id: node_id.clone(),
            name: display_name,
            host: node.host.clone(),
            ip: node.ip.clone(),
            billing_multiplier: node.billing_multiplier,
            tls: NodeTlsSpec {
                enabled: node.tls.enabled,
                server_name: node.tls.server_name.clone(),
            },
            protocols,
        });
    }
    if nodes.is_empty() {
        return None;
    }

    let default_node_id = account
        .node_policy
        .preferred_node
        .as_deref()
        .filter(|id| nodes.iter().any(|n| n.id == *id))
        .or_else(|| {
            state
                .settings
                .default_node
                .as_deref()
                .filter(|id| nodes.iter().any(|n| n.id == *id))
        })
        .or_else(|| {
            let portal_id = state.settings.portal_node_id();
            nodes.iter().any(|n| n.id == portal_id).then_some(portal_id)
        })
        .unwrap_or(nodes[0].id.as_str())
        .to_string();

    let default_node_held = nodes
        .iter()
        .find(|n| n.id == default_node_id)
        .map(|n| n.protocols.enabled_protocols())
        .unwrap_or_default();
    let default_protocol = if default_node_held.contains(&state.settings.default_protocol) {
        state.settings.default_protocol
    } else if let Some(&first) = default_node_held.first() {
        first
    } else {
        *held_set.iter().next()?
    };

    let held: Vec<Protocol> = SUPPORTED_PROTOCOLS
        .into_iter()
        .filter(|p| default_node_held.contains(p))
        .collect();

    let mut exception_hosts = Vec::with_capacity(nodes.len() + 1);
    exception_hosts.push(state.settings.portal.host.as_str());
    for node in &nodes {
        exception_hosts.push(node.host.as_str());
    }

    let release_info = load_client_release(&state.settings);
    let min_sb = minimum_sing_box_version(&state.settings.sing_box_version)
        .unwrap_or_else(|_| state.settings.sing_box_version.clone());

    let envelope = Envelope {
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
            default_node: Some(default_node_id),
            node_selection_mode: account.node_policy.mode,
            direct_exceptions: direct_exceptions_from_hosts(
                &exception_hosts,
                &state.settings.routing.direct_domain_suffixes,
            ),
            rule_sets: default_rule_sets(),
        },
        nodes,
    };

    Some((envelope, held, default_protocol))
}

async fn health(State(state): State<AppState>) -> Response {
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

fn static_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("txt" | "xml") => "text/plain; charset=utf-8",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

async fn static_or_silent_404(State(state): State<AppState>, method: Method, uri: Uri) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(static_root) = state.settings.portal.static_dir.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(canon_root) = fs::canonicalize(static_root) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let rel = uri.path().trim_start_matches('/');
    let rel_path = if rel.is_empty() {
        "index.html"
    } else if rel.ends_with('/') {
        return serve_static_candidate(
            &canon_root,
            &format!("{rel}index.html"),
            method == Method::HEAD,
        )
        .await;
    } else {
        rel
    };
    serve_static_candidate(&canon_root, rel_path, method == Method::HEAD).await
}

async fn serve_static_candidate(canon_root: &Path, rel_path: &str, head_only: bool) -> Response {
    if !is_safe_relative_path(rel_path) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut candidate = canon_root.join(rel_path);
    if candidate.is_dir() {
        candidate = candidate.join("index.html");
    }
    let Ok(canon_file) = fs::canonicalize(&candidate) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !canon_file.starts_with(canon_root) || !canon_file.is_file() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(file) = tokio::fs::File::open(&canon_file).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let content_length = file.metadata().await.ok().map(|m| m.len());
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(static_content_type(&canon_file)),
    );
    if let Some(len) = content_length
        && let Ok(val) = HeaderValue::from_str(&len.to_string())
    {
        headers.insert(header::CONTENT_LENGTH, val);
    }
    if head_only {
        (StatusCode::OK, headers).into_response()
    } else {
        (StatusCode::OK, headers, Body::new(AsyncFileBody::new(file))).into_response()
    }
}

async fn install_sh() -> Response {
    let mut headers = private_headers(None);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    (StatusCode::OK, headers, EMBEDDED_INSTALL_SH).into_response()
}

async fn install_ps1() -> Response {
    let mut headers = private_headers(None);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(r#"inline; filename="install.ps1""#),
    );
    (StatusCode::OK, headers, EMBEDDED_INSTALL_PS1).into_response()
}

async fn subscription(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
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
    let Some((envelope, _held, _default_protocol)) = build_account_envelope(&state, &snapshot)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let format = query.get("format").map(String::as_str);
    let (body_bytes, include_mobile_userinfo_header) = match format {
        Some("sbc") => {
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
    if include_mobile_userinfo_header && state.settings.traffic_stats.enabled {
        let account_id = snapshot.account.id;
        let settings = Arc::clone(&state.settings);
        let now = Utc::now();
        let usage_opt = match state
            .telemetry
            .read_optional(move |t| t.user_usage_by_id(account_id, &settings, now))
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

    if matches_etag(&req_headers, &etag) {
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (StatusCode::OK, headers, body_bytes).into_response()
}

// Usage needs only the authenticated account ID, never node_secrets.
// Release the credentials reader before performing the separate telemetry read.
async fn subscription_usage(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    if !state.settings.traffic_stats.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let account_id = match state
        .authenticated(token, |_store, _settings, row| Ok(row.account.id))
        .await
    {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };
    let settings = Arc::clone(&state.settings);
    let now = Utc::now();
    let usage = match state
        .telemetry
        .read_optional(move |t| t.user_usage_by_id(account_id, &settings, now))
        .await
    {
        Ok(Some(usage)) => usage,
        Ok(None) => match TelemetryStore::empty_usage(&state.settings, now) {
            Ok(empty) => empty,
            Err(err) => {
                eprintln!("sbm empty usage unavailable: {err}");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        },
        Err(err) => {
            eprintln!("sbm usage telemetry unavailable: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    (StatusCode::OK, private_headers(None), axum::Json(usage)).into_response()
}

async fn subscription_page(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    req_headers: HeaderMap,
) -> Response {
    let snapshot = match state
        .authenticated(token.clone(), |store, settings, row| {
            SubscriptionSnapshot::load(store, settings, row)
        })
        .await
    {
        Ok(data) => data,
        Err(status) => return status.into_response(),
    };
    let Some((_envelope, held, default_protocol)) = build_account_envelope(&state, &snapshot)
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

    let stats_cfg = &state.settings.traffic_stats;
    let (traffic_enabled, usage, daily_series, show_user_domains, top_domains) = if stats_cfg
        .enabled
    {
        let account_id = snapshot.account.id;
        let settings = Arc::clone(&state.settings);
        let now = Utc::now();
        match state
            .telemetry
            .read_optional(move |t| {
                t.read_snapshot(|t| {
                    let stats = &settings.traffic_stats;
                    let today = local_date(now, &stats.timezone)?;
                    let usage = t.user_usage_by_id(account_id, &settings, now)?;
                    let daily = t.user_daily_series_by_id(account_id, today, 30)?;
                    let domains = if stats.record_domains && stats.show_user_domains {
                        let cycle = billing_cycle_for_date(today, stats.billing_day);
                        let (window, _) = intersect_domain_window(cycle.start, cycle.end, today);
                        match window {
                            Some((start, end)) => t.user_top_domains_by_id(
                                account_id,
                                start,
                                end,
                                stats.domain_top_n,
                            )?,
                            None => Vec::new(),
                        }
                    } else {
                        Vec::new()
                    };
                    Ok((usage, daily, domains))
                })
            })
            .await
        {
            Ok(Some((u, daily, domains))) => (
                true,
                Some(u),
                daily,
                stats_cfg.record_domains && stats_cfg.show_user_domains,
                domains,
            ),
            Ok(None) => {
                let empty_u = TelemetryStore::empty_usage(&state.settings, now).ok();
                let empty_series = local_date(now, &stats_cfg.timezone)
                    .map(|today| TelemetryStore::empty_daily_series(today, 30))
                    .unwrap_or_default();
                (
                    empty_u.is_some(),
                    empty_u,
                    empty_series,
                    stats_cfg.record_domains && stats_cfg.show_user_domains,
                    Vec::new(),
                )
            }
            Err(err) => {
                eprintln!("sbm portal telemetry degraded: {err}");
                (false, None, Vec::new(), false, Vec::new())
            }
        }
    } else {
        (false, None, Vec::new(), false, Vec::new())
    };

    let model = PortalViewModel {
        username: snapshot.account.username,
        origin,
        subscription_url: Secret::new(subscription_url),
        detected_os,
        default_route: RouteStrategy::DEFAULT,
        default_protocol,
        enabled_protocols: held,
        traffic_enabled,
        usage,
        daily_series,
        show_user_domains,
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

// Download authorization checks the token only; it does not consume node_secrets.
async fn subscription_file(
    State(state): State<AppState>,
    AxumPath((token, rel_path)): AxumPath<(String, String)>,
) -> Response {
    if let Err(status) = state.authenticated(token, |_, _, _| Ok(())).await {
        return status.into_response();
    }
    if !is_safe_relative_path(&rel_path) {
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
