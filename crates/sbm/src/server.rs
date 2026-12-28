//! Strictly `GET`-only, 100% read-only HTTP server (`sbm serve` via `axum`).
//!
//! Security invariants:
//! - Zero HTTP write routes (`POST`/`PUT`/`PATCH`/`DELETE`), zero `/admin/`, zero login/CSRF.
//! - `Host` header validated against `portal.allowed_hosts` + canonical `portal.host`.
//! - Portal links, QR codes, and install commands always use canonical `https://<portal.host>`.
//! - Constant-time subscription token lookup across enabled accounts (without N+1 credential reads).
//! - `Cache-Control: private, no-store` and `Referrer-Policy: no-referrer` on all `/sub/*` routes.
//! - Manifest-allowlisted `/sub/{token}/files/{*path}` streamed asynchronously with path traversal prevention.

use std::collections::{BTreeMap, HashMap, HashSet};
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
use chrono::{DateTime, Utc};
use hyper::body::{Body as HttpBody, Frame};
use sbm_config::{
    ClientNodes, default_rule_sets, direct_exceptions_from_hosts, synthesize_mobile_tun,
};
use sbm_crypto::{canonical_etag, sha256_hex};
use sbm_model::{
    AccountSummary, ClientManifest, ENVELOPE_VERSION, Envelope, NodeSpec, NodeTlsSpec,
    PortalNodeSummary, PortalOs, PortalQuotaBanner, PortalViewModel, Protocol, QuotaStatus,
    ReleasePointer, RouteStrategy, RoutingSpec, SUPPORTED_PROTOCOLS, Secret,
    minimum_sing_box_version,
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
            .filter(|id| settings.account_allows_node(&account.node_policy, id))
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

// Static selection only: a quota suspension must not hide its own status.
// No node secrets or derived protocol credentials are needed here.
struct SubscriptionDefaults {
    default_node_id: String,
    effective_node_ids: HashSet<String>,
    held: Vec<Protocol>,
    default_protocol: Protocol,
}

fn supports(node: &crate::config::NodeSettings, protocol: Protocol) -> bool {
    protocol != Protocol::Snell || node.snell_port.is_some()
}

fn effective_nodes(
    settings: &ServerSettings,
    policy: &crate::store::AccountNodePolicy,
    held: &[Protocol],
) -> Option<(String, HashSet<String>)> {
    let mut effective_node_ids: HashSet<_> = settings
        .nodes
        .iter()
        .filter(|(id, node)| {
            settings.account_allows_node(policy, id) && held.iter().any(|&p| supports(node, p))
        })
        .map(|(id, _)| id.clone())
        .collect();
    let default_node_id = [
        policy.preferred_node.as_deref(),
        settings.default_node.as_deref(),
        Some(settings.portal_node_id()),
    ]
    .into_iter()
    .flatten()
    .chain(settings.nodes.keys().map(String::as_str))
    .find(|id| effective_node_ids.contains(*id))?
    .to_owned();
    if policy.mode != sbm_model::NodeSelectionMode::Manual {
        effective_node_ids.retain(|id| id == &default_node_id);
    }
    Some((default_node_id, effective_node_ids))
}

fn subscription_defaults(
    settings: &ServerSettings,
    account: &AccountRecord,
    credentials: &[CredentialRecord],
) -> Option<SubscriptionDefaults> {
    let mut held: Vec<_> = SUPPORTED_PROTOCOLS
        .into_iter()
        .filter(|&p| credentials.iter().any(|c| c.enabled && c.protocol == p))
        .collect();
    let (default_node_id, effective_node_ids) =
        effective_nodes(settings, &account.node_policy, &held)?;
    held.retain(|&p| supports(&settings.nodes[&default_node_id], p));
    let default_protocol = if held.contains(&settings.default_protocol) {
        settings.default_protocol
    } else {
        *held.first()?
    };
    Some(SubscriptionDefaults {
        default_node_id,
        effective_node_ids,
        held,
        default_protocol,
    })
}

fn build_account_envelope(state: &AppState, snapshot: &SubscriptionSnapshot) -> Option<Envelope> {
    let account = &snapshot.account;
    let SubscriptionDefaults {
        default_node_id,
        default_protocol,
        ..
    } = subscription_defaults(&state.settings, account, &snapshot.credentials)?;
    let mut nodes = Vec::new();
    for (node_id, node) in &state.settings.nodes {
        let Some(secrets) = snapshot.secrets.get(node_id) else {
            continue;
        };
        let protocols =
            Store::build_node_protocols(&snapshot.credentials, account, node_id, node, secrets);
        if protocols.enabled_protocols().is_empty() {
            continue;
        }
        let display_name = if node.name.trim().is_empty() {
            node.host.clone()
        } else {
            node.name.clone()
        };
        nodes.push(NodeSpec {
            note: node.note.clone(),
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

    Some(envelope)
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
    let Some(envelope) = build_account_envelope(&state, &snapshot) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let format = query.get("format").map(String::as_str);
    let (body_bytes, mobile_nodes) = match format {
        Some("sbc") => {
            let bytes = match serde_json::to_vec(&envelope) {
                Ok(b) => b,
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            (bytes, None)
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
            (bytes, includes_portal.then_some(effective_ids))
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

    if matches_etag(&req_headers, &etag) {
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (StatusCode::OK, headers, body_bytes).into_response()
}

struct PortalAccount {
    row: AccountWithCredentials,
    defaults: Option<SubscriptionDefaults>,
    database_identity: String,
    admission: crate::reconcile::NodeAdmission,
    edge_views: BTreeMap<String, crate::reconcile::EdgeQuotaView>,
    now: DateTime<Utc>,
}

impl PortalAccount {
    fn portal_nodes(&self, settings: &ServerSettings, ids: &HashSet<String>) -> bool {
        self.row.account.enabled && ids.contains(settings.portal_node_id())
    }
}

fn load_portal_account(
    store: &Store,
    settings: &ServerSettings,
    row: AccountWithCredentials,
    require_portal: bool,
) -> Result<PortalAccount, String> {
    use crate::reconcile::{NodeAdmission, load_edge_quota_view};
    let now = Utc::now();
    let defaults = subscription_defaults(settings, &row.account, &row.credentials);
    let mut edge_views = BTreeMap::new();
    if row.account.enabled
        && let Some(defaults) = &defaults
        && (!require_portal
            || defaults
                .effective_node_ids
                .contains(settings.portal_node_id()))
    {
        for (id, node) in &settings.nodes {
            if id == settings.portal_node_id() || !defaults.effective_node_ids.contains(id) {
                continue;
            }
            let admission = NodeAdmission::in_snapshot(store, id)?;
            if node.privileged_reserve.is_some()
                || admission.has_override()
                || admission.has_provider_observation()
            {
                edge_views.insert(id.clone(), load_edge_quota_view(settings, store, id, now)?);
            }
        }
    }
    Ok(PortalAccount {
        now,
        defaults,
        edge_views,
        row,
        database_identity: store.database_identity()?,
        admission: NodeAdmission::in_snapshot(store, settings.portal_node_id())?,
    })
}

fn portal_account(
    store: &Store,
    settings: &ServerSettings,
    row: AccountWithCredentials,
) -> Result<PortalAccount, String> {
    load_portal_account(store, settings, row, false)
}

fn usage_account(
    store: &Store,
    settings: &ServerSettings,
    row: AccountWithCredentials,
) -> Result<PortalAccount, String> {
    load_portal_account(store, settings, row, true)
}

#[derive(Default)]
struct PortalTraffic {
    nodes: Vec<PortalNodeSummary>,
    usage: Option<sbm_model::Usage>,
    daily: Vec<sbm_model::DailyTrafficPoint>,
    domains: Vec<sbm_model::DomainTrafficRow>,
    banners: Vec<PortalQuotaBanner>,
    shared_usage: Vec<sbm_model::NodeSharedUsage>,
}

async fn subscription_quota(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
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
    match portal_traffic(&state, &account, defaults.effective_node_ids, false, None).await {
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
    }
}

async fn subscription_usage(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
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
    match portal_traffic(&state, &account, ids, true, None).await {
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
    }
}

fn selectable_node_labels(
    settings: &ServerSettings,
    effective_node_ids: &HashSet<String>,
) -> BTreeMap<String, String> {
    // Count only selectable names; inaccessible nodes must not affect labels.
    let mut counts = HashMap::new();
    let selectable: Vec<_> = settings
        .nodes
        .iter()
        .filter(|(id, _)| effective_node_ids.contains(*id))
        .map(|(id, node)| {
            let name = match node.name.trim() {
                "" => id.as_str(),
                name => name,
            };
            *counts.entry(name).or_insert(0usize) += 1;
            (id, name)
        })
        .collect();

    selectable
        .into_iter()
        .map(|(id, name)| {
            let label = if counts[name] > 1 {
                format!("{name} ({id})")
            } else {
                name.to_owned()
            };
            (id.clone(), label)
        })
        .collect()
}

fn edge_banner(
    id: &str,
    node_name: String,
    node: &crate::config::NodeSettings,
    a: &AccountRecord,
    view: &crate::reconcile::EdgeQuotaView,
) -> Option<PortalQuotaBanner> {
    use crate::quota::OverrideMode;
    use sbm_model::{QuotaDecision, QuotaEnforcement, QuotaObservation, QuotaProtectedNode};
    let d = &view.policy;
    let access = d.accounts.get(&a.id)?;
    let provider = node.is_provider_managed();
    let reserve = node.privileged_reserve.is_some();
    let subject_to_auto =
        reserve && !a.privileged && d.active_override != Some(OverrideMode::Allow) && provider;
    let degraded = provider
        && ((subject_to_auto && (d.node_degraded || !d.provider_measured))
            || (!subject_to_auto && reserve && d.node_degraded));
    let measured = !degraded || d.provider_measured;
    let enforcement = match view.enforcement {
        "verified" => QuotaEnforcement::Verified,
        "pending" => QuotaEnforcement::Pending,
        _ => QuotaEnforcement::Unknown,
    };
    // Global Edge roster_digest includes other tenants: an unprotected healthy Edge
    // awaiting a peer-tenant push must not emit a false Allowed/Pending notice.
    if !(d.node_protected
        || (subject_to_auto && (degraded || enforcement == QuotaEnforcement::Unknown)))
    {
        return None;
    }
    Some(PortalQuotaBanner {
        node_name,
        subject_to_auto,
        measured,
        node: QuotaProtectedNode {
            node_id: id.into(),
            decision: if access.is_suspended() {
                QuotaDecision::Suspended
            } else if subject_to_auto && degraded && !measured {
                QuotaDecision::Unknown
            } else {
                QuotaDecision::Allowed
            },
            enforcement,
            observation: if !provider {
                QuotaObservation::Disabled
            } else if degraded {
                QuotaObservation::Degraded
            } else {
                QuotaObservation::Healthy
            },
            resume_date: access
                .resume_date
                .or(d.node_resume_date)
                .map(|d| d.to_string()),
            reset_at_unix: if provider { d.node_reset_unix } else { None },
            node_protected: d.node_protected,
            node_blocked: access.node_blocked,
            personal_exceeded: false,
            privileged_exempt: d.node_protected && a.privileged,
            recovering: false,
        },
    })
}

async fn portal_traffic(
    state: &AppState,
    account: &PortalAccount,
    ids: HashSet<String>,
    include_usage: bool,
    page_default: Option<&str>,
) -> Result<PortalTraffic, String> {
    let s = &state.settings;
    let mut traffic = PortalTraffic::default();
    // One ordered projection for both wire formats and the page, including labels.
    for (id, name) in selectable_node_labels(s, &ids) {
        let mut shared_usage = None;
        if account.row.account.enabled {
            if id == s.portal_node_id() {
                shared_usage = portal_meter(
                    state,
                    account,
                    &ids,
                    include_usage,
                    page_default.is_some(),
                    name.clone(),
                    &mut traffic,
                )
                .await?;
            } else if let Some(view) = account.edge_views.get(&id) {
                let node = &s.nodes[&id];
                if node.is_provider_managed()
                    && let Some(obs) = view.provider_observation.as_ref()
                {
                    shared_usage = crate::quota::project_provider_shared_usage(
                        obs,
                        node.privileged_reserve,
                        account.row.account.privileged,
                        &s.traffic_stats.timezone,
                        account.now.timestamp(),
                    );
                }
                if let Some(banner) =
                    edge_banner(&id, name.clone(), node, &account.row.account, view)
                {
                    traffic.banners.push(banner);
                }
            }
            if let Some(shared) = shared_usage.clone() {
                traffic.shared_usage.push(shared);
            }
        }
        if let Some(default) = page_default {
            traffic.nodes.push(PortalNodeSummary {
                name,
                is_default: id == default,
                note: s.nodes[&id].note.clone(),
                shared_usage,
            });
        }
    }
    Ok(traffic)
}

// The credentials transaction is released before reading root evidence or telemetry.
// Page-only charts share the same billing snapshot.
async fn portal_meter(
    state: &AppState,
    account: &PortalAccount,
    ids: &HashSet<String>,
    include_usage: bool,
    page: bool,
    node_name: String,
    traffic: &mut PortalTraffic,
) -> Result<Option<sbm_model::NodeSharedUsage>, String> {
    use crate::quota::{
        AccountPolicyInput, MonthlyQuota, OverrideMode, PersonalQuotaInput,
        project_provider_shared_usage, resolve_shared_allowance,
    };
    use crate::reconcile::{Identity, ReconcileStatus, current_cycle, observe, sample};
    use sbm_model::{
        AccountQuotaUsage, QuotaDecision, QuotaEnforcement, QuotaObservation, QuotaProtectedNode,
    };
    let s = &state.settings;
    let a = &account.row.account;
    let now = account.now;
    let identity = Identity {
        format_version: 1,
        node_id: s.portal_node_id().into(),
        database_identity: account.database_identity.clone(),
        cycle_identity: current_cycle(s, now)?,
    };
    let path = s.reconcile_status_path.clone();
    let receipt = tokio::task::spawn_blocking(move || ReconcileStatus::read(&path))
        .await
        .map_err(|e| e.to_string())?
        .filter(|p| {
            p.identity.node_id == identity.node_id
                && p.identity.database_identity == identity.database_identity
        });
    let provider = s.portal_node().is_provider_managed();
    let reserve = s.portal_node().privileged_reserve.is_some();
    let previously_suspended = receipt
        .as_ref()
        .is_some_and(|p| p.decision.suspended_account_ids.contains(&a.id));
    let needs_shared_local =
        !provider && s.traffic_stats.enabled && s.portal_node().plan_total_bytes.is_some();
    // Don't scan the shared pool on ordinary subscriptions without any quota policy or plan total.
    let needs_policy = previously_suspended
        || account.admission.has_override()
        || reserve
        || a.monthly_quota_bytes.is_some();
    let needs_telemetry = s.traffic_stats.enabled
        && (include_usage
            || needs_shared_local
            || (needs_policy && (!provider || a.monthly_quota_bytes.is_some())));
    let reading = if needs_telemetry {
        let ids = ids.clone();
        let settings = Arc::clone(s);
        let account_id = a.id;
        let initialized = identity.initialized(receipt.as_ref());
        let today = local_date(now, &s.traffic_stats.timezone)?;
        let need_sample = needs_policy || needs_shared_local;
        let result = state
            .telemetry
            .read_optional(move |t| {
                t.read_snapshot(|t| {
                    let stats = &settings.traffic_stats;
                    let usage = if include_usage {
                        Some(t.user_usage_for_nodes(account_id, &settings, now, Some(&ids))?)
                    } else {
                        None
                    };
                    let sample = if need_sample {
                        Some(sample(t, &settings, now, initialized)?)
                    } else {
                        None
                    };
                    let daily = if page {
                        t.user_daily_series_for_nodes(account_id, today, 30, Some(&ids))?
                    } else {
                        vec![]
                    };
                    let mut domains = vec![];
                    if page && stats.record_domains && stats.show_user_domains {
                        let cycle = billing_cycle_for_date(
                            today,
                            settings.portal_node().effective_billing_day(),
                        );
                        if let (Some((start, end)), _) =
                            intersect_domain_window(cycle.start, cycle.end, today)
                        {
                            domains = t.user_top_domains_for_nodes(
                                account_id,
                                start,
                                end,
                                stats.domain_top_n,
                                Some(&ids),
                            )?;
                        }
                    }
                    Ok((usage, sample, daily, domains))
                })
            })
            .await;
        match result {
            Ok(Some((usage, sample, daily, domains))) => {
                traffic.usage = usage;
                traffic.daily = daily;
                traffic.domains = domains;
                Ok(sample)
            }
            Ok(None) => {
                if include_usage {
                    traffic.usage = Some(TelemetryStore::empty_usage(s, now)?);
                }
                if page {
                    traffic.daily = TelemetryStore::empty_daily_series(today, 30);
                }
                Ok(None)
            }
            Err(err) => {
                eprintln!("sbm portal telemetry degraded: {err}");
                Err(err)
            }
        }
    } else {
        Ok(None)
    };
    let personal_resume_date = crate::time::resume_date_after(identity.cycle_identity.cycle_end);
    let mut shared_usage = if provider {
        account.admission.provider_observation().and_then(|obs| {
            project_provider_shared_usage(
                obs,
                s.portal_node().privileged_reserve,
                a.privileged,
                &s.traffic_stats.timezone,
                now.timestamp(),
            )
        })
    } else {
        None
    };
    if !needs_policy && !needs_shared_local {
        return Ok(shared_usage);
    }
    let accounts = vec![AccountPolicyInput {
        account_id: a.id,
        privileged: a.privileged,
        monthly_quota: a.monthly_quota_bytes.map(MonthlyQuota::new).transpose()?,
    }];
    let (input, observation) = observe(s, reading, &identity, receipt.as_ref(), &accounts, now);
    if needs_shared_local
        && let Some(plan_total) = s.portal_node().plan_total_bytes
        && let Some(node_used) = observation.last_known_node_billed_bytes
        && let Some((used_bytes, limit_bytes)) = resolve_shared_allowance(
            node_used,
            plan_total,
            s.portal_node().privileged_reserve,
            a.privileged,
        )
    {
        shared_usage = Some(sbm_model::NodeSharedUsage {
            node_id: identity.node_id.clone(),
            used_bytes,
            limit_bytes,
            reset_date: Some(personal_resume_date.to_string()),
            reset_at_unix: None,
            stale: observation.health() == "degraded",
        });
    }
    if !needs_policy {
        return Ok(shared_usage);
    }
    if let (Some(usage), Some(limit_bytes)) = (&mut traffic.usage, a.monthly_quota_bytes) {
        usage.account_quota = Some(AccountQuotaUsage {
            node_id: identity.node_id.clone(),
            limit_bytes,
            billed_bytes: observation
                .last_known_account_billed_bytes
                .get(&a.id)
                .copied()
                .unwrap_or(0),
            resume_date: personal_resume_date.to_string(),
        });
    }
    let d = account.admission.evaluate(
        s,
        now,
        Some(PersonalQuotaInput {
            cycle: identity.cycle_identity.clone(),
            observation: input,
        }),
        accounts,
    )?;
    let subject_to_node_auto = reserve
        && !a.privileged
        && d.active_override != Some(OverrideMode::Allow)
        && (provider || s.traffic_stats.enabled);
    let subject_to_personal_auto = s.traffic_stats.enabled && a.monthly_quota_bytes.is_some();
    let subject_to_auto = subject_to_node_auto || subject_to_personal_auto;
    let access = &d.accounts[&a.id];
    let personal = access.personal_blocked;
    let suspended = access.is_suspended();
    let recovering = !suspended && previously_suspended;
    // Evaluate provider and local clocks orthogonally so missing/expired provider
    // measurements never leak onto exempt/personal-only accounts, and an uninitialized
    // provider reserve is honestly reported as degraded/unknown.
    let provider_degraded = provider
        && ((subject_to_node_auto && (d.node_degraded || !d.provider_measured))
            || (!subject_to_auto && reserve && d.node_degraded));
    let local_degraded = observation.health() == "degraded"
        && ((!provider && (subject_to_node_auto || !subject_to_auto)) || subject_to_personal_auto);
    let degraded = provider_degraded || local_degraded;
    let measured = (!provider_degraded || d.provider_measured)
        && (!local_degraded || observation.last_known_node_billed_bytes.is_some());
    // Global roster digests include other tenants. Only compare this user's causes.
    let enforcement = match receipt.as_ref().filter(|p| p.verified_for(&identity, now)) {
        None => QuotaEnforcement::Unknown,
        Some(p)
            if p.identity == identity
                && (a.privileged || p.decision.node_protected == d.node_protected)
                && p.decision.personal_exceeded_ids.contains(&a.id) == personal
                && p.decision.suspended_account_ids.contains(&a.id) == suspended =>
        {
            QuotaEnforcement::Verified
        }
        Some(_) => QuotaEnforcement::Pending,
    };
    let exempt = d.node_protected && a.privileged && !personal;
    if !(d.node_protected
        || personal
        || recovering
        || (subject_to_auto && (degraded || enforcement != QuotaEnforcement::Verified)))
    {
        return Ok(shared_usage);
    }
    let status = QuotaProtectedNode {
        node_id: identity.node_id,
        decision: if suspended {
            QuotaDecision::Suspended
        } else if subject_to_auto && degraded && !measured {
            QuotaDecision::Unknown
        } else {
            QuotaDecision::Allowed
        },
        enforcement,
        observation: if !s.traffic_stats.enabled && !provider {
            QuotaObservation::Disabled
        } else if degraded {
            QuotaObservation::Degraded
        } else {
            QuotaObservation::Healthy
        },
        resume_date: access
            .resume_date
            .or(d.node_resume_date)
            .map(|d| d.to_string()),
        reset_at_unix: if provider
            && (!personal
                || (access.node_blocked && d.node_resume_date >= Some(personal_resume_date)))
        {
            d.node_reset_unix
        } else {
            None
        },
        node_protected: d.node_protected,
        node_blocked: access.node_blocked,
        personal_exceeded: personal,
        privileged_exempt: exempt,
        recovering,
    };
    traffic.banners.push(PortalQuotaBanner {
        node_name,
        node: status,
        subject_to_auto,
        measured,
    });
    Ok(shared_usage)
}

async fn subscription_page(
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
