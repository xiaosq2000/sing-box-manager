//! Built-in pure-Rust TLS 1.3/1.2 + HTTP/2 + HTTP/1.1 termination, live `ResolvesServerCert`
//! hot-reload (`TLS-ALPN-01` + `HTTP-01`), X.509 validity inspection, ACME provenance tracking,
//! and automated certificate renewal.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, TimeDelta, Utc};
use hyper::server::conn::{http1 as hyper_http1, http2 as hyper_http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use crate::acme::{
    AcmeOrderConfig, ChallengeResponder, LETS_ENCRYPT_PRODUCTION_DIRECTORY,
    LETS_ENCRYPT_STAGING_DIRECTORY, issue_certificate,
};
use crate::config::{AcmeChallengeMode, HttpsMode, ServerSettings};
use crate::sync::request_node_sync;

pub const RENEWAL_WINDOW_DAYS: i64 = 30;
const RENEW_CHECK_INTERVAL_SECS: u64 = 12 * 3600;
const RENEW_JITTER_MAX_SECS: u64 = 1800;
const MANUAL_POLL_INTERVAL: Duration = Duration::from_secs(300);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 2048;
const MAX_CONCURRENT_HTTPS_CONNS: usize = 1024;
const ACME_TLS_ALPN_PROTO: &[u8] = b"acme-tls/1";

/// Structured TLS health state reported on loopback `GET /health/` and `sbm tls status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsHealthStatus {
    pub mode: String,
    pub ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Sidecar provenance metadata written alongside ACME-issued certificates so switching between
/// staging/production directories or changing hostnames immediately triggers re-issuance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeCertProvenance {
    pub directory_url: String,
    pub domain: String,
}

/// Loaded & verified TLS certificate chain with parsed leaf validity bounds.
pub struct LoadedCertificate {
    pub key: Arc<CertifiedKey>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// One local domain whose certificate files are managed on disk by `sbm`.
#[derive(Debug, Clone)]
pub struct TlsDomainTarget {
    pub domain: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub is_portal_primary: bool,
}

/// Live `rustls` certificate resolver supporting atomic hot-reload and `TLS-ALPN-01` challenges.
pub struct LiveCertResolver {
    live_cert: RwLock<Option<Arc<CertifiedKey>>>,
    alpn_challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl fmt::Debug for LiveCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_live = self.live_cert.read().ok().is_some_and(|g| g.is_some());
        let alpn_count = self.alpn_challenges.read().ok().map_or(0, |g| g.len());
        f.debug_struct("LiveCertResolver")
            .field("has_live_cert", &has_live)
            .field("active_alpn_challenges", &alpn_count)
            .finish()
    }
}

impl LiveCertResolver {
    pub fn new() -> Self {
        Self {
            live_cert: RwLock::new(None),
            alpn_challenges: RwLock::new(HashMap::new()),
        }
    }

    pub fn set_live_cert(&self, cert: Arc<CertifiedKey>) {
        if let Ok(mut guard) = self.live_cert.write() {
            *guard = Some(cert);
        }
    }

    pub fn set_alpn_challenge(&self, domain: &str, cert: Arc<CertifiedKey>) {
        if let Ok(mut guard) = self.alpn_challenges.write() {
            guard.insert(domain.trim().to_ascii_lowercase(), cert);
        }
    }

    pub fn clear_alpn_challenge(&self, domain: &str) {
        if let Ok(mut guard) = self.alpn_challenges.write() {
            guard.remove(&domain.trim().to_ascii_lowercase());
        }
    }
}

impl Default for LiveCertResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ResolvesServerCert for LiveCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let is_acme_alpn = client_hello
            .alpn()
            .is_some_and(|mut iter| iter.any(|proto| proto == ACME_TLS_ALPN_PROTO));
        if is_acme_alpn {
            let sni = client_hello.server_name()?.trim().to_ascii_lowercase();
            return self.alpn_challenges.read().ok()?.get(&sni).cloned();
        }
        self.live_cert.read().ok()?.clone()
    }
}

#[derive(Debug, Clone)]
struct TlsStatusInner {
    mode: String,
    all_targets_ready: bool,
    cert_not_before: Option<DateTime<Utc>>,
    cert_not_after: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

/// Shared runtime state connecting `sbm serve` listeners, `/health/`, and ACME manager.
#[derive(Clone)]
pub struct TlsRuntime {
    pub resolver: Arc<LiveCertResolver>,
    pub http_challenges: Arc<RwLock<HashMap<String, String>>>,
    status: Arc<RwLock<TlsStatusInner>>,
}

impl TlsRuntime {
    pub fn new(mode: HttpsMode) -> Self {
        Self {
            resolver: Arc::new(LiveCertResolver::new()),
            http_challenges: Arc::new(RwLock::new(HashMap::new())),
            status: Arc::new(RwLock::new(TlsStatusInner {
                mode: mode.as_str().to_string(),
                all_targets_ready: mode == HttpsMode::Off,
                cert_not_before: None,
                cert_not_after: None,
                last_error: None,
            })),
        }
    }

    /// Snapshot current TLS readiness, dynamically re-checking certificate validity against `Utc::now()`.
    pub fn health_status(&self) -> TlsHealthStatus {
        let now = Utc::now();
        self.status
            .read()
            .map(|g| {
                let time_valid = if g.mode == HttpsMode::Off.as_str() {
                    true
                } else {
                    match (g.cert_not_before, g.cert_not_after) {
                        (Some(nb), Some(na)) => now >= nb && now < na,
                        _ => false,
                    }
                };
                TlsHealthStatus {
                    mode: g.mode.clone(),
                    ready: g.all_targets_ready && time_valid,
                    cert_not_after: g.cert_not_after.map(|dt| dt.to_rfc3339()),
                    last_error: g.last_error.clone(),
                }
            })
            .unwrap_or(TlsHealthStatus {
                mode: "unknown".to_string(),
                ready: false,
                cert_not_after: None,
                last_error: Some("TLS status lock poisoned".to_string()),
            })
    }

    pub fn set_error(&self, err: String) {
        if let Ok(mut guard) = self.status.write() {
            guard.last_error = Some(err);
        }
    }

    pub fn set_all_targets_ready(&self, ready: bool) {
        if let Ok(mut guard) = self.status.write() {
            guard.all_targets_ready = ready;
            if ready {
                guard.last_error = None;
            }
        }
    }

    /// Install a validated certificate into the live HTTPS resolver without setting `all_targets_ready`
    /// unless `mark_all_ready` is true (allowing multi-domain ACME to gate readiness on all targets).
    pub fn install_live_cert(
        &self,
        certified: Arc<CertifiedKey>,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
        mark_all_ready: bool,
    ) -> Result<(), String> {
        let now = Utc::now();
        if now >= not_after {
            return Err(format!(
                "refusing to load expired TLS certificate (expired at {})",
                not_after.to_rfc3339()
            ));
        }
        if now < not_before {
            return Err(format!(
                "refusing to load not-yet-valid TLS certificate (valid from {})",
                not_before.to_rfc3339()
            ));
        }
        self.resolver.set_live_cert(certified);
        if let Ok(mut guard) = self.status.write() {
            guard.cert_not_before = Some(not_before);
            guard.cert_not_after = Some(not_after);
            if mark_all_ready {
                guard.all_targets_ready = true;
                guard.last_error = None;
            }
        }
        Ok(())
    }

    pub fn load_live_from_disk(
        &self,
        cert_path: &Path,
        key_path: &Path,
        mark_all_ready: bool,
    ) -> Result<DateTime<Utc>, String> {
        let cert_pem = fs::read(cert_path)
            .map_err(|err| format!("read TLS cert {}: {err}", cert_path.display()))?;
        let key_pem = fs::read(key_path)
            .map_err(|err| format!("read TLS key {}: {err}", key_path.display()))?;
        let loaded = load_certified_key_from_pem(&cert_pem, &key_pem)?;
        self.install_live_cert(
            loaded.key,
            loaded.not_before,
            loaded.not_after,
            mark_all_ready,
        )?;
        Ok(loaded.not_after)
    }
}

impl ChallengeResponder for TlsRuntime {
    fn set_alpn_challenge(
        &self,
        domain: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<(), String> {
        let certified = load_alpn_challenge_certified_key(cert_pem.as_bytes(), key_pem.as_bytes())?;
        self.resolver.set_alpn_challenge(domain, certified);
        Ok(())
    }

    fn clear_alpn_challenge(&self, domain: &str) {
        self.resolver.clear_alpn_challenge(domain);
    }

    fn set_http_challenge(&self, token: &str, key_auth: &str) {
        if let Ok(mut guard) = self.http_challenges.write() {
            guard.insert(token.to_string(), key_auth.to_string());
        }
    }

    fn clear_http_challenge(&self, token: &str) {
        if let Ok(mut guard) = self.http_challenges.write() {
            guard.remove(token);
        }
    }
}

/// Sidecar provenance path for an ACME-managed certificate file.
pub fn acme_meta_path(cert_path: &Path) -> PathBuf {
    let name = cert_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("fullchain.pem");
    cert_path.with_file_name(format!("{name}.acme-meta.json"))
}

/// Check whether `cert_path`'s sidecar matches the expected ACME `directory_url` and `domain`.
pub fn cert_matches_acme_provenance(cert_path: &Path, directory_url: &str, domain: &str) -> bool {
    let Ok(raw) = fs::read_to_string(acme_meta_path(cert_path)) else {
        return false;
    };
    let Ok(meta) = serde_json::from_str::<AcmeCertProvenance>(&raw) else {
        return false;
    };
    meta.directory_url == directory_url && meta.domain.eq_ignore_ascii_case(domain)
}

fn write_acme_provenance(
    cert_path: &Path,
    directory_url: &str,
    domain: &str,
) -> Result<(), String> {
    let meta_path = acme_meta_path(cert_path);
    let payload = serde_json::to_string_pretty(&AcmeCertProvenance {
        directory_url: directory_url.to_string(),
        domain: domain.to_string(),
    })
    .map_err(|err| format!("serialize ACME cert provenance: {err}"))?;
    atomic_write_file_synced(&meta_path, format!("{payload}\n").as_bytes(), 0o644)
}

/// Load an RFC 8737 `TLS-ALPN-01` challenge certificate + key (skips `webpki` `keys_match`
/// because `webpki` rejects the RFC 8737 critical `id-pe-acmeIdentifier` extension).
fn load_alpn_challenge_certified_key(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<CertifiedKey>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("parse TLS-ALPN-01 challenge cert PEM: {err}"))?;
    if certs.is_empty() {
        return Err("TLS-ALPN-01 challenge cert PEM is empty".to_string());
    }
    let key_der = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|err| format!("parse TLS-ALPN-01 challenge key PEM: {err}"))?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .map_err(|err| format!("load TLS-ALPN-01 challenge key: {err}"))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

/// Parse PEM certificate chain + private key, verify key-certificate match, and extract `(notBefore, notAfter)`.
pub fn load_certified_key_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<LoadedCertificate, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("parse PEM certificate chain: {err}"))?;
    if certs.is_empty() {
        return Err("PEM certificate file contains no certificates".to_string());
    }
    let key_der = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|err| format!("parse PEM private key: {err}"))?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .map_err(|err| format!("load private key with ring provider: {err}"))?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|err| format!("TLS private key does not match leaf certificate: {err}"))?;
    let (not_before, not_after) = parse_cert_validity(certified.cert[0].as_ref())?;
    Ok(LoadedCertificate {
        key: Arc::new(certified),
        not_before,
        not_after,
    })
}

/// Inspect only public certificate bytes already obtained through a bounded read.
pub(crate) fn public_cert_health(enabled: bool, pem: Option<&[u8]>) -> (&'static str, Option<i64>) {
    if !enabled {
        return ("disabled", None);
    }
    let now = Utc::now();
    let validity = pem
        .and_then(|b| CertificateDer::from_pem_slice(b).ok())
        .and_then(|d| parse_cert_validity(d.as_ref()).ok());
    let status = match validity {
        None => "missing_or_invalid",
        Some((start, _)) if start > now => "not_yet_valid",
        Some((_, end)) if end <= now => "expired",
        Some(_) => "valid",
    };
    (status, validity.map(|(_, end)| (end - now).num_days()))
}
/// Return leaf validity after verifying the certificate and key match.
pub fn inspect_cert_validity(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(DateTime<Utc>, DateTime<Utc>), String> {
    let cert_pem = fs::read(cert_path)
        .map_err(|err| format!("read TLS cert {}: {err}", cert_path.display()))?;
    let key_pem =
        fs::read(key_path).map_err(|err| format!("read TLS key {}: {err}", key_path.display()))?;
    let loaded = load_certified_key_from_pem(&cert_pem, &key_pem)?;
    Ok((loaded.not_before, loaded.not_after))
}

/// Inspect existing PEM files on disk and return their leaf `notAfter` timestamp if valid and matched.
pub fn inspect_cert_expiry(cert_path: &Path, key_path: &Path) -> Result<DateTime<Utc>, String> {
    let (_, not_after) = inspect_cert_validity(cert_path, key_path)?;
    Ok(not_after)
}

/// Return `true` when the certificate is missing, unreadable, invalid, expired, not yet valid,
/// or within `RENEWAL_WINDOW_DAYS`.
pub fn cert_needs_renewal(cert_path: &Path, key_path: &Path, now: DateTime<Utc>) -> bool {
    match inspect_cert_validity(cert_path, key_path) {
        Ok((not_before, not_after)) => {
            now < not_before || not_after <= now + TimeDelta::days(RENEWAL_WINDOW_DAYS)
        }
        Err(_) => true,
    }
}

/// Return `true` when an ACME-managed certificate needs issuance/renewal (checking expiry + provenance).
pub fn acme_cert_needs_renewal(
    cert_path: &Path,
    key_path: &Path,
    directory_url: &str,
    domain: &str,
    now: DateTime<Utc>,
) -> bool {
    !cert_matches_acme_provenance(cert_path, directory_url, domain)
        || cert_needs_renewal(cert_path, key_path, now)
}

/// Return `true` when an ACME-managed certificate is currently valid and matches `directory_url` + `domain`
/// (even if inside the 30-day renewal window, so live traffic serves seamlessly while renewing).
pub fn acme_cert_is_usable(
    cert_path: &Path,
    key_path: &Path,
    directory_url: &str,
    domain: &str,
    now: DateTime<Utc>,
) -> bool {
    if !cert_matches_acme_provenance(cert_path, directory_url, domain) {
        return false;
    }
    matches!(inspect_cert_validity(cert_path, key_path), Ok((nb, na)) if now >= nb && now < na)
}

/// Build a collision-free, unpredictable sibling temporary filename (never `with_extension`,
/// which collides for `portal.crt` vs `portal.key`).
fn unique_sibling_temp_path(target: &Path) -> Result<PathBuf, String> {
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tls.pem");
    Ok(target.with_file_name(format!(
        ".{name}.tmp.{}",
        crate::config::generate_hex_secret(8)?
    )))
}

/// Validate and atomically install `privkey.pem` (`0640`) and `fullchain.pem` (`0644`) via
/// exclusive (`O_CREAT|O_EXCL`) temp files + fsync + rename (with key rollback if cert rename fails).
pub fn atomic_write_tls_files(
    cert_path: &Path,
    key_path: &Path,
    fullchain_pem: &str,
    privkey_pem: &str,
) -> Result<LoadedCertificate, String> {
    let loaded = load_certified_key_from_pem(fullchain_pem.as_bytes(), privkey_pem.as_bytes())?;

    for path in [cert_path, key_path] {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("create TLS directory {}: {err}", parent.display()))?;
        }
    }

    let key_tmp = unique_sibling_temp_path(key_path)?;
    let cert_tmp = unique_sibling_temp_path(cert_path)?;
    let prev_key_backup = key_path
        .is_file()
        .then(|| fs::read(key_path).ok())
        .flatten();

    write_new_file_synced(&key_tmp, privkey_pem.as_bytes(), 0o640)?;
    if let Err(err) = write_new_file_synced(&cert_tmp, fullchain_pem.as_bytes(), 0o644) {
        let _ = fs::remove_file(&key_tmp);
        return Err(err);
    }

    fs::rename(&key_tmp, key_path).map_err(|err| {
        let _ = fs::remove_file(&key_tmp);
        let _ = fs::remove_file(&cert_tmp);
        format!("atomically install TLS key {}: {err}", key_path.display())
    })?;
    if let Err(err) = fs::rename(&cert_tmp, cert_path) {
        let _ = fs::remove_file(&cert_tmp);
        if let Some(prev_key) = prev_key_backup
            && let Ok(restore_tmp) = unique_sibling_temp_path(key_path)
            && write_new_file_synced(&restore_tmp, &prev_key, 0o640).is_ok()
        {
            let _ = fs::rename(&restore_tmp, key_path);
        }
        return Err(format!(
            "atomically install TLS cert {}: {err}",
            cert_path.display()
        ));
    }

    Ok(loaded)
}

pub(crate) fn atomic_write_file_synced(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create directory {}: {err}", parent.display()))?;
    }
    let tmp = unique_sibling_temp_path(path)?;
    write_new_file_synced(&tmp, bytes, mode)
        .and_then(|()| {
            fs::rename(&tmp, path).map_err(|err| format!("install {}: {err}", path.display()))
        })
        .inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
}

fn write_new_file_synced(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(path)
            .map_err(|err| format!("create {}: {err}", path.display()))?
    };
    #[cfg(not(unix))]
    let mut file = {
        let _ = mode;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .map_err(|err| format!("create {}: {err}", path.display()))?
    };
    file.write_all(bytes)
        .map_err(|err| format!("write {}: {err}", path.display()))?;
    file.sync_all()
        .map_err(|err| format!("fsync {}: {err}", path.display()))
}

/// Bind a dual-stack (`[::]:port`, `IPV6_V6ONLY=false`) TCP listener with clean IPv4 fallback.
pub fn bind_dual_stack(port: u16) -> Result<TcpListener, String> {
    let try_v6 = || -> Result<std::net::TcpListener, std::io::Error> {
        let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(SockProtocol::TCP))?;
        sock.set_reuse_address(true)?;
        let _ = sock.set_only_v6(false);
        sock.set_nonblocking(true)?;
        let addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        sock.bind(&addr.into())?;
        sock.listen(1024)?;
        Ok(sock.into())
    };

    let std_listener = match try_v6() {
        Ok(l) => l,
        Err(_) => {
            let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(SockProtocol::TCP))
                .map_err(|err| format!("create IPv4 socket on port {port}: {err}"))?;
            sock.set_reuse_address(true)
                .map_err(|err| format!("set SO_REUSEADDR on port {port}: {err}"))?;
            sock.set_nonblocking(true)
                .map_err(|err| format!("set nonblocking on port {port}: {err}"))?;
            let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
            sock.bind(&addr.into())
                .map_err(|err| format!("bind 0.0.0.0:{port}: {err}"))?;
            sock.listen(1024)
                .map_err(|err| format!("listen 0.0.0.0:{port}: {err}"))?;
            sock.into()
        }
    };

    TcpListener::from_std(std_listener)
        .map_err(|err| format!("wrap TcpListener on port {port}: {err}"))
}

/// Build the `rustls::ServerConfig` supporting HTTP/2, HTTP/1.1, and `acme-tls/1` challenges.
pub fn build_tls_server_config(
    resolver: Arc<LiveCertResolver>,
) -> Result<Arc<ServerConfig>, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure TLS server protocol versions: {err}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![
        b"h2".to_vec(),
        b"http/1.1".to_vec(),
        ACME_TLS_ALPN_PROTO.to_vec(),
    ];
    Ok(Arc::new(cfg))
}

/// Serve HTTPS (TLS 1.3/1.2 + HTTP/2 + HTTP/1.1 + `TLS-ALPN-01`) over `listener` until shutdown.
///
/// Uses explicit ALPN dispatch (no indefinite protocol-detection hang), bounded handshake/header
/// timeouts, and separate HTTP permits so idle HTTP connections can never starve `TLS-ALPN-01`.
pub async fn serve_https(
    listener: TcpListener,
    resolver: Arc<LiveCertResolver>,
    router: Router,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let tls_config = build_tls_server_config(resolver)?;
    let acceptor = TlsAcceptor::from(tls_config);
    let handshake_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_HANDSHAKES));
    let http_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTPS_CONNS));

    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };
        let (tcp, _peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!("https accept error: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(hs_permit) = Arc::clone(&handshake_permits).try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        let http_permits = Arc::clone(&http_permits);
        let mut conn_shutdown = shutdown_rx.clone();

        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            let handshake_res =
                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await;
            drop(hs_permit);
            let Ok(Ok(mut tls)) = handshake_res else {
                return;
            };

            let negotiated_alpn = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());

            // RFC 8737: close `acme-tls/1` validation connections immediately after TLS handshake.
            if negotiated_alpn.as_deref() == Some(ACME_TLS_ALPN_PROTO) {
                let _ = tls.shutdown().await;
                return;
            }

            let Ok(_http_permit) = http_permits.try_acquire_owned() else {
                let _ = tls.shutdown().await;
                return;
            };

            let io = TokioIo::new(tls);
            let service = TowerToHyperService::new(router);

            if negotiated_alpn.as_deref() == Some(b"h2") {
                let mut h2_builder = hyper_http2::Builder::new(TokioExecutor::new());
                h2_builder
                    .timer(TokioTimer::new())
                    .keep_alive_interval(HTTP2_KEEPALIVE_INTERVAL)
                    .keep_alive_timeout(HTTP2_KEEPALIVE_TIMEOUT);
                let conn = h2_builder.serve_connection(io, service);
                tokio::pin!(conn);
                tokio::select! {
                    _ = conn.as_mut() => {}
                    _ = wait_shutdown(&mut conn_shutdown) => {
                        conn.as_mut().graceful_shutdown();
                        let _ = tokio::time::timeout(Duration::from_secs(5), conn).await;
                    }
                }
            } else {
                let mut h1_builder = hyper_http1::Builder::new();
                h1_builder
                    .timer(TokioTimer::new())
                    .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
                let conn = h1_builder.serve_connection(io, service);
                tokio::pin!(conn);
                tokio::select! {
                    _ = conn.as_mut() => {}
                    _ = wait_shutdown(&mut conn_shutdown) => {
                        conn.as_mut().graceful_shutdown();
                        let _ = tokio::time::timeout(Duration::from_secs(5), conn).await;
                    }
                }
            }
        });
    }

    Ok(())
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

#[derive(Clone)]
struct Http01State {
    challenges: Arc<RwLock<HashMap<String, String>>>,
    canonical_https_origin: String,
}

/// Build the HTTP-01 + canonical HTTPS 308 redirect router for port 80.
pub fn build_http_redirect_router(
    challenges: Arc<RwLock<HashMap<String, String>>>,
    canonical_https_origin: String,
) -> Router {
    let state = Http01State {
        challenges,
        canonical_https_origin,
    };
    Router::new()
        .route(
            "/.well-known/acme-challenge/{token}",
            get(serve_http01_challenge),
        )
        .fallback(redirect_to_https)
        .with_state(state)
}

async fn serve_http01_challenge(
    State(state): State<Http01State>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    let found = state
        .challenges
        .read()
        .ok()
        .and_then(|map| map.get(&token).cloned());
    match found {
        Some(key_auth) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            (StatusCode::OK, headers, key_auth).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn redirect_to_https(State(state): State<Http01State>, method: Method, uri: Uri) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let pq = uri.path_and_query().map(|v| v.as_str()).unwrap_or("/");
    let safe_pq = if pq.starts_with('/') && !pq.starts_with("//") {
        pq
    } else {
        "/"
    };
    let location = format!("{}{safe_pq}", state.canonical_https_origin);
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&location) {
        headers.insert(header::LOCATION, val);
    }
    (StatusCode::PERMANENT_REDIRECT, headers).into_response()
}

/// Serve port 80 HTTP-01 challenges and 308 HTTPS redirects until `shutdown_rx`.
pub async fn serve_http_redirect(
    listener: TcpListener,
    challenges: Arc<RwLock<HashMap<String, String>>>,
    canonical_https_origin: String,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let app = build_http_redirect_router(challenges, canonical_https_origin);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            wait_shutdown(&mut shutdown_rx).await;
        })
        .await
        .map_err(|err| format!("HTTP redirect server error: {err}"))
}

/// Resolve all local domains whose TLS certificates `sbm` manages via ACME on this host.
pub fn resolve_acme_targets(settings: &ServerSettings) -> Vec<TlsDomainTarget> {
    let (portal_cert, portal_key) = settings.portal_tls_paths();
    let mut targets = vec![TlsDomainTarget {
        domain: settings.portal.host.clone(),
        cert_path: portal_cert.clone(),
        key_path: portal_key.clone(),
        is_portal_primary: true,
    }];

    let portal_node = settings.portal_node();
    if portal_node.tls.enabled
        && portal_node.host.parse::<std::net::IpAddr>().is_err()
        && let (Some(cert), Some(key)) = (
            portal_node.tls.certificate_path.as_deref(),
            portal_node.tls.key_path.as_deref(),
        )
    {
        let node_cert = PathBuf::from(cert);
        let node_key = PathBuf::from(key);
        let same_target = portal_node.host.eq_ignore_ascii_case(&settings.portal.host)
            && node_cert == portal_cert
            && node_key == portal_key;
        if !same_target {
            targets.push(TlsDomainTarget {
                domain: portal_node.host.clone(),
                cert_path: node_cert,
                key_path: node_key,
                is_portal_primary: false,
            });
        }
    }
    targets
}

/// Directory URL for Let's Encrypt production or staging.
pub fn acme_directory_url(staging: bool) -> &'static str {
    if staging {
        LETS_ENCRYPT_STAGING_DIRECTORY
    } else {
        LETS_ENCRYPT_PRODUCTION_DIRECTORY
    }
}

/// Options controlling [`ensure_target_certificate`].
pub struct AcmeEnsureOptions<'a> {
    pub directory_url: &'a str,
    pub email: Option<&'a str>,
    pub challenge_mode: AcmeChallengeMode,
    pub alpn_available: bool,
    pub http_available: bool,
    pub account_file: &'a Path,
    pub custom_ca_roots: &'a [CertificateDer<'static>],
    pub force: bool,
}

/// Issue or renew `target` if missing, invalid, mismatched provenance, or within `RENEWAL_WINDOW_DAYS`.
/// Returns `Ok(true)` if a new certificate was issued and installed, `Ok(false)` if still fresh.
pub async fn ensure_target_certificate(
    target: &TlsDomainTarget,
    opts: &AcmeEnsureOptions<'_>,
    runtime: &TlsRuntime,
) -> Result<bool, String> {
    let now = Utc::now();
    if !opts.force
        && !acme_cert_needs_renewal(
            &target.cert_path,
            &target.key_path,
            opts.directory_url,
            &target.domain,
            now,
        )
    {
        if target.is_portal_primary {
            let _ = runtime.load_live_from_disk(&target.cert_path, &target.key_path, false);
        }
        return Ok(false);
    }

    let order_cfg = AcmeOrderConfig {
        directory_url: opts.directory_url.to_string(),
        domain: target.domain.clone(),
        email: opts.email.map(str::to_string),
        challenge_mode: opts.challenge_mode,
        alpn_available: opts.alpn_available,
        http_available: opts.http_available,
        account_file: opts.account_file.to_path_buf(),
        custom_ca_roots: opts.custom_ca_roots.to_vec(),
    };
    let issued = issue_certificate(&order_cfg, runtime).await?;
    let loaded = atomic_write_tls_files(
        &target.cert_path,
        &target.key_path,
        &issued.fullchain_pem,
        &issued.privkey_pem,
    )?;
    write_acme_provenance(&target.cert_path, opts.directory_url, &target.domain)?;

    let not_after = loaded.not_after;
    if target.is_portal_primary {
        runtime.install_live_cert(loaded.key, loaded.not_before, loaded.not_after, false)?;
    }

    eprintln!(
        "sbm tls: installed certificate for {} (valid until {})",
        target.domain,
        not_after.to_rfc3339()
    );
    Ok(true)
}

/// Background ACME issuance & renewal loop inside `sbm serve`.
///
/// Marks `tls_ready = true` ONLY once EVERY managed local target has a usable certificate
/// matching the active ACME directory and hostname.
#[allow(clippy::too_many_arguments)]
pub async fn run_acme_manager(
    settings: Arc<ServerSettings>,
    runtime: TlsRuntime,
    directory_url: String,
    alpn_available: bool,
    http_available: bool,
    custom_ca_roots: Vec<CertificateDer<'static>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let targets = resolve_acme_targets(&settings);
    let account_file = settings.tls_storage_dir().join("acme-account.json");
    let mut retry_backoff_secs = 30u64;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let mut any_renewed = false;
        let mut first_err: Option<String> = None;

        for target in &targets {
            let ensure_opts = AcmeEnsureOptions {
                directory_url: &directory_url,
                email: settings.portal.https.email.as_deref(),
                challenge_mode: settings.portal.https.challenge,
                alpn_available,
                http_available,
                account_file: &account_file,
                custom_ca_roots: &custom_ca_roots,
                force: false,
            };
            match ensure_target_certificate(target, &ensure_opts, &runtime).await {
                Ok(renewed) => {
                    if renewed {
                        any_renewed = true;
                    }
                }
                Err(err) => {
                    eprintln!("sbm tls: ACME renewal failed for {}: {err}", target.domain);
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        let now = Utc::now();
        let all_usable = targets.iter().all(|t| {
            acme_cert_is_usable(&t.cert_path, &t.key_path, &directory_url, &t.domain, now)
        });
        runtime.set_all_targets_ready(all_usable);

        if any_renewed && let Err(err) = request_node_sync(&settings.sync_trigger_path) {
            eprintln!("sbm tls: failed to trigger sing-box reload after cert renewal: {err}");
        }

        let sleep_dur = if let Some(err) = first_err {
            runtime.set_error(err);
            let wait = Duration::from_secs(retry_backoff_secs);
            retry_backoff_secs = (retry_backoff_secs * 2).min(3600);
            wait
        } else {
            retry_backoff_secs = 30;
            Duration::from_secs(
                RENEW_CHECK_INTERVAL_SECS + random_jitter_secs(RENEW_JITTER_MAX_SECS),
            )
        };

        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

/// Periodically inspect manually managed PEM files and hot-reload on modification.
pub async fn run_manual_cert_watcher(
    cert_path: PathBuf,
    key_path: PathBuf,
    runtime: TlsRuntime,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut last_mtimes = (file_mtime(&cert_path), file_mtime(&key_path));
    loop {
        tokio::select! {
            _ = tokio::time::sleep(MANUAL_POLL_INTERVAL) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        }
        let cur = (file_mtime(&cert_path), file_mtime(&key_path));
        if cur != last_mtimes {
            match runtime.load_live_from_disk(&cert_path, &key_path, true) {
                Ok(not_after) => {
                    last_mtimes = cur;
                    eprintln!(
                        "sbm tls: hot-reloaded manual TLS certificate (valid until {})",
                        not_after.to_rfc3339()
                    );
                }
                Err(err) => {
                    runtime.set_error(err.clone());
                    eprintln!("sbm tls: manual cert reload failed: {err}");
                }
            }
        }
    }
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn random_jitter_secs(max_secs: u64) -> u64 {
    if max_secs == 0 {
        return 0;
    }
    let mut buf = [0u8; 8];
    if getrandom::getrandom(&mut buf).is_err() {
        return 0;
    }
    u64::from_le_bytes(buf) % (max_secs + 1)
}

// ============================================================================
// Bounds-checked ASN.1 DER X.509 Validity parser (zero external parser deps)
// ============================================================================

/// Extract `(notBefore, notAfter)` from a DER-encoded X.509 certificate.
pub fn parse_cert_validity(cert_der: &[u8]) -> Result<(DateTime<Utc>, DateTime<Utc>), String> {
    let (cert_tag, cert_body, _) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return Err(format!(
            "expected X.509 outer SEQUENCE, got tag 0x{cert_tag:02x}"
        ));
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(format!(
            "expected TBSCertificate SEQUENCE, got tag 0x{tbs_tag:02x}"
        ));
    }

    // Optional explicit [0] version tag (0xA0)
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature AlgorithmIdentifier, issuer Name (3 elements)
    for _ in 0..3 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Validity ::= SEQUENCE { notBefore Time, notAfter Time }
    let (val_tag, val_body, _) = read_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return Err(format!(
            "expected X.509 Validity SEQUENCE, got tag 0x{val_tag:02x}"
        ));
    }
    let (nb_tag, nb_bytes, after_not_before) = read_der_tlv(val_body)?;
    let (na_tag, na_bytes, _) = read_der_tlv(after_not_before)?;
    Ok((
        parse_asn1_time(nb_tag, nb_bytes)?,
        parse_asn1_time(na_tag, na_bytes)?,
    ))
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated ASN.1 DER TLV".to_string());
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, header_len) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let num_bytes = usize::from(first_len & 0x7F);
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err("invalid ASN.1 DER length encoding".to_string());
        }
        let mut val = 0usize;
        for &b in &input[2..2 + num_bytes] {
            val = (val << 8) | usize::from(b);
        }
        (val, 2 + num_bytes)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| "ASN.1 DER length overflow".to_string())?;
    if input.len() < end {
        return Err("ASN.1 DER element exceeds buffer length".to_string());
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<DateTime<Utc>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "ASN.1 time is not UTF-8".to_string())?;
    let trimmed = text
        .strip_suffix('Z')
        .ok_or_else(|| format!("ASN.1 time missing UTC 'Z' suffix: {text:?}"))?;
    let (year, rest) = match tag {
        0x17 => {
            if trimmed.len() != 12 {
                return Err(format!("invalid UTCTime length: {text:?}"));
            }
            let yy: i32 = trimmed[0..2]
                .parse()
                .map_err(|_| format!("invalid UTCTime year: {text:?}"))?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &trimmed[2..])
        }
        0x18 => {
            if trimmed.len() != 14 {
                return Err(format!("invalid GeneralizedTime length: {text:?}"));
            }
            let year: i32 = trimmed[0..4]
                .parse()
                .map_err(|_| format!("invalid GeneralizedTime year: {text:?}"))?;
            (year, &trimmed[4..])
        }
        other => return Err(format!("unexpected ASN.1 Time tag 0x{other:02x}")),
    };
    let month: u32 = rest[0..2]
        .parse()
        .map_err(|_| format!("invalid ASN.1 month: {text:?}"))?;
    let day: u32 = rest[2..4]
        .parse()
        .map_err(|_| format!("invalid ASN.1 day: {text:?}"))?;
    let hour: u32 = rest[4..6]
        .parse()
        .map_err(|_| format!("invalid ASN.1 hour: {text:?}"))?;
    let minute: u32 = rest[6..8]
        .parse()
        .map_err(|_| format!("invalid ASN.1 minute: {text:?}"))?;
    let second: u32 = rest[8..10]
        .parse()
        .map_err(|_| format!("invalid ASN.1 second: {text:?}"))?;
    let date = NaiveDate::from_ymd_opt(year, month, day)
        .ok_or_else(|| format!("invalid ASN.1 calendar date: {text:?}"))?;
    let time = NaiveTime::from_hms_opt(hour, minute, second)
        .ok_or_else(|| format!("invalid ASN.1 clock time: {text:?}"))?;
    Ok(DateTime::from_naive_utc_and_offset(
        NaiveDateTime::new(date, time),
        Utc,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

    #[test]
    fn parses_validity_rejects_expired_and_verifies_cert_key_match() {
        let key1 = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let key2 = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["vpn.example.com".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2028, 6, 15);
        let cert = params.self_signed(&key1).unwrap();

        let loaded =
            load_certified_key_from_pem(cert.pem().as_bytes(), key1.serialize_pem().as_bytes())
                .expect("matching cert + key must load");
        assert_eq!(loaded.key.cert.len(), 1);
        assert_eq!(
            loaded.not_before.format("%Y-%m-%d").to_string(),
            "2025-01-01"
        );
        assert_eq!(
            loaded.not_after.format("%Y-%m-%d").to_string(),
            "2028-06-15"
        );

        // Mismatched key must be rejected fail-closed.
        assert!(
            load_certified_key_from_pem(cert.pem().as_bytes(), key2.serialize_pem().as_bytes())
                .is_err()
        );

        // Expired cert must NEVER mark TlsRuntime ready.
        let mut exp_params = CertificateParams::new(vec!["vpn.example.com".to_string()]).unwrap();
        exp_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        exp_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let exp_cert = exp_params.self_signed(&key1).unwrap();
        let exp =
            load_certified_key_from_pem(exp_cert.pem().as_bytes(), key1.serialize_pem().as_bytes())
                .unwrap();
        let rt = TlsRuntime::new(HttpsMode::Manual);
        assert!(
            rt.install_live_cert(exp.key, exp.not_before, exp.not_after, true)
                .is_err()
        );
        assert!(!rt.health_status().ready);

        // GeneralizedTime (>= 2050) also parses accurately.
        let mut gen_params = CertificateParams::new(vec!["vpn.example.com".to_string()]).unwrap();
        gen_params.not_after = rcgen::date_time_ymd(2055, 1, 20);
        let gen_cert = gen_params.self_signed(&key1).unwrap();
        let gen_loaded =
            load_certified_key_from_pem(gen_cert.pem().as_bytes(), key1.serialize_pem().as_bytes())
                .expect("GeneralizedTime cert must load");
        assert_eq!(
            gen_loaded.not_after.format("%Y-%m-%d").to_string(),
            "2055-01-20"
        );
    }

    #[test]
    fn atomic_write_handles_same_stem_crt_key_and_acme_provenance() {
        let dir = std::env::temp_dir().join(format!("sbm-tls-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        // Same stem (`portal.crt` & `portal.key`) must NEVER collide temp files!
        let cert_path = dir.join("portal.crt");
        let key_path = dir.join("portal.key");

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["vpn.example.com".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        let cert = params.self_signed(&key).unwrap();

        atomic_write_tls_files(&cert_path, &key_path, &cert.pem(), &key.serialize_pem())
            .expect("atomic write same-stem crt/key");
        assert_eq!(fs::read_to_string(&cert_path).unwrap(), cert.pem());
        assert_eq!(fs::read_to_string(&key_path).unwrap(), key.serialize_pem());
        assert!(!cert_needs_renewal(&cert_path, &key_path, Utc::now()));

        // Staging provenance must NOT satisfy production directory checks.
        write_acme_provenance(
            &cert_path,
            LETS_ENCRYPT_STAGING_DIRECTORY,
            "vpn.example.com",
        )
        .unwrap();
        assert!(!acme_cert_needs_renewal(
            &cert_path,
            &key_path,
            LETS_ENCRYPT_STAGING_DIRECTORY,
            "vpn.example.com",
            Utc::now()
        ));
        assert!(acme_cert_needs_renewal(
            &cert_path,
            &key_path,
            LETS_ENCRYPT_PRODUCTION_DIRECTORY,
            "vpn.example.com",
            Utc::now()
        ));
        assert!(acme_cert_needs_renewal(
            &cert_path,
            &key_path,
            LETS_ENCRYPT_STAGING_DIRECTORY,
            "other.example.com",
            Utc::now()
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
