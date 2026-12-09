//! Pure-Rust RFC 8555 ACMEv2 client (`TLS-ALPN-01` + `HTTP-01`) built on `ring`, `rcgen`,
//! `hyper`, and `tokio-rustls` (zero `aws-lc-rs`, zero OpenSSL, zero platform verifier deps).

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::AcmeChallengeMode;
use crate::http_client::USER_AGENT;

pub const LETS_ENCRYPT_PRODUCTION_DIRECTORY: &str =
    "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING_DIRECTORY: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";

const ACME_CONTENT_TYPE: &str = "application/jose+json";
const MAX_ACME_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const ACME_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const ORDER_POLL_TIMEOUT: Duration = Duration::from_secs(120);

/// Persisted ACMEv2 account state keyed by directory URL (so staging & production never collide).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AccountStoreFile {
    #[serde(default)]
    accounts: BTreeMap<String, StoredAcmeAccount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAcmeAccount {
    pkcs8_b64: String,
    kid: String,
}

/// Callback interface installed while an ACME order proves domain control.
pub trait ChallengeResponder: Send + Sync {
    /// Install a `TLS-ALPN-01` (`acme-tls/1`) challenge certificate for `domain`.
    fn set_alpn_challenge(&self, domain: &str, cert_pem: &str, key_pem: &str)
    -> Result<(), String>;
    /// Clear a `TLS-ALPN-01` challenge certificate for `domain`.
    fn clear_alpn_challenge(&self, domain: &str);
    /// Install an `HTTP-01` token -> `key_authorization` response.
    fn set_http_challenge(&self, token: &str, key_auth: &str);
    /// Clear an `HTTP-01` token.
    fn clear_http_challenge(&self, token: &str);
}

/// Issued TLS certificate chain and corresponding PKCS#8 private key (PEM encoded).
#[derive(Debug, Clone)]
pub struct IssuedCertificate {
    pub fullchain_pem: String,
    pub privkey_pem: String,
}

/// Options for one ACMEv2 certificate issuance or renewal.
#[derive(Clone)]
pub struct AcmeOrderConfig {
    pub directory_url: String,
    pub domain: String,
    pub email: Option<String>,
    pub challenge_mode: AcmeChallengeMode,
    pub alpn_available: bool,
    pub http_available: bool,
    pub account_file: std::path::PathBuf,
    /// Optional extra trust roots (used by offline mock ACME CA integration tests).
    pub custom_ca_roots: Vec<CertificateDer<'static>>,
}

#[derive(Debug, Deserialize)]
struct Directory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

#[derive(Debug, Deserialize)]
struct AcmeOrder {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    #[serde(default)]
    finalize: Option<String>,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    error: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct AcmeAuthorization {
    status: String,
    identifier: AcmeIdentifier,
    #[serde(default)]
    challenges: Vec<AcmeChallenge>,
}

#[derive(Debug, Deserialize)]
struct AcmeIdentifier {
    value: String,
}

#[derive(Debug, Deserialize)]
struct AcmeChallenge {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    #[serde(default)]
    token: Option<String>,
    status: String,
}

struct AcmeHttpResponse {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

struct AcmeHttpClient {
    connector: TlsConnector,
}

impl AcmeHttpClient {
    fn new(custom_roots: &[CertificateDer<'static>]) -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        if custom_roots.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        } else {
            for cert in custom_roots {
                roots
                    .add(cert.clone())
                    .map_err(|err| format!("add custom ACME CA root: {err}"))?;
            }
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("configure ACME TLS versions: {err}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            connector: TlsConnector::from(Arc::new(cfg)),
        })
    }

    async fn send(
        &self,
        method: Method,
        url: &str,
        content_type: Option<&str>,
        accept: Option<&str>,
        body: Vec<u8>,
    ) -> Result<AcmeHttpResponse, String> {
        let uri: Uri = url
            .parse()
            .map_err(|err| format!("invalid ACME URL {url:?}: {err}"))?;
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| format!("ACME URL missing scheme: {url:?}"))?
            .to_ascii_lowercase();
        let authority = uri
            .authority()
            .ok_or_else(|| format!("ACME URL missing authority: {url:?}"))?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let is_loopback = host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        match scheme.as_str() {
            "https" => {}
            "http" if is_loopback => {}
            _ => {
                return Err(format!(
                    "refusing non-HTTPS ACME URL outside loopback: {url}"
                ));
            }
        }
        let port = authority
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let host_hdr = if let Some(p) = authority.port_u16() {
            if host.contains(':') {
                format!("[{host}]:{p}")
            } else {
                format!("{host}:{p}")
            }
        } else if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };

        let tcp = tokio::time::timeout(
            ACME_REQUEST_TIMEOUT,
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| format!("ACME connect timeout to {host}:{port}"))?
        .map_err(|err| format!("ACME connect {host}:{port}: {err}"))?;

        if scheme == "https" {
            let server_name = ServerName::try_from(host.clone())
                .map_err(|_| format!("invalid ACME TLS server name: {host}"))?;
            let tls = tokio::time::timeout(
                ACME_REQUEST_TIMEOUT,
                self.connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| format!("ACME TLS handshake timeout with {host}:{port}"))?
            .map_err(|err| format!("ACME TLS handshake with {host}:{port}: {err}"))?;
            tokio::time::timeout(
                ACME_REQUEST_TIMEOUT,
                send_http1(
                    TokioIo::new(tls),
                    method,
                    &path_and_query,
                    &host_hdr,
                    content_type,
                    accept,
                    body,
                ),
            )
            .await
            .map_err(|_| format!("ACME HTTP request timed out for {url}"))?
        } else {
            tokio::time::timeout(
                ACME_REQUEST_TIMEOUT,
                send_http1(
                    TokioIo::new(tcp),
                    method,
                    &path_and_query,
                    &host_hdr,
                    content_type,
                    accept,
                    body,
                ),
            )
            .await
            .map_err(|_| format!("ACME HTTP request timed out for {url}"))?
        }
    }
}

async fn send_http1<T>(
    io: TokioIo<T>,
    method: Method,
    path_and_query: &str,
    host_hdr: &str,
    content_type: Option<&str>,
    accept: Option<&str>,
    body: Vec<u8>,
) -> Result<AcmeHttpResponse, String>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io)
        .await
        .map_err(|err| format!("ACME HTTP handshake: {err}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req = Request::builder()
        .method(method.clone())
        .uri(path_and_query)
        .header(header::HOST, host_hdr)
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::CONNECTION, "close")
        .header(header::ACCEPT_ENCODING, "identity");
    if let Some(ct) = content_type {
        req = req.header(header::CONTENT_TYPE, ct);
    }
    if let Some(acc) = accept {
        req = req.header(header::ACCEPT, acc);
    }
    let req = req
        .body(Full::new(Bytes::from(body)))
        .map_err(|err| format!("build ACME request: {err}"))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|err| format!("send ACME request: {err}"))?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();

    let mut out = Vec::new();
    if method != Method::HEAD {
        let mut resp_body = resp.into_body();
        while let Some(frame) = resp_body.frame().await {
            let frame = frame.map_err(|err| format!("read ACME body: {err}"))?;
            if let Ok(chunk) = frame.into_data() {
                if out.len().saturating_add(chunk.len()) > MAX_ACME_RESPONSE_BYTES {
                    conn_task.abort();
                    return Err("ACME response exceeded 2 MiB limit".to_string());
                }
                out.extend_from_slice(&chunk);
            }
        }
    }
    let _ = conn_task.await;
    Ok(AcmeHttpResponse {
        status,
        headers,
        body: out,
    })
}

/// Build the RFC 7638 canonical JWK JSON object and SHA-256 thumbprint for a P-256 `EcdsaKeyPair`.
fn p256_jwk_and_thumbprint(key_pair: &EcdsaKeyPair) -> Result<(Value, String), String> {
    let pub_bytes = key_pair.public_key().as_ref();
    // Uncompressed SEC1 point: 0x04 || X (32 bytes) || Y (32 bytes).
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err(format!(
            "unexpected P-256 public key encoding length: {}",
            pub_bytes.len()
        ));
    }
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
    // RFC 7638 requires members in exact lexicographical order with no whitespace.
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let thumbprint = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    let jwk = json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y,
    });
    Ok((jwk, thumbprint))
}

fn sign_jws(
    key_pair: &EcdsaKeyPair,
    rng: &SystemRandom,
    url: &str,
    nonce: &str,
    kid: Option<&str>,
    jwk: Option<&Value>,
    payload: Option<&Value>,
) -> Result<Vec<u8>, String> {
    let protected_val = match (kid, jwk) {
        (Some(k), _) => json!({
            "alg": "ES256",
            "kid": k,
            "nonce": nonce,
            "url": url,
        }),
        (None, Some(j)) => json!({
            "alg": "ES256",
            "jwk": j,
            "nonce": nonce,
            "url": url,
        }),
        (None, None) => return Err("JWS requires either kid or jwk".to_string()),
    };
    let protected_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&protected_val)
            .map_err(|err| format!("serialize JWS protected header: {err}"))?,
    );
    let payload_b64 = match payload {
        Some(v) => URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(v).map_err(|err| format!("serialize JWS payload: {err}"))?),
        None => String::new(),
    };
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let sig = key_pair
        .sign(rng, signing_input.as_bytes())
        .map_err(|_| "ES256 JWS signing failed".to_string())?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    serde_json::to_vec(&json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64,
    }))
    .map_err(|err| format!("serialize JWS envelope: {err}"))
}

struct AcmeSession {
    http: AcmeHttpClient,
    rng: SystemRandom,
    directory: Directory,
    key_pair: EcdsaKeyPair,
    jwk: Value,
    thumbprint: String,
    kid: Option<String>,
    nonce: Option<String>,
}

impl AcmeSession {
    async fn fetch_nonce(&mut self) -> Result<String, String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let resp = self
            .http
            .send(
                Method::HEAD,
                &self.directory.new_nonce,
                None,
                None,
                Vec::new(),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("ACME newNonce returned HTTP {}", resp.status));
        }
        resp.headers
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| "ACME newNonce response missing Replay-Nonce header".to_string())
    }

    fn record_nonce(&mut self, headers: &HeaderMap) {
        if let Some(val) = headers.get("replay-nonce").and_then(|v| v.to_str().ok())
            && !val.trim().is_empty()
        {
            self.nonce = Some(val.trim().to_string());
        }
    }

    async fn post_signed(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        use_jwk: bool,
        accept: Option<&str>,
    ) -> Result<AcmeHttpResponse, String> {
        for attempt in 0..2 {
            let nonce = self.fetch_nonce().await?;
            let jws = if use_jwk {
                sign_jws(
                    &self.key_pair,
                    &self.rng,
                    url,
                    &nonce,
                    None,
                    Some(&self.jwk),
                    payload,
                )?
            } else {
                let kid = self
                    .kid
                    .as_deref()
                    .ok_or_else(|| "ACME session missing account kid".to_string())?;
                sign_jws(
                    &self.key_pair,
                    &self.rng,
                    url,
                    &nonce,
                    Some(kid),
                    None,
                    payload,
                )?
            };
            let resp = self
                .http
                .send(Method::POST, url, Some(ACME_CONTENT_TYPE), accept, jws)
                .await?;
            self.record_nonce(&resp.headers);
            if resp.status == 400 && attempt == 0 && is_bad_nonce(&resp.body) {
                continue;
            }
            return Ok(resp);
        }
        Err(format!("ACME request to {url} failed after badNonce retry"))
    }
}

fn is_bad_nonce(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("type")?.as_str().map(str::to_string))
        .is_some_and(|t| t == "urn:ietf:params:acme:error:badNonce")
}

fn parse_retry_after(headers: &HeaderMap) -> Duration {
    if let Some(secs) = headers
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return Duration::from_secs(secs.clamp(1, 15));
    }
    Duration::from_secs(2)
}

fn format_acme_error(step: &str, status: u16, body: &[u8]) -> String {
    let snippet = String::from_utf8_lossy(body);
    let trimmed = snippet.trim();
    if trimmed.len() > 300 {
        format!("ACME {step} failed (HTTP {status}): {}...", &trimmed[..300])
    } else {
        format!("ACME {step} failed (HTTP {status}): {trimmed}")
    }
}

fn load_account_store(path: &Path) -> AccountStoreFile {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn random_hex_8() -> String {
    let mut buf = [0u8; 8];
    let _ = getrandom::getrandom(&mut buf);
    let mut out = String::with_capacity(16);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn save_account_store(path: &Path, store: &AccountStoreFile) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create ACME account dir {}: {err}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(store)
        .map_err(|err| format!("serialize ACME account store: {err}"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("acme-account.json");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}", random_hex_8()));
    write_new_private_file(&tmp, format!("{json}\n").as_bytes(), 0o600)?;
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        format!(
            "atomically install ACME account store {}: {err}",
            path.display()
        )
    })
}

fn write_new_private_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write as _;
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

/// Build an RFC 8737 `TLS-ALPN-01` self-signed challenge certificate for `domain`.
pub fn generate_tls_alpn_challenge_cert(
    domain: &str,
    key_authorization: &str,
) -> Result<(String, String), String> {
    let digest = Sha256::digest(key_authorization.as_bytes());
    let mut params = CertificateParams::new(vec![domain.to_string()])
        .map_err(|err| format!("build TLS-ALPN-01 cert params for {domain}: {err}"))?;
    params.distinguished_name = DistinguishedName::new();
    params
        .custom_extensions
        .push(CustomExtension::new_acme_identifier(&digest));
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|err| format!("generate TLS-ALPN-01 keypair: {err}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|err| format!("self-sign TLS-ALPN-01 cert for {domain}: {err}"))?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

struct ActiveChallengeGuard<'a> {
    responder: &'a dyn ChallengeResponder,
    alpn_domains: Vec<String>,
    http_tokens: Vec<String>,
}

impl<'a> ActiveChallengeGuard<'a> {
    fn new(responder: &'a dyn ChallengeResponder) -> Self {
        Self {
            responder,
            alpn_domains: Vec::new(),
            http_tokens: Vec::new(),
        }
    }
}

impl Drop for ActiveChallengeGuard<'_> {
    fn drop(&mut self) {
        for dom in &self.alpn_domains {
            self.responder.clear_alpn_challenge(dom);
        }
        for tok in &self.http_tokens {
            self.responder.clear_http_challenge(tok);
        }
    }
}

/// Execute a full RFC 8555 ACMEv2 issuance flow for `cfg.domain` using `responder`.
pub async fn issue_certificate(
    cfg: &AcmeOrderConfig,
    responder: &dyn ChallengeResponder,
) -> Result<IssuedCertificate, String> {
    let http = AcmeHttpClient::new(&cfg.custom_ca_roots)?;
    let rng = SystemRandom::new();

    // 1. Fetch ACME directory.
    let dir_resp = http
        .send(
            Method::GET,
            &cfg.directory_url,
            None,
            Some("application/json"),
            Vec::new(),
        )
        .await?;
    if !(200..300).contains(&dir_resp.status) {
        return Err(format_acme_error(
            "directory",
            dir_resp.status,
            &dir_resp.body,
        ));
    }
    let directory: Directory = serde_json::from_slice(&dir_resp.body)
        .map_err(|err| format!("parse ACME directory: {err}"))?;

    // 2. Load or generate persistent ES256 account key & register/recover account.
    let mut store = load_account_store(&cfg.account_file);
    let (pkcs8_bytes, saved_kid) = if let Some(entry) = store.accounts.get(&cfg.directory_url) {
        let der = URL_SAFE_NO_PAD
            .decode(entry.pkcs8_b64.trim())
            .map_err(|err| format!("decode persisted ACME account key: {err}"))?;
        (der, Some(entry.kid.clone()))
    } else {
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "generate ACME account P-256 keypair failed".to_string())?;
        (doc.as_ref().to_vec(), None)
    };
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_bytes, &rng)
        .map_err(|_| "load ACME account P-256 keypair from PKCS#8 failed".to_string())?;
    let (jwk, thumbprint) = p256_jwk_and_thumbprint(&key_pair)?;

    let mut session = AcmeSession {
        http,
        rng,
        directory,
        key_pair,
        jwk,
        thumbprint,
        kid: saved_kid.clone(),
        nonce: None,
    };

    if session.kid.is_none() {
        let mut acct_payload = serde_json::Map::new();
        acct_payload.insert("termsOfServiceAgreed".to_string(), Value::Bool(true));
        if let Some(email) = cfg
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            acct_payload.insert("contact".to_string(), json!([format!("mailto:{email}")]));
        }
        let payload = Value::Object(acct_payload);
        let resp = session
            .post_signed(
                &session.directory.new_account.clone(),
                Some(&payload),
                true,
                None,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(format_acme_error("newAccount", resp.status, &resp.body));
        }
        let kid = resp
            .headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| "ACME newAccount response missing Location header".to_string())?;
        session.kid = Some(kid.clone());
        store.accounts.insert(
            cfg.directory_url.clone(),
            StoredAcmeAccount {
                pkcs8_b64: URL_SAFE_NO_PAD.encode(&pkcs8_bytes),
                kid,
            },
        );
        save_account_store(&cfg.account_file, &store)?;
    }

    // 3. Execute ACME order; in `Alpn` mode with `http_available`, automatically fall back to a
    //    fresh `HTTP-01` order if `TLS-ALPN-01` authorization validation fails.
    let can_fallback_http =
        cfg.challenge_mode == AcmeChallengeMode::Alpn && cfg.alpn_available && cfg.http_available;
    let preferred: &[&str] = match cfg.challenge_mode {
        AcmeChallengeMode::Alpn => {
            if cfg.alpn_available {
                &["tls-alpn-01", "http-01"]
            } else {
                &["http-01"]
            }
        }
        AcmeChallengeMode::Http => {
            if cfg.http_available {
                &["http-01"]
            } else {
                &["tls-alpn-01"]
            }
        }
    };

    match run_acme_order(&mut session, &cfg.domain, preferred, responder).await {
        Ok(issued) => Ok(issued),
        Err(first_err) if can_fallback_http => {
            eprintln!(
                "sbm tls: TLS-ALPN-01 attempt for {} failed ({first_err}); falling back to HTTP-01",
                cfg.domain
            );
            run_acme_order(&mut session, &cfg.domain, &["http-01"], responder).await
        }
        Err(err) => Err(err),
    }
}

async fn run_acme_order(
    session: &mut AcmeSession,
    domain: &str,
    preferred_challenges: &[&str],
    responder: &dyn ChallengeResponder,
) -> Result<IssuedCertificate, String> {
    let order_payload = json!({
        "identifiers": [{ "type": "dns", "value": domain }]
    });
    let order_resp = session
        .post_signed(
            &session.directory.new_order.clone(),
            Some(&order_payload),
            false,
            None,
        )
        .await?;
    if !(200..300).contains(&order_resp.status) {
        return Err(format_acme_error(
            "newOrder",
            order_resp.status,
            &order_resp.body,
        ));
    }
    let order_url = order_resp
        .headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| "ACME newOrder response missing Location header".to_string())?;
    let mut order: AcmeOrder = serde_json::from_slice(&order_resp.body)
        .map_err(|err| format!("parse ACME order: {err}"))?;

    // Complete pending authorizations (RAII guard always clears active challenges on exit).
    let mut guard = ActiveChallengeGuard::new(responder);
    for authz_url in &order.authorizations {
        let authz_resp = session.post_signed(authz_url, None, false, None).await?;
        if !(200..300).contains(&authz_resp.status) {
            return Err(format_acme_error(
                "getAuthorization",
                authz_resp.status,
                &authz_resp.body,
            ));
        }
        let authz: AcmeAuthorization = serde_json::from_slice(&authz_resp.body)
            .map_err(|err| format!("parse ACME authorization: {err}"))?;
        if authz.status == "valid" {
            continue;
        }
        if authz.status != "pending" {
            return Err(format!(
                "ACME authorization for {} in unexpected status: {}",
                authz.identifier.value, authz.status
            ));
        }

        let chosen = preferred_challenges
            .iter()
            .find_map(|wanted| authz.challenges.iter().find(|c| c.kind == *wanted))
            .ok_or_else(|| {
                format!(
                    "ACME server offered no compatible challenge for {} (wanted {:?})",
                    authz.identifier.value, preferred_challenges
                )
            })?;
        let token = chosen
            .token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                format!(
                    "ACME {} challenge for {} missing token",
                    chosen.kind, authz.identifier.value
                )
            })?;

        let key_auth = format!("{token}.{}", session.thumbprint);
        match chosen.kind.as_str() {
            "tls-alpn-01" => {
                let (cert_pem, key_pem) =
                    generate_tls_alpn_challenge_cert(&authz.identifier.value, &key_auth)?;
                responder.set_alpn_challenge(&authz.identifier.value, &cert_pem, &key_pem)?;
                guard.alpn_domains.push(authz.identifier.value.clone());
            }
            "http-01" => {
                responder.set_http_challenge(token, &key_auth);
                guard.http_tokens.push(token.to_string());
            }
            other => {
                return Err(format!("unsupported ACME challenge type: {other}"));
            }
        }

        if chosen.status != "valid" {
            let empty_obj = json!({});
            let trig_resp = session
                .post_signed(&chosen.url, Some(&empty_obj), false, None)
                .await?;
            if !(200..300).contains(&trig_resp.status) {
                return Err(format_acme_error(
                    "triggerChallenge",
                    trig_resp.status,
                    &trig_resp.body,
                ));
            }
        }

        // Poll authorization until valid or invalid.
        let deadline = Instant::now() + ORDER_POLL_TIMEOUT;
        loop {
            let poll = session.post_signed(authz_url, None, false, None).await?;
            if !(200..300).contains(&poll.status) {
                return Err(format_acme_error(
                    "pollAuthorization",
                    poll.status,
                    &poll.body,
                ));
            }
            let cur: AcmeAuthorization = serde_json::from_slice(&poll.body)
                .map_err(|err| format!("parse polled authorization: {err}"))?;
            match cur.status.as_str() {
                "valid" => break,
                "invalid" | "revoked" | "expired" => {
                    return Err(format!(
                        "ACME authorization for {} failed with status {}: {}",
                        cur.identifier.value,
                        cur.status,
                        String::from_utf8_lossy(&poll.body)
                    ));
                }
                _ => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "ACME authorization for {} timed out (last status: {})",
                            cur.identifier.value, cur.status
                        ));
                    }
                    tokio::time::sleep(parse_retry_after(&poll.headers)).await;
                }
            }
        }
    }
    drop(guard);

    // Wait for order status == ready and finalize with an RFC 8555 compliant ECDSA P-256 CSR
    // (empty DistinguishedName so Let's Encrypt Boulder never rejects rcgen's default CN!).
    let deadline = Instant::now() + ORDER_POLL_TIMEOUT;
    while order.status == "pending" {
        if Instant::now() >= deadline {
            return Err("ACME order timed out waiting for ready status".to_string());
        }
        let poll = session.post_signed(&order_url, None, false, None).await?;
        if !(200..300).contains(&poll.status) {
            return Err(format_acme_error("pollOrder", poll.status, &poll.body));
        }
        order = serde_json::from_slice(&poll.body)
            .map_err(|err| format!("parse polled ACME order: {err}"))?;
        if order.status == "pending" {
            tokio::time::sleep(parse_retry_after(&poll.headers)).await;
        }
    }

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|err| format!("generate leaf P-256 keypair: {err}"))?;
    let mut csr_params = CertificateParams::new(vec![domain.to_string()])
        .map_err(|err| format!("build CSR params for {domain}: {err}"))?;
    csr_params.distinguished_name = DistinguishedName::new();
    let csr = csr_params
        .serialize_request(&leaf_key)
        .map_err(|err| format!("serialize CSR for {domain}: {err}"))?;

    if order.status != "ready" {
        return Err(format!(
            "ACME order not ready for CSR finalization (status: {}, error: {:?})",
            order.status, order.error
        ));
    }
    let finalize_url = order
        .finalize
        .as_deref()
        .ok_or_else(|| "ACME ready order missing finalize URL".to_string())?
        .to_string();
    let fin_payload = json!({
        "csr": URL_SAFE_NO_PAD.encode(csr.der().as_ref()),
    });
    let fin_resp = session
        .post_signed(&finalize_url, Some(&fin_payload), false, None)
        .await?;
    if !(200..300).contains(&fin_resp.status) {
        return Err(format_acme_error(
            "finalizeOrder",
            fin_resp.status,
            &fin_resp.body,
        ));
    }
    order = serde_json::from_slice(&fin_resp.body)
        .map_err(|err| format!("parse finalized ACME order: {err}"))?;

    let deadline = Instant::now() + ORDER_POLL_TIMEOUT;
    while order.status != "valid" {
        if order.status == "invalid" {
            return Err(format!("ACME order became invalid: {:?}", order.error));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "ACME order timed out waiting for certificate (status: {})",
                order.status
            ));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let poll = session.post_signed(&order_url, None, false, None).await?;
        if !(200..300).contains(&poll.status) {
            return Err(format_acme_error(
                "pollFinalizedOrder",
                poll.status,
                &poll.body,
            ));
        }
        order = serde_json::from_slice(&poll.body)
            .map_err(|err| format!("parse polled finalized order: {err}"))?;
    }

    // Download PEM certificate chain via POST-as-GET.
    let cert_url = order
        .certificate
        .as_deref()
        .ok_or_else(|| "ACME valid order missing certificate URL".to_string())?;
    let cert_resp = session
        .post_signed(
            cert_url,
            None,
            false,
            Some("application/pem-certificate-chain"),
        )
        .await?;
    if !(200..300).contains(&cert_resp.status) {
        return Err(format_acme_error(
            "downloadCertificate",
            cert_resp.status,
            &cert_resp.body,
        ));
    }
    let fullchain_pem = String::from_utf8(cert_resp.body)
        .map_err(|err| format!("downloaded ACME certificate chain is not UTF-8 PEM: {err}"))?;

    Ok(IssuedCertificate {
        fullchain_pem,
        privkey_pem: leaf_key.serialize_pem(),
    })
}
