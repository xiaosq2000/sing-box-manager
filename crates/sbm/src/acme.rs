//! RFC 8555 issuance via instant-acme, with a direct, bounded HTTP transport.

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Uri, header};
use http_body_util::BodyExt;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, Challenge,
    ChallengeStatus, ChallengeType, HttpClient, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};

use crate::config::AcmeChallengeMode;
use crate::http_client::{build_reqwest_client, build_rustls_client_config, redact_url_for_error};

pub const LETS_ENCRYPT_PRODUCTION_DIRECTORY: &str = LetsEncrypt::Production.url();
pub const LETS_ENCRYPT_STAGING_DIRECTORY: &str = LetsEncrypt::Staging.url();

const MAX_ACME_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const ACME_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const ORDER_POLL_TIMEOUT: Duration = Duration::from_secs(120);

type AcmeResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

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
    /// Optional replacement trust roots (used by offline mock ACME CA integration tests).
    pub custom_ca_roots: Vec<CertificateDer<'static>>,
}

#[derive(Clone)]
struct ReqwestAcmeHttp {
    client: reqwest::Client,
    directory_url: Uri,
}

impl ReqwestAcmeHttp {
    fn new(cfg: &AcmeOrderConfig) -> AcmeResult<Self> {
        Ok(Self {
            directory_url: endpoint_uri(&cfg.directory_url)?,
            client: build_reqwest_client(
                build_rustls_client_config(&cfg.custom_ca_roots)?,
                None,
                Some(ACME_REQUEST_TIMEOUT),
            )?,
        })
    }

    async fn send(&self, req: Request<BodyWrapper<Bytes>>) -> AcmeResult<BytesResponse> {
        let (request, body) = req.into_parts();
        let url = request_url(&request.uri)?;
        let safe = redact_url_for_error(url.as_str());
        let transport_error =
            |err: reqwest::Error| format!("request to {safe}: {}", err.without_url());
        let is_head = request.method == Method::HEAD;
        let is_directory = request.method == Method::GET && request.uri == self.directory_url;
        let mut headers = request.headers;
        headers.remove(header::USER_AGENT);
        let body = body.collect().await?.to_bytes();
        let mut resp = self
            .client
            .request(request.method, url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(transport_error)?;

        // instant-acme accepts redirects as success, including newAccount with Location.
        let status = resp.status();
        if status.is_informational()
            || status.is_redirection()
            || (is_directory && !status.is_success())
        {
            return Err(format!("unexpected HTTP {status} from {safe}").into());
        }

        let mut buf = Vec::new();
        if !is_head {
            while let Some(chunk) = resp.chunk().await.map_err(transport_error)? {
                if buf.len().saturating_add(chunk.len()) > MAX_ACME_RESPONSE_BYTES {
                    return Err("ACME response exceeded 2 MiB limit".into());
                }
                buf.extend_from_slice(&chunk);
            }
        }
        if is_directory {
            validate_directory(&buf)?;
        }
        let (mut parts, _) = http::Response::from(resp).into_parts();
        sanitize_retry_after(&mut parts.headers);
        Ok(BytesResponse {
            parts,
            body: Box::new(Bytes::from(buf)),
        })
    }
}

impl HttpClient for ReqwestAcmeHttp {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let http = self.clone();
        Box::pin(async move { http.send(req).await.map_err(instant_acme::Error::Other) })
    }
}

fn request_url(uri: &Uri) -> AcmeResult<reqwest::Url> {
    let url = reqwest::Url::parse(&uri.to_string())?;
    if !url.username().is_empty()
        || url.password().is_some()
        || uri
            .authority()
            .is_some_and(|auth| auth.as_str().contains('@'))
    {
        return Err("refusing userinfo in ACME URL".into());
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if url.host_str().is_some_and(sbm_model::is_loopback_host) => Ok(url),
        _ => Err("refusing non-HTTPS ACME URL outside loopback".into()),
    }
}

// instant-acme 0.8.6 builds directory and newNonce requests with expect().
// Check the exact URI parser it uses before handing either URL to the library.
fn endpoint_uri(raw: &str) -> AcmeResult<Uri> {
    let uri = raw.parse()?;
    request_url(&uri)?;
    Ok(uri)
}

fn validate_directory(body: &[u8]) -> AcmeResult<()> {
    let directory: serde_json::Value = serde_json::from_slice(body)?;
    let nonce = directory["newNonce"]
        .as_str()
        .ok_or("missing directory newNonce URL")?;
    endpoint_uri(nonce).map_err(|err| format!("invalid directory newNonce URL: {err}"))?;
    Ok(())
}

fn sanitize_retry_after(headers: &mut HeaderMap) {
    let Some(value) = headers
        .get(header::RETRY_AFTER)
        .and_then(|h| h.to_str().ok())
    else {
        return;
    };
    // instant-acme adds parsed u64 seconds to SystemTime unchecked. Rust's
    // integer parser also accepts a leading '+'. Leave HTTP dates untouched.
    let value = value.trim();
    let digits = value.strip_prefix('+').unwrap_or(value);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        let secs = digits
            .parse::<u64>()
            .unwrap_or(u64::MAX)
            .min(ORDER_POLL_TIMEOUT.as_secs());
        headers.insert(header::RETRY_AFTER, secs.into());
    }
}

fn format_acme_error(step: &str, error: impl std::fmt::Display) -> String {
    let snippet = error.to_string();
    let mut chars = snippet
        .split_whitespace()
        .map(|word| {
            if word.contains("://") {
                "<redacted-url>"
            } else {
                word
            }
        })
        .enumerate()
        .flat_map(|(i, word)| (i != 0).then_some(' ').into_iter().chain(word.chars()))
        .filter(|ch| !ch.is_control());
    let mut preview: String = chars.by_ref().take(300).collect();
    if chars.next().is_some() {
        preview.push_str("...");
    }
    format!("ACME {step} failed: {preview}")
}

#[derive(Default, Serialize, Deserialize)]
struct AccountStoreFile {
    #[serde(default)]
    accounts: BTreeMap<String, serde_json::Value>,
}

fn load_account_store(path: &Path) -> AccountStoreFile {
    match fs::read(path) {
        Ok(bytes) => {
            if let Ok(store) = serde_json::from_slice(&bytes) {
                return store;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return AccountStoreFile::default();
        }
        Err(_) => {}
    }
    eprintln!("sbm tls: unreadable or legacy ACME account store; registering a new account");
    AccountStoreFile::default()
}

async fn load_or_register_account(cfg: &AcmeOrderConfig) -> AcmeResult<Account> {
    let http = ReqwestAcmeHttp::new(cfg)?;
    let mut store = load_account_store(&cfg.account_file);
    if let Some(entry) = store.accounts.remove(&cfg.directory_url) {
        if entry.get("directory").and_then(serde_json::Value::as_str)
            == Some(cfg.directory_url.as_str())
            && entry
                .get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| !id.trim().is_empty())
            && entry.get("urls").is_none()
            && let Ok(creds) = serde_json::from_value::<AccountCredentials>(entry)
        {
            match Account::builder_with_http(Box::new(http.clone()))
                .from_credentials(creds)
                .await
            {
                Ok(account) => return Ok(account),
                Err(instant_acme::Error::KeyRejected) => {
                    eprintln!(
                        "sbm tls: cached ACME account key rejected; registering a new account"
                    );
                }
                Err(err) => return Err(err.into()),
            }
        } else {
            eprintln!("sbm tls: invalid cached ACME credentials; registering a new account");
        }
    }

    let contact = cfg
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|email| format!("mailto:{email}"));
    let (account, creds) = Account::builder_with_http(Box::new(http))
        .create(
            &NewAccount {
                contact: contact.as_deref().as_slice(),
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            cfg.directory_url.clone(),
            None,
        )
        .await?;
    if account.id().trim().is_empty() {
        return Err("ACME newAccount response missing account URL".into());
    }
    store
        .accounts
        .insert(cfg.directory_url.clone(), serde_json::to_value(&creds)?);
    let mut bytes = serde_json::to_vec_pretty(&store)?;
    bytes.push(b'\n');
    crate::tls::atomic_write_file_synced(&cfg.account_file, &bytes, 0o600)?;
    Ok(account)
}

/// Build an RFC 8737 `TLS-ALPN-01` self-signed challenge certificate for `domain`.
pub fn generate_tls_alpn_challenge_cert(
    domain: &str,
    key_authorization: &str,
) -> Result<(String, String), String> {
    let digest = ring::digest::digest(&ring::digest::SHA256, key_authorization.as_bytes());
    let mut params = CertificateParams::new(vec![domain.to_string()])
        .map_err(|err| format!("build TLS-ALPN-01 cert params for {domain}: {err}"))?;
    params.distinguished_name = DistinguishedName::new();
    params
        .custom_extensions
        .push(CustomExtension::new_acme_identifier(digest.as_ref()));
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
    use ChallengeType::{Http01, TlsAlpn01};

    let account = load_or_register_account(cfg)
        .await
        .map_err(|err| format_acme_error("account", err))?;
    let preferred: &[ChallengeType] =
        match (cfg.challenge_mode, cfg.alpn_available, cfg.http_available) {
            (AcmeChallengeMode::Alpn, true, true) => &[TlsAlpn01, Http01],
            (_, true, false) => &[TlsAlpn01],
            (_, _, true) => &[Http01],
            (_, false, false) => &[], // Only an already-valid authorization can succeed.
        };
    match run_acme_order(&account, &cfg.domain, preferred, responder).await {
        Err(err) if preferred == [TlsAlpn01, Http01] => {
            eprintln!(
                "sbm tls: {}; falling back to HTTP-01",
                format_acme_error("TLS-ALPN-01 order", err)
            );
            run_acme_order(&account, &cfg.domain, &[Http01], responder).await
        }
        result => result,
    }
    .map_err(|err| format_acme_error("order", err))
}

fn select_challenge(
    preferred: &[ChallengeType],
    offered: &[Challenge],
) -> AcmeResult<ChallengeType> {
    let chosen = preferred
        .iter()
        .find_map(|wanted| offered.iter().find(|ch| ch.r#type == *wanted))
        .ok_or("no compatible ACME challenge")?;
    // Unknown challenges (e.g. dns-persist-01) may legitimately omit the token.
    if chosen.token.trim().is_empty() {
        return Err("missing ACME challenge token".into());
    }
    Ok(chosen.r#type.clone())
}

async fn run_acme_order(
    account: &Account,
    domain: &str,
    preferred_challenges: &[ChallengeType],
    responder: &dyn ChallengeResponder,
) -> AcmeResult<IssuedCertificate> {
    let identifiers = [Identifier::Dns(domain.to_string())];
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
    if order.state().authorizations.len() > identifiers.len() {
        return Err("ACME order returned more authorizations than identifiers".into());
    }
    let mut guard = ActiveChallengeGuard::new(responder);
    let mut authorizations = order.authorizations();
    while let Some(authz) = authorizations.next().await {
        let mut authz = authz?;
        match authz.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            status => return Err(format!("unexpected authorization status: {status:?}").into()),
        }
        let chosen = select_challenge(preferred_challenges, &authz.challenges)?;
        let mut chall = authz.challenge(chosen).ok_or("missing ACME challenge")?;
        let key_auth = chall.key_authorization();
        match chall.r#type {
            ChallengeType::TlsAlpn01 => {
                let (cert, key) = generate_tls_alpn_challenge_cert(domain, key_auth.as_str())?;
                responder.set_alpn_challenge(domain, &cert, &key)?;
                guard.alpn_domains.push(domain.to_string());
            }
            ChallengeType::Http01 => {
                responder.set_http_challenge(&chall.token, key_auth.as_str());
                guard.http_tokens.push(chall.token.clone());
            }
            _ => return Err("unsupported ACME challenge".into()),
        }
        if chall.status != ChallengeStatus::Valid {
            chall.set_ready().await?;
        }
    }
    let retry_policy = RetryPolicy::new()
        .initial_delay(Duration::from_secs(2))
        .backoff(1.0)
        .timeout(ORDER_POLL_TIMEOUT);
    if order.poll_ready(&retry_policy).await? != OrderStatus::Ready {
        return Err("ACME order invalid before finalization".into());
    }
    drop(guard);

    // Boulder rejects rcgen's default common name. Request only the DNS SAN.
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::new(vec![domain.to_string()])?;
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&leaf_key)?;
    order.finalize_csr(csr.der()).await?;
    let fullchain_pem = order.poll_certificate(&retry_policy).await?;
    Ok(IssuedCertificate {
        fullchain_pem,
        privkey_pem: leaf_key.serialize_pem(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::{get, head, post};
    use serde_json::json;
    use tokio::net::TcpListener;

    #[test]
    fn error_preview_is_single_line_redacted_and_unicode_safe() {
        let body = format!("a{}", "界".repeat(301));
        assert!(format_acme_error("test", body).ends_with(&format!("a{}...", "界".repeat(299))));
        let msg = format_acme_error(
            "test",
            "bad\r\nhttps://user:secret@example.org/?token=secret",
        );
        assert!(msg.ends_with("bad <redacted-url>"));
    }

    #[test]
    fn endpoint_policy_checks_parsed_origins() {
        for raw in [
            "http://127.0.0.1",
            "http://[::1]:8080/",
            "http://localhost/",
            "https://example.org/",
        ] {
            endpoint_uri(raw).unwrap();
        }
        for raw in [
            "http://example.org/",
            "https://user:secret@example.org/",
            "http://user@localhost/",
            "ftp://localhost/",
        ] {
            let err = endpoint_uri(raw).unwrap_err().to_string();
            assert!(!err.contains("secret"));
        }
    }

    #[test]
    fn client_preference_wins_and_only_the_selected_token_is_required() {
        use ChallengeType::{Http01, TlsAlpn01};
        let mut offered: Vec<Challenge> = serde_json::from_value(json!([
            {"type": "dns-persist-01", "url": "/dns", "status": "pending"},
            {"type": "http-01", "url": "/http", "status": "pending", "token": "ok"},
            {"type": "tls-alpn-01", "url": "/alpn", "status": "pending", "token": "ok"}
        ]))
        .unwrap();
        let preferred = [TlsAlpn01, Http01];
        assert_eq!(select_challenge(&preferred, &offered).unwrap(), TlsAlpn01);
        for token in ["", " \t"] {
            offered[2].token = token.into();
            assert!(
                select_challenge(&preferred, &offered)
                    .unwrap_err()
                    .to_string()
                    .contains("token")
            );
            assert_eq!(select_challenge(&[Http01], &offered).unwrap(), Http01);
        }
    }

    #[test]
    fn retry_after_caps_numeric_delays_but_preserves_http_dates() {
        let mut headers = HeaderMap::new();
        let date = "Fri, 31 Dec 1999 23:59:59 GMT";
        for (raw, expected) in [
            ("99999999999999999999", "120"),
            ("18446744073709551615", "120"),
            ("+18446744073709551615", "120"),
            (" 17 ", "17"),
            (date, date),
        ] {
            headers.insert(header::RETRY_AFTER, raw.parse().unwrap());
            sanitize_retry_after(&mut headers);
            assert_eq!(headers[header::RETRY_AFTER], expected);
        }
    }

    fn test_config(base: &str) -> AcmeOrderConfig {
        AcmeOrderConfig {
            directory_url: format!("{base}/directory?token=secret"),
            domain: "example.org".into(),
            email: None,
            challenge_mode: AcmeChallengeMode::Http,
            alpn_available: false,
            http_available: true,
            account_file: Default::default(),
            custom_ca_roots: vec![],
        }
    }

    #[tokio::test]
    async fn adapter_rejects_upgrades_and_oversize_bodies_and_bounds_retry_after() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route(
                "/upgrade",
                get(async || http::StatusCode::SWITCHING_PROTOCOLS),
            )
            .route(
                "/large",
                get(async || vec![0_u8; MAX_ACME_RESPONSE_BYTES + 1]),
            )
            .route(
                "/retry",
                get(async |headers: HeaderMap| {
                    assert_eq!(headers[header::USER_AGENT], crate::http_client::USER_AGENT);
                    [(header::RETRY_AFTER, "99999999999999999999")]
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = ReqwestAcmeHttp::new(&test_config(&base)).unwrap();
        let get = |path: &str| {
            http.request(
                Request::get(format!("{base}/{path}"))
                    .body(BodyWrapper::default())
                    .unwrap(),
            )
        };
        for (path, expected) in [("upgrade", "101"), ("large", "2 MiB")] {
            let err = get(path).await.err().expect("must fail").to_string();
            assert!(err.contains(expected), "{err}");
        }
        let response = get("retry").await.unwrap();
        assert_eq!(response.parts.headers[header::RETRY_AFTER], "120");
        server.abort();
    }

    fn registration_routes(base: &str, bad_nonce: bool) -> Router {
        let directory = json!({
            "newNonce": if bad_nonce { "not a URI".to_string() } else { format!("{base}/nonce") },
            "newAccount": format!("{base}/account"),
            "newOrder": format!("{base}/order"),
        });
        Router::new()
            .route(
                "/directory",
                get(async move |headers: HeaderMap| {
                    assert_eq!(headers[header::USER_AGENT], crate::http_client::USER_AGENT);
                    axum::Json(directory)
                }),
            )
            .route("/nonce", head(async || [("replay-nonce", "nonce")]))
    }

    async fn registration_error(bad_nonce: bool) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = registration_routes(&base, bad_nonce).route(
            "/account",
            post(async || (http::StatusCode::FOUND, [(header::LOCATION, "/secret")])),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let cfg = test_config(&base);
        let err = load_or_register_account(&cfg)
            .await
            .err()
            .expect("must fail")
            .to_string();
        server.abort();
        assert!(!err.contains("secret"));
        err
    }

    async fn check_account_replacement(field: &str, invalid: &str) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let app = registration_routes(&base, false).route(
            "/account",
            post(async || {
                (
                    http::StatusCode::CREATED,
                    [(header::LOCATION, "/account/1")],
                )
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut cfg = test_config(&base);
        cfg.account_file = std::env::temp_dir().join(format!(
            "sbm-acme-{}-{}.json",
            std::process::id(),
            addr.port()
        ));

        // Start with native credentials so only the selected field is invalid.
        load_or_register_account(&cfg).await.unwrap();
        let mut store = load_account_store(&cfg.account_file);
        let entry = store.accounts.get_mut(&cfg.directory_url).unwrap();
        entry[field] = json!(invalid);
        let old_key = entry["key_pkcs8"].clone();
        let other = "https://other.example/directory";
        let unrelated = json!({"directory": other, "id": "untouched"});
        store.accounts.insert(other.into(), unrelated.clone());
        fs::write(&cfg.account_file, serde_json::to_vec(&store).unwrap()).unwrap();

        load_or_register_account(&cfg).await.unwrap();
        let saved = load_account_store(&cfg.account_file);
        fs::remove_file(&cfg.account_file).unwrap();
        server.abort();
        assert_eq!(saved.accounts[other], unrelated);
        let replacement = &saved.accounts[&cfg.directory_url];
        assert_eq!(replacement["directory"], cfg.directory_url);
        assert!(replacement["key_pkcs8"] != old_key);
        assert!(serde_json::from_value::<AccountCredentials>(replacement.clone()).is_ok());
    }

    #[tokio::test]
    async fn empty_cached_directory_triggers_registration() {
        check_account_replacement("directory", "").await;
    }

    #[tokio::test]
    async fn rejected_cached_key_triggers_registration() {
        check_account_replacement("key_pkcs8", "AA").await;
    }

    #[tokio::test]
    async fn new_account_redirect_is_not_registration() {
        assert!(registration_error(false).await.contains("302"));
    }

    #[tokio::test]
    async fn malformed_new_nonce_fails_before_instant_acme_builds_head() {
        assert!(registration_error(true).await.contains("newNonce"));
    }
}
