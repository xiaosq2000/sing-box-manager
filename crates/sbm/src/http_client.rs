//! Pooled HTTPS client for releases, rule sets, version checks and provider queries.
//! Redirects are manual: revalidate each origin and proxy, and never forward a bearer token.
//! Only successful responses reach a body consumer.

use http::{Uri, header};
use reqwest::{Response, Url};
use rustls::{ClientConfig, RootCertStore};
use sbm_crypto::hex_lower;
use sbm_model::is_loopback_host;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::time::Instant;

pub const USER_AGENT: &str = "sing-box-manager";
const DEFAULT_MAX_REDIRECTS: usize = 10;
pub const DEFAULT_MAX_RETRIES: usize = 3;
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_secs(1);
pub const DEFAULT_MAX_RETRY_AFTER: Duration = Duration::from_secs(10);

/// HTTP response held in memory (used for JSON API calls and bounded `.srs` rule sets).
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Direct or HTTP-CONNECT-proxied HTTP(S) client with bounded retries and unified deadlines.
#[derive(Clone)]
pub struct ReleaseHttpClient {
    /// Unified per-attempt timeout covering TCP/proxy connect, TLS handshake, and HTTP transfer.
    timeout: Duration,
    /// Optional overall deadline across all retries (defaults to `2 * timeout` when retries > 0).
    overall_timeout: Option<Duration>,
    allow_bearer_on_loopback: bool,
    /// Optional explicit HTTP CONNECT proxy URL (overrides `HTTPS_PROXY`/`ALL_PROXY` env vars).
    https_proxy: Option<String>,
    /// Maximum retry attempts after an initial transient failure (default: 3 -> up to 4 tries).
    max_retries: usize,
    /// Maximum HTTP redirect hops per attempt (default: 10; set to 0 to disable redirects).
    max_redirects: usize,
    /// Base delay for exponential backoff (`base * 2^attempt`; default: 1s -> 1s, 2s, 4s).
    retry_base_delay: Duration,
    /// Upper bound applied to both `Retry-After` and exponential backoff delays (default: 10s).
    max_retry_after: Duration,
    client: Arc<OnceLock<reqwest::Client>>,
    #[cfg(test)]
    custom_ca_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
}

impl Default for ReleaseHttpClient {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            overall_timeout: None,
            allow_bearer_on_loopback: false,
            https_proxy: None,
            max_retries: DEFAULT_MAX_RETRIES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_retry_after: DEFAULT_MAX_RETRY_AFTER,
            client: Arc::new(OnceLock::new()),
            #[cfg(test)]
            custom_ca_roots: Vec::new(),
        }
    }
}

#[derive(Debug)]
enum RequestError {
    Retryable(String),
    Fatal(String),
}

impl RequestError {
    fn into_string(self) -> String {
        match self {
            Self::Retryable(s) | Self::Fatal(s) => s,
        }
    }
}

/// Strip query strings, fragments, and embedded userinfo before placing any URL in an error.
pub(crate) fn redact_url_for_error(url: &str) -> String {
    let before_query = url.split(['?', '#']).next().unwrap_or("").trim();
    let Ok(uri) = before_query.parse::<Uri>() else {
        return "<redacted-url>".to_string();
    };
    let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
        return "<redacted-url>".to_string();
    };
    let host = authority.host();
    let auth = match authority.port_u16() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let path = uri.path();
    format!("{scheme}://{auth}{path}")
}

fn compute_retry_delay(
    attempt: usize,
    base_delay: Duration,
    retry_after: Option<&str>,
    max_retry_after: Duration,
) -> Duration {
    if let Some(raw) = retry_after
        && let Ok(secs) = raw.trim().parse::<u64>()
    {
        return Duration::from_secs(secs).min(max_retry_after);
    }
    let mult = 1u32.checked_shl(attempt.min(6) as u32).unwrap_or(64);
    base_delay.saturating_mul(mult).min(max_retry_after)
}

fn parse_http_proxy(raw: &str) -> Result<Url, String> {
    const INVALID: &str = "invalid HTTP proxy URL";
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(INVALID.into());
    }
    let Some((_, rest)) = raw
        .split_once("://")
        .filter(|(s, _)| s.eq_ignore_ascii_case("http"))
    else {
        return Err(
            "unsupported proxy scheme; expected an HTTP CONNECT proxy URL like http://127.0.0.1:7890"
                .into(),
        );
    };
    // Check the raw authority before URL normalization can erase a path or explicit :80.
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    if authority.contains(['/', '\\', '?', '#']) || host_port.is_empty() || host_port.ends_with(':')
    {
        return Err(INVALID.into());
    }
    let mut proxy = Url::parse(raw).map_err(|_| INVALID)?;
    if proxy.host_str().is_none() || proxy.port() == Some(0) {
        return Err(INVALID.into());
    }
    if !host_port.contains(':') || host_port.ends_with(']') {
        proxy.set_port(Some(8080)).map_err(|_| INVALID)?;
    }
    // reqwest's custom matcher converts the proxy to an HTTP URI, silently skipping invalid ones.
    proxy.as_str().parse::<Uri>().map_err(|_| INVALID)?;
    Ok(proxy)
}

fn host_matches_no_proxy(host: &str, port: u16, no_proxy: &str) -> bool {
    let target = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    for raw_entry in no_proxy.split(',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let (entry_host, entry_port) = if let Some(rest) = entry.strip_prefix('[') {
            match rest.split_once(']') {
                Some((h, tail)) => (
                    h,
                    tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()),
                ),
                None => continue,
            }
        } else if entry.matches(':').count() == 1 {
            let (h, p) = entry.split_once(':').unwrap();
            match p.parse::<u16>() {
                Ok(n) => (h, Some(n)),
                Err(_) => continue,
            }
        } else {
            (entry, None)
        };
        if let Some(ep) = entry_port
            && ep != port
        {
            continue;
        }
        let pat = entry_host
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if target == pat
            || (target.len() > pat.len()
                && target.ends_with(&pat)
                && target.as_bytes()[target.len() - pat.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}

fn proxy_for_url(url: &Url, explicit: Option<&str>) -> Result<Option<Url>, String> {
    if url.scheme() != "https" {
        return Ok(None);
    }
    if let Some(raw) = explicit {
        return parse_http_proxy(raw).map(Some);
    }
    let host = url.host_str().unwrap_or_default();
    let port = url.port().unwrap_or(443);
    if is_loopback_host(host) {
        return Ok(None);
    }
    if let Some(no_proxy) = ["NO_PROXY", "no_proxy"]
        .into_iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
        && host_matches_no_proxy(host, port, &no_proxy)
    {
        return Ok(None);
    }
    let Some(raw) = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .into_iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
    else {
        return Ok(None);
    };
    parse_http_proxy(&raw).map(Some)
}

pub(crate) fn default_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            Arc::new(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
        })
        .clone()
}

pub(crate) fn build_rustls_client_config(
    custom_roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<ClientConfig, String> {
    let roots = if custom_roots.is_empty() {
        default_roots()
    } else {
        let mut roots = RootCertStore::empty();
        for cert in custom_roots {
            roots
                .add(cert.clone())
                .map_err(|err| format!("add custom CA root: {err}"))?;
        }
        Arc::new(roots)
    };
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure TLS versions: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tls)
}

pub(crate) fn build_reqwest_client(
    tls: ClientConfig,
    proxy: Option<reqwest::Proxy>,
    request_timeout: Option<Duration>,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .user_agent(USER_AGENT);
    if let Some(proxy) = proxy {
        builder = builder.proxy(proxy);
    }
    if let Some(timeout) = request_timeout {
        builder = builder.timeout(timeout);
    }
    builder
        .build()
        .map_err(|err| format!("build HTTP client: {}", err.without_url()))
}

fn allow_bearer_for_host(host: &str, allow_loopback: bool) -> bool {
    host.eq_ignore_ascii_case("api.github.com")
        || host.eq_ignore_ascii_case("github.com")
        || (allow_loopback && is_loopback_host(host))
}

fn validate_origin_url(raw: &str) -> Result<Url, RequestError> {
    let url = Url::parse(raw).map_err(|e| RequestError::Fatal(format!("invalid URL: {e}")))?;
    validate_origin(url, raw)
}

fn validate_origin(url: Url, raw: &str) -> Result<Url, RequestError> {
    let raw = raw.trim();
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(RequestError::Fatal(
            "control characters are not allowed in request URLs".into(),
        ));
    }
    // URL parsing discards empty userinfo. Check the original authority as well,
    // including scheme-relative redirects and backslashes accepted by special URLs.
    let authority = raw
        .split_once(':')
        .filter(|(s, _)| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
        .map(|(_, rest)| rest)
        .or_else(|| {
            ["//", "\\\\", "/\\", "\\/"]
                .iter()
                .any(|p| raw.starts_with(p))
                .then_some(raw)
        });
    if !url.username().is_empty()
        || url.password().is_some()
        || authority.is_some_and(|s| {
            s.trim_start_matches(['/', '\\'])
                .split(['/', '\\', '?', '#'])
                .next()
                .unwrap_or_default()
                .contains('@')
        })
    {
        return Err(RequestError::Fatal(
            "userinfo is not allowed in request URLs".into(),
        ));
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if url.host_str().is_some_and(is_loopback_host) => Ok(url),
        _ => Err(RequestError::Fatal(
            "refusing non-HTTPS URL outside loopback".into(),
        )),
    }
}

fn classify_reqwest_error(err: reqwest::Error) -> RequestError {
    use std::error::Error;
    use std::io::ErrorKind;

    let safe = err.url().map(|url| redact_url_for_error(url.as_str()));
    let builder_error = err.is_builder() || err.is_redirect();
    let err = err.without_url();
    let message = match safe {
        Some(url) => format!("{err} for {url}"),
        None => err.to_string(),
    };
    let mut retryable = err.is_timeout();
    let mut source = err.source();
    while let Some(cause) = source {
        if cause.is::<rustls::Error>() {
            return RequestError::Fatal(format!("{message}: TLS handshake failed"));
        }
        // hyper-util's tunnel error type is private. Only expose known constant messages.
        let reason = cause.to_string();
        if matches!(
            reason.as_str(),
            "tunnel error: proxy authorization required"
                | "tunnel error: unsuccessful"
                | "tunnel error: proxy response headers too long"
                | "tunnel error: missing destination host"
        ) {
            return RequestError::Fatal(format!("{message}: {reason}"));
        }
        retryable |=
            reason == "tunnel error: unexpected end of file" || reason.starts_with("dns error");
        if let Some(h) = cause.downcast_ref::<hyper::Error>() {
            retryable |= h.is_incomplete_message()
                || h.is_closed()
                || h.is_canceled()
                || h.is_timeout()
                || h.is_shutdown();
        }
        // Keep looking for fatal TLS errors even after a transient signal.
        // io::Error::source() skips its immediate payload, so visit get_ref() instead.
        source = if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            retryable |= matches!(
                io.kind(),
                ErrorKind::TimedOut
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::Interrupted
                    | ErrorKind::NotConnected
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
            );
            io.get_ref().map(|inner| inner as &(dyn Error + 'static))
        } else {
            cause.source()
        };
    }
    if retryable && !builder_error {
        RequestError::Retryable(message)
    } else {
        RequestError::Fatal(message)
    }
}

impl ReleaseHttpClient {
    pub fn with_timeout(mut self, value: Duration) -> Self {
        self.timeout = value;
        self
    }

    pub fn with_overall_timeout(mut self, value: Duration) -> Self {
        self.overall_timeout = Some(value);
        self
    }

    pub fn with_allow_bearer_on_loopback(mut self, value: bool) -> Self {
        self.allow_bearer_on_loopback = value;
        self
    }

    pub fn with_https_proxy(mut self, value: impl Into<String>) -> Self {
        self.https_proxy = Some(value.into());
        self.client = Arc::new(OnceLock::new());
        self
    }

    pub fn with_max_retries(mut self, value: usize) -> Self {
        self.max_retries = value;
        self
    }

    pub fn with_max_redirects(mut self, value: usize) -> Self {
        self.max_redirects = value;
        self
    }

    pub fn with_retry_base_delay(mut self, value: Duration) -> Self {
        self.retry_base_delay = value;
        self
    }

    pub fn with_max_retry_after(mut self, value: Duration) -> Self {
        self.max_retry_after = value;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_custom_ca_roots(
        mut self,
        value: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Self {
        self.custom_ca_roots = value;
        self.client = Arc::new(OnceLock::new());
        self
    }

    fn pooled_client(&self) -> Result<&reqwest::Client, RequestError> {
        if let Some(client) = self.client.get() {
            return Ok(client);
        }
        let explicit = self.https_proxy.clone();
        let proxy = reqwest::Proxy::custom(move |url| {
            proxy_for_url(url, explicit.as_deref()).ok().flatten()
        });
        #[cfg(test)]
        let roots = self.custom_ca_roots.as_slice();
        #[cfg(not(test))]
        let roots = &[];
        let tls = build_rustls_client_config(roots).map_err(RequestError::Fatal)?;
        let client = build_reqwest_client(tls, Some(proxy), None).map_err(RequestError::Fatal)?;
        Ok(self.client.get_or_init(|| client))
    }

    // Proxy::custom cannot return an error: fail closed before giving reqwest each URL.
    fn validate_proxy_for_url(&self, url: &Url) -> Result<(), RequestError> {
        proxy_for_url(url, self.https_proxy.as_deref())
            .map(|_| ())
            .map_err(RequestError::Fatal)
    }

    fn overall_deadline(&self) -> Instant {
        let budget = match self.overall_timeout {
            Some(d) => d,
            None if self.max_retries == 0 => self.timeout,
            None => self.timeout.saturating_mul(2),
        };
        Instant::now() + budget
    }

    pub async fn get_bytes(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        max_bytes: usize,
    ) -> Result<HttpResponse, String> {
        let (status, body) = self
            .execute_get(url, bearer_token, accept, |resp| {
                read_memory_body(resp, max_bytes)
            })
            .await?;
        Ok(HttpResponse {
            status,
            body: body.unwrap_or_default(),
        })
    }

    /// Publish only complete successful downloads, returning (status, byte count, SHA-256).
    pub async fn download_to_file(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        dest_file: &Path,
        max_bytes: u64,
    ) -> Result<(u16, u64, String), String> {
        let (status, body) = self
            .execute_get(
                url,
                bearer_token,
                Some("application/octet-stream"),
                |resp| stream_file_body(resp, dest_file, max_bytes),
            )
            .await?;
        let (written, sha256) = body.unwrap_or_else(|| (0, hex_lower(&Sha256::digest([]))));
        Ok((status, written, sha256))
    }

    async fn execute_get<T, F: Future<Output = Result<T, RequestError>>>(
        &self,
        raw: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        consume: impl Fn(Response) -> F,
    ) -> Result<(u16, Option<T>), String> {
        let overall_deadline = self.overall_deadline();
        let initial = validate_origin_url(raw).map_err(RequestError::into_string)?;
        let timeout = || {
            format!(
                "HTTP request timed out for {}",
                redact_url_for_error(initial.as_str())
            )
        };
        for attempt in 0..=self.max_retries {
            let now = Instant::now();
            if now >= overall_deadline {
                break;
            }
            let deadline = (now + self.timeout).min(overall_deadline);
            let mut retry_after = None;
            let result = tokio::time::timeout_at(deadline, async {
                let resp = self.send_get(&initial, bearer_token, accept).await?;
                let status = resp.status().as_u16();
                // Never turn a stalled or truncated error page into a transport retry.
                if !resp.status().is_success() {
                    retry_after = resp.headers().get(header::RETRY_AFTER).cloned();
                    return Ok((status, None));
                }
                consume(resp).await.map(|body| (status, Some(body)))
            })
            .await
            .unwrap_or_else(|_| Err(RequestError::Retryable(timeout())));

            if attempt < self.max_retries
                && matches!(result, Ok((502..=504, _)) | Err(RequestError::Retryable(_)))
            {
                let delay = compute_retry_delay(
                    attempt,
                    self.retry_base_delay,
                    retry_after.as_ref().and_then(|v| v.to_str().ok()),
                    self.max_retry_after,
                );
                if Instant::now() + delay < overall_deadline {
                    tokio::time::sleep(delay).await;
                    continue;
                }
            }
            return result.map_err(RequestError::into_string);
        }
        Err(timeout())
    }

    async fn send_get(
        &self,
        initial: &Url,
        bearer_token: Option<&str>,
        accept: Option<&str>,
    ) -> Result<Response, RequestError> {
        let mut url = initial.clone();
        for hop in 0..=self.max_redirects {
            self.validate_proxy_for_url(&url)?;
            let mut request = self
                .pooled_client()?
                .get(url.clone())
                .header(header::ACCEPT_ENCODING, "identity");
            if let Some(value) = accept {
                request = request.header(header::ACCEPT, value);
            }
            if hop == 0
                && allow_bearer_for_host(
                    url.host_str().unwrap_or_default(),
                    self.allow_bearer_on_loopback,
                )
                && let Some(token) = bearer_token.map(str::trim).filter(|t| !t.is_empty())
            {
                request = request.bearer_auth(token);
            }
            let resp = request.send().await.map_err(classify_reqwest_error)?;
            let status = resp.status().as_u16();
            if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                return Ok(resp);
            }
            if hop == self.max_redirects {
                break;
            }
            let location = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    RequestError::Fatal(format!(
                        "HTTP {status} redirect without Location header from {}",
                        redact_url_for_error(url.as_str())
                    ))
                })?;
            let next = url
                .join(location)
                .map_err(|e| RequestError::Fatal(format!("invalid redirect URL: {e}")))?;
            url = validate_origin(next, location)?;
        }
        Err(RequestError::Fatal(format!(
            "too many redirects fetching {}",
            redact_url_for_error(initial.as_str())
        )))
    }
}

async fn read_body(
    mut resp: Response,
    max_bytes: u64,
    mut write: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> Result<u64, RequestError> {
    let mut total = 0u64;
    while let Some(chunk) = resp.chunk().await.map_err(classify_reqwest_error)? {
        if chunk.len() as u64 > max_bytes - total {
            return Err(RequestError::Fatal(format!(
                "response exceeded limit of {max_bytes} bytes"
            )));
        }
        write(&chunk).map_err(|e| RequestError::Fatal(format!("write download chunk: {e}")))?;
        total += chunk.len() as u64;
    }
    Ok(total)
}

async fn read_memory_body(resp: Response, max_bytes: usize) -> Result<Vec<u8>, RequestError> {
    let mut body = Vec::new();
    read_body(resp, max_bytes as u64, |chunk| body.write_all(chunk)).await?;
    Ok(body)
}

struct TempFileGuard {
    path: PathBuf,
    committed: bool,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

async fn stream_file_body(
    resp: Response,
    dest_file: &Path,
    max_bytes: u64,
) -> Result<(u64, String), RequestError> {
    let suffix = crate::config::generate_hex_secret(12).map_err(RequestError::Fatal)?;
    let path = dest_file.with_file_name(format!(".sbm-download-{suffix}.tmp"));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    let file = opts.open(&path).map_err(|e| {
        RequestError::Fatal(format!("create download temp {}: {e}", path.display()))
    })?;
    let mut guard = TempFileGuard {
        path,
        committed: false,
    };
    // Drop the handle before the guard on cancellation, including on Windows.
    let mut file = file;
    let mut hasher = Sha256::new();
    let total = read_body(resp, max_bytes, |chunk| {
        file.write_all(chunk)?;
        hasher.update(chunk);
        Ok(())
    })
    .await?;
    file.flush()
        .map_err(|e| RequestError::Fatal(format!("flush download: {e}")))?;
    drop(file);
    fs::rename(&guard.path, dest_file).map_err(|e| {
        RequestError::Fatal(format!("publish download {}: {e}", dest_file.display()))
    })?;
    guard.committed = true;
    Ok((total, hex_lower(&hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn bearer_host_gating_never_sends_token_to_raw_githubusercontent() {
        assert!(allow_bearer_for_host("api.github.com", false));
        assert!(allow_bearer_for_host("github.com", false));
        assert!(!allow_bearer_for_host("raw.githubusercontent.com", false));
        assert!(!allow_bearer_for_host(
            "objects.githubusercontent.com",
            false
        ));
        assert!(!allow_bearer_for_host("127.0.0.1", false));
        assert!(allow_bearer_for_host("127.0.0.1", true));
    }

    #[test]
    fn refuses_non_https_urls_outside_loopback() {
        assert!(validate_origin_url("http://example.com/file.tar.gz").is_err());
        assert!(validate_origin_url("https://api.github.com/repos/a/b").is_ok());
        assert!(validate_origin_url("http://127.0.0.1:8080/test").is_ok());
    }

    #[test]
    fn rejects_userinfo_and_resolves_redirects() {
        for raw in [
            "https://alice:TOPSECRET@github.com",
            "http://@localhost/",
            "https://:@github.com/",
        ] {
            let err = validate_origin_url(raw).unwrap_err().into_string();
            assert!(err.contains("userinfo"));
            assert!(!err.contains("alice") && !err.contains("TOPSECRET"));
        }
        let base = validate_origin_url("https://github.com/org/releases/a.tar.gz").unwrap();
        for (location, expected) in [
            (
                "//objects.githubusercontent.com/blob/1",
                "https://objects.githubusercontent.com/blob/1",
            ),
            ("/new/path", "https://github.com/new/path"),
            ("b.tar.gz", "https://github.com/org/releases/b.tar.gz"),
            ("../@next", "https://github.com/org/@next"),
        ] {
            assert_eq!(
                validate_origin(base.join(location).unwrap(), location)
                    .unwrap()
                    .as_str(),
                expected
            );
        }
        let tabbed = "https:\t//@github.com/file";
        assert!(validate_origin_url(tabbed).is_err());
        for location in [
            "http://example.com/",
            "//@github.com/",
            r"\\@github.com/",
            tabbed,
        ] {
            assert!(validate_origin(base.join(location).unwrap(), location).is_err());
        }
    }

    #[test]
    fn parses_http_proxy_and_redacts_credentials() {
        for (raw, host, port) in [
            ("http://127.0.0.1:7890", "127.0.0.1", 7890),
            ("http://[::1]:8118/", "[::1]", 8118),
            ("http://[::1]", "[::1]", 8080),
            ("HtTp://proxy.local", "proxy.local", 8080),
            ("http://proxy.local:80/", "proxy.local", 80),
            ("http://alice:p%40ss@proxy.local", "proxy.local", 8080),
        ] {
            let p = parse_http_proxy(raw).unwrap();
            assert_eq!(p.host_str(), Some(host));
            assert_eq!(p.port_or_known_default(), Some(port));
        }
        for raw in [
            "",
            "http://",
            "http://:7890",
            "http://proxy:0",
            "http://proxy:",
            "http://proxy/extra",
            "http://proxy/..",
            "http://proxy?q",
            "http://proxy/#frag",
            " http://proxy",
            "http://pro\txy",
            "http:///proxy",
        ] {
            assert!(parse_http_proxy(raw).is_err(), "{raw:?}");
        }
        for raw in [
            "socks5://alice:hidden@127.0.0.1:1080",
            "https://alice:hidden@localhost",
        ] {
            let err = parse_http_proxy(raw).unwrap_err();
            assert!(
                !err.contains("hidden") && !err.contains("alice") && err.contains("HTTP CONNECT")
            );
        }
    }

    #[test]
    fn matches_no_proxy_rules_accurately() {
        assert!(host_matches_no_proxy("raw.githubusercontent.com", 443, "*"));
        assert!(host_matches_no_proxy(
            "raw.githubusercontent.com",
            443,
            "example.com, .githubusercontent.com"
        ));
        assert!(host_matches_no_proxy(
            "api.github.com",
            443,
            "github.com:443"
        ));
        assert!(!host_matches_no_proxy(
            "api.github.com",
            8443,
            "github.com:443"
        ));
        assert!(!host_matches_no_proxy("notgithub.com", 443, "github.com"));
    }

    #[test]
    fn retry_delay_and_url_redaction_are_strictly_bounded_and_secret_free() {
        let (base, cap) = (Duration::from_secs(1), Duration::from_secs(10));
        for (attempt, hdr, expected) in [
            (0, None, 1),
            (1, None, 2),
            (2, None, 4),
            (4, None, 10),
            (0, Some("0"), 0),
            (0, Some(" 3 "), 3),
            (0, Some("120"), 10),
            (1, Some("Wed, 21 Oct 2015 07:28:00 GMT"), 2),
            (2, Some("-5"), 4),
        ] {
            assert_eq!(
                compute_retry_delay(attempt, base, hdr, cap),
                Duration::from_secs(expected)
            );
        }

        // Sensitive query parameters, fragments, and userinfo must never appear in redacted URLs.
        let secret_url =
            "https://api.64clouds.com/v1/getServiceInfo?veid=123&api_key=TOPSECRET#frag";
        let redacted = redact_url_for_error(secret_url);
        assert_eq!(redacted, "https://api.64clouds.com/v1/getServiceInfo");
        assert!(!redacted.contains("TOPSECRET"));
        assert!(!redacted.contains("veid"));

        let auth_url = "http://alice:TOPSECRET@example.com/path?x=1";
        let err = validate_origin_url(auth_url).unwrap_err().into_string();
        assert!(!err.contains("TOPSECRET"));
        assert!(!err.contains("alice"));

        assert_eq!(redact_url_for_error(auth_url), "http://example.com/path");
    }

    fn test_client() -> ReleaseHttpClient {
        ReleaseHttpClient::default()
            .with_timeout(Duration::from_secs(3))
            .with_retry_base_delay(Duration::from_millis(1))
            .with_max_retries(3)
    }

    async fn read_headers(stream: &mut (impl AsyncRead + Unpin)) -> String {
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") {
            buf.push(stream.read_u8().await.unwrap());
        }
        String::from_utf8(buf).unwrap()
    }

    async fn https_server() -> (
        std::net::SocketAddr,
        CertificateDer<'static>,
        Arc<AtomicUsize>,
    ) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let der = cert.der().clone();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![der.clone()],
                PrivateKeyDer::Pkcs8(signing_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut tls) = acceptor.accept(socket).await {
                    let headers = read_headers(&mut tls).await;
                    assert!(
                        !headers
                            .to_ascii_lowercase()
                            .contains("proxy-authorization:")
                    );
                    tls.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await
                    .unwrap();
                    let _ = tls.shutdown().await;
                }
            }
        });
        (addr, der, hits)
    }

    #[tokio::test]
    async fn untrusted_loopback_certificate_is_fatal_on_first_attempt() {
        let (addr, ca, hits) = https_server().await;
        let url = format!("https://{addr}/?api_key=TOPSECRET");
        let client = test_client();
        let err = client.get_bytes(&url, None, None, 10).await.unwrap_err();
        assert!(err.contains("TLS") && !err.contains("TOPSECRET"), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Changing trust on a clone must not reuse the initialized client.
        let trusted = client.clone().with_custom_ca_roots(vec![ca]);
        assert_eq!(
            trusted
                .get_bytes(&url, None, None, 10)
                .await
                .unwrap()
                .status,
            200
        );
    }

    #[tokio::test]
    async fn authenticated_connect_tunnels_real_https_even_on_loopback() {
        let (target, ca, hits) = https_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let headers = read_headers(&mut socket).await;
            assert!(headers.starts_with(&format!("CONNECT {target} HTTP/1.1\r\n")));
            assert!(
                headers
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case(&format!(
                        "Proxy-Authorization: Basic {}",
                        STANDARD.encode("op:val")
                    )))
            );
            let mut upstream = TcpStream::connect(target).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
        });
        let client = test_client().with_custom_ca_roots(vec![ca]);
        client.pooled_client().unwrap();
        let client = client.with_https_proxy(format!("http://op:val@{proxy}"));
        let resp = client
            .get_bytes(&format!("https://{target}/"), None, None, 10)
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ok");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn connect_rejections_are_fatal_and_secret_free() {
        for (status, reason) in [
            (
                "407 Proxy Authentication Required",
                "proxy authorization required",
            ),
            ("503 Service Unavailable", "unsuccessful"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let count = hits.clone();
            let task = tokio::spawn(async move {
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    count.fetch_add(1, Ordering::SeqCst);
                    assert!(read_headers(&mut socket).await.starts_with("CONNECT "));
                    socket
                        .write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes())
                        .await
                        .unwrap();
                }
            });
            let err = test_client()
                .with_https_proxy(format!("http://alice:secret@{proxy}"))
                .get_bytes("https://127.0.0.1/?key=TOPSECRET", None, None, 10)
                .await
                .unwrap_err();
            assert!(err.contains(reason), "{err}");
            assert!(
                !err.contains("alice") && !err.contains("secret") && !err.contains("TOPSECRET")
            );
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            task.abort();
        }
    }

    #[tokio::test]
    async fn invalid_proxy_fails_closed_on_redirect_to_https() {
        let (target, ca, hits) = https_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(move || async move {
                axum::response::Redirect::temporary(&format!("https://{target}/"))
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let err = test_client()
            .with_custom_ca_roots(vec![ca])
            .with_https_proxy("socks5://alice:secret@localhost")
            .get_bytes(&format!("http://{addr}/"), None, None, 10)
            .await
            .unwrap_err();
        assert!(err.contains("unsupported proxy") && !err.contains("secret"));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn redirect_cannot_inject_basic_auth_or_downgrade_https_policy() {
        use axum::{Router, routing::get};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let app = Router::new()
            .route(
                "/start",
                get(move || async move {
                    (
                        http::StatusCode::FOUND,
                        [(
                            header::LOCATION,
                            format!("http://evil:pw@{addr}/target?secret"),
                        )],
                    )
                }),
            )
            .route(
                "/target",
                get(move || async move {
                    count.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .route(
                "/plain",
                get(|| async {
                    axum::response::Redirect::temporary("http://outside.invalid/?secret")
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        for (path, reason) in [("start", "userinfo"), ("plain", "non-HTTPS")] {
            let err = test_client()
                .get_bytes(&format!("http://{addr}/{path}"), None, None, 10)
                .await
                .unwrap_err();
            assert!(err.contains(reason), "{err}");
            assert!(!err.contains("evil") && !err.contains("pw") && !err.contains("secret"));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn axum_retries_5xx_honors_caps_and_isolates_redirect_bearer_tokens() {
        use axum::Router;
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::get;

        let flaky_hits = Arc::new(AtomicUsize::new(0));
        let always_503_hits = Arc::new(AtomicUsize::new(0));
        let reject_hits = Arc::new(AtomicUsize::new(0));
        let redirect_hits = Arc::new(AtomicUsize::new(0));
        let blob_hits = Arc::new(AtomicUsize::new(0));
        let big_hits = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let fh = Arc::clone(&flaky_hits);
        let ah = Arc::clone(&always_503_hits);
        let rh = Arc::clone(&reject_hits);
        let redh = Arc::clone(&redirect_hits);
        let bh = Arc::clone(&blob_hits);
        let bigh = Arc::clone(&big_hits);

        let app = Router::new()
            .route(
                "/flaky",
                get(move || {
                    let fh = Arc::clone(&fh);
                    async move {
                        match fh.fetch_add(1, Ordering::SeqCst) {
                            0 => (
                                StatusCode::SERVICE_UNAVAILABLE,
                                [(header::RETRY_AFTER, "0")],
                                "busy",
                            )
                                .into_response(),
                            1 => (StatusCode::BAD_GATEWAY, "bad").into_response(),
                            _ => (StatusCode::OK, "recovered").into_response(),
                        }
                    }
                }),
            )
            .route(
                "/always-503",
                get(move || {
                    let ah = Arc::clone(&ah);
                    async move {
                        ah.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::SERVICE_UNAVAILABLE, "still-busy")
                    }
                }),
            )
            .route(
                "/status/{code}",
                get(move |axum::extract::Path(code): axum::extract::Path<u16>| {
                    let rh = Arc::clone(&rh);
                    async move {
                        rh.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::from_u16(code).unwrap(), "rejected")
                    }
                }),
            )
            .route(
                "/asset",
                get(move |headers: HeaderMap| {
                    let redh = Arc::clone(&redh);
                    async move {
                        redh.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(
                            headers
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok()),
                            Some("Bearer secret-tok")
                        );
                        (
                            StatusCode::FOUND,
                            [(header::LOCATION, format!("http://127.0.0.1:{port}/blob"))],
                            "",
                        )
                    }
                }),
            )
            .route(
                "/blob",
                get(move |headers: HeaderMap| {
                    let bh = Arc::clone(&bh);
                    async move {
                        assert!(headers.get(header::AUTHORIZATION).is_none());
                        if bh.fetch_add(1, Ordering::SeqCst) == 0 {
                            (StatusCode::GATEWAY_TIMEOUT, "junk").into_response()
                        } else {
                            (StatusCode::OK, "payload").into_response()
                        }
                    }
                }),
            )
            .route(
                "/big",
                get(move || {
                    let bigh = Arc::clone(&bigh);
                    async move {
                        bigh.fetch_add(1, Ordering::SeqCst);
                        "0123456789abcdef0123456789abcdef"
                    }
                }),
            )
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    "late"
                }),
            );

        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = ReleaseHttpClient::default()
            .with_allow_bearer_on_loopback(true)
            .with_retry_base_delay(Duration::from_millis(1))
            .with_max_retry_after(Duration::from_millis(20));

        // 1. 503 -> 502 -> 200 recovery.
        let ok = client
            .get_bytes(&format!("http://127.0.0.1:{port}/flaky"), None, None, 1024)
            .await
            .unwrap();
        assert_eq!(
            (ok.status, ok.body.as_slice()),
            (200, b"recovered".as_slice())
        );
        assert_eq!(flaky_hits.load(Ordering::SeqCst), 3);

        // 2. Persistent 503 exhausts exact retry budget (1 initial + 3 retries = 4).
        let exhausted = client
            .get_bytes(
                &format!("http://127.0.0.1:{port}/always-503"),
                None,
                None,
                1024,
            )
            .await
            .unwrap();
        assert_eq!(exhausted.status, 503);
        assert_eq!(always_503_hits.load(Ordering::SeqCst), 4);

        // 3. Deterministic 403/404/429/500 never retry (1 hit each).
        for code in [403u16, 404, 429, 500] {
            let r = client
                .get_bytes(
                    &format!("http://127.0.0.1:{port}/status/{code}"),
                    None,
                    None,
                    1024,
                )
                .await
                .unwrap();
            assert_eq!(r.status, code);
            assert!(r.body.is_empty());
        }
        assert_eq!(reject_hits.load(Ordering::SeqCst), 4);

        // 4. Redirect + 504 retry on download_to_file preserves hop-0 bearer boundary.
        let dir = std::env::temp_dir().join(format!("sbm-http-axum-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("bin.tmp");
        let (st, n, sha) = client
            .download_to_file(
                &format!("http://127.0.0.1:{port}/asset"),
                Some("secret-tok"),
                &dest,
                1024,
            )
            .await
            .unwrap();
        assert_eq!((st, n), (200, 7));
        assert_eq!(std::fs::read(&dest).unwrap(), b"payload");
        assert_eq!(sha, hex_lower(&Sha256::digest(b"payload")));
        assert_eq!(redirect_hits.load(Ordering::SeqCst), 2);
        assert_eq!(blob_hits.load(Ordering::SeqCst), 2);

        // 5. max_redirects = 0 rejects redirects cleanly without echoing query secrets.
        let no_redir = client.clone().with_max_redirects(0);
        let redir_err = no_redir
            .get_bytes(
                &format!("http://127.0.0.1:{port}/asset?api_key=TOPSECRET"),
                Some("secret-tok"),
                None,
                1024,
            )
            .await
            .unwrap_err();
        assert!(redir_err.contains("too many redirects"));
        assert!(!redir_err.contains("TOPSECRET"));

        // 6. max_bytes overflow never retries (memory & file).
        assert!(
            client
                .get_bytes(&format!("http://127.0.0.1:{port}/big"), None, None, 8)
                .await
                .unwrap_err()
                .contains("exceeded limit")
        );
        assert!(
            client
                .download_to_file(
                    &format!("http://127.0.0.1:{port}/big"),
                    None,
                    &dir.join("big.bin"),
                    8
                )
                .await
                .unwrap_err()
                .contains("exceeded limit")
        );
        assert_eq!(big_hits.load(Ordering::SeqCst), 2);

        // 7. Timeout error never echoes sensitive query parameters, and overall_timeout caps retries.
        let fast_timeout = client
            .clone()
            .with_timeout(Duration::from_millis(40))
            .with_overall_timeout(Duration::from_millis(60))
            .with_max_retries(0);
        let to_err = fast_timeout
            .get_bytes(
                &format!("http://127.0.0.1:{port}/slow?api_key=TOPSECRET"),
                None,
                None,
                1024,
            )
            .await
            .unwrap_err();
        assert!(to_err.contains("timed out"), "got: {to_err}");
        assert!(!to_err.contains("TOPSECRET"), "leaked secret in: {to_err}");

        let capped_retry = client
            .clone()
            .with_timeout(Duration::from_millis(500))
            .with_overall_timeout(Duration::from_millis(80))
            .with_retry_base_delay(Duration::from_millis(500))
            .with_max_retry_after(Duration::from_secs(1))
            .with_max_retries(3);
        let before = always_503_hits.load(Ordering::SeqCst);
        let t0 = Instant::now();
        let capped = capped_retry
            .get_bytes(
                &format!("http://127.0.0.1:{port}/always-503"),
                None,
                None,
                1024,
            )
            .await
            .unwrap();
        assert_eq!(capped.status, 503);
        assert_eq!(always_503_hits.load(Ordering::SeqCst), before + 1);
        assert!(t0.elapsed() < Duration::from_millis(400));

        let _ = std::fs::remove_dir_all(&dir);
        srv.abort();
    }

    #[tokio::test]
    async fn raw_tcp_malformed_http_response_is_not_retried() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                read_headers(&mut socket).await;
                count.fetch_add(1, Ordering::SeqCst);
                socket.write_all(b"GARBAGE\r\n\r\n").await.unwrap();
            }
        });
        test_client()
            .get_bytes(&url, None, None, 10)
            .await
            .unwrap_err();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn raw_tcp_retries_mid_body_eof_but_not_truncated_403() {
        let client = ReleaseHttpClient::default()
            .with_retry_base_delay(Duration::from_millis(1))
            .with_max_retry_after(Duration::from_millis(20));

        // 1. Mid-body EOF on 200 download_to_file truncates partial bytes and succeeds on retry.
        let eof_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eof_p = eof_l.local_addr().unwrap().port();
        let eof_hits = Arc::new(AtomicUsize::new(0));
        let eof_hits_srv = Arc::clone(&eof_hits);
        let eof_srv = tokio::spawn(async move {
            for attempt in 0..2 {
                let (mut sock, _) = eof_l.accept().await.unwrap();
                eof_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req).await;
                let bytes: &[u8] = if attempt == 0 {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nPART_"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nFULL_BYTES"
                };
                let _ = sock.write_all(bytes).await;
            }
        });
        let dir = std::env::temp_dir().join(format!("sbm-http-tcp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("out.bin");
        fs::write(&dest, "previous contents").unwrap();
        let (st, n, sha) = client
            .download_to_file(&format!("http://127.0.0.1:{eof_p}/f"), None, &dest, 1024)
            .await
            .unwrap();
        assert_eq!((st, n), (200, 10));
        assert_eq!(std::fs::read(&dest).unwrap(), b"FULL_BYTES");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(sha, hex_lower(&Sha256::digest(b"FULL_BYTES")));
        assert_eq!(eof_hits.load(Ordering::SeqCst), 2);
        eof_srv.await.unwrap();

        // 2. Truncated error page on deterministic 403 MUST NOT be reclassified as retryable.
        let f403_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let f403_p = f403_l.local_addr().unwrap().port();
        let f403_hits = Arc::new(AtomicUsize::new(0));
        let f403_hits_srv = Arc::clone(&f403_hits);
        let f403_srv = tokio::spawn(async move {
            let (mut sock, _) = f403_l.accept().await.unwrap();
            f403_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let _ = sock
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 99\r\n\r\npart")
                .await;
        });
        let resp403 = client
            .get_bytes(&format!("http://127.0.0.1:{f403_p}/api"), None, None, 1024)
            .await
            .unwrap();
        assert_eq!(resp403.status, 403);
        assert_eq!(f403_hits.load(Ordering::SeqCst), 1);
        f403_srv.await.unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stalled_403_is_returned_without_reading_or_creating_a_file() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                read_headers(&mut socket).await;
                socket
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 99\r\n\r\npart")
                    .await
                    .unwrap();
                tokio::spawn(async move {
                    let _ = socket.read_u8().await;
                });
            }
        });
        let client = test_client().with_timeout(Duration::from_millis(500));
        let resp = client.get_bytes(&url, None, None, 1).await.unwrap();
        assert_eq!(resp.status, 403);
        assert!(resp.body.is_empty());
        let dest = std::env::temp_dir().join(crate::config::generate_hex_secret(12).unwrap());
        let result = client.download_to_file(&url, None, &dest, 1).await.unwrap();
        assert_eq!(result, (403, 0, hex_lower(&Sha256::digest([]))));
        assert!(!dest.exists());
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cancelling_partial_download_preserves_destination_and_removes_temp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_headers(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\npart")
                .await
                .unwrap();
            let _ = socket.read_u8().await;
        });
        let dir = std::env::temp_dir().join(crate::config::generate_hex_secret(12).unwrap());
        fs::create_dir(&dir).unwrap();
        let dest = dir.join("out.bin");
        fs::write(&dest, "old").unwrap();
        let client = test_client().with_max_retries(0);
        // Cancel only after observing a partial sibling, not just a pending connect.
        tokio::select! {
            result = client.download_to_file(&url, None, &dest, 1024) => panic!("unexpected completion: {result:?}"),
            () = async {
                while fs::read_dir(&dir).unwrap().count() < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } => {}
        }
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
