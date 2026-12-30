//! Minimal direct HTTPS client (`tokio` + `hyper` + `tokio-rustls` + `webpki-roots`)
//! for `sbm release` GitHub API queries, upstream `sing-box` archive downloads,
//! rule-set `.srs` snapshot fetches, and read-only version checks.
//!
//! Security invariants:
//! - Refuses plaintext `http://` except strictly on loopback (`127.0.0.1` / `localhost` / `::1`)
//!   for isolated local integration tests.
//! - `Authorization: Bearer <token>` is ONLY attached for exact allowed GitHub API/web hosts
//!   (`api.github.com`, `github.com`) and is NEVER forwarded across redirects or to
//!   `raw.githubusercontent.com`.
//! - Error messages never echo raw URL query strings, fragments, or embedded userinfo.
//! - Streams large archives directly to disk (`O_NOFOLLOW`, `0o600`) while computing SHA-256.

use sbm_crypto::hex_lower;
use sbm_model::is_loopback_host;
use std::fmt;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::{Method, Request, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

pub const USER_AGENT: &str = "sing-box-manager";
const DEFAULT_MAX_REDIRECTS: usize = 10;
const MAX_CONNECT_HEADER_BYTES: usize = 16 * 1024;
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
    pub timeout: Duration,
    /// Optional overall deadline across all retries (defaults to `2 * timeout` when retries > 0).
    pub overall_timeout: Option<Duration>,
    pub allow_bearer_on_loopback: bool,
    /// Optional explicit HTTP CONNECT proxy URL (overrides `HTTPS_PROXY`/`ALL_PROXY` env vars).
    pub https_proxy: Option<String>,
    /// Maximum retry attempts after an initial transient failure (default: 3 -> up to 4 tries).
    pub max_retries: usize,
    /// Maximum HTTP redirect hops per attempt (default: 10; set to 0 to disable redirects).
    pub max_redirects: usize,
    /// Base delay for exponential backoff (`base * 2^attempt`; default: 1s -> 1s, 2s, 4s).
    pub retry_base_delay: Duration,
    /// Upper bound applied to both `Retry-After` and exponential backoff delays (default: 10s).
    pub max_retry_after: Duration,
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
        }
    }
}

#[derive(Debug)]
pub(crate) enum RequestError {
    Retryable(String),
    Fatal(String),
}

impl RequestError {
    pub(crate) fn into_string(self) -> String {
        match self {
            Self::Retryable(s) | Self::Fatal(s) => s,
        }
    }
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 502..=504)
}

fn is_retryable_tls_io_error(err: &std::io::Error) -> bool {
    if err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some()
    {
        return false;
    }
    matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::Interrupted
    )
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

fn remaining_budget(deadline: Instant, label: &str) -> Result<Duration, RequestError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| RequestError::Retryable(format!("{label} timed out")))
}

pub(crate) struct ConnDriver(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for ConnDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn open_download_file(dest_file: &Path) -> Result<File, RequestError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(dest_file)
            .map_err(|err| {
                RequestError::Fatal(format!(
                    "create download temp {}: {err}",
                    dest_file.display()
                ))
            })
    }
    #[cfg(not(unix))]
    {
        File::create(dest_file).map_err(|err| {
            RequestError::Fatal(format!(
                "create download temp {}: {err}",
                dest_file.display()
            ))
        })
    }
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

#[derive(Clone, PartialEq, Eq)]
struct ParsedProxy {
    host: String,
    port: u16,
    basic_auth: Option<String>,
}

impl fmt::Debug for ParsedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedProxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("has_auth", &self.basic_auth.is_some())
            .finish()
    }
}

fn percent_decode_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("invalid percent-encoding in proxy credentials".to_string());
            }
            let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "invalid percent-encoding in proxy credentials".to_string())?;
            let val = u8::from_str_radix(hex_str, 16)
                .map_err(|_| "invalid percent-encoding in proxy credentials".to_string())?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn parse_http_proxy(raw: &str) -> Result<ParsedProxy, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("invalid HTTP proxy URL".to_string());
    }
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    else {
        return Err(
            "unsupported proxy scheme; expected an HTTP CONNECT proxy URL like http://127.0.0.1:7890"
                .to_string(),
        );
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !path.is_empty() && path != "/" {
        return Err("HTTP proxy URL must not include a path".to_string());
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let (host, port) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let Some((h, tail)) = after_bracket.split_once(']') else {
            return Err("invalid IPv6 host in HTTP proxy URL".to_string());
        };
        let port = if tail.is_empty() {
            8080
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| "invalid port in HTTP proxy URL".to_string())?
        } else {
            return Err("invalid host:port in HTTP proxy URL".to_string());
        };
        (h.to_string(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| "invalid port in HTTP proxy URL".to_string())?;
        (h.to_string(), port)
    } else {
        (hostport.to_string(), 8080)
    };
    if host.is_empty() {
        return Err("missing host in HTTP proxy URL".to_string());
    }
    let basic_auth = match userinfo {
        Some(u) if !u.is_empty() => {
            let decoded = percent_decode_bytes(u)?;
            Some(BASE64_STANDARD.encode(decoded))
        }
        _ => None,
    };
    Ok(ParsedProxy {
        host,
        port,
        basic_auth,
    })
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

fn resolve_env_proxy(host: &str, port: u16) -> Result<Option<ParsedProxy>, String> {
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

async fn connect_via_http_proxy(
    proxy: &ParsedProxy,
    target_host: &str,
    target_port: u16,
    deadline: Instant,
) -> Result<TcpStream, RequestError> {
    if target_host
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(RequestError::Fatal(format!(
            "invalid CONNECT target host: {target_host:?}"
        )));
    }
    let target_authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let connect_budget = remaining_budget(
        deadline,
        &format!("connect to HTTP proxy {}:{}", proxy.host, proxy.port),
    )?;
    let mut stream = tokio::time::timeout(
        connect_budget,
        TcpStream::connect((proxy.host.as_str(), proxy.port)),
    )
    .await
    .map_err(|_| {
        RequestError::Retryable(format!(
            "connect timeout to HTTP proxy {}:{}",
            proxy.host, proxy.port
        ))
    })?
    .map_err(|err| {
        RequestError::Retryable(format!(
            "connect HTTP proxy {}:{}: {err}",
            proxy.host, proxy.port
        ))
    })?;

    let mut req = format!(
        "CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\nUser-Agent: {USER_AGENT}\r\n"
    );
    if let Some(ref auth) = proxy.basic_auth {
        req.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
    }
    req.push_str("\r\n");

    let handshake_budget = remaining_budget(
        deadline,
        &format!("HTTP proxy CONNECT for {target_authority}"),
    )?;
    tokio::time::timeout(handshake_budget, async {
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|err| RequestError::Retryable(format!("write HTTP CONNECT request: {err}")))?;
        stream
            .flush()
            .await
            .map_err(|err| RequestError::Retryable(format!("flush HTTP CONNECT request: {err}")))?;

        // Read strictly up to `\r\n\r\n` one byte at a time so TLS record bytes are never over-read.
        let mut header_buf = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await.map_err(|err| {
                RequestError::Retryable(format!("read HTTP CONNECT response: {err}"))
            })?;
            if n == 0 {
                return Err(RequestError::Retryable(
                    "HTTP proxy closed connection during CONNECT handshake".to_string(),
                ));
            }
            header_buf.push(byte[0]);
            if header_buf.ends_with(b"\r\n\r\n") {
                break;
            }
            if header_buf.len() >= MAX_CONNECT_HEADER_BYTES {
                return Err(RequestError::Fatal(
                    "HTTP proxy CONNECT response headers exceeded 16 KiB limit".to_string(),
                ));
            }
        }
        let header_str = std::str::from_utf8(&header_buf).map_err(|_| {
            RequestError::Fatal("HTTP proxy returned non-UTF-8 CONNECT response".to_string())
        })?;
        let status_line = header_str.lines().next().unwrap_or_default().trim();
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or_default();
        let status_code = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let valid_version = version == "HTTP/1.1" || version == "HTTP/1.0";
        if !valid_version || !(200..300).contains(&status_code) {
            let msg = format!("HTTP proxy CONNECT to {target_authority} failed ({status_line})");
            if valid_version && is_retryable_status(status_code) {
                return Err(RequestError::Retryable(msg));
            }
            return Err(RequestError::Fatal(msg));
        }
        Ok(())
    })
    .await
    .map_err(|_| {
        RequestError::Retryable(format!("HTTP proxy CONNECT timeout for {target_authority}"))
    })??;

    Ok(stream)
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

pub(crate) fn tls_connector(roots: Arc<RootCertStore>) -> Result<TlsConnector, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure TLS versions: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn allow_bearer_for_host(host: &str, allow_loopback: bool) -> bool {
    let lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if lower == "api.github.com" || lower == "github.com" {
        return true;
    }
    allow_loopback && is_loopback_host(&lower)
}

fn parse_url_parts(url: &str) -> Result<(String, String, u16, String, String), String> {
    let safe = redact_url_for_error(url);
    let uri: Uri = url
        .parse()
        .map_err(|err| format!("invalid URL {safe:?}: {err}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| format!("URL missing scheme: {safe:?}"))?
        .to_ascii_lowercase();
    let authority = uri
        .authority()
        .ok_or_else(|| format!("URL missing authority: {safe:?}"))?;
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    match scheme.as_str() {
        "https" => {}
        "http" if is_loopback_host(authority.host()) => {}
        _ => {
            return Err(format!("refusing non-HTTPS URL outside loopback: {safe:?}"));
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
    Ok((scheme, host, port, host_hdr, path_and_query))
}

fn resolve_redirect(base_url: &str, location: &str) -> Result<String, String> {
    let trimmed = location.trim();
    if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        return Ok(trimmed.to_string());
    }
    let (scheme, host, port, _, base_path_query) = parse_url_parts(base_url)?;
    if let Some(rest) = trimmed.strip_prefix("//") {
        return Ok(format!("{scheme}://{rest}"));
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let auth = if port == default_port {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    if trimmed.starts_with('/') {
        return Ok(format!("{scheme}://{auth}{trimmed}"));
    }
    let base_path = base_path_query.split('?').next().unwrap_or("/");
    let base_dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    Ok(format!("{scheme}://{auth}{base_dir}{trimmed}"))
}

enum SinkTarget<'a> {
    Memory,
    File(&'a Path),
}

enum SinkOutput {
    Memory(Vec<u8>),
    File { written: u64, sha256: String },
}

struct HopOutcome {
    status: u16,
    location: Option<String>,
    retry_after: Option<String>,
    output: SinkOutput,
}

impl ReleaseHttpClient {
    fn overall_deadline(&self) -> Instant {
        let budget = match self.overall_timeout {
            Some(d) => d,
            None if self.max_retries == 0 => self.timeout,
            None => self.timeout.saturating_mul(2),
        };
        Instant::now() + budget
    }

    /// Fetch a URL into memory (following bounded redirects; bearer token strictly host-gated;
    /// retries transient HTTP `502`/`503`/`504` and transport errors with bounded backoff).
    pub async fn get_bytes(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        max_bytes: usize,
    ) -> Result<HttpResponse, String> {
        let (status, output) = self
            .execute_get(
                url,
                bearer_token,
                accept,
                max_bytes as u64,
                SinkTarget::Memory,
            )
            .await?;
        let SinkOutput::Memory(body) = output else {
            unreachable!("memory sink produces memory output")
        };
        Ok(HttpResponse { status, body })
    }

    /// Stream a URL straight to `dest_file`, returning `(status, bytes_written, sha256_hex)`.
    /// Retries transient HTTP `502`/`503`/`504` and transport errors with bounded backoff,
    /// opening `dest_file` with `O_NOFOLLOW` + `0o600` on Unix and truncating cleanly on retry.
    pub async fn download_to_file(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        dest_file: &Path,
        max_bytes: u64,
    ) -> Result<(u16, u64, String), String> {
        let (status, output) = self
            .execute_get(
                url,
                bearer_token,
                Some("application/octet-stream"),
                max_bytes,
                SinkTarget::File(dest_file),
            )
            .await?;
        let SinkOutput::File { written, sha256 } = output else {
            unreachable!("file sink produces file output")
        };
        Ok((status, written, sha256))
    }

    async fn execute_get(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        max_bytes: u64,
        target: SinkTarget<'_>,
    ) -> Result<(u16, SinkOutput), String> {
        let overall_deadline = self.overall_deadline();
        for attempt in 0..=self.max_retries {
            let attempt_deadline = (Instant::now() + self.timeout).min(overall_deadline);
            let outcome = self
                .execute_get_once(
                    url,
                    bearer_token,
                    accept,
                    max_bytes,
                    &target,
                    attempt_deadline,
                )
                .await;
            match outcome {
                Ok(hop) => {
                    if is_retryable_status(hop.status) && attempt < self.max_retries {
                        let delay = compute_retry_delay(
                            attempt,
                            self.retry_base_delay,
                            hop.retry_after.as_deref(),
                            self.max_retry_after,
                        );
                        if Instant::now() + delay >= overall_deadline {
                            return Ok((hop.status, hop.output));
                        }
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok((hop.status, hop.output));
                }
                Err(RequestError::Retryable(msg)) if attempt < self.max_retries => {
                    let delay = compute_retry_delay(
                        attempt,
                        self.retry_base_delay,
                        None,
                        self.max_retry_after,
                    );
                    if Instant::now() + delay >= overall_deadline {
                        return Err(msg);
                    }
                    tokio::time::sleep(delay).await;
                    continue;
                }
                Err(err) => return Err(err.into_string()),
            }
        }
        unreachable!("retry loop always returns on final attempt")
    }

    async fn execute_get_once(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        max_bytes: u64,
        target: &SinkTarget<'_>,
        deadline: Instant,
    ) -> Result<HopOutcome, RequestError> {
        let mut current_url = url.to_string();
        for hop in 0..=self.max_redirects {
            let outcome = self
                .single_request(
                    &current_url,
                    if hop == 0 { bearer_token } else { None },
                    accept,
                    max_bytes,
                    target,
                    deadline,
                )
                .await?;
            if matches!(outcome.status, 301 | 302 | 303 | 307 | 308) {
                let loc = outcome.location.ok_or_else(|| {
                    RequestError::Fatal(format!(
                        "HTTP {} redirect without Location header from {}",
                        outcome.status,
                        redact_url_for_error(&current_url)
                    ))
                })?;
                if hop == self.max_redirects {
                    return Err(RequestError::Fatal(format!(
                        "too many redirects fetching {}",
                        redact_url_for_error(url)
                    )));
                }
                current_url = resolve_redirect(&current_url, &loc).map_err(RequestError::Fatal)?;
                continue;
            }
            return Ok(outcome);
        }
        Err(RequestError::Fatal(format!(
            "too many redirects fetching {}",
            redact_url_for_error(url)
        )))
    }

    async fn single_request(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        max_bytes: u64,
        target: &SinkTarget<'_>,
        deadline: Instant,
    ) -> Result<HopOutcome, RequestError> {
        let safe_url = redact_url_for_error(url);
        let (scheme, host, port, host_hdr, path_and_query) =
            parse_url_parts(url).map_err(RequestError::Fatal)?;
        let token_to_send = bearer_token.map(str::trim).filter(|t| {
            !t.is_empty() && allow_bearer_for_host(&host, self.allow_bearer_on_loopback)
        });

        let proxy = if scheme == "https" {
            match self.https_proxy.as_deref() {
                Some(raw) => Some(parse_http_proxy(raw).map_err(RequestError::Fatal)?),
                None => resolve_env_proxy(&host, port).map_err(RequestError::Fatal)?,
            }
        } else {
            None
        };

        let tcp = match proxy {
            Some(ref p) => connect_via_http_proxy(p, &host, port, deadline).await?,
            None => connect_direct(&host, port, deadline).await?,
        };

        let connector = if scheme == "https" {
            Some(tls_connector(default_roots()).map_err(RequestError::Fatal)?)
        } else {
            None
        };
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(path_and_query)
            .header(header::HOST, host_hdr)
            .header(header::USER_AGENT, USER_AGENT)
            .header(header::CONNECTION, "close")
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(acc) = accept {
            req = req.header(header::ACCEPT, acc);
        }
        if let Some(token) = token_to_send {
            req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let req = req
            .body(Full::new(Bytes::new()))
            .map_err(|err| RequestError::Fatal(format!("build HTTP request: {err}")))?;

        tokio::time::timeout_at(deadline, async {
            let (resp, _driver) = send_http1(tcp, connector.as_ref(), &host, port, req).await?;
            read_release_response(resp, max_bytes, target).await
        })
        .await
        .map_err(|_| RequestError::Retryable(format!("HTTP request timed out for {safe_url}")))?
    }
}

pub(crate) async fn connect_direct(
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<TcpStream, RequestError> {
    tokio::time::timeout_at(deadline, TcpStream::connect((host, port)))
        .await
        .map_err(|_| RequestError::Retryable(format!("connect timeout to {host}:{port}")))?
        .map_err(|err| RequestError::Retryable(format!("connect {host}:{port}: {err}")))
}

type IncomingResponse = http::Response<hyper::body::Incoming>;

/// One exchange on an already dialed socket. The caller's deadline must cover
/// this future and the body read; retain the driver through the last frame.
pub(crate) async fn send_http1(
    tcp: TcpStream,
    connector: Option<&TlsConnector>,
    host: &str,
    port: u16,
    req: Request<Full<Bytes>>,
) -> Result<(IncomingResponse, ConnDriver), RequestError> {
    if let Some(connector) = connector {
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| RequestError::Fatal(format!("invalid TLS server name: {host}")))?;
        let tls = connector.connect(server_name, tcp).await.map_err(|err| {
            let msg = format!("TLS handshake with {host}:{port}: {err}");
            if is_retryable_tls_io_error(&err) {
                RequestError::Retryable(msg)
            } else {
                RequestError::Fatal(msg)
            }
        })?;
        exchange(tls, req).await
    } else {
        exchange(tcp, req).await
    }
}

async fn exchange<T>(
    io: T,
    req: Request<Full<Bytes>>,
) -> Result<(IncomingResponse, ConnDriver), RequestError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(TokioIo::new(io))
        .await
        .map_err(|err| RequestError::Retryable(format!("HTTP handshake: {err}")))?;
    let driver = ConnDriver(tokio::spawn(async move {
        let _ = conn.await;
    }));
    let resp = sender
        .send_request(req)
        .await
        .map_err(|err| RequestError::Retryable(format!("HTTP request failed: {err}")))?;
    Ok((resp, driver))
}

async fn read_release_response(
    resp: IncomingResponse,
    max_bytes: u64,
    target: &SinkTarget<'_>,
) -> Result<HopOutcome, RequestError> {
    let status = resp.status().as_u16();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let retry_after = resp
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let empty_output = || match target {
        SinkTarget::Memory => SinkOutput::Memory(Vec::new()),
        SinkTarget::File(_) => SinkOutput::File {
            written: 0,
            sha256: hex_lower(&Sha256::digest([])),
        },
    };

    // Classify status BEFORE reading the body: redirects and retryable 5xx do not
    // need body buffering (nor writing junk to `dest_file`), and deterministic rejections
    // (4xx / 500) must never be reclassified as retryable on a truncated error page.
    if matches!(status, 301 | 302 | 303 | 307 | 308) || is_retryable_status(status) {
        return Ok(HopOutcome {
            status,
            location,
            retry_after,
            output: empty_output(),
        });
    }

    let is_success = (200..300).contains(&status);
    let mut body = resp.into_body();
    let mut total: u64 = 0;

    let output = match target {
        SinkTarget::Memory => {
            let mut buf = Vec::new();
            while let Some(frame) = body.frame().await {
                let frame = match frame {
                    Ok(f) => f,
                    Err(_) if !is_success => break,
                    Err(err) => {
                        return Err(RequestError::Retryable(format!("read HTTP body: {err}")));
                    }
                };
                if let Ok(chunk) = frame.into_data() {
                    total = total.saturating_add(chunk.len() as u64);
                    if total > max_bytes {
                        if !is_success {
                            break;
                        }
                        return Err(RequestError::Fatal(format!(
                            "response exceeded limit of {max_bytes} bytes"
                        )));
                    }
                    buf.extend_from_slice(&chunk);
                }
            }
            SinkOutput::Memory(buf)
        }
        SinkTarget::File(dest_file) => {
            if !is_success {
                return Ok(HopOutcome {
                    status,
                    location,
                    retry_after,
                    output: empty_output(),
                });
            }
            let mut file = open_download_file(dest_file)?;
            let mut hasher = Sha256::new();
            let write_res: Result<(), RequestError> = async {
                while let Some(frame) = body.frame().await {
                    let frame = frame
                        .map_err(|err| RequestError::Retryable(format!("read HTTP body: {err}")))?;
                    if let Ok(chunk) = frame.into_data() {
                        total = total.saturating_add(chunk.len() as u64);
                        if total > max_bytes {
                            return Err(RequestError::Fatal(format!(
                                "response exceeded limit of {max_bytes} bytes"
                            )));
                        }
                        file.write_all(&chunk).map_err(|err| {
                            RequestError::Fatal(format!("write download chunk: {err}"))
                        })?;
                        hasher.update(&chunk);
                    }
                }
                file.flush().map_err(|err| {
                    RequestError::Fatal(format!(
                        "flush download temp {}: {err}",
                        dest_file.display()
                    ))
                })?;
                Ok(())
            }
            .await;
            drop(file);
            if let Err(err) = write_res {
                let _ = std::fs::remove_file(dest_file);
                return Err(err);
            }
            SinkOutput::File {
                written: total,
                sha256: hex_lower(&hasher.finalize()),
            }
        }
    };

    Ok(HopOutcome {
        status,
        location,
        retry_after,
        output,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(parse_url_parts("http://example.com/file.tar.gz").is_err());
        assert!(parse_url_parts("https://api.github.com/repos/a/b").is_ok());
        assert!(parse_url_parts("http://127.0.0.1:8080/test").is_ok());
    }

    #[test]
    fn resolves_scheme_root_and_relative_redirects() {
        assert_eq!(
            resolve_redirect(
                "https://github.com/org/repo/releases/download/v1/a.tar.gz",
                "//objects.githubusercontent.com/blob/1"
            )
            .unwrap(),
            "https://objects.githubusercontent.com/blob/1"
        );
        assert_eq!(
            resolve_redirect(
                "https://github.com/org/repo/releases/download/v1/a.tar.gz",
                "/new/path"
            )
            .unwrap(),
            "https://github.com/new/path"
        );
        assert_eq!(
            resolve_redirect(
                "https://github.com/org/repo/releases/download/v1/a.tar.gz",
                "b.tar.gz"
            )
            .unwrap(),
            "https://github.com/org/repo/releases/download/v1/b.tar.gz"
        );
    }

    #[test]
    fn parses_http_proxy_and_redacts_credentials() {
        let p = parse_http_proxy("http://127.0.0.1:7890").unwrap();
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 7890);
        assert!(p.basic_auth.is_none());

        let v6 = parse_http_proxy("http://[::1]:8118/").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8118);

        let auth = parse_http_proxy("http://alice:p%40ss@proxy.local:8080").unwrap();
        assert_eq!(auth.host, "proxy.local");
        assert_eq!(auth.port, 8080);
        assert_eq!(
            auth.basic_auth.as_deref(),
            Some(BASE64_STANDARD.encode("alice:p@ss").as_str())
        );
        let dbg = format!("{auth:?}");
        assert!(!dbg.contains("p@ss") && !dbg.contains("alice"));

        let err = parse_http_proxy("socks5://alice:hidden@127.0.0.1:1080").unwrap_err();
        assert!(!err.contains("hidden") && err.contains("HTTP CONNECT"));
        assert!(parse_http_proxy("http://127.0.0.1:7890/extra").is_err());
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

    #[tokio::test]
    async fn http_connect_tunnel_handles_success_auth_and_rejection() {
        use tokio::net::TcpListener;

        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let target_task = tokio::spawn(async move {
            let (mut sock, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            sock.write_all(b"pong").await.unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            let text = String::from_utf8(req).unwrap();
            assert!(text.starts_with(&format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n")));
            assert!(text.contains(&format!(
                "Proxy-Authorization: Basic {}\r\n",
                BASE64_STANDARD.encode("op:val")
            )));
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut upstream = TcpStream::connect(("127.0.0.1", target_port))
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let proxy = parse_http_proxy(&format!("http://op:val@127.0.0.1:{proxy_port}")).unwrap();
        let mut tunneled = connect_via_http_proxy(
            &proxy,
            "127.0.0.1",
            target_port,
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap();
        tunneled.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        tunneled.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        drop(tunneled);
        target_task.await.unwrap();
        proxy_task.await.unwrap();

        // Non-200 rejection.
        let reject_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reject_port = reject_listener.local_addr().unwrap().port();
        let reject_task = tokio::spawn(async move {
            let (mut client, _) = reject_listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .unwrap();
        });
        let bad_proxy = parse_http_proxy(&format!("http://127.0.0.1:{reject_port}")).unwrap();
        let err = connect_via_http_proxy(
            &bad_proxy,
            "127.0.0.1",
            443,
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .unwrap_err()
        .into_string();
        assert!(err.contains("407"));
        reject_task.await.unwrap();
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
        let err = parse_url_parts(auth_url).unwrap_err();
        assert!(!err.contains("TOPSECRET"));
        assert!(!err.contains("alice"));

        // TLS error classification: raw transport EOF is retryable; any rustls::Error is fatal.
        assert!(is_retryable_tls_io_error(&std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "eof",
        )));
        assert!(!is_retryable_tls_io_error(&std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
        )));
    }

    #[tokio::test]
    async fn axum_retries_5xx_honors_caps_and_isolates_redirect_bearer_tokens() {
        use axum::Router;
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::get;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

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

        let client = ReleaseHttpClient {
            allow_bearer_on_loopback: true,
            retry_base_delay: Duration::from_millis(1),
            max_retry_after: Duration::from_millis(20),
            ..ReleaseHttpClient::default()
        };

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

        // 3. Deterministic 403/404/429 never retry (1 hit each).
        for code in [403u16, 404, 429] {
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
        }
        assert_eq!(reject_hits.load(Ordering::SeqCst), 3);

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
        let no_redir = ReleaseHttpClient {
            max_redirects: 0,
            ..client.clone()
        };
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
        let fast_timeout = ReleaseHttpClient {
            timeout: Duration::from_millis(40),
            overall_timeout: Some(Duration::from_millis(60)),
            max_retries: 0,
            ..client.clone()
        };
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

        let capped_retry = ReleaseHttpClient {
            timeout: Duration::from_millis(500),
            overall_timeout: Some(Duration::from_millis(80)),
            retry_base_delay: Duration::from_millis(500),
            max_retry_after: Duration::from_secs(1),
            max_retries: 3,
            ..client.clone()
        };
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
    async fn raw_tcp_handles_mid_body_eof_403_truncation_and_proxy_407() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let client = ReleaseHttpClient {
            retry_base_delay: Duration::from_millis(1),
            max_retry_after: Duration::from_millis(20),
            ..ReleaseHttpClient::default()
        };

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
        let (st, n, sha) = client
            .download_to_file(&format!("http://127.0.0.1:{eof_p}/f"), None, &dest, 1024)
            .await
            .unwrap();
        assert_eq!((st, n), (200, 10));
        assert_eq!(std::fs::read(&dest).unwrap(), b"FULL_BYTES");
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

        // 3. Proxy 407 MUST NOT retry through get_bytes.
        let p407_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p407_p = p407_l.local_addr().unwrap().port();
        let p407_hits = Arc::new(AtomicUsize::new(0));
        let p407_hits_srv = Arc::clone(&p407_hits);
        let p407_srv = tokio::spawn(async move {
            let (mut sock, _) = p407_l.accept().await.unwrap();
            p407_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") && sock.read_exact(&mut b).await.is_ok() {
                req.push(b[0]);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await;
        });
        let proxied = ReleaseHttpClient {
            https_proxy: Some(format!("http://127.0.0.1:{p407_p}")),
            ..client
        };
        assert!(
            proxied
                .get_bytes("https://api.github.com/repos/a/b", None, None, 1024)
                .await
                .unwrap_err()
                .contains("407")
        );
        assert_eq!(p407_hits.load(Ordering::SeqCst), 1);
        p407_srv.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
