//! Minimal direct HTTPS client (`tokio` + `hyper` + `tokio-rustls` + `webpki-roots`)
//! for `sbm release` GitHub API queries, upstream `sing-box` archive downloads, and
//! rule-set `.srs` snapshot fetches.
//!
//! Security invariants:
//! - Refuses plaintext `http://` except strictly on loopback (`127.0.0.1` / `localhost` / `::1`)
//!   for isolated local integration tests.
//! - `Authorization: Bearer <token>` is ONLY attached for exact allowed GitHub API/web hosts
//!   (`api.github.com`, `github.com`) and is NEVER forwarded across redirects or to
//!   `raw.githubusercontent.com`.
//! - Streams large archives directly to disk while computing SHA-256 incrementally.

use std::fmt;
use std::fs::File;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::{Method, Request, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub const USER_AGENT: &str = "sing-box-manager";
const MAX_REDIRECTS: usize = 10;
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

/// Direct or HTTP-CONNECT-proxied HTTP(S) client for release builds and `sbm upgrade`.
#[derive(Clone)]
pub struct ReleaseHttpClient {
    pub timeout: Duration,
    pub allow_bearer_on_loopback: bool,
    /// Optional explicit HTTP CONNECT proxy URL (overrides `HTTPS_PROXY`/`ALL_PROXY` env vars).
    pub https_proxy: Option<String>,
    /// Maximum retry attempts after an initial transient failure (default: 3 -> up to 4 tries).
    pub max_retries: usize,
    /// Base delay for exponential backoff (`base * 2^attempt`; default: 1s -> 1s, 2s, 4s).
    pub retry_base_delay: Duration,
    /// Upper bound applied to both `Retry-After` and exponential backoff delays (default: 10s).
    pub max_retry_after: Duration,
}

impl Default for ReleaseHttpClient {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            allow_bearer_on_loopback: false,
            https_proxy: None,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_retry_after: DEFAULT_MAX_RETRY_AFTER,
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

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 502..=504)
}

fn is_fatal_tls_error(err: &std::io::Error) -> bool {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|tls_err| {
            matches!(
                tls_err,
                rustls::Error::InvalidCertificate(_)
                    | rustls::Error::InvalidCertRevocationList(_)
                    | rustls::Error::InvalidMessage(_)
                    | rustls::Error::InappropriateMessage { .. }
                    | rustls::Error::InappropriateHandshakeMessage { .. }
                    | rustls::Error::PeerIncompatible(_)
                    | rustls::Error::PeerMisbehaved(_)
                    | rustls::Error::UnsupportedNameType
                    | rustls::Error::NoApplicationProtocol
            )
        })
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
    timeout: Duration,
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
    let mut stream = tokio::time::timeout(
        timeout,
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

    tokio::time::timeout(timeout, async {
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

fn tls_connector() -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure TLS versions: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost")
        || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn allow_bearer_for_host(host: &str, allow_loopback: bool) -> bool {
    let lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if lower == "api.github.com" || lower == "github.com" {
        return true;
    }
    allow_loopback && is_loopback_host(&lower)
}

fn parse_url_parts(url: &str) -> Result<(String, String, u16, String, String), String> {
    let uri: Uri = url
        .parse()
        .map_err(|err| format!("invalid URL {url:?}: {err}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| format!("URL missing scheme: {url:?}"))?
        .to_ascii_lowercase();
    let authority = uri
        .authority()
        .ok_or_else(|| format!("URL missing authority: {url:?}"))?;
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    match scheme.as_str() {
        "https" => {}
        "http" if is_loopback_host(&host) => {}
        _ => {
            return Err(format!("refusing non-HTTPS URL outside loopback: {url:?}"));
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
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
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

enum BodySink<'a> {
    Memory {
        buf: &'a mut Vec<u8>,
    },
    File {
        file: &'a mut File,
        hasher: &'a mut Sha256,
        written: &'a mut u64,
    },
}

struct SingleResponseMeta {
    status: u16,
    location: Option<String>,
    retry_after: Option<String>,
}

impl ReleaseHttpClient {
    /// Fetch a URL into memory (following bounded redirects; bearer token strictly host-gated;
    /// retries transient HTTP `502`/`503`/`504` and transport errors with bounded backoff).
    pub async fn get_bytes(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        max_bytes: usize,
    ) -> Result<HttpResponse, String> {
        for attempt in 0..=self.max_retries {
            match self
                .get_bytes_once(url, bearer_token, accept, max_bytes)
                .await
            {
                Ok((resp, retry_after)) => {
                    if is_retryable_status(resp.status) && attempt < self.max_retries {
                        let delay = compute_retry_delay(
                            attempt,
                            self.retry_base_delay,
                            retry_after.as_deref(),
                            self.max_retry_after,
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok(resp);
                }
                Err(RequestError::Retryable(_)) if attempt < self.max_retries => {
                    let delay = compute_retry_delay(
                        attempt,
                        self.retry_base_delay,
                        None,
                        self.max_retry_after,
                    );
                    tokio::time::sleep(delay).await;
                    continue;
                }
                Err(err) => return Err(err.into_string()),
            }
        }
        unreachable!("retry loop always returns on final attempt")
    }

    async fn get_bytes_once(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        max_bytes: usize,
    ) -> Result<(HttpResponse, Option<String>), RequestError> {
        let mut current_url = url.to_string();
        for hop in 0..=MAX_REDIRECTS {
            let mut body = Vec::new();
            let meta = self
                .single_request(
                    &current_url,
                    if hop == 0 { bearer_token } else { None },
                    accept,
                    max_bytes as u64,
                    BodySink::Memory { buf: &mut body },
                )
                .await?;
            if matches!(meta.status, 301 | 302 | 303 | 307 | 308) {
                let loc = meta.location.ok_or_else(|| {
                    RequestError::Fatal(format!(
                        "HTTP {} redirect without Location header from {current_url}",
                        meta.status
                    ))
                })?;
                if hop == MAX_REDIRECTS {
                    return Err(RequestError::Fatal(format!(
                        "too many redirects fetching {url}"
                    )));
                }
                current_url = resolve_redirect(&current_url, &loc).map_err(RequestError::Fatal)?;
                continue;
            }
            return Ok((
                HttpResponse {
                    status: meta.status,
                    body,
                },
                meta.retry_after,
            ));
        }
        Err(RequestError::Fatal(format!(
            "too many redirects fetching {url}"
        )))
    }

    /// Stream a URL straight to `dest_file`, returning `(status, bytes_written, sha256_hex)`.
    /// Retries transient HTTP `502`/`503`/`504` and transport errors with bounded backoff,
    /// truncating `dest_file` cleanly on each attempt.
    pub async fn download_to_file(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        dest_file: &Path,
        max_bytes: u64,
    ) -> Result<(u16, u64, String), String> {
        for attempt in 0..=self.max_retries {
            match self
                .download_to_file_once(url, bearer_token, dest_file, max_bytes)
                .await
            {
                Ok((result, retry_after)) => {
                    if is_retryable_status(result.0) && attempt < self.max_retries {
                        let delay = compute_retry_delay(
                            attempt,
                            self.retry_base_delay,
                            retry_after.as_deref(),
                            self.max_retry_after,
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok(result);
                }
                Err(RequestError::Retryable(_)) if attempt < self.max_retries => {
                    let delay = compute_retry_delay(
                        attempt,
                        self.retry_base_delay,
                        None,
                        self.max_retry_after,
                    );
                    tokio::time::sleep(delay).await;
                    continue;
                }
                Err(err) => return Err(err.into_string()),
            }
        }
        unreachable!("retry loop always returns on final attempt")
    }

    async fn download_to_file_once(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        dest_file: &Path,
        max_bytes: u64,
    ) -> Result<((u16, u64, String), Option<String>), RequestError> {
        let mut current_url = url.to_string();
        for hop in 0..=MAX_REDIRECTS {
            let mut file = open_download_file(dest_file)?;
            let mut hasher = Sha256::new();
            let mut written: u64 = 0;
            let meta = self
                .single_request(
                    &current_url,
                    if hop == 0 { bearer_token } else { None },
                    Some("application/octet-stream"),
                    max_bytes,
                    BodySink::File {
                        file: &mut file,
                        hasher: &mut hasher,
                        written: &mut written,
                    },
                )
                .await?;
            file.flush().map_err(|err| {
                RequestError::Fatal(format!(
                    "flush download temp {}: {err}",
                    dest_file.display()
                ))
            })?;
            if matches!(meta.status, 301 | 302 | 303 | 307 | 308) {
                let loc = meta.location.ok_or_else(|| {
                    RequestError::Fatal(format!(
                        "HTTP {} redirect without Location header from {current_url}",
                        meta.status
                    ))
                })?;
                if hop == MAX_REDIRECTS {
                    return Err(RequestError::Fatal(format!(
                        "too many redirects downloading {url}"
                    )));
                }
                current_url = resolve_redirect(&current_url, &loc).map_err(RequestError::Fatal)?;
                continue;
            }
            let digest = hex_lower(&hasher.finalize());
            return Ok(((meta.status, written, digest), meta.retry_after));
        }
        Err(RequestError::Fatal(format!(
            "too many redirects downloading {url}"
        )))
    }

    async fn single_request(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        max_bytes: u64,
        sink: BodySink<'_>,
    ) -> Result<SingleResponseMeta, RequestError> {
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
            Some(ref p) => connect_via_http_proxy(p, &host, port, self.timeout).await?,
            None => tokio::time::timeout(self.timeout, TcpStream::connect((host.as_str(), port)))
                .await
                .map_err(|_| RequestError::Retryable(format!("connect timeout to {host}:{port}")))?
                .map_err(|err| RequestError::Retryable(format!("connect {host}:{port}: {err}")))?,
        };

        if scheme == "https" {
            let connector = tls_connector().map_err(RequestError::Fatal)?;
            let server_name = ServerName::try_from(host.clone())
                .map_err(|_| RequestError::Fatal(format!("invalid TLS server name: {host}")))?;
            let tls = tokio::time::timeout(self.timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| {
                    RequestError::Retryable(format!("TLS handshake timeout with {host}:{port}"))
                })?
                .map_err(|err| {
                    let msg = format!("TLS handshake with {host}:{port}: {err}");
                    if is_fatal_tls_error(&err) {
                        RequestError::Fatal(msg)
                    } else {
                        RequestError::Retryable(msg)
                    }
                })?;
            tokio::time::timeout(
                self.timeout,
                send_http1(
                    TokioIo::new(tls),
                    &path_and_query,
                    &host_hdr,
                    token_to_send,
                    accept,
                    max_bytes,
                    sink,
                ),
            )
            .await
            .map_err(|_| RequestError::Retryable(format!("HTTP request timed out for {url}")))?
        } else {
            tokio::time::timeout(
                self.timeout,
                send_http1(
                    TokioIo::new(tcp),
                    &path_and_query,
                    &host_hdr,
                    token_to_send,
                    accept,
                    max_bytes,
                    sink,
                ),
            )
            .await
            .map_err(|_| RequestError::Retryable(format!("HTTP request timed out for {url}")))?
        }
    }
}

async fn send_http1<T>(
    io: TokioIo<T>,
    path_and_query: &str,
    host_hdr: &str,
    bearer_token: Option<&str>,
    accept: Option<&str>,
    max_bytes: u64,
    mut sink: BodySink<'_>,
) -> Result<SingleResponseMeta, RequestError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io)
        .await
        .map_err(|err| RequestError::Retryable(format!("HTTP handshake: {err}")))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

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
    if let Some(token) = bearer_token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let req = req
        .body(Empty::<Bytes>::new())
        .map_err(|err| RequestError::Fatal(format!("build HTTP request: {err}")))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|err| RequestError::Retryable(format!("HTTP request failed: {err}")))?;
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

    let mut body = resp.into_body();
    let mut total: u64 = 0;
    while let Some(frame) = body.frame().await {
        let frame =
            frame.map_err(|err| RequestError::Retryable(format!("read HTTP body: {err}")))?;
        if let Ok(chunk) = frame.into_data() {
            total = total.saturating_add(chunk.len() as u64);
            if total > max_bytes {
                conn_task.abort();
                return Err(RequestError::Fatal(format!(
                    "response exceeded limit of {max_bytes} bytes"
                )));
            }
            match &mut sink {
                BodySink::Memory { buf } => buf.extend_from_slice(&chunk),
                BodySink::File {
                    file,
                    hasher,
                    written,
                } => {
                    file.write_all(&chunk).map_err(|err| {
                        RequestError::Fatal(format!("write download chunk: {err}"))
                    })?;
                    hasher.update(&chunk);
                    **written = total;
                }
            }
        }
    }
    let _ = conn_task.await;
    Ok(SingleResponseMeta {
        status,
        location,
        retry_after,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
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
        let mut tunneled =
            connect_via_http_proxy(&proxy, "127.0.0.1", target_port, Duration::from_secs(5))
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
        let err = connect_via_http_proxy(&bad_proxy, "127.0.0.1", 443, Duration::from_secs(5))
            .await
            .unwrap_err()
            .into_string();
        assert!(err.contains("407"));
        reject_task.await.unwrap();
    }

    #[test]
    fn compute_retry_delay_uses_exponential_backoff_and_bounded_retry_after() {
        let base = Duration::from_secs(1);
        let cap = Duration::from_secs(10);
        assert_eq!(
            compute_retry_delay(0, base, None, cap),
            Duration::from_secs(1)
        );
        assert_eq!(
            compute_retry_delay(1, base, None, cap),
            Duration::from_secs(2)
        );
        assert_eq!(
            compute_retry_delay(2, base, None, cap),
            Duration::from_secs(4)
        );
        assert_eq!(
            compute_retry_delay(3, base, None, cap),
            Duration::from_secs(8)
        );
        assert_eq!(
            compute_retry_delay(4, base, None, cap),
            Duration::from_secs(10)
        );

        // Valid numeric Retry-After <= 10s honored verbatim; > 10s capped at 10s.
        assert_eq!(
            compute_retry_delay(0, base, Some("0"), cap),
            Duration::from_secs(0)
        );
        assert_eq!(
            compute_retry_delay(0, base, Some(" 3 "), cap),
            Duration::from_secs(3)
        );
        assert_eq!(
            compute_retry_delay(0, base, Some("120"), cap),
            Duration::from_secs(10)
        );
        // Malformed / HTTP-date Retry-After falls back to exponential backoff.
        assert_eq!(
            compute_retry_delay(1, base, Some("Wed, 21 Oct 2015 07:28:00 GMT"), cap),
            Duration::from_secs(2)
        );
        assert_eq!(
            compute_retry_delay(2, base, Some("-5"), cap),
            Duration::from_secs(4)
        );
    }

    #[tokio::test]
    async fn retries_transient_503_and_eof_but_never_retries_4xx() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        // Scenario 1: 503 -> 502 -> drop EOF -> 200 (recovers on 4th attempt = 3rd retry).
        let srv = tokio::spawn(async move {
            for idx in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut req = [0u8; 1024];
                let _ = sock.read(&mut req).await;
                match idx {
                    0 => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
                            )
                            .await;
                    }
                    1 => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
                            )
                            .await;
                    }
                    2 => {
                        // Drop mid-stream before headers complete (transient EOF).
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\npart")
                            .await;
                    }
                    _ => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrecovered",
                            )
                            .await;
                    }
                }
            }
        });

        let client = ReleaseHttpClient {
            retry_base_delay: Duration::from_millis(1),
            max_retry_after: Duration::from_millis(20),
            ..ReleaseHttpClient::default()
        };
        let resp = client
            .get_bytes(&format!("http://127.0.0.1:{port}/srs"), None, None, 1024)
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"recovered");
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        srv.await.unwrap();

        // Scenario 2: 403 and 404 MUST NOT retry (exactly 1 request each).
        for status_line in [
            "HTTP/1.1 403 Forbidden",
            "HTTP/1.1 404 Not Found",
            "HTTP/1.1 429 Too Many Requests",
        ] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = l.local_addr().unwrap().port();
            let count = Arc::new(AtomicUsize::new(0));
            let count_srv = Arc::clone(&count);
            let s = tokio::spawn(async move {
                let (mut sock, _) = l.accept().await.unwrap();
                count_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let resp =
                    format!("{status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno");
                let _ = sock.write_all(resp.as_bytes()).await;
            });
            let resp = client
                .get_bytes(&format!("http://127.0.0.1:{p}/api"), None, None, 1024)
                .await
                .unwrap();
            assert!(matches!(resp.status, 403 | 404 | 429));
            assert_eq!(count.load(Ordering::SeqCst), 1);
            s.await.unwrap();
        }
    }

    #[tokio::test]
    async fn download_to_file_truncates_partial_retry_and_preserves_redirect_token_boundary() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(AtomicUsize::new(0));
        let reqs_srv = Arc::clone(&requests);

        // Hop 0 (/asset) expects Authorization and 302s to /blob;
        // Attempt 1 /blob returns 504 with junk body; Attempt 2 /blob returns 200 with real payload.
        let srv = tokio::spawn(async move {
            for step in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                reqs_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let req_text = String::from_utf8_lossy(&buf[..n]);
                match step {
                    0 | 2 => {
                        assert!(req_text.starts_with("GET /asset "));
                        assert!(req_text.contains("authorization: Bearer secret-tok\r\n"));
                        let resp = format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/blob\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    1 => {
                        assert!(req_text.starts_with("GET /blob "));
                        assert!(!req_text.to_ascii_lowercase().contains("authorization:"));
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 10\r\nConnection: close\r\n\r\njunk-error",
                            )
                            .await;
                    }
                    _ => {
                        assert!(req_text.starts_with("GET /blob "));
                        assert!(!req_text.to_ascii_lowercase().contains("authorization:"));
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload",
                            )
                            .await;
                    }
                }
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "sbm-http-retry-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("bin.tmp");
        let client = ReleaseHttpClient {
            allow_bearer_on_loopback: true,
            retry_base_delay: Duration::from_millis(1),
            max_retry_after: Duration::from_millis(20),
            ..ReleaseHttpClient::default()
        };
        let (status, written, sha) = client
            .download_to_file(
                &format!("http://127.0.0.1:{port}/asset"),
                Some("secret-tok"),
                &dest,
                1024,
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(written, 7);
        assert_eq!(std::fs::read(&dest).unwrap(), b"payload");
        assert_eq!(sha, hex_lower(&Sha256::digest(b"payload")));
        assert_eq!(requests.load(Ordering::SeqCst), 4);
        let _ = std::fs::remove_dir_all(&dir);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn download_to_file_recovers_from_mid_body_eof_and_never_retries_max_bytes_or_proxy_407()
    {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let client = ReleaseHttpClient {
            retry_base_delay: Duration::from_millis(1),
            max_retry_after: Duration::from_millis(20),
            ..ReleaseHttpClient::default()
        };

        // 1. Mid-body EOF on download_to_file truncates partial bytes and succeeds cleanly on retry.
        let eof_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eof_port = eof_listener.local_addr().unwrap().port();
        let eof_hits = Arc::new(AtomicUsize::new(0));
        let eof_hits_srv = Arc::clone(&eof_hits);
        let eof_srv = tokio::spawn(async move {
            for attempt in 0..2 {
                let (mut sock, _) = eof_listener.accept().await.unwrap();
                eof_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut req = [0u8; 1024];
                let _ = sock.read(&mut req).await;
                if attempt == 0 {
                    // Advertise 20 bytes, write only 5, then drop connection.
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nPART_")
                        .await;
                } else {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nFULL_BYTES",
                        )
                        .await;
                }
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "sbm-http-eof-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("out.bin");
        let (status, written, sha) = client
            .download_to_file(&format!("http://127.0.0.1:{eof_port}/f"), None, &dest, 1024)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(written, 10);
        assert_eq!(std::fs::read(&dest).unwrap(), b"FULL_BYTES");
        assert_eq!(sha, hex_lower(&Sha256::digest(b"FULL_BYTES")));
        assert_eq!(eof_hits.load(Ordering::SeqCst), 2);
        eof_srv.await.unwrap();

        // 2. Response exceeding max_bytes MUST NOT retry (get_bytes & download_to_file).
        for use_file in [false, true] {
            let ov_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ov_port = ov_listener.local_addr().unwrap().port();
            let ov_hits = Arc::new(AtomicUsize::new(0));
            let ov_hits_srv = Arc::clone(&ov_hits);
            let ov_srv = tokio::spawn(async move {
                let (mut sock, _) = ov_listener.accept().await.unwrap();
                ov_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut req = [0u8; 512];
                let _ = sock.read(&mut req).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n0123456789abcdef0123456789abcdef",
                    )
                    .await;
            });
            let url = format!("http://127.0.0.1:{ov_port}/big");
            let err = if use_file {
                client
                    .download_to_file(&url, None, &dir.join("big.bin"), 8)
                    .await
                    .unwrap_err()
            } else {
                client.get_bytes(&url, None, None, 8).await.unwrap_err()
            };
            assert!(err.contains("exceeded limit"), "got: {err}");
            assert_eq!(ov_hits.load(Ordering::SeqCst), 1);
            ov_srv.await.unwrap();
        }

        // 3. Proxy 407 MUST NOT retry through get_bytes.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_srv = Arc::clone(&proxy_hits);
        let proxy_srv = tokio::spawn(async move {
            let (mut sock, _) = proxy_listener.accept().await.unwrap();
            proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                if sock.read_exact(&mut b).await.is_err() {
                    break;
                }
                req.push(b[0]);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await;
        });
        let proxied_client = ReleaseHttpClient {
            https_proxy: Some(format!("http://127.0.0.1:{proxy_port}")),
            retry_base_delay: Duration::from_millis(1),
            ..ReleaseHttpClient::default()
        };
        let proxy_err = proxied_client
            .get_bytes("https://api.github.com/repos/a/b", None, None, 1024)
            .await
            .unwrap_err();
        assert!(proxy_err.contains("407"), "got: {proxy_err}");
        assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
        proxy_srv.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
