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

use std::fs::File;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub const USER_AGENT: &str = "sing-box-manager";
const MAX_REDIRECTS: usize = 10;

/// HTTP response held in memory (used for JSON API calls and bounded `.srs` rule sets).
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Direct HTTP(S) client with optional custom roots and timeout for release builds.
#[derive(Clone)]
pub struct ReleaseHttpClient {
    pub timeout: Duration,
    pub allow_bearer_on_loopback: bool,
}

impl Default for ReleaseHttpClient {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            allow_bearer_on_loopback: false,
        }
    }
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

impl ReleaseHttpClient {
    /// Fetch a URL into memory (following bounded redirects; bearer token strictly host-gated).
    pub async fn get_bytes(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        max_bytes: usize,
    ) -> Result<HttpResponse, String> {
        let mut current_url = url.to_string();
        for hop in 0..=MAX_REDIRECTS {
            let mut body = Vec::new();
            let (status, location) = self
                .single_request(
                    &current_url,
                    if hop == 0 { bearer_token } else { None },
                    accept,
                    max_bytes as u64,
                    BodySink::Memory { buf: &mut body },
                )
                .await?;
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = location.ok_or_else(|| {
                    format!("HTTP {status} redirect without Location header from {current_url}")
                })?;
                if hop == MAX_REDIRECTS {
                    return Err(format!("too many redirects fetching {url}"));
                }
                current_url = resolve_redirect(&current_url, &loc)?;
                continue;
            }
            return Ok(HttpResponse { status, body });
        }
        Err(format!("too many redirects fetching {url}"))
    }

    /// Stream a URL straight to `dest_file`, returning `(status, bytes_written, sha256_hex)`.
    pub async fn download_to_file(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        dest_file: &Path,
        max_bytes: u64,
    ) -> Result<(u16, u64, String), String> {
        let mut current_url = url.to_string();
        for hop in 0..=MAX_REDIRECTS {
            let mut file = File::create(dest_file)
                .map_err(|err| format!("create download temp {}: {err}", dest_file.display()))?;
            let mut hasher = Sha256::new();
            let mut written: u64 = 0;
            let (status, location) = self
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
            file.flush()
                .map_err(|err| format!("flush download temp {}: {err}", dest_file.display()))?;
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = location.ok_or_else(|| {
                    format!("HTTP {status} redirect without Location header from {current_url}")
                })?;
                if hop == MAX_REDIRECTS {
                    return Err(format!("too many redirects downloading {url}"));
                }
                current_url = resolve_redirect(&current_url, &loc)?;
                continue;
            }
            let digest = hex_lower(&hasher.finalize());
            return Ok((status, written, digest));
        }
        Err(format!("too many redirects downloading {url}"))
    }

    async fn single_request(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        accept: Option<&str>,
        max_bytes: u64,
        sink: BodySink<'_>,
    ) -> Result<(u16, Option<String>), String> {
        let (scheme, host, port, host_hdr, path_and_query) = parse_url_parts(url)?;
        let token_to_send = bearer_token.map(str::trim).filter(|t| {
            !t.is_empty() && allow_bearer_for_host(&host, self.allow_bearer_on_loopback)
        });

        let tcp = tokio::time::timeout(self.timeout, TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| format!("connect timeout to {host}:{port}"))?
            .map_err(|err| format!("connect {host}:{port}: {err}"))?;

        if scheme == "https" {
            let connector = tls_connector()?;
            let server_name = ServerName::try_from(host.clone())
                .map_err(|_| format!("invalid TLS server name: {host}"))?;
            let tls = tokio::time::timeout(self.timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| format!("TLS handshake timeout with {host}:{port}"))?
                .map_err(|err| format!("TLS handshake with {host}:{port}: {err}"))?;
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
            .map_err(|_| format!("HTTP request timed out for {url}"))?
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
            .map_err(|_| format!("HTTP request timed out for {url}"))?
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
) -> Result<(u16, Option<String>), String>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io)
        .await
        .map_err(|err| format!("HTTP handshake: {err}"))?;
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
        .map_err(|err| format!("build HTTP request: {err}"))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|err| format!("HTTP request failed: {err}"))?;
    let status = resp.status().as_u16();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut body = resp.into_body();
    let mut total: u64 = 0;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| format!("read HTTP body: {err}"))?;
        if let Ok(chunk) = frame.into_data() {
            total = total.saturating_add(chunk.len() as u64);
            if total > max_bytes {
                conn_task.abort();
                return Err(format!("response exceeded limit of {max_bytes} bytes"));
            }
            match &mut sink {
                BodySink::Memory { buf } => buf.extend_from_slice(&chunk),
                BodySink::File {
                    file,
                    hasher,
                    written,
                } => {
                    file.write_all(&chunk)
                        .map_err(|err| format!("write download chunk: {err}"))?;
                    hasher.update(&chunk);
                    **written = total;
                }
            }
        }
    }
    let _ = conn_task.await;
    Ok((status, location))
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
}
