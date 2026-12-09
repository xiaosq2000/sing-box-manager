//! Pure-Rust diagnostic engine built on `tokio` + `hyper` + `tokio-rustls` (`ring` +
//! `webpki-roots` + injectable `RootCertStore` for isolated tests).
//!
//! Guarantees:
//! - Fresh TCP/TLS connection per request (zero keep-alive reuse, never inherits ambient env proxy).
//! - Explicit `BeforeDial` pre-connect & post-connect hook (for TUN route/interface guards).
//! - Redirects never followed (`3xx` reported as `redirect-not-followed`).
//! - Exact TTFB (`first_response_ms`) and bounded single-stream download throughput (`1..=99 MB`).

use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{Method, Request, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sbm_config::LocalProxyAuth;
use sbm_crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_CONNECT_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_CONNECT_HEADERS_TOTAL_BYTES: usize = 64 * 1024;

/// Thin post-TLS / post-TCP stream wrapper recording the exact `Instant` the very first
/// HTTP response byte arrives (true TTFB, independent of trailing header delays).
struct FirstByteTimerIo<T> {
    inner: T,
    first_byte: Arc<Mutex<Option<Instant>>>,
}

impl<T> FirstByteTimerIo<T> {
    fn new(inner: T) -> (Self, Arc<Mutex<Option<Instant>>>) {
        let slot = Arc::new(Mutex::new(None));
        (
            Self {
                inner,
                first_byte: Arc::clone(&slot),
            },
            slot,
        )
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for FirstByteTimerIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(())))
            && buf.filled().len() > before
            && let Ok(mut guard) = this.first_byte.lock()
            && guard.is_none()
        {
            *guard = Some(Instant::now());
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for FirstByteTimerIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Maximum number of targets permitted in a single `sbc check` invocation.
pub const MAX_CHECK_TARGETS: usize = 24;

/// Minimum/maximum decimal megabytes allowed for `sbc speed`.
pub const MIN_SPEED_MB: u64 = 1;
pub const MAX_SPEED_MB: u64 = 99;
pub const DEFAULT_SPEED_MB: u64 = 20;

/// Managed external diagnostic probe endpoints (overridable in tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticSites {
    pub ipify4: String,
    pub ipify6: String,
    pub ident_me4: String,
    pub ident_me6: String,
    pub ip_details: String,
    pub download: String,
}

impl Default for DiagnosticSites {
    fn default() -> Self {
        Self {
            ipify4: "https://api.ipify.org/".to_string(),
            ipify6: "https://api6.ipify.org/".to_string(),
            ident_me4: "https://4.ident.me/".to_string(),
            ident_me6: "https://6.ident.me/".to_string(),
            ip_details: "https://ipwho.is/".to_string(),
            download: "https://speed.cloudflare.com/__down".to_string(),
        }
    }
}

/// Website reachability target for `sbc check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckTarget {
    pub id: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
}

/// Built-in website preset groups (`default`, `china`, `global`, `ai`, `all`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckPreset {
    Default,
    China,
    Global,
    Ai,
    All,
}

impl CheckPreset {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "china" => Ok(Self::China),
            "global" => Ok(Self::Global),
            "ai" => Ok(Self::Ai),
            "all" => Ok(Self::All),
            other => Err(format!("unknown check preset: {other}")),
        }
    }

    pub fn targets(self) -> Vec<CheckTarget> {
        let china = [
            ("baidu", "https://www.baidu.com/favicon.ico"),
            ("bilibili", "https://www.bilibili.com/favicon.ico"),
            ("wechat", "https://www.wechat.com/favicon.ico"),
            ("taobao", "https://www.taobao.com/favicon.ico"),
            ("zhihu", "https://www.zhihu.com/favicon.ico"),
            ("douyin", "https://www.douyin.com/favicon.ico"),
            ("um", "https://www.um.edu.mo/favicon.ico"),
            ("hku", "https://www.hku.hk/favicon.ico"),
        ];
        let global = [
            ("github", "https://github.com/favicon.ico"),
            ("cloudflare", "https://speed.cloudflare.com/favicon.ico"),
            ("google", "https://www.google.com/favicon.ico"),
            ("youtube", "https://www.youtube.com/favicon.ico"),
            ("x", "https://x.com/favicon.ico"),
            ("tiktok", "https://www.tiktok.com/favicon.ico"),
            ("reddit", "https://www.reddit.com/favicon.ico"),
            ("telegram", "https://telegram.org/favicon.ico"),
            ("ieee", "https://www.ieee.org/favicon.ico"),
        ];
        let ai = [
            ("chatgpt", "https://chatgpt.com/"),
            ("claude", "https://claude.ai/"),
            ("gemini", "https://gemini.google.com/"),
        ];
        let map = |items: &[(&str, &str)], cat: &str| {
            items
                .iter()
                .map(|(id, url)| CheckTarget {
                    id: (*id).to_string(),
                    url: (*url).to_string(),
                    category: cat.to_string(),
                })
                .collect::<Vec<_>>()
        };

        match self {
            Self::China => map(&china, "china"),
            Self::Global => map(&global, "global"),
            Self::Ai => map(&ai, "ai"),
            Self::Default => [map(&china, "china"), map(&global, "global")].concat(),
            Self::All => [map(&china, "china"), map(&global, "global"), map(&ai, "ai")].concat(),
        }
    }
}

/// Validate a user-supplied HTTPS diagnostic target without performing local DNS resolution.
pub fn parse_check_target(value: &str) -> Result<CheckTarget, String> {
    if value.len() > 4096 || value.chars().any(is_disallowed_target_char) {
        return Err("invalid-target".to_string());
    }
    if value.contains('#') {
        return Err("invalid-target".to_string());
    }
    let uri: Uri = value.parse().map_err(|_| "invalid-target".to_string())?;
    if uri.scheme_str() != Some("https") {
        return Err("invalid-target".to_string());
    }
    let authority = uri
        .authority()
        .ok_or_else(|| "invalid-target".to_string())?;
    if authority.as_str().contains('@') {
        return Err("invalid-target".to_string());
    }
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() || host == "localhost" || host.ends_with(".localhost") || host.contains('%')
    {
        return Err("invalid-target".to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && !is_global_public_ip(ip)
    {
        return Err("invalid-target".to_string());
    }
    let digest = sha256_hex(value.as_bytes());
    Ok(CheckTarget {
        id: format!("url-{}", &digest[..12]),
        url: value.to_string(),
        category: "custom".to_string(),
    })
}

fn is_disallowed_target_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch as u32,
            0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0xFEFF
        )
}

/// Check whether `ip` is globally routable (rejects loopback, RFC1918, link-local, CGNAT, ULA).
pub fn is_global_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_global_public_v4(mapped);
            }
            let seg0 = v6.segments()[0];
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (seg0 & 0xfe00) != 0xfc00 // fc00::/7 ULA
                && (seg0 & 0xffc0) != 0xfe80 // fe80::/10 link-local
        }
    }
}

fn is_global_public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    !v4.is_private()
        && !v4.is_loopback()
        && !v4.is_link_local()
        && !v4.is_broadcast()
        && !v4.is_documentation()
        && !v4.is_unspecified()
        && !v4.is_multicast()
        && !is_cgnat
        && o[0] != 0
        && o[0] < 240
}

/// Optional explicit local HTTP proxy endpoint (never read from ambient env).
#[derive(Debug, Clone)]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
    pub auth: Option<LocalProxyAuth>,
}

/// Hook run before AND immediately after TCP dial (e.g. verifying TUN capture state).
pub type BeforeDialHook = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// HTTP diagnostic requester with isolated connection lifecycle and injectable root CAs.
#[derive(Clone)]
pub struct DiagnosticRequester {
    pub proxy: Option<ProxyEndpoint>,
    pub roots: Option<Arc<RootCertStore>>,
    pub before_dial: Option<BeforeDialHook>,
    pub check_timeout: Duration,
    pub download_timeout: Duration,
    pub download_window: Duration,
    pub stall_timeout: Duration,
}

impl Default for DiagnosticRequester {
    fn default() -> Self {
        Self {
            proxy: None,
            roots: None,
            before_dial: None,
            check_timeout: Duration::from_secs(5),
            download_timeout: Duration::from_secs(30),
            download_window: Duration::from_secs(15),
            stall_timeout: Duration::from_secs(5),
        }
    }
}

/// Result of one HTTP reachability check or bounded single-stream download measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticSample {
    pub transport: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issue: String,
    pub http_status: Option<u16>,
    pub http_outcome: String,
    pub first_response_ms: Option<f64>,
    pub payload_bytes: u64,
    pub transfer_ms: Option<f64>,
    pub mbit_per_second: Option<f64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stop_reason: String,
    #[serde(skip)]
    pub body: Vec<u8>,
}

impl DiagnosticSample {
    pub fn passed(&self, download: bool) -> bool {
        self.transport == "responded"
            && self.issue.is_empty()
            && self.http_status.is_some_and(|s| (200..300).contains(&s))
            && (!download || self.payload_bytes > 0)
    }
}

/// Build a `tokio-rustls` [`TlsConnector`] backed by `ring` + either custom `roots` or `webpki-roots`.
pub fn tls_connector_with_roots(roots: Option<Arc<RootCertStore>>) -> Result<TlsConnector, String> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let root_store = match roots {
        Some(custom) => custom,
        None => default_root_cert_store(),
    };
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure TLS versions: {err}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Default `RootCertStore` backed by `webpki-roots`, optionally augmented with PEM certs
/// from compile-time `SBC_E2E_CA_CERT_PATH` strictly when built with `--features e2e-test-hooks`.
fn default_root_cert_store() -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[cfg(feature = "e2e-test-hooks")]
    if let Some(ca_path) = option_env!("SBC_E2E_CA_CERT_PATH")
        && !ca_path.is_empty()
        && let Ok(pem) = std::fs::read_to_string(ca_path)
    {
        add_pem_certs_to_store(&mut store, &pem);
    }
    Arc::new(store)
}

/// Parse PEM-encoded X.509 certificates into `store` using standard Base64 decoding.
pub fn add_pem_certs_to_store(store: &mut RootCertStore, pem: &str) {
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" && in_block {
            in_block = false;
            if let Ok(der) = STANDARD.decode(&b64) {
                let _ = store.add(rustls::pki_types::CertificateDer::from(der));
            }
            b64.clear();
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
}

impl DiagnosticRequester {
    /// Execute one isolated HTTP(S) check or bounded download measurement.
    pub async fn fetch(&self, url_str: &str, max_bytes: u64, download: bool) -> DiagnosticSample {
        let mut sample = DiagnosticSample {
            transport: "failed".to_string(),
            issue: String::new(),
            http_status: None,
            http_outcome: "not-tested".to_string(),
            first_response_ms: None,
            payload_bytes: 0,
            transfer_ms: None,
            mbit_per_second: None,
            stop_reason: if download {
                "failed".to_string()
            } else {
                String::new()
            },
            body: Vec::new(),
        };

        let Ok(uri) = url_str.parse::<Uri>() else {
            sample.issue = "invalid-target".to_string();
            return sample;
        };
        let scheme = match uri.scheme_str() {
            Some("https") => "https",
            Some("http") => "http",
            _ => {
                sample.issue = "invalid-target".to_string();
                return sample;
            }
        };
        let Some(authority) = uri.authority() else {
            sample.issue = "invalid-target".to_string();
            return sample;
        };
        let target_host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let target_port = authority
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

        let overall_limit = if download {
            self.download_timeout
        } else {
            self.check_timeout
        };
        let start = Instant::now();

        let fut = self.execute_once(
            scheme,
            &target_host,
            target_port,
            authority.as_str(),
            url_str,
            path_and_query,
            max_bytes,
            download,
            start,
            &mut sample,
        );

        if tokio::time::timeout(overall_limit, fut).await.is_err() {
            if sample.issue.is_empty() {
                sample.issue = "timeout".to_string();
            }
            if download && sample.stop_reason == "failed" {
                sample.stop_reason = "timeout".to_string();
            }
        }
        sample
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_once(
        &self,
        scheme: &str,
        target_host: &str,
        target_port: u16,
        authority_str: &str,
        full_url: &str,
        path_and_query: &str,
        max_bytes: u64,
        download: bool,
        start: Instant,
        sample: &mut DiagnosticSample,
    ) {
        if let Some(hook) = &self.before_dial
            && hook().is_err()
        {
            sample.issue = "before-dial".to_string();
            return;
        }

        let (dial_host, dial_port) = match &self.proxy {
            Some(p) => (p.host.as_str(), p.port),
            None => (target_host, target_port),
        };
        let tcp = match tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect((dial_host, dial_port)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                sample.issue = classify_io_error(&err).to_string();
                return;
            }
            Err(_) => {
                sample.issue = "timeout".to_string();
                return;
            }
        };

        if let Some(hook) = &self.before_dial
            && hook().is_err()
        {
            drop(tcp);
            sample.issue = "before-dial".to_string();
            return;
        }

        if scheme == "https" {
            let tcp = if let Some(proxy) = &self.proxy {
                match http_connect_tunnel(tcp, target_host, target_port, proxy.auth.as_ref()).await
                {
                    Ok(tunneled) => tunneled,
                    Err(issue) => {
                        sample.issue = issue;
                        return;
                    }
                }
            } else {
                tcp
            };

            let connector = match tls_connector_with_roots(self.roots.clone()) {
                Ok(c) => c,
                Err(_) => {
                    sample.issue = "tls".to_string();
                    return;
                }
            };
            let Ok(server_name) = ServerName::try_from(target_host.to_string()) else {
                sample.issue = "invalid-target".to_string();
                return;
            };
            let tls_stream = match tokio::time::timeout(
                Duration::from_secs(5),
                connector.connect(server_name, tcp),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(_)) => {
                    sample.issue = "tls".to_string();
                    return;
                }
                Err(_) => {
                    sample.issue = "timeout".to_string();
                    return;
                }
            };

            self.run_http1(
                tls_stream,
                path_and_query,
                authority_str,
                None,
                max_bytes,
                download,
                start,
                sample,
            )
            .await;
        } else {
            let (req_target, proxy_auth) = match &self.proxy {
                Some(p) => (full_url, p.auth.as_ref()),
                None => (path_and_query, None),
            };
            self.run_http1(
                tcp,
                req_target,
                authority_str,
                proxy_auth,
                max_bytes,
                download,
                start,
                sample,
            )
            .await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_http1<T>(
        &self,
        stream: T,
        req_uri: &str,
        host_header: &str,
        proxy_auth: Option<&LocalProxyAuth>,
        max_bytes: u64,
        download: bool,
        start: Instant,
        sample: &mut DiagnosticSample,
    ) where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (timed_stream, first_byte_slot) = FirstByteTimerIo::new(stream);
        let (mut sender, conn) = match http1::handshake(TokioIo::new(timed_stream)).await {
            Ok(pair) => pair,
            Err(_) => {
                sample.issue = "connection".to_string();
                return;
            }
        };
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(req_uri)
            .header(header::HOST, host_header)
            .header(header::CONNECTION, "close")
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::CACHE_CONTROL, "no-cache");
        if let Some(auth) = proxy_auth {
            builder = builder.header(header::PROXY_AUTHORIZATION, basic_auth_header(auth));
        }
        let Ok(req) = builder.body(Empty::<Bytes>::new()) else {
            conn_task.abort();
            sample.issue = "invalid-target".to_string();
            return;
        };

        let resp = match sender.send_request(req).await {
            Ok(r) => r,
            Err(_) => {
                conn_task.abort();
                sample.issue = "connection".to_string();
                return;
            }
        };

        let first_at = first_byte_slot
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or_else(Instant::now);
        sample.first_response_ms =
            Some(first_at.saturating_duration_since(start).as_secs_f64() * 1000.0);
        let status = resp.status().as_u16();
        sample.http_status = Some(status);
        sample.transport = "responded".to_string();
        sample.http_outcome = match status {
            200..=299 => "accepted",
            300..=399 => "redirect-not-followed",
            401 | 403 | 429 => "restricted",
            500..=599 => "server-error",
            _ => "client-error",
        }
        .to_string();

        let content_encoding = resp
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let content_length = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());

        let mut body = resp.into_body();

        if !download {
            while let Some(next) = body.frame().await {
                match next {
                    Ok(frame) => {
                        if let Ok(chunk) = frame.into_data() {
                            let remaining = (max_bytes as usize).saturating_sub(sample.body.len());
                            if remaining == 0 {
                                break;
                            }
                            let take = chunk.len().min(remaining);
                            sample.body.extend_from_slice(&chunk[..take]);
                            if sample.body.len() >= max_bytes as usize {
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        sample.transport = "failed".to_string();
                        sample.issue = "connection".to_string();
                        break;
                    }
                }
            }
            sample.payload_bytes = sample.body.len() as u64;
            conn_task.abort();
            return;
        }

        // Bounded download measurement path.
        if !(200..300).contains(&status) {
            conn_task.abort();
            return;
        }
        if !content_encoding.is_empty() && content_encoding != "identity" {
            sample.issue = "invalid-download".to_string();
            sample.stop_reason = "invalid-response".to_string();
            conn_task.abort();
            return;
        }
        if let Some(cl) = content_length
            && cl != max_bytes
        {
            sample.issue = "invalid-download".to_string();
            sample.stop_reason = "invalid-response".to_string();
            conn_task.abort();
            return;
        }

        let mut began: Option<Instant> = None;
        let mut window_ended = false;
        let mut stalled = false;

        while sample.payload_bytes < max_bytes {
            let step_limit = if let Some(t0) = began {
                let remaining_window = self.download_window.saturating_sub(t0.elapsed());
                if remaining_window.is_zero() {
                    window_ended = true;
                    break;
                }
                remaining_window.min(self.stall_timeout)
            } else {
                self.stall_timeout
            };

            match tokio::time::timeout(step_limit, body.frame()).await {
                Err(_) => {
                    if let Some(t0) = began
                        && t0.elapsed() >= self.download_window
                    {
                        window_ended = true;
                    } else {
                        stalled = true;
                        sample.issue = "stalled".to_string();
                    }
                    break;
                }
                Ok(None) => {
                    if sample.payload_bytes < max_bytes {
                        sample.issue = "short-payload".to_string();
                    }
                    break;
                }
                Ok(Some(Err(_))) => {
                    sample.transport = "failed".to_string();
                    sample.issue = "connection".to_string();
                    break;
                }
                Ok(Some(Ok(frame))) => {
                    if let Ok(chunk) = frame.into_data()
                        && !chunk.is_empty()
                    {
                        if began.is_none() {
                            began = Some(Instant::now());
                        }
                        let take = (chunk.len() as u64).min(max_bytes - sample.payload_bytes);
                        sample.payload_bytes += take;
                    }
                }
            }
        }
        conn_task.abort();

        if sample.payload_bytes >= max_bytes {
            sample.stop_reason = "payload-complete".to_string();
        } else if window_ended {
            sample.stop_reason = "time-window-ended".to_string();
        } else if stalled {
            sample.stop_reason = "stalled".to_string();
        }

        if sample.payload_bytes == 0 {
            if sample.issue.is_empty() {
                sample.issue = "empty-payload".to_string();
            }
            return;
        }
        let elapsed = began
            .map(|t0| t0.elapsed())
            .unwrap_or(Duration::from_micros(1))
            .max(Duration::from_micros(1));
        sample.transfer_ms = Some(elapsed.as_secs_f64() * 1000.0);
        sample.mbit_per_second =
            Some((sample.payload_bytes as f64) * 8.0 / elapsed.as_secs_f64() / 1_000_000.0);
    }
}

fn basic_auth_header(auth: &LocalProxyAuth) -> String {
    let raw = format!("{}:{}", auth.username, auth.password.expose_secret());
    format!("Basic {}", STANDARD.encode(raw.as_bytes()))
}

async fn http_connect_tunnel(
    mut tcp: TcpStream,
    host: &str,
    port: u16,
    auth: Option<&LocalProxyAuth>,
) -> Result<TcpStream, String> {
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(creds) = auth {
        req.push_str(&format!(
            "Proxy-Authorization: {}\r\n",
            basic_auth_header(creds)
        ));
    }
    req.push_str("\r\n");

    tcp.write_all(req.as_bytes())
        .await
        .map_err(|_| "connection".to_string())?;
    tcp.flush().await.map_err(|_| "connection".to_string())?;

    let mut reader = BufReader::new(tcp);
    let mut total_hdr_bytes = 0usize;
    let status_line = read_connect_line_bounded(&mut reader, &mut total_hdr_bytes).await?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    loop {
        let line = read_connect_line_bounded(&mut reader, &mut total_hdr_bytes).await?;
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    if !(200..300).contains(&status) {
        return Err("proxy-connect".to_string());
    }
    Ok(reader.into_inner())
}

async fn read_connect_line_bounded<R>(
    reader: &mut BufReader<R>,
    total_bytes: &mut usize,
) -> Result<String, String>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|_| "connection".to_string())?;
        if available.is_empty() {
            return Err("connection".to_string());
        }
        let nl_pos = available.iter().position(|&b| b == b'\n');
        let take = nl_pos.map(|p| p + 1).unwrap_or(available.len());
        if buf.len().saturating_add(take) > MAX_CONNECT_HEADER_LINE_BYTES
            || total_bytes.saturating_add(take) > MAX_CONNECT_HEADERS_TOTAL_BYTES
        {
            return Err("proxy-connect".to_string());
        }
        buf.extend_from_slice(&available[..take]);
        *total_bytes += take;
        reader.consume(take);
        if nl_pos.is_some() {
            return Ok(String::from_utf8_lossy(&buf).to_string());
        }
    }
}

fn classify_io_error(err: &std::io::Error) -> &'static str {
    match err.kind() {
        std::io::ErrorKind::TimedOut => "timeout",
        _ => "connection",
    }
}

/// IP geolocation & ASN metadata parsed from `ipwho.is`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpDetails {
    pub country: String,
    pub region: String,
    pub city: String,
    pub asn: u32,
    pub organization: String,
}

impl IpDetails {
    pub fn location(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        for p in [&self.country, &self.region, &self.city] {
            if !p.is_empty() && !parts.contains(&p.as_str()) {
                parts.push(p.as_str());
            }
        }
        parts.join(" / ")
    }
}

/// Validate a plain-text exit IP response for family `4` or `6`.
pub fn parse_exit_ip(body: &[u8], family: u8) -> Result<String, String> {
    let text = std::str::from_utf8(body)
        .map_err(|_| "the site gave no valid IP address".to_string())?
        .trim();
    if text.contains('%') {
        return Err("the site gave no valid IP address".to_string());
    }
    let ip: IpAddr = text
        .parse()
        .map_err(|_| "the site gave no valid IP address".to_string())?;
    let canonical = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    if !is_global_public_ip(canonical) {
        return Err("the site gave no valid IP address".to_string());
    }
    let got = if canonical.is_ipv4() { 4 } else { 6 };
    if got != family {
        return Err(format!("the site returned IPv{got}, expected IPv{family}"));
    }
    Ok(canonical.to_string())
}

/// Validate `ipwho.is` JSON metadata for an explicitly observed exit IP.
pub fn parse_ip_details(body: &[u8], expected_ip: &str) -> Result<IpDetails, String> {
    let expected: IpAddr = expected_ip
        .parse()
        .map_err(|_| "cannot look up an invalid IP address".to_string())?;

    #[derive(Deserialize)]
    struct Conn {
        #[serde(default)]
        asn: u32,
        #[serde(default)]
        org: String,
        #[serde(default)]
        isp: String,
    }
    #[derive(Deserialize)]
    struct Resp {
        #[serde(default)]
        ip: String,
        success: Option<bool>,
        #[serde(default)]
        country: String,
        #[serde(default)]
        country_code: String,
        #[serde(default)]
        region: String,
        #[serde(default)]
        city: String,
        #[serde(default)]
        connection: Option<Conn>,
    }

    let parsed: Resp = serde_json::from_slice(body)
        .map_err(|_| "the IP database returned an invalid response".to_string())?;
    let Some(ok) = parsed.success else {
        return Err("the IP database returned an invalid response".to_string());
    };
    if !ok {
        return Err("the IP database rejected the lookup".to_string());
    }
    let answer: IpAddr = parsed
        .ip
        .parse()
        .map_err(|_| "the IP database returned an invalid response".to_string())?;
    if answer != expected {
        return Err("the IP database returned a different address".to_string());
    }
    let country = clean_detail_text(if !parsed.country.is_empty() {
        &parsed.country
    } else {
        &parsed.country_code
    });
    let conn = parsed.connection.unwrap_or(Conn {
        asn: 0,
        org: String::new(),
        isp: String::new(),
    });
    let org = clean_detail_text(if !conn.org.is_empty() {
        &conn.org
    } else {
        &conn.isp
    });
    Ok(IpDetails {
        country,
        region: clean_detail_text(&parsed.region),
        city: clean_detail_text(&parsed.city),
        asn: conn.asn,
        organization: org,
    })
}

fn clean_detail_text(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_whitespace() || is_disallowed_target_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars: Vec<char> = collapsed.chars().collect();
    if chars.len() > 80 {
        format!("{}…", chars[..80].iter().collect::<String>())
    } else {
        collapsed
    }
}

/// Observe exit IPv4 or IPv6 via primary + fallback probe URLs.
pub async fn observe_exit_ip(
    requester: &DiagnosticRequester,
    sites: &DiagnosticSites,
    family: u8,
) -> Result<(String, DiagnosticSample), String> {
    let endpoints: [&str; 2] = if family == 6 {
        [&sites.ipify6, &sites.ident_me6]
    } else {
        [&sites.ipify4, &sites.ident_me4]
    };
    let mut last_err = "no exit IP endpoint succeeded".to_string();
    for url in endpoints {
        let sample = requester.fetch(url, 256, false).await;
        if sample.passed(false) {
            match parse_exit_ip(&sample.body, family) {
                Ok(ip) => return Ok((ip, sample)),
                Err(err) => last_err = err,
            }
        } else if !sample.issue.is_empty() {
            last_err = sample.issue;
        }
    }
    Err(last_err)
}

/// Measure bounded single-stream download throughput (`1..=99` decimal MB).
pub async fn measure_download_speed(
    requester: &DiagnosticRequester,
    sites: &DiagnosticSites,
    size_mb: u64,
) -> Result<DiagnosticSample, String> {
    if !(MIN_SPEED_MB..=MAX_SPEED_MB).contains(&size_mb) {
        return Err(format!(
            "download size must be between {MIN_SPEED_MB} and {MAX_SPEED_MB} MB"
        ));
    }
    let bytes = size_mb * 1_000_000;
    let sep = if sites.download.contains('?') {
        '&'
    } else {
        '?'
    };
    let url = format!("{}{sep}bytes={bytes}", sites.download);
    Ok(requester.fetch(&url, bytes, true).await)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn validates_presets_targets_and_exit_ips() {
        assert_eq!(CheckPreset::Ai.targets().len(), 3);
        assert_eq!(CheckPreset::Default.targets().len(), 17);
        assert_eq!(CheckPreset::All.targets().len(), 20);

        assert!(parse_check_target("https://example.com/").is_ok());
        assert!(parse_check_target("http://example.com/").is_err());
        assert!(parse_check_target("https://127.0.0.1/").is_err());
        assert!(parse_check_target("https://100.64.0.2/").is_err());
        assert!(parse_check_target("https://localhost/").is_err());

        assert_eq!(parse_exit_ip(b"1.1.1.1\n", 4).unwrap(), "1.1.1.1");
        assert!(parse_exit_ip(b"10.0.0.1", 4).is_err());
        assert!(parse_exit_ip(b"2606:4700:4700::1111", 4).is_err());
        assert_eq!(
            parse_exit_ip(b"2606:4700:4700::1111", 6).unwrap(),
            "2606:4700:4700::1111"
        );

        let details = parse_ip_details(
            br#"{"ip":"1.1.1.1","success":true,"country":"United States","region":"California","city":"Los Angeles","connection":{"asn":13335,"org":"Cloudflare"}}"#,
            "1.1.1.1",
        )
        .unwrap();
        assert_eq!(details.asn, 13335);
        assert_eq!(
            details.location(),
            "United States / California / Los Angeles"
        );
    }

    #[tokio::test]
    async fn requester_enforces_no_redirects_before_dial_and_bounded_download() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path.starts_with("/redirect") {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path.starts_with("/down") {
                        let payload = vec![b'x'; 65_536];
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&payload).await;
                    } else {
                        let body = b"1.1.1.1";
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    }
                });
            }
        });

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_hook = Arc::clone(&calls);
        let req = DiagnosticRequester {
            before_dial: Some(Arc::new(move || {
                calls_hook.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })),
            ..DiagnosticRequester::default()
        };

        // 1. Redirect is never followed.
        let r1 = req
            .fetch(&format!("http://127.0.0.1:{port}/redirect"), 1024, false)
            .await;
        assert_eq!(r1.http_status, Some(302));
        assert_eq!(r1.http_outcome, "redirect-not-followed");
        assert!(r1.first_response_ms.is_some());
        assert_eq!(calls.load(Ordering::SeqCst), 2); // pre-dial + post-dial

        // 2. Bounded download completes with throughput computed.
        let r2 = req
            .fetch(&format!("http://127.0.0.1:{port}/down"), 65_536, true)
            .await;
        assert!(r2.passed(true));
        assert_eq!(r2.stop_reason, "payload-complete");
        assert_eq!(r2.payload_bytes, 65_536);
        assert!(r2.mbit_per_second.unwrap() > 0.0);

        // 3. BeforeDial abort prevents connection cleanly.
        let failing = DiagnosticRequester {
            before_dial: Some(Arc::new(|| Err("tun down".to_string()))),
            ..DiagnosticRequester::default()
        };
        let r3 = failing
            .fetch(&format!("http://127.0.0.1:{port}/ip"), 256, false)
            .await;
        assert_eq!(r3.transport, "failed");
        assert_eq!(r3.issue, "before-dial");

        // 4. FirstResponseMS timestamps the first response byte, not delayed trailing headers.
        let delayed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let delayed_port = delayed_listener.local_addr().unwrap().port();
        let delayed_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = delayed_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n").await;
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(160)).await;
                let _ = sock
                    .write_all(b"Content-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            }
        });
        let r4 = DiagnosticRequester::default()
            .fetch(
                &format!("http://127.0.0.1:{delayed_port}/slow-hdr"),
                64,
                false,
            )
            .await;
        assert!(r4.passed(false));
        assert!(
            r4.first_response_ms.unwrap() < 120.0,
            "expected first-byte TTFB < 120ms despite 160ms header delay, got {:?}",
            r4.first_response_ms
        );
        delayed_srv.abort();

        srv.abort();
    }
}
