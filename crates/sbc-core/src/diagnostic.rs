//! Pure-Rust diagnostics using `reqwest` with the shared HTTP/1.1 and rustls policy.
//!
//! Each probe uses a fresh connection, never inherits ambient proxies or follows redirects,
//! and measures time to response headers and bounded single-stream download throughput.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use crate::http_io;
use http::{Uri, header};
use reqwest::{Client, Proxy, RequestBuilder, Url};
use rustls::RootCertStore;
use sbm_config::LocalProxyAuth;
use sbm_crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, timeout_at};
use tower::{BoxError, ServiceExt, layer::layer_fn, service_fn};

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
    if authority.as_str().contains('@') || authority.host().contains('%') {
        return Err("invalid-target".to_string());
    }
    // Validate the same canonical host reqwest will dial (e.g. 127.1 becomes 127.0.0.1).
    let url = Url::parse(value).map_err(|_| "invalid-target".to_string())?;
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if host.is_empty() || host == "localhost" || host.ends_with(".localhost") {
        return Err("invalid-target".to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && !is_global_public_ip(ip)
    {
        return Err("invalid-target".to_string());
    }
    let canonical = url.to_string();
    let digest = sha256_hex(canonical.as_bytes());
    Ok(CheckTarget {
        id: format!("url-{}", &digest[..12]),
        url: canonical,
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

/// Run before connecting and again after connection setup, before writing the origin request.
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

        if !url_str.parse::<Uri>().is_ok_and(|uri| {
            matches!(uri.scheme_str(), Some("http" | "https")) && uri.authority().is_some()
        }) {
            sample.issue = "invalid-target".to_string();
            return sample;
        }

        let overall_limit = if download {
            self.download_timeout
        } else {
            self.check_timeout
        };
        let start = Instant::now();

        let client = match self.client(overall_limit) {
            Ok(client) => client,
            Err(issue) => {
                sample.issue = issue.to_string();
                return sample;
            }
        };
        let request = client
            .get(url_str)
            .header(header::CONNECTION, "close")
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::CACHE_CONTROL, "no-cache");
        let probe = self.execute_once(request, max_bytes, download, start, &mut sample);
        if timeout_at(start + overall_limit, probe).await.is_err() && sample.issue.is_empty() {
            sample.issue = "timeout".to_string();
        }
        if download && sample.issue == "timeout" && sample.stop_reason == "failed" {
            sample.stop_reason = "timeout".to_string();
        }
        sample
    }

    fn client(&self, overall_limit: Duration) -> Result<Client, &'static str> {
        let mut builder = http_io::client_builder(self.roots.clone())
            .map_err(|_| "tls")?
            .connect_timeout(Duration::from_secs(5).min(overall_limit));

        if let Some(proxy) = &self.proxy {
            let host = &proxy.host;
            let port = proxy.port;
            let proxy_url = if host.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("http://[{host}]:{port}")
            } else {
                format!("http://{host}:{port}")
            };
            let mut p = Proxy::all(proxy_url).map_err(|_| "proxy-connect")?;
            if let Some(auth) = &proxy.auth {
                // reqwest stores proxy credentials in URL userinfo, which hyper-util percent-decodes.
                let user = auth.username.replace('%', "%25");
                let pass = auth.password.expose_secret().replace('%', "%25");
                p = p.basic_auth(&user, &pass);
            }
            builder = builder.proxy(p);
        }

        if let Some(hook) = self.before_dial.clone() {
            builder = builder.connector_layer(layer_fn(move |inner| {
                let hook = hook.clone();
                service_fn(move |req| {
                    let inner = Clone::clone(&inner);
                    let hook = hook.clone();
                    async move {
                        hook().map_err(|_| BeforeDialError)?;
                        let conn = ServiceExt::oneshot(inner, req).await?;
                        hook().map_err(|_| BeforeDialError)?;
                        Ok::<_, BoxError>(conn)
                    }
                })
            }));
        }
        builder.build().map_err(|_| "http-error")
    }

    async fn execute_once(
        &self,
        request: RequestBuilder,
        max_bytes: u64,
        download: bool,
        start: Instant,
        sample: &mut DiagnosticSample,
    ) {
        let mut resp = match request.send().await {
            Ok(resp) => resp,
            Err(err) => {
                sample.issue = request_issue(&err).to_string();
                return;
            }
        };
        sample.first_response_ms = Some(start.elapsed().as_secs_f64() * 1000.0);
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

        if !download {
            while sample.payload_bytes < max_bytes {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        let take = (chunk.len() as u64).min(max_bytes - sample.payload_bytes);
                        sample.body.extend_from_slice(&chunk[..take as usize]);
                        sample.payload_bytes += take;
                    }
                    Ok(None) => break,
                    Err(err) => {
                        sample.transport = "failed".to_string();
                        sample.issue = request_issue(&err).to_string();
                        break;
                    }
                }
            }
            return;
        }

        if !resp.status().is_success() {
            return;
        }
        let encoded = resp
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|v| {
                let value = v.as_bytes().trim_ascii();
                !value.is_empty() && !value.eq_ignore_ascii_case(b"identity")
            });
        if encoded || resp.content_length().is_some_and(|len| len != max_bytes) {
            sample.issue = "invalid-download".to_string();
            sample.stop_reason = "invalid-response".to_string();
            return;
        }

        let mut began: Option<Instant> = None;

        while sample.payload_bytes < max_bytes {
            let now = Instant::now();
            let stall = now + self.stall_timeout;
            let window = began.map(|start| start + self.download_window);
            let deadline = window.map_or(stall, |end| end.min(stall));
            if window.is_some_and(|end| end <= now) {
                sample.stop_reason = "time-window-ended".to_string();
                break;
            }

            match timeout_at(deadline, resp.chunk()).await {
                Err(_) => {
                    if window == Some(deadline) {
                        sample.stop_reason = "time-window-ended".to_string();
                    } else {
                        sample.issue = "stalled".to_string();
                        sample.stop_reason = "stalled".to_string();
                    }
                    break;
                }
                Ok(Ok(None)) => {
                    sample.issue = "short-payload".to_string();
                    break;
                }
                Ok(Err(err)) => {
                    sample.transport = "failed".to_string();
                    sample.issue = request_issue(&err).to_string();
                    break;
                }
                Ok(Ok(Some(chunk))) => {
                    if !chunk.is_empty() {
                        began.get_or_insert_with(Instant::now);
                        sample.payload_bytes +=
                            (chunk.len() as u64).min(max_bytes - sample.payload_bytes);
                    }
                }
            }
        }

        if sample.payload_bytes >= max_bytes {
            sample.stop_reason = "payload-complete".to_string();
        }

        let Some(began) = began else {
            if sample.issue.is_empty() {
                sample.issue = "empty-payload".to_string();
            }
            return;
        };
        let elapsed = began.elapsed().max(Duration::from_micros(1));
        sample.transfer_ms = Some(elapsed.as_secs_f64() * 1000.0);
        sample.mbit_per_second =
            Some((sample.payload_bytes as f64) * 8.0 / elapsed.as_secs_f64() / 1_000_000.0);
    }
}

#[derive(Debug)]
struct BeforeDialError;

impl std::fmt::Display for BeforeDialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("before-dial")
    }
}

impl Error for BeforeDialError {}

fn request_issue(err: &reqwest::Error) -> &'static str {
    if http_io::find_tls_error(err).is_some() {
        return "tls";
    }
    if err.is_timeout() {
        return "timeout";
    }
    let mut source = err.source();
    while let Some(cause) = source {
        if cause.is::<BeforeDialError>() {
            return "before-dial";
        }
        // The connector's DNS and tunnel errors have no public reqwest predicates.
        match cause.to_string().as_str() {
            "dns error" => return "dns",
            "tunnel error: unexpected end of file" => return "connection",
            msg if msg.starts_with("tunnel error: ") => return "proxy-connect",
            _ => {}
        }
        source = if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            io.get_ref().map(|e| e as &dyn Error)
        } else {
            cause.source()
        };
    }
    if err.is_builder() {
        "invalid-target"
    } else {
        "connection"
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::*;

    #[test]
    fn validates_presets_targets_and_exit_ips() {
        assert_eq!(CheckPreset::Ai.targets().len(), 3);
        assert_eq!(CheckPreset::Default.targets().len(), 17);
        assert_eq!(CheckPreset::All.targets().len(), 20);

        assert!(parse_check_target("https://example.com/").is_ok());
        assert!(parse_check_target("http://example.com/").is_err());
        assert!(parse_check_target("https://127.0.0.1/").is_err());
        assert!(parse_check_target("https://127.1/").is_err());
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

    async fn read_headers(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") {
            buf.push(stream.read_u8().await.unwrap());
        }
        String::from_utf8(buf).unwrap()
    }

    fn loopback_proxy(listener: &TcpListener) -> ProxyEndpoint {
        ProxyEndpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            auth: None,
        }
    }

    #[tokio::test]
    async fn before_dial_rejections_prevent_dial_or_request_write() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct = format!("http://{}/", listener.local_addr().unwrap());
        for (proxy, url) in [
            (None, direct.as_str()),
            (Some(loopback_proxy(&listener)), "http://probe.invalid/"),
        ] {
            for reject_at in [1, 2] {
                let calls = Arc::new(AtomicUsize::new(0));
                let counter = calls.clone();
                let requester = DiagnosticRequester {
                    proxy: proxy.clone(),
                    before_dial: Some(Arc::new(move || {
                        if counter.fetch_add(1, Ordering::SeqCst) + 1 == reject_at {
                            return Err("tun down".into());
                        }
                        Ok(())
                    })),
                    ..Default::default()
                };
                let sample = requester.fetch(url, 1, false).await;
                assert_eq!(sample.transport, "failed");
                assert_eq!(sample.issue, "before-dial");
                assert_eq!(calls.load(Ordering::SeqCst), reject_at);
                if reject_at == 1 {
                    assert!(
                        timeout(Duration::from_millis(50), listener.accept())
                            .await
                            .is_err()
                    );
                } else {
                    let (mut socket, _) = timeout(Duration::from_secs(1), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                    let n = timeout(Duration::from_secs(1), socket.read(&mut [0]))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(n, 0, "expected EOF without any request bytes");
                }
            }
        }
    }

    #[tokio::test]
    async fn proxy_connect_classifies_rejection_and_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let requester = DiagnosticRequester {
            proxy: Some(loopback_proxy(&listener)),
            ..Default::default()
        };
        let server = tokio::spawn(async move {
            for response in ["HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", ""] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let headers = read_headers(&mut socket).await;
                assert!(headers.starts_with("CONNECT probe.invalid:443 HTTP/1.1\r\n"));
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        for issue in ["proxy-connect", "connection"] {
            let sample = requester.fetch("https://probe.invalid/", 1, false).await;
            assert_eq!(sample.issue, issue);
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn authenticated_connect_verifies_tls_and_keeps_proxy_auth_out_of_origin_request() {
        let cert = rcgen::generate_simple_self_signed(vec!["probe.invalid".into()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut proxy = loopback_proxy(&listener);
        proxy.auth = Some(LocalProxyAuth {
            username: "user".into(),
            password: "pass".into(),
        });
        let mut requester = DiagnosticRequester {
            proxy: Some(proxy),
            ..Default::default()
        };
        let server = tokio::spawn(async move {
            for trusted in [false, true] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let headers = read_headers(&mut socket).await;
                assert!(headers.starts_with("CONNECT probe.invalid:443 HTTP/1.1\r\n"));
                assert!(headers.lines().any(|h| {
                    h.split_once(": ").is_some_and(|(name, value)| {
                        name.eq_ignore_ascii_case("proxy-authorization")
                            && value == "Basic dXNlcjpwYXNz"
                    })
                }));
                socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let tls = acceptor.accept(socket).await;
                if !trusted {
                    assert!(tls.is_err());
                    continue;
                }
                let mut tls = tls.unwrap();
                let get = read_headers(&mut tls).await.to_ascii_lowercase();
                assert!(get.starts_with("get /check http/1.1\r\n"));
                assert!(get.contains("cache-control: no-cache\r\n"));
                assert!(get.contains("accept-encoding: identity\r\n"));
                assert!(!get.contains("proxy-authorization:"));
                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345")
                    .await
                    .unwrap();
            }
        });

        let url = "https://probe.invalid/check";
        assert_eq!(requester.fetch(url, 3, false).await.issue, "tls");
        requester.roots = Some(Arc::new(roots));
        let sample = requester.fetch(url, 3, false).await;
        assert!(sample.passed(false), "{sample:?}");
        assert_eq!(sample.body, b"123");
        assert_eq!(sample.payload_bytes, 3);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn requester_enforces_no_redirects_before_dial_and_bounded_download() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            assert!(read_headers(&mut sock).await.starts_with("GET /redirect "));
            sock.write_all(b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();

            let (mut sock, _) = listener.accept().await.unwrap();
            assert!(read_headers(&mut sock).await.starts_with("GET /down "));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n")
                .await
                .unwrap();
            sock.write_all(&vec![b'x'; 65_536]).await.unwrap();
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

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn download_rejects_encoded_or_wrong_length_and_distinguishes_time_limits() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for headers in [
                "Content-Encoding: gzip\r\n",
                "Content-Length: 9\r\n",
                "",
                "",
                "",
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                read_headers(&mut socket).await;
                let response = format!("HTTP/1.1 200 OK\r\n{headers}\r\nx");
                socket.write_all(response.as_bytes()).await.unwrap();
                // Hold the response open until the client stops reading.
                let _ = socket.read(&mut [0]).await;
            }
        });

        let mut req = DiagnosticRequester::default();
        for _ in 0..2 {
            let sample = req.fetch(&url, 10, true).await;
            assert_eq!(sample.issue, "invalid-download");
            assert_eq!(sample.stop_reason, "invalid-response");
        }
        let short = Duration::from_millis(100);
        req.stall_timeout = short;
        assert_eq!(req.fetch(&url, 10, true).await.issue, "stalled");
        req.stall_timeout = Duration::from_secs(5);
        req.download_window = short;
        let window = req.fetch(&url, 10, true).await;
        assert!(window.passed(true));
        assert_eq!(window.stop_reason, "time-window-ended");
        assert_eq!(window.payload_bytes, 1);
        req.download_window = Duration::from_secs(5);
        req.download_timeout = short;
        let expired = req.fetch(&url, 10, true).await;
        assert_eq!(expired.issue, "timeout");
        assert_eq!(expired.stop_reason, "timeout");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn first_response_includes_trailing_headers() {
        let delayed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let delayed_port = delayed_listener.local_addr().unwrap().port();
        let delayed_srv = tokio::spawn(async move {
            let (mut sock, _) = delayed_listener.accept().await.unwrap();
            read_headers(&mut sock).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(160)).await;
            sock.write_all(b"Content-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let sample = DiagnosticRequester::default()
            .fetch(
                &format!("http://127.0.0.1:{delayed_port}/slow-hdr"),
                64,
                false,
            )
            .await;
        assert!(sample.passed(false));
        assert!(sample.first_response_ms.unwrap() >= 150.0);
        delayed_srv.await.unwrap();
    }
}
