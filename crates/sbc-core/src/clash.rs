//! Loopback Clash API REST and RFC 6455 WebSocket client for `sing-box`
//! (`/version`, `/configs`, `/proxies`, `/connections`, `/logs`).

use std::fmt;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use sbm_model::{RouteStrategy, Secret, percent_encode_component};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Selector tag holding the proxy protocol outbounds.
pub const PROXY_SELECTOR: &str = "proxy";

/// Default HTTPS probe URL used by Clash `/proxies/<name>/delay`.
pub const DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";

const MAX_REST_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONNECTIONS_SNAPSHOT: usize = 4096;
const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_HEADERS_TOTAL_BYTES: usize = 64 * 1024;
const MAX_ERROR_BODY_PREVIEW_CHARS: usize = 200;

fn sanitize_error_body(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_ERROR_BODY_PREVIEW_CHARS)
        .collect();
    cleaned.trim().to_string()
}

/// Errors returned by [`ClashClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClashError {
    NotRunning,
    HttpStatus { status: u16, body: String },
    Protocol(String),
    InvalidChoice(String),
}

impl fmt::Display for ClashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning => f.write_str("sing-box is not running"),
            Self::HttpStatus { status, body } => {
                if body.is_empty() {
                    write!(f, "sing-box answered HTTP {status}")
                } else {
                    write!(f, "sing-box answered HTTP {status}: {body}")
                }
            }
            Self::Protocol(msg) | Self::InvalidChoice(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ClashError {}

/// Single active connection returned by `/connections`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashConnection {
    pub id: String,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub start: String,
    #[serde(default)]
    pub rule: String,
    #[serde(rename = "rulePayload", default)]
    pub rule_payload: String,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub metadata: ClashConnectionMetadata,
}

/// Metadata attached to a [`ClashConnection`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashConnectionMetadata {
    #[serde(rename = "type", default)]
    pub inbound_type: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub network: String,
    #[serde(rename = "sourceIP", default)]
    pub source_ip: String,
    #[serde(rename = "sourcePort", default)]
    pub source_port: String,
    #[serde(rename = "destinationIP", default)]
    pub destination_ip: String,
    #[serde(rename = "destinationPort", default)]
    pub destination_port: String,
}

/// Snapshot payload returned by `GET /connections` or `WS /connections`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionsSnapshot {
    #[serde(rename = "uploadTotal", default)]
    pub upload_total: u64,
    #[serde(rename = "downloadTotal", default)]
    pub download_total: u64,
    #[serde(default)]
    pub connections: Vec<ClashConnection>,
}

/// Log entry streamed by `WS /logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashLogEntry {
    #[serde(rename = "type", default)]
    pub level: String,
    #[serde(default)]
    pub payload: String,
}

/// Loopback Clash API client bound strictly to `127.0.0.1:<port>`.
#[derive(Debug, Clone)]
pub struct ClashClient {
    port: u16,
    secret: Secret<String>,
    default_timeout: Duration,
}

impl ClashClient {
    pub fn new(port: u16, secret: Secret<String>) -> Self {
        Self {
            port,
            secret,
            default_timeout: Duration::from_secs(5),
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    async fn request(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Result<Vec<u8>, ClashError> {
        let fut = async {
            let stream = TcpStream::connect(("127.0.0.1", self.port))
                .await
                .map_err(|_| ClashError::NotRunning)?;
            let io = TokioIo::new(stream);
            let (mut sender, conn) = http1::handshake(io)
                .await
                .map_err(|_| ClashError::NotRunning)?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            let mut builder = Request::builder()
                .method(method)
                .uri(path_and_query)
                .header(header::HOST, format!("127.0.0.1:{}", self.port))
                .header(header::CONNECTION, "close");
            if !self.secret.expose_secret().is_empty() {
                builder = builder.header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", self.secret.expose_secret()),
                );
            }
            let body_bytes = if let Some(payload) = body {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Bytes::from(payload)
            } else {
                Bytes::new()
            };
            let req = builder
                .body(Full::new(body_bytes))
                .map_err(|err| ClashError::Protocol(format!("build request: {err}")))?;

            let resp = sender
                .send_request(req)
                .await
                .map_err(|_| ClashError::NotRunning)?;
            let status = resp.status();
            let mut body_stream = resp.into_body();
            let mut buf = Vec::new();
            while let Some(frame) = body_stream.frame().await {
                let frame = frame.map_err(|_| ClashError::NotRunning)?;
                if let Ok(chunk) = frame.into_data() {
                    if buf.len().saturating_add(chunk.len()) > MAX_REST_BODY_BYTES {
                        conn_task.abort();
                        return Err(ClashError::Protocol(
                            "Clash API response exceeded size limit".to_string(),
                        ));
                    }
                    buf.extend_from_slice(&chunk);
                }
            }
            conn_task.abort();

            if status.as_u16() >= 300 {
                let body_preview = if path_and_query.starts_with("/connections") {
                    // Never surface private engine connection error details in diagnostic errors.
                    String::new()
                } else {
                    sanitize_error_body(&buf)
                };
                return Err(ClashError::HttpStatus {
                    status: status.as_u16(),
                    body: body_preview,
                });
            }
            Ok(buf)
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ClashError::NotRunning)?
    }

    /// Perform one bounded readiness probe (`GET /version`).
    pub async fn ready(&self, timeout: Duration) -> Result<(), ClashError> {
        let _ = self.request(Method::GET, "/version", None, timeout).await?;
        Ok(())
    }

    /// Poll until the Clash API answers within `timeout`.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<(), ClashError> {
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            let step = remaining.clamp(Duration::from_millis(1), Duration::from_secs(1));
            match self.ready(step).await {
                Ok(()) => return Ok(()),
                Err(err) if Instant::now() >= deadline => return Err(err),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }

    async fn raw_modes(&self) -> Result<(String, Vec<String>), ClashError> {
        #[derive(Deserialize)]
        struct ConfigsResp {
            #[serde(default)]
            mode: String,
            #[serde(rename = "mode-list", default)]
            mode_list: Vec<String>,
        }
        let data = self
            .request(Method::GET, "/configs", None, self.default_timeout)
            .await?;
        let parsed: ConfigsResp = serde_json::from_slice(&data)
            .map_err(|err| ClashError::Protocol(format!("parse /configs: {err}")))?;
        Ok((parsed.mode, parsed.mode_list))
    }

    /// Return the active route strategy and available route strategies.
    pub async fn modes(&self) -> Result<(RouteStrategy, Vec<RouteStrategy>), ClashError> {
        let (mode_raw, list_raw) = self.raw_modes().await?;
        let active = RouteStrategy::parse_with_alias(&mode_raw).map_err(ClashError::Protocol)?;
        let mut available = Vec::new();
        for item in list_raw {
            if let Ok(parsed) = RouteStrategy::parse_with_alias(&item)
                && !available.contains(&parsed)
            {
                available.push(parsed);
            }
        }
        Ok((active, available))
    }

    /// Hot-switch the active routing strategy via `PATCH /configs` without restarting `sing-box`.
    pub async fn set_mode(&self, strategy: RouteStrategy) -> Result<(), ClashError> {
        let (_, raw_list) = self.raw_modes().await?;
        let target = raw_list
            .iter()
            .find(|candidate| candidate.as_str() == strategy.as_str())
            .or_else(|| {
                raw_list.iter().find(|candidate| {
                    RouteStrategy::parse_with_alias(candidate).ok() == Some(strategy)
                })
            })
            .cloned()
            .ok_or_else(|| {
                ClashError::InvalidChoice(format!(
                    "route `{}` is not offered by the active sing-box config",
                    strategy.as_str()
                ))
            })?;
        let body = serde_json::to_vec(&serde_json::json!({ "mode": target }))
            .map_err(|err| ClashError::Protocol(err.to_string()))?;
        let _ = self
            .request(Method::PATCH, "/configs", Some(body), self.default_timeout)
            .await?;
        Ok(())
    }

    /// Return the currently selected outbound and all choices for `selector`.
    pub async fn selected(&self, selector: &str) -> Result<(String, Vec<String>), ClashError> {
        #[derive(Deserialize)]
        struct ProxyResp {
            #[serde(default)]
            now: String,
            #[serde(default)]
            all: Vec<String>,
        }
        let path = format!("/proxies/{}", percent_encode_component(selector));
        let data = self
            .request(Method::GET, &path, None, self.default_timeout)
            .await?;
        let parsed: ProxyResp = serde_json::from_slice(&data)
            .map_err(|err| ClashError::Protocol(format!("parse {path}: {err}")))?;
        Ok((parsed.now, parsed.all))
    }

    /// Hot-switch `selector` (typically `"proxy"`) to `option` via `PUT /proxies/<selector>`.
    pub async fn select(&self, selector: &str, option: &str) -> Result<(), ClashError> {
        let (_, options) = self.selected(selector).await?;
        if !options.iter().any(|c| c == option) {
            return Err(ClashError::InvalidChoice(format!(
                "unknown protocol `{option}`; choose one of {}",
                options.join(", ")
            )));
        }
        let path = format!("/proxies/{}", percent_encode_component(selector));
        let body = serde_json::to_vec(&serde_json::json!({ "name": option }))
            .map_err(|err| ClashError::Protocol(err.to_string()))?;
        let _ = self
            .request(Method::PUT, &path, Some(body), self.default_timeout)
            .await?;
        Ok(())
    }

    /// Measure outbound latency via `GET /proxies/<name>/delay` (timeout clamped to 30s).
    pub async fn delay(&self, name: &str, timeout: Duration) -> Result<Duration, ClashError> {
        #[derive(Deserialize)]
        struct DelayResp {
            delay: u64,
        }
        let ms = timeout.as_millis().min(30_000) as u64;
        let path = format!(
            "/proxies/{}/delay?url={}&timeout={ms}",
            percent_encode_component(name),
            percent_encode_component(DELAY_TEST_URL),
        );
        let http_timeout = Duration::from_millis(ms) + Duration::from_secs(5);
        let data = self.request(Method::GET, &path, None, http_timeout).await?;
        let parsed: DelayResp = serde_json::from_slice(&data)
            .map_err(|err| ClashError::Protocol(format!("parse delay response: {err}")))?;
        Ok(Duration::from_millis(parsed.delay))
    }

    /// Fetch the current active connections snapshot (`GET /connections`).
    pub async fn connections(&self) -> Result<ConnectionsSnapshot, ClashError> {
        let data = self
            .request(Method::GET, "/connections", None, self.default_timeout)
            .await?;
        let snap: ConnectionsSnapshot = serde_json::from_slice(&data)
            .map_err(|err| ClashError::Protocol(format!("parse /connections: {err}")))?;
        if snap.connections.len() > MAX_CONNECTIONS_SNAPSHOT {
            return Err(ClashError::Protocol(
                "connections snapshot exceeded bound".to_string(),
            ));
        }
        Ok(snap)
    }

    /// Close a single active connection by ID (`DELETE /connections/<id>`).
    pub async fn close_connection(&self, id: &str) -> Result<(), ClashError> {
        let path = format!("/connections/{}", percent_encode_component(id));
        let _ = self
            .request(Method::DELETE, &path, None, self.default_timeout)
            .await?;
        Ok(())
    }

    /// Close all active connections (`DELETE /connections`).
    pub async fn close_all_connections(&self) -> Result<(), ClashError> {
        let _ = self
            .request(Method::DELETE, "/connections", None, self.default_timeout)
            .await?;
        Ok(())
    }

    /// Open a streaming WebSocket connection to `/connections`.
    pub async fn subscribe_connections(&self) -> Result<ClashWebSocket, ClashError> {
        ClashWebSocket::connect(
            self.port,
            &self.secret,
            "/connections",
            self.default_timeout,
        )
        .await
    }

    /// Open a streaming WebSocket connection to `/logs?level=<level>`.
    pub async fn subscribe_logs(&self, level: &str) -> Result<ClashWebSocket, ClashError> {
        let path = format!("/logs?level={}", percent_encode_component(level));
        ClashWebSocket::connect(self.port, &self.secret, &path, self.default_timeout).await
    }
}

/// Pure-Rust RFC 6455 loopback WebSocket stream for Clash `/connections` and `/logs`.
///
/// Stores incremental byte-buffer and fragment-assembly state on the struct so
/// [`Self::next_text`] is cancel-safe when driven inside `tokio::select!` (e.g. TUI loops).
pub struct ClashWebSocket {
    reader: tokio::net::tcp::OwnedReadHalf,
    writer: tokio::net::tcp::OwnedWriteHalf,
    read_buf: Vec<u8>,
    assembled: Vec<u8>,
    collecting: bool,
}

async fn read_header_line_bounded<R>(
    reader: &mut BufReader<R>,
    total_bytes: &mut usize,
) -> Result<String, ClashError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|_| ClashError::NotRunning)?;
        if available.is_empty() {
            return Err(ClashError::Protocol(
                "unexpected EOF during WebSocket handshake".to_string(),
            ));
        }
        let nl_pos = available.iter().position(|&b| b == b'\n');
        let take = nl_pos.map(|p| p + 1).unwrap_or(available.len());
        if buf.len().saturating_add(take) > MAX_HTTP_HEADER_LINE_BYTES
            || total_bytes.saturating_add(take) > MAX_HTTP_HEADERS_TOTAL_BYTES
        {
            return Err(ClashError::Protocol(
                "WebSocket handshake headers exceeded size limit".to_string(),
            ));
        }
        buf.extend_from_slice(&available[..take]);
        *total_bytes += take;
        reader.consume(take);
        if nl_pos.is_some() {
            return Ok(String::from_utf8_lossy(&buf).to_string());
        }
    }
}

impl ClashWebSocket {
    async fn connect(
        port: u16,
        secret: &Secret<String>,
        path_and_query: &str,
        timeout: Duration,
    ) -> Result<Self, ClashError> {
        let fut = async {
            let stream = TcpStream::connect(("127.0.0.1", port))
                .await
                .map_err(|_| ClashError::NotRunning)?;
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);

            let mut nonce = [0u8; 16];
            getrandom::getrandom(&mut nonce)
                .map_err(|err| ClashError::Protocol(format!("ws nonce: {err}")))?;
            let ws_key = STANDARD.encode(nonce);

            let mut req = format!(
                "GET {path_and_query} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: {ws_key}\r\n\
                 Sec-WebSocket-Version: 13\r\n"
            );
            if !secret.expose_secret().is_empty() {
                req.push_str(&format!(
                    "Authorization: Bearer {}\r\n",
                    secret.expose_secret()
                ));
            }
            req.push_str("\r\n");

            write_half
                .write_all(req.as_bytes())
                .await
                .map_err(|_| ClashError::NotRunning)?;
            write_half
                .flush()
                .await
                .map_err(|_| ClashError::NotRunning)?;

            let mut total_hdr_bytes = 0usize;
            let status_line = read_header_line_bounded(&mut reader, &mut total_hdr_bytes).await?;
            let status_code = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| ClashError::Protocol("invalid WebSocket status line".to_string()))?;

            let mut accept_header: Option<String> = None;
            loop {
                let line = read_header_line_bounded(&mut reader, &mut total_hdr_bytes).await?;
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((name, val)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("sec-websocket-accept")
                {
                    accept_header = Some(val.trim().to_string());
                }
            }

            if status_code != StatusCode::SWITCHING_PROTOCOLS.as_u16() {
                return Err(ClashError::HttpStatus {
                    status: status_code,
                    body: String::new(),
                });
            }

            let expected_accept = websocket_accept_key(&ws_key);
            if accept_header.as_deref() != Some(expected_accept.as_str()) {
                return Err(ClashError::Protocol(
                    "invalid Sec-WebSocket-Accept header".to_string(),
                ));
            }

            // Preserve any unread WebSocket frame bytes already buffered by `BufReader`.
            let leftover = reader.buffer().to_vec();
            let raw_read = reader.into_inner();
            Ok(Self {
                reader: raw_read,
                writer: write_half,
                read_buf: leftover,
                assembled: Vec::new(),
                collecting: false,
            })
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ClashError::NotRunning)?
    }

    fn try_decode_frame(&mut self) -> Result<Option<(bool, u8, Vec<u8>)>, ClashError> {
        if self.read_buf.len() < 2 {
            return Ok(None);
        }
        let fin = (self.read_buf[0] & 0x80) != 0;
        let opcode = self.read_buf[0] & 0x0f;
        let masked = (self.read_buf[1] & 0x80) != 0;
        let len_code = self.read_buf[1] & 0x7f;

        let (payload_len, mut offset): (usize, usize) = match len_code {
            0..=125 => (len_code as usize, 2),
            126 => {
                if self.read_buf.len() < 4 {
                    return Ok(None);
                }
                (
                    u16::from_be_bytes([self.read_buf[2], self.read_buf[3]]) as usize,
                    4,
                )
            }
            127 => {
                if self.read_buf.len() < 10 {
                    return Ok(None);
                }
                let n = u64::from_be_bytes([
                    self.read_buf[2],
                    self.read_buf[3],
                    self.read_buf[4],
                    self.read_buf[5],
                    self.read_buf[6],
                    self.read_buf[7],
                    self.read_buf[8],
                    self.read_buf[9],
                ]);
                let len = usize::try_from(n)
                    .map_err(|_| ClashError::Protocol("ws frame too large".to_string()))?;
                (len, 10)
            }
            _ => unreachable!(),
        };

        if payload_len > MAX_WS_FRAME_BYTES
            || self.assembled.len().saturating_add(payload_len) > MAX_WS_FRAME_BYTES
        {
            return Err(ClashError::Protocol(
                "WebSocket frame exceeded size limit".to_string(),
            ));
        }

        let mask_key = if masked {
            if self.read_buf.len() < offset + 4 {
                return Ok(None);
            }
            let key = [
                self.read_buf[offset],
                self.read_buf[offset + 1],
                self.read_buf[offset + 2],
                self.read_buf[offset + 3],
            ];
            offset += 4;
            Some(key)
        } else {
            None
        };

        if self.read_buf.len() < offset + payload_len {
            return Ok(None);
        }

        let mut payload = self.read_buf[offset..offset + payload_len].to_vec();
        self.read_buf.drain(0..offset + payload_len);
        if let Some(mask) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        Ok(Some((fin, opcode, payload)))
    }

    /// Cancel-safe read of the next text message frame (assembling continuation fragments
    /// and replying to pings). Returns `Ok(None)` on clean server close / EOF.
    pub async fn next_text(&mut self) -> Result<Option<String>, ClashError> {
        loop {
            if let Some((fin, opcode, payload)) = self.try_decode_frame()? {
                match opcode {
                    0x8 => {
                        let _ = self.send_control_frame(0x8, &[]).await;
                        return Ok(None);
                    }
                    0x9 => {
                        self.send_control_frame(0xA, &payload).await?;
                    }
                    0xA => {}
                    0x1 => {
                        self.assembled.clear();
                        self.assembled.extend_from_slice(&payload);
                        if fin {
                            let bytes = std::mem::take(&mut self.assembled);
                            self.collecting = false;
                            let text = String::from_utf8(bytes)
                                .map_err(|err| ClashError::Protocol(format!("ws utf8: {err}")))?;
                            return Ok(Some(text));
                        }
                        self.collecting = true;
                    }
                    0x0 if self.collecting => {
                        self.assembled.extend_from_slice(&payload);
                        if fin {
                            let bytes = std::mem::take(&mut self.assembled);
                            self.collecting = false;
                            let text = String::from_utf8(bytes)
                                .map_err(|err| ClashError::Protocol(format!("ws utf8: {err}")))?;
                            return Ok(Some(text));
                        }
                    }
                    _ => {}
                }
                continue;
            }

            let mut chunk = [0u8; 4096];
            let n = self
                .reader
                .read(&mut chunk)
                .await
                .map_err(|err| ClashError::Protocol(format!("ws read: {err}")))?;
            if n == 0 {
                return Ok(None);
            }
            if self.read_buf.len().saturating_add(n) > MAX_WS_FRAME_BYTES + 16 {
                return Err(ClashError::Protocol(
                    "WebSocket buffer exceeded size limit".to_string(),
                ));
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn send_control_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), ClashError> {
        let len = payload.len().min(125);
        let mut mask = [0u8; 4];
        getrandom::getrandom(&mut mask)
            .map_err(|err| ClashError::Protocol(format!("ws mask: {err}")))?;
        let mut frame = Vec::with_capacity(6 + len);
        frame.push(0x80 | (opcode & 0x0f));
        frame.push(0x80 | (len as u8));
        frame.extend_from_slice(&mask);
        for (i, &b) in payload[..len].iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.writer
            .write_all(&frame)
            .await
            .map_err(|err| ClashError::Protocol(format!("ws write control: {err}")))?;
        self.writer
            .flush()
            .await
            .map_err(|err| ClashError::Protocol(format!("ws flush control: {err}")))
    }

    /// Read and deserialize the next `/connections` snapshot frame (bounded to `MAX_CONNECTIONS_SNAPSHOT`).
    pub async fn next_connections_snapshot(
        &mut self,
    ) -> Result<Option<ConnectionsSnapshot>, ClashError> {
        let Some(text) = self.next_text().await? else {
            return Ok(None);
        };
        let snap: ConnectionsSnapshot = serde_json::from_str(&text)
            .map_err(|err| ClashError::Protocol(format!("parse ws connections: {err}")))?;
        if snap.connections.len() > MAX_CONNECTIONS_SNAPSHOT {
            return Err(ClashError::Protocol(
                "WebSocket connections snapshot exceeded bound".to_string(),
            ));
        }
        Ok(Some(snap))
    }

    /// Read and deserialize the next `/logs` entry frame.
    pub async fn next_log_entry(&mut self) -> Result<Option<ClashLogEntry>, ClashError> {
        let Some(text) = self.next_text().await? else {
            return Ok(None);
        };
        let entry: ClashLogEntry = serde_json::from_str(&text)
            .map_err(|err| ClashError::Protocol(format!("parse ws log: {err}")))?;
        Ok(Some(entry))
    }
}

/// Compute RFC 6455 `Sec-WebSocket-Accept` = `base64(SHA1(key + GUID))`.
pub fn websocket_accept_key(sec_websocket_key: &str) -> String {
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut input = Vec::with_capacity(sec_websocket_key.len() + GUID.len());
    input.extend_from_slice(sec_websocket_key.as_bytes());
    input.extend_from_slice(GUID.as_bytes());
    STANDARD.encode(sha1_rfc3174(&input))
}

/// Pure-Rust RFC 3174 SHA-1 used exclusively for the RFC 6455 WebSocket handshake.
fn sha1_rfc3174(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;

    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn websocket_accept_key_matches_rfc6455_vector() {
        assert_eq!(
            websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn clash_client_rest_and_websocket_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode = Arc::new(Mutex::new("china-direct".to_string()));
        let selected = Arc::new(Mutex::new("snell".to_string()));
        let closed_ids = Arc::new(Mutex::new(Vec::<String>::new()));

        let mode_srv = Arc::clone(&mode);
        let sel_srv = Arc::clone(&selected);
        let closed_srv = Arc::clone(&closed_ids);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mode_c = Arc::clone(&mode_srv);
                let sel_c = Arc::clone(&sel_srv);
                let closed_c = Arc::clone(&closed_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");

                    assert!(
                        req.contains("Authorization: Bearer clash-secret")
                            || req.contains("authorization: Bearer clash-secret"),
                        "missing bearer auth in {req}"
                    );

                    if req.to_ascii_lowercase().contains("upgrade: websocket") {
                        let key = req
                            .lines()
                            .find_map(|l| {
                                l.split_once(':')
                                    .filter(|(k, _)| {
                                        k.trim().eq_ignore_ascii_case("sec-websocket-key")
                                    })
                                    .map(|(_, v)| v.trim().to_string())
                            })
                            .unwrap();
                        let accept = websocket_accept_key(&key);
                        let resp = format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                        let msg = if path.starts_with("/logs") {
                            r#"{"type":"info","payload":"inbound mixed started"}"#
                        } else {
                            r#"{"uploadTotal":10,"downloadTotal":20,"connections":[{"id":"c1","upload":10,"download":20,"chains":["snell"],"metadata":{"host":"example.com","network":"tcp"}}]}"#
                        };
                        let bytes = msg.as_bytes();
                        let mut frame = vec![0x81u8];
                        if bytes.len() <= 125 {
                            frame.push(bytes.len() as u8);
                        } else {
                            frame.push(126);
                            frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                        }
                        frame.extend_from_slice(bytes);
                        sock.write_all(&frame).await.unwrap();
                        // Send close frame
                        sock.write_all(&[0x88, 0x00]).await.unwrap();
                        return;
                    }

                    let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    let (status, resp_body) = match (method, path) {
                        ("GET", "/version") => ("200 OK", r#"{"version":"1.14.3"}"#.to_string()),
                        ("GET", "/configs") => (
                            "200 OK",
                            format!(
                                r#"{{"mode":"{}","mode-list":["direct","ai-only","gfw-proxy","china-direct","global"]}}"#,
                                *mode_c.lock().unwrap()
                            ),
                        ),
                        ("PATCH", "/configs") => {
                            let v: serde_json::Value = serde_json::from_str(body_str).unwrap();
                            *mode_c.lock().unwrap() = v["mode"].as_str().unwrap().to_string();
                            ("204 No Content", String::new())
                        }
                        ("GET", "/proxies/proxy") => (
                            "200 OK",
                            format!(
                                r#"{{"now":"{}","all":["snell","trojan","hysteria2"]}}"#,
                                *sel_c.lock().unwrap()
                            ),
                        ),
                        ("PUT", "/proxies/proxy") => {
                            let v: serde_json::Value = serde_json::from_str(body_str).unwrap();
                            *sel_c.lock().unwrap() = v["name"].as_str().unwrap().to_string();
                            ("204 No Content", String::new())
                        }
                        ("DELETE", p) if p.starts_with("/connections/") => {
                            closed_c
                                .lock()
                                .unwrap()
                                .push(p.trim_start_matches("/connections/").to_string());
                            ("204 No Content", String::new())
                        }
                        _ => ("404 Not Found", "not found".to_string()),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                });
            }
        });

        let client = ClashClient::new(port, Secret::from("clash-secret"));
        client.wait_ready(Duration::from_secs(2)).await.unwrap();

        let (cur, all) = client.modes().await.unwrap();
        assert_eq!(cur, RouteStrategy::ChinaDirect);
        assert_eq!(all.len(), 5);
        client.set_mode(RouteStrategy::AiOnly).await.unwrap();
        assert_eq!(client.modes().await.unwrap().0, RouteStrategy::AiOnly);

        let (now, choices) = client.selected(PROXY_SELECTOR).await.unwrap();
        assert_eq!(now, "snell");
        assert_eq!(choices, vec!["snell", "trojan", "hysteria2"]);
        client.select(PROXY_SELECTOR, "trojan").await.unwrap();
        assert_eq!(*selected.lock().unwrap(), "trojan");

        client.close_connection("conn-42").await.unwrap();
        assert_eq!(*closed_ids.lock().unwrap(), vec!["conn-42".to_string()]);

        let mut ws_conns = client.subscribe_connections().await.unwrap();
        let snap = ws_conns.next_connections_snapshot().await.unwrap().unwrap();
        assert_eq!(snap.connections.len(), 1);
        assert_eq!(snap.connections[0].metadata.host, "example.com");

        let mut ws_logs = client.subscribe_logs("info").await.unwrap();
        let log = ws_logs.next_log_entry().await.unwrap().unwrap();
        assert_eq!(log.level, "info");
        assert!(log.payload.contains("mixed"));

        srv.abort();
    }
}
