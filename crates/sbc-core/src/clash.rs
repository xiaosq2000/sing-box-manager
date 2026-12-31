//! Loopback Clash API REST and RFC 6455 WebSocket client for `sing-box`
//! (`/version`, `/configs`, `/proxies`, `/connections`, `/logs`).

use std::fmt;
use std::time::{Duration, Instant};

use crate::http_io;
use futures_util::StreamExt;
use http::{Method, header};
use sbm_model::{RouteStrategy, Secret, percent_encode_component};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{
    Error as WsError, Message, client::IntoClientRequest, protocol::WebSocketConfig,
};
use tokio_tungstenite::{WebSocketStream, client_async_with_config};

/// Selector tag holding the proxy protocol outbounds.
pub const PROXY_SELECTOR: &str = "proxy";

/// Default HTTPS probe URL used by Clash `/proxies/<name>/delay`.
pub const DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";

const MAX_REST_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONNECTIONS_SNAPSHOT: usize = 4096;
const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;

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
        let client = http_io::client_builder(None)
            .map_err(ClashError::Protocol)?
            .build()
            .map_err(|err| ClashError::Protocol(format!("build HTTP client: {err}")))?;
        let url = format!("http://127.0.0.1:{}{path_and_query}", self.port);
        let mut request = client.request(method, url).timeout(timeout);
        let secret = self.secret.expose_secret();
        if !secret.is_empty() {
            request = request.bearer_auth(secret);
        }
        if let Some(payload) = body {
            request = request
                .header(header::CONTENT_TYPE, "application/json")
                .body(payload);
        }
        let mut response = request.send().await.map_err(|err| {
            if err.is_builder() {
                ClashError::Protocol(format!("build request: {}", err.without_url()))
            } else {
                ClashError::NotRunning
            }
        })?;
        let status = response.status().as_u16();
        let mut buf = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ClashError::NotRunning)? {
            if buf.len().saturating_add(chunk.len()) > MAX_REST_BODY_BYTES {
                return Err(ClashError::Protocol(
                    "Clash API response exceeded size limit".to_string(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }

        if status >= 300 {
            let body = if path_and_query.starts_with("/connections") {
                // Never surface private engine connection error details in diagnostic errors.
                String::new()
            } else {
                sanitize_error_body(&buf)
            };
            return Err(ClashError::HttpStatus { status, body });
        }
        Ok(buf)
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
        self.subscribe("/connections").await
    }

    /// Open a streaming WebSocket connection to `/logs?level=<level>`.
    pub async fn subscribe_logs(&self, level: &str) -> Result<ClashWebSocket, ClashError> {
        let path = format!("/logs?level={}", percent_encode_component(level));
        self.subscribe(&path).await
    }

    async fn subscribe(&self, path: &str) -> Result<ClashWebSocket, ClashError> {
        let mut request = format!("ws://127.0.0.1:{}{path}", self.port)
            .into_client_request()
            .map_err(|err| ClashError::Protocol(format!("build WebSocket request: {err}")))?;
        let secret = self.secret.expose_secret();
        if !secret.is_empty() {
            let value = format!("Bearer {secret}").parse().map_err(|_| {
                ClashError::Protocol("invalid WebSocket authorization header".into())
            })?;
            request.headers_mut().insert(header::AUTHORIZATION, value);
        }
        let config = WebSocketConfig::default()
            .max_frame_size(Some(MAX_WS_FRAME_BYTES))
            .max_message_size(Some(MAX_WS_FRAME_BYTES));

        tokio::time::timeout(self.default_timeout, async {
            let tcp = TcpStream::connect(("127.0.0.1", self.port))
                .await
                .map_err(|_| ClashError::NotRunning)?;
            let (stream, _) = client_async_with_config(request, tcp, Some(config))
                .await
                .map_err(|err| match err {
                    WsError::Io(_) => ClashError::NotRunning,
                    WsError::Http(response) => ClashError::HttpStatus {
                        status: response.status().as_u16(),
                        body: String::new(),
                    },
                    _ => ClashError::Protocol(format!("WebSocket handshake: {err}")),
                })?;
            Ok(ClashWebSocket { stream })
        })
        .await
        .map_err(|_| ClashError::NotRunning)?
    }
}

/// Loopback WebSocket stream for Clash `/connections` and `/logs`.
pub struct ClashWebSocket {
    stream: WebSocketStream<TcpStream>,
}

impl ClashWebSocket {
    /// Cancel-safe in `tokio::select!`: tungstenite owns partial messages and
    /// flushes automatic control replies as we poll the stream.
    pub async fn next_text(&mut self) -> Result<Option<String>, ClashError> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Text(text))) => return Ok(Some(text.to_string())),
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Ok(Message::Binary(_))) => {
                    return Err(ClashError::Protocol(
                        "unexpected binary WebSocket message".into(),
                    ));
                }
                Some(Err(tokio_tungstenite::tungstenite::Error::Protocol(
                    tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
                ))) => return Ok(None),
                Some(Err(err)) => return Err(ClashError::Protocol(format!("ws read: {err}"))),
            }
        }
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

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use futures_util::SinkExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::handshake::server::Request;
    use tokio_tungstenite::tungstenite::protocol::frame::{
        Frame,
        coding::{Data, OpCode},
    };

    use super::*;

    #[tokio::test]
    async fn clash_client_rest_round_trip() {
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

                    let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    if !body_str.is_empty() {
                        assert!(
                            req.to_ascii_lowercase()
                                .contains("content-type: application/json")
                        );
                    }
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
                        ("GET", "/connections") => ("403 Forbidden", "private details".into()),
                        _ => ("404 Not Found", "not\nfound".into()),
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

        assert_eq!(
            client.connections().await.unwrap_err(),
            ClashError::HttpStatus {
                status: 403,
                body: String::new()
            }
        );
        assert_eq!(
            client.selected("missing").await.unwrap_err(),
            ClashError::HttpStatus {
                status: 404,
                body: "notfound".into()
            }
        );
        srv.abort();
    }

    #[tokio::test]
    async fn rest_rejects_oversized_body_without_content_length() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = ClashClient::new(listener.local_addr().unwrap().port(), Secret::from(""));
        let server = async {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            assert!(
                !String::from_utf8_lossy(&buf[..n])
                    .to_ascii_lowercase()
                    .contains("authorization:")
            );
            sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            sock.write_all(&vec![b'x'; MAX_REST_BODY_BYTES + 1])
                .await
                .unwrap();
        };
        let ((), result) = tokio::join!(server, client.ready(Duration::from_secs(5)));
        assert!(matches!(result, Err(ClashError::Protocol(_))));
    }

    async fn websocket_pair(path: &str) -> (ClashWebSocket, WebSocketStream<TcpStream>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = ClashClient::new(
            listener.local_addr().unwrap().port(),
            Secret::from("clash-secret"),
        );
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_hdr_async(tcp, |req: &Request, response| {
                assert_eq!(req.uri(), path);
                assert_eq!(req.headers()[header::AUTHORIZATION], "Bearer clash-secret");
                Ok(response)
            })
            .await
            .unwrap()
        };
        let subscribe = async {
            match path {
                "/connections" => client.subscribe_connections().await,
                "/logs?level=info" => client.subscribe_logs("info").await,
                _ => unreachable!(),
            }
            .unwrap()
        };
        tokio::join!(subscribe, server)
    }

    #[tokio::test]
    async fn clash_client_websocket_round_trip() {
        let (mut ws_conns, mut server) = websocket_pair("/connections").await;
        server.send(Message::text(
            r#"{"uploadTotal":10,"downloadTotal":20,"connections":[{"id":"c1","upload":10,"download":20,"chains":["snell"],"metadata":{"host":"example.com","network":"tcp"}}]}"#
        )).await.unwrap();
        server.close(None).await.unwrap();
        let snap = ws_conns.next_connections_snapshot().await.unwrap().unwrap();
        assert_eq!(snap.connections.len(), 1);
        assert_eq!(snap.connections[0].metadata.host, "example.com");
        assert_eq!(ws_conns.next_text().await.unwrap(), None);

        let (mut ws_logs, mut server) = websocket_pair("/logs?level=info").await;
        server
            .send(Message::Ping(b"probe".as_slice().into()))
            .await
            .unwrap();
        tokio::select! {
            msg = ws_logs.next_text() => panic!("unexpected message: {msg:?}"),
            pong = server.next() => assert_eq!(pong.unwrap().unwrap(), Message::Pong(b"probe".as_slice().into())),
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("missing automatic pong"),
        }
        server
            .send(Message::text(
                r#"{"type":"info","payload":"inbound mixed started"}"#,
            ))
            .await
            .unwrap();
        let log = ws_logs.next_log_entry().await.unwrap().unwrap();
        assert_eq!(log.level, "info");
        assert!(log.payload.contains("mixed"));
    }

    #[tokio::test]
    async fn websocket_rejects_oversized_fragmented_message() {
        let (mut ws, mut server) = websocket_pair("/connections").await;
        let send = async {
            for (opcode, len, fin) in [
                (Data::Text, MAX_WS_FRAME_BYTES / 2, false),
                (Data::Continue, MAX_WS_FRAME_BYTES / 2 + 1, true),
            ] {
                let frame = Frame::message(vec![b'x'; len], OpCode::Data(opcode), fin);
                server.send(Message::Frame(frame)).await.unwrap();
            }
        };
        let ((), result) = tokio::join!(send, ws.next_text());
        assert!(matches!(result, Err(ClashError::Protocol(_))));
    }
}
