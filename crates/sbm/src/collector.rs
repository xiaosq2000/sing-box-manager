//! Single-channel `sing-box` 1.14 `services: [{ type: "api" }]` gRPC stream collector
//! with replay deduplication (`connection_checkpoints`) and batched SQLite WAL persistence.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use chrono::{DateTime, NaiveDate, Utc};
use http::{Request, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use sbm_model::Protocol;
use sbm_ui::safe_text;
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};

use crate::proto::{
    Connection, ConnectionEvent, ConnectionEvents, DEFAULT_STREAM_INTERVAL_NS, EVENT_CLOSED,
    EVENT_NEW, EVENT_UPDATE, SUBSCRIBE_CONNECTIONS_PATH, SubscribeConnectionsRequest,
    encode_grpc_frame,
};
use crate::store::{ConnectionCheckpoint, Store, TrafficBatch, TrafficCommitError, UsageDelta};
use crate::time::local_date;

const MAX_DOMAIN_LEN: usize = 253;
const MAX_GRPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const DEFAULT_MAX_CLOSED_CHECKPOINTS: usize = 2048;

/// Snapshot of a currently active connection for `sbm live`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveConnectionView {
    pub id: String,
    pub username: String,
    pub protocol: String,
    pub network: String,
    pub destination: String,
    pub domain: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Debug, Clone)]
struct TrackedConnection {
    account_id: i64,
    protocol: String,
    domain: String,
    network: String,
    destination: String,
    accounted_upload: u64,
    accounted_download: u64,
    closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DeltaKey {
    usage_date: NaiveDate,
    account_id: i64,
    protocol: String,
    domain: Option<String>,
}

/// Pure deterministic state machine converting `SubscribeConnections` frames into
/// deduplicated incremental SQLite batches scoped to `node_id`.
pub struct ConnectionAggregator {
    node_id: String,
    timezone: String,
    record_domains: bool,
    max_closed_checkpoints: usize,
    checkpoints: HashMap<String, ConnectionCheckpoint>,
    closed_order: VecDeque<String>,
    live: HashMap<String, TrackedConnection>,
    pending: HashMap<DeltaKey, (u64, u64, u64)>,
    dirty_checkpoints: HashSet<String>,
    removed_checkpoints: HashSet<String>,
}

impl ConnectionAggregator {
    pub fn new(
        node_id: String,
        timezone: String,
        record_domains: bool,
        mut prior: HashMap<String, ConnectionCheckpoint>,
    ) -> Self {
        let mut closed_order = VecDeque::new();
        for (id, cp) in &mut prior {
            if !record_domains {
                cp.domain.clear();
            }
            if cp.closed {
                closed_order.push_back(id.clone());
            }
        }
        Self {
            node_id,
            timezone,
            record_domains,
            max_closed_checkpoints: DEFAULT_MAX_CLOSED_CHECKPOINTS,
            checkpoints: prior,
            closed_order,
            live: HashMap::new(),
            pending: HashMap::new(),
            dirty_checkpoints: HashSet::new(),
            removed_checkpoints: HashSet::new(),
        }
    }

    /// Override the maximum number of closed replay checkpoints retained in memory and SQLite.
    pub fn with_max_closed_checkpoints(mut self, max_closed: usize) -> Self {
        self.max_closed_checkpoints = max_closed;
        self.prune_closed_checkpoints();
        self
    }

    fn prune_closed_checkpoints(&mut self) {
        while self.closed_order.len() > self.max_closed_checkpoints {
            let Some(oldest) = self.closed_order.pop_front() else {
                break;
            };
            if self.checkpoints.get(&oldest).is_some_and(|cp| cp.closed) {
                self.checkpoints.remove(&oldest);
                self.dirty_checkpoints.remove(&oldest);
                self.removed_checkpoints.insert(oldest);
            }
        }
    }

    /// Return current live connections (sorted by descending total bytes).
    pub fn live_connections(
        &self,
        names: &HashMap<i64, String>,
        filter: Option<i64>,
    ) -> Vec<LiveConnectionView> {
        let mut list: Vec<LiveConnectionView> = self
            .live
            .iter()
            .filter(|(_, rec)| !rec.closed && filter.is_none_or(|id| id == rec.account_id))
            .filter_map(|(id, rec)| {
                Some(LiveConnectionView {
                    id: id.clone(),
                    username: names.get(&rec.account_id)?.clone(),
                    protocol: rec.protocol.clone(),
                    network: rec.network.clone(),
                    destination: rec.destination.clone(),
                    domain: rec.domain.clone(),
                    upload_bytes: rec.accounted_upload,
                    download_bytes: rec.accounted_download,
                })
            })
            .collect();
        list.sort_by(|a, b| {
            (b.upload_bytes + b.download_bytes)
                .cmp(&(a.upload_bytes + a.download_bytes))
                .then_with(|| a.id.cmp(&b.id))
        });
        list
    }

    /// Apply one `ConnectionEvents` frame from `SubscribeConnections`.
    pub fn apply_frame(&mut self, frame: &ConnectionEvents, now_utc: DateTime<Utc>) {
        if frame.reset {
            let replayed: HashSet<&str> = frame.events.iter().map(|e| e.id.as_str()).collect();
            let stale: Vec<String> = self
                .checkpoints
                .keys()
                .filter(|id| !replayed.contains(id.as_str()))
                .cloned()
                .collect();
            for id in stale {
                self.checkpoints.remove(&id);
                self.dirty_checkpoints.remove(&id);
                self.removed_checkpoints.insert(id);
            }
            self.closed_order
                .retain(|id| replayed.contains(id.as_str()));
            self.live.clear();
        }
        for event in &frame.events {
            self.apply_event(event, now_utc);
        }
    }

    fn event_date(&self, closed_at_raw: i64, now_utc: DateTime<Utc>) -> NaiveDate {
        let effective_utc = parse_sing_box_timestamp(closed_at_raw).unwrap_or(now_utc);
        local_date(effective_utc, &self.timezone).unwrap_or_else(|_| effective_utc.date_naive())
    }

    fn apply_event(&mut self, event: &ConnectionEvent, now_utc: DateTime<Utc>) {
        let conn_id = if !event.id.is_empty() {
            event.id.clone()
        } else if let Some(c) = &event.connection {
            c.id.clone()
        } else {
            return;
        };
        if conn_id.is_empty() {
            return;
        }

        let today = self.event_date(0, now_utc);

        match event.r#type {
            EVENT_NEW => {
                let Some(conn) = &event.connection else {
                    return;
                };
                let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                    return;
                };
                let domain = extract_domain(conn);
                let total_up = conn.uplink_total.max(conn.uplink).max(0) as u64;
                let total_down = conn.downlink_total.max(conn.downlink).max(0) as u64;
                let is_closed = conn.closed_at > 0;
                let event_date = if is_closed {
                    self.event_date(conn.closed_at, now_utc)
                } else {
                    today
                };

                let (prior_up, prior_down, is_first_seen) = if let Some(cp) = self
                    .checkpoints
                    .get(&conn_id)
                    .filter(|cp| cp.account_id == account_id && cp.protocol == protocol)
                {
                    (cp.accounted_upload, cp.accounted_download, false)
                } else {
                    (0, 0, true)
                };

                let delta_up = total_up.saturating_sub(prior_up);
                let delta_down = total_down.saturating_sub(prior_down);
                let conn_inc = u64::from(is_first_seen);

                let new_up = prior_up.max(total_up);
                let new_down = prior_down.max(total_down);

                self.record_delta(
                    event_date, account_id, &protocol, &domain, delta_up, delta_down, conn_inc,
                );

                let cp_domain = if self.record_domains {
                    domain.clone()
                } else {
                    String::new()
                };
                self.update_checkpoint(
                    conn_id.clone(),
                    account_id,
                    protocol.clone(),
                    cp_domain,
                    new_up,
                    new_down,
                    is_closed,
                );
                if !is_closed {
                    self.live.insert(
                        conn_id,
                        TrackedConnection {
                            account_id,
                            protocol,
                            domain,
                            network: safe_text(&conn.network),
                            destination: safe_text(&conn.destination),
                            accounted_upload: new_up,
                            accounted_download: new_down,
                            closed: false,
                        },
                    );
                } else {
                    self.live.remove(&conn_id);
                }
            }
            EVENT_UPDATE => {
                let Some(rec) = self.live.get_mut(&conn_id) else {
                    return;
                };
                let d_up = event.uplink_delta.max(0) as u64;
                let d_down = event.downlink_delta.max(0) as u64;
                if d_up == 0 && d_down == 0 {
                    return;
                }
                rec.accounted_upload = rec.accounted_upload.saturating_add(d_up);
                rec.accounted_download = rec.accounted_download.saturating_add(d_down);
                let account_id = rec.account_id;
                let protocol = rec.protocol.clone();
                let domain = rec.domain.clone();
                let new_up = rec.accounted_upload;
                let new_down = rec.accounted_download;

                self.record_delta(today, account_id, &protocol, &domain, d_up, d_down, 0);
                let cp_domain = if self.record_domains {
                    domain
                } else {
                    String::new()
                };
                self.update_checkpoint(
                    conn_id, account_id, protocol, cp_domain, new_up, new_down, false,
                );
            }
            EVENT_CLOSED => {
                // Validate before removing live state: a bad frame must not consume the
                // checkpoint or prevent a later legitimate delta/close.
                let supplied = if let Some(conn) = &event.connection {
                    let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                        return;
                    };
                    if self
                        .live
                        .get(&conn_id)
                        .is_some_and(|r| r.account_id != account_id || r.protocol != protocol)
                        || self
                            .checkpoints
                            .get(&conn_id)
                            .is_some_and(|r| r.account_id != account_id || r.protocol != protocol)
                    {
                        return;
                    }
                    Some((account_id, protocol, conn))
                } else {
                    None
                };
                let mut d_up = event.uplink_delta.max(0) as u64;
                let mut d_down = event.downlink_delta.max(0) as u64;
                let closed_at_raw = if event.closed_at > 0 {
                    event.closed_at
                } else {
                    event.connection.as_ref().map_or(0, |c| c.closed_at)
                };
                let event_date = self.event_date(closed_at_raw, now_utc);

                let info = if let Some(rec) = self.live.remove(&conn_id) {
                    Some((
                        rec.account_id,
                        rec.protocol,
                        rec.domain,
                        rec.accounted_upload,
                        rec.accounted_download,
                    ))
                } else if let Some(cp) = self.checkpoints.get(&conn_id) {
                    Some((
                        cp.account_id,
                        cp.protocol.clone(),
                        cp.domain.clone(),
                        cp.accounted_upload,
                        cp.accounted_download,
                    ))
                } else {
                    supplied.map(|(id, proto, conn)| (id, proto, extract_domain(conn), 0, 0))
                };

                let Some((account_id, protocol, domain, prior_up, prior_down)) = info else {
                    return;
                };

                // Reconcile against authoritative totals when sing-box includes the connection object.
                if let Some(conn) = &event.connection {
                    let final_up = conn.uplink_total.max(conn.uplink).max(0) as u64;
                    let final_down = conn.downlink_total.max(conn.downlink).max(0) as u64;
                    if final_up > 0 || final_down > 0 {
                        d_up = final_up.saturating_sub(prior_up);
                        d_down = final_down.saturating_sub(prior_down);
                    }
                }

                let new_up = prior_up.saturating_add(d_up);
                let new_down = prior_down.saturating_add(d_down);

                self.record_delta(event_date, account_id, &protocol, &domain, d_up, d_down, 0);
                let cp_domain = if self.record_domains {
                    domain
                } else {
                    String::new()
                };
                self.update_checkpoint(
                    conn_id, account_id, protocol, cp_domain, new_up, new_down, true,
                );
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_delta(
        &mut self,
        usage_date: NaiveDate,
        account_id: i64,
        protocol: &str,
        domain: &str,
        upload_bytes: u64,
        download_bytes: u64,
        connections: u64,
    ) {
        if upload_bytes == 0 && download_bytes == 0 && connections == 0 {
            return;
        }
        let key = DeltaKey {
            usage_date,
            account_id,
            protocol: protocol.to_string(),
            domain: (self.record_domains && !domain.is_empty()).then(|| domain.to_string()),
        };
        let entry = self.pending.entry(key).or_insert((0, 0, 0));
        entry.0 = entry.0.saturating_add(upload_bytes);
        entry.1 = entry.1.saturating_add(download_bytes);
        entry.2 = entry.2.saturating_add(connections);
    }

    #[allow(clippy::too_many_arguments)]
    fn update_checkpoint(
        &mut self,
        connection_id: String,
        account_id: i64,
        protocol: String,
        domain: String,
        accounted_upload: u64,
        accounted_download: u64,
        closed: bool,
    ) {
        let was_closed = self
            .checkpoints
            .get(&connection_id)
            .is_some_and(|cp| cp.closed);
        self.removed_checkpoints.remove(&connection_id);
        self.dirty_checkpoints.insert(connection_id.clone());
        self.checkpoints.insert(
            connection_id.clone(),
            ConnectionCheckpoint {
                node_id: self.node_id.clone(),
                connection_id: connection_id.clone(),
                account_id,
                protocol,
                domain,
                accounted_upload,
                accounted_download,
                closed,
            },
        );
        if closed && !was_closed {
            self.closed_order.push_back(connection_id);
            self.prune_closed_checkpoints();
        }
    }

    /// Snapshot pending deltas and checkpoint mutations without clearing them.
    pub fn peek_batch(&self, now_utc: DateTime<Utc>) -> TrafficBatch {
        let deltas = self
            .pending
            .iter()
            .map(|(k, &(up, down, conns))| UsageDelta {
                node_id: self.node_id.clone(),
                usage_date: k.usage_date,
                account_id: k.account_id,
                protocol: k.protocol.clone(),
                domain: k.domain.clone(),
                upload_bytes: up,
                download_bytes: down,
                connections: conns,
            })
            .collect();

        let upsert_checkpoints = self
            .dirty_checkpoints
            .iter()
            .filter_map(|id| self.checkpoints.get(id).cloned())
            .collect();
        let remove_checkpoints = self.removed_checkpoints.iter().cloned().collect();

        TrafficBatch {
            node_id: self.node_id.clone(),
            deltas,
            upsert_checkpoints,
            remove_checkpoints,
            record_domains: self.record_domains,
            recorded_at: now_utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }
    }

    /// Clear after transferring ownership of pending changes to a retained batch.
    pub fn clear_pending(&mut self) {
        self.pending.clear();
        self.dirty_checkpoints.clear();
        self.removed_checkpoints.clear();
    }

    /// Drain pending deltas and checkpoint mutations into an atomic [`TrafficBatch`].
    pub fn drain_batch(&mut self, now_utc: DateTime<Utc>) -> TrafficBatch {
        let batch = self.peek_batch(now_utc);
        self.clear_pending();
        batch
    }
}

fn parse_sing_box_timestamp(raw: i64) -> Option<DateTime<Utc>> {
    if raw <= 0 {
        return None;
    }
    // sing-box 1.14 protobuf timestamps are Unix milliseconds; tolerate Unix seconds if passed.
    if raw > 10_000_000_000 {
        DateTime::from_timestamp_millis(raw)
    } else {
        DateTime::from_timestamp(raw, 0)
    }
}

/// Only canonical principals from a recognized inbound are attributable.
pub fn parse_protocol_and_user(conn: &Connection) -> Option<(String, i64)> {
    let tag = conn.inbound.parse::<Protocol>().ok();
    let protocol = if conn.inbound_type.is_empty() {
        tag?
    } else {
        conn.inbound_type.parse::<Protocol>().ok()?
    };
    if tag.is_some_and(|p| p != protocol) {
        return None;
    }
    let principal = match conn.user.split_once(':') {
        Some((prefix, user)) if prefix == protocol.as_str() => user,
        Some(_) => return None,
        None => &conn.user,
    };
    let id = principal.strip_prefix("u.")?.parse::<i64>().ok()?;
    if id <= 0 || principal != sbm_config::principal(id) {
        return None;
    }
    Some((protocol.as_str().to_owned(), id))
}

/// Extract normalized hostname from `Connection.domain` or `Connection.destination`,
/// returning empty string for bare IP literals.
pub fn extract_domain(conn: &Connection) -> String {
    let candidate = if !conn.domain.is_empty() {
        strip_port(&conn.domain)
    } else {
        strip_port(&conn.destination)
    };
    let cleaned = safe_text(candidate)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.parse::<IpAddr>().is_ok() {
        return String::new();
    }
    cleaned.chars().take(MAX_DOMAIN_LEN).collect()
}

fn strip_port(addr: &str) -> &str {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    if let Some((host, _port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        return host;
    }
    trimmed
}

/// Pure-Rust HTTP/2 gRPC server-streaming subscription to `sing-box` 1.14 `SubscribeConnections`.
pub struct ConnectionStream {
    body: Incoming,
    buf: BytesMut,
    _driver: tokio::task::JoinHandle<()>,
}

impl ConnectionStream {
    /// Open a streaming gRPC connection to `listen_addr` (`host:port`) with optional bearer `secret`.
    pub async fn connect(
        listen_addr: &str,
        secret: &str,
        interval_ns: i64,
    ) -> Result<Self, String> {
        let tcp = TcpStream::connect(listen_addr)
            .await
            .map_err(|err| format!("connect sing-box API {listen_addr}: {err}"))?;
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .map_err(|err| format!("http2 handshake with {listen_addr}: {err}"))?;

        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });

        let payload = encode_grpc_frame(&SubscribeConnectionsRequest {
            interval: interval_ns,
        });
        let mut req_builder =
            Request::post(format!("http://{listen_addr}{SUBSCRIBE_CONNECTIONS_PATH}"))
                .header(header::CONTENT_TYPE, "application/grpc")
                .header(concat!("t", "e"), "trailers");
        if !secret.is_empty() {
            req_builder = req_builder.header(header::AUTHORIZATION, format!("Bearer {secret}"));
        }
        let req = req_builder
            .body(Full::new(Bytes::from(payload)))
            .map_err(|err| format!("build gRPC request: {err}"))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|err| format!("send SubscribeConnections request: {err}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "SubscribeConnections rejected with HTTP {}",
                resp.status()
            ));
        }
        if let Some(grpc_status) = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            && grpc_status != "0"
        {
            let msg = resp
                .headers()
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("gRPC error");
            return Err(format!(
                "SubscribeConnections failed (grpc-status={grpc_status}): {msg}"
            ));
        }

        Ok(Self {
            body: resp.into_body(),
            buf: BytesMut::with_capacity(8192),
            _driver: driver,
        })
    }

    /// Read and decode the next [`ConnectionEvents`] message from the gRPC stream.
    pub async fn next_frame(&mut self) -> Result<Option<ConnectionEvents>, String> {
        loop {
            if self.buf.len() >= 5 {
                let compressed = self.buf[0];
                if compressed != 0 {
                    return Err("compressed gRPC frames are not supported".to_string());
                }
                let msg_len =
                    u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]])
                        as usize;
                if msg_len > MAX_GRPC_FRAME_BYTES {
                    return Err(format!("gRPC frame exceeds limit: {msg_len} bytes"));
                }
                if self.buf.len() >= 5 + msg_len {
                    self.buf.advance(5);
                    let frame_bytes = self.buf.split_to(msg_len);
                    let decoded = ConnectionEvents::decode(frame_bytes)
                        .map_err(|err| format!("decode ConnectionEvents protobuf: {err}"))?;
                    return Ok(Some(decoded));
                }
            }

            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        self.buf.extend_from_slice(data);
                    } else if let Some(trailers) = frame.trailers_ref()
                        && let Some(status) =
                            trailers.get("grpc-status").and_then(|v| v.to_str().ok())
                        && status != "0"
                    {
                        let msg = trailers
                            .get("grpc-message")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("stream terminated with error");
                        return Err(format!("gRPC trailer error (status={status}): {msg}"));
                    }
                }
                Some(Err(err)) => return Err(format!("read gRPC stream frame: {err}")),
                None => return Ok(None),
            }
        }
    }
}

/// Configuration for the background in-process traffic collector loop.
#[derive(Debug, Clone)]
pub struct CollectorConfig {
    pub node_id: String,
    pub listen_addr: String,
    pub secret: String,
    pub timezone: String,
    pub record_domains: bool,
}

type BatchAck = (u64, Result<(), TrafficCommitError>);

// Leave the inode in place: unlinking a held lock would let another process
// open a distinct file and race the final checkpoint commit.
async fn collector_lock(path: &Path, node_id: &str) -> Result<Arc<File>, String> {
    sbm_model::validate_node_id(node_id)?;
    let path = path
        .canonicalize()
        .map_err(|e| format!("resolve collector database: {e}"))?;
    let mut name = path
        .file_name()
        .ok_or("invalid collector database path")?
        .to_owned();
    name.push(format!(".sbm-collector-{node_id}.lock"));
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.with_file_name(name))
        .map_err(|e| format!("open collector lock: {e}"))?;
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(Arc::new(lock)),
            Err(std::fs::TryLockError::WouldBlock) => {
                tokio::time::sleep(Duration::from_millis(50)).await
            }
            Err(err) => return Err(format!("acquire collector lock: {err}")),
        }
    }
}

struct InFlightBatch {
    batch_id: u64,
    batch: TrafficBatch,
}

struct Submission {
    pending: Arc<InFlightBatch>,
    reply: oneshot::Sender<BatchAck>,
}

struct TrafficWriter {
    sender: mpsc::SyncSender<Submission>,
    lock: Arc<File>,
    thread: std::thread::JoinHandle<()>,
    #[cfg(test)]
    attempts: usize,
    next_id: u64,
    in_flight: Option<Arc<InFlightBatch>>,
    ack: Option<oneshot::Receiver<BatchAck>>,
}

impl TrafficWriter {
    async fn start(
        store: Store,
        path: &Path,
        cfg: &CollectorConfig,
    ) -> Result<(Self, ConnectionAggregator), String> {
        let lock = collector_lock(path, &cfg.node_id).await?;
        let cfg = cfg.clone();
        // The thread also owns the lock if the async task is cancelled mid-write.
        let thread_lock = lock.clone();
        let (mut store, aggregator, thread_lock) = tokio::task::spawn_blocking(move || {
            if !cfg.record_domains {
                store.clear_checkpoint_domains()?;
            }
            let prior = store.load_checkpoints(&cfg.node_id)?;
            store.set_traffic_busy_timeout(Duration::from_millis(200))?;
            let aggregator =
                ConnectionAggregator::new(cfg.node_id, cfg.timezone, cfg.record_domains, prior);
            Ok::<_, String>((store, aggregator, thread_lock))
        })
        .await
        .map_err(|e| e.to_string())??;
        let (sender, receiver) = mpsc::sync_channel::<Submission>(1);
        let thread = std::thread::Builder::new()
            .name("sbm-traffic".into())
            .spawn(move || {
                let _lock = thread_lock;
                for Submission { pending, reply } in receiver {
                    let result = store.apply_traffic_batch(&pending.batch);
                    let fatal = matches!(
                        result,
                        Err(TrafficCommitError::Permanent(_) | TrafficCommitError::Uncertain(_))
                    );
                    if reply.send((pending.batch_id, result)).is_err() || fatal {
                        break;
                    }
                }
            })
            .map_err(|e| format!("start traffic writer: {e}"))?;
        Ok((
            Self {
                lock,
                sender,
                thread,
                #[cfg(test)]
                attempts: 0,
                next_id: 1,
                in_flight: None,
                ack: None,
            },
            aggregator,
        ))
    }

    fn flush(&mut self, aggregator: &mut ConnectionAggregator) -> Result<(), String> {
        if self.ack.is_some() {
            return Ok(());
        }
        if self.in_flight.is_none() {
            if aggregator.pending.is_empty()
                && aggregator.dirty_checkpoints.is_empty()
                && aggregator.removed_checkpoints.is_empty()
            {
                return Ok(());
            }
            self.in_flight = Some(Arc::new(InFlightBatch {
                batch_id: self.next_id,
                batch: aggregator.drain_batch(Utc::now()),
            }));
            self.next_id += 1;
        }
        let (reply, ack) = oneshot::channel();
        self.sender
            .try_send(Submission {
                pending: self.in_flight.as_ref().unwrap().clone(),
                reply,
            })
            .map_err(|err| format!("submit traffic batch: {err}"))?;
        #[cfg(test)]
        {
            self.attempts += 1;
        }
        self.ack = Some(ack);
        Ok(())
    }

    // Cancellation-safe: leave the receiver in place until it returns Ready.
    // A lost or mismatched ACK is not proof of rollback; never replay it.
    async fn acknowledge(&mut self) -> Result<(), String> {
        let Some(ack) = &mut self.ack else {
            return std::future::pending().await;
        };
        let (id, result) = ack
            .await
            .map_err(|_| "lost traffic ACK; commit status unknown")?;
        if self.in_flight.as_ref().map(|batch| batch.batch_id) != Some(id) {
            return Err("mismatched traffic ACK; commit status unknown".into());
        }
        self.ack = None;
        match result {
            Ok(()) => self.in_flight = None,
            Err(err @ TrafficCommitError::Transient(_)) => {
                eprintln!("sbm collector retaining batch {id} for retry: {err}")
            }
            Err(err) => return Err(format!("traffic batch {id}: {err}; refusing replay")),
        }
        Ok(())
    }

    async fn drain(
        &mut self,
        aggregator: &mut ConnectionAggregator,
        mut retries: usize,
        delay: Duration,
    ) -> Result<(), String> {
        loop {
            self.flush(aggregator)?;
            if self.ack.is_none() {
                return Ok(());
            }
            self.acknowledge().await?;
            if self.in_flight.is_some() {
                if retries == 0 {
                    return Err("traffic drain transient retry budget exhausted".into());
                }
                retries -= 1;
                tokio::time::sleep(delay).await;
            }
        }
    }

    async fn finish(
        self,
        aggregator: &ConnectionAggregator,
        result: Result<(), String>,
    ) -> Result<(), String> {
        let status = result.map_err(|err| {
            let unconfirmed = self
                .in_flight
                .as_ref()
                .map(|pending| {
                    format!(
                        "batch_id={} deltas={} bytes={} checkpoints={}",
                        pending.batch_id,
                        pending.batch.deltas.len(),
                        pending
                            .batch
                            .deltas
                            .iter()
                            .map(|d| u128::from(d.upload_bytes) + u128::from(d.download_bytes))
                            .sum::<u128>(),
                        pending.batch.upsert_checkpoints.len()
                            + pending.batch.remove_checkpoints.len()
                    )
                })
                .unwrap_or_else(|| "none".into());
            format!(
                "{err}; unconfirmed {unconfirmed}; buffered deltas={} bytes={} checkpoints={}",
                aggregator.pending.len(),
                aggregator
                    .pending
                    .values()
                    .map(|&(up, down, _)| u128::from(up) + u128::from(down))
                    .sum::<u128>(),
                aggregator.dirty_checkpoints.len() + aggregator.removed_checkpoints.len()
            )
        });
        drop(self.sender);
        let joined = tokio::task::spawn_blocking(move || self.thread.join())
            .await
            .map_err(|err| err.to_string())
            .and_then(|result| result.map_err(|_| "traffic writer panicked".to_string()));
        drop(self.lock);
        status.and(joined)
    }
}

/// Run the reconnecting collector with a single writable connection.
pub async fn run_collector_loop(
    cfg: CollectorConfig,
    store: Store,
    path: PathBuf,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    if *shutdown.borrow() {
        return Ok(());
    }
    let (mut writer, mut aggregator) = tokio::select! {
        _ = shutdown.changed() => return Ok(()),
        result = TrafficWriter::start(store,&path,&cfg) => result?,
    };
    let result = collect(&cfg, &mut aggregator, &mut writer, shutdown).await;
    writer.finish(&aggregator, result).await
}

async fn collect(
    cfg: &CollectorConfig,
    aggregator: &mut ConnectionAggregator,
    writer: &mut TrafficWriter,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let mut backoff = Duration::from_secs(1);
    let mut flush_tick = tokio::time::interval(FLUSH_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut stream: Option<ConnectionStream> = None;
    let mut delay = Duration::ZERO;
    'collect: while !*shutdown.borrow() {
        // Keep connection setup alive across ticks and ACKs, even during backoff.
        let event = async {
            if stream.is_none() {
                tokio::time::sleep(delay).await;
                stream = Some(
                    ConnectionStream::connect(
                        &cfg.listen_addr,
                        &cfg.secret,
                        DEFAULT_STREAM_INTERVAL_NS,
                    )
                    .await?,
                );
                backoff = Duration::from_secs(1);
            }
            stream.as_mut().unwrap().next_frame().await
        };
        let frame = {
            tokio::pin!(event);
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break 'collect,
                    result = writer.acknowledge() => result?,
                    _ = flush_tick.tick() => writer.flush(aggregator)?,
                    frame = &mut event => break frame,
                }
            }
        };
        match frame {
            Ok(Some(events)) => {
                aggregator.apply_frame(&events, Utc::now());
            }
            disconnected => {
                if let Err(err) = disconnected {
                    eprintln!("sbm collector stream error (retry in {backoff:?}): {err}");
                }
                stream = None;
                writer.flush(aggregator)?;
                delay = backoff;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
    // 13 attempts at 200 ms busy timeout + 12 backoffs = 5 s under a held lock.
    writer
        .drain(aggregator, 12, Duration::from_millis(200))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_conn(
        id: &str,
        inbound: &str,
        user: &str,
        dest: &str,
        up: i64,
        down: i64,
    ) -> Connection {
        Connection {
            id: id.to_string(),
            inbound: inbound.to_string(),
            inbound_type: inbound.to_string(),
            ip_version: 4,
            network: "tcp".to_string(),
            source: "198.51.100.1:50000".to_string(),
            destination: dest.to_string(),
            domain: String::new(),
            protocol: String::new(),
            user: user.to_string(),
            from_outbound: String::new(),
            created_at: 1_700_000_000_000,
            closed_at: 0,
            uplink: up,
            downlink: down,
            uplink_total: up,
            downlink_total: down,
            rule: String::new(),
            outbound: "direct".to_string(),
            outbound_type: "direct".to_string(),
            chain_list: Vec::new(),
        }
    }

    fn writer_fixture() -> (PathBuf, Store, CollectorConfig) {
        let now = Utc::now();
        let dir = std::env::temp_dir().join(format!(
            "sbm-writer-{}-{}",
            std::process::id(),
            now.timestamp_nanos_opt().unwrap()
        ));
        let path = dir.join("sbm.db");
        let mut store = Store::open(&path).unwrap();
        store.create_account("alice", &[Protocol::Trojan]).unwrap();
        let cfg = CollectorConfig {
            node_id: "main".into(),
            listen_addr: "127.0.0.1:0".into(),
            secret: String::new(),
            timezone: "UTC".into(),
            record_domains: true,
        };
        (path, store, cfg)
    }

    fn cumulative(upload: i64) -> ConnectionEvents {
        ConnectionEvents {
            reset: true,
            events: vec![ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c".into(),
                connection: Some(sample_conn(
                    "c",
                    "trojan",
                    "u.1",
                    "example.com:443",
                    upload,
                    50,
                )),
                ..Default::default()
            }],
        }
    }

    fn update() -> ConnectionEvents {
        ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_UPDATE,
                id: "c".into(),
                uplink_delta: 20,
                downlink_delta: 10,
                ..Default::default()
            }],
        }
    }

    #[tokio::test]
    async fn handoff_loads_the_predecessors_final_checkpoint() {
        let (path, store, cfg) = writer_fixture();
        let (mut first, mut agg) = TrafficWriter::start(store, &path, &cfg).await.unwrap();
        agg.apply_frame(&cumulative(100), Utc::now());
        first.flush(&mut agg).unwrap();
        first.acknowledge().await.unwrap();
        agg.apply_frame(&update(), Utc::now());
        let next_store = Store::open(&path).unwrap();
        assert_eq!(
            next_store.load_checkpoints("main").unwrap()["c"].accounted_upload,
            100
        );
        let next = TrafficWriter::start(next_store, &path, &cfg);
        tokio::pin!(next);
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut next)
                .await
                .is_err()
        );
        let result = first.drain(&mut agg, 1, Duration::ZERO).await;
        first.finish(&agg, result).await.unwrap();
        let (mut second, mut replay) = tokio::time::timeout(Duration::from_secs(2), next)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replay.checkpoints["c"].accounted_upload, 120);
        replay.apply_frame(&cumulative(120), Utc::now());
        let result = second.drain(&mut replay, 1, Duration::ZERO).await;
        second.finish(&replay, result).await.unwrap();
        let db = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row("SELECT sum(upload_bytes) FROM daily_usage", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            120
        );
        assert_eq!(
            db.query_row(
                "SELECT accounted_upload FROM connection_checkpoints",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            120
        );
        drop(db);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn sql_failure_and_failed_commit_stop_without_replay() {
        for (kind,sql) in [
            ("permanent", "CREATE TRIGGER fail BEFORE INSERT ON connection_checkpoints BEGIN SELECT RAISE(ABORT,'rejected'); END;"),
            ("uncertain", "CREATE TABLE deferred_error(id INTEGER REFERENCES accounts(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fail AFTER INSERT ON daily_usage BEGIN INSERT INTO deferred_error VALUES (999); END;")
        ] {
            let (path,store,cfg) = writer_fixture();
            let db=rusqlite::Connection::open(&path).unwrap();
            db.execute_batch(sql).unwrap();
            let (mut writer,mut agg) = TrafficWriter::start(store,&path,&cfg).await.unwrap();
            agg.apply_frame(&cumulative(100),Utc::now());
            writer.flush(&mut agg).unwrap();
            agg.apply_frame(&update(),Utc::now());
            let result = writer.drain(&mut agg,5,Duration::ZERO).await;
            assert_eq!(writer.attempts,1);
            let err=writer.finish(&agg,result).await.unwrap_err();
            assert!(err.contains(kind) && err.contains("batch_id=1") && err.contains("buffered deltas=1"),"{err}");
            assert_eq!(db.query_row("SELECT count(*) FROM daily_usage",[],|r|r.get::<_,i64>(0)).unwrap(),0);
            drop(db);
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
    }

    #[tokio::test]
    async fn drain_exhausts_busy_budget_and_joins() {
        let (path, store, cfg) = writer_fixture();
        let (mut writer, mut agg) = TrafficWriter::start(store, &path, &cfg).await.unwrap();
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        agg.apply_frame(&cumulative(100), Utc::now());
        let err = tokio::time::timeout(Duration::from_secs(2), async {
            let result = writer.drain(&mut agg, 1, Duration::from_millis(1)).await;
            assert_eq!(writer.attempts, 2);
            writer.finish(&agg, result).await
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(
            err.contains("budget exhausted") && err.contains("batch_id=1 deltas=1"),
            "{err}"
        );
        drop(
            tokio::time::timeout(Duration::from_secs(1), collector_lock(&path, "main"))
                .await
                .unwrap()
                .unwrap(),
        );
        drop(db);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn writer_orders_retries_and_drains_new_frames_at_shutdown() {
        let (path, store, cfg) = writer_fixture();
        let dir = path.parent().unwrap();
        let now = Utc::now();
        let (mut writer, mut agg) = TrafficWriter::start(store, &path, &cfg).await.unwrap();
        let other = rusqlite::Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        agg.apply_frame(&cumulative(100), now);
        let update = update();
        writer.flush(&mut agg).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), writer.acknowledge())
                .await
                .is_err()
        );
        agg.apply_frame(&update, now);
        writer.flush(&mut agg).unwrap();
        assert_eq!(writer.next_id, 2);
        assert_eq!(agg.peek_batch(now).deltas[0].upload_bytes, 20);
        other.execute_batch("COMMIT").unwrap();
        writer.acknowledge().await.unwrap();
        assert!(writer.in_flight.is_none());
        assert_eq!(agg.peek_batch(now).deltas[0].upload_bytes, 20);

        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        writer.flush(&mut agg).unwrap();
        writer.acknowledge().await.unwrap();
        let failed = writer.in_flight.clone().unwrap();
        assert_eq!(failed.batch_id, 2);
        agg.apply_frame(&update, now);
        other.execute_batch("ROLLBACK").unwrap();
        writer.flush(&mut agg).unwrap();
        assert!(Arc::ptr_eq(&failed, writer.in_flight.as_ref().unwrap()));
        writer.drain(&mut agg, 1, Duration::ZERO).await.unwrap();
        assert_eq!(writer.next_id, 4);
        writer.finish(&agg, Ok(())).await.unwrap();
        let totals = other
            .query_row(
                "SELECT SUM(upload_bytes),SUM(download_bytes) FROM daily_usage",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap();
        assert_eq!(totals, (140, 70));
        assert_eq!(
            other
                .query_row(
                    "SELECT accounted_upload FROM connection_checkpoints",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            140
        );
        drop(other);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_legacy_names_and_ambiguous_principals() {
        assert!(sbm_model::validate_username("u_123").is_ok());
        assert!(sbm_model::validate_username("u.123").is_err());
        for bad in [
            "alice",
            "u_123",
            "trojan:alice",
            "naive:u.123",
            "u.0",
            "u.-1",
            "u.01",
            "u.+1",
            " u.1",
        ] {
            assert!(
                parse_protocol_and_user(&sample_conn("1", "trojan", bad, "", 0, 0)).is_none(),
                "{bad}"
            );
        }
        assert_eq!(
            parse_protocol_and_user(&sample_conn("1", "naive", "u.123", "", 0, 0)),
            Some(("naive".into(), 123))
        );
    }
    #[test]
    fn close_requires_a_matching_identity_before_consuming_live_or_replay_state() {
        let now = Utc::now();
        let frame = |kind, connection| ConnectionEvents {
            events: vec![ConnectionEvent {
                id: "c".into(),
                r#type: kind,
                connection,
                uplink_delta: 5,
                ..Default::default()
            }],
            reset: false,
        };
        let mut agg = ConnectionAggregator::new("main".into(), "UTC".into(), true, HashMap::new());
        agg.apply_frame(
            &frame(
                EVENT_NEW,
                Some(sample_conn("c", "trojan", "trojan:u.1", "", 10, 20)),
            ),
            now,
        );
        agg.clear_pending();
        let mut replay =
            ConnectionAggregator::new("main".into(), "UTC".into(), true, agg.checkpoints.clone());
        for tracker in [&mut agg, &mut replay] {
            for (kind, user) in [
                ("trojan", "u.2"),
                ("trojan", "alice"),
                ("naive", "u.1"),
                ("trojan", "naive:u.1"),
            ] {
                tracker.apply_frame(
                    &frame(
                        EVENT_CLOSED,
                        Some(sample_conn("c", kind, user, "", 999, 999)),
                    ),
                    now,
                );
                assert!(tracker.peek_batch(now).deltas.is_empty());
                assert!(!tracker.checkpoints["c"].closed);
                assert_eq!(tracker.checkpoints["c"].accounted_upload, 10);
            }
        }
        assert!(agg.live.contains_key("c"));
        agg.apply_frame(&frame(EVENT_UPDATE, None), now);
        agg.apply_frame(&frame(EVENT_CLOSED, None), now);
        assert!(agg.checkpoints["c"].closed);
        assert_eq!(agg.checkpoints["c"].accounted_upload, 20);
        replay.apply_frame(
            &frame(
                EVENT_CLOSED,
                Some(sample_conn("c", "trojan", "trojan:u.1", "", 18, 20)),
            ),
            now,
        );
        assert_eq!(replay.peek_batch(now).deltas[0].upload_bytes, 8);
        assert!(replay.checkpoints["c"].closed);
    }

    #[test]
    fn deduplicates_replay_frames_and_attributes_all_protocols() {
        let now = Utc::now();
        let mut agg = ConnectionAggregator::new(
            "main".to_string(),
            "Asia/Shanghai".to_string(),
            true,
            HashMap::new(),
        );

        let frame1 = ConnectionEvents {
            reset: true,
            events: vec![
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c1".to_string(),
                    connection: Some(sample_conn(
                        "c1",
                        "trojan",
                        "trojan:u.1",
                        "api.anthropic.com:443",
                        100,
                        400,
                    )),
                    uplink_delta: 0,
                    downlink_delta: 0,
                    closed_at: 0,
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c2".to_string(),
                    connection: Some(sample_conn("c2", "naive", "u.1", "1.1.1.1:443", 50, 200)),
                    uplink_delta: 0,
                    downlink_delta: 0,
                    closed_at: 0,
                },
            ],
        };
        agg.apply_frame(&frame1, now);

        // Update delta on c1
        agg.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_UPDATE,
                    id: "c1".to_string(),
                    connection: None,
                    uplink_delta: 20,
                    downlink_delta: 80,
                    closed_at: 0,
                }],
            },
            now,
        );

        let batch1 = agg.drain_batch(now);
        let mut store = Store::open_in_memory().expect("store");
        store.create_account("alice", &[Protocol::Trojan]).unwrap();
        let names = store.account_names().unwrap();
        let views = agg.live_connections(
            &names,
            Some(store.get_account("alice").unwrap().unwrap().id),
        );
        assert_eq!(views.len(), 2);
        assert!(views.iter().all(|v| v.username == "alice"));
        assert!(agg.live_connections(&names, Some(2)).is_empty());
        store.apply_traffic_batch(&batch1).expect("commit batch1");

        // Simulate daemon restart & reconnect replay of c1 (closed with final 150/550)
        // Only the unbilled remainder (30/70) must be added, and c2 disappears from ring -> pruned.
        let prior = store.load_checkpoints("main").expect("load checkpoints");
        assert_eq!(prior.len(), 2);
        let mut agg2 =
            ConnectionAggregator::new("main".to_string(), "Asia/Shanghai".to_string(), true, prior);
        let mut c1_closed = sample_conn(
            "c1",
            "trojan",
            "trojan:u.1",
            "api.anthropic.com:443",
            150,
            550,
        );
        let closed_ms = now.timestamp_millis();
        c1_closed.closed_at = closed_ms;
        agg2.apply_frame(
            &ConnectionEvents {
                reset: true,
                events: vec![ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c1".to_string(),
                    connection: Some(c1_closed),
                    uplink_delta: 0,
                    downlink_delta: 0,
                    closed_at: closed_ms,
                }],
            },
            now,
        );

        let batch2 = agg2.drain_batch(now);
        assert_eq!(batch2.remove_checkpoints, vec!["c2".to_string()]);
        store.apply_traffic_batch(&batch2).expect("commit batch2");

        let today = local_date(now, "Asia/Shanghai").unwrap();
        let series = store.user_daily_series("alice", today, 1).unwrap();
        // c1 final (150 up, 550 down) + c2 (50 up, 200 down) = 200 up, 750 down
        assert_eq!(series[0].upload_bytes, 200);
        assert_eq!(series[0].download_bytes, 750);

        let domains = store.user_top_domains("alice", today, today, 10).unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].domain, "api.anthropic.com");
        assert_eq!(domains[0].upload_bytes, 150);
        assert_eq!(domains[0].download_bytes, 550);
        assert_eq!(domains[0].connections, 1);
    }

    #[test]
    fn collector_redacts_checkpoints_prunes_closed_and_bills_by_closed_at() {
        let mut agg = ConnectionAggregator::new(
            "main".to_string(),
            "Asia/Shanghai".to_string(),
            false,
            HashMap::new(),
        )
        .with_max_closed_checkpoints(2);

        // Connection closed at 2026-11-30 23:59:59+08:00 (2026-11-30 15:59:59 UTC),
        // replayed after local midnight on 2026-12-01 00:05:00+08:00 (2026-11-30 16:05:00 UTC).
        let closed_utc = DateTime::parse_from_rfc3339("2026-11-30T15:59:59Z")
            .unwrap()
            .with_timezone(&Utc);
        let receipt_utc = DateTime::parse_from_rfc3339("2026-11-30T16:05:00Z")
            .unwrap()
            .with_timezone(&Utc);

        for (idx, cid) in ["c1", "c2", "c3"].iter().enumerate() {
            let mut conn = sample_conn(
                cid,
                "trojan",
                "trojan:u.1",
                "private.example.com:443",
                100 * (idx as i64 + 1),
                200,
            );
            conn.closed_at = closed_utc.timestamp_millis();
            agg.apply_frame(
                &ConnectionEvents {
                    reset: false,
                    events: vec![ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: (*cid).to_string(),
                        connection: Some(conn),
                        uplink_delta: 0,
                        downlink_delta: 0,
                        closed_at: closed_utc.timestamp_millis(),
                    }],
                },
                receipt_utc,
            );
        }

        // peek_batch preserves pending state until acknowledged via clear_pending().
        let peeked = agg.peek_batch(receipt_utc);
        assert_eq!(peeked.deltas.len(), 1);
        assert_eq!(peeked.deltas[0].node_id, "main");
        assert_eq!(peeked.deltas[0].usage_date.to_string(), "2026-11-30");
        assert_eq!(peeked.deltas[0].domain, None);
        assert_eq!(peeked.upsert_checkpoints.len(), 2);
        assert_eq!(peeked.remove_checkpoints, vec!["c1".to_string()]);
        assert!(
            peeked
                .upsert_checkpoints
                .iter()
                .all(|cp| cp.domain.is_empty())
        );

        // Calling peek_batch again before clear_pending returns identical unlost deltas.
        let retry_peek = agg.peek_batch(receipt_utc);
        assert_eq!(retry_peek.deltas.len(), 1);

        let mut store = Store::open_in_memory().expect("store");
        store.create_account("alice", &[Protocol::Trojan]).unwrap();
        store.apply_traffic_batch(&peeked).expect("commit");
        agg.clear_pending();
        assert!(agg.peek_batch(receipt_utc).deltas.is_empty());

        let persisted = store.load_checkpoints("main").expect("load checkpoints");
        assert_eq!(persisted.len(), 2);
        assert!(persisted.values().all(|cp| cp.domain.is_empty()));
    }
}
