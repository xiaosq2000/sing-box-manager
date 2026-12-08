//! Single-channel `sing-box` 1.14 `services: [{ type: "api" }]` gRPC stream collector
//! with replay deduplication (`connection_checkpoints`) and batched SQLite WAL persistence.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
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
use tokio::sync::watch;

use crate::proto::{
    Connection, ConnectionEvent, ConnectionEvents, DEFAULT_STREAM_INTERVAL_NS, EVENT_CLOSED,
    EVENT_NEW, EVENT_UPDATE, SUBSCRIBE_CONNECTIONS_PATH, SubscribeConnectionsRequest,
    encode_grpc_frame,
};
use crate::store::{ConnectionCheckpoint, Store, TrafficBatch, UsageDelta};
use crate::time::{billing_cycle_for_date, local_date};

const MAX_DOMAIN_LEN: usize = 253;
const MAX_GRPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const FLUSH_INTERVAL: Duration = Duration::from_secs(60);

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
    username: String,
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
    cycle_month: String,
    username: String,
    protocol: String,
    domain: Option<String>,
}

/// Pure deterministic state machine converting `SubscribeConnections` frames into
/// deduplicated incremental SQLite batches.
pub struct ConnectionAggregator {
    timezone: String,
    billing_day: u32,
    record_domains: bool,
    checkpoints: HashMap<String, ConnectionCheckpoint>,
    live: HashMap<String, TrackedConnection>,
    pending: HashMap<DeltaKey, (u64, u64, u64)>,
    dirty_checkpoints: HashSet<String>,
    removed_checkpoints: HashSet<String>,
}

impl ConnectionAggregator {
    pub fn new(
        timezone: String,
        billing_day: u32,
        record_domains: bool,
        prior: HashMap<String, ConnectionCheckpoint>,
    ) -> Self {
        Self {
            timezone,
            billing_day,
            record_domains,
            checkpoints: prior,
            live: HashMap::new(),
            pending: HashMap::new(),
            dirty_checkpoints: HashSet::new(),
            removed_checkpoints: HashSet::new(),
        }
    }

    /// Return current live connections (sorted by descending total bytes).
    pub fn live_connections(&self) -> Vec<LiveConnectionView> {
        let mut list: Vec<LiveConnectionView> = self
            .live
            .iter()
            .filter(|(_, rec)| !rec.closed)
            .map(|(id, rec)| LiveConnectionView {
                id: id.clone(),
                username: rec.username.clone(),
                protocol: rec.protocol.clone(),
                network: rec.network.clone(),
                destination: rec.destination.clone(),
                domain: rec.domain.clone(),
                upload_bytes: rec.accounted_upload,
                download_bytes: rec.accounted_download,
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
            self.live.clear();
        }
        for event in &frame.events {
            self.apply_event(event, now_utc);
        }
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

        let today = local_date(now_utc, &self.timezone).unwrap_or_else(|_| now_utc.date_naive());
        let cycle = billing_cycle_for_date(today, self.billing_day);

        match event.r#type {
            EVENT_NEW => {
                let Some(conn) = &event.connection else {
                    return;
                };
                let Some((protocol, username)) = parse_protocol_and_user(conn) else {
                    return;
                };
                let domain = extract_domain(conn);
                let total_up = conn.uplink_total.max(conn.uplink).max(0) as u64;
                let total_down = conn.downlink_total.max(conn.downlink).max(0) as u64;
                let is_closed = conn.closed_at > 0;

                let (prior_up, prior_down, is_first_seen) =
                    if let Some(cp) = self.checkpoints.get(&conn_id) {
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
                    today,
                    &cycle.cycle_month,
                    &username,
                    &protocol,
                    &domain,
                    delta_up,
                    delta_down,
                    conn_inc,
                );

                self.update_checkpoint(
                    conn_id.clone(),
                    username.clone(),
                    protocol.clone(),
                    domain.clone(),
                    new_up,
                    new_down,
                    is_closed,
                );
                if !is_closed {
                    self.live.insert(
                        conn_id,
                        TrackedConnection {
                            username,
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
                let username = rec.username.clone();
                let protocol = rec.protocol.clone();
                let domain = rec.domain.clone();
                let new_up = rec.accounted_upload;
                let new_down = rec.accounted_download;

                self.record_delta(
                    today,
                    &cycle.cycle_month,
                    &username,
                    &protocol,
                    &domain,
                    d_up,
                    d_down,
                    0,
                );
                self.update_checkpoint(
                    conn_id, username, protocol, domain, new_up, new_down, false,
                );
            }
            EVENT_CLOSED => {
                let mut d_up = event.uplink_delta.max(0) as u64;
                let mut d_down = event.downlink_delta.max(0) as u64;

                let info = if let Some(rec) = self.live.remove(&conn_id) {
                    Some((
                        rec.username,
                        rec.protocol,
                        rec.domain,
                        rec.accounted_upload,
                        rec.accounted_download,
                    ))
                } else if let Some(cp) = self.checkpoints.get(&conn_id) {
                    Some((
                        cp.username.clone(),
                        cp.protocol.clone(),
                        cp.domain.clone(),
                        cp.accounted_upload,
                        cp.accounted_download,
                    ))
                } else if let Some(conn) = &event.connection {
                    parse_protocol_and_user(conn)
                        .map(|(proto, user)| (user, proto, extract_domain(conn), 0u64, 0u64))
                } else {
                    None
                };

                let Some((username, protocol, domain, prior_up, prior_down)) = info else {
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

                self.record_delta(
                    today,
                    &cycle.cycle_month,
                    &username,
                    &protocol,
                    &domain,
                    d_up,
                    d_down,
                    0,
                );
                self.update_checkpoint(conn_id, username, protocol, domain, new_up, new_down, true);
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_delta(
        &mut self,
        usage_date: NaiveDate,
        cycle_month: &str,
        username: &str,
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
            cycle_month: cycle_month.to_string(),
            username: username.to_string(),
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
        username: String,
        protocol: String,
        domain: String,
        accounted_upload: u64,
        accounted_download: u64,
        closed: bool,
    ) {
        self.removed_checkpoints.remove(&connection_id);
        self.dirty_checkpoints.insert(connection_id.clone());
        self.checkpoints.insert(
            connection_id.clone(),
            ConnectionCheckpoint {
                connection_id,
                username,
                protocol,
                domain,
                accounted_upload,
                accounted_download,
                closed,
            },
        );
    }

    /// Drain pending deltas and checkpoint mutations into an atomic [`TrafficBatch`].
    pub fn drain_batch(&mut self, now_utc: DateTime<Utc>) -> TrafficBatch {
        let deltas = self
            .pending
            .drain()
            .map(|(k, (up, down, conns))| UsageDelta {
                usage_date: k.usage_date,
                cycle_month: k.cycle_month,
                username: k.username,
                protocol: k.protocol,
                domain: k.domain,
                upload_bytes: up,
                download_bytes: down,
                connections: conns,
            })
            .collect();

        let upsert_checkpoints = self
            .dirty_checkpoints
            .drain()
            .filter_map(|id| self.checkpoints.get(&id).cloned())
            .collect();
        let remove_checkpoints = self.removed_checkpoints.drain().collect();

        TrafficBatch {
            deltas,
            upsert_checkpoints,
            remove_checkpoints,
            record_domains: self.record_domains,
            recorded_at: now_utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }
    }
}

/// Extract canonical `(protocol, username)` from a `sing-box` `Connection` event.
pub fn parse_protocol_and_user(conn: &Connection) -> Option<(String, String)> {
    let raw_user = conn.user.trim();
    if raw_user.is_empty() {
        return None;
    }

    // Prefer inbound / inbound_type as canonical protocol, falling back to `<proto>:<user>` prefix.
    let inbound_proto = conn
        .inbound_type
        .parse::<Protocol>()
        .or_else(|_| conn.inbound.parse::<Protocol>())
        .ok();

    if let Some((prefix, bare_user)) = raw_user.split_once(':')
        && let Ok(prefix_proto) = prefix.parse::<Protocol>()
    {
        let proto = inbound_proto.unwrap_or(prefix_proto);
        return Some((proto.as_str().to_string(), bare_user.to_string()));
    }

    let proto = inbound_proto?;
    Some((proto.as_str().to_string(), raw_user.to_string()))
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
    pub listen_addr: String,
    pub secret: String,
    pub timezone: String,
    pub billing_day: u32,
    pub record_domains: bool,
}

/// Run the persistent reconnecting `SubscribeConnections` collector inside `sbm serve`
/// until `shutdown` fires, flushing pending deltas cleanly before exiting.
pub async fn run_collector_loop(
    cfg: CollectorConfig,
    store: Arc<Mutex<Store>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let prior = {
        let guard = store.lock().expect("store lock");
        guard.load_checkpoints().unwrap_or_default()
    };
    let mut aggregator = ConnectionAggregator::new(
        cfg.timezone.clone(),
        cfg.billing_day,
        cfg.record_domains,
        prior,
    );

    let mut backoff = Duration::from_secs(1);
    let mut flush_tick = tokio::time::interval(FLUSH_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if *shutdown.borrow() {
            break;
        }
        match ConnectionStream::connect(&cfg.listen_addr, &cfg.secret, DEFAULT_STREAM_INTERVAL_NS)
            .await
        {
            Ok(mut stream) => {
                backoff = Duration::from_secs(1);
                loop {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() {
                                flush_to_store(&mut aggregator, &store);
                                return;
                            }
                        }
                        _ = flush_tick.tick() => {
                            flush_to_store(&mut aggregator, &store);
                        }
                        frame = stream.next_frame() => {
                            match frame {
                                Ok(Some(events)) => {
                                    aggregator.apply_frame(&events, Utc::now());
                                }
                                Ok(None) => {
                                    flush_to_store(&mut aggregator, &store);
                                    break;
                                }
                                Err(err) => {
                                    eprintln!("sbm collector stream error: {err}");
                                    flush_to_store(&mut aggregator, &store);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            Err(err) => {
                eprintln!(
                    "sbm collector connect retry in {}s: {err}",
                    backoff.as_secs()
                );
            }
        }

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }

    flush_to_store(&mut aggregator, &store);
}

fn flush_to_store(aggregator: &mut ConnectionAggregator, store: &Arc<Mutex<Store>>) {
    let batch = aggregator.drain_batch(Utc::now());
    if batch.deltas.is_empty()
        && batch.upsert_checkpoints.is_empty()
        && batch.remove_checkpoints.is_empty()
    {
        return;
    }
    let mut guard = store.lock().expect("store lock");
    if let Err(err) = guard.apply_traffic_batch(&batch) {
        eprintln!("sbm collector flush failed: {err}");
    }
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

    #[test]
    fn deduplicates_replay_frames_and_attributes_all_protocols() {
        let now = Utc::now();
        let mut agg =
            ConnectionAggregator::new("Asia/Shanghai".to_string(), 1, true, HashMap::new());

        let frame1 = ConnectionEvents {
            reset: true,
            events: vec![
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c1".to_string(),
                    connection: Some(sample_conn(
                        "c1",
                        "trojan",
                        "trojan:alice",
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
                    connection: Some(sample_conn("c2", "naive", "alice", "1.1.1.1:443", 50, 200)),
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
        store.apply_traffic_batch(&batch1).expect("commit batch1");

        // Simulate daemon restart & reconnect replay of c1 (closed with final 150/550)
        // Only the unbilled remainder (30/70) must be added, and c2 disappears from ring -> pruned.
        let prior = store.load_checkpoints().expect("load checkpoints");
        assert_eq!(prior.len(), 2);
        let mut agg2 = ConnectionAggregator::new("Asia/Shanghai".to_string(), 1, true, prior);
        let mut c1_closed = sample_conn(
            "c1",
            "trojan",
            "trojan:alice",
            "api.anthropic.com:443",
            150,
            550,
        );
        c1_closed.closed_at = 1_700_000_050_000;
        agg2.apply_frame(
            &ConnectionEvents {
                reset: true,
                events: vec![ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c1".to_string(),
                    connection: Some(c1_closed),
                    uplink_delta: 0,
                    downlink_delta: 0,
                    closed_at: 1_700_000_050_000,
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
}
