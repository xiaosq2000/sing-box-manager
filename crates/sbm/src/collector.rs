//! Pure-Rust `sing-box` 1.14 `services: [{ type: "api" }]` gRPC stream client,
//! deterministic best-effort `ConnectionTracker`, minimal `LiveTracker`, and
//! single-owner `TelemetryWriter` for `telemetry.db`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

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
use tokio::sync::{Notify, watch};

use crate::proto::{
    Connection, ConnectionEvent, ConnectionEvents, DEFAULT_STREAM_INTERVAL_NS, EVENT_CLOSED,
    EVENT_NEW, EVENT_UPDATE, SUBSCRIBE_CONNECTIONS_PATH, SubscribeConnectionsRequest,
    encode_grpc_frame,
};
use crate::telemetry::{
    DomainRowDelta, PRUNE_BATCH_SIZE, SourceIpRowDelta, TelemetryStore, UsageCommitError,
    UsageRowDelta, domain_retention_start, ensure_distinct_telemetry_path, parse_canonical_ip,
    parse_ip_destination, redact_destination, redact_ip, source_ip_retention_start,
    try_acquire_telemetry_lock,
};
use crate::time::local_date;

const MAX_DOMAIN_LEN: usize = 253;
const MAX_GRPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const DEFAULT_PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAX_SEEN_CLOSED: usize = 2048;
const MAX_PENDING_USAGE_KEYS: usize = 10_000;
const MAX_PENDING_DOMAIN_KEYS: usize = 20_000;
const MAX_PENDING_SOURCE_KEYS: usize = 20_000;
const WRITER_BUSY_TIMEOUT_MS: u64 = 200;
const WARN_RATE_LIMIT: Duration = Duration::from_secs(60);

/// Snapshot of a currently active connection for `sbm live`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveConnectionView {
    pub id: String,
    pub username: String,
    pub protocol: String,
    pub network: String,
    pub source_ip: Option<String>,
    pub destination: String,
    pub domain: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

impl LiveConnectionView {
    /// Return a redacted copy masking `source_ip`, bare/scoped-IP `destination`, and any
    /// IP-like `domain` BEFORE table rendering or JSON serialization.
    pub fn redacted(&self) -> Self {
        let mut out = self.clone();
        out.source_ip = out
            .source_ip
            .as_deref()
            .and_then(parse_canonical_ip)
            .map(redact_ip);
        out.destination = redact_destination(&out.destination);
        out.domain = redact_destination(&out.domain);
        out
    }
}

#[derive(Debug, Clone)]
struct LiveConnection {
    account_id: i64,
    protocol: String,
    source_ip: Option<String>,
    domain: String,
    network: String,
    destination: String,
    upload_bytes: u64,
    download_bytes: u64,
}

/// Minimal live-connection state machine for `sbm live` (zero persistent rollup accumulation).
#[derive(Debug, Default)]
pub struct LiveTracker {
    live: HashMap<String, LiveConnection>,
}

impl LiveTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one `ConnectionEvents` frame to the live snapshot.
    pub fn apply_frame(&mut self, frame: &ConnectionEvents) {
        if frame.reset {
            self.live.clear();
        }
        for event in &frame.events {
            let Some(conn_id) = canonical_event_id(event) else {
                continue;
            };
            match event.r#type {
                EVENT_NEW => {
                    let Some(conn) = &event.connection else {
                        continue;
                    };
                    let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                        continue;
                    };
                    if self
                        .live
                        .get(conn_id)
                        .is_some_and(|r| r.account_id != account_id || r.protocol != protocol)
                    {
                        continue;
                    }
                    if conn.closed_at > 0 {
                        self.live.remove(conn_id);
                        continue;
                    }
                    let upload_bytes = conn.uplink_total.max(conn.uplink).max(0) as u64;
                    let download_bytes = conn.downlink_total.max(conn.downlink).max(0) as u64;
                    self.live.insert(
                        conn_id.to_owned(),
                        LiveConnection {
                            account_id,
                            protocol,
                            source_ip: extract_source_ip(conn),
                            domain: extract_domain(conn),
                            network: safe_text(&conn.network),
                            destination: safe_text(&conn.destination),
                            upload_bytes,
                            download_bytes,
                        },
                    );
                }
                EVENT_UPDATE => {
                    let Some(rec) = self.live.get_mut(conn_id) else {
                        continue;
                    };
                    if let Some(conn) = &event.connection {
                        let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                            continue;
                        };
                        if rec.account_id != account_id || rec.protocol != protocol {
                            continue;
                        }
                        if rec.source_ip.is_none() {
                            rec.source_ip = extract_source_ip(conn);
                        }
                    }
                    rec.upload_bytes = rec
                        .upload_bytes
                        .saturating_add(event.uplink_delta.max(0) as u64);
                    rec.download_bytes = rec
                        .download_bytes
                        .saturating_add(event.downlink_delta.max(0) as u64);
                }
                EVENT_CLOSED => {
                    if let Some(conn) = &event.connection {
                        let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                            continue;
                        };
                        if self
                            .live
                            .get(conn_id)
                            .is_some_and(|r| r.account_id != account_id || r.protocol != protocol)
                        {
                            continue;
                        }
                    }
                    self.live.remove(conn_id);
                }
                _ => {}
            }
        }
    }

    /// Return current active connections sorted by descending total bytes, then ID.
    pub fn live_connections(
        &self,
        names: &HashMap<i64, String>,
        filter: Option<i64>,
    ) -> Vec<LiveConnectionView> {
        let mut list: Vec<LiveConnectionView> = self
            .live
            .iter()
            .filter(|(_, rec)| filter.is_none_or(|id| id == rec.account_id))
            .filter_map(|(id, rec)| {
                Some(LiveConnectionView {
                    id: id.clone(),
                    username: names.get(&rec.account_id)?.clone(),
                    protocol: rec.protocol.clone(),
                    network: rec.network.clone(),
                    source_ip: rec.source_ip.clone(),
                    destination: rec.destination.clone(),
                    domain: rec.domain.clone(),
                    upload_bytes: rec.upload_bytes,
                    download_bytes: rec.download_bytes,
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
}

#[derive(Debug, Clone)]
struct ActiveConnection {
    account_id: i64,
    protocol: String,
    domain: String,
    source_ip: Option<String>,
    high_up: u64,
    high_down: u64,
}

type UsageKey = (NaiveDate, i64, String);
type DomainKey = (NaiveDate, i64, String);
type SourceKey = (NaiveDate, i64, String);

/// Drained independent rollup tables emitted by [`ConnectionTracker`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TelemetryRollup {
    pub dropped_usage: bool,
    pub usage: Vec<UsageRowDelta>,
    pub domains: Vec<DomainRowDelta>,
    pub sources: Vec<SourceIpRowDelta>,
}

impl TelemetryRollup {
    pub fn is_empty(&self) -> bool {
        self.usage.is_empty() && self.domains.is_empty() && self.sources.is_empty()
    }
}

/// Deterministic in-memory state machine converting `SubscribeConnections` frames into
/// independent best-effort `daily_usage`, `daily_domains`, and `daily_source_ips` rollups.
///
/// Cold-start contract:
/// - Frames received before the first valid `reset = true` are ignored.
/// - On the first valid `reset = true`, active connections record bidirectional high-water
///   marks and replayed closed connections (`closed_at > 0`) populate the bounded `seen_closed`
///   set; **neither backfills historical bytes or connection counts**.
/// - Subsequent `reset = true` frames (same-process reconnects) reconcile active and closed
///   entries against prior state before pruning so only positive incremental bytes are counted.
pub struct ConnectionTracker {
    node_id: String,
    timezone: String,
    record_domains: bool,
    max_seen_closed: usize,
    initialized: bool,
    dropped_usage: bool,
    active: HashMap<String, ActiveConnection>,
    seen_closed: HashSet<String>,
    seen_closed_order: VecDeque<String>,
    pending_usage: HashMap<UsageKey, (u64, u64)>,
    pending_domains: HashMap<DomainKey, (u64, u64, u64)>,
    pending_sources: HashMap<SourceKey, (u64, u64, u64)>,
}

impl ConnectionTracker {
    pub fn new(node_id: String, timezone: String, record_domains: bool) -> Self {
        Self {
            node_id,
            timezone,
            record_domains,
            max_seen_closed: DEFAULT_MAX_SEEN_CLOSED,
            initialized: false,
            dropped_usage: false,
            active: HashMap::new(),
            seen_closed: HashSet::new(),
            seen_closed_order: VecDeque::new(),
            pending_usage: HashMap::new(),
            pending_domains: HashMap::new(),
            pending_sources: HashMap::new(),
        }
    }

    pub fn with_max_seen_closed(mut self, max_seen_closed: usize) -> Self {
        self.max_seen_closed = max_seen_closed.max(1);
        self.prune_seen_closed();
        self
    }

    fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub fn has_pending(&self) -> bool {
        !self.pending_usage.is_empty()
            || !self.pending_domains.is_empty()
            || !self.pending_sources.is_empty()
    }

    fn event_date(&self, closed_at_raw: i64, now_utc: DateTime<Utc>) -> NaiveDate {
        let effective_utc = parse_sing_box_timestamp(closed_at_raw).unwrap_or(now_utc);
        local_date(effective_utc, &self.timezone).unwrap_or_else(|_| effective_utc.date_naive())
    }

    fn mark_seen_closed_deferred(&mut self, conn_id: String) {
        if self.seen_closed.insert(conn_id.clone()) {
            self.seen_closed_order.push_back(conn_id);
        }
    }

    fn prune_seen_closed(&mut self) {
        while self.seen_closed_order.len() > self.max_seen_closed {
            let Some(oldest) = self.seen_closed_order.pop_front() else {
                break;
            };
            self.seen_closed.remove(&oldest);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_delta(
        &mut self,
        usage_date: NaiveDate,
        account_id: i64,
        protocol: &str,
        domain: &str,
        source_ip: Option<&str>,
        upload_bytes: u64,
        download_bytes: u64,
        connections: u64,
    ) {
        if upload_bytes > 0 || download_bytes > 0 {
            let key = (usage_date, account_id, protocol.to_owned());
            if let Some(entry) = self.pending_usage.get_mut(&key) {
                entry.0 = entry.0.saturating_add(upload_bytes);
                entry.1 = entry.1.saturating_add(download_bytes);
            } else if self.pending_usage.len() < MAX_PENDING_USAGE_KEYS {
                self.pending_usage
                    .insert(key, (upload_bytes, download_bytes));
            } else {
                self.dropped_usage = true;
            }
        }
        if self.record_domains
            && !domain.is_empty()
            && (upload_bytes > 0 || download_bytes > 0 || connections > 0)
        {
            let key = (usage_date, account_id, domain.to_owned());
            if let Some(entry) = self.pending_domains.get_mut(&key) {
                entry.0 = entry.0.saturating_add(upload_bytes);
                entry.1 = entry.1.saturating_add(download_bytes);
                entry.2 = entry.2.saturating_add(connections);
            } else if self.pending_domains.len() < MAX_PENDING_DOMAIN_KEYS {
                self.pending_domains
                    .insert(key, (upload_bytes, download_bytes, connections));
            }
        }
        if let Some(ip) = source_ip
            && !ip.is_empty()
            && (upload_bytes > 0 || download_bytes > 0 || connections > 0)
        {
            let key = (usage_date, account_id, ip.to_owned());
            if let Some(entry) = self.pending_sources.get_mut(&key) {
                entry.0 = entry.0.saturating_add(upload_bytes);
                entry.1 = entry.1.saturating_add(download_bytes);
                entry.2 = entry.2.saturating_add(connections);
            } else if self.pending_sources.len() < MAX_PENDING_SOURCE_KEYS {
                self.pending_sources
                    .insert(key, (upload_bytes, download_bytes, connections));
            }
        }
    }

    /// Apply one `ConnectionEvents` frame from `SubscribeConnections`.
    pub fn apply_frame(&mut self, frame: &ConnectionEvents, now_utc: DateTime<Utc>) {
        if !self.initialized {
            if !frame.reset {
                return;
            }
            self.initialized = true;
            for event in &frame.events {
                if event.r#type != EVENT_NEW {
                    continue;
                }
                let Some(conn_id) = canonical_event_id(event) else {
                    continue;
                };
                let Some(conn) = &event.connection else {
                    continue;
                };
                let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                    continue;
                };
                if conn.closed_at > 0 {
                    if self
                        .active
                        .get(conn_id)
                        .is_some_and(|p| p.account_id != account_id || p.protocol != protocol)
                    {
                        continue;
                    }
                    self.active.remove(conn_id);
                    self.mark_seen_closed_deferred(conn_id.to_owned());
                } else if !self.seen_closed.contains(conn_id) {
                    if self
                        .active
                        .get(conn_id)
                        .is_some_and(|p| p.account_id != account_id || p.protocol != protocol)
                    {
                        continue;
                    }
                    let high_up = conn.uplink_total.max(conn.uplink).max(0) as u64;
                    let high_down = conn.downlink_total.max(conn.downlink).max(0) as u64;
                    self.active.insert(
                        conn_id.to_owned(),
                        ActiveConnection {
                            account_id,
                            protocol,
                            domain: if self.record_domains {
                                extract_domain(conn)
                            } else {
                                String::new()
                            },
                            source_ip: extract_source_ip(conn),
                            high_up,
                            high_down,
                        },
                    );
                }
            }
            self.prune_seen_closed();
            return;
        }

        if frame.reset {
            self.apply_reconnect_reset(frame, now_utc);
            return;
        }

        for event in &frame.events {
            self.apply_incremental_event(event, now_utc);
        }
    }

    fn apply_reconnect_reset(&mut self, frame: &ConnectionEvents, now_utc: DateTime<Utc>) {
        let today = self.event_date(0, now_utc);
        let prior_active = std::mem::take(&mut self.active);
        let mut next_active: HashMap<String, ActiveConnection> = HashMap::new();

        for event in &frame.events {
            if event.r#type != EVENT_NEW {
                continue;
            }
            let Some(conn_id) = canonical_event_id(event) else {
                continue;
            };
            let Some(conn) = &event.connection else {
                continue;
            };
            let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                continue;
            };
            if self.seen_closed.contains(conn_id) {
                continue;
            }
            // Reject conflicting supplied identities before mutating active/closed state.
            if next_active
                .get(conn_id)
                .or_else(|| prior_active.get(conn_id))
                .is_some_and(|p| p.account_id != account_id || p.protocol != protocol)
            {
                continue;
            }

            let domain = if self.record_domains {
                extract_domain(conn)
            } else {
                String::new()
            };
            let source_ip = extract_source_ip(conn);
            let total_up = conn.uplink_total.max(conn.uplink).max(0) as u64;
            let total_down = conn.downlink_total.max(conn.downlink).max(0) as u64;
            let is_closed = conn.closed_at > 0;

            if is_closed {
                let event_date = self.event_date(conn.closed_at, now_utc);
                let prior = next_active
                    .remove(conn_id)
                    .or_else(|| prior_active.get(conn_id).cloned());
                // Only known prior-active connections receive a positive final delta on reconnect.
                // Unknown closed entries only record deduplication state (zero historical backfill).
                // Retain the first valid source IP across the connection's lifetime, only
                // filling in when previously absent (consistent across all event variants).
                if let Some(prev) = prior {
                    let effective_domain = if !domain.is_empty() {
                        domain.as_str()
                    } else {
                        prev.domain.as_str()
                    };
                    let effective_source = prev.source_ip.as_deref().or(source_ip.as_deref());
                    let d_up = total_up.saturating_sub(prev.high_up);
                    let d_down = total_down.saturating_sub(prev.high_down);
                    self.record_delta(
                        event_date,
                        account_id,
                        &protocol,
                        effective_domain,
                        effective_source,
                        d_up,
                        d_down,
                        0,
                    );
                }
                self.mark_seen_closed_deferred(conn_id.to_owned());
            } else if let Some(prev) = next_active
                .get(conn_id)
                .or_else(|| prior_active.get(conn_id))
            {
                let effective_domain = if !domain.is_empty() {
                    domain
                } else {
                    prev.domain.clone()
                };
                let effective_source = prev.source_ip.clone().or(source_ip);
                let d_up = total_up.saturating_sub(prev.high_up);
                let d_down = total_down.saturating_sub(prev.high_down);
                let high_up = prev.high_up.max(total_up);
                let high_down = prev.high_down.max(total_down);
                self.record_delta(
                    today,
                    account_id,
                    &protocol,
                    &effective_domain,
                    effective_source.as_deref(),
                    d_up,
                    d_down,
                    0,
                );
                next_active.insert(
                    conn_id.to_owned(),
                    ActiveConnection {
                        account_id,
                        protocol,
                        domain: effective_domain,
                        source_ip: effective_source,
                        high_up,
                        high_down,
                    },
                );
            } else {
                // Unknown active entry on reconnect: establish high-water baseline with zero
                // historical byte or connection backfill.
                next_active.insert(
                    conn_id.to_owned(),
                    ActiveConnection {
                        account_id,
                        protocol,
                        domain,
                        source_ip,
                        high_up: total_up,
                        high_down: total_down,
                    },
                );
            }
        }

        self.active = next_active;
        // Prune only AFTER reconciling the entire frame so reordered entries in the same reset
        // cannot evict an earlier seen_closed ID before later duplicates are checked.
        self.prune_seen_closed();
    }

    fn apply_incremental_event(&mut self, event: &ConnectionEvent, now_utc: DateTime<Utc>) {
        let Some(conn_id) = canonical_event_id(event) else {
            return;
        };
        let today = self.event_date(0, now_utc);

        match event.r#type {
            EVENT_NEW => {
                let Some(conn) = &event.connection else {
                    return;
                };
                let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                    return;
                };
                if self.seen_closed.contains(conn_id) {
                    return;
                }
                // Validate identity against any active record BEFORE mutating or closing.
                if self
                    .active
                    .get(conn_id)
                    .is_some_and(|prev| prev.account_id != account_id || prev.protocol != protocol)
                {
                    return;
                }
                let domain = if self.record_domains {
                    extract_domain(conn)
                } else {
                    String::new()
                };
                let source_ip = extract_source_ip(conn);
                let total_up = conn.uplink_total.max(conn.uplink).max(0) as u64;
                let total_down = conn.downlink_total.max(conn.downlink).max(0) as u64;
                let is_closed = conn.closed_at > 0;

                if is_closed {
                    let event_date = self.event_date(conn.closed_at, now_utc);
                    let prior = self.active.remove(conn_id);
                    let (d_up, d_down, conn_inc, eff_domain, eff_source) = if let Some(prev) = prior
                    {
                        let dom = if !domain.is_empty() {
                            domain
                        } else {
                            prev.domain
                        };
                        let src = prev.source_ip.or(source_ip);
                        (
                            total_up.saturating_sub(prev.high_up),
                            total_down.saturating_sub(prev.high_down),
                            0,
                            dom,
                            src,
                        )
                    } else {
                        (total_up, total_down, 1, domain, source_ip)
                    };
                    self.record_delta(
                        event_date,
                        account_id,
                        &protocol,
                        &eff_domain,
                        eff_source.as_deref(),
                        d_up,
                        d_down,
                        conn_inc,
                    );
                    self.mark_seen_closed_deferred(conn_id.to_owned());
                    self.prune_seen_closed();
                } else if let Some(prev) = self.active.get_mut(conn_id) {
                    let d_up = total_up.saturating_sub(prev.high_up);
                    let d_down = total_down.saturating_sub(prev.high_down);
                    prev.high_up = prev.high_up.max(total_up);
                    prev.high_down = prev.high_down.max(total_down);
                    if prev.domain.is_empty() && !domain.is_empty() {
                        prev.domain = domain;
                    }
                    if prev.source_ip.is_none() && source_ip.is_some() {
                        prev.source_ip = source_ip;
                    }
                    let dom = prev.domain.clone();
                    let src = prev.source_ip.clone();
                    self.record_delta(
                        today,
                        account_id,
                        &protocol,
                        &dom,
                        src.as_deref(),
                        d_up,
                        d_down,
                        0,
                    );
                } else {
                    self.record_delta(
                        today,
                        account_id,
                        &protocol,
                        &domain,
                        source_ip.as_deref(),
                        total_up,
                        total_down,
                        1,
                    );
                    self.active.insert(
                        conn_id.to_owned(),
                        ActiveConnection {
                            account_id,
                            protocol,
                            domain,
                            source_ip,
                            high_up: total_up,
                            high_down: total_down,
                        },
                    );
                }
            }
            EVENT_UPDATE => {
                let Some(rec) = self.active.get_mut(conn_id) else {
                    return;
                };
                if let Some(conn) = &event.connection {
                    let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                        return;
                    };
                    if rec.account_id != account_id || rec.protocol != protocol {
                        return;
                    }
                    if rec.source_ip.is_none() {
                        rec.source_ip = extract_source_ip(conn);
                    }
                }
                let d_up = event.uplink_delta.max(0) as u64;
                let d_down = event.downlink_delta.max(0) as u64;
                if d_up == 0 && d_down == 0 {
                    return;
                }
                rec.high_up = rec.high_up.saturating_add(d_up);
                rec.high_down = rec.high_down.saturating_add(d_down);
                let account_id = rec.account_id;
                let protocol = rec.protocol.clone();
                let domain = rec.domain.clone();
                let source_ip = rec.source_ip.clone();
                self.record_delta(
                    today,
                    account_id,
                    &protocol,
                    &domain,
                    source_ip.as_deref(),
                    d_up,
                    d_down,
                    0,
                );
            }
            EVENT_CLOSED => {
                // Validate supplied identity BEFORE removing active state.
                let supplied = if let Some(conn) = &event.connection {
                    let Some((protocol, account_id)) = parse_protocol_and_user(conn) else {
                        return;
                    };
                    if self
                        .active
                        .get(conn_id)
                        .is_some_and(|r| r.account_id != account_id || r.protocol != protocol)
                    {
                        return;
                    }
                    Some((account_id, protocol, conn))
                } else {
                    None
                };

                if self.seen_closed.contains(conn_id) {
                    return;
                }

                let closed_at_raw = if event.closed_at > 0 {
                    event.closed_at
                } else {
                    event.connection.as_ref().map_or(0, |c| c.closed_at)
                };
                let event_date = self.event_date(closed_at_raw, now_utc);

                let info = if let Some(prev) = self.active.remove(conn_id) {
                    let dom = if !prev.domain.is_empty() {
                        prev.domain
                    } else if self.record_domains {
                        supplied
                            .as_ref()
                            .map(|(_, _, c)| extract_domain(c))
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let src = prev
                        .source_ip
                        .or_else(|| supplied.and_then(|(_, _, c)| extract_source_ip(c)));
                    Some((
                        prev.account_id,
                        prev.protocol,
                        dom,
                        src,
                        prev.high_up,
                        prev.high_down,
                        0_u64,
                    ))
                } else {
                    supplied.map(|(id, proto, conn)| {
                        let dom = if self.record_domains {
                            extract_domain(conn)
                        } else {
                            String::new()
                        };
                        let src = extract_source_ip(conn);
                        (id, proto, dom, src, 0, 0, 1_u64)
                    })
                };

                let Some((account_id, protocol, domain, source_ip, prior_up, prior_down, conn_inc)) =
                    info
                else {
                    return;
                };

                // Reconcile from authoritative connection totals OR delta, never both.
                let (d_up, d_down) = if let Some(conn) = &event.connection {
                    let final_up = conn.uplink_total.max(conn.uplink).max(0) as u64;
                    let final_down = conn.downlink_total.max(conn.downlink).max(0) as u64;
                    if final_up > 0 || final_down > 0 {
                        (
                            final_up.saturating_sub(prior_up),
                            final_down.saturating_sub(prior_down),
                        )
                    } else {
                        (
                            event.uplink_delta.max(0) as u64,
                            event.downlink_delta.max(0) as u64,
                        )
                    }
                } else {
                    (
                        event.uplink_delta.max(0) as u64,
                        event.downlink_delta.max(0) as u64,
                    )
                };

                self.record_delta(
                    event_date,
                    account_id,
                    &protocol,
                    &domain,
                    source_ip.as_deref(),
                    d_up,
                    d_down,
                    conn_inc,
                );
                self.mark_seen_closed_deferred(conn_id.to_owned());
                self.prune_seen_closed();
            }
            _ => {}
        }
    }

    /// Drain pending independent rollups for flushing into `telemetry.db`.
    pub fn drain_rollups(&mut self) -> TelemetryRollup {
        let usage = self
            .pending_usage
            .drain()
            .map(
                |((usage_date, account_id, protocol), (upload_bytes, download_bytes))| {
                    UsageRowDelta {
                        node_id: self.node_id.clone(),
                        usage_date,
                        account_id,
                        protocol,
                        upload_bytes,
                        download_bytes,
                    }
                },
            )
            .collect();
        let domains = self
            .pending_domains
            .drain()
            .map(
                |(
                    (usage_date, account_id, domain),
                    (upload_bytes, download_bytes, connections),
                )| {
                    DomainRowDelta {
                        node_id: self.node_id.clone(),
                        usage_date,
                        account_id,
                        domain,
                        upload_bytes,
                        download_bytes,
                        connections,
                    }
                },
            )
            .collect();
        let sources = self
            .pending_sources
            .drain()
            .map(
                |(
                    (usage_date, account_id, source_ip),
                    (upload_bytes, download_bytes, connections),
                )| {
                    SourceIpRowDelta {
                        node_id: self.node_id.clone(),
                        usage_date,
                        account_id,
                        source_ip,
                        upload_bytes,
                        download_bytes,
                        connections,
                    }
                },
            )
            .collect();
        TelemetryRollup {
            dropped_usage: std::mem::take(&mut self.dropped_usage),
            usage,
            domains,
            sources,
        }
    }
}

/// Strictly parse canonical source IP from `Connection.source` (`SocketAddr` or bare `IpAddr`,
/// folding IPv4-mapped IPv6). Returns `None` on empty/malformed values without affecting usage.
pub fn extract_source_ip(conn: &Connection) -> Option<String> {
    parse_canonical_ip(&conn.source).map(|ip| ip.to_string())
}

fn canonical_event_id(event: &ConnectionEvent) -> Option<&str> {
    if !event.id.is_empty() {
        return Some(event.id.as_str());
    }
    event
        .connection
        .as_ref()
        .map(|c| c.id.as_str())
        .filter(|id| !id.is_empty())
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
/// returning empty string for bare or scoped IP literals (including IPv6 `%zone`).
pub fn extract_domain(conn: &Connection) -> String {
    let raw = if !conn.domain.is_empty() {
        &conn.domain
    } else {
        &conn.destination
    };
    if parse_ip_destination(raw).is_some() {
        return String::new();
    }
    let candidate = strip_port(raw);
    let cleaned = safe_text(candidate)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty()
        || cleaned.parse::<IpAddr>().is_ok()
        || parse_ip_destination(&cleaned).is_some()
    {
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

struct ConnDriver(tokio::task::JoinHandle<()>);

impl Drop for ConnDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Pure-Rust HTTP/2 gRPC server-streaming subscription to `sing-box` 1.14 `SubscribeConnections`.
pub struct ConnectionStream {
    body: Incoming,
    buf: BytesMut,
    _driver: ConnDriver,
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

        let driver = ConnDriver(tokio::spawn(async move {
            let _ = conn.await;
        }));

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

/// Configuration for the optional gRPC data-plane stream subscriber inside `sbm serve`.
#[derive(Debug, Clone)]
pub struct CollectorConfig {
    pub node_id: String,
    pub listen_addr: String,
    pub secret: String,
    pub timezone: String,
    pub record_domains: bool,
}

/// Configuration for the single-owner `telemetry.db` writer & TTL pruner.
#[derive(Clone)]
pub struct TelemetryWriterConfig {
    pub telemetry_path: PathBuf,
    pub credentials_path: Option<PathBuf>,
    pub timezone: String,
    pub flush_interval: Duration,
    pub prune_interval: Duration,
    pub shutdown_timeout: Duration,
    #[cfg(test)]
    pub(crate) on_flush_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for TelemetryWriterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetryWriterConfig")
            .field("telemetry_path", &self.telemetry_path)
            .field("credentials_path", &self.credentials_path)
            .field("timezone", &self.timezone)
            .field("flush_interval", &self.flush_interval)
            .field("prune_interval", &self.prune_interval)
            .field("shutdown_timeout", &self.shutdown_timeout)
            .finish()
    }
}

impl TelemetryWriterConfig {
    pub fn new(telemetry_path: PathBuf, timezone: String) -> Self {
        Self {
            telemetry_path,
            credentials_path: None,
            timezone,
            flush_interval: DEFAULT_FLUSH_INTERVAL,
            prune_interval: DEFAULT_PRUNE_INTERVAL,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            #[cfg(test)]
            on_flush_hook: None,
        }
    }
}

type RetainedUsageKey = (String, NaiveDate, i64, String);
type PendingDomainKey = (String, NaiveDate, i64, String);
type PendingSourceKey = (String, NaiveDate, i64, String);

struct WriterMailboxState {
    dropped_usage: bool,
    pending_usage: HashMap<RetainedUsageKey, (u64, u64)>,
    pending_domains: HashMap<PendingDomainKey, (u64, u64, u64)>,
    pending_sources: HashMap<PendingSourceKey, (u64, u64, u64)>,
    pending_recorded_at: Option<String>,
    flush_requested: bool,
    connected_node: Option<String>,
    heartbeat: Option<(String, DateTime<Utc>)>,
    prune_requested: Option<NaiveDate>,
    shutdown: bool,
    exited: bool,
    last_warn: Option<Instant>,
}

impl WriterMailboxState {
    fn new() -> Self {
        Self {
            dropped_usage: false,
            pending_usage: HashMap::new(),
            pending_domains: HashMap::new(),
            pending_sources: HashMap::new(),
            pending_recorded_at: None,
            flush_requested: false,
            connected_node: None,
            heartbeat: None,
            prune_requested: None,
            shutdown: false,
            exited: false,
            last_warn: None,
        }
    }

    fn warn_rate_limited(&mut self, msg: &str) {
        let now = Instant::now();
        if self
            .last_warn
            .is_none_or(|prev| now.duration_since(prev) >= WARN_RATE_LIMIT)
        {
            eprintln!("sbm telemetry: {msg}");
            self.last_warn = Some(now);
        }
    }

    fn merge_rollup(&mut self, rollup: TelemetryRollup, recorded_at: String) {
        let mut dropped_usage = 0usize;
        for d in rollup.usage {
            if d.upload_bytes == 0 && d.download_bytes == 0 {
                continue;
            }
            let key = (d.node_id, d.usage_date, d.account_id, d.protocol);
            if let Some(entry) = self.pending_usage.get_mut(&key) {
                entry.0 = entry.0.saturating_add(d.upload_bytes);
                entry.1 = entry.1.saturating_add(d.download_bytes);
            } else if self.pending_usage.len() < MAX_PENDING_USAGE_KEYS {
                self.pending_usage
                    .insert(key, (d.upload_bytes, d.download_bytes));
            } else {
                dropped_usage += 1;
            }
        }
        let mut dropped_domains = 0usize;
        for d in rollup.domains {
            if d.domain.is_empty()
                || (d.upload_bytes == 0 && d.download_bytes == 0 && d.connections == 0)
            {
                continue;
            }
            let key = (d.node_id, d.usage_date, d.account_id, d.domain);
            if let Some(entry) = self.pending_domains.get_mut(&key) {
                entry.0 = entry.0.saturating_add(d.upload_bytes);
                entry.1 = entry.1.saturating_add(d.download_bytes);
                entry.2 = entry.2.saturating_add(d.connections);
            } else if self.pending_domains.len() < MAX_PENDING_DOMAIN_KEYS {
                self.pending_domains
                    .insert(key, (d.upload_bytes, d.download_bytes, d.connections));
            } else {
                dropped_domains += 1;
            }
        }
        let mut dropped_sources = 0usize;
        for d in rollup.sources {
            if d.source_ip.is_empty()
                || (d.upload_bytes == 0 && d.download_bytes == 0 && d.connections == 0)
            {
                continue;
            }
            let key = (d.node_id, d.usage_date, d.account_id, d.source_ip);
            if let Some(entry) = self.pending_sources.get_mut(&key) {
                entry.0 = entry.0.saturating_add(d.upload_bytes);
                entry.1 = entry.1.saturating_add(d.download_bytes);
                entry.2 = entry.2.saturating_add(d.connections);
            } else if self.pending_sources.len() < MAX_PENDING_SOURCE_KEYS {
                self.pending_sources
                    .insert(key, (d.upload_bytes, d.download_bytes, d.connections));
            } else {
                dropped_sources += 1;
            }
        }
        self.dropped_usage |= rollup.dropped_usage || dropped_usage > 0;
        if dropped_usage > 0 || dropped_domains > 0 || dropped_sources > 0 {
            self.warn_rate_limited(&format!(
                "writer mailbox saturated; dropped {dropped_usage} usage, {dropped_domains} domain, and {dropped_sources} source keys"
            ));
        }
        self.pending_recorded_at = Some(recorded_at);
    }

    fn take_rollup(&mut self) -> (TelemetryRollup, String) {
        self.flush_requested = false;
        let usage = self
            .pending_usage
            .drain()
            .map(
                |((node_id, usage_date, account_id, protocol), (upload_bytes, download_bytes))| {
                    UsageRowDelta {
                        node_id,
                        usage_date,
                        account_id,
                        protocol,
                        upload_bytes,
                        download_bytes,
                    }
                },
            )
            .collect();
        let domains = self
            .pending_domains
            .drain()
            .map(
                |(
                    (node_id, usage_date, account_id, domain),
                    (upload_bytes, download_bytes, connections),
                )| {
                    DomainRowDelta {
                        node_id,
                        usage_date,
                        account_id,
                        domain,
                        upload_bytes,
                        download_bytes,
                        connections,
                    }
                },
            )
            .collect();
        let sources = self
            .pending_sources
            .drain()
            .map(
                |(
                    (node_id, usage_date, account_id, source_ip),
                    (upload_bytes, download_bytes, connections),
                )| {
                    SourceIpRowDelta {
                        node_id,
                        usage_date,
                        account_id,
                        source_ip,
                        upload_bytes,
                        download_bytes,
                        connections,
                    }
                },
            )
            .collect();
        let recorded_at = self
            .pending_recorded_at
            .take()
            .unwrap_or_else(|| Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
        (
            TelemetryRollup {
                dropped_usage: std::mem::take(&mut self.dropped_usage),
                usage,
                domains,
                sources,
            },
            recorded_at,
        )
    }
}

/// Non-blocking coalescing mailbox between async `run_telemetry_service` and the dedicated
/// blocking SQLite writer thread. Never blocks callers on disk/SQLite I/O.
#[derive(Clone)]
struct WriterMailbox {
    inner: Arc<(Mutex<WriterMailboxState>, Condvar)>,
}

impl WriterMailbox {
    fn new() -> Self {
        Self {
            inner: Arc::new((Mutex::new(WriterMailboxState::new()), Condvar::new())),
        }
    }

    fn set_connected_node(&self, node: Option<String>) {
        let mut mb = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        mb.connected_node = node;
        mb.heartbeat = None;
    }

    fn submit_flush(&self, rollup: TelemetryRollup, now: DateTime<Utc>) {
        let mut mb = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        if mb.exited {
            if !rollup.is_empty() {
                mb.warn_rate_limited("telemetry writer thread exited; dropping rollup");
            }
            return;
        }
        mb.heartbeat = mb.connected_node.clone().map(|node| (node, now));
        mb.merge_rollup(
            rollup,
            now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        );
        mb.flush_requested = true;
        self.inner.1.notify_one();
    }

    fn submit_prune(&self, today: NaiveDate) {
        let mut mb = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        if mb.exited {
            return;
        }
        mb.prune_requested = Some(mb.prune_requested.map_or(today, |prev| prev.max(today)));
        self.inner.1.notify_one();
    }

    /// Submit shutdown non-blockingly and report whether the worker has already exited.
    fn submit_shutdown(&self, rollup: TelemetryRollup, recorded_at: String) -> bool {
        let mut mb = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        if mb.exited {
            return true;
        }
        if !rollup.is_empty() {
            mb.merge_rollup(rollup, recorded_at);
        }
        mb.flush_requested = true;
        mb.shutdown = true;
        self.inner.1.notify_one();
        false
    }

    fn mark_exited(&self) {
        let mut mb = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        mb.exited = true;
        self.inner.1.notify_all();
    }
}

struct WorkerExitGuard {
    mailbox: WriterMailbox,
    done: Arc<Notify>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        self.mailbox.mark_exited();
        self.done.notify_waiters();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PruneBatchOutcome {
    Done,
    MoreBacklog,
    Error,
}

/// Single-owner blocking writer managing the sole `TelemetryStore` connection, advisory lock,
/// bounded pre-commit usage retry buffer, and chunked pure date-TTL pruning.
///
/// Field drop order invariant: `store` is declared BEFORE `lock` so the SQLite connection (and
/// any WAL checkpoint/cleanup on close) is always closed before releasing `telemetry.db.lock`.
struct TelemetryWriterState {
    path: PathBuf,
    credentials_path: Option<PathBuf>,
    store: Option<TelemetryStore>,
    lock: Option<File>,
    retained_usage: HashMap<RetainedUsageKey, (u64, u64)>,
    last_warn: Option<Instant>,
    #[cfg(test)]
    on_flush_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl TelemetryWriterState {
    fn new(path: PathBuf, credentials_path: Option<PathBuf>) -> Self {
        Self {
            path,
            credentials_path,
            store: None,
            lock: None,
            retained_usage: HashMap::new(),
            last_warn: None,
            #[cfg(test)]
            on_flush_hook: None,
        }
    }

    fn has_lock(&self) -> bool {
        self.lock.is_some()
    }

    fn close_store(&mut self) {
        if let Some(store) = self.store.take() {
            let _ = store.close();
        }
    }

    fn warn_rate_limited(&mut self, msg: &str) {
        let now = Instant::now();
        if self
            .last_warn
            .is_none_or(|prev| now.duration_since(prev) >= WARN_RATE_LIMIT)
        {
            eprintln!("sbm telemetry: {msg}");
            self.last_warn = Some(now);
        }
    }

    fn ensure_lock(&mut self) -> bool {
        if self.lock.is_some() {
            return true;
        }
        match try_acquire_telemetry_lock(&self.path) {
            Ok(Some(lock)) => {
                self.lock = Some(lock);
                true
            }
            Ok(None) => {
                self.warn_rate_limited(
                    "telemetry writer lock held by another process; collector degraded until lock clears",
                );
                false
            }
            Err(err) => {
                self.warn_rate_limited(&format!("failed to acquire telemetry lock: {err}"));
                false
            }
        }
    }

    fn ensure_store(&mut self) -> Result<&mut TelemetryStore, UsageCommitError> {
        if let Some(ref cred) = self.credentials_path {
            ensure_distinct_telemetry_path(cred, &self.path)
                .map_err(UsageCommitError::UncertainOrPermanent)?;
        }
        if self.store.is_none() {
            let store = TelemetryStore::open_for_writer_with_busy_timeout(
                &self.path,
                WRITER_BUSY_TIMEOUT_MS,
            )?;
            self.store = Some(store);
        }
        Ok(self.store.as_mut().expect("telemetry store initialized"))
    }

    fn merge_retained_usage(&mut self, deltas: Vec<UsageRowDelta>) -> bool {
        let mut dropped = 0usize;
        for d in deltas {
            if d.upload_bytes == 0 && d.download_bytes == 0 {
                continue;
            }
            let key = (d.node_id, d.usage_date, d.account_id, d.protocol);
            if let Some(entry) = self.retained_usage.get_mut(&key) {
                entry.0 = entry.0.saturating_add(d.upload_bytes);
                entry.1 = entry.1.saturating_add(d.download_bytes);
            } else if self.retained_usage.len() < MAX_PENDING_USAGE_KEYS {
                self.retained_usage
                    .insert(key, (d.upload_bytes, d.download_bytes));
            } else {
                dropped += 1;
            }
        }
        if dropped > 0 {
            self.warn_rate_limited(&format!(
                "retained usage retry buffer saturated; dropped {dropped} usage keys"
            ));
        }
        dropped > 0
    }

    fn heartbeat(&mut self, pending: Option<(String, DateTime<Utc>)>) {
        let Some((node, now)) = pending else { return };
        if !self.has_lock() {
            return;
        }
        let result = match self.ensure_store() {
            Ok(store) => store.record_collector_health(&node, now, true),
            Err(UsageCommitError::RetryablePreCommit(err)) => {
                self.warn_rate_limited(&format!("collector heartbeat deferred: {err}"));
                return;
            }
            Err(UsageCommitError::UncertainOrPermanent(err)) => Err(err),
        };
        if let Err(err) = result {
            self.warn_rate_limited(&format!("collector heartbeat failed: {err}"));
            self.close_store();
        }
    }

    fn flush_and_heartbeat(
        &mut self,
        rollup: TelemetryRollup,
        recorded_at: &str,
        heartbeat: Option<(String, DateTime<Utc>)>,
    ) {
        if self.flush(rollup, recorded_at) {
            self.heartbeat(heartbeat);
        }
    }

    fn flush(&mut self, rollup: TelemetryRollup, recorded_at: &str) -> bool {
        #[cfg(test)]
        if let Some(ref hook) = self.on_flush_hook {
            hook();
        }
        // Check ownership BEFORE buffering usage so an unowned collector never queues or
        // replays overlapping traffic across lock handoff.
        if !self.ensure_lock() {
            if !rollup.is_empty() {
                self.warn_rate_limited(
                    "dropping telemetry rollup while writer lock is held by another process",
                );
            }
            return false;
        }
        let dropped_usage = self.merge_retained_usage(rollup.usage) || rollup.dropped_usage;
        // Idle ticks can report health; dropped or retained usage cannot.
        let mut usage_ok = self.retained_usage.is_empty();
        if !usage_ok {
            let batch: Vec<UsageRowDelta> = self
                .retained_usage
                .iter()
                .map(
                    |((node_id, usage_date, account_id, protocol), &(up, down))| UsageRowDelta {
                        node_id: node_id.clone(),
                        usage_date: *usage_date,
                        account_id: *account_id,
                        protocol: protocol.clone(),
                        upload_bytes: up,
                        download_bytes: down,
                    },
                )
                .collect();
            let result = match self.ensure_store() {
                Ok(store) => store.apply_usage_deltas(&batch, recorded_at),
                Err(err) => Err(err),
            };
            match result {
                Ok(()) => {
                    self.retained_usage.clear();
                    usage_ok = true;
                }
                Err(UsageCommitError::RetryablePreCommit(err)) => {
                    // Definitely uncommitted; retain bounded buffer for next flush tick.
                    self.warn_rate_limited(&format!(
                        "retaining {} usage rows after pre-commit busy: {err}",
                        self.retained_usage.len()
                    ));
                }
                Err(UsageCommitError::UncertainOrPermanent(err)) => {
                    // Never replay an uncertain additive commit or hoard usage across permanent errors.
                    self.warn_rate_limited(&format!(
                        "dropping {} usage rows after non-retryable error: {err}",
                        self.retained_usage.len()
                    ));
                    self.retained_usage.clear();
                    self.close_store();
                }
            }
        }

        if !rollup.domains.is_empty() {
            match self.ensure_store() {
                Ok(store) => {
                    if let Err(err) = store.apply_domain_deltas(&rollup.domains, recorded_at) {
                        self.warn_rate_limited(&format!("domain rollup flush failed: {err}"));
                        self.close_store();
                    }
                }
                Err(err) => {
                    self.warn_rate_limited(&format!(
                        "failed to open telemetry store for domains: {err}"
                    ));
                    if matches!(err, UsageCommitError::UncertainOrPermanent(_)) {
                        self.close_store();
                    }
                }
            }
        }

        if !rollup.sources.is_empty() {
            match self.ensure_store() {
                Ok(store) => {
                    if let Err(err) = store.apply_source_ip_deltas(&rollup.sources, recorded_at) {
                        self.warn_rate_limited(&format!("source_ip rollup flush failed: {err}"));
                        self.close_store();
                    }
                }
                Err(err) => {
                    self.warn_rate_limited(&format!(
                        "failed to open telemetry store for source_ips: {err}"
                    ));
                    if matches!(err, UsageCommitError::UncertainOrPermanent(_)) {
                        self.close_store();
                    }
                }
            }
        }
        !dropped_usage && usage_ok && self.retained_usage.is_empty()
    }

    fn prepare_prune(&mut self) -> Result<bool, PruneBatchOutcome> {
        // When stats are disabled and no telemetry.db exists yet, never create an empty file.
        if self.store.is_none() {
            match std::fs::symlink_metadata(&self.path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    self.warn_rate_limited(&format!(
                        "refusing to prune symlinked telemetry path {}",
                        self.path.display()
                    ));
                    return Err(PruneBatchOutcome::Error);
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(PruneBatchOutcome::Done);
                }
                Err(err) => {
                    self.warn_rate_limited(&format!(
                        "inspect telemetry database before prune {}: {err}",
                        self.path.display()
                    ));
                    return Err(PruneBatchOutcome::Error);
                }
            }
        }
        if !self.ensure_lock() {
            return Err(PruneBatchOutcome::MoreBacklog);
        }
        Ok(true)
    }

    fn prune_domains_one_batch(&mut self, today: NaiveDate) -> PruneBatchOutcome {
        if let Err(outcome) = self.prepare_prune() {
            return outcome;
        }
        let cutoff = domain_retention_start(today);
        let result = match self.ensure_store() {
            Ok(store) => store.prune_expired_domains_batch(cutoff, PRUNE_BATCH_SIZE),
            Err(err) => {
                self.warn_rate_limited(&format!(
                    "failed to open telemetry store for domain prune: {err}"
                ));
                if matches!(err, UsageCommitError::UncertainOrPermanent(_)) {
                    self.close_store();
                }
                return PruneBatchOutcome::Error;
            }
        };
        match result {
            Ok(deleted) if deleted >= PRUNE_BATCH_SIZE as usize => PruneBatchOutcome::MoreBacklog,
            Ok(_) => PruneBatchOutcome::Done,
            Err(err) => {
                self.warn_rate_limited(&format!("domain TTL prune failed: {err}"));
                self.close_store();
                PruneBatchOutcome::Error
            }
        }
    }

    fn prune_sources_one_batch(&mut self, today: NaiveDate) -> PruneBatchOutcome {
        if let Err(outcome) = self.prepare_prune() {
            return outcome;
        }
        let cutoff = source_ip_retention_start(today);
        let result = match self.ensure_store() {
            Ok(store) => store.prune_expired_source_ips_batch(cutoff, PRUNE_BATCH_SIZE),
            Err(err) => {
                self.warn_rate_limited(&format!(
                    "failed to open telemetry store for source_ip prune: {err}"
                ));
                if matches!(err, UsageCommitError::UncertainOrPermanent(_)) {
                    self.close_store();
                }
                return PruneBatchOutcome::Error;
            }
        };
        match result {
            Ok(deleted) if deleted >= PRUNE_BATCH_SIZE as usize => PruneBatchOutcome::MoreBacklog,
            Ok(_) => PruneBatchOutcome::Done,
            Err(err) => {
                self.warn_rate_limited(&format!("source_ip TTL prune failed: {err}"));
                self.close_store();
                PruneBatchOutcome::Error
            }
        }
    }
}

/// Run the fault-isolated background telemetry writer, TTL pruner, and optional gRPC collector.
///
/// Never propagates fatal errors to `sbm serve`; all recoverable I/O, gRPC, or lock contention
/// conditions degrade gracefully while portal HTTP remains available.
pub async fn run_telemetry_service(
    collector_cfg: Option<CollectorConfig>,
    writer_cfg: TelemetryWriterConfig,
    mut shutdown: watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }

    let mailbox = WriterMailbox::new();
    let done_notify = Arc::new(Notify::new());
    let (lock_owned_tx, mut lock_owned_rx) = watch::channel(false);

    let worker_mailbox = mailbox.clone();
    let worker_done = Arc::clone(&done_notify);
    let worker_path = writer_cfg.telemetry_path.clone();
    let worker_cred_path = writer_cfg.credentials_path.clone();
    let lock_retry_interval = writer_cfg.flush_interval.max(Duration::from_millis(10));
    #[cfg(test)]
    let on_flush_hook = writer_cfg.on_flush_hook.clone();

    let worker = match std::thread::Builder::new()
        .name("sbm-telemetry".into())
        .spawn(move || {
            let _exit_guard = WorkerExitGuard {
                mailbox: worker_mailbox.clone(),
                done: worker_done,
            };
            let mut state = TelemetryWriterState::new(worker_path, worker_cred_path);
            #[cfg(test)]
            {
                state.on_flush_hook = on_flush_hook;
            }
            if state.ensure_lock() {
                let _ = lock_owned_tx.send(true);
            }
            // Independent per-table TTL backlogs so a failure on one table never blocks
            // physical retention cleanup on the other table.
            let mut domains_backlog: Option<NaiveDate> = None;
            let mut sources_backlog: Option<NaiveDate> = None;

            loop {
                let (batch, flush_requested, heartbeat, prune_today, shutting_down) = {
                    let mut mb = worker_mailbox
                        .inner
                        .0
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    loop {
                        let has_flush = mb.flush_requested
                            || !mb.pending_usage.is_empty()
                            || !mb.pending_domains.is_empty()
                            || !mb.pending_sources.is_empty();
                        let has_prune = mb.prune_requested.is_some()
                            || domains_backlog.is_some()
                            || sources_backlog.is_some();
                        if mb.shutdown || has_flush || (has_prune && state.has_lock()) {
                            break;
                        }
                        if !state.has_lock() {
                            let (guard, timeout_res) = worker_mailbox
                                .inner
                                .1
                                .wait_timeout(mb, lock_retry_interval)
                                .unwrap_or_else(|e| e.into_inner());
                            mb = guard;
                            if timeout_res.timed_out() {
                                break;
                            }
                        } else {
                            mb = worker_mailbox
                                .inner
                                .1
                                .wait(mb)
                                .unwrap_or_else(|e| e.into_inner());
                        }
                    }
                    let flush_req = mb.flush_requested
                        || !mb.pending_usage.is_empty()
                        || !mb.pending_domains.is_empty()
                        || !mb.pending_sources.is_empty();
                    let batch = mb.take_rollup();
                    let heartbeat = mb.heartbeat.take();
                    let prune_today = mb.prune_requested.take();
                    (batch, flush_req, heartbeat, prune_today, mb.shutdown)
                };
                let (rollup, recorded_at) = batch;

                if let Some(today) = prune_today {
                    domains_backlog = Some(domains_backlog.map_or(today, |d| d.max(today)));
                    sources_backlog = Some(sources_backlog.map_or(today, |d| d.max(today)));
                }

                if !state.has_lock() && state.ensure_lock() {
                    let _ = lock_owned_tx.send(true);
                }

                if flush_requested || !rollup.is_empty() || !state.retained_usage.is_empty() {
                    state.flush_and_heartbeat(rollup, &recorded_at, heartbeat);
                }

                if shutting_down {
                    break;
                }

                if state.has_lock() {
                    if let Some(today) = domains_backlog {
                        domains_backlog = match state.prune_domains_one_batch(today) {
                            PruneBatchOutcome::Done | PruneBatchOutcome::Error => None,
                            PruneBatchOutcome::MoreBacklog => Some(today),
                        };
                    }
                    if let Some(today) = sources_backlog {
                        sources_backlog = match state.prune_sources_one_batch(today) {
                            PruneBatchOutcome::Done | PruneBatchOutcome::Error => None,
                            PruneBatchOutcome::MoreBacklog => Some(today),
                        };
                    }
                }
            }

            // Explicitly close SQLite connection before dropping the advisory lock file.
            state.close_store();
            drop(state);
        }) {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("sbm telemetry: failed to spawn writer thread: {err}");
            return;
        }
    };

    let mut prune_tick = tokio::time::interval(writer_cfg.prune_interval);
    prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Run an initial non-blocking TTL prune soon after startup.
    let initial_today =
        local_date(Utc::now(), &writer_cfg.timezone).unwrap_or_else(|_| Utc::now().date_naive());
    mailbox.submit_prune(initial_today);
    prune_tick.tick().await;

    let mut tracker: Option<ConnectionTracker> = None;

    if let Some(cfg) = collector_cfg.as_ref() {
        // Gate gRPC subscription and usage accumulation on owning `telemetry.db.lock` so two
        // overlapping processes can never double-charge across lock handoff.
        let mut acquired = *lock_owned_rx.borrow();
        while !acquired && !*shutdown.borrow() {
            tokio::select! {
                _ = shutdown.changed() => break,
                res = lock_owned_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    acquired = *lock_owned_rx.borrow();
                }
                _ = prune_tick.tick() => {
                    let today = local_date(Utc::now(), &writer_cfg.timezone)
                        .unwrap_or_else(|_| Utc::now().date_naive());
                    mailbox.submit_prune(today);
                }
            }
        }

        if acquired && !*shutdown.borrow() {
            let mut tracker_inst = ConnectionTracker::new(
                cfg.node_id.clone(),
                cfg.timezone.clone(),
                cfg.record_domains,
            );
            let mut flush_tick = tokio::time::interval(writer_cfg.flush_interval);
            flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut backoff = Duration::from_secs(1);
            let mut stream: Option<ConnectionStream> = None;
            let mut connected = false;
            let mut delay = Duration::ZERO;
            // Consume initial immediate tick so first flush waits one interval.
            flush_tick.tick().await;

            'collect: while !*shutdown.borrow() {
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
                        connected = false;
                    }
                    stream.as_mut().unwrap().next_frame().await
                };
                let frame = {
                    tokio::pin!(event);
                    loop {
                        tokio::select! {
                            _ = shutdown.changed() => break 'collect,
                            _ = flush_tick.tick() => {
                                let rollup = tracker_inst.drain_rollups();
                                mailbox.submit_flush(rollup, Utc::now());
                            }
                            _ = prune_tick.tick() => {
                                let today = local_date(Utc::now(), &writer_cfg.timezone)
                                    .unwrap_or_else(|_| Utc::now().date_naive());
                                mailbox.submit_prune(today);
                            }
                            frame = &mut event => break frame,
                        }
                    }
                };
                match frame {
                    Ok(Some(events)) => {
                        tracker_inst.apply_frame(&events, Utc::now());
                        if !connected && tracker_inst.is_initialized() {
                            mailbox.set_connected_node(Some(cfg.node_id.clone()));
                            backoff = Duration::from_secs(1);
                            connected = true;
                        }
                    }
                    disconnected => {
                        if let Err(err) = disconnected {
                            eprintln!("sbm collector stream error (retry in {backoff:?}): {err}");
                        }
                        mailbox.set_connected_node(None);
                        stream = None;
                        if tracker_inst.has_pending() {
                            let rollup = tracker_inst.drain_rollups();
                            mailbox.submit_flush(rollup, Utc::now());
                        }
                        delay = backoff;
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                    }
                }
            }
            mailbox.set_connected_node(None);
            tracker = Some(tracker_inst);
        }
    } else {
        // Data-plane collection disabled (`traffic_stats.enabled = false` or `--no-collector`):
        // worker independently retries lock self-healing every `flush_interval` and drains TTL.
        while !*shutdown.borrow() {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = prune_tick.tick() => {
                    let today = local_date(Utc::now(), &writer_cfg.timezone)
                        .unwrap_or_else(|_| Utc::now().date_naive());
                    mailbox.submit_prune(today);
                }
            }
        }
    }

    // Bounded asynchronous shutdown: submit non-blockingly and await worker completion
    // notification without spawning a blocking join task that could hang Tokio runtime drop.
    let final_rollup = tracker.map(|mut t| t.drain_rollups()).unwrap_or_default();
    let recorded_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let done_fut = done_notify.notified();
    tokio::pin!(done_fut);
    done_fut.as_mut().enable();
    let already_exited = mailbox.submit_shutdown(final_rollup, recorded_at);
    if !already_exited
        && tokio::time::timeout(writer_cfg.shutdown_timeout, done_fut)
            .await
            .is_err()
    {
        eprintln!(
            "sbm telemetry: writer shutdown timed out after {:?}; exiting gracefully",
            writer_cfg.shutdown_timeout
        );
        // Detach OS thread handle so Tokio runtime teardown never blocks past the deadline;
        // the thread retains its advisory lock until its in-flight SQLite call exits.
        drop(worker);
        return;
    }
    if worker.join().is_err() {
        eprintln!("sbm telemetry: writer thread panicked during shutdown");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::telemetry_db_path;
    use std::fs;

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
    fn first_reset_baselines_active_and_closed_ring_without_backfill() {
        let now = Utc::now();
        let mut tracker = ConnectionTracker::new("main".into(), "UTC".into(), true);

        // Pre-reset frames must be ignored.
        tracker.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "pre".into(),
                    connection: Some(sample_conn("pre", "trojan", "u.1", "a.example:443", 50, 60)),
                    ..Default::default()
                }],
            },
            now,
        );
        assert!(tracker.drain_rollups().is_empty());

        assert!(!tracker.is_initialized());
        let mut old_closed = sample_conn("closed1", "trojan", "u.1", "old.example:443", 900, 1200);
        old_closed.closed_at = now.timestamp_millis();

        // First valid reset=true baselines both active & closed ring without charging history.
        tracker.apply_frame(
            &ConnectionEvents {
                reset: true,
                events: vec![
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: String::new(), // tests fallback to connection.id
                        connection: Some(sample_conn(
                            "active1",
                            "trojan",
                            "u.1",
                            "api.example:443",
                            100,
                            400,
                        )),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "closed1".into(),
                        connection: Some(old_closed.clone()),
                        ..Default::default()
                    },
                ],
            },
            now,
        );
        assert!(tracker.drain_rollups().is_empty());

        assert!(tracker.is_initialized());
        // Update on active1 charges only incremental bytes.
        tracker.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_UPDATE,
                    id: "active1".into(),
                    uplink_delta: 20,
                    downlink_delta: 80,
                    ..Default::default()
                }],
            },
            now,
        );
        // Same-process reconnect reset=true replays closed1 (ignored) and active1 now closed at 150/550 (+30/+70).
        let mut active1_closed =
            sample_conn("active1", "trojan", "u.1", "api.example:443", 150, 550);
        active1_closed.closed_at = now.timestamp_millis();
        tracker.apply_frame(
            &ConnectionEvents {
                reset: true,
                events: vec![
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "closed1".into(),
                        connection: Some(old_closed),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "active1".into(),
                        connection: Some(active1_closed),
                        ..Default::default()
                    },
                ],
            },
            now,
        );

        let rollup = tracker.drain_rollups();
        assert_eq!(rollup.usage.len(), 1);
        assert_eq!(
            (rollup.usage[0].upload_bytes, rollup.usage[0].download_bytes),
            (50, 150)
        );
        assert_eq!(rollup.domains.len(), 1);
        assert_eq!(rollup.domains[0].domain, "api.example");
        assert_eq!(
            (
                rollup.domains[0].upload_bytes,
                rollup.domains[0].download_bytes,
                rollup.domains[0].connections
            ),
            (50, 150, 0)
        );
    }

    #[test]
    fn midnight_rollover_and_repeated_close_and_identity_mismatch() {
        let before_midnight = DateTime::parse_from_rfc3339("2026-11-30T15:59:50Z")
            .unwrap()
            .with_timezone(&Utc); // 2026-11-30 23:59:50+08:00
        let after_midnight = DateTime::parse_from_rfc3339("2026-11-30T16:00:10Z")
            .unwrap()
            .with_timezone(&Utc); // 2026-12-01 00:00:10+08:00

        let mut tracker = ConnectionTracker::new("main".into(), "Asia/Shanghai".into(), true);
        // Empty opening reset transitions to initialized.
        tracker.apply_frame(
            &ConnectionEvents {
                reset: true,
                events: vec![],
            },
            before_midnight,
        );

        // New connection before local midnight.
        tracker.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c1".into(),
                    connection: Some(sample_conn(
                        "c1",
                        "trojan",
                        "trojan:u.1",
                        "stream.example:443",
                        10,
                        20,
                    )),
                    ..Default::default()
                }],
            },
            before_midnight,
        );

        // Conflicting identity on EVENT_CLOSED must NOT consume active state.
        tracker.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_CLOSED,
                    id: "c1".into(),
                    connection: Some(sample_conn("c1", "trojan", "u.2", "", 999, 999)),
                    uplink_delta: 50,
                    ..Default::default()
                }],
            },
            after_midnight,
        );
        assert!(tracker.active.contains_key("c1"));

        // Update after local midnight attributes increment to 2026-12-01 without re-counting connection.
        tracker.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_UPDATE,
                    id: "c1".into(),
                    uplink_delta: 5,
                    downlink_delta: 15,
                    ..Default::default()
                }],
            },
            after_midnight,
        );

        // Close with authoritative total 18/40 (+3/+5 above 15/35); delta field is ignored when total present.
        let close_ev = ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_CLOSED,
                id: "c1".into(),
                connection: Some(sample_conn("c1", "trojan", "u.1", "", 18, 40)),
                uplink_delta: 999,
                downlink_delta: 999,
                closed_at: after_midnight.timestamp_millis(),
            }],
        };
        tracker.apply_frame(&close_ev, after_midnight);
        // Repeated close must NOT double-charge.
        tracker.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_CLOSED,
                    id: "c1".into(),
                    uplink_delta: 100,
                    downlink_delta: 100,
                    ..Default::default()
                }],
            },
            after_midnight,
        );

        let mut rollup = tracker.drain_rollups();
        rollup.usage.sort_by_key(|u| u.usage_date);
        assert_eq!(rollup.usage.len(), 2);
        assert_eq!(
            (
                rollup.usage[0].usage_date.to_string(),
                rollup.usage[0].upload_bytes,
                rollup.usage[0].download_bytes
            ),
            ("2026-11-30".into(), 10, 20)
        );
        assert_eq!(
            (
                rollup.usage[1].usage_date.to_string(),
                rollup.usage[1].upload_bytes,
                rollup.usage[1].download_bytes
            ),
            ("2026-12-01".into(), 8, 20)
        );

        rollup.domains.sort_by_key(|d| d.usage_date);
        assert_eq!(rollup.domains.len(), 2);
        assert_eq!(rollup.domains[0].connections, 1);
        assert_eq!(rollup.domains[1].connections, 0);
    }

    #[test]
    fn live_tracker_tracks_active_only_and_clears_on_reset() {
        let mut live = LiveTracker::new();
        let names = HashMap::from([(1_i64, "alice".to_string())]);
        let mut closed = sample_conn("c2", "trojan", "u.1", "done.example:443", 500, 500);
        closed.closed_at = 1_700_000_001_000;
        live.apply_frame(&ConnectionEvents {
            reset: true,
            events: vec![
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c1".into(),
                    connection: Some(sample_conn("c1", "trojan", "u.1", "a.example:443", 10, 20)),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c2".into(),
                    connection: Some(closed),
                    ..Default::default()
                },
            ],
        });
        let views = live.live_connections(&names, Some(1));
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].id, "c1");
        assert_eq!(views[0].upload_bytes, 10);

        live.apply_frame(&ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_UPDATE,
                id: "c1".into(),
                uplink_delta: 5,
                downlink_delta: 10,
                ..Default::default()
            }],
        });
        assert_eq!(live.live_connections(&names, None)[0].upload_bytes, 15);

        live.apply_frame(&ConnectionEvents {
            reset: true,
            events: vec![],
        });
        assert!(live.live_connections(&names, None).is_empty());
    }

    #[test]
    fn heartbeat_requires_connected_stream_and_writer_lock_even_when_idle() {
        let dir = std::env::temp_dir().join(format!("sbm-heartbeat-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("telemetry.db");
        let mut writer = TelemetryWriterState::new(path.clone(), None);
        let mailbox = WriterMailbox::new();
        let tick = || {
            mailbox.submit_flush(TelemetryRollup::default(), Utc::now());
            mailbox.inner.0.lock().unwrap().heartbeat.take()
        };
        assert!(tick().is_none());
        mailbox.set_connected_node(Some("main".into()));
        writer.heartbeat(tick());
        assert!(!path.exists());
        assert!(writer.ensure_lock());
        writer.heartbeat(tick());
        let reader = TelemetryStore::open_read_only(&path).unwrap().unwrap();
        let first = reader.collector_health().unwrap().unwrap();
        assert!(first.connected);
        assert_eq!(first.node_id, "main");
        mailbox.set_connected_node(None);
        writer.heartbeat(tick());
        assert_eq!(reader.collector_health().unwrap(), Some(first));
        drop(reader);
        drop(writer);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_usage_flush_does_not_refresh_collector_health() {
        let dir = std::env::temp_dir().join(format!("sbm-failed-flush-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("telemetry.db");
        let mut writer = TelemetryWriterState::new(path.clone(), None);
        let now = Utc::now();
        let tick = |at| Some(("main".into(), at));
        writer.flush_and_heartbeat(TelemetryRollup::default(), &now.to_rfc3339(), tick(now));
        let reader = TelemetryStore::open_read_only(&path).unwrap().unwrap();
        let first = reader.collector_health().unwrap().unwrap();
        let mut invalid = TelemetryRollup::default();
        invalid.usage.push(UsageRowDelta {
            node_id: String::new(),
            usage_date: now.date_naive(),
            account_id: 1,
            protocol: "trojan".into(),
            upload_bytes: 1,
            download_bytes: 0,
        });
        let later = now + chrono::Duration::seconds(60);
        writer.flush_and_heartbeat(invalid, &later.to_rfc3339(), tick(later));
        assert_eq!(reader.collector_health().unwrap().as_ref(), Some(&first));

        // A successful commit of the surviving rows must not mask either buffer's loss.
        let mut overflow = TelemetryRollup::default();
        for id in 1..=MAX_PENDING_USAGE_KEYS + 1 {
            overflow.usage.push(UsageRowDelta {
                node_id: "main".into(),
                usage_date: now.date_naive(),
                account_id: id as i64,
                protocol: "trojan".into(),
                upload_bytes: 1,
                download_bytes: 0,
            });
        }
        let mut mailbox = WriterMailboxState::new();
        mailbox.merge_rollup(overflow.clone(), later.to_rfc3339());
        let (limited, recorded_at) = mailbox.take_rollup();
        assert!(limited.dropped_usage);
        assert!(!mailbox.take_rollup().0.dropped_usage);
        for rollup in [limited, overflow] {
            writer.flush_and_heartbeat(rollup, &recorded_at, tick(later));
            assert!(writer.retained_usage.is_empty());
            assert_eq!(reader.collector_health().unwrap().as_ref(), Some(&first));
        }
        drop(reader);
        drop(writer);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn writer_retention_policy_across_lock_busy_corrupt_unwritable_and_commit_failure() {
        let dir = std::env::temp_dir().join(format!(
            "sbm-tw-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let db_path = dir.join("sbm.db");
        let tpath = telemetry_db_path(&db_path);
        let day = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
        let make_rollup = |up: u64, down: u64| TelemetryRollup {
            usage: vec![UsageRowDelta {
                node_id: "main".into(),
                usage_date: day,
                account_id: 1,
                protocol: "trojan".into(),
                upload_bytes: up,
                download_bytes: down,
            }],
            ..Default::default()
        };

        // 1. Unowned advisory lock MUST NOT buffer or retain usage (prevents F01 double-charge).
        let held = try_acquire_telemetry_lock(&tpath).unwrap().unwrap();
        let mut writer = TelemetryWriterState::new(tpath.clone(), Some(db_path.clone()));
        assert!(!writer.ensure_lock());
        writer.flush(make_rollup(100, 200), "2026-12-23T00:00:00Z");
        assert!(writer.retained_usage.is_empty());

        // 2. Acquire lock -> normal commit succeeds.
        drop(held);
        writer.flush(make_rollup(100, 200), "2026-12-23T00:01:00Z");
        assert!(writer.retained_usage.is_empty());

        // 3. Transient pre-commit SQLite BUSY retains usage and commits once cleared.
        let mut blocker = rusqlite::Connection::open(&tpath).unwrap();
        let tx = blocker
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        writer.flush(make_rollup(50, 50), "2026-12-23T00:02:00Z");
        assert_eq!(writer.retained_usage.len(), 1);
        tx.rollback().unwrap();
        drop(blocker);

        writer.flush(TelemetryRollup::default(), "2026-12-23T00:03:00Z");
        assert!(writer.retained_usage.is_empty());

        // 4. Permanent / uncertain commit failure (e.g. invalid node_id) drops usage (never retries forever).
        writer.flush(
            TelemetryRollup {
                usage: vec![UsageRowDelta {
                    node_id: String::new(),
                    usage_date: day,
                    account_id: 1,
                    protocol: "trojan".into(),
                    upload_bytes: 77,
                    download_bytes: 0,
                }],
                ..Default::default()
            },
            "2026-12-23T00:04:00Z",
        );
        assert!(writer.retained_usage.is_empty());

        // 5. Corrupt telemetry.db drops usage on open failure rather than retaining indefinitely.
        writer.close_store();
        let saved = fs::read(&tpath).unwrap();
        fs::write(&tpath, b"not-a-valid-sqlite-database").unwrap();
        writer.flush(make_rollup(99, 99), "2026-12-23T00:05:00Z");
        assert!(writer.retained_usage.is_empty());

        // 6. Unwritable telemetry.db drops usage on open failure (when non-root).
        fs::write(&tpath, &saved).unwrap();
        #[cfg(unix)]
        if !rustix::process::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tpath, fs::Permissions::from_mode(0o400)).unwrap();
            writer.flush(make_rollup(88, 88), "2026-12-23T00:06:00Z");
            assert!(writer.retained_usage.is_empty());
            fs::set_permissions(&tpath, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // Only committed usage (100/200 + 50/50 = 150/250) persisted.
        let ro = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
        let series = ro.user_daily_series_by_id(1, day, 1).unwrap();
        assert_eq!(
            (series[0].upload_bytes, series[0].download_bytes),
            (150, 250)
        );
        drop((ro, writer));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reconnect_reset_never_backfills_unknown_or_evicted_closed_entries() {
        let now = Utc::now();
        let mut tracker =
            ConnectionTracker::new("main".into(), "UTC".into(), true).with_max_seen_closed(2);

        let closed_conn = |id: &str, up: i64, down: i64| {
            let mut c = sample_conn(id, "trojan", "u.1", "hist.example:443", up, down);
            c.closed_at = now.timestamp_millis();
            c
        };

        // First reset baselines 1 active connection + 3 closed connections (evicting c_old1 from seen_closed(2)).
        tracker.apply_frame(
            &ConnectionEvents {
                reset: true,
                events: vec![
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_live".into(),
                        connection: Some(sample_conn(
                            "c_live",
                            "trojan",
                            "u.1",
                            "live.example:443",
                            100,
                            200,
                        )),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_old1".into(),
                        connection: Some(closed_conn("c_old1", 500, 600)),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_old2".into(),
                        connection: Some(closed_conn("c_old2", 700, 800)),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_old3".into(),
                        connection: Some(closed_conn("c_old3", 900, 1000)),
                        ..Default::default()
                    },
                ],
            },
            now,
        );
        assert!(tracker.drain_rollups().is_empty());

        // Reconnect reset replays:
        // - c_live still active at 130/260 -> ONLY +30/+60 delta, 0 conns
        // - c_old1 (evicted from seen_closed!) -> 0 bytes, 0 conns
        // - c_unknown_closed -> 0 bytes, 0 conns
        // - c_unknown_active at 400/500 -> baseline only (0 bytes, 0 conns)
        tracker.apply_frame(
            &ConnectionEvents {
                reset: true,
                events: vec![
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_live".into(),
                        connection: Some(sample_conn(
                            "c_live",
                            "trojan",
                            "u.1",
                            "live.example:443",
                            130,
                            260,
                        )),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_old1".into(),
                        connection: Some(closed_conn("c_old1", 500, 600)),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_unknown_closed".into(),
                        connection: Some(closed_conn("c_unknown_closed", 1000, 2000)),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_unknown_active".into(),
                        connection: Some(sample_conn(
                            "c_unknown_active",
                            "trojan",
                            "u.1",
                            "new.example:443",
                            400,
                            500,
                        )),
                        ..Default::default()
                    },
                ],
            },
            now,
        );
        let r1 = tracker.drain_rollups();
        assert_eq!(r1.usage.len(), 1);
        assert_eq!(
            (r1.usage[0].upload_bytes, r1.usage[0].download_bytes),
            (30, 60)
        );
        assert_eq!(r1.domains.len(), 1);
        assert_eq!(r1.domains[0].domain, "live.example");
        assert_eq!(r1.domains[0].connections, 0);

        // Subsequent update on c_unknown_active charges only incremental delta above its 400/500 baseline!
        tracker.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_UPDATE,
                    id: "c_unknown_active".into(),
                    uplink_delta: 11,
                    downlink_delta: 22,
                    ..Default::default()
                }],
            },
            now,
        );
        // Second reconnect repeating all closed entries produces zero extra bytes or connections.
        tracker.apply_frame(
            &ConnectionEvents {
                reset: true,
                events: vec![
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_old1".into(),
                        connection: Some(closed_conn("c_old1", 500, 600)),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_old2".into(),
                        connection: Some(closed_conn("c_old2", 700, 800)),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_old3".into(),
                        connection: Some(closed_conn("c_old3", 900, 1000)),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c_unknown_closed".into(),
                        connection: Some(closed_conn("c_unknown_closed", 1000, 2000)),
                        ..Default::default()
                    },
                ],
            },
            now,
        );
        let r2 = tracker.drain_rollups();
        assert_eq!(r2.usage.len(), 1);
        assert_eq!(
            (r2.usage[0].upload_bytes, r2.usage[0].download_bytes),
            (11, 22)
        );
        assert_eq!(r2.domains.len(), 1);
        assert_eq!(r2.domains[0].domain, "new.example");
        assert_eq!(r2.domains[0].connections, 0);
    }

    #[test]
    fn identity_mismatch_is_ignored_across_all_event_variants_and_live_tracker() {
        let now = Utc::now();
        let mut tracker = ConnectionTracker::new("main".into(), "UTC".into(), true);
        let mut live = LiveTracker::new();
        let names = HashMap::from([(1_i64, "alice".to_string()), (2_i64, "bob".to_string())]);

        let init = ConnectionEvents {
            reset: true,
            events: vec![],
        };
        tracker.apply_frame(&init, now);
        live.apply_frame(&init);

        // Establish active connection c1 for account 1 (trojan).
        let open_ev = ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c1".into(),
                connection: Some(sample_conn("c1", "trojan", "u.1", "a.example:443", 10, 20)),
                ..Default::default()
            }],
        };
        tracker.apply_frame(&open_ev, now);
        live.apply_frame(&open_ev);

        // Conflicting variants for c1 under account 2 (or different protocol):
        // 1) Active EVENT_NEW, 2) Closed EVENT_NEW, 3) EVENT_UPDATE with connection, 4) EVENT_CLOSED.
        let mut conflict_closed_new =
            sample_conn("c1", "trojan", "u.2", "evil.example:443", 999, 999);
        conflict_closed_new.closed_at = now.timestamp_millis();
        let conflict_events = vec![
            ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c1".into(),
                connection: Some(sample_conn(
                    "c1",
                    "trojan",
                    "u.2",
                    "evil.example:443",
                    500,
                    500,
                )),
                ..Default::default()
            },
            ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c1".into(),
                connection: Some(conflict_closed_new),
                ..Default::default()
            },
            ConnectionEvent {
                r#type: EVENT_UPDATE,
                id: "c1".into(),
                connection: Some(sample_conn("c1", "naive", "u.1", "a.example:443", 50, 50)),
                uplink_delta: 400,
                downlink_delta: 400,
                ..Default::default()
            },
            ConnectionEvent {
                r#type: EVENT_CLOSED,
                id: "c1".into(),
                connection: Some(sample_conn(
                    "c1",
                    "trojan",
                    "u.2",
                    "evil.example:443",
                    999,
                    999,
                )),
                uplink_delta: 400,
                downlink_delta: 400,
                closed_at: now.timestamp_millis(),
            },
        ];
        for ev in conflict_events {
            let frame = ConnectionEvents {
                reset: false,
                events: vec![ev],
            };
            tracker.apply_frame(&frame, now);
            live.apply_frame(&frame);
        }

        // c1 must still belong to alice with original 10/20 bytes in both LiveTracker and ConnectionTracker!
        let live_views = live.live_connections(&names, None);
        assert_eq!(live_views.len(), 1);
        assert_eq!(live_views[0].username, "alice");
        assert_eq!(
            (live_views[0].upload_bytes, live_views[0].download_bytes),
            (10, 20)
        );
        assert!(tracker.active.contains_key("c1"));
        assert!(!tracker.seen_closed.contains("c1"));

        // Legitimate close for alice must still reconcile cleanly.
        let mut legit_close = sample_conn("c1", "trojan", "u.1", "a.example:443", 15, 30);
        legit_close.closed_at = now.timestamp_millis();
        let close_frame = ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_CLOSED,
                id: "c1".into(),
                connection: Some(legit_close),
                closed_at: now.timestamp_millis(),
                ..Default::default()
            }],
        };
        tracker.apply_frame(&close_frame, now);
        live.apply_frame(&close_frame);
        assert!(live.live_connections(&names, None).is_empty());

        let rollup = tracker.drain_rollups();
        assert_eq!(rollup.usage.len(), 1);
        assert_eq!(rollup.usage[0].account_id, 1);
        assert_eq!(
            (rollup.usage[0].upload_bytes, rollup.usage[0].download_bytes),
            (15, 30)
        );
    }

    #[tokio::test]
    async fn competing_collectors_never_double_charge_across_lock_handoff() {
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!(
            "sbm-f01-handoff-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let db_path = dir.join("sbm.db");
        let tpath = telemetry_db_path(&db_path);

        // Synthetic HTTP/2 gRPC server that streams an opening reset + one update frame per phase.
        let (phase_tx, _) = tokio::sync::broadcast::channel::<ConnectionEvents>(16);
        let latest_total = Arc::new(Mutex::new((0_i64, 0_i64)));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let srv_tx = phase_tx.clone();
        let srv_total = Arc::clone(&latest_total);

        let grpc_srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let rx = srv_tx.subscribe();
                let init_totals = *srv_total.lock().unwrap();
                tokio::spawn(async move {
                    let rx_slot = Arc::new(Mutex::new(Some(rx)));
                    let service = hyper::service::service_fn(move |_req: Request<Incoming>| {
                        let rx = rx_slot.lock().unwrap().take();
                        async move {
                            let (body_tx, body_rx) = tokio::sync::mpsc::channel::<
                                Result<hyper::body::Frame<Bytes>, std::convert::Infallible>,
                            >(16);
                            let init_frame = ConnectionEvents {
                                reset: true,
                                events: if init_totals.0 > 0 || init_totals.1 > 0 {
                                    vec![ConnectionEvent {
                                        r#type: EVENT_NEW,
                                        id: "c1".into(),
                                        connection: Some(sample_conn(
                                            "c1",
                                            "trojan",
                                            "u.1",
                                            "api.example:443",
                                            init_totals.0,
                                            init_totals.1,
                                        )),
                                        ..Default::default()
                                    }]
                                } else {
                                    vec![]
                                },
                            };
                            let _ = body_tx
                                .send(Ok(hyper::body::Frame::data(Bytes::from(
                                    encode_grpc_frame(&init_frame),
                                ))))
                                .await;
                            if let Some(mut rx) = rx {
                                tokio::spawn(async move {
                                    while let Ok(ev) = rx.recv().await {
                                        let data = Bytes::from(encode_grpc_frame(&ev));
                                        if body_tx
                                            .send(Ok(hyper::body::Frame::data(data)))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                });
                            }
                            struct ChannelBody {
                                rx: tokio::sync::mpsc::Receiver<
                                    Result<hyper::body::Frame<Bytes>, std::convert::Infallible>,
                                >,
                            }
                            impl hyper::body::Body for ChannelBody {
                                type Data = Bytes;
                                type Error = std::convert::Infallible;
                                fn poll_frame(
                                    mut self: std::pin::Pin<&mut Self>,
                                    cx: &mut std::task::Context<'_>,
                                ) -> std::task::Poll<
                                    Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>,
                                > {
                                    self.rx.poll_recv(cx)
                                }
                            }
                            let resp = http::Response::builder()
                                .status(200)
                                .header(header::CONTENT_TYPE, "application/grpc")
                                .body(ChannelBody { rx: body_rx })
                                .unwrap();
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tcp), service)
                        .await;
                });
            }
        });

        let make_cfg = || CollectorConfig {
            node_id: "main".into(),
            listen_addr: addr.clone(),
            secret: String::new(),
            timezone: "UTC".into(),
            record_domains: true,
        };
        let make_wcfg = || {
            let mut w = TelemetryWriterConfig::new(tpath.clone(), "UTC".into());
            w.credentials_path = Some(db_path.clone());
            w.flush_interval = Duration::from_millis(30);
            w.prune_interval = Duration::from_secs(3600);
            w.shutdown_timeout = Duration::from_secs(2);
            w
        };

        let (stop_a_tx, stop_a_rx) = watch::channel(false);
        let svc_a = tokio::spawn(run_telemetry_service(
            Some(make_cfg()),
            make_wcfg(),
            stop_a_rx,
        ));
        // Wait until A has subscribed to the stream (meaning A owns the lock).
        for _ in 0..50 {
            if phase_tx.receiver_count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(phase_tx.receiver_count(), 1);

        // Start competing service B while A owns the lock: B MUST NOT subscribe yet!
        let (stop_b_tx, stop_b_rx) = watch::channel(false);
        let svc_b = tokio::spawn(run_telemetry_service(
            Some(make_cfg()),
            make_wcfg(),
            stop_b_rx,
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            phase_tx.receiver_count(),
            1,
            "competing collector B must not subscribe while A owns telemetry.db.lock"
        );

        // Emit 100/200 bytes while A owns the lock.
        *latest_total.lock().unwrap() = (100, 200);
        let _ = phase_tx.send(ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c1".into(),
                connection: Some(sample_conn(
                    "c1",
                    "trojan",
                    "u.1",
                    "api.example:443",
                    100,
                    200,
                )),
                ..Default::default()
            }],
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Shut down A -> A flushes 100/200 and releases lock.
        let _ = stop_a_tx.send(true);
        svc_a.await.unwrap();

        // Wait for B to self-heal, acquire lock, and subscribe (receives reset=true baselining 100/200).
        for _ in 0..80 {
            if phase_tx.receiver_count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(phase_tx.receiver_count(), 1);
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Emit +50/+70 more bytes -> B must charge ONLY +50/+70!
        *latest_total.lock().unwrap() = (150, 270);
        let _ = phase_tx.send(ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_UPDATE,
                id: "c1".into(),
                uplink_delta: 50,
                downlink_delta: 70,
                ..Default::default()
            }],
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = stop_b_tx.send(true);
        svc_b.await.unwrap();
        grpc_srv.abort();

        let ro = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
        let today = Utc::now().date_naive();
        let series = ro.user_daily_series_by_id(1, today, 1).unwrap();
        assert_eq!(
            (series[0].upload_bytes, series[0].download_bytes),
            (150, 270),
            "overlapping handoff must attribute exact 150/270 bytes with zero double-charge"
        );
        drop(ro);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn stalled_writer_shutdown_completes_within_budget_without_hanging_runtime() {
        let dir = std::env::temp_dir().join(format!(
            "sbm-f04-shutdown-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let tpath = telemetry_db_path(&dir.join("sbm.db"));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));

        let mut wcfg = TelemetryWriterConfig::new(tpath.clone(), "UTC".into());
        wcfg.flush_interval = Duration::from_millis(20);
        wcfg.shutdown_timeout = Duration::from_millis(120);
        wcfg.on_flush_hook = Some(Arc::new(move || {
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
            }
        }));

        // Run a dedicated Tokio runtime on a separate thread to verify runtime drop NEVER hangs!
        let runtime_finished = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let shutdown_start = rt.block_on(async move {
                let (stop_tx, stop_rx) = watch::channel(false);
                let svc = tokio::spawn(run_telemetry_service(None, wcfg, stop_rx));
                tokio::time::sleep(Duration::from_millis(30)).await;
                let start = Instant::now();
                let _ = stop_tx.send(true);
                tokio::time::timeout(Duration::from_secs(2), entered_rx)
                    .await
                    .expect("timed out waiting for worker flush hook")
                    .expect("worker flush hook channel closed");
                svc.await.unwrap();
                start
            });
            drop(rt);
            shutdown_start.elapsed()
        });

        let elapsed = runtime_finished.join().unwrap();
        assert!(
            elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(1),
            "shutdown + Tokio runtime drop took {elapsed:?}, expected ~120ms bounded timeout"
        );
        // Release the detached test worker thread cleanly before removing tempdir.
        let _ = release_tx.send(());
        std::thread::sleep(Duration::from_millis(50));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stats_disabled_self_heals_lock_and_drains_large_expired_domain_backlog() {
        let dir = std::env::temp_dir().join(format!(
            "sbm-f09-f10-prune-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let tpath = telemetry_db_path(&dir.join("sbm.db"));

        // Seed 100,005 expired daily_domains rows (> PRUNE_BATCH_SIZE * 20 = 100,000) + 1 fresh row.
        let today = Utc::now().date_naive();
        let expired_date = (domain_retention_start(today) - chrono::Duration::days(1)).to_string();
        let today_str = today.to_string();
        let mut tw = TelemetryStore::open(&tpath).unwrap();
        {
            let tx = tw
                .conn_mut()
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .unwrap();
            let mut stmt = tx
                .prepare(
                    "INSERT INTO daily_domains (node_id, usage_date, account_id, domain, upload_bytes, download_bytes, connections, updated_at)
                     VALUES ('main', ?1, 1, ?2, 1, 1, 1, '2026-01-01T00:00:00Z')",
                )
                .unwrap();
            for i in 0..100_005_usize {
                stmt.execute(rusqlite::params![&expired_date, format!("d{i}.example")])
                    .unwrap();
            }
            stmt.execute(rusqlite::params![&today_str, "keep.example"])
                .unwrap();
            drop(stmt);
            tx.commit().unwrap();
        }
        drop(tw);

        // Hold external advisory lock initially while starting stats-disabled / --no-collector service.
        let held = try_acquire_telemetry_lock(&tpath).unwrap().unwrap();
        let mut wcfg = TelemetryWriterConfig::new(tpath.clone(), "UTC".into());
        wcfg.flush_interval = Duration::from_millis(30);
        wcfg.prune_interval = Duration::from_secs(3600); // Hourly tick must NOT be needed!
        wcfg.shutdown_timeout = Duration::from_secs(3);

        let (stop_tx, stop_rx) = watch::channel(false);
        let svc = tokio::spawn(run_telemetry_service(None, wcfg, stop_rx));
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Release lock -> worker self-heals on flush_interval (30ms) and drains ALL 100,005 rows!
        drop(held);
        let mut remaining = usize::MAX;
        for _ in 0..100 {
            let ro = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
            remaining = ro
                .conn()
                .query_row("SELECT COUNT(*) FROM daily_domains", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap() as usize;
            drop(ro);
            if remaining == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = stop_tx.send(true);
        svc.await.unwrap();

        assert_eq!(
            remaining, 1,
            "stats-disabled service must self-heal lock and drain all 100,005 expired rows without waiting an hour"
        );
        let ro = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
        let kept: String = ro
            .conn()
            .query_row("SELECT domain FROM daily_domains", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, "keep.example");
        drop(ro);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn connection_tracker_records_canonical_source_ips_and_isolates_malformed_sources() {
        let before_midnight = DateTime::parse_from_rfc3339("2026-12-22T15:59:50Z")
            .unwrap()
            .with_timezone(&Utc); // 2026-12-22 23:59:50+08:00
        let after_midnight = DateTime::parse_from_rfc3339("2026-12-22T16:00:10Z")
            .unwrap()
            .with_timezone(&Utc); // 2026-12-23 00:00:10+08:00

        // Even with record_domains = false, daily_source_ips must still be populated.
        let mut tracker = ConnectionTracker::new("main".into(), "Asia/Shanghai".into(), false);
        tracker.apply_frame(
            &ConnectionEvents {
                reset: true,
                events: vec![],
            },
            before_midnight,
        );

        let mut mapped_conn = sample_conn("c1", "trojan", "u.1", "a.example:443", 10, 20);
        mapped_conn.source = "[::ffff:198.51.100.7]:51234".into();
        let mut bad_src_conn = sample_conn("c2", "trojan", "u.1", "b.example:443", 30, 40);
        bad_src_conn.source = "not-an-ip:badport".into();
        let mut v6_conn = sample_conn("c3", "trojan", "u.1", "c.example:443", 5, 15);
        v6_conn.source = "[2001:0db8:abcd::1]:443".into();

        tracker.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c1".into(),
                        connection: Some(mapped_conn),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c2".into(),
                        connection: Some(bad_src_conn),
                        ..Default::default()
                    },
                    ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c3".into(),
                        connection: Some(v6_conn),
                        ..Default::default()
                    },
                ],
            },
            before_midnight,
        );

        // Post-midnight update on c1 attributes incremental bytes to 2026-12-23 with 0 new conns.
        tracker.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_UPDATE,
                    id: "c1".into(),
                    uplink_delta: 7,
                    downlink_delta: 8,
                    ..Default::default()
                }],
            },
            after_midnight,
        );

        let mut rollup = tracker.drain_rollups();
        assert!(rollup.domains.is_empty());
        // All 3 connections (including c2 with malformed source) must be counted in daily_usage!
        let total_up: u64 = rollup.usage.iter().map(|u| u.upload_bytes).sum();
        let total_down: u64 = rollup.usage.iter().map(|u| u.download_bytes).sum();
        assert_eq!((total_up, total_down), (52, 83));

        // Only canonical valid sources (198.51.100.7 across two local days + 2001:db8:abcd::1) appear.
        rollup.sources.sort_by(|a, b| {
            a.usage_date
                .cmp(&b.usage_date)
                .then_with(|| a.source_ip.cmp(&b.source_ip))
        });
        assert_eq!(rollup.sources.len(), 3);
        assert_eq!(
            (
                rollup.sources[0].usage_date.to_string(),
                rollup.sources[0].source_ip.as_str(),
                rollup.sources[0].upload_bytes,
                rollup.sources[0].download_bytes,
                rollup.sources[0].connections
            ),
            ("2026-12-22".into(), "198.51.100.7", 10, 20, 1)
        );
        assert_eq!(
            (
                rollup.sources[1].usage_date.to_string(),
                rollup.sources[1].source_ip.as_str(),
                rollup.sources[1].upload_bytes,
                rollup.sources[1].download_bytes,
                rollup.sources[1].connections
            ),
            ("2026-12-22".into(), "2001:db8:abcd::1", 5, 15, 1)
        );
        assert_eq!(
            (
                rollup.sources[2].usage_date.to_string(),
                rollup.sources[2].source_ip.as_str(),
                rollup.sources[2].upload_bytes,
                rollup.sources[2].download_bytes,
                rollup.sources[2].connections
            ),
            ("2026-12-23".into(), "198.51.100.7", 7, 8, 0)
        );
    }

    #[test]
    fn live_tracker_extracts_canonical_source_ip_and_redacts_before_serialization() {
        let mut live = LiveTracker::new();
        let names = HashMap::from([(1_i64, "alice".to_string())]);
        let mut c1 = sample_conn("c1", "trojan", "u.1", "93.184.216.34:443", 10, 20);
        c1.domain = "api.example.com".into();
        c1.source = "[::ffff:198.51.100.42]:50000".into();

        let mut c2 = sample_conn("c2", "naive", "u.1", "docs.example.com:443", 5, 5);
        c2.source = "malformed-source".into();

        live.apply_frame(&ConnectionEvents {
            reset: true,
            events: vec![
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c1".into(),
                    connection: Some(c1),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c2".into(),
                    connection: Some(c2),
                    ..Default::default()
                },
            ],
        });

        let views = live.live_connections(&names, None);
        assert_eq!(views.len(), 2);
        assert_eq!(views[0].source_ip.as_deref(), Some("198.51.100.42"));
        assert_eq!(views[1].source_ip, None);

        let r0 = views[0].redacted();
        assert_eq!(r0.source_ip.as_deref(), Some("198.51.*.*"));
        assert_eq!(r0.destination, "93.184.*.*:443");
        assert_eq!(r0.domain, "api.example.com");

        let r1 = views[1].redacted();
        assert_eq!(r1.source_ip, None);
        assert_eq!(r1.destination, "docs.example.com:443");

        // F01: Scoped IPv6 destinations (both numeric & named zone) must NEVER leak via `domain`
        // or `destination` in either table or JSON output!
        for raw_scoped in ["[fe80::1234:5678%3]:443", "[fe80::1234:5678%eth0]:443"] {
            let mut scoped = sample_conn("c_scoped", "trojan", "u.1", raw_scoped, 10, 10);
            scoped.domain.clear();
            scoped.source = "[2001:db8:abcd::9]:55555".into();
            assert!(
                extract_domain(&scoped).is_empty(),
                "scoped IPv6 {raw_scoped} must not be classified as a domain"
            );
            let mut live_s = LiveTracker::new();
            live_s.apply_frame(&ConnectionEvents {
                reset: true,
                events: vec![ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_scoped".into(),
                    connection: Some(scoped),
                    ..Default::default()
                }],
            });
            let redacted = live_s.live_connections(&names, None)[0].redacted();
            let json = serde_json::to_string(&redacted).unwrap();
            assert!(!json.contains("1234:5678"), "{raw_scoped}: {json}");
            assert!(!json.contains("eth0"), "{raw_scoped}: {json}");
            assert!(!json.contains("abcd"), "{raw_scoped}: {json}");
            assert_eq!(redacted.domain, "");
            assert_eq!(redacted.destination, "[fe80:0:*::*]:443");
        }
    }

    #[test]
    fn conflicting_source_address_keeps_first_valid_source_across_all_close_variants() {
        let now = Utc::now();
        for mode in ["event_closed", "closed_new", "reconnect_closed"] {
            let mut tracker = ConnectionTracker::new("main".into(), "UTC".into(), false);
            tracker.apply_frame(
                &ConnectionEvents {
                    reset: true,
                    events: vec![],
                },
                now,
            );
            let mut open = sample_conn("c1", "trojan", "u.1", "a.example:443", 100, 0);
            open.source = "198.51.100.1:50000".into();
            tracker.apply_frame(
                &ConnectionEvents {
                    reset: false,
                    events: vec![ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c1".into(),
                        connection: Some(open),
                        ..Default::default()
                    }],
                },
                now,
            );
            let _ = tracker.drain_rollups();

            let mut closing = sample_conn("c1", "trojan", "u.1", "a.example:443", 150, 0);
            closing.source = "203.0.113.9:60000".into();
            closing.closed_at = now.timestamp_millis();

            match mode {
                "event_closed" => tracker.apply_frame(
                    &ConnectionEvents {
                        reset: false,
                        events: vec![ConnectionEvent {
                            r#type: EVENT_CLOSED,
                            id: "c1".into(),
                            connection: Some(closing),
                            closed_at: now.timestamp_millis(),
                            ..Default::default()
                        }],
                    },
                    now,
                ),
                "closed_new" => tracker.apply_frame(
                    &ConnectionEvents {
                        reset: false,
                        events: vec![ConnectionEvent {
                            r#type: EVENT_NEW,
                            id: "c1".into(),
                            connection: Some(closing),
                            ..Default::default()
                        }],
                    },
                    now,
                ),
                "reconnect_closed" => tracker.apply_frame(
                    &ConnectionEvents {
                        reset: true,
                        events: vec![ConnectionEvent {
                            r#type: EVENT_NEW,
                            id: "c1".into(),
                            connection: Some(closing),
                            ..Default::default()
                        }],
                    },
                    now,
                ),
                _ => unreachable!(),
            }
            let r = tracker.drain_rollups();
            assert_eq!(r.sources.len(), 1, "{mode}");
            assert_eq!(r.sources[0].source_ip, "198.51.100.1", "{mode}");
            assert_eq!(r.sources[0].upload_bytes, 50, "{mode}");
        }
    }

    #[tokio::test]
    async fn pruning_failure_on_one_table_never_blocks_independent_table_cleanup() {
        let today = Utc::now().date_naive();
        let dom_expired = (domain_retention_start(today) - chrono::Duration::days(1)).to_string();
        let src_expired =
            (source_ip_retention_start(today) - chrono::Duration::days(1)).to_string();

        // Case 1: daily_domains delete trigger aborts -> daily_source_ips still drains completely.
        let dir1 = std::env::temp_dir().join(format!(
            "sbm-f04-domfail-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir1).unwrap();
        let tpath1 = telemetry_db_path(&dir1.join("sbm.db"));
        {
            let mut tw = TelemetryStore::open(&tpath1).unwrap();
            tw.conn_mut()
                .execute_batch(&format!(
                    "INSERT INTO daily_domains VALUES ('main', '{dom_expired}', 1, 'bad.example', 1, 1, 1, 't');
                     CREATE TRIGGER fail_dom_delete BEFORE DELETE ON daily_domains
                     BEGIN SELECT RAISE(ABORT, 'injected domain delete failure'); END;"
                ))
                .unwrap();
            let tx = tw.conn_mut().transaction().unwrap();
            let mut stmt = tx
                .prepare("INSERT INTO daily_source_ips VALUES ('main', ?1, 1, ?2, 1, 1, 1, 't')")
                .unwrap();
            for i in 0..5_015_u32 {
                let ip = format!("198.51.{}.{}", (i / 250) % 250, (i % 250) + 1);
                stmt.execute(rusqlite::params![&src_expired, ip]).unwrap();
            }
            drop(stmt);
            tx.commit().unwrap();
        }
        let mut wcfg1 = TelemetryWriterConfig::new(tpath1.clone(), "UTC".into());
        wcfg1.flush_interval = Duration::from_millis(20);
        wcfg1.prune_interval = Duration::from_secs(3600);
        let (stop1_tx, stop1_rx) = watch::channel(false);
        let svc1 = tokio::spawn(run_telemetry_service(None, wcfg1, stop1_rx));
        let mut src_rem = usize::MAX;
        for _ in 0..100 {
            let ro = TelemetryStore::open_read_only(&tpath1).unwrap().unwrap();
            src_rem = ro
                .conn()
                .query_row("SELECT COUNT(*) FROM daily_source_ips", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap() as usize;
            drop(ro);
            if src_rem == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let _ = stop1_tx.send(true);
        svc1.await.unwrap();
        assert_eq!(
            src_rem, 0,
            "daily_source_ips must still drain completely even when daily_domains delete fails"
        );
        fs::remove_dir_all(&dir1).unwrap();

        // Case 2: daily_source_ips delete trigger aborts -> multi-batch daily_domains still drains.
        let dir2 = std::env::temp_dir().join(format!(
            "sbm-f04-srcfail-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir2).unwrap();
        let tpath2 = telemetry_db_path(&dir2.join("sbm.db"));
        {
            let mut tw = TelemetryStore::open(&tpath2).unwrap();
            tw.conn_mut()
                .execute_batch(&format!(
                    "INSERT INTO daily_source_ips VALUES ('main', '{src_expired}', 1, '198.51.100.1', 1, 1, 1, 't');
                     CREATE TRIGGER fail_src_delete BEFORE DELETE ON daily_source_ips
                     BEGIN SELECT RAISE(ABORT, 'injected source delete failure'); END;"
                ))
                .unwrap();
            let tx = tw.conn_mut().transaction().unwrap();
            let mut stmt = tx
                .prepare("INSERT INTO daily_domains VALUES ('main', ?1, 1, ?2, 1, 1, 1, 't')")
                .unwrap();
            for i in 0..5_015_u32 {
                stmt.execute(rusqlite::params![&dom_expired, format!("old{i}.example")])
                    .unwrap();
            }
            drop(stmt);
            tx.commit().unwrap();
        }
        let mut wcfg2 = TelemetryWriterConfig::new(tpath2.clone(), "UTC".into());
        wcfg2.flush_interval = Duration::from_millis(20);
        wcfg2.prune_interval = Duration::from_secs(3600);
        let (stop2_tx, stop2_rx) = watch::channel(false);
        let svc2 = tokio::spawn(run_telemetry_service(None, wcfg2, stop2_rx));
        let mut dom_rem = usize::MAX;
        for _ in 0..100 {
            let ro = TelemetryStore::open_read_only(&tpath2).unwrap().unwrap();
            dom_rem = ro
                .conn()
                .query_row("SELECT COUNT(*) FROM daily_domains", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap() as usize;
            drop(ro);
            if dom_rem == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let _ = stop2_tx.send(true);
        svc2.await.unwrap();
        assert_eq!(
            dom_rem, 0,
            "daily_domains must still drain completely even when daily_source_ips delete fails"
        );
        fs::remove_dir_all(&dir2).unwrap();
    }

    #[tokio::test]
    async fn stats_disabled_drains_expired_source_ips_7d_backlog() {
        let dir = std::env::temp_dir().join(format!(
            "sbm-pr2-src-prune-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let tpath = telemetry_db_path(&dir.join("sbm.db"));

        let today = Utc::now().date_naive();
        let keep_edge = source_ip_retention_start(today); // today - 6
        let expired = keep_edge - chrono::Duration::days(1); // today - 7
        let mut tw = TelemetryStore::open(&tpath).unwrap();
        {
            let tx = tw
                .conn_mut()
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .unwrap();
            let mut stmt = tx
                .prepare(
                    "INSERT INTO daily_source_ips (node_id, usage_date, account_id, source_ip, upload_bytes, download_bytes, connections, updated_at)
                     VALUES ('main', ?1, 1, ?2, 1, 1, 1, '2026-01-01T00:00:00Z')",
                )
                .unwrap();
            for i in 0..5_020_u32 {
                let ip = format!("198.51.{}.{}", (i / 250) % 250, (i % 250) + 1);
                stmt.execute(rusqlite::params![expired.to_string(), ip])
                    .unwrap();
            }
            stmt.execute(rusqlite::params![keep_edge.to_string(), "203.0.113.10"])
                .unwrap();
            stmt.execute(rusqlite::params![today.to_string(), "203.0.113.11"])
                .unwrap();
            drop(stmt);
            tx.commit().unwrap();
        }
        drop(tw);

        let mut wcfg = TelemetryWriterConfig::new(tpath.clone(), "UTC".into());
        wcfg.flush_interval = Duration::from_millis(20);
        wcfg.prune_interval = Duration::from_secs(3600);
        wcfg.shutdown_timeout = Duration::from_secs(3);

        let (stop_tx, stop_rx) = watch::channel(false);
        let svc = tokio::spawn(run_telemetry_service(None, wcfg, stop_rx));
        let mut remaining = usize::MAX;
        for _ in 0..100 {
            let ro = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
            remaining = ro
                .conn()
                .query_row("SELECT COUNT(*) FROM daily_source_ips", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap() as usize;
            drop(ro);
            if remaining == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let _ = stop_tx.send(true);
        svc.await.unwrap();
        assert_eq!(remaining, 2);
        fs::remove_dir_all(&dir).unwrap();
    }
}
