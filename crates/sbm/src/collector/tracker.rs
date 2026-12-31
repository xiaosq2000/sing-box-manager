use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use chrono::{DateTime, NaiveDate, Utc};
use sbm_model::Protocol;
use sbm_ui::safe_text;

use super::{
    DEFAULT_MAX_SEEN_CLOSED, MAX_DOMAIN_LEN, MAX_PENDING_DOMAIN_KEYS, MAX_PENDING_SOURCE_KEYS,
    MAX_PENDING_USAGE_KEYS,
};
use crate::proto::{
    Connection, ConnectionEvent, ConnectionEvents, EVENT_CLOSED, EVENT_NEW, EVENT_UPDATE,
};
use crate::telemetry::{
    DomainRowDelta, SourceIpRowDelta, UsageRowDelta, parse_canonical_ip, parse_ip_destination,
};
use crate::time::local_date;

#[derive(Debug, Clone)]
pub(super) struct ActiveConnection {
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
    pub(super) active: HashMap<String, ActiveConnection>,
    pub(super) seen_closed: HashSet<String>,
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

    pub(super) fn is_initialized(&self) -> bool {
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

pub(super) fn canonical_event_id(event: &ConnectionEvent) -> Option<&str> {
    if !event.id.is_empty() {
        return Some(event.id.as_str());
    }
    event
        .connection
        .as_ref()
        .map(|c| c.id.as_str())
        .filter(|id| !id.is_empty())
}

pub(super) fn parse_sing_box_timestamp(raw: i64) -> Option<DateTime<Utc>> {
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

pub(super) fn strip_port(addr: &str) -> &str {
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
