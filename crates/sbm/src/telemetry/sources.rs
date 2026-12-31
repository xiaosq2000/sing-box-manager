use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use chrono::NaiveDate;
use rusqlite::params;
use serde::Serialize;

use super::{
    SOURCE_IP_RETENTION_DAYS, SOURCES_SCHEMA_VERSION, TelemetryStore, source_ip_retention_start,
};

/// Strictly parse a `SocketAddr` (`ip:port` / `[ipv6]:port`) or bare `IpAddr`, folding
/// IPv4-mapped IPv6 addresses via `IpAddr::to_canonical()`.
///
/// Intentionally does **not** reuse hostname `strip_port` parsing so malformed source strings
/// are rejected cleanly rather than misparsed.
pub fn parse_canonical_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Some(addr.ip().to_canonical());
    }
    trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// Derive the canonical `/24` (IPv4) or `/48` (IPv6) prefix string for a source IP.
pub fn source_ip_prefix(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let [s0, s1, s2, ..] = v6.segments();
            format!("{}/48", Ipv6Addr::new(s0, s1, s2, 0, 0, 0, 0, 0))
        }
    }
}

/// Mask an IP address for `--redact` display/JSON (hiding host and `/24`·`/48` identifiers).
pub fn redact_ip(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            format!("{a}.{b}.*.*")
        }
        IpAddr::V6(v6) => {
            let [s0, s1, ..] = v6.segments();
            format!("{s0:x}:{s1:x}:*::*")
        }
    }
}

/// Mask a `/24` (IPv4) or `/48` (IPv6) prefix string for `--redact` display/JSON.
pub fn redact_prefix_from_ip(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            format!("{a}.{b}.*.0/24")
        }
        IpAddr::V6(v6) => {
            let [s0, s1, ..] = v6.segments();
            format!("{s0:x}:{s1:x}:*::/48")
        }
    }
}

/// Mask an already-formatted `/24` or `/48` prefix string (e.g. `198.51.100.0/24` -> `198.51.*.0/24`).
pub fn redact_prefix_str(prefix: &str) -> String {
    if let Some((addr_part, _len)) = prefix.split_once('/')
        && let Ok(ip) = addr_part.parse::<IpAddr>()
    {
        return redact_prefix_from_ip(ip);
    }
    "[redacted]".to_string()
}

/// Parse an IP literal (IPv4, IPv6, IPv4-mapped IPv6, or scoped IPv6 with `%zone`),
/// optionally bracketed and/or with `:port`, for destination classification and `--redact`.
pub fn parse_ip_destination(raw: &str) -> Option<(IpAddr, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some((sa.ip().to_canonical(), Some(sa.port())));
    }
    let (host, port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        let port = if after.is_empty() {
            None
        } else {
            let p = after.strip_prefix(':')?.parse::<u16>().ok()?;
            Some(p)
        };
        (inner, port)
    } else {
        (trimmed, None)
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some((ip.to_canonical(), port));
    }
    if let Some((addr_part, zone)) = host.split_once('%')
        && !zone.is_empty()
        && let Ok(v6) = addr_part.parse::<Ipv6Addr>()
    {
        return Some((IpAddr::V6(v6).to_canonical(), port));
    }
    None
}

/// Mask bare-IP destinations (`ip`, `ip:port`, `[ipv6]`, `[ipv6]:port`, including scoped IPv6
/// `%zone` literals) while leaving hostnames intact.
pub fn redact_destination(dest: &str) -> String {
    let trimmed = dest.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((canonical, port)) = parse_ip_destination(trimmed) {
        let masked = redact_ip(canonical);
        return match (canonical, port) {
            (IpAddr::V4(_), Some(p)) => format!("{masked}:{p}"),
            (IpAddr::V6(_), Some(p)) => format!("[{masked}]:{p}"),
            (IpAddr::V6(_), None) if trimmed.starts_with('[') && trimmed.ends_with(']') => {
                format!("[{masked}]")
            }
            (_, None) => masked,
        };
    }
    // Defense-in-depth: mask IP literal even if followed by a non-numeric port suffix.
    if let Some((host, _)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Some((canonical, None)) = parse_ip_destination(host)
    {
        return redact_ip(canonical);
    }
    dest.to_owned()
}

/// Availability/collection status for `sbm traffic sources`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourcesStatus {
    Ok,
    NoRecords,
    StatsDisabled,
    NoTelemetry,
}

/// Full-window 7-day source IP summary for one active user (`sbm traffic sources`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserSourceSummary {
    pub username: String,
    pub distinct_source_ips: usize,
    pub distinct_ipv4_24_prefixes: usize,
    pub distinct_ipv6_48_prefixes: usize,
    pub distinct_prefixes: usize,
    pub raw_upload_bytes: u64,
    pub raw_download_bytes: u64,
    pub raw_total_bytes: u64,
    pub connections: u64,
    pub prefixes: Vec<String>,
}

/// Full-window 7-day aggregate for one canonical source IP (`sbm traffic sources <user>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceIpAggregate {
    pub source_ip: String,
    pub prefix: String,
    pub first_seen_date: String,
    pub last_seen_date: String,
    pub raw_upload_bytes: u64,
    pub raw_download_bytes: u64,
    pub raw_total_bytes: u64,
    pub connections: u64,
}

/// Versioned (`schema_version: 1`) report for `sbm traffic sources [<user>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourcesReport {
    pub schema_version: u32,
    pub status: SourcesStatus,
    pub scope_node: String,
    pub timezone: String,
    pub window_start: String,
    pub window_end: String,
    pub retention_days: usize,
    pub traffic_stats_enabled: bool,
    pub telemetry_present: bool,
    pub bytes_basis: &'static str,
    pub redacted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub distinct_source_ips: usize,
    pub distinct_ipv4_24_prefixes: usize,
    pub distinct_ipv6_48_prefixes: usize,
    pub distinct_prefixes: usize,
    pub raw_upload_bytes: u64,
    pub raw_download_bytes: u64,
    pub raw_total_bytes: u64,
    pub connections: u64,
    pub users: Vec<UserSourceSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<SourceIpAggregate>>,
}

impl SourceIpAggregate {
    pub fn apply_redaction(&mut self) {
        self.source_ip = parse_canonical_ip(&self.source_ip)
            .map(redact_ip)
            .unwrap_or_else(|| "[redacted]".to_string());
        self.prefix = redact_prefix_str(&self.prefix);
    }
}

impl SourcesReport {
    /// Apply pre-serialization typed redaction to all IP addresses and `/24`·`/48` prefixes
    /// while preserving exact distinct IP and prefix cardinality metrics.
    pub fn apply_redaction(&mut self) {
        self.redacted = true;
        for u in &mut self.users {
            for p in &mut u.prefixes {
                *p = redact_prefix_str(p);
            }
        }
        if let Some(ref mut entries) = self.sources {
            for entry in entries {
                entry.apply_redaction();
            }
        }
    }
}

impl TelemetryStore {
    /// Build a versioned (`schema_version: 1`) 7-day source IP report for `scope_node`,
    /// strictly filtering by `node_id = scope_node`, inclusive `[today - 6, today]` window,
    /// and active `account_id`s **before** aggregation, then deduplicating `/24`·`/48` prefixes
    /// across the full window.
    #[allow(clippy::too_many_arguments)]
    pub fn build_sources_report(
        telemetry: Option<&Self>,
        active_accounts: &HashMap<i64, String>,
        target_user: Option<(i64, String)>,
        scope_node: &str,
        timezone: &str,
        today: NaiveDate,
        traffic_stats_enabled: bool,
    ) -> Result<SourcesReport, String> {
        let window_start = source_ip_retention_start(today);
        let window_end = today;
        let target_username = target_user.as_ref().map(|(_, u)| u.clone());

        let has_sources_table = match telemetry {
            Some(t) => t.has_table("daily_source_ips")?,
            None => false,
        };
        let telemetry_present = telemetry.is_some() && has_sources_table;
        let initial_status = if !traffic_stats_enabled {
            SourcesStatus::StatsDisabled
        } else if !telemetry_present {
            SourcesStatus::NoTelemetry
        } else {
            SourcesStatus::NoRecords
        };

        let mut report = SourcesReport {
            schema_version: SOURCES_SCHEMA_VERSION,
            status: initial_status,
            scope_node: scope_node.to_owned(),
            timezone: timezone.to_owned(),
            window_start: window_start.to_string(),
            window_end: window_end.to_string(),
            retention_days: SOURCE_IP_RETENTION_DAYS,
            traffic_stats_enabled,
            telemetry_present,
            bytes_basis: "raw_dataplane",
            redacted: false,
            user: target_username,
            distinct_source_ips: 0,
            distinct_ipv4_24_prefixes: 0,
            distinct_ipv6_48_prefixes: 0,
            distinct_prefixes: 0,
            raw_upload_bytes: 0,
            raw_download_bytes: 0,
            raw_total_bytes: 0,
            connections: 0,
            users: Vec::new(),
            sources: target_user.as_ref().map(|_| Vec::new()),
        };

        let Some(t) = telemetry.filter(|_| has_sources_table) else {
            return Ok(report);
        };
        if active_accounts.is_empty() {
            return Ok(report);
        }
        // Targeted reports MUST still enforce membership and username match against the
        // single authoritative `active_accounts` snapshot (never bypassing deletion/recreation).
        let validated_target_id = match &target_user {
            Some((id, name)) => {
                if active_accounts.get(id).is_some_and(|actual| actual == name) {
                    Some(*id)
                } else {
                    return Ok(report);
                }
            }
            None => None,
        };

        let start_str = window_start.to_string();
        let end_str = window_end.to_string();
        let mut stmt = if validated_target_id.is_some() {
            t.conn
                .prepare(
                    "SELECT usage_date, account_id, source_ip, upload_bytes, download_bytes, connections
                     FROM daily_source_ips
                     WHERE node_id = ?1 AND usage_date >= ?2 AND usage_date <= ?3 AND account_id = ?4",
                )
                .map_err(|err| format!("prepare targeted sources report: {err}"))?
        } else {
            t.conn
                .prepare(
                    "SELECT usage_date, account_id, source_ip, upload_bytes, download_bytes, connections
                     FROM daily_source_ips
                     WHERE node_id = ?1 AND usage_date >= ?2 AND usage_date <= ?3",
                )
                .map_err(|err| format!("prepare sources report: {err}"))?
        };
        let mut rows = if let Some(aid) = validated_target_id {
            stmt.query(params![scope_node, &start_str, &end_str, aid])
                .map_err(|err| format!("query targeted sources report: {err}"))?
        } else {
            stmt.query(params![scope_node, &start_str, &end_str])
                .map_err(|err| format!("query sources report: {err}"))?
        };

        struct IpAgg {
            first_seen: String,
            last_seen: String,
            up: u64,
            down: u64,
            conns: u64,
        }

        // Keyed by (username, canonical IpAddr) after active-account & optional single-user filter.
        let mut per_user_ips: BTreeMap<String, BTreeMap<IpAddr, IpAgg>> = BTreeMap::new();
        let mut global_ips: BTreeSet<IpAddr> = BTreeSet::new();
        let mut global_v4_prefixes: BTreeSet<String> = BTreeSet::new();
        let mut global_v6_prefixes: BTreeSet<String> = BTreeSet::new();

        while let Some(row) = rows
            .next()
            .map_err(|err| format!("read source_ip row: {err}"))?
        {
            let account_id: i64 = row
                .get(1)
                .map_err(|err| format!("read source_ip account_id: {err}"))?;
            let Some(username) = active_accounts.get(&account_id).map(String::as_str) else {
                continue;
            };
            if validated_target_id.is_some_and(|tid| account_id != tid) {
                continue;
            }
            let usage_date: String = row
                .get(0)
                .map_err(|err| format!("read source_ip usage_date: {err}"))?;
            let raw_ip: String = row
                .get(2)
                .map_err(|err| format!("read source_ip value: {err}"))?;
            let Some(canonical_ip) = parse_canonical_ip(&raw_ip) else {
                continue;
            };
            let up = row
                .get::<_, i64>(3)
                .map_err(|err| format!("read source_ip upload_bytes: {err}"))?
                .max(0) as u64;
            let down = row
                .get::<_, i64>(4)
                .map_err(|err| format!("read source_ip download_bytes: {err}"))?
                .max(0) as u64;
            let conns = row
                .get::<_, i64>(5)
                .map_err(|err| format!("read source_ip connections: {err}"))?
                .max(0) as u64;

            global_ips.insert(canonical_ip);
            let pfx = source_ip_prefix(canonical_ip);
            match canonical_ip {
                IpAddr::V4(_) => {
                    global_v4_prefixes.insert(pfx);
                }
                IpAddr::V6(_) => {
                    global_v6_prefixes.insert(pfx);
                }
            }
            report.raw_upload_bytes = report.raw_upload_bytes.saturating_add(up);
            report.raw_download_bytes = report.raw_download_bytes.saturating_add(down);
            report.connections = report.connections.saturating_add(conns);

            let user_map = per_user_ips.entry(username.to_owned()).or_default();
            user_map
                .entry(canonical_ip)
                .and_modify(|agg| {
                    if usage_date < agg.first_seen {
                        agg.first_seen = usage_date.clone();
                    }
                    if usage_date > agg.last_seen {
                        agg.last_seen = usage_date.clone();
                    }
                    agg.up = agg.up.saturating_add(up);
                    agg.down = agg.down.saturating_add(down);
                    agg.conns = agg.conns.saturating_add(conns);
                })
                .or_insert_with(|| IpAgg {
                    first_seen: usage_date.clone(),
                    last_seen: usage_date,
                    up,
                    down,
                    conns,
                });
        }

        if traffic_stats_enabled && !per_user_ips.is_empty() {
            report.status = SourcesStatus::Ok;
        }
        report.distinct_source_ips = global_ips.len();
        report.distinct_ipv4_24_prefixes = global_v4_prefixes.len();
        report.distinct_ipv6_48_prefixes = global_v6_prefixes.len();
        report.distinct_prefixes = global_v4_prefixes.len() + global_v6_prefixes.len();
        report.raw_total_bytes = report
            .raw_upload_bytes
            .saturating_add(report.raw_download_bytes);

        let mut user_summaries = Vec::with_capacity(per_user_ips.len());
        let mut single_user_sources: Option<Vec<SourceIpAggregate>> =
            target_user.as_ref().map(|_| Vec::new());

        for (username, ip_map) in per_user_ips {
            let mut v4_pfxs: BTreeSet<String> = BTreeSet::new();
            let mut v6_pfxs: BTreeSet<String> = BTreeSet::new();
            let mut u_up = 0_u64;
            let mut u_down = 0_u64;
            let mut u_conns = 0_u64;

            for (ip, agg) in &ip_map {
                let pfx = source_ip_prefix(*ip);
                match ip {
                    IpAddr::V4(_) => {
                        v4_pfxs.insert(pfx.clone());
                    }
                    IpAddr::V6(_) => {
                        v6_pfxs.insert(pfx.clone());
                    }
                }
                u_up = u_up.saturating_add(agg.up);
                u_down = u_down.saturating_add(agg.down);
                u_conns = u_conns.saturating_add(agg.conns);

                if let Some(ref mut list) = single_user_sources {
                    list.push(SourceIpAggregate {
                        source_ip: ip.to_string(),
                        prefix: pfx,
                        first_seen_date: agg.first_seen.clone(),
                        last_seen_date: agg.last_seen.clone(),
                        raw_upload_bytes: agg.up,
                        raw_download_bytes: agg.down,
                        raw_total_bytes: agg.up.saturating_add(agg.down),
                        connections: agg.conns,
                    });
                }
            }

            let mut prefixes: Vec<String> = v4_pfxs.iter().chain(v6_pfxs.iter()).cloned().collect();
            prefixes.sort();
            user_summaries.push(UserSourceSummary {
                username,
                distinct_source_ips: ip_map.len(),
                distinct_ipv4_24_prefixes: v4_pfxs.len(),
                distinct_ipv6_48_prefixes: v6_pfxs.len(),
                distinct_prefixes: v4_pfxs.len() + v6_pfxs.len(),
                raw_upload_bytes: u_up,
                raw_download_bytes: u_down,
                raw_total_bytes: u_up.saturating_add(u_down),
                connections: u_conns,
                prefixes,
            });
        }

        user_summaries.sort_by(|a, b| {
            b.distinct_prefixes
                .cmp(&a.distinct_prefixes)
                .then_with(|| b.distinct_source_ips.cmp(&a.distinct_source_ips))
                .then_with(|| b.raw_total_bytes.cmp(&a.raw_total_bytes))
                .then_with(|| a.username.cmp(&b.username))
        });

        if let Some(ref mut list) = single_user_sources {
            list.sort_by(|a, b| {
                b.raw_total_bytes
                    .cmp(&a.raw_total_bytes)
                    .then_with(|| b.connections.cmp(&a.connections))
                    .then_with(|| a.source_ip.cmp(&b.source_ip))
            });
        }

        report.users = user_summaries;
        report.sources = single_user_sources;
        Ok(report)
    }
}
