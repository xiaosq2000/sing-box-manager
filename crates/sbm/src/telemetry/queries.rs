use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, NaiveDate, Utc};
use rusqlite::{OptionalExtension, params};
use sbm_model::{DailyTrafficPoint, DomainTrafficRow, ENVELOPE_VERSION, NodeUsageSummary, Usage};
use serde::Serialize;

use super::{CollectorHealth, TelemetryStore, clamp_query_limit};
use crate::config::ServerSettings;
use crate::quota::{BilledUsage, CycleIdentity};
use crate::time::{BillingCycle, billing_cycle_for_date, local_date, trailing_dates};

#[derive(Default)]
struct CycleUsage {
    up: u64,
    down: u64,
}

impl CycleUsage {
    fn add(&mut self, up: u64, down: u64) {
        self.up = self.up.saturating_add(up);
        self.down = self.down.saturating_add(down);
    }

    fn raw(&self) -> u64 {
        self.up.saturating_add(self.down)
    }
}

#[derive(Debug, Clone)]
pub struct NodeCycleUsage {
    pub node_id: String,
    pub cycle: BillingCycle,
    pub billing_multiplier: f64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub raw_bytes: u64,
    pub billed_bytes: u64,
    pub active_raw_bytes: u64,
    pub active_billed_bytes: u64,
    pub deleted_raw_bytes: u64,
    pub deleted_billed_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortalUserCycleTotals {
    pub username: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub raw_bytes: u64,
    pub billed_bytes: u64,
    pub share_percent: f64,
}

#[derive(Debug, Clone)]
pub struct PortalCycleSummary {
    pub node: NodeCycleUsage,
    pub users: Vec<PortalUserCycleTotals>,
    pub plan_total_bytes: Option<u64>,
    pub quota_percent: Option<f64>,
    pub remaining_bytes: Option<u64>,
}

/// Round once per aggregate. Rust's float-to-integer cast saturates on overflow.
pub fn billed_bytes_for_raw(raw_bytes: u64, multiplier: f64) -> u64 {
    if multiplier == 1.0 || !multiplier.is_finite() || multiplier <= 0.0 {
        return raw_bytes;
    }
    (raw_bytes as f64 * multiplier).round() as u64
}

/// Aggregated billing-cycle traffic totals for one active user (operator CLI summary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserCycleTotals {
    pub username: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub by_protocol: BTreeMap<String, u64>,
}

impl TelemetryStore {
    /// Build a valid zero `Usage` response for confirmed-absent telemetry.
    pub fn empty_usage(settings: &ServerSettings, now_utc: DateTime<Utc>) -> Result<Usage, String> {
        let today = local_date(now_utc, &settings.traffic_stats.timezone)?;
        let cycle = billing_cycle_for_date(today, settings.portal_node().effective_billing_day());
        Ok(Usage {
            version: ENVELOPE_VERSION,
            cycle_start: cycle.start.to_string(),
            cycle_end: cycle.end.to_string(),
            timezone: settings.traffic_stats.timezone.clone(),
            upload_bytes: 0,
            download_bytes: 0,
            total_bytes: 0,
            billed_bytes: 0,
            relay_multiplier: settings.portal_node().billing_multiplier,
            nodes: Vec::new(),
            plan_total_bytes: settings.portal_node().plan_total_bytes,
            account_quota: None,
            quota_protected_nodes: vec![],
            updated_at: now_utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        })
    }

    /// Build a contiguous zero daily series for confirmed-absent telemetry.
    pub fn empty_daily_series(today: NaiveDate, days: usize) -> Vec<DailyTrafficPoint> {
        trailing_dates(today, days)
            .into_iter()
            .map(|d| DailyTrafficPoint {
                date: d.to_string(),
                upload_bytes: 0,
                download_bytes: 0,
            })
            .collect()
    }

    /// Compute structured `Usage` for `account_id` in the current billing cycle, aggregating
    /// per-node `billing_multiplier` into server-authoritative `billed_bytes`.
    pub fn user_usage_by_id(
        &self,
        account_id: impl Into<Option<i64>>,
        settings: &ServerSettings,
        now_utc: DateTime<Utc>,
    ) -> Result<Usage, String> {
        self.user_usage_for_nodes(account_id, settings, now_utc, None)
    }

    pub fn user_usage_for_nodes(
        &self,
        account_id: impl Into<Option<i64>>,
        settings: &ServerSettings,
        now_utc: DateTime<Utc>,
        allowed_nodes: Option<&std::collections::HashSet<String>>,
    ) -> Result<Usage, String> {
        let account_id = account_id.into();
        let today = local_date(now_utc, &settings.traffic_stats.timezone)?;
        let cycle = billing_cycle_for_date(today, settings.portal_node().effective_billing_day());

        let mut stmt = self
            .conn
            .prepare(
                "SELECT node_id, upload_bytes, download_bytes, updated_at
                 FROM daily_usage
                 WHERE account_id = ?1 AND usage_date >= ?2 AND usage_date <= ?3",
            )
            .map_err(|err| format!("prepare user_usage {account_id:?}: {err}"))?;
        let rows = stmt
            .query_map(
                params![account_id, cycle.start.to_string(), cycle.end.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .map_err(|err| format!("query user_usage {account_id:?}: {err}"))?;

        let mut upload_bytes: u64 = 0;
        let mut download_bytes: u64 = 0;
        let mut billed_bytes: u64 = 0;
        let mut latest_updated: Option<String> = None;
        let mut nodes = Vec::new();

        let mut by_node = BTreeMap::<String, CycleUsage>::new();
        for row in rows {
            let (node_id, up, down, updated) =
                row.map_err(|err| format!("read user_usage row {account_id:?}: {err}"))?;
            if allowed_nodes.is_some_and(|ids| !ids.contains(&node_id)) {
                continue;
            }
            by_node.entry(node_id).or_default().add(up, down);
            latest_updated = latest_updated.max(updated);
        }
        for (node_id, CycleUsage { up, down }) in by_node {
            let total = up.saturating_add(down);
            let multiplier = settings
                .node(&node_id)
                .map(|n| n.billing_multiplier)
                .filter(|m| m.is_finite() && *m > 0.0)
                .unwrap_or(1.0);
            let node_billed = billed_bytes_for_raw(total, multiplier);
            upload_bytes = upload_bytes.saturating_add(up);
            download_bytes = download_bytes.saturating_add(down);
            billed_bytes = billed_bytes.saturating_add(node_billed);
            nodes.push(NodeUsageSummary {
                node_id,
                upload_bytes: up,
                download_bytes: down,
                total_bytes: total,
                billing_multiplier: multiplier,
                billed_bytes: node_billed,
            });
        }

        let total_bytes = upload_bytes.saturating_add(download_bytes);
        let effective_multiplier = if total_bytes > 0 {
            (billed_bytes as f64) / (total_bytes as f64)
        } else {
            settings.portal_node().billing_multiplier
        };

        Ok(Usage {
            version: ENVELOPE_VERSION,
            cycle_start: cycle.start.to_string(),
            cycle_end: cycle.end.to_string(),
            timezone: settings.traffic_stats.timezone.clone(),
            upload_bytes,
            download_bytes,
            total_bytes,
            billed_bytes,
            relay_multiplier: effective_multiplier,
            nodes,
            plan_total_bytes: settings.portal_node().plan_total_bytes,
            account_quota: None,
            quota_protected_nodes: vec![],
            updated_at: latest_updated
                .unwrap_or_else(|| now_utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        })
    }

    /// Return a contiguous trailing daily traffic series ending on `today`.
    pub fn user_daily_series_by_id(
        &self,
        account_id: impl Into<Option<i64>>,
        today: NaiveDate,
        days: usize,
    ) -> Result<Vec<DailyTrafficPoint>, String> {
        self.user_daily_series_for_nodes(account_id, today, days, None)
    }

    pub fn user_daily_series_for_nodes(
        &self,
        account_id: impl Into<Option<i64>>,
        today: NaiveDate,
        days: usize,
        allowed_nodes: Option<&std::collections::HashSet<String>>,
    ) -> Result<Vec<DailyTrafficPoint>, String> {
        let account_id = account_id.into();
        let dates = trailing_dates(today, days);
        let Some(first) = dates.first() else {
            return Ok(Vec::new());
        };
        let mut stmt = self
            .conn
            .prepare(
                "SELECT node_id, usage_date, upload_bytes, download_bytes
                 FROM daily_usage
                 WHERE account_id = ?1 AND usage_date >= ?2 AND usage_date <= ?3",
            )
            .map_err(|err| format!("prepare user_daily_series: {err}"))?;
        let rows = stmt
            .query_map(
                params![account_id, first.to_string(), today.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, i64>(3)?.max(0) as u64,
                    ))
                },
            )
            .map_err(|err| format!("query user_daily_series: {err}"))?;

        let mut by_date = HashMap::<String, CycleUsage>::new();
        for item in rows {
            let (node_id, date, up, down) =
                item.map_err(|err| format!("read daily series row: {err}"))?;
            if allowed_nodes.is_some_and(|allowed| !allowed.contains(&node_id)) {
                continue;
            }
            by_date.entry(date).or_default().add(up, down);
        }

        Ok(dates
            .into_iter()
            .map(|d| {
                let key = d.to_string();
                let CycleUsage {
                    up: upload_bytes,
                    down: download_bytes,
                } = by_date.remove(&key).unwrap_or_default();
                DailyTrafficPoint {
                    date: key,
                    upload_bytes,
                    download_bytes,
                }
            })
            .collect())
    }

    /// Return top domains for `account_id` within `[start, end]`, capped to [`MAX_QUERY_LIMIT`](super::MAX_QUERY_LIMIT).
    pub fn user_top_domains_by_id(
        &self,
        account_id: impl Into<Option<i64>>,
        start: NaiveDate,
        end: NaiveDate,
        limit: usize,
    ) -> Result<Vec<DomainTrafficRow>, String> {
        self.user_top_domains_for_nodes(account_id, start, end, limit, None)
    }

    pub fn user_top_domains_for_nodes(
        &self,
        account_id: impl Into<Option<i64>>,
        start: NaiveDate,
        end: NaiveDate,
        limit: usize,
        allowed_nodes: Option<&std::collections::HashSet<String>>,
    ) -> Result<Vec<DomainTrafficRow>, String> {
        let account_id = account_id.into();
        let capped = clamp_query_limit(limit);
        if account_id.is_none() || start > end || capped == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT account_id, domain, upload_bytes, download_bytes, connections, node_id
                 FROM daily_domains
                 WHERE account_id = ?1 AND usage_date >= ?2 AND usage_date <= ?3",
            )
            .map_err(|err| format!("prepare user_top_domains: {err}"))?;
        let rows = stmt
            .query(params![account_id, start.to_string(), end.to_string()])
            .map_err(|err| format!("query user_top_domains: {err}"))?;
        Self::rank_domains_filtered(rows, capped, |_| true, allowed_nodes)
    }

    pub fn collector_health(&self) -> Result<Option<CollectorHealth>, String> {
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='collector_health')",
            [], |r| r.get(0),
        ).map_err(|e| format!("check collector health schema: {e}"))?;
        if !exists {
            return Ok(None);
        }
        let row = self
            .conn
            .query_row(
                "SELECT node_id,updated_at,connected FROM collector_health WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get::<_, String>(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| format!("read collector health: {e}"))?;
        row.map(|(node_id, stamp, connected)| {
            Ok(CollectorHealth {
                node_id,
                updated_at: stamp
                    .parse()
                    .map_err(|e| format!("invalid heartbeat timestamp: {e}"))?,
                connected,
            })
        })
        .transpose()
    }

    fn scan_node_cycle(
        &self,
        node_id: &str,
        cycle: &BillingCycle,
        mut visit: impl FnMut(i64, u64, u64),
    ) -> Result<CycleUsage, String> {
        let mut total = CycleUsage::default();
        let mut stmt = self
            .conn
            .prepare(
                "SELECT account_id, upload_bytes, download_bytes FROM daily_usage
                 WHERE node_id = ?1 AND usage_date >= ?2 AND usage_date <= ?3",
            )
            .map_err(|e| format!("prepare portal summary: {e}"))?;
        let rows = stmt
            .query_map(
                params![node_id, cycle.start.to_string(), cycle.end.to_string()],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, i64>(2)?.max(0) as u64,
                    ))
                },
            )
            .map_err(|e| format!("query portal summary: {e}"))?;
        for row in rows {
            let (id, up, down) = row.map_err(|e| format!("read portal summary: {e}"))?;
            total.add(up, down);
            visit(id, up, down);
        }
        Ok(total)
    }

    pub fn portal_cycle_billed_usage(
        &self,
        settings: &ServerSettings,
        cycle: &BillingCycle,
    ) -> Result<BilledUsage, String> {
        let node_id = settings.portal_node_id();
        let stats = &settings.traffic_stats;
        let mut accounts = BTreeMap::<i64, CycleUsage>::new();
        let total = self.scan_node_cycle(node_id, cycle, |id, up, down| {
            accounts.entry(id).or_default().add(up, down)
        })?;
        let multiplier = settings.portal_node().billing_multiplier;
        let bill = |usage: CycleUsage| billed_bytes_for_raw(usage.raw(), multiplier);
        Ok(BilledUsage {
            cycle: CycleIdentity::new(
                node_id,
                &stats.timezone,
                settings.portal_node().effective_billing_day(),
                cycle,
            ),
            node_billed_bytes: bill(total),
            account_billed_bytes: accounts
                .into_iter()
                .map(|(id, usage)| (id, bill(usage)))
                .collect(),
        })
    }

    /// Scan the portal node once. Existing (including disabled) accounts get named
    /// rows; deleted IDs still consume the shared plan. Round each scope only once.
    pub fn portal_cycle_summary(
        telemetry: Option<&Self>,
        active_accounts: &HashMap<i64, String>,
        settings: &ServerSettings,
        cycle: &BillingCycle,
    ) -> Result<PortalCycleSummary, String> {
        let node_id = settings.portal_node_id();
        let raw_mult = settings.portal_node().billing_multiplier;
        let multiplier = if raw_mult.is_finite() && raw_mult > 0.0 {
            raw_mult
        } else {
            1.0
        };
        let mut active = HashMap::<i64, CycleUsage>::new();
        let mut deleted = CycleUsage::default();
        let total = if let Some(store) = telemetry {
            store.scan_node_cycle(node_id, cycle, |id, up, down| {
                if active_accounts.contains_key(&id) {
                    active.entry(id).or_default().add(up, down);
                } else {
                    deleted.add(up, down);
                }
            })?
        } else {
            CycleUsage::default()
        };
        let bill = |raw| billed_bytes_for_raw(raw, multiplier);
        // Keep the sum of the reported raw amounts wide: two saturated accounts
        // should each have a 50% share, not 100% each.
        let mut active_raw = 0u128;
        let mut users = Vec::with_capacity(active.len());
        for (id, usage) in active {
            let raw_bytes = usage.raw();
            active_raw = active_raw.saturating_add(u128::from(raw_bytes));
            users.push(PortalUserCycleTotals {
                username: active_accounts[&id].clone(),
                upload_bytes: usage.up,
                download_bytes: usage.down,
                raw_bytes,
                billed_bytes: bill(raw_bytes),
                share_percent: 0.0,
            });
        }
        users.sort_by(|a, b| {
            b.raw_bytes
                .cmp(&a.raw_bytes)
                .then_with(|| a.username.cmp(&b.username))
        });
        let denominator = active_raw.saturating_add(u128::from(deleted.raw()));
        if denominator > 0 {
            let mut assigned = 0.0;
            let mut correction: f64 = 0.0;
            for user in &mut users {
                let share = user.raw_bytes as f64 * 100.0 / denominator as f64;
                // Bound both the ordinary and compensated sums in display order.
                let remaining = 100.0 - assigned;
                let mut cap = remaining - correction.max(0.0);
                if remaining - cap < correction {
                    cap = cap.next_down();
                }
                user.share_percent = share.min(cap.max(0.0));
                // Neumaier: after the first term, descending shares ensure assigned >= share.
                let next = assigned + user.share_percent;
                correction += (assigned - next) + user.share_percent;
                assigned = next;
            }
        }
        let active_raw_bytes = active_raw.min(u128::from(u64::MAX)) as u64;
        let billed_bytes = bill(total.raw());
        let plan_total_bytes = settings
            .portal_node()
            .plan_total_bytes
            .filter(|&cap| cap > 0);
        Ok(PortalCycleSummary {
            node: NodeCycleUsage {
                node_id: node_id.to_owned(),
                cycle: cycle.clone(),
                billing_multiplier: multiplier,
                upload_bytes: total.up,
                download_bytes: total.down,
                raw_bytes: total.raw(),
                billed_bytes,
                active_raw_bytes,
                active_billed_bytes: bill(active_raw_bytes),
                deleted_raw_bytes: deleted.raw(),
                deleted_billed_bytes: bill(deleted.raw()),
            },
            users,
            plan_total_bytes,
            quota_percent: plan_total_bytes.map(|cap| billed_bytes as f64 * 100.0 / cap as f64),
            remaining_bytes: plan_total_bytes.map(|cap| cap.saturating_sub(billed_bytes)),
        })
    }

    /// Operator summary: per-user traffic ranked by total bytes inside `[start, end]`,
    /// strictly filtering by `active_accounts` **before** aggregation so deleted accounts'
    /// rows can never overflow SQLite `SUM()` or pollute active reports.
    pub fn operator_traffic_summary(
        &self,
        active_accounts: &HashMap<i64, String>,
        start: NaiveDate,
        end: NaiveDate,
    ) -> Result<Vec<UserCycleTotals>, String> {
        if active_accounts.is_empty() || start > end {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT account_id, protocol, upload_bytes, download_bytes
                 FROM daily_usage
                 WHERE usage_date >= ?1 AND usage_date <= ?2",
            )
            .map_err(|err| format!("prepare operator_traffic_summary: {err}"))?;
        let mut rows = stmt
            .query(params![start.to_string(), end.to_string()])
            .map_err(|err| format!("query operator_traffic_summary: {err}"))?;

        let mut acc: BTreeMap<String, UserCycleTotals> = BTreeMap::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| format!("read summary row: {err}"))?
        {
            let account_id: i64 = row
                .get(0)
                .map_err(|err| format!("read summary account_id: {err}"))?;
            let Some(username) = active_accounts.get(&account_id) else {
                continue;
            };
            let protocol: String = row
                .get(1)
                .map_err(|err| format!("read summary protocol: {err}"))?;
            let up = row
                .get::<_, i64>(2)
                .map_err(|err| format!("read summary upload_bytes: {err}"))?
                .max(0) as u64;
            let down = row
                .get::<_, i64>(3)
                .map_err(|err| format!("read summary download_bytes: {err}"))?
                .max(0) as u64;
            let entry = acc
                .entry(username.clone())
                .or_insert_with(|| UserCycleTotals {
                    username: username.clone(),
                    upload_bytes: 0,
                    download_bytes: 0,
                    total_bytes: 0,
                    by_protocol: BTreeMap::new(),
                });
            entry.upload_bytes = entry.upload_bytes.saturating_add(up);
            entry.download_bytes = entry.download_bytes.saturating_add(down);
            entry.total_bytes = entry.upload_bytes.saturating_add(entry.download_bytes);
            let proto_total = entry.by_protocol.entry(protocol).or_insert(0);
            *proto_total = proto_total.saturating_add(up.saturating_add(down));
        }

        let mut list: Vec<UserCycleTotals> = acc.into_values().collect();
        list.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| a.username.cmp(&b.username))
        });
        Ok(list)
    }

    /// Operator summary for a billing cycle (aggregated from `daily_usage`).
    pub fn operator_traffic_summary_for_cycle(
        &self,
        active_accounts: &HashMap<i64, String>,
        cycle: &BillingCycle,
    ) -> Result<Vec<UserCycleTotals>, String> {
        self.operator_traffic_summary(active_accounts, cycle.start, cycle.end)
    }

    /// Operator global top domains across `active_accounts` within `[start, end]`.
    ///
    /// Filters out deleted `account_id` rows **before** any aggregation, sorting, or `limit`
    /// truncation so deleted accounts can neither overflow SQL `SUM()` nor displace live domains.
    pub fn operator_top_domains(
        &self,
        active_accounts: &HashMap<i64, String>,
        start: NaiveDate,
        end: NaiveDate,
        limit: usize,
    ) -> Result<Vec<DomainTrafficRow>, String> {
        let capped = clamp_query_limit(limit);
        if active_accounts.is_empty() || start > end || capped == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT account_id, domain, upload_bytes, download_bytes, connections
                 FROM daily_domains
                 WHERE usage_date >= ?1 AND usage_date <= ?2",
            )
            .map_err(|err| format!("prepare operator_top_domains: {err}"))?;
        let rows = stmt
            .query(params![start.to_string(), end.to_string()])
            .map_err(|err| format!("query operator_top_domains: {err}"))?;
        Self::rank_domains(rows, capped, |id| active_accounts.contains_key(&id))
    }

    fn rank_domains(
        rows: rusqlite::Rows<'_>,
        capped: usize,
        include: impl Fn(i64) -> bool,
    ) -> Result<Vec<DomainTrafficRow>, String> {
        Self::rank_domains_filtered(rows, capped, include, None)
    }

    fn rank_domains_filtered(
        mut rows: rusqlite::Rows<'_>,
        capped: usize,
        include: impl Fn(i64) -> bool,
        allowed_nodes: Option<&std::collections::HashSet<String>>,
    ) -> Result<Vec<DomainTrafficRow>, String> {
        let mut by_domain: HashMap<String, DomainTrafficRow> = HashMap::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| format!("read domain row: {err}"))?
        {
            if let Some(allowed) = allowed_nodes {
                let node_id: String = row
                    .get(5)
                    .map_err(|err| format!("read domain node_id: {err}"))?;
                if !allowed.contains(&node_id) {
                    continue;
                }
            }
            let account_id: i64 = row
                .get(0)
                .map_err(|err| format!("read domain account_id: {err}"))?;
            if !include(account_id) {
                continue;
            }
            let domain: String = row
                .get(1)
                .map_err(|err| format!("read domain name: {err}"))?;
            let up = row
                .get::<_, i64>(2)
                .map_err(|err| format!("read domain upload_bytes: {err}"))?
                .max(0) as u64;
            let down = row
                .get::<_, i64>(3)
                .map_err(|err| format!("read domain download_bytes: {err}"))?
                .max(0) as u64;
            let conns = row
                .get::<_, i64>(4)
                .map_err(|err| format!("read domain connections: {err}"))?
                .max(0) as u64;
            let entry = by_domain
                .entry(domain.clone())
                .or_insert_with(|| DomainTrafficRow {
                    domain,
                    upload_bytes: 0,
                    download_bytes: 0,
                    connections: 0,
                });
            entry.upload_bytes = entry.upload_bytes.saturating_add(up);
            entry.download_bytes = entry.download_bytes.saturating_add(down);
            entry.connections = entry.connections.saturating_add(conns);
        }

        let mut list: Vec<DomainTrafficRow> = by_domain.into_values().collect();
        list.sort_by(|a, b| {
            b.total_bytes()
                .cmp(&a.total_bytes())
                .then_with(|| a.domain.cmp(&b.domain))
        });
        list.truncate(capped);
        Ok(list)
    }
}
