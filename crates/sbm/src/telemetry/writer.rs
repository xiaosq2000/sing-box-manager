use std::fmt;

use chrono::{DateTime, NaiveDate, Utc};
use rusqlite::params;

use super::{
    ClientObservation, TelemetryStore, domain_retention_start, parse_canonical_ip,
    source_ip_retention_start,
};
use crate::time::format_utc_rfc3339;

fn clamp_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

// Guard before adding: SQLite promotes an overflowing INTEGER sum to REAL.
macro_rules! saturating_update {
    ($col:literal) => {
        concat!(
            $col,
            " = CASE WHEN ",
            $col,
            " < 0 THEN excluded.",
            $col,
            " WHEN ",
            $col,
            " >= 9223372036854775807 - excluded.",
            $col,
            " THEN 9223372036854775807 ELSE ",
            $col,
            " + excluded.",
            $col,
            " END, "
        )
    };
}

/// One incremental `daily_usage` upsert row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageRowDelta {
    pub node_id: String,
    pub usage_date: NaiveDate,
    pub account_id: i64,
    pub protocol: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// One incremental `daily_domains` upsert row (protocol-free).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRowDelta {
    pub node_id: String,
    pub usage_date: NaiveDate,
    pub account_id: i64,
    pub domain: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connections: u64,
}

/// One incremental `daily_source_ips` upsert row (canonical IP string, protocol-free).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceIpRowDelta {
    pub node_id: String,
    pub usage_date: NaiveDate,
    pub account_id: i64,
    pub source_ip: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connections: u64,
}

/// Commit outcome classification for additive `daily_usage` writes.
///
/// Only `RetryablePreCommit` guarantees rollback and is safe to re-merge for retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsageCommitError {
    RetryablePreCommit(String),
    UncertainOrPermanent(String),
}

impl UsageCommitError {
    pub(super) fn before_commit(context: &str, err: rusqlite::Error) -> Self {
        let message = format!("{context}: {err}");
        match err.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Self::RetryablePreCommit(message)
            }
            _ => Self::UncertainOrPermanent(message),
        }
    }
}

impl fmt::Display for UsageCommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RetryablePreCommit(msg) => write!(f, "retryable pre-commit lock conflict: {msg}"),
            Self::UncertainOrPermanent(msg) => write!(f, "non-retryable commit error: {msg}"),
        }
    }
}

impl std::error::Error for UsageCommitError {}

impl TelemetryStore {
    /// Persist `daily_usage` increments in a dedicated short `BEGIN IMMEDIATE` transaction.
    pub fn apply_usage_deltas(
        &mut self,
        deltas: &[UsageRowDelta],
        recorded_at: &str,
    ) -> Result<(), UsageCommitError> {
        if deltas.is_empty() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| UsageCommitError::before_commit("begin daily_usage tx", err))?;

        {
            let mut stmt = tx
                .prepare(
                    concat!("INSERT INTO daily_usage (node_id, usage_date, account_id, protocol, upload_bytes, download_bytes, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(node_id, usage_date, account_id, protocol) DO UPDATE SET ",
                       saturating_update!("upload_bytes"), saturating_update!("download_bytes"),
                       "updated_at = excluded.updated_at"),
                )
                .map_err(|err| UsageCommitError::before_commit("prepare daily_usage upsert", err))?;

            for delta in deltas {
                if delta.upload_bytes == 0 && delta.download_bytes == 0 {
                    continue;
                }
                if delta.node_id.trim().is_empty() {
                    return Err(UsageCommitError::UncertainOrPermanent(
                        "usage delta node_id must not be empty".into(),
                    ));
                }
                stmt.execute(params![
                    &delta.node_id,
                    delta.usage_date.to_string(),
                    delta.account_id,
                    &delta.protocol,
                    clamp_i64(delta.upload_bytes),
                    clamp_i64(delta.download_bytes),
                    recorded_at,
                ])
                .map_err(|err| UsageCommitError::before_commit("upsert daily_usage", err))?;
            }
        }

        tx.commit().map_err(|err| {
            UsageCommitError::UncertainOrPermanent(format!("commit daily_usage: {err}"))
        })
    }

    /// Persist `daily_domains` increments in an independent short `BEGIN IMMEDIATE` transaction.
    pub fn apply_domain_deltas(
        &mut self,
        deltas: &[DomainRowDelta],
        recorded_at: &str,
    ) -> Result<(), String> {
        if deltas.is_empty() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin daily_domains tx: {err}"))?;

        {
            let mut stmt = tx
                .prepare(
                    concat!("INSERT INTO daily_domains (node_id, usage_date, account_id, domain, upload_bytes, download_bytes, connections, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(node_id, usage_date, account_id, domain) DO UPDATE SET ",
                       saturating_update!("upload_bytes"), saturating_update!("download_bytes"),
                       saturating_update!("connections"), "updated_at = excluded.updated_at"),
                )
                .map_err(|err| format!("prepare daily_domains upsert: {err}"))?;

            for delta in deltas {
                if delta.domain.is_empty()
                    || (delta.upload_bytes == 0
                        && delta.download_bytes == 0
                        && delta.connections == 0)
                {
                    continue;
                }
                stmt.execute(params![
                    &delta.node_id,
                    delta.usage_date.to_string(),
                    delta.account_id,
                    &delta.domain,
                    clamp_i64(delta.upload_bytes),
                    clamp_i64(delta.download_bytes),
                    clamp_i64(delta.connections),
                    recorded_at,
                ])
                .map_err(|err| format!("upsert daily_domains: {err}"))?;
            }
        }

        tx.commit()
            .map_err(|err| format!("commit daily_domains: {err}"))
    }

    /// Persist `daily_source_ips` increments in an independent short `BEGIN IMMEDIATE` transaction.
    pub fn apply_source_ip_deltas(
        &mut self,
        deltas: &[SourceIpRowDelta],
        recorded_at: &str,
    ) -> Result<(), String> {
        if deltas.is_empty() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin daily_source_ips tx: {err}"))?;

        {
            let mut stmt = tx
                .prepare(
                    concat!("INSERT INTO daily_source_ips (node_id, usage_date, account_id, source_ip, upload_bytes, download_bytes, connections, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(node_id, usage_date, account_id, source_ip) DO UPDATE SET ",
                       saturating_update!("upload_bytes"), saturating_update!("download_bytes"),
                       saturating_update!("connections"), "updated_at = excluded.updated_at"),
                )
                .map_err(|err| format!("prepare daily_source_ips upsert: {err}"))?;

            for delta in deltas {
                if delta.upload_bytes == 0 && delta.download_bytes == 0 && delta.connections == 0 {
                    continue;
                }
                let Some(canonical_ip) = parse_canonical_ip(&delta.source_ip) else {
                    continue;
                };
                if delta.node_id.trim().is_empty() {
                    return Err("source_ip delta node_id must not be empty".into());
                }
                stmt.execute(params![
                    &delta.node_id,
                    delta.usage_date.to_string(),
                    delta.account_id,
                    canonical_ip.to_string(),
                    clamp_i64(delta.upload_bytes),
                    clamp_i64(delta.download_bytes),
                    clamp_i64(delta.connections),
                    recorded_at,
                ])
                .map_err(|err| format!("upsert daily_source_ips: {err}"))?;
            }
        }

        tx.commit()
            .map_err(|err| format!("commit daily_source_ips: {err}"))
    }

    /// Delete one bounded chunk of `daily_source_ips` rows older than `cutoff_inclusive`
    /// using standard SQLite rowid subquery syntax.
    pub fn prune_expired_source_ips_batch(
        &mut self,
        cutoff_inclusive: NaiveDate,
        batch_size: i64,
    ) -> Result<usize, String> {
        let limit = batch_size.max(1);
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin prune daily_source_ips tx: {err}"))?;
        let deleted = tx
            .execute(
                "DELETE FROM daily_source_ips
                 WHERE rowid IN (
                     SELECT rowid
                     FROM daily_source_ips
                     WHERE usage_date < ?1
                     ORDER BY usage_date ASC, rowid ASC
                     LIMIT ?2
                 )",
                params![cutoff_inclusive.to_string(), limit],
            )
            .map_err(|err| format!("prune daily_source_ips: {err}"))?;
        tx.commit()
            .map_err(|err| format!("commit prune daily_source_ips: {err}"))?;
        Ok(deleted)
    }

    /// Prune expired `daily_source_ips` rows across bounded chunks until caught up or `max_batches`
    /// is reached. Returns `(total_deleted, has_more_backlog)`.
    pub fn prune_expired_source_ips(
        &mut self,
        today: NaiveDate,
        batch_size: i64,
        max_batches: usize,
    ) -> Result<(usize, bool), String> {
        let cutoff = source_ip_retention_start(today);
        let limit = batch_size.max(1);
        let mut total = 0usize;
        for _ in 0..max_batches.max(1) {
            let deleted = self.prune_expired_source_ips_batch(cutoff, limit)?;
            total = total.saturating_add(deleted);
            if deleted < limit as usize {
                return Ok((total, false));
            }
        }
        Ok((total, true))
    }

    /// Delete one bounded chunk of `daily_domains` rows older than `cutoff_inclusive`
    /// using standard SQLite rowid subquery syntax (compatible with bundled SQLite).
    pub fn prune_expired_domains_batch(
        &mut self,
        cutoff_inclusive: NaiveDate,
        batch_size: i64,
    ) -> Result<usize, String> {
        let limit = batch_size.max(1);
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin prune daily_domains tx: {err}"))?;
        let deleted = tx
            .execute(
                "DELETE FROM daily_domains
                 WHERE rowid IN (
                     SELECT rowid
                     FROM daily_domains
                     WHERE usage_date < ?1
                     ORDER BY usage_date ASC, rowid ASC
                     LIMIT ?2
                 )",
                params![cutoff_inclusive.to_string(), limit],
            )
            .map_err(|err| format!("prune daily_domains: {err}"))?;
        tx.commit()
            .map_err(|err| format!("commit prune daily_domains: {err}"))?;
        Ok(deleted)
    }

    /// Prune expired `daily_domains` rows across bounded chunks until caught up or `max_batches`
    /// is reached. Returns `(total_deleted, has_more_backlog)`.
    pub fn prune_expired_domains(
        &mut self,
        today: NaiveDate,
        batch_size: i64,
        max_batches: usize,
    ) -> Result<(usize, bool), String> {
        let cutoff = domain_retention_start(today);
        let limit = batch_size.max(1);
        let mut total = 0usize;
        for _ in 0..max_batches.max(1) {
            let deleted = self.prune_expired_domains_batch(cutoff, limit)?;
            total = total.saturating_add(deleted);
            if deleted < limit as usize {
                return Ok((total, false));
            }
        }
        Ok((total, true))
    }

    /// Compare against the pre-update row: an expired key starts a new history
    /// even if hourly pruning has not run yet. Versions always move together.
    pub fn apply_client_deltas(
        &mut self,
        deltas: &[ClientObservation],
        cutoff_utc: DateTime<Utc>,
    ) -> Result<(), String> {
        if deltas.is_empty() {
            return Ok(());
        }
        let cutoff = format_utc_rfc3339(cutoff_utc);
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin account_clients tx: {err}"))?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO account_clients (account_id, client_key, client_version, core_version,
                    first_seen_at, last_seen_at, last_subscription_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(account_id, client_key) DO UPDATE SET
                    client_version = CASE WHEN last_seen_at < ?8 OR excluded.last_seen_at >= last_seen_at
                        THEN excluded.client_version ELSE client_version END,
                    core_version = CASE WHEN last_seen_at < ?8 OR excluded.last_seen_at >= last_seen_at
                        THEN excluded.core_version ELSE core_version END,
                    first_seen_at = CASE WHEN last_seen_at < ?8 THEN excluded.first_seen_at
                        ELSE MIN(first_seen_at, excluded.first_seen_at) END,
                    last_seen_at = CASE WHEN last_seen_at < ?8 THEN excluded.last_seen_at
                        ELSE MAX(last_seen_at, excluded.last_seen_at) END,
                    last_subscription_at = CASE
                        WHEN last_seen_at < ?8 OR last_subscription_at IS NULL
                            OR last_subscription_at < ?8 OR excluded.last_subscription_at > last_subscription_at
                        THEN excluded.last_subscription_at ELSE last_subscription_at END"
            ).map_err(|err| format!("prepare account_clients upsert: {err}"))?;
            for d in deltas {
                stmt.execute(params![
                    d.account_id,
                    d.client_key.as_str(),
                    d.client_version,
                    d.core_version,
                    format_utc_rfc3339(d.first_seen_at),
                    format_utc_rfc3339(d.last_seen_at),
                    d.last_subscription_at.map(format_utc_rfc3339),
                    cutoff,
                ])
                .map_err(|err| format!("upsert account_clients: {err}"))?;
            }
        }
        tx.commit()
            .map_err(|err| format!("commit account_clients: {err}"))
    }

    pub fn prune_expired_clients(&mut self, cutoff_utc: DateTime<Utc>) -> Result<usize, String> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin prune account_clients tx: {err}"))?;
        let deleted = tx
            .execute(
                "DELETE FROM account_clients WHERE last_seen_at < ?1",
                [format_utc_rfc3339(cutoff_utc)],
            )
            .map_err(|err| format!("prune account_clients: {err}"))?;
        tx.commit()
            .map_err(|err| format!("commit prune account_clients: {err}"))?;
        Ok(deleted)
    }

    pub fn record_collector_health(
        &mut self,
        node_id: &str,
        now_utc: DateTime<Utc>,
        connected: bool,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO collector_health (id,node_id,updated_at,connected) VALUES (1,?1,?2,?3)
                 ON CONFLICT(id) DO UPDATE SET node_id=?1,updated_at=?2,connected=?3",
                params![node_id, now_utc.to_rfc3339(), connected],
            )
            .map_err(|e| format!("record collector health: {e}"))?;
        Ok(())
    }
}
