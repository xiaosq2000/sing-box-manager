use std::collections::BTreeMap;
use std::str::FromStr;

use rusqlite::{Connection, OptionalExtension, params};
use sbm_model::validate_node_id;

use crate::quota::{CycleIdentity, NodeEnforcementReceipt, OverrideMode, ProviderObservation};

use super::schema::now_rfc3339;
use super::{NodeQuotaOverride, Store, bump_authorization_generation};

const PROVIDER_SELECT: &str = "SELECT node_id, used_bytes, plan_total_bytes, next_reset_unix,
    provider_suspended, observed_at_unix, observation_generation FROM node_provider_observations";

fn provider_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProviderObservation> {
    Ok(ProviderObservation {
        node_id: row.get(0)?,
        used_bytes: row.get::<_, i64>(1)? as u64,
        plan_total_bytes: row.get::<_, i64>(2)? as u64,
        next_reset_unix: row.get(3)?,
        provider_suspended: row.get(4)?,
        observed_at_unix: row.get(5)?,
        observation_generation: row.get(6)?,
    })
}

fn provider_for(conn: &Connection, node_id: &str) -> Result<Option<ProviderObservation>, String> {
    conn.query_row(
        &format!("{PROVIDER_SELECT} WHERE node_id=?1"),
        [node_id],
        provider_row,
    )
    .optional()
    .map_err(|e| e.to_string())
}

const RECEIPT_SELECT: &str =
    "SELECT node_id, applied_generation, roster_digest, verification_level,
    verified_at_unix FROM node_enforcement_receipts";

fn receipt_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeEnforcementReceipt> {
    Ok(NodeEnforcementReceipt {
        node_id: row.get(0)?,
        applied_generation: row.get(1)?,
        roster_digest: row.get(2)?,
        verification_level: row.get(3)?,
        verified_at_unix: row.get(4)?,
    })
}

impl Store {
    pub(crate) fn has_node_quota_state(&self) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM node_quota_overrides)
                 OR EXISTS(SELECT 1 FROM node_provider_observations)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
    }

    pub fn get_provider_observation(
        &self,
        node_id: &str,
    ) -> Result<Option<ProviderObservation>, String> {
        provider_for(&self.conn, node_id)
    }

    pub fn list_provider_observations(
        &self,
    ) -> Result<BTreeMap<String, ProviderObservation>, String> {
        let mut stmt = self
            .conn
            .prepare(PROVIDER_SELECT)
            .map_err(|e| e.to_string())?;
        stmt.query_map([], provider_row)
            .map_err(|e| e.to_string())?
            .map(|row| {
                row.map(|obs| (obs.node_id.clone(), obs))
                    .map_err(|e| e.to_string())
            })
            .collect()
    }

    pub fn upsert_provider_observation(
        &mut self,
        obs: &ProviderObservation,
    ) -> Result<bool, String> {
        self.upsert_provider_observation_with(obs, |_| true)
    }

    pub fn upsert_provider_observation_with<F>(
        &mut self,
        obs: &ProviderObservation,
        should_bump_auth_generation: F,
    ) -> Result<bool, String>
    where
        F: FnOnce(Option<&ProviderObservation>) -> bool,
    {
        validate_node_id(&obs.node_id)?;
        if obs.plan_total_bytes == 0
            || obs.next_reset_unix <= 0
            || obs.observed_at_unix <= 0
            || obs.observation_generation < 1
            || i64::try_from(obs.used_bytes).is_err()
            || i64::try_from(obs.plan_total_bytes).is_err()
        {
            return Err("invalid provider observation".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let old = provider_for(&tx, &obs.node_id)?;
        if let Some(old) = &old {
            if old.observation_generation > obs.observation_generation {
                return Ok(false);
            }
            if old.observation_generation == obs.observation_generation {
                // Retries cannot refresh the original measurement timestamp.
                if old.used_bytes == obs.used_bytes
                    && old.plan_total_bytes == obs.plan_total_bytes
                    && old.next_reset_unix == obs.next_reset_unix
                    && old.provider_suspended == obs.provider_suspended
                {
                    return Ok(false);
                }
                return Err("conflicting provider observation at same generation".into());
            }
        }
        tx.execute(
            "INSERT INTO node_provider_observations
             (node_id, used_bytes, plan_total_bytes, next_reset_unix, provider_suspended,
              observed_at_unix, observation_generation)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(node_id) DO UPDATE SET used_bytes=?2, plan_total_bytes=?3,
             next_reset_unix=?4, provider_suspended=?5, observed_at_unix=?6, observation_generation=?7",
            params![
                obs.node_id,
                obs.used_bytes as i64,
                obs.plan_total_bytes as i64,
                obs.next_reset_unix,
                obs.provider_suspended,
                obs.observed_at_unix,
                obs.observation_generation,
            ],
        )
        .map_err(|e| e.to_string())?;
        if should_bump_auth_generation(old.as_ref()) {
            bump_authorization_generation(&tx)?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn get_node_enforcement_receipt(
        &self,
        node_id: &str,
    ) -> Result<Option<NodeEnforcementReceipt>, String> {
        self.conn
            .query_row(
                &format!("{RECEIPT_SELECT} WHERE node_id=?1"),
                [node_id],
                receipt_row,
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn list_node_enforcement_receipts(
        &self,
    ) -> Result<BTreeMap<String, NodeEnforcementReceipt>, String> {
        let mut stmt = self
            .conn
            .prepare(RECEIPT_SELECT)
            .map_err(|e| e.to_string())?;
        stmt.query_map([], receipt_row)
            .map_err(|e| e.to_string())?
            .map(|row| {
                row.map(|receipt| (receipt.node_id.clone(), receipt))
                    .map_err(|e| e.to_string())
            })
            .collect()
    }

    pub fn record_node_enforcement_receipt(
        &mut self,
        receipt: &NodeEnforcementReceipt,
    ) -> Result<bool, String> {
        validate_node_id(&receipt.node_id)?;
        if receipt.applied_generation < 0
            || receipt.roster_digest.is_empty()
            || receipt.verification_level.is_empty()
            || receipt.verified_at_unix <= 0
        {
            return Err("invalid node enforcement receipt".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let changed = tx
            .execute(
                "INSERT INTO node_enforcement_receipts
                 (node_id, applied_generation, roster_digest, verification_level, verified_at_unix)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(node_id) DO UPDATE SET applied_generation=?2, roster_digest=?3,
                 verification_level=?4, verified_at_unix=?5
                 WHERE applied_generation < ?2 OR (applied_generation = ?2 AND verified_at_unix <= ?5)",
                params![
                    receipt.node_id,
                    receipt.applied_generation,
                    receipt.roster_digest,
                    receipt.verification_level,
                    receipt.verified_at_unix
                ],
            )
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(changed != 0)
    }

    pub fn get_node_quota_override(
        &self,
        node_id: &str,
    ) -> Result<Option<NodeQuotaOverride>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT timezone, billing_day, cycle_start, cycle_end, mode, updated_at, expires_at_unix
             FROM node_quota_overrides WHERE node_id=?1",
            )
            .map_err(|e| format!("prepare quota override: {e}"))?;
        let mut rows = stmt.query([node_id]).map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let text = |i: usize| row.get::<_, String>(i).map_err(|e| e.to_string());
        let date = |i| chrono::NaiveDate::from_str(&text(i)?).map_err(|e| e.to_string());
        let cycle = CycleIdentity {
            node_id: node_id.into(),
            timezone: text(0)?,
            billing_day: row.get(1).map_err(|e| e.to_string())?,
            cycle_start: date(2)?,
            cycle_end: date(3)?,
        };
        let mode = match text(4)?.as_str() {
            "protect" => OverrideMode::Protect,
            "allow" => OverrideMode::Allow,
            _ => return Err("invalid quota override mode".into()),
        };
        Ok(Some(NodeQuotaOverride {
            cycle,
            mode,
            updated_at: text(5)?,
            expires_at_unix: row.get(6).map_err(|e| e.to_string())?,
        }))
    }

    pub fn set_node_quota_override(
        &mut self,
        cycle: &CycleIdentity,
        mode: OverrideMode,
    ) -> Result<NodeQuotaOverride, String> {
        self.set_node_quota_override_with_expiry(cycle, mode, None)
    }

    pub fn set_node_quota_override_with_expiry(
        &mut self,
        cycle: &CycleIdentity,
        mode: OverrideMode,
        expires_at_unix: Option<i64>,
    ) -> Result<NodeQuotaOverride, String> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let updated_at = now_rfc3339();
        let value = match mode {
            OverrideMode::Protect => "protect",
            OverrideMode::Allow => "allow",
        };
        tx.execute(
            "INSERT INTO node_quota_overrides
             (node_id, timezone, billing_day, cycle_start, cycle_end, mode, updated_at, expires_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(node_id) DO UPDATE SET timezone=?2, billing_day=?3,
             cycle_start=?4, cycle_end=?5, mode=?6, updated_at=?7, expires_at_unix=?8",
            params![
                cycle.node_id,
                cycle.timezone,
                cycle.billing_day,
                cycle.cycle_start.to_string(),
                cycle.cycle_end.to_string(),
                value,
                updated_at, expires_at_unix
            ],
        )
        .map_err(|e| format!("set quota override: {e}"))?;
        bump_authorization_generation(&tx)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(NodeQuotaOverride {
            cycle: cycle.clone(),
            mode,
            expires_at_unix,
            updated_at,
        })
    }

    pub fn clear_node_quota_override(
        &mut self,
        node_id: &str,
        expected_cycle: Option<&CycleIdentity>,
    ) -> Result<bool, String> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let changed = if let Some(c) = expected_cycle {
            if c.node_id != node_id {
                return Ok(false);
            }
            tx.execute(
                "DELETE FROM node_quota_overrides WHERE node_id=?1 AND timezone=?2
                 AND billing_day=?3 AND cycle_start=?4 AND cycle_end=?5",
                params![
                    node_id,
                    c.timezone,
                    c.billing_day,
                    c.cycle_start.to_string(),
                    c.cycle_end.to_string()
                ],
            )
        } else {
            tx.execute(
                "DELETE FROM node_quota_overrides WHERE node_id=?1",
                [node_id],
            )
        }
        .map_err(|e| format!("clear quota override: {e}"))?;
        if changed != 0 {
            bump_authorization_generation(&tx)?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(changed != 0)
    }
}
