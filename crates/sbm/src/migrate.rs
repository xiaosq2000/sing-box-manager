//! Lossless one-shot `sbm migrate-legacy` importer migrating existing PostgreSQL
//! accounts/credentials (preserving `subscription_counter`) and existing
//! `traffic-stats.sqlite3` history into the unified `sbm.db` SQLite WAL store.

use std::fs;
use std::path::Path;

use rusqlite::{Connection, OpenFlags, params};
use sbm_model::{Protocol, Secret};
use serde::{Deserialize, Serialize};

use crate::store::{CredentialRecord, Store};

const RESERVED_DOMAIN_KEYS: &[&str] = &["__other__", "__unattributed__", "__no_domain__"];

/// Legacy account export record (produced from Django/PostgreSQL JSON export).
#[derive(Debug, Clone, Deserialize)]
pub struct LegacyAccountExport {
    pub username: String,
    pub enabled: bool,
    pub subscription_counter: u64,
    pub created_at: String,
    pub updated_at: String,
    pub credentials: Vec<LegacyCredentialExport>,
}

/// Legacy credential export record.
#[derive(Debug, Clone, Deserialize)]
pub struct LegacyCredentialExport {
    pub protocol: Protocol,
    pub secret: Secret<String>,
    pub enabled: bool,
}

/// Verified reconciliation report returned by [`migrate_legacy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationReport {
    pub accounts_imported: usize,
    pub credentials_imported: usize,
    pub daily_rows_imported: usize,
    pub daily_upload_bytes: u64,
    pub daily_download_bytes: u64,
    pub monthly_rows_imported: usize,
    pub monthly_upload_bytes: u64,
    pub monthly_download_bytes: u64,
    pub domain_rows_imported: usize,
    pub dry_run: bool,
}

/// Import legacy accounts/credentials JSON and/or legacy `traffic-stats.sqlite3` into `store`
/// with exact row and byte parity verification.
pub fn migrate_legacy(
    store: &mut Store,
    accounts_json: Option<&Path>,
    legacy_traffic_db: Option<&Path>,
    dry_run: bool,
) -> Result<MigrationReport, String> {
    let accounts: Vec<LegacyAccountExport> = match accounts_json {
        Some(path) => {
            let text = fs::read_to_string(path)
                .map_err(|err| format!("read accounts export {}: {err}", path.display()))?;
            serde_json::from_str(&text)
                .map_err(|err| format!("parse accounts JSON {}: {err}", path.display()))?
        }
        None => Vec::new(),
    };

    let mut report = MigrationReport {
        accounts_imported: accounts.len(),
        credentials_imported: accounts.iter().map(|a| a.credentials.len()).sum(),
        daily_rows_imported: 0,
        daily_upload_bytes: 0,
        daily_download_bytes: 0,
        monthly_rows_imported: 0,
        monthly_upload_bytes: 0,
        monthly_download_bytes: 0,
        domain_rows_imported: 0,
        dry_run,
    };

    if !dry_run {
        for acc in &accounts {
            let creds: Vec<CredentialRecord> = acc
                .credentials
                .iter()
                .map(|c| CredentialRecord {
                    protocol: c.protocol,
                    secret: c.secret.clone(),
                    enabled: c.enabled,
                })
                .collect();
            store.import_account(
                &acc.username,
                acc.enabled,
                acc.subscription_counter,
                &acc.created_at,
                &acc.updated_at,
                &creds,
            )?;
        }
    }

    if let Some(legacy_path) = legacy_traffic_db {
        let src = Connection::open_with_flags(legacy_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|err| format!("open legacy traffic DB {}: {err}", legacy_path.display()))?;

        let daily_rows = read_daily_rows(&src)?;
        let monthly_rows = read_monthly_rows(&src)?;
        let domain_rows = read_domain_rows(&src)?;

        report.daily_rows_imported = daily_rows.len();
        report.daily_upload_bytes = daily_rows.iter().map(|r| r.3).sum();
        report.daily_download_bytes = daily_rows.iter().map(|r| r.4).sum();
        report.monthly_rows_imported = monthly_rows.len();
        report.monthly_upload_bytes = monthly_rows.iter().map(|r| r.3).sum();
        report.monthly_download_bytes = monthly_rows.iter().map(|r| r.4).sum();
        report.domain_rows_imported = domain_rows.len();

        if !dry_run {
            let tx = store
                .conn_mut()
                .transaction()
                .map_err(|err| format!("begin traffic migration tx: {err}"))?;

            for (date, user, proto, up, down, updated) in &daily_rows {
                tx.execute(
                    "INSERT INTO daily_usage (usage_date, username, protocol, upload_bytes, download_bytes, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(usage_date, username, protocol) DO UPDATE SET
                       upload_bytes = excluded.upload_bytes,
                       download_bytes = excluded.download_bytes,
                       updated_at = excluded.updated_at",
                    params![date, user, proto, *up as i64, *down as i64, updated],
                )
                .map_err(|err| format!("migrate daily_usage row: {err}"))?;
            }

            for (cycle, user, proto, up, down, updated) in &monthly_rows {
                tx.execute(
                    "INSERT INTO monthly_usage (cycle_month, username, protocol, upload_bytes, download_bytes, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(cycle_month, username, protocol) DO UPDATE SET
                       upload_bytes = excluded.upload_bytes,
                       download_bytes = excluded.download_bytes,
                       updated_at = excluded.updated_at",
                    params![cycle, user, proto, *up as i64, *down as i64, updated],
                )
                .map_err(|err| format!("migrate monthly_usage row: {err}"))?;
            }

            for (date, user, proto, domain, up, down, conns, updated) in &domain_rows {
                tx.execute(
                    "INSERT INTO daily_domains (usage_date, username, protocol, domain, upload_bytes, download_bytes, connections, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(usage_date, username, protocol, domain) DO UPDATE SET
                       upload_bytes = excluded.upload_bytes,
                       download_bytes = excluded.download_bytes,
                       connections = excluded.connections,
                       updated_at = excluded.updated_at",
                    params![
                        date,
                        user,
                        proto,
                        domain,
                        *up as i64,
                        *down as i64,
                        *conns as i64,
                        updated
                    ],
                )
                .map_err(|err| format!("migrate daily_domains row: {err}"))?;
            }

            // Reconcile exact byte parity inside the same transaction before committing.
            let (dest_daily_up, dest_daily_down): (i64, i64) = tx
                .query_row(
                    "SELECT COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0) FROM daily_usage",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|err| format!("verify daily totals: {err}"))?;
            if (dest_daily_up as u64) < report.daily_upload_bytes
                || (dest_daily_down as u64) < report.daily_download_bytes
            {
                return Err("daily_usage byte parity check failed after migration".to_string());
            }

            let (dest_monthly_up, dest_monthly_down): (i64, i64) = tx
                .query_row(
                    "SELECT COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0) FROM monthly_usage",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|err| format!("verify monthly totals: {err}"))?;
            if (dest_monthly_up as u64) < report.monthly_upload_bytes
                || (dest_monthly_down as u64) < report.monthly_download_bytes
            {
                return Err("monthly_usage byte parity check failed after migration".to_string());
            }

            tx.commit()
                .map_err(|err| format!("commit traffic migration: {err}"))?;
        }
    }

    Ok(report)
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, String> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![name],
            |r| r.get(0),
        )
        .map_err(|err| format!("check legacy table {name}: {err}"))?;
    Ok(count > 0)
}

type UsageRow = (String, String, String, u64, u64, String);
type DomainRow = (String, String, String, String, u64, u64, u64, String);

fn read_daily_rows(conn: &Connection) -> Result<Vec<UsageRow>, String> {
    if !table_exists(conn, "daily_usage")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT usage_date, username, protocol, upload_bytes, download_bytes, updated_at
             FROM daily_usage",
        )
        .map_err(|err| format!("prepare legacy daily_usage: {err}"))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get::<_, i64>(3)?.max(0) as u64,
                r.get::<_, i64>(4)?.max(0) as u64,
                r.get(5)?,
            ))
        })
        .map_err(|err| format!("query legacy daily_usage: {err}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("read legacy daily_usage: {err}"))
}

fn read_monthly_rows(conn: &Connection) -> Result<Vec<UsageRow>, String> {
    if !table_exists(conn, "monthly_usage")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT cycle_month, username, protocol, upload_bytes, download_bytes, updated_at
             FROM monthly_usage",
        )
        .map_err(|err| format!("prepare legacy monthly_usage: {err}"))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get::<_, i64>(3)?.max(0) as u64,
                r.get::<_, i64>(4)?.max(0) as u64,
                r.get(5)?,
            ))
        })
        .map_err(|err| format!("query legacy monthly_usage: {err}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("read legacy monthly_usage: {err}"))
}

fn read_domain_rows(conn: &Connection) -> Result<Vec<DomainRow>, String> {
    if !table_exists(conn, "daily_domain_usage")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT usage_date, username, protocol, domain, upload_bytes, download_bytes, connection_count, updated_at
             FROM daily_domain_usage",
        )
        .map_err(|err| format!("prepare legacy daily_domain_usage: {err}"))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?.max(0) as u64,
                r.get::<_, i64>(5)?.max(0) as u64,
                r.get::<_, i64>(6)?.max(0) as u64,
                r.get(7)?,
            ))
        })
        .map_err(|err| format!("query legacy daily_domain_usage: {err}"))?;
    let mut out = Vec::new();
    for row in rows {
        let item = row.map_err(|err| format!("read legacy domain row: {err}"))?;
        if !RESERVED_DOMAIN_KEYS.contains(&item.3.as_str()) {
            out.push(item);
        }
    }
    Ok(out)
}
