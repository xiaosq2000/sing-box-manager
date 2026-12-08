//! Lossless one-shot `sbm migrate-legacy` importer migrating existing PostgreSQL
//! accounts/credentials (preserving `subscription_counter`) and existing
//! `traffic-stats.sqlite3` history into the unified `sbm.db` SQLite WAL store.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use chrono::Utc;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use sbm_model::{Protocol, Secret, validate_secret_value, validate_username};
use serde::{Deserialize, Serialize};

use crate::store::Store;

const RESERVED_DOMAIN_KEYS: &[&str] = &["__other__", "__unattributed__", "__no_domain__"];

/// Durable metadata key written to `stats_metadata` on successful legacy migration.
pub const MIGRATION_MARKER_KEY: &str = "legacy_migration_completed_at";

/// Options controlling [`migrate_legacy`].
#[derive(Debug, Clone, Copy, Default)]
pub struct MigrateOptions {
    /// Execute full validation and reconciliation in a rolled-back transaction.
    pub dry_run: bool,
    /// Allow migrating into a non-empty or already-migrated database.
    pub force: bool,
}

/// Legacy account export record (produced by `scripts/export-legacy-pg.sh`).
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

/// Verify that `store` is eligible for a one-shot migration unless `force` is set.
pub fn check_migration_target_ready(store: &Store, force: bool) -> Result<(), String> {
    if force {
        return Ok(());
    }
    if let Some(ts) = store.get_meta(MIGRATION_MARKER_KEY)? {
        return Err(format!(
            "legacy migration already completed at {ts}; pass --force to re-import and overwrite"
        ));
    }
    if store.has_any_data()? {
        return Err(
            "target sbm.db already contains live data; pass --force to import and overwrite"
                .to_string(),
        );
    }
    Ok(())
}

/// Import legacy accounts/credentials JSON and/or legacy `traffic-stats.sqlite3` into `store`
/// inside a single atomic transaction with exact keyed and total reconciliation.
pub fn migrate_legacy(
    store: &mut Store,
    accounts_json: Option<&Path>,
    legacy_traffic_db: Option<&Path>,
    opts: MigrateOptions,
) -> Result<MigrationReport, String> {
    if accounts_json.is_none() && legacy_traffic_db.is_none() {
        return Err("provide at least one of --accounts-json or --legacy-traffic-db".to_string());
    }

    check_migration_target_ready(store, opts.force)?;

    // 1. Read and validate all sources BEFORE mutating destination.
    let accounts: Vec<LegacyAccountExport> = match accounts_json {
        Some(path) => {
            let text = fs::read_to_string(path)
                .map_err(|err| format!("read accounts export {}: {err}", path.display()))?;
            let parsed: Vec<LegacyAccountExport> = serde_json::from_str(&text)
                .map_err(|err| format!("parse accounts JSON {}: {err}", path.display()))?;
            let mut seen_users = HashSet::new();
            for acc in &parsed {
                validate_username(&acc.username)?;
                if !seen_users.insert(acc.username.clone()) {
                    return Err(format!(
                        "duplicate username in accounts export: {}",
                        acc.username
                    ));
                }
                let mut seen_protos = HashSet::new();
                for cred in &acc.credentials {
                    validate_secret_value(cred.secret.expose_secret())?;
                    if !seen_protos.insert(cred.protocol) {
                        return Err(format!(
                            "duplicate protocol {} for account {} in export",
                            cred.protocol, acc.username
                        ));
                    }
                }
            }
            parsed
        }
        None => Vec::new(),
    };

    let (daily_rows, monthly_rows, domain_rows) = match legacy_traffic_db {
        Some(legacy_path) => read_legacy_traffic_snapshot(legacy_path)?,
        None => (Vec::new(), Vec::new(), Vec::new()),
    };

    let report = MigrationReport {
        accounts_imported: accounts.len(),
        credentials_imported: accounts.iter().map(|a| a.credentials.len()).sum(),
        daily_rows_imported: daily_rows.len(),
        daily_upload_bytes: daily_rows.iter().map(|r| r.3).sum(),
        daily_download_bytes: daily_rows.iter().map(|r| r.4).sum(),
        monthly_rows_imported: monthly_rows.len(),
        monthly_upload_bytes: monthly_rows.iter().map(|r| r.3).sum(),
        monthly_download_bytes: monthly_rows.iter().map(|r| r.4).sum(),
        domain_rows_imported: domain_rows.len(),
        dry_run: opts.dry_run,
    };

    // 2. Execute eligibility check + entire import + exact verification inside ONE
    //    BEGIN IMMEDIATE transaction so concurrent invocations cannot race.
    let tx = store
        .conn_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| format!("begin legacy migration tx: {err}"))?;

    if !opts.force {
        let marker: Option<String> = tx
            .query_row(
                "SELECT value FROM stats_metadata WHERE key = ?1",
                params![MIGRATION_MARKER_KEY],
                |r| r.get(0),
            )
            .optional()
            .map_err(|err| format!("query migration marker: {err}"))?;
        if let Some(ts) = marker {
            return Err(format!(
                "legacy migration already completed at {ts}; pass --force to re-import and overwrite"
            ));
        }
        for table in ["accounts", "daily_usage", "monthly_usage", "daily_domains"] {
            let count: i64 = tx
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .map_err(|err| format!("count {table}: {err}"))?;
            if count > 0 {
                return Err(
                    "target sbm.db already contains live data; pass --force to import and overwrite"
                        .to_string(),
                );
            }
        }
    }

    for acc in &accounts {
        tx.execute(
            "INSERT INTO accounts (username, enabled, subscription_counter, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(username) DO UPDATE SET
               enabled = excluded.enabled,
               subscription_counter = excluded.subscription_counter,
               updated_at = excluded.updated_at",
            params![
                &acc.username,
                i64::from(acc.enabled),
                acc.subscription_counter as i64,
                &acc.created_at,
                &acc.updated_at
            ],
        )
        .map_err(|err| format!("migrate account {}: {err}", acc.username))?;

        let account_id: i64 = tx
            .query_row(
                "SELECT id FROM accounts WHERE username = ?1",
                params![&acc.username],
                |row| row.get(0),
            )
            .map_err(|err| format!("query migrated account id {}: {err}", acc.username))?;

        for cred in &acc.credentials {
            tx.execute(
                "INSERT INTO credentials (account_id, protocol, secret, enabled)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(account_id, protocol) DO UPDATE SET
                   secret = excluded.secret,
                   enabled = excluded.enabled",
                params![
                    account_id,
                    cred.protocol.as_str(),
                    cred.secret.expose_secret(),
                    i64::from(cred.enabled)
                ],
            )
            .map_err(|err| {
                format!(
                    "migrate credential {}/{}: {err}",
                    acc.username, cred.protocol
                )
            })?;
        }
    }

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

    // 3. Reconcile exact keyed values and (on clean target) exact table-wide totals.
    reconcile_accounts(&tx, &accounts, !opts.force)?;
    reconcile_daily(&tx, &daily_rows, !opts.force)?;
    reconcile_monthly(&tx, &monthly_rows, !opts.force)?;
    reconcile_domains(&tx, &domain_rows, !opts.force)?;

    let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    tx.execute(
        "INSERT INTO stats_metadata (key, value, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        params![MIGRATION_MARKER_KEY, &now, &now],
    )
    .map_err(|err| format!("record migration marker: {err}"))?;

    if opts.dry_run {
        // Roll back cleanly after full constraint & parity verification.
        drop(tx);
    } else {
        tx.commit()
            .map_err(|err| format!("commit legacy migration: {err}"))?;
    }

    Ok(report)
}

fn reconcile_accounts(
    tx: &rusqlite::Transaction<'_>,
    accounts: &[LegacyAccountExport],
    exact_table_counts: bool,
) -> Result<(), String> {
    for acc in accounts {
        let (acc_id, enabled, counter): (i64, i64, i64) = tx
            .query_row(
                "SELECT id, enabled, subscription_counter FROM accounts WHERE username = ?1",
                params![&acc.username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|err| format!("verify migrated account {}: {err}", acc.username))?;
        if (enabled != 0) != acc.enabled || (counter as u64) != acc.subscription_counter {
            return Err(format!(
                "account reconciliation mismatch for {}",
                acc.username
            ));
        }
        for cred in &acc.credentials {
            let (secret, c_enabled): (String, i64) = tx
                .query_row(
                    "SELECT secret, enabled FROM credentials WHERE account_id = ?1 AND protocol = ?2",
                    params![acc_id, cred.protocol.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|err| {
                    format!(
                        "verify migrated credential {}/{}: {err}",
                        acc.username, cred.protocol
                    )
                })?;
            if secret != *cred.secret.expose_secret() || (c_enabled != 0) != cred.enabled {
                return Err(format!(
                    "credential reconciliation mismatch for {}/{}",
                    acc.username, cred.protocol
                ));
            }
        }
    }
    if exact_table_counts {
        let dest_accounts: i64 = tx
            .query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get(0))
            .map_err(|err| format!("count migrated accounts: {err}"))?;
        let dest_creds: i64 = tx
            .query_row("SELECT COUNT(*) FROM credentials", [], |r| r.get(0))
            .map_err(|err| format!("count migrated credentials: {err}"))?;
        let expected_creds: usize = accounts.iter().map(|a| a.credentials.len()).sum();
        if dest_accounts as usize != accounts.len() || dest_creds as usize != expected_creds {
            return Err("account/credential row count parity check failed".to_string());
        }
    }
    Ok(())
}

fn reconcile_daily(
    tx: &rusqlite::Transaction<'_>,
    rows: &[UsageRow],
    exact_table_totals: bool,
) -> Result<(), String> {
    for (date, user, proto, up, down, _) in rows {
        let (d_up, d_down): (i64, i64) = tx
            .query_row(
                "SELECT upload_bytes, download_bytes FROM daily_usage
                 WHERE usage_date = ?1 AND username = ?2 AND protocol = ?3",
                params![date, user, proto],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|err| format!("verify daily_usage ({date}, {user}, {proto}): {err}"))?;
        if d_up as u64 != *up || d_down as u64 != *down {
            return Err(format!(
                "daily_usage parity mismatch for ({date}, {user}, {proto})"
            ));
        }
    }
    if exact_table_totals {
        let (cnt, sum_up, sum_down): (i64, i64, i64) = tx
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0)
                 FROM daily_usage",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|err| format!("verify daily_usage totals: {err}"))?;
        let expected_up: u64 = rows.iter().map(|r| r.3).sum();
        let expected_down: u64 = rows.iter().map(|r| r.4).sum();
        if cnt as usize != rows.len()
            || sum_up as u64 != expected_up
            || sum_down as u64 != expected_down
        {
            return Err("daily_usage exact total parity check failed".to_string());
        }
    }
    Ok(())
}

fn reconcile_monthly(
    tx: &rusqlite::Transaction<'_>,
    rows: &[UsageRow],
    exact_table_totals: bool,
) -> Result<(), String> {
    for (cycle, user, proto, up, down, _) in rows {
        let (m_up, m_down): (i64, i64) = tx
            .query_row(
                "SELECT upload_bytes, download_bytes FROM monthly_usage
                 WHERE cycle_month = ?1 AND username = ?2 AND protocol = ?3",
                params![cycle, user, proto],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|err| format!("verify monthly_usage ({cycle}, {user}, {proto}): {err}"))?;
        if m_up as u64 != *up || m_down as u64 != *down {
            return Err(format!(
                "monthly_usage parity mismatch for ({cycle}, {user}, {proto})"
            ));
        }
    }
    if exact_table_totals {
        let (cnt, sum_up, sum_down): (i64, i64, i64) = tx
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0)
                 FROM monthly_usage",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|err| format!("verify monthly_usage totals: {err}"))?;
        let expected_up: u64 = rows.iter().map(|r| r.3).sum();
        let expected_down: u64 = rows.iter().map(|r| r.4).sum();
        if cnt as usize != rows.len()
            || sum_up as u64 != expected_up
            || sum_down as u64 != expected_down
        {
            return Err("monthly_usage exact total parity check failed".to_string());
        }
    }
    Ok(())
}

fn reconcile_domains(
    tx: &rusqlite::Transaction<'_>,
    rows: &[DomainRow],
    exact_table_totals: bool,
) -> Result<(), String> {
    for (date, user, proto, domain, up, down, conns, _) in rows {
        let (d_up, d_down, d_conns): (i64, i64, i64) = tx
            .query_row(
                "SELECT upload_bytes, download_bytes, connections FROM daily_domains
                 WHERE usage_date = ?1 AND username = ?2 AND protocol = ?3 AND domain = ?4",
                params![date, user, proto, domain],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|err| format!("verify daily_domains ({date}, {user}, {domain}): {err}"))?;
        if d_up as u64 != *up || d_down as u64 != *down || d_conns as u64 != *conns {
            return Err(format!(
                "daily_domains parity mismatch for ({date}, {user}, {domain})"
            ));
        }
    }
    if exact_table_totals {
        let cnt: i64 = tx
            .query_row("SELECT COUNT(*) FROM daily_domains", [], |r| r.get(0))
            .map_err(|err| format!("verify daily_domains count: {err}"))?;
        if cnt as usize != rows.len() {
            return Err("daily_domains exact row count parity check failed".to_string());
        }
    }
    Ok(())
}

type UsageRow = (String, String, String, u64, u64, String);
type DomainRow = (String, String, String, String, u64, u64, u64, String);
type LegacyTrafficSnapshot = (Vec<UsageRow>, Vec<UsageRow>, Vec<DomainRow>);

fn read_legacy_traffic_snapshot(legacy_path: &Path) -> Result<LegacyTrafficSnapshot, String> {
    let mut src = Connection::open_with_flags(legacy_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|err| format!("open legacy traffic DB {}: {err}", legacy_path.display()))?;
    src.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;")
        .map_err(|err| {
            format!(
                "configure legacy traffic DB {}: {err}",
                legacy_path.display()
            )
        })?;
    let tx = src
        .transaction()
        .map_err(|err| format!("begin legacy traffic snapshot tx: {err}"))?;

    let has_daily = table_exists(&tx, "daily_usage")?;
    let has_monthly = table_exists(&tx, "monthly_usage")?;
    let has_domains = table_exists(&tx, "daily_domain_usage")?;
    if !has_daily && !has_monthly && !has_domains {
        return Err(format!(
            "unrecognized legacy traffic database schema in {}: expected daily_usage, monthly_usage, or daily_domain_usage",
            legacy_path.display()
        ));
    }

    let daily_rows = if has_daily {
        read_daily_rows(&tx)?
    } else {
        Vec::new()
    };
    let monthly_rows = if has_monthly {
        read_monthly_rows(&tx)?
    } else {
        Vec::new()
    };
    let domain_rows = if has_domains {
        read_domain_rows(&tx)?
    } else {
        Vec::new()
    };
    Ok((daily_rows, monthly_rows, domain_rows))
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

fn read_daily_rows(conn: &Connection) -> Result<Vec<UsageRow>, String> {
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
        let item = row.map_err(|err| format!("read legacy daily_domain_usage: {err}"))?;
        if RESERVED_DOMAIN_KEYS.contains(&item.3.as_str()) {
            continue;
        }
        out.push(item);
    }
    Ok(out)
}
