use std::fs;
use std::path::Path;

use chrono::Utc;
use rusqlite::{Connection, OpenFlags, params};

use crate::config::generate_hex_secret;
use crate::telemetry::{
    TelemetryStore, ensure_distinct_telemetry_path, existing_sqlite_sidecar,
    existing_telemetry_artifact, telemetry_db_path, try_acquire_telemetry_lock,
};

use super::schema::{now_rfc3339, user_version};
use super::{
    MigrationReport, SCHEMA_VERSION, Store, assert_safe_sqlite_version, sync_file, sync_parent_dir,
};

/// Frozen `v2` schema used exclusively by `migrate_v1_to_v2` so chained `v1 -> v2 -> v3`
/// migrations remain exact and independent of `SCHEMA_V3_SQL`.
const SCHEMA_V2_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    subscription_token TEXT NOT NULL UNIQUE,
    node_policy TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    secret TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    UNIQUE(account_id, protocol)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_credentials_snell_secret
    ON credentials(secret)
    WHERE protocol = 'snell';

CREATE TABLE IF NOT EXISTS connection_checkpoints (
    node_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    domain TEXT NOT NULL,
    accounted_upload INTEGER NOT NULL,
    accounted_download INTEGER NOT NULL,
    closed INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, connection_id)
);

CREATE TABLE IF NOT EXISTS daily_usage (
    node_id TEXT NOT NULL,
    usage_date TEXT NOT NULL,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL,
    download_bytes INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, usage_date, account_id, protocol)
);

CREATE INDEX IF NOT EXISTS idx_daily_usage_user_date
    ON daily_usage (account_id, usage_date);

CREATE TABLE IF NOT EXISTS daily_domains (
    node_id TEXT NOT NULL,
    usage_date TEXT NOT NULL,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    domain TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL,
    download_bytes INTEGER NOT NULL,
    connections INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, usage_date, account_id, protocol, domain)
);

CREATE INDEX IF NOT EXISTS idx_daily_domains_user_date
    ON daily_domains (account_id, usage_date);

CREATE TABLE IF NOT EXISTS node_secrets (
    node_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    secret TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, kind)
);
"#;

/// Publish `src` at `dst` without ever overwriting an existing destination.
fn publish_no_clobber(src: &Path, dst: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        fs::hard_link(src, dst).map_err(|err| {
            format!(
                "publish telemetry {} -> {} (no-clobber): {err}",
                src.display(),
                dst.display()
            )
        })?;
        fs::remove_file(src).map_err(|err| {
            format!(
                "remove staging telemetry {} after publish: {err}",
                src.display()
            )
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if existing_telemetry_artifact(dst)?.is_some() {
            return Err(format!(
                "refusing to overwrite existing telemetry file {}",
                dst.display()
            ));
        }
        fs::rename(src, dst).map_err(|err| {
            format!(
                "publish telemetry {} -> {}: {err}",
                src.display(),
                dst.display()
            )
        })
    }
}

fn check_foreign_keys(tx: &rusqlite::Transaction<'_>) -> Result<(), String> {
    let bad = tx
        .prepare("PRAGMA foreign_key_check")
        .and_then(|mut q| q.exists([]))
        .map_err(|e| format!("foreign_key_check query failed: {e}"))?;
    if bad {
        return Err("migration foreign_key_check failed".into());
    }
    Ok(())
}

fn migrate_v1_to_v2(
    tx: &rusqlite::Transaction<'_>,
    report: &mut MigrationReport,
) -> rusqlite::Result<()> {
    tx.execute_batch(
        "ALTER TABLE daily_usage RENAME TO old_usage;
ALTER TABLE daily_domains RENAME TO old_domains;
ALTER TABLE connection_checkpoints RENAME TO old_checkpoints;
DROP INDEX idx_daily_usage_user_date;
DROP INDEX idx_daily_domains_user_date;",
    )?;
    tx.execute_batch(SCHEMA_V2_SQL)?;
    let orphan: i64 = tx.query_row(
        "SELECT COALESCE(SUM(upload_bytes+download_bytes) FILTER (WHERE a.id IS NULL), 0)
         FROM old_usage LEFT JOIN accounts a USING(username)",
        [],
        |r| r.get(0),
    )?;
    report.orphan_bytes = orphan;
    // Unmatched rows stay only in the verified pre-migration backup.
    for (old, new, key, fields) in [
        (
            "old_usage",
            "daily_usage",
            "usage_date",
            "upload_bytes,download_bytes",
        ),
        (
            "old_domains",
            "daily_domains",
            "usage_date",
            "domain,upload_bytes,download_bytes,connections",
        ),
        (
            "old_checkpoints",
            "connection_checkpoints",
            "connection_id",
            "domain,accounted_upload,accounted_download,closed",
        ),
    ] {
        let total: i64 = tx.query_row(&format!("SELECT COUNT(*) FROM {old}"), [], |r| r.get(0))?;
        let sql = format!(
            "INSERT INTO {new} (node_id, {key}, account_id, protocol, {fields}, updated_at)
             SELECT node_id, {key}, a.id, protocol, {fields}, o.updated_at
             FROM {old} o JOIN accounts a USING(username)"
        );
        let n = tx.execute(&sql, [])? as i64;
        report.orphan_rows += total - n;
        tx.execute_batch(&format!("DROP TABLE {old};"))?;
    }
    tx.execute_batch("DROP TABLE deleted_accounts;")
}

pub(super) fn verify_grouped_migration_conservation(
    src: &Connection,
    dst: &Connection,
    expected_usage_rows: i64,
    expected_domain_rows: i64,
) -> Result<(i64, i64, i64), String> {
    // 1. Key-by-key ordered streaming comparison of daily_usage.
    let mut src_u = src
        .prepare(
            "SELECT node_id, usage_date, account_id, protocol, upload_bytes, download_bytes
             FROM daily_usage
             ORDER BY node_id ASC, usage_date ASC, account_id ASC, protocol ASC",
        )
        .map_err(|e| format!("prepare verify source daily_usage: {e}"))?;
    let mut dst_u = dst
        .prepare(
            "SELECT node_id, usage_date, account_id, protocol, upload_bytes, download_bytes
             FROM daily_usage
             ORDER BY node_id ASC, usage_date ASC, account_id ASC, protocol ASC",
        )
        .map_err(|e| format!("prepare verify staging daily_usage: {e}"))?;
    let mut src_u_rows = src_u.query([]).map_err(|e| e.to_string())?;
    let mut dst_u_rows = dst_u.query([]).map_err(|e| e.to_string())?;
    let mut usage_count = 0_i64;
    let mut billable_bytes = 0_i64;
    loop {
        let s = src_u_rows.next().map_err(|e| e.to_string())?;
        let d = dst_u_rows.next().map_err(|e| e.to_string())?;
        match (s, d) {
            (None, None) => break,
            (Some(sr), Some(dr)) => {
                let sv = (
                    sr.get::<_, String>(0).map_err(|e| e.to_string())?,
                    sr.get::<_, String>(1).map_err(|e| e.to_string())?,
                    sr.get::<_, i64>(2).map_err(|e| e.to_string())?,
                    sr.get::<_, String>(3).map_err(|e| e.to_string())?,
                    sr.get::<_, i64>(4).map_err(|e| e.to_string())?,
                    sr.get::<_, i64>(5).map_err(|e| e.to_string())?,
                );
                let dv = (
                    dr.get::<_, String>(0).map_err(|e| e.to_string())?,
                    dr.get::<_, String>(1).map_err(|e| e.to_string())?,
                    dr.get::<_, i64>(2).map_err(|e| e.to_string())?,
                    dr.get::<_, String>(3).map_err(|e| e.to_string())?,
                    dr.get::<_, i64>(4).map_err(|e| e.to_string())?,
                    dr.get::<_, i64>(5).map_err(|e| e.to_string())?,
                );
                if sv != dv {
                    return Err(format!(
                        "daily_usage per-key migration mismatch: source={sv:?} staging={dv:?}"
                    ));
                }
                billable_bytes = billable_bytes.saturating_add(sv.4).saturating_add(sv.5);
                usage_count += 1;
            }
            _ => {
                return Err(
                    "daily_usage per-key migration cardinality mismatch between source and staging"
                        .into(),
                );
            }
        }
    }
    if usage_count != expected_usage_rows {
        return Err(format!(
            "daily_usage migrated row count mismatch: expected={expected_usage_rows} verified={usage_count}"
        ));
    }

    // 2. Key-by-key ordered streaming comparison of protocol-coalesced daily_domains.
    let mut src_d = src
        .prepare(
            "SELECT node_id, usage_date, account_id, domain,
                    SUM(upload_bytes), SUM(download_bytes), SUM(connections)
             FROM daily_domains
             GROUP BY node_id, usage_date, account_id, domain
             ORDER BY node_id ASC, usage_date ASC, account_id ASC, domain ASC",
        )
        .map_err(|e| format!("prepare verify source daily_domains: {e}"))?;
    let mut dst_d = dst
        .prepare(
            "SELECT node_id, usage_date, account_id, domain, upload_bytes, download_bytes, connections
             FROM daily_domains
             ORDER BY node_id ASC, usage_date ASC, account_id ASC, domain ASC",
        )
        .map_err(|e| format!("prepare verify staging daily_domains: {e}"))?;
    let mut src_d_rows = src_d.query([]).map_err(|e| e.to_string())?;
    let mut dst_d_rows = dst_d.query([]).map_err(|e| e.to_string())?;
    let mut domain_count = 0_i64;
    loop {
        let s = src_d_rows.next().map_err(|e| e.to_string())?;
        let d = dst_d_rows.next().map_err(|e| e.to_string())?;
        match (s, d) {
            (None, None) => break,
            (Some(sr), Some(dr)) => {
                let sv = (
                    sr.get::<_, String>(0).map_err(|e| e.to_string())?,
                    sr.get::<_, String>(1).map_err(|e| e.to_string())?,
                    sr.get::<_, i64>(2).map_err(|e| e.to_string())?,
                    sr.get::<_, String>(3).map_err(|e| e.to_string())?,
                    sr.get::<_, i64>(4).map_err(|e| e.to_string())?,
                    sr.get::<_, i64>(5).map_err(|e| e.to_string())?,
                    sr.get::<_, i64>(6).map_err(|e| e.to_string())?,
                );
                let dv = (
                    dr.get::<_, String>(0).map_err(|e| e.to_string())?,
                    dr.get::<_, String>(1).map_err(|e| e.to_string())?,
                    dr.get::<_, i64>(2).map_err(|e| e.to_string())?,
                    dr.get::<_, String>(3).map_err(|e| e.to_string())?,
                    dr.get::<_, i64>(4).map_err(|e| e.to_string())?,
                    dr.get::<_, i64>(5).map_err(|e| e.to_string())?,
                    dr.get::<_, i64>(6).map_err(|e| e.to_string())?,
                );
                if sv != dv {
                    return Err(format!(
                        "daily_domains per-key migration mismatch: source={sv:?} staging={dv:?}"
                    ));
                }
                domain_count += 1;
            }
            _ => {
                return Err(
                    "daily_domains per-key migration cardinality mismatch between source and staging"
                        .into(),
                );
            }
        }
    }
    if domain_count != expected_domain_rows {
        return Err(format!(
            "daily_domains migrated row count mismatch: expected={expected_domain_rows} verified={domain_count}"
        ));
    }

    Ok((usage_count, domain_count, billable_bytes))
}

fn cleanup_staging(staging: &Path) {
    let _ = fs::remove_file(staging);
    for sidecar in crate::telemetry::sqlite_sidecar_paths(staging) {
        let _ = fs::remove_file(sidecar);
    }
}

fn migrate_v2_to_v3(
    tx: &rusqlite::Transaction<'_>,
    telemetry_path: &Path,
    report: &mut MigrationReport,
) -> Result<(), String> {
    // Validate existing v2 foreign keys before dropping v2 telemetry tables.
    check_foreign_keys(tx)?;

    let discarded_checkpoints: i64 = tx
        .query_row("SELECT COUNT(*) FROM connection_checkpoints", [], |r| {
            r.get(0)
        })
        .map_err(|e| format!("count connection_checkpoints: {e}"))?;

    let staging_path = telemetry_path.with_file_name(format!(
        ".telemetry-migration-{}-{}.tmp",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    cleanup_staging(&staging_path);

    let export_result: Result<(i64, i64, i64), String> = (|| {
        let mut staging = TelemetryStore::create_staging_rollback_journal(&staging_path)?;

        let (usage_rows, domain_rows, billable_bytes) = {
            let stx = staging
                .conn_mut()
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| format!("begin staging telemetry tx: {e}"))?;

            // Stream daily_usage directly from the active source transaction (handles v1->v2->v3).
            let mut src_usage = tx
                .prepare(
                    "SELECT node_id, usage_date, account_id, protocol, upload_bytes, download_bytes, updated_at
                     FROM daily_usage",
                )
                .map_err(|e| format!("prepare read v2 daily_usage: {e}"))?;
            let mut dst_usage = stx
                .prepare(
                    "INSERT INTO daily_usage (node_id, usage_date, account_id, protocol, upload_bytes, download_bytes, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(|e| format!("prepare insert staging daily_usage: {e}"))?;
            let mut usage_iter = src_usage
                .query([])
                .map_err(|e| format!("query v2 daily_usage: {e}"))?;
            let mut usage_count = 0_i64;
            while let Some(row) = usage_iter
                .next()
                .map_err(|e| format!("read v2 daily_usage row: {e}"))?
            {
                dst_usage
                    .execute(params![
                        row.get::<_, String>(0).map_err(|e| e.to_string())?,
                        row.get::<_, String>(1).map_err(|e| e.to_string())?,
                        row.get::<_, i64>(2).map_err(|e| e.to_string())?,
                        row.get::<_, String>(3).map_err(|e| e.to_string())?,
                        row.get::<_, i64>(4).map_err(|e| e.to_string())?,
                        row.get::<_, i64>(5).map_err(|e| e.to_string())?,
                        row.get::<_, String>(6).map_err(|e| e.to_string())?,
                    ])
                    .map_err(|e| format!("insert staging daily_usage: {e}"))?;
                usage_count += 1;
            }
            drop(usage_iter);
            drop(src_usage);
            drop(dst_usage);

            // Coalesce daily_domains across unused `protocol` column.
            let mut src_domains = tx
                .prepare(
                    "SELECT node_id, usage_date, account_id, domain,
                            SUM(upload_bytes), SUM(download_bytes), SUM(connections), MAX(updated_at)
                     FROM daily_domains
                     GROUP BY node_id, usage_date, account_id, domain",
                )
                .map_err(|e| format!("prepare read v2 daily_domains: {e}"))?;
            let mut dst_domains = stx
                .prepare(
                    "INSERT INTO daily_domains (node_id, usage_date, account_id, domain, upload_bytes, download_bytes, connections, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .map_err(|e| format!("prepare insert staging daily_domains: {e}"))?;
            let mut domain_iter = src_domains
                .query([])
                .map_err(|e| format!("query v2 daily_domains: {e}"))?;
            let mut domain_count = 0_i64;
            while let Some(row) = domain_iter
                .next()
                .map_err(|e| format!("read v2 daily_domains row: {e}"))?
            {
                dst_domains
                    .execute(params![
                        row.get::<_, String>(0).map_err(|e| e.to_string())?,
                        row.get::<_, String>(1).map_err(|e| e.to_string())?,
                        row.get::<_, i64>(2).map_err(|e| e.to_string())?,
                        row.get::<_, String>(3).map_err(|e| e.to_string())?,
                        row.get::<_, i64>(4).map_err(|e| e.to_string())?,
                        row.get::<_, i64>(5).map_err(|e| e.to_string())?,
                        row.get::<_, i64>(6).map_err(|e| e.to_string())?,
                        row.get::<_, String>(7).map_err(|e| e.to_string())?,
                    ])
                    .map_err(|e| format!("insert staging daily_domains: {e}"))?;
                domain_count += 1;
            }
            drop(domain_iter);
            drop(src_domains);
            drop(dst_domains);

            stx.commit()
                .map_err(|e| format!("commit staging telemetry tx: {e}"))?;

            let (usage_rows, domain_rows, billable_bytes) = verify_grouped_migration_conservation(
                tx,
                staging.conn(),
                usage_count,
                domain_count,
            )?;

            let quick_check: String = staging
                .conn()
                .query_row("PRAGMA quick_check", [], |r| r.get(0))
                .map_err(|e| format!("staging quick_check: {e}"))?;
            if quick_check != "ok" {
                return Err(format!(
                    "staging telemetry quick_check failed: {quick_check}"
                ));
            }

            (usage_rows, domain_rows, billable_bytes)
        };

        // Ensure rollback journal is cleanly finalized and removed before syncing the standalone file.
        staging.close()?;
        if let Some(sidecar) = existing_sqlite_sidecar(&staging_path)? {
            return Err(format!(
                "staging telemetry database retained unexpected sidecar {}",
                sidecar.display()
            ));
        }
        sync_file(&staging_path)?;
        Ok((usage_rows, domain_rows, billable_bytes))
    })();

    let (usage_rows, domain_rows, billable_bytes) = match export_result {
        Ok(counts) => counts,
        Err(err) => {
            cleanup_staging(&staging_path);
            return Err(err);
        }
    };

    // Re-check destination main file + sidecars immediately before publication while still
    // holding the advisory lock.
    if let Some(existing) = existing_telemetry_artifact(telemetry_path)? {
        cleanup_staging(&staging_path);
        return Err(format!(
            "refusing to overwrite existing telemetry artifact {} at publication; stop services, move aside old {}* files, and retry",
            existing.display(),
            telemetry_path.display()
        ));
    }
    if let Err(err) = publish_no_clobber(&staging_path, telemetry_path) {
        cleanup_staging(&staging_path);
        return Err(err);
    }
    sync_parent_dir(telemetry_path)?;

    tx.execute_batch(
        "DROP INDEX IF EXISTS idx_daily_usage_user_date;
DROP INDEX IF EXISTS idx_daily_domains_user_date;
DROP TABLE daily_usage;
DROP TABLE daily_domains;
DROP TABLE connection_checkpoints;",
    )
    .map_err(|e| format!("drop legacy telemetry tables from sbm.db: {e}"))?;

    report.telemetry_db = Some(telemetry_path.to_path_buf());
    report.migrated_rows = usage_rows + domain_rows;
    report.discarded_checkpoints = discarded_checkpoints;
    report.migrated_bytes = billable_bytes;
    Ok(())
}

pub(super) fn migrate_v3_to_v4(tx: &Connection) -> Result<(), String> {
    tx.execute_batch("
        ALTER TABLE accounts ADD COLUMN privileged INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE accounts ADD COLUMN monthly_quota_bytes INTEGER CHECK (monthly_quota_bytes IS NULL OR monthly_quota_bytes > 0);
        CREATE TABLE node_quota_overrides (
            node_id TEXT PRIMARY KEY, timezone TEXT NOT NULL, billing_day INTEGER NOT NULL,
            cycle_start TEXT NOT NULL, cycle_end TEXT NOT NULL,
            mode TEXT NOT NULL CHECK (mode IN ('protect', 'allow')), updated_at TEXT NOT NULL
        );
        CREATE TABLE database_identity (id INTEGER PRIMARY KEY CHECK (id = 1), identity TEXT NOT NULL);
    ").map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO database_identity VALUES (1, ?1)",
        [generate_hex_secret(16)?],
    )
    .map_err(|e| format!("initialize database identity: {e}"))?;
    Ok(())
}

pub(super) fn migrate_v4_to_v5(tx: &Connection) -> Result<(), String> {
    tx.execute_batch("
        ALTER TABLE node_quota_overrides ADD COLUMN expires_at_unix INTEGER
            CHECK (expires_at_unix IS NULL OR expires_at_unix > 0);
        CREATE TABLE authorization_generation (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            generation INTEGER NOT NULL CHECK (generation >= 1),
            updated_at TEXT NOT NULL
        );
        CREATE TABLE node_provider_observations (
            node_id TEXT PRIMARY KEY,
            used_bytes INTEGER NOT NULL CHECK (used_bytes >= 0),
            plan_total_bytes INTEGER NOT NULL CHECK (plan_total_bytes > 0),
            next_reset_unix INTEGER NOT NULL CHECK (next_reset_unix > 0),
            provider_suspended INTEGER CHECK (provider_suspended IS NULL OR provider_suspended IN (0, 1)),
            observed_at_unix INTEGER NOT NULL CHECK (observed_at_unix > 0),
            observation_generation INTEGER NOT NULL CHECK (observation_generation >= 1)
        );
        CREATE TABLE node_enforcement_receipts (
            node_id TEXT PRIMARY KEY,
            applied_generation INTEGER NOT NULL CHECK (applied_generation >= 0),
            roster_digest TEXT NOT NULL,
            verification_level TEXT NOT NULL,
            verified_at_unix INTEGER NOT NULL CHECK (verified_at_unix > 0)
        );
    ").map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO authorization_generation VALUES (1, 1, ?1)",
        [now_rfc3339()],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

impl Store {
    pub fn migrate_file(path: &Path) -> Result<MigrationReport, String> {
        Self::check_service_user(path)?;
        // Pure read-only no-op fast path for an already-current schema (never contends on WAL writer).
        let current_status = Self::status(path)?;
        if current_status.user_version == SCHEMA_VERSION {
            return Ok(MigrationReport::default());
        }
        if !(1..SCHEMA_VERSION).contains(&current_status.user_version) {
            return Err(format!(
                "unsupported migration from sbm.db version {}",
                current_status.user_version
            ));
        }

        let telemetry_path = telemetry_db_path(path);
        ensure_distinct_telemetry_path(path, &telemetry_path)?;

        let open = || {
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(|e| format!("open existing database: {e}"))
        };
        let mut conn = open()?;
        assert_safe_sqlite_version(&conn)?;
        conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")
            .map_err(|e| e.to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("begin migration: {e}"))?;
        let mut version = user_version(&tx)?;
        let mut report = MigrationReport::default();
        if version == SCHEMA_VERSION {
            return Ok(report);
        }
        if !(1..SCHEMA_VERSION).contains(&version) {
            return Err(format!(
                "unsupported migration from sbm.db version {version}"
            ));
        }

        let _telemetry_lock = try_acquire_telemetry_lock(&telemetry_path)?.ok_or_else(|| {
            format!(
                "telemetry lock for {} is held by another process; stop sbm.service before running sbm db migrate",
                telemetry_path.display()
            )
        })?;
        if version < 3
            && let Some(existing) = existing_telemetry_artifact(&telemetry_path)?
        {
            return Err(format!(
                "refusing to overwrite existing telemetry artifact {} during migration; stop services, inspect or move aside old telemetry files ({}*), and retry sbm db migrate",
                existing.display(),
                telemetry_path.display()
            ));
        }

        // Hold the writer reservation across VACUUM INTO on a second connection.
        let backup = path.with_file_name("backups").join(format!(
            "sbm-migration-v{version}-to-v{SCHEMA_VERSION}-{}.db",
            Utc::now().format("%Y%m%dT%H%M%S%.9fZ")
        ));
        Self::from_connection(open()?).hot_backup_to(&backup, None)?;
        let saved = Connection::open_with_flags(&backup, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("open backup: {e}"))?;
        if !backup.is_file()
            || fs::metadata(&backup).map_err(|e| e.to_string())?.len() == 0
            || user_version(&saved)? != version
            || saved
                .query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?
                != "ok"
        {
            return Err("invalid pre-migration backup".into());
        }
        drop(saved);
        report.backup = Some(backup);

        let splitting = version < 3;
        let migrate = || -> Result<(), String> {
            while version < SCHEMA_VERSION {
                match version {
                    1 => migrate_v1_to_v2(&tx, &mut report)
                        .map_err(|e| format!("migrate v1 to v2: {e}"))?,
                    2 => migrate_v2_to_v3(&tx, &telemetry_path, &mut report)
                        .map_err(|e| format!("migrate v2 to v3: {e}"))?,
                    3 => migrate_v3_to_v4(&tx).map_err(|e| format!("migrate v3 to v4: {e}"))?,
                    4 => migrate_v4_to_v5(&tx).map_err(|e| format!("migrate v4 to v5: {e}"))?,
                    _ => return Err(format!("no migration from version {version}")),
                }
                check_foreign_keys(&tx)?;
                version += 1;
                tx.pragma_update(None, "user_version", version)
                    .map_err(|e| e.to_string())?;
            }
            tx.commit().map_err(|e| format!("commit migration: {e}"))
        };
        migrate().map_err(|err| {
            if !splitting {
                return err;
            }
            format!(
                "{err}; keep services stopped, check sbm db status; if still below v3, \
                 inspect and move aside any published {}* before retrying sbm db migrate",
                telemetry_path.display()
            )
        })?;
        Ok(report)
    }
}
