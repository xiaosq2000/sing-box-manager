//! Single-writer SQLite WAL telemetry store (`telemetry.db`) with additive-only DDL,
//! pure date-TTL batched pruning, and pre-aggregation active-account filtering.
//!
//! Architectural boundary:
//! - Strictly separated from `sbm.db` (credentials/identity).
//! - Owned by `sbm serve` as the sole OS writer process; CLI and portal readers open read-only
//!   and treat a missing file as empty telemetry.
//! - Uses additive-only `CREATE TABLE IF NOT EXISTS` DDL so future releases never require a
//!   `deploy --migrate` maintenance window or block rollbacks.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use rusqlite::{Connection, OpenFlags, params};
use sbm_model::{DailyTrafficPoint, DomainTrafficRow, ENVELOPE_VERSION, NodeUsageSummary, Usage};
use serde::Serialize;

use crate::config::ServerSettings;
use crate::store::{Store, assert_safe_sqlite_version};
use crate::time::{BillingCycle, billing_cycle_for_date, local_date, trailing_dates};

/// Inclusive calendar-day retention window for `daily_domains` (`[today - 89, today]`).
pub const DOMAIN_RETENTION_DAYS: usize = 90;

/// Maximum rows deleted per short pruning transaction.
pub const PRUNE_BATCH_SIZE: i64 = 5_000;

/// Defensive upper bound applied to CLI/API `--limit` values before converting to SQLite `i64`.
pub const MAX_QUERY_LIMIT: usize = 10_000;

const TELEMETRY_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS daily_usage (
    node_id TEXT NOT NULL,
    usage_date TEXT NOT NULL,
    account_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL,
    download_bytes INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, usage_date, account_id, protocol)
);

CREATE INDEX IF NOT EXISTS idx_daily_usage_account_date
    ON daily_usage (account_id, usage_date);

CREATE TABLE IF NOT EXISTS daily_domains (
    node_id TEXT NOT NULL,
    usage_date TEXT NOT NULL,
    account_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL,
    download_bytes INTEGER NOT NULL,
    connections INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, usage_date, account_id, domain)
);

CREATE INDEX IF NOT EXISTS idx_daily_domains_date
    ON daily_domains (usage_date);

CREATE INDEX IF NOT EXISTS idx_daily_domains_account_date
    ON daily_domains (account_id, usage_date);
"#;

/// Derive the canonical sibling telemetry database path from the credentials `database_path`.
///
/// - `.../sbm.db` -> `.../telemetry.db`
/// - `.../<other>` -> `.../<other>.telemetry.db` (collision-free across distinct extensions)
pub fn telemetry_db_path(database_path: &Path) -> PathBuf {
    let Some(name) = database_path.file_name() else {
        return database_path.with_file_name("telemetry.db");
    };
    if name == "sbm.db" {
        return database_path.with_file_name("telemetry.db");
    }
    let mut derived = OsString::from(name);
    derived.push(".telemetry.db");
    database_path.with_file_name(derived)
}

/// Stable sibling advisory lock path guarding the single OS telemetry writer and migration publish.
///
/// The inode is intentionally never unlinked while held so two processes cannot lock distinct
/// inodes at the same path.
pub fn telemetry_lock_path(telemetry_path: &Path) -> PathBuf {
    let mut name = telemetry_path
        .file_name()
        .map(OsString::from)
        .unwrap_or_else(|| OsString::from("telemetry.db"));
    name.push(".lock");
    telemetry_path.with_file_name(name)
}

/// Reject symlinks at `telemetry_path` so a symlinked telemetry file can never redirect
/// additive telemetry DDL onto `sbm.db` or another unrelated file.
pub(crate) fn reject_telemetry_symlink(telemetry_path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(telemetry_path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to use symlinked telemetry path {}",
            telemetry_path.display()
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "inspect telemetry path {}: {err}",
            telemetry_path.display()
        )),
    }
}

/// Reject any alias where `credentials_path` and `telemetry_path` refer to the same file
/// (via path equality, symlink resolution, or Unix hard link inode identity), without failing
/// when `telemetry_path` is absent or an unrelated dangling symlink.
pub(crate) fn ensure_not_same_file(
    credentials_path: &Path,
    telemetry_path: &Path,
) -> Result<(), String> {
    if credentials_path == telemetry_path {
        return Err(format!(
            "telemetry path {} must not equal credentials database path",
            telemetry_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(cred_meta), Ok(tel_meta)) =
            (fs::metadata(credentials_path), fs::metadata(telemetry_path))
            && cred_meta.dev() == tel_meta.dev()
            && cred_meta.ino() == tel_meta.ino()
        {
            return Err(format!(
                "telemetry path {} resolves to credentials database {}",
                telemetry_path.display(),
                credentials_path.display()
            ));
        }
    }
    if let (Ok(cred_canon), Ok(tel_canon)) = (
        fs::canonicalize(credentials_path),
        fs::canonicalize(telemetry_path),
    ) && cred_canon == tel_canon
    {
        return Err(format!(
            "telemetry path {} resolves to credentials database {}",
            telemetry_path.display(),
            credentials_path.display()
        ));
    }
    Ok(())
}

/// Reject symlinks at `telemetry_path` and any alias where `telemetry_path` resolves to `credentials_path`.
pub(crate) fn ensure_distinct_telemetry_path(
    credentials_path: &Path,
    telemetry_path: &Path,
) -> Result<(), String> {
    reject_telemetry_symlink(telemetry_path)?;
    ensure_not_same_file(credentials_path, telemetry_path)
}

/// Sidecar paths associated with a SQLite database file (`-wal`, `-shm`, `-journal`).
pub fn sqlite_sidecar_paths(db_path: &Path) -> [PathBuf; 3] {
    let append = |suffix: &str| {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        PathBuf::from(os)
    };
    [append("-wal"), append("-shm"), append("-journal")]
}

/// Check strictly whether any SQLite sidecar (`-wal`, `-shm`, `-journal`) exists for `db_path`,
/// propagating metadata/permission errors instead of conflating them with absence.
pub(crate) fn existing_sqlite_sidecar(db_path: &Path) -> Result<Option<PathBuf>, String> {
    for candidate in sqlite_sidecar_paths(db_path) {
        match fs::symlink_metadata(&candidate) {
            Ok(_) => return Ok(Some(candidate)),
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "inspect sqlite sidecar {}: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Ok(None)
}

/// Return the first existing artifact among `telemetry_path` and its SQLite sidecars,
/// propagating genuine metadata/permission errors instead of conflating them with absence.
pub fn existing_telemetry_artifact(telemetry_path: &Path) -> Result<Option<PathBuf>, String> {
    for candidate in
        std::iter::once(telemetry_path.to_path_buf()).chain(sqlite_sidecar_paths(telemetry_path))
    {
        match fs::symlink_metadata(&candidate) {
            Ok(_) => return Ok(Some(candidate)),
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "inspect telemetry artifact {}: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Ok(None)
}

/// Non-blockingly try to acquire the single-writer advisory lock for `telemetry_path`.
///
/// Returns:
/// - `Ok(Some(file))`: lock acquired and held until `file` is dropped.
/// - `Ok(None)`: another process currently holds the lock (`WouldBlock`).
/// - `Err(msg)`: genuine filesystem or permission error.
pub fn try_acquire_telemetry_lock(telemetry_path: &Path) -> Result<Option<File>, String> {
    Store::check_service_user(telemetry_path)?;
    let lock_path = telemetry_lock_path(telemetry_path);
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create telemetry lock dir {}: {err}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock = opts
        .open(&lock_path)
        .map_err(|err| format!("open telemetry lock {}: {err}", lock_path.display()))?;
    match lock.try_lock() {
        Ok(()) => Ok(Some(lock)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(err) => Err(format!(
            "acquire telemetry lock {}: {err}",
            lock_path.display()
        )),
    }
}

/// First inclusive calendar date retained in `daily_domains` relative to `today`.
pub fn domain_retention_start(today: NaiveDate) -> NaiveDate {
    today - ChronoDuration::days((DOMAIN_RETENTION_DAYS - 1) as i64)
}

/// Intersect a requested `[start, end]` date range with the inclusive 90-day domain retention
/// window `[today - 89, today]`.
///
/// Returns `(effective_range, truncated_by_retention)`.
pub fn intersect_domain_window(
    start: NaiveDate,
    end: NaiveDate,
    today: NaiveDate,
) -> (Option<(NaiveDate, NaiveDate)>, bool) {
    let cutoff = domain_retention_start(today);
    let truncated = start < cutoff;
    let effective_start = start.max(cutoff);
    let effective_end = end.min(today);
    if effective_start > effective_end {
        (None, truncated)
    } else {
        (Some((effective_start, effective_end)), truncated)
    }
}

/// Cap a query row limit before converting to SQLite `i64`.
pub fn clamp_query_limit(limit: usize) -> usize {
    limit.min(MAX_QUERY_LIMIT)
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

/// Commit outcome classification for additive `daily_usage` writes.
///
/// Only `RetryablePreCommit` guarantees rollback and is safe to re-merge for retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsageCommitError {
    RetryablePreCommit(String),
    UncertainOrPermanent(String),
}

impl UsageCommitError {
    fn before_commit(context: &str, err: rusqlite::Error) -> Self {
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

/// Aggregated billing-cycle traffic totals for one active user (operator CLI summary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserCycleTotals {
    pub username: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub by_protocol: BTreeMap<String, u64>,
}

/// Single-writer SQLite WAL handle for `telemetry.db`.
pub struct TelemetryStore {
    conn: Connection,
}

impl TelemetryStore {
    /// Open or create `telemetry.db` in WAL mode with additive-only DDL (`0600` on Unix).
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::open_for_writer_with_busy_timeout(path, 5_000).map_err(|err| err.to_string())
    }

    /// Open `telemetry.db` for the single writer with a bounded `busy_timeout`, preserving the
    /// distinction between transient SQLite lock conflicts (`RetryablePreCommit`) and permanent
    /// open/schema/permission errors.
    pub(crate) fn open_for_writer_with_busy_timeout(
        path: &Path,
        busy_timeout_ms: u64,
    ) -> Result<Self, UsageCommitError> {
        Store::check_service_user(path).map_err(UsageCommitError::UncertainOrPermanent)?;
        reject_telemetry_symlink(path).map_err(UsageCommitError::UncertainOrPermanent)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                UsageCommitError::UncertainOrPermanent(format!(
                    "create telemetry DB dir {}: {err}",
                    parent.display()
                ))
            })?;
        }
        // Privately create initially absent files with mode 0600 from the outset.
        let mut create_opts = OpenOptions::new();
        create_opts.create_new(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            create_opts.mode(0o600);
        }
        match create_opts.open(path) {
            Ok(file) => drop(file),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                reject_telemetry_symlink(path).map_err(UsageCommitError::UncertainOrPermanent)?;
            }
            Err(err) => {
                return Err(UsageCommitError::UncertainOrPermanent(format!(
                    "create telemetry sqlite {}: {err}",
                    path.display()
                )));
            }
        }

        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|err| UsageCommitError::before_commit("open telemetry sqlite", err))?;
        assert_safe_sqlite_version(&conn).map_err(UsageCommitError::UncertainOrPermanent)?;
        conn.busy_timeout(Duration::from_millis(busy_timeout_ms))
            .map_err(|err| {
                UsageCommitError::before_commit("configure telemetry busy_timeout", err)
            })?;
        let _: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
            .map_err(|err| UsageCommitError::before_commit("enable telemetry WAL", err))?;
        conn.execute_batch(TELEMETRY_SCHEMA_SQL)
            .map_err(|err| UsageCommitError::before_commit("initialize telemetry schema", err))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|err| {
                UsageCommitError::UncertainOrPermanent(format!(
                    "chmod 0600 {}: {err}",
                    path.display()
                ))
            })?;
        }
        Ok(Self { conn })
    }

    /// Create a brand-new private `0600` rollback-journal SQLite database for crash-consistent
    /// migration staging. Closing this connection yields a standalone single-file SQLite image
    /// with zero `-wal` dependency.
    pub(crate) fn create_staging_rollback_journal(path: &Path) -> Result<Self, String> {
        Store::check_service_user(path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("create staging dir {}: {err}", parent.display()))?;
        }
        let mut opts = OpenOptions::new();
        opts.create_new(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(path)
            .map_err(|err| format!("create staging telemetry file {}: {err}", path.display()))?;
        drop(file);

        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|err| format!("open staging telemetry {}: {err}", path.display()))?;
        assert_safe_sqlite_version(&conn)?;
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;",
        )
        .map_err(|err| format!("configure staging telemetry pragmas: {err}"))?;
        conn.execute_batch(TELEMETRY_SCHEMA_SQL)
            .map_err(|err| format!("initialize staging telemetry schema: {err}"))?;
        Ok(Self { conn })
    }

    /// Open `telemetry.db` strictly read-only, returning `Ok(None)` when the file is confirmed
    /// absent (`NotFound`) and `Err(_)` on real permission/I/O/corruption errors.
    pub fn open_read_only(path: &Path) -> Result<Option<Self>, String> {
        Store::check_service_user(path)?;
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to open symlinked telemetry path {}",
                    path.display()
                ));
            }
            Ok(meta) => {
                if !meta.is_file() {
                    return Err(format!(
                        "telemetry path is not a regular file: {}",
                        path.display()
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(format!(
                    "inspect telemetry database {}: {err}",
                    path.display()
                ));
            }
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|err| format!("open telemetry sqlite read-only {}: {err}", path.display()))?;
        assert_safe_sqlite_version(&conn)?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 500; PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;",
        )
        .map_err(|err| format!("configure read-only telemetry pragmas: {err}"))?;
        Ok(Some(Self { conn }))
    }

    /// Open an in-memory telemetry database for isolated unit tests.
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|err| format!("open memory telemetry sqlite: {err}"))?;
        assert_safe_sqlite_version(&conn)?;
        conn.execute_batch(TELEMETRY_SCHEMA_SQL)
            .map_err(|err| format!("initialize memory telemetry schema: {err}"))?;
        Ok(Self { conn })
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub(crate) fn close(self) -> Result<(), String> {
        self.conn
            .close()
            .map_err(|(_, err)| format!("close telemetry sqlite: {err}"))
    }

    /// Execute related telemetry reads within one consistent SQLite `DEFERRED` snapshot.
    pub fn read_snapshot<T>(
        &self,
        read: impl FnOnce(&Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|err| format!("begin telemetry read snapshot: {err}"))?;
        let result = read(self)?;
        tx.commit()
            .map_err(|err| format!("finish telemetry read snapshot: {err}"))?;
        Ok(result)
    }

    /// Override `busy_timeout` for writer flush budgets.
    pub fn set_busy_timeout(&self, timeout: Duration) -> Result<(), String> {
        self.conn
            .busy_timeout(timeout)
            .map_err(|err| format!("set telemetry busy timeout: {err}"))
    }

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
                    "INSERT INTO daily_usage (node_id, usage_date, account_id, protocol, upload_bytes, download_bytes, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(node_id, usage_date, account_id, protocol) DO UPDATE SET
                       upload_bytes = upload_bytes + excluded.upload_bytes,
                       download_bytes = download_bytes + excluded.download_bytes,
                       updated_at = excluded.updated_at",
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
                    delta.upload_bytes as i64,
                    delta.download_bytes as i64,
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
                    "INSERT INTO daily_domains (node_id, usage_date, account_id, domain, upload_bytes, download_bytes, connections, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(node_id, usage_date, account_id, domain) DO UPDATE SET
                       upload_bytes = upload_bytes + excluded.upload_bytes,
                       download_bytes = download_bytes + excluded.download_bytes,
                       connections = connections + excluded.connections,
                       updated_at = excluded.updated_at",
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
                    delta.upload_bytes as i64,
                    delta.download_bytes as i64,
                    delta.connections as i64,
                    recorded_at,
                ])
                .map_err(|err| format!("upsert daily_domains: {err}"))?;
            }
        }

        tx.commit()
            .map_err(|err| format!("commit daily_domains: {err}"))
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

    /// Build a valid zero `Usage` response for confirmed-absent telemetry.
    pub fn empty_usage(settings: &ServerSettings, now_utc: DateTime<Utc>) -> Result<Usage, String> {
        let today = local_date(now_utc, &settings.traffic_stats.timezone)?;
        let cycle = billing_cycle_for_date(today, settings.traffic_stats.billing_day);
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
            plan_total_bytes: settings.traffic_stats.plan_total_bytes,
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
        let account_id = account_id.into();
        let today = local_date(now_utc, &settings.traffic_stats.timezone)?;
        let cycle = billing_cycle_for_date(today, settings.traffic_stats.billing_day);

        let mut stmt = self
            .conn
            .prepare(
                "SELECT node_id, COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0), MAX(daily_usage.updated_at)
                 FROM daily_usage
                 WHERE account_id = ?1 AND usage_date >= ?2 AND usage_date <= ?3
                 GROUP BY node_id
                 ORDER BY node_id ASC",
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

        for row in rows {
            let (node_id, up, down, updated) =
                row.map_err(|err| format!("read user_usage row {account_id:?}: {err}"))?;
            let total = up.saturating_add(down);
            let multiplier = settings
                .node(&node_id)
                .map(|n| n.billing_multiplier)
                .filter(|m| m.is_finite() && *m > 0.0)
                .unwrap_or(1.0);
            let node_billed = ((total as f64) * multiplier).round() as u64;
            upload_bytes = upload_bytes.saturating_add(up);
            download_bytes = download_bytes.saturating_add(down);
            billed_bytes = billed_bytes.saturating_add(node_billed);
            if let Some(ts) = updated
                && latest_updated.as_ref().is_none_or(|cur| ts > *cur)
            {
                latest_updated = Some(ts);
            }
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
            plan_total_bytes: settings.traffic_stats.plan_total_bytes,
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
        let account_id = account_id.into();
        let dates = trailing_dates(today, days);
        let Some(first) = dates.first() else {
            return Ok(Vec::new());
        };
        let mut stmt = self
            .conn
            .prepare(
                "SELECT usage_date, SUM(upload_bytes), SUM(download_bytes)
                 FROM daily_usage
                 WHERE account_id = ?1 AND usage_date >= ?2 AND usage_date <= ?3
                 GROUP BY usage_date",
            )
            .map_err(|err| format!("prepare user_daily_series: {err}"))?;
        let rows = stmt
            .query_map(
                params![account_id, first.to_string(), today.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, i64>(2)?.max(0) as u64,
                    ))
                },
            )
            .map_err(|err| format!("query user_daily_series: {err}"))?;

        let mut by_date: HashMap<String, (u64, u64)> = HashMap::new();
        for item in rows {
            let (date, up, down) = item.map_err(|err| format!("read daily series row: {err}"))?;
            by_date.insert(date, (up, down));
        }

        Ok(dates
            .into_iter()
            .map(|d| {
                let key = d.to_string();
                let (upload_bytes, download_bytes) = by_date.get(&key).copied().unwrap_or((0, 0));
                DailyTrafficPoint {
                    date: key,
                    upload_bytes,
                    download_bytes,
                }
            })
            .collect())
    }

    /// Return top domains for `account_id` within `[start, end]`, capped to [`MAX_QUERY_LIMIT`].
    pub fn user_top_domains_by_id(
        &self,
        account_id: impl Into<Option<i64>>,
        start: NaiveDate,
        end: NaiveDate,
        limit: usize,
    ) -> Result<Vec<DomainTrafficRow>, String> {
        let account_id = account_id.into();
        let capped = clamp_query_limit(limit);
        if account_id.is_none() || start > end || capped == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT domain, SUM(upload_bytes), SUM(download_bytes), SUM(connections)
                 FROM daily_domains
                 WHERE account_id = ?1 AND usage_date >= ?2 AND usage_date <= ?3
                 GROUP BY domain
                 ORDER BY (SUM(upload_bytes) + SUM(download_bytes)) DESC, domain ASC
                 LIMIT ?4",
            )
            .map_err(|err| format!("prepare user_top_domains: {err}"))?;
        let rows = stmt
            .query_map(
                params![
                    account_id,
                    start.to_string(),
                    end.to_string(),
                    capped as i64
                ],
                |r| {
                    Ok(DomainTrafficRow {
                        domain: r.get(0)?,
                        upload_bytes: r.get::<_, i64>(1)?.max(0) as u64,
                        download_bytes: r.get::<_, i64>(2)?.max(0) as u64,
                        connections: r.get::<_, i64>(3)?.max(0) as u64,
                    })
                },
            )
            .map_err(|err| format!("query user_top_domains: {err}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("read domain row: {err}"))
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
        let mut rows = stmt
            .query(params![start.to_string(), end.to_string()])
            .map_err(|err| format!("query operator_top_domains: {err}"))?;

        let mut by_domain: HashMap<String, DomainTrafficRow> = HashMap::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| format!("read global domain row: {err}"))?
        {
            let account_id: i64 = row
                .get(0)
                .map_err(|err| format!("read domain account_id: {err}"))?;
            if !active_accounts.contains_key(&account_id) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_db_path_is_collision_free() {
        assert_eq!(
            telemetry_db_path(Path::new("/var/lib/sing-box-manager/sbm.db")),
            PathBuf::from("/var/lib/sing-box-manager/telemetry.db")
        );
        assert_eq!(
            telemetry_db_path(Path::new("/tmp/foo.db")),
            PathBuf::from("/tmp/foo.db.telemetry.db")
        );
        assert_eq!(
            telemetry_db_path(Path::new("/tmp/foo.sqlite")),
            PathBuf::from("/tmp/foo.sqlite.telemetry.db")
        );
        assert_ne!(
            telemetry_db_path(Path::new("/tmp/foo.db")),
            telemetry_db_path(Path::new("/tmp/foo.sqlite"))
        );
    }

    #[test]
    fn global_domains_filter_deleted_accounts_before_grouping_and_limit() {
        let mut telemetry = TelemetryStore::open_in_memory().unwrap();
        let day = NaiveDate::from_ymd_opt(2026, 12, 20).unwrap();
        telemetry
            .apply_domain_deltas(
                &[
                    DomainRowDelta {
                        node_id: "main".into(),
                        usage_date: day,
                        account_id: 99, // deleted account
                        domain: "gone.example".into(),
                        upload_bytes: 500,
                        download_bytes: 500,
                        connections: 3,
                    },
                    DomainRowDelta {
                        node_id: "main".into(),
                        usage_date: day,
                        account_id: 99, // deleted account on shared domain
                        domain: "shared.example".into(),
                        upload_bytes: 20,
                        download_bytes: 3,
                        connections: 2,
                    },
                    DomainRowDelta {
                        node_id: "main".into(),
                        usage_date: day,
                        account_id: 1, // active account
                        domain: "shared.example".into(),
                        upload_bytes: 4,
                        download_bytes: 6,
                        connections: 1,
                    },
                ],
                "2026-12-20T00:00:00Z",
            )
            .unwrap();

        let active = HashMap::from([(1_i64, "alice".to_string())]);
        let rows = telemetry
            .operator_top_domains(&active, day, day, 1)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].domain, "shared.example");
        assert_eq!(rows[0].upload_bytes, 4);
        assert_eq!(rows[0].download_bytes, 6);
        assert_eq!(rows[0].connections, 1);
    }

    #[test]
    fn deleted_account_overflow_rows_never_break_active_summary_or_domains() {
        let telemetry = TelemetryStore::open_in_memory().unwrap();
        let day1 = NaiveDate::from_ymd_opt(2026, 12, 20).unwrap();
        let day2 = NaiveDate::from_ymd_opt(2026, 12, 21).unwrap();
        // Deleted account 99 has two i64::MAX rows whose SQL SUM() would overflow signed 64-bit int.
        telemetry
            .conn()
            .execute_batch(&format!(
                "INSERT INTO daily_usage VALUES
                    ('main', '{day1}', 99, 'trojan', {max}, {max}, 't'),
                    ('main', '{day2}', 99, 'trojan', {max}, {max}, 't'),
                    ('main', '{day1}', 1, 'trojan', 100, 200, 't');
                 INSERT INTO daily_domains VALUES
                    ('main', '{day1}', 99, 'overflow.example', {max}, {max}, {max}, 't'),
                    ('main', '{day2}', 99, 'overflow.example', {max}, {max}, {max}, 't'),
                    ('main', '{day1}', 1, 'live.example', 100, 200, 2, 't');",
                max = i64::MAX,
            ))
            .unwrap();

        let active = HashMap::from([(1_i64, "alice".to_string())]);
        let summary = telemetry
            .operator_traffic_summary(&active, day1, day2)
            .unwrap();
        assert_eq!(summary.len(), 1);
        assert_eq!(
            (summary[0].username.as_str(), summary[0].total_bytes),
            ("alice", 300)
        );

        let domains = telemetry
            .operator_top_domains(&active, day1, day2, 10)
            .unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(
            (domains[0].domain.as_str(), domains[0].total_bytes()),
            ("live.example", 300)
        );
    }

    #[test]
    fn batched_domain_pruning_clears_over_5000_expired_rows_and_preserves_cutoff() {
        let mut telemetry = TelemetryStore::open_in_memory().unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
        let cutoff = domain_retention_start(today); // inclusive: today - 89
        let expired = cutoff - ChronoDuration::days(1);

        let mut deltas = Vec::with_capacity(5_050);
        for i in 0..5_010 {
            deltas.push(DomainRowDelta {
                node_id: "main".into(),
                usage_date: expired,
                account_id: 1,
                domain: format!("old-{i}.example"),
                upload_bytes: 1,
                download_bytes: 1,
                connections: 1,
            });
        }
        deltas.push(DomainRowDelta {
            node_id: "main".into(),
            usage_date: cutoff,
            account_id: 1,
            domain: "edge-keep.example".into(),
            upload_bytes: 10,
            download_bytes: 20,
            connections: 1,
        });
        deltas.push(DomainRowDelta {
            node_id: "main".into(),
            usage_date: today,
            account_id: 1,
            domain: "today.example".into(),
            upload_bytes: 30,
            download_bytes: 40,
            connections: 2,
        });
        telemetry
            .apply_domain_deltas(&deltas, "2026-12-23T00:00:00Z")
            .unwrap();

        let (deleted, backlog) = telemetry
            .prune_expired_domains(today, PRUNE_BATCH_SIZE, 10)
            .unwrap();
        assert_eq!(deleted, 5_010);
        assert!(!backlog);

        let active = HashMap::from([(1_i64, "alice".to_string())]);
        let kept = telemetry
            .operator_top_domains(&active, expired, today, 10)
            .unwrap();
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].domain, "today.example");
        assert_eq!(kept[1].domain, "edge-keep.example");
    }

    #[test]
    fn open_read_only_returns_none_for_missing_file_and_errors_for_directory() {
        let dir = std::env::temp_dir().join(format!(
            "sbm-telemetry-ro-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        assert!(
            TelemetryStore::open_read_only(&dir.join("telemetry.db"))
                .unwrap()
                .is_none()
        );
        // A directory at the target path is a real error, not absence.
        assert!(TelemetryStore::open_read_only(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn intersect_domain_window_reports_truncation_and_empty_expired_cycles() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
        let cutoff = domain_retention_start(today);

        // Fully inside 90d window
        let (win, trunc) = intersect_domain_window(cutoff, today, today);
        assert_eq!(win, Some((cutoff, today)));
        assert!(!trunc);

        // Partially older than cutoff
        let old_start = cutoff - ChronoDuration::days(10);
        let (win, trunc) = intersect_domain_window(old_start, today, today);
        assert_eq!(win, Some((cutoff, today)));
        assert!(trunc);

        // Completely expired
        let old_end = cutoff - ChronoDuration::days(1);
        let (win, trunc) = intersect_domain_window(old_start, old_end, today);
        assert_eq!(win, None);
        assert!(trunc);
    }
}
