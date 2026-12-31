//! Single-writer SQLite WAL telemetry store (`telemetry.db`) with additive-only DDL,
//! pure date-TTL batched pruning, and pre-aggregation active-account filtering.
//!
//! Architectural boundary:
//! - Strictly separated from `sbm.db` (credentials/identity).
//! - Owned by `sbm serve` as the sole OS writer process; CLI and portal readers open read-only
//!   and treat a missing file as empty telemetry.
//! - Uses additive-only `CREATE TABLE IF NOT EXISTS` DDL so future releases never require a
//!   `deploy --migrate` maintenance window or block rollbacks.

mod clients;
mod queries;
mod sources;
mod writer;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use rusqlite::{Connection, OpenFlags, params};

use crate::store::{Store, assert_safe_sqlite_version};

pub use clients::{
    AccountClientsSummary, CLIENT_RETENTION_DAYS, CLIENTS_SCHEMA_VERSION, ClassifiedClient,
    ClientEndpointRecord, ClientKey, ClientObservation, ClientObserver, ClientRouteKind,
    ClientsCoverage, ClientsDistribution, ClientsReport, ClientsStatus, MAX_PENDING_CLIENT_KEYS,
    classify_client_request, client_retention_cutoff,
};
pub use queries::{
    NodeCycleUsage, PortalCycleSummary, PortalUserCycleTotals, UserCycleTotals,
    billed_bytes_for_raw,
};
pub use sources::{
    SourceIpAggregate, SourcesReport, SourcesStatus, UserSourceSummary, parse_canonical_ip,
    parse_ip_destination, redact_destination, redact_ip, redact_prefix_from_ip, redact_prefix_str,
    source_ip_prefix,
};
pub use writer::{DomainRowDelta, SourceIpRowDelta, UsageCommitError, UsageRowDelta};

/// Inclusive calendar-day retention window for `daily_domains` (`[today - 89, today]`).
pub const DOMAIN_RETENTION_DAYS: usize = 90;

/// Inclusive calendar-day retention window for `daily_source_ips` (`[today - 6, today]`).
pub const SOURCE_IP_RETENTION_DAYS: usize = 7;

/// Schema version for top-level `sbm traffic sources --json` output.
pub const SOURCES_SCHEMA_VERSION: u32 = 1;

/// Maximum rows deleted per short pruning transaction.
pub const PRUNE_BATCH_SIZE: i64 = 5_000;

/// Defensive upper bound applied to CLI/API `--limit` values before converting to SQLite `i64`.
pub const MAX_QUERY_LIMIT: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorHealth {
    pub node_id: String,
    pub updated_at: DateTime<Utc>,
    pub connected: bool,
}

const TELEMETRY_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS collector_health (
    id INTEGER PRIMARY KEY CHECK (id = 1), node_id TEXT NOT NULL,
    updated_at TEXT NOT NULL, connected INTEGER NOT NULL DEFAULT 1
);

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

CREATE TABLE IF NOT EXISTS daily_source_ips (
    node_id TEXT NOT NULL,
    usage_date TEXT NOT NULL,
    account_id INTEGER NOT NULL,
    source_ip TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL,
    download_bytes INTEGER NOT NULL,
    connections INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, usage_date, account_id, source_ip)
);

CREATE INDEX IF NOT EXISTS idx_daily_source_ips_date
    ON daily_source_ips (usage_date);

CREATE INDEX IF NOT EXISTS idx_daily_source_ips_account_date
    ON daily_source_ips (account_id, usage_date);

CREATE TABLE IF NOT EXISTS account_clients (
    account_id INTEGER NOT NULL,
    client_key TEXT NOT NULL,
    client_version TEXT,
    core_version TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    last_subscription_at TEXT,
    PRIMARY KEY (account_id, client_key)
);

CREATE INDEX IF NOT EXISTS idx_account_clients_last_seen
    ON account_clients (last_seen_at);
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

/// First inclusive calendar date retained in `daily_source_ips` relative to `today` (`today - 6`).
pub fn source_ip_retention_start(today: NaiveDate) -> NaiveDate {
    today - ChronoDuration::days((SOURCE_IP_RETENTION_DAYS - 1) as i64)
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
        // Composite reads (portal usage + policy sample) share the outer snapshot.
        if !self.conn.is_autocommit() {
            return read(self);
        }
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

    /// Check whether an additive table exists in a read-only `telemetry.db` opened prior to
    /// the first writer startup after an upgrade.
    pub fn has_table(&self, table: &str) -> Result<bool, String> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
                params![table],
                |r| r.get(0),
            )
            .map(Some)
            .or_else(|err| match err {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(format!("inspect telemetry table {table}: {other}")),
            })?;
        Ok(found.is_some())
    }
}
