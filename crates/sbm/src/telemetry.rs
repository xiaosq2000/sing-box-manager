//! Single-writer SQLite WAL telemetry store (`telemetry.db`) with additive-only DDL,
//! pure date-TTL batched pruning, and pre-aggregation active-account filtering.
//!
//! Architectural boundary:
//! - Strictly separated from `sbm.db` (credentials/identity).
//! - Owned by `sbm serve` as the sole OS writer process; CLI and portal readers open read-only
//!   and treat a missing file as empty telemetry.
//! - Uses additive-only `CREATE TABLE IF NOT EXISTS` DDL so future releases never require a
//!   `deploy --migrate` maintenance window or block rollbacks.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use sbm_model::{DailyTrafficPoint, DomainTrafficRow, ENVELOPE_VERSION, NodeUsageSummary, Usage};
use serde::Serialize;

use crate::config::ServerSettings;
use crate::quota::{BilledUsage, CycleIdentity};
use crate::store::{Store, assert_safe_sqlite_version};
use crate::time::{BillingCycle, billing_cycle_for_date, local_date, trailing_dates};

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

/// Round once per aggregate. Rust's float-to-integer cast saturates on overflow.
pub fn billed_bytes_for_raw(raw_bytes: u64, multiplier: f64) -> u64 {
    if multiplier == 1.0 || !multiplier.is_finite() || multiplier <= 0.0 {
        return raw_bytes;
    }
    (raw_bytes as f64 * multiplier).round() as u64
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
                entry.source_ip = parse_canonical_ip(&entry.source_ip)
                    .map(redact_ip)
                    .unwrap_or_else(|| "[redacted]".to_string());
                entry.prefix = redact_prefix_str(&entry.prefix);
            }
        }
    }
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

    /// Return top domains for `account_id` within `[start, end]`, capped to [`MAX_QUERY_LIMIT`].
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_upsert_recovers_negative_cells_without_resetting_valid_counters() {
        let mut store = TelemetryStore::open_in_memory().unwrap();
        store
            .conn()
            .execute_batch(
                "INSERT INTO daily_usage VALUES ('main', '2026-01-01', 1, 'trojan', -5, 10, 't')",
            )
            .unwrap();
        let delta = UsageRowDelta {
            node_id: "main".into(),
            usage_date: NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            account_id: 1,
            protocol: "trojan".into(),
            upload_bytes: 3,
            download_bytes: 4,
        };
        store.apply_usage_deltas(&[delta], "now").unwrap();
        let counters: (i64, i64) = store
            .conn()
            .query_row(
                "SELECT upload_bytes, download_bytes FROM daily_usage",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(counters, (3, 14));
    }

    fn portal_settings() -> ServerSettings {
        serde_yaml_ng::from_str(
            "portal: {node: main}\nnodes: {main: {host: example.test, ip: 192.0.2.1}}",
        )
        .unwrap()
    }

    #[test]
    fn portal_billing_rounds_each_scope_once_and_saturates() {
        let mut settings = portal_settings();
        settings.nodes.get_mut("main").unwrap().billing_multiplier = 0.5;
        let store = TelemetryStore::open_in_memory().unwrap();
        store
            .conn()
            .execute_batch(
                "INSERT INTO daily_usage VALUES
          ('main','2026-01-01',1,'trojan',1,0,'t'),
          ('main','2026-01-31',1,'naive',0,1,'t'),
          ('main','2026-01-10',2,'naive',1,0,'t'),
          ('main','2026-01-10',99,'snell',0,1,'t'),
          ('main','2026-02-01',1,'naive',100,0,'t'),
          ('other','2026-01-01',1,'naive',100,0,'t');",
            )
            .unwrap();
        let cycle = billing_cycle_for_date("2026-01-01".parse().unwrap(), 1);
        let billed = store.portal_cycle_billed_usage(&settings, &cycle).unwrap();
        assert_eq!(
            billed.cycle,
            CycleIdentity::new(
                "main",
                &settings.traffic_stats.timezone,
                settings.portal_node().effective_billing_day(),
                &cycle
            )
        );
        assert_eq!(billed.node_billed_bytes, 2);
        assert_eq!(
            billed.account_billed_bytes,
            BTreeMap::from([(1, 1), (2, 1), (99, 1)])
        );
        settings.nodes.get_mut("main").unwrap().billing_multiplier = 1.0;
        store
            .conn()
            .execute(
                "UPDATE daily_usage SET upload_bytes=?1,download_bytes=?1",
                [i64::MAX],
            )
            .unwrap();
        let billed = store.portal_cycle_billed_usage(&settings, &cycle).unwrap();
        assert_eq!(billed.node_billed_bytes, u64::MAX);
        assert_eq!(billed.account_billed_bytes[&1], u64::MAX);
    }

    #[test]
    fn legacy_read_only_telemetry_has_no_heartbeat_until_writer_upgrade() {
        let path =
            std::env::temp_dir().join(format!("sbm-legacy-health-{}.db", std::process::id()));
        let store = TelemetryStore::open(&path).unwrap();
        store
            .conn()
            .execute_batch("DROP TABLE collector_health")
            .unwrap();
        drop(store);
        let reader = TelemetryStore::open_read_only(&path).unwrap().unwrap();
        assert_eq!(reader.collector_health().unwrap(), None);
        let mut writer = TelemetryStore::open(&path).unwrap();
        let now = Utc::now();
        writer.record_collector_health("main", now, true).unwrap();
        writer.record_collector_health("other", now, false).unwrap();
        assert_eq!(
            reader.collector_health().unwrap(),
            Some(CollectorHealth {
                node_id: "other".into(),
                updated_at: now,
                connected: false
            })
        );
        drop(reader);
        drop(writer);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn portal_shares_do_not_exceed_one_hundred_even_before_rounding() {
        let store = TelemetryStore::open_in_memory().unwrap();
        let mut names = HashMap::new();
        for id in 1..=12 {
            names.insert(id, id.to_string());
            store.conn().execute(
                "INSERT INTO daily_usage VALUES ('main', '2026-01-01', ?1, 'trojan', 1, 0, 't')",
                [id],
            ).unwrap();
        }
        let cycle = billing_cycle_for_date(NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(), 1);
        let summary =
            TelemetryStore::portal_cycle_summary(Some(&store), &names, &portal_settings(), &cycle)
                .unwrap();
        assert_eq!(summary.users.len(), 12);
        // Subtract the integer parts first so all twelve fractional parts sum exactly.
        let fraction = summary
            .users
            .iter()
            .map(|user| user.share_percent - 8.0)
            .sum::<f64>();
        assert!(fraction <= 4.0 && fraction > 3.999999999999);
    }

    #[test]
    fn portal_summary_sanitizes_invalid_billing_settings() {
        let mut settings = portal_settings();
        settings.nodes.get_mut("main").unwrap().plan_total_bytes = Some(0);
        let store = TelemetryStore::open_in_memory().unwrap();
        store
            .conn()
            .execute_batch(
                "INSERT INTO daily_usage VALUES ('main', '2026-01-01', 1, 'trojan', 3, 4, 't')",
            )
            .unwrap();
        let cycle = billing_cycle_for_date(NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(), 1);
        for multiplier in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            settings.nodes.get_mut("main").unwrap().billing_multiplier = multiplier;
            let summary = TelemetryStore::portal_cycle_summary(
                Some(&store),
                &HashMap::new(),
                &settings,
                &cycle,
            )
            .unwrap();
            assert_eq!(summary.node.billing_multiplier, 1.0);
            assert_eq!(summary.node.billed_bytes, 7);
            assert_eq!(summary.plan_total_bytes, None);
            assert_eq!(summary.quota_percent, None);
            assert_eq!(summary.remaining_bytes, None);
        }
    }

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

    #[test]
    fn parse_canonical_ip_prefix_and_redaction_cover_v4_v6_and_mapped() {
        // Strict SocketAddr / bare IpAddr parsing + IPv4-mapped IPv6 folding.
        assert_eq!(
            parse_canonical_ip("198.51.100.42:54321").map(|ip| ip.to_string()),
            Some("198.51.100.42".into())
        );
        assert_eq!(
            parse_canonical_ip("[::ffff:198.51.100.42]:54321").map(|ip| ip.to_string()),
            Some("198.51.100.42".into())
        );
        assert_eq!(
            parse_canonical_ip("::ffff:198.51.100.42").map(|ip| ip.to_string()),
            Some("198.51.100.42".into())
        );
        assert_eq!(
            parse_canonical_ip("[2001:0db8:abcd:1234::1]:443").map(|ip| ip.to_string()),
            Some("2001:db8:abcd:1234::1".into())
        );
        assert_eq!(
            parse_canonical_ip("2001:db8::1").map(|ip| ip.to_string()),
            Some("2001:db8::1".into())
        );
        // Malformed / domain / non-SocketAddr strings must be rejected (never strip_port).
        for bad in [
            "",
            "example.com:443",
            "198.51.100.42:notaport",
            "[2001:db8::1]",
            "not-an-ip",
            "fe80::1%eth0",
        ] {
            assert!(
                parse_canonical_ip(bad).is_none(),
                "expected None for {bad:?}"
            );
        }

        let v4 = parse_canonical_ip("198.51.100.42").unwrap();
        let v6 = parse_canonical_ip("2001:db8:abcd:1234::1").unwrap();
        assert_eq!(source_ip_prefix(v4), "198.51.100.0/24");
        assert_eq!(source_ip_prefix(v6), "2001:db8:abcd::/48");
        assert_eq!(redact_ip(v4), "198.51.*.*");
        assert_eq!(redact_ip(v6), "2001:db8:*::*");
        assert_eq!(redact_prefix_str("198.51.100.0/24"), "198.51.*.0/24");
        assert_eq!(redact_prefix_str("2001:db8:abcd::/48"), "2001:db8:*::/48");
        assert_eq!(redact_destination("93.184.216.34:443"), "93.184.*.*:443");
        assert_eq!(
            redact_destination("[2001:db8:abcd::1]:443"),
            "[2001:db8:*::*]:443"
        );
        assert_eq!(
            redact_destination("api.example.com:443"),
            "api.example.com:443"
        );
    }

    #[test]
    fn sources_report_filters_scope_node_and_deleted_accounts_and_dedups_full_window() {
        let mut telemetry = TelemetryStore::open_in_memory().unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
        let day_in_win = source_ip_retention_start(today); // today - 6 (inclusive)
        let day_expired = day_in_win - ChronoDuration::days(1); // today - 7 (excluded)

        telemetry
            .apply_source_ip_deltas(
                &[
                    // Alice on main across two days in window, same IP + mapped IPv6 + same /24 + IPv6.
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: day_in_win,
                        account_id: 1,
                        source_ip: "198.51.100.10".into(),
                        upload_bytes: 100,
                        download_bytes: 200,
                        connections: 1,
                    },
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: today,
                        account_id: 1,
                        source_ip: "::ffff:198.51.100.10".into(), // folds into 198.51.100.10
                        upload_bytes: 50,
                        download_bytes: 50,
                        connections: 2,
                    },
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: today,
                        account_id: 1,
                        source_ip: "198.51.100.20".into(), // same /24 prefix as .10
                        upload_bytes: 10,
                        download_bytes: 20,
                        connections: 1,
                    },
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: today,
                        account_id: 1,
                        source_ip: "2001:db8:abcd:1::1".into(),
                        upload_bytes: 5,
                        download_bytes: 5,
                        connections: 1,
                    },
                    // Expired row (today - 7) must be excluded by query window.
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: day_expired,
                        account_id: 1,
                        source_ip: "203.0.113.99".into(),
                        upload_bytes: 999,
                        download_bytes: 999,
                        connections: 9,
                    },
                    // Other node row must be excluded by scope_node = "main".
                    SourceIpRowDelta {
                        node_id: "hk".into(),
                        usage_date: today,
                        account_id: 1,
                        source_ip: "203.0.113.5".into(),
                        upload_bytes: 777,
                        download_bytes: 777,
                        connections: 7,
                    },
                ],
                "2026-12-23T00:00:00Z",
            )
            .unwrap();
        // Deleted account 99 with overflow rows must never leak or crash aggregation.
        telemetry
            .conn()
            .execute_batch(&format!(
                "INSERT INTO daily_source_ips VALUES
                    ('main', '{today}', 99, '192.0.2.1', {max}, {max}, {max}, 't'),
                    ('main', '{day_in_win}', 99, '192.0.2.1', {max}, {max}, {max}, 't');",
                max = i64::MAX
            ))
            .unwrap();

        let active = HashMap::from([(1_i64, "alice".to_string())]);
        let mut report = TelemetryStore::build_sources_report(
            Some(&telemetry),
            &active,
            Some((1, "alice".into())),
            "main",
            "UTC",
            today,
            true,
        )
        .unwrap();
        assert_eq!(report.schema_version, 1);
        assert_eq!(report.status, SourcesStatus::Ok);
        assert_eq!(report.distinct_source_ips, 3);
        assert_eq!(report.distinct_ipv4_24_prefixes, 1);
        assert_eq!(report.distinct_ipv6_48_prefixes, 1);
        assert_eq!(report.distinct_prefixes, 2);
        assert_eq!(report.raw_total_bytes, 440);
        assert_eq!(report.connections, 5);
        let sources = report.sources.as_ref().unwrap();
        assert_eq!(sources.len(), 3);
        assert_eq!(sources[0].source_ip, "198.51.100.10");
        assert_eq!(sources[0].raw_total_bytes, 400);
        assert_eq!(sources[0].first_seen_date, day_in_win.to_string());
        assert_eq!(sources[0].last_seen_date, today.to_string());

        // Pre-serialization redaction masks IPs & prefixes while preserving cardinality metrics.
        report.apply_redaction();
        assert!(report.redacted);
        assert_eq!(report.distinct_source_ips, 3);
        assert_eq!(report.distinct_prefixes, 2);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("198.51.100.10"));
        assert!(!json.contains("198.51.100.0/24"));
        assert!(!json.contains("2001:db8:abcd"));
        assert!(json.contains("198.51.*.*"));
        assert!(json.contains("198.51.*.0/24"));
        assert!(json.contains("2001:db8:*::/48"));

        // 7-day TTL pruning removes day_expired while preserving day_in_win (today - 6).
        let (deleted, backlog) = telemetry
            .prune_expired_source_ips(today, PRUNE_BATCH_SIZE, 10)
            .unwrap();
        assert_eq!(deleted, 1);
        assert!(!backlog);
        let remaining: i64 = telemetry
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM daily_source_ips WHERE usage_date < ?1",
                params![day_in_win.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn sources_report_handles_missing_table_and_disabled_stats_honestly() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
        let active = HashMap::from([(1_i64, "alice".to_string())]);

        // Missing telemetry.db -> NoTelemetry (never "ok" with 0 traffic).
        let missing =
            TelemetryStore::build_sources_report(None, &active, None, "main", "UTC", today, true)
                .unwrap();
        assert_eq!(missing.status, SourcesStatus::NoTelemetry);
        assert!(!missing.telemetry_present);

        // Stats disabled -> StatsDisabled.
        let disabled =
            TelemetryStore::build_sources_report(None, &active, None, "main", "UTC", today, false)
                .unwrap();
        assert_eq!(disabled.status, SourcesStatus::StatsDisabled);
        assert!(!disabled.traffic_stats_enabled);

        // Pre-PR2 telemetry.db lacking daily_source_ips table degrades cleanly on read-only open.
        let pre_pr2 = TelemetryStore::open_in_memory().unwrap();
        pre_pr2
            .conn()
            .execute_batch("DROP TABLE daily_source_ips;")
            .unwrap();
        let compat = TelemetryStore::build_sources_report(
            Some(&pre_pr2),
            &active,
            None,
            "main",
            "UTC",
            today,
            true,
        )
        .unwrap();
        assert_eq!(compat.status, SourcesStatus::NoTelemetry);
        assert!(!compat.telemetry_present);

        // Existing but empty daily_source_ips table reports NoRecords (never Ok with 0 traffic).
        let mut empty_tbl = TelemetryStore::open_in_memory().unwrap();
        let empty_rep = TelemetryStore::build_sources_report(
            Some(&empty_tbl),
            &active,
            None,
            "main",
            "UTC",
            today,
            true,
        )
        .unwrap();
        assert_eq!(empty_rep.status, SourcesStatus::NoRecords);
        assert!(empty_rep.telemetry_present);

        // Only out-of-window (expired & future), other-node, or deleted-account rows -> NoRecords.
        let expired = source_ip_retention_start(today) - ChronoDuration::days(1);
        let future = today + ChronoDuration::days(1);
        empty_tbl
            .apply_source_ip_deltas(
                &[
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: expired,
                        account_id: 1,
                        source_ip: "198.51.100.1".into(),
                        upload_bytes: 10,
                        download_bytes: 10,
                        connections: 1,
                    },
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: future,
                        account_id: 1,
                        source_ip: "198.51.100.2".into(),
                        upload_bytes: 10,
                        download_bytes: 10,
                        connections: 1,
                    },
                    SourceIpRowDelta {
                        node_id: "aux".into(),
                        usage_date: today,
                        account_id: 1,
                        source_ip: "198.51.100.3".into(),
                        upload_bytes: 10,
                        download_bytes: 10,
                        connections: 1,
                    },
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: today,
                        account_id: 99,
                        source_ip: "198.51.100.4".into(),
                        upload_bytes: 10,
                        download_bytes: 10,
                        connections: 1,
                    },
                ],
                "2026-12-23T00:00:00Z",
            )
            .unwrap();
        let no_match = TelemetryStore::build_sources_report(
            Some(&empty_tbl),
            &active,
            None,
            "main",
            "UTC",
            today,
            true,
        )
        .unwrap();
        assert_eq!(no_match.status, SourcesStatus::NoRecords);

        // Valid zero-byte observation (connections == 1) IS a real observation -> Ok.
        empty_tbl
            .apply_source_ip_deltas(
                &[SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 1,
                    source_ip: "198.51.100.5".into(),
                    upload_bytes: 0,
                    download_bytes: 0,
                    connections: 1,
                }],
                "2026-12-23T00:00:00Z",
            )
            .unwrap();
        let zero_byte_obs = TelemetryStore::build_sources_report(
            Some(&empty_tbl),
            &active,
            Some((1, "alice".into())),
            "main",
            "UTC",
            today,
            true,
        )
        .unwrap();
        assert_eq!(zero_byte_obs.status, SourcesStatus::Ok);
        assert_eq!(zero_byte_obs.distinct_source_ips, 1);
        assert_eq!(zero_byte_obs.connections, 1);
        assert_eq!(zero_byte_obs.raw_total_bytes, 0);
    }

    #[test]
    fn targeted_sources_enforce_active_accounts_index_plan_and_saturating_counters() {
        let mut telemetry = TelemetryStore::open_in_memory().unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();

        // Seed alice (id=1), bob (id=2) sharing an IP, and deleted/stale id=7.
        telemetry
            .apply_source_ip_deltas(
                &[
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: today,
                        account_id: 1,
                        source_ip: "198.51.100.10".into(),
                        upload_bytes: i64::MAX as u64,
                        download_bytes: (i64::MAX as u64) + 1,
                        connections: 1,
                    },
                    // Second increment overflowing i64::MAX must saturate at i64::MAX INTEGER (never REAL!).
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: today,
                        account_id: 1,
                        source_ip: "198.51.100.10".into(),
                        upload_bytes: 500,
                        download_bytes: 500,
                        connections: i64::MAX as u64,
                    },
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: today,
                        account_id: 2,
                        source_ip: "198.51.100.10".into(), // shared with alice
                        upload_bytes: 10,
                        download_bytes: 20,
                        connections: 1,
                    },
                    SourceIpRowDelta {
                        node_id: "main".into(),
                        usage_date: today,
                        account_id: 7,
                        source_ip: "203.0.113.7".into(),
                        upload_bytes: 99,
                        download_bytes: 99,
                        connections: 3,
                    },
                ],
                "2026-12-23T00:00:00Z",
            )
            .unwrap();

        // Verify SQLite kept integer storage type (not REAL) after saturation.
        let col_type: String = telemetry
            .conn()
            .query_row(
                "SELECT typeof(upload_bytes) FROM daily_source_ips WHERE account_id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(col_type, "integer");

        // F03: Target absent from active_accounts OR mismatched username returns NoRecords (zero leak).
        let active = HashMap::from([(1_i64, "alice".to_string()), (2_i64, "bob".to_string())]);
        let missing_target = TelemetryStore::build_sources_report(
            Some(&telemetry),
            &active,
            Some((7, "deleted_user".into())),
            "main",
            "UTC",
            today,
            true,
        )
        .unwrap();
        assert_eq!(missing_target.status, SourcesStatus::NoRecords);
        assert!(missing_target.sources.as_ref().unwrap().is_empty());

        let renamed_mismatch = TelemetryStore::build_sources_report(
            Some(&telemetry),
            &active,
            Some((1, "not_alice".into())),
            "main",
            "UTC",
            today,
            true,
        )
        .unwrap();
        assert_eq!(renamed_mismatch.status, SourcesStatus::NoRecords);

        let empty_active = TelemetryStore::build_sources_report(
            Some(&telemetry),
            &HashMap::new(),
            Some((1, "alice".into())),
            "main",
            "UTC",
            today,
            true,
        )
        .unwrap();
        assert_eq!(empty_active.status, SourcesStatus::NoRecords);

        // Global multi-user shared IP deduplicates to 1 distinct IP across 2 users!
        let global = TelemetryStore::build_sources_report(
            Some(&telemetry),
            &active,
            None,
            "main",
            "UTC",
            today,
            true,
        )
        .unwrap();
        assert_eq!(global.status, SourcesStatus::Ok);
        assert_eq!(global.distinct_source_ips, 1);
        assert_eq!(global.distinct_prefixes, 1);
        assert_eq!(global.users.len(), 2);

        // F05: Verify targeted SQL query plan restricts by account_id index.
        let plan: String = telemetry
            .conn()
            .query_row(
                "EXPLAIN QUERY PLAN
                 SELECT usage_date, account_id, source_ip, upload_bytes, download_bytes, connections
                 FROM daily_source_ips
                 WHERE node_id = 'main' AND usage_date >= '2026-12-17' AND usage_date <= '2026-12-23' AND account_id = 1",
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert!(
            plan.contains("idx_daily_source_ips_account_date") || plan.contains("account_id=?"),
            "expected targeted query plan to use account_id index, got: {plan}"
        );

        // Verify limit clamping actually caps when > MAX_QUERY_LIMIT rows exist.
        {
            let tx = telemetry.conn_mut().transaction().unwrap();
            let mut stmt = tx
                .prepare("INSERT INTO daily_domains VALUES ('main', ?1, 1, ?2, 1, 1, 1, 't')")
                .unwrap();
            for i in 0..=(MAX_QUERY_LIMIT + 4) {
                stmt.execute(params![today.to_string(), format!("d{i}.example")])
                    .unwrap();
            }
            drop(stmt);
            tx.commit().unwrap();
        }
        let capped_user = telemetry
            .user_top_domains_by_id(1, today, today, usize::MAX)
            .unwrap();
        assert_eq!(capped_user.len(), MAX_QUERY_LIMIT);
        let capped_global = telemetry
            .operator_top_domains(&active, today, today, usize::MAX)
            .unwrap();
        assert_eq!(capped_global.len(), MAX_QUERY_LIMIT);
    }

    #[test]
    fn redact_destination_masks_scoped_ipv6_and_preserves_hostnames() {
        assert_eq!(redact_destination("198.51.100.42:443"), "198.51.*.*:443");
        assert_eq!(
            redact_destination("[2001:db8:abcd::1]:443"),
            "[2001:db8:*::*]:443"
        );
        assert_eq!(
            redact_destination("[fe80::1234:5678%3]:443"),
            "[fe80:0:*::*]:443"
        );
        assert_eq!(
            redact_destination("[fe80::1234:5678%eth0]:443"),
            "[fe80:0:*::*]:443"
        );
        assert_eq!(redact_destination("fe80::1234:5678%eth0"), "fe80:0:*::*");
        assert_eq!(
            redact_destination("api.example.com:443"),
            "api.example.com:443"
        );
    }
}
