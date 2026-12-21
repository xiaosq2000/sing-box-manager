//! Unified SQLite WAL store (`sbm.db`) for accounts, credentials, replay checkpoints,
//! and traffic statistics.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, NaiveDate, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use sbm_config::{ServerRoster, ServerUserCredential};
use sbm_crypto::{constant_time_eq, derive_node_credential, encode_subscription_token_bytes};
use sbm_model::{
    DailyTrafficPoint, DomainTrafficRow, ENVELOPE_VERSION, Hysteria2Endpoint, NaiveEndpoint,
    NodeProtocols, NodeSelectionMode, NodeUsageSummary, Protocol, SUPPORTED_PROTOCOLS, Secret,
    SnellEndpoint, TrojanEndpoint, Usage, is_valid_subscription_token, parse_version,
    validate_node_id, validate_username,
};
use serde::{Deserialize, Serialize};

use crate::config::{NodeSettings, ServerSettings, generate_hex_secret};
use crate::time::{BillingCycle, billing_cycle_for_date, local_date, trailing_dates};

pub const SCHEMA_VERSION: i64 = 2;

/// Minimum bundled SQLite version avoiding the upstream WAL-reset corruption bug
/// (3.51.3+ mainline excludes all vulnerable 3.50.x and 3.51.0–3.51.2 releases).
pub const MINIMUM_SQLITE_VERSION: &str = "3.51.3";

const SCHEMA_SQL: &str = r#"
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

/// Server-owned per-node shared secret categories persisted in `sbm.db` (`node_secrets`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeSecretKind {
    ConnectionApi,
    Hysteria2Obfs,
    SnellPsk,
}

impl NodeSecretKind {
    pub const ALL: [Self; 3] = [Self::ConnectionApi, Self::Hysteria2Obfs, Self::SnellPsk];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectionApi => "connection_api",
            Self::Hysteria2Obfs => "hysteria2_obfs",
            Self::SnellPsk => "snell_psk",
        }
    }
}

impl fmt::Display for NodeSecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NodeSecretKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "connection_api" | "connection-api" | "api" => Ok(Self::ConnectionApi),
            "hysteria2_obfs" | "hysteria2-obfs" | "obfs" => Ok(Self::Hysteria2Obfs),
            "snell_psk" | "snell-psk" | "snell" => Ok(Self::SnellPsk),
            other => Err(format!(
                "unknown secret kind {other:?}; expected connection_api, hysteria2_obfs, snell_psk, or all"
            )),
        }
    }
}

/// Complete per-node shared secret bundle loaded from `node_secrets` (redacted on default `Serialize`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSecretSet {
    pub connection_api: Secret<String>,
    pub hysteria2_obfs: Secret<String>,
    pub snell_psk: Secret<String>,
}

impl NodeSecretSet {
    /// Deterministic placeholder values used strictly for offline schema/config validation
    /// (`sbm check` and `sbm release` `sing-box check`) where no `sbm.db` exists.
    pub fn synthetic_for_validation() -> Self {
        Self {
            connection_api: Secret::from("validation-only-connection-api-secret"),
            hysteria2_obfs: Secret::from("validation-only-hysteria2-obfs-secret"),
            snell_psk: Secret::from("validation-only-snell-v6-psk-placeholder"),
        }
    }
}

/// Redacted metadata row returned by `sbm secret list` (never includes raw secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSecretMeta {
    pub node_id: String,
    pub kind: String,
    pub updated_at: String,
}

/// Per-account node authorization & selection policy persisted as JSON in `accounts.node_policy`.
///
/// Empty `allowed_nodes` authorizes all configured nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountNodePolicy {
    #[serde(default)]
    pub mode: NodeSelectionMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_node: Option<String>,
}

impl AccountNodePolicy {
    pub fn allows_node(&self, node_id: &str) -> bool {
        if self.mode == NodeSelectionMode::Pinned {
            return match (&self.preferred_node, self.allowed_nodes.as_slice()) {
                (Some(pref), []) => pref == node_id,
                (Some(pref), allowed) => pref == node_id && allowed.iter().any(|n| n == pref),
                (None, [only]) => only == node_id,
                (None, _) => false,
            };
        }
        self.allowed_nodes.is_empty() || self.allowed_nodes.iter().any(|n| n == node_id)
    }
}

fn parse_node_policy(raw: &str) -> Result<AccountNodePolicy, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return Ok(AccountNodePolicy::default());
    }
    serde_json::from_str(trimmed).map_err(|err| format!("invalid stored node_policy JSON: {err}"))
}

/// Stored proxy account metadata (`subscription_token` auto-redacts on JSON serialization).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountRecord {
    pub id: i64,
    pub username: String,
    pub enabled: bool,
    pub subscription_token: Secret<String>,
    pub node_policy: AccountNodePolicy,
    pub created_at: String,
    pub updated_at: String,
    pub protocols: Vec<Protocol>,
}

/// Stored per-protocol credential (master seed; per-node credentials are derived via HMAC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRecord {
    pub protocol: Protocol,
    pub secret: Secret<String>,
    pub enabled: bool,
}

/// Authentication and roster projection consume the same credential rows
/// used to populate the account's enabled protocol list.
pub(crate) struct AccountWithCredentials {
    pub account: AccountRecord,
    pub credentials: Vec<CredentialRecord>,
}

/// Persisted checkpoint for one connection in the `sing-box` replay ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionCheckpoint {
    pub node_id: String,
    pub connection_id: String,
    pub account_id: i64,
    pub protocol: String,
    pub domain: String,
    pub accounted_upload: u64,
    pub accounted_download: u64,
    pub closed: bool,
}

/// One incremental traffic delta produced by `ConnectionAggregator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageDelta {
    pub node_id: String,
    pub usage_date: NaiveDate,
    pub account_id: i64,
    pub protocol: String,
    pub domain: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connections: u64,
}

/// Atomic batch written by the in-process traffic collector.
#[derive(Debug, Clone, Default)]
pub struct TrafficBatch {
    pub node_id: String,
    pub deltas: Vec<UsageDelta>,
    pub upsert_checkpoints: Vec<ConnectionCheckpoint>,
    pub remove_checkpoints: Vec<String>,
    pub record_domains: bool,
    pub recorded_at: String,
}

/// Only a pre-commit SQLite lock conflict is safe to replay.
#[derive(Debug)]
pub enum TrafficCommitError {
    Transient(String),
    Permanent(String),
    Uncertain(String),
}

impl TrafficCommitError {
    fn before_commit(context: &str, err: rusqlite::Error) -> Self {
        let message = format!("{context}: {err}");
        match err.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Self::Transient(message)
            }
            _ => Self::Permanent(message),
        }
    }
}

impl std::fmt::Display for TrafficCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient(msg) => write!(f, "transient lock conflict: {msg}"),
            Self::Permanent(msg) => write!(f, "permanent failure: {msg}"),
            Self::Uncertain(msg) => write!(f, "uncertain commit: {msg}"),
        }
    }
}

impl std::error::Error for TrafficCommitError {}

/// Aggregated billing-cycle traffic totals for one user (operator CLI summary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserCycleTotals {
    pub username: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub by_protocol: BTreeMap<String, u64>,
}

/// Generate a cryptographically random 128-bit Base64URL (22-char) subscription token.
pub fn random_subscription_token() -> Result<Secret<String>, String> {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf).map_err(|err| format!("getrandom failed: {err}"))?;
    Ok(Secret::new(encode_subscription_token_bytes(&buf)))
}

/// Generate a cryptographically random URL-safe credential secret.
pub fn random_secret(num_bytes: usize) -> Result<Secret<String>, String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf).map_err(|err| format!("getrandom failed: {err}"))?;
    Ok(Secret::new(URL_SAFE_NO_PAD.encode(buf)))
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Verify the linked SQLite library is at least [`MINIMUM_SQLITE_VERSION`].
pub fn assert_safe_sqlite_version(conn: &Connection) -> Result<String, String> {
    let version: String = conn
        .query_row("SELECT sqlite_version()", [], |r| r.get(0))
        .map_err(|err| format!("query sqlite_version: {err}"))?;
    let parsed =
        parse_version(&version).ok_or_else(|| format!("unparsable sqlite_version: {version}"))?;
    let floor = parse_version(MINIMUM_SQLITE_VERSION).expect("valid minimum sqlite version");
    if parsed < floor {
        return Err(format!(
            "SQLite {version} is older than required {MINIMUM_SQLITE_VERSION} (WAL-reset fix)"
        ));
    }
    Ok(version)
}

/// Unified SQLite WAL store handle.
pub struct Store {
    conn: Connection,
    #[cfg(test)]
    pub(crate) before_credentials: std::cell::RefCell<Option<Box<dyn FnOnce() + Send>>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DbStatus {
    pub schema_version: i64,
    pub user_version: i64,
}

#[derive(Debug, Default, Serialize)]
pub struct MigrationReport {
    pub backup: Option<std::path::PathBuf>,
    pub migrated_rows: i64,
    pub orphan_rows: i64,
    // Only daily_usage is billable. Domains and checkpoints duplicate those bytes.
    pub migrated_bytes: i64,
    pub orphan_bytes: i64,
}

fn user_version(conn: &Connection) -> Result<i64, String> {
    conn.pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| format!("read user_version: {e}"))
}

fn require_current(version: i64) -> Result<(), String> {
    if version < SCHEMA_VERSION {
        return Err(format!(
            "old sbm.db schema version {version}: stop writers, back up and run sbm db migrate or sbm deploy --migrate"
        ));
    }
    if version > SCHEMA_VERSION {
        return Err(format!(
            "unsupported future sbm.db schema version {version} (supported: {SCHEMA_VERSION})"
        ));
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
    tx.execute_batch(SCHEMA_SQL)?;
    let (migrated, orphan) = tx.query_row(
        "SELECT
 COALESCE(SUM(upload_bytes+download_bytes) FILTER (WHERE a.id IS NOT NULL),0),
 COALESCE(SUM(upload_bytes+download_bytes) FILTER (WHERE a.id IS NULL),0)
 FROM old_usage LEFT JOIN accounts a USING(username)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    report.migrated_bytes = migrated;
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
        report.migrated_rows += n;
        report.orphan_rows += total - n;
        tx.execute_batch(&format!("DROP TABLE {old};"))?;
    }
    tx.execute_batch("DROP TABLE deleted_accounts;")
}

impl Store {
    fn from_connection(conn: Connection) -> Self {
        Self {
            conn,
            #[cfg(test)]
            before_credentials: Default::default(),
        }
    }

    pub fn status(path: &Path) -> Result<DbStatus, String> {
        Self::check_service_user(path)?;
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("open database for status: {e}"))?;
        Ok(DbStatus {
            schema_version: SCHEMA_VERSION,
            user_version: user_version(&conn)?,
        })
    }

    pub fn migrate_file(path: &Path) -> Result<MigrationReport, String> {
        Self::check_service_user(path)?;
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
        report.backup = Some(backup);
        while version < SCHEMA_VERSION {
            match version {
                1 => migrate_v1_to_v2(&tx, &mut report)
                    .map_err(|e| format!("migrate v1 to v2: {e}"))?,
                _ => return Err(format!("no migration from version {version}")),
            }
            if tx
                .prepare("PRAGMA foreign_key_check")
                .and_then(|mut q| q.exists([]))
                .map_err(|e| e.to_string())?
            {
                return Err("migration foreign_key_check failed".into());
            }
            version += 1;
            tx.pragma_update(None, "user_version", version)
                .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| format!("commit migration: {e}"))?;
        Ok(report)
    }

    fn check_service_user(path: &Path) -> Result<(), String> {
        #[cfg(unix)]
        Self::check_service_owner(path, rustix::process::geteuid().is_root())?;
        #[cfg(not(unix))]
        let _ = path;
        Ok(())
    }

    #[cfg(unix)]
    fn check_service_owner(path: &Path, is_root: bool) -> Result<(), String> {
        if is_root && path.starts_with(crate::config::DEFAULT_STATE_DIR) {
            return Err(format!(
                "refusing to open service database {} as root (would create root-owned WAL files); run as `{}` (`sudo -u {} sbm ...`)",
                path.display(),
                crate::config::SERVICE_USER,
                crate::config::SERVICE_USER,
            ));
        }
        Ok(())
    }
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::check_service_user(path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("create DB dir {}: {err}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .map_err(|err| format!("open sqlite {}: {err}", path.display()))?;
        assert_safe_sqlite_version(&conn)?;
        let store = Self::from_connection(conn);
        store.configure_or_initialize(true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(store)
    }

    /// SQLite may still need writable WAL sidecars; never bypass them with immutable=1.
    pub fn open_read_only(path: &Path) -> Result<Self, String> {
        Self::check_service_user(path)?;
        if !path.is_file() {
            return Err(format!("database file does not exist: {}", path.display()));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|err| format!("open sqlite read-only {}: {err}", path.display()))?;
        assert_safe_sqlite_version(&conn)?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000; PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;",
        )
        .map_err(|err| format!("configure read-only sqlite pragmas: {err}"))?;
        require_current(user_version(&conn)?)?;
        Ok(Self::from_connection(conn))
    }

    /// Open an in-memory SQLite database (for isolated unit/integration tests).
    pub fn open_in_memory() -> Result<Self, String> {
        let conn =
            Connection::open_in_memory().map_err(|err| format!("open memory sqlite: {err}"))?;
        assert_safe_sqlite_version(&conn)?;
        let store = Self::from_connection(conn);
        store.configure_or_initialize(false)?;
        Ok(store)
    }

    fn configure_or_initialize(&self, enable_wal: bool) -> Result<(), String> {
        self.conn
            .execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
            .map_err(|err| format!("configure sqlite pragmas: {err}"))?;
        let version = user_version(&self.conn)?;
        if version != 0 {
            require_current(version)?;
        }
        if enable_wal {
            let _: String = self
                .conn
                .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
                .map_err(|err| format!("enable sqlite WAL: {err}"))?;
        }

        if version == 0 {
            let tx = rusqlite::Transaction::new_unchecked(
                &self.conn,
                rusqlite::TransactionBehavior::Immediate,
            )
            .map_err(|e| e.to_string())?;
            let current = user_version(&tx)?;
            if current == 0 {
                if tx
                    .query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema)", [], |r| {
                        r.get::<_, bool>(0)
                    })
                    .map_err(|e| e.to_string())?
                {
                    return Err("refusing to initialize a nonempty unversioned database".into());
                }
                tx.execute_batch(SCHEMA_SQL)
                    .map_err(|e| format!("initialize sbm.db schema: {e}"))?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)
                    .map_err(|e| e.to_string())?;
            } else {
                require_current(current)?;
            }
            tx.commit().map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Health readiness check (`SELECT 1`).
    pub fn ping(&self) -> Result<(), String> {
        let val: i64 = self
            .conn
            .query_row("SELECT 1", [], |row| row.get(0))
            .map_err(|err| format!("sqlite ping failed: {err}"))?;
        if val == 1 {
            Ok(())
        } else {
            Err("unexpected sqlite ping result".to_string())
        }
    }

    /// Clear any retained destination hostnames from `connection_checkpoints`
    /// (called on collector startup when `record_domains = false`).
    pub fn clear_checkpoint_domains(&self) -> Result<usize, String> {
        self.conn
            .execute(
                "UPDATE connection_checkpoints SET domain = '' WHERE domain != ''",
                [],
            )
            .map_err(|err| format!("clear checkpoint domains: {err}"))
    }

    /// Ensure all 3 server-owned secrets (`connection_api`, `hysteria2_obfs`, `snell_psk`)
    /// exist for `node_id` via `INSERT OR IGNORE`, preserving any previously generated values.
    pub fn ensure_node_secrets(&mut self, node_id: &str) -> Result<NodeSecretSet, String> {
        validate_node_id(node_id)?;
        let ts = now_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin ensure_node_secrets tx for {node_id}: {err}"))?;
        for kind in NodeSecretKind::ALL {
            let candidate = generate_hex_secret(24)?;
            tx.execute(
                "INSERT OR IGNORE INTO node_secrets (node_id, kind, secret, updated_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![node_id, kind.as_str(), &candidate, &ts],
            )
            .map_err(|err| format!("ensure node_secret {node_id}/{kind}: {err}"))?;
        }
        tx.commit()
            .map_err(|err| format!("commit ensure_node_secrets for {node_id}: {err}"))?;
        self.get_node_secrets(node_id)?
            .ok_or_else(|| format!("node_secrets missing after initialization for {node_id}"))
    }

    /// Ensure server-owned secrets exist for every configured node in `settings`.
    pub fn ensure_all_nodes_secrets(
        &mut self,
        settings: &ServerSettings,
    ) -> Result<BTreeMap<String, NodeSecretSet>, String> {
        let mut out = BTreeMap::new();
        for node_id in settings.nodes.keys() {
            let set = self.ensure_node_secrets(node_id)?;
            out.insert(node_id.clone(), set);
        }
        Ok(out)
    }

    /// Read the complete `NodeSecretSet` for `node_id` if all 3 kinds are present.
    pub fn get_node_secrets(&self, node_id: &str) -> Result<Option<NodeSecretSet>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT kind, secret FROM node_secrets WHERE node_id = ?1")
            .map_err(|err| format!("prepare get_node_secrets: {err}"))?;
        let rows = stmt
            .query_map(params![node_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|err| format!("query get_node_secrets for {node_id}: {err}"))?;

        let mut conn_api: Option<Secret<String>> = None;
        let mut hy2_obfs: Option<Secret<String>> = None;
        let mut snell_psk: Option<Secret<String>> = None;
        for item in rows {
            let (kind_raw, secret_raw) =
                item.map_err(|err| format!("read node_secret row for {node_id}: {err}"))?;
            match kind_raw.as_str() {
                "connection_api" => conn_api = Some(Secret::new(secret_raw)),
                "hysteria2_obfs" => hy2_obfs = Some(Secret::new(secret_raw)),
                "snell_psk" => snell_psk = Some(Secret::new(secret_raw)),
                _ => {}
            }
        }
        match (conn_api, hy2_obfs, snell_psk) {
            (Some(connection_api), Some(hysteria2_obfs), Some(snell_psk)) => {
                Ok(Some(NodeSecretSet {
                    connection_api,
                    hysteria2_obfs,
                    snell_psk,
                }))
            }
            _ => Ok(None),
        }
    }

    /// List redacted metadata (`node_id`, `kind`, `updated_at`) for all stored node secrets.
    pub fn list_node_secrets(&self) -> Result<Vec<NodeSecretMeta>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT node_id, kind, updated_at
                 FROM node_secrets
                 ORDER BY node_id ASC, kind ASC",
            )
            .map_err(|err| format!("prepare list_node_secrets: {err}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(NodeSecretMeta {
                    node_id: r.get(0)?,
                    kind: r.get(1)?,
                    updated_at: r.get(2)?,
                })
            })
            .map_err(|err| format!("query list_node_secrets: {err}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("read node_secret meta: {err}"))
    }

    /// Atomically rotate one or more `NodeSecretKind` entries for `node_id`.
    pub fn rotate_node_secrets(
        &mut self,
        node_id: &str,
        kinds: &[NodeSecretKind],
    ) -> Result<Vec<NodeSecretMeta>, String> {
        validate_node_id(node_id)?;
        if kinds.is_empty() {
            return Err("no node secret kinds specified for rotation".to_string());
        }
        // First ensure unrotated sibling kinds exist too.
        self.ensure_node_secrets(node_id)?;
        let ts = now_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin rotate_node_secrets tx for {node_id}: {err}"))?;
        let mut rotated = Vec::with_capacity(kinds.len());
        for &kind in kinds {
            let fresh = generate_hex_secret(24)?;
            tx.execute(
                "INSERT INTO node_secrets (node_id, kind, secret, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(node_id, kind) DO UPDATE SET
                   secret = excluded.secret,
                   updated_at = excluded.updated_at",
                params![node_id, kind.as_str(), &fresh, &ts],
            )
            .map_err(|err| format!("rotate node_secret {node_id}/{kind}: {err}"))?;
            rotated.push(NodeSecretMeta {
                node_id: node_id.to_string(),
                kind: kind.as_str().to_string(),
                updated_at: ts.clone(),
            });
        }
        tx.commit()
            .map_err(|err| format!("commit rotate_node_secrets for {node_id}: {err}"))?;
        Ok(rotated)
    }

    /// Create a new account with generated per-account subscription token and protocol credentials.
    pub fn create_account(
        &mut self,
        username: &str,
        protocols: &[Protocol],
    ) -> Result<AccountRecord, String> {
        validate_username(username)?;
        let token = random_subscription_token()?;
        let ts = now_rfc3339();
        let tx = self
            .conn
            .transaction()
            .map_err(|err| format!("begin create_account tx: {err}"))?;

        tx.execute(
            "INSERT INTO accounts (username, enabled, subscription_token, created_at, updated_at)
             VALUES (?1, 1, ?2, ?3, ?4)",
            params![username, token.expose_secret(), &ts, &ts],
        )
        .map_err(|err| format!("insert account {username}: {err}"))?;
        let account_id = tx.last_insert_rowid();

        for &proto in protocols {
            let secret = random_secret(24)?;
            tx.execute(
                "INSERT INTO credentials (account_id, protocol, secret, enabled)
                 VALUES (?1, ?2, ?3, 1)",
                params![account_id, proto.as_str(), secret.expose_secret()],
            )
            .map_err(|err| format!("insert credential {proto}: {err}"))?;
        }

        tx.commit()
            .map_err(|err| format!("commit create_account: {err}"))?;
        self.get_account(username)?
            .ok_or_else(|| "created account disappeared".to_string())
    }

    pub fn account_names(&self) -> Result<HashMap<i64, String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT id,username FROM accounts")
            .map_err(|e| e.to_string())?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .and_then(|rows| rows.collect())
            .map_err(|e| e.to_string())
    }
    /// Fetch a single account by username.
    pub fn get_account(&self, username: &str) -> Result<Option<AccountRecord>, String> {
        let row = self
            .conn
            .query_row(
                "SELECT id, username, enabled, subscription_token, node_policy, created_at, updated_at
                 FROM accounts WHERE username = ?1",
                params![username],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)? != 0,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|err| format!("query account {username}: {err}"))?;

        let Some((id, uname, enabled, sub_token, policy_raw, created_at, updated_at)) = row else {
            return Ok(None);
        };
        let creds = self.account_credentials(id)?;
        let protocols = creds
            .into_iter()
            .filter(|c| enabled && c.enabled)
            .map(|c| c.protocol)
            .collect();
        Ok(Some(AccountRecord {
            id,
            username: uname,
            enabled,
            subscription_token: Secret::new(sub_token),
            node_policy: parse_node_policy(&policy_raw)?,
            created_at,
            updated_at,
            protocols,
        }))
    }

    /// List all accounts ordered by ID.
    pub fn list_accounts(&self) -> Result<Vec<AccountRecord>, String> {
        Ok(self
            .accounts_with_credentials()?
            .into_iter()
            .map(|row| row.account)
            .collect())
    }

    fn accounts_with_credentials(&self) -> Result<Vec<AccountWithCredentials>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, username, enabled, subscription_token, node_policy, created_at, updated_at
                 FROM accounts ORDER BY id ASC",
            )
            .map_err(|err| format!("prepare list_accounts: {err}"))?;

        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(|err| format!("query list_accounts: {err}"))?;

        let mut out = Vec::new();
        for item in rows {
            let (id, username, enabled, sub_token, policy_raw, created_at, updated_at) =
                item.map_err(|err| format!("read account row: {err}"))?;
            let creds = self.account_credentials(id)?;
            let protocols = creds
                .iter()
                .filter(|c| enabled && c.enabled)
                .map(|c| c.protocol)
                .collect();
            out.push(AccountWithCredentials {
                credentials: creds,
                account: AccountRecord {
                    id,
                    username,
                    enabled,
                    subscription_token: Secret::new(sub_token),
                    node_policy: parse_node_policy(&policy_raw)?,
                    created_at,
                    updated_at,
                    protocols,
                },
            });
        }
        Ok(out)
    }

    /// Update per-account node authorization & selection policy.
    pub fn set_account_node_policy(
        &self,
        username: &str,
        policy: &AccountNodePolicy,
    ) -> Result<bool, String> {
        let encoded = serde_json::to_string(policy)
            .map_err(|err| format!("serialize node_policy for {username}: {err}"))?;
        let changed = self
            .conn
            .execute(
                "UPDATE accounts SET node_policy = ?1, updated_at = ?2 WHERE username = ?3",
                params![encoded, now_rfc3339(), username],
            )
            .map_err(|err| format!("update node_policy for {username}: {err}"))?;
        Ok(changed > 0)
    }

    /// Atomically read-modify-write an account's `node_policy` inside a `BEGIN IMMEDIATE` transaction.
    pub fn update_account_node_policy<F>(
        &mut self,
        username: &str,
        mutator: F,
    ) -> Result<(AccountNodePolicy, bool), String>
    where
        F: FnOnce(&mut AccountNodePolicy) -> Result<bool, String>,
    {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin node_policy tx for {username}: {err}"))?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT node_policy FROM accounts WHERE username = ?1",
                params![username],
                |r| r.get(0),
            )
            .optional()
            .map_err(|err| format!("read node_policy for {username}: {err}"))?;
        let Some(policy_raw) = raw else {
            return Err(format!("account not found: {username}"));
        };
        let mut policy = parse_node_policy(&policy_raw)?;
        let changed = mutator(&mut policy)?;
        if changed {
            let encoded = serde_json::to_string(&policy)
                .map_err(|err| format!("serialize node_policy for {username}: {err}"))?;
            tx.execute(
                "UPDATE accounts SET node_policy = ?1, updated_at = ?2 WHERE username = ?3",
                params![encoded, now_rfc3339(), username],
            )
            .map_err(|err| format!("update node_policy for {username}: {err}"))?;
        }
        tx.commit()
            .map_err(|err| format!("commit node_policy tx for {username}: {err}"))?;
        Ok((policy, changed))
    }

    /// Return all credentials for `account_id` in canonical protocol order.
    pub fn account_credentials(&self, account_id: i64) -> Result<Vec<CredentialRecord>, String> {
        #[cfg(test)]
        if let Some(hook) = self.before_credentials.take() {
            hook();
        }
        Self::credentials_for(&self.conn, account_id)
    }
    fn credentials_for(
        conn: &Connection,
        account_id: i64,
    ) -> Result<Vec<CredentialRecord>, String> {
        let mut stmt=conn.prepare(
                "SELECT protocol, secret, enabled FROM credentials WHERE account_id = ?1 ORDER BY id ASC",
            )
            .map_err(|err| format!("prepare account_credentials: {err}"))?;

        let rows = stmt
            .query_map(params![account_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? != 0,
                ))
            })
            .map_err(|err| format!("query account_credentials: {err}"))?;

        let mut by_proto: HashMap<Protocol, CredentialRecord> = HashMap::new();
        for item in rows {
            let (proto_str, secret, enabled) =
                item.map_err(|err| format!("read credential row: {err}"))?;
            if let Ok(protocol) = proto_str.parse::<Protocol>() {
                by_proto.insert(
                    protocol,
                    CredentialRecord {
                        protocol,
                        secret: Secret::new(secret),
                        enabled,
                    },
                );
            }
        }
        Ok(SUPPORTED_PROTOCOLS
            .iter()
            .filter_map(|p| by_proto.remove(p))
            .collect())
    }

    /// Enable or disable an account.
    pub fn set_account_enabled(&self, username: &str, enabled: bool) -> Result<bool, String> {
        let changed = self
            .conn
            .execute(
                "UPDATE accounts SET enabled = ?1, updated_at = ?2 WHERE username = ?3",
                params![i64::from(enabled), now_rfc3339(), username],
            )
            .map_err(|err| format!("update account {username}: {err}"))?;
        Ok(changed > 0)
    }

    /// Atomically delete an account, its credentials (`ON DELETE CASCADE`), and all associated
    /// `daily_usage`, `daily_domains`, and `connection_checkpoints` rows in one transaction.
    pub fn delete_account(&mut self, username: &str) -> Result<bool, String> {
        self.conn
            .execute("DELETE FROM accounts WHERE username=?1", params![username])
            .map(|n| n > 0)
            .map_err(|e| format!("delete account {username}: {e}"))
    }

    /// Rotate credentials for one protocol or all protocols held by `username`.
    pub fn rotate_credentials(
        &mut self,
        username: &str,
        protocol: Option<Protocol>,
    ) -> Result<Vec<Protocol>, String> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("begin rotate tx: {e}"))?;
        let account_id: i64 = tx
            .query_row(
                "SELECT id FROM accounts WHERE username=?1",
                [username],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("account not found: {username}"))?;
        let existing = Self::credentials_for(&tx, account_id)?;
        let targets: Vec<Protocol> = match protocol {
            Some(p) => {
                if !existing.iter().any(|c| c.protocol == p) {
                    return Err(format!(
                        "account {username} does not have a {p} credential to rotate"
                    ));
                }
                vec![p]
            }
            None => existing.iter().map(|c| c.protocol).collect(),
        };
        if targets.is_empty() {
            return Err(format!("account {username} has no credentials to rotate"));
        }

        for &proto in &targets {
            let new_secret = random_secret(24)?;
            let changed = tx
                .execute(
                    "UPDATE credentials SET secret = ?1 WHERE account_id = ?2 AND protocol = ?3",
                    params![new_secret.expose_secret(), account_id, proto.as_str()],
                )
                .map_err(|err| format!("rotate {username}/{proto}: {err}"))?;
            if changed == 0 {
                return Err(format!(
                    "account {username} does not have a {proto} credential to rotate"
                ));
            }
        }
        tx.execute(
            "UPDATE accounts SET updated_at = ?1 WHERE id = ?2",
            params![now_rfc3339(), account_id],
        )
        .map_err(|err| format!("touch account {username}: {err}"))?;
        tx.commit().map_err(|err| format!("commit rotate: {err}"))?;
        Ok(targets)
    }

    /// Rotate `subscription_token` to a fresh 128-bit CSPRNG token, immediately invalidating previous links.
    pub fn reset_subscription_link(&self, username: &str) -> Result<Secret<String>, String> {
        let new_token = random_subscription_token()?;
        let changed = self
            .conn
            .execute(
                "UPDATE accounts SET subscription_token = ?1, updated_at = ?2 WHERE username = ?3",
                params![new_token.expose_secret(), now_rfc3339(), username],
            )
            .map_err(|err| format!("reset link for {username}: {err}"))?;
        if changed == 0 {
            return Err(format!("account not found: {username}"));
        }
        Ok(new_token)
    }

    /// Find the enabled account matching `token` in constant time across all enabled accounts
    /// without loading unrelated credentials.
    pub fn find_account_by_token(&self, token: &str) -> Result<Option<AccountRecord>, String> {
        Ok(self
            .find_account_by_token_with_credentials(token)?
            .map(|row| row.account))
    }

    pub(crate) fn find_account_by_token_with_credentials(
        &self,
        token: &str,
    ) -> Result<Option<AccountWithCredentials>, String> {
        if !is_valid_subscription_token(token) {
            return Ok(None);
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, username, enabled, subscription_token, node_policy, created_at, updated_at
                 FROM accounts
                 WHERE enabled = 1
                 ORDER BY id ASC",
            )
            .map_err(|err| format!("prepare find_account_by_token: {err}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(|err| format!("query find_account_by_token: {err}"))?;

        let mut matched: Option<(i64, String, bool, String, String, String, String)> = None;
        for item in rows {
            let row = item.map_err(|err| format!("read enabled account row: {err}"))?;
            if constant_time_eq(row.3.as_bytes(), token.as_bytes()) {
                matched = Some(row);
            }
        }
        let Some((id, username, enabled, sub_token, policy_raw, created_at, updated_at)) = matched
        else {
            return Ok(None);
        };
        let creds = self.account_credentials(id)?;
        let protocols = creds
            .iter()
            .filter(|c| enabled && c.enabled)
            .map(|c| c.protocol)
            .collect();
        Ok(Some(AccountWithCredentials {
            credentials: creds,
            account: AccountRecord {
                id,
                username,
                enabled,
                subscription_token: Secret::new(sub_token),
                node_policy: parse_node_policy(&policy_raw)?,
                created_at,
                updated_at,
                protocols,
            },
        }))
    }

    /// Project accounts authorized for `node_id` into a `ServerRoster` using per-node
    /// HMAC-derived credentials (`sbm-cred-v1`) so compromising one node never exposes master seeds.
    pub fn build_server_roster(
        &self,
        node_id: &str,
        snell_enabled: bool,
    ) -> Result<ServerRoster, String> {
        let accounts = self.read_snapshot(Self::accounts_with_credentials)?;
        let mut roster = ServerRoster::default();
        for AccountWithCredentials {
            account,
            credentials,
        } in accounts
        {
            if !account.node_policy.allows_node(node_id) {
                continue;
            }
            for cred in credentials {
                let derived = derive_node_credential(
                    cred.secret.expose_secret(),
                    node_id,
                    cred.protocol.as_str(),
                );
                let entry = ServerUserCredential {
                    account_id: account.id,
                    principal: sbm_config::principal(account.id),
                    username: account.username.clone(),
                    secret: Secret::new(derived),
                    enabled: account.enabled && cred.enabled,
                };
                match cred.protocol {
                    Protocol::Trojan => roster.trojan.push(entry),
                    Protocol::Hysteria2 => roster.hysteria2.push(entry),
                    Protocol::Naive => roster.naive.push(entry),
                    Protocol::Snell if snell_enabled => roster.snell.push(entry),
                    Protocol::Snell => {}
                }
            }
        }
        Ok(roster)
    }

    /// rusqlite's default transaction is BEGIN DEFERRED. An early return rolls it back.
    pub(crate) fn read_snapshot<T>(
        &self,
        read: impl FnOnce(&Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|err| format!("begin read snapshot: {err}"))?;
        let result = read(self)?;
        tx.commit()
            .map_err(|err| format!("finish read snapshot: {err}"))?;
        Ok(result)
    }

    /// Project one enabled account's per-node HMAC-derived credentials into `NodeProtocols`
    /// for `node_id` / `node` inside `Envelope`.
    pub(crate) fn build_node_protocols(
        creds: &[CredentialRecord],
        account: &AccountRecord,
        node_id: &str,
        node: &NodeSettings,
        secrets: &NodeSecretSet,
    ) -> NodeProtocols {
        let mut out = NodeProtocols::default();
        for cred in creds {
            if !cred.enabled {
                continue;
            }
            let derived = Secret::new(derive_node_credential(
                cred.secret.expose_secret(),
                node_id,
                cred.protocol.as_str(),
            ));
            match cred.protocol {
                Protocol::Trojan => {
                    out.trojan = Some(TrojanEndpoint {
                        port: node.trojan_port,
                        password: derived,
                    });
                }
                Protocol::Hysteria2 => {
                    out.hysteria2 = Some(Hysteria2Endpoint {
                        port: node.hysteria2_port,
                        port_range: node.hysteria2_port_range.clone(),
                        hop_interval: node
                            .hysteria2_port_range
                            .as_ref()
                            .map(|_| "30s".to_string()),
                        password: derived,
                        obfs_type: "salamander".to_string(),
                        obfs_password: secrets.hysteria2_obfs.clone(),
                        up_mbps: node.hysteria2.up_mbps,
                        down_mbps: node.hysteria2.down_mbps,
                    });
                }
                Protocol::Naive => {
                    out.naive = Some(NaiveEndpoint {
                        port: node.naive_port,
                        username: sbm_config::principal(account.id),
                        password: derived,
                    });
                }
                Protocol::Snell => {
                    if let Some(port) = node.snell_port {
                        out.snell = Some(SnellEndpoint {
                            port,
                            psk: secrets.snell_psk.clone(),
                            userkey: derived,
                            version: 6,
                        });
                    }
                }
            }
        }
        out
    }

    /// Load all persisted connection replay checkpoints for `node_id`.
    pub fn load_checkpoints(
        &self,
        node_id: &str,
    ) -> Result<HashMap<String, ConnectionCheckpoint>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT node_id, connection_id, account_id, protocol, domain, accounted_upload, accounted_download, closed
                 FROM connection_checkpoints
                 WHERE node_id = ?1",
            )
            .map_err(|err| format!("prepare load_checkpoints: {err}"))?;
        let rows = stmt
            .query_map(params![node_id], |r| {
                Ok(ConnectionCheckpoint {
                    node_id: r.get(0)?,
                    connection_id: r.get(1)?,
                    account_id: r.get(2)?,
                    protocol: r.get(3)?,
                    domain: r.get(4)?,
                    accounted_upload: r.get::<_, i64>(5)?.max(0) as u64,
                    accounted_download: r.get::<_, i64>(6)?.max(0) as u64,
                    closed: r.get::<_, i64>(7)? != 0,
                })
            })
            .map_err(|err| format!("query load_checkpoints: {err}"))?;

        let mut map = HashMap::new();
        for row in rows {
            let cp = row.map_err(|err| format!("read checkpoint: {err}"))?;
            map.insert(cp.connection_id.clone(), cp);
        }
        Ok(map)
    }

    // Waiting five seconds on every busy result would defeat the drain budget.
    pub(crate) fn set_traffic_busy_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        self.conn
            .busy_timeout(timeout)
            .map_err(|err| format!("set traffic busy timeout: {err}"))
    }

    /// Atomically persist one traffic collector batch (usage deltas + replay checkpoints).
    pub fn apply_traffic_batch(&mut self, batch: &TrafficBatch) -> Result<(), TrafficCommitError> {
        if batch.deltas.is_empty()
            && batch.upsert_checkpoints.is_empty()
            && batch.remove_checkpoints.is_empty()
        {
            return Ok(());
        }
        if batch.node_id.trim().is_empty() {
            return Err(TrafficCommitError::Permanent(
                "traffic batch node_id must not be empty".into(),
            ));
        }
        for delta in &batch.deltas {
            if !delta.node_id.is_empty() && delta.node_id != batch.node_id {
                return Err(TrafficCommitError::Permanent(format!(
                    "traffic batch node_id mismatch: batch={}, delta={}",
                    batch.node_id, delta.node_id
                )));
            }
        }
        for cp in &batch.upsert_checkpoints {
            if !cp.node_id.is_empty() && cp.node_id != batch.node_id {
                return Err(TrafficCommitError::Permanent(format!(
                    "traffic batch node_id mismatch: batch={}, checkpoint={}",
                    batch.node_id, cp.node_id
                )));
            }
        }

        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| TrafficCommitError::before_commit("begin traffic batch tx", err))?;

        let missing = |id: i64| {
            tx.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM accounts WHERE id=?1)",
                [id],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|e| TrafficCommitError::before_commit(&format!("check account {id}"), e))
        };

        for delta in &batch.deltas {
            if delta.upload_bytes == 0 && delta.download_bytes == 0 && delta.connections == 0 {
                continue;
            }
            if missing(delta.account_id)? {
                continue;
            }
            let date_str = delta.usage_date.to_string();
            let node_id = batch.node_id.as_str();
            tx.execute(
                "INSERT INTO daily_usage (node_id, usage_date, account_id, protocol, upload_bytes, download_bytes, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(node_id, usage_date, account_id, protocol) DO UPDATE SET
                   upload_bytes = upload_bytes + excluded.upload_bytes,
                   download_bytes = download_bytes + excluded.download_bytes,
                   updated_at = excluded.updated_at",
                params![
                    node_id,
                    &date_str,
                    &delta.account_id,
                    &delta.protocol,
                    delta.upload_bytes as i64,
                    delta.download_bytes as i64,
                    &batch.recorded_at
                ],
            )
            .map_err(|err| TrafficCommitError::before_commit("upsert daily_usage", err))?;

            if batch.record_domains
                && let Some(domain) = &delta.domain
                && !domain.is_empty()
            {
                tx.execute(
                    "INSERT INTO daily_domains (node_id, usage_date, account_id, protocol, domain, upload_bytes, download_bytes, connections, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(node_id, usage_date, account_id, protocol, domain) DO UPDATE SET
                       upload_bytes = upload_bytes + excluded.upload_bytes,
                       download_bytes = download_bytes + excluded.download_bytes,
                       connections = connections + excluded.connections,
                       updated_at = excluded.updated_at",
                    params![
                        node_id,
                        &date_str,
                        &delta.account_id,
                        &delta.protocol,
                        domain,
                        delta.upload_bytes as i64,
                        delta.download_bytes as i64,
                        delta.connections as i64,
                        &batch.recorded_at
                    ],
                )
                .map_err(|err| TrafficCommitError::before_commit("upsert daily_domains", err))?;
            }
        }

        for cp in &batch.upsert_checkpoints {
            if missing(cp.account_id)? {
                continue;
            }
            let stored_domain = if batch.record_domains {
                cp.domain.as_str()
            } else {
                ""
            };
            let node_id = batch.node_id.as_str();
            tx.execute(
                "INSERT INTO connection_checkpoints
                    (node_id, connection_id, account_id, protocol, domain, accounted_upload, accounted_download, closed, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(node_id, connection_id) DO UPDATE SET
                   account_id = excluded.account_id, protocol=excluded.protocol, domain = excluded.domain,
                   accounted_upload = excluded.accounted_upload,
                   accounted_download = excluded.accounted_download,
                   closed = excluded.closed,
                   updated_at = excluded.updated_at",
                params![
                    node_id,
                    &cp.connection_id,
                    &cp.account_id,
                    &cp.protocol,
                    stored_domain,
                    cp.accounted_upload as i64,
                    cp.accounted_download as i64,
                    i64::from(cp.closed),
                    &batch.recorded_at
                ],
            )
            .map_err(|err| TrafficCommitError::before_commit("upsert checkpoint",err))?;
        }

        for conn_id in &batch.remove_checkpoints {
            tx.execute(
                "DELETE FROM connection_checkpoints WHERE node_id = ?1 AND connection_id = ?2",
                params![&batch.node_id, conn_id],
            )
            .map_err(|err| {
                TrafficCommitError::before_commit(&format!("delete checkpoint {conn_id}"), err)
            })?;
        }

        tx.commit()
            .map_err(|err| TrafficCommitError::Uncertain(err.to_string()))?;
        Ok(())
    }

    /// Resolve once for CLI reports. A missing name binds SQL NULL and preserves
    /// the empty report without looking up credentials or re-associating a name.
    pub fn account_id_by_username(&self, username: &str) -> Result<Option<i64>, String> {
        self.conn
            .query_row(
                "SELECT id FROM accounts WHERE username = ?1",
                [username],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| format!("lookup account id: {err}"))
    }

    /// Compute structured `Usage` for `username` in the current billing cycle, aggregating
    /// per-node `billing_multiplier` into server-authoritative `billed_bytes`.
    pub fn user_usage(
        &self,
        username: &str,
        settings: &ServerSettings,
        now_utc: DateTime<Utc>,
    ) -> Result<Usage, String> {
        let id = self.account_id_by_username(username)?;
        self.user_usage_by_id(id, settings, now_utc)
    }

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

    /// Return a contiguous 30-day daily traffic series for `username` ending on `today`.
    pub fn user_daily_series(
        &self,
        username: &str,
        today: NaiveDate,
        days: usize,
    ) -> Result<Vec<DailyTrafficPoint>, String> {
        let id = self.account_id_by_username(username)?;
        self.user_daily_series_by_id(id, today, days)
    }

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

    /// Return top domains for `username` within `[start, end]`.
    pub fn user_top_domains(
        &self,
        username: &str,
        start: NaiveDate,
        end: NaiveDate,
        limit: usize,
    ) -> Result<Vec<DomainTrafficRow>, String> {
        let id = self.account_id_by_username(username)?;
        self.user_top_domains_by_id(id, start, end, limit)
    }

    pub fn user_top_domains_by_id(
        &self,
        account_id: impl Into<Option<i64>>,
        start: NaiveDate,
        end: NaiveDate,
        limit: usize,
    ) -> Result<Vec<DomainTrafficRow>, String> {
        let account_id = account_id.into();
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
                params![account_id, start.to_string(), end.to_string(), limit as i64],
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

    /// Operator summary: per-user traffic ranked by total bytes inside `[start, end]`.
    pub fn operator_traffic_summary(
        &self,
        start: NaiveDate,
        end: NaiveDate,
    ) -> Result<Vec<UserCycleTotals>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT username, protocol, SUM(upload_bytes), SUM(download_bytes)
                 FROM daily_usage JOIN accounts a ON a.id=account_id
                 WHERE usage_date >= ?1 AND usage_date <= ?2
                 GROUP BY username, protocol",
            )
            .map_err(|err| format!("prepare operator_traffic_summary: {err}"))?;
        let rows = stmt
            .query_map(params![start.to_string(), end.to_string()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?.max(0) as u64,
                    r.get::<_, i64>(3)?.max(0) as u64,
                ))
            })
            .map_err(|err| format!("query operator_traffic_summary: {err}"))?;

        let mut acc: BTreeMap<String, UserCycleTotals> = BTreeMap::new();
        for item in rows {
            let (username, protocol, up, down) =
                item.map_err(|err| format!("read summary row: {err}"))?;
            let entry = acc
                .entry(username.clone())
                .or_insert_with(|| UserCycleTotals {
                    username,
                    upload_bytes: 0,
                    download_bytes: 0,
                    total_bytes: 0,
                    by_protocol: BTreeMap::new(),
                });
            entry.upload_bytes = entry.upload_bytes.saturating_add(up);
            entry.download_bytes = entry.download_bytes.saturating_add(down);
            entry.total_bytes = entry.upload_bytes.saturating_add(entry.download_bytes);
            *entry.by_protocol.entry(protocol).or_insert(0) += up.saturating_add(down);
        }

        let mut list: Vec<UserCycleTotals> = acc.into_values().collect();
        list.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| a.username.cmp(&b.username))
        });
        Ok(list)
    }

    /// Operator summary for a billing cycle (aggregated directly from `daily_usage`).
    pub fn operator_traffic_summary_for_cycle(
        &self,
        cycle: &BillingCycle,
    ) -> Result<Vec<UserCycleTotals>, String> {
        self.operator_traffic_summary(cycle.start, cycle.end)
    }

    /// Operator global top domains across all users within `[start, end]`.
    pub fn operator_top_domains(
        &self,
        start: NaiveDate,
        end: NaiveDate,
        limit: usize,
    ) -> Result<Vec<DomainTrafficRow>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT domain, SUM(upload_bytes), SUM(download_bytes), SUM(connections)
                 FROM daily_domains
                 WHERE usage_date >= ?1 AND usage_date <= ?2
                 GROUP BY domain
                 ORDER BY (SUM(upload_bytes) + SUM(download_bytes)) DESC, domain ASC
                 LIMIT ?3",
            )
            .map_err(|err| format!("prepare operator_top_domains: {err}"))?;
        let rows = stmt
            .query_map(
                params![start.to_string(), end.to_string(), limit as i64],
                |r| {
                    Ok(DomainTrafficRow {
                        domain: r.get(0)?,
                        upload_bytes: r.get::<_, i64>(1)?.max(0) as u64,
                        download_bytes: r.get::<_, i64>(2)?.max(0) as u64,
                        connections: r.get::<_, i64>(3)?.max(0) as u64,
                    })
                },
            )
            .map_err(|err| format!("query operator_top_domains: {err}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("read global domain row: {err}"))
    }

    /// Open an existing `sbm.db` (refusing to create missing files) and write a transactional
    /// WAL-safe hot backup at `dest_path` (`0600`) via `VACUUM INTO`, optionally pruning older
    /// `sbm-pre-*.db` backups in the same directory to `keep_latest`.
    pub fn backup_database_file(
        db_path: &Path,
        dest_path: &Path,
        keep_latest: Option<usize>,
    ) -> Result<(), String> {
        if !db_path.is_file() {
            return Err(format!(
                "refusing to back up missing database {}",
                db_path.display()
            ));
        }
        let store = Self::open(db_path)?;
        store.hot_backup_to(dest_path, keep_latest)
    }

    /// Create a transactional WAL-safe hot backup at `dest_path` (`0600`) via `VACUUM INTO`,
    /// optionally pruning older `sbm-pre-*.db` backups in the same directory to `keep_latest`.
    pub fn hot_backup_to(
        &self,
        dest_path: &Path,
        keep_latest: Option<usize>,
    ) -> Result<(), String> {
        let parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|err| format!("create backup dir {}: {err}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o750));
        }

        let leaf = dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid backup destination path: {}", dest_path.display()))?;
        let tmp_path = parent.join(format!(
            ".{leaf}.{}.{}.tmp",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        if tmp_path.exists() {
            let _ = fs::remove_file(&tmp_path);
        }
        let tmp_str = tmp_path
            .to_str()
            .ok_or_else(|| format!("non-UTF-8 backup path: {}", tmp_path.display()))?;

        if let Err(err) = self.conn.execute("VACUUM INTO ?1", params![tmp_str]) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("VACUUM INTO backup {}: {err}", dest_path.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("chmod 0600 {}: {err}", tmp_path.display()));
            }
        }
        fs::rename(&tmp_path, dest_path).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "commit backup {} -> {}: {err}",
                tmp_path.display(),
                dest_path.display()
            )
        })?;

        if let Some(keep) = keep_latest.filter(|&k| k > 0) {
            prune_old_db_backups(parent, keep);
        }
        Ok(())
    }
}

fn prune_old_db_backups(dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut backups: Vec<(std::time::SystemTime, String, std::path::PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if !(name.starts_with("sbm-pre-") && name.ends_with(".db")) {
                return None;
            }
            let path = e.path();
            let meta = fs::symlink_metadata(&path).ok()?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return None;
            }
            let mtime = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            Some((mtime, name, path))
        })
        .collect();
    backups.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    for (_, _, old_path) in backups.into_iter().skip(keep) {
        let _ = fs::remove_file(old_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_db(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sbm-{label}-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        dir.join("sbm.db")
    }

    #[cfg(unix)]
    #[test]
    fn refuse_root_for_service_wal_even_on_read_only_open() {
        let path = Path::new(crate::config::DEFAULT_STATE_DIR).join("sbm.db");
        assert!(
            Store::check_service_owner(&path, true)
                .unwrap_err()
                .contains("root-owned WAL")
        );
        Store::check_service_owner(&path, false).unwrap();
        Store::check_service_owner(Path::new("/tmp/fixture.db"), true).unwrap();
        if rustix::process::geteuid().is_root() {
            assert!(
                Store::open_read_only(&path)
                    .err()
                    .unwrap()
                    .contains("root-owned WAL")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn cold_read_only_wal_needs_sidecars_and_uses_memory_for_temp() {
        use std::os::unix::fs::PermissionsExt;
        let path = fixture_db("cold-wal");
        let dir = path.parent().unwrap();
        drop(Store::open(&path).unwrap());
        assert!(!dir.join("sbm.db-shm").exists());
        if !rustix::process::geteuid().is_root() {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
            let cold = Store::open_read_only(&path);
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(cold.is_err());
            assert!(!dir.join("sbm.db-shm").exists());
            assert!(!dir.join("sbm.db-wal").exists());
        }
        let ro = Store::open_read_only(&path).unwrap();
        assert_eq!(
            ro.conn
                .query_row("PRAGMA temp_store", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        drop(ro);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn migration_conserves_billing_and_replay_and_isolates_reused_names() {
        let path = fixture_db("migration");
        let c = Connection::open(&path).unwrap();
        c.execute_batch(include_str!("../tests/fixtures/sbm-v1.sql"))
            .unwrap();
        c.execute_batch("PRAGMA journal_mode=WAL;
INSERT INTO accounts VALUES(42,'u_123',1,'token','{}','t','t');
INSERT INTO credentials(account_id,protocol,secret) VALUES(42,'naive','secret');
INSERT INTO deleted_accounts VALUES('gone','t');
INSERT INTO daily_usage VALUES('main','2026-01-01','u_123','naive',20,30,'t'),('main','2026-01-01','gone','naive',3,4,'t');
INSERT INTO daily_domains VALUES('main','2026-01-01','u_123','naive','example.org',20,30,1,'t'),('main','2026-01-01','gone','naive','test.org',3,4,1,'t');
INSERT INTO connection_checkpoints VALUES('main','active','u_123','naive','example.org',17,25,0,'t'),('main','deleted','gone','naive','test.org',3,4,0,'t');").unwrap();
        let billed = || {
            c.query_row(
                "SELECT SUM(upload_bytes+download_bytes) FROM daily_usage",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
        };
        let total = billed();
        let totals = |conn: &Connection| -> (i64, i64) {
            conn.query_row(
                "SELECT SUM(accounted_upload), SUM(accounted_download)
                 FROM connection_checkpoints WHERE closed=0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };
        let before = totals(&c);
        assert!(Store::open(&path).err().unwrap().contains("sbm db migrate"));
        assert!(Store::open_read_only(&path).is_err());
        assert_eq!(Store::status(&path).unwrap().user_version, 1);
        let report = Store::migrate_file(&path).unwrap();
        let backup = report.backup.unwrap();
        assert_eq!(Store::status(&backup).unwrap().user_version, 1);
        let archive =
            Connection::open_with_flags(&backup, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let orphan: (i64, i64) = archive
            .query_row(
                "SELECT accounted_upload, accounted_download FROM connection_checkpoints
             WHERE connection_id='deleted' AND username='gone' AND closed=0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(orphan, (3, 4));
        let kept = totals(&c);
        assert_eq!(before, (kept.0 + orphan.0, kept.1 + orphan.1));
        drop(archive);
        assert_eq!((report.migrated_rows, report.orphan_rows), (3, 3));
        assert_eq!((report.migrated_bytes, report.orphan_bytes), (50, 7));
        assert_eq!(total, billed() + report.orphan_bytes);
        assert_eq!(billed(), report.migrated_bytes);
        assert!(
            !c.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .exists([])
                .unwrap()
        );
        assert_eq!(user_version(&c).unwrap(), 2);
        assert!(Store::migrate_file(&path).unwrap().backup.is_none());
        let mut store = Store::open(&path).unwrap();
        let cps = store.load_checkpoints("main").unwrap();
        assert_eq!(cps.len(), 1);
        let cp = &cps["active"];
        assert_eq!(
            (
                cp.account_id,
                cp.accounted_upload,
                cp.accounted_download,
                cp.closed
            ),
            (42, 17, 25, false)
        );
        let roster = store.build_server_roster("main", false).unwrap();
        assert_eq!(roster.naive[0].principal, "u.42");
        assert!(store.delete_account("u_123").unwrap());
        for table in [
            "daily_usage",
            "daily_domains",
            "credentials",
            "connection_checkpoints",
        ] {
            assert_eq!(
                c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        let replacement = store.create_account("u_123", &[Protocol::Naive]).unwrap();
        assert!(replacement.id > 42);
        let day = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        let delta = |account_id, upload_bytes| UsageDelta {
            node_id: "main".into(),
            usage_date: day,
            account_id,
            protocol: "naive".into(),
            domain: Some("example.org".into()),
            upload_bytes,
            download_bytes: 0,
            connections: 1,
        };
        store
            .apply_traffic_batch(&TrafficBatch {
                node_id: "main".into(),
                deltas: vec![delta(42, 999), delta(replacement.id, 5)],
                upsert_checkpoints: vec![cp.clone()],
                record_domains: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(billed(), 5);
        assert_eq!(
            store.user_daily_series("u_123", day, 1).unwrap()[0].upload_bytes,
            5
        );
        assert!(store.load_checkpoints("main").unwrap().is_empty());
        drop(store);
        drop(c);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn failed_foreign_key_check_rolls_back_the_whole_migration() {
        let path = fixture_db("invalid-fk");
        let c = Connection::open(&path).unwrap();
        c.execute_batch(include_str!("../tests/fixtures/sbm-v1.sql"))
            .unwrap();
        c.execute_batch("PRAGMA foreign_keys=OFF; INSERT INTO credentials(account_id,protocol,secret) VALUES(999,'naive','secret');").unwrap();
        assert!(
            Store::migrate_file(&path)
                .unwrap_err()
                .contains("foreign_key_check")
        );
        assert_eq!(user_version(&c).unwrap(), 1);
        assert!(c.prepare("SELECT username FROM daily_usage").is_ok());
        drop(c);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn rotate_reserves_writer_before_reading_accounts_or_credentials() {
        let path = fixture_db("rotate");
        let mut store = Store::open(&path).unwrap();
        let mut other = Store::open(&path).unwrap();
        store.conn.busy_timeout(std::time::Duration::ZERO).unwrap();
        let tx = other
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        tx.execute_batch(
            "INSERT INTO accounts VALUES(1,'alice',1,'token','{}','t','t');
INSERT INTO credentials(account_id,protocol,secret) VALUES(1,'naive','old');",
        )
        .unwrap();
        // A read before BEGIN IMMEDIATE would instead return 'account not found'.
        assert!(
            store
                .rotate_credentials("alice", None)
                .unwrap_err()
                .contains("begin rotate tx")
        );
        tx.commit().unwrap();
        assert_eq!(
            store.rotate_credentials("alice", None).unwrap(),
            [Protocol::Naive]
        );
        assert_ne!(
            store.account_credentials(1).unwrap()[0]
                .secret
                .expose_secret(),
            "old"
        );
        drop(store);
        drop(other);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn ordinary_rotation_never_prunes_the_migration_archive() {
        let path = fixture_db("retention");
        Connection::open(&path)
            .unwrap()
            .execute_batch(include_str!("../tests/fixtures/sbm-v1.sql"))
            .unwrap();
        let archive = Store::migrate_file(&path).unwrap().backup.unwrap();
        assert!(
            archive
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("sbm-migration-v1-to-v2-")
        );
        let original = fs::read(&archive).unwrap();
        let dir = archive.parent().unwrap();
        for i in 0..6 {
            Store::backup_database_file(&path, &dir.join(format!("sbm-pre-{i}.db")), Some(5))
                .unwrap();
        }
        assert_eq!(fs::read(&archive).unwrap(), original);
        assert_eq!(
            fs::read_dir(dir)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|f| f.file_name().to_string_lossy().starts_with("sbm-pre-"))
                .count(),
            5
        );
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn hot_backup_works_on_live_wal_db_and_prunes_old_backups() {
        let dir = std::env::temp_dir().join(format!("sbm-backup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("sbm.db");
        let mut store = Store::open(&db_path).unwrap();
        store.create_account("alice", &[Protocol::Trojan]).unwrap();

        let backups = dir.join("backups");
        for i in 1..=4 {
            let dst = backups.join(format!("sbm-pre-rel-000{i}-20261209T00000{i}Z.db"));
            Store::backup_database_file(&db_path, &dst, Some(2)).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(15));
        }

        // Missing source DB fails closed without creating a file.
        let missing = dir.join("does-not-exist.db");
        assert!(Store::backup_database_file(&missing, &backups.join("x.db"), Some(2)).is_err());
        assert!(!missing.exists());

        let remaining: Vec<String> = fs::read_dir(&backups)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(remaining.len(), 2);

        // Verify the retained backup opens cleanly and holds alice.
        let restored = Store::open_read_only(&backups.join(&remaining[0])).unwrap();
        assert_eq!(restored.list_accounts().unwrap().len(), 1);
        assert_eq!(restored.list_accounts().unwrap()[0].username, "alice");

        let _ = fs::remove_dir_all(&dir);
    }
}
