//! SQLite WAL credentials store (`sbm.db`) for accounts, protocol credentials, and node secrets.
//!
//! As of schema `v3`, high-frequency telemetry (`daily_usage`, `daily_domains`) lives in the
//! sibling `telemetry.db` owned exclusively by `sbm serve` (see [`crate::telemetry`]).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::Path;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use sbm_config::{ServerRoster, ServerUserCredential};
use sbm_crypto::{constant_time_eq, derive_node_credential, encode_subscription_token_bytes};
use sbm_model::{
    Hysteria2Endpoint, NaiveEndpoint, NodeProtocols, NodeSelectionMode, Protocol,
    SUPPORTED_PROTOCOLS, Secret, SnellEndpoint, TrojanEndpoint, is_valid_subscription_token,
    parse_version, validate_node_id, validate_username,
};
use serde::{Deserialize, Serialize};

use crate::config::{NodeAccessMode, NodeSettings, ServerSettings, generate_hex_secret};
use crate::telemetry::{
    TelemetryStore, ensure_distinct_telemetry_path, ensure_not_same_file, existing_sqlite_sidecar,
    existing_telemetry_artifact, telemetry_db_path, try_acquire_telemetry_lock,
};

use crate::quota::{
    CycleIdentity, MonthlyQuota, NodeEnforcementReceipt, OverrideMode, ProviderObservation,
};

pub const SCHEMA_VERSION: i64 = 5;

/// Minimum bundled SQLite version avoiding the upstream WAL-reset corruption bug
/// (3.51.3+ mainline excludes all vulnerable 3.50.x and 3.51.0–3.51.2 releases).
pub const MINIMUM_SQLITE_VERSION: &str = "3.51.3";

/// Pure 3-table credentials schema (`v3`).
const SCHEMA_V3_SQL: &str = r#"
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

CREATE TABLE IF NOT EXISTS node_secrets (
    node_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    secret TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, kind)
);
"#;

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
/// Empty `allowed_nodes` authorizes only default-access nodes in manual/auto modes.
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
    fn validate_access(&self, s: &ServerSettings, protocols: &[Protocol]) -> Result<(), String> {
        if let Some(p) = &self.preferred_node
            && !s.account_allows_node(self, p)
        {
            return Err(format!("preferred node '{p}' is not authorized"));
        }
        if !s.nodes.iter().any(|(id, n)| {
            self.allows_node(id, n.effective_access())
                && protocols
                    .iter()
                    .any(|p| *p != Protocol::Snell || n.snell_port.is_some())
        }) {
            return Err("no authorized node supports an enabled protocol credential".into());
        }
        Ok(())
    }
    pub fn allows_node(&self, node_id: &str, access: NodeAccessMode) -> bool {
        if self.mode == NodeSelectionMode::Pinned {
            return match (&self.preferred_node, self.allowed_nodes.as_slice()) {
                (Some(pref), []) => pref == node_id && access == NodeAccessMode::Default,
                (Some(pref), allowed) => pref == node_id && allowed.iter().any(|n| n == pref),
                (None, [only]) => only == node_id,
                (None, _) => false,
            };
        }
        if self.allowed_nodes.is_empty() {
            access == NodeAccessMode::Default
        } else {
            self.allowed_nodes.iter().any(|n| n == node_id)
        }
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
    pub privileged: bool,
    pub monthly_quota_bytes: Option<u64>,
    pub subscription_token: Secret<String>,
    pub node_policy: AccountNodePolicy,
    pub created_at: String,
    pub updated_at: String,
    pub protocols: Vec<Protocol>,
}

const ACCOUNT_SELECT: &str = "SELECT id, username, enabled, subscription_token, node_policy,
    created_at, updated_at, privileged, monthly_quota_bytes FROM accounts";

fn account_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AccountRecord> {
    Ok(AccountRecord {
        id: row.get(0)?,
        username: row.get(1)?,
        enabled: row.get(2)?,
        subscription_token: Secret::new(row.get(3)?),
        node_policy: parse_node_policy(&row.get::<_, String>(4)?).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, e.into())
        })?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
        privileged: row.get(7)?,
        monthly_quota_bytes: row.get::<_, Option<i64>>(8)?.map(|bytes| bytes as u64),
        protocols: Vec::new(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeQuotaOverride {
    pub cycle: CycleIdentity,
    pub mode: OverrideMode,
    pub updated_at: String,
    pub expires_at_unix: Option<i64>,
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

fn sync_file(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|err| format!("fsync {}: {err}", path.display()))
}

fn sync_parent_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|err| format!("fsync dir {}: {err}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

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

/// SQLite WAL credentials store handle.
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
    pub telemetry_db: Option<std::path::PathBuf>,
    /// Final telemetry rows migrated into `telemetry.db` (`daily_usage` + coalesced `daily_domains`).
    pub migrated_rows: i64,
    /// Ephemeral `connection_checkpoints` rows intentionally dropped during `v2 -> v3`.
    pub discarded_checkpoints: i64,
    /// Unmatched rows omitted during `v1 -> v2` (preserved in the pre-migration backup).
    pub orphan_rows: i64,
    /// Only `daily_usage` is billable; domains and checkpoints duplicate those bytes.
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

fn verify_grouped_migration_conservation(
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

fn migrate_v3_to_v4(tx: &Connection) -> Result<(), String> {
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

fn migrate_v4_to_v5(tx: &Connection) -> Result<(), String> {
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

fn bump_authorization_generation(tx: &Connection) -> Result<i64, String> {
    tx.query_row(
        "UPDATE authorization_generation SET generation=generation+1, updated_at=?1
                  WHERE id=1 RETURNING generation",
        [now_rfc3339()],
        |r| r.get(0),
    )
    .map_err(|e| format!("advance authorization generation: {e}"))
}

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
    fn from_connection(conn: Connection) -> Self {
        Self {
            conn,
            #[cfg(test)]
            before_credentials: Default::default(),
        }
    }

    pub fn status(path: &Path) -> Result<DbStatus, String> {
        Self::check_service_user(path)?;
        ensure_not_same_file(path, &telemetry_db_path(path))?;
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("open database for status: {e}"))?;
        Ok(DbStatus {
            schema_version: SCHEMA_VERSION,
            user_version: user_version(&conn)?,
        })
    }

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

    pub(crate) fn check_service_user(path: &Path) -> Result<(), String> {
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

    /// Open a current credentials database without creating or migrating it.
    pub fn open_existing_rw(path: &Path) -> Result<Self, String> {
        Self::check_service_user(path)?;
        ensure_not_same_file(path, &telemetry_db_path(path))?;
        let meta =
            fs::metadata(path).map_err(|e| format!("open sqlite {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "open sqlite {}: not a regular file",
                path.display()
            ));
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|e| format!("open sqlite {}: {e}", path.display()))?;
        assert_safe_sqlite_version(&conn)?;
        if conn.is_readonly("main").map_err(|e| e.to_string())? {
            return Err("sbm.db is read-only".into());
        }
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
            .map_err(|e| e.to_string())?;
        require_current(user_version(&conn)?)?;
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .map_err(|e| format!("read sqlite journal_mode: {e}"))?;
        if !mode.eq_ignore_ascii_case("wal") {
            let _: String = conn
                .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
                .map_err(|e| format!("enable sqlite WAL: {e}"))?;
        }
        Ok(Self::from_connection(conn))
    }

    /// Open `sbm.db` read-write (initializing `v5` when empty).
    ///
    /// Refuses to initialize a brand-new `sbm.db` next to an orphaned `telemetry.db*` artifact
    /// so fresh `AUTOINCREMENT` account IDs can never silently inherit prior accounts' telemetry.
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::check_service_user(path)?;
        ensure_not_same_file(path, &telemetry_db_path(path))?;
        let nonexistent = match fs::metadata(path) {
            Ok(_) => false,
            Err(err) if err.kind() == ErrorKind::NotFound => true,
            Err(err) => return Err(format!("inspect sqlite {}: {err}", path.display())),
        };
        if nonexistent {
            let tpath = telemetry_db_path(path);
            if let Some(orphan) = existing_telemetry_artifact(&tpath)? {
                return Err(format!(
                    "refusing to initialize fresh sbm.db next to orphaned telemetry artifact {}; move aside old {}* files first to prevent cross-account telemetry attribution",
                    orphan.display(),
                    tpath.display()
                ));
            }
        }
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
        store.configure_or_initialize(Some(path), true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(store)
    }

    /// Load per-node shared secrets for `sbm serve` with **zero RW opens** on normal restarts.
    ///
    /// - Confirmed absent `sbm.db`: cold bootstrap via `Store::open` + `ensure_all_nodes_secrets`.
    /// - Existing `sbm.db` with complete node secrets: strictly `open_read_only`.
    /// - Existing `sbm.db` missing secret bundle(s) for newly configured node(s): brief RW open
    ///   to insert missing bundles only, immediately dropped, then reloaded read-only.
    /// - Permission/corruption/old-schema errors propagate directly (never treated as absence).
    pub fn load_or_bootstrap_serve_secrets(
        path: &Path,
        settings: &ServerSettings,
    ) -> Result<BTreeMap<String, NodeSecretSet>, String> {
        Self::check_service_user(path)?;
        match fs::metadata(path) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let mut rw = Self::open(path)?;
                let secrets = rw.ensure_all_nodes_secrets(settings)?;
                drop(rw);
                return Ok(secrets);
            }
            Err(err) => {
                return Err(format!(
                    "inspect credentials database {}: {err}",
                    path.display()
                ));
            }
            Ok(_) => {}
        }

        let ro = Self::open_read_only(path)?;
        let mut secrets = BTreeMap::new();
        let mut missing = Vec::new();
        for node_id in settings.nodes.keys() {
            match ro.get_node_secrets(node_id)? {
                Some(set) => {
                    secrets.insert(node_id.clone(), set);
                }
                None => missing.push(node_id.clone()),
            }
        }
        if missing.is_empty() {
            return Ok(secrets);
        }
        drop(ro);

        let mut rw = Self::open(path)?;
        for node_id in &missing {
            rw.ensure_node_secrets(node_id)?;
        }
        drop(rw);

        let ro = Self::open_read_only(path)?;
        let mut reloaded = BTreeMap::new();
        for node_id in settings.nodes.keys() {
            let set = ro.get_node_secrets(node_id)?.ok_or_else(|| {
                format!("node_secrets still missing for {node_id} after initialization")
            })?;
            reloaded.insert(node_id.clone(), set);
        }
        Ok(reloaded)
    }

    /// SQLite may still need writable WAL sidecars; never bypass them with immutable=1.
    pub fn open_read_only(path: &Path) -> Result<Self, String> {
        Self::check_service_user(path)?;
        ensure_not_same_file(path, &telemetry_db_path(path))?;
        match fs::metadata(path) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                return Err(format!(
                    "database path is not a regular file: {}",
                    path.display()
                ));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(format!("database file does not exist: {}", path.display()));
            }
            Err(err) => {
                return Err(format!("inspect database file {}: {err}", path.display()));
            }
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
        store.configure_or_initialize(None, false)?;
        Ok(store)
    }

    fn configure_or_initialize(
        &self,
        db_path: Option<&Path>,
        enable_wal: bool,
    ) -> Result<(), String> {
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
                if let Some(path) = db_path {
                    let tpath = telemetry_db_path(path);
                    if let Some(orphan) = existing_telemetry_artifact(&tpath)? {
                        return Err(format!(
                            "refusing to initialize fresh sbm.db next to orphaned telemetry artifact {}; move aside old {}* files first to prevent cross-account telemetry attribution",
                            orphan.display(),
                            tpath.display()
                        ));
                    }
                }
                tx.execute_batch(SCHEMA_V3_SQL)
                    .map_err(|e| format!("initialize sbm.db schema: {e}"))?;
                migrate_v3_to_v4(&tx)?;
                migrate_v4_to_v5(&tx)?;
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

    /// Ensure all 3 server-owned secrets (`connection_api`, `hysteria2_obfs`, `snell_psk`)
    /// exist for `node_id` via `INSERT OR IGNORE`, preserving any previously generated values.
    pub fn ensure_node_secrets(&mut self, node_id: &str) -> Result<NodeSecretSet, String> {
        validate_node_id(node_id)?;
        let ts = now_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin ensure_node_secrets tx for {node_id}: {err}"))?;
        let mut inserted = 0;
        for kind in NodeSecretKind::ALL {
            let candidate = generate_hex_secret(24)?;
            inserted += tx
                .execute(
                    "INSERT OR IGNORE INTO node_secrets (node_id, kind, secret, updated_at)
                 VALUES (?1, ?2, ?3, ?4)",
                    params![node_id, kind.as_str(), &candidate, &ts],
                )
                .map_err(|err| format!("ensure node_secret {node_id}/{kind}: {err}"))?;
        }
        if inserted > 0 {
            bump_authorization_generation(&tx)?;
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
        bump_authorization_generation(&tx)?;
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
        self.create_account_with_options(username, protocols, false, None)
    }

    pub fn create_account_with_options(
        &mut self,
        username: &str,
        protocols: &[Protocol],
        privileged: bool,
        monthly_quota: Option<MonthlyQuota>,
    ) -> Result<AccountRecord, String> {
        self.create_account_with_policy(username, protocols, privileged, monthly_quota, None)
    }
    pub fn create_account_with_policy(
        &mut self,
        username: &str,
        protocols: &[Protocol],
        privileged: bool,
        monthly_quota: Option<MonthlyQuota>,
        initial: Option<(&ServerSettings, AccountNodePolicy)>,
    ) -> Result<AccountRecord, String> {
        validate_username(username)?;
        let token = random_subscription_token()?;
        let ts = now_rfc3339();
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin create_account tx: {err}"))?;
        let policy = if let Some((settings, policy)) = initial {
            policy.validate_access(settings, protocols)?;
            policy
        } else {
            AccountNodePolicy::default()
        };
        let encoded = serde_json::to_string(&policy).map_err(|e| e.to_string())?;

        tx.execute(
            "INSERT INTO accounts (username, enabled, subscription_token, created_at, updated_at, privileged, monthly_quota_bytes,node_policy)
             VALUES (?1, 1, ?2, ?3, ?3, ?4, ?5,?6)",
            params![username, token.expose_secret(), &ts, privileged, monthly_quota.map(|q| q.bytes() as i64),encoded],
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

        bump_authorization_generation(&tx)?;
        tx.commit()
            .map_err(|err| format!("commit create_account: {err}"))?;
        self.get_account(username)?
            .ok_or_else(|| "created account disappeared".to_string())
    }

    pub fn authorization_generation(&self) -> Result<i64, String> {
        self.conn
            .query_row(
                "SELECT generation FROM authorization_generation WHERE id=1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
    }

    // Single-statement account mutations and their generation must commit together.
    fn execute_authorization_change(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<usize, String> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(|e| e.to_string())?;
        let changed = tx.execute(sql, params).map_err(|e| e.to_string())?;
        if changed != 0 {
            bump_authorization_generation(&tx)?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(changed)
    }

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

    pub fn database_identity(&self) -> Result<String, String> {
        self.conn
            .query_row(
                "SELECT identity FROM database_identity WHERE id=1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("read database identity: {e}"))
    }

    pub fn set_account_privilege(
        &mut self,
        username: &str,
        privileged: bool,
    ) -> Result<AccountRecord, String> {
        self.execute_authorization_change(
            "UPDATE accounts SET privileged=?1, updated_at=?2 WHERE username=?3",
            params![privileged, now_rfc3339(), username],
        )
        .map_err(|e| format!("update privilege: {e}"))?;
        self.get_account(username)?
            .ok_or_else(|| format!("account not found: {username}"))
    }

    pub fn set_account_quota(
        &mut self,
        username: &str,
        monthly_quota: Option<MonthlyQuota>,
    ) -> Result<AccountRecord, String> {
        self.execute_authorization_change(
            "UPDATE accounts SET monthly_quota_bytes=?1, updated_at=?2 WHERE username=?3",
            params![
                monthly_quota.map(|q| q.bytes() as i64),
                now_rfc3339(),
                username
            ],
        )
        .map_err(|e| format!("update quota: {e}"))?;
        self.get_account(username)?
            .ok_or_else(|| format!("account not found: {username}"))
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

    pub fn account_names(&self) -> Result<HashMap<i64, String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT id,username FROM accounts")
            .map_err(|e| e.to_string())?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .and_then(|rows| rows.collect())
            .map_err(|e| e.to_string())
    }

    /// Resolve an account ID by username (missing name returns `Ok(None)`).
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

    fn with_credentials(
        &self,
        mut account: AccountRecord,
    ) -> Result<AccountWithCredentials, String> {
        let credentials = self.account_credentials(account.id)?;
        account.protocols = credentials
            .iter()
            .filter(|c| account.enabled && c.enabled)
            .map(|c| c.protocol)
            .collect();
        Ok(AccountWithCredentials {
            account,
            credentials,
        })
    }

    /// Fetch a single account by username.
    pub fn get_account(&self, username: &str) -> Result<Option<AccountRecord>, String> {
        self.conn
            .query_row(
                &format!("{ACCOUNT_SELECT} WHERE username=?1"),
                [username],
                account_row,
            )
            .optional()
            .map_err(|e| format!("query account {username}: {e}"))?
            .map(|account| self.with_credentials(account).map(|row| row.account))
            .transpose()
    }

    /// List all accounts ordered by ID.
    pub fn list_accounts(&self) -> Result<Vec<AccountRecord>, String> {
        Ok(self
            .accounts_with_credentials()?
            .into_iter()
            .map(|row| row.account)
            .collect())
    }

    pub(crate) fn accounts_with_credentials(&self) -> Result<Vec<AccountWithCredentials>, String> {
        let mut stmt = self
            .conn
            .prepare(&format!("{ACCOUNT_SELECT} ORDER BY id"))
            .map_err(|err| format!("prepare list_accounts: {err}"))?;
        stmt.query_map([], account_row)
            .map_err(|e| e.to_string())?
            .map(|row| self.with_credentials(row.map_err(|e| format!("read account row: {e}"))?))
            .collect()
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
            .execute_authorization_change(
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
        settings: &ServerSettings,
        mutator: F,
    ) -> Result<(AccountNodePolicy, bool), String>
    where
        F: FnOnce(&mut AccountNodePolicy) -> Result<bool, String>,
    {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|err| format!("begin node_policy tx for {username}: {err}"))?;
        let raw: Option<(i64, String)> = tx
            .query_row(
                "SELECT id,node_policy FROM accounts WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|err| format!("read node_policy for {username}: {err}"))?;
        let Some((id, policy_raw)) = raw else {
            return Err(format!("account not found: {username}"));
        };
        let mut policy = parse_node_policy(&policy_raw)?;
        let changed = mutator(&mut policy)?;
        if changed {
            let protocols = Self::credentials_for(&tx, id)?
                .into_iter()
                .filter(|c| c.enabled)
                .map(|c| c.protocol)
                .collect::<Vec<_>>();
            policy.validate_access(settings, &protocols)?;
            let encoded = serde_json::to_string(&policy)
                .map_err(|err| format!("serialize node_policy for {username}: {err}"))?;
            tx.execute(
                "UPDATE accounts SET node_policy = ?1, updated_at = ?2 WHERE username = ?3",
                params![encoded, now_rfc3339(), username],
            )
            .map_err(|err| format!("update node_policy for {username}: {err}"))?;
            bump_authorization_generation(&tx)?;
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
        let mut stmt = conn
            .prepare(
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
            .execute_authorization_change(
                "UPDATE accounts SET enabled = ?1, updated_at = ?2 WHERE username = ?3",
                params![i64::from(enabled), now_rfc3339(), username],
            )
            .map_err(|err| format!("update account {username}: {err}"))?;
        Ok(changed > 0)
    }

    /// Atomically delete an account and its credentials (`ON DELETE CASCADE`) in `sbm.db`.
    ///
    /// Historical telemetry in `telemetry.db` is keyed by non-reused `AUTOINCREMENT` `account_id`,
    /// becomes immediately invisible on all queries, and expires via date-TTL retention windows.
    pub fn delete_account(&mut self, username: &str) -> Result<bool, String> {
        self.execute_authorization_change(
            "DELETE FROM accounts WHERE username=?1",
            params![username],
        )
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
        bump_authorization_generation(&tx)?;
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
            .prepare(&format!("{ACCOUNT_SELECT} WHERE enabled=1 ORDER BY id"))
            .map_err(|err| format!("prepare find_account_by_token: {err}"))?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut matched = None;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let stored: String = row.get("subscription_token").map_err(|e| e.to_string())?;
            if constant_time_eq(stored.as_bytes(), token.as_bytes()) {
                matched = Some(account_row(row).map_err(|e| e.to_string())?);
            }
        }
        matched
            .map(|account| self.with_credentials(account))
            .transpose()
    }

    /// Project accounts authorized for `node_id` into a `ServerRoster` using per-node
    /// HMAC-derived credentials (`sbm-cred-v1`) so compromising one node never exposes master seeds.
    pub fn build_server_roster(
        &self,
        node_id: &str,
        access: NodeAccessMode,
        snell_enabled: bool,
    ) -> Result<ServerRoster, String> {
        let accounts = self.read_snapshot(Self::accounts_with_credentials)?;
        Ok(Self::project_roster(
            accounts,
            node_id,
            access,
            snell_enabled,
        ))
    }

    pub(crate) fn project_roster(
        accounts: Vec<AccountWithCredentials>,
        node_id: &str,
        access: NodeAccessMode,
        snell_enabled: bool,
    ) -> ServerRoster {
        let mut roster = ServerRoster::default();
        for AccountWithCredentials {
            account,
            credentials,
        } in accounts
        {
            if !account.node_policy.allows_node(node_id, access) {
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
        roster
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
        if let Err(err) = sync_file(&tmp_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        fs::rename(&tmp_path, dest_path).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "commit backup {} -> {}: {err}",
                tmp_path.display(),
                dest_path.display()
            )
        })?;
        sync_parent_dir(dest_path)?;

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
    use crate::telemetry::{DomainRowDelta, UsageRowDelta};
    use chrono::NaiveDate;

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
    fn v3_upgrade_preserves_live_telemetry_wal_or_absence_and_resumes_after_commit() {
        for live in [true, false] {
            let path = fixture_db("upgrade-v3");
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA_V3_SQL).unwrap();
            conn.execute_batch(
                "PRAGMA user_version=3;
              INSERT INTO accounts VALUES(1,'alice',1,'tok','{}','t','t');
              INSERT INTO credentials VALUES(8,1,'naive','seed',1);
              INSERT INTO node_secrets VALUES('main','connection_api','fixture','t');
              UPDATE sqlite_sequence SET seq=50 WHERE name IN ('accounts','credentials');
              CREATE INDEX preserved ON credentials(account_id);",
            )
            .unwrap();
            drop(conn);
            let tpath = telemetry_db_path(&path);
            let wal = tpath.with_file_name("telemetry.db-wal");
            let telemetry = live.then(|| {
                let t = TelemetryStore::open(&tpath).unwrap();
                t.conn()
                    .execute_batch(
                        "PRAGMA wal_autocheckpoint=0;
                    INSERT INTO daily_usage VALUES ('main','2026-01-01',1,'naive',1,2,'t');
                    PRAGMA wal_checkpoint(TRUNCATE);
                    UPDATE daily_usage SET upload_bytes=42;",
                    )
                    .unwrap();
                assert!(fs::metadata(&wal).unwrap().len() > 32);
                t
            });
            let snapshot = || (fs::read(&tpath).ok(), fs::read(&wal).ok());
            let before = snapshot();
            let report = Store::migrate_file(&path).unwrap();
            assert!(report.telemetry_db.is_none());
            assert_eq!(
                Store::status(&report.backup.unwrap()).unwrap().user_version,
                3
            );
            let mut store = Store::open(&path).unwrap();
            let identity = store.database_identity().unwrap();
            assert_eq!(identity.len(), 32);
            assert!(identity.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(Store::status(&path).unwrap().user_version, SCHEMA_VERSION);
            assert_eq!(store.list_node_secrets().unwrap()[0].node_id, "main");
            assert!(Store::migrate_file(&path).unwrap().backup.is_none());
            assert_eq!(
                Store::open_read_only(&path)
                    .unwrap()
                    .database_identity()
                    .unwrap(),
                identity
            );
            assert_eq!(snapshot(), before);
            if let Some(t) = telemetry {
                assert_eq!(
                    t.conn()
                        .query_row("SELECT upload_bytes FROM daily_usage", [], |r| r
                            .get::<_, i64>(0))
                        .unwrap(),
                    42
                );
            }
            let alice = store.get_account("alice").unwrap().unwrap();
            assert!(!alice.privileged && alice.monthly_quota_bytes.is_none());
            assert_eq!(alice.protocols, [Protocol::Naive]);
            assert_eq!(
                store.create_account("bob", &[Protocol::Naive]).unwrap().id,
                51
            );
            assert_eq!(
                store
                    .conn
                    .query_row(
                        "SELECT max(id) FROM credentials INDEXED BY preserved",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                51
            );
            drop(store);
            fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
    }

    #[test]
    fn v2_split_failures_before_and_after_publication_roll_back_with_recovery_guidance() {
        for published in [false, true] {
            let path = fixture_db("split-fault");
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(include_str!("../tests/fixtures/sbm-v2.sql"))
                .unwrap();
            // Fail export before publication, or force v4 DDL to fail after publication.
            conn.execute_batch(if published {
                "CREATE TABLE database_identity (dummy TEXT)"
            } else {
                "DROP TABLE daily_domains"
            })
            .unwrap();
            drop(conn);
            let error = Store::migrate_file(&path).unwrap_err();
            assert!(
                error.contains("keep services stopped") && error.contains("move aside"),
                "{error}"
            );
            assert_eq!(Store::status(&path).unwrap().user_version, 2);
            assert_eq!(telemetry_db_path(&path).exists(), published);
            if published {
                assert!(
                    Store::migrate_file(&path)
                        .unwrap_err()
                        .contains("refusing to overwrite")
                );
            }
            fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
    }

    #[test]
    fn v4_upgrade_preserves_authorization_and_existing_rw_never_bootstraps() {
        let path = fixture_db("upgrade-v4");
        assert!(Store::open_existing_rw(&path).is_err());
        assert!(!path.exists());
        let c = Connection::open(&path).unwrap();
        c.execute_batch(SCHEMA_V3_SQL).unwrap();
        migrate_v3_to_v4(&c).unwrap();
        c.execute_batch("PRAGMA user_version=4;
            INSERT INTO accounts VALUES(7,'alice',1,'tok','{}','t','t',1,123);
            INSERT INTO credentials VALUES(8,7,'trojan','seed',1);
            INSERT INTO node_secrets VALUES('main','connection_api','fixture','t');
            INSERT INTO node_quota_overrides VALUES('main','UTC',1,'2028-01-01','2028-01-31','allow','t');").unwrap();
        drop(c);
        assert!(Store::open_existing_rw(&path).is_err());
        let report = Store::migrate_file(&path).unwrap();
        assert_eq!(
            Store::status(&report.backup.unwrap()).unwrap().user_version,
            4
        );
        let mut db = Store::open_existing_rw(&path).unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 1);
        let a = db.get_account("alice").unwrap().unwrap();
        assert!(a.privileged);
        assert_eq!(a.monthly_quota_bytes, Some(123));
        assert_eq!(
            db.account_credentials(a.id).unwrap()[0]
                .secret
                .expose_secret(),
            "seed"
        );
        assert_eq!(db.list_node_secrets().unwrap()[0].node_id, "main");
        let old = db.get_node_quota_override("main").unwrap().unwrap();
        assert_eq!(old.mode, OverrideMode::Allow);
        assert_eq!(old.expires_at_unix, None);
        let new = db
            .set_node_quota_override_with_expiry(&old.cycle, OverrideMode::Protect, Some(100))
            .unwrap();
        assert_eq!(db.get_node_quota_override("main").unwrap(), Some(new));
        assert_eq!(db.authorization_generation().unwrap(), 2);
        db.set_node_quota_override(&old.cycle, OverrideMode::Allow)
            .unwrap();
        assert_eq!(
            db.get_node_quota_override("main")
                .unwrap()
                .unwrap()
                .expires_at_unix,
            None
        );
        assert_eq!(db.authorization_generation().unwrap(), 3);
        assert!(db.clear_node_quota_override("main", None).unwrap());
        assert!(!db.clear_node_quota_override("main", None).unwrap());
        assert_eq!(db.authorization_generation().unwrap(), 4);
        drop(db);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn authorization_generation_tracks_dataplane_mutations_atomically() {
        let mut db = Store::open_in_memory().unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 1);
        db.ensure_node_secrets("main").unwrap();
        db.ensure_node_secrets("main").unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 2);
        db.rotate_node_secrets("main", &[NodeSecretKind::SnellPsk])
            .unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 3);
        db.create_account("alice", &[Protocol::Trojan]).unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 4);
        db.set_account_enabled("alice", false).unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 5);
        db.set_account_privilege("alice", true).unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 6);
        db.set_account_quota("alice", Some(MonthlyQuota::new(20).unwrap()))
            .unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 7);
        db.set_account_node_policy(
            "alice",
            &AccountNodePolicy {
                allowed_nodes: vec!["edge".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 8);
        db.rotate_credentials("alice", None).unwrap();
        db.reset_subscription_link("alice").unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 9);
        db.delete_account("alice").unwrap();
        assert_eq!(db.authorization_generation().unwrap(), 10);
        db.conn
            .execute("DELETE FROM authorization_generation", [])
            .unwrap();
        assert!(db.create_account("bob", &[Protocol::Trojan]).is_err());
        assert!(db.get_account("bob").unwrap().is_none());
    }

    #[test]
    fn provider_ordering_and_receipt_writeback_are_independent() {
        let mut db = Store::open_in_memory().unwrap();
        let mut obs = ProviderObservation {
            node_id: "edge".into(),
            used_bytes: 90,
            plan_total_bytes: 100,
            next_reset_unix: 500,
            provider_suspended: Some(false),
            observed_at_unix: 100,
            observation_generation: 2,
        };
        for invalid in [
            ProviderObservation {
                used_bytes: u64::MAX,
                ..obs.clone()
            },
            ProviderObservation {
                plan_total_bytes: u64::MAX,
                ..obs.clone()
            },
            ProviderObservation {
                plan_total_bytes: 0,
                ..obs.clone()
            },
            ProviderObservation {
                observation_generation: 0,
                ..obs.clone()
            },
            ProviderObservation {
                next_reset_unix: 0,
                ..obs.clone()
            },
            ProviderObservation {
                observed_at_unix: 0,
                ..obs.clone()
            },
        ] {
            assert!(db.upsert_provider_observation(&invalid).is_err());
        }
        assert!(db.upsert_provider_observation(&obs).unwrap());
        assert!(!db.upsert_provider_observation(&obs).unwrap());
        let original = obs.clone();
        obs.observed_at_unix += 1;
        assert!(!db.upsert_provider_observation(&obs).unwrap());
        obs.used_bytes += 1;
        assert_eq!(
            db.upsert_provider_observation(&obs).unwrap_err(),
            "conflicting provider observation at same generation"
        );
        obs.observation_generation = 1;
        assert!(!db.upsert_provider_observation(&obs).unwrap());
        assert_eq!(db.get_provider_observation("edge").unwrap(), Some(original));
        assert_eq!(db.authorization_generation().unwrap(), 2);
        obs.observation_generation = 3;
        assert!(db.upsert_provider_observation(&obs).unwrap());
        assert_eq!(db.list_provider_observations().unwrap()["edge"], obs);
        assert_eq!(db.authorization_generation().unwrap(), 3);

        let mut r = NodeEnforcementReceipt {
            node_id: "edge".into(),
            applied_generation: 2,
            roster_digest: "digest".into(),
            verification_level: "verified".into(),
            verified_at_unix: 101,
        };
        assert!(db.record_node_enforcement_receipt(&r).unwrap());
        r.verified_at_unix += 1;
        assert!(db.record_node_enforcement_receipt(&r).unwrap());
        assert_eq!(
            db.get_node_enforcement_receipt("edge").unwrap(),
            Some(r.clone())
        );
        r.applied_generation = 3;
        assert!(db.record_node_enforcement_receipt(&r).unwrap());
        let stale = NodeEnforcementReceipt {
            applied_generation: 2,
            ..r.clone()
        };
        assert!(!db.record_node_enforcement_receipt(&stale).unwrap());
        assert_eq!(db.list_node_enforcement_receipts().unwrap()["edge"], r);
        assert_eq!(db.authorization_generation().unwrap(), 3);
    }

    #[test]
    fn account_options_are_atomic_and_overrides_match_full_cycle() {
        let mut store = Store::open_in_memory().unwrap();
        assert_ne!(
            store.database_identity().unwrap(),
            Store::open_in_memory()
                .unwrap()
                .database_identity()
                .unwrap()
        );
        let quota = Some(MonthlyQuota::new(i64::MAX as u64).unwrap());
        assert!(
            store
                .create_account_with_options("alice", &[Protocol::Naive; 2], true, quota)
                .is_err()
        );
        assert!(store.list_accounts().unwrap().is_empty());
        let a = store
            .create_account_with_options("alice", &[Protocol::Naive], true, quota)
            .unwrap();
        assert!(a.privileged);
        assert_eq!(a.monthly_quota_bytes, Some(i64::MAX as u64));
        assert_eq!(
            store
                .find_account_by_token(a.subscription_token.expose_secret())
                .unwrap()
                .unwrap(),
            a
        );
        assert_eq!(store.list_accounts().unwrap(), [a]);
        assert!(store.delete_account("alice").unwrap());
        let b = store.create_account("alice", &[Protocol::Naive]).unwrap();
        assert!(!b.privileged && b.monthly_quota_bytes.is_none());
        let mut cycle = CycleIdentity {
            node_id: "main".into(),
            timezone: "UTC".into(),
            billing_day: 1,
            cycle_start: "2026-01-01".parse().unwrap(),
            cycle_end: "2026-01-31".parse().unwrap(),
        };
        let initial = store
            .set_node_quota_override(&cycle, OverrideMode::Protect)
            .unwrap();
        assert_eq!(
            store.get_node_quota_override("main").unwrap(),
            Some(initial.clone())
        );
        cycle.timezone = "Asia/Shanghai".into();
        let next = store
            .set_node_quota_override(&cycle, OverrideMode::Allow)
            .unwrap();
        assert!(
            !store
                .clear_node_quota_override("main", Some(&initial.cycle))
                .unwrap()
        );
        assert_eq!(store.get_node_quota_override("main").unwrap(), Some(next));
        assert!(
            store
                .clear_node_quota_override("main", Some(&cycle))
                .unwrap()
        );
        assert!(!store.clear_node_quota_override("main", None).unwrap());
    }

    #[test]
    fn chained_v1_to_v5_migration_splits_telemetry_and_isolates_reused_names() {
        let path = fixture_db("migration-v1-v5");
        let c = Connection::open(&path).unwrap();
        c.execute_batch(include_str!("../tests/fixtures/sbm-v1.sql"))
            .unwrap();
        c.execute_batch("PRAGMA journal_mode=WAL;
INSERT INTO accounts VALUES(42,'u_123',1,'token','{}','t','t');
INSERT INTO credentials(account_id,protocol,secret) VALUES(42,'naive','secret');
INSERT INTO node_secrets VALUES('main','connection_api','fixture','t');
INSERT INTO deleted_accounts VALUES('gone','t');
INSERT INTO daily_usage VALUES('main','2026-01-01','u_123','naive',20,30,'t'),('main','2026-01-01','gone','naive',3,4,'t');
INSERT INTO daily_domains VALUES
  ('main','2026-01-01','u_123','naive','example.org',10,15,1,'2026-01-01T01:00:00Z'),
  ('main','2026-01-01','u_123','trojan','example.org',10,15,2,'2026-01-01T02:00:00Z'),
  ('main','2026-01-01','gone','naive','test.org',3,4,1,'t');
INSERT INTO connection_checkpoints VALUES('main','active','u_123','naive','example.org',17,25,0,'t'),('main','deleted','gone','naive','test.org',3,4,0,'t');").unwrap();

        assert!(Store::open(&path).err().unwrap().contains("sbm db migrate"));
        assert!(Store::open_read_only(&path).is_err());
        assert_eq!(Store::status(&path).unwrap().user_version, 1);

        let report = Store::migrate_file(&path).unwrap();
        let backup = report.backup.unwrap();
        assert_eq!(Store::status(&backup).unwrap().user_version, 1);
        let tpath = report.telemetry_db.unwrap();
        assert_eq!(tpath, telemetry_db_path(&path));
        assert!(tpath.is_file());

        // 1 daily_usage row + 1 coalesced daily_domains row = 2 migrated rows;
        // 1 live checkpoint discarded; 3 orphan v1 rows (usage+domain+checkpoint for 'gone').
        assert_eq!(report.migrated_rows, 2);
        assert_eq!(report.discarded_checkpoints, 1);
        assert_eq!(report.orphan_rows, 3);
        assert_eq!((report.migrated_bytes, report.orphan_bytes), (50, 7));

        let fresh = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(user_version(&fresh).unwrap(), SCHEMA_VERSION);
        let migrated = Store::open_existing_rw(&path).unwrap();
        assert_eq!(migrated.list_node_secrets().unwrap()[0].node_id, "main");
        assert_eq!(
            migrated.account_credentials(42).unwrap()[0]
                .secret
                .expose_secret(),
            "secret"
        );
        drop(migrated);
        for dropped in [
            "daily_usage",
            "daily_domains",
            "connection_checkpoints",
            "deleted_accounts",
        ] {
            assert!(
                fresh.prepare(&format!("SELECT 1 FROM {dropped}")).is_err(),
                "{dropped} must be dropped from sbm.db v3"
            );
        }
        drop(fresh);
        // Repeated migration on v5 is a pure no-op and never touches telemetry.db.
        let noop = Store::migrate_file(&path).unwrap();
        assert!(noop.backup.is_none());
        assert!(noop.telemetry_db.is_none());

        // Verify coalesced daily_domains & daily_usage in telemetry.db.
        let telemetry = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
        let day = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        let series = telemetry.user_daily_series_by_id(42, day, 1).unwrap();
        assert_eq!((series[0].upload_bytes, series[0].download_bytes), (20, 30));
        let domains = telemetry.user_top_domains_by_id(42, day, day, 10).unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].domain, "example.org");
        assert_eq!(
            (
                domains[0].upload_bytes,
                domains[0].download_bytes,
                domains[0].connections
            ),
            (20, 30, 3)
        );
        drop(telemetry);

        // Delete & recreate username -> new AUTOINCREMENT id > 42, old account telemetry invisible.
        let mut store = Store::open(&path).unwrap();
        let roster = store
            .build_server_roster("main", NodeAccessMode::Default, false)
            .unwrap();
        assert_eq!(roster.naive[0].principal, "u.42");
        assert!(store.delete_account("u_123").unwrap());
        let replacement = store.create_account("u_123", &[Protocol::Naive]).unwrap();
        assert!(replacement.id > 42);

        let mut tw = TelemetryStore::open(&tpath).unwrap();
        tw.apply_usage_deltas(
            &[UsageRowDelta {
                node_id: "main".into(),
                usage_date: day,
                account_id: replacement.id,
                protocol: "naive".into(),
                upload_bytes: 5,
                download_bytes: 0,
            }],
            "2026-01-01T03:00:00Z",
        )
        .unwrap();
        tw.apply_domain_deltas(
            &[DomainRowDelta {
                node_id: "main".into(),
                usage_date: day,
                account_id: replacement.id,
                domain: "new.example".into(),
                upload_bytes: 5,
                download_bytes: 0,
                connections: 1,
            }],
            "2026-01-01T03:00:00Z",
        )
        .unwrap();

        let names = store.account_names().unwrap();
        let summary = tw.operator_traffic_summary(&names, day, day).unwrap();
        assert_eq!(summary.len(), 1);
        assert_eq!(
            (summary[0].username.as_str(), summary[0].upload_bytes),
            ("u_123", 5)
        );
        let top_domains = tw.operator_top_domains(&names, day, day, 10).unwrap();
        assert_eq!(top_domains.len(), 1);
        assert_eq!(top_domains[0].domain, "new.example");

        drop((tw, store, c));
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn v2_to_v5_migration_coalesces_protocols_and_validates_fk_before_drop() {
        let path = fixture_db("migration-v2-v5");
        let c = Connection::open(&path).unwrap();
        c.execute_batch(include_str!("../tests/fixtures/sbm-v2.sql"))
            .unwrap();
        c.execute_batch(
            "INSERT INTO accounts VALUES(7,'alice',1,'tok','{}','t','t');
INSERT INTO credentials(account_id,protocol,secret) VALUES(7,'trojan','sec');
INSERT INTO daily_usage VALUES('main','2026-02-01',7,'trojan',100,200,'t');
INSERT INTO daily_domains VALUES
  ('main','2026-02-01',7,'trojan','api.example',1,3,1,'2026-02-01T01:00:00Z'),
  ('main','2026-02-01',7,'naive','api.example',2,4,1,'2026-02-01T02:00:00Z');
INSERT INTO connection_checkpoints VALUES('main','cp1',7,'trojan','api.example',3,7,0,'t');",
        )
        .unwrap();
        drop(c);

        let report = Store::migrate_file(&path).unwrap();
        assert_eq!(report.migrated_rows, 2);
        assert_eq!(report.discarded_checkpoints, 1);
        assert_eq!(report.migrated_bytes, 300);
        let tpath = report.telemetry_db.unwrap();
        let t = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
        let day = NaiveDate::from_ymd_opt(2026, 2, 1).unwrap();
        let domains = t.user_top_domains_by_id(7, day, day, 5).unwrap();
        assert_eq!(domains.len(), 1);
        assert_eq!(
            (
                domains[0].upload_bytes,
                domains[0].download_bytes,
                domains[0].connections
            ),
            (3, 7, 2)
        );
        drop(t);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn v2_migration_fails_closed_on_invalid_fk_or_existing_telemetry_collision() {
        // Case 1: invalid FK in v2 daily_usage must fail BEFORE drop and leave no telemetry.db.
        let path = fixture_db("v2-invalid-fk");
        let c = Connection::open(&path).unwrap();
        c.execute_batch(include_str!("../tests/fixtures/sbm-v2.sql"))
            .unwrap();
        c.execute_batch(
            "PRAGMA foreign_keys=OFF;
INSERT INTO daily_usage VALUES('main','2026-02-01',999,'trojan',10,20,'t');",
        )
        .unwrap();
        drop(c);
        assert!(
            Store::migrate_file(&path)
                .unwrap_err()
                .contains("foreign_key_check")
        );
        assert_eq!(Store::status(&path).unwrap().user_version, 2);
        assert!(!telemetry_db_path(&path).exists());
        fs::remove_dir_all(path.parent().unwrap()).unwrap();

        // Case 2: existing telemetry.db or stray sidecar must refuse no-clobber migration.
        let path2 = fixture_db("v2-collision");
        let c2 = Connection::open(&path2).unwrap();
        c2.execute_batch(include_str!("../tests/fixtures/sbm-v2.sql"))
            .unwrap();
        drop(c2);
        let tpath2 = telemetry_db_path(&path2);
        fs::write(&tpath2, b"unrelated-data").unwrap();
        assert!(
            Store::migrate_file(&path2)
                .unwrap_err()
                .contains("refusing to overwrite existing telemetry")
        );
        assert_eq!(fs::read(&tpath2).unwrap(), b"unrelated-data");
        assert_eq!(Store::status(&path2).unwrap().user_version, 2);
        fs::remove_dir_all(path2.parent().unwrap()).unwrap();
    }

    #[test]
    fn fresh_credentials_db_refuses_to_auto_pair_with_orphaned_telemetry() {
        let path = fixture_db("orphan-telemetry");
        let tpath = telemetry_db_path(&path);
        drop(TelemetryStore::open(&tpath).unwrap());
        let err = Store::open(&path).err().unwrap();
        assert!(err.contains("orphaned telemetry"), "{err}");
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn serve_secret_bootstrap_performs_zero_rw_opens_on_normal_startup() {
        let path = fixture_db("serve-ro-boot");
        let mut settings = ServerSettings::load_from_yaml_str(
            r#"
sing_box_version: 1.14.10
default_protocol: trojan
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#,
            "fixture.yaml",
            None,
        )
        .unwrap();
        settings.database_path = path.clone();

        // Cold bootstrap creates DB & secrets.
        let boot = Store::load_or_bootstrap_serve_secrets(&path, &settings).unwrap();
        assert!(boot.contains_key("main"));

        // Hold an external writer lock on sbm.db: normal restart MUST succeed without RW open!
        let mut blocker = Connection::open(&path).unwrap();
        let tx = blocker
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let normal = Store::load_or_bootstrap_serve_secrets(&path, &settings).unwrap();
        assert_eq!(
            normal["main"].connection_api.expose_secret(),
            boot["main"].connection_api.expose_secret()
        );
        tx.commit().unwrap();
        drop(blocker);

        // Adding a second node triggers brief RW bootstrap only for the missing node.
        settings
            .nodes
            .insert("aux".into(), settings.nodes["main"].clone());
        let expanded = Store::load_or_bootstrap_serve_secrets(&path, &settings).unwrap();
        assert_eq!(expanded.len(), 2);
        assert_eq!(
            expanded["main"].connection_api.expose_secret(),
            boot["main"].connection_api.expose_secret()
        );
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
        assert!(!telemetry_db_path(&path).exists());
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
            "INSERT INTO accounts VALUES(1,'alice',1,'token','{}','t','t',0,NULL);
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
                .starts_with("sbm-migration-v1-to-v5-")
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

    #[cfg(unix)]
    #[test]
    fn symlinked_credentials_db_works_consistently_and_rejects_telemetry_aliases() {
        let dir = std::env::temp_dir().join(format!(
            "sbm-f03-symlinks-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir_all(dir.join("real")).unwrap();
        let real_db = dir.join("real/real-sbm.db");
        let link_db = dir.join("sbm.db");
        let c = Connection::open(&real_db).unwrap();
        c.execute_batch(include_str!("../tests/fixtures/sbm-v2.sql"))
            .unwrap();
        c.execute_batch(
            "INSERT INTO accounts VALUES(1,'alice',1,'tok','{}','t','t');
INSERT INTO credentials(account_id,protocol,secret) VALUES(1,'trojan','sec');",
        )
        .unwrap();
        drop(c);
        std::os::unix::fs::symlink(&real_db, &link_db).unwrap();

        // 1. Symlinked sbm.db pointing to a regular file works consistently across status/migrate/open/ro.
        assert_eq!(Store::status(&link_db).unwrap().user_version, 2);
        let report = Store::migrate_file(&link_db).unwrap();
        assert!(report.telemetry_db.unwrap().is_file());
        assert_eq!(
            Store::status(&link_db).unwrap().user_version,
            SCHEMA_VERSION
        );
        let ro = Store::open_read_only(&link_db).unwrap();
        assert_eq!(ro.list_accounts().unwrap().len(), 1);
        drop(ro);
        drop(Store::open(&link_db).unwrap());

        // 2. Symlinked telemetry.db -> sbm.db must be rejected before any DDL or migration!
        let dir2 = dir.join("alias");
        fs::create_dir(&dir2).unwrap();
        let db2 = dir2.join("sbm.db");
        let c2 = Connection::open(&db2).unwrap();
        c2.execute_batch(include_str!("../tests/fixtures/sbm-v2.sql"))
            .unwrap();
        drop(c2);
        let t2 = telemetry_db_path(&db2);
        std::os::unix::fs::symlink(&db2, &t2).unwrap();
        assert!(Store::migrate_file(&db2).is_err());
        assert!(
            Store::status(&db2)
                .unwrap_err()
                .contains("resolves to credentials")
        );
        assert!(TelemetryStore::open(&t2).is_err());
        assert!(TelemetryStore::open_read_only(&t2).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn grouped_conservation_check_rejects_swapped_account_totals() {
        let src = Connection::open_in_memory().unwrap();
        src.execute_batch(include_str!("../tests/fixtures/sbm-v2.sql"))
            .unwrap();
        src.execute_batch(
            "INSERT INTO accounts VALUES(1,'a',1,'t1','{}','t','t'),(2,'b',1,'t2','{}','t','t');
INSERT INTO daily_usage VALUES
  ('main','2026-02-01',1,'trojan',100,10,'t'),
  ('main','2026-02-01',2,'trojan',300,20,'t');
INSERT INTO daily_domains VALUES
  ('main','2026-02-01',1,'trojan','a.example',100,10,1,'t'),
  ('main','2026-02-01',2,'trojan','a.example',300,20,2,'t');",
        )
        .unwrap();

        // Swapped daily_usage rows (same global count=2 and total=400/30) must fail!
        let dst_bad_usage = TelemetryStore::open_in_memory().unwrap();
        dst_bad_usage
            .conn()
            .execute_batch(
                "INSERT INTO daily_usage VALUES
  ('main','2026-02-01',1,'trojan',300,10,'t'),
  ('main','2026-02-01',2,'trojan',100,20,'t');
INSERT INTO daily_domains VALUES
  ('main','2026-02-01',1,'a.example',100,10,1,'t'),
  ('main','2026-02-01',2,'a.example',300,20,2,'t');",
            )
            .unwrap();
        let err_u =
            verify_grouped_migration_conservation(&src, dst_bad_usage.conn(), 2, 2).unwrap_err();
        assert!(
            err_u.contains("daily_usage per-key migration mismatch"),
            "{err_u}"
        );

        // Swapped daily_domains rows (same global totals) must also fail!
        let dst_bad_domains = TelemetryStore::open_in_memory().unwrap();
        dst_bad_domains
            .conn()
            .execute_batch(
                "INSERT INTO daily_usage VALUES
  ('main','2026-02-01',1,'trojan',100,10,'t'),
  ('main','2026-02-01',2,'trojan',300,20,'t');
INSERT INTO daily_domains VALUES
  ('main','2026-02-01',1,'a.example',300,10,1,'t'),
  ('main','2026-02-01',2,'a.example',100,20,2,'t');",
            )
            .unwrap();
        let err_d =
            verify_grouped_migration_conservation(&src, dst_bad_domains.conn(), 2, 2).unwrap_err();
        assert!(
            err_d.contains("daily_domains per-key migration mismatch"),
            "{err_d}"
        );
    }

    #[test]
    fn v2_migration_fails_closed_on_each_stray_destination_sidecar() {
        for suffix in ["-wal", "-shm", "-journal"] {
            let path = fixture_db(&format!("v2-sidecar{}", suffix));
            let c = Connection::open(&path).unwrap();
            c.execute_batch(include_str!("../tests/fixtures/sbm-v2.sql"))
                .unwrap();
            drop(c);
            let tpath = telemetry_db_path(&path);
            let mut sidecar_os = tpath.as_os_str().to_os_string();
            sidecar_os.push(suffix);
            let sidecar = std::path::PathBuf::from(sidecar_os);
            fs::write(&sidecar, b"preexisting-sidecar").unwrap();

            let err = Store::migrate_file(&path).unwrap_err();
            assert!(
                err.contains("refusing to overwrite existing telemetry artifact"),
                "{suffix}: {err}"
            );
            assert_eq!(Store::status(&path).unwrap().user_version, 2);
            assert!(!tpath.exists());
            assert_eq!(fs::read(&sidecar).unwrap(), b"preexisting-sidecar");
            fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
    }

    #[test]
    fn migrate_file_on_v5_is_pure_read_only_noop_under_active_writer() {
        let path = fixture_db("f13-v5-noop");
        drop(Store::open(&path).unwrap());

        // Hold an external BEGIN IMMEDIATE writer transaction on v5 sbm.db.
        let mut blocker = Connection::open(&path).unwrap();
        let tx = blocker
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();

        let start = std::time::Instant::now();
        let report = Store::migrate_file(&path).unwrap();
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "v5 migrate_file must return immediately without contending on WAL writer"
        );
        assert!(report.backup.is_none());
        assert!(report.telemetry_db.is_none());

        tx.commit().unwrap();
        drop(blocker);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn open_existing_rw_enforces_wal_and_receipt_prevents_same_generation_regression() {
        let path = fixture_db("v5-wal-and-receipt");
        let backup = path.with_file_name("restored.db");
        let db = Store::open(&path).unwrap();
        db.hot_backup_to(&backup, None).unwrap();
        drop(db);
        // VACUUM INTO creates a rollback-journal (delete) DB; open_existing_rw must upgrade to WAL.
        let mut restored = Store::open_existing_rw(&backup).unwrap();
        let mode: String = restored
            .conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert!(mode.eq_ignore_ascii_case("wal"), "journal_mode={mode}");
        // Non-regular file (directory) fails cleanly.
        assert!(Store::open_existing_rw(path.parent().unwrap()).is_err());

        // Invalid node_id or empty verification_level rejected.
        assert!(
            restored
                .upsert_provider_observation(&ProviderObservation {
                    node_id: "../bad".into(),
                    used_bytes: 1,
                    plan_total_bytes: 10,
                    next_reset_unix: 1_900_000_000,
                    provider_suspended: None,
                    observed_at_unix: 1_800_000_000,
                    observation_generation: 1,
                })
                .is_err()
        );
        assert!(
            restored
                .record_node_enforcement_receipt(&NodeEnforcementReceipt {
                    node_id: "../bad".into(),
                    applied_generation: 1,
                    roster_digest: "abc".into(),
                    verification_level: "verified".into(),
                    verified_at_unix: 100,
                })
                .is_err()
        );
        assert!(
            restored
                .record_node_enforcement_receipt(&NodeEnforcementReceipt {
                    node_id: "edge".into(),
                    applied_generation: 1,
                    roster_digest: "abc".into(),
                    verification_level: String::new(),
                    verified_at_unix: 100,
                })
                .is_err()
        );

        // Same-generation older verified_at_unix must NOT overwrite newer receipt.
        let newer = NodeEnforcementReceipt {
            node_id: "edge".into(),
            applied_generation: 5,
            roster_digest: "digest-2".into(),
            verification_level: "verified_restarted".into(),
            verified_at_unix: 200,
        };
        let older_same_gen = NodeEnforcementReceipt {
            roster_digest: "digest-1".into(),
            verified_at_unix: 100,
            ..newer.clone()
        };
        assert!(restored.record_node_enforcement_receipt(&newer).unwrap());
        assert!(
            !restored
                .record_node_enforcement_receipt(&older_same_gen)
                .unwrap()
        );
        assert_eq!(
            restored
                .get_node_enforcement_receipt("edge")
                .unwrap()
                .unwrap(),
            newer
        );
        // Higher generation always wins even if verified_at_unix is earlier due to clock skew.
        let higher_gen = NodeEnforcementReceipt {
            applied_generation: 6,
            roster_digest: "digest-3".into(),
            verified_at_unix: 150,
            ..newer.clone()
        };
        assert!(
            restored
                .record_node_enforcement_receipt(&higher_gen)
                .unwrap()
        );
        assert_eq!(
            restored
                .get_node_enforcement_receipt("edge")
                .unwrap()
                .unwrap(),
            higher_gen
        );
        drop(restored);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
