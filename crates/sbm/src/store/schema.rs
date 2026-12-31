use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use rusqlite::Connection;
use sbm_crypto::encode_subscription_token_bytes;
use sbm_model::{NodeSelectionMode, Protocol, Secret, parse_version};
use serde::{Deserialize, Serialize};

use crate::config::{NodeAccessMode, ServerSettings};
use crate::quota::{CycleIdentity, OverrideMode};

pub const SCHEMA_VERSION: i64 = 5;

/// Minimum bundled SQLite version avoiding the upstream WAL-reset corruption bug
/// (3.51.3+ mainline excludes all vulnerable 3.50.x and 3.51.0–3.51.2 releases).
pub const MINIMUM_SQLITE_VERSION: &str = "3.51.3";

/// Pure 3-table credentials schema (`v3`).
pub(super) const SCHEMA_V3_SQL: &str = r#"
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
    pub(super) fn validate_access(
        &self,
        s: &ServerSettings,
        protocols: &[Protocol],
    ) -> Result<(), String> {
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

pub(super) fn now_rfc3339() -> String {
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

pub(super) fn user_version(conn: &Connection) -> Result<i64, String> {
    conn.pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| format!("read user_version: {e}"))
}

pub(super) fn require_current(version: i64) -> Result<(), String> {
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
