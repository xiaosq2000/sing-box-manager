use std::collections::{BTreeMap, HashMap};

use rusqlite::{Connection, OptionalExtension, params};
use sbm_config::{ServerRoster, ServerUserCredential};
use sbm_crypto::{constant_time_eq, derive_node_credential};
use sbm_model::{
    Hysteria2Endpoint, NaiveEndpoint, NodeProtocols, Protocol, SUPPORTED_PROTOCOLS, Secret,
    SnellEndpoint, TrojanEndpoint, is_valid_subscription_token, validate_node_id,
    validate_username,
};

use crate::config::{NodeAccessMode, NodeSettings, ServerSettings, generate_hex_secret};
use crate::quota::MonthlyQuota;

use super::schema::now_rfc3339;
use super::{
    AccountNodePolicy, AccountRecord, AccountWithCredentials, CredentialRecord, NodeSecretKind,
    NodeSecretMeta, NodeSecretSet, Store, bump_authorization_generation, random_secret,
    random_subscription_token,
};

/// Identity and state for operator reports, without subscription or protocol secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountMeta {
    pub id: i64,
    pub username: String,
    pub enabled: bool,
}

fn parse_node_policy(raw: &str) -> Result<AccountNodePolicy, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return Ok(AccountNodePolicy::default());
    }
    serde_json::from_str(trimmed).map_err(|err| format!("invalid stored node_policy JSON: {err}"))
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

impl Store {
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

    pub fn account_metadata(&self) -> Result<Vec<AccountMeta>, String> {
        self.conn
            .prepare("SELECT id, username, enabled FROM accounts ORDER BY id")
            .and_then(|mut stmt| {
                stmt.query_map([], |row| {
                    Ok(AccountMeta {
                        id: row.get(0)?,
                        username: row.get(1)?,
                        enabled: row.get(2)?,
                    })
                })?
                .collect()
            })
            .map_err(|err| format!("read account metadata: {err}"))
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
}

#[test]
fn clients_account_metadata_requires_no_secret_columns_or_credential_table() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE accounts (id INTEGER, username TEXT, enabled INTEGER);
         INSERT INTO accounts VALUES (8, 'alice', 0), (3, 'bob', 1);",
    )
    .unwrap();
    let accounts = Store::from_connection(conn).account_metadata().unwrap();
    assert_eq!(
        accounts,
        [
            AccountMeta {
                id: 3,
                username: "bob".into(),
                enabled: true
            },
            AccountMeta {
                id: 8,
                username: "alice".into(),
                enabled: false
            },
        ]
    );
}
