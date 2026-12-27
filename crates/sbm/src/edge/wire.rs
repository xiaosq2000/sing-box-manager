use super::EdgeRuntimeConfig;
use crate::{config::ServerSettings, store::Store, sync::dataplane_input};
use sbm_config::{ServerRoster, ServerUserCredential, synthesize_server};
use sbm_model::{Protocol, Secret, serialize_wire_secret};
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;

pub const MAX_WIRE: usize = 8 * 1024 * 1024;

fn digest(domain: &str, value: impl Serialize) -> String {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update([0]);
    serde_json::to_writer(&mut hash, &value).expect("canonical scalar tuple");
    format!("{:x}", hash.finalize())
}

impl EdgeRuntimeConfig {
    pub fn node_spec_digest(&self) -> String {
        let n = &self.node;
        digest(
            "sbm-edge-spec-v1",
            (
                &self.node_id,
                &self.sing_box_version,
                &n.host,
                &n.hysteria2_port_range,
                (&n.tls.certificate_path, &n.tls.key_path),
                (
                    self.acme.mode,
                    self.acme.challenge,
                    self.acme.http_port,
                    self.acme.https_port,
                ),
                n.trojan_port,
                n.hysteria2_port,
                n.naive_port,
                n.snell_port,
                n.tls.enabled,
                &n.tls.server_name,
                n.hysteria2.up_mbps,
                n.hysteria2.down_mbps,
            ),
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRosterDigest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_generation: Option<i64>,
    pub format_version: u32,
    pub node_id: String,
    pub database_identity: String,
    pub node_spec_digest: String,
    pub roster_digest: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    protocol: Protocol,
    account_id: i64,
    principal: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    secret: Secret<String>,
}
fn optional_secret<S: Serializer>(v: &Option<Secret<String>>, s: S) -> Result<S::Ok, S::Error> {
    v.as_ref().map(Secret::expose_secret).serialize(s)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireNodeRoster {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_generation: Option<i64>,
    pub format_version: u32,
    pub node_id: String,
    pub database_identity: String,
    pub node_spec_digest: String,
    pub roster_digest: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    hysteria2_obfs: Secret<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_secret"
    )]
    pub(super) snell_psk: Option<Secret<String>>,
    roster: Vec<Grant>,
}
impl fmt::Debug for WireNodeRoster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireNodeRoster")
            .field("grants", &self.roster.len())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Push {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_generation: Option<i64>,
    pub expected_revision: u64,
    pub force: bool,
    pub roster: WireNodeRoster,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeReceiptWrite {
    pub database_identity: String,
    pub receipt: crate::quota::NodeEnforcementReceipt,
}

impl WireNodeRoster {
    pub fn summary(&self) -> NodeRosterDigest {
        NodeRosterDigest {
            format_version: self.format_version,
            authorization_generation: self.authorization_generation,
            node_id: self.node_id.clone(),
            database_identity: self.database_identity.clone(),
            node_spec_digest: self.node_spec_digest.clone(),
            roster_digest: self.roster_digest.clone(),
        }
    }
    fn digest(&self) -> String {
        let mut grants = self
            .roster
            .iter()
            .map(|g| (g.protocol.as_str(), g.account_id, g.secret.expose_secret()))
            .collect::<Vec<_>>();
        grants.sort_unstable();
        digest(
            "sbm-edge-roster-v1",
            (
                &self.node_id,
                &self.database_identity,
                self.hysteria2_obfs.expose_secret(),
                self.snell_psk.as_ref().map(Secret::expose_secret),
                grants,
            ),
        )
    }

    pub fn export(s: &ServerSettings, id: &str) -> Result<Self, String> {
        s.to_edge_runtime_config(id)?;
        s.require_explicit_edge_access(id)?;
        Store::open_read_only(&s.database_path)?
            .read_snapshot(|db| Self::export_in_snapshot(s, db, id, chrono::Utc::now()))
    }

    pub(crate) fn export_in_snapshot(
        s: &ServerSettings,
        db: &Store,
        id: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Self, String> {
        let roster = crate::reconcile::edge_projection(s, db, id, now)?.roster;
        Self::from_projection(s, db, id, roster)
    }

    pub(crate) fn from_projection(
        s: &ServerSettings,
        db: &Store,
        id: &str,
        r: ServerRoster,
    ) -> Result<Self, String> {
        let edge = s.to_edge_runtime_config(id)?;
        s.require_explicit_edge_access(id)?;
        let secrets = db.get_node_secrets(id)?.ok_or_else(|| {
            format!(
                "missing node_secrets for {id}; run sbm deploy {} first",
                s.portal_node_id()
            )
        })?;
        Self::build_wire(db, id, &edge, secrets, r)
    }

    pub(crate) fn from_projection_if_provisioned(
        s: &ServerSettings,
        db: &Store,
        id: &str,
        r: ServerRoster,
    ) -> Result<Option<Self>, String> {
        let Ok(edge) = s.to_edge_runtime_config(id) else {
            return Ok(None);
        };
        if s.require_explicit_edge_access(id).is_err() {
            return Ok(None);
        }
        let Some(secrets) = db.get_node_secrets(id)? else {
            return Ok(None);
        };
        Self::build_wire(db, id, &edge, secrets, r).map(Some)
    }

    fn build_wire(
        db: &Store,
        id: &str,
        edge: &EdgeRuntimeConfig,
        secrets: crate::store::NodeSecretSet,
        r: ServerRoster,
    ) -> Result<Self, String> {
        let snell = edge.node.snell_port.is_some();
        let mut roster = Vec::new();
        for (protocol, entries) in [
            (Protocol::Trojan, r.trojan),
            (Protocol::Hysteria2, r.hysteria2),
            (Protocol::Naive, r.naive),
            (Protocol::Snell, r.snell),
        ] {
            roster.extend(entries.into_iter().filter(|c| c.enabled).map(|c| Grant {
                protocol,
                account_id: c.account_id,
                principal: c.principal,
                secret: c.secret,
            }));
        }
        let mut wire = Self {
            format_version: 1,
            node_id: id.into(),
            database_identity: db.database_identity()?,
            authorization_generation: Some(db.authorization_generation()?),
            node_spec_digest: edge.node_spec_digest(),
            roster_digest: String::new(),
            hysteria2_obfs: secrets.hysteria2_obfs,
            snell_psk: snell.then_some(secrets.snell_psk),
            roster,
        };
        wire.roster_digest = wire.digest();
        Ok(wire)
    }

    pub fn render(self, cfg: &EdgeRuntimeConfig) -> Result<String, String> {
        self.render_for(cfg, false)
    }

    pub(crate) fn render_for(
        self,
        cfg: &EdgeRuntimeConfig,
        rollback: bool,
    ) -> Result<String, String> {
        if cfg.node.snell_port.is_some()
            && self
                .snell_psk
                .as_ref()
                .is_none_or(|p| p.expose_secret().is_empty())
        {
            return Err("live Portal roster lacks required snell_psk".into());
        }
        if self.format_version != 1
            || self.node_id != cfg.node_id
            || (!rollback
                && (self.node_spec_digest != cfg.node_spec_digest()
                    || self.snell_psk.is_some() != cfg.node.snell_port.is_some()))
        {
            return Err(
                "edge node_spec_digest, wire version or node_id mismatch; deploy Portal then Edge"
                    .into(),
            );
        }
        if self.hysteria2_obfs.expose_secret().is_empty() {
            return Err("empty hysteria2_obfs".into());
        }
        if self.database_identity.is_empty() || self.digest() != self.roster_digest {
            return Err("invalid roster_digest or database_identity".into());
        }
        let mut roster = ServerRoster::default();
        let mut seen = std::collections::HashSet::new();
        for g in self.roster {
            if g.account_id <= 0
                || g.principal != sbm_config::principal(g.account_id)
                || !seen.insert((g.protocol, g.account_id))
                || g.secret.expose_secret().is_empty()
            {
                return Err("invalid edge grant".into());
            }
            let users = match g.protocol {
                Protocol::Trojan => &mut roster.trojan,
                Protocol::Hysteria2 => &mut roster.hysteria2,
                Protocol::Naive => &mut roster.naive,
                Protocol::Snell if cfg.node.snell_port.is_none() => continue,
                Protocol::Snell => &mut roster.snell,
            };
            users.push(ServerUserCredential {
                account_id: g.account_id,
                username: g.principal.clone(),
                principal: g.principal,
                secret: g.secret,
                enabled: true,
            });
        }
        let input = dataplane_input(&cfg.node, self.hysteria2_obfs, self.snell_psk, roster, None);
        synthesize_server(&input)
            .map_err(|_| "invalid edge dataplane")?
            .to_json_pretty()
            .map_err(|_| "serialize edge dataplane".into())
    }
}
