use std::collections::{HashMap, HashSet};

use sbm_config::{default_rule_sets, direct_exceptions_from_hosts};
use sbm_model::{
    AccountSummary, ENVELOPE_VERSION, Envelope, NodeSpec, NodeTlsSpec, Protocol, ReleasePointer,
    RouteStrategy, RoutingSpec, SUPPORTED_PROTOCOLS, minimum_sing_box_version,
};

use super::AppState;
use super::files::load_client_release;
use crate::config::ServerSettings;
use crate::store::{AccountRecord, AccountWithCredentials, CredentialRecord, NodeSecretSet, Store};

pub(super) struct SubscriptionSnapshot {
    pub(super) account: AccountRecord,
    credentials: Vec<CredentialRecord>,
    secrets: HashMap<String, NodeSecretSet>,
}

impl SubscriptionSnapshot {
    pub(super) fn load(
        store: &Store,
        settings: &ServerSettings,
        row: AccountWithCredentials,
    ) -> Result<Self, String> {
        let AccountWithCredentials {
            account,
            credentials,
        } = row;
        let mut secrets = HashMap::new();
        for id in settings
            .nodes
            .keys()
            .filter(|id| settings.account_allows_node(&account.node_policy, id))
        {
            let secret = store.get_node_secrets(id)?.ok_or_else(|| {
                format!("missing node_secrets for {id}; initialize with sbm serve or sbm sync")
            })?;
            secrets.insert(id.clone(), secret);
        }
        Ok(Self {
            account,
            credentials,
            secrets,
        })
    }
}

// Static selection only: a quota suspension must not hide its own status.
// No node secrets or derived protocol credentials are needed here.
pub(super) struct SubscriptionDefaults {
    pub(super) default_node_id: String,
    pub(super) effective_node_ids: HashSet<String>,
    pub(super) held: Vec<Protocol>,
    pub(super) default_protocol: Protocol,
}

fn supports(node: &crate::config::NodeSettings, protocol: Protocol) -> bool {
    protocol != Protocol::Snell || node.snell_port.is_some()
}

fn effective_nodes(
    settings: &ServerSettings,
    policy: &crate::store::AccountNodePolicy,
    held: &[Protocol],
) -> Option<(String, HashSet<String>)> {
    let mut effective_node_ids: HashSet<_> = settings
        .nodes
        .iter()
        .filter(|(id, node)| {
            settings.account_allows_node(policy, id) && held.iter().any(|&p| supports(node, p))
        })
        .map(|(id, _)| id.clone())
        .collect();
    let default_node_id = [
        policy.preferred_node.as_deref(),
        settings.default_node.as_deref(),
        Some(settings.portal_node_id()),
    ]
    .into_iter()
    .flatten()
    .chain(settings.nodes.keys().map(String::as_str))
    .find(|id| effective_node_ids.contains(*id))?
    .to_owned();
    if policy.mode != sbm_model::NodeSelectionMode::Manual {
        effective_node_ids.retain(|id| id == &default_node_id);
    }
    Some((default_node_id, effective_node_ids))
}

pub(super) fn subscription_defaults(
    settings: &ServerSettings,
    account: &AccountRecord,
    credentials: &[CredentialRecord],
) -> Option<SubscriptionDefaults> {
    let mut held: Vec<_> = SUPPORTED_PROTOCOLS
        .into_iter()
        .filter(|&p| credentials.iter().any(|c| c.enabled && c.protocol == p))
        .collect();
    let (default_node_id, effective_node_ids) =
        effective_nodes(settings, &account.node_policy, &held)?;
    held.retain(|&p| supports(&settings.nodes[&default_node_id], p));
    let default_protocol = if held.contains(&settings.default_protocol) {
        settings.default_protocol
    } else {
        *held.first()?
    };
    Some(SubscriptionDefaults {
        default_node_id,
        effective_node_ids,
        held,
        default_protocol,
    })
}

pub(super) fn build_account_envelope(
    state: &AppState,
    snapshot: &SubscriptionSnapshot,
) -> Option<Envelope> {
    let account = &snapshot.account;
    let SubscriptionDefaults {
        default_node_id,
        default_protocol,
        ..
    } = subscription_defaults(&state.settings, account, &snapshot.credentials)?;
    let mut nodes = Vec::new();
    for (node_id, node) in &state.settings.nodes {
        let Some(secrets) = snapshot.secrets.get(node_id) else {
            continue;
        };
        let protocols =
            Store::build_node_protocols(&snapshot.credentials, account, node_id, node, secrets);
        if protocols.enabled_protocols().is_empty() {
            continue;
        }
        let display_name = if node.name.trim().is_empty() {
            node.host.clone()
        } else {
            node.name.clone()
        };
        nodes.push(NodeSpec {
            note: node.note.clone(),
            id: node_id.clone(),
            name: display_name,
            host: node.host.clone(),
            ip: node.ip.clone(),
            billing_multiplier: node.billing_multiplier,
            tls: NodeTlsSpec {
                enabled: node.tls.enabled,
                server_name: node.tls.server_name.clone(),
            },
            protocols,
        });
    }

    let mut exception_hosts = Vec::with_capacity(nodes.len() + 1);
    exception_hosts.push(state.settings.portal.host.as_str());
    for node in &nodes {
        exception_hosts.push(node.host.as_str());
    }

    let release_info = load_client_release(&state.settings);
    let min_sb = minimum_sing_box_version(&state.settings.sing_box_version)
        .unwrap_or_else(|_| state.settings.sing_box_version.clone());

    let envelope = Envelope {
        version: ENVELOPE_VERSION,
        account: AccountSummary {
            username: account.username.clone(),
        },
        release: ReleasePointer {
            build_id: release_info
                .as_ref()
                .map(|r| r.build_id.clone())
                .unwrap_or_else(|| "dev".to_string()),
            manifest_sha256: release_info
                .as_ref()
                .map(|r| r.manifest_sha256.clone())
                .unwrap_or_default(),
            sbc_version: release_info
                .as_ref()
                .map(|r| r.sbc_version.clone())
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
            minimum_sbc_version: state.settings.minimum_sbc_version.clone(),
            sing_box_version: state.settings.sing_box_version.clone(),
            minimum_sing_box_version: min_sb,
        },
        routing: RoutingSpec {
            default_route: RouteStrategy::DEFAULT,
            default_protocol,
            default_node: Some(default_node_id),
            node_selection_mode: account.node_policy.mode,
            direct_exceptions: direct_exceptions_from_hosts(
                &exception_hosts,
                &state.settings.routing.direct_domain_suffixes,
            ),
            rule_sets: default_rule_sets(),
        },
        nodes,
    };

    Some(envelope)
}
