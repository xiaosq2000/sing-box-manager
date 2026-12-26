//! A selector option identifies a complete (node, protocol) pair. Never expose
//! credentials or raw, potentially stale controller tags through the CLI.
use std::str::FromStr;
use std::time::Duration;

use sbc_core::clash::{ClashClient, PROXY_SELECTOR};
use sbc_core::paths::{FileLock, Layout};
use sbc_core::storage::{CaptureMode, ClientConfig, ClientState, ClientStorage, SelectionFallback};
use sbc_core::supervisor::{ProxySnapshot, proxy_snapshot};
use sbm_config::ClientNodes;
use sbm_model::{NodeSelectionMode, NodeSpec, Protocol, SUPPORTED_PROTOCOLS};
use sbm_ui::{Ui, safe_text};
use serde::Serialize;
use serde_json::json;

use super::print_json;
use crate::cli::{CliError, JSON_SCHEMA_VERSION};
use crate::platform::clash_client_for_state;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Line {
    pub node: String,
    pub protocol: Protocol,
}

impl Line {
    pub fn label(&self) -> String {
        if self.node.is_empty() {
            self.protocol.as_str().to_owned()
        } else {
            format!("{} / {}", self.node, self.protocol.as_str())
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct LineStatus {
    pub saved_line: Option<Line>,
    pub live_line: Option<Line>,
    pub selection_fallback: Option<SelectionFallback>,
    pub tun_reapply_needed: bool,
    #[serde(skip)]
    pub(crate) node_labels: std::collections::BTreeMap<String, String>,
}

impl LineStatus {
    pub fn current(&self) -> Option<&Line> {
        self.live_line.as_ref().or(self.saved_line.as_ref())
    }

    pub fn display_label(&self, line: &Line) -> String {
        match self.node_labels.get(&line.node) {
            Some(label) if !label.is_empty() => format!("{label} / {}", line.protocol.as_str()),
            _ => line.label(),
        }
    }

    pub fn notice(&self) -> Option<&'static str> {
        self.selection_fallback.map(|reason| match reason {
            SelectionFallback::NodeRemoved => {
                "Selected node unavailable; saved the subscription default"
            }
            SelectionFallback::PolicyChanged => {
                "Node policy changed; following subscription default"
            }
            SelectionFallback::ProtocolRemoved => {
                "Selected protocol unavailable; saved the subscription default"
            }
        })
    }
}

pub(super) fn pending_tun(cfg: &ClientConfig, state: &ClientState) -> bool {
    cfg.capture_mode == CaptureMode::Tun
        && state
            .active_tun
            .as_ref()
            .is_some_and(|tun| tun.tun_update_available)
}

pub(super) fn proxy_status(storage: &ClientStorage, state: &ClientState) -> ProxySnapshot {
    if !state.has_rule_snapshots() {
        return ProxySnapshot::Unknown;
    }
    match proxy_snapshot(storage.layout(), state) {
        ProxySnapshot::Applied if state.pending_activation_retry => ProxySnapshot::Pending,
        status => status,
    }
}

/// Never interpret a tag or send a hot switch against another subscription.
pub(crate) fn current_snapshot(
    storage: &ClientStorage,
    cfg: &ClientConfig,
    state: &ClientState,
) -> bool {
    match cfg.capture_mode {
        CaptureMode::Proxy => proxy_status(storage, state) == ProxySnapshot::Applied,
        CaptureMode::Tun => !pending_tun(cfg, state),
        CaptureMode::Off => true,
    }
}

fn clean_node_name(raw: &str) -> String {
    safe_text(raw).trim().to_string()
}

pub(crate) fn node_display_label(node: &NodeSpec, all: &[&NodeSpec]) -> Option<String> {
    let name = clean_node_name(&node.name);
    if name.is_empty() {
        return (!node.id.is_empty()).then(|| node.id.clone());
    }
    let ambiguous = all
        .iter()
        .filter(|other| clean_node_name(&other.name).eq_ignore_ascii_case(&name))
        .count()
        > 1;
    if ambiguous && !node.id.is_empty() {
        Some(format!("{name} ({})", node.id))
    } else {
        Some(name)
    }
}

pub(crate) fn node_table_label(node: &NodeSpec, all: &[&NodeSpec]) -> String {
    node_display_label(node, all).unwrap_or_else(|| "(default)".to_string())
}

enum NodeLookup<'a> {
    ExactId(&'a str),
    CliTarget(&'a str),
}

fn resolve_node_target<'a>(
    nodes: &'a ClientNodes<'a>,
    target: &str,
) -> Result<&'a NodeSpec, String> {
    if target.chars().any(char::is_control) {
        return Err("invalid node target".into());
    }
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("node target must not be empty".into());
    }
    if let Some(node) = nodes.get(Some(trimmed)) {
        return Ok(node);
    }
    let matches: Vec<&NodeSpec> = nodes
        .nodes
        .iter()
        .copied()
        .filter(|node| {
            let name = clean_node_name(&node.name);
            !name.is_empty() && name.eq_ignore_ascii_case(trimmed)
        })
        .collect();
    match matches.as_slice() {
        [only] => Ok(*only),
        [] => Err("node is not available under the current subscription policy".into()),
        many => {
            let ids: Vec<&str> = many.iter().map(|n| n.id.as_str()).collect();
            Err(format!(
                "node name `{}` is ambiguous; use one of the node IDs: {}",
                safe_text(trimmed),
                ids.join(", ")
            ))
        }
    }
}

pub(super) fn line_status(
    cfg: &ClientConfig,
    state: &ClientState,
    tag: Option<&str>,
) -> LineStatus {
    let mut status = LineStatus {
        selection_fallback: state.fallback(cfg),
        tun_reapply_needed: pending_tun(cfg, state),
        ..Default::default()
    };
    let Some(env) = &state.envelope else {
        return status;
    };
    let Ok(nodes) = ClientNodes::desktop(env) else {
        return status;
    };
    for node in &nodes.nodes {
        if let Some(label) = node_display_label(node, &nodes.nodes) {
            status.node_labels.insert(node.id.clone(), label);
        }
    }
    let (node, protocol) = state.selection(cfg);
    if let Some(node) = nodes.get(node) {
        let protocol = protocol.unwrap_or(env.routing.default_protocol);
        if node.protocols.enabled_protocols().contains(&protocol) {
            status.saved_line = Some(Line {
                node: node.id.clone(),
                protocol,
            });
        }
    }
    // A bare tag from a previous TUN snapshot may now denote another node.
    if !status.tun_reapply_needed
        && let Some((node, protocol)) = tag.and_then(|tag| nodes.resolve(tag))
    {
        status.live_line = Some(Line {
            node: node.id.clone(),
            protocol,
        });
    }
    status
}

pub fn available_protocols_from_state(state: &ClientState, node_id: Option<&str>) -> Vec<Protocol> {
    let Some(env) = &state.envelope else {
        return SUPPORTED_PROTOCOLS.to_vec();
    };
    ClientNodes::desktop(env)
        .ok()
        .and_then(|nodes| nodes.get(node_id))
        .map(|node| node.protocols.enabled_protocols())
        .unwrap_or_default()
}

async fn query(
    storage: &ClientStorage,
    cfg: &ClientConfig,
    state: &ClientState,
) -> Result<LineStatus, String> {
    let clash = storage
        .load_credentials()?
        .and_then(|c| clash_client_for_state(cfg, &c, state));
    let tag = match clash.filter(|_| current_snapshot(storage, cfg, state)) {
        Some(client) => client
            .selected(PROXY_SELECTOR)
            .await
            .ok()
            .map(|(tag, _)| tag),
        None => None,
    };
    Ok(line_status(cfg, state, tag.as_deref()))
}

pub async fn cmd_node(
    storage: &ClientStorage,
    id: Option<&str>,
    protocol: Option<&str>,
    json_out: bool,
) -> Result<(), CliError> {
    if let Some(target) = id {
        let protocol = protocol.map(Protocol::from_str).transpose()?;
        return change(storage, Some(target), protocol, json_out).await;
    }
    let cfg = storage.load_config()?;
    let state = storage.load_state()?;
    let env = state
        .envelope
        .as_ref()
        .ok_or("no cached subscription; run sbc install first")?;
    let nodes = ClientNodes::desktop(env).map_err(|e| e.to_string())?;
    let status = query(storage, &cfg, &state).await?;
    if json_out {
        let choices: Vec<_> = nodes
            .nodes
            .iter()
            .map(|n| {
                json!({
                    "id": n.id,
                    "name": clean_node_name(&n.name),
                    "protocols": n.protocols.enabled_protocols(),
                })
            })
            .collect();
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION, "mode": env.routing.node_selection_mode,
            "nodes": choices, "saved_line": status.saved_line, "live_line": status.live_line,
            "selection_fallback": status.selection_fallback,
            "tun_reapply_needed": status.tun_reapply_needed,
        }))?;
        return Ok(());
    }
    let ui = Ui::detect();
    println!(
        "{}",
        ui.header(&format!(
            "Nodes ({})",
            env.routing.node_selection_mode.as_str()
        ))
    );
    let rows = nodes
        .nodes
        .iter()
        .map(|node| {
            let names: Vec<_> = node
                .protocols
                .enabled_protocols()
                .iter()
                .map(|p| p.as_str())
                .collect();
            vec![
                node_table_label(node, &nodes.nodes),
                if node.id.is_empty() {
                    "(default)".into()
                } else {
                    node.id.clone()
                },
                names.join(", "),
            ]
        })
        .collect::<Vec<_>>();
    println!("{}", ui.table(&["Node", "ID", "Protocols"], &rows));
    print_lines(&ui, &status, cfg.capture_mode == CaptureMode::Off);
    Ok(())
}

pub(super) fn print_lines(ui: &Ui, lines: &LineStatus, off: bool) {
    let live = lines.live_line.as_ref().map(|l| lines.display_label(l));
    let saved = lines.saved_line.as_ref().map(|l| lines.display_label(l));
    println!(
        "{}",
        ui.kv(
            "Live",
            live.as_deref()
                .unwrap_or(if off { "off" } else { "unknown" }),
            12
        )
    );
    println!("{}", ui.kv("Saved", saved.as_deref().unwrap_or("none"), 12));
    if lines.tun_reapply_needed {
        println!(
            "{}",
            ui.warn("TUN snapshot is stale; run `sbc mode tun` to apply the saved configuration")
        );
    }
    if let Some(note) = lines.notice() {
        println!("{}", ui.warn(note));
    }
}

pub async fn cmd_protocol(
    storage: &ClientStorage,
    name: Option<&str>,
    json_out: bool,
) -> Result<(), CliError> {
    if let Some(raw) = name {
        return change(storage, None, Some(Protocol::from_str(raw)?), json_out).await;
    }
    let cfg = storage.load_config()?;
    let state = storage.load_state()?;
    let lines = query(storage, &cfg, &state).await?;
    let node = lines.current().map(|l| l.node.as_str());
    let available = available_protocols_from_state(&state, node);
    let active = lines.live_line.as_ref().map(|l| l.protocol);
    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION, "active": active, "available": available,
            "saved_line": lines.saved_line, "live_line": lines.live_line,
            "tun_reapply_needed": lines.tun_reapply_needed,
        }))?;
        return Ok(());
    }
    let ui = Ui::detect();
    print_lines(&ui, &lines, cfg.capture_mode == CaptureMode::Off);
    let rows = available
        .iter()
        .map(|p| {
            let mark = if active == Some(*p) {
                ui.glyphs.active
            } else {
                " "
            };
            vec![
                format!("{mark} {}", p.as_str()),
                p.display_name().to_string(),
            ]
        })
        .collect::<Vec<_>>();
    println!("{}", ui.table(&["Protocol", "Name"], &rows));
    Ok(())
}

async fn change(
    storage: &ClientStorage,
    target: Option<&str>,
    protocol: Option<Protocol>,
    json_out: bool,
) -> Result<(), CliError> {
    let (line, node_name, display_label, hot_switched) =
        apply_line_change_labeled(storage, target.map(NodeLookup::CliTarget), protocol).await?;
    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION, "node": line.node, "name": node_name,
            "protocol": line.protocol, "display_name": line.protocol.display_name(),
            "hot_switched": hot_switched,
        }))?;
    } else {
        let note = if hot_switched {
            "hot-switched"
        } else {
            "saved"
        };
        let label = match display_label {
            Some(name) => format!("{name} / {}", line.protocol.as_str()),
            None => line.label(),
        };
        println!("{}", Ui::detect().ok(&format!("{label} ({note})")));
    }
    Ok(())
}

pub async fn apply_protocol_change(
    storage: &ClientStorage,
    proto: Protocol,
) -> Result<bool, String> {
    apply_line_change(storage, None, Some(proto))
        .await
        .map(|(_, hot)| hot)
}

fn choose_protocol(
    node: &NodeSpec,
    requested: Option<Protocol>,
    current: Option<Protocol>,
    default: Protocol,
) -> Result<Protocol, String> {
    let offered = node.protocols.enabled_protocols();
    if let Some(p) = requested {
        return offered.contains(&p).then_some(p).ok_or_else(|| {
            format!(
                "protocol `{}` is not enabled on the selected node",
                p.as_str()
            )
        });
    }
    current
        .filter(|p| offered.contains(p))
        .or_else(|| offered.contains(&default).then_some(default))
        .or_else(|| offered.first().copied())
        .ok_or_else(|| "selected node has no enabled protocol".to_owned())
}

/// Validate, render, hot-switch with readback, then persist under one lock.
/// A failed disk commit restores both preferences and the prior selector.
pub async fn apply_line_change(
    storage: &ClientStorage,
    id: Option<&str>,
    requested: Option<Protocol>,
) -> Result<(Line, bool), String> {
    let (line, _, _, hot) =
        apply_line_change_labeled(storage, id.map(NodeLookup::ExactId), requested).await?;
    Ok((line, hot))
}

async fn apply_line_change_labeled(
    storage: &ClientStorage,
    lookup: Option<NodeLookup<'_>>,
    requested: Option<Protocol>,
) -> Result<(Line, String, Option<String>, bool), String> {
    let _lock = FileLock::acquire(&storage.layout().lock_file())?;
    let cfg = storage.load_config()?;
    let state = storage.load_state()?;
    let creds = storage.load_credentials()?.ok_or("sbc is not installed")?;
    let env = state.envelope.as_ref().ok_or("no cached subscription")?;
    let nodes = ClientNodes::desktop(env).map_err(|err| err.to_string())?;
    let explicit_node = match lookup {
        Some(NodeLookup::ExactId(id)) => Some(
            nodes
                .get(Some(id))
                .ok_or("node is not available under the current subscription policy")?,
        ),
        Some(NodeLookup::CliTarget(raw)) => Some(resolve_node_target(&nodes, raw)?),
        None => None,
    };
    let mut live = None;
    if current_snapshot(storage, &cfg, &state)
        && let Some(clash) = clash_client_for_state(&cfg, &creds, &state)
        && clash.ready(Duration::from_secs(2)).await.is_ok()
    {
        let (tag, choices) = clash
            .selected(PROXY_SELECTOR)
            .await
            .map_err(|err| err.to_string())?;
        if nodes.resolve(&tag).is_none() {
            return Err(
                "running selector does not match the subscription; reapply the configuration"
                    .into(),
            );
        }
        live = Some((clash, tag, choices));
    }
    let lines = line_status(&cfg, &state, live.as_ref().map(|(_, tag, _)| tag.as_str()));
    let current = lines.current();
    let node = match explicit_node {
        Some(found) => found,
        None => nodes
            .get(current.map(|l| l.node.as_str()))
            .ok_or("selected node is unavailable")?,
    };
    let protocol = choose_protocol(
        node,
        requested,
        current.map(|l| l.protocol),
        env.routing.default_protocol,
    )?;
    let line = Line {
        node: node.id.clone(),
        protocol,
    };
    let clean_name = clean_node_name(&node.name);
    let display_label = node_display_label(node, &nodes.nodes);
    let mut next = cfg.clone();
    next.active_node = (env.routing.node_selection_mode == NodeSelectionMode::Manual
        && !node.id.is_empty()
        && (explicit_node.is_some()
            || cfg.active_node.is_some()
            || env.primary_node().is_some_and(|n| n.id != node.id)))
    .then(|| node.id.clone());
    next.active_protocol = Some(protocol);
    next.selection_revision = cfg
        .selection_revision
        .checked_add(1)
        .ok_or("invalid selection revision")?;
    storage.synthesize_config(Layout::current_os(), &next, &creds, &state, false, None)?;
    let target = nodes.tag(node, protocol);
    if let Some((clash, prior, choices)) = &live
        && prior != &target
    {
        if !choices.contains(&target) {
            return Err(
                "target line is absent from the running selector; reapply the configuration".into(),
            );
        }
        if let Err(err) = clash.select(PROXY_SELECTOR, &target).await {
            // A dropped response does not say whether the controller applied the PUT.
            return match clash.selected(PROXY_SELECTOR).await {
                Ok((now, _)) if now == target => Err(restore(clash, prior, err.to_string()).await),
                Ok((now, _)) if now == *prior => Err(err.to_string()),
                _ => Err("selector update failed; live selection is unknown".into()),
            };
        }
        if !matches!(clash.selected(PROXY_SELECTOR).await, Ok((now, _)) if now == target) {
            return Err(restore(clash, prior, "selector readback failed".to_owned()).await);
        }
    }
    if let Err(err) = storage.save_config(&next) {
        if let Some((clash, prior, _)) = &live
            && prior != &target
        {
            return Err(restore(clash, prior, err).await);
        }
        return Err(err);
    }
    Ok((line, clean_name, display_label, live.is_some()))
}

async fn restore(clash: &ClashClient, prior: &str, err: String) -> String {
    match clash.select(PROXY_SELECTOR, prior).await {
        Ok(()) if matches!(clash.selected(PROXY_SELECTOR).await, Ok((now, _)) if now == prior) => {
            err
        }
        Ok(()) => format!("{err}; could not confirm restoration of the live selector"),
        Err(undo) => format!("{err}; restoring live selector failed: {undo}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbc_core::storage::{ClientConfig, CredentialsStore, StoredProxyAuth};
    use sbm_config::{default_rule_sets, direct_exceptions_from_host};
    use sbm_model::{
        AccountSummary, ENVELOPE_VERSION, Envelope, Hysteria2Endpoint, NodeProtocols, NodeTlsSpec,
        ReleasePointer, RouteStrategy, RoutingSpec, Secret, TrojanEndpoint,
    };

    #[tokio::test]
    async fn apply_line_change_accepts_legacy_empty_node_id_for_tui() {
        let dir =
            std::env::temp_dir().join(format!("sbc-selection-legacy-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let storage = ClientStorage::new(Layout::in_dir(&dir));
        storage
            .save_config(&ClientConfig {
                capture_mode: CaptureMode::Off,
                ..ClientConfig::default()
            })
            .unwrap();
        storage
            .save_credentials(&CredentialsStore {
                subscription_link: Secret::from("https://vpn.example.com/sub/tok"),
                local_proxy_auth: Some(StoredProxyAuth {
                    username: "sbc".into(),
                    password: Secret::from("fixture-local-pw"),
                }),
                clash_api_port: 0,
                clash_api_secret: Secret::from("clash-sec"),
                tun_api_secret: Secret::from("tun-sec"),
            })
            .unwrap();
        storage
            .save_state(&ClientState {
                envelope: Some(Envelope {
                    version: ENVELOPE_VERSION,
                    account: AccountSummary {
                        username: "alice".into(),
                    },
                    release: ReleasePointer {
                        build_id: "b1".into(),
                        manifest_sha256: "a".repeat(64),
                        sbc_version: env!("CARGO_PKG_VERSION").into(),
                        minimum_sbc_version: env!("CARGO_PKG_VERSION").into(),
                        sing_box_version: "1.14.10".into(),
                        minimum_sing_box_version: "1.14.0".into(),
                    },
                    routing: RoutingSpec {
                        default_route: RouteStrategy::ChinaDirect,
                        default_protocol: Protocol::Trojan,
                        default_node: None,
                        node_selection_mode: NodeSelectionMode::Manual,
                        direct_exceptions: direct_exceptions_from_host("vpn.example.com", &[]),
                        rule_sets: default_rule_sets(),
                    },
                    nodes: vec![NodeSpec {
                        note: None,
                        id: String::new(),
                        name: String::new(),
                        host: "vpn.example.com".into(),
                        ip: "198.51.100.1".into(),
                        billing_multiplier: 1.0,
                        tls: NodeTlsSpec {
                            enabled: true,
                            server_name: Some("vpn.example.com".into()),
                        },
                        protocols: NodeProtocols {
                            trojan: Some(TrojanEndpoint {
                                port: 8443,
                                password: Secret::from("trojan-pw"),
                            }),
                            hysteria2: Some(Hysteria2Endpoint {
                                port: 8444,
                                port_range: None,
                                hop_interval: None,
                                password: Secret::from("hy2-pw"),
                                obfs_type: "salamander".into(),
                                obfs_password: Secret::from("obfs-pw"),
                                up_mbps: Some(50),
                                down_mbps: Some(200),
                            }),
                            ..NodeProtocols::default()
                        },
                    }],
                }),
                rule_role_digests: sbm_config::REQUIRED_CLIENT_RULE_TAGS
                    .map(|t| (t.into(), "a".repeat(64)))
                    .into(),
                ..ClientState::default()
            })
            .unwrap();

        let (line, _) = apply_line_change(&storage, Some(""), Some(Protocol::Hysteria2))
            .await
            .expect("legacy empty node_id must succeed");
        assert_eq!(line.node, "");
        assert_eq!(line.protocol, Protocol::Hysteria2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
