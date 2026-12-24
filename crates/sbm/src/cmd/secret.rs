use super::trigger_sync_or_err;
use clap::Subcommand;
use sbm::config::ServerSettings;
use sbm::store::{NodeSecretKind, Store};
use sbm_model::validate_node_id;
use sbm_ui::Ui;

#[derive(Subcommand)]
pub(super) enum SecretAction {
    /// List redacted metadata (`node_id`, `kind`, `updated_at`) for server-owned node secrets.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Rotate one secret kind (`connection_api`, `hysteria2_obfs`, `snell_psk`) or `all` for a node.
    Rotate {
        /// Secret kind to rotate: `connection_api`, `hysteria2_obfs`, `snell_psk`, or `all`.
        kind: String,
        /// Target node ID (defaults to the portal node).
        #[arg(long)]
        node: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

pub(super) fn run_secret_command(
    settings: &ServerSettings,
    action: SecretAction,
    ui: &Ui,
) -> Result<(), String> {
    let mut store = Store::open(&settings.database_path)?;
    match action {
        SecretAction::List { json } => {
            store.ensure_all_nodes_secrets(settings)?;
            let list = store.list_node_secrets()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?
                );
            } else {
                let rows: Vec<Vec<String>> = list
                    .into_iter()
                    .map(|m| vec![m.node_id, m.kind, m.updated_at])
                    .collect();
                println!("{}", ui.table(&["Node", "Kind", "Updated (UTC)"], &rows));
            }
            Ok(())
        }
        SecretAction::Rotate { kind, node, json } => {
            let node_id = match node.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(id) => {
                    validate_node_id(id)?;
                    if !settings.nodes.contains_key(id) {
                        return Err(format!("unknown node '{id}' in inventory"));
                    }
                    id.to_string()
                }
                None => settings.portal_node_id().to_string(),
            };
            let edge = node_id != settings.portal_node_id();
            let kinds: Vec<NodeSecretKind> = if kind.trim().eq_ignore_ascii_case("all") {
                if edge {
                    let mut kinds = vec![NodeSecretKind::Hysteria2Obfs];
                    if settings.nodes[&node_id].snell_port.is_some() {
                        kinds.push(NodeSecretKind::SnellPsk)
                    }
                    kinds
                } else {
                    NodeSecretKind::ALL.to_vec()
                }
            } else {
                vec![kind.parse::<NodeSecretKind>()?]
            };
            if edge && kinds.contains(&NodeSecretKind::ConnectionApi) {
                return Err("connection_api is Portal-only".into());
            }
            let rotated = store.rotate_node_secrets(&node_id, &kinds)?;
            let trigger = if !edge {
                trigger_sync_or_err(
                    &settings.sync_trigger_path,
                    &format!("rotated node secret(s) on {node_id}"),
                )
            } else {
                if std::env::var_os("SBM_FORWARDED").is_none() {
                    eprintln!("run sbm sync --node {node_id} from the workstation");
                }
                Ok(())
            };
            let rotated_api = kinds.contains(&NodeSecretKind::ConnectionApi);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "node_id": node_id,
                        "rotated": rotated,
                        "restart_sbm_service_required": rotated_api,
                    }))
                    .map_err(|e| e.to_string())?
                );
                return trigger;
            } else {
                trigger?;
                let label = kinds
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "{}",
                    ui.ok(&format!(
                        "rotated {label} on node {node_id}{}",
                        if edge { "" } else { " and requested node sync" }
                    ))
                );
                if rotated_api {
                    println!(
                        "{}",
                        ui.warn(
                            "connection_api rotated; restart sbm.service (`sudo systemctl restart sbm.service`) so the traffic collector reconnects with the new secret"
                        )
                    );
                }
            }
            Ok(())
        }
    }
}
