use sbm::config::{HttpsMode, ServerSettings};
use sbm::operator::LoadedSigningKey;
use sbm::store::NodeSecretSet;
use sbm::sync::build_server_input_from_roster;
use sbm_config::{ServerRoster, synthesize_server};
use sbm_crypto::TRUSTED_MANIFEST_PUBLIC_KEYS;
use sbm_ui::{Ui, format_bytes};

pub(super) fn run_check_command(
    settings: &ServerSettings,
    signing_key: Option<&LoadedSigningKey>,
    json: bool,
    ui: &Ui,
) -> Result<(), String> {
    for (id, node) in &settings.nodes {
        let secrets = NodeSecretSet::synthetic_for_validation();
        let user = || sbm_config::ServerUserCredential {
            account_id: 1,
            principal: sbm_config::principal(1),
            username: "validation".into(),
            secret: "validation-placeholder".into(),
            enabled: true,
        };
        let roster = ServerRoster {
            trojan: vec![user()],
            hysteria2: vec![user()],
            naive: vec![user()],
            snell: node.snell_port.iter().map(|_| user()).collect(),
        };
        let input = if id == settings.portal_node_id() {
            build_server_input_from_roster(settings, &secrets, roster)?
        } else {
            let edge = settings.to_edge_runtime_config(id)?;
            sbm::sync::dataplane_input(
                &edge.node,
                secrets.hysteria2_obfs,
                node.snell_port.map(|_| secrets.snell_psk),
                roster,
                None,
            )
        };
        synthesize_server(&input)
            .map_err(|e| format!("synthesize server config {id}: {e}"))?
            .to_value()
            .map_err(|e| e.to_string())?;
    }

    if let Some(key) = signing_key
        && !TRUSTED_MANIFEST_PUBLIC_KEYS.contains(&key.public_key_b64.as_str())
    {
        return Err(format!(
            "signing key ({}) derives public key {}, which is not in TRUSTED_MANIFEST_PUBLIC_KEYS ({}); update crates/sbm-crypto/src/lib.rs before releasing",
            key.source,
            key.public_key_b64,
            TRUSTED_MANIFEST_PUBLIC_KEYS.join(", ")
        ));
    }

    let nodes_json: Vec<serde_json::Value> = settings
        .nodes
        .iter()
        .map(|(id, node)| {
            serde_json::json!({
                "id": id,
                "name": node.name,
                "host": node.host,
                "ip": node.ip,
                "access": node.access_label(),
                "billing_multiplier": node.billing_multiplier,
                "tls_enabled": node.tls.enabled,
                "tls_cert_path": node.tls.certificate_path,
                "tls_key_path": node.tls.key_path,
                "snell_enabled": node.snell_port.is_some(),
                "ssh_target_configured": node.ssh_target.as_deref().is_some_and(|s| !s.trim().is_empty()),
                "ports": {
                    "trojan": node.trojan_port,
                    "hysteria2": node.hysteria2_port,
                    "hysteria2_port_range": node.hysteria2_port_range,
                    "naive": node.naive_port,
                    "snell": node.snell_port,
                },
            })
        })
        .collect();

    let reserve = settings.resolved_plan_reserve()?.map(|plan| {
        let bytes = plan.reserve_bytes();
        (bytes, plan.plan_total_bytes() - bytes)
    });
    if json {
        let mut payload = serde_json::json!({
            "ok": true,
            "config_path": settings.config_path,
            "database_path": settings.database_path,
            "sing_box_version": settings.sing_box_version,
            "minimum_sbc_version": settings.minimum_sbc_version,
            "default_protocol": settings.default_protocol.as_str(),
            "default_node": settings.default_node.as_deref().unwrap_or(settings.portal_node_id()),
            "client_signing_public_key": signing_key.map(|k| k.public_key_b64.as_str()),
            "client_signing_key_trusted": signing_key.map(|k| TRUSTED_MANIFEST_PUBLIC_KEYS.contains(&k.public_key_b64.as_str())),
            "portal": {
                "node": settings.portal_node_id(),
                "host": settings.portal.host,
                "origin": settings.canonical_public_origin(),
                "https_mode": settings.portal.https.mode.as_str(),
                "acme_challenge": settings.portal.https.challenge.as_str(),
                "acme_staging": settings.portal.https.staging,
                "http_port": settings.portal.https.http_port,
                "https_port": settings.portal.https.https_port,
                "health_listen": format!("{}:{}", settings.portal.health_host, settings.portal.health_port),
                "static_dir": settings.portal.static_dir,
            },
            "traffic_stats": {
                "enabled": settings.traffic_stats.enabled,
                "timezone": settings.traffic_stats.timezone,
                "billing_day": settings.traffic_stats.billing_day,
                "plan_total_bytes": settings.traffic_stats.plan_total_bytes,
                "record_domains": settings.traffic_stats.record_domains,
            },
            "nodes": nodes_json,
        });
        if let Some((bytes, trigger)) = reserve {
            payload["traffic_stats"]["privileged_reserve_bytes"] = bytes.into();
            payload["traffic_stats"]["protection_trigger_bytes"] = trigger.into();
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let cfg_label = settings
        .config_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(inline)".to_string());
    println!("{}", ui.ok(&format!("configuration valid ({cfg_label})")));
    println!("{}", ui.kv("sing-box", &settings.sing_box_version, 16));
    println!(
        "{}",
        ui.kv(
            "Defaults",
            &format!(
                "node={}, protocol={}",
                settings
                    .default_node
                    .as_deref()
                    .unwrap_or(settings.portal_node_id()),
                settings.default_protocol.as_str()
            ),
            16
        )
    );
    if let Some((bytes, trigger)) = reserve {
        println!(
            "{}",
            ui.kv(
                "Protection",
                &format!("reserve {bytes} bytes, trigger at {trigger} billed bytes"),
                16
            )
        );
    }
    let https_desc = match settings.portal.https.mode {
        HttpsMode::Acme => format!(
            "acme ({}{}, :{} / :{})",
            settings.portal.https.challenge.as_str(),
            if settings.portal.https.staging {
                ", staging"
            } else {
                ""
            },
            settings.portal.https.https_port,
            settings.portal.https.http_port
        ),
        HttpsMode::Manual => format!("manual (:{})", settings.portal.https.https_port),
        HttpsMode::Off => "off".to_string(),
    };
    println!(
        "{}",
        ui.kv(
            "Portal",
            &format!(
                "{} (node={}, https={})",
                settings.canonical_public_origin(),
                settings.portal_node_id(),
                https_desc
            ),
            16
        )
    );
    println!(
        "{}",
        ui.kv(
            "Signing Key",
            &match signing_key {
                Some(k) => format!("trusted (pubkey {}, via {})", k.public_key_b64, k.source),
                None => "not found (`sbm key init`; server-only releases)".to_string(),
            },
            16
        )
    );
    println!(
        "{}",
        ui.kv(
            "Node Secrets",
            "managed automatically in sbm.db (`sbm secret list`)",
            16
        )
    );
    if let Some(cap) = settings.traffic_stats.plan_total_bytes {
        println!(
            "{}",
            ui.kv(
                "Plan Cap",
                &format!(
                    "{} ({cap} B, resets day {})",
                    format_bytes(cap),
                    settings.traffic_stats.billing_day
                ),
                16
            )
        );
    }

    let rows: Vec<Vec<String>> = settings
        .nodes
        .iter()
        .map(|(id, node)| {
            let mut ports = vec![
                format!("trojan:{}", node.trojan_port),
                format!("hy2:{}/udp", node.hysteria2_port),
                format!("naive:{}", node.naive_port),
            ];
            if let Some(sp) = node.snell_port {
                ports.push(format!("snell:{sp}"));
            }
            vec![
                id.clone(),
                node.access_label().into(),
                node.host.clone(),
                node.ip.clone(),
                format!("{:.2}x", node.billing_multiplier),
                ports.join(", "),
            ]
        })
        .collect();
    println!(
        "{}",
        ui.table(&["Node", "Access", "Host", "IP", "Rate", "Ports"], &rows)
    );
    Ok(())
}
