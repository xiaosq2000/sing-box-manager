use sbm::config::{HttpsMode, ServerSettings};
use sbm::operator::LoadedSigningKey;
use sbm::store::NodeSecretSet;
use sbm::sync::build_server_input_from_roster;
use sbm_config::{ServerRoster, synthesize_server};
use sbm_crypto::TRUSTED_MANIFEST_PUBLIC_KEYS;
use sbm_ui::{Ui, format_bytes};

const REDACTED: &str = "[redacted]";

fn display_portal_origin(settings: &ServerSettings, reveal: bool) -> String {
    if reveal {
        return settings.canonical_public_origin();
    }
    if settings.portal.https.mode != HttpsMode::Off && settings.portal.https.https_port != 443 {
        format!("https://{REDACTED}:{}", settings.portal.https.https_port)
    } else {
        format!("https://{REDACTED}")
    }
}

fn display_config_path(settings: &ServerSettings, reveal: bool) -> Option<String> {
    settings.config_path.as_ref().map(|p| {
        let rendered = p.display().to_string();
        if !reveal && settings.contains_sensitive_endpoint(&rendered) {
            REDACTED.to_string()
        } else {
            rendered
        }
    })
}

pub(super) fn run_check_command(
    settings: &ServerSettings,
    signing_key: Option<&LoadedSigningKey>,
    json: bool,
    reveal: bool,
    include_local_timer: bool,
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

    let portal_origin = display_portal_origin(settings, reveal);
    let portal_host = if reveal {
        settings.portal.host.as_str()
    } else {
        REDACTED
    };
    let config_path = display_config_path(settings, reveal);
    // Strictly static summary for notifications & quota_sync (never initiates SMTP/network calls).
    let email_json = settings.notifications.email.as_ref().map(|email| {
        let tls_mode = match email.effective_tls() {
            sbm::config::SmtpTlsMode::Implicit => "implicit",
            sbm::config::SmtpTlsMode::Starttls => "starttls",
        };
        let to_vals: Vec<&str> = if reveal {
            email.effective_to()
        } else {
            vec![REDACTED; email.effective_to().len()]
        };
        serde_json::json!({
            "configured": true,
            "host": if reveal { email.host.as_str() } else { REDACTED },
            "port": email.effective_port(),
            "tls": tls_mode,
            "username": if reveal { email.username.as_str() } else { REDACTED },
            "from": if reveal { email.effective_from() } else { REDACTED },
            "to": to_vals,
            "inline_password": true,
        })
    });
    let effective_alerts = settings.effective_quota_sync_alerts();
    let local_timer_summary = if include_local_timer {
        sbm::quota_timer::check_summary(settings)
    } else {
        None
    };
    if json {
        let nodes_json: Vec<serde_json::Value> = settings
            .nodes
            .iter()
            .map(|(id, node)| {
                let name = settings.redacted_node_name(id, reveal);
                let host = if reveal {
                    node.host.as_str()
                } else {
                    REDACTED
                };
                let ip = if reveal { node.ip.as_str() } else { REDACTED };
                let tls_cert_path = node
                    .tls
                    .certificate_path
                    .as_deref()
                    .map(|p| if reveal { p } else { REDACTED });
                let tls_key_path = node
                    .tls
                    .key_path
                    .as_deref()
                    .map(|p| if reveal { p } else { REDACTED });
                let provider_json = node.provider.as_ref().map(|prov| {
                    serde_json::json!({
                        "type": prov.kind_name(),
                        "veid": if reveal { prov.veid() } else { REDACTED },
                        "api_key_env": prov.api_key_env(),
                        "inline_api_key": prov.has_inline_api_key(),
                        "auth_status": prov.auth_status_with(|k| std::env::var(k)),
                    })
                });
                let mut entry = serde_json::json!({
                    "id": id,
                    "billing_day": node.effective_billing_day(),
                    "plan_total_bytes": node.plan_total_bytes,
                    "privileged_reserve": node.privileged_reserve,
                    "protection_source": node.effective_protection_source(),
                    "name": name,
                    "host": host,
                    "ip": ip,
                    "access": node.access_label(),
                    "note": node.note.as_deref().map(|n| if reveal { n } else { REDACTED }),
                    "billing_multiplier": node.billing_multiplier,
                    "tls_enabled": node.tls.enabled,
                    "tls_cert_path": tls_cert_path,
                    "tls_key_path": tls_key_path,
                    "snell_enabled": node.snell_port.is_some(),
                    "ssh_target_configured": node.ssh_target.as_deref().is_some_and(|s| !s.trim().is_empty()),
                    "provider": provider_json,
                    "ports": {
                        "trojan": node.trojan_port,
                        "hysteria2": node.hysteria2_port,
                        "hysteria2_port_range": node.hysteria2_port_range,
                        "naive": node.naive_port,
                        "snell": node.snell_port,
                    },
                });
                if let Some(plan) = settings.resolved_local_plan_reserve_for(id)? {
                    entry["privileged_reserve_bytes"] = plan.reserve_bytes().into();
                    entry["protection_trigger_bytes"] = (plan.plan_total_bytes() - plan.reserve_bytes()).into();
                }
                Ok(entry)
            })
            .collect::<Result<_, String>>()?;
        let payload = serde_json::json!({
            "ok": true,
            "redacted": !reveal,
            "config_path": config_path,
            "database_path": settings.database_path,
            "sing_box_version": settings.sing_box_version,
            "minimum_sbc_version": settings.minimum_sbc_version,
            "default_protocol": settings.default_protocol.as_str(),
            "default_node": settings.default_node.as_deref().unwrap_or(settings.portal_node_id()),
            "client_signing_public_key": signing_key.map(|k| k.public_key_b64.as_str()),
            "client_signing_key_trusted": signing_key.map(|k| TRUSTED_MANIFEST_PUBLIC_KEYS.contains(&k.public_key_b64.as_str())),
            "portal": {
                "node": settings.portal_node_id(),
                "host": portal_host,
                "contact": settings.portal.contact.as_deref().map(|c| if reveal { c } else { REDACTED }),
                "origin": portal_origin,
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
                "record_domains": settings.traffic_stats.record_domains,
            },
            "notifications": {
                "email": email_json,
            },
            "quota_sync": {
                "interval": settings.quota_sync.interval.to_string(),
                "freshness_secs": settings.provider_freshness_secs(),
                "alerts_enabled": effective_alerts.is_some(),
                "alerts": effective_alerts.as_ref().map(|a| serde_json::json!({
                    "failure_threshold": a.failure_threshold,
                    "cooldown_secs": a.cooldown.secs(),
                    "notify_recovery": a.notify_recovery,
                })),
            },
            "quota_timer": local_timer_summary.as_ref().map(|t| serde_json::json!({
                "installed": t.installed,
                "managed": t.managed,
                "health": t.health.as_str(),
                "interval": t.interval,
                "drift_count": t.drift_count,
                "issue_count": t.issue_count,
            })),
            "nodes": nodes_json,
        });

        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let cfg_label = config_path.unwrap_or_else(|| "(inline)".to_string());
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
                "{portal_origin} (node={}, https={https_desc})",
                settings.portal_node_id(),
            ),
            16
        )
    );
    if let Some(c) = &settings.portal.contact {
        println!(
            "{}",
            ui.kv("Contact", if reveal { c } else { REDACTED }, 16)
        );
    }
    println!(
        "{}",
        ui.kv(
            "Signing Key",
            &match signing_key {
                Some(k) => format!("trusted (pubkey {}, via {})", k.public_key_b64, k.source),
                None => "not found (`sbm key init`; required for `sbm release`)".to_string(),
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
    println!(
        "{}",
        ui.kv(
            "Quota Sync",
            &format!(
                "{} (freshness {}m, alerts {})",
                settings.quota_sync.interval,
                settings.provider_freshness_secs() / 60,
                if effective_alerts.is_some() {
                    "enabled"
                } else {
                    "disabled"
                }
            ),
            16
        )
    );
    if let Some(email) = settings.notifications.email.as_ref() {
        let tls_mode = match email.effective_tls() {
            sbm::config::SmtpTlsMode::Implicit => "implicit",
            sbm::config::SmtpTlsMode::Starttls => "starttls",
        };
        let host_disp = if reveal {
            email.host.as_str()
        } else {
            REDACTED
        };
        println!(
            "{}",
            ui.kv(
                "Notifications",
                &format!(
                    "email ({host_disp}:{}, {tls_mode}, sops inline password)",
                    email.effective_port()
                ),
                16
            )
        );
    }
    if let Some(t) = &local_timer_summary
        && t.installed
    {
        let extra = if t.drift_count > 0 || t.issue_count > 0 {
            " — run `sbm quota timer status`"
        } else {
            ""
        };
        println!(
            "{}",
            ui.kv(
                "Quota Timer",
                &format!(
                    "{} ({}){extra}",
                    t.health.as_str(),
                    t.interval.as_deref().unwrap_or("unmanaged")
                ),
                16
            )
        );
    }
    for (id, node) in &settings.nodes {
        let mut quota = format!("billing day {}", node.effective_billing_day());
        if let Some(cap) = node.plan_total_bytes {
            quota.push_str(&format!(", plan {} ({cap} B)", format_bytes(cap)));
        }
        if let Some(source) = node.effective_protection_source() {
            quota.push_str(&format!(
                ", protection {}",
                match source {
                    sbm::config::ProtectionSource::Provider => "provider",
                    sbm::config::ProtectionSource::LocalMeter => "local_meter",
                }
            ));
        }
        if let Some(reserve) = node.privileged_reserve {
            let configured = match serde_json::json!(reserve) {
                serde_json::Value::String(percent) => percent,
                bytes => format!("{bytes} B"),
            };
            quota.push_str(&format!(", privileged reserve {configured}"));
        }
        if let Some(plan) = settings.resolved_local_plan_reserve_for(id)? {
            let bytes = plan.reserve_bytes();
            let trigger = plan.plan_total_bytes() - bytes;
            quota.push_str(&format!(
                ", reserve {bytes} bytes, trigger at {trigger} billed bytes"
            ));
        }
        println!("{}", ui.kv(&format!("Quota ({id})"), &quota, 16));
    }

    let any_provider = settings.nodes.values().any(|node| node.provider.is_some());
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
            let name = settings.redacted_node_name(id, reveal);
            let mut row = vec![
                id.clone(),
                if name.is_empty() { "-".into() } else { name },
                node.access_label().into(),
                if reveal {
                    node.host.clone()
                } else {
                    REDACTED.into()
                },
                if reveal {
                    node.ip.clone()
                } else {
                    REDACTED.into()
                },
                format!("{:.2}x", node.billing_multiplier),
            ];
            if any_provider {
                let prov_cell = match &node.provider {
                    Some(prov) => {
                        let auth = prov.auth_status_with(|k| std::env::var(k));
                        let kind = prov.kind_name();
                        if reveal {
                            format!("{kind} (veid={}, {auth})", prov.veid())
                        } else {
                            format!("{kind} ({auth})")
                        }
                    }
                    None => "-".into(),
                };
                row.push(prov_cell);
            }
            row.push(ports.join(", "));
            row
        })
        .collect();
    if any_provider {
        println!(
            "{}",
            ui.table(
                &[
                    "Node", "Name", "Access", "Host", "IP", "Rate", "Provider", "Ports"
                ],
                &rows
            )
        );
    } else {
        println!(
            "{}",
            ui.table(
                &["Node", "Name", "Access", "Host", "IP", "Rate", "Ports"],
                &rows
            )
        );
    }
    for (id, node) in &settings.nodes {
        if let Some(note) = &node.note {
            println!(
                "{}",
                ui.kv(
                    &format!("Note ({id})"),
                    if reveal { note } else { REDACTED },
                    16
                )
            );
        }
    }
    if !reveal {
        let notes = if settings.has_node_notes() {
            " notes,"
        } else {
            ""
        };
        let paths = if any_provider {
            "TLS paths, and provider VEIDs"
        } else {
            "and TLS paths"
        };
        let contact = if settings.has_portal_contact() {
            " portal contact,"
        } else {
            ""
        };
        let note =
            format!("hostnames, IPs,{notes}{contact} {paths} redacted (pass --reveal to inspect)");
        println!("{}", ui.kv("Note", &note, 16));
    }
    Ok(())
}
