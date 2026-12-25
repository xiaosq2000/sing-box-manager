use super::trigger_sync_or_err;
use chrono::Utc;
use clap::Subcommand;
use sbm::config::ServerSettings;
use sbm::operator::render_terminal_qr;
use sbm::quota::MonthlyQuota;
use sbm::store::{AccountNodePolicy, AccountRecord, Store};
use sbm::telemetry::{TelemetryStore, telemetry_db_path};
use sbm_model::{
    NodeSelectionMode, Protocol, SUPPORTED_PROTOCOLS, build_mobile_import_links, validate_node_id,
};
use sbm_ui::{ColorPolicy, Ui, format_bytes, safe_text};

#[derive(Subcommand)]
pub(super) enum AccountAction {
    /// List all accounts.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show full account details (status, protocols, cycle traffic, portal & subscription links).
    Show {
        username: String,
        /// Also render a compact terminal QR code for mobile sing-box import.
        #[arg(long)]
        qr: bool,
        #[arg(long)]
        json: bool,
    },
    /// Create a new account with random credentials.
    Add {
        username: String,
        /// Comma-separated protocols or "all" (default: all).
        #[arg(long, default_value = "all")]
        protocols: String,
        /// Dynamic default or comma-separated initial node IDs.
        #[arg(long)]
        nodes: Option<String>,
        /// Exempt this account from portal shared-plan protection.
        #[arg(long)]
        privileged: bool,
        /// Monthly portal-node limit (for example 100GiB).
        #[arg(long, value_name = "SIZE", value_parser = parse_quota)]
        quota: Option<MonthlyQuota>,
        /// Print portal, subscription, and mobile import URLs immediately after creation.
        #[arg(long)]
        show_link: bool,
        /// Also render a compact terminal QR code (implies --show-link).
        #[arg(long)]
        qr: bool,
        #[arg(long)]
        json: bool,
    },
    /// Set the shared-plan exemption without changing the personal quota.
    Privilege {
        username: String,
        #[arg(value_enum)]
        state: Privilege,
        #[arg(long)]
        json: bool,
    },
    /// Set a monthly portal-node limit (e.g. 100GiB) or clear it with unlimited.
    Quota {
        username: String,
        limit: String,
        #[arg(long)]
        json: bool,
    },
    /// Enable an existing account and trigger node sync.
    Enable { username: String },
    /// Disable an existing account and trigger node sync.
    Disable { username: String },
    /// Permanently delete an account and its credentials (historical telemetry is hidden immediately; domain records expire after 90 days; aggregate usage is retained).
    Delete { username: String },
    /// Rotate per-protocol credentials for an account and trigger node sync.
    Rotate {
        username: String,
        /// Rotate only one protocol (trojan, hysteria2, naive, snell).
        #[arg(long)]
        protocol: Option<String>,
    },
    /// Print the current subscription and portal URLs for an account.
    Link {
        username: String,
        /// Also render a compact terminal QR code for mobile sing-box import.
        #[arg(long)]
        qr: bool,
        #[arg(long)]
        json: bool,
    },
    /// Rotate per-account subscription_token to immediately invalidate leaked links.
    ResetLink {
        username: String,
        /// Also render a compact terminal QR code for mobile sing-box import.
        #[arg(long)]
        qr: bool,
        #[arg(long)]
        json: bool,
    },
    /// Configure account access. Workstation changes sync edges automatically unless --no-edge-sync is set.
    Policy {
        username: String,
        /// Node selection mode: manual, auto, or pinned.
        #[arg(long)]
        mode: Option<String>,
        #[arg(long, conflicts_with = "nodes")]
        add_node: Option<String>,
        #[arg(long, conflicts_with = "nodes")]
        remove_node: Option<String>,
        /// Comma-separated node IDs, or dynamic default (alias: all).
        #[arg(long)]
        nodes: Option<String>,
        /// Preferred (or pinned) node ID, or "none" to clear.
        #[arg(long)]
        prefer: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(super) enum Privilege {
    #[value(alias = "enable", alias = "true")]
    On,
    #[value(alias = "disable", alias = "false")]
    Off,
}

fn parse_quota(size: &str) -> Result<MonthlyQuota, String> {
    MonthlyQuota::new(sbm::quota::parse_quota_bytes(size)?)
}

fn parse_limit(limit: &str) -> Result<Option<MonthlyQuota>, String> {
    match limit.trim().to_ascii_lowercase().as_str() {
        "unlimited" | "none" | "clear" => Ok(None),
        _ => parse_quota(limit).map(Some),
    }
}

#[test]
fn strict_quota_sizes_and_clear_aliases() {
    for bad in ["12.5", "0.5", "12.5B", " 0.5 b "] {
        assert!(parse_quota(bad).is_err());
        assert!(bad.parse::<sbm::quota::PrivilegeReserve>().is_err());
    }
    assert_eq!(parse_quota("1.5KiB").unwrap().bytes(), 1536);
    for clear in [" unlimited ", " NONE ", " clear\t"] {
        assert!(parse_limit(clear).unwrap().is_none());
    }
}

fn quota_text(account: &AccountRecord) -> String {
    account
        .monthly_quota_bytes
        .map_or_else(|| "unlimited".into(), |bytes| bytes.to_string())
}

fn print_quota(ui: &Ui, account: &AccountRecord) {
    println!(
        "{}",
        ui.kv("Privileged", &account.privileged.to_string(), 14)
    );
    println!("{}", ui.kv("Quota (bytes)", &quota_text(account), 14));
}

fn parse_protocol_list(spec: &str) -> Result<Vec<Protocol>, String> {
    let trimmed = spec.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(SUPPORTED_PROTOCOLS.to_vec());
    }
    let mut out = Vec::new();
    for item in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let proto: Protocol = item.parse()?;
        if !out.contains(&proto) {
            out.push(proto);
        }
    }
    if out.is_empty() {
        return Err("at least one protocol must be specified".to_string());
    }
    Ok(out)
}

struct AccountLinks {
    portal_url: String,
    subscription_url: String,
    mobile_import_uri: String,
}

fn build_account_links(settings: &ServerSettings, username: &str, token: &str) -> AccountLinks {
    let subscription_url = format!("{}/sub/{token}", settings.canonical_public_origin());
    let portal_url = format!("{subscription_url}/");
    let mobile = build_mobile_import_links(&subscription_url, username);
    AccountLinks {
        portal_url,
        subscription_url,
        mobile_import_uri: mobile.import_uri,
    }
}

fn print_links_and_optional_qr(ui: &Ui, links: &AccountLinks, qr: bool) -> Result<(), String> {
    println!("{}", ui.kv("Portal", &links.portal_url, 14));
    println!("{}", ui.kv("Subscription", &links.subscription_url, 14));
    println!("{}", ui.kv("Mobile URI", &links.mobile_import_uri, 14));
    if qr {
        let rendered = render_terminal_qr(
            &links.mobile_import_uri,
            ColorPolicy::detect() == ColorPolicy::Enabled,
        )?;
        println!("\n{rendered}");
    }
    Ok(())
}

pub(super) fn run_account_command(
    settings: &ServerSettings,
    action: AccountAction,
    ui: &Ui,
) -> Result<(), String> {
    let mut store = match &action {
        AccountAction::List { .. } | AccountAction::Show { .. } => {
            Store::open_read_only(&settings.database_path)?
        }
        _ => Store::open(&settings.database_path)?,
    };
    let finish_policy = |record: AccountRecord, json: bool| -> Result<(), String> {
        let message = format!("updated account {}", record.username);
        trigger_sync_or_err(&settings.sync_trigger_path, &message)?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?
            );
        } else {
            println!("{}", ui.ok(&message));
            print_quota(ui, &record);
        }
        Ok(())
    };
    match action {
        AccountAction::Privilege {
            username,
            state,
            json,
        } => {
            let enabling = matches!(state, Privilege::On);
            let record = store.set_account_privilege(&username, enabling)?;
            let pinned = record.node_policy.mode == sbm_model::NodeSelectionMode::Pinned;
            let missing_explicit: Vec<String> = if enabling {
                settings
                    .nodes
                    .iter()
                    .filter(|(id, node)| {
                        node.effective_access() == sbm::config::NodeAccessMode::Explicit
                            && !settings.account_allows_node(&record.node_policy, id)
                    })
                    .map(|(id, _)| id.clone())
                    .collect()
            } else {
                Vec::new()
            };
            let acct_name = record.username.clone();
            finish_policy(record, json)?;
            if !missing_explicit.is_empty() {
                if pinned {
                    eprintln!(
                        "note: privilege exempts shared-pool quota only; switch from pinned mode (`sbm account policy {acct_name} --mode manual`) before adding explicit node(s) ({})",
                        missing_explicit.join(", ")
                    );
                } else {
                    eprintln!(
                        "note: privilege exempts shared-pool quota only; explicit node(s) ({}) still require `sbm account policy {acct_name} --add-node <node>`",
                        missing_explicit.join(", ")
                    );
                }
            }
            Ok(())
        }
        AccountAction::Quota {
            username,
            limit,
            json,
        } => {
            let quota = parse_limit(&limit)?;
            finish_policy(store.set_account_quota(&username, quota)?, json)
        }
        AccountAction::List { json } => {
            let accounts = store.list_accounts()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&accounts).map_err(|e| e.to_string())?
                );
            } else {
                let rows: Vec<Vec<String>> = accounts
                    .iter()
                    .map(|a| {
                        let protos = a
                            .protocols
                            .iter()
                            .map(|p| p.as_str())
                            .collect::<Vec<_>>()
                            .join(",");
                        vec![
                            a.username.clone(),
                            if a.enabled { "enabled" } else { "disabled" }.to_string(),
                            if protos.is_empty() {
                                "-".to_string()
                            } else {
                                protos
                            },
                            format_node_policy(&a.node_policy),
                            a.privileged.to_string(),
                            quota_text(a),
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(
                        &[
                            "Username",
                            "State",
                            "Protocols",
                            "Node Policy",
                            "Privileged",
                            "Quota (bytes)"
                        ],
                        &rows
                    )
                );
            }
            Ok(())
        }
        AccountAction::Show { username, qr, json } => {
            let acc = store
                .get_account(&username)?
                .ok_or_else(|| format!("account not found: {username}"))?;
            let links = build_account_links(
                settings,
                &acc.username,
                acc.subscription_token.expose_secret(),
            );
            let usage = if settings.traffic_stats.enabled {
                let now = Utc::now();
                let telemetry =
                    TelemetryStore::open_read_only(&telemetry_db_path(&settings.database_path))?;
                let u = match telemetry {
                    Some(t) => t.user_usage_by_id(acc.id, settings, now)?,
                    None => TelemetryStore::empty_usage(settings, now)?,
                };
                Some(u)
            } else {
                None
            };

            if json {
                let payload = serde_json::json!({
                    "username": acc.username,
                    "enabled": acc.enabled,
                    "privileged": acc.privileged,
                    "monthly_quota_bytes": acc.monthly_quota_bytes,
                    "protocols": acc.protocols,
                    "node_policy": acc.node_policy,
                    "created_at": acc.created_at,
                    "updated_at": acc.updated_at,
                    "portal_url": links.portal_url,
                    "subscription_url": links.subscription_url,
                    "mobile_import_uri": links.mobile_import_uri,
                    "usage": usage,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                );
            } else {
                let protos = if acc.protocols.is_empty() {
                    "-".to_string()
                } else {
                    acc.protocols
                        .iter()
                        .map(|p| p.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                println!(
                    "{}",
                    ui.header(&format!("Account {}", safe_text(&acc.username)))
                );
                println!(
                    "{}",
                    ui.kv(
                        "State",
                        if acc.enabled { "enabled" } else { "disabled" },
                        14
                    )
                );
                print_quota(ui, &acc);
                println!("{}", ui.kv("Protocols", &protos, 14));
                println!(
                    "{}",
                    ui.kv("Node Policy", &format_node_policy(&acc.node_policy), 14)
                );
                if let Some(u) = usage {
                    println!(
                        "{}",
                        ui.kv(
                            "Cycle",
                            &format!("{} .. {} ({})", u.cycle_start, u.cycle_end, u.timezone),
                            14,
                        )
                    );
                    let cap_suffix = match (u.plan_total_bytes, u.quota_percent()) {
                        (Some(cap), Some(pct)) => format!(
                            " · Billed {} / {} ({pct:.1}%)",
                            format_bytes(u.billed_bytes()),
                            format_bytes(cap),
                        ),
                        _ => String::new(),
                    };
                    println!(
                        "{}",
                        ui.kv(
                            "Usage",
                            &format!(
                                "Up {} · Down {} · Total {}{}",
                                format_bytes(u.upload_bytes),
                                format_bytes(u.download_bytes),
                                format_bytes(u.total_bytes),
                                cap_suffix,
                            ),
                            14,
                        )
                    );
                }
                print_links_and_optional_qr(ui, &links, qr)?;
            }
            Ok(())
        }
        AccountAction::Add {
            username,
            protocols,
            nodes,
            privileged,
            quota,
            show_link,
            qr,
            json,
        } => {
            let protos = parse_protocol_list(&protocols)?;
            let record = store.create_account_with_policy(
                &username,
                &protos,
                privileged,
                quota,
                Some((
                    settings,
                    AccountNodePolicy {
                        allowed_nodes: nodes
                            .as_deref()
                            .map(|s| parse_nodes(settings, s, true))
                            .transpose()?
                            .unwrap_or_default(),
                        ..Default::default()
                    },
                )),
            )?;
            let trigger = trigger_sync_or_err(
                &settings.sync_trigger_path,
                &format!("created account {}", record.username),
            );
            let want_link = show_link || qr;
            let links = want_link.then(|| {
                build_account_links(
                    settings,
                    &record.username,
                    record.subscription_token.expose_secret(),
                )
            });
            if json {
                let payload = if let Some(l) = links {
                    serde_json::json!({
                        "id": record.id,
                        "username": record.username,
                        "enabled": record.enabled,
                        "privileged": record.privileged,
                        "monthly_quota_bytes": record.monthly_quota_bytes,
                        "created_at": record.created_at,
                        "updated_at": record.updated_at,
                        "node_policy": record.node_policy,
                        "protocols": record.protocols,
                        "portal_url": l.portal_url,
                        "subscription_url": l.subscription_url,
                        "mobile_import_uri": l.mobile_import_uri,
                    })
                } else {
                    serde_json::to_value(&record).map_err(|e| e.to_string())?
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                );
                return trigger;
            } else {
                trigger?;
                println!(
                    "{}",
                    ui.ok(&format!(
                        "created account {} ({} protocols) and requested node sync",
                        record.username,
                        record.protocols.len()
                    ))
                );
                print_quota(ui, &record);
                if let Some(l) = links {
                    print_links_and_optional_qr(ui, &l, qr)?;
                }
            }
            Ok(())
        }
        AccountAction::Enable { username } => {
            if !store.set_account_enabled(&username, true)? {
                return Err(format!("account not found: {username}"));
            }
            trigger_sync_or_err(&settings.sync_trigger_path, &format!("enabled {username}"))?;
            println!(
                "{}",
                ui.ok(&format!("enabled {username} and requested node sync"))
            );
            Ok(())
        }
        AccountAction::Disable { username } => {
            if !store.set_account_enabled(&username, false)? {
                return Err(format!("account not found: {username}"));
            }
            trigger_sync_or_err(&settings.sync_trigger_path, &format!("disabled {username}"))?;
            println!(
                "{}",
                ui.ok(&format!("disabled {username} and requested node sync"))
            );
            Ok(())
        }
        AccountAction::Delete { username } => {
            if !store.delete_account(&username)? {
                return Err(format!("account not found: {username}"));
            }
            trigger_sync_or_err(&settings.sync_trigger_path, &format!("deleted {username}"))?;
            println!(
                "{}",
                ui.ok(&format!(
                    "deleted {username} (credentials deleted; historical telemetry hidden immediately; domain records expire after 90 days; aggregate usage is retained) and requested node sync"
                ))
            );
            Ok(())
        }
        AccountAction::Rotate { username, protocol } => {
            let parsed = match protocol {
                Some(p) => Some(p.parse::<Protocol>()?),
                None => None,
            };
            let rotated = store.rotate_credentials(&username, parsed)?;
            trigger_sync_or_err(&settings.sync_trigger_path, &format!("rotated {username}"))?;
            let names = rotated
                .iter()
                .map(|p| p.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "{}",
                ui.ok(&format!(
                    "rotated {username} ({names}) and requested node sync"
                ))
            );
            Ok(())
        }
        AccountAction::Link { username, qr, json } => {
            let acc = store
                .get_account(&username)?
                .ok_or_else(|| format!("account not found: {username}"))?;
            let links = build_account_links(
                settings,
                &acc.username,
                acc.subscription_token.expose_secret(),
            );
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "username": acc.username,
                        "subscription_url": links.subscription_url,
                        "portal_url": links.portal_url,
                        "mobile_import_uri": links.mobile_import_uri,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                print_links_and_optional_qr(ui, &links, qr)?;
            }
            Ok(())
        }
        AccountAction::ResetLink { username, qr, json } => {
            let new_token = store.reset_subscription_link(&username)?;
            let links = build_account_links(settings, &username, new_token.expose_secret());
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "username": username,
                        "subscription_url": links.subscription_url,
                        "portal_url": links.portal_url,
                        "mobile_import_uri": links.mobile_import_uri,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{}",
                    ui.ok(&format!("rotated subscription link for {username}"))
                );
                print_links_and_optional_qr(ui, &links, qr)?;
            }
            Ok(())
        }
        AccountAction::Policy {
            username,
            mode,
            nodes,
            add_node,
            remove_node,
            prefer,
            json,
        } => {
            let parsed_mode = match mode {
                Some(ref raw) => Some(parse_node_selection_mode(raw)?),
                None => None,
            };
            let parsed_nodes = nodes
                .as_deref()
                .map(|s| parse_nodes(settings, s, true))
                .transpose()?;
            let additions = add_node
                .as_deref()
                .map(|s| parse_nodes(settings, s, false))
                .transpose()?
                .unwrap_or_default();
            let removals = remove_node
                .as_deref()
                .map(|s| parse_nodes(settings, s, false))
                .transpose()?
                .unwrap_or_default();
            if additions.iter().any(|id| removals.contains(id)) {
                return Err("cannot add and remove the same node".into());
            }
            let parsed_prefer = match prefer {
                Some(ref raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        return Err(
                            "--prefer must not be empty; pass 'none' or a node id".to_string()
                        );
                    }
                    if trimmed.eq_ignore_ascii_case("none") {
                        Some(None)
                    } else {
                        validate_node_id(trimmed)?;
                        if !settings.nodes.contains_key(trimmed) {
                            return Err(format!(
                                "unknown preferred node id '{trimmed}' in inventory"
                            ));
                        }
                        Some(Some(trimmed.to_string()))
                    }
                }
                None => None,
            };

            let mut notices = Vec::new();
            let edit = |policy: &mut AccountNodePolicy| -> Result<bool, String> {
                let before = policy.clone();
                let mut mutated = false;
                if let Some(m) = parsed_mode {
                    policy.mode = m;
                    mutated = true;
                }
                if let Some(allowed) = parsed_nodes {
                    policy.allowed_nodes = allowed;
                    mutated = true;
                }
                if !additions.is_empty() || !removals.is_empty() {
                    if policy.mode == NodeSelectionMode::Pinned {
                        return Err(
                            "pinned: switch to --mode manual or auto before editing nodes".into(),
                        );
                    }
                    if policy.allowed_nodes.is_empty() {
                        policy.allowed_nodes = settings
                            .nodes
                            .keys()
                            .filter(|id| settings.account_allows_node(&before, id))
                            .cloned()
                            .collect();
                        notices.push("dynamic default access converted to an explicit node list");
                    }
                    policy.allowed_nodes.extend(additions);
                    policy.allowed_nodes.retain(|id| !removals.contains(id));
                    policy.allowed_nodes.sort();
                    policy.allowed_nodes.dedup();
                    if policy.allowed_nodes.is_empty() {
                        return Err("cannot remove last node; use --nodes default to reset".into());
                    }
                    if parsed_prefer.is_none()
                        && policy
                            .preferred_node
                            .as_ref()
                            .is_some_and(|id| removals.contains(id))
                    {
                        policy.preferred_node = None;
                        notices.push("cleared removed preferred node");
                    }
                    mutated = true;
                }
                if let Some(pref) = parsed_prefer {
                    policy.preferred_node = pref;
                    mutated = true;
                }

                if policy.mode == NodeSelectionMode::Pinned {
                    if policy.allowed_nodes.len() > 1 {
                        return Err("pinned mode allows only one node; switch to --mode manual or auto for multiple nodes".into());
                    }
                    let pin = if let Some(ref pref) = policy.preferred_node {
                        let access = AccountNodePolicy {
                            mode: NodeSelectionMode::Manual,
                            allowed_nodes: policy.allowed_nodes.clone(),
                            preferred_node: None,
                        };
                        if !settings.account_allows_node(&access, pref) {
                            return Err(format!(
                                "pinned preferred node '{pref}' is not in allowed_nodes ({})",
                                policy
                                    .allowed_nodes
                                    .first()
                                    .map_or("default", String::as_str)
                            ));
                        }
                        pref.clone()
                    } else if policy.allowed_nodes.len() == 1 {
                        policy.allowed_nodes[0].clone()
                    } else {
                        return Err(
                            "pinned mode requires exactly one target node via --prefer <node_id> or --nodes <node_id>"
                                .to_string(),
                        );
                    };
                    policy.preferred_node = Some(pin.clone());
                    policy.allowed_nodes = vec![pin];
                } else if let Some(ref pref) = policy.preferred_node
                    && !policy.allowed_nodes.is_empty()
                    && !policy.allowed_nodes.iter().any(|n| n == pref)
                {
                    return Err(format!(
                        "preferred node '{pref}' is not in allowed_nodes ({})",
                        policy.allowed_nodes.join(",")
                    ));
                }
                if policy.mode != NodeSelectionMode::Manual
                    && settings.nodes.keys().any(|id| {
                        !settings.account_allows_node(&before, id)
                            && settings.account_allows_node(policy, id)
                    })
                {
                    notices.push("desktop sbc multi-node selection requires --mode manual");
                }
                Ok(mutated)
            };
            let (policy, changed) = store.update_account_node_policy(&username, settings, edit)?;
            for notice in notices {
                eprintln!("{notice}");
            }

            let trigger = if changed {
                trigger_sync_or_err(
                    &settings.sync_trigger_path,
                    &format!("updated node policy for {username}"),
                )
            } else {
                Ok(())
            };

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "username": username,
                        "node_policy": policy,
                        "updated": changed,
                    }))
                    .map_err(|e| e.to_string())?
                );
                return trigger;
            } else if changed {
                trigger?;
                println!(
                    "{}",
                    ui.ok(&format!(
                        "updated node policy for {username}: {} (requested node sync)",
                        format_node_policy(&policy)
                    ))
                );
            } else {
                println!("{}", ui.kv("Node Policy", &format_node_policy(&policy), 14));
            }
            Ok(())
        }
    }
}

fn parse_node_selection_mode(raw: &str) -> Result<NodeSelectionMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "manual" => Ok(NodeSelectionMode::Manual),
        "auto" => Ok(NodeSelectionMode::Auto),
        "pinned" => Ok(NodeSelectionMode::Pinned),
        other => Err(format!(
            "invalid node selection mode {other:?}: expected manual, auto, or pinned"
        )),
    }
}

fn parse_nodes(settings: &ServerSettings, raw: &str, dynamic: bool) -> Result<Vec<String>, String> {
    let raw = raw.trim();
    if dynamic && (raw.eq_ignore_ascii_case("all") || raw.eq_ignore_ascii_case("default")) {
        if raw.eq_ignore_ascii_case("all")
            && settings
                .nodes
                .values()
                .any(|n| n.effective_access() == sbm::config::NodeAccessMode::Explicit)
        {
            eprintln!("--nodes all grants dynamic default nodes only, not explicit nodes");
        }
        return Ok(vec![]);
    }
    let mut ids = vec![];
    for id in raw.split(',').map(str::trim) {
        validate_node_id(id)?;
        if !settings.nodes.contains_key(id) {
            return Err(format!("unknown node id '{id}' in inventory"));
        }
        if !ids.iter().any(|s| s == id) {
            ids.push(id.to_owned())
        }
    }
    Ok(ids)
}
fn format_node_policy(policy: &AccountNodePolicy) -> String {
    let mode = match policy.mode {
        NodeSelectionMode::Manual => "manual",
        NodeSelectionMode::Auto => "auto",
        NodeSelectionMode::Pinned => "pinned",
    };
    let nodes = if policy.allowed_nodes.is_empty() {
        "default".to_string()
    } else {
        policy.allowed_nodes.join(",")
    };
    match &policy.preferred_node {
        Some(pref) => format!("mode={mode}, nodes={nodes}, prefer={pref}"),
        None => format!("mode={mode}, nodes={nodes}"),
    }
}
