use super::Cli;
use chrono::{DateTime, Utc};
use clap::Subcommand;
use sbm::config::{ServerSettings, is_sops_path, load_local_env, resolve_project_root};
use sbm::operator::{
    default_operator_config_path, default_operator_dir, default_signing_key_path,
    discover_operator_inventory_path, init_signing_key_file, load_operator_config,
    load_signing_key, resolve_command_remote_with, save_operator_inventory,
};
use sbm::provider::{NodeBillingStatus, format_multiplier, format_reset_display, query_billing};
use sbm::release::{
    DEFAULT_RELEASE_REPO, VERSION_CHECK_SCHEMA_VERSION, VersionCheckStatus,
    check_latest_sbm_version,
};
use sbm_crypto::TRUSTED_MANIFEST_PUBLIC_KEYS;
use sbm_ui::{Ui, format_bytes, safe_text};
use std::env;
use std::io::Read as _;
use std::path::PathBuf;

#[derive(Subcommand)]
pub(super) enum ConfigAction {
    /// Bind an inventory file (`inventory.sops.yaml` recommended) as the default workstation configuration.
    Use {
        /// Path to `inventory.sops.yaml` or `inventory.yaml`.
        path: PathBuf,
    },
    /// Show the currently bound inventory and resolved SSH target.
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Clear the bound default inventory path (`~/.config/sbm/config.toml`).
    Clear,
}

#[derive(Subcommand)]
pub(super) enum KeyAction {
    /// Generate (or import via `--from-stdin`) an offline Ed25519 manifest signing key (`0600`).
    Init {
        /// Output keyfile path (defaults to `~/.config/sbm/signing.key`).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Read an existing 32-byte Base64 Ed25519 seed from stdin instead of generating a new key.
        #[arg(long)]
        from_stdin: bool,
        /// Overwrite an existing signing key file.
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Print the derived Base64 Ed25519 public key and `sbc` trust status.
    Pubkey {
        /// Optional signing key file override (`~/.config/sbm/signing.key` by default).
        #[arg(long)]
        signing_key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

pub(super) fn config(cli: &Cli, action: Option<ConfigAction>, ui: &Ui) -> Result<(), String> {
    let cfg_path = default_operator_config_path().ok_or_else(|| {
        "cannot resolve operator config path (HOME/XDG_CONFIG_HOME unset)".to_string()
    })?;
    match action.unwrap_or(ConfigAction::Show { json: false }) {
        ConfigAction::Use { path } => {
            let project_root = resolve_project_root();
            let dotenv = load_local_env(&project_root);
            let candidate = if path.is_relative() {
                env::current_dir()
                    .map_err(|err| format!("resolve current dir: {err}"))?
                    .join(&path)
            } else {
                path
            };
            // Validate inventory syntax & schema before persisting!
            let settings = ServerSettings::load_file_with_dotenv(&candidate, &dotenv)?;
            let saved = save_operator_inventory(&cfg_path, Some(&candidate))?.unwrap_or(candidate);
            let ssh_note = settings
                .portal_node()
                .ssh_target
                .as_deref()
                .map(|t| format!(" (portal ssh_target: {t})"))
                .unwrap_or_default();
            println!(
                "{}",
                ui.ok(&format!(
                    "bound default inventory {} in {}{ssh_note}",
                    saved.display(),
                    cfg_path.display()
                ))
            );
            Ok(())
        }
        ConfigAction::Clear => {
            save_operator_inventory(&cfg_path, None)?;
            println!(
                "{}",
                ui.ok(&format!(
                    "cleared bound operator inventory ({})",
                    cfg_path.display()
                ))
            );
            Ok(())
        }
        ConfigAction::Show { json } => {
            let project_root = resolve_project_root();
            let dotenv = load_local_env(&project_root);
            let saved = load_operator_config(Some(&cfg_path))?.inventory;
            let effective_inv = discover_operator_inventory_path(
                cli.config.as_deref(),
                &project_root,
                &dotenv,
                default_operator_dir().as_deref(),
            )?;
            let (loaded_settings, load_error) = match effective_inv.as_deref() {
                Some(p) => match ServerSettings::load_file_with_dotenv(p, &dotenv) {
                    Ok(s) => (Some(s), None),
                    Err(err) => (None, Some(err)),
                },
                None => (None, None),
            };
            let effective_remote = resolve_command_remote_with(
                cli.remote.as_deref(),
                cli.local,
                loaded_settings.as_ref(),
                |k| env::var(k).ok(),
            )?;
            let effective_encrypted = effective_inv
                .as_deref()
                .filter(|p| p.is_file())
                .map(is_sops_path);
            if json {
                println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "operator_config_path": cfg_path,
                                "saved_inventory": saved,
                                "effective_inventory": effective_inv,
                                "effective_inventory_encrypted": effective_encrypted,
                                "inventory_error": load_error,
                                "effective_remote": effective_remote.as_ref().map(|(h, _)| h),
                                "effective_remote_source": effective_remote.as_ref().map(|(_, s)| s.as_str()),
                            }))
                            .map_err(|e| e.to_string())?
                        );
            } else {
                println!("{}", ui.kv("Config", &cfg_path.display().to_string(), 14));
                println!(
                    "{}",
                    ui.kv(
                        "Bound",
                        &saved
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "(none)".to_string()),
                        14
                    )
                );
                println!(
                    "{}",
                    ui.kv(
                        "Effective",
                        &effective_inv
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "(none)".to_string()),
                        14
                    )
                );
                if let Some(enc) = effective_encrypted {
                    println!(
                        "{}",
                        ui.kv("Encryption", if enc { "SOPS" } else { "plaintext" }, 14)
                    );
                }
                if let Some(ref err) = load_error {
                    println!("{}", ui.warn(&format!("inventory load error: {err}")));
                }
                let remote_str = match effective_remote {
                    Some((h, src)) => format!("{h} (via {})", src.as_str()),
                    None => "(local)".to_string(),
                };
                println!("{}", ui.kv("SSH Target", &remote_str, 14));
            }
            Ok(())
        }
    }
}
pub(super) fn key(action: KeyAction, ui: &Ui) -> Result<(), String> {
    match action {
        KeyAction::Init {
            output,
            from_stdin,
            force,
            json,
        } => {
            let target = match output {
                    Some(p) => p,
                    None => default_signing_key_path().ok_or_else(|| {
                        "cannot resolve default signing key path (HOME/XDG_CONFIG_HOME unset); pass --output <path>"
                            .to_string()
                    })?,
                };
            let stdin_seed = if from_stdin {
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|err| format!("read signing seed from stdin: {err}"))?;
                Some(buf)
            } else {
                None
            };
            let pub_b64 = init_signing_key_file(&target, stdin_seed.as_deref(), force)?;
            let trusted = TRUSTED_MANIFEST_PUBLIC_KEYS.contains(&pub_b64.as_str());
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "path": target,
                        "public_key": pub_b64,
                        "trusted_by_sbc": trusted,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{}",
                    ui.ok(&format!("wrote offline signing key {}", target.display()))
                );
                println!("{}", ui.kv("Public Key", &pub_b64, 14));
                if !trusted {
                    println!(
                            "{}",
                            ui.warn(
                                "add this public key to TRUSTED_MANIFEST_PUBLIC_KEYS in crates/sbm-crypto/src/lib.rs before running `sbm release`"
                            )
                        );
                }
            }
            Ok(())
        }
        KeyAction::Pubkey { signing_key, json } => {
            let project_root = resolve_project_root();
            let dotenv = load_local_env(&project_root);
            let loaded = load_signing_key(
                signing_key.as_deref(),
                &dotenv,
                default_operator_dir().as_deref(),
            )?
            .ok_or_else(|| {
                "no offline signing key found; run `sbm key init` or pass --signing-key <path>"
                    .to_string()
            })?;
            let trusted = TRUSTED_MANIFEST_PUBLIC_KEYS.contains(&loaded.public_key_b64.as_str());
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "public_key": loaded.public_key_b64,
                        "source": loaded.source,
                        "trusted_by_sbc": trusted,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("{}", ui.kv("Public Key", &loaded.public_key_b64, 14));
                println!("{}", ui.kv("Source", &loaded.source, 14));
                println!(
                    "{}",
                    ui.kv(
                        "sbc Trust",
                        if trusted { "trusted" } else { "untrusted" },
                        14
                    )
                );
            }
            Ok(())
        }
    }
}

#[derive(clap::Args)]
pub(super) struct VersionArgs {
    /// Query GitHub Releases (read-only) to check whether a newer `sbm` release is available.
    #[arg(long)]
    pub check: bool,
    /// GitHub `owner/repo` hosting releases (requires `--check`).
    #[arg(long, default_value = DEFAULT_RELEASE_REPO, requires = "check")]
    pub repo: String,
    /// Emit versioned machine-readable JSON (`schema_version: 1`).
    #[arg(long)]
    pub json: bool,
}

pub(super) fn version(
    cli: &Cli,
    current_version: &str,
    args: VersionArgs,
    ui: &Ui,
) -> Result<(), String> {
    if !args.check {
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema_version": VERSION_CHECK_SCHEMA_VERSION,
                    "current_version": current_version,
                }))
                .map_err(|e| e.to_string())?
            );
        } else {
            println!("sbm {}", safe_text(current_version));
        }
        return Ok(());
    }
    if cli.remote.is_some() {
        return Err(
            "sbm version --check always inspects the local binary; omit --remote".to_string(),
        );
    }

    let report = check_latest_sbm_version(current_version, &args.repo)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let cur = safe_text(&report.current_version);
    let latest = safe_text(&report.latest_version);
    let repo = safe_text(&report.repo);
    match report.status {
        VersionCheckStatus::UpToDate => {
            println!("{}", ui.ok(&format!("sbm {cur} is up to date")));
        }
        VersionCheckStatus::AheadOfLatest => {
            println!(
                "{}",
                ui.ok(&format!("sbm {cur} is ahead of latest release v{latest}"))
            );
        }
        VersionCheckStatus::UpdateAvailable => {
            println!(
                "{}",
                ui.warn(&format!("update available: sbm {cur} -> {latest}"))
            );
            println!(
                "{}",
                ui.kv(
                    "Download",
                    &format!(
                        "gh release download v{latest} -R {repo} -p sbm-linux-amd64 -p SHA256SUMS"
                    ),
                    12
                )
            );
        }
    }
    println!("{}", ui.kv("Repository", &repo, 12));
    Ok(())
}

#[derive(clap::Args)]
pub(super) struct BillingArgs {
    /// Query a single node ID (must have `provider` configured in inventory).
    #[arg(long)]
    pub node: Option<String>,
    /// Emit versioned machine-readable JSON (`schema_version: 1`).
    #[arg(long)]
    pub json: bool,
}

pub(super) fn billing(cli: &Cli, args: BillingArgs, ui: &Ui) -> Result<(), String> {
    if cli.remote.is_some() {
        return Err(
            "sbm billing always runs locally on the operator workstation (provider API keys never leave the workstation); omit --remote"
                .to_string(),
        );
    }
    let project_root = resolve_project_root();
    let dotenv = load_local_env(&project_root);
    let settings = ServerSettings::load_operator(cli.config.as_deref(), &project_root, &dotenv)?;
    let report = query_billing(&settings, args.node.as_deref())?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        let now = DateTime::parse_from_rfc3339(&report.observed_at)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        let rows: Vec<Vec<String>> = report
            .nodes
            .iter()
            .map(|row| {
                let status = match row.status {
                    NodeBillingStatus::Ok => "ok".to_string(),
                    NodeBillingStatus::Suspended => "suspended".to_string(),
                    NodeBillingStatus::Unconfigured => "unconfigured".to_string(),
                    NodeBillingStatus::Error => match row.error.as_deref() {
                        Some(msg) => format!("error: {}", safe_text(msg)),
                        None => "error".to_string(),
                    },
                };
                vec![
                    safe_text(&row.node_id),
                    if row.name.is_empty() {
                        "-".to_string()
                    } else {
                        safe_text(&row.name)
                    },
                    row.provider
                        .as_deref()
                        .map(safe_text)
                        .unwrap_or_else(|| "-".to_string()),
                    row.used_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "-".to_string()),
                    row.plan_total_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "-".to_string()),
                    row.usage_percent
                        .map(|p| format!("{p:.1}%"))
                        .unwrap_or_else(|| "-".to_string()),
                    row.provider_multiplier
                        .map(format_multiplier)
                        .unwrap_or_else(|| "-".to_string()),
                    row.next_reset_unix
                        .map(|ts| format_reset_display(ts, now, &report.timezone))
                        .unwrap_or_else(|| "-".to_string()),
                    status,
                ]
            })
            .collect();
        println!(
            "{}",
            ui.table(
                &[
                    "Node",
                    "Name",
                    "Provider",
                    "Used",
                    "Plan",
                    "Usage",
                    "Mult",
                    "Next Reset",
                    "Status"
                ],
                &rows
            )
        );
    }

    if report.has_errors() {
        return Err("one or more provider billing queries failed".to_string());
    }
    Ok(())
}
