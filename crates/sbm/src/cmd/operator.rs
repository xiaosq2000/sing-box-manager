use super::Cli;
use clap::Subcommand;
use sbm::config::{ServerSettings, is_sops_path, load_local_env, resolve_project_root};
use sbm::operator::{
    default_operator_config_path, default_operator_dir, default_signing_key_path,
    discover_operator_inventory_path, init_signing_key_file, load_operator_config,
    load_signing_key, resolve_command_remote_with, save_operator_inventory,
};
use sbm::upgrade::{UpgradeOptions, UpgradeStatus, run_upgrade};
use sbm_crypto::TRUSTED_MANIFEST_PUBLIC_KEYS;
use sbm_ui::{Ui, safe_text};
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

pub(super) fn upgrade(
    current_version: &str,
    check_only: bool,
    target_version: Option<String>,
    release_repo: String,
    json: bool,
    ui: &Ui,
) -> Result<(), String> {
    let explicit_target = target_version.is_some();
    let opts = UpgradeOptions::production(
        current_version.to_string(),
        check_only,
        target_version,
        release_repo,
    )?;
    let report = run_upgrade(&opts)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let cur = safe_text(&report.current_version);
    let target = safe_text(&report.target_version);
    let exe = safe_text(&report.exe_path);
    let repo = safe_text(&report.repo);
    match report.status {
        UpgradeStatus::UpToDate => {
            println!("{}", ui.ok(&format!("sbm {cur} is up to date")));
            println!("{}", ui.kv("Binary", &exe, 14));
            println!("{}", ui.kv("Repository", &repo, 14));
        }
        UpgradeStatus::UpdateAvailable => {
            println!(
                "{}",
                ui.warn(&format!("update available: sbm {cur} -> {target}"))
            );
            println!("{}", ui.kv("Binary", &exe, 14));
            println!("{}", ui.kv("Repository", &repo, 14));
            let mut next_cmd = "sbm upgrade".to_string();
            if explicit_target {
                next_cmd.push_str(&format!(" --version v{target}"));
            }
            if report.repo != sbm::release::DEFAULT_RELEASE_REPO {
                next_cmd.push_str(&format!(" --repo {repo}"));
            }
            println!("{}", ui.kv("Next", &next_cmd, 14));
        }
        UpgradeStatus::Upgraded => {
            println!("{}", ui.ok(&format!("upgraded sbm {cur} -> {target}")));
            println!("{}", ui.kv("Binary", &exe, 14));
            if let Some(ref sha) = report.sha256 {
                println!("{}", ui.kv("SHA-256", &safe_text(sha), 14));
            }
            println!("{}", ui.kv("Repository", &repo, 14));
        }
    }
    Ok(())
}
