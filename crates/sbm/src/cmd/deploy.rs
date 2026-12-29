use super::{Cli, ReleaseInputs, shell_quote};
use sbm::config::{ServerSettings, load_local_env, resolve_project_root};
use sbm::deploy::{DeployOptions, REMOTE_SBM_BINARY, deploy_remote};
use sbm::gc::{format_gc_summary, run_local_gc};
use sbm::operator::{
    default_operator_dir, discover_operator_inventory_path, resolve_node_ssh_target,
    validate_remote_host,
};
use sbm::provision::{
    DEFAULT_REMOTE_ROOT, ProvisionOptions, provision_remote, validate_remote_root,
};
use sbm::release::{ReleaseBuilderOptions, build_release};
use sbm::rollback::{RollbackOptions, list_remote_generations, rollback_remote};
use sbm::ssh::SshSession;
use sbm_ui::Ui;
use std::path::PathBuf;

#[derive(clap::Args)]
pub(super) struct ReleaseArgs {
    #[command(flatten)]
    inputs: ReleaseInputs,
    /// Emit machine-readable JSON summary.
    #[arg(long)]
    json: bool,
}
impl ReleaseArgs {
    pub(super) fn run(self, cli: &Cli, ui: &Ui) -> Result<(), String> {
        let Self { inputs, json } = self;
        if cli.remote.is_some() {
            return Err(
                "`sbm release` always runs locally on the build host; omit --remote".to_string(),
            );
        }
        let project_root = resolve_project_root();
        let dotenv = load_local_env(&project_root);
        let settings =
            ServerSettings::load_operator(cli.config.as_deref(), &project_root, &dotenv)?;
        let opts = inputs.configure(ReleaseBuilderOptions::production(project_root, dotenv))?;
        let res = build_release(&settings, &opts)?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
        } else {
            let status_note = if res.reused_existing_release {
                " (reused existing release)"
            } else {
                ""
            };
            println!("{}", ui.ok(&format!("Release complete{status_note}.")));
            println!("{}", ui.kv("Version", &res.sbm_version, 16));
            println!("{}", ui.kv("Release ID", &res.release_id, 16));
            println!(
                "{}",
                ui.kv("Release dir", &res.release_dir.display().to_string(), 16)
            );
            println!(
                "{}",
                ui.kv(
                    "Server package",
                    &res.server_package_dir.display().to_string(),
                    16
                )
            );
            println!(
                "{}",
                ui.kv("Elapsed", &format!("{:.1}s", res.elapsed_secs), 16)
            );
        }
        Ok(())
    }
}
#[derive(clap::Args)]
pub(super) struct GcArgs {
    /// Number of most recent releases to keep (in addition to the active release).
    #[arg(long, default_value_t = 3)]
    keep: usize,
    /// Base directory containing `releases/` and `config/` (defaults to local workspace root).
    #[arg(long)]
    root: Option<PathBuf>,
    /// Remote deploy root when `--remote <host>` is specified.
    #[arg(long, default_value = DEFAULT_REMOTE_ROOT)]
    remote_root: String,
    /// Report what would be removed without deleting anything.
    #[arg(long)]
    dry_run: bool,
    /// Emit machine-readable JSON summary.
    #[arg(long)]
    json: bool,
}
impl GcArgs {
    pub(super) fn run(self, cli: &Cli, _ui: &Ui) -> Result<(), String> {
        let Self {
            keep,
            root,
            remote_root,
            dry_run,
            json,
        } = self;
        if cli.local && cli.remote.is_some() {
            return Err("cannot combine --local and --remote on `sbm gc`".to_string());
        }
        if let Some(ref remote_host) = cli.remote {
            let rroot = validate_remote_root(&remote_root)?;
            let session = SshSession::connect(remote_host)?;
            let cfg_path = format!("{rroot}/config/inventory/runtime.yaml");
            let mut parts = vec![
                "sudo".to_string(),
                REMOTE_SBM_BINARY.to_string(),
                "--config".to_string(),
                shell_quote(&cfg_path),
                "gc".to_string(),
                "--local".to_string(),
                "--root".to_string(),
                shell_quote(&rroot),
                "--keep".to_string(),
                keep.to_string(),
            ];
            if dry_run {
                parts.push("--dry-run".to_string());
            }
            if json {
                parts.push("--json".to_string());
            }
            let out = session.run_remote(&parts.join(" "), None)?;
            print!("{}", out.stdout);
            return Ok(());
        }
        let base_root = root.unwrap_or_else(resolve_project_root);
        let path = ServerSettings::resolve_config_path(cli.config.as_deref())?;
        let res = if sbm::edge::EdgeRuntimeConfig::load(&path).is_ok() {
            sbm::gc::collect_releases(
                &base_root.join("releases"),
                Some(&base_root.join(sbm::deploy::DEPLOYMENTS_DIR_NAME)),
                keep,
                dry_run,
            )?
        } else {
            let settings = ServerSettings::load(Some(&path))?;
            run_local_gc(&settings, &base_root, keep, dry_run)?
        };
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
        } else {
            println!("{}", format_gc_summary(&res));
        }
        Ok(())
    }
}
#[derive(clap::Args)]
pub(super) struct ProvisionArgs {
    /// Optional SSH host alias, node ID, or user@host target (defaults to inventory `ssh_target` or `host`).
    hostname: Option<String>,
    /// Remote deploy root directory.
    #[arg(long, default_value = DEFAULT_REMOTE_ROOT)]
    remote_root: String,
    /// Write `portal.https.staging: true` (Let's Encrypt staging CA) into initial runtime.yaml.
    #[arg(long)]
    acme_staging: bool,
    /// Print remote actions without mutating the target host.
    #[arg(long)]
    dry_run: bool,
}
impl ProvisionArgs {
    pub(super) fn run(self, cli: &Cli, ui: &Ui) -> Result<(), String> {
        let Self {
            hostname,
            remote_root,
            acme_staging,
            dry_run,
        } = self;
        if cli.remote.is_some() {
            return Err(
                    "`sbm provision [hostname]` resolves target from positional arg or inventory; omit --remote"
                        .to_string(),
                );
        }
        let project_root = resolve_project_root();
        let dotenv = load_local_env(&project_root);
        let settings =
            ServerSettings::load_operator(cli.config.as_deref(), &project_root, &dotenv)?;
        let (resolved_node_id, target_host) =
            resolve_node_ssh_target(hostname.as_deref(), &settings, None)?;
        settings.require_explicit_edge_access(&resolved_node_id)?;
        let session = SshSession::connect(&target_host)?;
        let opts = ProvisionOptions {
            remote_root: remote_root.clone(),
            acme_staging,
            dry_run,
        };
        if resolved_node_id == settings.portal_node_id() {
            provision_remote(&session, &settings, &opts)?
        } else {
            sbm::provision::provision_edge(&session, &settings, &resolved_node_id, &opts)?
        }
        println!(
            "{}",
            ui.ok(&format!(
                "Provisioned {target_host} ({remote_root}){}",
                if dry_run { " [dry-run]" } else { "" }
            ))
        );
        Ok(())
    }
}
#[derive(clap::Args)]
pub(super) struct DeployArgs {
    /// Stop writers and migrate an older database in a maintenance window.
    #[arg(long)]
    migrate: bool,
    /// Optional SSH host alias, node ID, or user@host target (defaults to inventory `ssh_target` or `host`).
    hostname: Option<String>,
    #[command(flatten)]
    inputs: ReleaseInputs,
    /// Explicit local release directory (defaults to releases/latest).
    #[arg(long, conflicts_with_all = ["from_release", "prebuilt_dir"])]
    release: Option<String>,
    /// Remote deploy root directory.
    #[arg(long, default_value = DEFAULT_REMOTE_ROOT)]
    remote_root: String,
    /// Run idempotent VPS provisioning before deploying.
    #[arg(long)]
    bootstrap: bool,
    /// Use Let's Encrypt staging CA for ACME issuance during rehearsal deploys.
    #[arg(long)]
    acme_staging: bool,
    /// Rehearse transfers (`rsync --dry-run`) and print remote commands without mutating the VPS.
    #[arg(long)]
    dry_run: bool,
    /// Emit machine-readable JSON summary.
    #[arg(long)]
    json: bool,
}
impl DeployArgs {
    pub(super) fn run(self, cli: &Cli, ui: &Ui) -> Result<(), String> {
        let Self {
            migrate,
            hostname,
            inputs,
            release,
            remote_root,
            bootstrap,
            acme_staging,
            dry_run,
            json,
        } = self;
        if cli.remote.is_some() {
            return Err(
                    "`sbm deploy [hostname]` resolves target from positional arg or inventory; omit --remote"
                        .to_string(),
                );
        }
        let project_root = resolve_project_root();
        let dotenv = load_local_env(&project_root);
        let settings =
            ServerSettings::load_operator(cli.config.as_deref(), &project_root, &dotenv)?;
        let (resolved_node_id, target_host) =
            resolve_node_ssh_target(hostname.as_deref(), &settings, None)?;
        settings.require_explicit_edge_access(&resolved_node_id)?;
        let edge = resolved_node_id != settings.portal_node_id();
        let from_release = inputs.from_release.clone();
        let selected_release = if edge {
            if migrate || inputs.prebuilt_dir.is_some() || inputs.signing_key.is_some() {
                return Err("Edge deploy reuses a verified Portal release; build or migrate on Portal first".into());
            }
            release
        } else if inputs.from_release.is_some() || inputs.prebuilt_dir.is_some() {
            let rel_opts = inputs.configure(ReleaseBuilderOptions::production(
                project_root.clone(),
                dotenv.clone(),
            ))?;
            let built = build_release(&settings, &rel_opts)?;
            Some(built.release_dir_name)
        } else {
            release
        };

        let session = SshSession::connect(&target_host)?;
        let mut opts = DeployOptions::production(project_root, dotenv);
        opts.remote_root = remote_root;
        opts.release = selected_release;
        opts.migrate = migrate;
        opts.bootstrap = bootstrap;
        opts.acme_staging = acme_staging;
        opts.dry_run = dry_run;
        let res = if edge {
            let portal = sbm::edge::remote::session(&settings, settings.portal_node_id())?;
            sbm::deploy::deploy_edge(
                &session,
                &portal,
                &settings,
                &resolved_node_id,
                &opts,
                from_release.as_deref(),
            )?
        } else {
            deploy_remote(&session, &settings, &opts)?
        };
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "{}",
                ui.ok(&format!(
                    "Deployed {} ({}) to {} ({}){}",
                    res.generation_id,
                    res.release_dir_name,
                    res.hostname,
                    res.remote_root,
                    if res.dry_run { " [dry-run]" } else { "" }
                ))
            );
            if !res.dry_run
                && let Some(msg) = sbm::quota_timer::local_interval_drift_notice(&settings)
            {
                eprintln!("note: {msg}");
            }
        }
        Ok(())
    }
}
#[derive(clap::Args)]
pub(super) struct RollbackArgs {
    /// Optional SSH host alias, node ID, or user@host target (defaults to inventory `ssh_target` or `host`).
    hostname: Option<String>,
    /// Optional target generation (`dep-000001` or `1`) or release (`rel-<id>`); defaults to `deployments/previous`.
    #[arg(long, visible_alias = "to")]
    release: Option<String>,
    /// List retained deployment generations and rollback readiness on the VPS without mutating anything.
    #[arg(long)]
    list: bool,
    /// Remote deploy root directory.
    #[arg(long, default_value = DEFAULT_REMOTE_ROOT)]
    remote_root: String,
    /// Print rollback plan without mutating the VPS.
    #[arg(long)]
    dry_run: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}
impl RollbackArgs {
    pub(super) fn run(self, cli: &Cli, ui: &Ui) -> Result<(), String> {
        let Self {
            hostname,
            release,
            list,
            remote_root,
            dry_run,
            json,
        } = self;
        if cli.remote.is_some() {
            return Err(
                    "`sbm rollback [hostname]` resolves target from positional arg or inventory; omit --remote"
                        .to_string(),
                );
        }
        let project_root = resolve_project_root();
        let dotenv = load_local_env(&project_root);
        let discovered_inv = discover_operator_inventory_path(
            cli.config.as_deref(),
            &project_root,
            &dotenv,
            default_operator_dir().as_deref(),
        )?;
        let mut edge_target = None;
        let mut expected_portal = None;
        let target_host = match discovered_inv {
            Some(inv_path) => {
                let settings = ServerSettings::load_file_with_dotenv(&inv_path, &dotenv)?;
                let (resolved_node_id, ssh_host) =
                    resolve_node_ssh_target(hostname.as_deref(), &settings, None)?;
                if !list && resolved_node_id != settings.portal_node_id() {
                    settings.require_explicit_edge_access(&resolved_node_id)?;
                    edge_target = Some((settings, resolved_node_id));
                } else {
                    expected_portal = Some(resolved_node_id);
                }
                ssh_host
            }
            None => match hostname {
                Some(h) => validate_remote_host(&h)?,
                None => {
                    return Err(
                            "missing rollback target: pass `sbm rollback <hostname>` or bind an inventory with `sbm config use <path>`"
                                .to_string(),
                        );
                }
            },
        };
        let session = SshSession::connect(&target_host)?;
        if !list && let Some(id) = expected_portal {
            sbm::identity::HostIdentity::new(sbm::deploy::DeploymentRole::Portal, &id)
                .verify(&session)?;
        }
        if list {
            let inv = list_remote_generations(&session, &remote_root)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&inv).map_err(|e| e.to_string())?
                );
            } else if inv.generations.is_empty() {
                println!(
                    "{}",
                    ui.warn(&format!(
                        "no retained deployment generations found on {target_host}"
                    ))
                );
            } else {
                let rows: Vec<Vec<String>> = inv
                    .generations
                    .iter()
                    .map(|g| {
                        let label = if g.active {
                            format!("* {}", g.generation_id)
                        } else if g.is_previous {
                            format!("  {} (prev)", g.generation_id)
                        } else {
                            format!("  {}", g.generation_id)
                        };
                        vec![
                            label,
                            g.release_dir_name.clone(),
                            g.sbm_version.clone().unwrap_or_else(|| "-".to_string()),
                            g.upstream_version
                                .clone()
                                .unwrap_or_else(|| "-".to_string()),
                            g.deployed_at.clone().unwrap_or_else(|| "-".to_string()),
                            if g.rollback_ready {
                                "ready".to_string()
                            } else {
                                "incomplete".to_string()
                            },
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(
                        &[
                            "Generation",
                            "Release",
                            "sbm",
                            "sing-box",
                            "Deployed (UTC)",
                            "Status",
                        ],
                        &rows
                    )
                );
            }
            return Ok(());
        }

        let opts = RollbackOptions {
            remote_root,
            target: release,
            dry_run,
        };
        let res = if let Some((settings, id)) = edge_target {
            let portal = sbm::edge::remote::session(&settings, settings.portal_node_id())?;
            sbm::rollback::rollback_edge_remote(&session, &portal, &settings, &id, &opts)?
        } else {
            rollback_remote(&session, &opts)?
        };
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
        } else {
            let ver_note = res
                .sbm_version
                .as_deref()
                .map(|v| format!(" (sbm {v})"))
                .unwrap_or_default();
            println!(
                "{}",
                ui.ok(&format!(
                    "Rolled back {} from {} to {} ({}){ver_note}{}",
                    res.hostname,
                    res.from_generation.as_deref().unwrap_or("(none)"),
                    res.to_generation,
                    res.to_release,
                    if res.dry_run { " [dry-run]" } else { "" }
                ))
            );
        }
        Ok(())
    }
}
