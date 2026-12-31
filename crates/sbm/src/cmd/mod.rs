mod account;
mod check;
mod clients;
mod db;
mod deploy;
mod fanout;
mod live;
mod operator;
mod quota;
mod secret;
mod serve;
mod tls;
mod traffic;

use account::AccountAction;
use clap::{Parser, Subcommand};
use db::DbAction;
use operator::{ConfigAction, KeyAction};
use sbm::config::{
    DEFAULT_CONFIG_PATHS, SERVICE_USER, ServerSettings, load_local_env, resolve_project_root,
};
use sbm::operator::{
    OPERATOR_LOCAL_GUARD_ENV, default_operator_dir, filter_forwarded_args, load_signing_key,
    resolve_command_remote_with, validate_remote_host,
};
use sbm::provision::DEFAULT_REMOTE_ROOT;
use sbm::release::{DEFAULT_RELEASE_REPO, ReleaseBuilderOptions};
use sbm::store::Store;
use sbm::sync::{
    ApplyNodeOptions, SyncOptions, apply_node, export_roster_json, redact_server_config_json,
    request_node_sync, sync_node_from_settings,
};
use sbm::systemd::{UnitRenderParams, render_systemd_units};
use sbm_ui::{ColorPolicy, Ui, safe_text};
use secret::SecretAction;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tls::TlsAction;
use traffic::TrafficAction;

fn build_version() -> &'static str {
    option_env!("SBM_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

#[derive(Parser)]
#[command(
    name = "sbm",
    about = "sing-box-manager single-binary VPS server and operator CLI",
    disable_version_flag = true
)]
struct Cli {
    /// Path to runtime YAML configuration (falls back to SBM_CONFIG).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Execute operator commands remotely over SSH (`sudo -u sbm /usr/local/bin/sbm`;
    /// falls back to SBM_REMOTE and ~/.config/sbm/config.toml).
    #[arg(long, global = true)]
    remote: Option<String>,

    /// Force local execution even when SBM_REMOTE or ~/.config/sbm/config.toml is configured.
    #[arg(long, global = true)]
    local: bool,
    /// Defer automatic edge sync after account or secret changes.
    #[arg(long, global = true)]
    no_edge_sync: bool,

    /// Print version and exit.
    #[arg(short = 'V', long = "version")]
    version_flag: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(clap::Args)]
struct ReleaseInputs {
    /// Directory containing release assets and SHA256SUMS.
    #[arg(
        long,
        value_name = "PATH",
        requires = "prebuilt_version",
        conflicts_with = "from_release"
    )]
    prebuilt_dir: Option<PathBuf>,
    /// Exact local asset version without a v prefix or build metadata.
    #[arg(long, value_name = "SEMVER", requires = "prebuilt_dir", value_parser = parse_prebuilt_version)]
    prebuilt_version: Option<String>,
    /// Fetch & SHA-256 verify prebuilt `sbm`/`sbc` binaries from a GitHub Release tag (e.g. `v1.0.0` or `latest`).
    #[arg(long)]
    from_release: Option<String>,
    /// GitHub `owner/repo` hosting prebuilt releases when `--from-release` is set.
    #[arg(long, default_value = DEFAULT_RELEASE_REPO)]
    release_repo: String,
    /// Optional path to offline Ed25519 manifest signing key (`~/.config/sbm/signing.key` by default).
    #[arg(long)]
    signing_key: Option<PathBuf>,
}

fn parse_prebuilt_version(value: &str) -> Result<String, String> {
    sbm::release::validate_release_semver_strict(value)?;
    Ok(value.to_owned())
}

impl ReleaseInputs {
    fn configure(self, mut opts: ReleaseBuilderOptions) -> Result<ReleaseBuilderOptions, String> {
        opts.signing_key = load_signing_key(
            self.signing_key.as_deref(),
            &opts.dotenv,
            default_operator_dir().as_deref(),
        )?;
        opts.from_release = self.from_release;
        opts.prebuilt_dir = self.prebuilt_dir;
        opts.prebuilt_version = self.prebuilt_version;
        opts.release_repo = self.release_repo;
        Ok(opts)
    }
}

#[derive(Subcommand, Debug, Clone)]
enum NotifyAction {
    /// Send a test notification email using `notifications.email` from the local inventory.
    Test {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum Commands {
    #[command(name = "_runtime-capabilities", hide = true)]
    RuntimeCapabilities,
    /// Print binary version (or pass `--check` to query GitHub Releases read-only).
    Version(operator::VersionArgs),

    /// Validate inventory/runtime YAML schema, port conflicts, signing key, and server config synthesis.
    Check {
        /// Optional path to offline Ed25519 manifest signing key file (`~/.config/sbm/signing.key` by default).
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Emit machine-readable JSON summary (strictly secret-free).
        #[arg(long)]
        json: bool,
        /// Reveal unredacted hostnames, IP addresses, notes, portal contact, TLS paths, and provider VEIDs.
        #[arg(long)]
        reveal: bool,
    },

    #[command(name = "_portal-state", hide = true)]
    PortalState,
    #[command(name = "_export-node", hide = true)]
    ExportNode {
        #[arg(long)]
        node: String,
        #[arg(long)]
        digest_only: bool,
    },
    #[command(name = "_quota-sync-portal-info", hide = true)]
    QuotaSyncPortalInfo,
    #[command(name = "_ingest-provider-observation", hide = true)]
    IngestProviderObservation,
    #[command(name = "_record-edge-receipt", hide = true)]
    RecordEdgeReceipt,
    #[command(name = "_edge-state", hide = true)]
    EdgeState {
        #[arg(long)]
        sysroot: Option<PathBuf>,
    },
    #[command(name = "_sync-edge", hide = true)]
    SyncEdge {
        #[arg(long)]
        sysroot: Option<PathBuf>,
    },
    #[command(name = "_reconcile-edge-tls", hide = true)]
    ReconcileEdgeTls {
        #[arg(long)]
        sysroot: Option<PathBuf>,
    },
    #[command(name = "_apply-edge", hide = true)]
    ApplyEdge {
        #[arg(long)]
        allow_spec_drift: bool,
        #[arg(long)]
        package_dir: PathBuf,
        #[arg(long)]
        sysroot: Option<PathBuf>,
    },
    /// Internal roster snapshot helper invoked via `runuser -u sbm`.
    #[command(name = "_export-roster", hide = true)]
    ExportRoster {
        #[arg(long, conflicts_with = "dry_run")]
        reconcile: bool,
        #[arg(long)]
        dry_run: bool,
    },

    /// Internal pure-Rust VPS dataplane installer invoked by `sbm deploy` / `sbm rollback`.
    #[command(name = "_apply-node", hide = true)]
    ApplyNode {
        #[arg(long)]
        after_migration: bool,
        #[arg(long)]
        package_dir: PathBuf,
        #[arg(long)]
        sysroot: Option<PathBuf>,
    },

    /// Inspect or explicitly migrate the local database.
    Db {
        #[command(subcommand)]
        action: DbAction,
    },
    /// Internal WAL-safe SQLite hot backup helper invoked as `sudo -u sbm` before deploy/rollback.
    #[command(name = "_backup-db", hide = true)]
    BackupDb {
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 5)]
        keep: usize,
    },

    /// Run the strictly GET-only HTTP portal and in-process gRPC traffic collector.
    Serve {
        /// Override bind host (default from config portal.health_host).
        #[arg(long)]
        host: Option<String>,
        /// Override bind port (default from config portal.health_port).
        #[arg(long)]
        port: Option<u16>,
        /// Disable background SubscribeConnections collector task.
        #[arg(long)]
        no_collector: bool,
    },

    /// Bind, inspect, or clear the workstation default inventory file (`~/.config/sbm/config.toml`).
    Config {
        #[command(subcommand)]
        action: Option<ConfigAction>,
    },

    /// Manage the offline Ed25519 client manifest signing key (`~/.config/sbm/signing.key`).
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },

    /// List or rotate server-owned node secrets persisted in `sbm.db` (`connection_api`, `hysteria2_obfs`, `snell_psk`).
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },

    /// Manage proxy accounts and credentials in sbm.db.
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },

    /// Sync, inspect, or override quota protection on the Portal and Edges.
    Quota {
        #[command(subcommand)]
        action: quota::Action,
    },
    /// Test workstation notification channels (`notifications.email`).
    Notify {
        #[command(subcommand)]
        action: NotifyAction,
    },
    /// Query billing-cycle traffic statistics and top domains.
    Traffic {
        #[command(subcommand)]
        action: TrafficAction,
    },

    /// Inspect observed client versions/types (30d portal-wide) and 7d portal source IPs.
    Clients {
        /// Optional username for single-account client and 7-day source IP breakdown.
        user: Option<String>,
        /// List flat per-client details across all enabled accounts (including idle).
        #[arg(long, conflicts_with = "user")]
        all: bool,
        /// Redact 7-day source IPs and /24·/48 prefixes in both table and JSON output.
        #[arg(long)]
        redact: bool,
        /// Emit versioned machine-readable JSON (`schema_version: 1`).
        #[arg(long)]
        json: bool,
    },

    /// Query authoritative VPS provider billing usage and reset dates locally (read-only).
    Billing(operator::BillingArgs),

    /// Stream live connections directly from sing-box's local gRPC API service.
    Live {
        /// Filter by bare username.
        #[arg(long)]
        user: Option<String>,
        /// Print the first snapshot frame and exit.
        #[arg(long)]
        once: bool,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Redact source IPs and bare-IP destinations in both table and JSON output.
        #[arg(long)]
        redact: bool,
    },

    /// Render, validate and atomically install server config; restart only when needed.
    Sync {
        /// Push current Portal grants to one explicit edge.
        #[arg(long,conflicts_with_all=["reconcile","output","sing_box","no_reload","dry_run","status"])]
        node: Option<String>,
        /// Inspect Portal and Edge health without pushing credentials.
        #[arg(long,conflicts_with_all=["reconcile","output","sing_box","no_reload","dry_run","force"])]
        status: bool,
        /// Push the current Portal roster to every configured Edge in sequence.
        #[arg(long, conflicts_with_all=["node","status","reconcile","output","sing_box","no_reload","dry_run","remote"])]
        all_edges: bool,
        #[arg(long)]
        json: bool,
        #[arg(long,default_value=sbm::provision::DEFAULT_REMOTE_ROOT)]
        remote_root: String,
        /// Print redacted synthesized server JSON to stdout without writing or reloading.
        #[arg(long)]
        dry_run: bool,
        /// Override output path (default from config server_config_path).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Override sing-box binary used for `sing-box check`.
        #[arg(long)]
        sing_box: Option<PathBuf>,
        /// Read-only reconciliation of an already active node.
        #[arg(long,conflicts_with_all=["force","dry_run","output","no_reload","sing_box"])]
        reconcile: bool,
        /// Restart even when the verified configuration is unchanged.
        #[arg(long,conflicts_with_all=["dry_run","no_reload"])]
        force: bool,
        /// Skip `systemctl restart` after atomic swap.
        #[arg(long)]
        no_reload: bool,
    },

    /// Build a deterministic content-addressed release (`releases/rel-<id[:12]>/`) and signed client downloads.
    Release(deploy::ReleaseArgs),

    /// Prune old releases and unreferenced store payloads (local by default; pass `--remote <host>` for VPS GC).
    Gc(deploy::GcArgs),

    /// Idempotently bootstrap an Ubuntu/Debian VPS (user, UFW, initial runtime.yaml; zero Nginx/Certbot).
    Provision(deploy::ProvisionArgs),

    /// Atomically deploy a release (or build & deploy from prebuilt assets) and commit a sequential generation.
    Deploy(deploy::DeployArgs),

    /// Inspect or issue built-in ACME TLS certificates (`sbm tls status|ensure`).
    Tls {
        #[command(subcommand)]
        action: TlsAction,
    },

    /// Atomically roll back a deployed VPS to `deployments/previous` or a chosen generation/release.
    Rollback(deploy::RollbackArgs),

    /// Render the five systemd units for sing-box, sbm, and path/timer reconciliation.
    Units {
        #[arg(long, default_value = "/usr/local/bin/sbm")]
        binary: String,
        #[arg(long, default_value = DEFAULT_CONFIG_PATHS[0])]
        runtime_config: String,
        #[arg(long, default_value = DEFAULT_REMOTE_ROOT)]
        working_directory: String,
        #[arg(long, default_value = "/var/lib/sing-box-manager")]
        state_dir: String,
        /// Write rendered unit files into this directory instead of printing to stdout.
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
}

fn forwarding_ssh(host: &str, args: &[String]) -> Command {
    let mut ssh = Command::new("ssh");
    ssh.args([
        "-T",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "--",
        host,
        &remote_command(args),
    ]);
    ssh
}

/// Forward a remote CLI command over SSH as unprivileged `SERVICE_USER` so SQLite
/// `-wal`/`-shm` sidecars never become root-owned.
fn forward_over_ssh(remote_host: &str, forwarded_args: &[String]) -> Result<(), String> {
    let host = validate_remote_host(remote_host)?;
    let status = forwarding_ssh(&host, forwarded_args)
        .status()
        .map_err(|err| format!("spawn ssh to {host}: {err}"))?;
    if !status.success() {
        return Err(format!("remote sbm exited with status {status}"));
    }
    Ok(())
}

fn remote_command(forwarded_args: &[String]) -> String {
    let mut remote_cmd = vec![
        "sudo".to_string(),
        "-u".to_string(),
        SERVICE_USER.to_string(),
        "env".to_string(),
        format!("{OPERATOR_LOCAL_GUARD_ENV}=1"),
        "SBM_FORWARDED=1".into(),
    ];
    if ColorPolicy::detect() == ColorPolicy::Disabled {
        remote_cmd.push("NO_COLOR=1".to_string());
    }
    remote_cmd.push("/usr/local/bin/sbm".to_string());
    remote_cmd.extend(forwarded_args.iter().cloned());
    remote_cmd
        .iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', r"'\''"))
}

fn forward_args_without_remote() -> Vec<String> {
    let raw: Vec<String> = env::args().skip(1).collect();
    filter_forwarded_args(&raw)
}

fn trigger_sync_or_err(trigger_path: &std::path::Path, action_desc: &str) -> Result<(), String> {
    request_node_sync(trigger_path).map_err(|err| {
        eprintln!("{}", fanout::COMMITTED_TRIGGER_FAILED);
        format!(
            "{action_desc} in database, but failed to request node sync ({err}); run `sudo /usr/local/bin/sbm sync` to apply on sing-box"
        )
    })
}

/// Forward an operator command over SSH when `--remote`, `SBM_REMOTE`, or inventory
/// `portal_node().ssh_target` is configured (unless `--local` or `SBM_LOCAL=1`).
/// Returns `Ok(None)` when the command was already executed remotely over SSH, or
/// `Ok(Some(settings))` when it should execute locally.
fn forward_or_load_local_settings(cli: &Cli) -> Result<Option<ServerSettings>, String> {
    forward_or_load(cli, fanout::Targets::None)
}

fn forward_or_load(
    cli: &Cli,
    targets: fanout::Targets<'_>,
) -> Result<Option<ServerSettings>, String> {
    if cli.local && cli.remote.is_some() {
        return Err("cannot combine --local and --remote".to_string());
    }
    if env::var_os("SBM_FORWARDED").is_some() {
        return Ok(Some(ServerSettings::load_vps_runtime(
            cli.config.as_deref(),
        )?));
    }
    if let Some((host, _)) =
        resolve_command_remote_with(cli.remote.as_deref(), cli.local, None, |k| env::var(k).ok())?
    {
        fanout::forward(cli, &host, None, targets)?;
        return Ok(None);
    }
    let settings = ServerSettings::load(cli.config.as_deref())?;
    if let Some((host, _)) =
        resolve_command_remote_with(cli.remote.as_deref(), cli.local, Some(&settings), |k| {
            env::var(k).ok()
        })?
    {
        fanout::forward(cli, &host, Some(&settings), targets)?;
        return Ok(None);
    }
    // Executing locally against sbm.db (VPS local path): enforce the same runtime-only
    // key policy as `serve`, `sync`, and `_export-roster` so mutations never diverge.
    Ok(Some(ServerSettings::load_vps_runtime(
        cli.config.as_deref(),
    )?))
}

fn record_edge_receipt(settings: &ServerSettings) -> Result<(), String> {
    use std::io::Read;
    const MAX_RECEIPT_BYTES: usize = 4096;
    let mut input = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_RECEIPT_BYTES as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    if input.len() > MAX_RECEIPT_BYTES {
        return Err("edge receipt exceeds 4 KiB".into());
    }
    let mut payload: sbm::edge::EdgeReceiptWrite =
        serde_json::from_slice(&input).map_err(|_| "invalid edge receipt")?;
    let id = &payload.receipt.node_id;
    if settings.node(id).is_none() || id == settings.portal_node_id() {
        return Err("receipt requires a configured Edge node".into());
    }
    if !matches!(
        payload.receipt.verification_level.as_str(),
        "verified_restarted" | "verified_unchanged"
    ) {
        return Err("invalid edge receipt verification_level".into());
    }
    if payload.receipt.verified_at_unix <= 0 {
        return Err("invalid edge receipt timestamp".into());
    }
    if payload.receipt.verified_at_unix
        > chrono::Utc::now()
            .timestamp()
            .saturating_add(sbm::quota::PROVIDER_MAX_FUTURE_SKEW_SECS)
    {
        return Err("edge receipt timestamp is too far in the future".into());
    }
    let mut db = Store::open_existing_rw(&settings.database_path)?;
    if payload.database_identity != db.database_identity()? {
        return Err("edge receipt database_identity mismatch".into());
    }
    let current_generation = db.authorization_generation()?;
    if payload.receipt.applied_generation < 1
        || payload.receipt.applied_generation > current_generation
    {
        return Err("edge receipt applied_generation out of bounds".into());
    }
    payload.receipt.verified_at_unix = chrono::Utc::now().timestamp();
    let recorded = db.record_node_enforcement_receipt(&payload.receipt)?;
    println!("{}", serde_json::json!({"recorded": recorded}));
    Ok(())
}

pub(super) fn run() -> Result<(), String> {
    let mut cli = Cli::parse();
    let ui = Ui::detect();

    if cli.version_flag || cli.command.is_none() {
        println!("sbm {}", safe_text(build_version()));
        return Ok(());
    }

    match cli.command.take().unwrap() {
        Commands::RuntimeCapabilities => {
            println!(
                r#"{{"schema_version":1,"runtime_fields":["nodes.note","portal.contact","nodes.quota","quota_sync.interval"]}}"#
            );
            Ok(())
        }
        Commands::Version(args) => operator::version(&cli, build_version(), args, &ui),
        Commands::Check {
            signing_key,
            json,
            reveal,
        } => {
            if let Some(ref remote_host) = cli.remote {
                if cli.local {
                    return Err("cannot combine --local and --remote on `sbm check`".to_string());
                }
                return forward_over_ssh(remote_host, &forward_args_without_remote());
            }
            let project_root = resolve_project_root();
            let dotenv = load_local_env(&project_root);
            let settings = ServerSettings::load(cli.config.as_deref())?;
            let loaded_key = load_signing_key(
                signing_key.as_deref(),
                &dotenv,
                default_operator_dir().as_deref(),
            )?;
            let include_local_timer = !cli.local
                && env::var_os("SBM_FORWARDED").is_none()
                && !env::var(OPERATOR_LOCAL_GUARD_ENV).is_ok_and(|v| {
                    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                });
            check::run_check_command(
                &settings,
                loaded_key.as_ref(),
                json,
                reveal,
                include_local_timer,
                &ui,
            )
        }
        Commands::PortalState => {
            let path = ServerSettings::resolve_config_path(cli.config.as_deref())?;
            let s = ServerSettings::load_vps_runtime(Some(&path))?;
            println!("{}", sbm::edge::remote::portal_report(&s, &path)?);
            Ok(())
        }
        Commands::QuotaSyncPortalInfo => {
            if cli.remote.is_some() {
                return Err("_quota-sync-portal-info is local only".into());
            }
            let settings = ServerSettings::load_vps_runtime(cli.config.as_deref())?;
            let info = sbm::quota_sync::portal_info(&settings)?;
            println!(
                "{}",
                serde_json::to_string(&info).map_err(|_| "serialize quota sync info")?
            );
            Ok(())
        }
        Commands::IngestProviderObservation => {
            if cli.remote.is_some() {
                return Err("_ingest-provider-observation is local only".into());
            }
            let settings = ServerSettings::load_vps_runtime(cli.config.as_deref())?;
            let response = sbm::quota_sync::ingest(&settings, std::io::stdin().lock())?;
            println!(
                "{}",
                serde_json::to_string(&response).map_err(|_| "serialize observation response")?
            );
            Ok(())
        }
        Commands::RecordEdgeReceipt => {
            if cli.remote.is_some() {
                return Err("_record-edge-receipt is local only".into());
            }
            record_edge_receipt(&ServerSettings::load_vps_runtime(cli.config.as_deref())?)
        }
        Commands::ExportNode { node, digest_only } => {
            let s = ServerSettings::load_vps_runtime(cli.config.as_deref())?;
            let roster = sbm::edge::WireNodeRoster::export(&s, &node)?;
            let data = if digest_only {
                serde_json::to_string(&roster.summary())
            } else {
                serde_json::to_string(&roster)
            }
            .map_err(|_| "serialize edge roster")?;
            if data.len() > sbm::edge::MAX_WIRE {
                return Err("edge roster exceeds 8 MiB".into());
            }
            println!("{data}");
            Ok(())
        }
        Commands::EdgeState { sysroot } => sbm::edge::run(
            &ServerSettings::resolve_config_path(cli.config.as_deref())?,
            sysroot.as_deref(),
            sbm::edge::Operation::State,
        ),
        Commands::SyncEdge { sysroot } => sbm::edge::run(
            &ServerSettings::resolve_config_path(cli.config.as_deref())?,
            sysroot.as_deref(),
            sbm::edge::Operation::Sync,
        ),
        Commands::ApplyEdge {
            allow_spec_drift,
            package_dir,
            sysroot,
        } => sbm::edge::run(
            &ServerSettings::resolve_config_path(cli.config.as_deref())?,
            sysroot.as_deref(),
            sbm::edge::Operation::Apply(&package_dir, allow_spec_drift),
        ),
        Commands::ReconcileEdgeTls { sysroot } => sbm::edge::run(
            &ServerSettings::resolve_config_path(cli.config.as_deref())?,
            sysroot.as_deref(),
            sbm::edge::Operation::Renew,
        ),
        Commands::ExportRoster { dry_run, reconcile } => {
            let settings = ServerSettings::load_vps_runtime(cli.config.as_deref())?;
            let json = export_roster_json(&settings, dry_run, reconcile)?;
            println!("{json}");
            Ok(())
        }
        Commands::ApplyNode {
            after_migration,
            package_dir,
            sysroot,
        } => {
            let resolved_cfg = ServerSettings::resolve_config_path(cli.config.as_deref())?;
            let settings = ServerSettings::load_vps_runtime(Some(&resolved_cfg))?;
            apply_node(
                &settings,
                &ApplyNodeOptions {
                    after_migration,
                    package_dir: &package_dir,
                    config_path: Some(&resolved_cfg),
                    sysroot: sysroot.as_deref(),
                },
            )
        }
        Commands::Db { action } => db::run(&cli, action),
        Commands::BackupDb { output, keep } => {
            let settings = ServerSettings::load(cli.config.as_deref())?;
            Store::backup_database_file(&settings.database_path, &output, Some(keep))
        }
        Commands::Serve {
            host,
            port,
            no_collector,
        } => {
            let settings = ServerSettings::load_vps_runtime(cli.config.as_deref())?;
            serve::run_serve(settings, host, port, no_collector)
        }
        Commands::Config { action } => operator::config(&cli, action, &ui),
        Commands::Key { action } => operator::key(action, &ui),
        Commands::Secret { action } => {
            let targets = match &action {
                SecretAction::Rotate { node: Some(id), .. } if !id.trim().is_empty() => {
                    fanout::Targets::One(id.trim())
                }
                _ => fanout::Targets::None,
            };
            let Some(settings) = forward_or_load(&cli, targets)? else {
                return Ok(());
            };
            secret::run_secret_command(&settings, action, &ui)
        }
        Commands::Account { action } => {
            let Some(settings) = forward_or_load(&cli, fanout::account_targets(&action))? else {
                return Ok(());
            };
            account::run_account_command(&settings, action, &ui)
        }
        Commands::Quota {
            action:
                quota::Action::Sync {
                    node,
                    dry_run,
                    notify,
                    json,
                    remote_root,
                },
        } => quota::sync(&cli, node.as_deref(), dry_run, notify, json, &remote_root),
        Commands::Quota {
            action: quota::Action::Timer { action },
        } => quota::timer(&cli, action, &ui),
        Commands::Quota { action } => {
            let append_local_timer_warning =
                matches!(action, quota::Action::Status { json: false, .. })
                    && !cli.local
                    && env::var_os("SBM_FORWARDED").is_none()
                    && !env::var(OPERATOR_LOCAL_GUARD_ENV).is_ok_and(|v| {
                        matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                    });
            let result = match forward_or_load(&cli, fanout::quota_targets(&action))? {
                None => Ok(()),
                Some(settings) => quota::run(&settings, action),
            };
            if result.is_ok()
                && append_local_timer_warning
                && let Some(msg) = sbm::quota_timer::local_health_warning(cli.config.as_deref())
            {
                eprintln!("warning: {}", safe_text(&msg));
            }
            result
        }
        Commands::Notify { action } => run_notify_command(&cli, action, &ui),
        Commands::Traffic { action } => {
            let Some(settings) = forward_or_load_local_settings(&cli)? else {
                return Ok(());
            };
            traffic::run_traffic_command(&settings, action, &ui)
        }
        Commands::Clients {
            user,
            all,
            redact,
            json,
        } => {
            let Some(settings) = forward_or_load_local_settings(&cli)? else {
                return Ok(());
            };
            clients::run_clients_command(&settings, user, all, redact, json, &ui)
        }
        Commands::Billing(args) => operator::billing(&cli, args, &ui),
        Commands::Live {
            user,
            once,
            json,
            redact,
        } => {
            let Some(settings) = forward_or_load_local_settings(&cli)? else {
                return Ok(());
            };
            live::run_live_command(&settings, user, once, json, redact, &ui)
        }
        Commands::Sync {
            node,
            all_edges,
            status,
            json,
            remote_root,
            reconcile,
            force,
            dry_run,
            output,
            sing_box,
            no_reload,
        } => {
            if (node.is_some() || status || all_edges) && cli.remote.is_some() {
                return Err(
                    "sbm sync --node, --all-edges and --status select hosts from inventory; omit --remote"
                        .into(),
                );
            }
            let resolved_cfg = ServerSettings::resolve_config_path(cli.config.as_deref())?;
            if json && !(status || all_edges) {
                return Err("--json requires --status or --all-edges".into());
            }
            if node.is_some() || status || all_edges {
                let settings = ServerSettings::load(Some(&resolved_cfg))?;
                let root = sbm::provision::validate_remote_root(&remote_root)?;
                if all_edges {
                    return sbm::edge::remote::fanout(&settings, None, None, &root, force, json);
                }
                if let Some(id) = node {
                    return sbm::edge::remote::sync(&settings, &id, &root, force);
                }
                return sbm::edge::remote::status(&settings, &root, json);
            }
            let settings = ServerSettings::load_vps_runtime(Some(&resolved_cfg))?;
            let out_path = output.unwrap_or_else(|| settings.server_config_path.clone());
            let sb_bin = sing_box.unwrap_or_else(|| settings.sing_box_binary.clone());
            let rendered = sync_node_from_settings(
                &settings,
                Some(&resolved_cfg),
                &SyncOptions {
                    output_path: &out_path,
                    sing_box_binary: &sb_bin,
                    systemd_service: &settings.sing_box_service,
                    dry_run,
                    reload_service: !no_reload,
                    reconcile,
                    force,
                },
            )?;
            if rendered.is_empty() {
                return Ok(());
            }
            if dry_run {
                let redacted = redact_server_config_json(&rendered)?;
                println!("{redacted}");
            } else {
                println!("{}", ui.ok(&format!("synchronized {}", out_path.display())));
            }
            Ok(())
        }
        Commands::Release(args) => args.run(&cli, &ui),
        Commands::Gc(args) => args.run(&cli, &ui),
        Commands::Provision(args) => args.run(&cli, &ui),
        Commands::Deploy(args) => args.run(&cli, &ui),
        Commands::Tls { action } => {
            if cli.remote.is_none()
                && let Ok(path) = ServerSettings::resolve_config_path(cli.config.as_deref())
                && let Ok(edge) = sbm::edge::EdgeRuntimeConfig::load(&path)
            {
                return tls::edge(&edge, action, &ui);
            }
            let Some(settings) = forward_or_load_local_settings(&cli)? else {
                return Ok(());
            };
            tls::run_tls_command(&settings, action, &ui)
        }
        Commands::Rollback(args) => args.run(&cli, &ui),
        Commands::Units {
            binary,
            runtime_config,
            working_directory,
            state_dir,
            out_dir,
        } => {
            let trigger_path = format!("{}/node-sync.trigger", state_dir.trim_end_matches('/'));
            let units = render_systemd_units(&UnitRenderParams {
                binary_path: binary,
                config_path: runtime_config,
                working_directory,
                state_dir,
                trigger_path,
                service_user: SERVICE_USER.to_string(),
                extra_read_write_paths: Vec::new(),
            });
            if let Some(dir) = out_dir {
                fs::create_dir_all(&dir)
                    .map_err(|err| format!("create {}: {err}", dir.display()))?;
                fs::write(dir.join("sing-box.service"), &units.sing_box_service)
                    .map_err(|err| format!("write sing-box.service: {err}"))?;
                fs::write(dir.join("sbm.service"), &units.sbm_service)
                    .map_err(|err| format!("write sbm.service: {err}"))?;
                fs::write(dir.join("sbm-sync.path"), &units.sync_path)
                    .map_err(|err| format!("write sbm-sync.path: {err}"))?;
                fs::write(dir.join("sbm-sync.timer"), &units.sync_timer)
                    .map_err(|e| e.to_string())?;
                fs::write(dir.join("sbm-sync.service"), &units.sync_service)
                    .map_err(|err| format!("write sbm-sync.service: {err}"))?;
                println!(
                    "{}",
                    ui.ok(&format!("wrote systemd units to {}", dir.display()))
                );
            } else {
                println!("# --- sing-box.service ---\n{}", units.sing_box_service);
                println!("# --- sbm.service ---\n{}", units.sbm_service);
                println!("# --- sbm-sync.path ---\n{}", units.sync_path);
                println!("# --- sbm-sync.service ---\n{}", units.sync_service);
                println!("# --- sbm-sync.timer ---\n{}", units.sync_timer);
            }
            Ok(())
        }
    }
}

fn run_notify_command(cli: &Cli, action: NotifyAction, ui: &Ui) -> Result<(), String> {
    match action {
        NotifyAction::Test { json } => {
            if cli.remote.is_some() {
                return Err(
                    "sbm notify test always runs locally on the operator workstation (SMTP credentials never leave the workstation); omit --remote"
                        .into(),
                );
            }
            let project_root = resolve_project_root();
            let dotenv = load_local_env(&project_root);
            let settings =
                ServerSettings::load_operator(cli.config.as_deref(), &project_root, &dotenv)?;
            let email = settings.notifications.email.as_ref().ok_or_else(|| {
                "notifications.email is not configured in inventory; add an encrypted notifications.email block in your .sops.yaml inventory first"
                    .to_string()
            })?;
            let now = chrono::Utc::now();
            let msg = sbm::quota_alert::format_test_email(&settings, now);
            sbm::notify::send_email(email, &msg)
                .map_err(|err| format!("email delivery failed ({}): {}", err.kind, err.message))?;
            let tls_mode = match email.effective_tls() {
                sbm::config::SmtpTlsMode::Implicit => "implicit",
                sbm::config::SmtpTlsMode::Starttls => "starttls",
            };
            let recipients = email.effective_to();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "channel": "email",
                        "status": "sent",
                        "host": email.host,
                        "port": email.effective_port(),
                        "tls": tls_mode,
                        "from": email.effective_from(),
                        "to": recipients,
                        "subject": msg.subject,
                        "sent_at": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{}",
                    ui.ok(&format!(
                        "sent test email via {}:{} ({}) to {}",
                        safe_text(&email.host),
                        email.effective_port(),
                        tls_mode,
                        safe_text(&recipients.join(", "))
                    ))
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_edges_disallows_ambiguous_or_local_sync_options() {
        for flag in [
            "--node=edge",
            "--status",
            "--reconcile",
            "--output=out",
            "--sing-box=bin",
            "--no-reload",
            "--remote=host",
            "--dry-run",
        ] {
            assert!(
                Cli::try_parse_from(["sbm", "sync", "--all-edges", flag]).is_err(),
                "{flag}"
            );
        }
    }

    #[test]
    fn quota_sync_workstation_only() {
        let cli = Cli::try_parse_from([
            "sbm",
            "quota",
            "sync",
            "--node",
            "lax-b",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        assert!(
            matches!(cli.command,Some(Commands::Quota{action:quota::Action::Sync{node:Some(id),dry_run:true,notify:false,json:true,remote_root}}) if id=="lax-b" && remote_root==DEFAULT_REMOTE_ROOT)
        );
        let notify_cli = Cli::try_parse_from(["sbm", "quota", "sync", "--notify"]).unwrap();
        assert!(matches!(
            notify_cli.command,
            Some(Commands::Quota {
                action: quota::Action::Sync {
                    notify: true,
                    dry_run: false,
                    node: None,
                    ..
                }
            })
        ));
        assert!(
            quota::sync(
                &notify_cli,
                Some("lax-b"),
                false,
                true,
                false,
                DEFAULT_REMOTE_ROOT
            )
            .unwrap_err()
            .contains("cannot combine --notify with --node")
        );
        assert!(
            quota::sync(&notify_cli, None, true, true, false, DEFAULT_REMOTE_ROOT)
                .unwrap_err()
                .contains("cannot combine --notify with --dry-run")
        );
        let local = Cli::try_parse_from(["sbm", "quota", "sync", "--local"]).unwrap();
        assert!(local.local && local.remote.is_none());
        assert!(matches!(
            local.command,
            Some(Commands::Quota {
                action: quota::Action::Sync { .. }
            })
        ));
        let cli = Cli::try_parse_from(["sbm", "quota", "sync", "--remote", "vps"]).unwrap();
        assert!(
            quota::sync(&cli, None, false, false, false, DEFAULT_REMOTE_ROOT)
                .unwrap_err()
                .contains("omit --remote")
        );
    }

    #[test]
    fn notify_test_parses_and_rejects_remote() {
        let cli = Cli::try_parse_from(["sbm", "notify", "test", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Notify {
                action: NotifyAction::Test { json: true }
            })
        ));
        let remote_cli = Cli::try_parse_from(["sbm", "notify", "test", "--remote", "vps"]).unwrap();
        assert!(
            run_notify_command(
                &remote_cli,
                NotifyAction::Test { json: false },
                &Ui::detect()
            )
            .unwrap_err()
            .contains("omit --remote")
        );
    }

    #[test]
    fn quota_node_options() {
        for args in [
            "status --node lax-b --json",
            "protect --node lax-b --until 2027-02-01",
            "allow --node lax-b --until 2027-02-01T00:00:00Z",
            "auto --node lax-b",
        ] {
            Cli::try_parse_from(["sbm", "quota"].into_iter().chain(args.split_whitespace()))
                .unwrap();
        }
    }

    #[test]
    fn quota_forwarding_boundaries() {
        for action in ["protect", "allow", "auto", "status"] {
            let raw = ["--remote", "vps", "quota", action, "--json"].map(String::from);
            let cli =
                Cli::try_parse_from(std::iter::once("sbm").chain(raw.iter().map(String::as_str)))
                    .unwrap();
            assert!(matches!(cli.command, Some(Commands::Quota { .. })));
            assert_eq!(
                resolve_command_remote_with(cli.remote.as_deref(), cli.local, None, |_| None)
                    .unwrap()
                    .unwrap()
                    .0,
                "vps"
            );
            assert!(
                resolve_command_remote_with(cli.remote.as_deref(), false, None, |k| (k
                    == "SBM_LOCAL")
                    .then(|| "1".into()))
                .unwrap()
                .is_none()
            );
            assert_eq!(filter_forwarded_args(&raw), ["quota", action, "--json"]);
            let local = Cli::try_parse_from(["sbm", "--local", "quota", action, "--json"]).unwrap();
            assert!(
                resolve_command_remote_with(None, local.local, None, |_| Some("vps".into()))
                    .unwrap()
                    .is_none()
            );
        }
        assert!(Cli::try_parse_from(["sbm", "sync", "--force", "--reconcile"]).is_err());
    }

    #[test]
    fn forwarded_cli_round_trip_preserves_separator_and_hyphen_user_values() {
        let raw_sources: Vec<String> = [
            "--remote", "vps", "traffic", "sources", "--json", "--redact", "--", "--local",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let filtered = filter_forwarded_args(&raw_sources);
        let parsed =
            Cli::try_parse_from(std::iter::once("sbm".to_string()).chain(filtered)).unwrap();
        assert!(!parsed.local);
        assert!(parsed.remote.is_none());
        match parsed.command.unwrap() {
            Commands::Traffic {
                action: TrafficAction::Sources { user, redact, json },
            } => {
                assert_eq!(user.as_deref(), Some("--local"));
                assert!(redact);
                assert!(json);
            }
            _ => panic!("expected traffic sources command"),
        }

        for expected_user in ["-alice", "--remote"] {
            let raw_domains: Vec<String> = [
                "--remote",
                "vps",
                "traffic",
                "domains",
                &format!("--user={expected_user}"),
                "--json",
            ]
            .into_iter()
            .map(String::from)
            .collect();
            let filtered = filter_forwarded_args(&raw_domains);
            let parsed =
                Cli::try_parse_from(std::iter::once("sbm".to_string()).chain(filtered)).unwrap();
            match parsed.command.unwrap() {
                Commands::Traffic {
                    action: TrafficAction::Domains { user, json, .. },
                } => {
                    assert_eq!(user.as_deref(), Some(expected_user));
                    assert!(json);
                }
                _ => panic!("expected traffic domains command"),
            }
        }
    }

    #[test]
    fn version_cli_parses_check_and_requires_check_for_repo() {
        let parsed =
            Cli::try_parse_from(["sbm", "version", "--check", "--repo", "org/repo", "--json"])
                .unwrap();
        match parsed.command.unwrap() {
            Commands::Version(args) => {
                assert!(args.check);
                assert_eq!(args.repo, "org/repo");
                assert!(args.json);
            }
            _ => panic!("expected version command"),
        }
        assert!(Cli::try_parse_from(["sbm", "version", "--repo", "org/repo"]).is_err());
    }

    #[test]
    fn billing_cli_parses_node_and_json_flags() {
        let parsed = Cli::try_parse_from(["sbm", "billing", "--node", "lax-b", "--json"]).unwrap();
        match parsed.command.unwrap() {
            Commands::Billing(args) => {
                assert_eq!(args.node.as_deref(), Some("lax-b"));
                assert!(args.json);
            }
            _ => panic!("expected billing command"),
        }
    }

    #[test]
    fn quota_timer_cli_surface_and_remote_rejection() {
        let install =
            Cli::try_parse_from(["sbm", "quota", "timer", "install", "--adopt", "--json"]).unwrap();
        assert!(matches!(
            install.command,
            Some(Commands::Quota {
                action: quota::Action::Timer {
                    action: quota::TimerAction::Install {
                        adopt: true,
                        json: true
                    }
                }
            })
        ));
        let status = Cli::try_parse_from(["sbm", "quota", "timer", "status", "--json"]).unwrap();
        assert!(matches!(
            status.command,
            Some(Commands::Quota {
                action: quota::Action::Timer {
                    action: quota::TimerAction::Status { json: true }
                }
            })
        ));
        let run = Cli::try_parse_from(["sbm", "quota", "timer", "run"]).unwrap();
        assert!(matches!(
            run.command,
            Some(Commands::Quota {
                action: quota::Action::Timer {
                    action: quota::TimerAction::Run { json: false }
                }
            })
        ));
        let uninstall =
            Cli::try_parse_from(["sbm", "quota", "timer", "uninstall", "--purge-state"]).unwrap();
        assert!(matches!(
            uninstall.command,
            Some(Commands::Quota {
                action: quota::Action::Timer {
                    action: quota::TimerAction::Uninstall {
                        purge_state: true,
                        json: false
                    }
                }
            })
        ));
        // Explicitly forbidden flags from converged contract must not exist.
        for bad in ["--interval=15m", "--no-dry-run", "--remote-root=/opt"] {
            assert!(
                Cli::try_parse_from(["sbm", "quota", "timer", "install", bad]).is_err(),
                "must reject {bad}"
            );
        }
        // `--remote` is rejected locally before any SSH forwarding.
        let remote_cli =
            Cli::try_parse_from(["sbm", "quota", "timer", "status", "--remote", "vps"]).unwrap();
        assert!(
            quota::timer(
                &remote_cli,
                quota::TimerAction::Status { json: false },
                &Ui::detect()
            )
            .unwrap_err()
            .contains("omit --remote")
        );
    }
}
