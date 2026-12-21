//! `sbm` single-binary VPS server and pure-CLI operator entrypoint.

use std::env;
use std::fs;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use clap::{Parser, Subcommand};
use sbm::collector::{CollectorConfig, ConnectionStream, run_collector_loop};
use sbm::config::{
    DEFAULT_CONFIG_PATHS, HttpsMode, SERVICE_USER, ServerSettings, load_local_env,
    resolve_project_root,
};
use sbm::deploy::{DeployOptions, REMOTE_SBM_BINARY, deploy_remote};
use sbm::gc::{format_gc_summary, run_local_gc};
use sbm::operator::{
    LoadedSigningKey, OPERATOR_LOCAL_GUARD_ENV, default_operator_config_path, default_operator_dir,
    default_signing_key_path, discover_operator_inventory_path, filter_forwarded_args,
    init_signing_key_file, load_operator_config, load_signing_key, render_terminal_qr,
    resolve_command_remote_with, resolve_node_ssh_target, save_operator_inventory,
    validate_remote_host,
};
use sbm::proto::DEFAULT_STREAM_INTERVAL_NS;
use sbm::provision::{
    DEFAULT_REMOTE_ROOT, ProvisionOptions, provision_remote, validate_remote_root,
};
use sbm::release::{DEFAULT_RELEASE_REPO, ReleaseBuilderOptions, build_release};
use sbm::rollback::{RollbackOptions, list_remote_generations, rollback_remote};
use sbm::server::{AppState, build_health_router, build_public_router, build_router};
use sbm::ssh::SshSession;
use sbm::store::{AccountNodePolicy, NodeSecretKind, NodeSecretSet, Store};
use sbm::sync::{
    ApplyNodeOptions, SyncOptions, apply_node, build_server_input_from_roster, export_roster_json,
    redact_server_config_json, request_node_sync, sync_node_from_settings,
};
use sbm::systemd::{UnitRenderParams, render_systemd_units};
use sbm::time::{billing_cycle_for_date, billing_cycle_for_month, local_date};
use sbm::tls::{
    AcmeEnsureOptions, RENEWAL_WINDOW_DAYS, TlsRuntime, acme_cert_is_usable,
    acme_cert_needs_renewal, acme_directory_url, bind_dual_stack, ensure_target_certificate,
    inspect_cert_expiry, resolve_acme_targets, run_acme_manager, run_manual_cert_watcher,
    serve_http_redirect, serve_https,
};
use sbm_config::{ServerRoster, synthesize_server};
use sbm_crypto::TRUSTED_MANIFEST_PUBLIC_KEYS;
use sbm_model::{
    NodeSelectionMode, Protocol, SUPPORTED_PROTOCOLS, build_mobile_import_links, validate_node_id,
};
use sbm_ui::{ColorPolicy, ThemeChoice, Ui, format_bytes, safe_text};
use tokio::net::TcpListener;
use tokio::sync::watch;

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

#[derive(Subcommand)]
enum Commands {
    /// Print binary version.
    Version,

    /// Validate inventory/runtime YAML schema, port conflicts, signing key, and server config synthesis.
    Check {
        /// Optional path to offline Ed25519 manifest signing key file (`~/.config/sbm/signing.key` by default).
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Emit machine-readable JSON summary (strictly secret-free).
        #[arg(long)]
        json: bool,
    },

    /// Internal roster snapshot helper invoked via `runuser -u sbm`.
    #[command(name = "_export-roster", hide = true)]
    ExportRoster {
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

    /// Query billing-cycle traffic statistics and top domains.
    Traffic {
        #[command(subcommand)]
        action: TrafficAction,
    },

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
    },

    /// Render, validate (`sing-box check`), atomically install, and reload server config.
    Sync {
        /// Print redacted synthesized server JSON to stdout without writing or reloading.
        #[arg(long)]
        dry_run: bool,
        /// Override output path (default from config server_config_path).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Override sing-box binary used for `sing-box check`.
        #[arg(long)]
        sing_box: Option<PathBuf>,
        /// Skip `systemctl reload-or-restart` after atomic swap.
        #[arg(long)]
        no_reload: bool,
    },

    /// Build a deterministic content-addressed release (`releases/rel-<id[:12]>/`) and signed client downloads.
    Release {
        #[command(flatten)]
        inputs: ReleaseInputs,
        /// Emit machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },

    /// Prune old releases and unreferenced store payloads (local by default; pass `--remote <host>` for VPS GC).
    Gc {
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
    },

    /// Idempotently bootstrap an Ubuntu/Debian VPS (user, UFW, initial runtime.yaml; zero Nginx/Certbot).
    Provision {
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
    },

    /// Atomically deploy a release (or build & deploy from prebuilt assets) and commit a sequential generation.
    Deploy {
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
    },

    /// Inspect or issue built-in ACME TLS certificates (`sbm tls status|ensure`).
    Tls {
        #[command(subcommand)]
        action: TlsAction,
    },

    /// Atomically roll back a deployed VPS to `deployments/previous` or a chosen generation/release.
    Rollback {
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
    },

    /// Render the 4 hardened systemd units (`sing-box.service`, `sbm.service`, `sbm-sync.path`, `sbm-sync.service`).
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

#[derive(Subcommand)]
enum DbAction {
    Status {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        database_path: Option<PathBuf>,
    },
    /// Stop all writers first. Creates and checks a hot backup before migration.
    Migrate {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        database_path: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Bind a zero-secret inventory file as the default workstation configuration.
    Use {
        /// Path to `inventory.yaml` or `inventory.sops.yaml`.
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
enum KeyAction {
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

#[derive(Subcommand)]
enum SecretAction {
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

#[derive(Subcommand)]
enum TlsAction {
    /// Inspect managed TLS certificates on disk and their remaining validity.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Ensure valid ACME certificates exist on disk (no-op if >30 days remain unless `--force`).
    Ensure {
        /// Use Let's Encrypt staging directory instead of production.
        #[arg(long)]
        staging: bool,
        /// Force immediate re-issuance even if the existing certificate is still valid.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum AccountAction {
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
        /// Print portal, subscription, and mobile import URLs immediately after creation.
        #[arg(long)]
        show_link: bool,
        /// Also render a compact terminal QR code (implies --show-link).
        #[arg(long)]
        qr: bool,
        #[arg(long)]
        json: bool,
    },
    /// Enable an existing account and trigger node sync.
    Enable { username: String },
    /// Disable an existing account and trigger node sync.
    Disable { username: String },
    /// Permanently delete an account, its credentials, and all associated traffic/domain/checkpoint rows.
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
    /// Configure per-account node authorization and selection policy (triggers node sync).
    Policy {
        username: String,
        /// Node selection mode: manual, auto, or pinned.
        #[arg(long)]
        mode: Option<String>,
        /// Comma-separated allowed node IDs, or "all" to authorize all configured nodes.
        #[arg(long)]
        nodes: Option<String>,
        /// Preferred (or pinned) node ID, or "none" to clear.
        #[arg(long)]
        prefer: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TrafficAction {
    /// Show billing-cycle totals ranked by user.
    Summary {
        #[arg(long)]
        cycle: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show detailed cycle usage and 30-day trend for one user.
    User {
        username: String,
        #[arg(long)]
        json: bool,
    },
    /// Show top domains across all users (requires record_domains = true).
    Domains {
        #[arg(long)]
        cycle: Option<String>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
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

/// Forward a remote CLI command over SSH as unprivileged `SERVICE_USER` so SQLite
/// `-wal`/`-shm` sidecars never become root-owned.
fn forward_over_ssh(remote_host: &str, forwarded_args: &[String]) -> Result<(), String> {
    let host = validate_remote_host(remote_host)?;
    let mut remote_cmd = vec![
        "sudo".to_string(),
        "-u".to_string(),
        SERVICE_USER.to_string(),
        "env".to_string(),
        format!("{OPERATOR_LOCAL_GUARD_ENV}=1"),
    ];
    if ColorPolicy::detect() == ColorPolicy::Disabled {
        remote_cmd.push("NO_COLOR=1".to_string());
    }
    remote_cmd.push("/usr/local/bin/sbm".to_string());
    remote_cmd.extend(forwarded_args.iter().cloned());
    let quoted = remote_cmd
        .iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ");

    let status = Command::new("ssh")
        .args(["--", &host, &quoted])
        .status()
        .map_err(|err| format!("spawn ssh to {host}: {err}"))?;
    if !status.success() {
        return Err(format!("remote sbm exited with status {status}"));
    }
    Ok(())
}

fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', r"'\''"))
}

fn forward_args_without_remote() -> Vec<String> {
    let raw: Vec<String> = env::args().skip(1).collect();
    filter_forwarded_args(&raw)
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

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn parse_loopback_bind_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = if trimmed.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        trimmed
            .parse::<IpAddr>()
            .map_err(|err| format!("invalid bind host '{host}': {err}"))?
    };
    if !ip.is_loopback() {
        return Err(format!(
            "refusing to bind loopback health listener on non-loopback address {ip}:{port}"
        ));
    }
    Ok(SocketAddr::new(ip, port))
}

fn run_serve(
    settings: ServerSettings,
    host_override: Option<String>,
    port_override: Option<u16>,
    no_collector: bool,
) -> Result<(), String> {
    let bind_host = host_override.unwrap_or_else(|| settings.portal.health_host.clone());
    let bind_port = port_override.unwrap_or(settings.portal.health_port);
    let health_addr = parse_loopback_bind_addr(&bind_host, bind_port)?;

    let mut raw_store = Store::open(&settings.database_path)?;
    let node_secrets = raw_store.ensure_all_nodes_secrets(&settings)?;
    let portal_api_secret = node_secrets
        .get(settings.portal_node_id())
        .map(|s| s.connection_api.expose_secret().clone())
        .unwrap_or_default();
    let store = Arc::new(Mutex::new(raw_store));
    let tls_mode = settings.portal.https.mode;
    let tls_runtime = TlsRuntime::new(tls_mode);
    let (portal_cert_path, portal_key_path) = settings.portal_tls_paths();

    match tls_mode {
        HttpsMode::Manual => {
            let not_after =
                tls_runtime.load_live_from_disk(&portal_cert_path, &portal_key_path, true)?;
            eprintln!(
                "sbm tls: loaded manual certificate {} (valid until {})",
                portal_cert_path.display(),
                not_after.to_rfc3339()
            );
        }
        HttpsMode::Acme => {
            let dir_url = acme_directory_url(settings.portal.https.staging);
            let now = Utc::now();
            let targets = resolve_acme_targets(&settings);
            let all_usable = targets
                .iter()
                .all(|t| acme_cert_is_usable(&t.cert_path, &t.key_path, dir_url, &t.domain, now));
            if acme_cert_is_usable(
                &portal_cert_path,
                &portal_key_path,
                dir_url,
                &settings.portal.host,
                now,
            ) && let Ok(not_after) =
                tls_runtime.load_live_from_disk(&portal_cert_path, &portal_key_path, all_usable)
            {
                eprintln!(
                    "sbm tls: preloaded cached certificate for {} (valid until {})",
                    settings.portal.host,
                    not_after.to_rfc3339()
                );
            }
        }
        HttpsMode::Off => {}
    }

    let settings = Arc::new(settings);
    let app_state = AppState {
        settings: Arc::clone(&settings),
        store: Arc::clone(&store),
        tls: Some(tls_runtime.clone()),
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("build tokio runtime: {err}"))?;

    rt.block_on(async move {
        let health_listener = TcpListener::bind(health_addr)
            .await
            .map_err(|err| format!("bind health listener {health_addr}: {err}"))?;
        let https_listener = if tls_mode != HttpsMode::Off {
            Some(bind_dual_stack(settings.portal.https.https_port)?)
        } else {
            None
        };
        let http_listener = if tls_mode != HttpsMode::Off && settings.portal.https.http_port > 0 {
            Some(bind_dual_stack(settings.portal.https.http_port)?)
        } else {
            None
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut bg_handles = Vec::new();

        if !no_collector && settings.traffic_stats.enabled {
            let node = settings.portal_node();
            let cfg = CollectorConfig {
                node_id: settings.portal_node_id().to_string(),
                listen_addr: node.connection_api_listen.clone(),
                secret: portal_api_secret,
                timezone: settings.traffic_stats.timezone.clone(),
                record_domains: settings.traffic_stats.record_domains,
            };
            bg_handles.push(tokio::spawn(run_collector_loop(
                cfg,
                Arc::clone(&store),
                shutdown_rx.clone(),
            )));
        }

        let alpn_available = https_listener.is_some();
        let http_available = http_listener.is_some();

        if let Some(listener) = https_listener {
            let resolver = Arc::clone(&tls_runtime.resolver);
            let public_app = build_public_router(app_state.clone());
            let rx = shutdown_rx.clone();
            let port = settings.portal.https.https_port;
            eprintln!(
                "sbm {} serving read-only HTTPS on [::]:{port} (mode={})",
                build_version(),
                tls_mode.as_str()
            );
            bg_handles.push(tokio::spawn(async move {
                if let Err(err) = serve_https(listener, resolver, public_app, rx).await {
                    eprintln!("sbm https server error: {err}");
                }
            }));
        }

        if let Some(listener) = http_listener {
            let challenges = Arc::clone(&tls_runtime.http_challenges);
            let canonical_origin = settings.canonical_public_origin();
            let http_port = settings.portal.https.http_port;
            let rx = shutdown_rx.clone();
            eprintln!(
                "sbm {} serving HTTP-01 + HTTPS redirect on [::]:{http_port}",
                build_version()
            );
            bg_handles.push(tokio::spawn(async move {
                if let Err(err) =
                    serve_http_redirect(listener, challenges, canonical_origin, rx).await
                {
                    eprintln!("sbm http redirect error: {err}");
                }
            }));
        }

        match tls_mode {
            HttpsMode::Acme => {
                let dir_url = acme_directory_url(settings.portal.https.staging).to_string();
                bg_handles.push(tokio::spawn(run_acme_manager(
                    Arc::clone(&settings),
                    tls_runtime.clone(),
                    dir_url,
                    alpn_available,
                    http_available,
                    Vec::new(),
                    shutdown_rx.clone(),
                )));
            }
            HttpsMode::Manual => {
                bg_handles.push(tokio::spawn(run_manual_cert_watcher(
                    portal_cert_path,
                    portal_key_path,
                    tls_runtime.clone(),
                    shutdown_rx.clone(),
                )));
            }
            HttpsMode::Off => {}
        }

        let loopback_app = if tls_mode == HttpsMode::Off {
            eprintln!(
                "sbm {} serving read-only HTTP (TLS off) on http://{health_addr}",
                build_version()
            );
            build_router(app_state)
        } else {
            eprintln!(
                "sbm {} serving loopback /health/ on http://{health_addr}/health/",
                build_version()
            );
            build_health_router(app_state)
        };

        let serve_result = axum::serve(health_listener, loopback_app)
            .with_graceful_shutdown(async move {
                wait_for_shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            })
            .await;

        for handle in bg_handles {
            let _ = handle.await;
        }
        serve_result.map_err(|err| format!("axum serve error: {err}"))
    })
}

fn run_tls_command(settings: &ServerSettings, action: TlsAction, ui: &Ui) -> Result<(), String> {
    match action {
        TlsAction::Status { json } => {
            let now = Utc::now();
            let targets = resolve_acme_targets(settings);
            let mut entries = Vec::new();
            for t in &targets {
                let inspection = inspect_cert_expiry(&t.cert_path, &t.key_path);
                let (state, not_after, days_left, error) = match inspection {
                    Ok(na) => {
                        let days = (na - now).num_days();
                        let st = if days <= 0 {
                            "expired"
                        } else if days <= RENEWAL_WINDOW_DAYS {
                            "expiring"
                        } else {
                            "valid"
                        };
                        (st.to_string(), Some(na.to_rfc3339()), Some(days), None)
                    }
                    Err(err) => ("missing".to_string(), None, None, Some(err)),
                };
                entries.push(serde_json::json!({
                    "domain": t.domain,
                    "cert_path": t.cert_path,
                    "key_path": t.key_path,
                    "status": state,
                    "not_after": not_after,
                    "days_remaining": days_left,
                    "error": error,
                }));
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "mode": settings.portal.https.mode.as_str(),
                        "staging": settings.portal.https.staging,
                        "targets": entries,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{}",
                    ui.kv("HTTPS Mode", settings.portal.https.mode.as_str(), 14)
                );
                let rows: Vec<Vec<String>> = entries
                    .iter()
                    .map(|e| {
                        vec![
                            e["domain"].as_str().unwrap_or("-").to_string(),
                            e["status"].as_str().unwrap_or("-").to_string(),
                            e["not_after"].as_str().unwrap_or("-").to_string(),
                            e["days_remaining"]
                                .as_i64()
                                .map(|d| format!("{d}d"))
                                .unwrap_or_else(|| "-".to_string()),
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(&["Domain", "Status", "Expires (UTC)", "Left"], &rows)
                );
            }
            Ok(())
        }
        TlsAction::Ensure { staging, force } => {
            if settings.portal.https.mode != HttpsMode::Acme {
                return Err(format!(
                    "sbm tls ensure requires portal.https.mode: acme (got {})",
                    settings.portal.https.mode.as_str()
                ));
            }
            let targets = resolve_acme_targets(settings);
            let dir_url = acme_directory_url(staging || settings.portal.https.staging);
            let now = Utc::now();
            if !force
                && targets.iter().all(|t| {
                    !acme_cert_needs_renewal(&t.cert_path, &t.key_path, dir_url, &t.domain, now)
                })
            {
                println!(
                    "{}",
                    ui.ok("all managed TLS certificates are valid (>30 days remaining)")
                );
                return Ok(());
            }

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|err| format!("build tokio runtime: {err}"))?;

            rt.block_on(async move {
                let tls_runtime = TlsRuntime::new(HttpsMode::Acme);
                let https_listener = bind_dual_stack(settings.portal.https.https_port).map_err(
                    |err| {
                        format!(
                            "{err} (if sbm.service is running, stop it first or let sbm.service handle automatic renewal)"
                        )
                    },
                )?;
                let http_listener = if settings.portal.https.http_port > 0 {
                    Some(bind_dual_stack(settings.portal.https.http_port).map_err(|err| {
                        format!(
                            "{err} (if sbm.service is running, stop it first or let sbm.service handle automatic renewal)"
                        )
                    })?)
                } else {
                    None
                };
                let (shutdown_tx, shutdown_rx) = watch::channel(false);
                let mut handles = Vec::new();

                let resolver = Arc::clone(&tls_runtime.resolver);
                let rx_https = shutdown_rx.clone();
                handles.push(tokio::spawn(async move {
                    let _ =
                        serve_https(https_listener, resolver, axum::Router::new(), rx_https).await;
                }));
                let http_available = http_listener.is_some();
                if let Some(listener) = http_listener {
                    let challenges = Arc::clone(&tls_runtime.http_challenges);
                    let canonical_origin = settings.canonical_public_origin();
                    let rx_http = shutdown_rx.clone();
                    handles.push(tokio::spawn(async move {
                        let _ =
                            serve_http_redirect(listener, challenges, canonical_origin, rx_http)
                                .await;
                    }));
                }

                let account_file = settings.tls_storage_dir().join("acme-account.json");
                let mut any_renewed = false;
                let mut result = Ok(());
                for target in &targets {
                    let ensure_opts = AcmeEnsureOptions {
                        directory_url: dir_url,
                        email: settings.portal.https.email.as_deref(),
                        challenge_mode: settings.portal.https.challenge,
                        alpn_available: true,
                        http_available,
                        account_file: &account_file,
                        custom_ca_roots: &[],
                        force,
                    };
                    match ensure_target_certificate(target, &ensure_opts, &tls_runtime).await {
                        Ok(renewed) => {
                            if renewed {
                                any_renewed = true;
                            }
                        }
                        Err(err) => {
                            result = Err(err);
                            break;
                        }
                    }
                }

                let _ = shutdown_tx.send(true);
                for h in handles {
                    let _ = h.await;
                }
                result?;

                if any_renewed {
                    let _ = request_node_sync(&settings.sync_trigger_path);
                    println!("{}", ui.ok("TLS certificate(s) issued and installed"));
                } else {
                    println!("{}", ui.ok("TLS certificate(s) already up to date"));
                }
                Ok(())
            })
        }
    }
}

fn trigger_sync_or_err(trigger_path: &std::path::Path, action_desc: &str) -> Result<(), String> {
    request_node_sync(trigger_path).map_err(|err| {
        format!(
            "{action_desc} in database, but failed to request node sync ({err}); run `sudo /usr/local/bin/sbm sync` to apply on sing-box"
        )
    })
}

fn run_account_command(
    settings: &ServerSettings,
    action: AccountAction,
    ui: &Ui,
) -> Result<(), String> {
    let mut store = Store::open(&settings.database_path)?;
    match action {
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
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(&["Username", "State", "Protocols", "Node Policy"], &rows)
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
                Some(store.user_usage(&acc.username, settings, Utc::now())?)
            } else {
                None
            };

            if json {
                let payload = serde_json::json!({
                    "username": acc.username,
                    "enabled": acc.enabled,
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
            show_link,
            qr,
            json,
        } => {
            let protos = parse_protocol_list(&protocols)?;
            let record = store.create_account(&username, &protos)?;
            trigger_sync_or_err(
                &settings.sync_trigger_path,
                &format!("created account {}", record.username),
            )?;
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
                        "created_at": record.created_at,
                        "updated_at": record.updated_at,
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
            } else {
                println!(
                    "{}",
                    ui.ok(&format!(
                        "created account {} ({} protocols) and requested node sync",
                        record.username,
                        record.protocols.len()
                    ))
                );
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
                    "deleted {username} (purged credentials and telemetry) and requested node sync"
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
            prefer,
            json,
        } => {
            let parsed_mode = match mode {
                Some(ref raw) => Some(parse_node_selection_mode(raw)?),
                None => None,
            };
            let parsed_nodes = match nodes {
                Some(ref raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        return Err(
                            "--nodes must not be empty; pass 'all' or a comma-separated list of node ids"
                                .to_string(),
                        );
                    }
                    if trimmed.eq_ignore_ascii_case("all") {
                        Some(Vec::new())
                    } else {
                        let mut list = Vec::new();
                        for raw_id in trimmed.split(',') {
                            let id = raw_id.trim();
                            if id.is_empty() {
                                return Err("--nodes contains an empty node id entry".to_string());
                            }
                            validate_node_id(id)?;
                            if !settings.nodes.contains_key(id) {
                                return Err(format!("unknown node id '{id}' in inventory"));
                            }
                            if !list.iter().any(|existing: &String| existing == id) {
                                list.push(id.to_string());
                            }
                        }
                        Some(list)
                    }
                }
                None => None,
            };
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

            let (policy, changed) = store.update_account_node_policy(&username, |policy| {
                let mut mutated = false;
                if let Some(m) = parsed_mode {
                    policy.mode = m;
                    mutated = true;
                }
                if let Some(allowed) = parsed_nodes {
                    policy.allowed_nodes = allowed;
                    mutated = true;
                }
                if let Some(pref) = parsed_prefer {
                    policy.preferred_node = pref;
                    mutated = true;
                }

                if policy.mode == NodeSelectionMode::Pinned {
                    let pin = if let Some(ref pref) = policy.preferred_node {
                        if !policy.allowed_nodes.is_empty()
                            && !policy.allowed_nodes.iter().any(|n| n == pref)
                        {
                            return Err(format!(
                                "pinned preferred node '{pref}' is not in allowed_nodes ({})",
                                policy.allowed_nodes.join(",")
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
                Ok(mutated)
            })?;

            if changed {
                trigger_sync_or_err(
                    &settings.sync_trigger_path,
                    &format!("updated node policy for {username}"),
                )?;
            }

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
            } else if changed {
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

fn format_node_policy(policy: &AccountNodePolicy) -> String {
    let mode = match policy.mode {
        NodeSelectionMode::Manual => "manual",
        NodeSelectionMode::Auto => "auto",
        NodeSelectionMode::Pinned => "pinned",
    };
    let nodes = if policy.allowed_nodes.is_empty() {
        "all".to_string()
    } else {
        policy.allowed_nodes.join(",")
    };
    match &policy.preferred_node {
        Some(pref) => format!("mode={mode}, nodes={nodes}, prefer={pref}"),
        None => format!("mode={mode}, nodes={nodes}"),
    }
}

fn run_traffic_command(
    settings: &ServerSettings,
    action: TrafficAction,
    ui: &Ui,
) -> Result<(), String> {
    let store = Store::open(&settings.database_path)?;
    let now = Utc::now();
    let today = local_date(now, &settings.traffic_stats.timezone)?;

    match action {
        TrafficAction::Summary { cycle, json } => {
            let bounds = match cycle {
                Some(ref m) => billing_cycle_for_month(m, settings.traffic_stats.billing_day)?,
                None => billing_cycle_for_date(today, settings.traffic_stats.billing_day),
            };
            let list = store.operator_traffic_summary_for_cycle(&bounds)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "cycle_month": bounds.cycle_month,
                        "start": bounds.start.to_string(),
                        "end": bounds.end.to_string(),
                        "users": list,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{}",
                    ui.header(&format!(
                        "Traffic Summary ({} .. {})",
                        bounds.start, bounds.end
                    ))
                );
                let rows: Vec<Vec<String>> = list
                    .iter()
                    .map(|u| {
                        vec![
                            u.username.clone(),
                            format_bytes(u.upload_bytes),
                            format_bytes(u.download_bytes),
                            format_bytes(u.total_bytes),
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(&["User", "Upload", "Download", "Total"], &rows)
                );
            }
            Ok(())
        }
        TrafficAction::User { username, json } => {
            let usage = store.user_usage(&username, settings, now)?;
            let series = store.user_daily_series(&username, today, 30)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "usage": usage,
                        "daily_series": series,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("{}", ui.header(&format!("Traffic · {username}")));
                println!(
                    "{}",
                    ui.kv(
                        "Cycle",
                        &format!(
                            "{} ~ {} ({})",
                            usage.cycle_start, usage.cycle_end, usage.timezone
                        ),
                        10
                    )
                );
                println!("{}", ui.kv("Upload", &format_bytes(usage.upload_bytes), 10));
                println!(
                    "{}",
                    ui.kv("Download", &format_bytes(usage.download_bytes), 10)
                );
                println!(
                    "{}",
                    ui.kv("Billed", &format_bytes(usage.billed_bytes()), 10)
                );
            }
            Ok(())
        }
        TrafficAction::Domains { cycle, limit, json } => {
            let bounds = match cycle {
                Some(ref m) => billing_cycle_for_month(m, settings.traffic_stats.billing_day)?,
                None => billing_cycle_for_date(today, settings.traffic_stats.billing_day),
            };
            let rows = store.operator_top_domains(bounds.start, bounds.end, limit)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                );
            } else {
                let table_rows: Vec<Vec<String>> = rows
                    .iter()
                    .map(|r| {
                        vec![
                            r.domain.clone(),
                            format_bytes(r.upload_bytes),
                            format_bytes(r.download_bytes),
                            format_bytes(r.total_bytes()),
                            r.connections.to_string(),
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(
                        &["Domain", "Upload", "Download", "Total", "Conns"],
                        &table_rows
                    )
                );
            }
            Ok(())
        }
    }
}

fn run_secret_command(
    settings: &ServerSettings,
    action: SecretAction,
    ui: &Ui,
) -> Result<(), String> {
    let mut store = Store::open(&settings.database_path)?;
    store.ensure_all_nodes_secrets(settings)?;
    match action {
        SecretAction::List { json } => {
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
                    if id != settings.portal_node_id() {
                        return Err(format!(
                            "`sbm secret rotate` currently targets only portal.node ({:?}); non-portal node {id:?} cannot be locally synced yet",
                            settings.portal_node_id()
                        ));
                    }
                    id.to_string()
                }
                None => settings.portal_node_id().to_string(),
            };
            let kinds: Vec<NodeSecretKind> = if kind.trim().eq_ignore_ascii_case("all") {
                NodeSecretKind::ALL.to_vec()
            } else {
                vec![kind.parse::<NodeSecretKind>()?]
            };
            let rotated = store.rotate_node_secrets(&node_id, &kinds)?;
            if node_id == settings.portal_node_id() {
                trigger_sync_or_err(
                    &settings.sync_trigger_path,
                    &format!("rotated node secret(s) on {node_id}"),
                )?;
            }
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
            } else {
                let label = kinds
                    .iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "{}",
                    ui.ok(&format!(
                        "rotated {label} on node {node_id} and requested node sync"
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

fn run_live_command(
    settings: &ServerSettings,
    user_filter: Option<String>,
    once: bool,
    json: bool,
    ui: &Ui,
) -> Result<(), String> {
    let mut store = Store::open(&settings.database_path)?;
    let filter = user_filter
        .as_deref()
        .map(|name| {
            store
                .get_account(name)?
                .map(|a| a.id)
                .ok_or_else(|| format!("account not found: {name}"))
        })
        .transpose()?;
    let api_secret = {
        store
            .ensure_node_secrets(settings.portal_node_id())?
            .connection_api
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("build tokio runtime: {err}"))?;

    rt.block_on(async move {
        let node = settings.portal_node();
        let mut stream = ConnectionStream::connect(
            &node.connection_api_listen,
            api_secret.expose_secret(),
            DEFAULT_STREAM_INTERVAL_NS,
        )
        .await?;

        let mut agg = sbm::collector::ConnectionAggregator::new(
            settings.portal_node_id().to_string(),
            settings.traffic_stats.timezone.clone(),
            false,
            std::collections::HashMap::new(),
        );

        while let Some(frame) = stream.next_frame().await? {
            agg.apply_frame(&frame, Utc::now());
            let conns = agg.live_connections(&store.account_names()?, filter);
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&conns).map_err(|e| e.to_string())?
                );
            } else {
                let rows: Vec<Vec<String>> = conns
                    .iter()
                    .map(|c| {
                        vec![
                            c.username.clone(),
                            c.protocol.clone(),
                            if c.domain.is_empty() {
                                c.destination.clone()
                            } else {
                                c.domain.clone()
                            },
                            format_bytes(c.upload_bytes),
                            format_bytes(c.download_bytes),
                        ]
                    })
                    .collect();
                println!(
                    "{}",
                    ui.table(&["User", "Proto", "Target", "Up", "Down"], &rows)
                );
            }
            if once {
                break;
            }
        }
        Ok(())
    })
}

fn run_check_command(
    settings: &ServerSettings,
    signing_key: Option<&LoadedSigningKey>,
    json: bool,
    ui: &Ui,
) -> Result<(), String> {
    // Verify portal-node server config synthesizes cleanly via `sbm-config`.
    let input = build_server_input_from_roster(
        settings,
        &NodeSecretSet::synthetic_for_validation(),
        ServerRoster::default(),
    )?;
    let synthesized =
        synthesize_server(&input).map_err(|err| format!("synthesize server config: {err}"))?;
    let _ = synthesized
        .to_value()
        .map_err(|err| format!("serialize synthesized server config: {err}"))?;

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

    if json {
        let payload = serde_json::json!({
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
                node.host.clone(),
                node.ip.clone(),
                format!("{:.2}x", node.billing_multiplier),
                ports.join(", "),
            ]
        })
        .collect();
    println!(
        "{}",
        ui.table(&["Node", "Host", "IP", "Rate", "Ports"], &rows)
    );
    Ok(())
}

/// Forward an operator command over SSH when `--remote`, `SBM_REMOTE`, or inventory
/// `portal_node().ssh_target` is configured (unless `--local` or `SBM_LOCAL=1`).
/// Returns `Ok(None)` when the command was already executed remotely over SSH, or
/// `Ok(Some(settings))` when it should execute locally.
fn forward_or_load_local_settings(cli: &Cli) -> Result<Option<ServerSettings>, String> {
    if cli.local && cli.remote.is_some() {
        return Err("cannot combine --local and --remote".to_string());
    }
    if let Some((host, _)) =
        resolve_command_remote_with(cli.remote.as_deref(), cli.local, None, |k| env::var(k).ok())?
    {
        forward_over_ssh(&host, &forward_args_without_remote())?;
        return Ok(None);
    }
    let settings = ServerSettings::load(cli.config.as_deref())?;
    if let Some((host, _)) =
        resolve_command_remote_with(cli.remote.as_deref(), cli.local, Some(&settings), |k| {
            env::var(k).ok()
        })?
    {
        forward_over_ssh(&host, &forward_args_without_remote())?;
        return Ok(None);
    }
    Ok(Some(settings))
}

fn run() -> Result<(), String> {
    let mut cli = Cli::parse();
    let ui = Ui::detect(ThemeChoice::Auto);

    if cli.version_flag || cli.command.is_none() {
        println!("sbm {}", safe_text(build_version()));
        return Ok(());
    }

    match cli.command.take().unwrap() {
        Commands::Version => {
            println!("sbm {}", safe_text(build_version()));
            Ok(())
        }
        Commands::Check { signing_key, json } => {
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
            run_check_command(&settings, loaded_key.as_ref(), json, &ui)
        }
        Commands::ExportRoster { dry_run } => {
            let settings = ServerSettings::load(cli.config.as_deref())?;
            let json = export_roster_json(&settings, dry_run)?;
            println!("{json}");
            Ok(())
        }
        Commands::ApplyNode {
            after_migration,
            package_dir,
            sysroot,
        } => {
            let resolved_cfg = ServerSettings::resolve_config_path(cli.config.as_deref())?;
            let settings = ServerSettings::load(Some(&resolved_cfg))?;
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
        Commands::Db { action } => {
            if cli.remote.is_some() {
                return Err("db operations require a local database".into());
            }
            let path = |p: Option<PathBuf>| match p {
                Some(p) => Ok(p),
                None => ServerSettings::load(cli.config.as_deref()).map(|s| s.database_path),
            };
            match action {
                DbAction::Status {
                    json,
                    database_path,
                } => {
                    let status = Store::status(&path(database_path)?)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string(&status).map_err(|e| e.to_string())?
                        );
                    } else {
                        println!(
                            "schema_version={} user_version={}",
                            status.schema_version, status.user_version
                        );
                    }
                }
                DbAction::Migrate {
                    json,
                    database_path,
                } => {
                    let report = Store::migrate_file(&path(database_path)?)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string(&report).map_err(|e| e.to_string())?
                        );
                    } else {
                        println!("{report:#?}");
                    }
                }
            }
            Ok(())
        }
        Commands::BackupDb { output, keep } => {
            let settings = ServerSettings::load(cli.config.as_deref())?;
            Store::backup_database_file(&settings.database_path, &output, Some(keep))
        }
        Commands::Serve {
            host,
            port,
            no_collector,
        } => {
            let settings = ServerSettings::load(cli.config.as_deref())?;
            run_serve(settings, host, port, no_collector)
        }
        Commands::Config { action } => {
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
                    let saved =
                        save_operator_inventory(&cfg_path, Some(&candidate))?.unwrap_or(candidate);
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
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "operator_config_path": cfg_path,
                                "saved_inventory": saved,
                                "effective_inventory": effective_inv,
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
        Commands::Key { action } => match action {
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
                let trusted =
                    TRUSTED_MANIFEST_PUBLIC_KEYS.contains(&loaded.public_key_b64.as_str());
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
        },
        Commands::Secret { action } => {
            let Some(settings) = forward_or_load_local_settings(&cli)? else {
                return Ok(());
            };
            run_secret_command(&settings, action, &ui)
        }
        Commands::Account { action } => {
            let Some(settings) = forward_or_load_local_settings(&cli)? else {
                return Ok(());
            };
            run_account_command(&settings, action, &ui)
        }
        Commands::Traffic { action } => {
            let Some(settings) = forward_or_load_local_settings(&cli)? else {
                return Ok(());
            };
            run_traffic_command(&settings, action, &ui)
        }
        Commands::Live { user, once, json } => {
            let Some(settings) = forward_or_load_local_settings(&cli)? else {
                return Ok(());
            };
            run_live_command(&settings, user, once, json, &ui)
        }
        Commands::Sync {
            dry_run,
            output,
            sing_box,
            no_reload,
        } => {
            let resolved_cfg = ServerSettings::resolve_config_path(cli.config.as_deref())?;
            let settings = ServerSettings::load(Some(&resolved_cfg))?;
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
                },
            )?;
            if dry_run {
                let redacted = redact_server_config_json(&rendered)?;
                println!("{redacted}");
            } else {
                println!("{}", ui.ok(&format!("synchronized {}", out_path.display())));
            }
            Ok(())
        }
        Commands::Release { inputs, json } => {
            if cli.remote.is_some() {
                return Err(
                    "`sbm release` always runs locally on the build host; omit --remote"
                        .to_string(),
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
        Commands::Gc {
            keep,
            root,
            remote_root,
            dry_run,
            json,
        } => {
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
            let settings = ServerSettings::load(cli.config.as_deref())?;
            let res = run_local_gc(&settings, &base_root, keep, dry_run)?;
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
        Commands::Provision {
            hostname,
            remote_root,
            acme_staging,
            dry_run,
        } => {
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
            if resolved_node_id != settings.portal_node_id() {
                return Err(format!(
                    "`sbm provision` currently supports only portal.node ({:?}); got non-portal node {resolved_node_id:?}",
                    settings.portal_node_id()
                ));
            }
            let session = SshSession::connect(&target_host)?;
            provision_remote(
                &session,
                &settings,
                &ProvisionOptions {
                    remote_root: remote_root.clone(),
                    acme_staging,
                    dry_run,
                },
            )?;
            println!(
                "{}",
                ui.ok(&format!(
                    "Provisioned {target_host} ({remote_root}){}",
                    if dry_run { " [dry-run]" } else { "" }
                ))
            );
            Ok(())
        }
        Commands::Deploy {
            migrate,
            hostname,
            inputs,
            release,
            remote_root,
            bootstrap,
            acme_staging,
            dry_run,
            json,
        } => {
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
            if resolved_node_id != settings.portal_node_id() {
                return Err(format!(
                    "`sbm deploy` currently supports only portal.node ({:?}); got non-portal node {resolved_node_id:?}",
                    settings.portal_node_id()
                ));
            }

            let selected_release = if inputs.from_release.is_some() || inputs.prebuilt_dir.is_some()
            {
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
            let res = deploy_remote(&session, &settings, &opts)?;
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
            }
            Ok(())
        }
        Commands::Tls { action } => {
            let Some(settings) = forward_or_load_local_settings(&cli)? else {
                return Ok(());
            };
            run_tls_command(&settings, action, &ui)
        }
        Commands::Rollback {
            hostname,
            release,
            list,
            remote_root,
            dry_run,
            json,
        } => {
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
            let target_host = match discovered_inv {
                Some(inv_path) => {
                    let settings = ServerSettings::load_file_with_dotenv(&inv_path, &dotenv)?;
                    let (resolved_node_id, ssh_host) =
                        resolve_node_ssh_target(hostname.as_deref(), &settings, None)?;
                    if resolved_node_id != settings.portal_node_id() {
                        return Err(format!(
                            "`sbm rollback` currently supports only portal.node ({:?}); got non-portal node {resolved_node_id:?}",
                            settings.portal_node_id()
                        ));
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

            let res = rollback_remote(
                &session,
                &RollbackOptions {
                    remote_root,
                    target: release,
                    dry_run,
                },
            )?;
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
            }
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let ui = Ui::detect(ThemeChoice::Auto);
            eprintln!("{}", ui.err(&err));
            ExitCode::FAILURE
        }
    }
}
