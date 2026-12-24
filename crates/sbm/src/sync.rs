//! Transactional node config synchronization (`sbm sync`), pure-Rust VPS node installer
//! (`sbm _apply-node`), and trigger file writer.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use sbm_config::{
    ServerApiServiceConfig, ServerConfigInput, ServerRoster, ServerUserCredential,
    synthesize_server,
};
use sbm_model::{Secret, serialize_wire_secret};
use serde::{Deserialize, Serialize};

use crate::config::{
    DEFAULT_SERVER_CONFIG_PATH, DEFAULT_SING_BOX_BINARY, SERVICE_USER, ServerSettings,
};
use crate::reconcile::{
    Decision, EffectiveRoster, Execution, Identity, Observation, ReconcileStatus,
    VerificationLevel, execution_digest, read_public_cert_pem_digest,
};
use crate::store::{NodeSecretSet, Store};
use crate::systemd::{DEFAULT_SING_BOX_STATE_DIR, render_sing_box_unit};

/// Touch the trigger file watched by root `sbm-sync.path`.
pub fn request_node_sync(trigger_path: &Path) -> Result<(), String> {
    if let Some(parent) = trigger_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create trigger dir {}: {err}", parent.display()))?;
    }
    let stamp = format!("{}\n", Utc::now().timestamp_nanos_opt().unwrap_or(0));
    fs::write(trigger_path, stamp)
        .map_err(|err| format!("write sync trigger {}: {err}", trigger_path.display()))
}

const ZERO_PRIVILEGED_WARNING: &str = "node protected with zero effective privileged users";

#[derive(Serialize, Deserialize)]
struct WireCredential {
    account_id: i64,
    username: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    secret: Secret<String>,
    enabled: bool,
}

#[derive(Serialize, Deserialize)]
struct WireRoster {
    trojan: Vec<WireCredential>,
    hysteria2: Vec<WireCredential>,
    naive: Vec<WireCredential>,
    snell: Vec<WireCredential>,
}

impl From<ServerRoster> for WireRoster {
    fn from(r: ServerRoster) -> Self {
        let map = |v: Vec<ServerUserCredential>| {
            v.into_iter()
                .map(|c| WireCredential {
                    account_id: c.account_id,
                    username: c.username,
                    secret: c.secret,
                    enabled: c.enabled,
                })
                .collect()
        };
        Self {
            trojan: map(r.trojan),
            hysteria2: map(r.hysteria2),
            naive: map(r.naive),
            snell: map(r.snell),
        }
    }
}

impl From<WireRoster> for ServerRoster {
    fn from(w: WireRoster) -> Self {
        let map = |v: Vec<WireCredential>| {
            v.into_iter()
                .map(|c| ServerUserCredential {
                    account_id: c.account_id,
                    principal: sbm_config::principal(c.account_id),
                    username: c.username,
                    secret: c.secret,
                    enabled: c.enabled,
                })
                .collect()
        };
        Self {
            trojan: map(w.trojan),
            hysteria2: map(w.hysteria2),
            naive: map(w.naive),
            snell: map(w.snell),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireNodeSecrets {
    #[serde(serialize_with = "serialize_wire_secret")]
    connection_api: Secret<String>,
    #[serde(serialize_with = "serialize_wire_secret")]
    hysteria2_obfs: Secret<String>,
    #[serde(serialize_with = "serialize_wire_secret")]
    snell_psk: Secret<String>,
}

impl From<NodeSecretSet> for WireNodeSecrets {
    fn from(s: NodeSecretSet) -> Self {
        Self {
            connection_api: s.connection_api,
            hysteria2_obfs: s.hysteria2_obfs,
            snell_psk: s.snell_psk,
        }
    }
}

impl From<WireNodeSecrets> for NodeSecretSet {
    fn from(w: WireNodeSecrets) -> Self {
        Self {
            connection_api: w.connection_api,
            hysteria2_obfs: w.hysteria2_obfs,
            snell_psk: w.snell_psk,
        }
    }
}

// Classify lexically: even resolving a service-controlled symlink must not run as root.
pub(crate) fn service_cert_base<'a>(
    settings: &'a ServerSettings,
    path: &'a Path,
) -> Option<&'a Path> {
    let state = Path::new(crate::config::DEFAULT_STATE_DIR);
    if path.starts_with(state) {
        return Some(state);
    }
    if let Some(dir) = settings
        .database_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && path.starts_with(p))
    {
        return Some(dir);
    }
    // ACME may also write to a custom certificate directory.
    if settings.portal.https.mode == crate::config::HttpsMode::Acme {
        return path.parent();
    }
    None
}

#[derive(Serialize, Deserialize)]
struct WireSyncSnapshot {
    cert_pem_sha256: Option<String>,
    node_secrets: WireNodeSecrets,
    roster: WireRoster,
    #[serde(flatten)]
    identity: Identity,
    decision: Decision,
    observation: Observation,
    warnings: Vec<String>,
}
impl WireSyncSnapshot {
    fn load(settings: &ServerSettings, store: &Store, dry_run: bool) -> Result<Self, String> {
        let view = EffectiveRoster::load(settings, store)?;
        let secrets = match view.secrets {
            Some(s) => s,
            None if dry_run => NodeSecretSet::synthetic_for_validation(),
            None => return Err("portal node_secrets missing; initialize before reconcile".into()),
        };
        let mut warnings = vec![];
        if view.decision.zero_privileged_warning {
            warnings.push(ZERO_PRIVILEGED_WARNING.into());
        }
        if let Some(reason) = &view.observation.degraded_reason {
            warnings.push(format!("degraded quota observation: {reason}"));
        }
        let tls = settings.server_tls();
        let cert_pem_sha256 = match tls.certificate_path.as_deref().map(Path::new) {
            Some(path)
                if tls.enabled
                    && let Some(base) = service_cert_base(settings, path) =>
            {
                crate::reconcile::read_public_cert_pem_digest_confined(base, path)?
            }
            _ => None,
        };
        Ok(Self {
            cert_pem_sha256,
            node_secrets: secrets.into(),
            roster: view.roster.into(),
            identity: view.identity,
            decision: view.decision,
            observation: view.observation,
            warnings,
        })
    }
    fn prepare(
        self,
        settings: &ServerSettings,
        record_execution: bool,
    ) -> Result<(String, ReconcileStatus), String> {
        let input = build_server_input_from_roster(
            settings,
            &self.node_secrets.into(),
            self.roster.into(),
        )?;
        let rendered = synthesize_server(&input)
            .map_err(|e| e.to_string())?
            .to_json_pretty()
            .map_err(|e| e.to_string())?;
        let execution_digest = if record_execution {
            let cert = match input.tls.certificate_path.as_deref().map(Path::new) {
                Some(path) if input.tls.enabled => {
                    if service_cert_base(settings, path).is_some() {
                        self.cert_pem_sha256
                    } else {
                        read_public_cert_pem_digest(path)?
                    }
                }
                _ => None,
            };
            execution_digest(&rendered, cert.as_deref())
        } else {
            String::new()
        };
        let prior = ReconcileStatus::read(&settings.reconcile_status_path);
        for warning in self.warnings {
            if warning != ZERO_PRIVILEGED_WARNING
                || !prior.as_ref().is_some_and(|p| {
                    p.identity == self.identity && p.decision.zero_privileged_warning
                })
            {
                eprintln!("warning: {warning}");
            }
        }
        Ok((
            rendered,
            ReconcileStatus {
                identity: self.identity,
                decision: self.decision,
                observation: self.observation,
                execution: Execution {
                    execution_digest,
                    service_instance: None,
                    verification_level: VerificationLevel::Unverified,
                    verified_at: None,
                },
            },
        ))
    }
}
fn commit_restart(
    mut receipt: ReconcileStatus,
    path: &Path,
    service: &str,
    previous: Option<&str>,
) -> Result<(), String> {
    let instance = service_instance(service)?;
    if Some(instance.as_str()) == previous {
        return Err("restart did not change InvocationID".into());
    }
    receipt.execution.service_instance = Some(instance);
    receipt.execution.verification_level = VerificationLevel::VerifiedRestarted;
    receipt.execution.verified_at = Some(Utc::now().to_rfc3339());
    receipt.publish(path)
}
pub(crate) fn service_instance(service: &str) -> Result<String, String> {
    let output = Command::new("systemctl")
        .args(["show", "--property=InvocationID", "--value", service])
        .output()
        .map_err(|e| e.to_string())?;
    let id = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !output.status.success() || id.is_empty() || id.chars().all(|c| c == '0') {
        return Err("missing systemd InvocationID".into());
    }
    Ok(id)
}
pub(crate) fn active(service: &str) -> Result<bool, String> {
    Command::new("systemctl")
        .args(["is-active", "--quiet", service])
        .status()
        .map(|s| s.success())
        .map_err(|e| e.to_string())
}

/// Export secrets, effective roster, policy evidence and warnings only over the internal IPC pipe.
/// When `dry_run` is true, never mutates or creates SQLite state.
pub fn export_roster_json(
    settings: &ServerSettings,
    dry_run: bool,
    reconcile: bool,
) -> Result<String, String> {
    let snapshot = load_local_snapshot(settings, dry_run, reconcile)?;
    serde_json::to_string(&snapshot).map_err(|err| format!("serialize roster snapshot: {err}"))
}

fn load_local_snapshot(
    settings: &ServerSettings,
    dry_run: bool,
    reconcile: bool,
) -> Result<WireSyncSnapshot, String> {
    let store = if dry_run && !reconcile && !settings.database_path.is_file() {
        Store::open_in_memory()?
    } else if dry_run || reconcile {
        Store::open_read_only(&settings.database_path)?
    } else {
        let mut store = Store::open(&settings.database_path)?;
        store.ensure_all_nodes_secrets(settings)?;
        store
    };
    WireSyncSnapshot::load(settings, &store, dry_run)
}

/// Load one coherent snapshot for node sync. When invoked as root, drop to
/// `SERVICE_USER` (`sbm`) via `runuser` so root never opens SQLite WAL files or creates
/// root-owned `-shm`/`-wal` sidecars inside `/var/lib/sing-box-manager`.
fn load_roster_for_sync(
    settings: &ServerSettings,
    config_path: Option<&Path>,
    dry_run: bool,
    reconcile: bool,
) -> Result<WireSyncSnapshot, String> {
    #[cfg(unix)]
    if is_running_as_root() {
        let exe =
            std::env::current_exe().map_err(|err| format!("locate current sbm binary: {err}"))?;
        let mut cmd = Command::new("runuser");
        cmd.args(["-u", SERVICE_USER, "--"]).arg(&exe);
        if let Some(cfg) = config_path {
            cmd.arg("--config").arg(cfg);
        }
        cmd.arg("_export-roster");
        if reconcile {
            cmd.arg("--reconcile");
        }
        if dry_run {
            cmd.arg("--dry-run");
        }
        let output = cmd.output().map_err(|err| {
            format!("invoke runuser -u {SERVICE_USER} for roster snapshot: {err}")
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "roster snapshot as {SERVICE_USER} failed ({}): {}",
                output.status,
                stderr.trim()
            ));
        }
        let wire: WireSyncSnapshot = serde_json::from_slice(&output.stdout)
            .map_err(|err| format!("parse roster snapshot JSON: {err}"))?;
        return Ok(wire);
    }

    let _ = config_path;
    load_local_snapshot(settings, dry_run, reconcile)
}

#[cfg(unix)]
pub(crate) fn is_running_as_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// Build the full `ServerConfigInput` from settings + node secrets + preloaded `ServerRoster`.
pub fn build_server_input_from_roster(
    settings: &ServerSettings,
    secrets: &NodeSecretSet,
    roster: ServerRoster,
) -> Result<ServerConfigInput, String> {
    let node = settings.portal_node();
    let api_service = if settings.traffic_stats.enabled {
        let (listen, listen_port) = settings.connection_api_host_port()?;
        Some(ServerApiServiceConfig {
            listen,
            listen_port,
            secret: secrets.connection_api.clone(),
        })
    } else {
        None
    };

    Ok(dataplane_input(
        &node.into(),
        secrets.hysteria2_obfs.clone(),
        node.snell_port.map(|_| secrets.snell_psk.clone()),
        roster,
        api_service,
    ))
}
pub fn dataplane_input(
    node: &crate::edge::EdgeNodeConfig,
    hysteria2_obfs_password: Secret<String>,
    snell_psk: Option<Secret<String>>,
    roster: ServerRoster,
    api_service: Option<ServerApiServiceConfig>,
) -> ServerConfigInput {
    ServerConfigInput {
        trojan_port: node.trojan_port,
        hysteria2_port: node.hysteria2_port,
        naive_port: node.naive_port,
        snell_port: node.snell_port,
        tls: (&node.tls).into(),
        hysteria2_obfs_password,
        snell_psk,
        roster,
        api_service,
    }
}

/// Build the full `ServerConfigInput` from settings + SQLite store.
pub fn build_server_input(
    settings: &ServerSettings,
    store: &mut Store,
) -> Result<ServerConfigInput, String> {
    store.ensure_node_secrets(settings.portal_node_id())?;
    let view = EffectiveRoster::load(settings, store)?;
    build_server_input_from_roster(
        settings,
        &view.secrets.ok_or("missing node secrets")?,
        view.roster,
    )
}

/// Options controlling [`sync_node`] and [`sync_node_from_settings`].
#[derive(Debug, Clone)]
pub struct SyncOptions<'a> {
    pub output_path: &'a Path,
    pub sing_box_binary: &'a Path,
    pub systemd_service: &'a str,
    pub dry_run: bool,
    pub reload_service: bool,
    pub force: bool,
    pub reconcile: bool,
}

/// Acquire the shared `.sync.lock` exclusive file lock (coordinating `sbm sync` and `sbm _apply-node`)
/// before reading roster state or touching `/usr/local/etc/sing-box/config.json`.
pub(crate) fn acquire_sync_lock(config_dir: &Path) -> Result<fs::File, String> {
    fs::create_dir_all(config_dir)
        .map_err(|err| format!("create config dir {}: {err}", config_dir.display()))?;
    let lock_path = config_dir.join(".sync.lock");
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|err| format!("open sync lock {}: {err}", lock_path.display()))?
    };
    #[cfg(not(unix))]
    let file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|err| format!("open sync lock {}: {err}", lock_path.display()))?;

    file.lock()
        .map_err(|err| format!("acquire exclusive lock on {}: {err}", lock_path.display()))?;
    Ok(file)
}

/// CLI sync entrypoint: acquires `.sync.lock`, loads the roster safely under `sbm` identity
/// when invoked as root, validates via `sing-box check`, swaps atomically, and rolls back on
/// restart failure.
pub fn sync_node_from_settings(
    settings: &ServerSettings,
    config_path: Option<&Path>,
    opts: &SyncOptions<'_>,
) -> Result<String, String> {
    let _lock = if opts.dry_run {
        None
    } else {
        let parent = opts
            .output_path
            .parent()
            .ok_or_else(|| format!("invalid server config path: {}", opts.output_path.display()))?;
        Some(acquire_sync_lock(parent)?)
    };
    let current = config_path
        .map(|path| ServerSettings::load(Some(path)))
        .transpose()?;
    let fresh = current.as_ref().unwrap_or(settings);
    if !opts.dry_run && maintenance(fresh)? {
        return if opts.reconcile {
            Ok(String::new())
        } else {
            Err("migration in progress; refusing manual sync".into())
        };
    }
    if fresh.server_config_path != settings.server_config_path
        || fresh.sing_box_binary != settings.sing_box_binary
        || fresh.sing_box_service != settings.sing_box_service
    {
        return Err("runtime paths changed while waiting for sync lock".into());
    }
    if !opts.dry_run
        && let Some(path) = config_path
    {
        if path.ends_with("config/inventory/runtime.yaml")
            && Path::new(crate::identity::FILE).exists()
        {
            crate::identity::HostIdentity::new(
                crate::deploy::DeploymentRole::Portal,
                fresh.portal_node_id(),
            )
            .check(&fs::read_to_string(crate::identity::FILE).map_err(|e| e.to_string())?)?;
        }
        verify_generation(path)?;
    }
    if opts.reconcile && !active(opts.systemd_service)? {
        return Ok(String::new());
    }
    let snapshot = load_roster_for_sync(fresh, config_path, opts.dry_run, opts.reconcile)?;
    apply_sync_locked(fresh, snapshot, opts)
}
fn maintenance(s: &ServerSettings) -> Result<bool, String> {
    for path in [
        s.database_path.with_added_extension("migrating"),
        s.database_path.with_file_name(".sbm-migration-in-progress"),
    ] {
        if path.try_exists().map_err(|e| e.to_string())? {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(crate) fn verify_generation(path: &Path) -> Result<(), String> {
    if path.ends_with("config/inventory/runtime.yaml")
        && let Some(root) = path.ancestors().nth(3)
    {
        let generations = root.join("deployments");

        let runtime = |file: &Path| -> Result<serde_yaml_ng::Value, String> {
            let bytes = fs::read(file)
                .map_err(|e| format!("read deployed runtime {}: {e}", file.display()))?;
            serde_yaml_ng::from_slice(&bytes).map_err(|_| "invalid deployment runtime".into())
        };
        let live = runtime(path)?;
        let edge = live.get("role").and_then(|v| v.as_str()) == Some("edge");
        if !edge && !generations.try_exists().map_err(|e| e.to_string())? {
            return Ok(());
        }
        let meta_path = generations.join("current/meta.json");
        if edge || meta_path.try_exists().map_err(|e| e.to_string())? {
            let meta: crate::deploy::DeploymentGenerationMeta =
                serde_json::from_slice(&fs::read(meta_path).map_err(|e| e.to_string())?)
                    .map_err(|_| "invalid generation metadata")?;
            if edge
                && (fs::read_link(generations.join("current")).map_err(|e| e.to_string())?
                    != Path::new(&meta.generation_id)
                    || crate::deploy::validate_generation_dir_name(&meta.generation_id)?
                        != meta.sequence)
            {
                return Err("invalid current edge generation".into());
            }
            let node = if edge {
                live.get("node_id")
            } else {
                live.get("portal").and_then(|v| v.get("node"))
            }
            .and_then(|v| v.as_str());
            if edge != (meta.role == crate::deploy::DeploymentRole::Edge)
                || meta.node_id.as_deref().is_some_and(|id| node != Some(id))
                // Older Edge metadata may omit node_id. The live and retained
                // runtimes must still carry the same identity (compared below).
                || edge && node.is_none()
            {
                return Err("runtime role or node_id does not match generation".into());
            }
        }
        let mut deployed = runtime(&generations.join("current/runtime.yaml"))?;
        // Explicit rollback keeps the live database path, not the historic snapshot's path.
        if let Some(db) = live.get("database_path") {
            deployed
                .as_mapping_mut()
                .ok_or("invalid deployment runtime")?
                .insert("database_path".into(), db.clone());
        }
        if live != deployed {
            return Err("runtime does not match current deployment generation".into());
        }
    }
    Ok(())
}

/// Synthesize server config from an already-open `Store`, validate via `sing-box check`,
/// atomically swap with mode `0600`, and optionally restart `sing-box.service`.
pub fn sync_node(
    settings: &ServerSettings,
    store: &mut Store,
    opts: &SyncOptions<'_>,
) -> Result<String, String> {
    let _lock = if opts.dry_run {
        None
    } else {
        let parent = opts
            .output_path
            .parent()
            .ok_or_else(|| format!("invalid server config path: {}", opts.output_path.display()))?;
        Some(acquire_sync_lock(parent)?)
    };
    if opts.reconcile && (maintenance(settings)? || !active(opts.systemd_service)?) {
        return Ok(String::new());
    }
    if !opts.reconcile && !opts.dry_run {
        store.ensure_node_secrets(settings.portal_node_id())?;
    }
    apply_sync_locked(
        settings,
        WireSyncSnapshot::load(settings, store, opts.dry_run)?,
        opts,
    )
}

fn apply_sync_locked(
    settings: &ServerSettings,
    snapshot: WireSyncSnapshot,
    opts: &SyncOptions<'_>,
) -> Result<String, String> {
    let production =
        !opts.dry_run && opts.reload_service && opts.output_path == settings.server_config_path;
    let (rendered, mut receipt) = snapshot.prepare(settings, production)?;

    if opts.dry_run {
        return Ok(rendered);
    }

    let path = &settings.reconcile_status_path;
    let previous = if production && active(opts.systemd_service)? {
        Some(service_instance(opts.systemd_service)?)
    } else {
        None
    };
    if production
        && !opts.force
        && let Some(prior) = ReconcileStatus::read(path)
        && prior.identity.database_identity == receipt.identity.database_identity
        && prior.identity.node_id == receipt.identity.node_id
        && prior.execution.verified()
        && prior.execution.service_instance == previous
        && prior.execution.execution_digest == receipt.execution.execution_digest
        && fs::read(opts.output_path).is_ok_and(|data| data == rendered.as_bytes())
    {
        receipt.execution = prior.execution;
        receipt.execution.verification_level = VerificationLevel::VerifiedUnchanged;
        receipt.publish(path)?;
        return Ok(rendered);
    }
    if !replace_config(
        opts,
        &rendered,
        || Ok(!opts.reconcile || (!maintenance(settings)? && active(opts.systemd_service)?)),
        || {
            if production {
                commit_restart(receipt, path, opts.systemd_service, previous.as_deref())
            } else {
                Ok(())
            }
        },
    )? {
        return Ok(String::new());
    }
    Ok(rendered)
}
pub(crate) fn replace_config(
    opts: &SyncOptions<'_>,
    rendered: &str,
    may_apply: impl FnOnce() -> Result<bool, String>,
    commit: impl FnOnce() -> Result<(), String>,
) -> Result<bool, String> {
    let parent = opts
        .output_path
        .parent()
        .ok_or_else(|| format!("invalid server config path: {}", opts.output_path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|err| format!("create config dir {}: {err}", parent.display()))?;

    let pid = std::process::id();
    let staged = parent.join(format!(".sbm-sync-{pid}.json.tmp"));
    write_private_file(&staged, rendered.as_bytes())?;

    let check = Command::new(opts.sing_box_binary)
        .args(["check", "-c"])
        .arg(&staged)
        .output()
        .map_err(|err| {
            let _ = fs::remove_file(&staged);
            format!("invoke {} check: {err}", opts.sing_box_binary.display())
        })?;
    if !check.status.success() {
        let _ = fs::remove_file(&staged);
        return Err(format!(
            "sing-box check failed with exit code {:?}",
            check.status.code()
        ));
    }

    let backup = parent.join(format!(".sbm-sync-{pid}.bak"));
    let had_previous = if opts.output_path.is_file() {
        let prev_bytes = fs::read(opts.output_path).map_err(|err| {
            let _ = fs::remove_file(&staged);
            format!(
                "read previous config {} for rollback backup: {err}",
                opts.output_path.display()
            )
        })?;
        write_private_file(&backup, &prev_bytes).inspect_err(|_| {
            let _ = fs::remove_file(&staged);
        })?;
        true
    } else {
        false
    };

    if !may_apply()? {
        let _ = fs::remove_file(&staged);
        let _ = fs::remove_file(&backup);
        return Ok(false);
    }
    fs::rename(&staged, opts.output_path).map_err(|err| {
        let _ = fs::remove_file(&staged);
        let _ = fs::remove_file(&backup);
        format!("atomically replace {}: {err}", opts.output_path.display())
    })?;

    if opts.reload_service
        && let Err(err) = restart_and_verify_service(opts.systemd_service).and_then(|()| commit())
    {
        if had_previous {
            if let Err(restore_err) = fs::rename(&backup, opts.output_path) {
                return Err(format!(
                    "{err}; old access may still be valid; rollback of {} also failed: {restore_err}",
                    opts.output_path.display()
                ));
            }
            let restart_res = Command::new("systemctl")
                .args(["restart", opts.systemd_service])
                .status();
            match restart_res {
                Ok(status) if status.success() => {
                    return Err(format!(
                        "{err}; old access may still be valid; restored previous server config"
                    ));
                }
                Ok(status) => {
                    return Err(format!(
                        "{err}; old access may still be valid; restored previous server config but rollback restart failed ({status})"
                    ));
                }
                Err(restart_err) => {
                    return Err(format!(
                        "{err}; old access may still be valid; restored previous server config but rollback restart failed: {restart_err}"
                    ));
                }
            }
        }
        let _ = fs::remove_file(opts.output_path);
        return Err(err);
    }

    if had_previous {
        let _ = fs::remove_file(&backup);
    }

    Ok(true)
}

pub(crate) fn restart_and_verify_service(service_name: &str) -> Result<(), String> {
    let restart = Command::new("systemctl")
        .args(["restart", service_name])
        .status()
        .map_err(|e| e.to_string())?;
    if !restart.success() {
        return Err(format!(
            "systemctl restart {service_name} failed ({restart})"
        ));
    }
    // Naive clients cannot reliably reconnect after a reload.
    thread::sleep(Duration::from_millis(500));
    if !active(service_name)? {
        return Err(format!("{service_name} is not active after restart"));
    }
    Ok(())
}

/// Redact credential/secret values from rendered server JSON for safe `--dry-run` output.
pub fn redact_server_config_json(rendered_json: &str) -> Result<String, String> {
    let mut val: serde_json::Value = serde_json::from_str(rendered_json)
        .map_err(|err| format!("parse rendered server config for redaction: {err}"))?;
    redact_json_secrets(&mut val);
    serde_json::to_string_pretty(&val)
        .map_err(|err| format!("serialize redacted server config: {err}"))
}

fn redact_json_secrets(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if matches!(k.as_str(), "password" | "psk" | "userkey" | "secret") && v.is_string()
                {
                    *v = serde_json::Value::String("[REDACTED]".to_string());
                } else {
                    redact_json_secrets(v);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_secrets(item);
            }
        }
        _ => {}
    }
}

fn write_private_file(path: &Path, content: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| format!("open {}: {err}", path.display()))?;
        file.write_all(content)
            .map_err(|err| format!("write {}: {err}", path.display()))?;
        file.sync_all()
            .map_err(|err| format!("fsync {}: {err}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("chmod 0600 {}: {err}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content).map_err(|err| format!("write {}: {err}", path.display()))
    }
}

/// Options controlling [`apply_node`] (`sbm _apply-node`).
#[derive(Debug, Clone)]
pub struct ApplyNodeOptions<'a> {
    pub after_migration: bool,
    pub package_dir: &'a Path,
    pub config_path: Option<&'a Path>,
    /// Optional scratch filesystem root for non-root integration testing.
    pub sysroot: Option<&'a Path>,
}

pub(crate) fn sysroot_join(sysroot: Option<&Path>, abs_path: &str) -> PathBuf {
    match sysroot {
        Some(root) => root.join(abs_path.trim_start_matches('/')),
        None => PathBuf::from(abs_path),
    }
}

fn read_optional_backup(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "read existing {} before update: {err}",
            path.display()
        )),
    }
}

fn write_mode_file(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)
            .map_err(|err| format!("open {}: {err}", path.display()))?;
        file.write_all(content)
            .map_err(|err| format!("write {}: {err}", path.display()))?;
        file.sync_all()
            .map_err(|err| format!("fsync {}: {err}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|err| format!("chmod {:04o} {}: {err}", mode, path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::write(path, content).map_err(|err| format!("write {}: {err}", path.display()))
    }
}

/// Pure-Rust transactional VPS dataplane installer (`sbm _apply-node`):
/// - Acquires `.sync.lock` so control-plane `sbm sync` never races binary/unit swaps.
/// - Synthesizes `sing-box` server config from `runtime.yaml` + `sbm.db` (via `runuser -u sbm`).
/// - Validates the staged binary + staged config via `sing-box check` BEFORE stopping or mutating live state.
/// - Writes Hysteria2 UDP buffer sysctl (`99-sing-box-hysteria2.conf`).
/// - Atomically installs `/usr/local/bin/sing-box`, `/usr/local/etc/sing-box/config.json` (`0600`),
///   and `/etc/systemd/system/sing-box.service` (`0644`), restarts & verifies `sing-box.service`,
///   and rolls back on failure only outside a schema migration.
pub fn apply_node(settings: &ServerSettings, opts: &ApplyNodeOptions<'_>) -> Result<(), String> {
    #[cfg(unix)]
    if opts.sysroot.is_none() && !is_running_as_root() {
        return Err("sbm _apply-node must run as root".to_string());
    }

    let config_target = sysroot_join(opts.sysroot, DEFAULT_SERVER_CONFIG_PATH);
    let _lock = acquire_sync_lock(config_target.parent().ok_or("invalid config path")?)?;
    let mut scoped = settings.clone();
    if let Some(root) = opts.sysroot {
        scoped.reconcile_status_path =
            sysroot_join(Some(root), crate::config::DEFAULT_RECONCILE_STATUS_PATH);
    }
    let (rendered, receipt) =
        load_roster_for_sync(&scoped, opts.config_path, false, false)?.prepare(&scoped, true)?;
    install_dataplane(opts, &settings.sing_box_service, &rendered, |previous| {
        commit_restart(
            receipt,
            &scoped.reconcile_status_path,
            &settings.sing_box_service,
            previous,
        )
    })
}
pub(crate) fn install_dataplane(
    opts: &ApplyNodeOptions<'_>,
    unit_name: &str,
    rendered: &str,
    commit: impl FnOnce(Option<&str>) -> Result<(), String>,
) -> Result<(), String> {
    let pkg_sing_box = opts.package_dir.join("sing-box");
    if !pkg_sing_box.is_file() {
        return Err(format!(
            "packaged sing-box binary missing at {}",
            pkg_sing_box.display()
        ));
    }

    let binary_target = sysroot_join(opts.sysroot, DEFAULT_SING_BOX_BINARY);
    let config_target = sysroot_join(opts.sysroot, DEFAULT_SERVER_CONFIG_PATH);
    let config_dir = config_target
        .parent()
        .ok_or_else(|| format!("invalid config target: {}", config_target.display()))?
        .to_path_buf();
    let bin_dir = binary_target
        .parent()
        .ok_or_else(|| format!("invalid binary target: {}", binary_target.display()))?;
    let units_dir = sysroot_join(opts.sysroot, "/etc/systemd/system");

    let unit_target = units_dir.join(unit_name);
    let state_dir = sysroot_join(opts.sysroot, DEFAULT_SING_BOX_STATE_DIR);
    let sysctl_dir = sysroot_join(opts.sysroot, "/etc/sysctl.d");
    let sysctl_target = sysctl_dir.join("99-sing-box-hysteria2.conf");

    for dir in [
        &config_dir,
        &bin_dir.to_path_buf(),
        &units_dir,
        &state_dir,
        &sysctl_dir,
    ] {
        fs::create_dir_all(dir).map_err(|err| format!("create {}: {err}", dir.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("chmod 0700 {}: {err}", config_dir.display()))?;
    }

    let work_dir = config_dir.join(format!(
        ".apply-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::create_dir_all(&work_dir)
        .map_err(|err| format!("create staging dir {}: {err}", work_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&work_dir, fs::Permissions::from_mode(0o700));
    }
    struct WorkGuard {
        dir: PathBuf,
        cleanup: bool,
    }
    impl Drop for WorkGuard {
        fn drop(&mut self) {
            if self.cleanup {
                let _ = fs::remove_dir_all(&self.dir);
            }
        }
    }
    // Never discard post-migration recovery material on a failed check or apply.
    let mut guard = WorkGuard {
        dir: work_dir.clone(),
        cleanup: !opts.after_migration,
    };

    let staged_bin = work_dir.join("sing-box");
    fs::copy(&pkg_sing_box, &staged_bin).map_err(|err| {
        format!(
            "stage sing-box {} -> {}: {err}",
            pkg_sing_box.display(),
            staged_bin.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755))
            .map_err(|err| format!("chmod 0755 {}: {err}", staged_bin.display()))?;
    }

    let staged_cfg = work_dir.join("config.json");
    write_private_file(&staged_cfg, rendered.as_bytes())?;

    // Validate with the staged sing-box binary BEFORE touching live files or services.
    // Discard stdout/stderr so credentials never leak on check failure.
    let check_status = Command::new(&staged_bin)
        .args(["check", "-D"])
        .arg(&state_dir)
        .arg("-c")
        .arg(&staged_cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| format!("run {} check: {err}", staged_bin.display()))?;
    if !check_status.success() {
        return Err("sing-box check failed; no live files or services were modified".to_string());
    }

    let prev_bin = read_optional_backup(&binary_target)?;
    let prev_cfg = read_optional_backup(&config_target)?;
    let prev_unit = read_optional_backup(&unit_target)?;
    let prev_sysctl = read_optional_backup(&sysctl_target)?;
    let was_active = active(unit_name)?;
    let previous = if was_active {
        Some(service_instance(unit_name)?)
    } else {
        None
    };
    let was_enabled = Command::new("systemctl")
        .args(["is-enabled", "--quiet", unit_name])
        .status()
        .map_err(|err| format!("probe systemctl is-enabled {unit_name}: {err}"))?
        .success();

    let unit_body = render_sing_box_unit(
        DEFAULT_SING_BOX_BINARY,
        DEFAULT_SING_BOX_STATE_DIR,
        DEFAULT_SERVER_CONFIG_PATH,
    );
    let sysctl_body =
        b"# Managed by sing-box-manager.\nnet.core.rmem_max=16777216\nnet.core.wmem_max=16777216\n";

    let apply_res: Result<(), String> = (|| {
        if was_active {
            let st = Command::new("systemctl")
                .args(["stop", unit_name])
                .status()
                .map_err(|err| format!("systemctl stop {unit_name}: {err}"))?;
            if !st.success() {
                return Err(format!("systemctl stop {unit_name} failed ({st})"));
            }
        }
        // Copy across filesystems when needed, then atomically rename within target parent dir.
        let bin_tmp = bin_dir.join(format!(".sing-box.apply.{}.tmp", std::process::id()));
        fs::copy(&staged_bin, &bin_tmp)
            .map_err(|err| format!("stage {}: {err}", bin_tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&bin_tmp, fs::Permissions::from_mode(0o755));
        }
        fs::rename(&bin_tmp, &binary_target).map_err(|err| {
            let _ = fs::remove_file(&bin_tmp);
            format!("install {}: {err}", binary_target.display())
        })?;

        fs::rename(&staged_cfg, &config_target)
            .map_err(|err| format!("install {}: {err}", config_target.display()))?;

        let unit_tmp = units_dir.join(format!(".{unit_name}.apply.{}.tmp", std::process::id()));
        write_mode_file(&unit_tmp, unit_body.as_bytes(), 0o644)?;
        fs::rename(&unit_tmp, &unit_target).map_err(|err| {
            let _ = fs::remove_file(&unit_tmp);
            format!("install {}: {err}", unit_target.display())
        })?;

        write_mode_file(&sysctl_target, sysctl_body, 0o644)?;
        if opts.sysroot.is_none() {
            let _ = Command::new("sysctl")
                .args(["-p", "/etc/sysctl.d/99-sing-box-hysteria2.conf"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        for args in [vec!["daemon-reload"], vec!["enable", unit_name]] {
            let st = Command::new("systemctl")
                .args(&args)
                .status()
                .map_err(|err| format!("systemctl {}: {err}", args.join(" ")))?;
            if !st.success() {
                return Err(format!("systemctl {} failed ({st})", args.join(" ")));
            }
        }
        restart_and_verify_service(unit_name)?;
        commit(previous.as_deref())
    })();

    if let Err(apply_err) = apply_res {
        if opts.after_migration {
            return Err(format!(
                "{apply_err}; not restoring pre-migration dataplane"
            ));
        }
        let mut rb_errors = Vec::new();
        let _ = Command::new("systemctl").args(["stop", unit_name]).status();
        let _ = Command::new("systemctl")
            .args(["disable", unit_name])
            .status();

        let restore_one = |target: &Path, prev: Option<&[u8]>, mode: u32| -> Result<(), String> {
            match prev {
                Some(bytes) => {
                    let parent = target.parent().unwrap_or_else(|| Path::new("."));
                    let tmp = parent.join(format!(
                        ".rb-{}-{}.tmp",
                        target
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("file"),
                        std::process::id()
                    ));
                    write_mode_file(&tmp, bytes, mode)?;
                    fs::rename(&tmp, target).map_err(|err| {
                        let _ = fs::remove_file(&tmp);
                        format!("restore {}: {err}", target.display())
                    })
                }
                None => {
                    if target.exists() {
                        fs::remove_file(target)
                            .map_err(|err| format!("remove {}: {err}", target.display()))?;
                    }
                    Ok(())
                }
            }
        };

        if let Err(e) = restore_one(&binary_target, prev_bin.as_deref(), 0o755) {
            rb_errors.push(e);
        }
        if let Err(e) = restore_one(&config_target, prev_cfg.as_deref(), 0o600) {
            rb_errors.push(e);
        }
        if let Err(e) = restore_one(&unit_target, prev_unit.as_deref(), 0o644) {
            rb_errors.push(e);
        }
        if let Err(e) = restore_one(&sysctl_target, prev_sysctl.as_deref(), 0o644) {
            rb_errors.push(e);
        }
        if !Command::new("systemctl")
            .arg("daemon-reload")
            .status()
            .is_ok_and(|s| s.success())
        {
            rb_errors.push("systemctl daemon-reload failed".to_string());
        }
        if was_enabled
            && !Command::new("systemctl")
                .args(["enable", unit_name])
                .status()
                .is_ok_and(|s| s.success())
        {
            rb_errors.push(format!("systemctl enable {unit_name} failed"));
        }
        if was_active
            && !Command::new("systemctl")
                .args(["restart", unit_name])
                .status()
                .is_ok_and(|s| s.success())
        {
            rb_errors.push(format!("systemctl restart {unit_name} failed"));
        }

        if rb_errors.is_empty() {
            return Err(format!(
                "{apply_err}; old access may still be valid; restored previous files and {unit_name} service state"
            ));
        }
        return Err(format!(
            "{apply_err}; old access may still be valid; rollback ALSO encountered errors: {}",
            rb_errors.join("; ")
        ));
    }
    guard.cleanup = true;
    Ok(())
}
