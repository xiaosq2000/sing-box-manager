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

fn snell_enabled_in(settings: &ServerSettings) -> bool {
    settings.portal_node().snell_port.is_some()
}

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

#[derive(Serialize, Deserialize)]
struct WireSyncSnapshot {
    node_secrets: WireNodeSecrets,
    roster: WireRoster,
}

/// Export `{ node_secrets, roster }` as wire JSON (only for internal `runuser -u sbm` IPC pipe).
/// When `dry_run` is true, never mutates or creates SQLite state.
pub fn export_roster_json(settings: &ServerSettings, dry_run: bool) -> Result<String, String> {
    let (node_secrets, roster) = load_local_snapshot(settings, dry_run)?;
    let snapshot = WireSyncSnapshot {
        node_secrets: WireNodeSecrets::from(node_secrets),
        roster: WireRoster::from(roster),
    };
    serde_json::to_string(&snapshot).map_err(|err| format!("serialize roster snapshot: {err}"))
}

fn load_local_snapshot(
    settings: &ServerSettings,
    dry_run: bool,
) -> Result<(NodeSecretSet, ServerRoster), String> {
    if dry_run {
        if !settings.database_path.is_file() {
            return Ok((
                NodeSecretSet::synthetic_for_validation(),
                ServerRoster::default(),
            ));
        }
        let store = Store::open_read_only(&settings.database_path)?;
        let secrets = store
            .get_node_secrets(settings.portal_node_id())?
            .unwrap_or_else(NodeSecretSet::synthetic_for_validation);
        let roster =
            store.build_server_roster(settings.portal_node_id(), snell_enabled_in(settings))?;
        return Ok((secrets, roster));
    }
    let mut store = Store::open(&settings.database_path)?;
    store.ensure_all_nodes_secrets(settings)?;
    let node_secrets = store
        .get_node_secrets(settings.portal_node_id())?
        .ok_or_else(|| "portal node_secrets missing after initialization".to_string())?;
    let roster =
        store.build_server_roster(settings.portal_node_id(), snell_enabled_in(settings))?;
    Ok((node_secrets, roster))
}

/// Load `(NodeSecretSet, ServerRoster)` for node sync. When invoked as root, drops to
/// `SERVICE_USER` (`sbm`) via `runuser` so root never opens SQLite WAL files or creates
/// root-owned `-shm`/`-wal` sidecars inside `/var/lib/sing-box-manager`.
pub fn load_roster_for_sync(
    settings: &ServerSettings,
    config_path: Option<&Path>,
    dry_run: bool,
) -> Result<(NodeSecretSet, ServerRoster), String> {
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
        return Ok((wire.node_secrets.into(), wire.roster.into()));
    }

    let _ = config_path;
    load_local_snapshot(settings, dry_run)
}

#[cfg(unix)]
fn is_running_as_root() -> bool {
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

    Ok(ServerConfigInput {
        trojan_port: node.trojan_port,
        hysteria2_port: node.hysteria2_port,
        naive_port: node.naive_port,
        snell_port: node.snell_port,
        tls: settings.server_tls(),
        hysteria2_obfs_password: secrets.hysteria2_obfs.clone(),
        snell_psk: node.snell_port.map(|_| secrets.snell_psk.clone()),
        roster,
        api_service,
    })
}

/// Build the full `ServerConfigInput` from settings + SQLite store.
pub fn build_server_input(
    settings: &ServerSettings,
    store: &mut Store,
) -> Result<ServerConfigInput, String> {
    let secrets = store.ensure_node_secrets(settings.portal_node_id())?;
    let roster =
        store.build_server_roster(settings.portal_node_id(), snell_enabled_in(settings))?;
    build_server_input_from_roster(settings, &secrets, roster)
}

/// Options controlling [`sync_node`] and [`sync_node_from_settings`].
#[derive(Debug, Clone)]
pub struct SyncOptions<'a> {
    pub output_path: &'a Path,
    pub sing_box_binary: &'a Path,
    pub systemd_service: &'a str,
    pub dry_run: bool,
    pub reload_service: bool,
}

/// Acquire the shared `.sync.lock` exclusive file lock (coordinating `sbm sync` and `sbm _apply-node`)
/// before reading roster state or touching `/usr/local/etc/sing-box/config.json`.
fn acquire_sync_lock(config_dir: &Path) -> Result<fs::File, String> {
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
/// reload failure.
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
    let (secrets, roster) = load_roster_for_sync(settings, config_path, opts.dry_run)?;
    apply_sync_locked(settings, &secrets, roster, opts)
}

/// Synthesize server config from an already-open `Store`, validate via `sing-box check`,
/// atomically swap with mode `0600`, and optionally reload `sing-box.service`.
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
    let secrets = store.ensure_node_secrets(settings.portal_node_id())?;
    let roster =
        store.build_server_roster(settings.portal_node_id(), snell_enabled_in(settings))?;
    apply_sync_locked(settings, &secrets, roster, opts)
}

fn apply_sync_locked(
    settings: &ServerSettings,
    secrets: &NodeSecretSet,
    roster: ServerRoster,
    opts: &SyncOptions<'_>,
) -> Result<String, String> {
    let input = build_server_input_from_roster(settings, secrets, roster)?;
    let config = synthesize_server(&input).map_err(|err| err.to_string())?;
    let rendered = config.to_json_pretty().map_err(|err| err.to_string())?;

    if opts.dry_run {
        return Ok(rendered);
    }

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

    fs::rename(&staged, opts.output_path).map_err(|err| {
        let _ = fs::remove_file(&staged);
        let _ = fs::remove_file(&backup);
        format!("atomically replace {}: {err}", opts.output_path.display())
    })?;

    if opts.reload_service
        && let Err(err) = reload_and_verify_service(opts.systemd_service)
    {
        if had_previous {
            if let Err(restore_err) = fs::rename(&backup, opts.output_path) {
                return Err(format!(
                    "{err}; rollback of {} also failed: {restore_err}",
                    opts.output_path.display()
                ));
            }
            let restart_res = Command::new("systemctl")
                .args(["restart", opts.systemd_service])
                .status();
            match restart_res {
                Ok(status) if status.success() => {
                    return Err(format!("{err}; restored previous server config"));
                }
                Ok(status) => {
                    return Err(format!(
                        "{err}; restored previous server config but rollback restart failed ({status})"
                    ));
                }
                Err(restart_err) => {
                    return Err(format!(
                        "{err}; restored previous server config but rollback restart failed: {restart_err}"
                    ));
                }
            }
        }
        return Err(err);
    }

    if had_previous {
        let _ = fs::remove_file(&backup);
    }

    Ok(rendered)
}

fn reload_and_verify_service(service_name: &str) -> Result<(), String> {
    let reload = Command::new("systemctl")
        .args(["reload-or-restart", service_name])
        .status()
        .map_err(|err| format!("run systemctl reload-or-restart: {err}"))?;
    if !reload.success() {
        return Err(format!(
            "systemctl reload-or-restart {service_name} failed with status {reload}"
        ));
    }
    // Give SIGHUP reload a brief moment to settle, then verify the unit is still active.
    thread::sleep(Duration::from_millis(500));
    let active = Command::new("systemctl")
        .args(["is-active", "--quiet", service_name])
        .status()
        .map_err(|err| format!("run systemctl is-active: {err}"))?;
    if !active.success() {
        return Err(format!(
            "{service_name} is not active after reload (status {active})"
        ));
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

fn sysroot_join(sysroot: Option<&Path>, abs_path: &str) -> PathBuf {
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
///   and `/etc/systemd/system/sing-box.service` (`0644`), reloads & verifies `sing-box.service`,
///   and rolls back on failure only outside a schema migration.
pub fn apply_node(settings: &ServerSettings, opts: &ApplyNodeOptions<'_>) -> Result<(), String> {
    #[cfg(unix)]
    if opts.sysroot.is_none() && !is_running_as_root() {
        return Err("sbm _apply-node must run as root".to_string());
    }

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
    let unit_name = settings.sing_box_service.as_str();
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

    let _lock = acquire_sync_lock(&config_dir)?;

    let (secrets, roster) = load_roster_for_sync(settings, opts.config_path, false)?;
    let input = build_server_input_from_roster(settings, &secrets, roster)?;
    let rendered = synthesize_server(&input)
        .map_err(|err| err.to_string())?
        .to_json_pretty()
        .map_err(|err| err.to_string())?;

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
    let was_active = Command::new("systemctl")
        .args(["is-active", "--quiet", unit_name])
        .status()
        .map_err(|err| format!("probe systemctl is-active {unit_name}: {err}"))?
        .success();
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

        for args in [
            vec!["daemon-reload"],
            vec!["enable", unit_name],
            vec!["restart", unit_name],
        ] {
            let st = Command::new("systemctl")
                .args(&args)
                .status()
                .map_err(|err| format!("systemctl {}: {err}", args.join(" ")))?;
            if !st.success() {
                return Err(format!("systemctl {} failed ({st})", args.join(" ")));
            }
        }
        let settle = if opts.sysroot.is_some() {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(500)
        };
        thread::sleep(settle);
        let active = Command::new("systemctl")
            .args(["is-active", "--quiet", unit_name])
            .status()
            .map_err(|err| format!("systemctl is-active {unit_name}: {err}"))?;
        if !active.success() {
            return Err(format!(
                "{unit_name} is not active after restart ({active})"
            ));
        }
        Ok(())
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
                "{apply_err}; restored previous files and {unit_name} service state"
            ));
        }
        return Err(format!(
            "{apply_err}; rollback ALSO encountered errors: {}",
            rb_errors.join("; ")
        ));
    }
    guard.cleanup = true;
    Ok(())
}
