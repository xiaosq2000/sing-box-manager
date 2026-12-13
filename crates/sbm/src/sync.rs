//! Transactional node config synchronization (`sbm sync`) and trigger file writer.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use chrono::Utc;
use sbm_config::{
    ServerApiServiceConfig, ServerConfigInput, ServerRoster, ServerUserCredential,
    synthesize_server,
};
use sbm_model::{Protocol, Secret, serialize_wire_secret};
use serde::{Deserialize, Serialize};

use crate::config::{SERVICE_USER, ServerSettings};
use crate::store::{NodeSecretSet, Store};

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

/// Acquire the shared `.sync.lock` exclusive file lock (matching `scripts/server-install.sh`)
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

/// Filter `inbounds` in a packaged `sing-box` server `config.json` by `protocols` and
/// write the result exclusively (`O_EXCL`, mode `0600`) to `output_path`.
pub fn filter_server_config_inbounds(
    input_path: &Path,
    output_path: &Path,
    protocols: &[Protocol],
) -> Result<(), String> {
    let raw = fs::read_to_string(input_path)
        .map_err(|err| format!("read server config {}: {err}", input_path.display()))?;
    let mut config: serde_json::Value =
        serde_json::from_str(&raw).map_err(|err| format!("parse server config JSON: {err}"))?;

    if !protocols.is_empty() {
        let selected: BTreeSet<&str> = protocols.iter().map(|p| p.as_str()).collect();
        let inbounds = config
            .get_mut("inbounds")
            .and_then(serde_json::Value::as_array_mut)
            .ok_or_else(|| "server config is missing an `inbounds` array".to_string())?;
        for (idx, entry) in inbounds.iter().enumerate() {
            if entry
                .get("type")
                .and_then(serde_json::Value::as_str)
                .is_none()
            {
                return Err(format!(
                    "server config inbound[{idx}] is missing a string `type` field"
                ));
            }
        }
        inbounds.retain(|entry| {
            entry
                .get("type")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|t| selected.contains(t))
        });
        let present: BTreeSet<&str> = inbounds
            .iter()
            .filter_map(|entry| entry.get("type").and_then(serde_json::Value::as_str))
            .collect();
        let missing: Vec<&str> = selected.difference(&present).copied().collect();
        if !missing.is_empty() {
            return Err(format!(
                "Selected protocol missing from server config: {}",
                missing.join(", ")
            ));
        }
    }

    let bytes = serde_json::to_vec(&config)
        .map_err(|err| format!("serialize filtered server config: {err}"))?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(output_path)
            .map_err(|err| format!("create {}: {err}", output_path.display()))?;
        file.write_all(&bytes)
            .map_err(|err| format!("write {}: {err}", output_path.display()))?;
        file.sync_all()
            .map_err(|err| format!("fsync {}: {err}", output_path.display()))?;
        fs::set_permissions(output_path, fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("chmod 0600 {}: {err}", output_path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output_path)
            .map_err(|err| format!("create {}: {err}", output_path.display()))?;
        file.write_all(&bytes)
            .map_err(|err| format!("write {}: {err}", output_path.display()))
    }
}
