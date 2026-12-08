//! Transactional node config synchronization (`sbm sync`) and trigger file writer.

use std::fs;
use std::path::Path;
use std::process::Command;

use chrono::Utc;
use sbm_config::{ServerApiServiceConfig, ServerConfigInput, synthesize_server};

use crate::config::ServerSettings;
use crate::store::Store;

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

/// Build the full `ServerConfigInput` from settings + SQLite roster.
pub fn build_server_input(
    settings: &ServerSettings,
    store: &Store,
) -> Result<ServerConfigInput, String> {
    let snell_enabled = settings.deployment.snell_port.is_some()
        && settings
            .snell
            .psk
            .as_ref()
            .is_some_and(|p| !p.expose_secret().is_empty());
    let roster = store.build_server_roster(snell_enabled)?;
    let api_service = if settings.traffic_stats.enabled {
        let (listen, listen_port) = settings.connection_api_host_port()?;
        Some(ServerApiServiceConfig {
            listen,
            listen_port,
            secret: settings.traffic_stats.connection_api_secret.clone(),
        })
    } else {
        None
    };

    Ok(ServerConfigInput {
        trojan_port: settings.deployment.trojan_port,
        hysteria2_port: settings.deployment.hysteria2_port,
        naive_port: settings.deployment.naive_port,
        snell_port: settings.deployment.snell_port,
        tls: settings.server_tls(),
        hysteria2_obfs_password: settings.hysteria2.obfs_password.clone(),
        snell_psk: settings.snell.psk.clone(),
        roster,
        api_service,
    })
}

/// Options controlling [`sync_node`].
#[derive(Debug, Clone)]
pub struct SyncOptions<'a> {
    pub output_path: &'a Path,
    pub sing_box_binary: &'a Path,
    pub systemd_service: &'a str,
    pub dry_run: bool,
    pub reload_service: bool,
}

/// Synthesize server config, validate via `sing-box check`, atomically swap with mode `0600`,
/// and optionally reload `sing-box.service`.
pub fn sync_node(
    settings: &ServerSettings,
    store: &Store,
    opts: &SyncOptions<'_>,
) -> Result<String, String> {
    let input = build_server_input(settings, store)?;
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

    let staged = parent.join(format!(".sbm-sync-{}.json.tmp", std::process::id()));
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

    fs::rename(&staged, opts.output_path).map_err(|err| {
        let _ = fs::remove_file(&staged);
        format!("atomically replace {}: {err}", opts.output_path.display())
    })?;

    if opts.reload_service {
        let reload = Command::new("systemctl")
            .args(["reload-or-restart", opts.systemd_service])
            .status()
            .map_err(|err| format!("run systemctl reload-or-restart: {err}"))?;
        if !reload.success() {
            return Err(format!(
                "systemctl reload-or-restart {} failed with status {reload}",
                opts.systemd_service
            ));
        }
    }

    Ok(rendered)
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
