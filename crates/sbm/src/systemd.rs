//! Hardened systemd unit templates preserving strict privilege separation:
//! - `sbm.service`: unprivileged `sbm`, 100% read-only HTTP + SQLite WAL writer.
//! - `sbm-sync.path` & `sbm-sync.service`: root-only trigger unit running `sbm sync`.
//! - `certbot-renew.service` & `certbot-renew.timer`: automated TLS certificate renewal.

use std::path::Path;

use crate::config::{DEFAULT_CONFIG_PATHS, DEFAULT_STATE_DIR, SERVICE_USER};

/// Legacy 1.x systemd units retired automatically during 2.0 provisioning & deployment.
pub const LEGACY_V1_UNITS: &[&str] = &[
    "sing-box-manager-control-plane.service",
    "sing-box-manager-sync.path",
    "sing-box-manager-sync.service",
    "sing-box-manager-traffic-stats.timer",
    "sing-box-manager-traffic-stats.service",
    "sing-box-manager-traffic-stream.service",
];

/// Rendered hardened systemd unit files for a single VPS deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedSystemdUnits {
    pub sbm_service: String,
    pub sync_path: String,
    pub sync_service: String,
    pub certbot_renew_service: String,
    pub certbot_renew_timer: String,
}

/// Parameters controlling unit file paths.
#[derive(Debug, Clone)]
pub struct UnitRenderParams {
    pub binary_path: String,
    pub config_path: String,
    pub working_directory: String,
    pub state_dir: String,
    pub trigger_path: String,
    pub service_user: String,
    pub extra_read_write_paths: Vec<String>,
}

impl Default for UnitRenderParams {
    fn default() -> Self {
        Self {
            binary_path: "/usr/local/bin/sbm".to_string(),
            config_path: DEFAULT_CONFIG_PATHS[0].to_string(),
            working_directory: "/opt/sing-box-manager".to_string(),
            state_dir: DEFAULT_STATE_DIR.to_string(),
            trigger_path: format!("{DEFAULT_STATE_DIR}/node-sync.trigger"),
            service_user: SERVICE_USER.to_string(),
            extra_read_write_paths: Vec::new(),
        }
    }
}

impl UnitRenderParams {
    /// Compute `UnitRenderParams` for a VPS deployment at `remote_root` and `database_path`.
    pub fn for_deployment(remote_root: &str, database_path: &Path) -> Self {
        let root = remote_root.trim_end_matches('/');
        let config_path = format!("{root}/config/inventory/runtime.yaml");
        let resolved_db = if database_path.is_absolute() {
            database_path.to_path_buf()
        } else {
            Path::new(root).join(database_path)
        };
        let mut extra_rw = Vec::new();
        if let Some(parent) = resolved_db.parent() {
            let parent_str = parent.to_string_lossy().trim_end_matches('/').to_string();
            if !parent_str.is_empty() && parent_str != DEFAULT_STATE_DIR {
                extra_rw.push(parent_str);
            }
        }
        Self {
            binary_path: "/usr/local/bin/sbm".to_string(),
            config_path,
            working_directory: root.to_string(),
            state_dir: DEFAULT_STATE_DIR.to_string(),
            trigger_path: format!("{DEFAULT_STATE_DIR}/node-sync.trigger"),
            service_user: SERVICE_USER.to_string(),
            extra_read_write_paths: extra_rw,
        }
    }
}

fn systemd_quote_value(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| (c as u32) >= 32 && (c as u32) != 127)
        .collect();
    if cleaned
        .chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\\')
    {
        let escaped = cleaned.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        cleaned
    }
}

/// Render hardened `sbm.service`, `sbm-sync.path`, `sbm-sync.service`,
/// `certbot-renew.service`, and `certbot-renew.timer`.
pub fn render_systemd_units(params: &UnitRenderParams) -> RenderedSystemdUnits {
    let mut rw_paths = vec![systemd_quote_value(&params.state_dir)];
    for extra in &params.extra_read_write_paths {
        let quoted = systemd_quote_value(extra);
        if !quoted.is_empty() && !rw_paths.contains(&quoted) {
            rw_paths.push(quoted);
        }
    }
    let rw_joined = rw_paths.join(" ");
    let user = systemd_quote_value(&params.service_user);
    let workdir = systemd_quote_value(&params.working_directory);
    let bin = systemd_quote_value(&params.binary_path);
    let cfg = systemd_quote_value(&params.config_path);
    let trigger = systemd_quote_value(&params.trigger_path);

    let sbm_service = format!(
        r#"[Unit]
Description=sing-box-manager read-only portal and stream collector
After=network-online.target sing-box.service
Wants=network-online.target

[Service]
Type=simple
User={user}
Group={user}
WorkingDirectory={workdir}
StateDirectory=sing-box-manager
StateDirectoryMode=0750
ExecStart={bin} --config {cfg} serve
Restart=on-failure
RestartSec=3s
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths={rw_paths}
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
"#,
        user = user,
        workdir = workdir,
        bin = bin,
        cfg = cfg,
        rw_paths = rw_joined,
    );

    let sync_path = format!(
        r#"[Unit]
Description=Watch sing-box-manager node sync trigger

[Path]
PathChanged={trigger}
Unit=sbm-sync.service

[Install]
WantedBy=multi-user.target
"#,
        trigger = trigger,
    );

    let sync_service = format!(
        r#"[Unit]
Description=Synchronize sing-box server configuration from sbm.db
After=network-online.target

[Service]
Type=oneshot
User=root
WorkingDirectory={workdir}
ExecStart={bin} --config {cfg} sync
UMask=0077
ProtectHome=true
PrivateTmp=true
ProtectKernelModules=true
ProtectControlGroups=true
"#,
        workdir = workdir,
        bin = bin,
        cfg = cfg,
    );

    let certbot_renew_service = r#"[Unit]
Description=Renew TLS certificates for sing-box-manager
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/env certbot renew --quiet --deploy-hook "systemctl reload nginx && systemctl try-restart sing-box.service"
"#
    .to_string();

    let certbot_renew_timer = r#"[Unit]
Description=Run certbot certificate renewal twice daily

[Timer]
OnCalendar=*-*-* 00,12:00:00
RandomizedDelaySec=43200
Persistent=true

[Install]
WantedBy=timers.target
"#
    .to_string();

    RenderedSystemdUnits {
        sbm_service,
        sync_path,
        sync_service,
        certbot_renew_service,
        certbot_renew_timer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_preserve_strict_privilege_separation() {
        let units = render_systemd_units(&UnitRenderParams::default());
        assert!(units.sbm_service.contains("User=sbm"));
        assert!(
            units
                .sbm_service
                .contains("WorkingDirectory=/opt/sing-box-manager")
        );
        assert!(
            units
                .sbm_service
                .contains("StateDirectory=sing-box-manager")
        );
        assert!(units.sbm_service.contains("NoNewPrivileges=true"));
        assert!(units.sbm_service.contains("ProtectSystem=strict"));
        assert!(
            units
                .sbm_service
                .contains("ReadWritePaths=/var/lib/sing-box-manager")
        );
        assert!(!units.sbm_service.contains("/usr/local/etc/sing-box"));
        assert!(
            units
                .sync_path
                .contains("PathChanged=/var/lib/sing-box-manager/node-sync.trigger")
        );
        assert!(units.sync_service.contains("User=root"));
        assert!(units.sync_service.contains(
            "ExecStart=/usr/local/bin/sbm --config /opt/sing-box-manager/config/inventory/runtime.yaml sync"
        ));
        assert!(units.certbot_renew_service.contains("certbot renew"));
        assert!(units.certbot_renew_timer.contains("WantedBy=timers.target"));
    }

    #[test]
    fn deployment_params_include_custom_relative_database_parent_in_read_write_paths() {
        let params =
            UnitRenderParams::for_deployment("/opt/sing-box-manager", Path::new("data/sbm.db"));
        let units = render_systemd_units(&params);
        assert!(
            units
                .sbm_service
                .contains("ReadWritePaths=/var/lib/sing-box-manager /opt/sing-box-manager/data")
        );
    }
}
