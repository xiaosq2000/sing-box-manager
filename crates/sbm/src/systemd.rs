//! Hardened systemd unit templates preserving strict privilege separation:
//! - `sbm.service`: unprivileged `sing-box-manager`, 100% read-only HTTP + SQLite WAL writer.
//! - `sbm-sync.path` & `sbm-sync.service`: root-only trigger unit running `sbm sync`.

use crate::config::{DEFAULT_CONFIG_PATHS, DEFAULT_STATE_DIR, SERVICE_USER};

/// Rendered hardened systemd unit files for a single VPS deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedSystemdUnits {
    pub sbm_service: String,
    pub sync_path: String,
    pub sync_service: String,
}

/// Parameters controlling unit file paths.
#[derive(Debug, Clone)]
pub struct UnitRenderParams {
    pub binary_path: String,
    pub config_path: String,
    pub state_dir: String,
    pub trigger_path: String,
    pub service_user: String,
}

impl Default for UnitRenderParams {
    fn default() -> Self {
        Self {
            binary_path: "/usr/local/bin/sbm".to_string(),
            config_path: DEFAULT_CONFIG_PATHS[0].to_string(),
            state_dir: DEFAULT_STATE_DIR.to_string(),
            trigger_path: format!("{DEFAULT_STATE_DIR}/node-sync.trigger"),
            service_user: SERVICE_USER.to_string(),
        }
    }
}

/// Render hardened `sbm.service`, `sbm-sync.path`, and `sbm-sync.service`.
pub fn render_systemd_units(params: &UnitRenderParams) -> RenderedSystemdUnits {
    let sbm_service = format!(
        r#"[Unit]
Description=sing-box-manager read-only portal and stream collector
After=network-online.target sing-box.service
Wants=network-online.target

[Service]
Type=simple
User={user}
Group={user}
ExecStart={bin} --config {cfg} serve
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths={state_dir}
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
        user = params.service_user,
        bin = params.binary_path,
        cfg = params.config_path,
        state_dir = params.state_dir,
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
        trigger = params.trigger_path,
    );

    let sync_service = format!(
        r#"[Unit]
Description=Synchronize sing-box server configuration from sbm.db
After=network-online.target

[Service]
Type=oneshot
User=root
ExecStart={bin} --config {cfg} sync
UMask=0077
ProtectHome=true
PrivateTmp=true
ProtectKernelModules=true
ProtectControlGroups=true
"#,
        bin = params.binary_path,
        cfg = params.config_path,
    );

    RenderedSystemdUnits {
        sbm_service,
        sync_path,
        sync_service,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_preserve_strict_privilege_separation() {
        let units = render_systemd_units(&UnitRenderParams::default());
        assert!(units.sbm_service.contains("User=sbm"));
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
    }
}
