//! Hardened systemd unit templates preserving strict privilege separation:
//! - `sing-box.service`: proxy dataplane (`CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH`).
//! - `sbm.service`: unprivileged `sbm` (`CAP_NET_BIND_SERVICE` only), built-in pure-Rust
//!   TLS 1.3 / HTTP/2 + ACME renewal, 100% read-only `GET` portal, and SQLite WAL writer.
//! - `sbm-sync.path` and `sbm-sync.timer` trigger the same root reconciliation service.

use std::path::Path;

use crate::config::{
    DEFAULT_CONFIG_PATHS, DEFAULT_SERVER_CONFIG_PATH, DEFAULT_SING_BOX_BINARY, DEFAULT_STATE_DIR,
    SERVICE_USER,
};

pub const DEFAULT_SING_BOX_STATE_DIR: &str = "/var/lib/sing-box";

/// Rendered hardened systemd unit files for a VPS deployment (4 units total; zero Nginx/Certbot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedSystemdUnits {
    pub sing_box_service: String,
    pub sbm_service: String,
    pub sync_path: String,
    pub sync_service: String,
    pub sync_timer: String,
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

pub fn render_edge_systemd_units(runtime: &str) -> [(&'static str, String); 3] {
    let cfg = systemd_quote_value(runtime);
    [
        (
            "sing-box.service",
            render_sing_box_unit(
                DEFAULT_SING_BOX_BINARY,
                DEFAULT_SING_BOX_STATE_DIR,
                DEFAULT_SERVER_CONFIG_PATH,
            ),
        ),
        (
            "sbm-tls.service",
            format!(
                r#"[Unit]
Description=Ensure edge TLS certificates
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=sbm
Group=sbm
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/sing-box-manager/tls
TimeoutStartSec=180s
NoNewPrivileges=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UMask=0077
ExecStart=/usr/local/bin/sbm --config {cfg} tls ensure --local --no-sync
ExecStartPost=+/usr/local/bin/sbm --config {cfg} _reconcile-edge-tls
"#
            ),
        ),
        (
            "sbm-tls.timer",
            r#"[Unit]
Description=Renew edge TLS certificates twice daily

[Timer]
OnCalendar=*-*-* 00,12:00:00
RandomizedDelaySec=15m
Persistent=true
Unit=sbm-tls.service

[Install]
WantedBy=timers.target
"#
            .into(),
        ),
    ]
}

/// Render the standalone `sing-box.service` systemd unit.
pub fn render_sing_box_unit(sing_box_binary: &str, state_dir: &str, config_path: &str) -> String {
    let bin = systemd_quote_value(sing_box_binary);
    let state = systemd_quote_value(state_dir);
    let cfg = systemd_quote_value(config_path);
    format!(
        r#"[Unit]
Description=sing-box node service
Documentation=https://sing-box.sagernet.org
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
StateDirectory=sing-box
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH
ExecStartPre={bin} check -D {state} -c {cfg}
ExecStart={bin} run -D {state} -c {cfg}
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
"#
    )
}

/// Render both services and the path, timer and oneshot reconciliation units.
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
Description=sing-box-manager read-only HTTPS portal, ACME manager, and stream collector
After=network-online.target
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
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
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
TimeoutStartSec=120s
User=root
WorkingDirectory={workdir}
ExecStart={bin} --config {cfg} sync --reconcile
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

    let sing_box_service = render_sing_box_unit(
        DEFAULT_SING_BOX_BINARY,
        DEFAULT_SING_BOX_STATE_DIR,
        DEFAULT_SERVER_CONFIG_PATH,
    );

    RenderedSystemdUnits {
        sing_box_service,
        sbm_service,
        sync_path,
        sync_service,
        sync_timer: "[Unit]
Description=Reconcile portal admission and certificates

[Timer]
OnBootSec=60s
OnUnitActiveSec=60s
AccuracySec=1s
Unit=sbm-sync.service

[Install]
WantedBy=timers.target
"
        .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_preserve_strict_privilege_separation() {
        let units = render_systemd_units(&UnitRenderParams::default());
        assert!(units.sing_box_service.contains(
            "ExecStart=/usr/local/bin/sing-box run -D /var/lib/sing-box -c /usr/local/etc/sing-box/config.json"
        ));
        assert!(
            units
                .sing_box_service
                .contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH")
        );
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
        assert!(
            units
                .sbm_service
                .contains("AmbientCapabilities=CAP_NET_BIND_SERVICE")
        );
        assert!(
            units
                .sbm_service
                .contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE")
        );
        assert!(
            !units
                .sbm_service
                .contains("After=network-online.target sing-box.service")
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
        assert!(units.sync_service.contains("sync --reconcile\nUMask=0077"));
        assert!(
            units.sync_timer.contains(
                "OnBootSec=60s\nOnUnitActiveSec=60s\nAccuracySec=1s\nUnit=sbm-sync.service"
            )
        );
        assert!(!units.sbm_service.contains("/var/lib/sbm-reconcile"));
        assert!(units.sync_service.contains(
            "ExecStart=/usr/local/bin/sbm --config /opt/sing-box-manager/config/inventory/runtime.yaml sync"
        ));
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
