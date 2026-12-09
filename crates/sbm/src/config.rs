//! Typed server & operator configuration loader compatible with `config/inventory/example.yaml`
//! plus vendor-neutral 2.0 billing/storage settings (KiwiVM removed).

use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use sbm_config::ServerTlsConfig;
use sbm_model::{Protocol, Secret};
use serde::Deserialize;

/// Default unprivileged Linux service user for `sbm.service` and SQLite WAL ownership.
pub const SERVICE_USER: &str = "sbm";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/sing-box-manager";
pub const DEFAULT_DB_PATH: &str = "/var/lib/sing-box-manager/sbm.db";
pub const DEFAULT_SYNC_TRIGGER_PATH: &str = "/var/lib/sing-box-manager/node-sync.trigger";
pub const DEFAULT_SERVER_CONFIG_PATH: &str = "/usr/local/etc/sing-box/config.json";
pub const DEFAULT_SING_BOX_BINARY: &str = "/usr/local/bin/sing-box";
pub const DEFAULT_SING_BOX_SERVICE: &str = "sing-box.service";
/// Default installed runtime config search order when `--config` and `SBM_CONFIG` are omitted.
pub const DEFAULT_CONFIG_PATHS: &[&str] = &[
    "/opt/sing-box-manager/config/inventory/runtime.yaml",
    "/etc/sing-box-manager/runtime.yaml",
];

#[derive(Debug, Clone, Deserialize)]
pub struct ServerSettings {
    #[serde(default = "default_sing_box_version")]
    pub sing_box_version: String,
    #[serde(default = "default_minimum_sbc_version")]
    pub minimum_sbc_version: String,
    #[serde(default = "default_protocol")]
    pub default_protocol: Protocol,
    #[serde(default = "default_releases_root")]
    pub releases_root: PathBuf,
    #[serde(default)]
    pub web: WebSettings,
    #[serde(default)]
    pub control_plane: ControlPlaneSettings,
    #[serde(default)]
    pub traffic_stats: TrafficStatsSettings,
    pub deployment: DeploymentSettings,
    #[serde(default)]
    pub hysteria2: Hysteria2Settings,
    #[serde(default)]
    pub snell: SnellSettings,
    #[serde(default)]
    pub database_path: PathBuf,
    #[serde(default = "default_sync_trigger")]
    pub sync_trigger_path: PathBuf,
    #[serde(default = "default_server_config_path")]
    pub server_config_path: PathBuf,
    #[serde(default = "default_sing_box_binary")]
    pub sing_box_binary: PathBuf,
    #[serde(default = "default_sing_box_service")]
    pub sing_box_service: String,
    #[serde(default)]
    pub install_script_dir: Option<PathBuf>,
}

fn default_sing_box_version() -> String {
    "1.14.3".to_string()
}

fn default_minimum_sbc_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

const fn default_protocol() -> Protocol {
    Protocol::Snell
}

fn default_releases_root() -> PathBuf {
    PathBuf::from("releases")
}

fn default_db_path() -> PathBuf {
    PathBuf::from(DEFAULT_DB_PATH)
}

fn default_sync_trigger() -> PathBuf {
    PathBuf::from(DEFAULT_SYNC_TRIGGER_PATH)
}

fn default_server_config_path() -> PathBuf {
    PathBuf::from(DEFAULT_SERVER_CONFIG_PATH)
}

fn default_sing_box_binary() -> PathBuf {
    PathBuf::from(DEFAULT_SING_BOX_BINARY)
}

fn default_sing_box_service() -> String {
    DEFAULT_SING_BOX_SERVICE.to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WebSettings {
    #[serde(default)]
    pub subscription_secret: Option<Secret<String>>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ControlPlaneSettings {
    #[serde(default = "default_cp_port")]
    pub port: u16,
    #[serde(default = "default_cp_host")]
    pub host: String,
}

impl Default for ControlPlaneSettings {
    fn default() -> Self {
        Self {
            port: default_cp_port(),
            host: default_cp_host(),
        }
    }
}

const fn default_cp_port() -> u16 {
    47071
}

fn default_cp_host() -> String {
    "127.0.0.1".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrafficStatsSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_timezone")]
    pub timezone: String,
    #[serde(default = "default_billing_day")]
    pub billing_day: u32,
    #[serde(default = "default_multiplier")]
    pub relay_multiplier: f64,
    #[serde(default)]
    pub plan_total_bytes: Option<u64>,
    #[serde(default = "default_connection_api_listen")]
    pub connection_api_listen: String,
    #[serde(default)]
    pub connection_api_secret: Secret<String>,
    #[serde(default)]
    pub record_domains: bool,
    #[serde(default)]
    pub show_user_domains: bool,
    #[serde(default = "default_domain_top_n")]
    pub domain_top_n: usize,
    #[serde(default)]
    pub database_path: Option<PathBuf>,
}

impl Default for TrafficStatsSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            timezone: default_timezone(),
            billing_day: default_billing_day(),
            relay_multiplier: default_multiplier(),
            plan_total_bytes: None,
            connection_api_listen: default_connection_api_listen(),
            connection_api_secret: Secret::from(""),
            record_domains: false,
            show_user_domains: false,
            domain_top_n: default_domain_top_n(),
            database_path: None,
        }
    }
}

const fn default_true() -> bool {
    true
}

fn default_timezone() -> String {
    "Asia/Shanghai".to_string()
}

const fn default_billing_day() -> u32 {
    1
}

const fn default_multiplier() -> f64 {
    1.0
}

fn default_connection_api_listen() -> String {
    "127.0.0.1:19090".to_string()
}

const fn default_domain_top_n() -> usize {
    50
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub key_path: Option<String>,
    #[serde(default)]
    pub certificate_path: Option<String>,
}

impl Default for TlsSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            server_name: None,
            key_path: None,
            certificate_path: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeploymentSettings {
    pub host: String,
    pub ip: String,
    #[serde(default)]
    pub direct_domain_suffixes: Vec<String>,
    #[serde(default = "default_trojan_port")]
    pub trojan_port: u16,
    #[serde(default = "default_hy2_port")]
    pub hysteria2_port: u16,
    #[serde(default)]
    pub hysteria2_port_range: Option<String>,
    #[serde(default = "default_naive_port")]
    pub naive_port: u16,
    #[serde(default)]
    pub snell_port: Option<u16>,
    #[serde(default)]
    pub tls: TlsSettings,
}

const fn default_trojan_port() -> u16 {
    8443
}

const fn default_hy2_port() -> u16 {
    58080
}

const fn default_naive_port() -> u16 {
    9443
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Hysteria2Settings {
    #[serde(default)]
    pub obfs_password: Secret<String>,
    #[serde(default)]
    pub up_mbps: Option<u32>,
    #[serde(default)]
    pub down_mbps: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SnellSettings {
    #[serde(default)]
    pub psk: Option<Secret<String>>,
}

impl ServerSettings {
    /// Resolve the runtime config path from `--config`, `SBM_CONFIG`, or installed defaults.
    pub fn resolve_config_path(path: Option<&Path>) -> Result<PathBuf, String> {
        if let Some(p) = path {
            return Ok(p.to_path_buf());
        }
        if let Ok(env_path) = env::var("SBM_CONFIG")
            && !env_path.trim().is_empty()
        {
            return Ok(PathBuf::from(env_path));
        }
        for candidate in DEFAULT_CONFIG_PATHS {
            let p = Path::new(candidate);
            if p.is_file() {
                return Ok(p.to_path_buf());
            }
        }
        Err(format!(
            "missing --config path, SBM_CONFIG env var, or default config ({})",
            DEFAULT_CONFIG_PATHS.join(", ")
        ))
    }

    /// Load settings from a plaintext YAML file (or `SBM_CONFIG` / default installed path).
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let resolved = Self::resolve_config_path(path)?;
        let raw = fs::read_to_string(&resolved)
            .map_err(|err| format!("read config {}: {err}", resolved.display()))?;
        let mut settings: Self = serde_yaml_ng::from_str(&raw)
            .map_err(|err| format!("parse YAML {}: {err}", resolved.display()))?;
        settings.validate()?;
        Ok(settings)
    }

    pub fn validate(&mut self) -> Result<(), String> {
        // Resolve database_path consistently across top-level and `traffic_stats.database_path`.
        if self.database_path.as_os_str().is_empty() {
            self.database_path = self
                .traffic_stats
                .database_path
                .clone()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(default_db_path);
        }
        if !is_loopback_host(&self.control_plane.host) {
            return Err(format!(
                "control_plane.host must be a loopback address (got '{}'); terminate public TLS in nginx",
                self.control_plane.host
            ));
        }
        if !(1..=31).contains(&self.traffic_stats.billing_day) {
            return Err("traffic_stats.billing_day must be between 1 and 31".to_string());
        }
        if !self.traffic_stats.relay_multiplier.is_finite()
            || self.traffic_stats.relay_multiplier <= 0.0
        {
            return Err("traffic_stats.relay_multiplier must be positive".to_string());
        }
        if self.traffic_stats.enabled {
            let (api_host, _) = self.connection_api_host_port()?;
            if !is_loopback_host(&api_host)
                && self
                    .traffic_stats
                    .connection_api_secret
                    .expose_secret()
                    .trim()
                    .is_empty()
            {
                return Err(format!(
                    "traffic_stats.connection_api_secret is required when connection_api_listen ({}) is not loopback",
                    self.traffic_stats.connection_api_listen
                ));
            }
        }
        if self.deployment.tls.server_name.is_none() && self.deployment.tls.enabled {
            self.deployment.tls.server_name = Some(self.deployment.host.clone());
        }
        let _: chrono_tz::Tz = self
            .traffic_stats
            .timezone
            .parse()
            .map_err(|_| format!("invalid IANA timezone: {}", self.traffic_stats.timezone))?;
        Ok(())
    }

    /// Parse `connection_api_listen` (`host:port`) into `(host, port)`.
    pub fn connection_api_host_port(&self) -> Result<(String, u16), String> {
        split_host_port(&self.traffic_stats.connection_api_listen)
    }

    /// Build `ServerTlsConfig` for `sbm-config`.
    pub fn server_tls(&self) -> ServerTlsConfig {
        ServerTlsConfig {
            enabled: self.deployment.tls.enabled,
            server_name: self.deployment.tls.server_name.clone(),
            key_path: self.deployment.tls.key_path.clone(),
            certificate_path: self.deployment.tls.certificate_path.clone(),
        }
    }

    /// Subscription HMAC secret if configured (falls back to `SBM_SUBSCRIPTION_SECRET`).
    pub fn subscription_secret(&self) -> Option<String> {
        self.web
            .subscription_secret
            .as_ref()
            .map(|s| s.expose_secret().clone())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                env::var("SBM_SUBSCRIPTION_SECRET")
                    .ok()
                    .filter(|s| !s.is_empty())
            })
    }
}

/// Return true if `host` is a loopback address (`localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Split `host:port` (including bracketed IPv6 `[::1]:19090`).
pub fn split_host_port(addr: &str) -> Result<(String, u16), String> {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once("]:")
            .ok_or_else(|| format!("invalid bracketed address: {addr}"))?;
        let port: u16 = after
            .parse()
            .map_err(|_| format!("invalid port in address: {addr}"))?;
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| format!("missing port in address: {addr}"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in address: {addr}"))?;
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_public_example_inventory_yaml() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf();
        let settings = ServerSettings::load(Some(&root.join("config/inventory/example.yaml")))
            .expect("load example.yaml");
        assert_eq!(settings.sing_box_version, "1.14.3");
        assert_eq!(settings.default_protocol, Protocol::Snell);
        assert_eq!(settings.deployment.host, "vpn.example.com");
        assert_eq!(settings.deployment.trojan_port, 8443);
        assert_eq!(
            settings.connection_api_host_port().expect("host port"),
            ("127.0.0.1".to_string(), 19090)
        );
    }

    #[test]
    fn validates_loopback_portal_bind_api_secret_and_traffic_database_path() {
        let yaml = r#"
sing_box_version: 1.14.3
default_protocol: trojan
control_plane:
  host: 127.0.0.1
  port: 47071
traffic_stats:
  enabled: true
  database_path: /custom/state/sbm.db
  connection_api_listen: 127.0.0.1:19090
deployment:
  host: vpn.example.com
  ip: 198.51.100.1
  tls:
    enabled: false
"#;
        let mut parsed: ServerSettings = serde_yaml_ng::from_str(yaml).expect("parse yaml");
        parsed.validate().expect("valid loopback settings");
        assert_eq!(parsed.database_path, PathBuf::from("/custom/state/sbm.db"));

        // Reject public portal bind
        let mut bad_bind = parsed.clone();
        bad_bind.control_plane.host = "0.0.0.0".to_string();
        assert!(bad_bind.validate().is_err());

        // Reject off-loopback connection_api_listen with empty secret
        let mut bad_api = parsed.clone();
        bad_api.traffic_stats.connection_api_listen = "0.0.0.0:19090".to_string();
        bad_api.traffic_stats.connection_api_secret = Secret::from("");
        assert!(bad_api.validate().is_err());

        // Accept off-loopback connection_api_listen once secret is configured
        bad_api.traffic_stats.connection_api_secret = Secret::from("strong-secret");
        assert!(bad_api.validate().is_ok());
    }
}
