//! Consolidated 3-file typed client storage (`config.toml`, `credentials.json`, `state.json`)
//! plus deterministic `sing-box` config synthesis via `sbm-config` (zero JSON patching).

use std::fs;
use std::path::PathBuf;

use sbm_config::{
    BrutalBandwidth, ClashApiConfig, LocalClientOptions, LocalProxyAuth, SingBoxConfig,
    synthesize_desktop_mixed, synthesize_desktop_tun,
};
use sbm_model::{
    ClientOs, EnvelopeV2, MAX_BRUTAL_MBPS, Protocol, RouteStrategy, Secret, UsageV2,
    serialize_wire_secret,
};
use serde::{Deserialize, Serialize};

use crate::paths::{Layout, write_file_atomic};

/// Default local mixed HTTP/SOCKS5 listen port.
pub const DEFAULT_LISTEN_PORT: u16 = 1080;

/// Default username for local proxy authentication on shared hosts.
pub const DEFAULT_LOCAL_PROXY_USERNAME: &str = "sbc";

/// Default refresh schedule interval (6 hours).
pub const DEFAULT_REFRESH_INTERVAL_SECS: u64 = 6 * 3600;

/// Default upgrade check interval (24 hours).
pub const DEFAULT_UPGRADE_INTERVAL_SECS: u64 = 24 * 3600;

/// Single-axis capture mode (`Off <-> Proxy <-> Tun`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureMode {
    #[default]
    Off,
    Proxy,
    Tun,
}

impl CaptureMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Proxy => "proxy",
            Self::Tun => "tun",
        }
    }
}

/// Local proxy authentication policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    #[default]
    Auto,
    On,
    Off,
}

/// TUI color theme selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThemeSetting {
    #[default]
    Auto,
    RosePineMain,
    RosePineDawn,
}

/// Built-in supervisor upgrade schedule policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpgradeMode {
    Off,
    #[default]
    Check,
    Auto,
}

/// Saved scopes applied when `CaptureMode::Proxy` is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyScopes {
    #[serde(default = "default_true")]
    pub shell: bool,
    #[serde(default)]
    pub desktop: bool,
    #[serde(default)]
    pub docker: bool,
}

impl Default for ProxyScopes {
    fn default() -> Self {
        Self {
            shell: true,
            desktop: false,
            docker: false,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Machine-local Hysteria2 Brutal bandwidth override (Mbps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrutalOverride {
    pub up_mbps: u32,
    pub down_mbps: u32,
}

impl BrutalOverride {
    pub fn validate(self) -> Result<(), String> {
        if self.up_mbps < 1
            || self.up_mbps > MAX_BRUTAL_MBPS
            || self.down_mbps < 1
            || self.down_mbps > MAX_BRUTAL_MBPS
        {
            return Err(format!(
                "Hysteria2 Brutal bandwidth must be between 1 and {MAX_BRUTAL_MBPS} Mbps"
            ));
        }
        Ok(())
    }

    pub fn to_config_bandwidth(self) -> BrutalBandwidth {
        BrutalBandwidth {
            up_mbps: self.up_mbps,
            down_mbps: self.down_mbps,
        }
    }
}

/// In-process `sbc run` maintenance schedule settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceSchedules {
    #[serde(default = "default_true")]
    pub refresh_enabled: bool,
    #[serde(default = "default_refresh_secs")]
    pub refresh_interval_secs: u64,
    #[serde(default)]
    pub upgrade_mode: UpgradeMode,
    #[serde(default = "default_upgrade_secs")]
    pub upgrade_interval_secs: u64,
}

impl Default for MaintenanceSchedules {
    fn default() -> Self {
        Self {
            refresh_enabled: true,
            refresh_interval_secs: DEFAULT_REFRESH_INTERVAL_SECS,
            upgrade_mode: UpgradeMode::Check,
            upgrade_interval_secs: DEFAULT_UPGRADE_INTERVAL_SECS,
        }
    }
}

const fn default_refresh_secs() -> u64 {
    DEFAULT_REFRESH_INTERVAL_SECS
}

const fn default_upgrade_secs() -> u64 {
    DEFAULT_UPGRADE_INTERVAL_SECS
}

const fn default_listen_port() -> u16 {
    DEFAULT_LISTEN_PORT
}

const fn default_config_version() -> u32 {
    2
}

const fn default_route() -> RouteStrategy {
    RouteStrategy::DEFAULT
}

/// Typed user preferences stored in `<config>/config.toml` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientConfig {
    #[serde(default = "default_config_version")]
    pub version: u32,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub auth_mode: AuthMode,
    #[serde(default)]
    pub capture_mode: CaptureMode,
    #[serde(default)]
    pub proxy_scopes: ProxyScopes,
    #[serde(default = "default_route")]
    pub active_route: RouteStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_protocol: Option<Protocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brutal_override: Option<BrutalOverride>,
    #[serde(default)]
    pub theme: ThemeSetting,
    #[serde(default)]
    pub schedules: MaintenanceSchedules,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            version: 2,
            listen_port: DEFAULT_LISTEN_PORT,
            auth_mode: AuthMode::Auto,
            capture_mode: CaptureMode::Off,
            proxy_scopes: ProxyScopes::default(),
            active_route: RouteStrategy::DEFAULT,
            active_protocol: None,
            brutal_override: None,
            theme: ThemeSetting::Auto,
            schedules: MaintenanceSchedules::default(),
        }
    }
}

impl ClientConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.listen_port < 1024 {
            return Err(format!(
                "listen_port must be between 1024 and 65535 (got {})",
                self.listen_port
            ));
        }
        if let Some(brutal) = self.brutal_override {
            brutal.validate()?;
        }
        if self.schedules.refresh_enabled && self.schedules.refresh_interval_secs < 60 {
            return Err("refresh_interval_secs must be at least 60 seconds".to_string());
        }
        if self.schedules.upgrade_mode != UpgradeMode::Off
            && self.schedules.upgrade_interval_secs < 300
        {
            return Err("upgrade_interval_secs must be at least 300 seconds".to_string());
        }
        Ok(())
    }
}

/// Stored local mixed-proxy basic auth credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredProxyAuth {
    pub username: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub password: Secret<String>,
}

impl StoredProxyAuth {
    pub fn to_config_auth(&self) -> LocalProxyAuth {
        LocalProxyAuth {
            username: self.username.clone(),
            password: self.password.clone(),
        }
    }
}

/// Typed secret store persisted in `<config>/credentials.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialsStore {
    #[serde(serialize_with = "serialize_wire_secret")]
    pub subscription_link: Secret<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_proxy_auth: Option<StoredProxyAuth>,
    #[serde(default)]
    pub clash_api_port: u16,
    #[serde(default, serialize_with = "serialize_wire_secret")]
    pub clash_api_secret: Secret<String>,
    #[serde(default, serialize_with = "serialize_wire_secret")]
    pub tun_api_secret: Secret<String>,
}

/// Pending binary upgrade notice recorded by `sbc run` background checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUpgrade {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbc_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sing_box_version: Option<String>,
    pub checked_at: String,
}

/// Active Linux TUN metadata persisted inside `<config>/state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveTunState {
    pub interface: String,
    pub api_port: u16,
    pub source_hash: String,
    pub ipv6_policy: String,
    pub since: String,
    #[serde(default)]
    pub tun_update_available: bool,
}

/// Typed client runtime state persisted in `<config>/state.json` (`0600`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClientState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<EnvelopeV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_sbc_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_sing_box_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_upgrade: Option<PendingUpgrade>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tun: Option<ActiveTunState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refresh_at: Option<String>,
}

/// Generate a cryptographically random lowercase hex secret of `num_bytes` random bytes.
pub fn random_hex_secret(num_bytes: usize) -> Result<Secret<String>, String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf).map_err(|err| format!("generate random secret: {err}"))?;
    let mut hex = String::with_capacity(num_bytes * 2);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(Secret::new(hex))
}

/// Typed storage accessor over a [`Layout`].
#[derive(Debug, Clone)]
pub struct ClientStorage {
    layout: Layout,
}

impl ClientStorage {
    pub fn new(layout: Layout) -> Self {
        Self { layout }
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Load `config.toml`, returning [`ClientConfig::default`] if absent.
    pub fn load_config(&self) -> Result<ClientConfig, String> {
        let path = self.layout.config_file();
        if !path.is_file() {
            return Ok(ClientConfig::default());
        }
        let text =
            fs::read_to_string(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
        let cfg: ClientConfig =
            toml::from_str(&text).map_err(|err| format!("parse {}: {err}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate and atomically write `config.toml` (`0600`).
    pub fn save_config(&self, cfg: &ClientConfig) -> Result<(), String> {
        cfg.validate()?;
        let body =
            toml::to_string_pretty(cfg).map_err(|err| format!("serialize config.toml: {err}"))?;
        write_file_atomic(&self.layout.config_file(), body.as_bytes(), 0o600)
    }

    /// Load `credentials.json`, returning `Ok(None)` when not yet installed.
    pub fn load_credentials(&self) -> Result<Option<CredentialsStore>, String> {
        let path = self.layout.credentials_file();
        if !path.is_file() {
            return Ok(None);
        }
        let data = fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
        let creds: CredentialsStore = serde_json::from_slice(&data)
            .map_err(|err| format!("parse {}: {err}", path.display()))?;
        Ok(Some(creds))
    }

    /// Atomically write `credentials.json` (`0600`).
    pub fn save_credentials(&self, creds: &CredentialsStore) -> Result<(), String> {
        let mut data = serde_json::to_vec_pretty(creds)
            .map_err(|err| format!("serialize credentials.json: {err}"))?;
        data.push(b'\n');
        write_file_atomic(&self.layout.credentials_file(), &data, 0o600)
    }

    /// Load `state.json`, returning [`ClientState::default`] if absent.
    pub fn load_state(&self) -> Result<ClientState, String> {
        let path = self.layout.state_file();
        if !path.is_file() {
            return Ok(ClientState::default());
        }
        let data = fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
        serde_json::from_slice(&data).map_err(|err| format!("parse {}: {err}", path.display()))
    }

    /// Atomically write `state.json` (`0600`).
    pub fn save_state(&self, state: &ClientState) -> Result<(), String> {
        let mut data = serde_json::to_vec_pretty(state)
            .map_err(|err| format!("serialize state.json: {err}"))?;
        data.push(b'\n');
        write_file_atomic(&self.layout.state_file(), &data, 0o600)
    }

    /// Deterministically synthesize a `sing-box` config from `(state.envelope, config, credentials)`.
    pub fn synthesize_config(
        &self,
        os: ClientOs,
        config: &ClientConfig,
        creds: &CredentialsStore,
        state: &ClientState,
        for_tun: bool,
        clash_port: Option<u16>,
    ) -> Result<SingBoxConfig, String> {
        let envelope = state
            .envelope
            .as_ref()
            .ok_or_else(|| "no cached subscription envelope in state.json".to_string())?;
        let api_port = clash_port.unwrap_or(creds.clash_api_port);
        let secret = if for_tun {
            &creds.tun_api_secret
        } else {
            &creds.clash_api_secret
        };
        let clash_api =
            (api_port > 0 && !secret.expose_secret().is_empty()).then(|| ClashApiConfig {
                external_controller: format!("127.0.0.1:{api_port}"),
                secret: secret.clone(),
            });

        let opts = LocalClientOptions {
            os: if for_tun { ClientOs::Linux } else { os },
            listen_port: config.listen_port,
            local_auth: creds
                .local_proxy_auth
                .as_ref()
                .map(StoredProxyAuth::to_config_auth),
            clash_api,
            active_route: Some(config.active_route),
            active_protocol: config.active_protocol,
            brutal_override: config
                .brutal_override
                .map(BrutalOverride::to_config_bandwidth),
        };

        if for_tun {
            synthesize_desktop_tun(envelope, &opts).map_err(|err| err.to_string())
        } else {
            synthesize_desktop_mixed(envelope, &opts).map_err(|err| err.to_string())
        }
    }

    /// Synthesize and atomically materialize `<data>/runtime/sing-box.json` (`0600`).
    pub fn materialize_runtime_config(
        &self,
        os: ClientOs,
        config: &ClientConfig,
        creds: &CredentialsStore,
        state: &ClientState,
    ) -> Result<PathBuf, String> {
        let rendered = self.synthesize_config(os, config, creds, state, false, None)?;
        let mut bytes = serde_json::to_vec_pretty(&rendered)
            .map_err(|err| format!("serialize runtime sing-box.json: {err}"))?;
        bytes.push(b'\n');
        let path = self.layout.runtime_config();
        write_file_atomic(&path, &bytes, 0o600)?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use std::env;

    use sbm_config::{default_rule_sets, direct_exceptions_from_host};
    use sbm_model::{
        AccountSummary, ENVELOPE_VERSION, NodeProtocols, NodeSpec, NodeTlsSpec, ReleasePointer,
        RoutingSpec, TrojanEndpoint,
    };

    use super::*;

    fn sample_envelope() -> EnvelopeV2 {
        EnvelopeV2 {
            version: ENVELOPE_VERSION,
            account: AccountSummary {
                username: "alice".to_string(),
            },
            release: ReleasePointer {
                build_id: "build-1".to_string(),
                manifest_sha256: "a".repeat(64),
                sbc_version: "2.0.0".to_string(),
                minimum_sbc_version: "2.0.0".to_string(),
                sing_box_version: "1.14.3".to_string(),
                minimum_sing_box_version: "1.14.0".to_string(),
            },
            routing: RoutingSpec {
                default_route: RouteStrategy::ChinaDirect,
                default_protocol: Protocol::Trojan,
                direct_exceptions: direct_exceptions_from_host("vpn.example.com", &[]),
                rule_sets: default_rule_sets(),
            },
            nodes: vec![NodeSpec {
                name: "vpn.example.com".to_string(),
                host: "vpn.example.com".to_string(),
                ip: "198.51.100.1".to_string(),
                tls: NodeTlsSpec {
                    enabled: true,
                    server_name: Some("vpn.example.com".to_string()),
                },
                protocols: NodeProtocols {
                    trojan: Some(TrojanEndpoint {
                        port: 8443,
                        password: Secret::from("trojan-pass"),
                    }),
                    ..NodeProtocols::default()
                },
            }],
        }
    }

    #[test]
    fn three_file_storage_round_trips_and_synthesizes_runtime_config() {
        let root = env::temp_dir().join(format!("sbc-storage-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let storage = ClientStorage::new(Layout::in_dir(&root));

        let cfg = ClientConfig {
            listen_port: 10808,
            capture_mode: CaptureMode::Proxy,
            active_route: RouteStrategy::AiOnly,
            brutal_override: Some(BrutalOverride {
                up_mbps: 50,
                down_mbps: 200,
            }),
            ..ClientConfig::default()
        };
        storage.save_config(&cfg).unwrap();
        assert_eq!(storage.load_config().unwrap(), cfg);

        let creds = CredentialsStore {
            subscription_link: Secret::from("https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w"),
            local_proxy_auth: Some(StoredProxyAuth {
                username: DEFAULT_LOCAL_PROXY_USERNAME.to_string(),
                password: Secret::from("local-secret"),
            }),
            clash_api_port: 19091,
            clash_api_secret: random_hex_secret(16).unwrap(),
            tun_api_secret: random_hex_secret(16).unwrap(),
        };
        assert!(!format!("{creds:?}").contains("Gs7Ne0JyRFlItsrdAAky8w"));
        assert!(!format!("{creds:?}").contains("local-secret"));
        storage.save_credentials(&creds).unwrap();
        assert_eq!(storage.load_credentials().unwrap(), Some(creds.clone()));

        let state = ClientState {
            envelope: Some(sample_envelope()),
            etag: Some("\"etag-1\"".to_string()),
            installed_sbc_version: Some("2.0.0".to_string()),
            installed_sing_box_version: Some("1.14.3".to_string()),
            ..ClientState::default()
        };
        storage.save_state(&state).unwrap();
        assert_eq!(storage.load_state().unwrap(), state);

        let runtime = storage
            .materialize_runtime_config(ClientOs::Linux, &cfg, &creds, &state)
            .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_slice(&fs::read(&runtime).unwrap()).unwrap();
        assert_eq!(parsed["inbounds"][0]["listen_port"], 10808);
        assert_eq!(
            parsed["experimental"]["clash_api"]["default_mode"],
            "ai-only"
        );
        assert_eq!(
            parsed["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:19091"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn config_rejects_privileged_port_and_invalid_brutal() {
        let mut cfg = ClientConfig {
            listen_port: 80,
            ..ClientConfig::default()
        };
        assert!(cfg.validate().is_err());

        cfg.listen_port = 1080;
        cfg.brutal_override = Some(BrutalOverride {
            up_mbps: 0,
            down_mbps: 100,
        });
        assert!(cfg.validate().is_err());
    }
}
