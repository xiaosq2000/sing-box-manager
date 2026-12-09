//! Typed server & operator configuration loader with SOPS/age decryption, `.env` loading,
//! strict schema & retired-1.x validation, and remote `runtime.yaml` derivation.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use sbm_config::ServerTlsConfig;
use sbm_crypto::decode_key_b64;
use sbm_model::{Protocol, Secret};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};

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

const RETIRED_TOP_LEVEL_KEYS: &[&str] = &["vps_info"];
const RETIRED_CONTROL_PLANE_KEYS: &[&str] = &[
    "database_name",
    "database_user",
    "database_host",
    "database_socket_dir",
    "database_port",
    "secret_key",
    "debug",
];
const RETIRED_TRAFFIC_STATS_KEYS: &[&str] = &["api_listen"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    #[serde(default = "default_sing_box_version")]
    pub sing_box_version: String,
    #[serde(default = "default_minimum_sbc_version")]
    pub minimum_sbc_version: String,
    #[serde(default = "default_protocol")]
    pub default_protocol: Protocol,
    #[serde(default = "default_config_root")]
    pub config_root: PathBuf,
    #[serde(default = "default_releases_root")]
    pub releases_root: PathBuf,
    #[serde(default = "default_upstream_cache_root")]
    pub upstream_cache_root: PathBuf,
    #[serde(default)]
    pub client_signing_key: Option<Secret<String>>,
    #[serde(default)]
    pub web: WebSettings,
    #[serde(default)]
    pub control_plane: ControlPlaneSettings,
    #[serde(default)]
    pub client_upgrade: ClientUpgradeSettings,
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
    #[serde(skip)]
    pub config_path: Option<PathBuf>,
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

fn default_config_root() -> PathBuf {
    PathBuf::from("config")
}

fn default_releases_root() -> PathBuf {
    PathBuf::from("releases")
}

fn default_upstream_cache_root() -> PathBuf {
    PathBuf::from(".cache/sing-box-manager/upstream")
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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSettings {
    #[serde(default)]
    pub subscription_secret: Option<Secret<String>>,
    #[serde(default = "default_allowed_hosts")]
    pub allowed_hosts: Vec<String>,
}

impl Default for WebSettings {
    fn default() -> Self {
        Self {
            subscription_secret: None,
            allowed_hosts: default_allowed_hosts(),
        }
    }
}

fn default_allowed_hosts() -> Vec<String> {
    vec!["localhost".to_string(), "127.0.0.1".to_string()]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientUpgradeSettings {
    #[serde(default = "default_upgrade_policy")]
    pub policy: String,
    #[serde(default)]
    pub message: String,
}

impl Default for ClientUpgradeSettings {
    fn default() -> Self {
        Self {
            policy: default_upgrade_policy(),
            message: String::new(),
        }
    }
}

fn default_upgrade_policy() -> String {
    "suggested".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficStatsSettings {
    #[serde(default)]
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
            enabled: false,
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

fn default_timezone() -> String {
    "Asia/Shanghai".to_string()
}

const fn default_billing_day() -> u32 {
    1
}

const fn default_multiplier() -> f64 {
    2.0
}

fn default_connection_api_listen() -> String {
    "127.0.0.1:19090".to_string()
}

const fn default_domain_top_n() -> usize {
    50
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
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

const fn default_true() -> bool {
    true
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct Hysteria2Settings {
    #[serde(default)]
    pub obfs_password: Secret<String>,
    #[serde(default)]
    pub up_mbps: Option<u32>,
    #[serde(default)]
    pub down_mbps: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnellSettings {
    #[serde(default)]
    pub psk: Option<Secret<String>>,
}

/// Read repo-local `.env` key=value fallbacks without mutating process environment.
///
/// Exported shell environment variables always take precedence over values returned here.
pub fn load_local_env(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(raw) = fs::read_to_string(root.join(".env")) else {
        return map;
    };
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let stripped = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((key, value)) = stripped.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let val = parse_dotenv_value(value.trim(), &map);
        map.insert(key.to_string(), val);
    }
    map
}

fn parse_dotenv_value(raw: &str, existing: &BTreeMap<String, String>) -> String {
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        // Single-quoted values are literal (no variable expansion).
        return raw[1..raw.len() - 1].to_string();
    }
    let unquoted = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        inner
            .replace("\\n", "\n")
            .replace("\\r", "\r")
            .replace("\\t", "\t")
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else if let Some(idx) = raw.find(" #") {
        raw[..idx].trim_end().to_string()
    } else {
        raw.to_string()
    };
    expand_dotenv_vars(&unquoted, existing)
}

fn expand_dotenv_vars(input: &str, existing: &BTreeMap<String, String>) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(rel_end) = input[i + 2..].find('}') {
                    let var_name = &input[i + 2..i + 2 + rel_end];
                    if !var_name.is_empty()
                        && var_name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        if let Some(val) = resolve_env_var(var_name, existing) {
                            out.push_str(&val);
                        }
                        i += 2 + rel_end + 1;
                        continue;
                    }
                }
            } else if i + 1 < bytes.len()
                && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
            {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let var_name = &input[start..end];
                if let Some(val) = resolve_env_var(var_name, existing) {
                    out.push_str(&val);
                }
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Resolve an environment variable with shell environment taking strict precedence over `.env`.
pub fn resolve_env_var(name: &str, dotenv: &BTreeMap<String, String>) -> Option<String> {
    if let Ok(val) = env::var(name) {
        return Some(val);
    }
    dotenv.get(name).cloned()
}

/// Inject `.env` fallback variables into a child `Command` only when not already set in shell env.
pub fn apply_dotenv_to_command(cmd: &mut Command, dotenv: &BTreeMap<String, String>) {
    for (key, value) in dotenv {
        if env::var_os(key).is_none() {
            cmd.env(key, value);
        }
    }
}

/// Return true if `path` uses the SOPS encrypted YAML suffix (`.sops.yaml` or `.sops.yml`).
pub fn is_sops_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(".sops.yaml") || name.ends_with(".sops.yml"))
}

/// Decrypt a SOPS-encrypted YAML inventory using the `sops` CLI on `PATH`.
pub fn decrypt_sops_file(path: &Path, dotenv: &BTreeMap<String, String>) -> Result<String, String> {
    let mut cmd = Command::new("sops");
    cmd.args(["--decrypt"]).arg(path);
    apply_dotenv_to_command(&mut cmd, dotenv);
    let output = cmd.output().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            "sops is required to decrypt .sops.yaml inventories; install sops on PATH".to_string()
        } else {
            format!("run sops --decrypt {}: {err}", path.display())
        }
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr
            .lines()
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("decryption failed");
        return Err(format!(
            "sops --decrypt {} failed: {detail}",
            path.display()
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| format!("decrypted {} is not valid UTF-8", path.display()))
}

/// Discover the local repository/workspace root starting from `cwd` (walks ancestors looking for
/// `Cargo.toml` with `[workspace]`), falling back to `cwd`.
pub fn resolve_project_root() -> PathBuf {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    for ancestor in cwd.ancestors() {
        let cargo = ancestor.join("Cargo.toml");
        if cargo.is_file()
            && fs::read_to_string(&cargo)
                .map(|s| s.contains("[workspace]"))
                .unwrap_or(false)
        {
            return ancestor.to_path_buf();
        }
    }
    cwd
}

/// Generate `n_bytes` of cryptographically random lowercase hex.
pub fn generate_hex_secret(n_bytes: usize) -> Result<String, String> {
    let mut raw = vec![0u8; n_bytes];
    getrandom::getrandom(&mut raw).map_err(|err| format!("generate random secret: {err}"))?;
    let mut out = String::with_capacity(n_bytes * 2);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

impl ServerSettings {
    /// Resolve the runtime/inventory config path from `--config`, `SBM_CONFIG`, or installed defaults.
    pub fn resolve_config_path(path: Option<&Path>) -> Result<PathBuf, String> {
        if let Some(p) = path {
            return Ok(p.to_path_buf());
        }
        let dotenv = load_local_env(&resolve_project_root());
        if let Some(env_path) = resolve_env_var("SBM_CONFIG", &dotenv)
            && !env_path.trim().is_empty()
        {
            let p = PathBuf::from(env_path.trim());
            if p.is_relative() {
                let candidate = resolve_project_root().join(&p);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
            return Ok(p);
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

    /// Resolve operator inventory path strictly requiring `--config` or `SBM_CONFIG`
    /// (does not fall back to installed VPS `/opt/sing-box-manager/...`).
    pub fn resolve_operator_config_path(
        path: Option<&Path>,
        project_root: &Path,
        dotenv: &BTreeMap<String, String>,
    ) -> Result<PathBuf, String> {
        let raw = if let Some(p) = path {
            p.to_path_buf()
        } else if let Some(env_path) = resolve_env_var("SBM_CONFIG", dotenv)
            && !env_path.trim().is_empty()
        {
            PathBuf::from(env_path.trim())
        } else {
            return Err("missing --config path or SBM_CONFIG environment variable".to_string());
        };
        if raw.is_relative() {
            Ok(project_root.join(raw))
        } else {
            Ok(raw)
        }
    }

    /// Load settings from a plaintext or `.sops.yaml`/`.sops.yml` inventory file.
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let project_root = resolve_project_root();
        let dotenv = load_local_env(&project_root);
        let resolved = Self::resolve_config_path(path)?;
        Self::load_file_with_dotenv(&resolved, &dotenv)
    }

    /// Load settings for local operator commands (`release`, `gc`, `provision`, `deploy`).
    pub fn load_operator(
        path: Option<&Path>,
        project_root: &Path,
        dotenv: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let resolved = Self::resolve_operator_config_path(path, project_root, dotenv)?;
        Self::load_file_with_dotenv(&resolved, dotenv)
    }

    /// Load settings from a specific file, automatically running `sops --decrypt` for `.sops.yaml`/`.sops.yml`.
    pub fn load_file_with_dotenv(
        resolved: &Path,
        dotenv: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let raw = if is_sops_path(resolved) {
            decrypt_sops_file(resolved, dotenv)?
        } else {
            fs::read_to_string(resolved)
                .map_err(|err| format!("read config {}: {err}", resolved.display()))?
        };
        let display_name = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.yaml");
        Self::load_from_yaml_str(&raw, display_name, Some(resolved.to_path_buf()))
    }

    /// Parse and validate YAML inventory text without leaking raw decrypted content in error messages.
    pub fn load_from_yaml_str(
        raw: &str,
        source_name: &str,
        source_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let value: Value = serde_yaml_ng::from_str(raw).map_err(|err| {
            let loc = err
                .location()
                .map(|l| format!(" (line {}, column {})", l.line(), l.column()))
                .unwrap_or_default();
            format!("Invalid YAML syntax in {source_name}{loc}")
        })?;
        let Some(root_map) = value.as_mapping() else {
            return Err(format!(
                "Invalid YAML in {source_name}: top-level document must be a mapping"
            ));
        };

        check_retired_v1_keys(root_map)?;
        let default_protocol_explicit =
            root_map.contains_key(Value::String("default_protocol".into()));

        let mut settings: Self = serde_yaml_ng::from_value(value).map_err(|err| {
            let loc = err
                .location()
                .map(|l| format!(" (line {}, column {})", l.line(), l.column()))
                .unwrap_or_default();
            let sanitized = redact_serde_error_values(&err.to_string());
            format!("Invalid configuration in {source_name}{loc}: {sanitized}")
        })?;
        settings.config_path = source_path;

        // Smart default: omit `default_protocol` -> Snell when Snell is configured, else Trojan.
        if !default_protocol_explicit {
            let has_snell = settings
                .snell
                .psk
                .as_ref()
                .is_some_and(|p| !p.expose_secret().is_empty())
                || settings.deployment.snell_port.is_some();
            settings.default_protocol = if has_snell {
                Protocol::Snell
            } else {
                Protocol::Trojan
            };
        }

        settings.validate()?;
        Ok(settings)
    }

    pub fn validate(&mut self) -> Result<(), String> {
        self.sing_box_version = self.sing_box_version.trim().to_string();
        if self.sing_box_version.is_empty() {
            return Err("sing_box_version must not be empty".to_string());
        }
        if self.config_root.as_os_str().is_empty() {
            self.config_root = default_config_root();
        }
        if self.releases_root.as_os_str().is_empty() {
            self.releases_root = default_releases_root();
        }
        if self.upstream_cache_root.as_os_str().is_empty() {
            self.upstream_cache_root = default_upstream_cache_root();
        }

        // Resolve database_path consistently across top-level and `traffic_stats.database_path`.
        if self.database_path.as_os_str().is_empty() {
            self.database_path = self
                .traffic_stats
                .database_path
                .clone()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(default_db_path);
        }

        // Validate optional client_signing_key (32-byte base64 Ed25519 seed).
        if let Some(ref key) = self.client_signing_key {
            let trimmed = key.expose_secret().trim();
            if trimmed.is_empty() {
                return Err("client_signing_key must not be empty when set".to_string());
            }
            decode_key_b64(trimmed)
                .map_err(|_| "client_signing_key must be base64 encoding 32 bytes".to_string())?;
        }

        // Validate web.allowed_hosts.
        for h in &mut self.web.allowed_hosts {
            *h = h.trim().to_string();
            if h.is_empty() {
                return Err("web.allowed_hosts entries must not be empty".to_string());
            }
        }

        // Validate control_plane.
        if !is_loopback_host(&self.control_plane.host) {
            return Err(format!(
                "control_plane.host must be a loopback address (got '{}'); terminate public TLS in nginx",
                self.control_plane.host
            ));
        }
        if self.control_plane.port != 0 && self.control_plane.port < 1024 {
            return Err(format!(
                "control_plane.port must be between 1024 and 65535 (got {})",
                self.control_plane.port
            ));
        }

        // Validate client_upgrade.
        let policy = self.client_upgrade.policy.trim().to_ascii_lowercase();
        if !matches!(policy.as_str(), "off" | "suggested" | "required") {
            return Err(format!(
                "client_upgrade.policy must be off, suggested, or required (got '{}')",
                self.client_upgrade.policy
            ));
        }
        self.client_upgrade.policy = policy;
        self.client_upgrade.message = self.client_upgrade.message.trim().to_string();
        if self.client_upgrade.message.chars().count() > 200
            || self
                .client_upgrade
                .message
                .chars()
                .any(|c| (c as u32) < 32 || (c as u32) == 127)
        {
            return Err(
                "client_upgrade.message must be a single line of at most 200 printable characters"
                    .to_string(),
            );
        }

        // Validate traffic_stats.
        if !(1..=31).contains(&self.traffic_stats.billing_day) {
            return Err("traffic_stats.billing_day must be between 1 and 31".to_string());
        }
        if !self.traffic_stats.relay_multiplier.is_finite()
            || self.traffic_stats.relay_multiplier < 1.0
        {
            return Err("traffic_stats.relay_multiplier must be finite and >= 1.0".to_string());
        }
        if let Some(cap) = self.traffic_stats.plan_total_bytes
            && cap == 0
        {
            return Err("traffic_stats.plan_total_bytes must be >= 1".to_string());
        }
        if self.traffic_stats.domain_top_n == 0 {
            return Err("traffic_stats.domain_top_n must be >= 1".to_string());
        }
        let (api_host, api_port) = self.connection_api_host_port()?;
        if api_port == 0 {
            return Err("traffic_stats.connection_api_listen port must be 1..=65535".to_string());
        }
        if self.traffic_stats.enabled
            && !is_loopback_host(&api_host)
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
        let _: chrono_tz::Tz = self
            .traffic_stats
            .timezone
            .parse()
            .map_err(|_| format!("invalid IANA timezone: {}", self.traffic_stats.timezone))?;

        // Validate deployment host, direct_domain_suffixes, ports, and TLS.
        self.deployment.host = normalize_host(&self.deployment.host)?;
        self.deployment.ip = self.deployment.ip.trim().to_string();
        if self.deployment.ip.is_empty() {
            return Err("deployment.ip must not be empty".to_string());
        }
        let mut dedup_suffixes = Vec::new();
        let mut seen_suffixes = BTreeSet::new();
        for suffix in &self.deployment.direct_domain_suffixes {
            let norm = normalize_domain_only(suffix)?;
            if seen_suffixes.insert(norm.clone()) {
                dedup_suffixes.push(norm);
            }
        }
        self.deployment.direct_domain_suffixes = dedup_suffixes;

        if self.deployment.trojan_port == 0
            || self.deployment.hysteria2_port == 0
            || self.deployment.naive_port == 0
        {
            return Err("deployment protocol ports must be 1..=65535".to_string());
        }
        if let Some(ref range) = self.deployment.hysteria2_port_range {
            self.deployment.hysteria2_port_range = Some(normalize_port_range(range)?);
        }
        if self.deployment.tls.enabled {
            let key_ok = self
                .deployment
                .tls
                .key_path
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let cert_ok = self
                .deployment
                .tls
                .certificate_path
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if !key_ok || !cert_ok {
                return Err(
                    "deployment.tls.key_path and deployment.tls.certificate_path are required when TLS is enabled"
                        .to_string(),
                );
            }
            match &self.deployment.tls.server_name {
                None => {
                    self.deployment.tls.server_name = Some(self.deployment.host.clone());
                }
                Some(sn) => {
                    let norm_sn = normalize_host(sn)?;
                    if norm_sn != self.deployment.host {
                        return Err(format!(
                            "deployment.tls.server_name ({norm_sn}) must match deployment.host ({})",
                            self.deployment.host
                        ));
                    }
                    self.deployment.tls.server_name = Some(norm_sn);
                }
            }
        }

        // Validate Hysteria2 optional bandwidths.
        if self.hysteria2.up_mbps == Some(0) || self.hysteria2.down_mbps == Some(0) {
            return Err("hysteria2.up_mbps and down_mbps must be > 0 when set".to_string());
        }

        // Validate control_plane.port conflicts.
        if self.control_plane.port != 0 {
            if self.control_plane.port == self.deployment.trojan_port
                || self.control_plane.port == self.deployment.naive_port
            {
                return Err(format!(
                    "control_plane.port ({}) conflicts with trojan_port or naive_port",
                    self.control_plane.port
                ));
            }
            if self.traffic_stats.enabled && self.control_plane.port == api_port {
                return Err(format!(
                    "control_plane.port ({}) conflicts with traffic_stats.connection_api_listen port",
                    self.control_plane.port
                ));
            }
        }

        // Validate Snell pairing, PSK bounds, sing-box version >= 1.14.0, and port conflicts.
        let has_snell_psk = self.snell.psk.is_some();
        let has_snell_port = self.deployment.snell_port.is_some();
        if has_snell_psk != has_snell_port {
            return Err(
                "snell.psk and deployment.snell_port must either both be set or both be omitted"
                    .to_string(),
            );
        }
        if let (Some(psk), Some(snell_port)) = (&self.snell.psk, self.deployment.snell_port) {
            let raw_psk = psk.expose_secret();
            if raw_psk.trim() != raw_psk
                || raw_psk
                    .chars()
                    .any(|c| (c as u32) < 32 || (c as u32) == 127)
            {
                return Err(
                    "snell.psk must not contain leading/trailing whitespace or control characters"
                        .to_string(),
                );
            }
            let len = raw_psk.len();
            if !(12..=255).contains(&len) {
                return Err("snell.psk must be between 12 and 255 UTF-8 bytes".to_string());
            }
            if !version_at_least(&self.sing_box_version, (1, 14, 0)) {
                return Err(format!(
                    "Snell v6 requires sing_box_version >= 1.14.0 (got {})",
                    self.sing_box_version
                ));
            }
            if snell_port == 0 {
                return Err("deployment.snell_port must be 1..=65535".to_string());
            }
            let mut forbidden = vec![
                80,
                443,
                self.deployment.trojan_port,
                self.deployment.naive_port,
            ];
            if self.control_plane.port != 0 {
                forbidden.push(self.control_plane.port);
            }
            if self.traffic_stats.enabled {
                forbidden.push(api_port);
            }
            if forbidden.contains(&snell_port) {
                return Err(format!(
                    "deployment.snell_port ({snell_port}) conflicts with another reserved or configured TCP port"
                ));
            }
        } else if self.default_protocol == Protocol::Snell {
            return Err(
                "default_protocol is snell, but snell.psk and deployment.snell_port are not configured"
                    .to_string(),
            );
        }

        Ok(())
    }

    /// Generated metadata directory (`<config_root>/generated`).
    pub fn generated_root(&self) -> PathBuf {
        self.config_root.join("generated")
    }

    /// Local/remote release pointer (`<config_root>/generated/release-info.json`).
    pub fn release_info_path(&self) -> PathBuf {
        self.generated_root().join("release-info.json")
    }

    /// Remote deployment metadata (`<config_root>/generated/deployment-info.json`).
    pub fn deployment_info_path(&self) -> PathBuf {
        self.generated_root().join("deployment-info.json")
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

    /// Derive the VPS-safe `runtime.yaml` text, stripping `client_signing_key`,
    /// `upstream_cache_root`, and any build-host-only paths while preserving or generating
    /// `web.subscription_secret`.
    pub fn derive_remote_runtime_yaml(
        &self,
        preserved_subscription_secret: Option<&str>,
    ) -> Result<String, String> {
        let sub_secret = preserved_subscription_secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                self.web
                    .subscription_secret
                    .as_ref()
                    .map(|s| s.expose_secret().trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .map(Ok)
            .unwrap_or_else(|| generate_hex_secret(32))?;

        let mut allowed_hosts = Vec::new();
        let norm_cp_host = self
            .control_plane
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        for host in [
            "localhost",
            "127.0.0.1",
            norm_cp_host,
            self.deployment.host.as_str(),
        ] {
            if !host.is_empty() && !allowed_hosts.iter().any(|h| h == host) {
                allowed_hosts.push(host.to_string());
            }
        }
        for extra in &self.web.allowed_hosts {
            if !allowed_hosts.iter().any(|h| h == extra) {
                allowed_hosts.push(extra.clone());
            }
        }

        let mut root = Mapping::new();
        root.insert(
            Value::String("sing_box_version".into()),
            Value::String(self.sing_box_version.clone()),
        );
        root.insert(
            Value::String("default_protocol".into()),
            Value::String(self.default_protocol.as_str().to_string()),
        );
        let cfg_root_val = if self.config_root.is_relative() {
            self.config_root.to_string_lossy().to_string()
        } else {
            "config".to_string()
        };
        let rel_root_val = if self.releases_root.is_relative() {
            self.releases_root.to_string_lossy().to_string()
        } else {
            "releases".to_string()
        };
        root.insert(
            Value::String("config_root".into()),
            Value::String(cfg_root_val),
        );
        root.insert(
            Value::String("releases_root".into()),
            Value::String(rel_root_val),
        );

        let mut web = Mapping::new();
        web.insert(
            Value::String("subscription_secret".into()),
            Value::String(sub_secret),
        );
        web.insert(
            Value::String("allowed_hosts".into()),
            Value::Sequence(allowed_hosts.into_iter().map(Value::String).collect()),
        );
        root.insert(Value::String("web".into()), Value::Mapping(web));

        let mut cp = Mapping::new();
        cp.insert(
            Value::String("host".into()),
            Value::String(self.control_plane.host.clone()),
        );
        cp.insert(
            Value::String("port".into()),
            Value::Number(self.control_plane.port.into()),
        );
        root.insert(Value::String("control_plane".into()), Value::Mapping(cp));

        let mut cu = Mapping::new();
        cu.insert(
            Value::String("policy".into()),
            Value::String(self.client_upgrade.policy.clone()),
        );
        cu.insert(
            Value::String("message".into()),
            Value::String(self.client_upgrade.message.clone()),
        );
        root.insert(Value::String("client_upgrade".into()), Value::Mapping(cu));

        let mut ts = Mapping::new();
        ts.insert(
            Value::String("enabled".into()),
            Value::Bool(self.traffic_stats.enabled),
        );
        ts.insert(
            Value::String("database_path".into()),
            Value::String(self.database_path.to_string_lossy().to_string()),
        );
        ts.insert(
            Value::String("timezone".into()),
            Value::String(self.traffic_stats.timezone.clone()),
        );
        ts.insert(
            Value::String("billing_day".into()),
            Value::Number(self.traffic_stats.billing_day.into()),
        );
        ts.insert(
            Value::String("relay_multiplier".into()),
            Value::Number(serde_yaml_ng::Number::from(
                self.traffic_stats.relay_multiplier,
            )),
        );
        if let Some(cap) = self.traffic_stats.plan_total_bytes {
            ts.insert(
                Value::String("plan_total_bytes".into()),
                Value::Number(cap.into()),
            );
        }
        ts.insert(
            Value::String("connection_api_listen".into()),
            Value::String(self.traffic_stats.connection_api_listen.clone()),
        );
        ts.insert(
            Value::String("connection_api_secret".into()),
            Value::String(
                self.traffic_stats
                    .connection_api_secret
                    .expose_secret()
                    .clone(),
            ),
        );
        ts.insert(
            Value::String("record_domains".into()),
            Value::Bool(self.traffic_stats.record_domains),
        );
        ts.insert(
            Value::String("domain_top_n".into()),
            Value::Number(self.traffic_stats.domain_top_n.into()),
        );
        ts.insert(
            Value::String("show_user_domains".into()),
            Value::Bool(self.traffic_stats.show_user_domains),
        );
        root.insert(Value::String("traffic_stats".into()), Value::Mapping(ts));

        let mut dep = Mapping::new();
        dep.insert(
            Value::String("host".into()),
            Value::String(self.deployment.host.clone()),
        );
        dep.insert(
            Value::String("ip".into()),
            Value::String(self.deployment.ip.clone()),
        );
        dep.insert(
            Value::String("direct_domain_suffixes".into()),
            Value::Sequence(
                self.deployment
                    .direct_domain_suffixes
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        dep.insert(
            Value::String("trojan_port".into()),
            Value::Number(self.deployment.trojan_port.into()),
        );
        dep.insert(
            Value::String("hysteria2_port".into()),
            Value::Number(self.deployment.hysteria2_port.into()),
        );
        if let Some(ref range) = self.deployment.hysteria2_port_range {
            dep.insert(
                Value::String("hysteria2_port_range".into()),
                Value::String(range.clone()),
            );
        }
        dep.insert(
            Value::String("naive_port".into()),
            Value::Number(self.deployment.naive_port.into()),
        );
        if let Some(sp) = self.deployment.snell_port {
            dep.insert(Value::String("snell_port".into()), Value::Number(sp.into()));
        }
        let mut tls = Mapping::new();
        tls.insert(
            Value::String("enabled".into()),
            Value::Bool(self.deployment.tls.enabled),
        );
        if let Some(ref sn) = self.deployment.tls.server_name {
            tls.insert(
                Value::String("server_name".into()),
                Value::String(sn.clone()),
            );
        }
        if let Some(ref kp) = self.deployment.tls.key_path {
            tls.insert(Value::String("key_path".into()), Value::String(kp.clone()));
        }
        if let Some(ref cp) = self.deployment.tls.certificate_path {
            tls.insert(
                Value::String("certificate_path".into()),
                Value::String(cp.clone()),
            );
        }
        dep.insert(Value::String("tls".into()), Value::Mapping(tls));
        root.insert(Value::String("deployment".into()), Value::Mapping(dep));

        let mut hy2 = Mapping::new();
        hy2.insert(
            Value::String("obfs_password".into()),
            Value::String(self.hysteria2.obfs_password.expose_secret().clone()),
        );
        if let Some(up) = self.hysteria2.up_mbps {
            hy2.insert(Value::String("up_mbps".into()), Value::Number(up.into()));
        }
        if let Some(down) = self.hysteria2.down_mbps {
            hy2.insert(
                Value::String("down_mbps".into()),
                Value::Number(down.into()),
            );
        }
        root.insert(Value::String("hysteria2".into()), Value::Mapping(hy2));

        if let Some(ref psk) = self.snell.psk {
            let mut snell = Mapping::new();
            snell.insert(
                Value::String("psk".into()),
                Value::String(psk.expose_secret().clone()),
            );
            root.insert(Value::String("snell".into()), Value::Mapping(snell));
        }

        serde_yaml_ng::to_string(&Value::Mapping(root))
            .map_err(|err| format!("serialize derived remote runtime.yaml: {err}"))
    }
}

/// Extract `web.subscription_secret` from an existing remote `runtime.yaml` without leaking raw YAML.
pub fn extract_preserved_subscription_secret(remote_yaml: &str) -> Result<Option<String>, String> {
    let value: Value = serde_yaml_ng::from_str(remote_yaml).map_err(|err| {
        let loc = err
            .location()
            .map(|l| format!(" (line {}, column {})", l.line(), l.column()))
            .unwrap_or_default();
        format!("Invalid YAML syntax in remote runtime.yaml{loc}")
    })?;
    let secret = value
        .as_mapping()
        .and_then(|m| m.get(Value::String("web".into())))
        .and_then(Value::as_mapping)
        .and_then(|m| m.get(Value::String("subscription_secret".into())))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(secret)
}

/// Strip scalar values echoed by serde deserialization errors (e.g. ``invalid type: integer `12345`, expected a string``)
/// while preserving field names and unknown-field identifiers.
fn redact_serde_error_values(msg: &str) -> String {
    // Only redact values inside `invalid type:` / `invalid value:` diagnostics where serde prints raw input.
    if !msg.contains("invalid type:") && !msg.contains("invalid value:") {
        return msg.to_string();
    }
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(start) = rest.find('`') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('`') {
            out.push_str("`[redacted]`");
            rest = &after[end + 1..];
        } else {
            out.push_str("`[redacted]");
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn check_retired_v1_keys(root: &Mapping) -> Result<(), String> {
    let mut found = Vec::new();
    for key in RETIRED_TOP_LEVEL_KEYS {
        if root.contains_key(Value::String((*key).to_string())) {
            found.push((*key).to_string());
        }
    }
    if let Some(cp) = root
        .get(Value::String("control_plane".into()))
        .and_then(Value::as_mapping)
    {
        for key in RETIRED_CONTROL_PLANE_KEYS {
            if cp.contains_key(Value::String((*key).to_string())) {
                found.push(format!("control_plane.{key}"));
            }
        }
    }
    if let Some(ts) = root
        .get(Value::String("traffic_stats".into()))
        .and_then(Value::as_mapping)
    {
        for key in RETIRED_TRAFFIC_STATS_KEYS {
            if ts.contains_key(Value::String((*key).to_string())) {
                found.push(format!("traffic_stats.{key}"));
            }
        }
    }
    if !found.is_empty() {
        return Err(format!(
            "Retired 1.x configuration key(s) present: {}. Remove them after migrating legacy data with `scripts/export-legacy-pg.sh` and `sbm migrate-legacy`.",
            found.join(", ")
        ));
    }
    Ok(())
}

fn normalize_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("host must not be empty".to_string());
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Ok(trimmed.to_string());
    }
    normalize_domain_only(trimmed)
}

fn normalize_domain_only(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!("invalid domain name: {raw:?}"));
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Err(format!("domain name must not be an IP address: {raw:?}"));
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid domain name: {raw:?}"));
        }
    }
    Ok(trimmed)
}

fn normalize_port_range(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some((start_s, end_s)) = trimmed.split_once(':') else {
        return Err(format!("invalid port range {raw:?}; expected start:end"));
    };
    let start: u16 = start_s
        .parse()
        .map_err(|_| format!("invalid port range start in {raw:?}"))?;
    let end: u16 = end_s
        .parse()
        .map_err(|_| format!("invalid port range end in {raw:?}"))?;
    if start == 0 || start > end {
        return Err(format!(
            "invalid port range {raw:?}; require 1 <= start <= end <= 65535"
        ));
    }
    Ok(format!("{start}:{end}"))
}

fn version_at_least(raw: &str, min: (u64, u64, u64)) -> bool {
    let clean = raw.trim().trim_start_matches('v');
    let mut parts = clean.split('.');
    let Some(maj) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    let Some(min_v) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    let Some(pat) = parts
        .next()
        .and_then(|s| s.split(['-', '+']).next())
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    (maj, min_v, pat) >= min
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
        let mut parsed =
            ServerSettings::load_from_yaml_str(yaml, "fixture.yaml", None).expect("parse yaml");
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

        // Reject relay_multiplier < 1.0
        parsed.traffic_stats.relay_multiplier = 0.5;
        assert!(parsed.validate().is_err());
    }

    #[test]
    fn rejects_retired_v1_keys_and_redacts_yaml_syntax_errors() {
        let retired = r#"
vps_info:
  provider: kiwivm
control_plane:
  secret_key: super-secret
deployment:
  host: vpn.example.com
  ip: 198.51.100.1
  tls:
    enabled: false
"#;
        let err = ServerSettings::load_from_yaml_str(retired, "legacy.sops.yaml", None)
            .expect_err("retired keys must fail");
        assert!(err.contains("vps_info"));
        assert!(err.contains("control_plane.secret_key"));
        assert!(err.contains("sbm migrate-legacy"));

        let broken = "secret: [unterminated-super-secret-value\n";
        let syntax_err = ServerSettings::load_from_yaml_str(broken, "prod.sops.yaml", None)
            .expect_err("syntax error");
        assert!(syntax_err.contains("Invalid YAML syntax in prod.sops.yaml"));
        assert!(!syntax_err.contains("unterminated-super-secret-value"));
    }

    #[test]
    fn smart_default_protocol_and_snell_validation_work() {
        let no_snell = r#"
sing_box_version: 1.14.3
deployment:
  host: vpn.example.com
  ip: 198.51.100.1
  tls:
    enabled: false
"#;
        let parsed = ServerSettings::load_from_yaml_str(no_snell, "a.yaml", None).unwrap();
        assert_eq!(parsed.default_protocol, Protocol::Trojan);

        let with_snell = r#"
sing_box_version: 1.14.3
deployment:
  host: vpn.example.com
  ip: 198.51.100.1
  snell_port: 10443
  tls:
    enabled: false
snell:
  psk: synthetic-private-snell-psk
"#;
        let parsed = ServerSettings::load_from_yaml_str(with_snell, "b.yaml", None).unwrap();
        assert_eq!(parsed.default_protocol, Protocol::Snell);

        // Short PSK rejected without leaking value
        let bad_psk = with_snell.replace("synthetic-private-snell-psk", "short-sec");
        let err = ServerSettings::load_from_yaml_str(&bad_psk, "c.yaml", None).unwrap_err();
        assert!(err.contains("12 and 255"));
        assert!(!err.contains("short-sec"));
    }

    #[test]
    fn derives_remote_runtime_yaml_without_client_signing_key_and_preserves_secret() {
        let key_b64 = sbm_crypto::encode_key_b64(&[0x42u8; 32]);
        let yaml = format!(
            r#"
sing_box_version: 1.14.3
client_signing_key: "{key_b64}"
upstream_cache_root: /tmp/custom-cache
deployment:
  host: vpn.example.com
  ip: 198.51.100.1
  snell_port: 10443
  tls:
    enabled: false
hysteria2:
  obfs_password: hy2-secret
snell:
  psk: synthetic-private-snell-psk
"#
        );
        let parsed = ServerSettings::load_from_yaml_str(&yaml, "prod.sops.yaml", None).unwrap();
        let derived = parsed
            .derive_remote_runtime_yaml(Some("existing-remote-sub-secret"))
            .unwrap();
        assert!(!derived.contains(&key_b64));
        assert!(!derived.contains("client_signing_key"));
        assert!(!derived.contains("upstream_cache_root"));
        assert!(derived.contains("existing-remote-sub-secret"));
        assert!(derived.contains("vpn.example.com"));

        // Derived YAML parses cleanly back into ServerSettings.
        let reloaded = ServerSettings::load_from_yaml_str(&derived, "runtime.yaml", None).unwrap();
        assert_eq!(
            reloaded.subscription_secret().as_deref(),
            Some("existing-remote-sub-secret")
        );
        assert!(reloaded.client_signing_key.is_none());
    }

    #[test]
    fn dotenv_parser_and_sops_suffix_detection_work() {
        assert!(is_sops_path(Path::new("config/inventory/prod.sops.yaml")));
        assert!(is_sops_path(Path::new("prod.sops.yml")));
        assert!(!is_sops_path(Path::new("config/inventory/example.yaml")));

        let dir = env::temp_dir().join(format!("sbm-dotenv-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(".env"),
            "# comment\nBASE_DIR=/opt/age\nGITHUB_TOKEN=\"example-token\"\nSOPS_AGE_KEY_FILE=\"${BASE_DIR}/keys.txt\"\nLITERAL='${BASE_DIR}/raw'\nexport SBM_CONFIG='config/a.sops.yaml'\nPLAIN=foo # trailing\n",
        )
        .unwrap();
        let map = load_local_env(&dir);
        assert_eq!(
            map.get("GITHUB_TOKEN").map(String::as_str),
            Some("example-token")
        );
        assert_eq!(
            map.get("SOPS_AGE_KEY_FILE").map(String::as_str),
            Some("/opt/age/keys.txt")
        );
        assert_eq!(
            map.get("LITERAL").map(String::as_str),
            Some("${BASE_DIR}/raw")
        );
        assert_eq!(
            map.get("SBM_CONFIG").map(String::as_str),
            Some("config/a.sops.yaml")
        );
        assert_eq!(map.get("PLAIN").map(String::as_str), Some("foo"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn typed_yaml_errors_never_disclose_decrypted_secret_values() {
        let bad_yaml = r#"
sing_box_version: 1.14.3
client_signing_key: 111111111111
deployment:
  host: vpn.example.com
  ip: 198.51.100.1
  snell_port: 10443
  tls:
    enabled: false
snell:
  psk: 222222222222
"#;
        let err = ServerSettings::load_from_yaml_str(bad_yaml, "prod.sops.yaml", None)
            .expect_err("numeric secrets must fail typed parse");
        assert!(!err.contains("111111111111"), "leaked signing key: {err}");
        assert!(!err.contains("222222222222"), "leaked snell psk: {err}");
    }
}
