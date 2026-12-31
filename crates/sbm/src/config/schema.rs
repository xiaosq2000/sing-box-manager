use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::quota::{PrivilegeReserve, ResolvedPlanReserve};
use sbm_config::ServerTlsConfig;
use sbm_model::{Protocol, Secret};
use serde::{Deserialize, Serialize};

use super::validate::{
    deserialize_optional_byte_size, deserialize_required_secret, deserialize_string_or_vec,
};
use super::{
    ALLOWED_QUOTA_SYNC_INTERVAL_MINUTES, DEFAULT_DB_PATH, DEFAULT_MINIMUM_SBC_VERSION,
    DEFAULT_QUOTA_ALERT_COOLDOWN_SECS, DEFAULT_QUOTA_ALERT_FAILURE_THRESHOLD,
    DEFAULT_QUOTA_SYNC_INTERVAL_MINUTES, DEFAULT_RECONCILE_STATUS_PATH, DEFAULT_SERVER_CONFIG_PATH,
    DEFAULT_SING_BOX_BINARY, DEFAULT_SING_BOX_SERVICE, DEFAULT_SYNC_TRIGGER_PATH, DEFAULT_TLS_DIR,
    InventorySource, MAX_QUOTA_ALERT_COOLDOWN_SECS, MIN_QUOTA_ALERT_COOLDOWN_SECS, ProviderConfig,
    split_host_port,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpsMode {
    #[default]
    Acme,
    Manual,
    Off,
}

impl HttpsMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acme => "acme",
            Self::Manual => "manual",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AcmeChallengeMode {
    #[default]
    Alpn,
    Http,
}

impl AcmeChallengeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alpn => "alpn",
            Self::Http => "http",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsSettings {
    #[serde(default)]
    pub mode: HttpsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default)]
    pub challenge: AcmeChallengeMode,
    #[serde(default)]
    pub staging: bool,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default = "default_https_port")]
    pub https_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
}

impl Default for HttpsSettings {
    fn default() -> Self {
        Self {
            mode: HttpsMode::Acme,
            email: None,
            challenge: AcmeChallengeMode::Alpn,
            staging: false,
            http_port: default_http_port(),
            https_port: default_https_port(),
            cert_path: None,
            key_path: None,
        }
    }
}

const fn default_http_port() -> u16 {
    80
}

const fn default_https_port() -> u16 {
    443
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    /// Node ID hosting `sbm.db` and the subscriber portal (defaults to the sole node when `nodes.len() == 1`).
    #[serde(default)]
    pub node: String,
    /// Public portal hostname (defaults to the portal node's `host` when omitted).
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_allowed_hosts")]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub https: HttpsSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_dir: Option<PathBuf>,
    #[serde(default = "default_health_host")]
    pub health_host: String,
    #[serde(default = "default_health_port")]
    pub health_port: u16,
}

impl std::fmt::Debug for PortalSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalSettings")
            .field("node", &self.node)
            .field("host", &self.host)
            .field("contact", &self.contact.as_ref().map(|_| "[REDACTED]"))
            .field("allowed_hosts", &self.allowed_hosts)
            .field("https", &self.https)
            .field("static_dir", &self.static_dir)
            .field("health_host", &self.health_host)
            .field("health_port", &self.health_port)
            .finish()
    }
}

impl Default for PortalSettings {
    fn default() -> Self {
        Self {
            contact: None,
            node: String::new(),
            host: String::new(),
            allowed_hosts: default_allowed_hosts(),
            https: HttpsSettings::default(),
            static_dir: None,
            health_host: default_health_host(),
            health_port: default_health_port(),
        }
    }
}

fn default_allowed_hosts() -> Vec<String> {
    vec!["localhost".to_string(), "127.0.0.1".to_string()]
}

fn default_health_host() -> String {
    "127.0.0.1".to_string()
}

const fn default_health_port() -> u16 {
    47071
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<EmailNotificationSettings>,
}

impl NotificationsSettings {
    pub fn is_empty(&self) -> bool {
        self.email.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    Implicit,
    Starttls,
}

impl SmtpTlsMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Implicit => "implicit",
            Self::Starttls => "starttls",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailNotificationSettings {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<SmtpTlsMode>,
    pub username: String,
    #[serde(deserialize_with = "deserialize_required_secret")]
    pub password: Secret<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_string_or_vec"
    )]
    pub to: Vec<String>,
}

impl std::fmt::Debug for EmailNotificationSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailNotificationSettings")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("from", &self.from)
            .field("to", &self.to)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaSyncInterval(u16);

impl QuotaSyncInterval {
    pub const DEFAULT: Self = Self(DEFAULT_QUOTA_SYNC_INTERVAL_MINUTES);

    pub fn from_minutes(minutes: u16) -> Result<Self, String> {
        if ALLOWED_QUOTA_SYNC_INTERVAL_MINUTES.contains(&minutes) {
            Ok(Self(minutes))
        } else {
            Err(
                "quota_sync.interval must be one of 5m, 6m, 10m, 12m, 15m, 20m, 30m, 60m (or 1h)"
                    .to_string(),
            )
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().to_ascii_lowercase();
        let err = || {
            "quota_sync.interval must be one of 5m, 6m, 10m, 12m, 15m, 20m, 30m, 60m (or 1h)"
                .to_string()
        };
        let minutes = if trimmed == "1h" {
            60
        } else if let Some(num) = trimmed.strip_suffix('m') {
            if num.is_empty() || num.starts_with('0') || !num.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err());
            }
            num.parse::<u16>().map_err(|_| err())?
        } else {
            return Err(err());
        };
        Self::from_minutes(minutes)
    }

    pub const fn minutes(self) -> u16 {
        self.0
    }

    pub const fn secs(self) -> i64 {
        (self.0 as i64) * 60
    }

    pub const fn freshness_secs(self) -> i64 {
        self.secs() * 3
    }

    pub const fn is_default(&self) -> bool {
        self.0 == DEFAULT_QUOTA_SYNC_INTERVAL_MINUTES
    }
}

impl Default for QuotaSyncInterval {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl std::fmt::Display for QuotaSyncInterval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}m", self.0)
    }
}

impl Serialize for QuotaSyncInterval {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for QuotaSyncInterval {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertCooldown(u64);

impl AlertCooldown {
    pub const DEFAULT: Self = Self(DEFAULT_QUOTA_ALERT_COOLDOWN_SECS);

    pub fn from_secs(secs: u64) -> Result<Self, String> {
        if secs.is_multiple_of(60)
            && (MIN_QUOTA_ALERT_COOLDOWN_SECS..=MAX_QUOTA_ALERT_COOLDOWN_SECS).contains(&secs)
        {
            Ok(Self(secs))
        } else {
            Err(
                "quota_sync.alerts.cooldown must be a whole number of minutes between 15m and 7d"
                    .to_string(),
            )
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().to_ascii_lowercase();
        let err = || {
            "quota_sync.alerts.cooldown must be a duration between 15m and 7d (e.g. 30m, 6h, 1d)"
                .to_string()
        };
        let (num, mult) = if let Some(n) = trimmed.strip_suffix('m') {
            (n, 60u64)
        } else if let Some(n) = trimmed.strip_suffix('h') {
            (n, 3600u64)
        } else if let Some(n) = trimmed.strip_suffix('d') {
            (n, 86400u64)
        } else {
            return Err(err());
        };
        if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err());
        }
        let value = num.parse::<u64>().map_err(|_| err())?;
        let secs = value.checked_mul(mult).ok_or_else(err)?;
        Self::from_secs(secs)
    }

    pub const fn secs(self) -> u64 {
        self.0
    }
}

impl Default for AlertCooldown {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl std::fmt::Display for AlertCooldown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_multiple_of(86400) {
            write!(f, "{}d", self.0 / 86400)
        } else if self.0.is_multiple_of(3600) {
            write!(f, "{}h", self.0 / 3600)
        } else {
            write!(f, "{}m", self.0 / 60)
        }
    }
}

impl Serialize for AlertCooldown {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AlertCooldown {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaSyncAlertSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(default)]
    pub cooldown: AlertCooldown,
    #[serde(default = "default_true")]
    pub notify_recovery: bool,
}

impl Default for QuotaSyncAlertSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: DEFAULT_QUOTA_ALERT_FAILURE_THRESHOLD,
            cooldown: AlertCooldown::DEFAULT,
            notify_recovery: true,
        }
    }
}

const fn default_failure_threshold() -> u32 {
    DEFAULT_QUOTA_ALERT_FAILURE_THRESHOLD
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaSyncSettings {
    #[serde(default, skip_serializing_if = "QuotaSyncInterval::is_default")]
    pub interval: QuotaSyncInterval,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts: Option<QuotaSyncAlertSettings>,
}

impl QuotaSyncSettings {
    pub fn is_default(&self) -> bool {
        self.interval.is_default() && self.alerts.is_none()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingSettings {
    #[serde(default)]
    pub direct_domain_suffixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    #[serde(default = "default_sing_box_version")]
    pub sing_box_version: String,
    #[serde(default = "default_minimum_sbc_version")]
    pub minimum_sbc_version: String,
    #[serde(default = "default_protocol")]
    pub default_protocol: Protocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_node: Option<String>,
    #[serde(default = "default_config_root")]
    pub config_root: PathBuf,
    #[serde(default = "default_releases_root")]
    pub releases_root: PathBuf,
    #[serde(
        default = "default_upstream_cache_root",
        skip_serializing_if = "is_default_upstream_cache_root"
    )]
    pub upstream_cache_root: PathBuf,
    #[serde(default)]
    pub portal: PortalSettings,
    #[serde(default)]
    pub traffic_stats: TrafficStatsSettings,
    #[serde(default)]
    pub routing: RoutingSettings,
    #[serde(default, skip_serializing_if = "NotificationsSettings::is_empty")]
    pub notifications: NotificationsSettings,
    #[serde(default, skip_serializing_if = "QuotaSyncSettings::is_default")]
    pub quota_sync: QuotaSyncSettings,
    pub nodes: BTreeMap<String, NodeSettings>,
    #[serde(default = "default_db_path")]
    pub database_path: PathBuf,
    #[serde(
        default = "default_sync_trigger",
        skip_serializing_if = "is_default_sync_trigger"
    )]
    pub sync_trigger_path: PathBuf,
    #[serde(
        default = "default_server_config_path",
        skip_serializing_if = "is_default_server_config_path"
    )]
    pub server_config_path: PathBuf,
    #[serde(
        default = "default_reconcile_status_path",
        skip_serializing_if = "is_default_reconcile_status_path"
    )]
    pub reconcile_status_path: PathBuf,
    #[serde(
        default = "default_sing_box_binary",
        skip_serializing_if = "is_default_sing_box_binary"
    )]
    pub sing_box_binary: PathBuf,
    #[serde(
        default = "default_sing_box_service",
        skip_serializing_if = "is_default_sing_box_service"
    )]
    pub sing_box_service: String,
    #[serde(skip)]
    pub config_path: Option<PathBuf>,
}

fn default_sing_box_version() -> String {
    "1.14.10".to_string()
}

fn default_minimum_sbc_version() -> String {
    DEFAULT_MINIMUM_SBC_VERSION.to_string()
}

const fn default_protocol() -> Protocol {
    Protocol::Snell
}

pub(super) fn default_config_root() -> PathBuf {
    PathBuf::from("config")
}

pub(super) fn default_releases_root() -> PathBuf {
    PathBuf::from("releases")
}

pub(super) fn default_upstream_cache_root() -> PathBuf {
    PathBuf::from(".cache/sing-box-manager/upstream")
}

pub(super) fn default_db_path() -> PathBuf {
    PathBuf::from(DEFAULT_DB_PATH)
}

pub(super) fn default_sync_trigger() -> PathBuf {
    PathBuf::from(DEFAULT_SYNC_TRIGGER_PATH)
}

pub(super) fn default_reconcile_status_path() -> PathBuf {
    DEFAULT_RECONCILE_STATUS_PATH.into()
}
fn is_default_reconcile_status_path(path: &Path) -> bool {
    path == Path::new(DEFAULT_RECONCILE_STATUS_PATH)
}
pub(super) fn default_server_config_path() -> PathBuf {
    PathBuf::from(DEFAULT_SERVER_CONFIG_PATH)
}

pub(super) fn default_sing_box_binary() -> PathBuf {
    PathBuf::from(DEFAULT_SING_BOX_BINARY)
}

pub(super) fn default_sing_box_service() -> String {
    DEFAULT_SING_BOX_SERVICE.to_string()
}

fn is_default_upstream_cache_root(p: &Path) -> bool {
    p == Path::new(".cache/sing-box-manager/upstream")
}

fn is_default_sync_trigger(p: &Path) -> bool {
    p == Path::new(DEFAULT_SYNC_TRIGGER_PATH)
}

fn is_default_server_config_path(p: &Path) -> bool {
    p == Path::new(DEFAULT_SERVER_CONFIG_PATH)
}

fn is_default_sing_box_binary(p: &Path) -> bool {
    p == Path::new(DEFAULT_SING_BOX_BINARY)
}

fn is_default_sing_box_service(s: &str) -> bool {
    s == DEFAULT_SING_BOX_SERVICE
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficStatsSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_timezone")]
    pub timezone: String,
    // Read only for historical remote snapshots; new runtimes serialize node fields.
    #[serde(rename = "billing_day", default, skip_serializing)]
    legacy_billing_day: Option<u32>,
    #[serde(
        rename = "plan_total_bytes",
        alias = "plan_total",
        default,
        skip_serializing,
        deserialize_with = "deserialize_optional_byte_size"
    )]
    legacy_plan_total_bytes: Option<u64>,
    #[serde(rename = "privileged_reserve", default, skip_serializing)]
    legacy_privileged_reserve: Option<PrivilegeReserve>,
    #[serde(default)]
    pub record_domains: bool,
    #[serde(default)]
    pub show_user_domains: bool,
    #[serde(default = "default_domain_top_n")]
    pub domain_top_n: usize,
}

impl Default for TrafficStatsSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            timezone: default_timezone(),
            legacy_billing_day: None,
            legacy_plan_total_bytes: None,
            legacy_privileged_reserve: None,
            record_domains: false,
            show_user_domains: false,
            domain_top_n: default_domain_top_n(),
        }
    }
}

fn default_timezone() -> String {
    "Asia/Shanghai".to_string()
}

const fn default_domain_top_n() -> usize {
    50
}

/// Parse a human-readable byte size string (`1000GiB`, `1TiB`, `500GB`, `1.5TB`, `1024B`)
/// or bare integer string into exact bytes (`u64`).
///
/// Binary IEC units (`KiB`/`MiB`/`GiB`/`TiB`) use powers of 1024;
/// decimal SI units (`KB`/`MB`/`GB`/`TB`) use powers of 1000.
pub fn parse_byte_size(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("byte size must not be empty".to_string());
    }
    let split_idx = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '_'))
        .unwrap_or(trimmed.len());
    let num_str: String = trimmed[..split_idx].chars().filter(|&c| c != '_').collect();
    let unit_str = trimmed[split_idx..].trim().to_ascii_lowercase();
    if num_str.is_empty() {
        return Err(format!("invalid byte size {raw:?}: missing numeric value"));
    }
    let multiplier: u128 = match unit_str.as_str() {
        "" | "b" => 1,
        "kb" => 1_000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        "tb" => 1_000_000_000_000,
        "kib" => 1_024,
        "mib" => 1_024 * 1_024,
        "gib" => 1_024 * 1_024 * 1_024,
        "tib" => 1_024 * 1_024 * 1_024 * 1_024,
        _ => {
            return Err(format!(
                "invalid byte size unit in {raw:?}: expected B, KB/KiB, MB/MiB, GB/GiB, or TB/TiB"
            ));
        }
    };

    if !num_str.contains('.') {
        let base: u128 = num_str
            .parse()
            .map_err(|_| format!("invalid integer in byte size {raw:?}"))?;
        let total = base
            .checked_mul(multiplier)
            .ok_or_else(|| format!("byte size overflow: {raw:?}"))?;
        return u64::try_from(total).map_err(|_| format!("byte size exceeds u64: {raw:?}"));
    }

    let val: f64 = num_str
        .parse()
        .map_err(|_| format!("invalid decimal number in byte size {raw:?}"))?;
    if !val.is_finite() || val < 0.0 {
        return Err(format!(
            "byte size must be finite and non-negative: {raw:?}"
        ));
    }
    let scaled = (val * (multiplier as f64)).round();
    if !scaled.is_finite() || scaled > (u64::MAX as f64) {
        return Err(format!("byte size exceeds u64: {raw:?}"));
    }
    Ok(scaled as u64)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<String>,
}

const fn default_true() -> bool {
    true
}

impl From<&TlsSettings> for ServerTlsConfig {
    fn from(t: &TlsSettings) -> Self {
        Self {
            enabled: t.enabled,
            server_name: t.server_name.clone(),
            key_path: t.key_path.clone(),
            certificate_path: t.certificate_path.clone(),
        }
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeAccessMode {
    Default,
    Explicit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionSource {
    Provider,
    LocalMeter,
}

impl NodeSettings {
    pub fn effective_billing_day(&self) -> u32 {
        self.billing_day.unwrap_or(1)
    }

    pub fn is_provider_managed(&self) -> bool {
        self.provider.is_some() || self.protection_source == Some(ProtectionSource::Provider)
    }

    pub fn effective_protection_source(&self) -> Option<ProtectionSource> {
        if self.is_provider_managed() {
            Some(ProtectionSource::Provider)
        } else {
            self.protection_source.or(self
                .privileged_reserve
                .map(|_| ProtectionSource::LocalMeter))
        }
    }

    pub fn effective_access(&self) -> NodeAccessMode {
        self.access.unwrap_or(NodeAccessMode::Default)
    }
    pub fn access_label(&self) -> &'static str {
        match self.access {
            None => "default (implicit)",
            Some(NodeAccessMode::Default) => "default",
            Some(NodeAccessMode::Explicit) => "explicit",
        }
    }
}

impl std::fmt::Debug for NodeSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSettings")
            .field("name", &self.name)
            .field("access", &self.access)
            .field("note", &self.note.as_ref().map(|_| "[REDACTED]"))
            .field(
                "ssh_target",
                &self.ssh_target.as_ref().map(|_| "[REDACTED]"),
            )
            .field("provider", &self.provider.as_ref().map(|_| "[REDACTED]"))
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSettings {
    /// Optional subscriber-facing single-line description (omitted from Edge runtime & synthesis).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<NodeAccessMode>,
    /// Human-readable display label (defaults to node ID when omitted).
    #[serde(default)]
    pub name: String,
    /// Optional local SSH target alias (stripped from remote `runtime.yaml`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_target: Option<String>,
    /// Optional local workstation read-only billing provider (stripped from remote `runtime.yaml`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_day: Option<u32>,
    #[serde(
        default,
        alias = "plan_total",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_byte_size"
    )]
    pub plan_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileged_reserve: Option<PrivilegeReserve>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_source: Option<ProtectionSource>,
    pub host: String,
    pub ip: String,
    #[serde(default = "default_billing_multiplier")]
    pub billing_multiplier: f64,
    #[serde(default = "default_trojan_port")]
    pub trojan_port: u16,
    #[serde(default = "default_hy2_port")]
    pub hysteria2_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hysteria2_port_range: Option<String>,
    #[serde(default = "default_naive_port")]
    pub naive_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snell_port: Option<u16>,
    #[serde(default = "default_connection_api_listen")]
    pub connection_api_listen: String,
    #[serde(default)]
    pub tls: TlsSettings,
    #[serde(default)]
    pub hysteria2: Hysteria2Settings,
}

const fn default_billing_multiplier() -> f64 {
    1.0
}

const fn default_trojan_port() -> u16 {
    8443
}

const fn default_hy2_port() -> u16 {
    443
}

const fn default_naive_port() -> u16 {
    9443
}

fn default_connection_api_listen() -> String {
    "127.0.0.1:19090".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Settings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u32>,
}

impl ServerSettings {
    pub fn any_node_has_privileged_reserve(&self) -> bool {
        self.nodes
            .values()
            .any(|node| node.privileged_reserve.is_some())
    }

    pub fn has_node_quota_fields(&self) -> bool {
        // A provider alone also emits protection_source on deployment.
        self.nodes.values().any(|node| {
            node.billing_day.is_some()
                || node.plan_total_bytes.is_some()
                || node.effective_protection_source().is_some()
        })
    }

    pub fn resolved_plan_reserve(&self) -> Result<Option<ResolvedPlanReserve>, String> {
        self.resolved_local_plan_reserve_for(self.portal_node_id())
    }

    pub fn resolved_local_plan_reserve_for(
        &self,
        node_id: &str,
    ) -> Result<Option<ResolvedPlanReserve>, String> {
        let node = self
            .node(node_id)
            .ok_or_else(|| format!("unknown node {node_id}"))?;
        let Some(reserve) = node.privileged_reserve else {
            return Ok(None);
        };
        if node.is_provider_managed() {
            return Ok(None);
        }
        let field = format!("nodes.{node_id}.privileged_reserve");
        if node_id != self.portal_node_id() {
            return Err(format!(
                "{field} on non-portal nodes requires a billing provider"
            ));
        }
        if !self.traffic_stats.enabled {
            return Err(format!("{field} requires traffic_stats.enabled"));
        }
        let total = node
            .plan_total_bytes
            .ok_or_else(|| format!("{field} requires plan_total"))?;
        ResolvedPlanReserve::new(total, reserve)
            .map(Some)
            .map_err(|e| format!("{field}: {e}"))
    }

    pub(super) fn migrate_legacy_quota(&mut self, source: InventorySource) -> Result<(), String> {
        let has_legacy = self.traffic_stats.legacy_billing_day.is_some()
            || self.traffic_stats.legacy_plan_total_bytes.is_some()
            || self.traffic_stats.legacy_privileged_reserve.is_some();
        if has_legacy {
            if source != InventorySource::RemoteRuntime {
                let (field, dest) = if self.traffic_stats.legacy_billing_day.is_some() {
                    ("billing_day", "billing_day")
                } else if self.traffic_stats.legacy_plan_total_bytes.is_some() {
                    ("plan_total_bytes", "plan_total")
                } else {
                    ("privileged_reserve", "privileged_reserve")
                };
                return Err(format!(
                    "traffic_stats.{field} moved to nodes.<id>.{dest}; move node-level quota settings under nodes.<id>"
                ));
            }
            if self.has_node_quota_fields() {
                return Err(
                    "ambiguous quota: cannot mix legacy traffic_stats quota fields with nodes.<id> quota fields"
                        .into(),
                );
            }
        }
        let id = &self.portal.node;
        let portal = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| format!("unknown portal node {id}"))?;
        let stats = &mut self.traffic_stats;
        portal.billing_day = stats.legacy_billing_day.take().or(portal.billing_day);
        portal.plan_total_bytes = stats
            .legacy_plan_total_bytes
            .take()
            .or(portal.plan_total_bytes);
        portal.privileged_reserve = stats
            .legacy_privileged_reserve
            .take()
            .or(portal.privileged_reserve);
        Ok(())
    }

    /// Canonical public HTTPS origin (`https://<portal.host>` or `https://<portal.host>:<port>`).
    pub fn canonical_public_origin(&self) -> String {
        let host = self.portal.host.trim();
        if self.portal.https.mode != HttpsMode::Off && self.portal.https.https_port != 443 {
            format!("https://{host}:{}", self.portal.https.https_port)
        } else {
            format!("https://{host}")
        }
    }

    /// Directory storing ACME account metadata and managed PEM certificates.
    pub fn tls_storage_dir(&self) -> PathBuf {
        if self.database_path == Path::new(DEFAULT_DB_PATH) {
            return PathBuf::from(DEFAULT_TLS_DIR);
        }
        match self.database_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join("tls"),
            _ => PathBuf::from(DEFAULT_TLS_DIR),
        }
    }

    /// Certificate and private key paths for the portal HTTPS listener (`(fullchain, privkey)`).
    pub fn portal_tls_paths(&self) -> (PathBuf, PathBuf) {
        if let (Some(cert), Some(key)) = (
            self.portal
                .https
                .cert_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            self.portal
                .https
                .key_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            return (PathBuf::from(cert), PathBuf::from(key));
        }
        let dir = self.tls_storage_dir().join(&self.portal.host);
        (dir.join("fullchain.pem"), dir.join("privkey.pem"))
    }

    pub fn account_allows_node(&self, policy: &crate::store::AccountNodePolicy, id: &str) -> bool {
        self.nodes
            .get(id)
            .is_some_and(|n| policy.allows_node(id, n.effective_access()))
    }
    /// Portal node identifier (always present after [`Self::validate`]).
    pub fn portal_node_id(&self) -> &str {
        &self.portal.node
    }

    pub fn has_portal_contact(&self) -> bool {
        self.portal.contact.is_some()
    }

    pub fn has_custom_quota_sync_interval(&self) -> bool {
        !self.quota_sync.interval.is_default()
    }

    pub fn provider_freshness_secs(&self) -> i64 {
        self.quota_sync.interval.freshness_secs()
    }

    pub fn requires_runtime_capability(&self) -> bool {
        self.has_node_notes()
            || self.has_portal_contact()
            || self.has_node_quota_fields()
            || self.has_custom_quota_sync_interval()
    }

    pub fn has_node_notes(&self) -> bool {
        self.nodes.values().any(|node| node.note.is_some())
    }

    /// Reference to the portal node's settings (panics only if constructed without validation).
    pub fn portal_node(&self) -> &NodeSettings {
        self.nodes
            .get(&self.portal.node)
            .or_else(|| self.nodes.values().next())
            .expect("validated ServerSettings has at least one node")
    }

    /// Look up a configured node by ID.
    pub fn node(&self, node_id: &str) -> Option<&NodeSettings> {
        self.nodes.get(node_id)
    }

    /// Return a sanitized human display name for `node_id`, redacting it when `!reveal`
    /// if it matches or embeds any configured hostname/IP or any IP literal.
    pub fn redacted_node_name(&self, node_id: &str, reveal: bool) -> String {
        let Some(node) = self.nodes.get(node_id) else {
            return String::new();
        };
        let trimmed = sbm_ui::safe_text(&node.name).trim().to_string();
        if trimmed.is_empty() || reveal {
            return trimmed;
        }
        if self.contains_sensitive_endpoint(&trimmed) {
            "[redacted]".to_string()
        } else {
            trimmed
        }
    }

    /// Check whether `text` matches or embeds any configured hostname/IP or any IP literal.
    pub fn contains_sensitive_endpoint(&self, text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        let stripped = lower.trim_end_matches('.');
        if stripped.parse::<IpAddr>().is_ok() {
            return true;
        }
        for tok in lower.split(|c: char| {
            c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '/' | '=')
        }) {
            let candidate = tok.trim_end_matches('.');
            if !candidate.is_empty() && candidate.parse::<IpAddr>().is_ok() {
                return true;
            }
        }
        let mut needles: Vec<&str> = Vec::with_capacity(self.nodes.len() * 2 + 1);
        needles.push(self.portal.host.as_str());
        for n in self.nodes.values() {
            needles.push(n.host.as_str());
            needles.push(n.ip.as_str());
        }
        needles.into_iter().any(|raw| {
            let needle = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            !needle.is_empty() && (lower.contains(&needle) || stripped.contains(&needle))
        })
    }

    /// All hostnames (`portal.host` + every node's `host`) for client `DirectExceptions`.
    pub fn all_direct_exception_hosts(&self) -> Vec<&str> {
        let mut hosts = vec![self.portal.host.as_str()];
        for node in self.nodes.values() {
            if !hosts.contains(&node.host.as_str()) {
                hosts.push(node.host.as_str());
            }
        }
        hosts
    }

    /// Parse the portal node's `connection_api_listen` (`host:port`) into `(host, port)`.
    pub fn connection_api_host_port(&self) -> Result<(String, u16), String> {
        split_host_port(&self.portal_node().connection_api_listen)
    }

    /// Build `ServerTlsConfig` for a given node.
    pub fn node_tls(&self, node: &NodeSettings) -> ServerTlsConfig {
        (&node.tls).into()
    }

    /// Build `ServerTlsConfig` for the portal node (`sbm-config`).
    pub fn server_tls(&self) -> ServerTlsConfig {
        self.node_tls(self.portal_node())
    }
}
