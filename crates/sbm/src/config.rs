//! Typed server & operator configuration loader with SOPS/age decryption, `.env` loading,
//! strict schema validation, and remote `runtime.yaml` derivation.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::quota::{PrivilegeReserve, ResolvedPlanReserve};
use sbm_config::ServerTlsConfig;
use sbm_model::{Protocol, Secret, parse_version, validate_node_id};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;

pub use crate::provider::ProviderConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InventorySource {
    Plaintext,
    SopsDecrypted,
    RemoteRuntime,
}

/// Default unprivileged Linux service user for `sbm.service` and SQLite WAL ownership.
pub const SERVICE_USER: &str = "sbm";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/sing-box-manager";
pub const DEFAULT_TLS_DIR: &str = "/var/lib/sing-box-manager/tls";
pub const DEFAULT_DB_PATH: &str = "/var/lib/sing-box-manager/sbm.db";
pub const DEFAULT_SYNC_TRIGGER_PATH: &str = "/var/lib/sing-box-manager/node-sync.trigger";
pub const DEFAULT_RECONCILE_STATUS_DIR: &str = "/var/lib/sbm-reconcile";
pub const DEFAULT_RECONCILE_STATUS_PATH: &str = "/var/lib/sbm-reconcile/status.json";
pub const DEFAULT_SERVER_CONFIG_PATH: &str = "/usr/local/etc/sing-box/config.json";
pub const DEFAULT_SING_BOX_BINARY: &str = "/usr/local/bin/sing-box";
pub const DEFAULT_SING_BOX_SERVICE: &str = "sing-box.service";
/// Explicit `sbc` compatibility floor (bumped ONLY on breaking Envelope/client changes).
pub use sbm_model::DEFAULT_MINIMUM_SBC_VERSION;
/// Default installed runtime config search order when `--config` and `SBM_CONFIG` are omitted.
pub const DEFAULT_CONFIG_PATHS: &[&str] = &[
    "/opt/sing-box-manager/config/inventory/runtime.yaml",
    "/etc/sing-box-manager/runtime.yaml",
];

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

pub const DEFAULT_QUOTA_SYNC_INTERVAL_MINUTES: u16 = 15;
pub const ALLOWED_QUOTA_SYNC_INTERVAL_MINUTES: [u16; 8] = [5, 6, 10, 12, 15, 20, 30, 60];
pub const DEFAULT_QUOTA_ALERT_FAILURE_THRESHOLD: u32 = 2;
pub const MAX_QUOTA_ALERT_FAILURE_THRESHOLD: u32 = 20;
pub const DEFAULT_QUOTA_ALERT_COOLDOWN_SECS: u64 = 6 * 3600;
pub const MIN_QUOTA_ALERT_COOLDOWN_SECS: u64 = 15 * 60;
pub const MAX_QUOTA_ALERT_COOLDOWN_SECS: u64 = 7 * 86400;
const MAX_EMAIL_RECIPIENTS: usize = 16;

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

impl EmailNotificationSettings {
    pub fn effective_tls(&self) -> SmtpTlsMode {
        match (self.port, self.tls) {
            (_, Some(mode)) => mode,
            (Some(587), None) => SmtpTlsMode::Starttls,
            _ => SmtpTlsMode::Implicit,
        }
    }

    pub fn effective_port(&self) -> u16 {
        match (self.port, self.tls) {
            (Some(port), _) => port,
            (None, Some(SmtpTlsMode::Starttls)) => 587,
            (None, Some(SmtpTlsMode::Implicit) | None) => 465,
        }
    }

    pub fn effective_from(&self) -> &str {
        self.from.as_deref().unwrap_or(self.username.as_str())
    }

    pub fn effective_to(&self) -> Vec<&str> {
        if self.to.is_empty() {
            vec![self.effective_from()]
        } else {
            self.to.iter().map(String::as_str).collect()
        }
    }

    fn validate(&mut self, allow_inline_secret: bool) -> Result<(), String> {
        if !allow_inline_secret {
            return Err(
                "notifications.email.password is only permitted in SOPS-encrypted inventories (.sops.yaml/.sops.yml); encrypt the inventory with SOPS"
                    .to_string(),
            );
        }
        self.host =
            normalize_host(&self.host).map_err(|e| format!("notifications.email.host: {e}"))?;
        if let Some(port) = self.port
            && port == 0
        {
            return Err("notifications.email.port must be 1..=65535".to_string());
        }
        match (self.port, self.tls) {
            (Some(465), Some(SmtpTlsMode::Starttls)) => {
                return Err(
                    "notifications.email: port 465 uses implicit TLS, not starttls (use port 587 for starttls or tls: implicit for 465)"
                        .to_string(),
                );
            }
            (Some(587), Some(SmtpTlsMode::Implicit)) => {
                return Err(
                    "notifications.email: port 587 uses starttls, not implicit TLS (use port 465 for implicit TLS or tls: starttls for 587)"
                        .to_string(),
                );
            }
            _ => {}
        }
        self.username = self.username.trim().to_string();
        if self.username.is_empty() || self.username.chars().any(char::is_control) {
            return Err(
                "notifications.email.username must be a non-empty single-line string".to_string(),
            );
        }
        let password = self.password.expose_secret();
        if password.is_empty()
            || password.chars().all(char::is_whitespace)
            || password.chars().any(char::is_control)
            || password != password.trim()
        {
            return Err(
                "notifications.email.password must be a non-empty single-line secret without leading/trailing whitespace"
                    .to_string(),
            );
        }

        if let Some(ref from) = self.from {
            let trimmed = from.trim();
            if trimmed.is_empty() {
                self.from = None;
            } else {
                self.from = Some(validate_email_address(trimmed, "notifications.email.from")?);
            }
        }
        if self.from.is_none() {
            let normalized = validate_email_address(&self.username, "notifications.email.username")
                .map_err(|_| {
                    "notifications.email.from is required when notifications.email.username is not an email address"
                        .to_string()
                })?;
            self.from = Some(normalized);
        }

        let mut recipients = Vec::with_capacity(self.to.len());
        let mut seen = BTreeSet::new();
        for raw in &self.to {
            let email = validate_email_address(raw, "notifications.email.to")?;
            let key = email.to_ascii_lowercase();
            if seen.insert(key) {
                recipients.push(email);
            }
        }
        if recipients.len() > MAX_EMAIL_RECIPIENTS {
            return Err(format!(
                "notifications.email.to supports at most {MAX_EMAIL_RECIPIENTS} recipients"
            ));
        }
        self.to = recipients;
        Ok(())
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

impl QuotaSyncAlertSettings {
    fn validate(&self) -> Result<(), String> {
        if self.failure_threshold == 0 || self.failure_threshold > MAX_QUOTA_ALERT_FAILURE_THRESHOLD
        {
            return Err(format!(
                "quota_sync.alerts.failure_threshold must be between 1 and {MAX_QUOTA_ALERT_FAILURE_THRESHOLD}"
            ));
        }
        AlertCooldown::from_secs(self.cooldown.secs())?;
        Ok(())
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

fn default_reconcile_status_path() -> PathBuf {
    DEFAULT_RECONCILE_STATUS_PATH.into()
}
fn is_default_reconcile_status_path(path: &Path) -> bool {
    path == Path::new(DEFAULT_RECONCILE_STATUS_PATH)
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

fn deserialize_optional_byte_size<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OptByteSizeVisitor;

    impl<'de> serde::de::Visitor<'de> for OptByteSizeVisitor {
        type Value = Option<u64>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(
                "a positive integer or human-readable byte size like 1000GiB, 1TiB, or 500GB",
            )
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            u64::try_from(v)
                .map(Some)
                .map_err(|_| E::custom("byte size must be non-negative"))
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            if v.trim().is_empty() {
                return Ok(None);
            }
            parse_byte_size(v).map(Some).map_err(E::custom)
        }
    }

    deserializer.deserialize_option(OptByteSizeVisitor)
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

/// Verify that an encrypted SOPS YAML inventory actually encrypts sensitive inline secrets
/// (catching selective-encryption `.sops.yaml` rules that accidentally leave secrets plaintext).
pub(crate) fn verify_sops_inventory_ciphertext(raw: &str, source_name: &str) -> Result<(), String> {
    let value: Value = serde_yaml_ng::from_str(raw).map_err(|err| {
        let loc = err
            .location()
            .map(|l| format!(" (line {}, column {})", l.line(), l.column()))
            .unwrap_or_default();
        format!("Invalid SOPS YAML syntax in {source_name}{loc}")
    })?;
    reject_tagged_yaml_keys(&value, source_name)?;
    let Some(root) = value.as_mapping() else {
        return Err(format!(
            "Invalid SOPS YAML in {source_name}: top-level document must be a mapping"
        ));
    };
    if !root
        .get(Value::String("sops".into()))
        .is_some_and(Value::is_mapping)
    {
        return Err(format!(
            "{source_name} is missing SOPS metadata (top-level `sops:` mapping); encrypt the inventory with `sops --encrypt`"
        ));
    }
    let is_enc = |v: &Value| {
        v.as_str()
            .is_some_and(|s| s.starts_with("ENC[") && s.ends_with(']'))
    };
    if let Some(password) = root
        .get(Value::String("notifications".into()))
        .and_then(Value::as_mapping)
        .and_then(|n| n.get(Value::String("email".into())))
        .and_then(Value::as_mapping)
        .and_then(|e| e.get(Value::String("password".into())))
        && !is_enc(password)
    {
        return Err(
            "notifications.email.password in SOPS inventory is not encrypted (missing ENC[...] ciphertext; check your .sops.yaml encryption rules)"
                .to_string(),
        );
    }
    if let Some(nodes) = root
        .get(Value::String("nodes".into()))
        .and_then(Value::as_mapping)
    {
        for (node_key, node_val) in nodes {
            if let Some(api_key) = node_val
                .as_mapping()
                .and_then(|n| n.get(Value::String("provider".into())))
                .and_then(Value::as_mapping)
                .and_then(|p| p.get(Value::String("api_key".into())))
                && !is_enc(api_key)
            {
                let node_id = node_key.as_str().unwrap_or("<node>");
                return Err(format!(
                    "nodes.{node_id}.provider.api_key in SOPS inventory is not encrypted (missing ENC[...] ciphertext; check your .sops.yaml encryption rules)"
                ));
            }
        }
    }
    Ok(())
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Decrypt a SOPS-encrypted YAML inventory without TOCTOU between ciphertext checks and decryption.
fn decrypt_sops_inventory(
    path: &Path,
    dotenv: &BTreeMap<String, String>,
) -> Result<String, String> {
    decrypt_sops_inventory_with(path, |tmp_path| decrypt_sops_file(tmp_path, dotenv))
}

fn decrypt_sops_inventory_with(
    path: &Path,
    decrypt: impl FnOnce(&Path) -> Result<String, String>,
) -> Result<String, String> {
    use std::io::Write as _;
    let ciphertext = fs::read_to_string(path)
        .map_err(|err| format!("read SOPS inventory {}: {err}", path.display()))?;
    let display_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("inventory.sops.yaml");
    verify_sops_inventory_ciphertext(&ciphertext, display_name)?;
    let suffix = generate_hex_secret(12)?;
    let tmp_path = env::temp_dir().join(format!(
        "sbm-sops-{}-{suffix}.sops.yaml",
        std::process::id()
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|err| format!("create temporary SOPS buffer: {err}"))?;
    let _guard = TempFileGuard(tmp_path.clone());
    file.write_all(ciphertext.as_bytes())
        .and_then(|_| file.flush())
        .map_err(|err| format!("write temporary SOPS buffer: {err}"))?;
    drop(file);
    decrypt(&tmp_path)
}

/// Decrypt a SOPS-encrypted file strictly using `age_key_file`, overriding any interactive
/// `SOPS_AGE_KEY`, `SOPS_AGE_KEY_CMD`, or inherited `SOPS_AGE_KEY_FILE`.
fn decrypt_sops_file_isolated(
    path: &Path,
    age_key_file: &Path,
    sops_binary: Option<&Path>,
) -> Result<String, String> {
    let program = sops_binary.unwrap_or_else(|| Path::new("sops"));
    let mut cmd = Command::new(program);
    cmd.args(["--decrypt"])
        .arg(path)
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPS_AGE_KEY_CMD")
        .env("SOPS_AGE_KEY_FILE", age_key_file);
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

/// Reject YAML tagged mapping keys (`? !tag key: value`) anywhere in a parsed document so
/// raw-key capability and trust-boundary checks match serde deserialization semantics.
pub(crate) fn reject_tagged_yaml_keys(value: &Value, source_name: &str) -> Result<(), String> {
    match value {
        Value::Mapping(map) => {
            for (k, v) in map {
                if matches!(k, Value::Tagged(_)) {
                    return Err(format!(
                        "Invalid YAML in {source_name}: tagged mapping keys are not supported"
                    ));
                }
                reject_tagged_yaml_keys(v, source_name)?;
            }
        }
        Value::Sequence(seq) => {
            for item in seq {
                reject_tagged_yaml_keys(item, source_name)?;
            }
        }
        Value::Tagged(tagged) => {
            reject_tagged_yaml_keys(&tagged.value, source_name)?;
        }
        _ => {}
    }
    Ok(())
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
    Ok(sbm_crypto::hex_lower(&raw))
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

    fn migrate_legacy_quota(&mut self, source: InventorySource) -> Result<(), String> {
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

    pub fn validate_operator(&self) -> Result<(), String> {
        for (id, node) in &self.nodes {
            if node.protection_source == Some(ProtectionSource::Provider) && node.provider.is_none()
            {
                return Err(format!(
                    "nodes.{id}.protection_source provider requires nodes.{id}.provider in operator inventory"
                ));
            }
        }
        Ok(())
    }

    /// Resolve the runtime/inventory config path from `--config`, `SBM_CONFIG`,
    /// bound operator defaults (`~/.config/sbm/config.toml` when `SBM_LOCAL` is unset),
    /// or installed VPS runtime paths (`/opt/sing-box-manager/config/inventory/runtime.yaml`).
    pub fn resolve_config_path(path: Option<&Path>) -> Result<PathBuf, String> {
        let project_root = resolve_project_root();
        let dotenv = load_local_env(&project_root);
        let is_local_guard = env::var(crate::operator::OPERATOR_LOCAL_GUARD_ENV)
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        let operator_dir = if is_local_guard {
            None
        } else {
            crate::operator::default_operator_dir()
        };
        if let Some(discovered) = crate::operator::discover_operator_inventory_path(
            path,
            &project_root,
            &dotenv,
            operator_dir.as_deref(),
        )? {
            return Ok(discovered);
        }
        for candidate in DEFAULT_CONFIG_PATHS {
            let p = Path::new(candidate);
            if p.is_file() {
                return Ok(p.to_path_buf());
            }
        }
        Err(format!(
            "missing --config path, SBM_CONFIG, operator inventory binding (`sbm config use <path>`), or default config ({})",
            DEFAULT_CONFIG_PATHS.join(", ")
        ))
    }

    /// Resolve operator inventory path requiring `--config`, `SBM_CONFIG`, or `~/.config/sbm/config.toml`
    /// (does not fall back to installed VPS `/opt/sing-box-manager/...`).
    pub fn resolve_operator_config_path(
        path: Option<&Path>,
        project_root: &Path,
        dotenv: &BTreeMap<String, String>,
    ) -> Result<PathBuf, String> {
        let op_dir = crate::operator::default_operator_dir();
        crate::operator::discover_operator_inventory_path(
            path,
            project_root,
            dotenv,
            op_dir.as_deref(),
        )?
        .ok_or_else(|| {
            "missing inventory config: pass --config <path>, set SBM_CONFIG, or bind one with `sbm config use <path>`".to_string()
        })
    }

    /// Load settings from a plaintext or `.sops.yaml`/`.sops.yml` inventory file.
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let project_root = resolve_project_root();
        let dotenv = load_local_env(&project_root);
        let resolved = Self::resolve_config_path(path)?;
        Self::load_file_with_dotenv(&resolved, &dotenv)
    }

    /// Load VPS runtime settings for server-side commands (`serve`, `_portal-state`,
    /// `_quota-sync-portal-info`, `_ingest-provider-observation`, `_export-*`, `_apply-node`),
    /// rejecting workstation-only keys (`notifications`, `quota_sync.alerts`) even when empty or null.
    pub fn load_vps_runtime(path: Option<&Path>) -> Result<Self, String> {
        let project_root = resolve_project_root();
        let dotenv = load_local_env(&project_root);
        let resolved = Self::resolve_config_path(path)?;
        Self::load_file_with_dotenv_and_policy(&resolved, &dotenv, true)
    }

    /// Load settings for local operator commands (`release`, `gc`, `provision`, `deploy`).
    pub fn load_operator(
        path: Option<&Path>,
        project_root: &Path,
        dotenv: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let resolved = Self::resolve_operator_config_path(path, project_root, dotenv)?;
        let settings = Self::load_file_with_dotenv(&resolved, dotenv)?;
        settings.validate_operator()?;
        Ok(settings)
    }

    /// Load settings from a specific file, automatically running `sops --decrypt` for `.sops.yaml`/`.sops.yml`.
    pub fn load_file_with_dotenv(
        resolved: &Path,
        dotenv: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        Self::load_file_with_dotenv_and_policy(resolved, dotenv, false)
    }

    /// Load a SOPS-encrypted inventory strictly using `age_key_file`, removing interactive
    /// `SOPS_AGE_KEY` and `SOPS_AGE_KEY_CMD` overrides (for unattended `--notify` and timer preflight).
    pub fn load_sops_with_isolated_age_key(
        resolved: &Path,
        age_key_file: &Path,
        sops_binary: Option<&Path>,
    ) -> Result<Self, String> {
        if !is_sops_path(resolved) {
            return Err(format!(
                "expected SOPS-encrypted inventory (.sops.yaml/.sops.yml), got {}",
                resolved.display()
            ));
        }
        let raw = decrypt_sops_inventory_with(resolved, |tmp| {
            decrypt_sops_file_isolated(tmp, age_key_file, sops_binary)
        })?;
        let display_name = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("inventory.sops.yaml");
        Self::load_from_yaml_str_with_policy(
            &raw,
            display_name,
            Some(resolved.to_path_buf()),
            InventorySource::SopsDecrypted,
            false,
        )
    }

    fn load_file_with_dotenv_and_policy(
        resolved: &Path,
        dotenv: &BTreeMap<String, String>,
        reject_workstation_only: bool,
    ) -> Result<Self, String> {
        let (raw, source) = if is_sops_path(resolved) {
            (
                decrypt_sops_inventory(resolved, dotenv)?,
                InventorySource::SopsDecrypted,
            )
        } else {
            (
                fs::read_to_string(resolved)
                    .map_err(|err| format!("read config {}: {err}", resolved.display()))?,
                InventorySource::Plaintext,
            )
        };
        let display_name = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.yaml");
        Self::load_from_yaml_str_with_policy(
            &raw,
            display_name,
            Some(resolved.to_path_buf()),
            source,
            reject_workstation_only,
        )
    }

    /// Parse and validate plaintext YAML inventory text without leaking raw content in error messages.
    ///
    /// Inline provider secrets are rejected here regardless of `source_path` naming; only the SOPS
    /// decryption loader path (`InventorySource::SopsDecrypted`) permits them.
    pub fn load_from_yaml_str(
        raw: &str,
        source_name: &str,
        source_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::load_from_yaml_str_with_source(
            raw,
            source_name,
            source_path,
            InventorySource::Plaintext,
        )
    }

    #[cfg(test)]
    pub(crate) fn load_decrypted_sops_yaml_str(
        raw: &str,
        source_name: &str,
        source_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::load_from_yaml_str_with_source(
            raw,
            source_name,
            source_path,
            InventorySource::SopsDecrypted,
        )
    }

    /// Parse an already-deployed remote `runtime.yaml` (e.g. written by `v0.7.0` before the
    /// `0.7.0` `minimum_sbc_version` floor existed) without weakening validation for new configs.
    pub fn load_existing_remote_yaml_str(raw: &str, source_name: &str) -> Result<Self, String> {
        Self::load_from_yaml_str_with_source(raw, source_name, None, InventorySource::RemoteRuntime)
    }

    fn load_from_yaml_str_with_source(
        raw: &str,
        source_name: &str,
        source_path: Option<PathBuf>,
        source: InventorySource,
    ) -> Result<Self, String> {
        Self::load_from_yaml_str_with_policy(
            raw,
            source_name,
            source_path,
            source,
            source == InventorySource::RemoteRuntime,
        )
    }

    fn load_from_yaml_str_with_policy(
        raw: &str,
        source_name: &str,
        source_path: Option<PathBuf>,
        source: InventorySource,
        reject_workstation_only: bool,
    ) -> Result<Self, String> {
        let value: Value = serde_yaml_ng::from_str(raw).map_err(|err| {
            let loc = err
                .location()
                .map(|l| format!(" (line {}, column {})", l.line(), l.column()))
                .unwrap_or_default();
            format!("Invalid YAML syntax in {source_name}{loc}")
        })?;
        reject_tagged_yaml_keys(&value, source_name)?;
        let Some(root_map) = value.as_mapping() else {
            return Err(format!(
                "Invalid YAML in {source_name}: top-level document must be a mapping"
            ));
        };

        const LEGACY_TRAFFIC_QUOTA_KEYS: [&str; 4] = [
            "billing_day",
            "plan_total",
            "plan_total_bytes",
            "privileged_reserve",
        ];
        const NODE_QUOTA_KEYS: [&str; 5] = [
            "billing_day",
            "plan_total",
            "plan_total_bytes",
            "privileged_reserve",
            "protection_source",
        ];
        if let Some(ts_map) = root_map
            .get(Value::String("traffic_stats".into()))
            .and_then(Value::as_mapping)
            && let Some(key) = LEGACY_TRAFFIC_QUOTA_KEYS
                .iter()
                .copied()
                .find(|k| ts_map.contains_key(Value::String((*k).into())))
        {
            if source != InventorySource::RemoteRuntime {
                let dest = if key == "plan_total_bytes" {
                    "plan_total"
                } else {
                    key
                };
                return Err(format!(
                    "traffic_stats.{key} moved to nodes.<id>.{dest}; move node-level quota settings under nodes.<id>"
                ));
            }
            if let Some(nodes_map) = root_map
                .get(Value::String("nodes".into()))
                .and_then(Value::as_mapping)
            {
                for (node_key, node_val) in nodes_map {
                    let Some(node_map) = node_val.as_mapping() else {
                        continue;
                    };
                    if let Some(conflict) = NODE_QUOTA_KEYS
                        .iter()
                        .copied()
                        .find(|k| node_map.contains_key(Value::String((*k).into())))
                    {
                        let node_id = node_key.as_str().unwrap_or("<node>");
                        return Err(format!(
                            "ambiguous quota: cannot mix legacy traffic_stats.{key} with nodes.{node_id}.{conflict}"
                        ));
                    }
                }
            }
        }

        if reject_workstation_only {
            if root_map.contains_key(Value::String("notifications".into())) {
                return Err(
                    "notifications is workstation-only and must not appear in remote runtime.yaml"
                        .to_string(),
                );
            }
            if root_map
                .get(Value::String("quota_sync".into()))
                .and_then(Value::as_mapping)
                .is_some_and(|m| m.contains_key(Value::String("alerts".into())))
            {
                return Err(
                    "quota_sync.alerts is workstation-only and must not appear in remote runtime.yaml"
                        .to_string(),
                );
            }
        }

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

        // Smart default: omit `default_protocol` -> Snell when the default node configures `snell_port`, else Trojan.
        if !default_protocol_explicit {
            let target_node = settings
                .default_node
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|id| settings.nodes.get(id))
                .or_else(|| {
                    let pn = settings.portal.node.trim();
                    (!pn.is_empty()).then(|| settings.nodes.get(pn)).flatten()
                })
                .or_else(|| settings.nodes.values().next());
            let has_snell = target_node.is_some_and(|n| n.snell_port.is_some());
            settings.default_protocol = if has_snell {
                Protocol::Snell
            } else {
                Protocol::Trojan
            };
        }

        settings.validate_with_source(source)?;
        Ok(settings)
    }

    /// Canonical default ACME PEM paths `(fullchain.pem, privkey.pem)` for `host`.
    pub fn default_tls_paths(host: &str) -> (String, String) {
        (
            format!("{DEFAULT_TLS_DIR}/{host}/fullchain.pem"),
            format!("{DEFAULT_TLS_DIR}/{host}/privkey.pem"),
        )
    }

    pub fn validate(&mut self) -> Result<(), String> {
        self.validate_with_source(InventorySource::Plaintext)
    }

    fn validate_with_source(&mut self, source: InventorySource) -> Result<(), String> {
        if let Some(contact) = &self.portal.contact {
            self.portal.contact = sbm_model::validate_portal_contact(contact)
                .map_err(|e| format!("portal.contact: {e}"))?;
        }
        let enforce_sbc_floor = source != InventorySource::RemoteRuntime;
        let allow_inline_provider_secret = source == InventorySource::SopsDecrypted;
        if source == InventorySource::RemoteRuntime {
            if !self.notifications.is_empty() {
                return Err(
                    "notifications is workstation-only and must not appear in remote runtime.yaml"
                        .to_string(),
                );
            }
            if self.quota_sync.alerts.is_some() {
                return Err(
                    "quota_sync.alerts is workstation-only and must not appear in remote runtime.yaml"
                        .to_string(),
                );
            }
        }
        if let Some(ref mut email) = self.notifications.email {
            email.validate(allow_inline_provider_secret)?;
        }
        if let Some(ref alerts) = self.quota_sync.alerts {
            alerts.validate()?;
            if alerts.enabled && self.notifications.email.is_none() {
                return Err(
                    "quota_sync.alerts is enabled but notifications.email is not configured; configure notifications.email in a SOPS-encrypted inventory or set quota_sync.alerts.enabled: false"
                        .to_string(),
                );
            }
        }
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

        if self.database_path.as_os_str().is_empty() {
            self.database_path = default_db_path();
        }
        if self.database_path.is_relative() {
            let comps: Vec<String> = self
                .database_path
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            if comps.len() < 2
                || comps.iter().any(|c| c == "..")
                || matches!(
                    comps.first().map(String::as_str),
                    Some("config" | "releases" | "deployments" | ".")
                )
            {
                return Err(format!(
                    "relative database_path ({}) must reside inside a dedicated state subdirectory (e.g. `data/sbm.db`), never at the deployment root or under config/releases/deployments",
                    self.database_path.display()
                ));
            }
        }

        // Publication changes the directory's owner and permissions, not just the file's.
        let dedicated = || "reconcile_status_path requires a dedicated directory".to_string();
        let parent = self.reconcile_status_path.parent().ok_or_else(dedicated)?;
        if self.reconcile_status_path.file_name().is_none()
            || parent.file_name().is_none()
            || self
                .reconcile_status_path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            || [
                "/tmp", "/var/lib", "/var", "/etc", "/run", "/usr", "/opt", "/home", "/var/tmp",
            ]
            .iter()
            .any(|p| parent == Path::new(p))
            || [
                self.database_path.parent(),
                self.server_config_path.parent(),
                self.sync_trigger_path.parent(),
                Some(Path::new(DEFAULT_STATE_DIR)),
            ]
            .contains(&Some(parent))
        {
            return Err(dedicated());
        }

        // Validate nodes map (non-empty, valid node IDs).
        if self.nodes.is_empty() {
            return Err("nodes must define at least one VPS node".to_string());
        }
        for node_id in self.nodes.keys() {
            validate_node_id(node_id)?;
        }

        // Resolve portal.node (auto-default when nodes.len() == 1).
        self.portal.node = self.portal.node.trim().to_string();
        if self.portal.node.is_empty() {
            if self.nodes.len() == 1 {
                self.portal.node = self.nodes.keys().next().cloned().unwrap_or_default();
            } else {
                return Err(
                    "portal.node must be specified when multiple nodes are configured".to_string(),
                );
            }
        }
        if !self.nodes.contains_key(&self.portal.node) {
            return Err(format!(
                "portal.node ({:?}) is not defined in nodes",
                self.portal.node
            ));
        }

        // Resolve default_node (defaults to portal.node).
        if let Some(ref dn) = self.default_node {
            let trimmed = dn.trim().to_string();
            if !self.nodes.contains_key(&trimmed) {
                return Err(format!(
                    "default_node ({trimmed:?}) is not defined in nodes"
                ));
            }
            self.default_node = Some(trimmed);
        } else {
            self.default_node = Some(self.portal.node.clone());
        }

        // Validate routing.direct_domain_suffixes.
        let mut dedup_suffixes = Vec::new();
        let mut seen_suffixes = BTreeSet::new();
        for suffix in &self.routing.direct_domain_suffixes {
            let norm = normalize_domain_only(suffix)?;
            if seen_suffixes.insert(norm.clone()) {
                dedup_suffixes.push(norm);
            }
        }
        self.routing.direct_domain_suffixes = dedup_suffixes;

        // Validate portal allowed_hosts, health bind, and HTTPS settings.
        for h in &mut self.portal.allowed_hosts {
            *h = h.trim().to_string();
            if h.is_empty() {
                return Err("portal.allowed_hosts entries must not be empty".to_string());
            }
        }
        if !is_loopback_host(&self.portal.health_host) {
            return Err(format!(
                "portal.health_host must be a loopback address (got '{}')",
                self.portal.health_host
            ));
        }
        if self.portal.health_port != 0 && self.portal.health_port < 1024 {
            return Err(format!(
                "portal.health_port must be between 1024 and 65535 (got {})",
                self.portal.health_port
            ));
        }
        match self.portal.https.mode {
            HttpsMode::Acme => {
                if self.portal.https.https_port == 0 {
                    return Err(
                        "portal.https.https_port must be 1..=65535 in acme mode".to_string()
                    );
                }
                if self.portal.https.http_port != 0
                    && self.portal.https.http_port == self.portal.https.https_port
                {
                    return Err(
                        "portal.https.http_port and https_port must not be equal".to_string()
                    );
                }
                if self.portal.https.challenge == AcmeChallengeMode::Http
                    && self.portal.https.http_port == 0
                {
                    return Err(
                        "portal.https.http_port must be non-zero when challenge is http"
                            .to_string(),
                    );
                }
            }
            HttpsMode::Manual => {
                if self.portal.https.https_port == 0 {
                    return Err(
                        "portal.https.https_port must be 1..=65535 in manual mode".to_string()
                    );
                }
                let cert_ok = self
                    .portal
                    .https
                    .cert_path
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let key_ok = self
                    .portal
                    .https
                    .key_path
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                if !cert_ok || !key_ok {
                    return Err(
                        "portal.https.cert_path and portal.https.key_path are required in manual mode"
                            .to_string(),
                    );
                }
            }
            HttpsMode::Off => {}
        }

        // Validate minimum_sbc_version compatibility floor.
        self.minimum_sbc_version = self.minimum_sbc_version.trim().to_string();
        let minimum = semver::Version::parse(&self.minimum_sbc_version)
            .map_err(|e| format!("invalid minimum_sbc_version SemVer: {e}"))?;
        let floor = semver::Version::parse(DEFAULT_MINIMUM_SBC_VERSION).expect("valid sbc floor");
        if enforce_sbc_floor && minimum < floor {
            return Err(format!(
                "minimum_sbc_version must be >= {DEFAULT_MINIMUM_SBC_VERSION}"
            ));
        }

        // Validate traffic_stats.
        self.migrate_legacy_quota(source)?;
        if source == InventorySource::SopsDecrypted {
            self.validate_operator()?;
        }
        for (id, node) in &self.nodes {
            if !(1..=31).contains(&node.effective_billing_day()) {
                return Err(format!("nodes.{id}.billing_day must be between 1 and 31"));
            }
            if node.plan_total_bytes == Some(0) {
                return Err(format!("nodes.{id}.plan_total_bytes must be >= 1"));
            }
            if node.protection_source == Some(ProtectionSource::LocalMeter) {
                if node.provider.is_some() {
                    return Err(format!(
                        "nodes.{id}.protection_source local_meter conflicts with provider"
                    ));
                }
                if id != &self.portal.node {
                    return Err(format!(
                        "nodes.{id}.protection_source local_meter is only supported on the portal node"
                    ));
                }
                if node.privileged_reserve.is_none() {
                    return Err(format!(
                        "nodes.{id}.protection_source local_meter requires nodes.{id}.privileged_reserve"
                    ));
                }
            }
            self.resolved_local_plan_reserve_for(id)?;
        }
        if self.traffic_stats.domain_top_n == 0 {
            return Err("traffic_stats.domain_top_n must be >= 1".to_string());
        }
        let _: chrono_tz::Tz = self
            .traffic_stats
            .timezone
            .parse()
            .map_err(|_| format!("invalid IANA timezone: {}", self.traffic_stats.timezone))?;

        // Validate every node entry.
        let portal_node_id = self.portal.node.clone();
        let default_node_id = self
            .default_node
            .clone()
            .unwrap_or_else(|| portal_node_id.clone());
        if self.nodes[&default_node_id].effective_access() != NodeAccessMode::Default {
            return Err("default_node must have access: default".into());
        }
        let portal_https = self.portal.https.clone();
        let portal_health_port = self.portal.health_port;
        let traffic_enabled = self.traffic_stats.enabled;
        let sing_box_version = self.sing_box_version.clone();
        let default_protocol = self.default_protocol;
        let portal_host_raw = self.portal.host.trim().to_string();
        let managed_tls_dir = self.tls_storage_dir();

        for (node_id, node) in &mut self.nodes {
            if let Some(note) = &node.note {
                node.note = sbm_model::validate_node_note(note)
                    .map_err(|err| format!("nodes.{node_id}.note: {err}"))?;
            }
            node.name = node.name.trim().to_string();
            if node.name.is_empty() {
                node.name = node_id.clone();
            }
            node.host = normalize_host(&node.host)?;
            node.ip = node.ip.trim().to_string();
            if node.ip.parse::<IpAddr>().is_err() {
                return Err(format!(
                    "nodes.{node_id}.ip must be a valid IPv4 or IPv6 address (got {:?})",
                    node.ip
                ));
            }
            if !node.billing_multiplier.is_finite() || node.billing_multiplier <= 0.0 {
                return Err(format!(
                    "nodes.{node_id}.billing_multiplier must be finite and > 0.0"
                ));
            }
            if node.trojan_port == 0 || node.hysteria2_port == 0 || node.naive_port == 0 {
                return Err(format!("nodes.{node_id} protocol ports must be 1..=65535"));
            }
            if node.trojan_port == node.naive_port {
                return Err(format!(
                    "nodes.{node_id}.trojan_port and naive_port must not be equal ({})",
                    node.trojan_port
                ));
            }
            if let Some(ref range) = node.hysteria2_port_range {
                node.hysteria2_port_range = Some(normalize_port_range(range)?);
            }
            if node.hysteria2.up_mbps == Some(0) || node.hysteria2.down_mbps == Some(0) {
                return Err(format!(
                    "nodes.{node_id}.hysteria2.up_mbps and down_mbps must be > 0 when set"
                ));
            }

            let api_port = if source == InventorySource::RemoteRuntime {
                let (_api_host, api_port) = split_host_port(&node.connection_api_listen)?;
                if api_port == 0 {
                    return Err(format!(
                        "nodes.{node_id}.connection_api_listen port must be 1..=65535"
                    ));
                }
                api_port
            } else {
                let addr: std::net::SocketAddr =
                    node.connection_api_listen.trim().parse().map_err(|_| {
                        format!(
                            "nodes.{node_id}.connection_api_listen requires a literal loopback socket address (e.g. 127.0.0.1:19090 or [::1]:19090)"
                        )
                    })?;
                if addr.port() == 0 {
                    return Err(format!(
                        "nodes.{node_id}.connection_api_listen port must be 1..=65535"
                    ));
                }
                if !addr.ip().is_loopback() {
                    return Err(format!(
                        "nodes.{node_id}.connection_api_listen requires a literal loopback IP"
                    ));
                }
                node.connection_api_listen = addr.to_string();
                let api_port = addr.port();
                if api_port == node.trojan_port
                    || api_port == node.naive_port
                    || Some(api_port) == node.snell_port
                {
                    return Err(format!(
                        "nodes.{node_id}.connection_api_listen port {api_port} conflicts with a TCP proxy port"
                    ));
                }
                api_port
            };

            // Resolve TLS paths when enabled (auto-deriving managed ACME/manual cert paths when omitted).
            if node.tls.enabled {
                let effective_portal_host =
                    if portal_host_raw.is_empty() && *node_id == portal_node_id {
                        node.host.clone()
                    } else {
                        portal_host_raw.to_ascii_lowercase()
                    };
                let (default_cert, default_key) = if *node_id != portal_node_id {
                    let present =
                        |v: &Option<String>| v.as_ref().is_some_and(|s| !s.trim().is_empty());
                    let cert = present(&node.tls.certificate_path);
                    let key = present(&node.tls.key_path);
                    if cert != key || (!cert && portal_https.mode != HttpsMode::Acme) {
                        return Err(format!(
                            "nodes.{node_id}: specify both tls.certificate_path and tls.key_path for manual edge TLS"
                        ));
                    }
                    Self::default_tls_paths(&node.host)
                } else if portal_https.mode == HttpsMode::Manual
                    && node.host == effective_portal_host
                {
                    (
                        portal_https.cert_path.clone().unwrap_or_default(),
                        portal_https.key_path.clone().unwrap_or_default(),
                    )
                } else {
                    let host_dir = managed_tls_dir.join(&node.host);
                    (
                        host_dir
                            .join("fullchain.pem")
                            .to_string_lossy()
                            .into_owned(),
                        host_dir.join("privkey.pem").to_string_lossy().into_owned(),
                    )
                };
                if node
                    .tls
                    .certificate_path
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                {
                    node.tls.certificate_path = Some(default_cert);
                }
                if node
                    .tls
                    .key_path
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                {
                    node.tls.key_path = Some(default_key);
                }
                match &node.tls.server_name {
                    None => {
                        node.tls.server_name = Some(node.host.clone());
                    }
                    Some(sn) => {
                        let norm_sn = normalize_host(sn)?;
                        if norm_sn != node.host {
                            return Err(format!(
                                "nodes.{node_id}.tls.server_name ({norm_sn}) must match nodes.{node_id}.host ({})",
                                node.host
                            ));
                        }
                        node.tls.server_name = Some(norm_sn);
                    }
                }
            }

            if let Some(ref mut provider) = node.provider {
                provider.validate(node_id, allow_inline_provider_secret)?;
            }

            // Validate portal-node TCP port conflicts.
            if *node_id == portal_node_id {
                if portal_health_port != 0 {
                    if portal_health_port == node.trojan_port
                        || portal_health_port == node.naive_port
                    {
                        return Err(format!(
                            "portal.health_port ({portal_health_port}) conflicts with nodes.{node_id} trojan_port or naive_port"
                        ));
                    }
                    if (source != InventorySource::RemoteRuntime || traffic_enabled)
                        && portal_health_port == api_port
                    {
                        return Err(format!(
                            "portal.health_port ({portal_health_port}) conflicts with nodes.{node_id}.connection_api_listen port"
                        ));
                    }
                }
                if portal_https.mode != HttpsMode::Off {
                    let reserved_tcp = [portal_https.http_port, portal_https.https_port];
                    for p in reserved_tcp {
                        if p == 0 {
                            continue;
                        }
                        if node.trojan_port == p || node.naive_port == p {
                            return Err(format!(
                                "nodes.{node_id} TCP protocol port ({p}) conflicts with portal.https port"
                            ));
                        }
                        if source != InventorySource::RemoteRuntime && api_port == p {
                            return Err(format!(
                                "nodes.{node_id}.connection_api_listen port ({p}) conflicts with portal.https port"
                            ));
                        }
                    }
                }
            }

            // Validate Snell port, sing-box version >= 1.14.0, and TCP port conflicts.
            if let Some(snell_port) = node.snell_port {
                if !version_at_least(&sing_box_version, (1, 14, 0)) {
                    return Err(format!(
                        "Snell v6 requires sing_box_version >= 1.14.0 (got {sing_box_version})"
                    ));
                }
                if snell_port == 0 {
                    return Err(format!("nodes.{node_id}.snell_port must be 1..=65535"));
                }
                let mut forbidden = vec![node.trojan_port, node.naive_port];
                if *node_id == portal_node_id {
                    if portal_health_port != 0 {
                        forbidden.push(portal_health_port);
                    }
                    if portal_https.mode != HttpsMode::Off {
                        if portal_https.http_port != 0 {
                            forbidden.push(portal_https.http_port);
                        }
                        if portal_https.https_port != 0 {
                            forbidden.push(portal_https.https_port);
                        }
                    }
                }
                if forbidden.contains(&snell_port) {
                    return Err(format!(
                        "nodes.{node_id}.snell_port ({snell_port}) conflicts with another reserved or configured TCP port"
                    ));
                }
            } else if *node_id == default_node_id && default_protocol == Protocol::Snell {
                return Err(format!(
                    "default_protocol is snell, but nodes.{node_id}.snell_port is not configured"
                ));
            }
        }

        // Normalize portal.host (defaults to portal node's host when omitted).
        if self.portal.host.trim().is_empty() {
            self.portal.host = self
                .nodes
                .get(&self.portal.node)
                .map(|n| n.host.clone())
                .unwrap_or_default();
        } else {
            self.portal.host = normalize_host(&self.portal.host)?;
        }
        if self.portal.https.mode == HttpsMode::Acme && self.portal.host.parse::<IpAddr>().is_ok() {
            return Err(format!(
                "portal.host must be a DNS domain (not an IP address) when portal.https.mode is acme (got '{}')",
                self.portal.host
            ));
        }

        for id in self
            .nodes
            .keys()
            .filter(|id| id.as_str() != self.portal_node_id())
        {
            self.to_edge_runtime_config(id)?;
        }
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

    /// Legacy inventories remain readable, but operators must opt each edge in before deployment.
    pub fn require_explicit_edge_access(&self, id: &str) -> Result<(), String> {
        let node = self
            .nodes
            .get(id)
            .ok_or_else(|| format!("unknown node {id}"))?;
        if id != self.portal_node_id() && node.access.is_none() {
            return Err(format!(
                "set nodes.{id}.access: explicit or default in inventory.yaml"
            ));
        }
        Ok(())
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

    pub fn effective_quota_sync_alerts(&self) -> Option<QuotaSyncAlertSettings> {
        let alerts = self.quota_sync.alerts.clone().unwrap_or_default();
        (alerts.enabled && self.notifications.email.is_some()).then_some(alerts)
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

    /// Serialize a VPS-safe `runtime.yaml` directly from validated [`ServerSettings`],
    /// stripping workstation-only fields (`ssh_target`, `provider`, `upstream_cache_root`),
    /// resetting privileged execution paths to canonical VPS defaults, and resolving relative
    /// `database_path` under `/opt/sing-box-manager`.
    pub fn to_remote_runtime_yaml(&self) -> Result<String, String> {
        self.to_remote_runtime_yaml_for_root(crate::provision::DEFAULT_REMOTE_ROOT)
    }

    /// Same as [`Self::to_remote_runtime_yaml`], resolving any relative `database_path` under `remote_root`.
    pub fn to_remote_runtime_yaml_for_root(&self, remote_root: &str) -> Result<String, String> {
        self.validate_operator()?;
        let mut remote = self.clone();
        remote.config_path = None;
        remote.upstream_cache_root = default_upstream_cache_root();
        remote.sync_trigger_path = default_sync_trigger();
        remote.server_config_path = default_server_config_path();
        remote.reconcile_status_path = default_reconcile_status_path();
        remote.sing_box_binary = default_sing_box_binary();
        remote.sing_box_service = default_sing_box_service();
        if !remote.config_root.is_relative() {
            remote.config_root = default_config_root();
        }
        if !remote.releases_root.is_relative() {
            remote.releases_root = default_releases_root();
        }
        if remote.database_path.is_relative() {
            remote.database_path = PathBuf::from(remote_root).join(&remote.database_path);
        }

        let norm_health_host = remote
            .portal
            .health_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let mut allowed_hosts = Vec::new();
        for host in [
            "localhost",
            "127.0.0.1",
            norm_health_host.as_str(),
            remote.portal.host.as_str(),
        ] {
            if !host.is_empty() && !allowed_hosts.iter().any(|h| h == host) {
                allowed_hosts.push(host.to_string());
            }
        }
        for extra in &remote.portal.allowed_hosts {
            if !allowed_hosts.iter().any(|h| h == extra) {
                allowed_hosts.push(extra.clone());
            }
        }
        remote.portal.allowed_hosts = allowed_hosts;

        remote.notifications = NotificationsSettings::default();
        remote.quota_sync.alerts = None;

        for node in remote.nodes.values_mut() {
            node.ssh_target = None;
            if node.provider.is_some() {
                node.protection_source = Some(ProtectionSource::Provider);
                node.provider = None;
            }
        }

        let yaml = serde_yaml_ng::to_string(&remote)
            .map_err(|err| format!("serialize remote runtime.yaml: {err}"))?;
        let verified =
            Self::load_existing_remote_yaml_str(&yaml, "runtime.yaml").map_err(|err| {
                format!("internal error: generated runtime.yaml failed validation: {err}")
            })?;
        debug_assert!(verified.notifications.is_empty() && verified.quota_sync.alerts.is_none());
        Ok(yaml)
    }
}

fn deserialize_required_secret<'de, D>(deserializer: D) -> Result<Secret<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)
        .map_err(|_| serde::de::Error::custom("expected a string secret"))?;
    Ok(Secret::new(raw))
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    match Option::<OneOrMany>::deserialize(deserializer)? {
        None => Ok(Vec::new()),
        Some(OneOrMany::One(s)) => Ok(vec![s]),
        Some(OneOrMany::Many(v)) => Ok(v),
    }
}

fn validate_email_address(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 254 || !trimmed.is_ascii() {
        return Err(format!("{field} must be a valid email address"));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(format!("{field} must be a valid email address"));
    };
    let is_atext = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'!'
                    | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            )
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(is_atext)
    {
        return Err(format!("{field} must be a valid email address"));
    }
    if domain.is_empty()
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || domain.contains('@')
        || !domain.contains('.')
    {
        return Err(format!("{field} must be a valid email address"));
    }
    let norm_domain = normalize_domain_only(domain)
        .map_err(|_| format!("{field} must be a valid email address"))?;
    Ok(format!("{local}@{norm_domain}"))
}

/// Strip scalar values echoed by serde deserialization errors (both backtick-delimited `` `12345` ``
/// and double-quoted `"bad-string"`) while preserving field names and unknown-field identifiers.
fn redact_serde_error_values(msg: &str) -> String {
    // Redact raw scalar inputs echoed by serde `invalid type:` / `invalid value:` / `unknown variant`.
    if !msg.contains("invalid type:")
        && !msg.contains("invalid value:")
        && !msg.contains("unknown variant")
    {
        return msg.to_string();
    }
    fn redact_delimited(input: &str, quote: char) -> String {
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(start) = rest.find(quote) {
            out.push_str(&rest[..start]);
            let after = &rest[start + quote.len_utf8()..];
            if let Some(end) = after.find(quote) {
                out.push(quote);
                out.push_str("[redacted]");
                out.push(quote);
                rest = &after[end + quote.len_utf8()..];
            } else {
                out.push(quote);
                out.push_str("[redacted]");
                return out;
            }
        }
        out.push_str(rest);
        out
    }
    let step1 = redact_delimited(msg, '`');
    redact_delimited(&step1, '"')
}

pub(crate) fn normalize_host(raw: &str) -> Result<String, String> {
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

pub(crate) fn normalize_port_range(raw: &str) -> Result<String, String> {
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

pub(crate) fn version_at_least(raw: &str, min: (u64, u64, u64)) -> bool {
    let floor = sbm_model::Version::new(min.0, min.1, min.2);
    parse_version(raw).is_some_and(|v| !v.cmp_precedence(&floor).is_lt())
}

/// Return true if `host` is a loopback address (`localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    sbm_model::is_loopback_host(host.trim())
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

    fn quota_fixture(stats: &str, main: &str, edge: &str) -> String {
        format!(
            "sing_box_version: 1.14.10
portal: {{node: main}}
traffic_stats: {{{stats}}}
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls: {{enabled: false}}
    {main}
  edge:
    host: edge.example.com
    ip: 198.51.100.2
    tls: {{enabled: false}}
    {edge}
"
        )
    }

    #[test]
    fn legacy_quota_is_remote_only_and_unambiguous() {
        for (field, value, current) in [
            ("billing_day", "7", "billing_day"),
            ("plan_total", "1KiB", "plan_total_bytes"),
            ("plan_total_bytes", "1024", "plan_total"),
            ("privileged_reserve", "10%", "privileged_reserve"),
        ] {
            for raw_val in [value, "null"] {
                let legacy = format!("{field}: {raw_val}");
                let raw = quota_fixture(&legacy, "", "");
                for result in [
                    ServerSettings::load_from_yaml_str(&raw, "fixture", None),
                    ServerSettings::load_decrypted_sops_yaml_str(&raw, "fixture", None),
                ] {
                    let err = result.unwrap_err();
                    assert!(
                        err.contains(&format!("traffic_stats.{field} moved to"))
                            && err.contains("nodes.<id>"),
                        "{err}"
                    );
                }
            }
            let legacy = format!("{field}: {value}");
            for (main_extra, edge_extra) in [
                (format!("{current}: {value}"), String::new()),
                ("plan_total_bytes: 2048".into(), String::new()),
                ("protection_source: provider".into(), String::new()),
                ("billing_day: null".into(), String::new()),
                (String::new(), "billing_day: 3".into()),
            ] {
                let mixed = quota_fixture(&legacy, &main_extra, &edge_extra);
                let err =
                    ServerSettings::load_existing_remote_yaml_str(&mixed, "fixture").unwrap_err();
                assert!(err.contains("ambiguous"), "{err}");
            }
        }
        assert!(
            ServerSettings::load_from_yaml_str(
                &quota_fixture("plan_total: ''", "", ""),
                "fixture",
                None,
            )
            .unwrap_err()
            .contains("traffic_stats.plan_total moved to")
        );

        for key in ["plan_total", "plan_total_bytes"] {
            let raw = quota_fixture(
                &format!("enabled: true, billing_day: 7, {key}: 1KiB, privileged_reserve: 25%"),
                "",
                "",
            );
            let mut s = ServerSettings::load_existing_remote_yaml_str(&raw, "fixture").unwrap();
            assert_eq!(s.portal_node().billing_day, Some(7));
            assert_eq!(s.portal_node().plan_total_bytes, Some(1024));
            assert_eq!(
                s.resolved_plan_reserve().unwrap().unwrap().reserve_bytes(),
                256
            );
            let edge = &s.nodes["edge"];
            assert_eq!(edge.billing_day, None);
            assert_eq!(edge.plan_total_bytes, None);
            assert_eq!(edge.privileged_reserve, None);
            s.validate().unwrap();
            let runtime = s.to_remote_runtime_yaml().unwrap();
            ServerSettings::load_from_yaml_str(&runtime, "runtime.yaml", None).unwrap();
        }
    }

    #[test]
    fn provider_projection_prevents_local_protection() {
        let provider = "provider: {type: kiwivm, veid: 123456, api_key_env: TEST_KEY}";
        let raw = quota_fixture("enabled: false", provider, "");
        let s = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap();
        assert!(s.requires_runtime_capability());
        for extra in ["", "\n    plan_total: 1GiB"] {
            let main = format!("{provider}\n    privileged_reserve: 10%{extra}");
            let raw = quota_fixture(
                if extra.is_empty() {
                    "enabled: false"
                } else {
                    "enabled: true"
                },
                &main,
                "",
            );
            let s = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap();
            assert!(s.resolved_plan_reserve().unwrap().is_none());
            let runtime = s.to_remote_runtime_yaml_for_root("/opt/sbm").unwrap();
            assert!(runtime.contains("protection_source: provider"));
            assert!(!runtime.contains("provider:") && !runtime.contains("TEST_KEY"));
            let remote =
                ServerSettings::load_from_yaml_str(&runtime, "runtime.yaml", None).unwrap();
            assert!(remote.portal_node().provider.is_none());
            assert!(remote.portal_node().is_provider_managed());
            assert!(remote.resolved_plan_reserve().unwrap().is_none());
            // Orphaned protection_source: provider without provider must not pass operator export.
            assert!(
                remote
                    .to_remote_runtime_yaml_for_root("/opt/sbm")
                    .unwrap_err()
                    .contains("requires nodes.main.provider")
            );
        }
        // SOPS operator inventory rejects orphaned protection_source: provider.
        let orphan_raw = quota_fixture(
            "",
            "protection_source: provider\n    privileged_reserve: 10%",
            "",
        );
        assert!(
            ServerSettings::load_decrypted_sops_yaml_str(&orphan_raw, "inv.sops.yaml", None)
                .unwrap_err()
                .contains("requires nodes.main.provider")
        );
        // Plaintext load_operator also rejects orphaned protection_source: provider.
        let tmp_dir = std::env::temp_dir().join(format!("sbm-orphan-prov-{}", std::process::id()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let inv_path = tmp_dir.join("inventory.yaml");
        fs::write(&inv_path, &orphan_raw).unwrap();
        assert!(
            ServerSettings::load_operator(Some(&inv_path), &tmp_dir, &BTreeMap::new())
                .unwrap_err()
                .contains("requires nodes.main.provider")
        );
        fs::remove_dir_all(&tmp_dir).unwrap();

        let raw = quota_fixture(
            "",
            &format!("{provider}\n    protection_source: local_meter"),
            "",
        );
        assert!(
            ServerSettings::load_from_yaml_str(&raw, "fixture", None)
                .unwrap_err()
                .contains("conflicts with provider")
        );
        // local_meter on portal without privileged_reserve is rejected.
        assert!(
            ServerSettings::load_from_yaml_str(
                &quota_fixture("enabled: true", "protection_source: local_meter", ""),
                "fixture",
                None,
            )
            .unwrap_err()
            .contains("requires nodes.main.privileged_reserve")
        );
        // Edge quota fields never leak into EdgeRuntimeConfig or alter node_spec_digest.
        let base_edge =
            ServerSettings::load_from_yaml_str(&quota_fixture("", "", ""), "base", None)
                .unwrap()
                .to_edge_runtime_config("edge")
                .unwrap();
        let rich_edge = ServerSettings::load_from_yaml_str(
            &quota_fixture(
                "enabled: true",
                "",
                &format!("billing_day: 25\n    plan_total: 2TiB\n    privileged_reserve: 10%\n    {provider}"),
            ),
            "rich",
            None,
        )
        .unwrap()
        .to_edge_runtime_config("edge")
        .unwrap();
        assert_eq!(base_edge.node_spec_digest(), rich_edge.node_spec_digest());
        let edge_yaml = serde_yaml_ng::to_string(&rich_edge).unwrap();
        for forbidden in [
            "billing_day",
            "plan_total",
            "privileged_reserve",
            "protection_source",
            "provider",
        ] {
            assert!(
                !edge_yaml.contains(forbidden),
                "{forbidden} leaked into EdgeRuntimeConfig"
            );
        }
    }

    #[test]
    fn quota_validation_covers_non_portal_nodes() {
        for (input, message) in [
            ("billing_day: 0", "billing_day"),
            ("billing_day: 32", "billing_day"),
            ("plan_total: 0", "plan_total_bytes"),
            (
                "privileged_reserve: 10%",
                "on non-portal nodes requires a billing provider",
            ),
            (
                "protection_source: local_meter",
                "only supported on the portal node",
            ),
        ] {
            let raw = quota_fixture("enabled: true", "", input);
            let err = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap_err();
            assert!(
                err.contains("nodes.edge.") && err.contains(message),
                "{err}"
            );
        }
    }

    #[test]
    fn connection_api_requires_literal_loopback_and_distinct_tcp_port() {
        for (addr, valid) in [
            ("0.0.0.0:19090", false),
            ("192.0.2.1:19090", false),
            ("192.168.1.1:19090", false),
            ("localhost:19090", false),
            ("::1:19090", false),
            ("[127.0.0.1]:19090", false),
            ("127.0.0.1:0", false),
            ("127.0.0.1:8443", false),
            ("127.0.0.1:8444", false),
            ("127.0.0.1:8445", false),
            ("127.0.0.1:47071", false),
            ("127.0.0.1:19090", true),
            (" 127.0.0.1:19090 ", true),
            ("[::1]:19090", true),
        ] {
            let raw = quota_fixture(
                "enabled: false",
                &format!(
                    "trojan_port: 8443\n    naive_port: 8444\n    snell_port: 8445\n    connection_api_listen: '{addr}'"
                ),
                "",
            );
            let result = ServerSettings::load_from_yaml_str(&raw, "fixture", None);
            if valid {
                let s = result.unwrap();
                assert_eq!(s.portal_node().connection_api_listen, addr.trim());
            } else {
                let err = result.unwrap_err();
                assert!(
                    err.contains("nodes.main.connection_api_listen")
                        || err.contains("portal.health_port"),
                    "{addr}: {err}"
                );
            }
        }
        // Conflicts with portal.https http_port/https_port when HTTPS is active.
        for port in [80, 443] {
            let raw = format!(
                r#"
sing_box_version: 1.14.10
portal:
  host: vpn.example.com
  https:
    mode: acme
    email: admin@example.com
    http_port: 80
    https_port: 443
  health_host: 127.0.0.1
  health_port: 47071
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    connection_api_listen: 127.0.0.1:{port}
    tls:
      enabled: false
"#
            );
            let err = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap_err();
            assert!(
                err.contains("connection_api_listen") && err.contains("portal.https"),
                "{port}: {err}"
            );
        }
        // Historical RemoteRuntime still tolerates legacy localhost:19090 for upgrade/rollback.
        let legacy_remote = quota_fixture(
            "enabled: false",
            "connection_api_listen: localhost:19090",
            "",
        );
        ServerSettings::load_existing_remote_yaml_str(&legacy_remote, "legacy-runtime.yaml")
            .unwrap();
    }

    #[test]
    fn loads_public_example_inventory_yaml() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf();
        let settings = ServerSettings::load(Some(&root.join("config/inventory/example.yaml")))
            .expect("load example.yaml");
        assert_eq!(settings.sing_box_version, "1.14.10");
        assert_eq!(settings.default_protocol, Protocol::Snell);
        assert_eq!(settings.portal_node_id(), "main");
        assert_eq!(settings.portal.host, "vpn.example.com");
        assert_eq!(settings.portal_node().trojan_port, 8443);
        assert_eq!(settings.portal_node().hysteria2_port, 443);
        assert_eq!(
            settings.portal_node().tls.certificate_path.as_deref(),
            Some("/var/lib/sing-box-manager/tls/vpn.example.com/fullchain.pem")
        );
        assert_eq!(
            settings.connection_api_host_port().expect("host port"),
            ("127.0.0.1".to_string(), 19090)
        );
    }

    #[test]
    fn validates_loopback_health_bind_node_ip_multiplier_and_database_path() {
        let yaml = r#"
sing_box_version: 1.14.3
default_protocol: trojan
database_path: /custom/state/sbm.db
portal:
  health_host: 127.0.0.1
  health_port: 47071
traffic_stats:
  enabled: true
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    connection_api_listen: 127.0.0.1:19090
    tls:
      enabled: false
"#;
        let mut parsed =
            ServerSettings::load_from_yaml_str(yaml, "fixture.yaml", None).expect("parse yaml");
        assert_eq!(parsed.database_path, PathBuf::from("/custom/state/sbm.db"));
        assert_eq!(parsed.portal_node_id(), "main");
        assert_eq!(parsed.portal.host, "vpn.example.com");

        for parent in [
            Path::new("/"),
            Path::new("/tmp"),
            Path::new("/var/lib"),
            Path::new("/tmp/sub/.."),
            parsed.database_path.parent().unwrap(),
            parsed.server_config_path.parent().unwrap(),
        ] {
            let mut bad = parsed.clone();
            bad.reconcile_status_path = parent.join("status.json");
            assert!(
                bad.validate()
                    .unwrap_err()
                    .contains("reconcile_status_path")
            );
        }
        for path in [
            "/var/lib/sbm-reconcile/..",
            "/var/lib/sing-box-manager/status.json",
            "/custom/trigger/status.json",
        ] {
            let mut bad = parsed.clone();
            bad.sync_trigger_path = "/custom/trigger/sync".into();
            bad.reconcile_status_path = path.into();
            assert!(
                bad.validate()
                    .unwrap_err()
                    .contains("reconcile_status_path")
            );
        }
        let mut dedicated = parsed.clone();
        dedicated.reconcile_status_path = "/tmp/reconcile/status.json".into();
        dedicated.validate().unwrap();

        for bad_rel_db in [
            "sbm.db",
            "config/sbm.db",
            "releases/sbm.db",
            "deployments/sbm.db",
        ] {
            let mut bad_db = parsed.clone();
            bad_db.database_path = PathBuf::from(bad_rel_db);
            assert!(
                bad_db.validate().is_err(),
                "relative database_path {bad_rel_db:?} must be rejected"
            );
        }
        let mut ok_rel_db = parsed.clone();
        ok_rel_db.database_path = PathBuf::from("data/sbm.db");
        assert!(ok_rel_db.validate().is_ok());

        // Reject public health bind
        let mut bad_bind = parsed.clone();
        bad_bind.portal.health_host = "0.0.0.0".to_string();
        assert!(bad_bind.validate().is_err());

        // Reject non-IP string in node.ip
        let mut bad_ip = parsed.clone();
        bad_ip.nodes.get_mut("main").unwrap().ip = "not-an-ip.example.com".to_string();
        assert!(bad_ip.validate().is_err());

        // Discount multiplier (0.5) is valid; <= 0.0 is rejected.
        parsed.nodes.get_mut("main").unwrap().billing_multiplier = 0.5;
        assert!(parsed.validate().is_ok());
        parsed.nodes.get_mut("main").unwrap().billing_multiplier = 0.0;
        assert!(parsed.validate().is_err());
    }

    #[test]
    fn rejects_unknown_or_removed_secret_keys_and_redacts_yaml_syntax_errors() {
        let unknown = r#"
unknown_top_key: true
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
        let err = ServerSettings::load_from_yaml_str(unknown, "bad.sops.yaml", None)
            .expect_err("unknown keys must fail");
        assert!(err.contains("unknown_top_key"));

        for legacy_secret in [
            "client_signing_key: abc\nnodes:\n  main:\n    host: a.example.com\n    ip: 1.1.1.1\n",
            "portal:\n  subscription_secret: abc\nnodes:\n  main:\n    host: a.example.com\n    ip: 1.1.1.1\n",
            "nodes:\n  main:\n    host: a.example.com\n    ip: 1.1.1.1\n    connection_api_secret: abc\n",
            "nodes:\n  main:\n    host: a.example.com\n    ip: 1.1.1.1\n    hysteria2:\n      obfs_password: abc\n",
            "nodes:\n  main:\n    host: a.example.com\n    ip: 1.1.1.1\n    snell:\n      psk: abc\n",
        ] {
            assert!(
                ServerSettings::load_from_yaml_str(legacy_secret, "legacy.yaml", None).is_err(),
                "legacy secret field should be rejected: {legacy_secret}"
            );
        }

        let broken = "secret: [unterminated-super-secret-value\n";
        let syntax_err = ServerSettings::load_from_yaml_str(broken, "prod.sops.yaml", None)
            .expect_err("syntax error");
        assert!(syntax_err.contains("Invalid YAML syntax in prod.sops.yaml"));
        assert!(!syntax_err.contains("unterminated-super-secret-value"));
    }

    #[test]
    fn snell_floor_uses_semver_precedence() {
        for tag in ["vv1.14.3", "1.14.0-rc1", "1.14.0-rc.1+build.1", "1.14.03"] {
            assert!(!version_at_least(tag, (1, 14, 0)), "{tag}");
        }
        for tag in ["1.14.0", "v1.14.0", "1.14.3+build.1", "v1.14.1-rc.1"] {
            assert!(version_at_least(tag, (1, 14, 0)), "{tag}");
        }
    }

    #[test]
    fn smart_default_protocol_and_snell_port_validation_work() {
        let no_snell = r#"
sing_box_version: 1.14.3
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
        let parsed = ServerSettings::load_from_yaml_str(no_snell, "a.yaml", None).unwrap();
        assert_eq!(parsed.default_protocol, Protocol::Trojan);

        let with_snell = r#"
sing_box_version: 1.14.3
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    snell_port: 10443
    tls:
      enabled: false
"#;
        let parsed = ServerSettings::load_from_yaml_str(with_snell, "b.yaml", None).unwrap();
        assert_eq!(parsed.default_protocol, Protocol::Snell);

        // Multi-node where default_node lacks snell_port while portal.node has snell_port
        // must infer Trojan (not Snell) when default_protocol is omitted.
        let multi = r#"
sing_box_version: 1.14.3
default_node: jp
portal:
  node: hk
nodes:
  hk:
    host: hk.example.com
    ip: 198.51.100.1
    snell_port: 10443
    tls:
      enabled: false
  jp:
    host: jp.example.com
    ip: 198.51.100.2
    tls:
      enabled: false
"#;
        let parsed_multi = ServerSettings::load_from_yaml_str(multi, "multi.yaml", None).unwrap();
        assert_eq!(parsed_multi.default_protocol, Protocol::Trojan);
    }

    #[test]
    fn portal_notes_are_normalized_redacted_and_preserved() {
        let base = "sing_box_version: 1.14.3\nportal: {host: vpn.example.org}\nnodes:\n  main:\n    host: vpn.example.org\n    ip: 192.0.2.1\n    tls: {enabled: false}\n";
        let with_contact = |value: &str| {
            ServerSettings::load_from_yaml_str(
                &base.replace("{host:", &format!("{{contact: '{value}', host:")),
                "fixture",
                None,
            )
        };
        let contact = with_contact("  private  ").unwrap();
        assert!(contact.requires_runtime_capability());
        let debug = format!("{:?}", contact.portal);
        assert!(debug.contains("[REDACTED]") && !debug.contains("private"));
        let yaml = contact.to_remote_runtime_yaml().unwrap();
        let remote = ServerSettings::load_existing_remote_yaml_str(&yaml, "fixture").unwrap();
        assert_eq!(remote.portal.contact.as_deref(), Some("private"));
        assert!(
            !with_contact("  ")
                .unwrap()
                .to_remote_runtime_yaml()
                .unwrap()
                .contains("contact:")
        );
        let error = with_contact("private/sub/token").unwrap_err();
        assert!(error.contains("portal.contact") && !error.contains("private"));
        for suffix in ["", "    note: null", "    note: '   '"] {
            let raw = format!("{base}{suffix}");
            let parsed = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap();
            assert!(!parsed.has_node_notes());
            assert!(!parsed.to_remote_runtime_yaml().unwrap().contains("note:"));
            assert!(
                !ServerSettings::load_existing_remote_yaml_str(&raw, "fixture")
                    .unwrap()
                    .has_node_notes()
            );
        }
        let raw = format!("{base}    note: '  香港专线  '\n    ssh_target: private-alias");
        let parsed = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap();
        assert!(parsed.has_node_notes());
        let debug = format!("{:?}", parsed.portal_node());
        assert!(debug.contains("note: Some(\"[REDACTED]\")"));
        assert!(!debug.contains("香港") && !debug.contains("private-alias"));
        let yaml = parsed.to_remote_runtime_yaml().unwrap();
        let remote = ServerSettings::load_existing_remote_yaml_str(&yaml, "fixture").unwrap();
        assert_eq!(remote.portal_node().note.as_deref(), Some("香港专线"));
        let invalid = format!("{base}    note: 'hidden/sub/token'");
        for result in [
            ServerSettings::load_from_yaml_str(&invalid, "fixture", None),
            ServerSettings::load_existing_remote_yaml_str(&invalid, "fixture"),
        ] {
            let err = result.unwrap_err();
            assert!(err.contains("note") && !err.contains("hidden"));
        }
    }

    #[test]
    fn serializes_remote_runtime_yaml_stripping_workstation_paths_and_ssh_targets() {
        let yaml = r#"
sing_box_version: 1.14.3
upstream_cache_root: /tmp/custom-cache
portal:
  node: hk-01
  host: vpn.example.com
nodes:
  hk-01:
    name: Hong Kong 01
    ssh_target: sbm-hk-01
    host: vpn.example.com
    ip: 198.51.100.1
    billing_multiplier: 2.0
    snell_port: 10443
    tls:
      enabled: false
  jp-01:
    name: Japan 01
    ssh_target: sbm-jp-01
    host: jp.example.com
    ip: 198.51.100.2
    billing_multiplier: 1.0
    tls:
      enabled: false
"#;
        let parsed = ServerSettings::load_from_yaml_str(yaml, "prod.yaml", None).unwrap();
        assert_eq!(
            parsed.all_direct_exception_hosts(),
            vec!["vpn.example.com", "jp.example.com"]
        );
        let derived = parsed.to_remote_runtime_yaml().unwrap();
        assert!(!derived.contains("upstream_cache_root"));
        assert!(!derived.contains("/tmp/custom-cache"));
        assert!(!derived.contains("ssh_target"));
        assert!(!derived.contains("sbm-hk-01"));
        assert!(derived.contains("vpn.example.com"));
        assert!(derived.contains("jp.example.com"));

        // Derived YAML parses cleanly back into ServerSettings, resets privileged overrides,
        // and resolves relative database_path under remote_root.
        let mut with_overrides = parsed;
        with_overrides.database_path = PathBuf::from("data/sbm.db");
        with_overrides.sing_box_binary = PathBuf::from("/tmp/unprivileged/sing-box");
        with_overrides.server_config_path = PathBuf::from("/tmp/unprivileged/config.json");
        with_overrides.sync_trigger_path = PathBuf::from("/tmp/unprivileged/trigger");
        with_overrides.reconcile_status_path = PathBuf::from("/tmp/unprivileged/status.json");
        let derived_custom = with_overrides
            .to_remote_runtime_yaml_for_root("/srv/sbm")
            .unwrap();
        assert!(!derived_custom.contains("/tmp/unprivileged"));
        let reloaded =
            ServerSettings::load_from_yaml_str(&derived_custom, "runtime.yaml", None).unwrap();
        assert_eq!(reloaded.nodes.len(), 2);
        assert_eq!(reloaded.nodes["hk-01"].snell_port, Some(10443));
        assert_eq!(reloaded.nodes["hk-01"].ssh_target, None);
        assert_eq!(
            reloaded.database_path,
            PathBuf::from("/srv/sbm/data/sbm.db")
        );
        assert_eq!(
            reloaded.sing_box_binary,
            PathBuf::from(DEFAULT_SING_BOX_BINARY)
        );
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
    fn typed_yaml_errors_never_disclose_scalar_values() {
        let bad_yaml = r#"
sing_box_version: 1.14.3
portal:
  health_port: "not-a-port-111111111111"
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
        let err = ServerSettings::load_from_yaml_str(bad_yaml, "prod.sops.yaml", None)
            .expect_err("string port must fail typed parse");
        assert!(!err.contains("111111111111"), "leaked scalar value: {err}");
    }

    #[test]
    fn reserve_requires_enabled_plan_and_round_trips() {
        for (enabled, total, reserve, expected) in [
            (true, "1000", "12.5%", Some(125)),
            (true, "2KiB", "1.5KiB", Some(1536)),
            (false, "1000", "10%", None),
            (true, "null", "10%", None),
            (true, "1", "1%", None),
            (true, "10", "10B", None),
            (true, "10", "11B", None),
        ] {
            let yaml = format!(
                "sing_box_version: 1.14.10
traffic_stats:
  enabled: {enabled}
nodes:
  main:
    plan_total: {total}
    privileged_reserve: '{reserve}'
    host: vpn.example.com
    ip: 198.51.100.1
    tls: {{enabled: false}}"
            );
            let result = ServerSettings::load_from_yaml_str(&yaml, "test.yaml", None);
            let Some(bytes) = expected else {
                assert!(result.is_err(), "{yaml}");
                continue;
            };
            let settings = result.unwrap();
            let runtime = settings.to_remote_runtime_yaml().unwrap();
            let remote =
                ServerSettings::load_existing_remote_yaml_str(&runtime, "runtime.yaml").unwrap();
            assert_eq!(
                settings.portal_node().privileged_reserve,
                remote.portal_node().privileged_reserve
            );
            assert_eq!(
                remote
                    .resolved_plan_reserve()
                    .unwrap()
                    .unwrap()
                    .reserve_bytes(),
                bytes
            );
        }
    }

    #[test]
    fn human_readable_plan_total_sizes_parse_and_round_trip() {
        assert_eq!(
            parse_byte_size("1000GiB").unwrap(),
            1000 * 1024 * 1024 * 1024
        );
        assert_eq!(parse_byte_size("1TiB").unwrap(), 1_099_511_627_776);
        assert_eq!(parse_byte_size("1000 GB").unwrap(), 1_000_000_000_000);
        assert_eq!(parse_byte_size("1.5TB").unwrap(), 1_500_000_000_000);
        assert_eq!(parse_byte_size("500mib").unwrap(), 500 * 1024 * 1024);
        assert_eq!(parse_byte_size("1024B").unwrap(), 1024);
        assert!(parse_byte_size("1000G").is_err());
        assert!(parse_byte_size("-5GiB").is_err());
        assert!(parse_byte_size("abc").is_err());

        // `plan_total` alias and `plan_total_bytes` both accept human sizes and raw integers.
        for (field, raw, expected) in [
            ("plan_total", "1000GiB", 1000 * 1024 * 1024 * 1024),
            ("plan_total_bytes", "1000GB", 1_000_000_000_000),
            ("plan_total_bytes", "1099511627776", 1_099_511_627_776),
        ] {
            let yaml = format!(
                r#"
sing_box_version: 1.14.3
traffic_stats:
  enabled: true
nodes:
  main:
    {field}: {raw}
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#
            );
            let parsed = ServerSettings::load_from_yaml_str(&yaml, "test.yaml", None).unwrap();
            assert_eq!(parsed.portal_node().plan_total_bytes, Some(expected));

            // Derived remote runtime.yaml always serializes canonical integer bytes.
            let derived = parsed.to_remote_runtime_yaml().unwrap();
            assert!(derived.contains(&format!("plan_total_bytes: {expected}")));
            let reloaded =
                ServerSettings::load_from_yaml_str(&derived, "runtime.yaml", None).unwrap();
            assert_eq!(reloaded.portal_node().plan_total_bytes, Some(expected));
        }

        // `plan_total: 0GiB` is rejected by `validate()`.
        let zero_yaml = r#"
sing_box_version: 1.14.3
traffic_stats:
  enabled: true
nodes:
  main:
    plan_total: 0GiB
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
        assert!(ServerSettings::load_from_yaml_str(zero_yaml, "test.yaml", None).is_err());
    }

    #[test]
    fn existing_remote_runtime_yaml_tolerates_pre_0_8_0_sbc_floor_only() {
        let legacy_remote = r#"
minimum_sbc_version: 0.2.0
portal:
  host: vpn.example.com
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
        assert!(
            ServerSettings::load_from_yaml_str(legacy_remote, "new.yaml", None)
                .unwrap_err()
                .contains("minimum_sbc_version must be >=")
        );
        let loaded =
            ServerSettings::load_existing_remote_yaml_str(legacy_remote, "remote:runtime.yaml")
                .expect("existing v0.7.0 remote runtime.yaml must parse during upgrade");
        assert_eq!(loaded.minimum_sbc_version, "0.2.0");

        let invalid_semver = legacy_remote.replace("0.2.0", "not-semver");
        assert!(
            ServerSettings::load_existing_remote_yaml_str(&invalid_semver, "remote:runtime.yaml")
                .is_err()
        );
    }

    #[test]
    fn provider_config_enforces_sops_provenance_validates_fields_and_strips_from_remote_outputs() {
        use crate::provider::{ProviderAuthError, ProviderAuthSource};
        use std::ffi::OsString;

        let base_sops = r#"
sing_box_version: 1.14.10
portal:
  node: main
nodes:
  main:
    name: lax-a
    host: vpn.example.com
    ip: 198.51.100.1
    provider:
      type: kiwivm
      veid: 123456
      api_key_env: KIWIVM_KEY_A
      api_key: super-secret-panel-key
    tls:
      enabled: false
  edge1:
    name: lax-b
    host: edge.example.com
    ip: 198.51.100.2
    provider:
      type: kiwivm
      veid: "654321"
      api_key_env: KIWIVM_KEY_B
    tls:
      enabled: false
"#;
        // 1. Plaintext loader MUST reject inline api_key — even if `source_path` ends in `.sops.yaml`!
        for path_hint in ["/tmp/inventory.yaml", "/tmp/inventory.sops.yaml"] {
            let plain_err = ServerSettings::load_from_yaml_str(
                base_sops,
                "inventory.yaml",
                Some(PathBuf::from(path_hint)),
            )
            .unwrap_err();
            assert!(
                plain_err.contains("SOPS-encrypted"),
                "path hint {path_hint}: {plain_err}"
            );
            assert!(!plain_err.contains("super-secret-panel-key"));
        }

        // Real file loader on a plaintext `.yaml` file must also reject inline api_key.
        let tmp_plain = env::temp_dir().join(format!(
            "sbm-config-plain-inline-test-{}.yaml",
            std::process::id()
        ));
        fs::write(&tmp_plain, base_sops).unwrap();
        let file_err =
            ServerSettings::load_file_with_dotenv(&tmp_plain, &BTreeMap::new()).unwrap_err();
        let _ = fs::remove_file(&tmp_plain);
        assert!(file_err.contains("SOPS-encrypted"));
        assert!(!file_err.contains("super-secret-panel-key"));

        // 2. Explicit SOPS-decrypted provenance allows inline api_key (and numeric YAML veid).
        let loaded = ServerSettings::load_decrypted_sops_yaml_str(
            base_sops,
            "inventory.sops.yaml",
            Some(PathBuf::from("/tmp/inventory.sops.yaml")),
        )
        .expect("SOPS-decrypted inventory with inline provider.api_key should load");
        let prov = loaded.nodes["main"].provider.as_ref().unwrap();
        assert_eq!(prov.kind_name(), "kiwivm");
        assert_eq!(prov.veid(), "123456");
        assert!(prov.has_inline_api_key());

        // Debug/Serialize never expose Secret api_key.
        assert!(!format!("{prov:?}").contains("super-secret-panel-key"));
        assert!(
            !serde_json::to_string(prov)
                .unwrap()
                .contains("super-secret-panel-key")
        );

        // Priority: process env wins over SOPS inline; whitespace-only env falls back to SOPS inline;
        // control characters or non-UTF-8 env fail closed with typed ProviderAuthError::Invalid.
        let (k_env, src_env) = prov
            .resolve_api_key_with(|k| {
                if k == "KIWIVM_KEY_A" {
                    Ok(" from-rbw ".to_string())
                } else {
                    Err(env::VarError::NotPresent)
                }
            })
            .unwrap();
        assert_eq!(src_env, ProviderAuthSource::Env);
        assert_eq!(k_env.expose_secret(), "from-rbw");
        let (k_ws, src_ws) = prov
            .resolve_api_key_with(|k| {
                if k == "KIWIVM_KEY_A" {
                    Ok("   ".to_string())
                } else {
                    Err(env::VarError::NotPresent)
                }
            })
            .unwrap();
        assert_eq!(src_ws, ProviderAuthSource::Sops);
        assert_eq!(k_ws.expose_secret(), "super-secret-panel-key");
        let (k_sops, src_sops) = prov
            .resolve_api_key_with(|_| Err(env::VarError::NotPresent))
            .unwrap();
        assert_eq!(src_sops, ProviderAuthSource::Sops);
        assert_eq!(k_sops.expose_secret(), "super-secret-panel-key");
        assert!(matches!(
            prov.resolve_api_key_with(|k| {
                if k == "KIWIVM_KEY_A" {
                    Ok("abc\ndef".to_string())
                } else {
                    Err(env::VarError::NotPresent)
                }
            }),
            Err(ProviderAuthError::Invalid { .. })
        ));
        assert_eq!(
            prov.auth_status_with(|k| {
                if k == "KIWIVM_KEY_A" {
                    Ok("abc\u{0085}def".to_string())
                } else {
                    Err(env::VarError::NotPresent)
                }
            }),
            "env_invalid"
        );
        assert_eq!(
            prov.auth_status_with(|k| {
                if k == "KIWIVM_KEY_A" {
                    Err(env::VarError::NotUnicode(OsString::from("bad")))
                } else {
                    Err(env::VarError::NotPresent)
                }
            }),
            "env_invalid"
        );
        assert_eq!(
            loaded.nodes["edge1"]
                .provider
                .as_ref()
                .unwrap()
                .auth_status_with(|_| Err(env::VarError::NotPresent)),
            "env_unset"
        );
        assert!(
            ServerSettings::load_existing_remote_yaml_str(base_sops, "remote:runtime.yaml")
                .unwrap_err()
                .contains("SOPS-encrypted")
        );

        // 3. Remote runtime.yaml and EdgeRuntimeConfig strictly strip `provider`.
        let remote_yaml = loaded.to_remote_runtime_yaml().unwrap();
        assert!(!remote_yaml.contains("provider:"));
        assert!(!remote_yaml.contains("kiwivm"));
        assert!(!remote_yaml.contains("123456"));
        assert!(!remote_yaml.contains("654321"));
        assert!(!remote_yaml.contains("KIWIVM_KEY"));
        assert!(!remote_yaml.contains("super-secret-panel-key"));

        let mut with_contact = loaded.clone();
        with_contact.portal.contact = Some("private-contact".into());
        let edge_cfg = with_contact.to_edge_runtime_config("edge1").unwrap();
        let edge_yaml = serde_yaml_ng::to_string(&edge_cfg).unwrap();
        assert!(!edge_yaml.contains("contact"));
        assert!(!edge_yaml.contains("provider"));
        assert!(!edge_yaml.contains("654321"));
        assert!(!edge_yaml.contains("KIWIVM_KEY_B"));

        // 4. Rejects non-numeric veid, bad env name, missing both key sources, and unknown fields (e.g. api_key_cmd).
        for bad_block in [
            "type: kiwivm\n      veid: abc\n      api_key_env: K",
            "type: kiwivm\n      veid: 123\n      api_key_env: 1BAD",
            "type: kiwivm\n      veid: 123",
            "type: kiwivm\n      veid: 123\n      api_key_cmd: rbw get x",
        ] {
            let bad_yaml = format!(
                "sing_box_version: 1.14.10\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    provider:\n      {bad_block}\n    tls:\n      enabled: false\n"
            );
            assert!(
                ServerSettings::load_decrypted_sops_yaml_str(
                    &bad_yaml,
                    "inventory.sops.yaml",
                    Some(PathBuf::from("/tmp/inventory.sops.yaml")),
                )
                .is_err(),
                "expected failure for {bad_block}"
            );
        }
    }

    #[test]
    fn notifications_and_quota_sync_enforce_sops_stripping_and_intervals() {
        let secret_sentinel = "SENTINEL-GMAIL-APP-PASSWORD-1234";
        let sops_yaml = format!(
            r#"
sing_box_version: 1.14.10
portal:
  node: main
notifications:
  email:
    host: smtp.gmail.com
    username: operator@gmail.com
    password: "{secret_sentinel}"
    to:
      - admin@um.edu.mo
      - ADMIN@UM.EDU.MO
quota_sync:
  interval: 30m
  alerts:
    failure_threshold: 3
    cooldown: 4h
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
  edge1:
    host: edge.example.com
    ip: 198.51.100.2
    access: explicit
    tls:
      enabled: false
"#
        );

        // 1. Plaintext and RemoteRuntime reject notifications.email.
        assert!(
            ServerSettings::load_from_yaml_str(&sops_yaml, "inventory.yaml", None)
                .unwrap_err()
                .contains("SOPS-encrypted")
        );
        assert!(
            ServerSettings::load_existing_remote_yaml_str(&sops_yaml, "runtime.yaml")
                .unwrap_err()
                .contains("workstation-only")
        );
        assert!(
            ServerSettings::load_existing_remote_yaml_str(
                "sing_box_version: 1.14.10\nnotifications: {}\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n",
                "runtime.yaml"
            )
            .unwrap_err()
            .contains("notifications")
        );
        assert!(
            ServerSettings::load_existing_remote_yaml_str(
                "sing_box_version: 1.14.10\nquota_sync:\n  alerts: null\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n",
                "runtime.yaml"
            )
            .unwrap_err()
            .contains("quota_sync.alerts")
        );

        // 2. SOPS-decrypted inventory loads cleanly, redacts Debug, deduplicates recipients,
        //    computes 3x interval freshness, and strictly strips secrets from Portal & Edge YAML.
        let loaded = ServerSettings::load_decrypted_sops_yaml_str(
            &sops_yaml,
            "inventory.sops.yaml",
            Some(PathBuf::from("/tmp/inventory.sops.yaml")),
        )
        .unwrap();
        let email = loaded.notifications.email.as_ref().unwrap();
        assert_eq!(email.effective_port(), 465);
        assert_eq!(email.effective_tls(), SmtpTlsMode::Implicit);
        assert_eq!(email.effective_from(), "operator@gmail.com");
        assert_eq!(email.effective_to(), vec!["admin@um.edu.mo"]);
        assert!(!format!("{loaded:?}").contains(secret_sentinel));
        assert_eq!(loaded.quota_sync.interval.minutes(), 30);
        assert_eq!(loaded.provider_freshness_secs(), 5400);
        assert!(loaded.has_custom_quota_sync_interval());
        assert!(loaded.requires_runtime_capability());
        let alerts = loaded.effective_quota_sync_alerts().unwrap();
        assert_eq!(alerts.failure_threshold, 3);
        assert_eq!(alerts.cooldown.secs(), 4 * 3600);
        assert!(alerts.notify_recovery);

        let remote_30m = loaded.to_remote_runtime_yaml().unwrap();
        assert!(remote_30m.contains("quota_sync:"));
        assert!(remote_30m.contains("interval: 30m"));
        assert!(!remote_30m.contains("notifications"));
        assert!(!remote_30m.contains("alerts"));
        assert!(!remote_30m.contains(secret_sentinel));
        assert!(!remote_30m.contains("smtp.gmail.com"));

        let edge_30m = loaded.to_edge_runtime_config("edge1").unwrap();
        let edge_yaml = serde_yaml_ng::to_string(&edge_30m).unwrap();
        assert!(!edge_yaml.contains("notifications"));
        assert!(!edge_yaml.contains("quota_sync"));
        assert!(!edge_yaml.contains(secret_sentinel));

        // 3. Default 15m interval omits top-level `quota_sync` completely from remote runtime.yaml,
        //    and changing interval does not mutate Edge node_spec_digest.
        let mut default_interval = loaded.clone();
        default_interval.quota_sync.interval = QuotaSyncInterval::DEFAULT;
        assert!(!default_interval.has_custom_quota_sync_interval());
        assert!(!default_interval.requires_runtime_capability());
        let remote_15m = default_interval.to_remote_runtime_yaml().unwrap();
        assert!(!remote_15m.contains("quota_sync"));
        let edge_15m = default_interval.to_edge_runtime_config("edge1").unwrap();
        assert_eq!(edge_30m.node_spec_digest(), edge_15m.node_spec_digest());

        // 4. Configuring notifications.email without quota_sync.alerts auto-enables default alerts;
        //    configuring enabled quota_sync.alerts without notifications.email fails validation.
        let auto_enabled = ServerSettings::load_decrypted_sops_yaml_str(
            &format!(
                "sing_box_version: 1.14.10\nnotifications:\n  email:\n    host: smtp.gmail.com\n    port: 587\n    username: op@gmail.com\n    password: \"{secret_sentinel}\"\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
            ),
            "inventory.sops.yaml",
            None,
        )
        .unwrap();
        let email_587 = auto_enabled.notifications.email.as_ref().unwrap();
        assert_eq!(email_587.effective_port(), 587);
        assert_eq!(email_587.effective_tls(), SmtpTlsMode::Starttls);
        assert_eq!(email_587.effective_to(), vec!["op@gmail.com"]);
        assert_eq!(
            auto_enabled.effective_quota_sync_alerts(),
            Some(QuotaSyncAlertSettings::default())
        );

        let orphan_alerts = "sing_box_version: 1.14.10\nquota_sync:\n  alerts:\n    failure_threshold: 2\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n";
        assert!(
            ServerSettings::load_from_yaml_str(orphan_alerts, "inventory.yaml", None)
                .unwrap_err()
                .contains("notifications.email")
        );
        let silenced_alerts = "sing_box_version: 1.14.10\nquota_sync:\n  alerts:\n    enabled: false\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n";
        let silenced =
            ServerSettings::load_from_yaml_str(silenced_alerts, "inventory.yaml", None).unwrap();
        assert!(silenced.effective_quota_sync_alerts().is_none());

        // 5. Interval allowlist, 1h -> 60m normalization, and rejected invalid intervals / port-tls mismatches / password_env.
        for (raw, mins) in [
            ("5m", 5),
            ("6m", 6),
            ("10m", 10),
            ("12m", 12),
            ("15m", 15),
            ("20m", 20),
            ("30m", 30),
            ("60m", 60),
            ("1h", 60),
        ] {
            let parsed = QuotaSyncInterval::parse(raw).unwrap();
            assert_eq!(parsed.minutes(), mins);
            assert_eq!(parsed.freshness_secs(), i64::from(mins) * 60 * 3);
        }
        for bad in [
            "0m", "1m", "7m", "17m", "45m", "90m", "2h", "", "+15m", "015m",
        ] {
            assert!(
                QuotaSyncInterval::parse(bad).is_err(),
                "expected err for {bad}"
            );
        }
        assert!(AlertCooldown::from_secs(901).is_err());
        assert_eq!(AlertCooldown::from_secs(900).unwrap().to_string(), "15m");
        for bad_email in [
            "host: smtp.gmail.com\n    port: 465\n    tls: starttls\n    username: op@gmail.com\n    password: x",
            "host: smtp.gmail.com\n    port: 587\n    tls: implicit\n    username: op@gmail.com\n    password: x",
            "host: smtp.gmail.com\n    username: op@gmail.com\n    password_env: SMTP_PASS",
            "host: smtp.gmail.com\n    username: plainuser\n    password: x",
            "host: smtp.gmail.com\n    username: op@gmail.com\n    password: \" leading\"",
            "host: smtp.gmail.com\n    username: op@gmail.com\n    password: \"trailing\\n\"",
            "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: not-an-email",
            "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: .alice@example.com",
            "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: alice..bob@example.com",
            "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: alice.@example.com",
            "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: alice@.example.com",
            "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: alice@localhost.",
        ] {
            let bad_yaml = format!(
                "sing_box_version: 1.14.10\nnotifications:\n  email:\n    {bad_email}\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
            );
            assert!(
                ServerSettings::load_decrypted_sops_yaml_str(&bad_yaml, "inv.sops.yaml", None)
                    .is_err(),
                "expected email error for {bad_email}"
            );
        }

        // 6. Malformed enum variant error must redact pasted secret values.
        let leaked_variant = format!(
            "sing_box_version: 1.14.10\nnotifications:\n  email:\n    host: smtp.gmail.com\n    tls: \"{secret_sentinel}\"\n    username: op@gmail.com\n    password: x\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
        );
        let err =
            ServerSettings::load_decrypted_sops_yaml_str(&leaked_variant, "inv.sops.yaml", None)
                .unwrap_err();
        assert!(
            !err.contains(secret_sentinel),
            "leaked secret in error: {err}"
        );

        // 7. SOPS ciphertext validator rejects selective encryption leaving password/api_key plaintext
        //    and accepts properly ENC[...]-wrapped secrets.
        let unencrypted_sops = "notifications:\n  email:\n    password: plaintext-secret\nsops:\n  version: \"3.9.0\"\n";
        assert!(
            verify_sops_inventory_ciphertext(unencrypted_sops, "inv.sops.yaml")
                .unwrap_err()
                .contains("not encrypted")
        );
        let encrypted_sops = "notifications:\n  email:\n    password: ENC[AES256_GCM,data:abc]\nnodes:\n  main:\n    provider:\n      api_key: ENC[AES256_GCM,data:def]\nsops:\n  version: \"3.9.0\"\n";
        verify_sops_inventory_ciphertext(encrypted_sops, "inv.sops.yaml").unwrap();
        assert!(
            verify_sops_inventory_ciphertext(
                "notifications:\n  email:\n    password: ENC[AES256_GCM,data:abc]\n",
                "inv.sops.yaml"
            )
            .unwrap_err()
            .contains("missing SOPS metadata")
        );

        // 8. VPS runtime loader (`load_vps_runtime`) rejects workstation-only keys even if empty/null,
        //    and rejects tagged YAML mapping keys.
        let tmp_dir = env::temp_dir().join(format!(
            "sbm-vps-runtime-{}",
            generate_hex_secret(8).unwrap()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        for (name, extra) in [
            ("empty-notif.yaml", "notifications: {}\n"),
            ("null-notif.yaml", "notifications: null\n"),
            ("null-alerts.yaml", "quota_sync:\n  alerts: null\n"),
            (
                "disabled-alerts.yaml",
                "quota_sync:\n  alerts:\n    enabled: false\n",
            ),
            (
                "tagged-key.yaml",
                "? !custom quota_sync\n: {interval: 30m}\n",
            ),
        ] {
            let p = tmp_dir.join(name);
            fs::write(
                &p,
                format!(
                    "sing_box_version: 1.14.10\n{extra}nodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
                ),
            )
            .unwrap();
            assert!(
                ServerSettings::load_vps_runtime(Some(&p)).is_err(),
                "expected load_vps_runtime to reject {name}"
            );
        }
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
