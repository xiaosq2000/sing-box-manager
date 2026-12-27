//! Consolidated 3-file typed client storage (`config.toml`, `credentials.json`, `state.json`)
//! plus deterministic `sing-box` config synthesis via `sbm-config` (zero JSON patching).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use sbm_config::{
    BrutalBandwidth, ClashApiConfig, ClientNodes, LocalClientOptions, LocalProxyAuth,
    SingBoxConfig, synthesize_desktop_mixed, synthesize_desktop_tun,
};
use sbm_model::{
    ClientOs, ENVELOPE_VERSION, Envelope, MAX_BRUTAL_MBPS, Protocol, QuotaStatus, RouteStrategy,
    Secret, Usage, serialize_wire_secret,
};
use serde::{Deserialize, Serialize};

use crate::model::{SubscriptionSnapshot, build_version};
use crate::paths::{Layout, ensure_private_dir, write_file_atomic};
pub use crate::store::{CoreSnapshot, HostSnapshot};
use crate::trust::{is_shared_host, should_enable_local_auth};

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

/// Built-in supervisor upgrade check schedule policy (`off` or `check`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpgradeMode {
    Off,
    #[default]
    Check,
}

/// Saved scopes applied when `CaptureMode::Proxy` is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyScopes {
    #[serde(default = "default_true")]
    pub shell: bool,
    #[serde(default)]
    pub desktop: bool,
}

impl Default for ProxyScopes {
    fn default() -> Self {
        Self {
            shell: true,
            desktop: false,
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

/// Schema version for `<config>/config.toml`.
pub const CONFIG_VERSION: u32 = 1;

const fn default_config_version() -> u32 {
    CONFIG_VERSION
}

const fn default_route() -> RouteStrategy {
    RouteStrategy::DEFAULT
}

/// Sticky until the user explicitly chooses another line. No subscription secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionFallback {
    NodeRemoved,
    PolicyChanged,
    ProtocolRemoved,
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
    /// Reopening a previously disabled TUN should ask, not silently invoke sudo.
    #[serde(default)]
    pub last_capture_tun: bool,
    #[serde(default)]
    pub proxy_scopes: ProxyScopes,
    #[serde(default = "default_route")]
    pub active_route: RouteStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_protocol: Option<Protocol>,
    /// A new explicit choice supersedes any revocation recorded by a refresh.
    #[serde(default)]
    pub selection_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brutal_override: Option<BrutalOverride>,
    #[serde(default)]
    pub schedules: MaintenanceSchedules,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            listen_port: DEFAULT_LISTEN_PORT,
            auth_mode: AuthMode::Auto,
            capture_mode: CaptureMode::Off,
            last_capture_tun: false,
            proxy_scopes: ProxyScopes::default(),
            active_route: RouteStrategy::DEFAULT,
            active_node: None,
            active_protocol: None,
            selection_revision: 0,
            brutal_override: None,
            schedules: MaintenanceSchedules::default(),
        }
    }
}

impl ClientConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != CONFIG_VERSION {
            return Err(format!(
                "unsupported config.toml version {} (expected {CONFIG_VERSION})",
                self.version
            ));
        }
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

/// Only a valid local version can establish a downgrade or same-version pin.
/// Never use this leniency for a candidate supplied by the portal.
pub fn valid_installed_version(raw: Option<&str>) -> Option<&str> {
    raw.filter(|version| semver::Version::parse(version).is_ok())
}

/// Bump when older clients may have discarded fields covered by the stored ETag.
pub const ENVELOPE_CACHE_REVISION: u32 = 1;

/// Typed client runtime state persisted in `<config>/state.json` (`0600`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClientState {
    #[serde(default)]
    pub envelope_schema_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<Envelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// A removed line stays retired even if access is later restored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidated_selection: Option<(u64, SelectionFallback)>,
    /// Identifies the active link during an explicit credentials change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_id: Option<String>,
    /// Client-defined rule role tag -> verified SHA-256 hex digest.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub rule_role_digests: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_host: Option<HostSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_fetched_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_fetch_started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_status: Option<QuotaStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_fetched_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_fetch_started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_sbc_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_sing_box_version: Option<String>,
    /// Committed immutable sing-box snapshot in store/<content_id>/.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_core: Option<CoreSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_upgrade: Option<PendingUpgrade>,
    /// An update of a previously active user service still needs activation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_activation_retry: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tun: Option<ActiveTunState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refresh_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_upgrade_check_at: Option<String>,
}

/// Only a validated content digest can become a local path component.
pub fn rule_blob(digest: &str) -> Result<String, String> {
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid rule SHA-256".into());
    }
    Ok(format!("{}.srs", digest.to_ascii_lowercase()))
}

impl ClientState {
    pub fn fallback(&self, cfg: &ClientConfig) -> Option<SelectionFallback> {
        self.invalidated_selection
            .filter(|(revision, _)| *revision == cfg.selection_revision)
            .map(|(_, reason)| reason)
    }

    /// One resolution for config generation, CLI and TUI. None means the subscription default.
    pub fn selection<'a>(&self, cfg: &'a ClientConfig) -> (Option<&'a str>, Option<Protocol>) {
        if self.fallback(cfg).is_some() {
            (None, None)
        } else {
            (cfg.active_node.as_deref(), cfg.active_protocol)
        }
    }

    /// Refresh never writes preferences. Invalidation travels with the subscription.
    pub fn reconcile_selection(
        &mut self,
        cfg: &ClientConfig,
        subscription: &SubscriptionSnapshot,
    ) -> Result<(), String> {
        let nodes = ClientNodes::desktop(subscription).map_err(|e| e.to_string())?;
        if self.fallback(cfg).is_some() {
            return Ok(());
        }
        let reason = if cfg.active_node.is_some()
            && subscription.node_selection_mode != sbm_model::NodeSelectionMode::Manual
        {
            Some(SelectionFallback::PolicyChanged)
        } else if let Some(node) = nodes.get(cfg.active_node.as_deref()) {
            let protocol = cfg.active_protocol.unwrap_or(subscription.default_protocol);
            (!node.protocols.enabled_protocols().contains(&protocol))
                .then_some(SelectionFallback::ProtocolRemoved)
        } else {
            Some(SelectionFallback::NodeRemoved)
        };
        self.invalidated_selection = reason.map(|r| (cfg.selection_revision, r));
        Ok(())
    }

    pub fn has_rule_snapshots(&self) -> bool {
        !self.rule_role_digests.is_empty()
    }

    /// A user-side commit never replaces the last privileged TUN receipt.
    pub fn mark_runtime_change(&mut self, previous_revision: Option<&str>) -> Result<bool, String> {
        let changed = Some(self.proxy_revision()?.as_str()) != previous_revision;
        if changed && let Some(tun) = &mut self.active_tun {
            tun.tun_update_available = true;
        }
        Ok(changed)
    }

    pub fn effective_rule_role_digests(&self) -> Result<BTreeMap<String, String>, String> {
        let mut roles = self.rule_role_digests.clone();
        if roles.is_empty() && self.envelope.is_none() {
            return Ok(roles);
        }
        if roles.len() != sbm_config::REQUIRED_CLIENT_RULE_TAGS.len() {
            return Err("incomplete or ambiguous rule bindings; run `sbc refresh`".into());
        }
        sbm_config::client_rule_sets_from_role_digests(&roles).map_err(|e| e.to_string())?;
        for digest in roles.values_mut() {
            digest.make_ascii_lowercase();
        }
        Ok(roles)
    }

    pub fn subscription(&self, running: &str) -> Result<SubscriptionSnapshot, String> {
        let env = self
            .envelope
            .as_ref()
            .ok_or("no cached subscription envelope in state.json")?;
        SubscriptionSnapshot::from_envelope(env, running)
    }

    /// Neither cache metadata nor the release that transported a subscription affects the proxy.
    pub fn proxy_revision(&self) -> Result<String, String> {
        let subscription = self
            .envelope
            .as_ref()
            .map(|_| self.subscription(build_version()))
            .transpose()?;
        let fields = subscription
            .as_ref()
            .map(SubscriptionSnapshot::runtime_fingerprint_fields);
        let core_id = self.active_core.as_ref().map(|core| &core.content_id);
        let bytes = serde_json::to_vec(&(
            fields,
            self.effective_rule_role_digests()?,
            core_id,
            self.invalidated_selection,
        ))
        .map_err(|e| format!("fingerprint subscription: {e}"))?;
        Ok(sbm_crypto::sha256_hex(&bytes))
    }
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

/// Resolve effective local mixed-proxy authentication from `(config.auth_mode, creds, shared_host)`.
///
/// Fails closed if authentication is required (`AuthMode::On` or `AuthMode::Auto` on a shared
/// host) but `credentials.json` carries no local proxy credentials. Explicitly omits credentials
/// when `AuthMode::Off`.
pub fn resolve_local_auth(
    config: &ClientConfig,
    creds: &CredentialsStore,
    shared_host: bool,
) -> Result<Option<LocalProxyAuth>, String> {
    if config.auth_mode == AuthMode::Off {
        return Ok(None);
    }
    let required = should_enable_local_auth(config.auth_mode, shared_host);
    match &creds.local_proxy_auth {
        Some(stored)
            if !stored.username.trim().is_empty() && !stored.password.expose_secret().is_empty() =>
        {
            Ok(Some(stored.to_config_auth()))
        }
        _ if required => Err(
            "local proxy authentication is required by auth_mode/shared-host policy, but credentials.json has no local_proxy_auth"
                .to_string(),
        ),
        _ => Ok(None),
    }
}

/// Optional parameters governing deterministic config synthesis.
#[derive(Debug, Clone)]
pub struct SynthesisParams {
    pub os: ClientOs,
    pub for_tun: bool,
    pub clash_port: Option<u16>,
    pub shared_host: bool,
    pub local_sbc_version: String,
    pub tun_rules_dir: Option<String>,
}

impl SynthesisParams {
    pub fn desktop_mixed(
        os: ClientOs,
        shared_host: bool,
        local_sbc_version: impl Into<String>,
    ) -> Self {
        Self {
            os,
            for_tun: false,
            clash_port: None,
            shared_host,
            local_sbc_version: local_sbc_version.into(),
            tun_rules_dir: None,
        }
    }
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

    pub(crate) fn verify_active_host(&self, state: &ClientState) -> Result<(), String> {
        let host = state
            .active_host
            .as_ref()
            .ok_or("missing active_host; run `sbc upgrade`")?;
        crate::store::verify_host_installed(&self.layout, Layout::current_os(), host)
            .map_err(|e| format!("{e}; run `sbc upgrade`"))
    }

    fn verified_core<'a>(
        &self,
        state: &'a ClientState,
    ) -> Result<(&'a CoreSnapshot, PathBuf), String> {
        let core = state
            .active_core
            .as_ref()
            .ok_or("missing active_core; run `sbc upgrade`")?;
        let binary = crate::store::verify_core_snapshot(&self.layout, core)
            .map_err(|e| format!("{e}; run `sbc upgrade`"))?;
        Ok((core, binary))
    }

    /// Launch only a complete installation. Repair and staging check components independently.
    pub(crate) fn verify_runtime<'a>(
        &self,
        state: &'a ClientState,
    ) -> Result<(&'a CoreSnapshot, PathBuf), String> {
        self.verify_active_host(state)?;
        let core = self.verified_core(state)?;
        self.check_local_rules(state)?;
        Ok(core)
    }

    pub fn resolve_active_core_binary(&self, state: &ClientState) -> Result<PathBuf, String> {
        self.verified_core(state).map(|(_, binary)| binary)
    }

    pub fn resolve_active_core_dir(&self, state: &ClientState) -> Result<PathBuf, String> {
        let mut path = self.resolve_active_core_binary(state)?;
        path.pop();
        Ok(path)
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
        ensure_private_dir(&self.layout.config)?;
        let body =
            toml::to_string_pretty(cfg).map_err(|err| format!("serialize config.toml: {err}"))?;
        write_file_atomic(&self.layout.config_file(), body.as_bytes(), 0o600)
    }

    /// Load `credentials.json`, returning `Ok(None)` when not yet installed.
    pub fn load_credentials(&self) -> Result<Option<CredentialsStore>, String> {
        self.read_credentials(true)
    }

    /// Explicit install supplies its own verified link. Recover the local proxy/API
    /// settings without consulting a possibly interrupted link switch in state.json.
    pub fn load_credentials_for_install(&self) -> Result<Option<CredentialsStore>, String> {
        self.read_credentials(false)
    }

    fn read_credentials(&self, resolve_pending: bool) -> Result<Option<CredentialsStore>, String> {
        let path = self.layout.credentials_file();
        if !path.is_file() {
            return Ok(None);
        }
        let data = fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
        #[derive(Deserialize)]
        struct File {
            #[serde(flatten)]
            creds: CredentialsStore,
            pending_link: Option<Secret<String>>,
        }
        let File {
            mut creds,
            pending_link,
        } = serde_json::from_slice(&data)
            .map_err(|err| format!("parse {}: {err}", path.display()))?;
        if resolve_pending
            && let Some(link) = pending_link
            && self.load_state()?.link_id
                == Some(sbm_crypto::sha256_hex(link.expose_secret().as_bytes()))
        {
            creds.subscription_link = link;
        }
        Ok(Some(creds))
    }

    /// Atomically write `credentials.json` (`0600`).
    pub fn save_credentials(&self, creds: &CredentialsStore) -> Result<(), String> {
        ensure_private_dir(&self.layout.config)?;
        let mut data = serde_json::to_vec_pretty(creds)
            .map_err(|err| format!("serialize credentials.json: {err}"))?;
        data.push(b'\n');
        write_file_atomic(&self.layout.credentials_file(), &data, 0o600)
    }

    /// Only an explicit link replacement touches credentials. Keep both links
    /// usable across interruption; the state rename selects the new one.
    pub fn change_link(
        &self,
        mut creds: CredentialsStore,
        link: String,
        state: &mut ClientState,
    ) -> Result<(), String> {
        #[derive(Serialize)]
        struct Pending<'a> {
            #[serde(flatten)]
            creds: &'a CredentialsStore,
            pending_link: &'a str,
        }
        let data = serde_json::to_vec(&Pending {
            creds: &creds,
            pending_link: &link,
        })
        .map_err(|e| format!("serialize subscription credentials: {e}"))?;
        write_file_atomic(&self.layout.credentials_file(), &data, 0o600)?;
        let id = sbm_crypto::sha256_hex(link.as_bytes());
        state.select_link(id);
        let result = self.save_state(state);
        if result.is_ok() {
            creds.subscription_link = Secret::from(link);
        }
        // Compaction is optional: even if interrupted, lookup uses state.link_id.
        let _ = self.save_credentials(&creds);
        result
    }

    /// Load `state.json`, returning [`ClientState::default`] if absent.
    pub fn load_state(&self) -> Result<ClientState, String> {
        let path = self.layout.state_file();
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ClientState::default());
            }
            Err(err) => return Err(format!("read {}: {err}", path.display())),
        };
        let state: ClientState = serde_json::from_slice(&data)
            .map_err(|err| format!("parse {}: {err}", path.display()))?;
        if let Some(env) = &state.envelope
            && env.version != ENVELOPE_VERSION
        {
            return Err(format!(
                "unsupported cached envelope version {} in {} (expected {ENVELOPE_VERSION}); run `sbc upgrade`",
                env.version,
                path.display()
            ));
        }
        if let Some(usage) = &state.usage
            && usage.version != ENVELOPE_VERSION
        {
            return Err(format!(
                "unsupported cached usage version {} in {} (expected {ENVELOPE_VERSION})",
                usage.version,
                path.display()
            ));
        }
        Ok(state)
    }

    /// Atomically write `state.json` (`0600`).
    pub fn save_state(&self, state: &ClientState) -> Result<(), String> {
        ensure_private_dir(&self.layout.config)?;
        let mut data = serde_json::to_vec_pretty(state)
            .map_err(|err| format!("serialize state.json: {err}"))?;
        data.push(b'\n');
        write_file_atomic(&self.layout.state_file(), &data, 0o600)
    }

    /// Deterministically synthesize a `sing-box` config enforcing `minimum_sbc_version`,
    /// resolved `auth_mode`, and optional local TUN rule/cache paths.
    pub fn synthesize_config_with(
        &self,
        config: &ClientConfig,
        creds: &CredentialsStore,
        state: &ClientState,
        params: &SynthesisParams,
    ) -> Result<SingBoxConfig, String> {
        let subscription = state.subscription(&params.local_sbc_version)?;
        let (active_node, active_protocol) = state.selection(config);
        let local_auth = if params.for_tun {
            None
        } else {
            resolve_local_auth(config, creds, params.shared_host)?
        };
        let api_port = params.clash_port.unwrap_or(creds.clash_api_port);
        let secret = if params.for_tun {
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
            os: if params.for_tun {
                ClientOs::Linux
            } else {
                params.os
            },
            listen_port: config.listen_port,
            local_auth,
            clash_api,
            active_route: Some(config.active_route),
            active_node: active_node.map(str::to_owned),
            active_protocol,
            brutal_override: config
                .brutal_override
                .map(BrutalOverride::to_config_bandwidth),
            tun_rules_dir: params.tun_rules_dir.clone(),
            rule_role_digests: Some(state.effective_rule_role_digests()?),
        };

        if params.for_tun {
            synthesize_desktop_tun(&subscription, &opts).map_err(|err| err.to_string())
        } else {
            synthesize_desktop_mixed(&subscription, &opts).map_err(|err| err.to_string())
        }
    }

    /// Subscription freshness and rule integrity are independent.
    pub fn snapshots_intact(&self, state: &ClientState) -> bool {
        let Ok(roles) = state.effective_rule_role_digests() else {
            return false;
        };
        if !fs::symlink_metadata(self.layout.rules_dir()).is_ok_and(|m| m.is_dir()) {
            return false;
        }
        !roles.is_empty()
            && roles
                .values()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .all(|digest| {
                    let Ok(blob) = rule_blob(digest) else {
                        return false;
                    };
                    let path = self.layout.rules_dir().join(blob);
                    fs::symlink_metadata(&path).is_ok_and(|m| m.is_file())
                        && fs::read(path)
                            .is_ok_and(|bytes| sbm_crypto::verify_sha256_hex(&bytes, digest))
                })
    }

    pub fn check_local_rules(&self, state: &ClientState) -> Result<(), String> {
        if !self.snapshots_intact(state) {
            return Err("local rule snapshots are missing or damaged; run `sbc refresh`".into());
        }
        Ok(())
    }

    /// Convenience wrapper using host shared-host detection and the running `sbc` version.
    pub fn synthesize_config(
        &self,
        os: ClientOs,
        config: &ClientConfig,
        creds: &CredentialsStore,
        state: &ClientState,
        for_tun: bool,
        clash_port: Option<u16>,
    ) -> Result<SingBoxConfig, String> {
        let params = SynthesisParams {
            os,
            for_tun,
            clash_port,
            shared_host: is_shared_host(),
            local_sbc_version: build_version().to_owned(),
            tun_rules_dir: None,
        };
        self.synthesize_config_with(config, creds, state, &params)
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
        self.write_runtime_config(&rendered)
    }

    /// Atomically persist a synthesized [`SingBoxConfig`] into `<data>/runtime/sing-box.json` (`0600`).
    pub fn write_runtime_config(&self, rendered: &SingBoxConfig) -> Result<PathBuf, String> {
        ensure_private_dir(&self.layout.data)?;
        ensure_private_dir(&self.layout.runtime_dir())?;
        let mut bytes = serde_json::to_vec_pretty(rendered)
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

    fn sample_envelope() -> Envelope {
        Envelope {
            version: ENVELOPE_VERSION,
            account: AccountSummary {
                username: "alice".to_string(),
            },
            release: ReleasePointer {
                build_id: "build-1".to_string(),
                manifest_sha256: "a".repeat(64),
                sbc_version: "2.0.0".to_string(),
                minimum_sbc_version: "0.7.0".to_string(),
                sing_box_version: "1.14.3".to_string(),
                minimum_sing_box_version: "1.14.0".to_string(),
            },
            routing: RoutingSpec {
                default_route: RouteStrategy::ChinaDirect,
                default_protocol: Protocol::Trojan,
                default_node: Some("main".to_string()),
                node_selection_mode: sbm_model::NodeSelectionMode::Manual,
                direct_exceptions: direct_exceptions_from_host("vpn.example.com", &[]),
                rule_sets: default_rule_sets(),
            },
            nodes: vec![NodeSpec {
                note: None,
                id: "main".to_string(),
                name: "vpn.example.com".to_string(),
                host: "vpn.example.com".to_string(),
                ip: "198.51.100.1".to_string(),
                billing_multiplier: 1.0,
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
    fn legacy_themes_are_ignored_and_dropped_on_save() {
        let root = env::temp_dir().join(format!("sbc-legacy-config-{}", std::process::id()));
        let storage = ClientStorage::new(Layout::in_dir(&root));
        let expected = ClientConfig {
            listen_port: 10809,
            active_route: RouteStrategy::AiOnly,
            active_node: Some("example".into()),
            ..ClientConfig::default()
        };
        storage.save_config(&expected).unwrap();
        let path = storage.layout.config_file();
        let original = fs::read_to_string(&path).unwrap();
        for theme in ["auto", "rose-pine-main", "rose-pine-dawn", "solarized"] {
            fs::write(&path, format!("theme = \"{theme}\"\n{original}")).unwrap();
            let cfg = storage.load_config().unwrap();
            assert_eq!(cfg, expected);
            storage.save_config(&cfg).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), original);
        }
        fs::remove_dir_all(root).unwrap();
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
            rule_role_digests: sbm_config::REQUIRED_CLIENT_RULE_TAGS
                .map(|t| (t.into(), "a".repeat(64)))
                .into(),
            etag: Some("\"etag-1\"".to_string()),
            installed_sbc_version: Some("2.0.0".to_string()),
            installed_sing_box_version: Some("1.14.3".to_string()),
            ..ClientState::default()
        };
        storage.save_state(&state).unwrap();
        assert_eq!(storage.load_state().unwrap(), state);

        let mut blocked = state.clone();
        blocked.installed_sbc_version = Some("99.0.0".into());
        blocked
            .envelope
            .as_mut()
            .unwrap()
            .release
            .minimum_sbc_version = "99.0.0".into();
        assert!(
            storage
                .materialize_runtime_config(ClientOs::Linux, &cfg, &creds, &blocked)
                .unwrap_err()
                .contains("sbc upgrade")
        );
        assert!(!storage.layout().runtime_config().exists());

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
    fn unreadable_committed_state_is_not_a_first_install() {
        let root = env::temp_dir().join(format!("sbc-broken-state-{}", std::process::id()));
        let storage = ClientStorage::new(Layout::in_dir(&root));
        assert_eq!(storage.load_state().unwrap(), ClientState::default());
        ensure_private_dir(&storage.layout().config).unwrap();
        let path = storage.layout().state_file();
        fs::write(&path, b"{").unwrap();
        assert!(storage.load_state().is_err());
        assert_eq!(fs::read(path).unwrap(), b"{");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn filename_bindings_are_ignored_and_only_roles_determine_runtime_revision() {
        let mut env = sample_envelope();
        env.routing.rule_sets[0].path = "rules/legacy.srs".into();
        let legacy: BTreeMap<_, _> = env
            .routing
            .rule_sets
            .iter()
            .enumerate()
            .map(|(i, r)| {
                (
                    sbm_config::rule_snapshot_leaf(&r.path).unwrap(),
                    sbm_crypto::sha256_hex(&[i as u8]),
                )
            })
            .collect();
        let mut state: ClientState = serde_json::from_value(serde_json::json!({
            "envelope": env, "rule_digests": legacy, "installed_sbc_version": "99.0.0"
        }))
        .unwrap();
        assert!(!state.has_rule_snapshots());
        assert!(state.proxy_revision().unwrap_err().contains("sbc refresh"));
        assert!(
            serde_json::to_value(&state)
                .unwrap()
                .get("rule_digests")
                .is_none()
        );
        state.rule_role_digests = sbm_config::REQUIRED_CLIENT_RULE_TAGS
            .map(|tag| (tag.to_string(), sbm_crypto::sha256_hex(tag.as_bytes())))
            .into();
        let rev = state.proxy_revision().unwrap();
        state.etag = Some("next".into());
        let env = state.envelope.as_mut().unwrap();
        env.release.build_id = "next".into();
        env.release.sbc_version = "99.0.0".into();
        env.release.minimum_sbc_version = "0.7.0".into();
        env.release.manifest_sha256 = "b".repeat(64);
        env.routing.rule_sets.clear();
        assert_eq!(rev, state.proxy_revision().unwrap());
        state.envelope.as_mut().unwrap().nodes[0].ip = "192.0.2.1".into();
        assert_ne!(rev, state.proxy_revision().unwrap());
        state.rule_role_digests.remove(sbm_config::GFWLIST_TAG);
        assert!(state.proxy_revision().is_err());
    }

    #[test]
    fn wire_notes_never_enter_runtime_fingerprints() {
        let mut env = sample_envelope();
        let legacy = serde_json::to_vec(&env).unwrap();
        assert!(!String::from_utf8_lossy(&legacy).contains("\"note\""));
        env = serde_json::from_slice(&legacy).unwrap();
        assert_eq!(env.nodes[0].note, None);
        let fingerprint = |env: &Envelope| {
            let snap = crate::model::SubscriptionSnapshot::from_envelope(env, "99.0.0").unwrap();
            assert!(snap.nodes.iter().all(|n| n.note.is_none()));
            serde_json::to_vec(&snap.runtime_fingerprint_fields()).unwrap()
        };
        let baseline = fingerprint(&env);
        for note in ["private-a", "private-b"] {
            env.nodes[0].note = Some(note.into());
            let debug = format!("{:?}", env.nodes[0]);
            assert!(!debug.contains(note) && debug.contains("Some(\"[REDACTED]\")"));
            assert_eq!(fingerprint(&env), baseline);
        }
        env.nodes[0].note = None;
        assert_eq!(serde_json::to_vec(&env).unwrap(), legacy);
        let mut json = serde_json::to_value(&env).unwrap();
        json["nodes"][0]["note"] = "secret\nline".into();
        let err = serde_json::from_value::<Envelope>(json).unwrap_err();
        assert!(!err.to_string().contains("secret"));
    }

    #[test]
    fn subscription_rejects_unknown_version_and_unusable_nodes() {
        let mut env = sample_envelope();
        let rejected = |env: &Envelope| {
            assert!(
                SubscriptionSnapshot::from_envelope(env, build_version())
                    .unwrap_err()
                    .contains("sbc upgrade")
            )
        };
        env.version += 1;
        rejected(&env);
        env.version = ENVELOPE_VERSION;
        let mut other = env.nodes[0].clone();
        other.id = "unknown".into();
        other.protocols = NodeProtocols::default();
        env.nodes.push(other);
        rejected(&env);
        env.nodes.clear();
        rejected(&env);
    }

    #[test]
    fn auth_mode_fails_closed_when_required_and_strips_when_off() {
        let mut cfg = ClientConfig {
            auth_mode: AuthMode::On,
            ..ClientConfig::default()
        };
        let mut creds = CredentialsStore {
            subscription_link: Secret::from("https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w"),
            local_proxy_auth: None,
            clash_api_port: 19091,
            clash_api_secret: Secret::from("clash"),
            tun_api_secret: Secret::from("tun"),
        };
        // AuthMode::On without credentials MUST fail closed.
        assert!(resolve_local_auth(&cfg, &creds, false).is_err());

        // AuthMode::Auto on shared host without credentials MUST fail closed.
        cfg.auth_mode = AuthMode::Auto;
        assert!(resolve_local_auth(&cfg, &creds, true).is_err());
        assert!(resolve_local_auth(&cfg, &creds, false).unwrap().is_none());

        // AuthMode::Off strips stored credentials.
        creds.local_proxy_auth = Some(StoredProxyAuth {
            username: "sbc".to_string(),
            password: Secret::from("pw"),
        });
        cfg.auth_mode = AuthMode::Off;
        assert!(resolve_local_auth(&cfg, &creds, true).unwrap().is_none());
    }

    #[test]
    fn pending_credentials_follow_only_the_committed_link() {
        let root = env::temp_dir().join(format!("sbc-links-{}", std::process::id()));
        let storage = ClientStorage::new(Layout::in_dir(&root));
        let mut state = ClientState::default();
        storage.save_state(&state).unwrap();
        let pending = serde_json::json!({
            "subscription_link":"old", "pending_link":"new",
            "clash_api_secret":"fixture", "tun_api_secret":"fixture"
        });
        fs::write(storage.layout().credentials_file(), pending.to_string()).unwrap();
        let current = || {
            storage
                .load_credentials()
                .unwrap()
                .unwrap()
                .subscription_link
        };
        assert_eq!(current().expose_secret(), "old");
        state.link_id = Some(sbm_crypto::sha256_hex(b"new"));
        storage.save_state(&state).unwrap();
        assert_eq!(current().expose_secret(), "new");
        let creds = storage.load_credentials().unwrap().unwrap();
        storage
            .change_link(creds, "third".into(), &mut state)
            .unwrap();
        assert_eq!(current().expose_secret(), "third");
        assert!(
            !fs::read_to_string(storage.layout().credentials_file())
                .unwrap()
                .contains("pending_link")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refresh_reconciles_pairs_by_id_and_retains_the_fallback_reason() {
        let mut env =
            SubscriptionSnapshot::from_envelope(&sample_envelope(), build_version()).unwrap();
        let mut other = env.nodes[0].clone();
        other.id = "edge".into();
        other.ip = "192.0.2.8".into();
        env.nodes.insert(0, other);
        let selected = ClientConfig {
            active_node: Some("edge".into()),
            active_protocol: Some(Protocol::Trojan),
            ..Default::default()
        };
        let mut state = ClientState::default();
        state.reconcile_selection(&selected, &env).unwrap();
        env.nodes.reverse();
        state.reconcile_selection(&selected, &env).unwrap();
        assert_eq!(state.fallback(&selected), None);
        env.node_selection_mode = sbm_model::NodeSelectionMode::Auto;
        state.reconcile_selection(&selected, &env).unwrap();
        assert_eq!(
            state.fallback(&selected),
            Some(SelectionFallback::PolicyChanged)
        );

        env.node_selection_mode = sbm_model::NodeSelectionMode::Manual;
        let mut cfg = selected;
        cfg.selection_revision += 1;
        cfg.active_protocol = Some(Protocol::Snell);
        state.reconcile_selection(&cfg, &env).unwrap();
        assert_eq!(
            state.fallback(&cfg),
            Some(SelectionFallback::ProtocolRemoved)
        );

        cfg.active_protocol = Some(Protocol::Trojan);
        cfg.selection_revision += 1;
        let removed = env.nodes.pop().unwrap();
        state.reconcile_selection(&cfg, &env).unwrap();
        env.nodes.push(removed);
        state.reconcile_selection(&cfg, &env).unwrap();
        assert_eq!(state.fallback(&cfg), Some(SelectionFallback::NodeRemoved));
        assert_eq!(state.selection(&cfg), (None, None));
        cfg.selection_revision += 1;
        assert_eq!(state.fallback(&cfg), None);
        assert_eq!(
            state.selection(&cfg),
            (Some("edge"), Some(Protocol::Trojan))
        );
        let before = state.clone();
        env.nodes.clear();
        assert!(state.reconcile_selection(&cfg, &env).is_err());
        assert_eq!(state, before);
    }

    #[test]
    fn legacy_docker_scope_is_ignored_and_not_saved() {
        for enabled in [true, false] {
            let legacy = format!(
                "version = 1\n[proxy_scopes]\nshell = false\ndesktop = true\ndocker = {enabled}\n"
            );
            let cfg: ClientConfig = toml::from_str(&legacy).unwrap();
            cfg.validate().unwrap();
            assert!(!cfg.proxy_scopes.shell);
            assert!(cfg.proxy_scopes.desktop);
            let saved = toml::to_string_pretty(&cfg).unwrap();
            assert!(!saved.contains("docker"));
        }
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
