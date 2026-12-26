//! Pure, deterministic, strongly-typed `sing-box` 1.14 configuration synthesizer.
//!
//! Emits all four managed profiles directly from semantic domain types without
//! untyped JSON map patching or reverse-parsing generated configs:
//! - [`synthesize_desktop_mixed`]
//! - [`synthesize_desktop_tun`]
//! - [`synthesize_mobile_tun`]
//! - [`synthesize_server`]

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

use sbm_model::{
    ClientOs, DirectExceptions, Envelope, Hysteria2Endpoint, MAX_BRUTAL_MBPS, NodeSelectionMode,
    NodeSpec, Protocol, RouteStrategy, RuleSetRef, Secret, SnellEndpoint, serialize_wire_secret,
    validate_node_id,
};
use serde::Serialize;

pub use sbm_model::ENVELOPE_VERSION;

pub const PROXY_TAG: &str = "proxy";
pub const DIRECT_TAG: &str = "direct";
pub const DIRECT_SYSTEM_TAG: &str = "direct-system";
pub const MIXED_INBOUND_TAG: &str = "mixed";
pub const TUN_INBOUND_TAG: &str = "tun-in";
pub const LINUX_TUN_INTERFACE: &str = "sbc-tun0";
pub const API_SERVICE_TAG: &str = "connection-api";

pub const ADGUARD_RULE_SET_TAG: &str = "AdGuard-DNS-Filter";
pub const AI_ANTHROPIC_RULE_SET_TAG: &str = "AI-Anthropic";
pub const AI_GEOSITE_RULE_SET_TAG: &str = "AI-Geosite";
/// Model and dataset hosts included in the upstream AI category.
pub const AI_ONLY_DIRECT_DOMAIN_SUFFIXES: [&str; 5] = [
    "huggingface.co",
    "hf.co",
    "hf.space",
    "ollama.com",
    "lmstudio.ai",
];
pub const GFWLIST_TAG: &str = "GFWList";
pub const GEOSITE_CN_TAG: &str = "GeoSite-CN";
pub const GEOSITE_APPLE_CN_TAG: &str = "GeoSite-Apple-CN";
pub const GEOIP_CN_TAG: &str = "GeoIP-CN";

/// Logical roles referenced by desktop DNS and routing policy, in config order.
pub const REQUIRED_CLIENT_RULE_TAGS: [&str; 7] = [
    ADGUARD_RULE_SET_TAG,
    AI_ANTHROPIC_RULE_SET_TAG,
    AI_GEOSITE_RULE_SET_TAG,
    GFWLIST_TAG,
    GEOSITE_CN_TAG,
    GEOSITE_APPLE_CN_TAG,
    GEOIP_CN_TAG,
];

pub fn client_rule_sets_from_role_digests(
    digests: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<RuleSetRef>, ConfigError> {
    REQUIRED_CLIENT_RULE_TAGS
        .into_iter()
        .map(|tag| {
            let digest = digests.get(tag).ok_or_else(|| {
                ConfigError(format!("missing rule digest for {tag}; run `sbc refresh`"))
            })?;
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ConfigError(format!("invalid rule SHA-256 for {tag}")));
            }
            Ok(RuleSetRef {
                tag: tag.into(),
                url: String::new(),
                path: format!("rules/{}.srs", digest.to_ascii_lowercase()),
            })
        })
        .collect()
}

const RESOLVED_STUB_ADDRESS: &str = "127.0.0.53";
const TUN_ADDRESSES: [&str; 2] = ["172.19.0.1/30", "fdfe:dcba:9876::1/126"];
const SERVER_BLOCKED_CIDRS: [&str; 6] = [
    "0.0.0.0/8",
    "100.64.0.0/10",
    "240.0.0.0/4",
    "::ffff:0:0/104",
    "::ffff:6440:0/106",
    "::ffff:f000:0/100",
];

/// Canonical bundled rule-set list with precomputed SHA-256 snapshot paths
/// matching `sing_box_manager/release/rule_sets.py:snapshot_filename`.
pub fn default_rule_sets() -> Vec<RuleSetRef> {
    vec![
        RuleSetRef {
            tag: ADGUARD_RULE_SET_TAG.to_string(),
            url: "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/filter.txt.srs".to_string(),
            path: "rules/be923102d393b70598cc08a57abdde878aae666c9c5116a56da8167a9728b777.srs".to_string(),
        },
        RuleSetRef {
            tag: AI_ANTHROPIC_RULE_SET_TAG.to_string(),
            url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/anthropic.srs".to_string(),
            path: "rules/8f8c33ffe1d8831043298dc039861d8f505b4c74a265de95e94ceaeb106ea1ae.srs".to_string(),
        },
        RuleSetRef {
            tag: AI_GEOSITE_RULE_SET_TAG.to_string(),
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ai-!cn.srs".to_string(),
            path: "rules/26532516f1b4f6ca8f95a66fa62cb27808eecbabebd8aee1b7c533335a734b60.srs".to_string(),
        },
        RuleSetRef {
            tag: GFWLIST_TAG.to_string(),
            url: "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/gfwlist.txt.srs".to_string(),
            path: "rules/6f37c053125cea788f3d9bd82b9ac3610653cce3db66bbd32324ff51d7098737.srs".to_string(),
        },
        RuleSetRef {
            tag: GEOSITE_CN_TAG.to_string(),
            url: "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/accelerated-domains.china.conf.srs".to_string(),
            path: "rules/56a3c0517911ad27c0c3665c7215f87a907d71e33b450344534a24d1312f42f5.srs".to_string(),
        },
        RuleSetRef {
            tag: GEOSITE_APPLE_CN_TAG.to_string(),
            url: "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/apple.china.conf.srs".to_string(),
            path: "rules/e14b39f826a08b567fd0856766a01641f76975953d634f310aa21ac7f041e527.srs".to_string(),
        },
        RuleSetRef {
            tag: GEOIP_CN_TAG.to_string(),
            url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs".to_string(),
            path: "rules/b46fbd1a365ed9c81e82ee4ef119ebe2e1464a33876f8e2c8300dc45a9e350fd.srs".to_string(),
        },
    ]
}

/// Build direct bypass matchers from one or more portal/node hosts (domains or IP literals)
/// and optional suffixes, deduplicating in order so TUN mode never deadlocks resolving node hosts.
pub fn direct_exceptions_from_hosts(hosts: &[&str], suffixes: &[String]) -> DirectExceptions {
    let mut exceptions = DirectExceptions::default();
    for &raw in hosts {
        let host = raw.trim();
        if host.is_empty() {
            continue;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            let cidr = format!("{ip}/{prefix}");
            if !exceptions.ip_cidrs.contains(&cidr) {
                exceptions.ip_cidrs.push(cidr);
            }
        } else {
            let domain = host.to_string();
            if !exceptions.domains.contains(&domain) {
                exceptions.domains.push(domain);
            }
        }
    }
    for suffix in suffixes {
        if !suffix.is_empty() && !exceptions.domain_suffixes.contains(suffix) {
            exceptions.domain_suffixes.push(suffix.clone());
        }
    }
    exceptions
}

/// Build direct bypass matchers from a single host (domain or IP literal) and optional suffixes.
pub fn direct_exceptions_from_host(host: &str, suffixes: &[String]) -> DirectExceptions {
    direct_exceptions_from_hosts(&[host], suffixes)
}

/// Non-reusable wire identity, outside the human username alphabet.
pub fn principal(account_id: i64) -> String {
    format!("u.{account_id}")
}

/// Format the internal `sing-box` inbound user name used for traffic attribution.
///
/// Naive preserves the bare wire principal; other protocols qualify with `<protocol>:<principal>`.
pub fn counter_username(protocol: Protocol, principal: &str) -> String {
    match protocol {
        Protocol::Naive => principal.to_string(),
        _ => format!("{}:{principal}", protocol.as_str()),
    }
}

/// Synthesis validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Optional local proxy authentication credentials for the desktop mixed inbound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProxyAuth {
    pub username: String,
    pub password: Secret<String>,
}

/// Optional loopback Clash API controller injected by `sbc` at runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashApiConfig {
    pub external_controller: String,
    pub secret: Secret<String>,
}

/// Machine-local Hysteria2 Brutal congestion control bandwidth override (Mbps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrutalBandwidth {
    pub up_mbps: u32,
    pub down_mbps: u32,
}

impl BrutalBandwidth {
    pub fn validate(self) -> Result<(), ConfigError> {
        if self.up_mbps < 1
            || self.up_mbps > MAX_BRUTAL_MBPS
            || self.down_mbps < 1
            || self.down_mbps > MAX_BRUTAL_MBPS
        {
            return Err(ConfigError(format!(
                "Hysteria2 Brutal bandwidth must be between 1 and {MAX_BRUTAL_MBPS} Mbps"
            )));
        }
        Ok(())
    }
}

/// Machine-local client synthesis options merged deterministically with `Envelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalClientOptions {
    pub os: ClientOs,
    pub listen_port: u16,
    pub local_auth: Option<LocalProxyAuth>,
    pub clash_api: Option<ClashApiConfig>,
    pub active_route: Option<RouteStrategy>,
    /// Explicit desktop node ID. None follows the subscription default.
    pub active_node: Option<String>,
    pub active_protocol: Option<Protocol>,
    pub brutal_override: Option<BrutalBandwidth>,
    /// Root-owned snapshot directory for Linux TUN. Otherwise use rules/ under -D.
    pub tun_rules_dir: Option<String>,
    /// Verified desktop bindings. None uses bundled logical paths for standalone config generation.
    pub rule_role_digests: Option<std::collections::BTreeMap<String, String>>,
}

impl LocalClientOptions {
    /// Default unauthenticated mixed-inbound options (`127.0.0.1:1080`, no Clash controller).
    pub fn defaults_for(os: ClientOs) -> Self {
        Self {
            os,
            listen_port: 1080,
            local_auth: None,
            clash_api: None,
            active_route: None,
            active_node: None,
            active_protocol: None,
            brutal_override: None,
            tun_rules_dir: None,
            rule_role_digests: None,
        }
    }
}

/// Server TLS configuration for `ServerNode` synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTlsConfig {
    pub enabled: bool,
    pub server_name: Option<String>,
    pub key_path: Option<String>,
    pub certificate_path: Option<String>,
}

/// One enabled/disabled user credential in a server protocol roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUserCredential {
    pub account_id: i64,
    pub principal: String,
    pub username: String,
    pub secret: Secret<String>,
    pub enabled: bool,
}

/// Per-protocol account roster rendered into the server `sing-box` config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerRoster {
    pub trojan: Vec<ServerUserCredential>,
    pub hysteria2: Vec<ServerUserCredential>,
    pub naive: Vec<ServerUserCredential>,
    pub snell: Vec<ServerUserCredential>,
}

/// `sing-box` 1.14 native `services: [{ type: "api" }]` connection-stream listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerApiServiceConfig {
    pub listen: String,
    pub listen_port: u16,
    pub secret: Secret<String>,
}

/// Complete typed input to [`synthesize_server`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfigInput {
    pub trojan_port: u16,
    pub hysteria2_port: u16,
    pub naive_port: u16,
    pub snell_port: Option<u16>,
    pub tls: ServerTlsConfig,
    pub hysteria2_obfs_password: Secret<String>,
    pub snell_psk: Option<Secret<String>>,
    pub roster: ServerRoster,
    pub api_service: Option<ServerApiServiceConfig>,
}

// ============================================================================
// Strongly-typed sing-box 1.14 JSON schema structs
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct SingBoxConfig {
    pub log: LogConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ntp: Option<NtpConfig>,
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub route: RouteConfig,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub http_clients: Vec<HttpClientConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub experimental: Option<ExperimentalConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceConfig>,
}

impl SingBoxConfig {
    /// Render pretty-printed deterministic JSON.
    pub fn to_json_pretty(&self) -> Result<String, ConfigError> {
        serde_json::to_string_pretty(self)
            .map_err(|err| ConfigError(format!("serialize sing-box config: {err}")))
    }

    /// Render to `serde_json::Value` for structural comparisons.
    pub fn to_value(&self) -> Result<serde_json::Value, ConfigError> {
        serde_json::to_value(self)
            .map_err(|err| ConfigError(format!("convert sing-box config to value: {err}")))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LogConfig {
    pub disabled: bool,
    pub level: &'static str,
    pub timestamp: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsConfig {
    pub servers: Vec<DnsServer>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<DnsRule>,
    #[serde(rename = "final", skip_serializing_if = "Option::is_none")]
    pub final_server: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optimistic: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsServer {
    #[serde(rename = "type")]
    pub server_type: &'static str,
    pub tag: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detour: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsRule {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clash_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domain: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domain_suffix: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rule_set: Vec<&'static str>,
    pub server: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct NtpConfig {
    pub enabled: bool,
    pub server: &'static str,
    pub server_port: u16,
    pub interval: &'static str,
    pub detour: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct MixedInboundUser {
    pub username: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub password: Secret<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsConfig {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MultiplexConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hysteria2Obfs {
    #[serde(rename = "type")]
    pub obfs_type: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub password: Secret<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NamedPasswordUser {
    pub name: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub password: Secret<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NaiveInboundUser {
    pub username: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub password: Secret<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnellInboundUser {
    pub name: String,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub userkey: Secret<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum Inbound {
    #[serde(rename = "mixed")]
    Mixed {
        tag: &'static str,
        listen: &'static str,
        listen_port: u16,
        set_system_proxy: bool,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        users: Vec<MixedInboundUser>,
    },
    #[serde(rename = "tun")]
    Tun {
        #[serde(skip_serializing_if = "Option::is_none")]
        tag: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        interface_name: Option<&'static str>,
        address: Vec<&'static str>,
        auto_route: bool,
        strict_route: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        auto_redirect: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dns_mode: Option<&'static str>,
    },
    #[serde(rename = "trojan")]
    Trojan {
        tag: &'static str,
        listen: &'static str,
        listen_port: u16,
        users: Vec<NamedPasswordUser>,
        tls: TlsConfig,
        multiplex: MultiplexConfig,
    },
    #[serde(rename = "hysteria2")]
    Hysteria2 {
        tag: &'static str,
        listen: &'static str,
        listen_port: u16,
        users: Vec<NamedPasswordUser>,
        tls: TlsConfig,
        obfs: Hysteria2Obfs,
    },
    #[serde(rename = "naive")]
    Naive {
        tag: &'static str,
        listen: &'static str,
        listen_port: u16,
        users: Vec<NaiveInboundUser>,
        tls: TlsConfig,
        network: &'static str,
    },
    #[serde(rename = "snell")]
    Snell {
        tag: &'static str,
        listen: &'static str,
        listen_port: u16,
        version: u8,
        #[serde(serialize_with = "serialize_wire_secret")]
        psk: Secret<String>,
        mode: &'static str,
        users: Vec<SnellInboundUser>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainResolver {
    pub server: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type")]
pub enum Outbound {
    #[serde(rename = "selector")]
    Selector {
        tag: String,
        outbounds: Vec<String>,
        default: String,
        interrupt_exist_connections: bool,
    },
    #[serde(rename = "trojan")]
    Trojan {
        tag: String,
        server: String,
        server_port: u16,
        #[serde(serialize_with = "serialize_wire_secret")]
        password: Secret<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<TlsConfig>,
        domain_resolver: DomainResolver,
    },
    #[serde(rename = "hysteria2")]
    Hysteria2 {
        tag: String,
        server: String,
        server_port: u16,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        server_ports: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hop_interval: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
        #[serde(serialize_with = "serialize_wire_secret")]
        password: Secret<String>,
        obfs: Hysteria2Obfs,
        tls: TlsConfig,
        domain_resolver: DomainResolver,
    },
    #[serde(rename = "naive")]
    Naive {
        tag: String,
        server: String,
        server_port: u16,
        username: String,
        #[serde(serialize_with = "serialize_wire_secret")]
        password: Secret<String>,
        tls: TlsConfig,
        domain_resolver: DomainResolver,
    },
    #[serde(rename = "snell")]
    Snell {
        tag: String,
        server: String,
        server_port: u16,
        version: u8,
        #[serde(serialize_with = "serialize_wire_secret")]
        psk: Secret<String>,
        #[serde(serialize_with = "serialize_wire_secret")]
        userkey: Secret<String>,
        mode: &'static str,
        reuse: bool,
        domain_resolver: DomainResolver,
    },
    #[serde(rename = "direct")]
    Direct {
        tag: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        domain_resolver: Option<DomainResolver>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rule_set: Vec<RuleSetConfig>,
    pub rules: Vec<RouteRule>,
    #[serde(rename = "final")]
    pub final_outbound: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_http_client: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_detect_interface: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleSetConfig {
    #[serde(rename = "type")]
    pub rule_set_type: &'static str,
    pub tag: String,
    pub format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_interval: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_client: Option<&'static str>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RouteRule {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub rule_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RouteRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clash_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_is_private: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domain: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domain_suffix: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ip_cidr: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rule_set: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_connect: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpClientConfig {
    pub tag: &'static str,
    pub detour: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExperimentalConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_file: Option<CacheFileConfig>,
    pub clash_api: ClashApiExperimental,
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheFileConfig {
    pub enabled: bool,
    pub store_dns: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClashApiExperimental {
    pub default_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_controller: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_wire_secret"
    )]
    pub secret: Option<Secret<String>>,
}

fn serialize_opt_wire_secret<S: serde::Serializer>(
    secret: &Option<Secret<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match secret {
        Some(value) => serialize_wire_secret(value, serializer),
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiDashboardConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceConfig {
    #[serde(rename = "type")]
    pub service_type: &'static str,
    pub tag: &'static str,
    pub listen: String,
    pub listen_port: u16,
    #[serde(serialize_with = "serialize_wire_secret")]
    pub secret: Secret<String>,
    pub dashboard: ApiDashboardConfig,
}

// ============================================================================
// Synthesis Functions
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientProfile {
    DesktopMixed(ClientOs),
    DesktopTun,
    MobileTun,
}

/// Shared selector and synthesis inputs. No release or artifact metadata.
#[derive(Clone, Copy)]
pub struct ClientPolicy<'a> {
    pub nodes: &'a [NodeSpec],
    pub default_node: Option<&'a str>,
    pub node_selection_mode: NodeSelectionMode,
    pub default_protocol: Protocol,
    pub default_route: RouteStrategy,
    pub direct_exceptions: &'a DirectExceptions,
}

impl<'a> From<&'a Envelope> for ClientPolicy<'a> {
    fn from(env: &'a Envelope) -> Self {
        Self {
            nodes: &env.nodes,
            default_node: env.routing.default_node.as_deref(),
            node_selection_mode: env.routing.node_selection_mode,
            default_protocol: env.routing.default_protocol,
            default_route: env.routing.default_route,
            direct_exceptions: &env.routing.direct_exceptions,
        }
    }
}

fn desktop_rules(opts: &LocalClientOptions) -> Result<Vec<RuleSetRef>, ConfigError> {
    match &opts.rule_role_digests {
        Some(roles) => client_rule_sets_from_role_digests(roles),
        None => Ok(default_rule_sets()),
    }
}

pub fn synthesize_desktop_mixed<'a>(
    policy: impl Into<ClientPolicy<'a>>,
    opts: &LocalClientOptions,
) -> Result<SingBoxConfig, ConfigError> {
    if opts.listen_port == 0 {
        return Err(ConfigError("listen_port must be 1..=65535".to_string()));
    }
    if let Some(brutal) = opts.brutal_override {
        brutal.validate()?;
    }
    synthesize_client(
        policy.into(),
        ClientProfile::DesktopMixed(opts.os),
        Some(opts),
        &desktop_rules(opts)?,
    )
}

pub fn synthesize_desktop_tun<'a>(
    policy: impl Into<ClientPolicy<'a>>,
    opts: &LocalClientOptions,
) -> Result<SingBoxConfig, ConfigError> {
    if let Some(brutal) = opts.brutal_override {
        brutal.validate()?;
    }
    synthesize_client(
        policy.into(),
        ClientProfile::DesktopTun,
        Some(opts),
        &desktop_rules(opts)?,
    )
}

/// Synthesize a mobile TUN `sing-box` profile for official iOS/Android `sing-box` apps.
pub fn synthesize_mobile_tun(envelope: &Envelope) -> Result<SingBoxConfig, ConfigError> {
    synthesize_client(
        envelope.into(),
        ClientProfile::MobileTun,
        None,
        &client_rule_sets(envelope),
    )
}

/// The exact set from which client selectors may be built. Consumers must
/// resolve controller tags against this set, never interpret tags as credentials.
pub struct ClientNodes<'a> {
    pub nodes: Vec<&'a NodeSpec>,
    default: &'a NodeSpec,
}

impl<'a> ClientNodes<'a> {
    pub fn desktop(policy: impl Into<ClientPolicy<'a>>) -> Result<Self, ConfigError> {
        Self::for_policy(policy.into())
    }

    pub fn mobile(policy: impl Into<ClientPolicy<'a>>) -> Result<Self, ConfigError> {
        Self::for_policy(policy.into())
    }

    fn for_policy(policy: ClientPolicy<'a>) -> Result<Self, ConfigError> {
        let manual = policy.node_selection_mode == NodeSelectionMode::Manual;
        let default = policy
            .default_node
            .and_then(|id| policy.nodes.iter().find(|node| node.id == id))
            .or_else(|| policy.nodes.first())
            .ok_or_else(|| ConfigError("envelope contains no proxy nodes".into()))?;
        if policy.node_selection_mode == NodeSelectionMode::Pinned
            && (policy.default_node.is_some_and(|id| id != default.id)
                || (policy.default_node.is_none() && policy.nodes.len() > 1))
        {
            return Err(ConfigError("subscription has no valid pinned node".into()));
        }
        let mut nodes = Vec::new();
        let mut ids = std::collections::BTreeSet::new();
        for node in policy.nodes {
            // Legacy single-node envelopes omitted the ID.
            if policy.nodes.len() > 1 || !node.id.is_empty() {
                validate_node_id(&node.id).map_err(ConfigError)?;
                if !ids.insert(&node.id) {
                    return Err(ConfigError("duplicate subscription node ID".into()));
                }
            }
            if (manual || node.id == default.id) && !node.protocols.enabled_protocols().is_empty() {
                nodes.push(node);
            }
        }
        if !default
            .protocols
            .enabled_protocols()
            .contains(&policy.default_protocol)
        {
            return Err(ConfigError(
                "subscription default protocol is unavailable on the default node".into(),
            ));
        }
        Ok(Self { nodes, default })
    }

    pub fn get(&self, id: Option<&str>) -> Option<&'a NodeSpec> {
        match id {
            None => Some(self.default),
            Some(id) => self.nodes.iter().copied().find(|n| n.id == id),
        }
    }

    /// Single-node configurations use bare protocol names.
    pub fn tag(&self, node: &NodeSpec, protocol: Protocol) -> String {
        if self.nodes.len() == 1 {
            protocol.as_str().to_owned()
        } else {
            format!("{}:{}", node.id, protocol.as_str())
        }
    }

    pub fn resolve(&self, tag: &str) -> Option<(&'a NodeSpec, Protocol)> {
        let (id, name) = match self.nodes.len() {
            1 => (None, tag),
            _ => {
                let (id, name) = tag.split_once(':')?;
                (Some(id), name)
            }
        };
        let node = self.get(id)?;
        let protocol = node
            .protocols
            .enabled_protocols()
            .into_iter()
            .find(|p| p.as_str() == name)?;
        Some((node, protocol))
    }
}

fn mode_names(strategy: RouteStrategy, include_aliases: bool) -> Vec<&'static str> {
    let mut names = vec![strategy.as_str()];
    if include_aliases && let Some(alias) = strategy.alias() {
        names.push(alias);
    }
    names
}

fn client_tls(node: &NodeSpec) -> TlsConfig {
    TlsConfig {
        enabled: node.tls.enabled,
        server_name: node.tls.server_name.clone(),
        key_path: None,
        certificate_path: None,
    }
}

fn build_hysteria2_outbound(
    tag: String,
    node: &NodeSpec,
    ep: &Hysteria2Endpoint,
    brutal_override: Option<BrutalBandwidth>,
) -> Outbound {
    let (up_mbps, down_mbps) = match brutal_override {
        Some(bw) => (Some(bw.up_mbps), Some(bw.down_mbps)),
        None => (ep.up_mbps, ep.down_mbps),
    };
    let (server_ports, hop_interval) = match &ep.port_range {
        Some(range) if !range.is_empty() => (
            vec![range.clone()],
            Some(ep.hop_interval.clone().unwrap_or_else(|| "30s".to_string())),
        ),
        _ => (Vec::new(), None),
    };
    Outbound::Hysteria2 {
        tag,
        server: node.ip.clone(),
        server_port: ep.port,
        server_ports,
        hop_interval,
        up_mbps,
        down_mbps,
        password: ep.password.clone(),
        obfs: Hysteria2Obfs {
            obfs_type: ep.obfs_type.clone(),
            password: ep.obfs_password.clone(),
        },
        tls: client_tls(node),
        domain_resolver: DomainResolver { server: "google" },
    }
}

fn build_snell_outbound(tag: String, node: &NodeSpec, ep: &SnellEndpoint) -> Outbound {
    Outbound::Snell {
        tag,
        server: node.ip.clone(),
        server_port: ep.port,
        version: ep.version,
        psk: ep.psk.clone(),
        userkey: ep.userkey.clone(),
        mode: "default",
        reuse: false,
        domain_resolver: DomainResolver { server: "google" },
    }
}

fn mobile_protocol_tag(group: &str, protocol: Protocol) -> String {
    format!("{group} · {protocol}")
}

fn mobile_node_group_tags(nodes: &[&NodeSpec]) -> Vec<String> {
    let mut groups: Vec<_> = nodes
        .iter()
        .map(|node| {
            let mut name = node.name.clone();
            name.retain(|c| {
                let bidi = matches!(
                    c,
                    '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                );
                let zero_width = matches!(c, '\u{200b}' | '\u{2060}' | '\u{feff}');
                (!c.is_control() || c.is_whitespace()) && !bidi && !zero_width
            });
            let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
            if name.is_empty() { node.id.clone() } else { name }
        })
        .collect();
    let mut stages = vec![0; nodes.len()];
    loop {
        // Resolve all owners together, never giving priority to iteration order.
        let mut owners = HashMap::new();
        let mut collisions = vec![false; nodes.len()];
        for (i, (node, group)) in nodes.iter().zip(&groups).enumerate() {
            let leaves = node
                .protocols
                .enabled_protocols()
                .into_iter()
                .map(|p| mobile_protocol_tag(group, p));
            for tag in std::iter::once(group.clone()).chain(leaves) {
                if matches!(tag.as_str(), PROXY_TAG | DIRECT_TAG | DIRECT_SYSTEM_TAG)
                    || sbm_model::SUPPORTED_PROTOCOLS
                        .iter()
                        .any(|p| tag == p.as_str())
                {
                    collisions[i] = true;
                }
                if let Some(other) = owners.insert(tag, i) {
                    collisions[i] = true;
                    collisions[other] = true;
                }
            }
        }
        if !collisions.contains(&true) {
            return groups;
        }
        // Validated IDs make final-stage tags disjoint, so at least one
        // participant in every collision can still advance.
        let mut advanced = false;
        for (i, collision) in collisions.into_iter().enumerate() {
            if collision && stages[i] < 2 {
                groups[i] = if stages[i] == 0 {
                    format!("{} ({})", groups[i], nodes[i].id)
                } else {
                    format!("node:{}", nodes[i].id)
                };
                stages[i] += 1;
                advanced = true;
            }
        }
        assert!(advanced, "mobile node group tags failed to make progress");
    }
}

fn selector(tag: String, outbounds: Vec<String>, default: String) -> Outbound {
    Outbound::Selector {
        tag,
        outbounds,
        default,
        interrupt_exist_connections: true,
    }
}

fn append_node_outbounds(
    protocol_outbounds: &mut Vec<Outbound>,
    node: &NodeSpec,
    brutal_override: Option<BrutalBandwidth>,
    make_tag: impl Fn(Protocol) -> String,
) -> Vec<String> {
    let mut tags = Vec::new();
    let mut tag_for = |protocol| {
        let tag = make_tag(protocol);
        tags.push(tag.clone());
        tag
    };
    if let Some(ep) = &node.protocols.trojan {
        let tag = tag_for(Protocol::Trojan);
        protocol_outbounds.push(Outbound::Trojan {
            tag,
            server: node.ip.clone(),
            server_port: ep.port,
            password: ep.password.clone(),
            // Omit `tls` when disabled to avoid an upstream sing-box 1.14 nil-pointer panic in Trojan dialer.
            tls: node.tls.enabled.then(|| client_tls(node)),
            domain_resolver: DomainResolver { server: "google" },
        });
    }
    if let Some(ep) = &node.protocols.hysteria2 {
        let tag = tag_for(Protocol::Hysteria2);
        protocol_outbounds.push(build_hysteria2_outbound(tag, node, ep, brutal_override));
    }
    if let Some(ep) = &node.protocols.naive {
        let tag = tag_for(Protocol::Naive);
        protocol_outbounds.push(Outbound::Naive {
            tag,
            server: node.ip.clone(),
            server_port: ep.port,
            username: ep.username.clone(),
            password: ep.password.clone(),
            tls: client_tls(node),
            domain_resolver: DomainResolver { server: "google" },
        });
    }
    if let Some(ep) = &node.protocols.snell {
        let tag = tag_for(Protocol::Snell);
        protocol_outbounds.push(build_snell_outbound(tag, node, ep));
    }
    tags
}

fn canonical_ip_cidr(raw: &str) -> Option<String> {
    let (addr, prefix) = raw.trim().split_once('/')?;
    let ip: IpAddr = addr.parse().ok()?;
    let bits: u8 = prefix.parse().ok()?;
    Some(format!("{ip}/{bits}"))
}

// Envelopes also carry node hosts in DNS and route bypass rules.
fn restricted_mobile_exceptions(
    policy: ClientPolicy<'_>,
    kept_nodes: &[&NodeSpec],
) -> DirectExceptions {
    let kept_ids: std::collections::HashSet<&str> =
        kept_nodes.iter().map(|node| node.id.as_str()).collect();
    let kept_hosts: Vec<&str> = kept_nodes
        .iter()
        .flat_map(|node| [node.host.as_str(), node.ip.as_str()])
        .collect();
    let hidden_hosts: Vec<&str> = policy
        .nodes
        .iter()
        .filter(|node| !kept_ids.contains(node.id.as_str()))
        .flat_map(|node| [node.host.as_str(), node.ip.as_str()])
        .collect();
    let kept = direct_exceptions_from_hosts(&kept_hosts, &[]);
    let hidden = direct_exceptions_from_hosts(&hidden_hosts, &[]);
    let excluded_domains: Vec<&str> = hidden
        .domains
        .iter()
        .map(String::as_str)
        .filter(|h| !kept.domains.iter().any(|k| k.eq_ignore_ascii_case(h)))
        .collect();
    let excluded_cidrs: Vec<&str> = hidden
        .ip_cidrs
        .iter()
        .map(String::as_str)
        .filter(|c| !kept.ip_cidrs.iter().any(|k| k.eq_ignore_ascii_case(c)))
        .collect();
    let mut filtered = policy.direct_exceptions.clone();
    filtered.domains.retain(|host| {
        let normalized = host.trim().trim_end_matches('.');
        !excluded_domains
            .iter()
            .any(|ex| normalized.eq_ignore_ascii_case(ex))
    });
    filtered.ip_cidrs.retain(|ip| {
        let canonical = canonical_ip_cidr(ip);
        let candidate = canonical.as_deref().unwrap_or(ip.trim());
        !excluded_cidrs
            .iter()
            .any(|ex| candidate.eq_ignore_ascii_case(ex))
    });
    filtered
}

fn synthesize_client(
    policy: ClientPolicy<'_>,
    profile: ClientProfile,
    opts: Option<&LocalClientOptions>,
    rule_sets_src: &[RuleSetRef],
) -> Result<SingBoxConfig, ConfigError> {
    let nodes = ClientNodes::for_policy(policy)?;
    let selected = nodes
        .get(opts.and_then(|o| o.active_node.as_deref()))
        .ok_or_else(|| {
            ConfigError("selected node is unavailable under the current subscription policy".into())
        })?;
    let chosen_protocol = opts
        .and_then(|o| o.active_protocol)
        .unwrap_or(policy.default_protocol);
    let is_mobile_tun = profile == ClientProfile::MobileTun;
    let mut leaves = Vec::new();
    let mut outbounds = Vec::new();
    if is_mobile_tun && nodes.nodes.len() > 1 {
        let groups = mobile_node_group_tags(&nodes.nodes);
        let default = nodes
            .nodes
            .iter()
            .position(|node| node.id == selected.id)
            .expect("selected node");
        outbounds.push(selector(
            PROXY_TAG.to_owned(),
            groups.clone(),
            groups[default].clone(),
        ));
        for (node, group) in nodes.nodes.iter().zip(groups) {
            let tags =
                append_node_outbounds(&mut leaves, node, None, |p| mobile_protocol_tag(&group, p));
            let preferred = mobile_protocol_tag(&group, chosen_protocol);
            let default = if tags.contains(&preferred) {
                preferred
            } else {
                tags[0].clone()
            };
            outbounds.push(selector(group, tags, default));
        }
    } else {
        let mut tags = Vec::new();
        for node in &nodes.nodes {
            tags.extend(append_node_outbounds(
                &mut leaves,
                node,
                opts.and_then(|o| o.brutal_override),
                |p| nodes.tag(node, p),
            ));
        }
        let chosen_tag = nodes.tag(selected, chosen_protocol);
        if !tags.contains(&chosen_tag) {
            return Err(ConfigError(format!(
                "the user does not hold protocol {} on the selected node",
                chosen_protocol.as_str()
            )));
        }
        outbounds.push(selector(PROXY_TAG.to_owned(), tags, chosen_tag));
    }
    outbounds.extend(leaves);
    let chosen_route = opts
        .and_then(|o| o.active_route)
        .unwrap_or(policy.default_route);

    let include_aliases = profile != ClientProfile::MobileTun;
    let is_desktop_tun = profile == ClientProfile::DesktopTun;
    let direct_sys_dns = if is_desktop_tun { "aliyun" } else { "system" };
    let direct_sys_outbound = if is_desktop_tun {
        DIRECT_TAG
    } else {
        DIRECT_SYSTEM_TAG
    };

    let filtered = (is_mobile_tun && nodes.nodes.len() < policy.nodes.len())
        .then(|| restricted_mobile_exceptions(policy, &nodes.nodes));
    let exceptions = filtered.as_ref().unwrap_or(policy.direct_exceptions);
    let dns = build_client_dns(exceptions, profile, include_aliases, direct_sys_dns);

    let inbounds = match profile {
        ClientProfile::DesktopMixed(_) => {
            let listen_port = opts.map_or(1080, |o| o.listen_port);
            let users = opts
                .and_then(|o| o.local_auth.as_ref())
                .map(|auth| {
                    vec![MixedInboundUser {
                        username: auth.username.clone(),
                        password: auth.password.clone(),
                    }]
                })
                .unwrap_or_default();
            vec![Inbound::Mixed {
                tag: MIXED_INBOUND_TAG,
                listen: "127.0.0.1",
                listen_port,
                set_system_proxy: false,
                users,
            }]
        }
        ClientProfile::DesktopTun => vec![Inbound::Tun {
            tag: Some(TUN_INBOUND_TAG),
            interface_name: Some(LINUX_TUN_INTERFACE),
            address: TUN_ADDRESSES.to_vec(),
            auto_route: true,
            strict_route: true,
            auto_redirect: Some(true),
            dns_mode: Some("hijack"),
        }],
        ClientProfile::MobileTun => vec![Inbound::Tun {
            tag: None,
            interface_name: None,
            address: TUN_ADDRESSES.to_vec(),
            auto_route: true,
            strict_route: true,
            auto_redirect: None,
            dns_mode: None,
        }],
    };

    outbounds.push(Outbound::Direct {
        tag: DIRECT_TAG,
        domain_resolver: Some(DomainResolver { server: "aliyun" }),
    });
    if !is_desktop_tun {
        outbounds.push(Outbound::Direct {
            tag: DIRECT_SYSTEM_TAG,
            domain_resolver: Some(DomainResolver { server: "system" }),
        });
    }

    let tun_rules_dir = (profile == ClientProfile::DesktopTun)
        .then(|| opts.and_then(|o| o.tun_rules_dir.as_deref()))
        .flatten();
    let route = build_client_route(
        exceptions,
        rule_sets_src,
        profile,
        include_aliases,
        direct_sys_outbound,
        tun_rules_dir,
    )?;

    let clash_api = match opts.and_then(|o| o.clash_api.as_ref()) {
        Some(api) if !is_mobile_tun => ClashApiExperimental {
            default_mode: chosen_route.as_str(),
            external_controller: Some(api.external_controller.clone()),
            secret: Some(api.secret.clone()),
        },
        _ => ClashApiExperimental {
            default_mode: chosen_route.as_str(),
            external_controller: None,
            secret: None,
        },
    };

    Ok(SingBoxConfig {
        log: LogConfig {
            disabled: false,
            level: "info",
            timestamp: true,
        },
        dns: Some(dns),
        ntp: Some(NtpConfig {
            enabled: true,
            server: "time.apple.com",
            server_port: 123,
            interval: "30m",
            detour: DIRECT_TAG,
        }),
        inbounds,
        outbounds,
        route,
        http_clients: if is_mobile_tun {
            vec![HttpClientConfig {
                tag: "rule-downloads",
                detour: PROXY_TAG,
            }]
        } else {
            Vec::new()
        },
        experimental: Some(ExperimentalConfig {
            // sing-box restores cached selectors and modes before honoring configured
            // defaults. On desktop only sbc persists these choices, including offline edits.
            cache_file: is_mobile_tun.then_some(CacheFileConfig {
                enabled: true,
                store_dns: true,
            }),
            clash_api,
        }),
        services: Vec::new(),
    })
}

fn build_client_dns(
    exceptions: &DirectExceptions,
    profile: ClientProfile,
    include_aliases: bool,
    direct_sys_dns: &'static str,
) -> DnsConfig {
    let mut servers = vec![
        DnsServer {
            server_type: "tls",
            tag: "google",
            server: Some("8.8.8.8"),
            detour: Some(PROXY_TAG),
        },
        DnsServer {
            server_type: "udp",
            tag: "aliyun",
            server: Some("223.5.5.5"),
            detour: None,
        },
    ];
    match profile {
        ClientProfile::DesktopMixed(ClientOs::Linux) => servers.push(DnsServer {
            server_type: "udp",
            tag: "system",
            server: Some(RESOLVED_STUB_ADDRESS),
            detour: None,
        }),
        ClientProfile::DesktopMixed(ClientOs::Darwin | ClientOs::Windows)
        | ClientProfile::MobileTun => servers.push(DnsServer {
            server_type: "local",
            tag: "system",
            server: None,
            detour: None,
        }),
        ClientProfile::DesktopTun => {}
    }

    let mut rules = vec![DnsRule {
        clash_mode: Some("direct"),
        domain: Vec::new(),
        domain_suffix: Vec::new(),
        rule_set: Vec::new(),
        server: direct_sys_dns,
    }];

    if !exceptions.domains.is_empty() || !exceptions.domain_suffixes.is_empty() {
        for mode in mode_names(RouteStrategy::AiOnly, include_aliases) {
            rules.push(DnsRule {
                clash_mode: Some(mode),
                domain: exceptions.domains.clone(),
                domain_suffix: exceptions.domain_suffixes.clone(),
                rule_set: Vec::new(),
                server: direct_sys_dns,
            });
        }
        rules.push(DnsRule {
            clash_mode: None,
            domain: exceptions.domains.clone(),
            domain_suffix: exceptions.domain_suffixes.clone(),
            rule_set: Vec::new(),
            server: "aliyun",
        });
    }

    for mode in mode_names(RouteStrategy::AiOnly, include_aliases) {
        rules.push(DnsRule {
            clash_mode: Some(mode),
            domain: Vec::new(),
            domain_suffix: AI_ONLY_DIRECT_DOMAIN_SUFFIXES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            rule_set: Vec::new(),
            server: direct_sys_dns,
        });
    }

    rules.push(DnsRule {
        clash_mode: None,
        domain: Vec::new(),
        domain_suffix: Vec::new(),
        rule_set: vec![AI_ANTHROPIC_RULE_SET_TAG, AI_GEOSITE_RULE_SET_TAG],
        server: "google",
    });

    for mode in mode_names(RouteStrategy::ChinaDirect, include_aliases) {
        rules.push(DnsRule {
            clash_mode: Some(mode),
            domain: Vec::new(),
            domain_suffix: Vec::new(),
            rule_set: vec![GFWLIST_TAG],
            server: "google",
        });
    }
    for mode in mode_names(RouteStrategy::ChinaDirect, include_aliases) {
        rules.push(DnsRule {
            clash_mode: Some(mode),
            domain: Vec::new(),
            domain_suffix: Vec::new(),
            rule_set: vec![GEOSITE_CN_TAG, GEOSITE_APPLE_CN_TAG],
            server: "aliyun",
        });
    }
    for mode in mode_names(RouteStrategy::ChinaDirect, include_aliases) {
        rules.push(DnsRule {
            clash_mode: Some(mode),
            domain: Vec::new(),
            domain_suffix: Vec::new(),
            rule_set: Vec::new(),
            server: "google",
        });
    }

    for mode in mode_names(RouteStrategy::GfwProxy, include_aliases) {
        rules.push(DnsRule {
            clash_mode: Some(mode),
            domain: Vec::new(),
            domain_suffix: Vec::new(),
            rule_set: vec![GFWLIST_TAG],
            server: "google",
        });
    }
    for mode in mode_names(RouteStrategy::GfwProxy, include_aliases) {
        rules.push(DnsRule {
            clash_mode: Some(mode),
            domain: Vec::new(),
            domain_suffix: Vec::new(),
            rule_set: Vec::new(),
            server: "aliyun",
        });
    }

    for mode in mode_names(RouteStrategy::AiOnly, include_aliases) {
        rules.push(DnsRule {
            clash_mode: Some(mode),
            domain: Vec::new(),
            domain_suffix: Vec::new(),
            rule_set: Vec::new(),
            server: direct_sys_dns,
        });
    }
    for mode in mode_names(RouteStrategy::Global, include_aliases) {
        rules.push(DnsRule {
            clash_mode: Some(mode),
            domain: Vec::new(),
            domain_suffix: Vec::new(),
            rule_set: Vec::new(),
            server: "google",
        });
    }

    DnsConfig {
        servers,
        rules,
        final_server: Some("google"),
        optimistic: Some(false),
        strategy: (profile == ClientProfile::DesktopTun).then_some("ipv4_only"),
    }
}

fn exception_route_rule(
    exceptions: &DirectExceptions,
    clash_mode: Option<&'static str>,
    outbound: &'static str,
) -> RouteRule {
    RouteRule {
        clash_mode,
        domain: exceptions.domains.clone(),
        domain_suffix: exceptions.domain_suffixes.clone(),
        ip_cidr: exceptions.ip_cidrs.clone(),
        outbound: Some(outbound),
        ..RouteRule::default()
    }
}

fn hijack_dns_rule() -> RouteRule {
    RouteRule {
        rule_type: Some("logical"),
        mode: Some("or"),
        rules: vec![
            RouteRule {
                protocol: Some("dns"),
                ..RouteRule::default()
            },
            RouteRule {
                port: Some(53),
                ..RouteRule::default()
            },
        ],
        action: Some("hijack-dns"),
        ..RouteRule::default()
    }
}

/// v1 remote references for mobile profiles and legacy state migration only.
pub fn client_rule_sets(envelope: &Envelope) -> std::borrow::Cow<'_, [RuleSetRef]> {
    if envelope.routing.rule_sets.is_empty() {
        default_rule_sets().into()
    } else {
        envelope.routing.rule_sets.as_slice().into()
    }
}

/// A subscription may name a file in rules/, never a path on the local host.
pub fn rule_snapshot_leaf(path: &str) -> Result<&str, ConfigError> {
    path.strip_prefix("rules/")
        .filter(|leaf| {
            leaf.ends_with(".srs")
                && !leaf.starts_with('.')
                && leaf
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        })
        .ok_or_else(|| ConfigError("invalid local rule snapshot path".into()))
}

fn build_client_route(
    exceptions: &DirectExceptions,
    rule_sets_src: &[RuleSetRef],
    profile: ClientProfile,
    include_aliases: bool,
    direct_sys_outbound: &'static str,
    tun_rules_dir: Option<&str>,
) -> Result<RouteConfig, ConfigError> {
    let is_desktop_tun = profile == ClientProfile::DesktopTun;
    let is_mobile_tun = profile == ClientProfile::MobileTun;

    let mut rules = Vec::new();
    rules.push(RouteRule {
        action: Some("sniff"),
        ..RouteRule::default()
    });

    if is_mobile_tun || is_desktop_tun {
        // Captured DNS can target loopback/private addresses; intercept before LAN bypass.
        rules.push(hijack_dns_rule());
    }

    rules.push(RouteRule {
        ip_is_private: Some(true),
        outbound: Some(DIRECT_TAG),
        ..RouteRule::default()
    });

    if is_desktop_tun {
        // Keep IPv6 captured so it cannot bypass policy; reject public IPv6 and non-NTP UDP.
        rules.push(RouteRule {
            ip_version: Some(6),
            action: Some("reject"),
            ..RouteRule::default()
        });
        rules.push(RouteRule {
            network: Some("udp"),
            port: Some(123),
            outbound: Some(DIRECT_TAG),
            ..RouteRule::default()
        });
        rules.push(RouteRule {
            network: Some("udp"),
            action: Some("reject"),
            ..RouteRule::default()
        });
    } else if !is_mobile_tun {
        rules.push(hijack_dns_rule());
    }

    rules.push(RouteRule {
        rule_type: Some("logical"),
        mode: Some("or"),
        rules: vec![
            RouteRule {
                port: Some(853),
                ..RouteRule::default()
            },
            RouteRule {
                network: Some("udp"),
                port: Some(443),
                ..RouteRule::default()
            },
            RouteRule {
                protocol: Some("stun"),
                ..RouteRule::default()
            },
        ],
        action: Some("reject"),
        ..RouteRule::default()
    });

    if !exceptions.domains.is_empty()
        || !exceptions.domain_suffixes.is_empty()
        || !exceptions.ip_cidrs.is_empty()
    {
        for mode in mode_names(RouteStrategy::AiOnly, include_aliases) {
            rules.push(exception_route_rule(
                exceptions,
                Some(mode),
                direct_sys_outbound,
            ));
        }
        rules.push(exception_route_rule(
            exceptions,
            Some("direct"),
            direct_sys_outbound,
        ));
        rules.push(exception_route_rule(exceptions, None, DIRECT_TAG));
    }

    // Ahead of AdGuard reject: AI vendors rely on feature-flag hosts filtered by AdGuard.
    rules.push(RouteRule {
        clash_mode: Some("direct"),
        rule_set: vec![AI_ANTHROPIC_RULE_SET_TAG, AI_GEOSITE_RULE_SET_TAG],
        outbound: Some(direct_sys_outbound),
        ..RouteRule::default()
    });
    rules.push(RouteRule {
        clash_mode: Some("direct"),
        rule_set: vec![ADGUARD_RULE_SET_TAG],
        action: Some("reject"),
        ..RouteRule::default()
    });
    rules.push(RouteRule {
        clash_mode: Some("direct"),
        outbound: Some(direct_sys_outbound),
        ..RouteRule::default()
    });

    for mode in mode_names(RouteStrategy::AiOnly, include_aliases) {
        rules.push(RouteRule {
            clash_mode: Some(mode),
            domain_suffix: AI_ONLY_DIRECT_DOMAIN_SUFFIXES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            outbound: Some(direct_sys_outbound),
            ..RouteRule::default()
        });
    }

    rules.push(RouteRule {
        rule_set: vec![AI_ANTHROPIC_RULE_SET_TAG, AI_GEOSITE_RULE_SET_TAG],
        outbound: Some(PROXY_TAG),
        ..RouteRule::default()
    });
    rules.push(RouteRule {
        rule_set: vec![ADGUARD_RULE_SET_TAG],
        action: Some("reject"),
        ..RouteRule::default()
    });

    for mode in mode_names(RouteStrategy::ChinaDirect, include_aliases) {
        rules.push(RouteRule {
            clash_mode: Some(mode),
            rule_set: vec![GFWLIST_TAG],
            outbound: Some(PROXY_TAG),
            ..RouteRule::default()
        });
    }
    for mode in mode_names(RouteStrategy::ChinaDirect, include_aliases) {
        rules.push(RouteRule {
            clash_mode: Some(mode),
            rule_set: vec![GEOSITE_CN_TAG, GEOSITE_APPLE_CN_TAG],
            outbound: Some(DIRECT_TAG),
            ..RouteRule::default()
        });
    }
    for mode in mode_names(RouteStrategy::ChinaDirect, include_aliases) {
        rules.push(RouteRule {
            clash_mode: Some(mode),
            rule_set: vec![GEOIP_CN_TAG],
            outbound: Some(DIRECT_TAG),
            ..RouteRule::default()
        });
    }
    for mode in mode_names(RouteStrategy::ChinaDirect, include_aliases) {
        rules.push(RouteRule {
            clash_mode: Some(mode),
            outbound: Some(PROXY_TAG),
            ..RouteRule::default()
        });
    }

    for mode in mode_names(RouteStrategy::GfwProxy, include_aliases) {
        rules.push(RouteRule {
            clash_mode: Some(mode),
            rule_set: vec![GFWLIST_TAG],
            outbound: Some(PROXY_TAG),
            ..RouteRule::default()
        });
    }
    for mode in mode_names(RouteStrategy::GfwProxy, include_aliases) {
        rules.push(RouteRule {
            clash_mode: Some(mode),
            outbound: Some(DIRECT_TAG),
            ..RouteRule::default()
        });
    }

    for mode in mode_names(RouteStrategy::AiOnly, include_aliases) {
        rules.push(RouteRule {
            clash_mode: Some(mode),
            outbound: Some(direct_sys_outbound),
            ..RouteRule::default()
        });
    }
    for mode in mode_names(RouteStrategy::Global, include_aliases) {
        rules.push(RouteRule {
            clash_mode: Some(mode),
            outbound: Some(PROXY_TAG),
            ..RouteRule::default()
        });
    }

    let mut rule_set = Vec::with_capacity(rule_sets_src.len());
    for rs in rule_sets_src {
        if !is_mobile_tun {
            let leaf = rule_snapshot_leaf(&rs.path)?;
            let clean_dir = tun_rules_dir.unwrap_or("rules").trim_end_matches('/');
            rule_set.push(RuleSetConfig {
                rule_set_type: "local",
                tag: rs.tag.clone(),
                format: "binary",
                path: Some(format!("{clean_dir}/{leaf}")),
                url: None,
                update_interval: None,
                http_client: None,
            });
        } else {
            rule_set.push(RuleSetConfig {
                rule_set_type: "remote",
                tag: rs.tag.clone(),
                format: "binary",
                path: None,
                url: Some(rs.url.clone()),
                update_interval: Some("1d"),
                http_client: Some("rule-downloads"),
            });
        }
    }

    Ok(RouteConfig {
        rule_set,
        rules,
        final_outbound: PROXY_TAG,
        default_http_client: is_mobile_tun.then_some("rule-downloads"),
        auto_detect_interface: is_desktop_tun.then_some(true),
    })
}

fn server_tls(tls: &ServerTlsConfig) -> Result<TlsConfig, ConfigError> {
    if !tls.enabled {
        return Ok(TlsConfig {
            enabled: false,
            server_name: tls.server_name.clone(),
            key_path: None,
            certificate_path: None,
        });
    }
    let key_path = tls
        .key_path
        .clone()
        .ok_or_else(|| ConfigError("TLS key path is required when TLS is enabled".to_string()))?;
    let certificate_path = tls.certificate_path.clone().ok_or_else(|| {
        ConfigError("TLS certificate path is required when TLS is enabled".to_string())
    })?;
    Ok(TlsConfig {
        enabled: true,
        server_name: tls.server_name.clone(),
        key_path: Some(key_path),
        certificate_path: Some(certificate_path),
    })
}

/// Synthesize the single-node VPS `sing-box` 1.14 server config.
///
/// Emits native `services: [{ type: "api" }]` when `api_service` is configured
/// and deliberately omits `experimental.v2ray_api` so official upstream
/// prebuilt `sing-box` binaries run unmodified on the VPS.
pub fn synthesize_server(input: &ServerConfigInput) -> Result<SingBoxConfig, ConfigError> {
    let roster = &input.roster;
    for user in [
        &roster.trojan,
        &roster.hysteria2,
        &roster.naive,
        &roster.snell,
    ]
    .into_iter()
    .flatten()
    {
        if user.account_id <= 0 || user.principal != principal(user.account_id) {
            return Err(ConfigError("invalid server account principal".into()));
        }
    }
    let mut inbounds = Vec::new();

    let trojan_users: Vec<NamedPasswordUser> = input
        .roster
        .trojan
        .iter()
        .filter(|u| u.enabled)
        .map(|u| NamedPasswordUser {
            name: counter_username(Protocol::Trojan, &u.principal),
            password: u.secret.clone(),
        })
        .collect();
    inbounds.push(Inbound::Trojan {
        tag: Protocol::Trojan.as_str(),
        listen: "::",
        listen_port: input.trojan_port,
        users: trojan_users,
        tls: server_tls(&input.tls)?,
        multiplex: MultiplexConfig { enabled: true },
    });

    let hy2_users: Vec<NamedPasswordUser> = input
        .roster
        .hysteria2
        .iter()
        .filter(|u| u.enabled)
        .map(|u| NamedPasswordUser {
            name: counter_username(Protocol::Hysteria2, &u.principal),
            password: u.secret.clone(),
        })
        .collect();
    inbounds.push(Inbound::Hysteria2 {
        tag: Protocol::Hysteria2.as_str(),
        listen: "::",
        listen_port: input.hysteria2_port,
        users: hy2_users,
        tls: server_tls(&input.tls)?,
        obfs: Hysteria2Obfs {
            obfs_type: "salamander".to_string(),
            password: input.hysteria2_obfs_password.clone(),
        },
    });

    let naive_users: Vec<NaiveInboundUser> = input
        .roster
        .naive
        .iter()
        .filter(|u| u.enabled)
        .map(|u| NaiveInboundUser {
            username: counter_username(Protocol::Naive, &u.principal),
            password: u.secret.clone(),
        })
        .collect();
    // Naive requires a non-empty roster.
    if !naive_users.is_empty() {
        inbounds.push(Inbound::Naive {
            tag: Protocol::Naive.as_str(),
            listen: "::",
            listen_port: input.naive_port,
            users: naive_users,
            tls: server_tls(&input.tls)?,
            network: "tcp",
        });
    }

    let snell_users: Vec<SnellInboundUser> = input
        .roster
        .snell
        .iter()
        .filter(|u| u.enabled)
        .map(|u| SnellInboundUser {
            name: counter_username(Protocol::Snell, &u.principal),
            userkey: u.secret.clone(),
        })
        .collect();
    // Empty Snell users enable PSK-only fallback upstream; omit inbound when empty.
    if !snell_users.is_empty() {
        let port = input.snell_port.ok_or_else(|| {
            ConfigError("Snell requires snell_port when enabled users exist".to_string())
        })?;
        let psk = input
            .snell_psk
            .clone()
            .filter(|s| !s.expose_secret().is_empty())
            .ok_or_else(|| ConfigError("Snell requires a non-empty PSK".to_string()))?;
        inbounds.push(Inbound::Snell {
            tag: Protocol::Snell.as_str(),
            listen: "::",
            listen_port: port,
            version: 6,
            psk,
            mode: "default",
            users: snell_users,
        });
    }

    let services = match &input.api_service {
        Some(api) => vec![ServiceConfig {
            service_type: "api",
            tag: API_SERVICE_TAG,
            listen: api.listen.clone(),
            listen_port: api.listen_port,
            secret: api.secret.clone(),
            dashboard: ApiDashboardConfig { enabled: false },
        }],
        None => Vec::new(),
    };

    Ok(SingBoxConfig {
        log: LogConfig {
            disabled: false,
            level: "info",
            timestamp: true,
        },
        dns: Some(DnsConfig {
            servers: vec![DnsServer {
                server_type: "local",
                tag: "server-local",
                server: None,
                detour: None,
            }],
            rules: Vec::new(),
            final_server: None,
            optimistic: None,
            strategy: None,
        }),
        ntp: None,
        inbounds,
        outbounds: vec![Outbound::Direct {
            tag: DIRECT_TAG,
            domain_resolver: None,
        }],
        route: RouteConfig {
            rule_set: Vec::new(),
            rules: vec![
                RouteRule {
                    action: Some("resolve"),
                    server: Some("server-local"),
                    ..RouteRule::default()
                },
                RouteRule {
                    network: Some("udp"),
                    action: Some("route-options"),
                    udp_connect: Some(true),
                    ..RouteRule::default()
                },
                RouteRule {
                    ip_is_private: Some(true),
                    action: Some("reject"),
                    ..RouteRule::default()
                },
                RouteRule {
                    ip_cidr: SERVER_BLOCKED_CIDRS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    action: Some("reject"),
                    ..RouteRule::default()
                },
            ],
            final_outbound: DIRECT_TAG,
            default_http_client: None,
            auto_detect_interface: None,
        },
        http_clients: Vec::new(),
        experimental: None,
        services,
    })
}
