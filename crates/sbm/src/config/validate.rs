use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;

use sbm_model::{Protocol, Secret, parse_version, validate_node_id};
use serde::Deserialize;

use super::schema::{
    default_config_root, default_db_path, default_releases_root, default_upstream_cache_root,
};
use super::{
    AcmeChallengeMode, AlertCooldown, DEFAULT_MINIMUM_SBC_VERSION, DEFAULT_STATE_DIR,
    DEFAULT_TLS_DIR, HttpsMode, InventorySource, MAX_QUOTA_ALERT_FAILURE_THRESHOLD, NodeAccessMode,
    ProtectionSource, QuotaSyncAlertSettings, ServerSettings, parse_byte_size,
};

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

impl ServerSettings {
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

    pub(super) fn validate_with_source(&mut self, source: InventorySource) -> Result<(), String> {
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
}

pub(super) fn deserialize_optional_byte_size<'de, D>(
    deserializer: D,
) -> Result<Option<u64>, D::Error>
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

pub(super) fn deserialize_required_secret<'de, D>(
    deserializer: D,
) -> Result<Secret<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)
        .map_err(|_| serde::de::Error::custom("expected a string secret"))?;
    Ok(Secret::new(raw))
}

pub(super) fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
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

pub(super) fn validate_email_address(raw: &str, field: &str) -> Result<String, String> {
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
