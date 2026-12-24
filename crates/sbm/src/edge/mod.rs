//! Edge runtime: a positive projection, never a deserialized Portal configuration.
pub mod remote;
mod runtime;
pub use runtime::*;
mod wire;
use crate::config::*;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
pub use wire::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeNodeConfig {
    pub host: String,
    pub ip: String,
    pub trojan_port: u16,
    pub hysteria2_port: u16,
    pub hysteria2_port_range: Option<String>,
    pub naive_port: u16,
    pub snell_port: Option<u16>,
    pub tls: TlsSettings,
    pub hysteria2: Hysteria2Settings,
}
impl From<&NodeSettings> for EdgeNodeConfig {
    fn from(n: &NodeSettings) -> Self {
        Self {
            host: n.host.clone(),
            ip: n.ip.clone(),
            trojan_port: n.trojan_port,
            hysteria2_port: n.hysteria2_port,
            hysteria2_port_range: n.hysteria2_port_range.clone(),
            naive_port: n.naive_port,
            snell_port: n.snell_port,
            tls: n.tls.clone(),
            hysteria2: n.hysteria2.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeAcmeConfig {
    pub mode: HttpsMode,
    pub email: Option<String>,
    pub challenge: AcmeChallengeMode,
    pub staging: bool,
    pub http_port: u16,
    pub https_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeRuntimeConfig {
    pub format_version: u32,
    pub role: String,
    pub node_id: String,
    pub sing_box_version: String,
    pub node: EdgeNodeConfig,
    pub acme: EdgeAcmeConfig,
    #[serde(default = "tls_dir")]
    pub tls_storage_dir: PathBuf,
    pub server_config_path: PathBuf,
    pub reconcile_status_path: PathBuf,
    pub sing_box_binary: PathBuf,
    pub sing_box_service: String,
}
fn tls_dir() -> PathBuf {
    DEFAULT_TLS_DIR.into()
}

impl From<&HttpsSettings> for EdgeAcmeConfig {
    fn from(a: &HttpsSettings) -> Self {
        Self {
            mode: a.mode,
            email: a.email.clone(),
            challenge: a.challenge,
            staging: a.staging,
            http_port: a.http_port,
            https_port: a.https_port,
        }
    }
}
impl ServerSettings {
    pub fn to_edge_runtime_config(&self, id: &str) -> Result<EdgeRuntimeConfig, String> {
        if id == self.portal_node_id() {
            return Err("expected a non-portal edge node".into());
        }
        let n = self
            .nodes
            .get(id)
            .ok_or_else(|| format!("unknown edge {id}; deploy Portal first"))?;
        let a = &self.portal.https;
        let cfg = EdgeRuntimeConfig {
            format_version: 1,
            role: "edge".into(),
            node_id: id.into(),
            sing_box_version: self.sing_box_version.clone(),
            node: n.into(),
            acme: a.into(),
            tls_storage_dir: tls_dir(),
            server_config_path: DEFAULT_SERVER_CONFIG_PATH.into(),
            reconcile_status_path: DEFAULT_RECONCILE_STATUS_PATH.into(),
            sing_box_binary: DEFAULT_SING_BOX_BINARY.into(),
            sing_box_service: DEFAULT_SING_BOX_SERVICE.into(),
        };
        cfg.validate().map_err(|e| format!("nodes.{id}: {e}"))?;
        Ok(cfg)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AcmeListenPlan {
    pub alpn_port: Option<u16>,
    pub http_port: Option<u16>,
}
impl EdgeRuntimeConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let cfg: Self = serde_yaml_ng::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("invalid edge runtime: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn validate(&self) -> Result<(), String> {
        sbm_model::validate_node_id(&self.node_id)?;
        let n = &self.node;
        if self.format_version != 1
            || self.role != "edge"
            || normalize_host(&n.host)? != n.host
            || n.ip.parse::<std::net::IpAddr>().is_err()
            || sbm_model::parse_version(&self.sing_box_version).is_none()
            || (n.snell_port.is_some() && !version_at_least(&self.sing_box_version, (1, 14, 0)))
            || n.hysteria2.up_mbps == Some(0)
            || n.hysteria2.down_mbps == Some(0)
        {
            return Err("invalid edge runtime identity or address".into());
        }
        if ![
            &self.tls_storage_dir,
            &self.server_config_path,
            &self.sing_box_binary,
            &self.reconcile_status_path,
        ]
        .iter()
        .all(|p| p.is_absolute())
            || self.sing_box_service != DEFAULT_SING_BOX_SERVICE
        {
            return Err("invalid edge service paths".into());
        }
        if [n.trojan_port, n.naive_port, n.hysteria2_port].contains(&0)
            || n.trojan_port == n.naive_port
            || n.snell_port
                .is_some_and(|p| [0, n.trojan_port, n.naive_port].contains(&p))
        {
            return Err("invalid or conflicting edge protocol port".into());
        }
        if let Some(range) = &n.hysteria2_port_range {
            normalize_port_range(range)?;
        }
        self.listen_plan()?;
        Ok(())
    }
    pub fn target(&self) -> Option<crate::tls::TlsDomainTarget> {
        let t = &self.node.tls;
        if !t.enabled {
            return None;
        }
        Some(crate::tls::TlsDomainTarget {
            domain: self.node.host.clone(),
            cert_path: t.certificate_path.as_ref()?.into(),
            key_path: t.key_path.as_ref()?.into(),
            is_portal_primary: false,
        })
    }
    pub fn listen_plan(&self) -> Result<AcmeListenPlan, String> {
        let n = &self.node;
        if !n.tls.enabled {
            return Ok(Default::default());
        }
        let t = self
            .target()
            .ok_or("edge TLS requires certificate_path and key_path")?;
        if !t.cert_path.is_absolute()
            || !t.key_path.is_absolute()
            || t.cert_path == t.key_path
            || n.tls.server_name.as_deref() != Some(&n.host)
        {
            return Err("invalid edge TLS paths or server_name".into());
        }
        let dir = self.tls_storage_dir.join(&n.host);
        let cert = t.cert_path == dir.join("fullchain.pem");
        let key = t.key_path == dir.join("privkey.pem");
        if !cert && !key {
            return Ok(Default::default());
        }
        let a = &self.acme;
        if !cert || !key || a.mode != HttpsMode::Acme {
            return Err("managed edge TLS requires ACME and paired managed paths".into());
        }
        if n.host.parse::<std::net::IpAddr>().is_ok() {
            return Err("edge ACME requires a DNS hostname".into());
        }
        if a.https_port != 443 || !matches!(a.http_port, 0 | 80) {
            return Err("edge ACME requires standard ports 443/80".into());
        }
        let free = |p| n.trojan_port != p && n.naive_port != p && n.snell_port != Some(p);
        let alpn_port = (a.challenge == AcmeChallengeMode::Alpn && free(443)).then_some(443);
        let http_port = (a.http_port == 80 && free(80)).then_some(80);
        if alpn_port.is_none() && http_port.is_none() {
            return Err("edge ACME challenge TCP port conflicts with proxy or is disabled".into());
        }
        Ok(AcmeListenPlan {
            alpn_port,
            http_port,
        })
    }
}
