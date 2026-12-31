use std::collections::BTreeSet;
use std::path::PathBuf;

use super::schema::{
    default_config_root, default_reconcile_status_path, default_releases_root,
    default_server_config_path, default_sing_box_binary, default_sing_box_service,
    default_sync_trigger, default_upstream_cache_root,
};
use super::validate::validate_email_address;
use super::{
    EmailNotificationSettings, NotificationsSettings, ProtectionSource, QuotaSyncAlertSettings,
    ServerSettings, SmtpTlsMode, normalize_host,
};

const MAX_EMAIL_RECIPIENTS: usize = 16;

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

    pub(super) fn validate(&mut self, allow_inline_secret: bool) -> Result<(), String> {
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

impl ServerSettings {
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

    pub fn effective_quota_sync_alerts(&self) -> Option<QuotaSyncAlertSettings> {
        let alerts = self.quota_sync.alerts.clone().unwrap_or_default();
        (alerts.enabled && self.notifications.email.is_some()).then_some(alerts)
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
