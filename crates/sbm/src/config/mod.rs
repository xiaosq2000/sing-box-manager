//! Typed server & operator configuration loader with SOPS/age decryption, `.env` loading,
//! strict schema validation, and remote `runtime.yaml` derivation.

mod load;
mod schema;
mod validate;
mod workstation;

use serde_yaml_ng::Value;

pub use crate::provider::ProviderConfig;
pub(crate) use load::verify_sops_inventory_ciphertext;
pub use load::{
    apply_dotenv_to_command, decrypt_sops_file, is_sops_path, load_local_env, resolve_env_var,
    resolve_project_root,
};
pub use schema::{
    AcmeChallengeMode, AlertCooldown, EmailNotificationSettings, HttpsMode, HttpsSettings,
    Hysteria2Settings, NodeAccessMode, NodeSettings, NotificationsSettings, PortalSettings,
    ProtectionSource, QuotaSyncAlertSettings, QuotaSyncInterval, QuotaSyncSettings,
    RoutingSettings, ServerSettings, SmtpTlsMode, TlsSettings, TrafficStatsSettings,
    parse_byte_size,
};
pub use validate::{is_loopback_host, split_host_port};
pub(crate) use validate::{normalize_host, normalize_port_range, version_at_least};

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

pub const DEFAULT_QUOTA_SYNC_INTERVAL_MINUTES: u16 = 15;
pub const ALLOWED_QUOTA_SYNC_INTERVAL_MINUTES: [u16; 8] = [5, 6, 10, 12, 15, 20, 30, 60];
pub const DEFAULT_QUOTA_ALERT_FAILURE_THRESHOLD: u32 = 2;
pub const MAX_QUOTA_ALERT_FAILURE_THRESHOLD: u32 = 20;
pub const DEFAULT_QUOTA_ALERT_COOLDOWN_SECS: u64 = 6 * 3600;
pub const MIN_QUOTA_ALERT_COOLDOWN_SECS: u64 = 15 * 60;
pub const MAX_QUOTA_ALERT_COOLDOWN_SECS: u64 = 7 * 86400;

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

/// Generate `n_bytes` of cryptographically random lowercase hex.
pub fn generate_hex_secret(n_bytes: usize) -> Result<String, String> {
    let mut raw = vec![0u8; n_bytes];
    getrandom::getrandom(&mut raw).map_err(|err| format!("generate random secret: {err}"))?;
    Ok(sbm_crypto::hex_lower(&raw))
}

#[cfg(test)]
mod tests;
