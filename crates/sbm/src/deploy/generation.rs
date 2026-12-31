use serde::{Deserialize, Serialize};

use crate::release::{RELEASE_DIR_PREFIX, validate_release_dir_name};

pub const DEPLOYMENTS_DIR_NAME: &str = "deployments";
pub const GENERATION_DIR_PREFIX: &str = "dep-";

/// Format a sequential generation directory name (`dep-000001`).
pub fn format_generation_id(sequence: u64) -> String {
    format!("{GENERATION_DIR_PREFIX}{sequence:06}")
}

/// Parse a `dep-<digits>` generation directory name into its positive sequence number (`>= 1`).
pub fn parse_generation_sequence(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(GENERATION_DIR_PREFIX)?;
    if digits.is_empty() || digits.len() > 12 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = digits.parse::<u64>().ok()?;
    (seq >= 1).then_some(seq)
}

/// Validate a safe single-component generation directory name (`dep-<digits>`).
pub fn validate_generation_dir_name(name: &str) -> Result<u64, String> {
    parse_generation_sequence(name)
        .ok_or_else(|| format!("invalid deployment generation name: {name:?}"))
}

/// Normalize a user-supplied release identifier (`rel-<12hex>` or bare `<12hex>`).
pub fn normalize_release_dir_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let candidate = if trimmed.starts_with(RELEASE_DIR_PREFIX) {
        trimmed.to_string()
    } else {
        format!("{RELEASE_DIR_PREFIX}{trimmed}")
    };
    validate_release_dir_name(&candidate)?;
    Ok(candidate)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentRole {
    #[default]
    Portal,
    Edge,
}
impl DeploymentRole {
    fn is_portal(&self) -> bool {
        *self == Self::Portal
    }
}
/// Immutable metadata stored inside `<remote_root>/deployments/dep-<seq>/meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentGenerationMeta {
    #[serde(default, skip_serializing_if = "DeploymentRole::is_portal")]
    pub role: DeploymentRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub generation_id: String,
    pub sequence: u64,
    pub release_dir_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbm_version: Option<String>,
    pub upstream_version: String,
    pub deployed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_generation: Option<String>,
}
