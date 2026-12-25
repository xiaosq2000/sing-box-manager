//! Local workstation VPS provider configuration and typed credential resolution.
//!
//! Security & architectural invariants:
//! - Strictly stripped from remote VPS `runtime.yaml` and excluded from `EdgeRuntimeConfig`
//!   so high-privilege vendor API keys never touch any VPS.
//! - `api_key_env` reads strictly from the current process environment (never `.env` fallback).
//! - Inline `api_key` is permitted only when the inventory loader explicitly verified
//!   SOPS decryption provenance (`InventorySource::SopsDecrypted`).

use std::env;
use std::fmt;

use sbm_model::Secret;
use serde::{Deserialize, Serialize};

use super::{PreparedQuery, kiwivm};

/// Credential source selected when resolving a provider API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderAuthSource {
    Env,
    Sops,
}

impl ProviderAuthSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Sops => "sops",
        }
    }
}

/// Typed credential resolution failure for machine-readable status classification (`sbm check`)
/// and human-readable diagnostics (`sbm billing`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderAuthError {
    Unset {
        env_var: Option<String>,
    },
    Invalid {
        env_var: String,
        reason: &'static str,
    },
}

impl ProviderAuthError {
    pub const fn status_str(&self) -> &'static str {
        match self {
            Self::Unset { .. } => "env_unset",
            Self::Invalid { .. } => "env_invalid",
        }
    }
}

impl fmt::Display for ProviderAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unset {
                env_var: Some(env_var),
            } => write!(f, "environment variable {env_var} is unset"),
            Self::Unset { env_var: None } => f.write_str("missing provider API key"),
            Self::Invalid { env_var, reason } => {
                write!(f, "environment variable {env_var} {reason}")
            }
        }
    }
}

/// Local workstation read-only VPS provider billing configuration.
///
/// Strictly stripped from remote VPS `runtime.yaml` and excluded from `EdgeRuntimeConfig`
/// so high-privilege vendor API keys never touch any VPS.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderConfig {
    Kiwivm {
        /// BandwagonHost KiwiVM numeric VPS identifier (accepts YAML string or integer).
        #[serde(deserialize_with = "deserialize_veid")]
        veid: String,
        /// Preferred process environment variable holding the KiwiVM API key (never reads `.env`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_key_env: Option<String>,
        /// Optional inline API key (strictly permitted only in SOPS-decrypted `.sops.yaml`/`.sops.yml`).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_optional_secret"
        )]
        api_key: Option<Secret<String>>,
    },
}

impl ProviderConfig {
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Kiwivm { .. } => "kiwivm",
        }
    }

    pub fn veid(&self) -> &str {
        match self {
            Self::Kiwivm { veid, .. } => veid,
        }
    }

    pub fn api_key_env(&self) -> Option<&str> {
        match self {
            Self::Kiwivm { api_key_env, .. } => api_key_env.as_deref(),
        }
    }

    pub fn has_inline_api_key(&self) -> bool {
        match self {
            Self::Kiwivm { api_key, .. } => api_key.is_some(),
        }
    }

    /// Classify credential availability strictly from process environment and inline SOPS config.
    pub fn auth_status_with<F>(&self, getenv: F) -> &'static str
    where
        F: FnMut(&str) -> Result<String, env::VarError>,
    {
        match self.resolve_api_key_with(getenv) {
            Ok((_, src)) => src.as_str(),
            Err(err) => err.status_str(),
        }
    }

    /// Resolve API key strictly from process env (`api_key_env`) first, then SOPS inline `api_key`.
    pub fn resolve_api_key_with<F>(
        &self,
        mut getenv: F,
    ) -> Result<(Secret<String>, ProviderAuthSource), ProviderAuthError>
    where
        F: FnMut(&str) -> Result<String, env::VarError>,
    {
        match self {
            Self::Kiwivm {
                api_key_env,
                api_key,
                ..
            } => {
                if let Some(env_name) = api_key_env {
                    match getenv(env_name) {
                        Ok(val) => {
                            let trimmed = val.trim();
                            if !trimmed.is_empty() {
                                if trimmed.chars().any(char::is_control) {
                                    return Err(ProviderAuthError::Invalid {
                                        env_var: env_name.clone(),
                                        reason: "contains control characters",
                                    });
                                }
                                return Ok((
                                    Secret::new(trimmed.to_string()),
                                    ProviderAuthSource::Env,
                                ));
                            }
                        }
                        Err(env::VarError::NotUnicode(_)) => {
                            return Err(ProviderAuthError::Invalid {
                                env_var: env_name.clone(),
                                reason: "is not valid UTF-8",
                            });
                        }
                        Err(env::VarError::NotPresent) => {}
                    }
                }
                if let Some(secret) = api_key {
                    return Ok((secret.clone(), ProviderAuthSource::Sops));
                }
                Err(ProviderAuthError::Unset {
                    env_var: api_key_env.clone(),
                })
            }
        }
    }

    /// Prepare a vendor-opaque billing query so the concurrency scheduler never inspects
    /// vendor-specific credentials or request parameters.
    pub(crate) fn prepare_query_with<F>(
        &self,
        getenv: F,
    ) -> Result<PreparedQuery, ProviderAuthError>
    where
        F: FnMut(&str) -> Result<String, env::VarError>,
    {
        match self {
            Self::Kiwivm { veid, .. } => {
                let (api_key, _) = self.resolve_api_key_with(getenv)?;
                Ok(PreparedQuery::Kiwivm(kiwivm::KiwivmQuery {
                    veid: veid.clone(),
                    api_key,
                }))
            }
        }
    }

    pub(crate) fn validate(
        &mut self,
        node_id: &str,
        allow_inline_secret: bool,
    ) -> Result<(), String> {
        match self {
            Self::Kiwivm {
                veid,
                api_key_env,
                api_key,
            } => {
                if api_key.is_some() && !allow_inline_secret {
                    return Err(format!(
                        "nodes.{node_id}.provider.api_key is only permitted in SOPS-encrypted inventories (.sops.yaml/.sops.yml); use api_key_env or encrypt the inventory with SOPS"
                    ));
                }
                *veid = veid.trim().to_string();
                if veid.is_empty() || veid.len() > 32 || !veid.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!(
                        "nodes.{node_id}.provider.veid must be a non-empty numeric ID"
                    ));
                }
                if let Some(env_name) = api_key_env.as_mut() {
                    *env_name = env_name.trim().to_string();
                    if !is_valid_env_var_name(env_name) {
                        return Err(format!(
                            "nodes.{node_id}.provider.api_key_env must be a valid environment variable name"
                        ));
                    }
                }
                if let Some(secret) = api_key.as_mut() {
                    let trimmed = secret.expose_secret().trim().to_string();
                    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                        return Err(format!(
                            "nodes.{node_id}.provider.api_key must be a non-empty single-line secret"
                        ));
                    }
                    *secret = Secret::new(trimmed);
                }
                if api_key_env.is_none() && api_key.is_none() {
                    return Err(format!(
                        "nodes.{node_id}.provider must set api_key_env or (in .sops.yaml/.sops.yml) api_key"
                    ));
                }
                Ok(())
            }
        }
    }
}

fn is_valid_env_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    !name.is_empty()
        && name.len() <= 128
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn deserialize_veid<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct VeidVisitor;
    impl serde::de::Visitor<'_> for VeidVisitor {
        type Value = String;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a numeric string or unsigned integer veid")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
            Ok(v.to_string())
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<String, E> {
            Ok(v.to_string())
        }
    }
    deserializer.deserialize_any(VeidVisitor)
}

fn deserialize_optional_secret<'de, D>(deserializer: D) -> Result<Option<Secret<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(|opt| opt.map(Secret::new))
}
