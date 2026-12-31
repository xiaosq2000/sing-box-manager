use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sbm_model::Protocol;
use serde_yaml_ng::Value;

use super::{
    DEFAULT_CONFIG_PATHS, InventorySource, ServerSettings, generate_hex_secret,
    reject_tagged_yaml_keys,
};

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
    super::verify_sops_inventory_ciphertext(&ciphertext, display_name)?;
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

impl ServerSettings {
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
