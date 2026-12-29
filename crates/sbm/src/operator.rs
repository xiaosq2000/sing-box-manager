//! Local operator ergonomics for `sbm`:
//! - Single-source-of-truth inventory binding (`~/.config/sbm/config.toml` -> `inventory = "..."`
//!   or `~/.config/sbm/inventory{.yaml,.sops.yaml}`).
//! - Offline Ed25519 manifest signing key management (`~/.config/sbm/signing.key` `0600`,
//!   `.sops` encrypted keyfile, or `SBM_CLIENT_SIGNING_KEY`).
//! - Deterministic SSH target resolution from `nodes.<id>.ssh_target` with `SBM_LOCAL=1` loop guard.
//! - Compact UTF-8 terminal QR code rendering for mobile `sing-box` import URIs.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use qrcode::{Color, EcLevel, QrCode};
use sbm_crypto::{decode_key_b64, encode_key_b64, public_key_from_seed};
use sbm_model::Secret;
use serde::{Deserialize, Serialize};

use crate::config::{ServerSettings, decrypt_sops_file, is_sops_path, resolve_env_var};

/// Optional environment variable overriding the SSH remote host for operator commands.
pub const OPERATOR_REMOTE_ENV: &str = "SBM_REMOTE";

/// Environment variable set on forwarded SSH hops to prevent recursive remote loops.
pub const OPERATOR_LOCAL_GUARD_ENV: &str = "SBM_LOCAL";

/// Environment variable supplying an offline Ed25519 signing seed (raw base64 or file path).
pub const SIGNING_KEY_ENV: &str = "SBM_CLIENT_SIGNING_KEY";

/// Where the effective remote SSH target came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteSource {
    Flag,
    Env,
    Inventory,
}

impl RemoteSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Env => "env",
            Self::Inventory => "inventory",
        }
    }
}

/// Persisted operator workstation defaults (`~/.config/sbm/config.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<PathBuf>,
}

/// Loaded offline Ed25519 signing key material (seed stays wrapped in [`Secret`]).
#[derive(Debug, Clone)]
pub struct LoadedSigningKey {
    pub seed_b64: Secret<String>,
    pub public_key_b64: String,
    pub source: String,
}

/// Resolve the default operator config directory (`$XDG_CONFIG_HOME/sbm` or `$HOME/.config/sbm`).
pub fn default_operator_dir() -> Option<PathBuf> {
    default_operator_dir_with(|k| env::var(k).ok())
}

pub fn default_operator_dir_with<F>(mut getenv: F) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(xdg) = getenv("XDG_CONFIG_HOME").filter(|v| !v.trim().is_empty()) {
        return Some(PathBuf::from(xdg.trim()).join("sbm"));
    }
    if let Some(home) = getenv("HOME").filter(|v| !v.trim().is_empty()) {
        return Some(PathBuf::from(home.trim()).join(".config").join("sbm"));
    }
    if let Some(appdata) = getenv("APPDATA").filter(|v| !v.trim().is_empty()) {
        return Some(PathBuf::from(appdata.trim()).join("sbm"));
    }
    None
}

/// Resolve `$XDG_CONFIG_HOME/sbm/config.toml` (or `$HOME/.config/sbm/config.toml`).
pub fn default_operator_config_path() -> Option<PathBuf> {
    default_operator_dir().map(|d| d.join("config.toml"))
}

/// Default offline Ed25519 signing key file (`~/.config/sbm/signing.key`).
pub fn default_signing_key_path() -> Option<PathBuf> {
    default_operator_dir().map(|d| d.join("signing.key"))
}

/// Validate an SSH remote host target (rejecting empty values, leading `-` flags,
/// whitespace, and shell metacharacters).
pub fn validate_remote_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("remote host must not be empty".to_string());
    }
    if trimmed.starts_with('-') {
        return Err(format!("remote host must not start with '-': {trimmed:?}"));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '\'' | '"' | ';' | '`'))
    {
        return Err(format!(
            "remote host contains invalid characters: {trimmed:?}"
        ));
    }
    Ok(trimmed.to_string())
}

/// Read `OperatorConfig` from `config_path` (missing file returns `Ok(OperatorConfig::default())`).
pub fn load_operator_config(config_path: Option<&Path>) -> Result<OperatorConfig, String> {
    let Some(path) = config_path else {
        return Ok(OperatorConfig::default());
    };
    if !path.is_file() {
        return Ok(OperatorConfig::default());
    }
    let text = fs::read_to_string(path)
        .map_err(|err| format!("read operator config {}: {err}", path.display()))?;
    toml::from_str::<OperatorConfig>(&text)
        .map_err(|err| format!("parse operator config {}: {err}", path.display()))
}

/// Persist or clear the bound `inventory` path in `config_path` atomically (`0600` on Unix).
pub fn save_operator_inventory(
    config_path: &Path,
    inventory: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    let Some(inv_raw) = inventory else {
        if config_path.exists() {
            fs::remove_file(config_path).map_err(|err| {
                format!("remove operator config {}: {err}", config_path.display())
            })?;
        }
        return Ok(None);
    };

    let resolved = if inv_raw.is_absolute() {
        inv_raw.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|err| format!("resolve current dir: {err}"))?
            .join(inv_raw)
    };
    let canonical = fs::canonicalize(&resolved).unwrap_or(resolved);

    let parent = config_path
        .parent()
        .ok_or_else(|| format!("invalid config path: {}", config_path.display()))?;
    ensure_private_dir_0700(parent)?;

    let cfg = OperatorConfig {
        inventory: Some(canonical.clone()),
    };
    let serialized =
        toml::to_string_pretty(&cfg).map_err(|err| format!("serialize operator config: {err}"))?;
    let body = format!("# Local sbm operator defaults\n{serialized}");
    atomic_write_private_0600(config_path, body.as_bytes())?;
    Ok(Some(canonical))
}

/// Discover the local operator inventory path in strict priority order:
/// `--config` > `SBM_CONFIG` (env or `.env`) > `~/.config/sbm/config.toml` >
/// `~/.config/sbm/inventory.yaml` > `~/.config/sbm/inventory.sops.yaml`.
pub fn discover_operator_inventory_path(
    cli_config: Option<&Path>,
    project_root: &Path,
    dotenv: &BTreeMap<String, String>,
    operator_dir: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    if let Some(p) = cli_config {
        let out = if p.is_relative() {
            project_root.join(p)
        } else {
            p.to_path_buf()
        };
        return Ok(Some(out));
    }
    if let Some(env_val) = resolve_env_var("SBM_CONFIG", dotenv).filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(env_val.trim());
        let out = if p.is_relative() {
            project_root.join(p)
        } else {
            p
        };
        return Ok(Some(out));
    }
    if let Some(dir) = operator_dir {
        let cfg = load_operator_config(Some(&dir.join("config.toml")))?;
        if let Some(saved) = cfg.inventory {
            return Ok(Some(saved));
        }
        for candidate in [
            "inventory.yaml",
            "inventory.sops.yaml",
            "inventory.sops.yml",
        ] {
            let p = dir.join(candidate);
            if p.is_file() {
                return Ok(Some(p));
            }
        }
    }
    Ok(None)
}

/// Resolve whether a command (`account`, `traffic`, `live`, `tls`, `secret`) should execute
/// remotely over SSH or locally against `settings.database_path`.
///
/// Precedence:
/// 1. `--local` or `SBM_LOCAL=1` -> force local (`Ok(None)`)
/// 2. Explicit `--remote <host>` -> `Ok(Some((host, Flag)))`
/// 3. `SBM_REMOTE` env var -> `Ok(Some((host, Env)))`
/// 4. `settings.portal_node().ssh_target` (when present in loaded inventory) -> `Ok(Some((target, Inventory)))`
/// 5. Otherwise -> local (`Ok(None)`)
pub fn resolve_command_remote_with<F>(
    cli_remote: Option<&str>,
    cli_local: bool,
    settings: Option<&ServerSettings>,
    mut getenv: F,
) -> Result<Option<(String, RemoteSource)>, String>
where
    F: FnMut(&str) -> Option<String>,
{
    if cli_local {
        return Ok(None);
    }
    if getenv(OPERATOR_LOCAL_GUARD_ENV)
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return Ok(None);
    }
    if let Some(host) = cli_remote {
        return Ok(Some((validate_remote_host(host)?, RemoteSource::Flag)));
    }
    if let Some(env_host) = getenv(OPERATOR_REMOTE_ENV).filter(|v| !v.trim().is_empty()) {
        return Ok(Some((validate_remote_host(&env_host)?, RemoteSource::Env)));
    }
    if let Some(s) = settings
        && let Some(target) = s
            .portal_node()
            .ssh_target
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
    {
        return Ok(Some((
            validate_remote_host(target)?,
            RemoteSource::Inventory,
        )));
    }
    Ok(None)
}

fn normalized_ssh_host(token: &str) -> String {
    let token = token.trim().to_ascii_lowercase();
    let token = token.strip_prefix("ssh://").unwrap_or(&token);
    let host = token.rsplit('@').next().unwrap_or(token);
    let host = match host.rsplit_once(':') {
        Some((name, port))
            if (!name.contains(':') || name.ends_with(']')) && port.parse::<u16>().is_ok() =>
        {
            name
        }
        _ => host,
    };
    let host = host.trim_end_matches('.').trim_matches(['[', ']']);
    host.parse::<std::net::IpAddr>()
        .map_or_else(|_| host.into(), |ip| ip.to_canonical().to_string())
}

pub fn matches_node_host(host: &str, node: &crate::config::NodeSettings) -> bool {
    let normalized = normalized_ssh_host(host);
    [
        Some(node.host.as_str()),
        Some(node.ip.as_str()),
        node.ssh_target.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|token| normalized_ssh_host(token) == normalized)
}

/// Resolve the SSH host for `sbm provision` / `sbm deploy` / `sbm rollback`:
/// explicit target/flag > `node.ssh_target` > `node.host`.
pub fn resolve_node_ssh_target(
    explicit_target: Option<&str>,
    settings: &ServerSettings,
    node_id: Option<&str>,
) -> Result<(String, String), String> {
    let node_id = node_id.map(str::trim);
    if node_id == Some("") {
        return Err("node id must not be empty".into());
    }
    let target = explicit_target.map(str::trim);
    if target == Some("") {
        return Err("target host must not be empty".into());
    }
    let configured = |id: &str| {
        let node = settings
            .nodes
            .get(id)
            .ok_or_else(|| format!("unknown node '{id}' in inventory"))?;
        let ssh = node
            .ssh_target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&node.host);
        Ok::<_, String>((id.to_string(), validate_remote_host(ssh)?))
    };
    if let Some(id) = node_id {
        if !settings.nodes.contains_key(id) {
            return Err(format!("unknown node '{id}' in inventory"));
        }
        if let Some(host) = target {
            let normalized = normalized_ssh_host(host);
            if let Some((other, _)) = settings.nodes.iter().find(|(key, n)| {
                key.as_str() != id
                    && (normalized_ssh_host(key) == normalized || matches_node_host(host, n))
            }) {
                return Err(format!(
                    "SSH target '{host}' conflicts with node '{id}': matches node '{other}'"
                ));
            }
            if host != id {
                return Ok((id.into(), validate_remote_host(host)?));
            }
        }
        return configured(id);
    }
    if let Some(explicit) = target {
        if settings.nodes.contains_key(explicit) {
            return configured(explicit);
        }
        let mut matches = settings.nodes.iter().filter(|(_, n)| {
            n.host == explicit || n.ssh_target.as_deref().map(str::trim) == Some(explicit)
        });
        let id = match (matches.next(), matches.next()) {
            (Some((id, _)), None) => id.as_str(),
            (None, None) if settings.nodes.len() == 1 => settings.portal_node_id(),
            (None, None) => {
                return Err(format!(
                    "unknown SSH target {explicit}; specify an explicit node_id"
                ));
            }
            _ => {
                return Err(format!(
                    "ambiguous SSH target {explicit}; specify an explicit node_id"
                ));
            }
        };
        return Ok((id.into(), validate_remote_host(explicit)?));
    }
    configured(settings.portal_node_id())
}

/// Remove workstation-only flags (`--remote`, `--local`, `--config`) before forwarding argv over SSH
/// so the remote VPS always loads its own installed `runtime.yaml`.
///
/// Stops filtering at `--` (preserving `--` and all trailing positional arguments verbatim).
pub fn filter_forwarded_args(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut idx = 0;
    while idx < raw.len() {
        let arg = raw[idx].as_str();
        if arg == "--" {
            out.extend(raw[idx..].iter().cloned());
            break;
        }
        if matches!(arg, "--remote" | "--config") {
            idx += 2;
            continue;
        }
        if arg.starts_with("--remote=")
            || arg.starts_with("--config=")
            || matches!(arg, "--local" | "--no-edge-sync")
        {
            idx += 1;
            continue;
        }
        out.push(raw[idx].clone());
        idx += 1;
    }
    out
}

// ============================================================================
// Offline Ed25519 manifest signing key discovery & initialization
// ============================================================================

fn parse_signing_key_text(raw: &str, label: &str) -> Result<(Secret<String>, String), String> {
    let body: String = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    if body.is_empty() {
        return Err(format!("signing key file {label} is empty"));
    }
    // Support either a plain base64 line (with optional `#` comments) or a YAML file
    // containing `signing_key: <b64>` / `client_signing_key: <b64>`.
    let candidate = if body.contains(':') {
        let val: serde_yaml_ng::Value = serde_yaml_ng::from_str(&body)
            .map_err(|_| format!("invalid signing key file syntax in {label}"))?;
        val.as_mapping()
            .and_then(|m| {
                m.get(serde_yaml_ng::Value::String("signing_key".into()))
                    .or_else(|| m.get(serde_yaml_ng::Value::String("client_signing_key".into())))
            })
            .and_then(serde_yaml_ng::Value::as_str)
            .map(str::trim)
            .ok_or_else(|| {
                format!("signing key YAML {label} must contain string field `signing_key`")
            })?
            .to_string()
    } else {
        body.lines().next().unwrap_or_default().trim().to_string()
    };

    let seed = decode_key_b64(&candidate)
        .map_err(|err| format!("invalid Ed25519 signing seed in {label}: {err}"))?;
    let pub_b64 = encode_key_b64(&public_key_from_seed(&seed));
    Ok((Secret::new(encode_key_b64(&seed)), pub_b64))
}

fn load_signing_key_from_file(
    path: &Path,
    dotenv: &BTreeMap<String, String>,
) -> Result<LoadedSigningKey, String> {
    let is_sops = is_sops_path(path)
        || path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".sops"));
    let raw = if is_sops {
        decrypt_sops_file(path, dotenv)?
    } else {
        fs::read_to_string(path)
            .map_err(|err| format!("read signing key {}: {err}", path.display()))?
    };
    let label = path.display().to_string();
    let (seed_b64, public_key_b64) = parse_signing_key_text(&raw, &label)?;
    Ok(LoadedSigningKey {
        seed_b64,
        public_key_b64,
        source: label,
    })
}

/// Discover and load the offline Ed25519 manifest signing key:
/// `explicit_path` > `SBM_CLIENT_SIGNING_KEY` (file path or inline base64) >
/// `~/.config/sbm/signing.key` > `~/.config/sbm/signing.key.sops` > `~/.config/sbm/signing.key.sops.yaml`.
pub fn load_signing_key(
    explicit_path: Option<&Path>,
    dotenv: &BTreeMap<String, String>,
    operator_dir: Option<&Path>,
) -> Result<Option<LoadedSigningKey>, String> {
    if let Some(path) = explicit_path {
        return load_signing_key_from_file(path, dotenv).map(Some);
    }
    if let Some(env_val) = resolve_env_var(SIGNING_KEY_ENV, dotenv).filter(|v| !v.trim().is_empty())
    {
        let trimmed = env_val.trim();
        let as_path = Path::new(trimmed);
        if as_path.is_file() {
            return load_signing_key_from_file(as_path, dotenv).map(Some);
        }
        let (seed_b64, public_key_b64) = parse_signing_key_text(trimmed, SIGNING_KEY_ENV)?;
        return Ok(Some(LoadedSigningKey {
            seed_b64,
            public_key_b64,
            source: format!("env:{SIGNING_KEY_ENV}"),
        }));
    }
    if let Some(dir) = operator_dir {
        for name in ["signing.key", "signing.key.sops", "signing.key.sops.yaml"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return load_signing_key_from_file(&candidate, dotenv).map(Some);
            }
        }
    }
    Ok(None)
}

/// Generate (or import from `existing_seed_b64`) a 32-byte Ed25519 signing key at `output_path` (`0600`),
/// returning its derived Base64 public key.
pub fn init_signing_key_file(
    output_path: &Path,
    existing_seed_b64: Option<&str>,
    force: bool,
) -> Result<String, String> {
    let is_sops_output = is_sops_path(output_path)
        || output_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".sops"));
    if is_sops_output {
        return Err(format!(
            "refusing to write plaintext signing key to SOPS-named path {}; initialize a .key file first, then encrypt with `sops -e`",
            output_path.display()
        ));
    }
    if output_path.exists() && !force {
        return Err(format!(
            "signing key already exists at {} (pass --force to overwrite)",
            output_path.display()
        ));
    }
    let (seed_b64, pub_b64) = match existing_seed_b64 {
        Some(raw) => {
            let (s, pk) = parse_signing_key_text(raw, "stdin")?;
            (s.expose_secret().clone(), pk)
        }
        None => {
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed)
                .map_err(|err| format!("CSPRNG failed generating Ed25519 seed: {err}"))?;
            let pk = encode_key_b64(&public_key_from_seed(&seed));
            (encode_key_b64(&seed), pk)
        }
    };

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir_0700(parent)?;
    }
    let content = format!(
        "# sbm offline Ed25519 client manifest signing seed (keep secret!)\n# public key: {pub_b64}\n{seed_b64}\n"
    );
    if force {
        atomic_write_private_0600(output_path, content.as_bytes())?;
    } else {
        create_new_private_0600(output_path, content.as_bytes())?;
    }
    Ok(pub_b64)
}

pub(crate) fn ensure_private_dir_0700(dir: &Path) -> Result<(), String> {
    let existed = dir.exists();
    fs::create_dir_all(dir).map_err(|err| format!("create directory {}: {err}", dir.display()))?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Create or validate a private directory owned by the effective user with strict `0700` mode,
/// rejecting symlinks, non-directories, and foreign ownership.
pub(crate) fn ensure_owned_private_dir_0700(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        match fs::symlink_metadata(dir) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700).recursive(true);
                builder
                    .create(dir)
                    .map_err(|e| format!("create private directory {}: {e}", dir.display()))?;
            }
            Err(err) => {
                return Err(format!(
                    "inspect private directory {}: {err}",
                    dir.display()
                ));
            }
        }
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("inspect private directory {}: {e}", dir.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink state/lock directory: {}",
                dir.display()
            ));
        }
        if !meta.file_type().is_dir() {
            return Err(format!(
                "expected directory at {}, found non-directory",
                dir.display()
            ));
        }
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return Err(format!(
                "refusing state/lock directory {} owned by uid {} (expected {})",
                dir.display(),
                meta.uid(),
                euid
            ));
        }
        let mode = meta.permissions().mode();
        if mode & 0o1000 != 0 {
            return Err(format!(
                "refusing sticky shared directory {} as private state/lock directory",
                dir.display()
            ));
        }
        if mode & 0o077 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                format!(
                    "restrict permissions on private directory {}: {e}",
                    dir.display()
                )
            })?;
            let after = fs::symlink_metadata(dir)
                .map_err(|e| format!("re-verify private directory {}: {e}", dir.display()))?;
            if after.file_type().is_symlink()
                || !after.file_type().is_dir()
                || after.uid() != euid
                || after.permissions().mode() & 0o077 != 0
            {
                return Err(format!(
                    "private directory {} failed ownership/mode verification",
                    dir.display()
                ));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .map_err(|e| format!("create private directory {}: {e}", dir.display()))?;
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("inspect private directory {}: {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!("expected directory at {}", dir.display()));
        }
        Ok(())
    }
}

fn create_new_private_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
    }
    .map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "signing key already exists at {} (pass --force to overwrite)",
                path.display()
            )
        } else {
            format!("create {}: {err}", path.display())
        }
    })?;
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|err| format!("create {}: {err}", path.display()))?;

    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(format!("write {}: {err}", path.display()));
    }
    Ok(())
}

pub(crate) fn atomic_write_private_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut rnd = [0u8; 8];
    let _ = getrandom::getrandom(&mut rnd);
    let mut suffix = String::with_capacity(16);
    for b in rnd {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let tmp = path.with_file_name(format!(".{name}.tmp.{suffix}"));

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|err| format!("create temp file {}: {err}", tmp.display()))?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .map_err(|err| format!("create temp file {}: {err}", tmp.display()))?;

    file.write_all(bytes)
        .map_err(|err| format!("write {}: {err}", tmp.display()))?;
    file.sync_all()
        .map_err(|err| format!("fsync {}: {err}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        format!("commit {}: {err}", path.display())
    })
}

/// Render a compact UTF-8 half-block QR code for terminal scanning (EC level M, 2-module quiet zone).
pub fn render_terminal_qr(content: &str, color_enabled: bool) -> Result<String, String> {
    let code = QrCode::with_error_correction_level(content.as_bytes(), EcLevel::M)
        .map_err(|err| format!("encode QR code: {err}"))?;
    let width = code.width();
    let quiet: usize = 2;
    let total = width + quiet * 2;

    let is_dark = |x: usize, y: usize| -> bool {
        if x < quiet || y < quiet || x >= width + quiet || y >= width + quiet {
            return false;
        }
        code[(x - quiet, y - quiet)] == Color::Dark
    };

    let mut out = String::new();
    let mut y = 0;
    while y < total {
        if color_enabled {
            out.push_str("\x1b[30;107m");
        }
        for x in 0..total {
            let top_dark = is_dark(x, y);
            let bot_dark = if y + 1 < total {
                is_dark(x, y + 1)
            } else {
                false
            };
            let glyph = if color_enabled {
                match (top_dark, bot_dark) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                }
            } else {
                match (top_dark, bot_dark) {
                    (false, false) => '█',
                    (false, true) => '▀',
                    (true, false) => '▄',
                    (true, true) => ' ',
                }
            };
            out.push(glyph);
        }
        if color_enabled {
            out.push_str("\x1b[0m");
        }
        y += 2;
        if y < total {
            out.push('\n');
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_ssh_target_rejects_blank_inputs_and_other_node_hosts() {
        let yaml = r#"
portal:
  node: main
nodes:
  main:
    host: main.example.org
    ip: 198.51.100.1
  edge:
    host: edge.example.org
    ip: 198.51.100.2
    ssh_target: root@edge-alias
"#;
        let s = ServerSettings::load_from_yaml_str(yaml, "inv.yaml", None).unwrap();
        for (target, id) in [(None, ""), (Some("edge-alias"), "   ")] {
            assert_eq!(
                resolve_node_ssh_target(target, &s, Some(id)).unwrap_err(),
                "node id must not be empty"
            );
        }
        for target in ["", "   "] {
            assert_eq!(
                resolve_node_ssh_target(Some(target), &s, None).unwrap_err(),
                "target host must not be empty"
            );
        }
        for host in [
            "root@edge.example.org",
            "198.51.100.2",
            "root@198.51.100.2",
            "root@edge-alias",
            "EDGE.EXAMPLE.ORG",
            "edge.example.org.",
            "edge-alias",
            "user@EDGE",
        ] {
            let err = resolve_node_ssh_target(Some(host), &s, Some("main")).unwrap_err();
            assert!(err.contains("matches node 'edge'"), "{host}: {err}");
        }
        let host = "root@203.0.113.10";
        assert_eq!(
            resolve_node_ssh_target(Some(host), &s, Some("main")).unwrap(),
            ("main".into(), host.into())
        );
    }

    #[test]
    fn validates_remote_host_and_rejects_option_injection() {
        assert_eq!(validate_remote_host("vps").unwrap(), "vps");
        assert_eq!(
            validate_remote_host("root@vps.example.com").unwrap(),
            "root@vps.example.com"
        );
        assert!(validate_remote_host("").is_err());
        assert!(validate_remote_host("   ").is_err());
        assert!(validate_remote_host("-oProxyCommand=id").is_err());
        assert!(validate_remote_host("vps; rm -rf /").is_err());
        assert!(validate_remote_host("vps\nnewline").is_err());
    }

    #[test]
    fn operator_inventory_binding_and_signing_key_lifecycle() {
        let dir = env::temp_dir().join(format!("sbm-op-v3-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg_toml = dir.join("config.toml");
        let inv_file = dir.join("prod.yaml");
        fs::write(&inv_file, "nodes: {}\n").unwrap();

        assert_eq!(
            load_operator_config(Some(&cfg_toml)).unwrap().inventory,
            None
        );
        save_operator_inventory(&cfg_toml, Some(&inv_file)).unwrap();
        assert_eq!(
            load_operator_config(Some(&cfg_toml)).unwrap().inventory,
            Some(fs::canonicalize(&inv_file).unwrap())
        );

        let discovered =
            discover_operator_inventory_path(None, &dir, &BTreeMap::new(), Some(&dir)).unwrap();
        assert_eq!(discovered, Some(fs::canonicalize(&inv_file).unwrap()));

        save_operator_inventory(&cfg_toml, None).unwrap();
        assert!(!cfg_toml.exists());

        // Offline signing key init -> refuse SOPS suffix, preserve existing parent perms,
        // refuse overwrite without --force -> load & verify pubkey.
        assert!(init_signing_key_file(&dir.join("signing.key.sops"), None, false).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let key_path = dir.join("signing.key");
        let pub_b64 = init_signing_key_file(&key_path, None, false).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o755,
                "init_signing_key_file must not alter permissions of an existing parent dir"
            );
        }
        assert!(init_signing_key_file(&key_path, None, false).is_err());
        let loaded = load_signing_key(None, &BTreeMap::new(), Some(&dir))
            .unwrap()
            .expect("discover signing.key");
        assert_eq!(loaded.public_key_b64, pub_b64);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_remote_from_inventory_ssh_target_even_with_sbm_config() {
        let yaml_with_ssh = r#"
portal:
  node: n1
nodes:
  n1:
    ssh_target: my-vps
    host: n1.example.com
    ip: 203.0.113.10
"#;
        let s_remote = ServerSettings::load_from_yaml_str(yaml_with_ssh, "inv.yaml", None).unwrap();
        let r = resolve_command_remote_with(None, false, Some(&s_remote), |k| {
            (k == "SBM_CONFIG").then(|| "/path/to/inv.yaml".to_string())
        })
        .unwrap();
        assert_eq!(r, Some(("my-vps".to_string(), RemoteSource::Inventory)));

        // --local and SBM_LOCAL=1 always force local execution.
        assert_eq!(
            resolve_command_remote_with(None, true, Some(&s_remote), |_| None).unwrap(),
            None
        );
        assert_eq!(
            resolve_command_remote_with(None, false, Some(&s_remote), |k| {
                (k == OPERATOR_LOCAL_GUARD_ENV).then(|| "1".to_string())
            })
            .unwrap(),
            None
        );

        // Inventory without ssh_target (e.g. VPS runtime.yaml or local test fixture) stays local.
        let yaml_local = r#"
portal:
  node: n1
nodes:
  n1:
    host: n1.example.com
    ip: 203.0.113.10
"#;
        let s_local = ServerSettings::load_from_yaml_str(yaml_local, "runtime.yaml", None).unwrap();
        assert_eq!(
            resolve_command_remote_with(None, false, Some(&s_local), |_| None).unwrap(),
            None
        );
    }

    #[test]
    fn canonical_ssh_endpoints() {
        for (a, b) in [
            ("ssh://user@[2001:0db8::1]:22", "2001:db8:0:0::1"),
            ("ssh://[::ffff:192.0.2.1]:2200", "192.0.2.1"),
            ("ssh://Example.org.:22", "example.org"),
        ] {
            assert_eq!(normalized_ssh_host(a), normalized_ssh_host(b));
        }
    }

    #[test]
    fn filters_forwarding_flags_including_local_config_path() {
        let input: Vec<String> = [
            "--config",
            "/tmp/op-prod.yaml",
            "--remote",
            "vps",
            "account",
            "show",
            "alice",
            "--qr",
            "--config=/other.yaml",
            "--remote=other",
            "--no-edge-sync",
            "--local",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(
            filter_forwarded_args(&input),
            vec!["account", "show", "alice", "--qr"]
        );

        // Stops filtering after `--` so positional arguments like `--local` / `--remote` survive verbatim.
        let with_separator: Vec<String> = [
            "--remote",
            "vps",
            "traffic",
            "sources",
            "--json",
            "--redact",
            "--",
            "--local",
            "--remote",
            "literal",
            "--no-edge-sync",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(
            filter_forwarded_args(&with_separator),
            vec![
                "traffic",
                "sources",
                "--json",
                "--redact",
                "--",
                "--local",
                "--remote",
                "literal",
                "--no-edge-sync"
            ]
        );

        // Option values using `--user=-alice` / `--user=--remote` are preserved intact.
        let with_hyphen_opts: Vec<String> = [
            "--config",
            "/tmp/local.yaml",
            "traffic",
            "domains",
            "--user=-alice",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(
            filter_forwarded_args(&with_hyphen_opts),
            vec!["traffic", "domains", "--user=-alice", "--json"]
        );

        let with_remote_val: Vec<String> = [
            "--remote=vps",
            "traffic",
            "domains",
            "--user=--remote",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(
            filter_forwarded_args(&with_remote_val),
            vec!["traffic", "domains", "--user=--remote", "--json"]
        );
    }

    #[test]
    fn renders_terminal_qr_in_color_and_plain_modes() {
        let uri = "sing-box://import-remote-profile?url=https%3A%2F%2Fvpn.example.com%2Fsub%2Ftoken#alice";
        let colored = render_terminal_qr(uri, true).unwrap();
        assert!(colored.contains("\x1b[30;107m"));
        assert!(colored.contains("\x1b[0m"));
        assert!(colored.lines().count() >= 15);

        let plain = render_terminal_qr(uri, false).unwrap();
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains('█'));
        assert_eq!(colored.lines().count(), plain.lines().count());
    }
}
