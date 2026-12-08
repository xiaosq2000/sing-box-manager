//! Local operator ergonomics for `sbm`:
//! - Default remote host resolution (`--local` > `--remote` > `--config`/`SBM_CONFIG` >
//!   `SBM_REMOTE` > `$XDG_CONFIG_HOME/sbm/config.toml`).
//! - Safe SSH argument forwarding with `SBM_LOCAL=1` loop prevention.
//! - Compact UTF-8 terminal QR code rendering for mobile `sing-box` import URIs.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use qrcode::{Color, EcLevel, QrCode};

/// Environment variable selecting a default SSH remote host for operator commands.
pub const OPERATOR_REMOTE_ENV: &str = "SBM_REMOTE";

/// Environment variable set on forwarded SSH hops to prevent recursive remote loops.
pub const OPERATOR_LOCAL_GUARD_ENV: &str = "SBM_LOCAL";

/// Where the effective remote host came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteSource {
    Flag,
    Env,
    ConfigFile,
}

impl RemoteSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Env => "env",
            Self::ConfigFile => "config",
        }
    }
}

/// Resolve the default operator config file (`$XDG_CONFIG_HOME/sbm/config.toml` or
/// `$HOME/.config/sbm/config.toml`).
pub fn default_operator_config_path() -> Option<PathBuf> {
    default_operator_config_path_with(|k| env::var(k).ok())
}

pub fn default_operator_config_path_with<F>(mut getenv: F) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(xdg) = getenv("XDG_CONFIG_HOME").filter(|v| !v.trim().is_empty()) {
        return Some(PathBuf::from(xdg.trim()).join("sbm").join("config.toml"));
    }
    if let Some(home) = getenv("HOME").filter(|v| !v.trim().is_empty()) {
        return Some(
            PathBuf::from(home.trim())
                .join(".config")
                .join("sbm")
                .join("config.toml"),
        );
    }
    if let Some(appdata) = getenv("APPDATA").filter(|v| !v.trim().is_empty()) {
        return Some(
            PathBuf::from(appdata.trim())
                .join("sbm")
                .join("config.toml"),
        );
    }
    None
}

/// Validate an SSH remote host target (rejecting empty values, leading `-` flags,
/// whitespace, and control characters).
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

/// Parse a minimal `config.toml` supporting `remote = "<host>"` (plus `#` comments).
pub fn parse_operator_config(text: &str) -> Result<Option<String>, String> {
    let mut remote: Option<String> = None;
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!(
                "invalid operator config syntax at line {}",
                idx + 1
            ));
        };
        let key = raw_key.trim();
        let val = strip_inline_toml_comment(raw_val.trim());
        match key {
            "remote" => {
                let parsed = parse_toml_string(val)
                    .ok_or_else(|| format!("invalid remote string at line {}", idx + 1))?;
                if parsed.trim().is_empty() {
                    remote = None;
                } else {
                    remote = Some(validate_remote_host(&parsed)?);
                }
            }
            other => {
                return Err(format!(
                    "unknown operator config key `{other}` at line {}",
                    idx + 1
                ));
            }
        }
    }
    Ok(remote)
}

fn strip_inline_toml_comment(value: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return value[..i].trim_end(),
            _ => {}
        }
    }
    value.trim_end()
}

fn parse_toml_string(value: &str) -> Option<String> {
    if let Some(inner) = value.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(inner.to_string());
    }
    if let Some(inner) = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next()? {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    _ => return None,
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    None
}

/// Read the saved default remote host from `config_path` (missing file returns `Ok(None)`).
pub fn load_default_remote(config_path: Option<&Path>) -> Result<Option<String>, String> {
    let Some(path) = config_path else {
        return Ok(None);
    };
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(path)
        .map_err(|err| format!("read operator config {}: {err}", path.display()))?;
    parse_operator_config(&text)
        .map_err(|err| format!("parse operator config {}: {err}", path.display()))
}

/// Persist or clear the default remote host in `config_path` atomically (`0600` on Unix).
pub fn save_default_remote(config_path: &Path, remote: Option<&str>) -> Result<(), String> {
    let Some(raw_host) = remote else {
        if config_path.exists() {
            fs::remove_file(config_path).map_err(|err| {
                format!("remove operator config {}: {err}", config_path.display())
            })?;
        }
        return Ok(());
    };

    let host = validate_remote_host(raw_host)?;
    let parent = config_path
        .parent()
        .ok_or_else(|| format!("invalid config path: {}", config_path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|err| format!("create config dir {}: {err}", parent.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let tmp_name = format!(
        ".config.toml.tmp.{}.{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let tmp_path = parent.join(tmp_name);
    let body = format!("# Local sbm operator defaults\nremote = \"{host}\"\n");
    fs::write(&tmp_path, body)
        .map_err(|err| format!("write temp config {}: {err}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("chmod temp config {}: {err}", tmp_path.display()))?;
    }

    fs::rename(&tmp_path, config_path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!("commit operator config {}: {err}", config_path.display())
    })
}

/// Resolve whether an operator command should forward over SSH.
///
/// Precedence:
/// 1. `--local` or `SBM_LOCAL=1` -> force local (`None`)
/// 2. Explicit `--remote <host>` -> `Some((host, Flag))`
/// 3. Explicit `--config` or `SBM_CONFIG` -> local (`None`)
/// 4. `SBM_REMOTE` env var -> `Some((host, Env))`
/// 5. Operator `config.toml` -> `Some((host, ConfigFile))`
/// 6. Otherwise -> local (`None`)
pub fn resolve_effective_remote_with<F>(
    cli_remote: Option<&str>,
    cli_local: bool,
    has_cli_config: bool,
    operator_config_path: Option<&Path>,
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
    if has_cli_config || getenv("SBM_CONFIG").is_some_and(|v| !v.trim().is_empty()) {
        return Ok(None);
    }
    if let Some(env_host) = getenv(OPERATOR_REMOTE_ENV).filter(|v| !v.trim().is_empty()) {
        return Ok(Some((validate_remote_host(&env_host)?, RemoteSource::Env)));
    }
    if let Some(cfg_host) = load_default_remote(operator_config_path)? {
        return Ok(Some((cfg_host, RemoteSource::ConfigFile)));
    }
    Ok(None)
}

/// Remove local forwarding flags (`--remote <host>`, `--remote=<host>`, `--local`)
/// before forwarding argv over SSH.
pub fn filter_forwarded_args(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut idx = 0;
    while idx < raw.len() {
        let arg = raw[idx].as_str();
        if arg == "--remote" {
            idx += 2;
            continue;
        }
        if arg.starts_with("--remote=") || arg == "--local" {
            idx += 1;
            continue;
        }
        out.push(raw[idx].clone());
        idx += 1;
    }
    out
}

/// Render a compact UTF-8 half-block QR code for terminal scanning (EC level M,
/// 2-module quiet zone).
///
/// When `color_enabled` is true, each line is wrapped in explicit black-on-white
/// ANSI colors (`\x1b[30;107m`..`\x1b[0m`) so mobile cameras scan reliably on both
/// dark and light terminal themes. When disabled (`NO_COLOR` / non-TTY), emits
/// plain inverted UTF-8 half-blocks with zero ANSI escapes.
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
                // Foreground = black (dark module), background = white (light module).
                match (top_dark, bot_dark) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                }
            } else {
                // Plain UTF-8 inverted blocks for dark terminal defaults without ANSI.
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
    fn operator_config_round_trips_and_clears() {
        let dir = env::temp_dir().join(format!("sbm-op-cfg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = dir.join("config.toml");

        assert_eq!(load_default_remote(Some(&cfg)).unwrap(), None);
        save_default_remote(&cfg, Some("vps")).unwrap();
        assert_eq!(
            load_default_remote(Some(&cfg)).unwrap(),
            Some("vps".to_string())
        );

        save_default_remote(&cfg, None).unwrap();
        assert!(!cfg.exists());
        assert_eq!(load_default_remote(Some(&cfg)).unwrap(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_remote_precedence_and_prevents_recursive_loop() {
        let dir = env::temp_dir().join(format!("sbm-op-prec-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = dir.join("config.toml");
        save_default_remote(&cfg, Some("cfg-host")).unwrap();

        // 1. Config fallback when nothing else is set.
        let r = resolve_effective_remote_with(None, false, false, Some(&cfg), |_| None).unwrap();
        assert_eq!(r, Some(("cfg-host".to_string(), RemoteSource::ConfigFile)));

        // 2. SBM_REMOTE overrides config file.
        let r = resolve_effective_remote_with(None, false, false, Some(&cfg), |k| {
            (k == OPERATOR_REMOTE_ENV).then(|| "env-host".to_string())
        })
        .unwrap();
        assert_eq!(r, Some(("env-host".to_string(), RemoteSource::Env)));

        // 3. Explicit --config or SBM_CONFIG forces local unless --remote is also set.
        let r = resolve_effective_remote_with(None, false, true, Some(&cfg), |k| {
            (k == OPERATOR_REMOTE_ENV).then(|| "env-host".to_string())
        })
        .unwrap();
        assert_eq!(r, None);

        let r = resolve_effective_remote_with(None, false, false, Some(&cfg), |k| match k {
            "SBM_CONFIG" => Some("/tmp/local.yaml".to_string()),
            OPERATOR_REMOTE_ENV => Some("env-host".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(r, None);

        // 4. Explicit --remote overrides --config / env / config file.
        let r = resolve_effective_remote_with(Some("flag-host"), false, true, Some(&cfg), |_| None)
            .unwrap();
        assert_eq!(r, Some(("flag-host".to_string(), RemoteSource::Flag)));

        // 5. --local and SBM_LOCAL=1 always force local (loop guard).
        let r = resolve_effective_remote_with(Some("flag-host"), true, false, Some(&cfg), |_| None)
            .unwrap();
        assert_eq!(r, None);

        let r = resolve_effective_remote_with(None, false, false, Some(&cfg), |k| {
            (k == OPERATOR_LOCAL_GUARD_ENV).then(|| "1".to_string())
        })
        .unwrap();
        assert_eq!(r, None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn filters_forwarding_flags_in_any_position() {
        let input: Vec<String> = [
            "--remote",
            "vps",
            "account",
            "show",
            "alice",
            "--qr",
            "--remote=other",
            "--local",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(
            filter_forwarded_args(&input),
            vec!["account", "show", "alice", "--qr"]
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
