//! Unix shell (`bash` 3.2+ / `zsh`) and PowerShell proxy environment integration:
//! `<config>/env.sh`, `sbc init` prompt hooks, RC file block management, and residue checks.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use sbm_config::LocalProxyAuth;
use sbm_model::{ClientOs, percent_encode_component};

use crate::paths::{Layout, ensure_private_dir, remove_if_present, write_file_atomic};

/// Destinations that bypass the local proxy across shells and desktops.
pub const NO_PROXY: &str = "localhost,127.0.0.0/8,::1,host.docker.internal";

const PROXY_BASE_VARS: [&str; 6] = [
    "http_proxy",
    "https_proxy",
    "ftp_proxy",
    "socks_proxy",
    "all_proxy",
    "no_proxy",
];

const MANAGED_BASE_VARS: [&str; 5] = [
    "http_proxy",
    "https_proxy",
    "ftp_proxy",
    "socks_proxy",
    "no_proxy",
];

const RC_BLOCK_START: &str = "# >>> sbc >>>";
const RC_BLOCK_END: &str = "# <<< sbc <<<";

/// Single-quote `text` as one POSIX shell word.
pub fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Exact proxy environment variables emitted for local Mixed mode on `127.0.0.1:<port>`.
pub fn proxy_values(port: u16, auth: Option<&LocalProxyAuth>) -> BTreeMap<String, String> {
    let authority = match auth {
        Some(creds) if !creds.username.is_empty() => format!(
            "{}:{}@127.0.0.1:{port}",
            percent_encode_component(&creds.username),
            percent_encode_component(creds.password.expose_secret()),
        ),
        _ => format!("127.0.0.1:{port}"),
    };
    let mut map = BTreeMap::new();
    for (base, val) in [
        ("http_proxy", format!("http://{authority}")),
        ("https_proxy", format!("http://{authority}")),
        ("ftp_proxy", format!("http://{authority}")),
        ("socks_proxy", format!("socks5://{authority}")),
        ("no_proxy", NO_PROXY.to_string()),
    ] {
        map.insert(base.to_string(), val.clone());
        map.insert(base.to_ascii_uppercase(), val);
    }
    map
}

fn managed_var_names() -> Vec<String> {
    let mut out = Vec::with_capacity(MANAGED_BASE_VARS.len() * 2);
    for base in MANAGED_BASE_VARS {
        out.push(base.to_string());
        out.push(base.to_ascii_uppercase());
    }
    out
}

/// POSIX shell lines exporting `sbc` proxy variables (also written to `<config>/env.sh`).
pub fn env_on_posix(port: u16, auth: Option<&LocalProxyAuth>) -> String {
    let vals = proxy_values(port, auth);
    let mut out = String::new();
    for name in managed_var_names() {
        if let Some(v) = vals.get(&name) {
            out.push_str(&format!("export {name}={}\n", sh_quote(v)));
        }
    }
    out
}

/// POSIX shell line unsetting all proxy environment variables.
pub fn env_off_posix() -> String {
    let mut names = Vec::with_capacity(PROXY_BASE_VARS.len() * 2);
    for base in PROXY_BASE_VARS {
        names.push(base.to_string());
        names.push(base.to_ascii_uppercase());
    }
    format!("unset {}\n", names.join(" "))
}

/// PowerShell snippet setting or clearing proxy variables for the current session.
pub fn env_powershell(port: u16, auth: Option<&LocalProxyAuth>, on: bool) -> String {
    let vals = proxy_values(port, auth);
    let mut out = String::new();
    for base in PROXY_BASE_VARS {
        let upper = base.to_ascii_uppercase();
        if !on {
            out.push_str(&format!(
                "Remove-Item Env:{upper} -ErrorAction SilentlyContinue\n"
            ));
        } else if let Some(val) = vals.get(&upper) {
            let escaped = val.replace('\'', "''");
            out.push_str(&format!("$env:{upper} = '{escaped}'\n"));
        }
    }
    out
}

/// Atomically materialize `<config>/env.sh` (`0600`).
pub fn write_env_file(
    layout: &Layout,
    port: u16,
    auth: Option<&LocalProxyAuth>,
) -> Result<(), String> {
    ensure_private_dir(&layout.config)?;
    let content = env_on_posix(port, auth);
    write_file_atomic(&layout.env_file(), content.as_bytes(), 0o600)
}

/// Atomically remove `<config>/env.sh` when `Proxy` + `shell` scope is inactive.
pub fn remove_env_file(layout: &Layout) -> Result<(), String> {
    let _ = remove_if_present(&layout.env_file())?;
    Ok(())
}

/// Emit idempotent `sbc init <bash|zsh>` shell integration script.
///
/// Preserves foreign proxy variables, respects `SBC_PROXY=off`, and suspends shell
/// proxy injection whenever Linux TUN's `/run/sbc-tun/active` marker exists.
pub fn render_init_script(
    shell_name: &str,
    cli_dir: &Path,
    env_file: &Path,
    upgrade_available: bool,
    known_values: &BTreeMap<String, String>,
    tun_active_marker: Option<&str>,
) -> Result<String, String> {
    let hook = match shell_name {
        "bash" => concat!(
            "case \";${PROMPT_COMMAND-};\" in\n",
            "*\";_sbc_apply;\"*) ;;\n",
            "*) PROMPT_COMMAND=\"_sbc_apply${PROMPT_COMMAND:+;$PROMPT_COMMAND}\" ;;\n",
            "esac\n"
        ),
        "zsh" => "autoload -Uz add-zsh-hook && add-zsh-hook precmd _sbc_apply\n",
        other => return Err(format!("unsupported shell {other:?}; use bash or zsh")),
    };

    let cli = sh_quote(&cli_dir.to_string_lossy());
    let env_q = sh_quote(&env_file.to_string_lossy());
    let unexport_fns = if shell_name == "bash" {
        "export -n -f _sbc_apply _sbc_apply_local _sbc_private _sbc_capture_off _sbc_before_proxy _sbc_forget_proxy _sbc_remember_proxy _sbc_clear_proxy\n"
    } else {
        ""
    };
    let upgrade_notice = if upgrade_available {
        "case $- in *i*) printf '%s\\n' 'sbc: a newer version is available; run `sbc upgrade`' >&2 ;; esac\n"
    } else {
        ""
    };

    let helpers = render_proxy_helpers(shell_name, known_values, tun_active_marker);
    Ok(format!(
        "# sbc shell integration, printed by 'sbc init {shell_name}'.\n\
         case $- in\n\
         *a*) set +a; unset _sbc_init_allexport; _sbc_init_allexport=1 ;;\n\
         *) unset _sbc_init_allexport ;;\n\
         esac\n\
         unset _sbc_applied\n\
         case \":$PATH:\" in\n\
         *:{cli}:*) ;;\n\
         *) PATH={cli}:$PATH; export PATH ;;\n\
         esac\n\
         {helpers}\
         _sbc_apply() {{\n\
             case $- in\n\
             *a*) set +a; _sbc_apply_local; set -a ;;\n\
             *) _sbc_apply_local ;;\n\
             esac\n\
         }}\n\
         _sbc_apply_local() {{\n\
             _sbc_private\n\
             if [ \"${{SBC_PROXY-}}\" != off ] && _sbc_capture_off && [ -f {env_q} ]; then\n\
                 _sbc_before_proxy\n\
                 if [ -r {env_q} ] && . {env_q}; then\n\
                     _sbc_remember_proxy\n\
                 fi\n\
             else\n\
                 _sbc_clear_proxy\n\
             fi\n\
             _sbc_forget_proxy\n\
         }}\n\
         {unexport_fns}{hook}_sbc_apply\n\
         {upgrade_notice}\
         case \"${{_sbc_init_allexport-}}\" in\n\
         1) unset _sbc_init_allexport; set -a ;;\n\
         *) unset _sbc_init_allexport ;;\n\
         esac\n"
    ))
}

fn render_proxy_helpers(
    shell_name: &str,
    known: &BTreeMap<String, String>,
    tun_active_marker: Option<&str>,
) -> String {
    let vars = managed_var_names();
    let mut priv_names = vec!["_sbc_matched".to_string()];
    for name in &vars {
        priv_names.push(format!("_sbc_seen_{name}"));
        priv_names.push(format!("_sbc_before_{name}"));
    }

    let mut out = String::new();
    out.push_str("_sbc_private() {\n    ");
    if shell_name == "bash" {
        out.push_str("export -n ");
    } else {
        out.push_str("typeset -g +x ");
    }
    out.push_str(&priv_names.join(" "));
    out.push_str("\n}\n_sbc_capture_off() {\n");
    if let Some(marker) = tun_active_marker
        && !marker.is_empty()
    {
        let q = sh_quote(marker);
        out.push_str(&format!("    [ ! -e {q} ] && [ ! -L {q} ]\n"));
    } else {
        out.push_str("    return 0\n");
    }
    out.push_str("}\n_sbc_before_proxy() {\n");
    for name in &vars {
        out.push_str(&format!("    _sbc_before_{name}=${{{name}-}}\n"));
    }
    out.push_str("}\n_sbc_forget_proxy() {\n    unset");
    for name in &vars {
        out.push_str(&format!(" _sbc_before_{name}"));
    }
    out.push_str("\n}\n_sbc_remember_proxy() {\n");
    for name in &vars {
        out.push_str(&format!(
            "    if [ \"${{{name}-}}\" != \"${{_sbc_before_{name}-}}\" ] || {{ [ \"${{_sbc_seen_{name}+x}}\" = x ] && [ \"${{{name}-}}\" = \"$_sbc_seen_{name}\" ]; }}; then _sbc_seen_{name}=${{{name}-}}; fi\n"
        ));
    }
    out.push_str("}\n_sbc_clear_proxy() {\n    _sbc_matched=\n");
    for name in &vars {
        if name.eq_ignore_ascii_case("no_proxy") {
            continue;
        }
        let mut cond = format!(
            "[ \"${{_sbc_seen_{name}+x}}\" = x ] && [ \"${{{name}-}}\" = \"$_sbc_seen_{name}\" ]"
        );
        if let Some(val) = known.get(name)
            && !val.is_empty()
        {
            cond = format!("{{ {cond}; }} || [ \"${{{name}-}}\" = {} ]", sh_quote(val));
        }
        out.push_str(&format!(
            "    if [ -n \"${{{name}-}}\" ] && {{ {cond}; }}; then unset {name}; _sbc_matched=1; fi\n"
        ));
    }
    for name in ["no_proxy", "NO_PROXY"] {
        out.push_str(&format!(
            "    if {{ [ \"${{_sbc_seen_{name}+x}}\" = x ] && [ \"${{{name}-}}\" = \"$_sbc_seen_{name}\" ]; }}"
        ));
        if let Some(val) = known.get(name)
            && !val.is_empty()
        {
            out.push_str(&format!(
                " || {{ [ -n \"$_sbc_matched\" ] && [ \"${{{name}-}}\" = {} ]; }}",
                sh_quote(val)
            ));
        }
        out.push_str(&format!("; then unset {name}; fi\n"));
    }
    out.push_str("    unset _sbc_matched _sbc_applied\n}\n");
    out
}

/// Detect `zsh` vs `bash` from `$SHELL` (defaulting to `bash`).
pub fn detect_shell() -> &'static str {
    if let Ok(sh) = env::var("SHELL")
        && Path::new(&sh)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "zsh")
    {
        return "zsh";
    }
    "bash"
}

/// Return the shell rc path for `shell_name` on `os`.
pub fn rc_file_for(home: &Path, shell_name: &str, os: ClientOs) -> Result<PathBuf, String> {
    match shell_name {
        "bash" => {
            if os == ClientOs::Darwin {
                Ok(home.join(".bash_profile"))
            } else {
                Ok(home.join(".bashrc"))
            }
        }
        "zsh" => Ok(home.join(".zshrc")),
        other => Err(format!("unsupported shell {other:?}; use bash or zsh")),
    }
}

/// Render the single-line rc snippet invoking `sbc init <shell>`.
pub fn init_line(sbc_bin: &Path, shell_name: &str) -> String {
    let q = sh_quote(&sbc_bin.to_string_lossy());
    format!("if [ -x {q} ]; then eval \"$({q} init {shell_name})\"; fi")
}

/// Idempotently add or update the `# >>> sbc >>>` block inside `rc_path`.
///
/// Preserves symlink targets (e.g. dotfile-managed `.zshrc`) and existing file modes,
/// and refuses malformed/unbalanced marker blocks without modifying the file.
pub fn add_rc_block(rc_path: &Path, sbc_bin: &Path, shell_name: &str) -> Result<(), String> {
    let (target_path, text, mode) = stage_rc_block(rc_path, sbc_bin, shell_name)?;
    write_file_atomic(&target_path, text.as_bytes(), mode)
}

/// Validate the target, permissions and marker balance without changing the user's rc file.
pub fn stage_rc_block(
    rc_path: &Path,
    sbc_bin: &Path,
    shell_name: &str,
) -> Result<(PathBuf, String, u32), String> {
    let (target_path, mode) = resolve_rc_target_and_mode(rc_path)?;
    let current = match fs::read_to_string(&target_path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(format!("read {}: {err}", target_path.display())),
    };
    let mut text = strip_rc_block(&current)?;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(RC_BLOCK_START);
    text.push('\n');
    text.push_str(&init_line(sbc_bin, shell_name));
    text.push('\n');
    text.push_str(RC_BLOCK_END);
    text.push('\n');
    Ok((target_path, text, mode))
}

/// Remove the `# >>> sbc >>>` block from `rc_path` while preserving symlinks, file mode,
/// and all other lines. Refuses malformed/unbalanced markers without modifying the file.
pub fn remove_rc_block(rc_path: &Path) -> Result<(), String> {
    let (target_path, mode) = resolve_rc_target_and_mode(rc_path)?;
    let current = match fs::read_to_string(&target_path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("read {}: {err}", target_path.display())),
    };
    let next = strip_rc_block(&current)?;
    if next != current {
        write_file_atomic(&target_path, next.as_bytes(), mode)?;
    }
    Ok(())
}

fn resolve_rc_target_and_mode(rc_path: &Path) -> Result<(PathBuf, u32), String> {
    let target = match fs::symlink_metadata(rc_path) {
        Ok(meta) if meta.file_type().is_symlink() => fs::canonicalize(rc_path)
            .map_err(|err| format!("resolve symlink {}: {err}", rc_path.display()))?,
        Ok(_) | Err(_) => rc_path.to_path_buf(),
    };
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(&target)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o644)
    };
    #[cfg(not(unix))]
    let mode = 0o644;
    Ok((target, mode))
}

fn strip_rc_block(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut inside = false;
    for chunk in text.split_inclusive('\n') {
        let trimmed = chunk.trim_end_matches(['\r', '\n']);
        if trimmed == RC_BLOCK_START {
            if inside {
                return Err(format!(
                    "malformed shell rc file: nested `{RC_BLOCK_START}` without `{RC_BLOCK_END}`"
                ));
            }
            inside = true;
            continue;
        }
        if trimmed == RC_BLOCK_END {
            if !inside {
                return Err(format!(
                    "malformed shell rc file: unmatched `{RC_BLOCK_END}` without `{RC_BLOCK_START}`"
                ));
            }
            inside = false;
            continue;
        }
        if !inside {
            out.push_str(chunk);
        }
    }
    if inside {
        return Err(format!(
            "malformed shell rc file: unmatched `{RC_BLOCK_START}` without `{RC_BLOCK_END}`"
        ));
    }
    Ok(out)
}

/// Classify active proxy environment variables into `sbc`-owned vs foreign (`other`).
pub fn classify_env_residue<F>(
    mut getenv: F,
    known: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<String>)
where
    F: FnMut(&str) -> Option<String>,
{
    let mut matched_non_bypass = false;
    for (name, expected) in known {
        if !name.eq_ignore_ascii_case("no_proxy")
            && !expected.is_empty()
            && getenv(name).as_deref() == Some(expected.as_str())
        {
            matched_non_bypass = true;
        }
    }
    let mut owned = Vec::new();
    let mut other = Vec::new();
    for base in PROXY_BASE_VARS {
        for name in [base.to_string(), base.to_ascii_uppercase()] {
            let Some(val) = getenv(&name).filter(|v| !v.is_empty()) else {
                continue;
            };
            let is_expected = known
                .get(&name)
                .is_some_and(|exp| !exp.is_empty() && exp == &val)
                && (!name.eq_ignore_ascii_case("no_proxy") || matched_non_bypass);
            if is_expected {
                owned.push(name);
            } else {
                other.push(name);
            }
        }
    }
    (owned, other)
}

#[cfg(test)]
mod tests {
    use sbm_model::Secret;

    use super::*;

    #[test]
    fn generates_posix_and_powershell_env_and_round_trips_rc_block() {
        let auth = LocalProxyAuth {
            username: "sbc".to_string(),
            password: Secret::from("p@ss word"),
        };
        let posix = env_on_posix(1080, Some(&auth));
        assert!(posix.contains("export http_proxy='http://sbc:p%40ss%20word@127.0.0.1:1080'"));
        assert!(posix.contains("export socks_proxy='socks5://sbc:p%40ss%20word@127.0.0.1:1080'"));
        assert!(posix.contains("export NO_PROXY='localhost,127.0.0.0/8,::1,host.docker.internal'"));

        let ps_on = env_powershell(1080, None, true);
        assert!(ps_on.contains("$env:HTTP_PROXY = 'http://127.0.0.1:1080'"));
        let ps_off = env_powershell(1080, None, false);
        assert!(ps_off.contains("Remove-Item Env:HTTP_PROXY"));

        let dir = env::temp_dir().join(format!("sbc-shell-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rc = dir.join(".bashrc");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&rc, "export FOO=bar\n").unwrap();

        add_rc_block(&rc, Path::new("/opt/sbc/cli/sbc"), "bash").unwrap();
        add_rc_block(&rc, Path::new("/opt/sbc/cli/sbc"), "bash").unwrap();
        let after = fs::read_to_string(&rc).unwrap();
        assert_eq!(after.matches(RC_BLOCK_START).count(), 1);
        assert!(after.contains("export FOO=bar"));

        remove_rc_block(&rc).unwrap();
        assert_eq!(fs::read_to_string(&rc).unwrap(), "export FOO=bar\n");

        // Unmatched opening marker must fail without truncating the file.
        let bad_rc = dir.join(".bad_rc");
        let original = "export KEEP=1\n# >>> sbc >>>\nexport IMPORTANT=2\n";
        fs::write(&bad_rc, original).unwrap();
        assert!(stage_rc_block(&bad_rc, Path::new("/opt/sbc/cli/sbc"), "bash").is_err());
        assert!(add_rc_block(&bad_rc, Path::new("/opt/sbc/cli/sbc"), "bash").is_err());
        assert!(remove_rc_block(&bad_rc).is_err());
        assert_eq!(fs::read_to_string(&bad_rc).unwrap(), original);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dot_target = dir.join("managed_zshrc");
            fs::write(&dot_target, "export DOT=1\n").unwrap();
            fs::set_permissions(&dot_target, fs::Permissions::from_mode(0o600)).unwrap();
            let link_rc = dir.join(".zshrc");
            std::os::unix::fs::symlink(&dot_target, &link_rc).unwrap();

            add_rc_block(&link_rc, Path::new("/opt/sbc/cli/sbc"), "zsh").unwrap();
            assert!(
                fs::symlink_metadata(&link_rc)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(
                fs::metadata(&dot_target).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(
                fs::read_to_string(&dot_target)
                    .unwrap()
                    .contains(RC_BLOCK_START)
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_script_respects_tun_active_marker() {
        let known = proxy_values(1080, None);
        let script = render_init_script(
            "zsh",
            Path::new("/opt/sbc/cli"),
            Path::new("/opt/sbc/env.sh"),
            true,
            &known,
            Some("/run/sbc-tun/active"),
        )
        .unwrap();
        assert!(script.contains("add-zsh-hook precmd _sbc_apply"));
        assert!(script.contains("'/run/sbc-tun/active'"));
        assert!(script.contains("sbc upgrade"));
    }
}
