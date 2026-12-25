//! Synchronous pre-Tokio fast path (`version`, `init`, `env`, `completion`, `__complete`).
//!
//! Everything in this module executes directly on the main thread without constructing
//! a Tokio runtime, preserving sub-millisecond cold start for shell hooks and completions.

use std::collections::BTreeMap;
use std::path::Path;

use sbc_core::notify::{current_unix_secs, is_terminal_hint_due_readonly, upgrade_components};
use sbc_core::paths::Layout;
use sbc_core::shell::{
    env_off_posix, env_on_posix, env_powershell, proxy_values, render_init_script, sh_quote,
};
use sbc_core::storage::{AuthMode, CaptureMode, ClientStorage, UpgradeMode, resolve_local_auth};
use sbc_core::trust::is_shared_host;
use sbc_core::tun::TUN_ACTIVE_MARKER;
use sbc_core::update::UpgradeNotice;
use sbm_model::{ClientOs, ROUTE_STRATEGIES, SUPPORTED_PROTOCOLS};
use sbm_ui::ThemeChoice;

use crate::build_version;
use crate::cli::{Cli, CompletionShellArg, EnvArgs, EnvFormatArg, InitShellArg, OnOffArg};

/// Render the `sbc version` line.
pub fn render_version() -> String {
    format!("sbc {}", sbm_ui::safe_text(build_version()))
}

/// Render `sbc env [on|off]` synchronously from local config/credentials.
pub fn render_env(storage: &ClientStorage, args: &EnvArgs) -> Result<String, String> {
    let format = args.shell.unwrap_or_else(|| {
        if Layout::current_os() == ClientOs::Windows {
            EnvFormatArg::Powershell
        } else {
            EnvFormatArg::Posix
        }
    });

    // Short-circuit explicit `sbc env off` with zero disk or host account scanning.
    if args.state == Some(OnOffArg::Off) {
        return Ok(match format {
            EnvFormatArg::Posix => env_off_posix(),
            EnvFormatArg::Powershell => env_powershell(0, None, false),
        });
    }

    let config = storage.load_config().unwrap_or_default();
    let want_on = match args.state {
        Some(OnOffArg::On) => true,
        Some(OnOffArg::Off) => false,
        None => config.capture_mode == CaptureMode::Proxy && config.proxy_scopes.shell,
    };

    if !want_on {
        return Ok(match format {
            EnvFormatArg::Posix => env_off_posix(),
            EnvFormatArg::Powershell => env_powershell(config.listen_port, None, false),
        });
    }

    let creds = storage.load_credentials().ok().flatten();
    let auth = resolve_fast_path_auth(&config, creds.as_ref());

    match format {
        EnvFormatArg::Posix => Ok(env_on_posix(config.listen_port, auth.as_ref())),
        EnvFormatArg::Powershell => Ok(env_powershell(config.listen_port, auth.as_ref(), true)),
    }
}

/// Resolve local auth in the pre-Tokio fast path without scanning `/etc/passwd` unless needed.
fn resolve_fast_path_auth(
    config: &sbc_core::storage::ClientConfig,
    creds: Option<&sbc_core::storage::CredentialsStore>,
) -> Option<sbm_config::LocalProxyAuth> {
    let c = creds?;
    if config.auth_mode == AuthMode::Off || c.local_proxy_auth.is_none() {
        return None;
    }
    let shared = if config.auth_mode == AuthMode::Auto {
        is_shared_host()
    } else {
        false
    };
    resolve_local_auth(config, c, shared).ok().flatten()
}

pub fn terminal_upgrade_notice(
    storage: &ClientStorage,
    mode: UpgradeMode,
) -> Option<UpgradeNotice> {
    if mode == UpgradeMode::Off {
        return None;
    }
    let pending = storage.load_state().ok()?.pending_upgrade?;
    let notice = UpgradeNotice::from(&pending);
    let valid = upgrade_components(&notice).next().is_some();
    valid.then_some(notice)
}

/// Render `sbc init <bash|zsh>` synchronously with PATH, prompt hook, and interactive completion loader.
pub fn render_init(storage: &ClientStorage, shell: InitShellArg) -> Result<String, String> {
    let layout = storage.layout();
    let config = storage.load_config();
    let hint_bin = config
        .as_ref()
        .ok()
        .and_then(|cfg| terminal_upgrade_notice(storage, cfg.schedules.upgrade_mode))
        .filter(|_| is_terminal_hint_due_readonly(layout, current_unix_secs()))
        .map(|_| layout.sbc_binary());
    let config = config.unwrap_or_default();
    let creds = storage.load_credentials().ok().flatten();
    let auth = resolve_fast_path_auth(&config, creds.as_ref());
    let known: BTreeMap<String, String> = proxy_values(config.listen_port, auth.as_ref());
    let tun_marker = (Layout::current_os() == ClientOs::Linux).then_some(TUN_ACTIVE_MARKER);

    let mut script = render_init_script(
        shell.as_str(),
        &layout.cli_dir(),
        &layout.env_file(),
        hint_bin.as_deref(),
        &known,
        tun_marker,
    )?;

    // Append a lightweight interactive-only completion loader that never breaks non-interactive shells.
    let sbc_bin = sh_quote(&layout.sbc_binary().to_string_lossy());
    match shell {
        InitShellArg::Bash => {
            script.push_str(&format!(
                "case $- in *i*) if [ -x {sbc_bin} ]; then eval \"$({sbc_bin} completion bash 2>/dev/null)\"; fi ;; esac\n"
            ));
        }
        InitShellArg::Zsh => {
            script.push_str(&format!(
                "case $- in *i*) if [ -x {sbc_bin} ] && (( $+functions[compdef] )); then eval \"$({sbc_bin} completion zsh 2>/dev/null)\"; fi ;; esac\n"
            ));
        }
    }
    Ok(script)
}

/// Render `sbc completion <bash|zsh|fish|powershell>` plus wired dynamic `__complete` hooks.
pub fn render_completion(shell: CompletionShellArg) -> Result<String, String> {
    // Static clap_complete generators enumerate even hidden subcommands.
    // Give them only public commands; the dynamic hooks below still call __complete.
    let raw = Cli::command_for_meta();
    let mut cmd = clap::Command::new("sbc")
        .version(build_version())
        .args(raw.get_arguments().cloned())
        .subcommands(
            raw.get_subcommands()
                .filter(|cmd| !cmd.is_hide_set())
                .cloned(),
        );
    let mut buf: Vec<u8> = Vec::new();
    clap_complete::generate(shell.to_clap_shell(), &mut cmd, "sbc", &mut buf);

    let mut script =
        String::from_utf8(buf).map_err(|err| format!("completion UTF-8 error: {err}"))?;

    match shell {
        CompletionShellArg::Bash => {
            script.push_str(
                r#"
# Dynamic route & protocol completions via `sbc __complete`
_sbc_dynamic_complete() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    case "$prev" in
        route)
            COMPREPLY=( $(compgen -W "$(sbc __complete routes 2>/dev/null)" -- "$cur") )
            return 0
            ;;
        node)
            COMPREPLY=( $(compgen -W "$(sbc __complete nodes 2>/dev/null)" -- "$cur") )
            return 0
            ;;
        protocol|-p|--protocol)
            COMPREPLY=( $(compgen -W "$(sbc __complete protocols 2>/dev/null)" -- "$cur") )
            return 0
            ;;
        theme)
            COMPREPLY=( $(compgen -W "$(sbc __complete themes 2>/dev/null)" -- "$cur") )
            return 0
            ;;
    esac
    _sbc "$@"
}
complete -F _sbc_dynamic_complete -o bashdefault -o default sbc
"#,
            );
        }
        CompletionShellArg::Zsh => {
            // Wire generated positional arguments to dynamic helpers.
            script = script.replace(
                "Target node ID or display name:_default",
                "Target node ID or display name:_sbc_complete_nodes",
            );
            script = script.replace(
                "`direct`, `ai-only`, `gfw-proxy`, `china-direct`, `global`):_default",
                "`direct`, `ai-only`, `gfw-proxy`, `china-direct`, `global`):_sbc_complete_routes",
            );
            script = script.replace(
                "`trojan`, `hysteria2`, `naive`, `snell`):_default",
                "`trojan`, `hysteria2`, `naive`, `snell`):_sbc_complete_protocols",
            );
            script.push_str(
                r#"
# Dynamic completion helpers via `sbc __complete`
_sbc_complete_nodes() {
    local -a items
    items=(${(f)"$(sbc __complete nodes 2>/dev/null)"})
    _describe 'node' items
}
_sbc_complete_routes() {
    local -a items
    items=(${(f)"$(sbc __complete routes 2>/dev/null)"})
    _describe 'route' items
}
_sbc_complete_protocols() {
    local -a items
    items=(${(f)"$(sbc __complete protocols 2>/dev/null)"})
    _describe 'protocol' items
}
"#,
            );
        }
        CompletionShellArg::Fish => {
            script.push_str(
                r#"
# Dynamic route & protocol completions via `sbc __complete`
complete -c sbc -n "__fish_seen_subcommand_from route" -a "(sbc __complete routes 2>/dev/null)"
complete -c sbc -n "__fish_seen_subcommand_from node" -a "(sbc __complete nodes 2>/dev/null)"
complete -c sbc -n "__fish_seen_subcommand_from protocol" -a "(sbc __complete protocols 2>/dev/null)"
complete -c sbc -n "__fish_seen_subcommand_from theme" -a "(sbc __complete themes 2>/dev/null)"
"#,
            );
        }
        CompletionShellArg::Powershell => {
            // Inject dynamic `__complete` values directly into clap's generated switch arms
            // instead of registering a second overwriting ArgumentCompleter.
            let inject = |case_hdr: &str, kind: &str| {
                format!(
                    "{case_hdr}\n            & sbc __complete {kind} 2>$null | ForEach-Object {{ [CompletionResult]::new($_, $_, [CompletionResultType]::ParameterValue, $_) }}"
                )
            };
            script = script.replace("'sbc;route' {", &inject("'sbc;route' {", "routes"));
            script = script.replace("'sbc;node' {", &inject("'sbc;node' {", "nodes"));
            script = script.replace("'sbc;protocol' {", &inject("'sbc;protocol' {", "protocols"));
            script = script.replace(
                "'sbc;config;theme' {",
                &inject("'sbc;config;theme' {", "themes"),
            );
        }
    }

    Ok(script)
}

/// Emit newline-separated dynamic completion candidates synchronously without Tokio.
pub fn dynamic_completions(storage: &ClientStorage, kind: &str) -> Vec<String> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "routes" => ROUTE_STRATEGIES
            .iter()
            .map(|r| r.as_str().to_string())
            .collect(),
        "nodes" => storage
            .load_state()
            .ok()
            .and_then(|state| {
                let env = state.envelope.as_ref()?;
                let nodes = sbm_config::ClientNodes::desktop(env).ok()?;
                Some(
                    nodes
                        .nodes
                        .iter()
                        .filter(|n| !n.id.is_empty())
                        .map(|n| n.id.clone())
                        .collect(),
                )
            })
            .unwrap_or_default(),
        "protocols" => {
            if let Ok(state) = storage.load_state()
                && let Some(env) = state.envelope
            {
                let mut seen = Vec::new();
                let Ok(nodes) = sbm_config::ClientNodes::desktop(&env) else {
                    return Vec::new();
                };
                for node in nodes.nodes {
                    for proto in node.protocols.enabled_protocols() {
                        let name = proto.as_str().to_string();
                        if !seen.contains(&name) {
                            seen.push(name);
                        }
                    }
                }
                if !seen.is_empty() {
                    return seen;
                }
            }
            SUPPORTED_PROTOCOLS
                .iter()
                .map(|p| p.as_str().to_string())
                .collect()
        }
        "themes" => ThemeChoice::ALL
            .iter()
            .map(|t| t.as_str().to_string())
            .collect(),
        "presets" => vec![
            "default".to_string(),
            "china".to_string(),
            "global".to_string(),
            "ai".to_string(),
        ],
        "modes" => vec!["proxy".to_string(), "tun".to_string()],
        "auth" => vec!["auto".to_string(), "on".to_string(), "off".to_string()],
        "shells" => vec!["bash".to_string(), "zsh".to_string()],
        _ => Vec::new(),
    }
}

/// Convenience helper for checking whether an installation already exists on disk.
pub fn is_installed(layout: &Layout) -> bool {
    Path::new(&layout.credentials_file()).is_file()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use sbc_core::storage::{ClientConfig, CredentialsStore, StoredProxyAuth};
    use sbm_model::Secret;

    use super::*;

    #[test]
    fn fast_path_env_init_completion_and_dynamic_candidates_work_synchronously() {
        let root = std::env::temp_dir().join(format!("sbc-fastpath-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let storage = ClientStorage::new(Layout::in_dir(&root));

        let cfg = ClientConfig {
            capture_mode: CaptureMode::Proxy,
            listen_port: 1088,
            ..ClientConfig::default()
        };
        storage.save_config(&cfg).unwrap();
        storage
            .save_credentials(&CredentialsStore {
                subscription_link: Secret::from(
                    "https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w",
                ),
                local_proxy_auth: Some(StoredProxyAuth {
                    username: "sbc".to_string(),
                    password: Secret::from("pw123"),
                }),
                clash_api_port: 19091,
                clash_api_secret: Secret::from("csec"),
                tun_api_secret: Secret::from("tsec"),
            })
            .unwrap();

        let env_on = render_env(
            &storage,
            &EnvArgs {
                state: None,
                shell: Some(EnvFormatArg::Posix),
            },
        )
        .unwrap();
        assert!(env_on.contains("127.0.0.1:1088"));

        let env_off = render_env(
            &storage,
            &EnvArgs {
                state: Some(OnOffArg::Off),
                shell: Some(EnvFormatArg::Posix),
            },
        )
        .unwrap();
        assert!(env_off.starts_with("unset "));

        let ps_on = render_env(
            &storage,
            &EnvArgs {
                state: Some(OnOffArg::On),
                shell: Some(EnvFormatArg::Powershell),
            },
        )
        .unwrap();
        assert!(ps_on.contains("$env:HTTP_PROXY"));

        let init_zsh = render_init(&storage, InitShellArg::Zsh).unwrap();
        assert!(init_zsh.contains("add-zsh-hook precmd _sbc_apply"));
        assert!(init_zsh.contains("completion zsh"));
        assert!(!init_zsh.contains("_upgrade-hint"));

        for sh in [
            CompletionShellArg::Bash,
            CompletionShellArg::Zsh,
            CompletionShellArg::Fish,
            CompletionShellArg::Powershell,
        ] {
            let script = render_completion(sh).unwrap();
            assert!(script.contains("sbc __complete"));
            for hidden in [
                "_upgrade-hint",
                "_tun-apply",
                "_tun-off",
                "_verify-candidate",
            ] {
                assert!(!script.contains(hidden), "{sh:?} exposes {hidden}");
            }
            let long = if matches!(sh, CompletionShellArg::Fish) {
                "-l "
            } else {
                "--"
            };
            for flag in ["json", "version"] {
                assert!(script.contains(&format!("{long}{flag}")), "{sh:?}: {flag}");
            }
        }
        let zsh_comp = render_completion(CompletionShellArg::Zsh).unwrap();
        assert!(zsh_comp.contains(":_sbc_complete_nodes"));
        assert!(zsh_comp.contains(":_sbc_complete_routes"));
        assert!(zsh_comp.contains(":_sbc_complete_protocols"));
        let ps_comp = render_completion(CompletionShellArg::Powershell).unwrap();
        assert_eq!(ps_comp.matches("Register-ArgumentCompleter").count(), 1);
        assert!(ps_comp.contains("sbc __complete nodes"));
        assert!(ps_comp.contains("sbc __complete routes"));

        assert_eq!(dynamic_completions(&storage, "routes").len(), 5);
        assert_eq!(dynamic_completions(&storage, "protocols").len(), 4);
        assert_eq!(dynamic_completions(&storage, "themes").len(), 3);

        let _ = fs::remove_dir_all(&root);
    }
}
