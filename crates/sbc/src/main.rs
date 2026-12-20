//! `sbc` client binary entrypoint with strict pre-Tokio synchronous fast path.
//!
//! `version`/`--version`/`-V`, `init`, `env`, `completion`, `__complete`, and `_upgrade-hint`
//! finish synchronously BEFORE any Tokio runtime is constructed.

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use clap::Parser;
use sbc::cli::{Cli, CliError, Command, JSON_SCHEMA_VERSION};
use sbc::commands::{
    cmd_check, cmd_config, cmd_internal_tun_apply, cmd_internal_tun_off, cmd_ip, cmd_logs,
    cmd_mode, cmd_node, cmd_off, cmd_on, cmd_protocol, cmd_refresh, cmd_route, cmd_run, cmd_scope,
    cmd_service, cmd_speed, cmd_status, cmd_upgrade,
};
use sbc::fast_path::{
    dynamic_completions, render_completion, render_env, render_init, render_version,
};
use sbc::install_ops::{cmd_install, cmd_uninstall};
use sbc::tui::run_tui;
use sbc_core::paths::Layout;
use sbc_core::storage::ClientStorage;
use sbm_model::redact_subscription_tokens;
use sbm_ui::{ThemeChoice, Ui};
use serde_json::json;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            if err.exit_code() == 0 {
                let _ = err.print();
                return ExitCode::SUCCESS;
            }
            // Scrub any bearer subscription token accidentally passed as a CLI argument.
            eprint!("{}", redact_subscription_tokens(&err.to_string()));
            return ExitCode::from(err.exit_code() as u8);
        }
    };

    let json_out = cli.json;

    // -----------------------------------------------------------------------
    // 1. Pre-Tokio synchronous fast path (zero Tokio runtime allocation)
    // -----------------------------------------------------------------------
    match &cli.command {
        Some(Command::Version) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": JSON_SCHEMA_VERSION,
                        "version": sbc::build_version(),
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("{}", render_version());
            }
            return ExitCode::SUCCESS;
        }
        Some(Command::Completion { shell }) => {
            return match render_completion(*shell) {
                Ok(script) => {
                    print!("{script}");
                    ExitCode::SUCCESS
                }
                Err(err) => report_error(&err, json_out),
            };
        }
        Some(Command::Init { shell }) => {
            let storage = match default_storage() {
                Ok(s) => s,
                Err(err) => return report_error(&err, json_out),
            };
            return match render_init(&storage, *shell) {
                Ok(script) => {
                    print!("{script}");
                    ExitCode::SUCCESS
                }
                Err(err) => report_error(&err, json_out),
            };
        }
        Some(Command::Env(args)) => {
            let storage = match default_storage() {
                Ok(s) => s,
                Err(err) => return report_error(&err, json_out),
            };
            return match render_env(&storage, args) {
                Ok(script) => {
                    print!("{script}");
                    ExitCode::SUCCESS
                }
                Err(err) => report_error(&err, json_out),
            };
        }
        Some(Command::InternalUpgradeHint) => {
            if !json_out
                && io::stderr().is_terminal()
                && let Ok(storage) = default_storage()
            {
                maybe_print_terminal_upgrade_hint(&storage);
            }
            return ExitCode::SUCCESS;
        }
        Some(Command::InternalComplete { kind }) => {
            if let Ok(storage) = default_storage() {
                for item in dynamic_completions(&storage, kind) {
                    println!("{item}");
                }
            }
            return ExitCode::SUCCESS;
        }
        Some(Command::InternalVerifyCandidate(args)) => {
            let layout = Layout {
                config: args.config_dir.clone(),
                data: args.data_dir.clone(),
                exe_suffix: std::env::consts::EXE_SUFFIX.into(),
            };
            return match sbc_core::update::verify_candidate(layout, &args.core, &args.candidate_dir)
            {
                Ok(receipt) => {
                    println!("{receipt}");
                    ExitCode::SUCCESS
                }
                Err(err) => report_error(&err, json_out),
            };
        }
        Some(Command::InternalTunApply(args)) => {
            return match cmd_internal_tun_apply(args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => report_error(&err, json_out),
            };
        }
        Some(Command::InternalTunOff) => {
            return match cmd_internal_tun_off() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => report_error(&err, json_out),
            };
        }
        None if !io::stdin().is_terminal() || !io::stdout().is_terminal() => {
            // Bare `sbc` on a non-TTY prints --help cleanly without starting Tokio.
            let mut cmd = Cli::command_for_meta();
            let _ = cmd.print_help();
            println!();
            return ExitCode::SUCCESS;
        }
        _ => {}
    }

    // -----------------------------------------------------------------------
    // 2. Async commands & interactive TUI (Tokio initialized on demand)
    // -----------------------------------------------------------------------
    let storage = match default_storage() {
        Ok(s) => s,
        Err(err) => return report_error(&err, json_out),
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => return report_error(&format!("initialize runtime: {err}"), json_out),
    };

    let allowed = allows_passive_terminal_hint(cli.command.as_ref());
    let result: Result<(), CliError> = rt.block_on(async {
        match cli.command {
            None | Some(Command::Tui) => run_tui(&storage).await.map_err(CliError::from),
            Some(Command::On) => cmd_on(&storage, json_out).await,
            Some(Command::Off) => cmd_off(&storage, json_out).await,
            Some(Command::Mode { target }) => cmd_mode(&storage, target, json_out).await,
            Some(Command::Status) => cmd_status(&storage, json_out).await,
            Some(Command::Logs(args)) => cmd_logs(&storage, &args, json_out).await,
            Some(Command::Route(args)) => cmd_route(&storage, &args, json_out).await,
            Some(Command::Node { id, protocol }) => {
                cmd_node(&storage, id.as_deref(), protocol.as_deref(), json_out).await
            }
            Some(Command::Protocol { name }) => {
                cmd_protocol(&storage, name.as_deref(), json_out).await
            }
            Some(Command::Ip(args)) => cmd_ip(&storage, &args, json_out).await,
            Some(Command::Check(args)) => cmd_check(&storage, &args, json_out).await,
            Some(Command::Speed(args)) => cmd_speed(&storage, &args, json_out).await,
            Some(Command::Refresh) => cmd_refresh(&storage, json_out).await,
            Some(Command::Upgrade) => cmd_upgrade(&storage, json_out).await,
            Some(Command::Scope { action }) => cmd_scope(&storage, &action, json_out).await,
            Some(Command::Config { action }) => cmd_config(&storage, &action, json_out).await,
            Some(Command::Run) => cmd_run(&storage).await,
            Some(Command::Service { action }) => cmd_service(&storage, action, json_out).await,
            Some(Command::Install(args)) => cmd_install(&storage, &args, json_out)
                .await
                .map_err(CliError::from),
            Some(Command::Uninstall(args)) => cmd_uninstall(&storage, &args, json_out)
                .await
                .map_err(CliError::from),
            Some(
                Command::Version
                | Command::Completion { .. }
                | Command::Init { .. }
                | Command::Env(_)
                | Command::InternalUpgradeHint
                | Command::InternalComplete { .. }
                | Command::InternalVerifyCandidate(_)
                | Command::InternalTunApply(_)
                | Command::InternalTunOff,
            ) => unreachable!("handled by pre-Tokio synchronous fast path"),
        }
    });

    match result {
        Ok(()) => {
            if allowed
                && !json_out
                && io::stdin().is_terminal()
                && io::stdout().is_terminal()
                && io::stderr().is_terminal()
            {
                maybe_print_terminal_upgrade_hint(&storage);
            }
            ExitCode::SUCCESS
        }
        Err(CliError::SilentFailure) => ExitCode::FAILURE,
        Err(CliError::Message(err)) => report_error(&err, json_out),
    }
}

fn allows_passive_terminal_hint(cmd: Option<&Command>) -> bool {
    matches!(
        cmd,
        Some(
            Command::On
                | Command::Off
                | Command::Mode { .. }
                | Command::Logs(_)
                | Command::Route(_)
                | Command::Node { .. }
                | Command::Protocol { .. }
                | Command::Ip(_)
                | Command::Check(_)
                | Command::Speed(_)
                | Command::Refresh
                | Command::Scope { .. }
                | Command::Config { .. }
                | Command::Service { .. }
        )
    )
}

fn maybe_print_terminal_upgrade_hint(storage: &ClientStorage) {
    use sbc_core::notify::{
        current_unix_secs, format_terminal_upgrade_hint, try_claim_terminal_hint,
    };

    if let Ok(config) = storage.load_config()
        && let Some(notice) =
            sbc::fast_path::terminal_upgrade_notice(storage, config.schedules.upgrade_mode)
        && let Ok(true) = try_claim_terminal_hint(storage.layout(), current_unix_secs())
        && let Some(message) =
            format_terminal_upgrade_hint(&notice, sbc_platform::detect_system_locale())
    {
        let ui = Ui::detect_stderr(ThemeChoice::Auto);
        let _ = writeln!(io::stderr(), "{}", ui.warn(&message));
    }
}

#[test]
fn passive_hints_exclude_lifecycle_and_output_commands() {
    assert!(!allows_passive_terminal_hint(None));
    for args in [
        &["upgrade"][..],
        &["status"],
        &["tui"],
        &["run"],
        &["version"],
        &["env"],
        &["completion", "bash"],
        &["init", "zsh"],
        &["__complete", "nodes"],
        &["_upgrade-hint"],
        &["_tun-off"],
    ] {
        let cli = Cli::try_parse_from(std::iter::once("sbc").chain(args.iter().copied())).unwrap();
        assert!(
            !allows_passive_terminal_hint(cli.command.as_ref()),
            "{args:?}"
        );
    }
}

fn default_storage() -> Result<ClientStorage, String> {
    let layout = Layout::default_for_current_os()?;
    Ok(ClientStorage::new(layout))
}

fn report_error(err: &str, json_out: bool) -> ExitCode {
    let redacted = redact_subscription_tokens(err);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "error": redacted,
            }))
            .unwrap_or_else(|_| "{\"schema_version\":1,\"error\":\"error\"}".to_string())
        );
    } else {
        let ui = Ui::detect_stderr(ThemeChoice::Auto);
        eprintln!("{}", ui.err(&redacted));
    }
    ExitCode::FAILURE
}
