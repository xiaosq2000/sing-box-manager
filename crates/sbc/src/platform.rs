//! Platform adapter wiring (`ServiceManager`, `ShellEnvAdapter`, `DesktopProxy`, `TunBackend`,
//! `CaptureController`, `ClashClient`, `DiagnosticRequester`, and terminal secret prompts).

use std::env;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use sbc_core::clash::ClashClient;
use sbc_core::diagnostic::{BeforeDialHook, DiagnosticRequester, ProxyEndpoint};
use sbc_core::paths::Layout;
use sbc_core::state_machine::{CaptureController, ReadinessCheckFn};
use sbc_core::storage::{
    CaptureMode, ClientConfig, ClientState, ClientStorage, CredentialsStore, resolve_local_auth,
};
use sbc_core::trust::is_shared_host;
use sbc_core::tun::TunBackend;
use sbc_platform::{
    HostDesktop, HostService, HostShellEnv, HostTun, detect_desktop, detect_service,
    detect_shell_env, detect_tun, linux_tun_interface_present,
};
use sbm_model::Secret;

use crate::build_version;

/// Concrete [`CaptureController`] type for the current host.
pub type HostCaptureController = CaptureController<HostService, HostShellEnv, HostDesktop, HostTun>;

/// Build a production [`HostCaptureController`] backed by OS adapters and Clash API readiness check.
pub fn build_controller(storage: &ClientStorage) -> Result<HostCaptureController, String> {
    let layout = storage.layout();
    let service = detect_service(layout)?;
    let shell_env = detect_shell_env(layout);
    let desktop = detect_desktop();
    let tun = detect_tun(layout);

    let readiness_check: ReadinessCheckFn = Arc::new(|port, secret| {
        if port == 0 {
            return Ok(());
        }
        let secret_owned = secret.to_string();
        // Run inside an isolated current-thread runtime on a helper thread so callers
        // inside a Tokio runtime never panic with nested `block_on`.
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| format!("build readiness runtime: {err}"))?;
            rt.block_on(async move {
                let client = ClashClient::new(port, Secret::new(secret_owned));
                client
                    .wait_ready(Duration::from_secs(20))
                    .await
                    .map_err(|err| format!("sing-box did not become ready: {err}"))
            })
        })
        .join()
        .map_err(|_| "readiness probe thread panicked".to_string())?
    });

    Ok(CaptureController {
        os: Layout::current_os(),
        shared_host: is_shared_host(),
        local_sbc_version: build_version().to_string(),
        storage: storage.clone(),
        service,
        shell_env,
        desktop,
        tun,
        readiness_check: Some(readiness_check),
    })
}

/// Construct a loopback [`ClashClient`] for the active capture mode (`Proxy` or `Tun`).
///
/// Returns `None` in `CaptureMode::Off` so the Clash bearer secret is never transmitted
/// to an unrelated local process occupying the saved ephemeral port after `sing-box` stops.
pub fn clash_client_for_state(
    config: &ClientConfig,
    creds: &CredentialsStore,
    state: &ClientState,
) -> Option<ClashClient> {
    match config.capture_mode {
        CaptureMode::Off => None,
        CaptureMode::Tun => {
            let port = state
                .active_tun
                .as_ref()
                .map(|t| t.api_port)
                .filter(|&p| p > 0)
                .unwrap_or(creds.clash_api_port);
            if port == 0 {
                return None;
            }
            Some(ClashClient::new(port, creds.tun_api_secret.clone()))
        }
        CaptureMode::Proxy => {
            if creds.clash_api_port == 0 {
                return None;
            }
            Some(ClashClient::new(
                creds.clash_api_port,
                creds.clash_api_secret.clone(),
            ))
        }
    }
}

/// Build a [`DiagnosticRequester`] matching the currently active capture mode.
///
/// Refuses when `CaptureMode::Off` or when Linux TUN is not verified ready (requiring
/// persisted `active_tun`, active TUN marker/unit, `sbc-tun0` interface, and authenticated
/// Clash API readiness) so diagnostics never silently bypass capture.
pub async fn build_diagnostic_requester(
    layout: &Layout,
    config: &ClientConfig,
    creds: &CredentialsStore,
    state: &ClientState,
) -> Result<DiagnosticRequester, String> {
    let mut req = DiagnosticRequester::default();
    match config.capture_mode {
        CaptureMode::Off => {
            return Err("capture mode is off; run `sbc on` or `sbc mode tun` first".to_string());
        }
        CaptureMode::Proxy => {
            let auth = resolve_local_auth(config, creds, is_shared_host())?;
            req.proxy = Some(ProxyEndpoint {
                host: "127.0.0.1".to_string(),
                port: config.listen_port,
                auth,
            });
        }
        CaptureMode::Tun => {
            let tun = detect_tun(layout);
            if state.active_tun.is_none() || !tun.is_active() || !linux_tun_interface_present() {
                return Err("Linux TUN is not active; run `sbc mode tun` first".to_string());
            }
            let clash = clash_client_for_state(config, creds, state).ok_or_else(|| {
                "Linux TUN Clash API credentials are missing; run `sbc mode tun`".to_string()
            })?;
            clash.ready(Duration::from_secs(2)).await.map_err(|_| {
                "Linux TUN Clash API is not ready yet; wait for TUN startup or re-apply".to_string()
            })?;

            let layout_owned = layout.clone();
            let hook: BeforeDialHook = Arc::new(move || {
                if detect_tun(&layout_owned).is_active() && linux_tun_interface_present() {
                    Ok(())
                } else {
                    Err("TUN capture became inactive during diagnostic probe".to_string())
                }
            });
            req.before_dial = Some(hook);
        }
    }
    Ok(req)
}

/// Read a subscription link from piped stdin, or prompt without terminal echo on interactive TTY.
pub fn read_subscription_link_from_stdin(prompt: &str) -> Result<String, String> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        let mut line = String::new();
        stdin
            .lock()
            .read_line(&mut line)
            .map_err(|err| format!("read subscription link from stdin: {err}"))?;
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            return Err("no subscription link provided on stdin".to_string());
        }
        return Ok(trimmed);
    }

    let mut stderr = io::stderr();
    write!(stderr, "{prompt}").map_err(|err| format!("write prompt: {err}"))?;
    let _ = stderr.flush();

    terminal::enable_raw_mode().map_err(|err| format!("enable terminal raw mode: {err}"))?;
    let read_res = (|| -> Result<String, String> {
        let mut buf = String::new();
        loop {
            let ev = event::read().map_err(|err| format!("read terminal input: {err}"))?;
            if let Event::Key(key) = ev {
                if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                    continue;
                }
                match key.code {
                    KeyCode::Enter => break,
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        return Err("cancelled".to_string());
                    }
                    KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        break;
                    }
                    KeyCode::Backspace => {
                        buf.pop();
                    }
                    KeyCode::Char(ch) => {
                        buf.push(ch);
                    }
                    _ => {}
                }
            }
        }
        Ok(buf)
    })();
    let _ = terminal::disable_raw_mode();
    let _ = writeln!(stderr);

    let trimmed = read_res?.trim().to_string();
    if trimmed.is_empty() {
        return Err("no subscription link entered".to_string());
    }
    Ok(trimmed)
}

/// Prompt the user for a y/N confirmation when `--yes` was not supplied.
pub fn confirm_interactive(question: &str) -> Result<bool, String> {
    if !io::stdin().is_terminal() {
        return Err("non-interactive session requires `--yes` to confirm".to_string());
    }
    let mut stderr = io::stderr();
    write!(stderr, "{question} [y/N] ").map_err(|err| format!("write prompt: {err}"))?;
    let _ = stderr.flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|err| format!("read confirmation: {err}"))?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Ask the OS for a free port. This selects a number, not a reservation for sing-box.
pub fn pick_loopback_port(exclude: &[u16]) -> Result<u16, String> {
    for _ in 0..8 {
        let addr = std::net::TcpListener::bind(("127.0.0.1", 0))
            .and_then(|listener| listener.local_addr())
            .map_err(|err| format!("allocate loopback port: {err}"))?;
        if addr.port() >= 1024 && !exclude.contains(&addr.port()) {
            return Ok(addr.port());
        }
    }
    Err("could not allocate a distinct loopback port".into())
}

/// Copy exactly the verified installer bytes, unless already running from the destination.
pub fn install_self_binary(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let current = env::current_exe().map_err(|err| format!("locate current sbc binary: {err}"))?;
    if let (Ok(src_canon), Ok(dst_canon)) =
        (std::fs::canonicalize(&current), std::fs::canonicalize(dest))
        && src_canon == dst_canon
    {
        return Ok(());
    }
    sbc_core::paths::ensure_private_dir(
        dest.parent()
            .ok_or_else(|| "sbc binary path has no parent".to_string())?,
    )?;
    sbc_core::paths::write_file_atomic(dest, bytes, 0o755)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_distinct_loopback_ports() {
        let api = pick_loopback_port(&[]).unwrap();
        let previous = pick_loopback_port(&[api]).unwrap();
        let port = pick_loopback_port(&[previous, api]).unwrap();
        assert!(port >= 1024);
        assert_ne!(port, previous);
        assert_ne!(port, api);
    }
}
