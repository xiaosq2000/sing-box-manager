//! Interactive 4-tab Ratatui TUI event loop, `PendingAction` alternate-screen suspension
//! for `sudo` transitions, and bounded async refresh/diagnostic/Clash WS worker.

pub mod app;
pub mod render;

use std::io::{self, IsTerminal};
use std::time::Duration;

use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use sbc_core::clash::{ClashClient, ClashLogEntry, ConnectionsSnapshot};
use sbc_core::diagnostic::DiagnosticSample;
use sbc_core::paths::Layout;
use sbc_core::storage::{CaptureMode, ClientConfig, ClientState, ClientStorage};
use sbc_core::supervisor::read_log_tail;
use sbm_model::{ClientOs, redact_subscription_tokens};
use sbm_ui::{ColorPolicy, Glyphs};
use tokio::sync::mpsc;

use crate::cli::theme_choice_from_setting;
use crate::commands::{
    CheckTargetResult, IpObservation, RefreshSummary, StatusSnapshot, apply_docker_scope,
    apply_protocol_change, apply_route_change, collect_status, perform_refresh, perform_upgrade,
    probe_protocol_delays, run_check_matrix, run_ip_observation, run_speed_test,
};
use crate::platform::{build_controller, clash_client_for_state};
use crate::tui::app::{AppEffect, AppState, PendingAction, ToastKind};

const MAX_WS_CONNECTIONS_SNAPSHOT: usize = 4096;

enum BackgroundMsg {
    Snapshot {
        status: Box<StatusSnapshot>,
        config: Box<ClientConfig>,
        state: Box<ClientState>,
    },
    Connections(ConnectionsSnapshot),
    LogsTail(Vec<String>),
    LiveLogLine(String),
    ProtocolDelays {
        generation: u64,
        results: Vec<(String, Result<u64, String>)>,
    },
    IpResult(Box<Result<IpObservation, String>>),
    CheckResult(Result<Vec<CheckTargetResult>, String>),
    SpeedResult(Box<Result<DiagnosticSample, String>>),
    Toast(ToastKind, String),
}

struct TerminalGuard {
    raw_enabled: bool,
    alt_entered: bool,
}

impl TerminalGuard {
    fn enter() -> Result<Self, String> {
        let mut guard = Self {
            raw_enabled: false,
            alt_entered: false,
        };
        guard.resume()?;
        Ok(guard)
    }

    fn suspend(&mut self) -> Result<(), String> {
        if self.alt_entered {
            let mut stdout = io::stdout();
            let _ = execute!(stdout, DisableMouseCapture, LeaveAlternateScreen);
            self.alt_entered = false;
        }
        if self.raw_enabled {
            let _ = disable_raw_mode();
            self.raw_enabled = false;
        }
        Ok(())
    }

    fn resume(&mut self) -> Result<(), String> {
        if !self.raw_enabled {
            enable_raw_mode().map_err(|err| format!("enable raw mode: {err}"))?;
            self.raw_enabled = true;
        }
        if !self.alt_entered {
            let mut stdout = io::stdout();
            if let Err(err) = execute!(stdout, EnterAlternateScreen, EnableMouseCapture) {
                let _ = disable_raw_mode();
                self.raw_enabled = false;
                return Err(format!("enter alternate screen: {err}"));
            }
            self.alt_entered = true;
        }
        Ok(())
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = self.suspend();
    }
}

/// Launch the interactive 4-tab Ratatui TUI.
pub async fn run_tui(storage: &ClientStorage) -> Result<(), String> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("`sbc tui` requires an interactive terminal (TTY)".to_string());
    }

    let initial_cfg = storage.load_config().unwrap_or_default();
    let theme_choice = theme_choice_from_setting(initial_cfg.theme);
    let mut app = AppState::new(theme_choice, Glyphs::detect(), ColorPolicy::detect());
    app.config = initial_cfg;
    if let Ok(lines) = read_log_tail(storage.layout(), 200) {
        for line in lines {
            app.push_log_line(line);
        }
    }

    // Bounded channel prevents unbounded memory growth if the TUI suspends for `sudo`.
    let (tx, mut rx) = mpsc::channel::<BackgroundMsg>(64);
    spawn_refresh_all(storage.clone(), tx.clone(), true);

    // Background Clash WebSocket + rotating log tail workers (clear stale connections when offline).
    let conn_storage = storage.clone();
    let conn_tx = tx.clone();
    let conn_task = tokio::spawn(async move {
        let mut had_connections = false;
        loop {
            if let Some(clash) = resolve_live_clash(&conn_storage) {
                if let Ok(mut ws) = clash.subscribe_connections().await {
                    while let Ok(Some(text)) = ws.next_text().await {
                        if let Ok(snap) = serde_json::from_str::<ConnectionsSnapshot>(&text)
                            && snap.connections.len() <= MAX_WS_CONNECTIONS_SNAPSHOT
                        {
                            had_connections = !snap.connections.is_empty();
                            let _ = conn_tx.try_send(BackgroundMsg::Connections(snap));
                        }
                    }
                } else if let Ok(snap) = clash.connections().await {
                    had_connections = !snap.connections.is_empty();
                    let _ = conn_tx.try_send(BackgroundMsg::Connections(snap));
                }
            }
            if had_connections {
                had_connections = false;
                let _ =
                    conn_tx.try_send(BackgroundMsg::Connections(ConnectionsSnapshot::default()));
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    });

    let log_storage = storage.clone();
    let log_tx = tx.clone();
    let log_task = tokio::spawn(async move {
        loop {
            if let Ok(tail) = read_log_tail(log_storage.layout(), 200) {
                let _ = log_tx.try_send(BackgroundMsg::LogsTail(tail));
            }
            if let Some(clash) = resolve_live_clash(&log_storage)
                && let Ok(mut ws) = clash.subscribe_logs("info").await
            {
                while let Ok(Some(text)) = ws.next_text().await {
                    if let Ok(entry) = serde_json::from_str::<ClashLogEntry>(&text) {
                        let formatted = format!("[{}] {}", entry.level, entry.payload);
                        let _ = log_tx.try_send(BackgroundMsg::LiveLogLine(formatted));
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    });

    let mut guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))
        .map_err(|err| format!("initialize Ratatui terminal: {err}"))?;
    let _ = terminal.clear();

    let res = run_event_loop(storage, &mut app, &mut terminal, &mut guard, &tx, &mut rx).await;
    conn_task.abort();
    log_task.abort();
    drop(guard);
    res
}

async fn run_event_loop(
    storage: &ClientStorage,
    app: &mut AppState,
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    guard: &mut TerminalGuard,
    tx: &mpsc::Sender<BackgroundMsg>,
    rx: &mut mpsc::Receiver<BackgroundMsg>,
) -> Result<(), String> {
    while !app.should_quit {
        while let Ok(msg) = rx.try_recv() {
            apply_background_msg(app, msg);
        }

        terminal
            .draw(|f| render::draw(f, app))
            .map_err(|err| format!("draw TUI frame: {err}"))?;

        if event::poll(Duration::from_millis(125))
            .map_err(|err| format!("poll terminal events: {err}"))?
        {
            match event::read().map_err(|err| format!("read terminal event: {err}"))? {
                Event::Key(key) => {
                    if let Some(effect) = app.handle_key(key) {
                        handle_effect(storage, app, terminal, guard, tx, effect).await?;
                    }
                }
                Event::Mouse(mouse) => {
                    if let Some(effect) = app.handle_mouse(mouse) {
                        handle_effect(storage, app, terminal, guard, tx, effect).await?;
                    }
                }
                Event::Resize(_, _) => {}
                _ => {}
            }
        } else {
            app.tick();
        }
    }
    Ok(())
}

fn apply_background_msg(app: &mut AppState, msg: BackgroundMsg) {
    match msg {
        BackgroundMsg::Snapshot {
            status,
            config,
            state,
        } => {
            if config.capture_mode == CaptureMode::Off {
                app.connections = ConnectionsSnapshot::default();
            }
            app.apply_snapshot(*status, *config, *state);
        }
        BackgroundMsg::Connections(snap) => {
            app.connections = snap;
            app.clamp_selections();
        }
        BackgroundMsg::LogsTail(lines) => {
            app.logs = lines
                .into_iter()
                .map(|l| redact_subscription_tokens(&sbm_ui::safe_text(&l)))
                .collect();
            if app.logs_follow && !app.logs.is_empty() {
                app.logs_index = app.logs.len() - 1;
            }
            app.clamp_selections();
        }
        BackgroundMsg::LiveLogLine(line) => {
            app.push_log_line(line);
            app.clamp_selections();
        }
        BackgroundMsg::ProtocolDelays {
            generation,
            results,
        } => {
            if app.delay_generation != generation {
                return;
            }
            app.probing_delays = false;
            if results.is_empty() {
                app.set_toast(ToastKind::Warn, "No live protocols to probe");
                return;
            }
            for (name, res) in results {
                app.protocol_delays.insert(name, res);
            }
            app.set_toast(ToastKind::Ok, "Protocol latency probe complete");
        }
        BackgroundMsg::IpResult(res) => {
            app.diag_running_label = None;
            match *res {
                Ok(obs) => {
                    app.diag_ip = Some(obs);
                    app.set_toast(ToastKind::Ok, "Exit IP observation complete");
                }
                Err(err) => app.set_toast(ToastKind::Err, err),
            }
        }
        BackgroundMsg::CheckResult(res) => {
            app.diag_running_label = None;
            match res {
                Ok(items) => {
                    let ok_count = items.iter().filter(|i| i.ok).count();
                    let total = items.len();
                    app.diag_checks = items;
                    app.diag_check_index = 0;
                    app.diag_check_scroll = 0;
                    app.set_toast(
                        ToastKind::Ok,
                        format!("Connectivity check complete ({ok_count}/{total} reachable)"),
                    );
                }
                Err(err) => app.set_toast(ToastKind::Err, err),
            }
        }
        BackgroundMsg::SpeedResult(res) => {
            app.diag_running_label = None;
            match *res {
                Ok(sample) => {
                    let msg = sample
                        .mbit_per_second
                        .map(|m| format!("Download speed: {m:.2} Mbps"))
                        .unwrap_or_else(|| "Download speed probe finished".to_string());
                    app.diag_speed = Some(sample);
                    app.set_toast(ToastKind::Ok, msg);
                }
                Err(err) => app.set_toast(ToastKind::Err, err),
            }
        }
        BackgroundMsg::Toast(kind, msg) => app.set_toast(kind, msg),
    }
}

async fn handle_effect(
    storage: &ClientStorage,
    app: &mut AppState,
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    guard: &mut TerminalGuard,
    tx: &mpsc::Sender<BackgroundMsg>,
    effect: AppEffect,
) -> Result<(), String> {
    match effect {
        AppEffect::Quit => {
            app.should_quit = true;
        }
        AppEffect::RefreshAll => {
            spawn_refresh_all(storage.clone(), tx.clone(), true);
        }
        AppEffect::EnableProxy => {
            // Suspend alt-screen cleanly whenever `sudo` may be invoked (Linux TUN teardown OR macOS desktop proxy).
            let needs_sudo = app.config.capture_mode == CaptureMode::Tun
                || (Layout::current_os() == ClientOs::Darwin && app.config.proxy_scopes.desktop);
            if needs_sudo {
                run_suspended_action(storage, app, terminal, guard, |st| {
                    let ctl = build_controller(st)?;
                    ctl.enable_proxy()?;
                    Ok("Switched to Proxy mode".to_string())
                })?;
                spawn_refresh_all(storage.clone(), tx.clone(), false);
            } else {
                let st = storage.clone();
                let tx_c = tx.clone();
                tokio::spawn(async move {
                    let st_bg = st.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        let ctl = build_controller(&st_bg)?;
                        ctl.enable_proxy()
                    })
                    .await;
                    let toast = match res {
                        Ok(Ok(())) => (ToastKind::Ok, "Proxy capture enabled".to_string()),
                        Ok(Err(err)) => (ToastKind::Err, err),
                        Err(err) => (ToastKind::Err, err.to_string()),
                    };
                    let _ = tx_c.send(BackgroundMsg::Toast(toast.0, toast.1)).await;
                    spawn_refresh_all(st, tx_c, false);
                });
            }
        }
        AppEffect::DisableCapture => {
            if Layout::current_os() == ClientOs::Darwin && app.config.proxy_scopes.desktop {
                run_suspended_action(storage, app, terminal, guard, |st| {
                    let ctl = build_controller(st)?;
                    ctl.disable()?;
                    Ok("Capture disabled".to_string())
                })?;
                app.connections = ConnectionsSnapshot::default();
                spawn_refresh_all(storage.clone(), tx.clone(), false);
            } else {
                let st = storage.clone();
                let tx_c = tx.clone();
                tokio::spawn(async move {
                    let st_bg = st.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        let ctl = build_controller(&st_bg)?;
                        ctl.disable()
                    })
                    .await;
                    let toast = match res {
                        Ok(Ok(())) => {
                            let _ = tx_c.try_send(BackgroundMsg::Connections(
                                ConnectionsSnapshot::default(),
                            ));
                            (ToastKind::Ok, "Capture disabled".to_string())
                        }
                        Ok(Err(err)) => (ToastKind::Err, err),
                        Err(err) => (ToastKind::Err, err.to_string()),
                    };
                    let _ = tx_c.send(BackgroundMsg::Toast(toast.0, toast.1)).await;
                    spawn_refresh_all(st, tx_c, false);
                });
            }
        }
        AppEffect::SuspendFor(action) => {
            let outcome = match action {
                PendingAction::EnableTun => {
                    run_suspended_action(storage, app, terminal, guard, |st| {
                        let ctl = build_controller(st)?;
                        let active = ctl.enable_tun()?;
                        Ok(format!(
                            "Linux TUN active ({}, {})",
                            active.interface, active.ipv6_policy
                        ))
                    })
                }
                PendingAction::DisableCapture => {
                    let res = run_suspended_action(storage, app, terminal, guard, |st| {
                        let ctl = build_controller(st)?;
                        ctl.disable()?;
                        Ok("Capture disabled".to_string())
                    });
                    app.connections = ConnectionsSnapshot::default();
                    res
                }
                PendingAction::ToggleDocker(enable) => {
                    run_suspended_action(storage, app, terminal, guard, move |st| {
                        apply_docker_scope(st, enable)?;
                        Ok(format!(
                            "Docker proxy scope {}",
                            if enable { "enabled" } else { "disabled" }
                        ))
                    })
                }
            };
            outcome?;
            spawn_refresh_all(storage.clone(), tx.clone(), false);
        }
        AppEffect::ToggleShell(enable) => {
            let st = storage.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let st_bg = st.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let ctl = build_controller(&st_bg)?;
                    ctl.set_shell_scope(enable)
                })
                .await;
                let toast = match res {
                    Ok(Ok(_)) => (
                        ToastKind::Ok,
                        format!(
                            "Shell scope {}",
                            if enable { "enabled" } else { "disabled" }
                        ),
                    ),
                    Ok(Err(err)) => (ToastKind::Err, err),
                    Err(err) => (ToastKind::Err, err.to_string()),
                };
                let _ = tx_c.send(BackgroundMsg::Toast(toast.0, toast.1)).await;
                spawn_refresh_all(st, tx_c, false);
            });
        }
        AppEffect::ToggleDesktop(enable) => {
            if Layout::current_os() == ClientOs::Darwin {
                run_suspended_action(storage, app, terminal, guard, move |st| {
                    let ctl = build_controller(st)?;
                    ctl.set_desktop_scope(enable)?;
                    Ok(format!(
                        "Desktop scope {}",
                        if enable { "enabled" } else { "disabled" }
                    ))
                })?;
                spawn_refresh_all(storage.clone(), tx.clone(), false);
            } else {
                let st = storage.clone();
                let tx_c = tx.clone();
                tokio::spawn(async move {
                    let st_bg = st.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        let ctl = build_controller(&st_bg)?;
                        ctl.set_desktop_scope(enable)
                    })
                    .await;
                    let toast = match res {
                        Ok(Ok(_)) => (
                            ToastKind::Ok,
                            format!(
                                "Desktop scope {}",
                                if enable { "enabled" } else { "disabled" }
                            ),
                        ),
                        Ok(Err(err)) => (ToastKind::Err, err),
                        Err(err) => (ToastKind::Err, err.to_string()),
                    };
                    let _ = tx_c.send(BackgroundMsg::Toast(toast.0, toast.1)).await;
                    spawn_refresh_all(st, tx_c, false);
                });
            }
        }
        AppEffect::RefreshSubscription => {
            let st = storage.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let toast = match perform_refresh(&st).await {
                    Ok(summary) if summary.tun_reapply_needed => (
                        ToastKind::Warn,
                        "Subscription saved; reapply TUN with sbc mode tun".into(),
                    ),
                    Ok(RefreshSummary {
                        proxy_snapshot: Some(status),
                        ..
                    }) => (ToastKind::Info, format!("Subscription: {}", status.label())),
                    Ok(summary) => {
                        let msg = if summary.updated {
                            format!(
                                "Subscription refreshed ({} rules updated)",
                                summary.updated_rules
                            )
                        } else {
                            "Subscription already up to date".to_string()
                        };
                        (ToastKind::Ok, msg)
                    }
                    Err(err) => (ToastKind::Err, err),
                };
                let _ = tx_c.send(BackgroundMsg::Toast(toast.0, toast.1)).await;
                spawn_refresh_all(st, tx_c, false);
            });
        }
        AppEffect::UpgradeBinaries => {
            let st = storage.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let toast = match perform_upgrade(&st, true).await {
                    Ok(summary) => {
                        let msg = if summary.upgraded {
                            format!(
                                "Upgraded to sbc {} / sing-box {}",
                                summary.sbc_version, summary.sing_box_version
                            )
                        } else {
                            "Binaries already up to date".to_string()
                        };
                        (ToastKind::Ok, msg)
                    }
                    Err(err) => (ToastKind::Err, err),
                };
                let _ = tx_c.send(BackgroundMsg::Toast(toast.0, toast.1)).await;
                spawn_refresh_all(st, tx_c, false);
            });
        }
        AppEffect::SwitchRoute(route) => {
            let st = storage.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let toast = match apply_route_change(&st, route).await {
                    Ok(hot) => (
                        ToastKind::Ok,
                        format!(
                            "Route {} ({})",
                            route.as_str(),
                            if hot { "hot-switched" } else { "saved" }
                        ),
                    ),
                    Err(err) => (ToastKind::Err, err),
                };
                let _ = tx_c.send(BackgroundMsg::Toast(toast.0, toast.1)).await;
                spawn_refresh_all(st, tx_c, false);
            });
        }
        AppEffect::SwitchProtocol(proto) => {
            let st = storage.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let toast = match apply_protocol_change(&st, proto).await {
                    Ok(hot) => (
                        ToastKind::Ok,
                        format!(
                            "Protocol {} ({})",
                            proto.display_name(),
                            if hot { "hot-switched" } else { "saved" }
                        ),
                    ),
                    Err(err) => (ToastKind::Err, err),
                };
                let _ = tx_c.send(BackgroundMsg::Toast(toast.0, toast.1)).await;
                spawn_refresh_all(st, tx_c, false);
            });
        }
        AppEffect::ProbeProtocolDelays => {
            let generation = app.delay_generation;
            let st = storage.clone();
            let tx_c = tx.clone();
            let protos: Vec<_> = app
                .client_state
                .envelope
                .as_ref()
                .and_then(|env| sbm_config::ClientNodes::desktop(env).ok())
                .and_then(|nodes| {
                    let node = nodes.get(app.selected_node_id())?;
                    Some(
                        node.protocols
                            .enabled_protocols()
                            .into_iter()
                            .map(|p| (p.as_str().to_string(), nodes.tag(node, p)))
                            .collect(),
                    )
                })
                .unwrap_or_default();
            tokio::spawn(async move {
                let results = match resolve_clash(&st, true) {
                    Some(clash) => probe_protocol_delays(&clash, &protos).await,
                    None => Vec::new(),
                };
                let _ = tx_c
                    .send(BackgroundMsg::ProtocolDelays {
                        generation,
                        results,
                    })
                    .await;
            });
        }
        AppEffect::RunIpCheck { dual_stack } => {
            let st = storage.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let res = run_ip_observation(&st, dual_stack).await;
                let _ = tx_c.send(BackgroundMsg::IpResult(Box::new(res))).await;
            });
        }
        AppEffect::RunCheckPreset(preset) => {
            let st = storage.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let res = run_check_matrix(&st, preset.targets(), 1).await;
                let _ = tx_c.send(BackgroundMsg::CheckResult(res)).await;
            });
        }
        AppEffect::RunSpeedTest { size_mb } => {
            let st = storage.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let res = run_speed_test(&st, size_mb).await;
                let _ = tx_c.send(BackgroundMsg::SpeedResult(Box::new(res))).await;
            });
        }
        AppEffect::CloseConnection(id) => {
            let st = storage.clone();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let Some(clash) = resolve_live_clash(&st) else {
                    let _ = tx_c
                        .send(BackgroundMsg::Toast(
                            ToastKind::Warn,
                            "sing-box Clash API is offline".to_string(),
                        ))
                        .await;
                    return;
                };
                match clash.close_connection(&id).await {
                    Ok(()) => {
                        let _ = tx_c
                            .send(BackgroundMsg::Toast(
                                ToastKind::Ok,
                                "Connection closed".to_string(),
                            ))
                            .await;
                        if let Ok(conns) = clash.connections().await {
                            let _ = tx_c.try_send(BackgroundMsg::Connections(conns));
                        }
                    }
                    Err(err) => {
                        let _ = tx_c
                            .send(BackgroundMsg::Toast(ToastKind::Err, err.to_string()))
                            .await;
                    }
                }
            });
        }
    }
    Ok(())
}

/// Suspend the Ratatui alternate screen cleanly, run a terminal-owning action (such as `sudo`),
/// and restore the TUI immediately afterward.
fn run_suspended_action<F>(
    storage: &ClientStorage,
    app: &mut AppState,
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    guard: &mut TerminalGuard,
    action: F,
) -> Result<(), String>
where
    F: FnOnce(&ClientStorage) -> Result<String, String>,
{
    guard.suspend()?;
    let res = action(storage);
    guard.resume()?;
    let _ = terminal.clear();

    match res {
        Ok(msg) => app.set_toast(ToastKind::Ok, msg),
        Err(err) => app.set_toast(ToastKind::Err, err),
    }
    Ok(())
}

fn spawn_refresh_all(storage: ClientStorage, tx: mpsc::Sender<BackgroundMsg>, fetch_usage: bool) {
    tokio::spawn(async move {
        if let Ok(status) = collect_status(&storage, fetch_usage).await {
            let config = storage.load_config().unwrap_or_default();
            let state = storage.load_state().unwrap_or_default();
            let _ = tx
                .send(BackgroundMsg::Snapshot {
                    status: Box::new(status),
                    config: Box::new(config),
                    state: Box::new(state),
                })
                .await;
        }
    });
}

fn resolve_live_clash(storage: &ClientStorage) -> Option<ClashClient> {
    resolve_clash(storage, false)
}

fn resolve_clash(storage: &ClientStorage, require_current: bool) -> Option<ClashClient> {
    let cfg = storage.load_config().ok()?;
    let creds = storage.load_credentials().ok()??;
    let state = storage.load_state().ok()?;
    if require_current && !crate::commands::selection::current_snapshot(storage, &cfg, &state) {
        return None;
    }
    clash_client_for_state(&cfg, &creds, &state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_late_probe_cannot_replace_the_next_nodes_delays() {
        let mut app = AppState::new(
            sbm_ui::ThemeChoice::RosePineMain,
            Glyphs::UNICODE,
            ColorPolicy::Enabled,
        );
        app.delay_generation = 2;
        app.probing_delays = true;
        let reply = |generation, ms| BackgroundMsg::ProtocolDelays {
            generation,
            results: vec![("trojan".into(), Ok(ms))],
        };
        apply_background_msg(&mut app, reply(1, 190));
        assert!(app.probing_delays && app.protocol_delays.is_empty());
        apply_background_msg(&mut app, reply(2, 32));
        assert!(!app.probing_delays);
        assert_eq!(app.protocol_delays["trojan"], Ok(32));
    }
}
