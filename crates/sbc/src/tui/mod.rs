//! Event loop for the line selector. Only explicit effects may probe or change traffic.
pub mod app;
pub mod render;
#[cfg(test)]
mod tests;

use crate::commands::{
    CheckTargetResult, IpObservation, LiveFetch, StatusSnapshot, apply_line_change,
    apply_route_change, perform_refresh, perform_upgrade, refresh_usage, run_check_matrix,
    run_ip_observation, run_speed_test, selection::current_snapshot, status_for,
};
use crate::platform::{build_controller, clash_client_for_state};
use app::{AppEffect as E, AppState, Feedback, Page, UpgradeProgress, clean};
use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::{Terminal, backend::CrosstermBackend};
use sbc_core::clash::{ClashClient, ClashLogEntry, ConnectionsSnapshot, PROXY_SELECTOR};
use sbc_core::diagnostic::{CheckPreset, DEFAULT_SPEED_MB, DiagnosticSample};
use sbc_core::paths::Layout;
use sbc_core::portal::{ProgressObserver, TransferEvent};
use sbc_core::storage::{CaptureMode, ClientConfig, ClientState, ClientStorage};
use sbc_core::supervisor::read_log_tail;
use sbm_model::ClientOs;
use sbm_ui::{ColorPolicy, Glyphs};
use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};
use tokio::{
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
};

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
            let _ = execute!(
                stdout,
                crossterm::cursor::Show,
                DisableMouseCapture,
                LeaveAlternateScreen
            );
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

type Sender = mpsc::Sender<(u64, Update)>;
type Outcome = Result<Option<Feedback>, String>;
type ProgressSlot = Option<(u64, UpgradeProgress)>;

fn upgrade_observer(generation: u64, tx: watch::Sender<ProgressSlot>) -> ProgressObserver {
    use TransferEvent as T;
    use UpgradeProgress as P;
    std::sync::Arc::new(move |event| {
        tx.send_if_modified(|slot| {
            let stage = match event {
                T::FetchingSubscription | T::FetchingUsage | T::FetchingManifest => {
                    P::FetchingManifest
                }
                T::Started {
                    resource,
                    total_bytes,
                } => P::Downloading {
                    resource,
                    received: 0,
                    total: total_bytes,
                },
                T::Bytes {
                    bytes_received,
                    total_bytes,
                } => {
                    // Keep the resource from Started without allocating on every chunk.
                    if let Some((
                        seq,
                        P::Downloading {
                            received, total, ..
                        },
                    )) = slot
                        && *seq == generation
                    {
                        *received = bytes_received;
                        *total = total_bytes.or(*total);
                        return true;
                    }
                    return false;
                }
                T::Retry {
                    attempt,
                    max_attempts,
                    reason,
                } => P::Retry {
                    attempt,
                    max_attempts,
                    reason,
                },
                T::Completed => return false,
                T::Verifying => P::Verifying,
                T::Activating => P::Activating,
            };
            *slot = Some((generation, stage));
            true
        });
    })
}

fn sync_progress(app: &mut AppState, rx: &mut watch::Receiver<ProgressSlot>) -> bool {
    if rx.has_changed().unwrap_or(false)
        && let Some((generation, progress)) = &*rx.borrow_and_update()
        && *generation == app.generation
        && app.busy == Some(E::Upgrade)
    {
        app.upgrade_progress = Some(progress.clone());
        return true;
    }
    false
}

#[derive(Clone, PartialEq, Eq)]
struct LivePath {
    line: Option<crate::commands::selection::Line>,
    route: Option<sbm_model::RouteStrategy>,
}

impl LivePath {
    fn capture(app: &AppState) -> Self {
        Self {
            line: app.live().cloned(),
            route: app.status.as_ref().and_then(|s| s.live_route),
        }
    }
}

enum Update {
    Snapshot(Box<(StatusSnapshot, ClientConfig, ClientState)>),
    Unavailable(String),
    Done(Outcome),
    Delay(String, Option<u64>),
    Diagnostic(LivePath, Observation),
}

enum Observation {
    Latency(Option<u64>),
    Ip(Box<IpObservation>),
    Sites(Vec<CheckTargetResult>),
    Speed(Box<DiagnosticSample>),
}

fn receive(app: &mut AppState, generation: u64, msg: Update) {
    if generation != app.generation {
        return;
    }
    match msg {
        Update::Snapshot(data) => {
            let (status, config, state) = *data;
            app.apply_snapshot(status, config, state);
        }
        Update::Unavailable(err) => {
            // An unreadable snapshot cannot vouch for the previous live line.
            app.status = None;
            app.invalidate_confirmation();
            app.upgrade_progress = None;
            app.diag = Default::default();
            app.delays.clear();
            app.nodes.clear();
            app.focus = Default::default();
            app.busy = None;
            app.notify(&err);
        }
        Update::Done(outcome) => {
            app.busy = None;
            app.upgrade_progress = None;
            match outcome {
                Ok(Some(feedback)) => app.show_feedback(feedback),
                Err(e) => app.notify(&e),
                Ok(None) => {}
            }
        }
        Update::Delay(tag, ms) => {
            app.delays.insert(tag, ms);
        }
        Update::Diagnostic(path, result) => {
            if path.line.is_none() || path != LivePath::capture(app) {
                return;
            }
            match result {
                Observation::Latency(ms) => app.diag.latency = ms,
                Observation::Ip(ip) => app.diag.ip = Some(*ip),
                Observation::Sites(items) => app.diag.sites.extend(items),
                Observation::Speed(sample) => app.diag.speed = Some(*sample),
            }
        }
    }
}

async fn snapshot(st: &ClientStorage, fetched: LiveFetch) -> Result<Update, String> {
    let cfg = st.load_config()?;
    let state = st.load_state()?;
    let status = status_for(st, fetched, &cfg, &state).await?;
    Ok(Update::Snapshot(Box::new((status, cfg, state))))
}

// Loading live details is scoped to the page lifetime. Never poll traffic while browsing lines.
enum Live {
    Connections(ConnectionsSnapshot),
    Tail(Vec<String>),
    Entry(String),
}

fn live_worker(st: ClientStorage, page: Page, tx: mpsc::Sender<Live>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let client = resolve_clash(&st, false).ok();
            if page == Page::Connections {
                let snap = match client {
                    Some(c) => c.connections().await.unwrap_or_default(),
                    None => ConnectionsSnapshot::default(),
                };
                if tx.send(Live::Connections(snap)).await.is_err() {
                    return;
                }
            } else {
                if let Ok(tail) = read_log_tail(st.layout(), 200) {
                    let _ = tx.send(Live::Tail(tail)).await;
                }
                if let Some(client) = client
                    && let Ok(mut ws) = client.subscribe_logs("info").await
                {
                    while let Ok(Some(text)) = ws.next_text().await {
                        if let Ok(entry) = serde_json::from_str::<ClashLogEntry>(&text)
                            && tx
                                .send(Live::Entry(format!("[{}] {}", entry.level, entry.payload)))
                                .await
                                .is_err()
                        {
                            return;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(1000)).await;
        }
    })
}

fn update_live(app: &mut AppState, msg: Live) {
    match msg {
        Live::Connections(mut snapshot) => {
            let selected_id = (app.page == Page::Connections)
                .then(|| {
                    app.filtered_connections()
                        .get(app.details_index)
                        .map(|c| c.id.clone())
                })
                .flatten();
            snapshot.connections.truncate(4096);
            app.connections = snapshot;
            if let Some(id) = selected_id
                && let Some(pos) = app.filtered_connections().iter().position(|c| c.id == id)
            {
                app.details_index = pos;
            }
        }
        Live::Tail(tail) => app.logs = tail.iter().map(|line| clean(line)).collect(),
        Live::Entry(line) => {
            if app.logs.len() >= 500 {
                app.logs.remove(0);
                app.details_index = app.details_index.saturating_sub(1);
            }
            app.logs.push(clean(&line));
        }
    }
    app.clamp_details();
}

fn needs_legacy_cache_migration(app: &AppState) -> bool {
    app.status.as_ref().is_some_and(|s| s.installed)
        && app.state.envelope.is_some()
        && app.state.envelope_schema_revision != sbc_core::storage::ENVELOPE_CACHE_REVISION
}

pub async fn run_tui(storage: &ClientStorage) -> Result<(), String> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("`sbc tui` requires an interactive terminal (TTY)".into());
    }
    let mut app = AppState::new(Glyphs::detect(), ColorPolicy::detect());
    app.config = storage.load_config()?;
    let mut guard = TerminalGuard::enter()?;
    let mut terminal =
        Terminal::new(CrosstermBackend::new(io::stdout())).map_err(|e| e.to_string())?;
    terminal.clear().map_err(|e| e.to_string())?;
    let (tx, mut rx) = mpsc::channel(64);
    let (progress, mut progress_rx) = watch::channel(None);
    let mut live: Option<(Page, JoinHandle<()>, mpsc::Receiver<Live>)> = None;
    let mut job: Option<JoinHandle<()>> = None;
    let start = Instant::now();
    let mut refresh = start;
    let mut migrated_cache = false;
    let mut dirty = true;
    loop {
        if live.as_ref().is_some_and(|(page, _, _)| *page != app.page)
            && let Some((_, task, _)) = live.take()
        {
            task.abort();
        }
        if matches!(app.page, Page::Connections | Page::Logs) && live.is_none() {
            let (send, recv) = mpsc::channel(16);
            live = Some((app.page, live_worker(storage.clone(), app.page, send), recv));
        }
        if let Some((_, _, recv)) = &mut live {
            for _ in 0..16 {
                let Ok(msg) = recv.try_recv() else { break };
                update_live(&mut app, msg);
                dirty = true;
            }
        }
        while let Ok((generation, msg)) = rx.try_recv() {
            receive(&mut app, generation, msg);
            dirty = true;
        }
        if !migrated_cache
            && app.busy.is_none()
            && job.as_ref().is_none_or(|j| j.is_finished())
            && needs_legacy_cache_migration(&app)
        {
            migrated_cache = true;
            app.generation += 1;
            app.busy = Some(E::Refresh);
            let generation = app.generation;
            let st = storage.clone();
            let out = tx.clone();
            // Run through the managed foreground `job` pipeline so quit guards, periodic
            // polling pauses, and `FileLock` serialization all apply; swallow offline errors
            // silently so startup never flashes an unrequested error toast.
            job = Some(tokio::spawn(async move {
                if let Ok(result) = perform_refresh(&st).await
                    && let Ok(msg) = snapshot(&st, result.into()).await
                {
                    let _ = out.send((generation, msg)).await;
                }
                let _ = out.send((generation, Update::Done(Ok(None)))).await;
            }));
            dirty = true;
        }
        dirty |= sync_progress(&mut app, &mut progress_rx);
        let frame = start.elapsed().as_millis() as u64 / 100;
        dirty |= app.busy.is_some() && app.frame != frame;
        app.frame = frame;
        if app
            .notice
            .as_ref()
            .is_some_and(|(_, until)| frame >= *until)
        {
            app.notice = None;
            dirty = true;
        }
        if refresh <= Instant::now()
            && app.busy.is_none()
            && job.as_ref().is_none_or(|j| j.is_finished())
        {
            refresh = Instant::now() + Duration::from_secs(5);
            let st = storage.clone();
            let out = tx.clone();
            let generation = app.generation;
            job = Some(tokio::spawn(async move {
                let msg = snapshot(&st, LiveFetch::default())
                    .await
                    .unwrap_or_else(Update::Unavailable);
                let _ = out.send((generation, msg)).await;
            }));
        }
        if dirty {
            terminal
                .draw(|f| render::draw(f, &mut app))
                .map_err(|e| e.to_string())?;
            dirty = false;
        }
        if !event::poll(Duration::from_millis(80)).map_err(|e| e.to_string())? {
            continue;
        }
        dirty = true;
        let action = match event::read().map_err(|e| e.to_string())? {
            Event::Key(key) => app.handle_key(key),
            Event::Mouse(mouse) => {
                app.handle_mouse(mouse);
                None
            }
            _ => None,
        };
        let Some(action) = action else { continue };
        if action == E::Quit {
            // Don't cancel a selector write between Clash and the config commit.
            if matches!(
                app.busy,
                Some(
                    E::Switch(_)
                        | E::Route(_)
                        | E::Refresh
                        | E::Upgrade
                        | E::Capture(_)
                        | E::Shell(_)
                        | E::Desktop(_)
                )
            ) {
                app.show_feedback(Feedback::Message(
                    "正在保存，请稍后再退出",
                    "Wait for the change before quitting",
                ));
                continue;
            }
            break;
        }
        if let Some(task) = job.take() {
            task.abort();
        }
        let generation = app.generation;
        let path = LivePath::capture(&app);
        let dual_stack = app.dual_stack;
        let st = storage.clone();
        let out = tx.clone();
        let tags = if action == E::Probe {
            app.tags()
        } else {
            vec![]
        };
        // The TUI mask cannot protect external TUN/macOS prompts or terminal history.
        let suspended = if needs_terminal(&action, &app.config) {
            guard.suspend()?;
            let outcome = system_action(&st, &action);
            guard.resume()?;
            terminal.clear().map_err(|e| e.to_string())?;
            Some(outcome)
        } else {
            None
        };
        refresh = Instant::now() + Duration::from_secs(5);
        let progress = progress.clone();
        job = Some(tokio::spawn(async move {
            let result = match suspended {
                Some(result) => result,
                None => {
                    run_action(
                        &st,
                        &action,
                        Dispatch {
                            seq: generation,
                            tags,
                            path,
                            dual_stack,
                        },
                        &out,
                        progress,
                    )
                    .await
                }
            };
            let fetched = match &result {
                Ok(Some(Feedback::Refresh(_, _, fetched))) => fetched.clone(),
                _ => refresh_usage(&st, action == E::Status).await,
            };
            let done = match snapshot(&st, fetched).await {
                Ok(snapshot) => {
                    let _ = out.send((generation, snapshot)).await;
                    Update::Done(result)
                }
                // A failed status read must not discard a committed host update.
                Err(e) if matches!(result, Ok(Some(Feedback::Upgrade(_)))) => {
                    let _ = out.send((generation, Update::Unavailable(e))).await;
                    Update::Done(result)
                }
                Err(e) => Update::Unavailable(result.err().unwrap_or(e)),
            };
            let _ = out.send((generation, done)).await;
        }));
    }
    if let Some((_, task, _)) = live {
        task.abort();
    }
    if let Some(task) = job {
        task.abort();
    }
    Ok(())
}

fn needs_terminal(effect: &E, cfg: &ClientConfig) -> bool {
    let mac = Layout::current_os() == ClientOs::Darwin;
    match effect {
        E::Capture(mode) => {
            *mode == CaptureMode::Tun
                || cfg.capture_mode == CaptureMode::Tun
                || (mac && cfg.proxy_scopes.desktop)
        }
        E::Desktop(_) => mac,
        _ => false,
    }
}

fn system_action(st: &ClientStorage, effect: &E) -> Outcome {
    let controller = build_controller(st)?;
    match effect {
        E::Capture(CaptureMode::Proxy) => controller.enable_proxy()?,
        E::Capture(CaptureMode::Off) => controller.disable()?,
        E::Capture(CaptureMode::Tun) => {
            controller.enable_tun()?;
        }
        E::Shell(enable) => {
            controller.set_shell_scope(*enable)?;
        }
        E::Desktop(enable) => {
            controller.set_desktop_scope(*enable)?;
        }
        _ => unreachable!(),
    }
    Ok(None)
}

fn resolve_clash(st: &ClientStorage, current: bool) -> Result<ClashClient, String> {
    let cfg = st.load_config()?;
    let creds = st.load_credentials()?.ok_or("sbc is not installed")?;
    let state = st.load_state()?;
    if (current || cfg.capture_mode == CaptureMode::Proxy) && !current_snapshot(st, &cfg, &state) {
        return Err("Snapshot not applied".into());
    }
    clash_client_for_state(&cfg, &creds, &state).ok_or_else(|| "Proxy is off".into())
}

// Probe every authorized outbound by its own tag, never by selecting it.
async fn probe(client: ClashClient, tags: Vec<String>, seq: u64, tx: &Sender) {
    let mut jobs = JoinSet::new();
    let mut tags = tags.into_iter();
    loop {
        while jobs.len() < 6
            && let Some(tag) = tags.next()
        {
            let client = client.clone();
            jobs.spawn(async move {
                let ms = client
                    .delay(&tag, Duration::from_secs(5))
                    .await
                    .ok()
                    .map(|d| d.as_millis() as u64);
                Update::Delay(tag, ms)
            });
        }
        let Some(result) = jobs.join_next().await else {
            break;
        };
        if let Ok(msg) = result
            && tx.send((seq, msg)).await.is_err()
        {
            break;
        }
    }
}

struct Dispatch {
    seq: u64,
    tags: Vec<String>,
    path: LivePath,
    dual_stack: bool,
}

async fn run_action(
    st: &ClientStorage,
    effect: &E,
    dispatch: Dispatch,
    tx: &Sender,
    progress: watch::Sender<ProgressSlot>,
) -> Outcome {
    let Dispatch {
        seq,
        tags,
        path,
        dual_stack,
    } = dispatch;
    let send = |result| {
        let msg = Update::Diagnostic(path.clone(), result);
        async move {
            let _ = tx.send((seq, msg)).await;
        }
    };
    let switched = |live| {
        if live {
            None
        } else {
            Some(Feedback::Message(
                "设置已保存，尚未立即生效",
                "Saved, not hot-switched",
            ))
        }
    };
    match effect {
        E::Status => {}
        E::Capture(_) | E::Shell(_) | E::Desktop(_) => {
            let st = st.clone();
            let effect = effect.clone();
            return tokio::task::spawn_blocking(move || system_action(&st, &effect))
                .await
                .map_err(|e| e.to_string())?;
        }
        E::Switch(line) => {
            let (_, hot) = apply_line_change(st, Some(&line.node), Some(line.protocol)).await?;
            return Ok(switched(hot));
        }
        E::Route(route) => return Ok(switched(apply_route_change(st, *route).await?)),
        E::Refresh => {
            let result = perform_refresh(st).await?;
            let (zh, en) = if result.rules_not_updated {
                if result.disk_committed {
                    ("订阅已保存，规则未更新", "Saved; kept existing rules")
                } else {
                    (
                        "订阅无变化，规则未更新",
                        "Subscription unchanged; kept existing rules",
                    )
                }
            } else if result.pending_activation_retry || result.activation_error.is_some() {
                ("已保存，请重试启用", "Saved; retry activation")
            } else if result.updated {
                ("订阅已保存", "Subscription saved")
            } else {
                ("订阅已是最新", "Subscription up to date")
            };
            return Ok(Some(Feedback::Refresh(zh, en, result.into())));
        }
        E::Upgrade => {
            let observer = upgrade_observer(seq, progress);
            let report = perform_upgrade(st, Some(observer)).await?;
            return Ok(Some(Feedback::Upgrade(Box::new(report))));
        }
        E::Close(id) => resolve_clash(st, false)?
            .close_connection(id)
            .await
            .map_err(|e| e.to_string())?,
        E::Probe => probe(resolve_clash(st, true)?, tags, seq, tx).await,
        E::Ip(dual) => {
            let _ = resolve_clash(st, true)?;
            send(Observation::Ip(Box::new(
                run_ip_observation(st, *dual).await?,
            )))
            .await
        }
        E::Sites(preset) => {
            let _ = resolve_clash(st, true)?;
            send(Observation::Sites(
                run_check_matrix(st, preset.targets(), 1).await?,
            ))
            .await
        }
        E::Speed => {
            let _ = resolve_clash(st, true)?;
            send(Observation::Speed(Box::new(
                run_speed_test(st, DEFAULT_SPEED_MB).await?,
            )))
            .await
        }
        E::Diagnose => {
            let client = resolve_clash(st, true)?;
            let delay = async {
                let ms = client
                    .delay(PROXY_SELECTOR, Duration::from_secs(5))
                    .await
                    .ok()
                    .map(|d| d.as_millis() as u64);
                send(Observation::Latency(ms)).await;
            };
            let ip = async {
                let result = run_ip_observation(st, dual_stack).await?;
                send(Observation::Ip(Box::new(result))).await;
                Ok::<_, String>(())
            };
            let sites = async {
                let targets = CheckPreset::Global
                    .targets()
                    .into_iter()
                    .filter(|t| matches!(t.id.as_str(), "github" | "google" | "youtube"))
                    .collect();
                send(Observation::Sites(run_check_matrix(st, targets, 1).await?)).await;
                Ok::<_, String>(())
            };
            let ((), ip, sites) = tokio::join!(delay, ip, sites);
            ip?;
            sites?;
        }
        E::Quit => unreachable!(),
    }
    Ok(None)
}
