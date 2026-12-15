//! Pure state machine, navigation, mouse hit-testing, and scroll clamping for the 4-tab `sbc` TUI.

use std::collections::BTreeMap;

use crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::Rect;
use sbc_core::clash::{ClashConnection, ConnectionsSnapshot};
use sbc_core::diagnostic::{CheckPreset, DiagnosticSample};
use sbc_core::storage::{BrutalOverride, CaptureMode, ClientConfig, ClientState};
use sbm_model::{Protocol, ROUTE_STRATEGIES, RouteStrategy, redact_subscription_tokens};
use sbm_ui::{ColorPolicy, Glyphs, Spinner, ThemeChoice, TuiTheme, safe_text};

use crate::commands::{CheckTargetResult, IpObservation, StatusSnapshot};

/// Top-level 4-tab navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Routes,
    Diagnostics,
    Live,
}

impl Tab {
    pub const ALL: [Self; 4] = [Self::Overview, Self::Routes, Self::Diagnostics, Self::Live];

    pub const fn number(self) -> usize {
        match self {
            Self::Overview => 1,
            Self::Routes => 2,
            Self::Diagnostics => 3,
            Self::Live => 4,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Routes => "Routes",
            Self::Diagnostics => "Diagnostics",
            Self::Live => "Live",
        }
    }

    pub const fn full_title(self) -> &'static str {
        match self {
            Self::Overview => "1 Overview",
            Self::Routes => "2 Routes",
            Self::Diagnostics => "3 Diagnostics",
            Self::Live => "4 Live",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Overview => Self::Routes,
            Self::Routes => Self::Diagnostics,
            Self::Diagnostics => Self::Live,
            Self::Live => Self::Overview,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Overview => Self::Live,
            Self::Routes => Self::Overview,
            Self::Diagnostics => Self::Routes,
            Self::Live => Self::Diagnostics,
        }
    }
}

/// Interactive actions listed in Tab 1 (`Overview`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverviewItem {
    CaptureOff,
    CaptureProxy,
    CaptureTun,
    ScopeShell,
    ScopeDesktop,
    ScopeDocker,
    RefreshSubscription,
    UpgradeBinaries,
}

impl OverviewItem {
    pub const ALL: [Self; 8] = [
        Self::CaptureOff,
        Self::CaptureProxy,
        Self::CaptureTun,
        Self::ScopeShell,
        Self::ScopeDesktop,
        Self::ScopeDocker,
        Self::RefreshSubscription,
        Self::UpgradeBinaries,
    ];
}

/// Entry inside Tab 2 (`Routes & Protocols`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteProtoItem {
    Route(RouteStrategy),
    Protocol(Protocol),
}

/// Sub-view inside Tab 4 (`Connections & Logs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveSubView {
    Connections,
    Logs,
}

/// Toast banner severity shown in the bottom notification strip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Ok,
    Warn,
    Err,
}

/// Transient toast notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub kind: ToastKind,
    pub message: String,
    pub ttl_ticks: u16,
}

/// Privileged or terminal-owning action that requires suspending the Ratatui alternate screen
/// (e.g., interactive `sudo` prompts for Linux TUN or Docker daemon restarts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingAction {
    EnableTun,
    DisableCapture,
    ToggleDocker(bool),
}

/// Async background command requested by the pure state machine and executed by `tui/mod.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEffect {
    RefreshAll,
    EnableProxy,
    DisableCapture,
    ToggleShell(bool),
    ToggleDesktop(bool),
    RefreshSubscription,
    UpgradeBinaries,
    SwitchRoute(RouteStrategy),
    SwitchProtocol(Protocol),
    ProbeProtocolDelays,
    RunIpCheck { dual_stack: bool },
    RunCheckPreset(CheckPreset),
    RunSpeedTest { size_mb: u64 },
    CloseConnection(String),
    SuspendFor(PendingAction),
    Quit,
}

/// Deterministic clickable layout map computed by `render` for accurate mouse hit-testing.
#[derive(Debug, Clone, Default)]
pub struct HitMap {
    /// Only tabs that completely fit inside the current viewport width are stored here.
    pub tabs: Vec<(Tab, Rect)>,
    pub master_area: Rect,
    pub inspector_area: Rect,
    pub master_rows: Vec<(usize, Rect)>,
    /// Maximum valid vertical scroll offset for the active inspector pane.
    pub inspector_max_scroll: u16,
}

impl HitMap {
    pub fn tab_at(&self, col: u16, row: u16) -> Option<Tab> {
        self.tabs
            .iter()
            .find(|(_, rect)| rect_contains(*rect, col, row))
            .map(|(tab, _)| *tab)
    }

    pub fn master_row_at(&self, col: u16, row: u16) -> Option<usize> {
        self.master_rows
            .iter()
            .find(|(_, rect)| rect_contains(*rect, col, row))
            .map(|(idx, _)| *idx)
    }
}

pub fn rect_contains(rect: Rect, col: u16, row: u16) -> bool {
    rect.width > 0
        && rect.height > 0
        && col >= rect.x
        && col < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

/// Complete pure UI state for the 4-tab `sbc` TUI.
pub struct AppState {
    pub tab: Tab,
    pub theme: TuiTheme,
    pub glyphs: Glyphs,
    pub color: ColorPolicy,
    pub spinner: Spinner,
    pub hydrating: bool,
    pub show_help: bool,
    pub should_quit: bool,
    pub toast: Option<Toast>,
    pub hit_map: HitMap,

    // Persisted / live snapshot state
    pub status: Option<StatusSnapshot>,
    pub config: ClientConfig,
    pub client_state: ClientState,

    // Tab 1: Overview
    pub overview_index: usize,
    pub overview_inspector_scroll: u16,

    // Tab 2: Routes & Protocols
    pub route_proto_items: Vec<RouteProtoItem>,
    pub route_proto_index: usize,
    pub route_proto_scroll: usize,
    pub route_inspector_scroll: u16,
    pub protocol_delays: BTreeMap<String, Result<u64, String>>,
    pub probing_delays: bool,
    pub(super) delay_generation: u64,

    // Tab 3: Diagnostics
    pub diag_preset: CheckPreset,
    pub diag_dual_stack: bool,
    pub diag_ip: Option<IpObservation>,
    pub diag_checks: Vec<CheckTargetResult>,
    pub diag_check_index: usize,
    pub diag_check_scroll: usize,
    pub diag_speed: Option<DiagnosticSample>,
    pub diag_running_label: Option<String>,
    pub diag_inspector_scroll: u16,

    // Tab 4: Connections & Logs
    pub live_view: LiveSubView,
    pub connections: ConnectionsSnapshot,
    pub conn_index: usize,
    pub conn_scroll: usize,
    pub conn_filter: String,
    pub conn_filtering: bool,
    pub live_inspector_scroll: u16,
    pub logs: Vec<String>,
    pub logs_follow: bool,
    pub logs_index: usize,
    pub logs_scroll: usize,
}

impl AppState {
    pub fn new(theme_choice: ThemeChoice, glyphs: Glyphs, color: ColorPolicy) -> Self {
        let mut state = Self {
            tab: Tab::Overview,
            theme: TuiTheme::for_choice(theme_choice),
            glyphs,
            color,
            spinner: Spinner::new(false),
            hydrating: true,
            show_help: false,
            should_quit: false,
            toast: None,
            hit_map: HitMap::default(),
            status: None,
            config: ClientConfig::default(),
            client_state: ClientState::default(),
            overview_index: 0,
            overview_inspector_scroll: 0,
            route_proto_items: Vec::new(),
            route_proto_index: 0,
            route_proto_scroll: 0,
            route_inspector_scroll: 0,
            protocol_delays: BTreeMap::new(),
            probing_delays: false,
            delay_generation: 0,
            diag_preset: CheckPreset::Default,
            diag_dual_stack: false,
            diag_ip: None,
            diag_checks: Vec::new(),
            diag_check_index: 0,
            diag_check_scroll: 0,
            diag_speed: None,
            diag_running_label: None,
            diag_inspector_scroll: 0,
            live_view: LiveSubView::Connections,
            connections: ConnectionsSnapshot::default(),
            conn_index: 0,
            conn_scroll: 0,
            conn_filter: String::new(),
            conn_filtering: false,
            live_inspector_scroll: 0,
            logs: Vec::new(),
            logs_follow: true,
            logs_index: 0,
            logs_scroll: 0,
        };
        state.rebuild_route_proto_items();
        state
    }

    pub fn set_toast(&mut self, kind: ToastKind, message: impl Into<String>) {
        self.toast = Some(Toast {
            kind,
            message: safe_text(&message.into()),
            ttl_ticks: 40, // ~5 seconds at 125 ms ticks
        });
    }

    pub fn tick(&mut self) {
        self.spinner.advance();
        if let Some(ref mut toast) = self.toast {
            if toast.ttl_ticks <= 1 {
                self.toast = None;
            } else {
                toast.ttl_ticks -= 1;
            }
        }
    }

    pub fn apply_snapshot(
        &mut self,
        status: StatusSnapshot,
        config: ClientConfig,
        client_state: ClientState,
    ) {
        self.hydrating = false;
        if self.selected_node_id() != status.lines.current().map(|l| l.node.as_str())
            || self.client_state.envelope != client_state.envelope
            || self.config.capture_mode != config.capture_mode
            || self.client_state.active_tun != client_state.active_tun
        {
            self.delay_generation += 1;
            self.probing_delays = false;
            self.protocol_delays.clear();
        }
        self.status = Some(status);
        self.config = config;
        self.client_state = client_state;
        self.rebuild_route_proto_items();
    }

    pub fn rebuild_route_proto_items(&mut self) {
        let mut items: Vec<RouteProtoItem> = ROUTE_STRATEGIES
            .iter()
            .copied()
            .map(RouteProtoItem::Route)
            .collect();
        let protos = crate::commands::available_protocols_from_state(
            &self.client_state,
            self.selected_node_id(),
        );
        for p in protos {
            items.push(RouteProtoItem::Protocol(p));
        }
        self.route_proto_items = items;
        self.clamp_selections();
    }

    pub fn filtered_connections(&self) -> Vec<&ClashConnection> {
        let needle = self.conn_filter.trim().to_ascii_lowercase();
        self.connections
            .connections
            .iter()
            .filter(|c| {
                if needle.is_empty() {
                    return true;
                }
                c.metadata.host.to_ascii_lowercase().contains(&needle)
                    || c.metadata
                        .destination_ip
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || c.rule.to_ascii_lowercase().contains(&needle)
                    || c.rule_payload.to_ascii_lowercase().contains(&needle)
                    || c.chains
                        .iter()
                        .any(|ch| ch.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    pub fn push_log_line(&mut self, line: String) {
        const MAX_LOG_RING: usize = 500;
        let clean = redact_subscription_tokens(&safe_text(&line));
        if clean.is_empty() {
            return;
        }
        self.logs.push(clean);
        if self.logs.len() > MAX_LOG_RING {
            let overflow = self.logs.len() - MAX_LOG_RING;
            self.logs.drain(0..overflow);
            self.logs_scroll = self.logs_scroll.saturating_sub(overflow);
            self.logs_index = self.logs_index.saturating_sub(overflow);
        }
        if self.logs_follow && !self.logs.is_empty() {
            self.logs_index = self.logs.len() - 1;
        }
    }

    pub fn active_capture_mode(&self) -> CaptureMode {
        self.config.capture_mode
    }

    pub fn active_route_str(&self) -> &str {
        self.status
            .as_ref()
            .map(|s| s.route.as_str())
            .unwrap_or_else(|| self.config.active_route.as_str())
    }

    pub fn selected_node_id(&self) -> Option<&str> {
        self.status
            .as_ref()
            .and_then(|s| s.lines.current())
            .map(|line| line.node.as_str())
            .or_else(|| self.client_state.selection(&self.config).0)
    }

    pub fn active_protocol_str(&self) -> Option<&str> {
        self.status.as_ref().and_then(|s| s.protocol.as_deref())
    }

    pub fn brutal_override(&self) -> Option<BrutalOverride> {
        self.config.brutal_override
    }

    pub fn clamp_selections(&mut self) {
        self.overview_index = self
            .overview_index
            .min(OverviewItem::ALL.len().saturating_sub(1));
        if self.route_proto_items.is_empty() {
            self.route_proto_index = 0;
            self.route_proto_scroll = 0;
        } else {
            let max = self.route_proto_items.len() - 1;
            self.route_proto_index = self.route_proto_index.min(max);
            self.route_proto_scroll = self.route_proto_scroll.min(max);
        }
        if self.diag_checks.is_empty() {
            self.diag_check_index = 0;
            self.diag_check_scroll = 0;
        } else {
            let max = self.diag_checks.len() - 1;
            self.diag_check_index = self.diag_check_index.min(max);
            self.diag_check_scroll = self.diag_check_scroll.min(max);
        }
        let filtered_len = self.filtered_connections().len();
        if filtered_len == 0 {
            self.conn_index = 0;
            self.conn_scroll = 0;
        } else {
            let max = filtered_len - 1;
            self.conn_index = self.conn_index.min(max);
            self.conn_scroll = self.conn_scroll.min(max);
        }
        if self.logs.is_empty() {
            self.logs_index = 0;
            self.logs_scroll = 0;
        } else {
            let max = self.logs.len() - 1;
            self.logs_index = self.logs_index.min(max);
            self.logs_scroll = self.logs_scroll.min(max);
        }
    }

    /// Handle one keyboard event and return any resulting async effect.
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<AppEffect> {
        // Ignore Windows key-release events; permit key-repeat only for scrolling/navigation/editing.
        match key.kind {
            KeyEventKind::Release => return None,
            KeyEventKind::Repeat => {
                let repeat_allowed = matches!(
                    key.code,
                    KeyCode::Down
                        | KeyCode::Up
                        | KeyCode::PageDown
                        | KeyCode::PageUp
                        | KeyCode::Backspace
                        | KeyCode::Char('j' | 'k' | 'J' | 'K')
                );
                if !repeat_allowed {
                    return None;
                }
            }
            KeyEventKind::Press => {}
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return Some(AppEffect::Quit);
        }

        if self.show_help {
            match key.code {
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Enter | KeyCode::Char('q') => {
                    self.show_help = false;
                }
                _ => {}
            }
            return None;
        }

        // Filter input mode inside Tab 4 Connections.
        if self.tab == Tab::Live
            && self.live_view == LiveSubView::Connections
            && self.conn_filtering
        {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.conn_filtering = false;
                }
                KeyCode::Backspace => {
                    self.conn_filter.pop();
                    self.clamp_selections();
                }
                KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.conn_filter.push(ch);
                    self.clamp_selections();
                }
                _ => {}
            }
            return None;
        }

        // Global navigation & actions.
        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                return Some(AppEffect::Quit);
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                return None;
            }
            KeyCode::Char('1') => {
                self.tab = Tab::Overview;
                return None;
            }
            KeyCode::Char('2') => {
                self.tab = Tab::Routes;
                return None;
            }
            KeyCode::Char('3') => {
                self.tab = Tab::Diagnostics;
                return None;
            }
            KeyCode::Char('4') => {
                self.tab = Tab::Live;
                return None;
            }
            KeyCode::Tab => {
                self.tab = self.tab.next();
                return None;
            }
            KeyCode::BackTab => {
                self.tab = self.tab.prev();
                return None;
            }
            KeyCode::Char('r') => {
                self.set_toast(ToastKind::Info, "Refreshing status...");
                return Some(AppEffect::RefreshAll);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(1);
                return None;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(-1);
                return None;
            }
            KeyCode::PageDown | KeyCode::Char('J') => {
                self.scroll_inspector(3);
                return None;
            }
            KeyCode::PageUp | KeyCode::Char('K') => {
                self.scroll_inspector(-3);
                return None;
            }
            _ => {}
        }

        // Tab-specific shortcuts.
        match self.tab {
            Tab::Overview => self.handle_overview_key(key.code),
            Tab::Routes => self.handle_routes_key(key.code),
            Tab::Diagnostics => self.handle_diagnostics_key(key.code),
            Tab::Live => self.handle_live_key(key.code),
        }
    }

    fn handle_overview_key(&mut self, code: KeyCode) -> Option<AppEffect> {
        if code != KeyCode::Enter && code != KeyCode::Char(' ') {
            return None;
        }
        let item = OverviewItem::ALL[self.overview_index];
        match item {
            OverviewItem::CaptureOff => {
                if self.config.capture_mode == CaptureMode::Tun {
                    Some(AppEffect::SuspendFor(PendingAction::DisableCapture))
                } else {
                    self.set_toast(ToastKind::Info, "Disabling capture...");
                    Some(AppEffect::DisableCapture)
                }
            }
            OverviewItem::CaptureProxy => {
                self.set_toast(ToastKind::Info, "Enabling Proxy capture...");
                Some(AppEffect::EnableProxy)
            }
            OverviewItem::CaptureTun => Some(AppEffect::SuspendFor(PendingAction::EnableTun)),
            OverviewItem::ScopeShell => {
                let next = !self.config.proxy_scopes.shell;
                Some(AppEffect::ToggleShell(next))
            }
            OverviewItem::ScopeDesktop => {
                let next = !self.config.proxy_scopes.desktop;
                Some(AppEffect::ToggleDesktop(next))
            }
            OverviewItem::ScopeDocker => {
                let next = !self.config.proxy_scopes.docker;
                Some(AppEffect::SuspendFor(PendingAction::ToggleDocker(next)))
            }
            OverviewItem::RefreshSubscription => {
                self.set_toast(ToastKind::Info, "Refreshing subscription...");
                Some(AppEffect::RefreshSubscription)
            }
            OverviewItem::UpgradeBinaries => {
                self.set_toast(ToastKind::Info, "Checking verified upgrade manifest...");
                Some(AppEffect::UpgradeBinaries)
            }
        }
    }

    fn handle_routes_key(&mut self, code: KeyCode) -> Option<AppEffect> {
        match code {
            KeyCode::Char('p') if !self.probing_delays => {
                if self
                    .status
                    .as_ref()
                    .is_some_and(|s| s.lines.tun_reapply_needed)
                {
                    self.set_toast(
                        ToastKind::Warn,
                        "Reapply the TUN snapshot before testing these lines",
                    );
                    return None;
                }
                self.delay_generation += 1;
                self.probing_delays = true;
                self.set_toast(ToastKind::Info, "Probing protocol delays...");
                Some(AppEffect::ProbeProtocolDelays)
            }
            KeyCode::Enter => match self.route_proto_items.get(self.route_proto_index).cloned() {
                Some(RouteProtoItem::Route(route)) => {
                    self.set_toast(
                        ToastKind::Info,
                        format!("Switching route to {}...", route.as_str()),
                    );
                    Some(AppEffect::SwitchRoute(route))
                }
                Some(RouteProtoItem::Protocol(proto)) => {
                    self.set_toast(
                        ToastKind::Info,
                        format!("Switching protocol to {}...", proto.display_name()),
                    );
                    Some(AppEffect::SwitchProtocol(proto))
                }
                None => None,
            },
            _ => None,
        }
    }

    fn handle_diagnostics_key(&mut self, code: KeyCode) -> Option<AppEffect> {
        match code {
            KeyCode::Char('i') => {
                self.diag_running_label = Some("Observing exit IP...".to_string());
                Some(AppEffect::RunIpCheck {
                    dual_stack: self.diag_dual_stack,
                })
            }
            KeyCode::Char('v') => {
                self.diag_dual_stack = !self.diag_dual_stack;
                self.set_toast(
                    ToastKind::Info,
                    format!(
                        "Dual-stack IPv6 probe: {}",
                        if self.diag_dual_stack { "on" } else { "off" }
                    ),
                );
                None
            }
            KeyCode::Char('m') => {
                self.diag_preset = next_check_preset(self.diag_preset);
                self.set_toast(
                    ToastKind::Info,
                    format!("Preset selected: {}", preset_label(self.diag_preset)),
                );
                None
            }
            KeyCode::Char('c') => {
                self.diag_running_label = Some(format!(
                    "Running {} connectivity matrix...",
                    preset_label(self.diag_preset)
                ));
                Some(AppEffect::RunCheckPreset(self.diag_preset))
            }
            KeyCode::Char('s') => {
                self.diag_running_label = Some("Running 20 MB download speed test...".to_string());
                Some(AppEffect::RunSpeedTest {
                    size_mb: sbc_core::diagnostic::DEFAULT_SPEED_MB,
                })
            }
            _ => None,
        }
    }

    fn handle_live_key(&mut self, code: KeyCode) -> Option<AppEffect> {
        match code {
            KeyCode::Char('t') | KeyCode::Char(' ') => {
                self.live_view = match self.live_view {
                    LiveSubView::Connections => LiveSubView::Logs,
                    LiveSubView::Logs => LiveSubView::Connections,
                };
                self.live_inspector_scroll = 0;
                None
            }
            KeyCode::Char('/') if self.live_view == LiveSubView::Connections => {
                self.conn_filtering = true;
                None
            }
            KeyCode::Esc
                if self.live_view == LiveSubView::Connections && !self.conn_filter.is_empty() =>
            {
                self.conn_filter.clear();
                self.clamp_selections();
                None
            }
            KeyCode::Char('x') if self.live_view == LiveSubView::Connections => {
                let id = self
                    .filtered_connections()
                    .get(self.conn_index)
                    .map(|c| c.id.clone());
                if let Some(conn_id) = id {
                    self.set_toast(ToastKind::Info, "Closing connection...");
                    return Some(AppEffect::CloseConnection(conn_id));
                }
                None
            }
            KeyCode::Char('f') if self.live_view == LiveSubView::Logs => {
                self.logs_follow = !self.logs_follow;
                if self.logs_follow && !self.logs.is_empty() {
                    self.logs_index = self.logs.len() - 1;
                }
                self.set_toast(
                    ToastKind::Info,
                    if self.logs_follow {
                        "Log tail: following"
                    } else {
                        "Log tail: paused"
                    },
                );
                None
            }
            _ => None,
        }
    }

    /// Handle mouse click hit-testing (only clickable for tabs fitting viewport width) and wheel scroll.
    pub fn handle_mouse(&mut self, mouse: MouseEvent) -> Option<AppEffect> {
        if self.show_help {
            if matches!(mouse.kind, MouseEventKind::Down(MouseButton::Left)) {
                self.show_help = false;
            }
            return None;
        }
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some(tab) = self.hit_map.tab_at(mouse.column, mouse.row) {
                    self.tab = tab;
                    return None;
                }
                if let Some(row_idx) = self.hit_map.master_row_at(mouse.column, mouse.row) {
                    self.select_master_row(row_idx);
                }
                None
            }
            MouseEventKind::ScrollDown => {
                if rect_contains(self.hit_map.inspector_area, mouse.column, mouse.row) {
                    self.scroll_inspector(2);
                } else {
                    self.move_selection(1);
                }
                None
            }
            MouseEventKind::ScrollUp => {
                if rect_contains(self.hit_map.inspector_area, mouse.column, mouse.row) {
                    self.scroll_inspector(-2);
                } else {
                    self.move_selection(-1);
                }
                None
            }
            _ => None,
        }
    }

    fn select_master_row(&mut self, idx: usize) {
        match self.tab {
            Tab::Overview => {
                self.overview_index = idx.min(OverviewItem::ALL.len().saturating_sub(1));
                self.overview_inspector_scroll = 0;
            }
            Tab::Routes => {
                if !self.route_proto_items.is_empty() {
                    self.route_proto_index = idx.min(self.route_proto_items.len() - 1);
                    self.route_inspector_scroll = 0;
                }
            }
            Tab::Diagnostics => {
                if !self.diag_checks.is_empty() {
                    self.diag_check_index = idx.min(self.diag_checks.len() - 1);
                    self.diag_inspector_scroll = 0;
                }
            }
            Tab::Live => match self.live_view {
                LiveSubView::Connections => {
                    let len = self.filtered_connections().len();
                    if len > 0 {
                        self.conn_index = idx.min(len - 1);
                        self.live_inspector_scroll = 0;
                    }
                }
                LiveSubView::Logs => {
                    if !self.logs.is_empty() {
                        self.logs_index = idx.min(self.logs.len() - 1);
                        self.logs_follow = false;
                        self.live_inspector_scroll = 0;
                    }
                }
            },
        }
    }

    pub fn move_selection(&mut self, delta: isize) {
        let step = |cur: usize, len: usize| -> usize {
            if len == 0 {
                return 0;
            }
            if delta >= 0 {
                cur.saturating_add(delta as usize).min(len - 1)
            } else {
                cur.saturating_sub(delta.unsigned_abs())
            }
        };
        match self.tab {
            Tab::Overview => {
                self.overview_index = step(self.overview_index, OverviewItem::ALL.len());
                self.overview_inspector_scroll = 0;
            }
            Tab::Routes => {
                self.route_proto_index = step(self.route_proto_index, self.route_proto_items.len());
                self.route_inspector_scroll = 0;
            }
            Tab::Diagnostics => {
                self.diag_check_index = step(self.diag_check_index, self.diag_checks.len());
                self.diag_inspector_scroll = 0;
            }
            Tab::Live => match self.live_view {
                LiveSubView::Connections => {
                    let len = self.filtered_connections().len();
                    self.conn_index = step(self.conn_index, len);
                    self.live_inspector_scroll = 0;
                }
                LiveSubView::Logs => {
                    let prev = self.logs_index;
                    self.logs_index = step(self.logs_index, self.logs.len());
                    if self.logs_index != prev && self.logs_index + 1 < self.logs.len() {
                        self.logs_follow = false;
                    }
                    self.live_inspector_scroll = 0;
                }
            },
        }
    }

    pub fn scroll_inspector(&mut self, delta: i16) {
        let max_scroll = self.hit_map.inspector_max_scroll;
        let slot = match self.tab {
            Tab::Overview => &mut self.overview_inspector_scroll,
            Tab::Routes => &mut self.route_inspector_scroll,
            Tab::Diagnostics => &mut self.diag_inspector_scroll,
            Tab::Live => &mut self.live_inspector_scroll,
        };
        if delta >= 0 {
            *slot = slot.saturating_add(delta as u16).min(max_scroll);
        } else {
            *slot = slot.saturating_sub(delta.unsigned_abs()).min(max_scroll);
        }
    }
}

pub fn next_check_preset(current: CheckPreset) -> CheckPreset {
    match current {
        CheckPreset::Default => CheckPreset::China,
        CheckPreset::China => CheckPreset::Global,
        CheckPreset::Global => CheckPreset::Ai,
        CheckPreset::Ai => CheckPreset::All,
        CheckPreset::All => CheckPreset::Default,
    }
}

pub const fn preset_label(preset: CheckPreset) -> &'static str {
    match preset {
        CheckPreset::Default => "default",
        CheckPreset::China => "china",
        CheckPreset::Global => "global",
        CheckPreset::Ai => "ai",
        CheckPreset::All => "all",
    }
}
