//! Pure input and snapshot state. The browsing cursor is never a network target.
use crate::commands::{CheckTargetResult, IpObservation, StatusSnapshot, selection::Line};
use crossterm::event::{
    KeyCode as Key, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use sbc_core::clash::{ClashConnection, ConnectionsSnapshot};
use sbc_core::diagnostic::{CheckPreset, DiagnosticSample};
use sbc_core::notify::upgrade_components;
use sbc_core::storage::{CaptureMode, ClientConfig, ClientState, PendingUpgrade, UpgradeMode};
use sbc_core::update::UpgradeNotice;
use sbm_config::ClientNodes;
use sbm_model::{Protocol, ROUTE_STRATEGIES, RouteStrategy, redact_subscription_tokens};
use sbm_ui::{
    ColorPolicy, Glyphs, safe_text,
    tui::{ListArea, Ui},
};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Page {
    #[default]
    Home,
    Connections,
    Logs,
    Diagnostics,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Popup {
    Menu,
    Route,
    Mode,
    Subscription,
    Scopes,
    ConfirmUpgrade,
    Help,
}

impl Popup {
    pub fn count(self) -> usize {
        match self {
            Self::Menu => 6,
            Self::Route => ROUTE_STRATEGIES.len(),
            Self::Mode => {
                if cfg!(target_os = "linux") {
                    2
                } else {
                    1
                }
            }
            Self::Subscription | Self::ConfirmUpgrade | Self::Scopes => 2,
            Self::Help => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEffect {
    Quit,
    Status,
    Capture(CaptureMode),
    Shell(bool),
    Desktop(bool),
    Refresh,
    Upgrade,
    Route(RouteStrategy),
    Switch(Line),
    Probe,
    Diagnose,
    Sites(CheckPreset),
    Ip(bool),
    Speed,
    Close(String),
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Focus {
    pub node: usize,
    pub protocol: Option<usize>,
}

/// No endpoints or secrets in display rows. Use the same policy and tags as synthesis.
pub struct Node {
    pub id: String,
    pub name: String,
    pub note: Option<String>,
    pub protocols: Vec<(Protocol, String)>,
    pub tls: bool,
}

#[derive(Default)]
pub struct Diagnostics {
    pub ip: Option<IpObservation>,
    pub latency: Option<u64>,
    pub sites: Vec<CheckTargetResult>,
    pub speed: Option<DiagnosticSample>,
    pub visible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeProgress {
    FetchingManifest,
    Downloading {
        resource: String,
        received: u64,
        total: Option<u64>,
    },
    Retry {
        attempt: usize,
        max_attempts: usize,
        reason: String,
    },
    Verifying,
    Activating,
}

pub enum Feedback {
    Text(String),
    Message(&'static str, &'static str),
    Refresh(&'static str, &'static str, crate::commands::LiveFetch),
    Upgrade(Box<sbc_core::update::UpdateReport>),
}

#[derive(PartialEq, Eq)]
struct UpgradeConfirmContext {
    link_id: Option<String>,
    pending_upgrade: Option<PendingUpgrade>,
    installed_sbc_version: Option<String>,
    installed_sing_box_version: Option<String>,
    capture_mode: CaptureMode,
    tun_active: bool,
    pending_activation_retry: bool,
}

impl UpgradeConfirmContext {
    fn capture(state: &ClientState, config: &ClientConfig, status: &StatusSnapshot) -> Self {
        Self {
            link_id: state.link_id.clone(),
            pending_upgrade: state.pending_upgrade.clone(),
            installed_sbc_version: state.installed_sbc_version.clone(),
            installed_sing_box_version: state.installed_sing_box_version.clone(),
            capture_mode: config.capture_mode,
            tun_active: status.tun_active,
            pending_activation_retry: state.pending_activation_retry,
        }
    }
}

pub struct AppState {
    pub privacy_mask: bool,
    pub reopen_required: bool,
    pub upgrade_progress: Option<UpgradeProgress>,
    confirm_upgrade_context: Option<UpgradeConfirmContext>,
    pub ui: Ui,
    pub page: Page,
    pub popup: Option<Popup>,
    pub choice: usize,
    pub focus: Focus,
    pub list: ListArea,
    pub nodes: Vec<Node>,
    pub config: ClientConfig,
    pub state: ClientState,
    pub status: Option<StatusSnapshot>,
    pub busy: Option<AppEffect>,
    pub generation: u64,
    pub frame: u64,
    pub notice: Option<(Feedback, u64)>,
    pub delays: BTreeMap<String, Option<u64>>,
    pub diag: Diagnostics,
    pub preset: CheckPreset,
    pub dual_stack: bool,
    pub details_index: usize,
    pub connections: ConnectionsSnapshot,
    pub conn_filter: String,
    pub conn_filtering: bool,
    pub logs: Vec<String>,
    pub logs_follow: bool,
}

pub fn clean(text: &str) -> String {
    redact_subscription_tokens(&safe_text(text))
}

impl AppState {
    pub fn new(glyphs: Glyphs, color: ColorPolicy) -> Self {
        Self {
            ui: Ui {
                zh: true,
                color: color == ColorPolicy::Enabled,
                glyphs,
            },
            page: Page::Home,
            popup: None,
            privacy_mask: false,
            reopen_required: false,
            upgrade_progress: None,
            confirm_upgrade_context: None,
            choice: 0,
            focus: Focus::default(),
            list: ListArea::default(),
            nodes: Vec::new(),
            config: ClientConfig::default(),
            state: ClientState::default(),
            status: None,
            busy: None,
            generation: 0,
            frame: 0,
            notice: None,
            delays: BTreeMap::new(),
            diag: Diagnostics::default(),
            preset: CheckPreset::Default,
            dual_stack: false,
            details_index: 0,
            connections: ConnectionsSnapshot::default(),
            conn_filter: String::new(),
            conn_filtering: false,
            logs: vec![],
            logs_follow: true,
        }
    }

    pub fn t(&self, zh: &'static str, en: &'static str) -> &'static str {
        self.ui.t(zh, en)
    }

    /// Keep transient feedback separate from persistent snapshot warnings.
    pub fn notify(&mut self, message: &str) {
        self.show_feedback(Feedback::Text(clean(message)));
    }

    pub fn show_feedback(&mut self, feedback: Feedback) {
        if let Feedback::Upgrade(report) = &feedback {
            self.reopen_required |= report.sbc_updated;
        }
        self.notice = Some((feedback, self.frame + 45));
    }

    pub fn needs_reopen(&self) -> bool {
        self.reopen_required
            || self.status.as_ref().is_some_and(|s| {
                s.installed_sbc_version.as_deref().is_some_and(|installed| {
                    sbc_core::model::compare_semver(installed, &s.sbc_version)
                        .is_ok_and(|o| o.is_gt())
                })
            })
    }

    pub fn visible_pending_upgrade(&self) -> Option<&PendingUpgrade> {
        if self.config.schedules.upgrade_mode == UpgradeMode::Off || self.needs_reopen() {
            return None;
        }
        let pending = self.status.as_ref()?.pending_upgrade.as_ref()?;
        upgrade_components(&UpgradeNotice::from(pending))
            .next()
            .map(|_| pending)
    }

    pub fn invalidate_confirmation(&mut self) {
        if self.popup == Some(Popup::ConfirmUpgrade) {
            self.choice = 0;
            self.confirm_upgrade_context = None;
        }
    }

    pub fn enabled(&self) -> bool {
        self.config.capture_mode != CaptureMode::Off
    }

    pub fn live(&self) -> Option<&Line> {
        self.status
            .as_ref()
            .filter(|s| self.enabled() && s.core_ready)?
            .lines
            .live_line
            .as_ref()
    }

    pub fn current(&self) -> Option<&Line> {
        if self.enabled() {
            self.live()
        } else {
            self.status.as_ref()?.lines.saved_line.as_ref()
        }
    }

    pub fn route(&self) -> RouteStrategy {
        self.status
            .as_ref()
            .and_then(|s| s.live_route)
            .unwrap_or(self.config.active_route)
    }

    pub fn apply_snapshot(
        &mut self,
        status: StatusSnapshot,
        config: ClientConfig,
        state: ClientState,
    ) {
        if self.popup == Some(Popup::ConfirmUpgrade) {
            let context = UpgradeConfirmContext::capture(&state, &config, &status);
            if self.confirm_upgrade_context.as_ref() != Some(&context) {
                self.choice = 0;
                self.confirm_upgrade_context = Some(context);
            }
        }
        let rebuild = self.state.envelope != state.envelope;
        // The old snapshot is about to be replaced. Normalize only presentation
        // fields there, so future operational fields still participate in equality.
        if rebuild && let (Some(old), Some(new)) = (&mut self.state.envelope, &state.envelope) {
            for (before, after) in old.nodes.iter_mut().zip(&new.nodes) {
                before.note.clone_from(&after.note);
            }
        }
        let changed = self.state.envelope != state.envelope
            || self.state.rule_role_digests != state.rule_role_digests
            || self.config.capture_mode != config.capture_mode
            || self.state.active_tun != state.active_tun;
        // Retain the browsing target by stable identity, never by row number.
        let previous = self.nodes.get(self.focus.node).map(|n| {
            (
                &n.id,
                self.focus
                    .protocol
                    .and_then(|p| n.protocols.get(p))
                    .map(|p| p.0),
            )
        });
        if changed
            || self.live() != status.lines.live_line.as_ref()
            || self
                .status
                .as_ref()
                .is_some_and(|s| s.live_route != status.live_route)
        {
            self.diag = Diagnostics::default();
        }
        if changed || (self.live().is_some() && status.lines.live_line.is_none()) {
            self.delays.clear();
            self.connections = ConnectionsSnapshot::default();
        }
        if !changed && !rebuild && self.status.is_some() {
            self.status = Some(status);
            self.config = config;
            self.state = state;
            self.clamp_details();
            return;
        }
        let nodes = state
            .envelope
            .as_ref()
            .and_then(|e| ClientNodes::desktop(e).ok());
        let choices: Vec<_> = nodes
            .as_ref()
            .map(|set| {
                set.nodes
                    .iter()
                    .map(|node| {
                        let name = crate::commands::selection::node_table_label(node, &set.nodes);
                        Node {
                            id: node.id.clone(),
                            name,
                            note: node
                                .note
                                .as_deref()
                                .map(safe_text)
                                .filter(|s| !s.is_empty()),
                            protocols: node
                                .protocols
                                .enabled_protocols()
                                .into_iter()
                                .map(|p| (p, set.tag(node, p)))
                                .collect(),
                            tls: node.tls.enabled,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let retained =
            previous.and_then(|(id, p)| choices.iter().position(|n| &n.id == id).map(|i| (i, p)));
        let active = status.lines.current();
        let (node, protocol) = retained.unwrap_or_else(|| {
            (
                active
                    .and_then(|l| choices.iter().position(|n| n.id == l.node))
                    .unwrap_or(0),
                if choices.len() == 1 {
                    active.map(|l| l.protocol)
                } else {
                    None
                },
            )
        });
        let protocol = choices.get(node).and_then(|n| {
            protocol
                .and_then(|p| n.protocols.iter().position(|(v, _)| *v == p))
                .or_else(|| (choices.len() == 1).then_some(0))
        });
        self.focus = Focus { node, protocol };
        self.nodes = choices;
        self.status = Some(status);
        self.config = config;
        self.state = state;
        self.clamp_details();
    }

    pub fn rows(&self) -> Vec<Focus> {
        let mut rows = vec![];
        for (node, choice) in self.nodes.iter().enumerate() {
            if self.nodes.len() > 1 {
                rows.push(Focus {
                    node,
                    protocol: None,
                });
            }
            if self.focus.node == node && self.focus.protocol.is_some() {
                rows.extend((0..choice.protocols.len()).map(|p| Focus {
                    node,
                    protocol: Some(p),
                }));
            }
        }
        rows
    }

    pub fn focused_line(&self) -> Option<Line> {
        let n = self.nodes.get(self.focus.node)?;
        Some(Line {
            node: n.id.clone(),
            protocol: n.protocols.get(self.focus.protocol?)?.0,
        })
    }

    pub fn tags(&self) -> Vec<String> {
        self.nodes
            .iter()
            .flat_map(|n| n.protocols.iter().map(|(_, tag)| tag.clone()))
            .collect()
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

    pub fn clamp_details(&mut self) {
        let count = match self.page {
            Page::Home => return,
            Page::Connections => self.filtered_connections().len(),
            Page::Logs => self.logs.len(),
            Page::Diagnostics => self.diag.sites.len(),
        };
        let last = count.saturating_sub(1);
        self.details_index = if self.page == Page::Logs && self.logs_follow {
            last
        } else {
            self.details_index.min(last)
        };
    }

    fn open(&mut self, popup: Popup, index: usize) {
        self.confirm_upgrade_context = self
            .status
            .as_ref()
            .filter(|_| popup == Popup::ConfirmUpgrade)
            .map(|status| UpgradeConfirmContext::capture(&self.state, &self.config, status));
        self.popup = Some(popup);
        self.choice = index.min(popup.count().saturating_sub(1));
        self.notice = None;
    }

    fn page(&mut self, page: Page) {
        self.page = page;
        self.details_index = 0;
        self.clamp_details();
    }

    fn select(&mut self, i: usize) {
        if let Some(popup) = self.popup {
            self.choice = i.min(popup.count().saturating_sub(1));
        } else if self.page == Page::Home {
            let rows = self.rows();
            if let Some(focus) = rows.get(i.min(rows.len().saturating_sub(1))) {
                self.focus = *focus;
                self.diag.visible = false;
                self.notice = None;
            }
        } else {
            if self.page == Page::Logs {
                self.logs_follow = false;
            }
            self.details_index = i;
            self.clamp_details();
        }
    }

    fn move_by(&mut self, delta: isize) {
        let current = if self.popup.is_some() {
            self.choice
        } else if self.page == Page::Home {
            self.rows()
                .iter()
                .position(|r| *r == self.focus)
                .unwrap_or(0)
        } else {
            self.details_index
        };
        self.select(current.saturating_add_signed(delta));
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent) {
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some(i) = self.list.index(mouse.column, mouse.row) {
                    self.select(i);
                }
            }
            MouseEventKind::ScrollUp => self.move_by(-1),
            MouseEventKind::ScrollDown => self.move_by(1),
            _ => {}
        }
    }

    fn confirm(&mut self, popup: Popup) -> Option<AppEffect> {
        use AppEffect as E;
        let i = self.choice;
        self.popup = None;
        match (popup, i) {
            (Popup::Menu, 0) => return Some(E::Diagnose),
            (Popup::Menu, 1) => self.page(Page::Connections),
            (Popup::Menu, 2) => self.open(Popup::Subscription, 0),
            (Popup::Menu, 3) => self.open(
                Popup::Mode,
                usize::from(self.config.capture_mode == CaptureMode::Tun),
            ),
            (Popup::Menu, 4) => self.open(Popup::Scopes, 0),
            (Popup::Menu, 5) => self.open(Popup::Help, 0),
            (Popup::Route, i) => return ROUTE_STRATEGIES.get(i).copied().map(E::Route),
            (Popup::Mode, 0) => return Some(E::Capture(CaptureMode::Proxy)),
            (Popup::Mode, 1) if cfg!(target_os = "linux") => {
                return Some(E::Capture(CaptureMode::Tun));
            }
            (Popup::Subscription, 0) => return Some(E::Refresh),
            (Popup::Subscription, 1) => self.open(Popup::ConfirmUpgrade, 0),
            (Popup::ConfirmUpgrade, 1) => return Some(E::Upgrade),
            (Popup::Scopes, 0) => return Some(E::Shell(!self.config.proxy_scopes.shell)),
            (Popup::Scopes, 1) => return Some(E::Desktop(!self.config.proxy_scopes.desktop)),
            _ => {}
        }
        None
    }

    pub fn handle_key(&mut self, event: KeyEvent) -> Option<AppEffect> {
        use AppEffect as E;
        let key = event.code;
        if event.kind == KeyEventKind::Release
            || (event.kind == KeyEventKind::Repeat
                && !matches!(
                    key,
                    Key::Up
                        | Key::Down
                        | Key::PageUp
                        | Key::PageDown
                        | Key::Backspace
                        | Key::Char('j' | 'k')
                ))
        {
            return None;
        }
        if event.modifiers.contains(KeyModifiers::CONTROL) {
            return (key == Key::Char('c')).then_some(E::Quit);
        }
        if self.conn_filtering {
            match key {
                Key::Esc | Key::Enter => self.conn_filtering = false,
                Key::Backspace => {
                    self.conn_filter.pop();
                }
                Key::Char(c) if self.conn_filter.len() < 200 => self.conn_filter.push(c),
                _ => {}
            }
            self.details_index = 0;
            return None;
        }
        if key == Key::Char('M') {
            self.privacy_mask = !self.privacy_mask;
            return None;
        }
        if key == Key::Char('q') {
            return Some(E::Quit);
        }
        let effect = match key {
            Key::Char('L') => {
                self.ui.zh = !self.ui.zh;
                self.notice = None;
                None
            }
            Key::Up | Key::Char('k') => {
                self.move_by(-1);
                None
            }
            Key::Down | Key::Char('j') => {
                self.move_by(1);
                None
            }
            Key::PageDown => {
                self.move_by(6);
                None
            }
            Key::PageUp => {
                self.move_by(-6);
                None
            }
            Key::Esc if self.popup.is_some() => {
                self.popup = None;
                None
            }
            Key::Char('?') => {
                if self.popup == Some(Popup::Help) {
                    self.popup = None;
                } else {
                    self.open(Popup::Help, 0);
                }
                None
            }
            Key::Enter | Key::Char(' ') if self.popup.is_some() => self.confirm(self.popup?),
            _ if self.popup.is_some() => None,
            Key::Esc if self.page == Page::Connections && !self.conn_filter.is_empty() => {
                self.conn_filter.clear();
                self.details_index = 0;
                None
            }
            Key::Esc | Key::Left | Key::Char('h') if self.page != Page::Home => {
                self.page(Page::Home);
                None
            }
            Key::Char('R') => Some(E::Status),
            _ => match self.page {
                Page::Home => self.home_key(key),
                Page::Diagnostics => match key {
                    Key::Char('d') => Some(E::Diagnose),
                    Key::Char('s') => Some(E::Speed),
                    Key::Char('i') => Some(E::Ip(self.dual_stack)),
                    Key::Char('v') => {
                        self.dual_stack = !self.dual_stack;
                        None
                    }
                    Key::Char('m') => {
                        self.preset = next_check_preset(self.preset);
                        None
                    }
                    Key::Char('c') => Some(E::Sites(self.preset)),
                    _ => None,
                },
                Page::Connections | Page::Logs => match key {
                    Key::Char('t' | ' ') => {
                        self.page(if self.page == Page::Connections {
                            Page::Logs
                        } else {
                            Page::Connections
                        });
                        None
                    }
                    Key::Char('/') if self.page == Page::Connections => {
                        self.conn_filtering = true;
                        None
                    }
                    Key::Char('x') if self.page == Page::Connections => self
                        .filtered_connections()
                        .get(self.details_index)
                        .map(|c| E::Close(c.id.clone())),
                    Key::Char('f') if self.page == Page::Logs => {
                        self.logs_follow = !self.logs_follow;
                        self.clamp_details();
                        None
                    }
                    _ => None,
                },
            },
        }?;
        if self.busy.is_some() {
            self.show_feedback(Feedback::Message(
                "任务进行中，请稍候",
                "Wait for the current task",
            ));
            return None;
        }
        if matches!(
            effect,
            E::Probe | E::Diagnose | E::Sites(_) | E::Ip(_) | E::Speed
        ) && self.live().is_none()
        {
            self.show_feedback(if !self.enabled() {
                Feedback::Message("代理已关闭", "Proxy is off")
            } else {
                Feedback::Message(
                    "当前线路状态未确认，请先检查代理状态",
                    "No verified live connection",
                )
            });
            return None;
        }
        self.notice = None;
        match effect {
            E::Probe => {
                self.delays.clear();
                self.diag.visible = false;
            }
            E::Diagnose => {
                self.diag = Diagnostics {
                    visible: true,
                    ..Default::default()
                };
                self.details_index = 0;
            }
            E::Speed => {
                self.diag.visible = true;
                self.diag.speed = None;
            }
            E::Ip(_) => self.diag.ip = None,
            E::Sites(_) => {
                self.diag.sites.clear();
                self.details_index = 0;
            }
            _ => {}
        }
        self.generation += 1;
        self.busy = Some(effect.clone());
        Some(effect)
    }

    fn home_key(&mut self, key: Key) -> Option<AppEffect> {
        use AppEffect as E;
        match key {
            Key::Esc if self.diag.visible || self.notice.is_some() => {
                self.diag.visible = false;
                self.notice = None;
            }
            Key::Left | Key::Char('h') | Key::Esc if self.nodes.len() > 1 => {
                self.focus.protocol = None;
                self.diag.visible = false;
            }
            Key::Enter | Key::Char(' ') if self.focus.protocol.is_some() => {
                return self.focused_line().map(E::Switch);
            }
            Key::Right | Key::Char('l' | ' ') | Key::Enter
                if self.focus.protocol.is_none() && !self.nodes.is_empty() =>
            {
                self.focus.protocol = Some(0);
                self.diag.visible = false;
            }
            Key::Char('o') if self.enabled() => return Some(E::Capture(CaptureMode::Off)),
            Key::Char('o') if self.config.last_capture_tun && cfg!(target_os = "linux") => {
                self.open(Popup::Mode, 1)
            }
            Key::Char('o') => return Some(E::Capture(CaptureMode::Proxy)),
            Key::Char('r') => self.open(
                Popup::Route,
                ROUTE_STRATEGIES
                    .iter()
                    .position(|&r| r == self.route())
                    .unwrap_or(0),
            ),
            Key::Char('u') => self.open(Popup::ConfirmUpgrade, 0),
            Key::Char('m') => self.open(Popup::Menu, 0),
            Key::Char('p') => return Some(E::Probe),
            Key::Char('d') => return Some(E::Diagnose),
            Key::Char('s') => return Some(E::Speed),
            Key::Char('v') => self.page(Page::Diagnostics),
            _ => {}
        }
        None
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
