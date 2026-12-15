//! Frameless high-precision Ratatui renderer for the 4-tab `sbc` TUI.
//!
//! Layout grammar:
//! - Top 2 rows: numbered tab bar (`1 Overview` `2 Routes` `3 Diagnostics` `4 Live`) + `─` hairline.
//! - Main workspace: horizontal master/inspector split with 1-cell `│` hairline when `width >= 78`,
//!   automatic vertical stack with 1-row `─` rule when `width < 78`.
//! - Bottom 2 rows: hairline or toast notification strip + compact keycap hint footer.
//! - Zero panics down to `(10, 2)` across Nerd Font, Unicode, Auto/Rosé Pine themes, and `NO_COLOR`.

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Wrap};
use sbc_core::storage::CaptureMode;
use sbm_model::Protocol;
use sbm_ui::{ColorPolicy, RgbColor, display_width, format_bytes, safe_text, truncate_display};

use crate::tui::app::{
    AppState, HitMap, LiveSubView, OverviewItem, RouteProtoItem, Tab, ToastKind, preset_label,
};

/// Convert an `sbm_ui::RgbColor` into a Ratatui `Color` respecting `ColorPolicy`.
fn to_color(policy: ColorPolicy, rgb: RgbColor) -> Color {
    if policy == ColorPolicy::Disabled {
        Color::Reset
    } else {
        Color::Rgb(rgb.r, rgb.g, rgb.b)
    }
}

fn bg_color(state: &AppState) -> Color {
    if state.color == ColorPolicy::Disabled {
        return Color::Reset;
    }
    state
        .theme
        .bg
        .map(|rgb| Color::Rgb(rgb.r, rgb.g, rgb.b))
        .unwrap_or(Color::Reset)
}

fn style_fg(state: &AppState, rgb: RgbColor) -> Style {
    Style::default()
        .fg(to_color(state.color, rgb))
        .bg(bg_color(state))
}

fn style_base(state: &AppState) -> Style {
    style_fg(state, state.theme.text)
}

fn style_muted(state: &AppState) -> Style {
    style_fg(state, state.theme.muted)
}

fn style_border(state: &AppState) -> Style {
    style_fg(state, state.theme.border)
}

fn style_selected(state: &AppState) -> Style {
    if state.color == ColorPolicy::Disabled {
        Style::default().add_modifier(Modifier::REVERSED)
    } else {
        Style::default()
            .fg(Color::Rgb(
                state.theme.text.r,
                state.theme.text.g,
                state.theme.text.b,
            ))
            .bg(Color::Rgb(
                state.theme.surface.r,
                state.theme.surface.g,
                state.theme.surface.b,
            ))
            .add_modifier(Modifier::BOLD)
    }
}

/// Render the entire frameless 4-tab TUI and update `state.hit_map` for mouse hit-testing.
pub fn draw(frame: &mut Frame<'_>, state: &mut AppState) {
    let area = frame.area();
    state.hit_map = HitMap::default();
    if area.width == 0 || area.height == 0 {
        return;
    }

    // Paint canvas background (transparent Color::Reset in Auto/NO_COLOR; Rosé Pine canvas otherwise).
    let canvas_bg = bg_color(state);
    if canvas_bg != Color::Reset {
        let blank = Paragraph::new("").style(Style::default().bg(canvas_bg));
        frame.render_widget(blank, area);
    }

    // Ultra-compact terminal fallback (< 5 rows): render tab bar + best-effort status line without panic.
    if area.height < 5 {
        let top = Rect::new(area.x, area.y, area.width, 1);
        render_tab_bar(frame, top, state);
        if area.height >= 2 {
            let body = Rect::new(area.x, area.y + 1, area.width, area.height - 1);
            let msg = format!(
                "{} {} · mode={} · route={}",
                state.glyphs.brand,
                state.tab.label(),
                state.active_capture_mode().as_str(),
                state.active_route_str()
            );
            let p = Paragraph::new(truncate_display(&msg, body.width as usize))
                .style(style_base(state));
            frame.render_widget(p, body);
        }
        return;
    }

    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // Row 0: numbered tab bar
            Constraint::Length(1), // Row 1: hairline divider
            Constraint::Min(1),    // Main workspace
            Constraint::Length(1), // Hairline / toast bar
            Constraint::Length(1), // Keycap hint footer
        ])
        .split(area);

    render_tab_bar(frame, vertical[0], state);
    render_h_rule(frame, vertical[1], state);
    render_workspace(frame, vertical[2], state);
    render_toast_or_rule(frame, vertical[3], state);
    render_footer(frame, vertical[4], state);

    if state.show_help && area.width >= 20 && area.height >= 8 {
        render_help_modal(frame, area, state);
    }
}

fn render_tab_bar(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    // Build right-side status pill first to know available left budget.
    let mode_text = match state.active_capture_mode() {
        CaptureMode::Off => "OFF",
        CaptureMode::Proxy => "PROXY",
        CaptureMode::Tun => "TUN",
    };
    let badge_text = if state.hydrating {
        format!(" {} syncing ", state.spinner.current())
    } else {
        format!(" {} {} ", state.glyphs.active, mode_text)
    };
    let badge_w = display_width(&badge_text) as u16;
    let show_badge = area.width >= badge_w.saturating_add(16);
    let left_limit = if show_badge {
        area.width.saturating_sub(badge_w)
    } else {
        area.width
    };

    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut cursor_x: u16 = area.x;

    // Brand mark on wide enough terminals.
    let brand_prefix = format!(" {} ", state.glyphs.brand);
    let brand_w = display_width(&brand_prefix) as u16;
    if left_limit >= brand_w + 10 {
        spans.push(Span::styled(
            brand_prefix,
            style_fg(state, state.theme.iris).add_modifier(Modifier::BOLD),
        ));
        cursor_x = cursor_x.saturating_add(brand_w);
    }

    // Record hit rects ONLY for tabs that completely fit inside `left_limit`.
    let max_x = area.x.saturating_add(left_limit);
    for tab in Tab::ALL {
        let label = format!(" {} ", tab.full_title());
        let tab_w = display_width(&label) as u16;
        if cursor_x.saturating_add(tab_w) > max_x {
            break;
        }
        let rect = Rect::new(cursor_x, area.y, tab_w, 1);
        state.hit_map.tabs.push((tab, rect));

        let style = if tab == state.tab {
            if state.color == ColorPolicy::Disabled {
                Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            } else {
                style_fg(state, state.theme.foam)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            }
        } else {
            style_muted(state)
        };
        spans.push(Span::styled(label, style));
        cursor_x = cursor_x.saturating_add(tab_w);

        if cursor_x < max_x {
            spans.push(Span::styled(" ", style_base(state)));
            cursor_x = cursor_x.saturating_add(1);
        }
    }

    if show_badge {
        let pad_len = max_x.saturating_sub(cursor_x) as usize;
        if pad_len > 0 {
            spans.push(Span::styled(" ".repeat(pad_len), style_base(state)));
        }
        let badge_rgb = match state.active_capture_mode() {
            CaptureMode::Off => state.theme.muted,
            CaptureMode::Proxy => state.theme.foam,
            CaptureMode::Tun => state.theme.iris,
        };
        spans.push(Span::styled(
            badge_text,
            style_fg(state, badge_rgb).add_modifier(Modifier::BOLD),
        ));
    }

    let line = Line::from(spans);
    frame.render_widget(Paragraph::new(line).style(style_base(state)), area);
}

fn render_h_rule(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let rule = "─".repeat(area.width as usize);
    frame.render_widget(Paragraph::new(rule).style(style_border(state)), area);
}

fn render_v_rule(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let lines: Vec<Line<'static>> = (0..area.height)
        .map(|_| Line::from(Span::styled("│", style_border(state))))
        .collect();
    frame.render_widget(Paragraph::new(lines).style(style_base(state)), area);
}

fn render_workspace(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let (master, inspector) = if area.width >= 78 {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(46),
                Constraint::Length(1),
                Constraint::Min(20),
            ])
            .split(area);
        render_v_rule(frame, cols[1], state);
        (cols[0], cols[2])
    } else if area.height >= 5 {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(50),
                Constraint::Length(1),
                Constraint::Min(1),
            ])
            .split(area);
        render_h_rule(frame, rows[1], state);
        (rows[0], rows[2])
    } else {
        (area, Rect::new(area.x, area.y, 0, 0))
    };

    state.hit_map.master_area = master;
    state.hit_map.inspector_area = inspector;

    match state.tab {
        Tab::Overview => {
            render_overview_master(frame, master, state);
            render_overview_inspector(frame, inspector, state);
        }
        Tab::Routes => {
            render_routes_master(frame, master, state);
            render_routes_inspector(frame, inspector, state);
        }
        Tab::Diagnostics => {
            render_diagnostics_master(frame, master, state);
            render_diagnostics_inspector(frame, inspector, state);
        }
        Tab::Live => {
            render_live_master(frame, master, state);
            render_live_inspector(frame, inspector, state);
        }
    }
}

fn render_pane_header(frame: &mut Frame<'_>, area: Rect, state: &AppState, title: &str) -> Rect {
    if area.height == 0 || area.width == 0 {
        return Rect::new(area.x, area.y, 0, 0);
    }
    let header_rect = Rect::new(area.x, area.y, area.width, 1);
    let text = truncate_display(&format!(" {}", safe_text(title)), area.width as usize);
    frame.render_widget(
        Paragraph::new(text).style(style_muted(state).add_modifier(Modifier::BOLD)),
        header_rect,
    );
    Rect::new(
        area.x,
        area.y.saturating_add(1),
        area.width,
        area.height.saturating_sub(1),
    )
}

fn render_scrollable_list(
    frame: &mut Frame<'_>,
    body: Rect,
    state: &mut AppState,
    selected: usize,
    scroll_offset: &mut usize,
    items: Vec<(String, String, bool)>, // (left_label, right_badge, is_active_mark)
) {
    if body.height == 0 || body.width == 0 {
        return;
    }
    let visible = body.height as usize;
    if items.is_empty() {
        *scroll_offset = 0;
        let p = Paragraph::new(" (empty)").style(style_muted(state));
        frame.render_widget(p, body);
        return;
    }
    let clamped_sel = selected.min(items.len() - 1);
    if clamped_sel < *scroll_offset {
        *scroll_offset = clamped_sel;
    } else if clamped_sel >= (*scroll_offset).saturating_add(visible) {
        *scroll_offset = clamped_sel + 1 - visible;
    }
    let max_scroll = items.len().saturating_sub(visible);
    if *scroll_offset > max_scroll {
        *scroll_offset = max_scroll;
    }

    let mut lines = Vec::with_capacity(visible);
    for (row_offset, idx) in
        (*scroll_offset..(*scroll_offset + visible).min(items.len())).enumerate()
    {
        let (ref left, ref right, active) = items[idx];
        let is_sel = idx == clamped_sel;
        let ptr = if is_sel { state.glyphs.pointer } else { " " };
        let dot = if active {
            state.glyphs.active
        } else {
            state.glyphs.inactive
        };
        let prefix = format!(" {ptr} {dot} ");
        let suffix = if right.is_empty() {
            String::new()
        } else {
            format!("  {right} ")
        };
        let avail = (body.width as usize)
            .saturating_sub(display_width(&prefix))
            .saturating_sub(display_width(&suffix));
        let clipped_left = truncate_display(left, avail);
        let pad = avail.saturating_sub(display_width(&clipped_left));
        let full = format!("{prefix}{clipped_left}{}{suffix}", " ".repeat(pad));

        let style = if is_sel {
            style_selected(state)
        } else if active {
            style_fg(state, state.theme.foam)
        } else {
            style_base(state)
        };
        lines.push(Line::from(Span::styled(full, style)));
        state.hit_map.master_rows.push((
            idx,
            Rect::new(
                body.x,
                body.y.saturating_add(row_offset as u16),
                body.width,
                1,
            ),
        ));
    }

    frame.render_widget(Paragraph::new(lines).style(style_base(state)), body);
}

// ---------------------------------------------------------------------------
// Tab 1: Overview
// ---------------------------------------------------------------------------

fn render_overview_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let body = render_pane_header(frame, area, state, "CONTROLS & SCOPES");
    let cap = state.active_capture_mode();
    let snap = state.status.as_ref();

    let rows: Vec<(String, String, bool)> = OverviewItem::ALL
        .iter()
        .map(|item| match item {
            OverviewItem::CaptureOff => (
                "Capture: Off".to_string(),
                "stop".to_string(),
                cap == CaptureMode::Off,
            ),
            OverviewItem::CaptureProxy => (
                "Capture: Proxy".to_string(),
                format!(":{}", state.config.listen_port),
                cap == CaptureMode::Proxy,
            ),
            OverviewItem::CaptureTun => (
                "Capture: Linux TUN".to_string(),
                "sudo".to_string(),
                cap == CaptureMode::Tun,
            ),
            OverviewItem::ScopeShell => (
                "Scope: Shell env".to_string(),
                if state.config.proxy_scopes.shell {
                    "on"
                } else {
                    "off"
                }
                .to_string(),
                state.config.proxy_scopes.shell,
            ),
            OverviewItem::ScopeDesktop => (
                "Scope: Desktop proxy".to_string(),
                snap.map(|s| s.desktop_scope_state.clone())
                    .unwrap_or_else(|| {
                        if state.config.proxy_scopes.desktop {
                            "on"
                        } else {
                            "off"
                        }
                        .to_string()
                    }),
                state.config.proxy_scopes.desktop,
            ),
            OverviewItem::ScopeDocker => (
                "Scope: Docker daemon".to_string(),
                snap.map(|s| s.docker_scope_state.clone())
                    .unwrap_or_else(|| {
                        if state.config.proxy_scopes.docker {
                            "on"
                        } else {
                            "off"
                        }
                        .to_string()
                    }),
                state.config.proxy_scopes.docker,
            ),
            OverviewItem::RefreshSubscription => (
                "Refresh subscription".to_string(),
                "portal".to_string(),
                false,
            ),
            OverviewItem::UpgradeBinaries => (
                "Upgrade binaries".to_string(),
                if state.client_state.pending_upgrade.is_some() {
                    "update!"
                } else {
                    "verify"
                }
                .to_string(),
                state.client_state.pending_upgrade.is_some(),
            ),
        })
        .collect();

    let mut scroll = 0usize;
    let selected = state.overview_index;
    render_scrollable_list(frame, body, state, selected, &mut scroll, rows);
}

fn estimate_wrapped_rows(lines: &[Line<'_>], width: u16) -> u16 {
    let w = (width as usize).max(1);
    let mut total = 0usize;
    for line in lines {
        let lw = line.width();
        total = total.saturating_add(if lw == 0 { 1 } else { lw.div_ceil(w) });
    }
    total.min(u16::MAX as usize) as u16
}

fn render_inspector_paragraph(
    frame: &mut Frame<'_>,
    body: Rect,
    state: &mut AppState,
    lines: Vec<Line<'static>>,
    scroll: u16,
) -> u16 {
    let wrapped_rows = estimate_wrapped_rows(&lines, body.width);
    let max_scroll = wrapped_rows.saturating_sub(body.height);
    state.hit_map.inspector_max_scroll = max_scroll;
    let clamped = scroll.min(max_scroll);
    frame.render_widget(
        Paragraph::new(lines)
            .style(style_base(state))
            .wrap(Wrap { trim: false })
            .scroll((clamped, 0)),
        body,
    );
    clamped
}

fn render_overview_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let body = render_pane_header(frame, area, state, "SYSTEM SUMMARY");
    if body.width == 0 || body.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if state.hydrating {
        lines.push(Line::from(Span::styled(
            format!(
                " {} Loading local runtime & subscription state...",
                state.spinner.current()
            ),
            style_muted(state),
        )));
    } else if let Some(ref snap) = state.status {
        if !snap.installed {
            lines.push(Line::from(Span::styled(
                format!(
                    " {} Not installed. Run `sbc install` first.",
                    state.glyphs.warn
                ),
                style_fg(state, state.theme.gold),
            )));
        } else {
            if let Some(ref acct) = snap.account {
                lines.push(kv_line(state, "Account", acct));
            }
            lines.push(kv_line(
                state,
                "Capture",
                &match snap.capture_mode.as_str() {
                    "proxy" => format!("proxy (127.0.0.1:{})", snap.listen_port),
                    "tun" => snap
                        .active_tun
                        .as_ref()
                        .map(|t| format!("tun ({}, {})", t.interface, t.ipv6_policy))
                        .unwrap_or_else(|| "tun".to_string()),
                    other => other.to_string(),
                },
            ));
            lines.push(kv_line(
                state,
                "Service",
                if snap.service_active {
                    "active"
                } else {
                    "stopped"
                },
            ));
            lines.push(kv_line(
                state,
                "Core API",
                if snap.core_ready { "ready" } else { "offline" },
            ));
            if let Some(snapshot) = snap.proxy_snapshot {
                lines.push(kv_line(state, "Snapshot", snapshot.label()));
            }
            lines.push(kv_line(state, "Route", &snap.route));
            let live = snap.lines.live_line.as_ref().map(|line| line.label());
            let saved = snap.lines.saved_line.as_ref().map(|line| line.label());
            lines.push(kv_line(
                state,
                "Live",
                live.as_deref().unwrap_or(if snap.capture_mode == "off" {
                    "off"
                } else {
                    "unknown"
                }),
            ));
            lines.push(kv_line(state, "Saved", saved.as_deref().unwrap_or("none")));
            if let Some(reason) = snap.lines.notice() {
                lines.push(kv_line(state, "Selection", reason));
            }
            lines.push(kv_line(
                state,
                "Versions",
                &match &snap.sing_box_version {
                    Some(sb) => format!("sbc {} / sing-box {sb}", snap.sbc_version),
                    None => format!("sbc {}", snap.sbc_version),
                },
            ));

            lines.push(Line::from(""));
            if let Some(ref usage) = snap.usage {
                let billed = usage.billed_bytes();
                lines.push(Line::from(Span::styled(
                    format!(
                        " BILLING CYCLE ({} .. {})",
                        usage.cycle_start, usage.cycle_end
                    ),
                    style_muted(state).add_modifier(Modifier::BOLD),
                )));
                if let Some(cap) = usage.plan_total_bytes.filter(|&c| c > 0) {
                    let pct = usage.quota_percent().unwrap_or(0.0);
                    let bar_w = (body.width as usize).saturating_sub(14).clamp(6, 28);
                    let filled =
                        ((pct.clamp(0.0, 100.0) / 100.0) * (bar_w as f64)).round() as usize;
                    let bar = format!(
                        " [{}{}] {pct:.1}%",
                        "█".repeat(filled.min(bar_w)),
                        "░".repeat(bar_w.saturating_sub(filled))
                    );
                    let bar_rgb = if pct >= 90.0 {
                        state.theme.love
                    } else if pct >= 75.0 {
                        state.theme.gold
                    } else {
                        state.theme.foam
                    };
                    lines.push(Line::from(Span::styled(bar, style_fg(state, bar_rgb))));
                    lines.push(kv_line(
                        state,
                        "Quota",
                        &format!("{} / {}", format_bytes(billed), format_bytes(cap)),
                    ));
                } else {
                    lines.push(kv_line(state, "Used", &format_bytes(billed)));
                }
                lines.push(kv_line(
                    state,
                    "Up / Down",
                    &format!(
                        "{} / {}",
                        format_bytes(usage.upload_bytes),
                        format_bytes(usage.download_bytes)
                    ),
                ));
            } else {
                lines.push(kv_line(state, "Quota", "unavailable"));
            }

            if let Some(ref upg) = snap.pending_upgrade {
                lines.push(Line::from(""));
                let badge = format!(
                    " {} Upgrade ready: sbc={} sing-box={}",
                    state.glyphs.warn,
                    upg.sbc_version.as_deref().unwrap_or("-"),
                    upg.sing_box_version.as_deref().unwrap_or("-")
                );
                lines.push(Line::from(Span::styled(
                    badge,
                    style_fg(state, state.theme.gold).add_modifier(Modifier::BOLD),
                )));
            }
            if snap
                .active_tun
                .as_ref()
                .is_some_and(|t| t.tun_update_available)
            {
                lines.push(Line::from(Span::styled(
                    format!(
                        " {} TUN config/binary update pending (press Enter on Capture: Linux TUN)",
                        state.glyphs.warn
                    ),
                    style_fg(state, state.theme.gold),
                )));
            }
        }
    } else {
        lines.push(kv_line(
            state,
            "Capture",
            state.active_capture_mode().as_str(),
        ));
        lines.push(kv_line(state, "Route", state.active_route_str()));
    }

    let scroll = state.overview_inspector_scroll;
    state.overview_inspector_scroll = render_inspector_paragraph(frame, body, state, lines, scroll);
}

// ---------------------------------------------------------------------------
// Tab 2: Routes & Protocols
// ---------------------------------------------------------------------------

fn render_routes_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let title = if state.probing_delays {
        format!("ROUTES & PROTOCOLS ({} probing)", state.spinner.current())
    } else {
        "ROUTES & PROTOCOLS".to_string()
    };
    let body = render_pane_header(frame, area, state, &title);

    let active_route = state.active_route_str().to_string();
    let active_proto = state.active_protocol_str().map(str::to_string);

    let rows: Vec<(String, String, bool)> = state
        .route_proto_items
        .iter()
        .map(|item| match item {
            RouteProtoItem::Route(r) => (
                format!("route: {}", r.as_str()),
                r.alias().unwrap_or("").to_string(),
                r.as_str() == active_route,
            ),
            RouteProtoItem::Protocol(p) => {
                let badge = match state.protocol_delays.get(p.as_str()) {
                    Some(Ok(ms)) => format!("{ms} ms"),
                    Some(Err(_)) => "timeout".to_string(),
                    None if state.probing_delays => state.spinner.current().to_string(),
                    None => p.as_str().to_string(),
                };
                (
                    format!("proto: {}", p.display_name()),
                    badge,
                    active_proto.as_deref() == Some(p.as_str()),
                )
            }
        })
        .collect();

    let selected = state.route_proto_index;
    let mut scroll = state.route_proto_scroll;
    render_scrollable_list(frame, body, state, selected, &mut scroll, rows);
    state.route_proto_scroll = scroll;
}

fn render_routes_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let body = render_pane_header(frame, area, state, "DETAILS");
    if body.width == 0 || body.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    match state.route_proto_items.get(state.route_proto_index) {
        Some(RouteProtoItem::Route(route)) => {
            let is_active = route.as_str() == state.active_route_str();
            lines.push(kv_line(state, "Strategy", route.as_str()));
            if let Some(alias) = route.alias() {
                lines.push(kv_line(state, "Alias", alias));
            }
            lines.push(kv_line(
                state,
                "Status",
                if is_active {
                    "active"
                } else {
                    "available (Enter to switch)"
                },
            ));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(" {}", route.summary_en()),
                style_base(state),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                " Switching updates config.toml and hot-switches Clash API without restart.",
                style_muted(state),
            )));
        }
        Some(RouteProtoItem::Protocol(proto)) => {
            let is_active = state.active_protocol_str() == Some(proto.as_str());
            lines.push(kv_line(state, "Protocol", proto.display_name()));
            lines.push(kv_line(state, "Tag", proto.as_str()));
            lines.push(kv_line(
                state,
                "Status",
                if is_active {
                    "active"
                } else {
                    "available (Enter to switch)"
                },
            ));
            if let Some(delay) = state.protocol_delays.get(proto.as_str()) {
                let text = match delay {
                    Ok(ms) => format!("{ms} ms"),
                    Err(err) => safe_text(err),
                };
                lines.push(kv_line(state, "Latency", &text));
            }
            if let Some(node) = state
                .client_state
                .envelope
                .as_ref()
                .and_then(|e| sbm_config::ClientNodes::desktop(e).ok())
                .and_then(|nodes| nodes.get(state.selected_node_id()))
            {
                lines.push(Line::from(""));
                lines.push(kv_line(state, "Server", &node.host));
                if let Some(ref sni) = node.tls.server_name {
                    lines.push(kv_line(state, "TLS SNI", sni));
                }
                match proto {
                    Protocol::Trojan => {
                        if let Some(ref ep) = node.protocols.trojan {
                            lines.push(kv_line(state, "Port", &ep.port.to_string()));
                        }
                    }
                    Protocol::Hysteria2 => {
                        if let Some(ref ep) = node.protocols.hysteria2 {
                            lines.push(kv_line(state, "Port", &ep.port.to_string()));
                            if let Some(ref range) = ep.port_range {
                                lines.push(kv_line(state, "Hop range", range));
                            }
                            let brutal_desc = match state.brutal_override() {
                                Some(b) => {
                                    format!("local override ({}/{} Mbps)", b.up_mbps, b.down_mbps)
                                }
                                None => match (ep.up_mbps, ep.down_mbps) {
                                    (Some(u), Some(d)) => format!("subscription ({u}/{d} Mbps)"),
                                    _ => "default (BBR)".to_string(),
                                },
                            };
                            lines.push(kv_line(state, "Brutal", &brutal_desc));
                        }
                    }
                    Protocol::Naive => {
                        if let Some(ref ep) = node.protocols.naive {
                            lines.push(kv_line(state, "Port", &ep.port.to_string()));
                        }
                    }
                    Protocol::Snell => {
                        if let Some(ref ep) = node.protocols.snell {
                            lines.push(kv_line(state, "Port", &ep.port.to_string()));
                            lines.push(kv_line(state, "Version", &format!("v{}", ep.version)));
                        }
                    }
                }
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                " Press `p` to measure protocol latencies concurrently.",
                style_muted(state),
            )));
        }
        None => {
            lines.push(Line::from(Span::styled(
                " No routes loaded.",
                style_muted(state),
            )));
        }
    }

    let scroll = state.route_inspector_scroll;
    state.route_inspector_scroll = render_inspector_paragraph(frame, body, state, lines, scroll);
}

// ---------------------------------------------------------------------------
// Tab 3: Diagnostics
// ---------------------------------------------------------------------------

fn render_diagnostics_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let header = format!(
        "DIAGNOSTICS [preset:{} · ipv6:{}]",
        preset_label(state.diag_preset),
        if state.diag_dual_stack { "on" } else { "off" }
    );
    let body = render_pane_header(frame, area, state, &header);
    if body.height == 0 || body.width == 0 {
        return;
    }

    if state.diag_checks.is_empty() {
        let mut lines = vec![
            Line::from(Span::styled(
                " One-key active-route diagnostics:",
                style_muted(state),
            )),
            Line::from(Span::styled(
                "   [i] Observe exit IP (v: toggle dual-stack IPv6)",
                style_base(state),
            )),
            Line::from(Span::styled(
                "   [c] Run connectivity matrix (m: cycle preset)",
                style_base(state),
            )),
            Line::from(Span::styled(
                "   [s] Run 20 MB single-stream download test",
                style_base(state),
            )),
        ];
        if let Some(ref label) = state.diag_running_label {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(" {} {label}", state.spinner.current()),
                style_fg(state, state.theme.foam),
            )));
        }
        frame.render_widget(
            Paragraph::new(lines)
                .style(style_base(state))
                .wrap(Wrap { trim: false }),
            body,
        );
        return;
    }

    let rows: Vec<(String, String, bool)> = state
        .diag_checks
        .iter()
        .map(|r| {
            let right = if r.ok {
                r.median_ttfb_ms
                    .map(|ms| format!("{} {ms:.0}ms", state.glyphs.ok))
                    .unwrap_or_else(|| state.glyphs.ok.to_string())
            } else {
                let why = if !r.issue.is_empty() {
                    r.issue.as_str()
                } else {
                    r.http_outcome.as_str()
                };
                format!("{} {why}", state.glyphs.err)
            };
            (format!("{} [{}]", r.id, r.category), right, r.ok)
        })
        .collect();

    let selected = state.diag_check_index;
    let mut scroll = state.diag_check_scroll;
    render_scrollable_list(frame, body, state, selected, &mut scroll, rows);
    state.diag_check_scroll = scroll;
}

fn render_diagnostics_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let body = render_pane_header(frame, area, state, "PROBE INSPECTOR");
    if body.width == 0 || body.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if let Some(ref running) = state.diag_running_label {
        lines.push(Line::from(Span::styled(
            format!(" {} {running}", state.spinner.current()),
            style_fg(state, state.theme.foam).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    if let Some(ref ip) = state.diag_ip {
        lines.push(Line::from(Span::styled(
            " EXIT IP",
            style_muted(state).add_modifier(Modifier::BOLD),
        )));
        let v4 = ip
            .ipv4
            .as_deref()
            .unwrap_or_else(|| ip.ipv4_error.as_deref().unwrap_or("-"));
        lines.push(kv_line(state, "IPv4", v4));
        if state.diag_dual_stack || ip.ipv6.is_some() || ip.ipv6_error.is_some() {
            let v6 = ip
                .ipv6
                .as_deref()
                .unwrap_or_else(|| ip.ipv6_error.as_deref().unwrap_or("-"));
            lines.push(kv_line(state, "IPv6", v6));
        }
        if let Some(ref det) = ip.details {
            let loc = det.location();
            if !loc.is_empty() {
                lines.push(kv_line(state, "Location", &loc));
            }
            if det.asn > 0 || !det.organization.is_empty() {
                lines.push(kv_line(
                    state,
                    "Network",
                    &format!("AS{} {}", det.asn, det.organization),
                ));
            }
        }
        lines.push(Line::from(""));
    }

    if let Some(ref speed) = state.diag_speed {
        lines.push(Line::from(Span::styled(
            " DOWNLOAD THROUGHPUT",
            style_muted(state).add_modifier(Modifier::BOLD),
        )));
        if speed.passed(true) {
            let mbps = speed
                .mbit_per_second
                .map(|m| format!("{m:.2} Mbps"))
                .unwrap_or_else(|| "-".to_string());
            lines.push(kv_line(state, "Speed", &mbps));
            lines.push(kv_line(
                state,
                "Transferred",
                &format_bytes(speed.payload_bytes),
            ));
            if let Some(ms) = speed.first_response_ms {
                lines.push(kv_line(state, "TTFB", &format!("{ms:.0} ms")));
            }
            if !speed.stop_reason.is_empty() {
                lines.push(kv_line(state, "Completed", &speed.stop_reason));
            }
        } else {
            let why = if !speed.issue.is_empty() {
                speed.issue.as_str()
            } else {
                speed.http_outcome.as_str()
            };
            lines.push(kv_line(state, "Status", &format!("failed ({why})")));
        }
        lines.push(Line::from(""));
    }

    if let Some(target) = state.diag_checks.get(state.diag_check_index) {
        lines.push(Line::from(Span::styled(
            " SELECTED TARGET",
            style_muted(state).add_modifier(Modifier::BOLD),
        )));
        lines.push(kv_line(state, "Target", &target.id));
        lines.push(kv_line(state, "URL", &target.url));
        lines.push(kv_line(
            state,
            "Result",
            &format!(
                "{}/{} ({})",
                target.passed,
                target.total,
                if !target.issue.is_empty() {
                    target.issue.as_str()
                } else {
                    target.http_outcome.as_str()
                }
            ),
        ));
        if let Some(code) = target.http_status {
            lines.push(kv_line(state, "HTTP", &code.to_string()));
        }
        if let Some(ms) = target.median_ttfb_ms {
            lines.push(kv_line(state, "Median TTFB", &format!("{ms:.0} ms")));
        }
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            " No diagnostic results yet. Press i, c, or s to start.",
            style_muted(state),
        )));
    }

    let scroll = state.diag_inspector_scroll;
    state.diag_inspector_scroll = render_inspector_paragraph(frame, body, state, lines, scroll);
}

// ---------------------------------------------------------------------------
// Tab 4: Connections & Logs
// ---------------------------------------------------------------------------

fn render_live_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    match state.live_view {
        LiveSubView::Connections => {
            let filter_suffix = if state.conn_filtering {
                format!(" /{}|", safe_text(&state.conn_filter))
            } else if !state.conn_filter.is_empty() {
                format!(" /{}", safe_text(&state.conn_filter))
            } else {
                String::new()
            };
            let title = format!(
                "CONNECTIONS ({}) [t:logs]{filter_suffix}",
                state.filtered_connections().len()
            );
            let body = render_pane_header(frame, area, state, &title);

            let rows: Vec<(String, String, bool)> = state
                .filtered_connections()
                .iter()
                .map(|c| {
                    let host = if !c.metadata.host.is_empty() {
                        c.metadata.host.clone()
                    } else if !c.metadata.destination_ip.is_empty() {
                        format!(
                            "{}:{}",
                            c.metadata.destination_ip, c.metadata.destination_port
                        )
                    } else {
                        c.id.clone()
                    };
                    let chain = c.chains.first().cloned().unwrap_or_default();
                    let right = format!(
                        "{chain} {}",
                        format_bytes(c.upload.saturating_add(c.download))
                    );
                    (safe_text(&host), safe_text(&right), true)
                })
                .collect();

            let selected = state.conn_index;
            let mut scroll = state.conn_scroll;
            render_scrollable_list(frame, body, state, selected, &mut scroll, rows);
            state.conn_scroll = scroll;
        }
        LiveSubView::Logs => {
            let title = format!(
                "LOGS ({}) [f:{} · t:conns]",
                state.logs.len(),
                if state.logs_follow {
                    "follow"
                } else {
                    "paused"
                }
            );
            let body = render_pane_header(frame, area, state, &title);

            let rows: Vec<(String, String, bool)> = state
                .logs
                .iter()
                .map(|line| (line.clone(), String::new(), false))
                .collect();

            let selected = state.logs_index;
            let mut scroll = state.logs_scroll;
            render_scrollable_list(frame, body, state, selected, &mut scroll, rows);
            state.logs_scroll = scroll;
        }
    }
}

fn render_live_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let title = match state.live_view {
        LiveSubView::Connections => "CONNECTION DETAILS",
        LiveSubView::Logs => "LOG ENTRY",
    };
    let body = render_pane_header(frame, area, state, title);
    if body.width == 0 || body.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    match state.live_view {
        LiveSubView::Connections => {
            lines.push(kv_line(
                state,
                "Totals",
                &format!(
                    "↑ {}  ↓ {}",
                    format_bytes(state.connections.upload_total),
                    format_bytes(state.connections.download_total)
                ),
            ));
            lines.push(Line::from(""));
            let filtered = state.filtered_connections();
            if let Some(conn) = filtered.get(state.conn_index) {
                lines.push(kv_line(state, "ID", &conn.id));
                let host = if !conn.metadata.host.is_empty() {
                    conn.metadata.host.as_str()
                } else {
                    conn.metadata.destination_ip.as_str()
                };
                lines.push(kv_line(state, "Target", host));
                lines.push(kv_line(
                    state,
                    "Destination",
                    &format!(
                        "{}:{} ({})",
                        conn.metadata.destination_ip,
                        conn.metadata.destination_port,
                        conn.metadata.network
                    ),
                ));
                lines.push(kv_line(
                    state,
                    "Source",
                    &format!("{}:{}", conn.metadata.source_ip, conn.metadata.source_port),
                ));
                lines.push(kv_line(
                    state,
                    "Rule",
                    &if conn.rule_payload.is_empty() {
                        conn.rule.clone()
                    } else {
                        format!("{} ({})", conn.rule, conn.rule_payload)
                    },
                ));
                lines.push(kv_line(state, "Chains", &conn.chains.join(" → ")));
                lines.push(kv_line(
                    state,
                    "Traffic",
                    &format!(
                        "↑ {}  ↓ {}",
                        format_bytes(conn.upload),
                        format_bytes(conn.download)
                    ),
                ));
            } else {
                lines.push(Line::from(Span::styled(
                    " No active connections matching filter.",
                    style_muted(state),
                )));
            }
        }
        LiveSubView::Logs => {
            if let Some(entry) = state.logs.get(state.logs_index) {
                lines.push(Line::from(Span::styled(
                    format!(" Line #{}", state.logs_index + 1),
                    style_muted(state),
                )));
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!(" {}", safe_text(entry)),
                    style_base(state),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    " No log lines available.",
                    style_muted(state),
                )));
            }
        }
    }

    let scroll = state.live_inspector_scroll;
    state.live_inspector_scroll = render_inspector_paragraph(frame, body, state, lines, scroll);
}

// ---------------------------------------------------------------------------
// Bottom toast / hairline, footer, and `?` help modal
// ---------------------------------------------------------------------------

fn render_toast_or_rule(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    if let Some(ref toast) = state.toast {
        let (icon, rgb) = match toast.kind {
            ToastKind::Info => (state.glyphs.brand, state.theme.foam),
            ToastKind::Ok => (state.glyphs.ok, state.theme.foam),
            ToastKind::Warn => (state.glyphs.warn, state.theme.gold),
            ToastKind::Err => (state.glyphs.err, state.theme.love),
        };
        let text = truncate_display(&format!(" {icon} {}", toast.message), area.width as usize);
        frame.render_widget(
            Paragraph::new(text).style(style_fg(state, rgb).add_modifier(Modifier::BOLD)),
            area,
        );
    } else {
        render_h_rule(frame, area, state);
    }
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let tab_hints = match state.tab {
        Tab::Overview => "Enter apply · ",
        Tab::Routes => "Enter switch · p probe · ",
        Tab::Diagnostics => "i ip · v ipv6 · c check · m preset · s speed · ",
        Tab::Live => match state.live_view {
            LiveSubView::Connections => "t logs · / filter · x close · ",
            LiveSubView::Logs => "t conns · f follow · ",
        },
    };
    let footer = format!(" j/k nav · {tab_hints}1-4/Tab tabs · r refresh · ? help · q quit");
    let clipped = truncate_display(&footer, area.width as usize);
    frame.render_widget(Paragraph::new(clipped).style(style_muted(state)), area);
}

fn render_help_modal(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let modal_w = area.width.clamp(20, 62);
    let modal_h = area.height.clamp(8, 16);
    let x = area.x + (area.width.saturating_sub(modal_w)) / 2;
    let y = area.y + (area.height.saturating_sub(modal_h)) / 2;
    let rect = Rect::new(x, y, modal_w, modal_h);

    frame.render_widget(Clear, rect);
    let modal_bg = if state.color == ColorPolicy::Disabled {
        Color::Reset
    } else {
        Color::Rgb(
            state.theme.surface.r,
            state.theme.surface.g,
            state.theme.surface.b,
        )
    };
    let modal_style = Style::default()
        .fg(to_color(state.color, state.theme.text))
        .bg(modal_bg);
    let title_style = Style::default()
        .fg(to_color(state.color, state.theme.iris))
        .bg(modal_bg)
        .add_modifier(Modifier::BOLD);

    let lines = vec![
        Line::from(Span::styled(
            " sbc Keybindings (Esc or ? to close)",
            title_style,
        )),
        Line::from(Span::styled(
            " ─".repeat((modal_w as usize / 2).max(1)),
            modal_style,
        )),
        Line::from(Span::styled(
            " 1-4 / Tab / Shift-Tab   Switch tabs",
            modal_style,
        )),
        Line::from(Span::styled(
            " j/k / Up/Down / Wheel   Navigate master list",
            modal_style,
        )),
        Line::from(Span::styled(
            " J/K / PgUp/PgDn         Scroll inspector pane",
            modal_style,
        )),
        Line::from(Span::styled(
            " Enter                   Apply / hot-switch selection",
            modal_style,
        )),
        Line::from(Span::styled(
            " p (Tab 2)               Probe protocol latencies",
            modal_style,
        )),
        Line::from(Span::styled(
            " i / v / c / m / s (T3)  IP, IPv6, Check, Preset, Speed",
            modal_style,
        )),
        Line::from(Span::styled(
            " t / / / x / f (Tab 4)   Toggle view, Filter, Close, Follow",
            modal_style,
        )),
        Line::from(Span::styled(
            " r / q                   Refresh all / Quit",
            modal_style,
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .style(modal_style)
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn kv_line(state: &AppState, key: &str, value: &str) -> Line<'static> {
    let key_pad = format!(" {:<11} ", safe_text(key));
    Line::from(vec![
        Span::styled(key_pad, style_muted(state)),
        Span::styled(safe_text(value), style_base(state)),
    ])
}

#[cfg(test)]
mod tests {
    use crossterm::event::{
        KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
    };
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use sbc_core::clash::{ClashConnection, ClashConnectionMetadata, ConnectionsSnapshot};
    use sbc_core::diagnostic::DiagnosticSample;
    use sbc_core::storage::{ActiveTunState, ClientConfig, ClientState, PendingUpgrade};
    use sbm_model::{
        AccountSummary, ENVELOPE_VERSION, Envelope, Hysteria2Endpoint, NodeProtocols, NodeSpec,
        NodeTlsSpec, Protocol, ReleasePointer, RouteStrategy, RoutingSpec, Secret, TrojanEndpoint,
        Usage,
    };
    use sbm_ui::{ColorPolicy, Glyphs, ThemeChoice};

    use super::*;
    use crate::commands::{CheckTargetResult, IpObservation, StatusSnapshot};

    const TEST_SIZES: [(u16, u16); 6] = [(120, 34), (80, 24), (60, 24), (40, 8), (40, 5), (10, 2)];

    fn populated_state(theme: ThemeChoice, glyphs: Glyphs, color: ColorPolicy) -> AppState {
        let mut app = AppState::new(theme, glyphs, color);
        let cfg = ClientConfig {
            capture_mode: CaptureMode::Proxy,
            active_route: RouteStrategy::ChinaDirect,
            active_protocol: Some(Protocol::Hysteria2),
            ..ClientConfig::default()
        };

        let state = ClientState {
            envelope: Some(Envelope {
                version: ENVELOPE_VERSION,
                account: AccountSummary {
                    username: "alice".to_string(),
                },
                release: ReleasePointer {
                    build_id: "b1".to_string(),
                    manifest_sha256: "a".repeat(64),
                    sbc_version: "2.0.0".to_string(),
                    minimum_sbc_version: "2.0.0".to_string(),
                    sing_box_version: "1.14.3".to_string(),
                    minimum_sing_box_version: "1.14.0".to_string(),
                },
                routing: RoutingSpec {
                    default_route: RouteStrategy::ChinaDirect,
                    default_protocol: Protocol::Hysteria2,
                    default_node: Some("main".to_string()),
                    node_selection_mode: sbm_model::NodeSelectionMode::Manual,
                    direct_exceptions: Default::default(),
                    rule_sets: Vec::new(),
                },
                nodes: vec![NodeSpec {
                    id: "main".to_string(),
                    name: "vpn.example.com".to_string(),
                    host: "vpn.example.com".to_string(),
                    ip: "198.51.100.1".to_string(),
                    billing_multiplier: 1.0,
                    tls: NodeTlsSpec {
                        enabled: true,
                        server_name: Some("vpn.example.com".to_string()),
                    },
                    protocols: NodeProtocols {
                        trojan: Some(TrojanEndpoint {
                            port: 8443,
                            password: Secret::from("pw"),
                        }),
                        hysteria2: Some(Hysteria2Endpoint {
                            port: 8444,
                            port_range: Some("20000:21000".to_string()),
                            hop_interval: Some("30s".to_string()),
                            password: Secret::from("pw"),
                            obfs_type: "salamander".to_string(),
                            obfs_password: Secret::from("obfs"),
                            up_mbps: Some(50),
                            down_mbps: Some(200),
                        }),
                        ..NodeProtocols::default()
                    },
                }],
            }),
            pending_upgrade: Some(PendingUpgrade {
                sbc_version: Some("2.0.1".to_string()),
                sing_box_version: None,
                checked_at: "2026-12-08T14:00:00Z".to_string(),
            }),
            active_tun: Some(ActiveTunState {
                interface: "sbc-tun0".to_string(),
                api_port: 19091,
                source_hash: "h".repeat(64),
                ipv6_policy: "ipv4-only".to_string(),
                since: "2026-12-08T14:00:00Z".to_string(),
                tun_update_available: true,
            }),
            ..ClientState::default()
        };

        let snap = StatusSnapshot {
            schema_version: 1,
            installed: true,
            account: Some("alice".to_string()),
            capture_mode: "proxy".to_string(),
            listen_port: 1080,
            service_active: true,
            core_ready: true,
            proxy_snapshot: None,
            tun_active: false,
            route: "china-direct".to_string(),
            protocol: Some("hysteria2".to_string()),
            lines: Default::default(),
            available_protocols: vec!["trojan".to_string(), "hysteria2".to_string()],
            shell_scope_saved: true,
            shell_scope_active: true,
            desktop_scope_saved: false,
            desktop_scope_state: "off".to_string(),
            docker_scope_saved: false,
            docker_scope_state: "off".to_string(),
            sbc_version: "2.0.0".to_string(),
            sing_box_version: Some("1.14.3".to_string()),
            pending_upgrade: state.pending_upgrade.clone(),
            active_tun: state.active_tun.clone(),
            usage: Some(Usage {
                version: ENVELOPE_VERSION,
                cycle_start: "2026-12-01".to_string(),
                cycle_end: "2026-12-31".to_string(),
                timezone: "UTC".to_string(),
                upload_bytes: 1_000_000_000,
                download_bytes: 9_000_000_000,
                total_bytes: 10_000_000_000,
                billed_bytes: 10_000_000_000,
                relay_multiplier: 1.0,
                plan_total_bytes: Some(100_000_000_000),
                updated_at: "2026-12-08T14:00:00Z".to_string(),
                nodes: Vec::new(),
            }),
            last_refresh_at: Some("2026-12-08T14:00:00Z".to_string()),
        };

        app.apply_snapshot(snap, cfg, state);
        app.protocol_delays.insert("hysteria2".to_string(), Ok(38));
        app.protocol_delays
            .insert("trojan".to_string(), Err("timeout".to_string()));
        app.diag_ip = Some(IpObservation {
            schema_version: 1,
            ipv4: Some("203.0.113.42".to_string()),
            ipv4_error: None,
            ipv4_ttfb_ms: Some(120.0),
            ipv6: None,
            ipv6_error: None,
            ipv6_ttfb_ms: None,
            details: None,
        });
        app.diag_checks = vec![
            CheckTargetResult {
                id: "github".to_string(),
                category: "global".to_string(),
                url: "https://github.com/favicon.ico".to_string(),
                passed: 1,
                total: 1,
                ok: true,
                http_status: Some(200),
                http_outcome: "accepted".to_string(),
                issue: String::new(),
                median_ttfb_ms: Some(85.0),
                samples: Vec::new(),
            },
            CheckTargetResult {
                id: "baidu".to_string(),
                category: "china".to_string(),
                url: "https://www.baidu.com/favicon.ico".to_string(),
                passed: 0,
                total: 1,
                ok: false,
                http_status: None,
                http_outcome: "not-tested".to_string(),
                issue: "timeout".to_string(),
                median_ttfb_ms: None,
                samples: Vec::new(),
            },
        ];
        app.diag_speed = Some(DiagnosticSample {
            transport: "responded".to_string(),
            issue: String::new(),
            http_status: Some(200),
            http_outcome: "accepted".to_string(),
            first_response_ms: Some(95.0),
            payload_bytes: 20_000_000,
            transfer_ms: Some(1600.0),
            mbit_per_second: Some(100.0),
            stop_reason: "payload-complete".to_string(),
            body: Vec::new(),
        });
        app.connections = ConnectionsSnapshot {
            upload_total: 12_345,
            download_total: 678_901,
            connections: vec![ClashConnection {
                id: "conn-1".to_string(),
                upload: 1024,
                download: 4096,
                start: "2026-12-08T14:00:00Z".to_string(),
                rule: "RuleSet".to_string(),
                rule_payload: "gfw".to_string(),
                chains: vec!["hysteria2".to_string(), "proxy".to_string()],
                metadata: ClashConnectionMetadata {
                    inbound_type: "mixed".to_string(),
                    host: "example.org".to_string(),
                    network: "tcp".to_string(),
                    source_ip: "127.0.0.1".to_string(),
                    source_port: "50123".to_string(),
                    destination_ip: "93.184.216.34".to_string(),
                    destination_port: "443".to_string(),
                },
            }],
        };
        for i in 0..25 {
            app.push_log_line(format!("[sbc] sample log entry #{i}"));
        }
        app
    }

    fn render_to_string(app: &mut AppState, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal.draw(|f| draw(f, app)).expect("draw frame");
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_all_tabs_modals_themes_glyphs_and_hydrating_across_size_matrix() {
        let variants = [
            (ThemeChoice::Auto, Glyphs::UNICODE, ColorPolicy::Enabled),
            (
                ThemeChoice::RosePineMain,
                Glyphs::NERD_FONT,
                ColorPolicy::Enabled,
            ),
            (
                ThemeChoice::RosePineDawn,
                Glyphs::UNICODE,
                ColorPolicy::Enabled,
            ),
            (ThemeChoice::Auto, Glyphs::UNICODE, ColorPolicy::Disabled),
        ];

        for (theme, glyphs, color) in variants {
            // Hydrating bootstrap state at every size.
            let mut hydrating = AppState::new(theme, glyphs, color);
            for (w, h) in TEST_SIZES {
                let text = render_to_string(&mut hydrating, w, h);
                assert!(!text.is_empty());
            }

            // Full populated state across all 4 tabs, sub-views, and help modal.
            let mut app = populated_state(theme, glyphs, color);
            for (w, h) in TEST_SIZES {
                for tab in Tab::ALL {
                    app.tab = tab;
                    let text = render_to_string(&mut app, w, h);
                    assert!(!text.is_empty());
                    if tab == Tab::Live {
                        app.live_view = LiveSubView::Logs;
                        let _ = render_to_string(&mut app, w, h);
                        app.live_view = LiveSubView::Connections;
                    }
                }
                app.show_help = true;
                let _ = render_to_string(&mut app, w, h);
                app.show_help = false;
            }
        }
    }

    #[test]
    fn responsive_split_uses_vertical_divider_at_78_and_horizontal_below_78() {
        let mut app = populated_state(ThemeChoice::Auto, Glyphs::UNICODE, ColorPolicy::Enabled);
        let wide = render_to_string(&mut app, 78, 24);
        assert!(wide.contains('│'));
        assert!(app.hit_map.master_area.x < app.hit_map.inspector_area.x);

        let narrow = render_to_string(&mut app, 77, 24);
        assert!(!narrow.contains('│'));
        assert!(app.hit_map.master_area.y < app.hit_map.inspector_area.y);
    }

    #[test]
    fn mouse_hit_testing_excludes_tabs_outside_narrow_viewport_and_clamps_scroll() {
        let mut app = populated_state(ThemeChoice::Auto, Glyphs::UNICODE, ColorPolicy::Enabled);

        // At width 120 all 4 tabs fit and are clickable.
        let _ = render_to_string(&mut app, 120, 34);
        assert_eq!(app.hit_map.tabs.len(), 4);
        let (tab4, rect4) = app.hit_map.tabs[3];
        assert_eq!(tab4, Tab::Live);
        app.handle_mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: rect4.x + 1,
            row: rect4.y,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(app.tab, Tab::Live);

        // At width 30, rightmost tabs do NOT fit and MUST NOT be clickable.
        let _ = render_to_string(&mut app, 30, 12);
        assert!(app.hit_map.tabs.len() < 4);
        assert!(!app.hit_map.tabs.iter().any(|(t, _)| *t == Tab::Live));

        // Scroll clamping never underflows or exceeds list length.
        app.tab = Tab::Live;
        app.live_view = LiveSubView::Logs;
        for _ in 0..100 {
            app.move_selection(-1);
        }
        assert_eq!(app.logs_index, 0);
        for _ in 0..100 {
            app.move_selection(1);
        }
        assert_eq!(app.logs_index, app.logs.len() - 1);

        // Pressing Enter on Capture: Linux TUN requests SuspendFor(EnableTun).
        app.tab = Tab::Overview;
        app.overview_index = 2; // OverviewItem::CaptureTun
        let eff = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(
            eff,
            Some(crate::tui::app::AppEffect::SuspendFor(
                crate::tui::app::PendingAction::EnableTun
            ))
        );
    }
}
