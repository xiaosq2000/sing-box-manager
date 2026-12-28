//! Presentation boundary: masked views admit only typed metrics and known labels.
use super::app::{
    AppEffect as E, AppState, Feedback, Node, Page, Popup, UpgradeProgress, clean, preset_label,
};
use ratatui::{
    Frame,
    style::Stylize,
    text::{Line, Span},
};
use sbc_core::{
    notify::{sanitize_version_text, upgrade_components},
    storage::{CaptureMode, SelectionFallback},
    supervisor::ProxySnapshot,
    update::{ActivationStatus, UpdateReport, UpgradeNotice},
};
use sbm_model::{Protocol, ROUTE_STRATEGIES, RouteStrategy};
use sbm_ui::{
    SemanticRole as Role, format_bytes, pad_right_display, truncate_display,
    tui::{self, Dialog, Header, Row, Screen, Ui, spinner},
};

fn route(ui: &Ui, r: RouteStrategy) -> &'static str {
    if !ui.zh {
        return r.as_str();
    }
    match r {
        RouteStrategy::Direct => "直连",
        RouteStrategy::AiOnly => "仅 AI",
        RouteStrategy::GfwProxy => "GFW 代理",
        RouteStrategy::ChinaDirect => "国内直连",
        RouteStrategy::Global => "全局代理",
    }
}

fn route_info(ui: &Ui, route: RouteStrategy, width: u16, height: u16) -> Vec<Row> {
    let t = |z, e| ui.t(z, e);
    // Five choices leave one info row at 32×10. Modal padding takes six columns.
    if height < 11 || width < 53 {
        return vec![
            match route {
                RouteStrategy::Direct => t("全部直连，含 AI", "All direct, including AI"),
                RouteStrategy::AiOnly => t("仅受限 AI 走代理", "Proxy region-locked AI"),
                RouteStrategy::GfwProxy => t("仅被封站点与 AI 走代理", "Proxy blocked sites & AI"),
                RouteStrategy::ChinaDirect => {
                    t("国内直连，海外与 AI 走代理", "China direct, proxy rest")
                }
                RouteStrategy::Global => {
                    t("局域网和例外直连，其余代理", "Proxy except LAN & bypass")
                }
            }
            .into(),
        ];
    }
    let lines = match route {
        RouteStrategy::ChinaDirect => [
            t(
                "白名单直连：仅国内网站直连，",
                "Allowlist direct: China sites direct;",
            ),
            t(
                "海外网站与 AI 自动走代理，日常最省心。",
                "overseas sites & AI via proxy.",
            ),
        ],
        RouteStrategy::GfwProxy => [
            t(
                "黑名单代理：仅常见被封站点与 AI 走代理，",
                "Blocklist proxy: blocked sites & AI via proxy;",
            ),
            t(
                "其余海外镜像和下载站直连，更省流量。",
                "other overseas downloads go direct.",
            ),
        ],
        RouteStrategy::AiOnly => [
            t(
                "适合港澳地区、服务器与科研下载：",
                "For HK/MO, servers & datasets:",
            ),
            t(
                "仅受限 AI 走代理，HF/GitHub/数据集直连。",
                "region-locked AI via proxy; HF & GitHub direct.",
            ),
        ],
        RouteStrategy::Global => [
            t(
                "除局域网与直连例外外全部走代理，",
                "Proxy all traffic except LAN and bypasses;",
            ),
            t(
                "适合临时排查访问异常。",
                "useful for temporary troubleshooting.",
            ),
        ],
        RouteStrategy::Direct => [
            t(
                "暂停分流，所有流量（含 AI）直接连接，",
                "Bypasses proxy for all traffic (incl. AI);",
            ),
            t("适合排障对照。", "useful for baseline checks."),
        ],
    };
    lines.into_iter().map(Line::from).collect()
}

pub(super) fn guide(ui: &Ui, protocol: Protocol, tls: bool) -> [&'static str; 4] {
    let t = |z, e| ui.t(z, e);
    match protocol {
        Protocol::Snell => [
            "Snell v6",
            t(
                "均衡主力，日常浏览与开发首选。",
                "Balanced default for daily use.",
            ),
            t(
                "轻量私有协议，握手快、延迟低。",
                "Lightweight, low-latency link.",
            ),
            t(
                "长连接稳定，速度与隐蔽性均衡。",
                "Stable with solid stealth.",
            ),
        ],
        Protocol::Naive => [
            "HTTPS / TLS",
            t(
                "隐蔽性最强，适合严苛或敏感网络。",
                "Strongest stealth on strict nets.",
            ),
            t(
                "复用浏览器原生 TLS，极难被识别。",
                "Mimics native browser HTTPS.",
            ),
            t(
                "稳定性高；极端弱网略慢于 UDP。",
                "Very stable; slower than UDP.",
            ),
        ],
        Protocol::Hysteria2 => [
            "QUIC / UDP",
            t("晚高峰与弱网下速度最快。", "Fastest at peak & lossy Wi-Fi."),
            t(
                "抗丢包强，适合拥堵线路和大流量。",
                "High throughput on lossy links.",
            ),
            t(
                "UDP 可能受限，流量消耗略高。",
                "May hit UDP QoS; extra overhead.",
            ),
        ],
        Protocol::Trojan => [
            if tls { "TCP + TLS" } else { "TCP" },
            t("老牌兼容备用，不建议长期首选。", "Legacy fallback option."),
            if tls {
                t(
                    "走标准 TLS，各类网络兼容性好。",
                    "Standard TLS fits strict walls.",
                )
            } else {
                t(
                    "走普通 TCP，未启用节点 TLS。",
                    "Plain TCP (node TLS disabled).",
                )
            },
            t(
                "比 Snell/Naive 更容易被识别。",
                "Easier to detect than Snell/Naive.",
            ),
        ],
    }
}

fn status(a: &AppState, width: usize) -> Row {
    if a.status.is_none() {
        return if a.notice.is_some() {
            a.t("状态未知", "Status unknown")
        } else {
            a.t("读取中…", "Loading…")
        }
        .into();
    }
    let mode = match a.config.capture_mode {
        CaptureMode::Off => a.t("已保存", "Saved"),
        CaptureMode::Proxy => a.t("代理", "Proxy"),
        CaptureMode::Tun => "TUN",
    };
    let label = a.current().map_or_else(
        || a.t("线路未知", "Line unknown").to_owned(),
        |l| line_label(a, l),
    );
    let live_route = a.enabled()
        && a.status
            .as_ref()
            .is_some_and(|s| s.core_ready && s.live_route.is_some());
    let route = if a.enabled() && !live_route {
        a.t("分流未知", "Route unknown")
    } else {
        route(&a.ui, a.route())
    };
    // Reserve the live route before shortening a long node or protocol label.
    let suffix = format!("{mode} · {route}");
    let available = width.saturating_sub(sbm_ui::display_width(&suffix));
    let gap = if sbm_ui::display_width(&label) + 3 <= available {
        "   "
    } else {
        " "
    };
    Line::from(vec![
        truncate_display(&label, available.saturating_sub(gap.len())).into(),
        a.ui.span(
            format!("{gap}{suffix}"),
            if live_route { Role::Info } else { Role::Muted },
        ),
    ])
}

fn warning(a: &AppState) -> Option<String> {
    let s = a.status.as_ref()?;
    let t = |z, e| a.t(z, e);
    let msg = if !s.installed {
        t("尚未安装 · sbc install", "Not installed · sbc install")
    } else if s.pending_activation_retry {
        t("已保存 · 请重试启用", "Saved · Retry activation")
    } else if s.lines.tun_reapply_needed {
        t("TUN 配置待更新 · m 重新应用", "TUN outdated · m Reapply")
    } else if a.nodes.is_empty() {
        t("无可用线路 · 请刷新订阅", "No lines · Refresh subscription")
    } else if s.proxy_snapshot == Some(ProxySnapshot::Failed) {
        t("代理启动失败 · 查看日志", "Apply failed · Check logs")
    } else if s.proxy_snapshot == Some(ProxySnapshot::Pending) {
        t("设置已保存 · 正在生效", "Saved · Apply pending")
    } else if s.proxy_snapshot == Some(ProxySnapshot::Unknown) {
        t("代理状态未确认", "Proxy snapshot unconfirmed")
    } else if a.enabled() && a.live().is_none() {
        t("当前线路状态未确认", "Live connection unconfirmed")
    } else if let Some(reason) = s.lines.selection_fallback {
        match reason {
            SelectionFallback::NodeRemoved => t(
                "原节点不可用 · 已用默认设置",
                "Node removed · Using default",
            ),
            SelectionFallback::ProtocolRemoved => t(
                "原协议不可用 · 已用默认设置",
                "Protocol removed · Using default",
            ),
            SelectionFallback::PolicyChanged => t(
                "规则已变更 · 已用默认设置",
                "Policy changed · Using default",
            ),
        }
    } else if a.enabled() && s.lines.saved_line != s.lines.live_line {
        return s
            .lines
            .saved_line
            .as_ref()
            .map(|line| format!("{} {}", t("已保存", "Saved"), line_label(a, line)));
    } else {
        return None;
    };
    Some(msg.into())
}

fn node_name(a: &AppState, index: usize) -> String {
    if a.privacy_mask {
        format!("Node {}", index + 1)
    } else {
        a.nodes[index].name.clone()
    }
}

fn line_label(a: &AppState, line: &crate::commands::selection::Line) -> String {
    if !a.privacy_mask {
        return a
            .status
            .as_ref()
            .map_or_else(|| line.label(), |s| s.lines.display_label(line));
    }
    let name = a
        .nodes
        .iter()
        .position(|n| n.id == line.node)
        .map_or_else(|| "Node ?".into(), |i| node_name(a, i));
    format!("{name} · {}", line.protocol.as_str())
}

fn probe_delay(a: &AppState, n: &Node, protocol: Option<usize>) -> Span<'static> {
    let mut probes = n
        .protocols
        .iter()
        .enumerate()
        .filter(|(i, _)| protocol.is_none_or(|p| p == *i))
        .filter_map(|(_, (_, tag))| a.delays.get(tag))
        .peekable();
    if probes.peek().is_none() {
        return a.ui.span("—", Role::Muted);
    }
    match probes.flatten().min() {
        Some(ms) => a.ui.latency(*ms as f64),
        None => a.ui.span(a.t("失败", "Fail"), Role::Error),
    }
}

fn label_width(a: &AppState) -> usize {
    if a.ui.zh { 11 } else { 15 }
}

fn field(a: &AppState, label: &str, value: Span<'static>) -> Row {
    Line::from(vec![
        a.ui.span(pad_right_display(label, label_width(a)), Role::Muted),
        value,
    ])
}

fn shared_usage_pct_role(pct: f64) -> Option<Role> {
    if pct >= 90.0 {
        Some(Role::Error)
    } else if pct >= 70.0 {
        Some(Role::Warn)
    } else {
        None
    }
}

fn shared_usage_block(
    a: &AppState,
    su: &sbm_model::NodeSharedUsage,
    width: usize,
) -> Option<(Vec<Row>, Vec<Span<'static>>)> {
    let pct = su.used_percent()?;
    let t = |z, e| a.t(z, e);
    let col = label_width(a);
    let value_width = width.saturating_sub(col).max(8);
    let remaining = format_bytes(su.remaining_bytes());
    let pct_text = format!("({pct:.1}%)");
    let pct_span = match shared_usage_pct_role(pct) {
        Some(role) => a.ui.span(pct_text.clone(), role),
        None => Span::raw(pct_text.clone()),
    };
    let lead = if a.ui.zh {
        format!("剩余 {remaining} ")
    } else {
        format!("{remaining} left ")
    };
    let lead_w = sbm_ui::display_width(&lead);
    let pct_w = sbm_ui::display_width(&pct_text);
    let label = a.ui.span(
        pad_right_display(t("共享用量", "Shared Usage"), col),
        Role::Muted,
    );
    let mut rows = Vec::with_capacity(2);
    if lead_w + pct_w <= value_width {
        rows.push(Line::from(vec![
            label,
            Span::raw(lead.clone()),
            pct_span.clone(),
        ]));
    } else {
        rows.push(Line::from(vec![
            label,
            Span::raw(truncate_display(&format!("{lead}{pct_text}"), value_width)),
        ]));
    }
    let stale_tag = if su.stale {
        t("  旧数据", "  stale")
    } else {
        ""
    };
    if let Some(date) = su
        .reset_date_slash()
        .map(|d| clean(&d))
        .filter(|d| !d.is_empty())
    {
        let text = format!("{} {date}{stale_tag}", t("重置", "Resets"));
        let indent = width
            .saturating_sub(sbm_ui::display_width(&text))
            .clamp(2, col);
        rows.push(Line::from(
            a.ui.span(format!("{}{text}", " ".repeat(indent)), Role::Muted),
        ));
    } else if su.stale {
        let text = t("旧数据", "stale");
        let indent = width
            .saturating_sub(sbm_ui::display_width(text))
            .clamp(2, col);
        rows.push(Line::from(
            a.ui.span(format!("{}{text}", " ".repeat(indent)), Role::Muted),
        ));
    }
    let mut summary = vec![Span::raw(lead), pct_span];
    if su.stale {
        summary.push(a.ui.span(t(" 旧数据", " stale"), Role::Muted));
    }
    Some((rows, summary))
}

// Return both layouts from the same ID join; compact quota must retain its age.
fn node_usage(
    a: &AppState,
    n: &Node,
    width: usize,
) -> (Vec<Row>, Option<Line<'static>>, Option<String>) {
    let t = |z, e| a.t(z, e);
    let label = t("个人用量", "Personal Usage");
    let col = label_width(a);
    let value_width = width.saturating_sub(col).max(8);
    if a.privacy_mask {
        return (vec![], None, None);
    }
    let Some(s) = &a.status else {
        let value = a.ui.span(t("不可用", "Unavailable"), Role::Muted);
        return (
            vec![field(a, label, value.clone())],
            Some(value.into()),
            None,
        );
    };
    let shared = s
        .shared_usage_for(&n.id)
        .and_then(|su| shared_usage_block(a, su, width));
    let quota = s
        .usage
        .as_ref()
        .and_then(|u| u.account_quota.as_ref())
        .filter(|q| q.node_id == n.id && q.limit_bytes > 0);
    let recorded = s.usage.as_ref().and_then(|u| {
        u.nodes
            .iter()
            .find(|nu| nu.node_id == n.id)
            .map(|nu| (u, nu))
    });
    let protection = s.effective_quota_nodes().iter().find(|p| p.node_id == n.id);
    let resets = |date: &str, suffix: &str| {
        let text = format!("{} {date}{suffix}", t("重置", "Resets"));
        let indent = width
            .saturating_sub(sbm_ui::display_width(&text))
            .clamp(2, col);
        Line::from(a.ui.span(format!("{}{text}", " ".repeat(indent)), Role::Muted))
    };
    let mut rows = Vec::new();
    let mut summary = None;
    if let Some((shared_rows, shared_summary)) = shared {
        rows.extend(shared_rows);
        summary = Some(Line::from(shared_summary));
    }
    if let Some(q) = quota {
        let age = if s.quota_stale {
            t(" · 旧周期", " · past cycle")
        } else {
            ""
        };
        let pct = format!("{:.1}%", q.quota_percent().unwrap_or_default());
        let amount = format!(
            "{} / {} ({pct})",
            format_bytes(q.billed_bytes),
            format_bytes(q.limit_bytes)
        );
        rows.push(field(
            a,
            label,
            truncate_display(&amount, value_width).into(),
        ));
        let resume = clean(&q.resume_date);
        if !resume.is_empty() {
            rows.push(resets(&resume, age));
        }
        if summary.is_none() {
            summary = Some(Line::from(format!("{pct}{age}")));
        }
    } else if let Some((u, nu)) = recorded {
        let age = if s.cycle_stale {
            t(" · 旧周期", " · past cycle")
        } else {
            ""
        };
        let billed = format_bytes(nu.billed_bytes);
        rows.push(field(a, label, billed.clone().into()));
        let end = clean(&u.cycle_end);
        if !end.is_empty() {
            let date = end
                .parse::<chrono::NaiveDate>()
                .ok()
                .and_then(|d| d.succ_opt())
                .map_or(end, |d| d.to_string());
            rows.push(resets(&date, age));
        } else if s.cycle_stale {
            let text = t("旧周期", "past cycle");
            let indent = width
                .saturating_sub(sbm_ui::display_width(text))
                .clamp(2, col);
            rows.push(Line::from(
                a.ui.span(format!("{}{text}", " ".repeat(indent)), Role::Muted),
            ));
        }
        if summary.is_none() {
            summary = Some(Line::from(format!("{} {billed}{age}", t("已用", "Used"))));
        }
    } else if rows.is_empty() {
        let value = a.ui.span(
            if s.usage.is_some() {
                t("未采集用量", "Usage not collected")
            } else {
                t("不可用", "Unavailable")
            },
            Role::Muted,
        );
        rows.push(field(a, label, value.clone()));
        summary = Some(value.into());
    }
    let protection_text = protection.map(|p| crate::commands::protection_label(p, a.ui.zh));
    if let Some(ref text) = protection_text {
        rows.push(field(
            a,
            t("保护", "Protection"),
            truncate_display(text, value_width).into(),
        ));
    }
    (rows, summary, protection_text)
}

fn note_lines(ui: &Ui, note: &str, width: usize) -> Vec<Row> {
    let mut used = 0;
    for (i, ch) in note.char_indices() {
        used += sbm_ui::display_width(ch.encode_utf8(&mut [0; 4]));
        if used > width {
            return vec![
                Line::from(ui.span(&note[..i], Role::Muted)),
                Line::from(ui.span(truncate_display(note[i..].trim_start(), width), Role::Muted)),
            ];
        }
    }
    vec![Line::from(ui.span(note, Role::Muted))]
}

fn line_rows(a: &AppState) -> (Vec<Row>, Option<usize>) {
    let rows = a.rows();
    let selected = rows.iter().position(|f| *f == a.focus);
    let list = rows
        .iter()
        .map(|f| {
            let n = &a.nodes[f.node];
            let protocol = f.protocol.map(|i| &n.protocols[i]);
            let nested = protocol.is_some() && a.nodes.len() > 1;
            let current = a
                .current()
                .is_some_and(|l| l.node == n.id && protocol.is_none_or(|(p, _)| *p == l.protocol));
            let gutter = a.ui.line_gutter(nested, current, a.enabled());
            let budget = 16 - gutter.width();
            let name =
                protocol.map_or_else(|| node_name(a, f.node), |(p, _)| p.as_str().to_owned());
            let name = Span::raw(pad_right_display(
                &truncate_display(&name, budget - 1),
                budget,
            ));
            let mut spans = vec![gutter, name];
            let delay = probe_delay(a, n, f.protocol);
            if delay.content != "—" {
                spans.push(delay);
            }
            Line::from(spans)
        })
        .collect();
    (list, selected)
}

fn preview(a: &AppState, width: usize) -> (Vec<Row>, [Row; 2]) {
    let t = |z, e| a.t(z, e);
    let Some(n) = a.nodes.get(a.focus.node) else {
        return Default::default();
    };
    let p = a.focus.protocol.map(|i| n.protocols[i].0);
    let active = a
        .current()
        .is_some_and(|l| l.node == n.id && p.is_none_or(|p| l.protocol == p));
    let (label, role) = if a.enabled() {
        (t("正在使用", "In use"), Role::Ok)
    } else {
        (t("已保存", "Saved"), Role::Muted)
    };
    let name = node_name(a, a.focus.node);
    let note = n.note.as_deref().filter(|_| !a.privacy_mask);
    let heading = |name: &str| {
        if !active {
            return Line::from(Span::raw(truncate_display(name, width)).bold());
        }
        Line::from(vec![
            Span::raw(truncate_display(
                name,
                width.saturating_sub(sbm_ui::display_width(label) + 3),
            ))
            .bold(),
            a.ui.span(format!("   {label}"), role),
        ])
    };
    let mut full = vec![];
    if let Some(p) = p {
        let [transport, summary, first, second] = guide(&a.ui, p, n.tls);
        if a.nodes.len() == 1 {
            let (_, summary, protection) = node_usage(a, n, width);
            let budget = summary
                .as_ref()
                .map_or(width, |s| width.saturating_sub(s.width() + 2));
            let mut header = Line::from(Span::raw(truncate_display(&name, budget)).bold());
            if let Some(value) = summary {
                header.spans.push(Span::raw("  "));
                header.spans.extend(value.spans);
            }
            full.push(header);
            if let Some(text) = protection {
                full.push(Line::from(
                    a.ui.span(truncate_display(&text, width), Role::Warn),
                ));
            }
            if let Some(note) = note {
                full.push(Line::from(
                    a.ui.span(truncate_display(note, width), Role::Muted),
                ));
                full.push(Line::default());
            }
        }
        full.extend([
            heading(p.as_str()),
            Line::from(transport).dim(),
            summary.into(),
            first.into(),
            second.into(),
        ]);
        let hint = t("d 诊断当前连接", "d Check live connection");
        if a.nodes.len() > 1 {
            full.push(Line::from(hint).dim());
        }
        let short = Line::from(vec![
            pad_right_display(p.as_str(), 11).into(),
            Span::raw(pad_right_display(transport, 10)).dim(),
            Span::raw(format!("  {hint}")).dim(),
        ]);
        return (full, [short, summary.into()]);
    }
    let title = heading(&name);
    full.push(title.clone());
    if let Some(note) = note {
        full.extend(note_lines(&a.ui, note, width));
        full.push(Line::default());
    }
    let latency = field(a, t("延迟", "Latency"), probe_delay(a, n, None));
    full.push(latency.clone());
    let protocols = n
        .protocols
        .iter()
        .map(|(p, _)| p.as_str())
        .collect::<Vec<_>>()
        .join(" · ");
    if sbm_ui::display_width(&protocols) + label_width(a) > width {
        full.push(Line::from(t("协议", "Protocols")).dim());
        full.push(protocols.into());
    } else {
        full.push(field(a, t("协议", "Protocols"), protocols.into()));
    }
    let (usage, summary, _) = node_usage(a, n, width);
    let second = summary.unwrap_or(latency);
    full.extend(usage);
    (full, [title, second])
}

fn ttfb(a: &AppState, ms: Option<f64>) -> Span<'static> {
    match ms {
        Some(ms) => a.ui.latency(ms),
        None => a.ui.span("—", Role::Muted),
    }
}

fn site(a: &AppState, item: &crate::commands::CheckTargetResult) -> Row {
    use sbc_core::diagnostic::CheckPreset;
    static IDS: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
        CheckPreset::All
            .targets()
            .into_iter()
            .map(|t| t.id)
            .collect()
    });
    let id = if a.privacy_mask && !IDS.contains(&item.id) {
        "•••".into()
    } else {
        clean(&item.id)
    };
    let (mark, role) = if item.total == 0 {
        ("·", Role::Muted)
    } else if item.ok {
        (a.ui.glyphs.ok, Role::Ok)
    } else {
        (a.ui.glyphs.err, Role::Error)
    };
    let mut spans = vec![
        a.ui.span(mark, role),
        format!(" {}", pad_right_display(&id, 11)).into(),
        ttfb(a, item.median_ttfb_ms),
    ];
    if let Some(code) = item.http_status {
        spans.push(a.ui.span(format!("  {code}"), role));
    } else if !item.issue.is_empty() {
        spans.push(a.ui.span(
            if a.privacy_mask {
                "  •••".into()
            } else {
                format!("  {}", clean(&item.issue))
            },
            role,
        ));
    }
    Line::from(spans)
}

fn ip_row(a: &AppState, family: &str, ip: Option<&str>, error: bool, ms: Option<f64>) -> Row {
    let value = if error {
        a.ui.span(a.t("失败", "Failed"), Role::Error)
    } else if let Some(ip) = ip {
        if a.privacy_mask {
            a.ui.span("•••", Role::Muted)
        } else {
            clean(ip).into()
        }
    } else {
        a.ui.span("—", Role::Muted)
    };
    let mut row = field(a, family, value);
    if !error && ms.is_some() {
        row.spans.extend([" (".into(), ttfb(a, ms), ")".into()]);
    }
    row
}

fn diagnostic(a: &AppState, width: usize) -> (Vec<Row>, [Row; 2]) {
    let t = |z, e| a.t(z, e);
    let d = &a.diag;
    let ip = d.ip.as_ref();
    let strategy = a
        .status
        .as_ref()
        .and_then(|s| s.live_route)
        .map_or("—", |r| route(&a.ui, r));
    let title = format!("{} · {strategy}", t("当前路径出口", "Observed exit"));
    let mut full = vec![Line::from(title.clone()).bold()];
    if let Some(l) = a.live() {
        let protocol = l.protocol.as_str();
        if full[0].width() + 3 + protocol.len() <= width {
            full[0]
                .spans
                .push(a.ui.span(format!(" · {protocol}"), Role::Accent));
        } else if full[0].width() + 1 + protocol.len() <= width {
            full[0]
                .spans
                .push(a.ui.span(format!(" {protocol}"), Role::Accent));
        } else {
            full.push(field(
                a,
                t("协议", "Protocol"),
                a.ui.span(protocol, Role::Accent),
            ));
        }
    }
    let compact_heading = full[0].clone();
    let v4 = ip_row(
        a,
        "IPv4",
        ip.and_then(|i| i.ipv4.as_deref()),
        ip.is_some_and(|i| i.ipv4_error.is_some()),
        ip.and_then(|i| i.ipv4_ttfb_ms),
    );
    full.push(v4.clone());
    if !a.privacy_mask
        && let Some(details) = ip
            .filter(|i| i.ipv4.is_some() && i.ipv4_error.is_none())
            .and_then(|i| i.details.as_ref())
    {
        let asn = if details.asn > 0 {
            format!("AS{}", details.asn)
        } else {
            String::new()
        };
        for (label, parts) in [
            (t("位置", "Location"), [&details.country, &details.city]),
            (t("网络", "Network"), [&asn, &details.organization]),
        ] {
            let mut deduped: Vec<String> = Vec::with_capacity(2);
            for raw in parts {
                let text = clean(raw);
                if !text.is_empty()
                    && !deduped
                        .last()
                        .is_some_and(|prev| prev.eq_ignore_ascii_case(&text))
                {
                    deduped.push(text);
                }
            }
            if !deduped.is_empty() {
                full.push(field(a, label, deduped.join(" · ").into()));
            }
        }
    }
    if a.dual_stack || ip.is_some_and(|i| i.ipv6.is_some() || i.ipv6_error.is_some()) {
        full.push(ip_row(
            a,
            "IPv6",
            ip.and_then(|i| i.ipv6.as_deref()),
            ip.is_some_and(|i| i.ipv6_error.is_some()),
            ip.and_then(|i| i.ipv6_ttfb_ms),
        ));
    }
    let latency = ttfb(a, d.latency.map(|ms| ms as f64));
    full.push(field(a, t("线路 TTFB", "Line TTFB"), latency.clone()));
    let speed = if a.busy == Some(E::Speed) {
        a.ui.span(spinner(a.frame), Role::Accent)
    } else if let Some(s) = &d.speed {
        match s.mbit_per_second.filter(|_| s.passed(true)) {
            Some(rate) => a.ui.span(
                format!("{rate:.1} Mbps"),
                if rate >= 50. {
                    Role::Ok
                } else if rate >= 10. {
                    Role::Accent
                } else {
                    Role::Warn
                },
            ),
            None => a.ui.span(t("失败", "Failed"), Role::Error),
        }
    } else {
        a.ui.span("—", Role::Muted)
    };
    full.push(field(a, t("下载", "Download"), speed.clone()));
    if a.page == Page::Diagnostics {
        let sites = if d.sites.is_empty() {
            a.ui.span("—", Role::Muted)
        } else {
            format!(
                "{}/{}",
                d.sites.iter().filter(|s| s.ok).count(),
                d.sites.len()
            )
            .into()
        };
        full.push(field(a, t("站点", "Sites"), sites));
        if !a.privacy_mask {
            let selected = d.sites.get(a.details_index);
            for text in [
                d.speed.as_ref().map(|s| &s.issue),
                ip.and_then(|i| i.ipv4_error.as_ref()),
                ip.and_then(|i| i.ipv6_error.as_ref()),
                selected.map(|s| &s.url),
                selected.map(|s| &s.issue),
            ]
            .into_iter()
            .flatten()
            .filter(|s| !s.is_empty())
            {
                full.push(Line::from(clean(text)).dim());
            }
        }
    } else {
        full.extend(d.sites.iter().take(3).map(|s| site(a, s)));
        full.push(Line::from(t("v 详情", "v Details")).dim());
    }
    let mut short_spans = vec![v4.spans[1].clone()];
    short_spans.push(Span::styled(
        format!("  {}", latency.content),
        latency.style,
    ));
    if d.speed.is_some() || a.busy == Some(E::Speed) {
        short_spans.push(Span::styled(format!("  {}", speed.content), speed.style));
    }
    let short = Line::from(short_spans);
    (full, [compact_heading, short])
}

fn version(a: &AppState, raw: &str) -> String {
    // Do not echo arbitrary strings in prerelease/build identifiers, even if valid SemVer.
    if a.privacy_mask
        && (!raw.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || sbc_core::model::compare_semver(raw, raw).is_err())
    {
        return "—".into();
    }
    sanitize_version_text(raw).unwrap_or_else(|| "—".into())
}

fn upgrade_banner(a: &AppState, width: usize) -> Option<Row> {
    if a.needs_reopen() {
        return Some(
            a.t("新版本已就绪 · 请重新打开 sbc", "Update saved · Reopen sbc")
                .into(),
        );
    }
    let notice = UpgradeNotice::from(a.visible_pending_upgrade()?);
    let labels: Vec<_> = upgrade_components(&notice)
        .map(|(name, v)| format!("{name} {}", version(a, &v)))
        .collect();
    let components = labels.join(a.t("、", ", "));
    let hint = a.t(" · u 更新", " · u Upgrade");
    let full = format!("{}{components}{hint}", a.t("发现新版本：", "Update: "));
    if sbm_ui::display_width(&full) <= width {
        return Some(full.into());
    }
    let budget = width.saturating_sub(sbm_ui::display_width(hint));
    let short = if labels.len() == 2 && sbm_ui::display_width(&components) > budget {
        "sbc + sing-box".into()
    } else {
        truncate_display(&components, budget)
    };
    Some(format!("{short}{hint}").into())
}

fn upgrade_progress(a: &AppState) -> String {
    use UpgradeProgress as P;
    match &a.upgrade_progress {
        None => a.t("正在更新", "Upgrading").into(),
        Some(P::FetchingManifest) => a.t("检查更新", "Fetching manifest").into(),
        Some(P::Downloading { .. }) if a.privacy_mask => a.t("下载中", "Downloading").into(),
        Some(P::Downloading {
            received, total, ..
        }) => {
            let mut label = format!("{} {}", a.t("下载", "Download"), format_bytes(*received));
            if let Some(size) = total.filter(|n| *n > 0) {
                let percent = u128::from((*received).min(size)) * 100 / u128::from(size);
                label.push_str(&format!(" {percent}%"));
            }
            label
        }
        Some(P::Retry {
            attempt,
            max_attempts,
            ..
        }) => format!("{} {attempt}/{max_attempts}", a.t("重试", "Retry")),
        Some(P::Verifying) => a.t("校验中", "Verifying").into(),
        Some(P::Activating) => a.t("正在生效", "Activating").into(),
    }
}

fn upgrade_outcome(a: &AppState, report: &UpdateReport, screen: &mut Screen) {
    let t = |z, e| a.t(z, e);
    let retry = report.pending_activation_retry
        || report.activation_error.is_some()
        || report.activation == ActivationStatus::Failed;
    let summary = if retry {
        if report.disk_committed || report.upgraded {
            t("已保存，请重试启用", "Saved; retry activation")
        } else {
            t("请重试启用", "Retry activation")
        }
    } else if report.upgraded {
        t("更新已完成", "Update saved")
    } else if report.activation == ActivationStatus::Applied {
        t("服务已生效", "Service activated")
    } else {
        t("已是最新版本", "Already up to date")
    };
    let mut actions = vec![];
    if report.tun_reapply_needed {
        actions.push(t("请重新应用 TUN", "Reapply TUN"));
    }
    if report.software_only {
        actions.push(t("仅更新程序", "Software only"));
    }
    // Home already has a persistent reopen banner.
    if report.sbc_updated && a.page != Page::Home {
        actions.push(t("请重新打开 sbc", "Reopen sbc"));
    }
    screen.detail.insert(0, summary.into());
    if actions.is_empty() {
        screen.compact[1] = summary.into();
    } else {
        let actions = Line::from(actions.join(" · "));
        screen.detail.insert(1, actions.clone());
        screen.compact[1] = actions;
        // Don't displace a persistent warning in the two-row compact preview.
        if a.page == Page::Home && warning(a).is_some() {
            screen.heading = summary.into();
        } else {
            screen.compact[0] = summary.into();
        }
    }
}

fn dialog(a: &AppState, popup: Popup, width: u16, height: u16) -> Dialog {
    let ui = &a.ui;
    let t = |z, e| ui.t(z, e);
    let mut info = vec![];
    let marker = |label: &str, active: bool| {
        Line::from(vec![
            ui.span(ui.mark(active), if active { Role::Ok } else { Role::Muted }),
            Span::raw(format!("  {label}")),
        ])
    };
    let (title, items) = match popup {
        Popup::Menu => (
            t("菜单", "Menu"),
            vec![
                t("诊断当前连接", "Check live connection").into(),
                t("连接与日志", "Connections & logs").into(),
                t("订阅与更新", "Subscription & updates").into(),
                t("工作模式", "Capture mode").into(),
                t("生效范围", "Proxy scopes").into(),
                t("快捷键", "Shortcuts").into(),
            ],
        ),
        Popup::Route => {
            if let Some(&route) = ROUTE_STRATEGIES.get(a.choice) {
                info = route_info(ui, route, width, height);
            }
            (
                t("分流", "Route"),
                ROUTE_STRATEGIES
                    .into_iter()
                    .map(|r| {
                        marker(
                            route(ui, r),
                            if a.enabled() {
                                a.status.as_ref().and_then(|s| s.live_route) == Some(r)
                            } else {
                                a.route() == r
                            },
                        )
                    })
                    .collect(),
            )
        }
        Popup::Mode => {
            let active = a.config.capture_mode;
            let mut modes = vec![marker(t("常规代理", "Proxy"), active == CaptureMode::Proxy)];
            if cfg!(target_os = "linux") {
                modes.push(marker(
                    t("Linux TUN 全局接管", "Linux TUN"),
                    active == CaptureMode::Tun,
                ));
            }
            if let Some(tun) = &a.state.active_tun {
                if a.privacy_mask {
                    info.push(t("TUN 已生效", "TUN active").into());
                } else {
                    info.push(ui.field(t("生效时间", "Applied"), &clean(&tun.since)));
                }
                if tun.tun_update_available {
                    let action = if width < 33 {
                        "Choose TUN to update"
                    } else {
                        "Choose TUN to update config"
                    };
                    info.push(t("重选 TUN 可更新配置", action).into());
                }
            }
            if let Some(s) = &a.status
                && let Some(l) = &s.lines.saved_line
            {
                info.push(ui.field(t("已保存", "Saved"), &line_label(a, l)));
            }
            (t("工作模式", "Capture mode"), modes)
        }
        Popup::Subscription => {
            if a.privacy_mask {
                if !ui.zh && width < 35 {
                    info.extend(["[Subscription details".into(), "hidden]".into()]);
                } else {
                    info.push(
                        t("[隐私模式已隐藏订阅详情]", "[Subscription details hidden]").into(),
                    );
                }
            } else if let Some(s) = &a.status {
                info.extend(
                    s.usage_lines(ui.zh, true)
                        .into_iter()
                        .map(|line| Line::from(clean(&line))),
                );
                info.push(ui.field(
                    t("账号", "Account"),
                    &clean(s.account.as_deref().unwrap_or("—")),
                ));
                if let Some(u) = &s.usage {
                    info.push(ui.field(
                        t("已记录用量", "Recorded usage"),
                        &format_bytes(u.billed_bytes()),
                    ));
                }
                info.push(ui.field(
                    t("上次刷新", "Last refresh"),
                    &clean(s.last_refresh_at.as_deref().unwrap_or("—")),
                ));
                info.push(ui.field("sbc", &clean(&s.sbc_version)));
                info.push(ui.field(
                    "sing-box",
                    &clean(s.sing_box_version.as_deref().unwrap_or("—")),
                ));
                if let Some(u) = &s.pending_upgrade {
                    for v in [&u.sbc_version, &u.sing_box_version].into_iter().flatten() {
                        info.push(ui.field(t("可用更新", "Available"), &clean(v)));
                    }
                }
            }
            (
                t("订阅与更新", "Subscription & updates"),
                vec![
                    t("刷新订阅与规则", "Refresh subscription & rules").into(),
                    t("更新客户端与内核…", "Upgrade client & core…").into(),
                ],
            )
        }
        Popup::Scopes => {
            let cfg = &a.config.proxy_scopes;
            let items = vec![
                marker(t("终端 Shell", "Shell"), cfg.shell),
                marker(t("桌面应用", "Desktop"), cfg.desktop),
            ];
            info.push(t("常规代理下自动生效的范围", "Saved proxy preferences").into());
            if let Some(s) = &a.status {
                info.push(ui.field(
                    t("桌面代理", "Desktop now"),
                    match s.desktop_scope_state.as_str() {
                        "on" => "on",
                        "off" => "off",
                        "other" => "other",
                        _ => "unavailable",
                    },
                ));
            }
            (t("生效范围", "Proxy scopes"), items)
        }
        Popup::ConfirmUpgrade => {
            // At 32×10 the dialog has 26 columns and four information rows.
            let columns = usize::from(width.min(62).saturating_sub(6));
            let compact = columns < 42;
            let mut title = t("更新客户端与内核？", "Upgrade client and core?");
            if let Some(status) = &a.status
                && let Some(pending) = &status.pending_upgrade
            {
                for (name, target) in upgrade_components(&UpgradeNotice::from(pending)) {
                    let current = if name == "sbc" {
                        Some(
                            status
                                .installed_sbc_version
                                .as_deref()
                                .unwrap_or(&status.sbc_version),
                        )
                    } else {
                        status.sing_box_version.as_deref()
                    }
                    .map(|raw| version(a, raw))
                    .unwrap_or_else(|| "—".into());
                    let label = if compact {
                        title = t("更新？上次检查：", "Upgrade? Last check:");
                        ""
                    } else if info.is_empty() {
                        t("上次检查：", "Last check: ")
                    } else {
                        ""
                    };
                    let budget =
                        columns.saturating_sub(sbm_ui::display_width(label) + name.len() + 4) / 2;
                    let current = truncate_display(&current, budget);
                    let target = truncate_display(&version(a, &target), budget);
                    let mut spans = vec![format!("{label}{name} {current} → ").into()];
                    spans.extend(ui.version_diff(&current, &target));
                    info.push(Line::from(spans));
                }
            }
            let copy = if compact {
                [
                    t("确认后重新检查并安装更新", "Re-check & install updates"),
                    t("连接可能短暂中断。", "Connection may drop."),
                ]
            } else {
                [
                    t(
                        "确认后重新检查并安装可用更新，",
                        "Re-checks and installs available updates.",
                    ),
                    t("连接可能短暂中断。", "Connection may drop briefly."),
                ]
            };
            info.extend(copy.map(Line::from));
            (
                title,
                vec![t("取消", "Cancel").into(), t("确认", "Confirm").into()],
            )
        }
        Popup::Help => {
            info.extend(
                [
                    t(
                        "↑↓ / k j   浏览      → / l   展开协议",
                        "↑↓ / k j   Browse    → / l   Expand",
                    ),
                    t(
                        "← / h      返回      ↵ / 空格   确认",
                        "← / h      Back      ↵ / Space   Select",
                    ),
                    t(
                        "o   开关       r   分流       m   菜单",
                        "o   Power     r   Route     m   Menu",
                    ),
                    t("M   隐私遮罩", "M   Privacy mask"),
                    t("u   更新客户端与内核", "u   Upgrade client & core"),
                    t(
                        "p   比较可选线路延迟，不切换",
                        "p   Compare line latency without switching",
                    ),
                    t(
                        "d   诊断当前连接     s   测当前下载速度",
                        "d   Check live path   s   Test live download",
                    ),
                    t(
                        "v   诊断详情         R   刷新状态与用量",
                        "v   Diagnostics      R   Update status & usage",
                    ),
                    t(
                        "L   English          q   退出",
                        "L   中文             q   Quit",
                    ),
                ]
                .map(Line::from),
            );
            (t("快捷键", "Shortcuts"), vec![])
        }
    };
    debug_assert_eq!(items.len(), popup.count());
    Dialog { title, info, items }
}

fn page(a: &AppState, area: ratatui::layout::Rect) -> Screen {
    let ui = &a.ui;
    let t = |z, e| ui.t(z, e);
    let back = ("Esc", t("返回", "Back"));
    let (content_width, inspector_width) = tui::pane_widths(area, true);
    let mut s = Screen {
        status: status(a, content_width),
        banner: None,
        heading: Line::default(),
        rows: vec![],
        cursor: Some(a.details_index),
        detail: vec![],
        compact: Default::default(),
        keys: vec![],
    };
    match a.page {
        Page::Home => {
            s.banner =
                upgrade_banner(a, content_width).map(|row| row.style(ui.style(Role::Accent)));
            s.heading = if a.nodes.len() == 1 {
                t("协议", "Protocols")
            } else {
                t("节点", "Nodes")
            }
            .into();
            (s.rows, s.cursor) = line_rows(a);
            (s.detail, s.compact) = if a.diag.visible {
                diagnostic(a, inspector_width)
            } else {
                preview(a, inspector_width)
            };
            if let Some(warning) = warning(a) {
                let warning = Line::from(ui.span(warning, Role::Warn));
                s.detail.insert(0, warning.clone());
                s.compact[0] = warning;
            }
            let action = if a.focus.protocol.is_none() {
                t("展开", "Expand")
            } else if a.enabled() {
                t("切换", "Switch")
            } else {
                t("保存", "Save")
            };
            let select_key = if content_width < 40 {
                "↵"
            } else {
                t("↵/空格", "↵/Space")
            };
            let power_hint = (
                "o",
                if a.enabled() {
                    t("关闭", "Off")
                } else {
                    t("开启", "On")
                },
            );
            let has_upgrade = s.banner.is_some() && !a.needs_reopen();
            s.keys = vec![
                power_hint,
                (select_key, action),
                ("r", t("分流", "Route")),
                ("p", t("延迟", "Probe")),
                ("d", t("诊断", "Check")),
                ("s", t("测速", "Speed")),
                ("m", t("菜单", "Menu")),
                ("q", t("退出", "Quit")),
            ];
            if has_upgrade {
                s.keys.insert(0, ("u", t("更新", "Upgrade")));
            }
        }
        Page::Diagnostics => {
            s.heading = format!(
                "{} · {}{}",
                t("站点", "Sites"),
                preset_label(a.preset),
                if a.dual_stack { " · IPv6" } else { "" }
            )
            .into();
            s.rows = a.diag.sites.iter().map(|item| site(a, item)).collect();
            (s.detail, s.compact) = diagnostic(a, inspector_width);
            s.keys = vec![
                ("d", t("当前连接", "Live")),
                ("s", t("测速", "Speed")),
                ("i", "IP"),
                ("v", "IPv6"),
                ("m", t("测试组", "Preset")),
                ("c", t("测连通", "Sites")),
                back,
            ];
        }
        Page::Connections => {
            let conns = a.filtered_connections();
            let title = t("连接", "Connections");
            let filtered = a.conn_filtering || !a.conn_filter.is_empty();
            s.heading = if filtered && a.privacy_mask {
                format!("{title} · {} · {}", conns.len(), t("筛选中", "filtered"))
            } else if filtered {
                format!(
                    "{title} / {}{}",
                    clean(&a.conn_filter),
                    if a.conn_filtering { "_" } else { "" }
                )
            } else {
                format!("{title} · {}", conns.len())
            }
            .into();
            for (i, c) in conns.iter().enumerate() {
                let m = &c.metadata;
                let flow = || {
                    format!(
                        "↓ {}   ↑ {}",
                        format_bytes(c.download),
                        format_bytes(c.upload)
                    )
                };
                if a.privacy_mask {
                    let network = match m.network.as_str() {
                        "tcp" => "tcp",
                        "udp" => "udp",
                        _ => "conn",
                    };
                    let label = format!("{} #{} · {network}", t("连接", "Conn"), i + 1);
                    s.rows.push(label.clone().into());
                    if i == a.details_index {
                        s.compact = [label.into(), flow().into()];
                        s.detail = s.compact.to_vec();
                    }
                    continue;
                }
                let host = clean(if m.host.is_empty() {
                    &m.destination_ip
                } else {
                    &m.host
                });
                s.rows.push(host.clone().into());
                if i == a.details_index {
                    let flow = flow();
                    let path = clean(&c.chains.join(" → "));
                    s.detail = vec![
                        Line::from(host).bold(),
                        clean(&format!("{} :{}", m.network, m.destination_port)).into(),
                        flow.clone().into(),
                        path.clone().into(),
                        clean(&format!("{} {}", c.rule, c.rule_payload)).into(),
                    ];
                    s.compact = [flow.into(), path.into()];
                }
            }
            s.keys = vec![
                ("/", t("筛选", "Filter")),
                ("x", t("断开", "Close")),
                ("t", t("日志", "Logs")),
                back,
            ];
        }
        Page::Logs if a.privacy_mask => {
            let message = t(
                "隐私模式已开启 · 日志已隐藏（按 M 显示）",
                "Privacy mode on · Logs hidden (M to reveal)",
            );
            if content_width >= sbm_ui::display_width(message) {
                s.banner = Some(message.into());
            } else {
                s.heading = t("隐私模式已开启", "Privacy mode on").into();
                s.compact[0] = t("日志已隐藏（按 M 显示）", "Logs hidden (M to reveal)").into();
            }
            s.keys = vec![("t", t("连接", "Connections")), back];
        }
        Page::Logs => {
            s.heading = if a.logs_follow {
                t("日志 · 实时", "Logs · Following")
            } else {
                t("日志", "Logs")
            }
            .into();
            s.rows = a.logs.iter().cloned().map(Line::from).collect();
            if let Some(line) = a.logs.get(a.details_index) {
                let mut rest = &line[..];
                while !rest.is_empty() && s.detail.len() < 15 {
                    let end = rest
                        .char_indices()
                        .nth(24)
                        .map_or(rest.len(), |(idx, _)| idx);
                    let (part, remaining) = rest.split_at(end);
                    rest = remaining;
                    s.detail.push(part.to_owned().into());
                }
                for (short, row) in s.compact.iter_mut().zip(&s.detail) {
                    *short = row.clone();
                }
            }
            s.keys = vec![
                ("f", t("实时", "Follow")),
                ("t", t("连接", "Connections")),
                back,
            ];
        }
    }
    let mask = ("M", t("隐私遮罩", "Privacy mask"));
    let needed: usize = s
        .keys
        .iter()
        .chain([&mask])
        .map(|(key, label)| sbm_ui::display_width(key) + sbm_ui::display_width(label) + 2)
        .sum();
    if needed <= content_width + 1 {
        s.keys.insert(s.keys.len() - 1, mask);
    }
    if let Some((feedback, _)) = &a.notice {
        let message = match feedback {
            Feedback::Text(_) if a.privacy_mask => {
                Some(t("提示已隐藏（隐私模式）", "Notice hidden in privacy mode").into())
            }
            Feedback::Text(text) => Some(text.clone()),
            Feedback::Message(zh, en) | Feedback::Refresh(zh, en, _) => Some(t(zh, en).to_owned()),
            Feedback::Upgrade(report) => {
                upgrade_outcome(a, report, &mut s);
                None
            }
        };
        if let Some(message) = message {
            s.detail.insert(0, message.clone().into());
            s.compact[1] = message.into();
        }
        if a.page == Page::Logs && a.privacy_mask && s.banner.is_none() {
            s.compact[0] = t("日志已隐藏（按 M 显示）", "Logs hidden (M to reveal)").into();
        }
    }
    if let Some(effect) = &a.busy {
        let action = match effect {
            E::Probe => format!(
                "{} {}/{}",
                t("延迟", "Probe"),
                a.delays.len(),
                a.nodes.iter().map(|n| n.protocols.len()).sum::<usize>()
            ),
            E::Speed => t("正在测下载速度", "Live download").into(),
            E::Diagnose | E::Sites(_) | E::Ip(_) => t("诊断当前连接", "Checking live path").into(),
            E::Refresh => t("刷新订阅", "Refreshing").into(),
            E::Upgrade => upgrade_progress(a),
            E::Status => t("读取状态", "Reading status").into(),
            _ => t("正在应用", "Applying").into(),
        };
        s.heading = Line::from(vec![
            Span::raw(format!("{action}  ")).bold(),
            ui.span(spinner(a.frame), Role::Accent),
        ]);
    }
    s
}

pub fn draw(f: &mut Frame, a: &mut AppState) {
    a.list = tui::draw(
        f,
        &a.ui,
        if a.privacy_mask {
            Header::SbcMasked(a.ui.power(a.enabled()))
        } else {
            Header::Sbc(a.ui.power(a.enabled()))
        },
        page(a, f.area()),
        a.popup
            .map(|p| (dialog(a, p, f.area().width, f.area().height), a.choice)),
        "sbc",
    );
}
