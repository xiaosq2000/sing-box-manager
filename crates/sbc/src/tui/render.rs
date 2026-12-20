//! Terminal-default colors. Only the focus pointer uses an accent.
use super::app::{
    AppEffect as E, AppState, Feedback, Page, Popup, UpgradeProgress, clean, preset_label,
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
    GlyphMode, format_bytes, pad_right_display, truncate_display,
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

fn guide(ui: &Ui, protocol: Protocol, tls: bool) -> [&'static str; 4] {
    let t = |z, e| ui.t(z, e);
    match protocol {
        Protocol::Hysteria2 => [
            "QUIC / UDP",
            t(
                "适合并行下载，需要 UDP 支持。",
                "Parallel downloads. Needs UDP.",
            ),
            t(
                "多条数据流共享一条 QUIC 连接。",
                "Streams share a QUIC connection.",
            ),
            t(
                "一条流丢包时，其他流仍可继续。",
                "Loss need not stall other streams.",
            ),
        ],
        Protocol::Trojan => [
            if tls { "TCP + TLS" } else { "TCP" },
            t("网络限制 UDP 时可选。", "Try this if UDP is blocked."),
            t("TCP 按顺序交付数据。", "TCP delivers data in order."),
            t(
                "丢包时，后续数据要等重传完成。",
                "Lost packets can delay later data.",
            ),
        ],
        Protocol::Naive => [
            "HTTPS",
            t("适合允许 HTTPS 的网络。", "For networks that allow HTTPS."),
            t(
                "通过 HTTPS 代理转发连接。",
                "Tunnels connections over HTTPS.",
            ),
            t(
                "TCP 丢包时可能出现等待。",
                "TCP packet loss may cause delays.",
            ),
        ],
        Protocol::Snell => [
            "Snell v6",
            t("适合使用 Snell 的设备。", "For devices with Snell support."),
            t("使用预共享密钥验证连接。", "Uses a pre-shared key."),
            t(
                "两端都需要支持相同版本。",
                "Both ends need matching versions.",
            ),
        ],
    }
}

fn power(a: &AppState) -> Row {
    let icon = match (a.ui.glyphs.mode, a.enabled()) {
        (GlyphMode::NerdFont, true) => "\u{f205}",
        (GlyphMode::NerdFont, false) => "\u{f204}",
        _ => a.ui.mark(a.enabled()),
    };
    let (state, action) = if a.enabled() {
        (a.t("已开启", "On"), a.t("关闭", "Turn off"))
    } else {
        (a.t("已关闭", "Off"), a.t("开启", "Turn on"))
    };
    Line::from(format!("{icon} {state}  [o {action}]")).bold()
}

fn status(a: &AppState) -> Row {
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
    let label = a
        .current()
        .map_or_else(|| a.t("线路未知", "Line unknown").to_owned(), |l| l.label());
    let route = if a.enabled()
        && a.status
            .as_ref()
            .is_none_or(|s| !s.core_ready || s.live_route.is_none())
    {
        a.t("路由未知", "Route unknown")
    } else {
        route(&a.ui, a.route())
    };
    Line::from(vec![
        label.into(),
        Span::raw(format!("   {mode} · {route}")).dim(),
    ])
}

fn warning(a: &AppState) -> Option<String> {
    let s = a.status.as_ref()?;
    let t = |z, e| a.t(z, e);
    let msg = if !s.installed {
        t("尚未安装 · sbc install", "Not installed · sbc install")
    } else if s.pending_activation_retry {
        t("已保存 · 请重试激活", "Saved · Retry activation")
    } else if s.lines.tun_reapply_needed {
        t("TUN 使用旧快照 · m 重新应用", "TUN outdated · m Reapply")
    } else if a.nodes.is_empty() {
        t("无可用线路 · 请刷新订阅", "No lines · Refresh subscription")
    } else if s.proxy_snapshot == Some(ProxySnapshot::Failed) {
        t("代理应用失败 · 查看日志", "Apply failed · Check logs")
    } else if s.proxy_snapshot == Some(ProxySnapshot::Pending) {
        t("已保存 · 等待代理应用", "Saved · Apply pending")
    } else if s.proxy_snapshot == Some(ProxySnapshot::Unknown) && a.state.has_rule_snapshots() {
        t("代理快照未确认", "Proxy snapshot unconfirmed")
    } else if a.enabled() && a.live().is_none() {
        t("无法确认当前连接", "Live connection unconfirmed")
    } else if let Some(reason) = s.lines.selection_fallback {
        match reason {
            SelectionFallback::NodeRemoved => {
                t("原节点不可用 · 已回退", "Node removed · Using default")
            }
            SelectionFallback::ProtocolRemoved => {
                t("原协议不可用 · 已回退", "Protocol removed · Using default")
            }
            SelectionFallback::PolicyChanged => {
                t("策略变更 · 已回退", "Policy changed · Using default")
            }
        }
    } else if a.enabled() && s.lines.saved_line != s.lines.live_line {
        return s
            .lines
            .saved_line
            .as_ref()
            .map(|line| format!("{} {}", t("已保存", "Saved"), line.label()));
    } else {
        return None;
    };
    Some(msg.into())
}

fn line_rows(a: &AppState) -> (Vec<Row>, Option<usize>) {
    let rows = a.rows();
    let selected = rows.iter().position(|f| *f == a.focus);
    let list = rows
        .iter()
        .map(|f| {
            let n = &a.nodes[f.node];
            let protocol = f.protocol.map(|i| &n.protocols[i]);
            let name = match protocol {
                Some((p, _)) if a.nodes.len() > 1 => format!("   {}", p.as_str()),
                Some((p, _)) => p.as_str().to_owned(),
                None => truncate_display(&n.name, 15),
            };
            let mut spans = vec![Span::raw(pad_right_display(&name, 16))];
            let mut values = n
                .protocols
                .iter()
                .filter(|p| protocol.is_none_or(|target| target == *p))
                .filter_map(|(_, tag)| a.delays.get(tag));
            if let Some(first) = values.next() {
                let ms = std::iter::once(first).chain(values).flatten().min();
                let text = ms.map_or_else(
                    || a.t("  失败", "  Fail").into(),
                    |ms| format!("{ms:>3} ms"),
                );
                spans.push(Span::raw(text).dim());
            }
            if a.current()
                .is_some_and(|l| l.node == n.id && protocol.is_none_or(|(p, _)| *p == l.protocol))
            {
                spans.push(Span::raw(format!("  {}", a.ui.mark(a.enabled()))));
            }
            Line::from(spans)
        })
        .collect();
    (list, selected)
}

fn preview(a: &AppState) -> (Vec<Row>, [Row; 2]) {
    let t = |z, e| a.t(z, e);
    let Some(n) = a.nodes.get(a.focus.node) else {
        return (vec![], Default::default());
    };
    let p = a.focus.protocol.map(|i| n.protocols[i].0);
    let active = a
        .current()
        .is_some_and(|l| l.node == n.id && p.is_none_or(|p| l.protocol == p));
    let label = if !active {
        t("预览", "Preview")
    } else if a.enabled() {
        t("正在使用", "In use")
    } else {
        t("已保存", "Saved")
    };
    let name = p.map_or_else(|| n.name.clone(), |p| p.as_str().to_owned());
    let mut full = vec![Line::from(vec![
        Span::raw(name).bold(),
        Span::raw(format!("   {label}")).dim(),
    ])];
    let heading = |p: Protocol, transport: &str| {
        Line::from(vec![
            pad_right_display(p.as_str(), 11).into(),
            Span::raw(pad_right_display(transport, 10)).dim(),
        ])
    };
    let hint = t("d 诊断当前连接", "d Check live connection");
    let compact = if let Some(p) = p {
        let [transport, summary, first, second] = guide(&a.ui, p, n.tls);
        full.extend([
            Line::from(transport).dim(),
            summary.into(),
            first.into(),
            second.into(),
            Line::from(hint).dim(),
        ]);
        let mut h = heading(p, transport);
        h.spans.push(Span::raw(format!("  {hint}")).dim());
        [h, summary.into()]
    } else {
        let mut short = [Row::default(), Row::default()];
        for (i, (p, _)) in n.protocols.iter().enumerate() {
            let [transport, summary, ..] = guide(&a.ui, *p, n.tls);
            let mut h = heading(*p, transport);
            full.extend([h.clone(), Line::from(summary).dim()]);
            if i < 2 {
                h.spans.push(format!("  {summary}").into());
                short[i] = h;
            }
        }
        short
    };
    (full, compact)
}

fn site(a: &AppState, item: &crate::commands::CheckTargetResult) -> Row {
    let time = item
        .median_ttfb_ms
        .map_or_else(|| "—".to_string(), |ms| format!("{ms:.0} ms"));
    let value = if item.ok {
        time
    } else if let Some(code) = item.http_status {
        format!("HTTP {code}")
    } else {
        a.t("失败", "Failed").to_owned()
    };
    a.ui.field(&item.id, &value)
}

fn diagnostic(a: &AppState) -> (Vec<Row>, [Row; 2]) {
    let t = |z, e| a.t(z, e);
    let d = &a.diag;
    let ip = d.ip.as_ref().map_or("—", |ip| {
        ip.ipv4.as_deref().unwrap_or(t("失败", "Failed"))
    });
    let delay = d
        .latency
        .map_or_else(|| "—".into(), |ms| format!("{ms} ms"));
    let sites = if d.sites.is_empty() {
        "—".into()
    } else {
        format!(
            "{}/{}",
            d.sites.iter().filter(|s| s.ok).count(),
            d.sites.len()
        )
    };
    let speed = d.speed.as_ref().map(|s| {
        s.mbit_per_second.filter(|_| s.passed(true)).map_or_else(
            || t("失败", "Failed").to_owned(),
            |r| format!("{r:.1} Mbps"),
        )
    });
    let label = t("当前连接", "Live path");
    let title = format!(
        "{} · {}",
        label,
        a.live().map_or("—", |l| l.protocol.as_str())
    );
    let mut full = vec![
        Line::from(title).bold(),
        a.ui.field(t("出口 IP", "Exit IP"), ip),
    ];
    if let Some(res) = &d.ip
        && (res.ipv6.is_some() || res.ipv6_error.is_some())
    {
        full.push(a.ui.field(
            "IPv6",
            res.ipv6.as_deref().unwrap_or(t("不可用", "Unavailable")),
        ));
    }
    full.push(a.ui.field(t("线路延迟", "Line latency"), &delay));
    if let Some(speed) = &speed {
        full.push(a.ui.field(t("下载", "Download"), speed));
    }
    if a.page == Page::Diagnostics {
        full.push(a.ui.field(t("站点", "Sites"), &sites));
        if let Some(sample) = &d.speed
            && !sample.issue.is_empty()
        {
            full.push(clean(&sample.issue).into());
        }
        if let Some(err) = d.ip.as_ref().and_then(|ip| ip.ipv4_error.as_ref()) {
            full.push(clean(err).into());
        }
        if let Some(s) = d.sites.get(a.details_index) {
            full.push(Line::from(clean(&s.url)).dim());
            if !s.issue.is_empty() {
                full.push(clean(&s.issue).into());
            }
        }
    } else {
        full.extend(d.sites.iter().take(3).map(|s| site(a, s)));
        full.push(Line::from(t("v 详情", "v Details")).dim());
    }
    let summary = format!("{label}  {delay}   {} {sites}", t("站点", "Sites"));
    let short = Line::from(vec![
        format!("IP  {ip}").into(),
        speed.map(|s| format!("  {s}")).unwrap_or_default().into(),
        Span::raw(if a.page == Page::Home {
            t("  v 详情", "  v Details")
        } else {
            ""
        })
        .dim(),
    ]);
    (full, [summary.into(), short])
}

fn upgrade_banner(a: &AppState, width: usize) -> Option<Row> {
    if a.needs_reopen() {
        return Some(
            a.t("升级已保存 · 请重新打开 sbc", "Update saved · Reopen sbc")
                .into(),
        );
    }
    let notice = UpgradeNotice::from(a.visible_pending_upgrade()?);
    let labels: Vec<_> = upgrade_components(&notice)
        .map(|(name, v)| format!("{name} {v}"))
        .collect();
    let components = labels.join(a.t("、", ", "));
    let hint = a.t(" · u 升级", " · u Upgrade");
    let full = format!("{}{components}{hint}", a.t("有新版：", "Update: "));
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
        None => a.t("升级", "Upgrading").into(),
        Some(P::FetchingManifest) => a.t("获取清单", "Fetching manifest").into(),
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
        Some(P::Verifying) => a.t("验证中", "Verifying").into(),
        Some(P::Activating) => a.t("激活中", "Activating").into(),
    }
}

fn upgrade_outcome(a: &AppState, report: &UpdateReport, screen: &mut Screen) {
    let t = |z, e| a.t(z, e);
    let retry = report.pending_activation_retry
        || report.activation_error.is_some()
        || report.activation == ActivationStatus::Failed;
    let summary = if retry {
        if report.disk_committed || report.upgraded {
            t("已保存，请重试激活", "Saved; retry activation")
        } else {
            t("请重试激活", "Retry activation")
        }
    } else if report.upgraded {
        t("升级已保存", "Update saved")
    } else if report.activation == ActivationStatus::Applied {
        t("服务已激活", "Service activated")
    } else {
        t("已是最新版本", "Already up to date")
    };
    let mut actions = vec![];
    if report.tun_reapply_needed {
        actions.push(t("请重新应用 TUN", "Reapply TUN"));
    }
    if report.software_only {
        actions.push(t("仅软件", "Software only"));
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

fn dialog(a: &AppState, popup: Popup, width: u16) -> Dialog {
    let ui = &a.ui;
    let t = |z, e| ui.t(z, e);
    let mut info = vec![];
    let marker = |label: &str, active: bool| Line::from(format!("{}  {label}", ui.mark(active)));
    let (title, items) = match popup {
        Popup::Menu => (
            t("菜单", "Menu"),
            vec![
                t("诊断当前连接", "Check live connection").into(),
                t("连接与日志", "Connections & logs").into(),
                t("订阅与更新", "Subscription & updates").into(),
                t("捕获模式", "Capture mode").into(),
                t("代理范围", "Proxy scopes").into(),
                t("快捷键", "Shortcuts").into(),
            ],
        ),
        Popup::Route => (
            t("路由", "Route"),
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
        ),
        Popup::Mode => {
            let active = a.config.capture_mode;
            let mut modes = vec![marker(t("普通代理", "Proxy"), active == CaptureMode::Proxy)];
            if cfg!(target_os = "linux") {
                modes.push(marker("Linux TUN", active == CaptureMode::Tun));
            }
            if let Some(tun) = &a.state.active_tun {
                info.push(ui.field(t("已应用于", "Applied"), &clean(&tun.since)));
                if tun.tun_update_available {
                    info.push(
                        t(
                            "仍在使用旧快照，选择 TUN 重新应用。",
                            "Old snapshot in use. Choose TUN to reapply.",
                        )
                        .into(),
                    );
                }
            }
            if let Some(s) = &a.status
                && let Some(l) = &s.lines.saved_line
            {
                info.push(ui.field(t("已保存", "Saved"), &l.label()));
            }
            (t("捕获模式", "Capture mode"), modes)
        }
        Popup::Subscription => {
            if let Some(s) = &a.status {
                info.push(ui.field(
                    t("账户", "Account"),
                    &clean(s.account.as_deref().unwrap_or("—")),
                ));
                if let Some(u) = &s.usage {
                    let total = u
                        .plan_total_bytes
                        .map(|v| format!(" / {}", format_bytes(v)))
                        .unwrap_or_default();
                    info.push(ui.field(
                        t("本期用量", "Usage"),
                        &format!("{}{total}", format_bytes(u.billed_bytes())),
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
                    t("升级客户端与内核…", "Upgrade client & core…").into(),
                ],
            )
        }
        Popup::Scopes => {
            let cfg = &a.config.proxy_scopes;
            let items = vec![
                marker("Shell", cfg.shell),
                marker(t("桌面", "Desktop"), cfg.desktop),
            ];
            info.push(t("已保存的普通代理设置", "Saved proxy preferences").into());
            if let Some(s) = &a.status {
                info.push(ui.field(t("桌面状态", "Desktop now"), &clean(&s.desktop_scope_state)));
            }
            (t("代理范围", "Proxy scopes"), items)
        }
        Popup::ConfirmUpgrade => {
            // At 32×10 the dialog has 26 columns and four information rows.
            let columns = usize::from(width.min(62).saturating_sub(6));
            let compact = columns < 42;
            let mut title = t("升级客户端与内核？", "Upgrade client and core?");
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
                    .and_then(sanitize_version_text)
                    .unwrap_or_else(|| "—".into());
                    let label = if compact {
                        title = t("升级？上次检查：", "Upgrade? Last check:");
                        ""
                    } else if info.is_empty() {
                        t("上次检查：", "Last check: ")
                    } else {
                        ""
                    };
                    let budget =
                        columns.saturating_sub(sbm_ui::display_width(label) + name.len() + 4) / 2;
                    info.push(
                        format!(
                            "{label}{name} {} → {}",
                            truncate_display(&current, budget),
                            truncate_display(&target, budget)
                        )
                        .into(),
                    );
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
                        "o   开关       r   路由       m   菜单",
                        "o   Power     r   Route     m   Menu",
                    ),
                    t("u   升级客户端与内核", "u   Upgrade client & core"),
                    t(
                        "p   比较可选线路延迟，不切换",
                        "p   Compare line latency without switching",
                    ),
                    t(
                        "d   诊断当前连接     s   当前连接下载测速",
                        "d   Check live path   s   Test live download",
                    ),
                    t(
                        "v   诊断详情         R   更新状态与用量",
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

fn page(a: &AppState, width: u16) -> Screen {
    let ui = &a.ui;
    let t = |z, e| ui.t(z, e);
    let back = ("Esc", t("返回", "Back"));
    let mut s = Screen {
        status: status(a),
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
            s.banner = upgrade_banner(
                a,
                usize::from(
                    width
                        .saturating_sub(if width >= 60 { 6 } else { 2 })
                        .min(100),
                ),
            );
            s.heading = if a.nodes.len() == 1 {
                t("协议", "Protocols")
            } else {
                t("节点", "Nodes")
            }
            .into();
            (s.rows, s.cursor) = line_rows(a);
            (s.detail, s.compact) = if a.diag.visible {
                diagnostic(a)
            } else {
                preview(a)
            };
            if let Some(warning) = warning(a) {
                s.detail.insert(0, Line::from(warning.clone()));
                s.compact[0] = warning.into();
            }
            let action = if a.focus.protocol.is_none() {
                t("展开", "Expand")
            } else if a.enabled() {
                t("切换", "Switch")
            } else {
                t("保存", "Save")
            };
            s.keys = vec![
                (t("↵/空格", "↵/Space"), action),
                ("r", t("路由", "Route")),
                ("p", t("延迟", "Probe")),
                ("d", t("诊断", "Check")),
                ("s", t("下载", "Speed")),
                ("m", t("菜单", "Menu")),
                ("q", t("退出", "Quit")),
            ];
            if s.banner.is_some() && !a.needs_reopen() {
                s.keys.insert(0, ("u", t("升级", "Upgrade")));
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
            (s.detail, s.compact) = diagnostic(a);
            s.keys = vec![
                ("d", t("当前连接", "Live")),
                ("s", t("下载", "Speed")),
                ("i", "IP"),
                ("v", "IPv6"),
                ("m", t("分组", "Preset")),
                ("c", t("检查", "Sites")),
                back,
            ];
        }
        Page::Connections => {
            let conns = a.filtered_connections();
            let title = t("连接", "Connections");
            s.heading = if a.conn_filtering || !a.conn_filter.is_empty() {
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
                let host = clean(if m.host.is_empty() {
                    &m.destination_ip
                } else {
                    &m.host
                });
                s.rows.push(host.clone().into());
                if i == a.details_index {
                    let flow = format!(
                        "↓ {}   ↑ {}",
                        format_bytes(c.download),
                        format_bytes(c.upload)
                    );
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
        Page::Logs => {
            s.heading = if a.logs_follow {
                t("日志 · 跟随", "Logs · Following")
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
                ("f", t("跟随", "Follow")),
                ("t", t("连接", "Connections")),
                back,
            ];
        }
    }
    if let Some((feedback, _)) = &a.notice {
        let message = match feedback {
            Feedback::Text(text) => Some(text.clone()),
            Feedback::Message(zh, en) => Some(t(zh, en).to_owned()),
            Feedback::Upgrade(report) => {
                upgrade_outcome(a, report, &mut s);
                None
            }
        };
        if let Some(message) = message {
            s.detail.insert(0, message.clone().into());
            s.compact[1] = message.into();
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
            E::Speed => t("当前连接下载", "Live download").into(),
            E::Diagnose | E::Sites(_) | E::Ip(_) => t("诊断当前连接", "Checking live path").into(),
            E::Refresh => t("刷新订阅", "Refreshing").into(),
            E::Upgrade => upgrade_progress(a),
            E::Status => t("读取状态", "Reading status").into(),
            _ => t("正在应用", "Applying").into(),
        };
        s.heading = format!("{action}  {}", spinner(a.frame)).into();
    }
    s
}

pub fn draw(f: &mut Frame, a: &mut AppState) {
    a.list = tui::draw(
        f,
        &a.ui,
        Header::Sbc(power(a)),
        page(a, f.area().width),
        a.popup.map(|p| (dialog(a, p, f.area().width), a.choice)),
        "sbc",
    );
}
