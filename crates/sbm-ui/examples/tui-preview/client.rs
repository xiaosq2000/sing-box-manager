use ratatui::{
    style::Stylize,
    text::{Line, Span},
};
use sbm_ui::{SemanticRole as Role, pad_right_display};

use crate::{
    App, Key, Modal, navigate,
    view::{Dialog, Row, Screen, Ui, spinner},
};

struct Node {
    name: &'static str,
    ms: u16,
    shared_pct: f64,
    remaining: &'static str,
    reset: &'static str,
}

impl Node {
    fn latency(&self, protocol: usize) -> u16 {
        self.ms + 9 * protocol as u16
    }

    fn shared_pct_role(&self) -> Option<Role> {
        if self.shared_pct >= 90.0 {
            Some(Role::Error)
        } else if self.shared_pct >= 70.0 {
            Some(Role::Warn)
        } else {
            None
        }
    }
}

const NODES: [Node; 4] = [
    Node {
        name: "Singapore",
        ms: 34,
        shared_pct: 46.7,
        remaining: "480 GiB",
        reset: "2027/01/15",
    },
    Node {
        name: "Tokyo",
        ms: 48,
        shared_pct: 78.5,
        remaining: "194 GiB",
        reset: "2027/01/20",
    },
    Node {
        name: "Los Angeles",
        ms: 126,
        shared_pct: 94.2,
        remaining: "52.2 GiB",
        reset: "2027/01/05",
    },
    Node {
        name: "Frankfurt",
        ms: 182,
        shared_pct: 21.0,
        remaining: "711 GiB",
        reset: "2027/01/28",
    },
];

// The same short recommendation also fits the two-line preview in a split.
struct Guide {
    summary: &'static str,
    detail: [&'static str; 2],
}

struct Protocol {
    name: &'static str,
    transport: &'static str,
    zh: Guide,
    en: Guide,
}

impl Protocol {
    fn guide(&self, ui: &Ui) -> &Guide {
        if ui.zh { &self.zh } else { &self.en }
    }

    fn heading(&self) -> Row {
        Line::from(vec![
            pad_right_display(self.name, 11).into(),
            Span::raw(pad_right_display(self.transport, 10)).dim(),
        ])
    }
}

const PROTOCOLS: [Protocol; 2] = [
    Protocol {
        name: "hysteria2",
        transport: "QUIC / UDP",
        zh: Guide {
            summary: "适合并行下载，需要 UDP 支持。",
            detail: [
                "多条数据流共享一条 QUIC 连接。",
                "一条流丢包时，其他流仍可继续。",
            ],
        },
        en: Guide {
            summary: "Parallel downloads. Needs UDP.",
            detail: [
                "Streams share a QUIC connection.",
                "Loss need not stall other streams.",
            ],
        },
    },
    Protocol {
        name: "trojan",
        transport: "TCP + TLS",
        zh: Guide {
            summary: "网络限制 UDP 时可选。",
            detail: ["TCP 按顺序交付数据。", "丢包时，后续数据要等重传完成。"],
        },
        en: Guide {
            summary: "Try this if UDP is blocked.",
            detail: [
                "TCP delivers data in order.",
                "Lost packets can delay later data.",
            ],
        },
    },
];

type Path = (usize, usize);

#[derive(Clone, Copy)]
struct Check {
    start: Option<u64>,
    download: Option<u64>,
}

impl Check {
    fn busy(self, now: u64) -> bool {
        self.start.is_some_and(|t| now < t + 15) || self.download.is_some_and(|t| now < t + 25)
    }

    fn ip(self, node: usize, now: u64) -> String {
        let Some(start) = self.start else {
            return "—".into();
        };
        if now < start + 8 {
            "…".into()
        } else {
            format!("203.0.113.{}", node + 7)
        }
    }

    fn speed(self, ui: &Ui, now: u64) -> &'static str {
        match self.download {
            None if self.busy(now) => "…",
            None => ui.t("s 测试 20 MB", "s Test 20 MB"),
            Some(t) if now < t + 25 => ui.t("下载中", "Downloading"),
            Some(_) => "86.4 Mbps",
        }
    }
}

pub struct Client {
    nodes: &'static [Node],
    node: usize,
    protocol: Option<usize>,
    live: Path,
    route: usize,
    enabled: bool,
    tun: bool,
    probe: Option<u64>,
    check: Option<Check>,
    show_results: bool,
}

impl Default for Client {
    fn default() -> Self {
        Self::with_nodes(&NODES)
    }
}

impl Client {
    pub fn single_node_demo() -> Self {
        Self::with_nodes(&NODES[..1])
    }

    fn with_nodes(nodes: &'static [Node]) -> Self {
        assert!(!nodes.is_empty(), "preview needs an available exit");
        Self {
            nodes,
            node: usize::from(nodes.len() > 1),
            protocol: (nodes.len() == 1).then_some(0),
            live: (0, 0),
            route: 0,
            enabled: true,
            tun: false,
            probe: None,
            check: None,
            show_results: false,
        }
    }

    // Use the authorized set, not the number of successful latency probes.
    pub(super) fn protocols_only(&self) -> bool {
        self.nodes.len() == 1
    }

    fn probe_count(&self) -> usize {
        if self.protocols_only() {
            PROTOCOLS.len()
        } else {
            self.nodes.len()
        }
    }

    fn path(&self, (node, proto): Path) -> String {
        format!("{} / {}", self.nodes[node].name, PROTOCOLS[proto].name)
    }

    fn target(&self) -> String {
        match self.protocol {
            Some(p) if self.protocols_only() => PROTOCOLS[p].name.into(),
            Some(p) => self.path((self.node, p)),
            None => self.nodes[self.node].name.into(),
        }
    }
}

fn routes(ui: &Ui) -> [&'static str; 3] {
    [
        ui.t("规则分流", "Rule"),
        ui.t("全局代理", "Global"),
        ui.t("直连", "Direct"),
    ]
}

impl App {
    pub fn client_input(&mut self, key: Key) {
        let c = &mut self.client;
        if let Some(m) = self.modal {
            let count = match m {
                Modal::Route => 3,
                Modal::Mode => 2,
                Modal::Menu => 5,
                _ => 0,
            };
            if navigate(key, &mut self.choice, count) || key != Key::Enter {
                return;
            }
            self.modal = None;
            match m {
                Modal::Route => {
                    c.route = self.choice;
                    c.check = None;
                }
                Modal::Mode => {
                    c.tun = self.choice == 1;
                    c.check = None;
                    c.enabled = true;
                }
                Modal::Menu => match self.choice {
                    0 => c.diagnose(self.now),
                    1 => self.open(Modal::Connections, 0),
                    2 => self.open(Modal::Subscription, 0),
                    3 => self.open(Modal::Mode, usize::from(self.client.tun)),
                    _ => self.open(Modal::Help, 0),
                },
                _ => {}
            }
            return;
        }
        if matches!(
            key,
            Key::Up
                | Key::Down
                | Key::Left
                | Key::Right
                | Key::Esc
                | Key::Char('h' | 'j' | 'k' | 'l' | 'p')
        ) {
            c.show_results = false;
        }
        match key {
            Key::Up | Key::Char('k') => match c.protocol {
                Some(0) if c.protocols_only() => {}
                Some(i) => c.protocol = i.checked_sub(1),
                None => c.node = c.node.saturating_sub(1),
            },
            Key::Down | Key::Char('j') => match c.protocol {
                Some(i) if i + 1 < PROTOCOLS.len() => c.protocol = Some(i + 1),
                _ if c.node + 1 < c.nodes.len() => {
                    c.node += 1;
                    c.protocol = None;
                }
                _ => {}
            },
            Key::Right | Key::Char('l') if c.protocol.is_none() => c.protocol = Some(0),
            Key::Left | Key::Char('h') | Key::Esc if !c.protocols_only() => c.protocol = None,
            Key::Enter => match c.protocol {
                Some(p) => {
                    c.live = (c.node, p);
                    c.check = None;
                }
                None => c.protocol = Some(0),
            },
            Key::Char('o') if !c.enabled && c.tun => self.open(Modal::Mode, 1),
            Key::Char('o') => {
                c.enabled = !c.enabled;
                c.check = None;
            }
            Key::Char('r') => self.open(Modal::Route, self.client.route),
            Key::Char('m') => self.open(Modal::Menu, 0),
            Key::Char('p') if c.enabled => c.probe = Some(self.now),
            Key::Char('d') => c.diagnose(self.now),
            Key::Char('s') => {
                c.download(self.now);
            }
            Key::Char('v') if c.check.is_some() => self.open(Modal::Results, 0),
            _ => {}
        }
    }
}

impl Client {
    fn diagnose(&mut self, now: u64) {
        if self.enabled && !self.busy(now) {
            self.check = Some(Check {
                start: Some(now),
                download: None,
            });
            self.show_results = true;
        }
    }

    pub fn busy(&self, now: u64) -> bool {
        self.probe
            .is_some_and(|t| now < t + 5 * self.probe_count() as u64)
            || self.check.is_some_and(|c| c.busy(now))
    }

    pub fn download(&mut self, now: u64) {
        if self.enabled && !self.busy(now) {
            self.check
                .get_or_insert(Check {
                    start: None,
                    download: None,
                })
                .download = Some(now);
            self.show_results = true;
        }
    }

    fn latency(&self) -> u16 {
        self.nodes[self.live.0].latency(self.live.1)
    }

    fn results(&self, ui: &Ui, now: u64) -> Vec<Row> {
        let Some(check) = self.check else {
            return vec![];
        };
        let Some(start) = check.start else {
            return vec![ui.field(ui.t("下载", "Download"), check.speed(ui, now))];
        };
        let elapsed = now.saturating_sub(start);
        let ms = self.latency();
        let value = |at, result: String| {
            if elapsed < at {
                "…".to_owned()
            } else {
                result
            }
        };
        vec![
            ui.field(ui.t("延迟", "Latency"), &value(4, format!("{ms} ms"))),
            ui.field(ui.t("出口 IP", "Exit IP"), &check.ip(self.live.0, now)),
            Row::default(),
            ui.field("GitHub", &value(10, format!("{} ms", ms + 71))),
            ui.field("Google", &value(12, format!("{} ms", ms + 42))),
            ui.field("YouTube", &value(15, ui.t("超时", "Timeout").into())),
            Row::default(),
            ui.field(ui.t("下载", "Download"), check.speed(ui, now)),
        ]
    }

    pub fn dialog(&self, ui: &Ui, modal: Modal, now: u64) -> Dialog {
        let t = |zh, en| ui.t(zh, en);
        match modal {
            Modal::Menu => {
                let target = self.path(self.live);
                Dialog {
                    title: t("菜单", "Menu"),
                    info: vec![],
                    items: vec![
                        format!("{} · {target}", t("诊断当前连接", "Check live path")).into(),
                        t("实时连接与日志", "Connections & logs").into(),
                        t("订阅与更新", "Subscription & updates").into(),
                        t("代理模式", "Capture mode").into(),
                        t("操作帮助", "Controls").into(),
                    ],
                }
            }
            Modal::Route | Modal::Mode => {
                let labels = routes(ui);
                let (title, choices, active): (_, &[_], _) = if modal == Modal::Route {
                    (t("路由", "Route"), &labels, self.route)
                } else {
                    (
                        t("代理模式", "Capture mode"),
                        &[t("普通代理", "Proxy"), "TUN"],
                        usize::from(self.tun),
                    )
                };
                Dialog {
                    title,
                    info: vec![],
                    items: choices
                        .iter()
                        .enumerate()
                        .map(|(i, s)| format!("{}  {s}", ui.mark(active == i)).into())
                        .collect(),
                }
            }
            Modal::Results => {
                let mut info = self.results(ui, now);
                info.retain(|l| l.width() > 0);
                info.insert(0, self.path(self.live).into());
                Dialog {
                    title: t("诊断", "Diagnostics"),
                    info,
                    items: vec![],
                }
            }
            Modal::Subscription => Dialog {
                title: t("订阅与更新", "Subscription & updates"),
                info: vec![
                    ui.field(t("订阅", "Subscription"), t("已刷新", "Refreshed")),
                    ui.field(t("规则", "Rules"), t("已是最新", "Up to date")),
                    ui.field("sbc", t("仅检查", "Check only")),
                ],
                items: vec![],
            },
            Modal::Connections => Dialog {
                title: t("实时连接与日志", "Connections & logs"),
                info: if self.enabled {
                    vec![
                        self.path(self.live).into(),
                        "github.com:443".into(),
                        "14:32  TCP  connected".into(),
                    ]
                } else {
                    vec![t("代理已关闭", "Offline").into()]
                },
                items: vec![],
            },
            _ => unreachable!(),
        }
    }

    pub fn power(&self, ui: &Ui) -> Row {
        ui.power(self.enabled)
    }

    fn status(&self, ui: &Ui) -> Row {
        let mode = if !self.enabled {
            ui.t("已保存", "Saved")
        } else if self.tun {
            "TUN"
        } else {
            ui.t("代理", "Proxy")
        };
        Line::from(vec![
            self.path(self.live).into(),
            ui.span(
                format!("   {mode} · {}", routes(ui)[self.route]),
                if self.enabled {
                    Role::Info
                } else {
                    Role::Muted
                },
            ),
        ])
    }

    fn node_rows(&self, ui: &Ui, now: u64, complete: usize) -> (Vec<Row>, usize) {
        let mut rows = vec![];
        let mut cursor = self.node;
        let single = self.protocols_only();
        let row = |name: &str, nested: bool, latency: Option<u16>, active: bool, busy: bool| {
            let gutter = ui.line_gutter(nested, active, self.enabled);
            let name = Span::raw(pad_right_display(name, 16 - gutter.width()));
            let mut spans = vec![gutter, name];
            if let Some(ms) = latency {
                spans.push(ui.latency(ms.into()));
            }
            if busy {
                spans.push("  …".into());
            }
            Line::from(spans)
        };
        for (n, node) in self.nodes.iter().enumerate() {
            if !single {
                let busy = self.live.0 == n
                    && self.check.is_some_and(|c| c.busy(now))
                    && !self.show_results;
                rows.push(row(
                    node.name,
                    false,
                    (n < complete).then_some(node.ms),
                    self.live.0 == n,
                    busy,
                ));
            }
            if n == self.node
                && let Some(selected) = self.protocol
            {
                cursor = rows.len() + selected;
                for (p, proto) in PROTOCOLS.iter().enumerate() {
                    let busy = (n, p) == self.live
                        && self.check.is_some_and(|c| c.busy(now))
                        && !self.show_results;
                    let measured = if single { p < complete } else { n < complete };
                    rows.push(row(
                        proto.name,
                        !single,
                        measured.then_some(node.latency(p)),
                        self.live == (n, p),
                        busy,
                    ));
                }
            }
        }
        (rows, cursor)
    }

    fn preview(&self, ui: &Ui, now: u64, probing: bool) -> (Vec<Row>, [Row; 2]) {
        let t = |zh, en| ui.t(zh, en);
        let target = self.target();
        if self.show_results
            && let Some(check) = self.check
        {
            let target = self.path(self.live);
            let indicator = if check.busy(now) && !probing {
                spinner(now)
            } else {
                ""
            };
            let mut full = vec![Line::from(format!("{target}  {indicator}")).dim()];
            let results = self.results(ui, now);
            let Some(start) = check.start else {
                let summary = full[0].clone();
                let speed = results[0].clone();
                full.extend(results);
                return (full, [summary, speed]);
            };
            let delay = if now < start + 4 {
                "…".to_owned()
            } else {
                format!("{} ms", self.latency())
            };
            let sites = if now < start + 15 { "…" } else { "2/3" };
            let summary = Line::from(format!(
                "{target}  {indicator}  {delay}   {} {sites}",
                t("站点", "Sites")
            ));
            let mut short = ui.field(t("出口 IP", "Exit IP"), &check.ip(self.live.0, now));
            if check.download.is_some() {
                short
                    .spans
                    .push(Span::raw(format!("   {}", check.speed(ui, now))));
            }
            short
                .spans
                .push(Span::raw(t("   v 详情", "   v Details")).dim());
            full.extend(results);
            (full, [summary, short])
        } else {
            self.protocol_guide(ui, target)
        }
    }

    fn protocol_guide(&self, ui: &Ui, target: String) -> (Vec<Row>, [Row; 2]) {
        let current = self.node == self.live.0 && self.protocol.is_none_or(|p| p == self.live.1);
        let mut title = Line::from(Span::raw(target).bold());
        if current {
            let (label, role) = if self.enabled {
                (ui.t("正在使用", "In use"), Role::Ok)
            } else {
                (ui.t("已保存", "Saved"), Role::Muted)
            };
            title.spans.push(ui.span(format!("   {label}"), role));
        }

        let node = &self.nodes[self.node];
        let pct_text = format!("({:.1}%)", node.shared_pct);
        let pct_span = match node.shared_pct_role() {
            Some(role) => ui.span(pct_text, role),
            None => Span::raw(pct_text),
        };
        let lead = if ui.zh {
            format!("剩余 {} ", node.remaining)
        } else {
            format!("{} left ", node.remaining)
        };
        let col = if ui.zh { 11 } else { 15 };
        let shared_row = Line::from(vec![
            ui.span(
                pad_right_display(ui.t("共享用量", "Shared Usage"), col),
                Role::Muted,
            ),
            Span::raw(lead.clone()),
            pct_span.clone(),
        ]);
        let reset_row = Line::from(ui.span(
            format!(
                "{}{} {}",
                " ".repeat(col),
                ui.t("重置", "Resets"),
                node.reset
            ),
            Role::Muted,
        ));

        if let Some(p) = self.protocol {
            let protocol = &PROTOCOLS[p];
            let guide = protocol.guide(ui);
            let mut full = vec![title];
            if self.protocols_only() {
                full.push(shared_row);
            }
            full.extend([Line::from(protocol.transport).dim(), guide.summary.into()]);
            full.extend(guide.detail.map(Line::from));
            full.push(Line::from(ui.t("d 诊断当前连接", "d Check live connection")).dim());
            let mut compact = protocol.heading();
            compact
                .spans
                .push(Span::raw(ui.t("  d 当前连接", "  d Live")).dim());
            (full, [compact, guide.summary.into()])
        } else {
            let mut full = vec![title, shared_row, reset_row, Line::default()];
            for protocol in &PROTOCOLS {
                full.push(protocol.heading());
                full.push(Line::from(protocol.guide(ui).summary).dim());
            }
            let compact = PROTOCOLS.each_ref().map(|protocol| {
                let mut row = protocol.heading();
                row.spans
                    .push(Span::raw(format!("  {}", protocol.guide(ui).summary)));
                row
            });
            (full, compact)
        }
    }

    pub fn screen(&self, ui: &Ui, now: u64) -> Screen {
        let t = |zh, en| ui.t(zh, en);
        let mut heading = if self.protocols_only() {
            t("协议", "Protocols")
        } else {
            t("节点", "Nodes")
        }
        .to_owned();
        let count = self.probe_count();
        let complete = self
            .probe
            .map_or(0, |t| (((now - t) / 5) as usize).min(count));
        let probing = self.probe.is_some() && complete < count;
        if probing {
            heading += &format!("  {} {complete}/{count}", spinner(now));
        }
        let (rows, cursor) = self.node_rows(ui, now, complete);
        let (detail, compact) = self.preview(ui, now, probing);
        let action = if self.protocol.is_none() {
            t("展开", "Expand")
        } else if self.enabled {
            t("切换", "Switch")
        } else {
            t("保存", "Save")
        };
        Screen {
            banner: None,
            status: self.status(ui),
            heading: heading.into(),
            rows,
            cursor: Some(cursor),
            detail,
            compact,
            keys: vec![
                (
                    "o",
                    if self.enabled {
                        t("关闭", "Off")
                    } else {
                        t("开启", "On")
                    },
                ),
                (t("↵/空格", "↵/Space"), action),
                ("r", t("路由", "Route")),
                ("p", t("延迟", "Probe")),
                ("d", t("诊断", "Check")),
                ("s", t("下载", "Speed")),
                ("m", t("菜单", "Menu")),
                ("q", t("退出", "Quit")),
            ],
        }
    }
}
