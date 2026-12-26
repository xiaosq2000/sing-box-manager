//! Local fixtures. A simulated deployment only advances a clock, never a command.
use ratatui::{
    style::Stylize,
    text::{Line, Span},
};
use sbm_ui::pad_right_display;

use crate::{
    App, Key, Modal, navigate,
    view::{Dialog, Row, Screen, Ui, spinner},
};

const NODES: [&str; 4] = ["hk-portal", "sg-edge", "jp-edge", "us-edge"];
const PORTAL: usize = 0;
const STAGES: usize = 6;

type Access = [bool; NODES.len()];

struct Account {
    name: &'static str,
    access: Access,
    usage: &'static str,
    connections: usize,
}

const ACCOUNTS: [Account; 3] = [
    Account {
        name: "alex",
        access: [true, true, false, false],
        usage: "12.4 GB",
        connections: 3,
    },
    Account {
        name: "mei",
        access: [false, true, true, false],
        usage: "4.8 GB",
        connections: 0,
    },
    Account {
        name: "sam",
        access: [true, false, false, true],
        usage: "7.2 GB",
        connections: 1,
    },
];

#[derive(Clone, Copy)]
enum Page {
    Fleet,
    Accounts,
    // Global index, not the row in the filtered list: saving may remove that row.
    Account(usize),
    Progress,
}

pub struct Operator {
    page: Page,
    node: usize,
    expanded: bool,
    accounts: [Account; ACCOUNTS.len()],
    filter: Option<usize>,
    account_row: usize,
    draft: Option<Access>,
    editing: usize,
    deployment: Option<u64>,
}

impl Default for Operator {
    fn default() -> Self {
        Self {
            page: Page::Fleet,
            node: PORTAL,
            expanded: false,
            accounts: ACCOUNTS,
            filter: None,
            account_row: 0,
            draft: None,
            editing: 0,
            deployment: None,
        }
    }
}

impl App {
    pub fn operator_input(&mut self, key: Key) {
        let ops = &mut self.operator;
        if let Some(modal) = self.modal {
            let length = if modal == Modal::Menu { 4 } else { 2 };
            if navigate(key, &mut self.choice, length) || key != Key::Enter {
                return;
            }
            let selected = self.choice;
            self.modal = None;
            match modal {
                Modal::Discard if selected == 1 => ops.draft = None,
                Modal::Deploy
                    if selected == 1 && ops.node == PORTAL && ops.deployment.is_none() =>
                {
                    ops.deployment = Some(self.now);
                    ops.page = Page::Progress;
                }
                Modal::Menu => match selected {
                    0 => ops.expanded = !ops.expanded,
                    1 => ops.open_accounts(None),
                    2 if ops.node == PORTAL => self.operator_input(Key::Char('d')),
                    2 => self.modal = Some(Modal::Menu),
                    _ => self.open(Modal::Help, 0),
                },
                _ => {}
            }
            return;
        }
        let back = matches!(key, Key::Left | Key::Char('h') | Key::Esc);
        let open = matches!(key, Key::Right | Key::Char('l' | ' ') | Key::Enter);
        match ops.page {
            Page::Fleet => {
                if navigate(key, &mut ops.node, NODES.len()) {
                    return;
                }
                match key {
                    _ if open => ops.open_accounts(Some(ops.node)),
                    Key::Char('a') => ops.open_accounts(None),
                    Key::Char('m') => self.open(Modal::Menu, 0),
                    Key::Char('d') if ops.node != PORTAL => self.open(Modal::Menu, 2),
                    Key::Char('d') if ops.deployment.is_none() => self.open(Modal::Deploy, 0),
                    Key::Char('d') => ops.page = Page::Progress,
                    Key::Char('v') => ops.expanded = !ops.expanded,
                    _ => {}
                }
            }
            Page::Accounts => {
                let ids = ops.visible_accounts();
                if back {
                    ops.page = Page::Fleet;
                } else if open {
                    if let Some(&id) = ids.get(ops.account_row) {
                        ops.editing = ops.filter.unwrap_or(0);
                        ops.page = Page::Account(id);
                    }
                } else {
                    navigate(key, &mut ops.account_row, ids.len());
                }
            }
            Page::Account(id) => {
                let saved = &mut ops.accounts[id].access;
                if let Some(draft) = &mut ops.draft {
                    if navigate(key, &mut ops.editing, NODES.len()) {
                        return;
                    }
                    match key {
                        Key::Char(' ') => draft[ops.editing] = !draft[ops.editing],
                        Key::Enter if draft.contains(&true) => {
                            *saved = *draft;
                            ops.draft = None;
                        }
                        _ if back && draft != saved => self.open(Modal::Discard, 0),
                        _ if back => ops.draft = None,
                        _ => {}
                    }
                } else if key == Key::Char('e') {
                    ops.draft = Some(*saved);
                } else if back {
                    ops.open_accounts(ops.filter);
                }
            }
            Page::Progress if back => ops.page = Page::Fleet,
            _ => {}
        }
    }
}

impl Operator {
    fn visible_accounts(&self) -> Vec<usize> {
        self.accounts
            .iter()
            .enumerate()
            .filter(|(_, a)| self.filter.is_none_or(|node| a.access[node]))
            .map(|(id, _)| id)
            .collect()
    }

    fn open_accounts(&mut self, filter: Option<usize>) {
        if self.filter != filter {
            self.filter = filter;
            self.account_row = 0;
        }
        // On revocation keep the next row, or the previous one at the end.
        self.account_row = self
            .account_row
            .min(self.visible_accounts().len().saturating_sub(1));
        self.page = Page::Accounts;
    }

    fn step(&self, now: u64) -> usize {
        self.deployment
            .map_or(0, |t| ((now - t) / 12).min(STAGES as u64) as usize)
    }

    pub fn busy(&self, now: u64) -> bool {
        self.deployment.is_some() && self.step(now) < STAGES
    }

    pub fn dialog(&self, ui: &Ui, modal: Modal) -> Dialog {
        let t = |zh, en| ui.t(zh, en);
        match modal {
            Modal::Deploy => Dialog {
                title: t("模拟部署 · hk-portal", "Simulate deploy · hk-portal"),
                info: vec![
                    ui.field(t("当前", "Current"), "0.3.9 · dep-14"),
                    ui.field(t("目标", "Target"), "0.4.0 · rel-a4c8"),
                ],
                items: vec![
                    t("取消", "Cancel").into(),
                    t("确认模拟部署", "Confirm simulation").into(),
                ],
            },
            Modal::Discard => Dialog {
                title: t("放弃修改？", "Discard changes?"),
                info: vec![],
                items: vec![
                    t("继续编辑", "Keep editing").into(),
                    t("放弃修改", "Discard").into(),
                ],
            },
            Modal::Menu => Dialog {
                title: t("菜单", "Menu"),
                info: vec![NODES[self.node].into()],
                items: vec![
                    t("切换详细列", "Toggle columns").into(),
                    t("全部账户", "All users").into(),
                    if self.node != PORTAL {
                        t("部署 · 当前仅支持门户节点", "Deploy · portal only").into()
                    } else if self.deployment.is_some() {
                        t("部署详情", "Deployment details").into()
                    } else {
                        t("部署", "Deploy").into()
                    },
                    t("操作帮助", "Controls").into(),
                ],
            },
            _ => unreachable!(),
        }
    }

    pub fn screen(&self, ui: &Ui, now: u64) -> Screen {
        match self.page {
            Page::Fleet => self.fleet(ui, now),
            Page::Accounts => self.account_list(ui),
            Page::Account(id) => self.account(ui, &self.accounts[id]),
            Page::Progress => self.progress(ui, now),
        }
    }

    fn fleet(&self, ui: &Ui, now: u64) -> Screen {
        let t = |zh, en| ui.t(zh, en);
        let mut status = Line::from(vec![
            Span::raw(t("节点总览", "Fleet")).bold(),
            Span::raw(t("    4 台 · 1 台待核实", "    4 nodes · 1 unknown")).dim(),
        ]);
        let mut rows = vec![];
        let mut detail = vec![];
        let mut compact = [Row::default(), Row::default()];
        for (i, name) in NODES.iter().enumerate() {
            let portal = i == PORTAL;
            let stale = i == 2;
            let health = if stale {
                t("SSH 超时", "SSH timeout")
            } else {
                t("正常", "OK")
            };
            let sync = if stale {
                t("未知", "Unknown")
            } else {
                t("已同步", "Synced")
            };
            let version = if stale {
                "—"
            } else if portal && self.step(now) == STAGES {
                "0.4.0"
            } else {
                "0.3.9"
            };
            let role = if portal {
                t("门户", "Portal")
            } else {
                t("普通节点", "Edge")
            };
            let mut row = vec![Span::raw(pad_right_display(name, 11))];
            if self.expanded {
                let state = if stale { "?" } else { ui.glyphs.ok };
                let health_mark = if stale { ui.glyphs.warn } else { ui.glyphs.ok };
                row.push(
                    Span::raw(format!(
                        "{health_mark}     {}{state}",
                        pad_right_display(version, 7)
                    ))
                    .dim(),
                );
            } else if stale {
                row.push(format!("{} {health}", ui.glyphs.warn).into());
            }
            if portal && self.busy(now) && !self.expanded {
                row.push(Span::raw(format!(
                    "  {} {}/{}",
                    spinner(now),
                    self.step(now) + 1,
                    STAGES
                )));
            }
            rows.push(Line::from(row));
            if self.node == i {
                let count = self.accounts.iter().filter(|a| a.access[i]).count();
                let version = if portal {
                    let deployment = if self.step(now) == STAGES {
                        "dep-15"
                    } else {
                        "dep-14"
                    };
                    format!("{version} · {deployment}")
                } else {
                    version.to_owned()
                };
                detail = vec![
                    Line::from(vec![
                        Span::raw(*name).bold(),
                        Span::raw(format!("   {role}")).dim(),
                    ]),
                    ui.field(t("健康", "Health"), health),
                    ui.field(t("版本", "Version"), &version),
                    ui.field(t("同步", "Sync"), sync),
                    ui.field(t("授权账户", "Users"), &count.to_string()),
                ];
                compact = [
                    format!("{name}  {health} · {sync}").into(),
                    format!("{version} · {} {count}", t("授权账户", "Users")).into(),
                ];
            }
        }
        if self.expanded && self.busy(now) {
            status.spans.push(
                format!(
                    "   {} hk-portal {}/{}",
                    spinner(now),
                    self.step(now) + 1,
                    STAGES
                )
                .into(),
            );
        }
        Screen {
            banner: None,
            status,
            heading: if self.expanded {
                format!(
                    "   {}{}{}{}",
                    pad_right_display(t("节点", "Node"), 11),
                    pad_right_display(t("健康", "State"), 6),
                    pad_right_display(t("版本", "Build"), 7),
                    t("同步", "Sync"),
                )
                .into()
            } else {
                t("节点", "Nodes").into()
            },
            rows,
            cursor: Some(self.node),
            detail,
            compact,
            keys: vec![
                ("→", t("授权账户", "Users")),
                ("a", t("全部账户", "All users")),
                ("v", t("对照", "Columns")),
                (
                    "d",
                    if self.deployment.is_some() && self.node == PORTAL {
                        t("进度", "Progress")
                    } else {
                        t("部署", "Deploy")
                    },
                ),
                ("m", t("菜单", "Menu")),
                ("q", t("退出", "Quit")),
            ],
        }
    }

    fn account_list(&self, ui: &Ui) -> Screen {
        let t = |zh, en| ui.t(zh, en);
        let ids = self.visible_accounts();
        let title = match self.filter {
            Some(node) => format!("{}  /  {}", NODES[node], t("授权账户", "Authorized")),
            None => t("全部账户", "All users").to_owned(),
        };
        let mut keys = vec![];
        let (rows, cursor, detail, compact) = if let Some(&id) = ids.get(self.account_row) {
            keys.push(("→", t("全局详情", "Global details")));
            let account = &self.accounts[id];
            let rows = ids.iter().map(|&i| self.accounts[i].name.into()).collect();
            let title = Line::from(vec![
                Span::raw(account.name).bold(),
                Span::raw(t("   全局概况", "   Global overview")).dim(),
            ]);
            let (detail, compact) = account.overview(ui, title);
            (rows, Some(self.account_row), detail, compact)
        } else {
            let empty = t("暂无授权账户", "No authorized users");
            let hint = t("从总览按 a 编辑全局账户", "Press a from fleet for access");
            (
                vec![Line::from(empty).dim()],
                None,
                vec![hint.into()],
                [hint.into(), Row::default()],
            )
        };
        keys.push(("Esc", t("返回总览", "Back")));
        Screen {
            banner: None,
            status: Line::from(title).bold(),
            heading: format!("{}  {}", t("账户", "Users"), ids.len()).into(),
            rows,
            cursor,
            detail,
            compact,
            keys,
        }
    }

    fn account(&self, ui: &Ui, account: &Account) -> Screen {
        let t = |zh, en| ui.t(zh, en);
        let selected = self.draft.unwrap_or(account.access);
        let count = selected.iter().filter(|&&on| on).count();
        let editing = self.draft.is_some();
        let summary = if count == 0 {
            t("至少保留一个授权节点", "Keep at least one node")
        } else if selected != account.access {
            t("尚未保存", "Unsaved changes")
        } else if editing {
            t("正在编辑", "Editing")
        } else {
            t("已保存", "Saved")
        };
        let mut rows = vec![];
        let mut changes = vec![];
        for (i, name) in NODES.iter().enumerate() {
            let marker = ui.mark(selected[i]);
            rows.push(format!("{marker}  {name}").into());
            if selected[i] != account.access[i] {
                changes.push(format!("{} {name}", if selected[i] { "+" } else { "−" }));
            }
        }
        let (detail, compact, keys) = if editing {
            let access = format!("{count} / {}", NODES.len());
            let mut detail = vec![
                Line::from(summary).bold(),
                ui.field(t("已授权", "Allowed"), &access),
            ];
            detail.extend(changes.iter().cloned().map(Line::from));
            let compact = [
                format!("{summary}   {access}").into(),
                changes.join("  ").into(),
            ];
            let mut keys = vec![("Space", t("授权", "Toggle"))];
            if count > 0 {
                keys.push(("↵", t("保存", "Save")));
            }
            keys.push(("Esc", t("取消", "Cancel")));
            (detail, compact, keys)
        } else {
            let (detail, compact) = account.overview(ui, Line::from(summary).dim());
            (
                detail,
                compact,
                vec![("e", t("编辑", "Edit")), ("Esc", t("返回", "Back"))],
            )
        };
        Screen {
            banner: None,
            status: Line::from(format!(
                "{}  /  {}",
                t("全局账户", "Global accounts"),
                account.name
            ))
            .bold(),
            heading: if editing {
                t("编辑节点授权", "Edit node access")
            } else {
                t("节点授权", "Node access")
            }
            .into(),
            rows,
            cursor: self.draft.map(|_| self.editing),
            detail,
            compact,
            keys,
        }
    }

    fn progress(&self, ui: &Ui, now: u64) -> Screen {
        let t = |zh, en| ui.t(zh, en);
        let stages = [
            t("验证发布包", "Verify release"),
            t("传输文件", "Transfer files"),
            t("备份数据库", "Back up database"),
            t("重启服务", "Restart services"),
            t("检查健康状态", "Health check"),
            t("记录部署版本", "Record deployment"),
        ];
        let step = self.step(now);
        let rows = stages
            .iter()
            .enumerate()
            .map(|(i, label)| {
                if i < step {
                    Line::from(format!("{}  {label}", ui.glyphs.ok)).dim()
                } else if i == step {
                    Line::from(format!("{}  {label}", spinner(now))).bold()
                } else {
                    Line::from(format!("   {label}")).dim()
                }
            })
            .collect();
        let phase = if step == STAGES {
            t("已完成 · dep-15", "Complete · dep-15")
        } else {
            t("模拟部署中", "Simulating")
        };
        let mut versions = vec![Span::raw("0.3.9  →  ")];
        versions.extend(ui.version_diff("0.3.9", "0.4.0"));
        let versions = Line::from(versions);
        Screen {
            banner: None,
            status: t("模拟部署  /  hk-portal", "Demo deploy  /  hk-portal").into(),
            heading: format!("{}  {step}/{STAGES}", t("部署进度", "Deployment")).into(),
            rows,
            cursor: None,
            detail: vec![
                Line::from(phase).bold(),
                versions.clone(),
                ui.field(t("发布包", "Release"), "rel-a4c8"),
                Line::from(if self.busy(now) {
                    t("返回不会取消任务", "Returning keeps the task running")
                } else {
                    t("健康检查通过", "Health check passed")
                })
                .dim(),
            ],
            compact: [versions, phase.into()],
            keys: vec![
                ("Esc", t("返回总览", "Back to fleet")),
                ("q", t("退出", "Quit")),
            ],
        }
    }
}

impl Account {
    fn overview(&self, ui: &Ui, title: Row) -> (Vec<Row>, [Row; 2]) {
        let count = self.access.iter().filter(|&&on| on).count();
        let allowed = format!("{count} / {}", NODES.len());
        let nodes = ui.t("授权节点", "Nodes");
        let usage = ui.t("本月用量", "This month");
        let active = ui.t("当前连接", "Connections");
        let detail = vec![
            title,
            ui.field(nodes, &allowed),
            ui.field(usage, self.usage),
            ui.field(active, &self.connections.to_string()),
        ];
        let compact = [
            format!(
                "{}   {} {allowed}",
                self.name,
                ui.t("全局授权", "Global access")
            )
            .into(),
            format!(
                "{} {} · {active} {}",
                ui.t("本月", "Month"),
                self.usage,
                self.connections
            )
            .into(),
        ];
        (detail, compact)
    }
}
