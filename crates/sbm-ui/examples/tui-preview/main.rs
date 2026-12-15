//! Standalone, fixture-only interaction study. No client storage, networking or subprocesses.
mod client;
mod operator;
use sbm_ui::tui as view;

use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use crossterm::event::{self, Event, KeyCode as Key, KeyEventKind, KeyModifiers};
use ratatui::{Frame, Terminal, backend::TestBackend};
use sbm_ui::{ColorPolicy, Glyphs};
use view::{Dialog, Header, Ui};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Scene {
    Sbc,
    Diagnosis,
    Menu,
    Sbm,
    Account,
    Deploy,
    Progress,
    /// Show how the client behaves with only one authorized node.
    Single,
    /// Show the accounts authorized on the selected node.
    Accounts,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Language {
    Zh,
    En,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Icons {
    Auto,
    Unicode,
    Nerd,
}

#[derive(Parser)]
#[command(about = "Interactive sbc & sbm design preview · simulated data only")]
struct Args {
    #[arg(value_enum, default_value = "sbc")]
    scene: Scene,
    #[arg(long, value_enum, default_value = "zh")]
    lang: Language,
    #[arg(long, value_enum, default_value = "auto")]
    icons: Icons,
    /// Print one deterministic frame instead of opening the interactive preview.
    #[arg(long)]
    snapshot: bool,
    /// Snapshot width in terminal cells.
    #[arg(long, default_value_t = 80, value_parser = clap::value_parser!(u16).range(1..=400))]
    width: u16,
    /// Snapshot height in rows.
    #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u16).range(1..=150))]
    height: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Modal {
    Menu,
    Route,
    Mode,
    Results,
    Connections,
    Subscription,
    Deploy,
    Discard,
    Help,
}

// Seed enough time for the diagnosis scene to have results and the deployment to be mid-flight.
const SCENE_TIME: u64 = 30;

#[derive(Default)]
struct App {
    client: client::Client,
    operator: operator::Operator,
    manager: bool,
    modal: Option<Modal>,
    choice: usize,
    // Tenths of a second since the start of this demonstration.
    now: u64,
}

impl App {
    fn new(scene: Scene) -> Self {
        let mut app = Self {
            manager: matches!(
                scene,
                Scene::Sbm | Scene::Accounts | Scene::Account | Scene::Deploy | Scene::Progress
            ),
            ..Self::default()
        };
        // Enter the same states as the keyboard paths, including in snapshots.
        let keys: &[Key] = match scene {
            Scene::Sbc | Scene::Sbm => &[],
            Scene::Single => {
                app.client = client::Client::single_node_demo();
                &[]
            }
            Scene::Diagnosis => &[Key::Char('d')],
            Scene::Menu => &[Key::Char('m')],
            Scene::Accounts => &[Key::Right],
            Scene::Account => &[
                Key::Char('a'),
                Key::Enter,
                Key::Char('e'),
                Key::Down,
                Key::Down,
                Key::Char(' '),
            ],
            Scene::Deploy => &[Key::Char('d')],
            Scene::Progress => &[Key::Char('d'), Key::Down, Key::Enter],
        };
        for key in keys {
            app.input(*key);
        }
        app.now = SCENE_TIME;
        app
    }

    fn open(&mut self, modal: Modal, choice: usize) {
        self.modal = Some(modal);
        self.choice = choice;
    }

    fn dialog(&self, ui: &Ui, modal: Modal) -> Dialog {
        match modal {
            Modal::Help => {
                let mut info = vec![
                    ui.field("Tab", "sbc / sbm"),
                    ui.field("1–9", ui.t("重置并切换演示场景", "Reset to a demo scene")),
                    ui.field("L", "中文 / English"),
                    ui.field("↑ ↓ / k j", ui.t("移动", "Move")),
                ];
                if self.manager {
                    info.extend([
                        ui.field(
                            "→ / l",
                            ui.t("授权账户或全局详情", "Node users or account details"),
                        ),
                        ui.field("← / h", ui.t("返回上一级", "Go back")),
                        ui.field("a", ui.t("总览中查看全部账户", "All users from fleet")),
                        ui.field("v", ui.t("对照", "Columns")),
                        ui.field("d", ui.t("部署", "Deploy")),
                        ui.field("e", ui.t("编辑账户授权", "Edit account access")),
                        ui.field(
                            "Space / ↵",
                            ui.t("编辑时切换授权 / 保存", "Toggle / save while editing"),
                        ),
                    ]);
                } else {
                    info.push(ui.field("↵ / Space", ui.t("展开或确认", "Expand or confirm")));
                    if !self.client.protocols_only() {
                        info.push(ui.field("→ / l", ui.t("进入协议列表", "Enter protocols")));
                        info.push(ui.field("← / h", ui.t("返回当前节点", "Back to node")));
                    }
                    info.push(ui.field("p", ui.t("比较延迟", "Compare latency")));
                    info.push(ui.field(
                        "d / s",
                        ui.t("当前连接诊断 / 下载", "Live path: check / download"),
                    ));
                    info.push(ui.field("v", ui.t("详情", "Details")));
                }
                info.extend([
                    ui.field("Esc", ui.t("返回", "Back")),
                    ui.field("q", ui.t("退出", "Quit")),
                ]);
                Dialog {
                    title: ui.t("原型操作", "Preview controls"),
                    info,
                    items: vec![],
                }
            }
            _ if self.manager => self.operator.dialog(ui, modal),
            _ => self.client.dialog(ui, modal, self.now),
        }
    }

    fn draw(&self, frame: &mut Frame, ui: &Ui) {
        let (header, screen) = if self.manager {
            (Header::Sbm, self.operator.screen(ui, self.now))
        } else {
            (
                Header::Sbc(self.client.power(ui)),
                self.client.screen(ui, self.now),
            )
        };
        view::draw(
            frame,
            ui,
            header,
            screen,
            self.modal.map(|m| (self.dialog(ui, m), self.choice)),
            if !self.manager {
                "sbc · DEMO"
            } else if frame.area().width < 44 {
                "DEMO"
            } else {
                "sbm · DEMO"
            },
        );
    }

    fn busy(&self) -> bool {
        self.client.busy(self.now) || self.operator.busy(self.now)
    }

    fn input(&mut self, key: Key) {
        // In sbm, Space edits an authorization while Enter saves the draft.
        let key = if !self.manager && key == Key::Char(' ') {
            Key::Enter
        } else {
            key
        };
        if let Some(modal) = self.modal {
            if matches!(key, Key::Esc | Key::Char('q')) {
                self.modal = None;
                return;
            }
            if matches!(
                modal,
                Modal::Help | Modal::Results | Modal::Connections | Modal::Subscription
            ) {
                if modal == Modal::Results && key == Key::Char('s') {
                    self.client.download(self.now);
                }
                if key == Key::Enter || key == Key::Char('?') {
                    self.modal = None;
                }
                return;
            }
        } else if key == Key::Char('?') {
            self.open(Modal::Help, 0);
            return;
        }
        if self.manager {
            self.operator_input(key);
        } else {
            self.client_input(key);
        }
    }
}

fn navigate(key: Key, cursor: &mut usize, length: usize) -> bool {
    match key {
        Key::Up | Key::Char('k') => *cursor = cursor.saturating_sub(1),
        Key::Down | Key::Char('j') => *cursor = (*cursor + 1).min(length.saturating_sub(1)),
        _ => return false,
    }
    true
}

fn snapshot(app: &App, ui: &Ui, w: u16, h: u16) -> io::Result<String> {
    let mut terminal = Terminal::new(TestBackend::new(w, h))?;
    terminal.draw(|frame| app.draw(frame, ui))?;
    let mut output = String::new();
    for row in terminal.backend().buffer().content.chunks(w as usize) {
        let mut skip = 0;
        let mut line = String::new();
        for cell in row {
            if skip > 0 {
                skip -= 1;
            } else {
                line.push_str(cell.symbol());
                skip = sbm_ui::display_width(cell.symbol()).saturating_sub(1);
            }
        }
        output.push_str(line.trim_end());
        output.push('\n');
    }
    Ok(output)
}

fn interact(mut app: App, mut ui: Ui) -> io::Result<()> {
    let mut terminal = ratatui::init();
    let mut started = Instant::now();
    let clock = |origin: Instant| SCENE_TIME + (origin.elapsed().as_millis() / 100) as u64;
    loop {
        app.now = clock(started);
        terminal.draw(|frame| app.draw(frame, &ui))?;
        if app.busy() && !event::poll(Duration::from_millis(90))? {
            continue;
        }
        if let Event::Key(key) = event::read()? {
            if key.kind == KeyEventKind::Release
                || (key.kind == KeyEventKind::Repeat
                    && !matches!(key.code, Key::Down | Key::Up | Key::Char('j' | 'k')))
            {
                continue;
            }
            app.now = clock(started);
            match key.code {
                Key::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                Key::Char('q') if app.modal.is_none() => break,
                Key::Char('L') => ui.zh = !ui.zh,
                Key::Char(n @ '1'..='9') => {
                    app = App::new(Scene::value_variants()[n as usize - '1' as usize]);
                    started = Instant::now();
                }
                Key::Tab if app.modal.is_none() => app.manager = !app.manager,
                code => app.input(code),
            }
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let args = Args::parse();
    let ui = Ui {
        zh: matches!(args.lang, Language::Zh),
        color: ColorPolicy::detect() == ColorPolicy::Enabled,
        glyphs: match args.icons {
            Icons::Auto => Glyphs::detect(),
            Icons::Unicode => Glyphs::UNICODE,
            Icons::Nerd => Glyphs::NERD_FONT,
        },
    };
    let app = App::new(args.scene);
    if args.snapshot || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        print!("{}", snapshot(&app, &ui, args.width, args.height)?);
        return Ok(());
    }
    let result = interact(app, ui);
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests;
