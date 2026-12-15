//! End-to-end CLI fast-path, JSON contract, and Ratatui `TestBackend` matrix tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use sbc::tui::app::{AppEffect, AppState, LiveSubView, PendingAction, Tab};
use sbc::tui::render::draw;
use sbc_core::clash::{ClashConnection, ClashConnectionMetadata, ConnectionsSnapshot};
use sbc_core::diagnostic::CheckPreset;
use sbc_core::paths::Layout;
use sbc_core::storage::{
    CaptureMode, ClientConfig, ClientState, ClientStorage, CredentialsStore, StoredProxyAuth,
};
use sbm_config::{default_rule_sets, direct_exceptions_from_host};
use sbm_model::{
    AccountSummary, ENVELOPE_VERSION, Envelope, Hysteria2Endpoint, NodeProtocols, NodeSpec,
    NodeTlsSpec, Protocol, ReleasePointer, RouteStrategy, RoutingSpec, Secret, TrojanEndpoint,
};
use sbm_ui::{ColorPolicy, Glyphs, ThemeChoice};
use serde_json::Value;

const SUB_TOKEN: &str = "Gs7Ne0JyRFlItsrdAAky8w";

fn sbc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sbc")
}

struct IsolatedEnv {
    root: PathBuf,
    storage: ClientStorage,
}

impl IsolatedEnv {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "sbc-cli-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).unwrap();
        let layout = Layout::for_platform(
            Layout::current_os(),
            |k| match k {
                "XDG_CONFIG_HOME" => Some(root.join("xdg-config").to_string_lossy().to_string()),
                "XDG_DATA_HOME" => Some(root.join("xdg-data").to_string_lossy().to_string()),
                "LOCALAPPDATA" => Some(root.join("localappdata").to_string_lossy().to_string()),
                _ => None,
            },
            || Ok(root.join("home")),
            || Err("unused".to_string()),
        )
        .unwrap();
        Self {
            root,
            storage: ClientStorage::new(layout),
        }
    }

    fn seed_installed(&self) {
        let cfg = ClientConfig {
            listen_port: 1080,
            capture_mode: CaptureMode::Off,
            active_route: RouteStrategy::ChinaDirect,
            active_protocol: Some(Protocol::Trojan),
            ..ClientConfig::default()
        };
        self.storage.save_config(&cfg).unwrap();
        self.storage
            .save_credentials(&CredentialsStore {
                subscription_link: Secret::from(format!("https://vpn.example.com/sub/{SUB_TOKEN}")),
                local_proxy_auth: Some(StoredProxyAuth {
                    username: "sbc".to_string(),
                    password: Secret::from("fixture-local-pw"),
                }),
                clash_api_port: 0,
                clash_api_secret: Secret::from("clash-sec"),
                tun_api_secret: Secret::from("tun-sec"),
            })
            .unwrap();
        self.storage
            .save_state(&ClientState {
                envelope: Some(Envelope {
                    version: ENVELOPE_VERSION,
                    account: AccountSummary {
                        username: "alice".to_string(),
                    },
                    release: ReleasePointer {
                        build_id: "b1".to_string(),
                        manifest_sha256: "a".repeat(64),
                        sbc_version: env!("CARGO_PKG_VERSION").to_string(),
                        minimum_sbc_version: env!("CARGO_PKG_VERSION").to_string(),
                        sing_box_version: "1.14.3".to_string(),
                        minimum_sing_box_version: "1.14.0".to_string(),
                    },
                    routing: RoutingSpec {
                        default_route: RouteStrategy::ChinaDirect,
                        default_protocol: Protocol::Trojan,
                        default_node: Some("main".to_string()),
                        node_selection_mode: sbm_model::NodeSelectionMode::Manual,
                        direct_exceptions: direct_exceptions_from_host("vpn.example.com", &[]),
                        rule_sets: default_rule_sets(),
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
                                password: Secret::from("trojan-pw"),
                            }),
                            hysteria2: Some(Hysteria2Endpoint {
                                port: 8444,
                                port_range: None,
                                hop_interval: None,
                                password: Secret::from("hy2-pw"),
                                obfs_type: "salamander".to_string(),
                                obfs_password: Secret::from("obfs-pw"),
                                up_mbps: Some(50),
                                down_mbps: Some(200),
                            }),
                            ..NodeProtocols::default()
                        },
                    }],
                }),
                installed_sbc_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                installed_sing_box_version: Some("1.14.3".to_string()),
                ..ClientState::default()
            })
            .unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(sbc_bin());
        cmd.args(args)
            .env("HOME", self.root.join("home"))
            .env("USERPROFILE", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("xdg-config"))
            .env("XDG_DATA_HOME", self.root.join("xdg-data"))
            .env("LOCALAPPDATA", self.root.join("localappdata"))
            .env("NO_COLOR", "1")
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("spawn sbc binary")
    }
}

impl Drop for IsolatedEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn parse_json(out: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "expected valid JSON on stdout, got error {err}\nstdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[cfg(target_os = "linux")]
#[test]
fn schedule_commit_rechecks_a_login_start_and_preflights_proxy_credentials() {
    use std::os::unix::fs::PermissionsExt;

    let env = IsolatedEnv::new("schedule-login");
    env.seed_installed();
    let mut cfg = env.storage.load_config().unwrap();
    cfg.capture_mode = CaptureMode::Tun;
    env.storage.save_config(&cfg).unwrap();

    let units = env.root.join("xdg-config/systemd/user");
    fs::create_dir_all(&units).unwrap();
    fs::write(units.join("sbc.service"), "").unwrap();
    let stub = env.root.join("systemctl");
    // Simulate a login starting the timer after preflight. The second
    // query must occur after publication, not just twice before commit.
    fs::write(
        &stub,
        r#"#!/bin/sh
case "$2" in
    show)
        while read -r key eq value; do
            if [ "$key" = refresh_enabled ] && [ "$value" = false ]; then
                echo active
                exit 0
            fi
        done < "$XDG_CONFIG_HOME/sbc/config.toml"
        echo inactive ;;
    restart) : > "$HOME/restarted" ;;
    *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    let change = |value| {
        env.command(&["config", "schedule", "refresh", value, "--json"])
            .env("PATH", &env.root)
            .output()
            .unwrap()
    };
    let out = change("off");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(env.root.join("home/restarted").exists());

    // The fixture has no API port. An active proxy cannot be verified, so
    // reject the update before publishing a schedule it cannot apply.
    cfg = env.storage.load_config().unwrap();
    cfg.capture_mode = CaptureMode::Proxy;
    env.storage.save_config(&cfg).unwrap();
    let rejected = change("on");
    assert!(!rejected.status.success());
    assert_eq!(env.storage.load_config().unwrap(), cfg);
}

#[test]
fn pre_tokio_fast_path_and_non_tty_help_work_cleanly() {
    let env = IsolatedEnv::new("fastpath");
    env.seed_installed();

    // Version variants
    let ver = env.run(&["version"]);
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("sbc "));

    let ver_json = env.run(&["version", "--json"]);
    assert!(ver_json.status.success());
    assert_eq!(parse_json(&ver_json)["schema_version"], 1);

    // Bare `sbc` on non-TTY prints help and exits 0.
    let bare = env.run(&[]);
    assert!(bare.status.success());
    assert!(String::from_utf8_lossy(&bare.stdout).contains("Usage: sbc"));

    // `sbc init`, `sbc env`, `sbc completion`, and `sbc __complete`.
    let init_bash = env.run(&["init", "bash"]);
    assert!(init_bash.status.success());
    let bash_text = String::from_utf8_lossy(&init_bash.stdout);
    assert!(bash_text.contains("PROMPT_COMMAND"));
    assert!(bash_text.contains("completion bash"));

    let env_on = env.run(&["env", "on", "--shell", "posix"]);
    assert!(env_on.status.success());
    assert!(String::from_utf8_lossy(&env_on.stdout).contains("export http_proxy="));

    let env_ps = env.run(&["env", "off", "--shell", "powershell"]);
    assert!(env_ps.status.success());
    assert!(String::from_utf8_lossy(&env_ps.stdout).contains("Remove-Item Env:HTTP_PROXY"));

    let comp = env.run(&["completion", "zsh"]);
    assert!(comp.status.success());
    assert!(String::from_utf8_lossy(&comp.stdout).contains("__complete"));

    // Dynamic protocol completions reflect the seeded envelope (`trojan`, `hysteria2`).
    let dyn_protos = env.run(&["__complete", "protocols"]);
    assert!(dyn_protos.status.success());
    let lines: Vec<String> = String::from_utf8_lossy(&dyn_protos.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines, vec!["trojan", "hysteria2"]);
}

#[test]
fn auto_port_is_a_one_time_selection_and_docker_notice_is_one_time_only() {
    let env = IsolatedEnv::new("ports");
    env.seed_installed();
    let path = env.storage.layout().config_file();
    let old = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        old.replace("[proxy_scopes]", "[proxy_scopes]\ndocker = true"),
    )
    .unwrap();

    // A background refresh may reserialize config before the first interactive command.
    let mut refreshed = env.storage.load_config().unwrap();
    assert!(refreshed.proxy_scopes.legacy_docker);
    refreshed.active_protocol = None;
    env.storage.save_config(&refreshed).unwrap();
    assert!(
        env.storage
            .load_config()
            .unwrap()
            .proxy_scopes
            .legacy_docker
    );

    // The pending warning must not be skipped when refresh holds the config lock.
    let guard = sbc_core::paths::FileLock::acquire(&env.storage.layout().lock_file()).unwrap();
    let set = std::thread::scope(|scope| {
        let cmd = scope.spawn(|| env.run(&["config", "port", "auto", "--json"]));
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(guard);
        cmd.join().unwrap()
    });
    assert!(set.status.success());
    assert!(String::from_utf8_lossy(&set.stderr).contains("http-proxy.conf"));
    let result = parse_json(&set);
    let port = result["listen_port"].as_u64().unwrap();
    assert!(port >= 1024);
    assert_ne!(port, 1080);
    assert_eq!(result["reloaded"], false);
    assert!(result.get("docker_reapply_needed").is_none());
    assert!(!fs::read_to_string(&path).unwrap().contains("docker"));
    let query = env.run(&["config", "port"]);
    assert!(query.status.success());
    assert!(query.stderr.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&query.stdout).trim(),
        port.to_string()
    );
    assert_eq!(
        parse_json(&env.run(&["config", "port", "--json"]))["listen_port"],
        port
    );
    for arg in ["0", "1023", "65536", "automatic"] {
        assert!(!env.run(&["config", "port", arg]).status.success());
    }
    assert!(!env.run(&["scope", "docker"]).status.success());
    assert!(!String::from_utf8_lossy(&env.run(&["scope", "--help"]).stdout).contains("docker"));
}

#[test]
fn cli_json_mutations_and_logs_preserve_redaction() {
    let env = IsolatedEnv::new("json-cli");
    env.seed_installed();

    // Status & Mode
    let status = env.run(&["status", "--json"]);
    assert!(status.status.success());
    let sj = parse_json(&status);
    assert_eq!(sj["schema_version"], 1);
    assert_eq!(sj["installed"], true);
    assert_eq!(sj["account"], "alice");
    assert_eq!(sj["capture_mode"], "off");
    assert!(sj.get("docker_scope_saved").is_none());
    assert!(sj.get("docker_scope_state").is_none());

    let mode = env.run(&["mode", "--json"]);
    assert!(mode.status.success());
    assert_eq!(parse_json(&mode)["capture_mode"], "off");

    // Route & Protocol switch (persisted while offline)
    let route_set = env.run(&["route", "ai", "--json"]);
    assert!(route_set.status.success());
    assert_eq!(parse_json(&route_set)["route"], "ai-only");

    let proto_set = env.run(&["protocol", "hysteria2", "--json"]);
    assert!(proto_set.status.success());
    assert_eq!(parse_json(&proto_set)["protocol"], "hysteria2");

    // Unsupported protocol fails cleanly
    let bad_proto = env.run(&["protocol", "snell", "--json"]);
    assert!(!bad_proto.status.success());
    assert_eq!(parse_json(&bad_proto)["schema_version"], 1);

    // Config mutations: port, brutal, auth, schedule, theme, link redaction
    let port_set = env.run(&["config", "port", "10809", "--json"]);
    assert!(port_set.status.success());
    assert_eq!(parse_json(&port_set)["listen_port"], 10809);

    let brutal_set = env.run(&["config", "brutal", "--up", "50", "--down", "200", "--json"]);
    assert!(brutal_set.status.success());
    assert_eq!(parse_json(&brutal_set)["brutal_override"]["up_mbps"], 50);

    let brutal_off = env.run(&["config", "brutal", "off", "--json"]);
    assert!(brutal_off.status.success());
    assert!(parse_json(&brutal_off)["brutal_override"].is_null());

    let auth_off = env.run(&["config", "auth", "off", "--json"]);
    assert!(auth_off.status.success());
    assert_eq!(parse_json(&auth_off)["auth_mode"], "off");

    let sched = env.run(&[
        "config",
        "schedule",
        "refresh",
        "off",
        "--interval",
        "12h",
        "--json",
    ]);
    assert!(sched.status.success());
    assert_eq!(parse_json(&sched)["schedules"]["refresh_enabled"], false);
    assert_eq!(
        parse_json(&sched)["schedules"]["refresh_interval_secs"],
        43200
    );

    let theme = env.run(&["config", "theme", "rose-pine-dawn", "--json"]);
    assert!(theme.status.success());
    assert_eq!(parse_json(&theme)["theme"], "rose-pine-dawn");

    // Subscription link MUST be masked and NEVER leak raw bearer token.
    let link_out = env.run(&["config", "link", "--json"]);
    assert!(link_out.status.success());
    let link_raw = String::from_utf8_lossy(&link_out.stdout);
    assert!(!link_raw.contains(SUB_TOKEN));
    assert!(link_raw.contains("••••••••"));

    // Diagnostics fail cleanly with JSON error when capture mode is Off.
    let ip_off = env.run(&["ip", "--json"]);
    assert!(!ip_off.status.success());
    let ip_j = parse_json(&ip_off);
    assert_eq!(ip_j["schema_version"], 1);
    assert!(
        ip_j["error"]
            .as_str()
            .unwrap_or("")
            .contains("capture mode is off")
    );

    // Rotating logs work even when capture mode is Off, support --json, and redact bearer tokens.
    let data_dir = &env.storage.layout().data;
    fs::create_dir_all(data_dir).unwrap();
    fs::write(
        Path::new(&env.storage.layout().rotated_log_file()),
        "old-1\nold-2\n",
    )
    .unwrap();
    fs::write(
        Path::new(&env.storage.layout().log_file()),
        format!("new-1\nleaked https://vpn.example.com/sub/{SUB_TOKEN}\nnew-3\n"),
    )
    .unwrap();
    let logs = env.run(&["logs", "--lines", "4"]);
    assert!(logs.status.success());
    let logs_stdout = String::from_utf8_lossy(&logs.stdout);
    assert!(!logs_stdout.contains(SUB_TOKEN));
    assert_eq!(logs_stdout.lines().count(), 4);

    let logs_json = env.run(&["logs", "--lines", "3", "--json"]);
    assert!(logs_json.status.success());
    let lj = parse_json(&logs_json);
    assert_eq!(lj["schema_version"], 1);
    assert_eq!(lj["lines"].as_array().unwrap().len(), 3);
    assert!(!String::from_utf8_lossy(&logs_json.stdout).contains(SUB_TOKEN));

    // Clap parse errors scrub subscription tokens accidentally passed as positional args.
    let clap_err = env.run(&[
        "install",
        &format!("https://vpn.example.com/sub/{SUB_TOKEN}"),
    ]);
    assert!(!clap_err.status.success());
    assert!(!String::from_utf8_lossy(&clap_err.stderr).contains(SUB_TOKEN));

    // Clash client MUST return None in CaptureMode::Off so bearer secrets are never sent offline.
    let cfg = env.storage.load_config().unwrap();
    let creds = env.storage.load_credentials().unwrap().unwrap();
    let state = env.storage.load_state().unwrap();
    assert!(sbc::platform::clash_client_for_state(&cfg, &creds, &state).is_none());
}

#[test]
fn tui_keyboard_mouse_filter_and_extreme_dimensions_matrix() {
    let mut app = AppState::new(
        ThemeChoice::RosePineMain,
        Glyphs::NERD_FONT,
        ColorPolicy::Enabled,
    );
    app.hydrating = false;
    app.connections = ConnectionsSnapshot {
        upload_total: 4096,
        download_total: 8192,
        connections: vec![
            ClashConnection {
                id: "c1".to_string(),
                upload: 100,
                download: 200,
                rule: "RuleSet".to_string(),
                rule_payload: "gfw".to_string(),
                chains: vec!["hysteria2".to_string()],
                metadata: ClashConnectionMetadata {
                    host: "github.com".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
            ClashConnection {
                id: "c2".to_string(),
                upload: 300,
                download: 400,
                rule: "RuleSet".to_string(),
                rule_payload: "cn".to_string(),
                chains: vec!["direct".to_string()],
                metadata: ClashConnectionMetadata {
                    host: "baidu.com".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        ],
    };

    // Exercise tab cycling and help modal.
    app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert_eq!(app.tab, Tab::Routes);
    app.handle_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE));
    assert!(app.probing_delays);

    // Tab 3 diagnostics preset cycling & dual-stack toggle.
    app.handle_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
    assert_eq!(app.tab, Tab::Diagnostics);
    assert_eq!(app.diag_preset, CheckPreset::Default);
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
    assert_eq!(app.diag_preset, CheckPreset::China);
    app.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));
    assert!(app.diag_dual_stack);
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Char('i'), KeyModifiers::NONE)),
        Some(AppEffect::RunIpCheck { dual_stack: true })
    );
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE)),
        Some(AppEffect::RunSpeedTest { size_mb: 20 })
    );

    // Tab 4 live filter, close connection, and logs follow toggle.
    app.handle_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
    assert_eq!(app.tab, Tab::Live);
    app.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
    assert!(app.conn_filtering);
    for ch in "baidu".chars() {
        app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(!app.conn_filtering);
    assert_eq!(app.filtered_connections().len(), 1);
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE)),
        Some(AppEffect::CloseConnection("c2".to_string()))
    );
    app.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
    assert_eq!(app.live_view, LiveSubView::Logs);
    app.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert!(!app.logs_follow);

    // Help modal & PendingAction suspension check.
    app.handle_key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
    assert!(app.show_help);
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.show_help);

    app.tab = Tab::Overview;
    app.overview_index = 2; // OverviewItem::CaptureTun
    assert_eq!(
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        Some(AppEffect::SuspendFor(PendingAction::EnableTun))
    );

    // Render across extreme dimensions including (10, 2) and (1, 1) with zero panics,
    // and verify mouse wheel scrolling clamps cleanly on both master & inspector panes.
    for (w, h) in [
        (120, 34),
        (80, 24),
        (60, 24),
        (40, 8),
        (40, 5),
        (10, 2),
        (1, 1),
    ] {
        let backend = TestBackend::new(w, h);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
    }

    // Windows KeyEventKind::Release events must be ignored (no duplicate tab jumps or actions).
    app.tab = Tab::Overview;
    app.handle_key(KeyEvent::new_with_kind(
        KeyCode::Tab,
        KeyModifiers::NONE,
        KeyEventKind::Release,
    ));
    assert_eq!(app.tab, Tab::Overview);

    // Mouse click on master row selects it cleanly; wheel over inspector clamps to wrapped height.
    let backend = TestBackend::new(80, 12);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| draw(f, &mut app)).unwrap();
    let (_, row2) = app.hit_map.master_rows[2];
    app.handle_mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: row2.x + 1,
        row: row2.y,
        modifiers: KeyModifiers::NONE,
    });
    assert_eq!(app.overview_index, 2);

    let max_scroll = app.hit_map.inspector_max_scroll;
    let insp = app.hit_map.inspector_area;
    for _ in 0..50 {
        app.handle_mouse(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: insp.x + 1,
            row: insp.y + 1,
            modifiers: KeyModifiers::NONE,
        });
    }
    assert_eq!(app.overview_inspector_scroll, max_scroll);
    for _ in 0..50 {
        app.handle_mouse(MouseEvent {
            kind: MouseEventKind::ScrollUp,
            column: insp.x + 1,
            row: insp.y + 1,
            modifiers: KeyModifiers::NONE,
        });
    }
    assert_eq!(app.overview_inspector_scroll, 0);
}
