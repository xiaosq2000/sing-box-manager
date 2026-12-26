//! End-to-end CLI fast-path, JSON contract, and Ratatui `TestBackend` matrix tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use sbc::tui::app::{AppEffect, AppState, Page, Popup};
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
use sbm_ui::{ColorPolicy, Glyphs};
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
                        note: Some("private-note".into()),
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
                rule_role_digests: sbm_config::REQUIRED_CLIENT_RULE_TAGS
                    .map(|t| (t.into(), "a".repeat(64)))
                    .into(),
                installed_sing_box_version: Some("1.14.3".to_string()),
                ..ClientState::default()
            })
            .unwrap();
    }

    fn seed_nodes(&self) {
        self.seed_installed();
        let mut state = self.storage.load_state().unwrap();
        let nodes = &mut state.envelope.as_mut().unwrap().nodes;
        for (id, ip) in [
            ("edge", "192.0.2.2"),
            ("udp", "192.0.2.3"),
            ("tcp", "192.0.2.4"),
        ] {
            // Deliberately share display names: never identify a node by its name.
            let mut node = nodes[0].clone();
            node.id = id.into();
            node.ip = ip.into();
            if id == "udp" {
                node.protocols.trojan = None;
            }
            if id == "tcp" {
                node.protocols.hysteria2 = None;
            }
            nodes.push(node);
        }
        self.storage.save_state(&state).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        self.invoke(Command::new(sbc_bin()).args(args))
    }

    fn invoke(&self, cmd: &mut Command) -> Output {
        cmd.env("HOME", self.root.join("home"))
            .env("USERPROFILE", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("xdg-config"))
            .env("XDG_DATA_HOME", self.root.join("xdg-data"))
            .env("LOCALAPPDATA", self.root.join("localappdata"))
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .output()
            .expect("spawn sbc binary")
    }
}

impl Drop for IsolatedEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(unix)]
mod terminal_hints {
    use super::*;
    use sbc_core::notify::{current_unix_secs, is_terminal_hint_due_readonly};
    use sbc_core::storage::{PendingUpgrade, UpgradeMode};
    use std::os::unix::fs::PermissionsExt;

    // Keep stderr on its own PTY so a hint on stdout cannot pass the test.
    const PTY: &str = r#"
import errno, os, pty, subprocess, sys, threading
mode, *argv = sys.argv[1:]
out, stdout = pty.openpty()
err, stderr = pty.openpty()
def drain(fd, dest):
    try:
        while chunk := os.read(fd, 4096):
            dest.buffer.write(chunk)
    except OSError as e:
        if e.errno != errno.EIO:
            raise
threads = [threading.Thread(target=drain, args=pair) for pair in
           [(out, sys.stdout), (err, sys.stderr)]]
p = subprocess.Popen(argv, stdin=subprocess.PIPE if mode == 'pipe' else stdout,
                     stdout=subprocess.DEVNULL if mode == 'redirect' else stdout,
                     stderr=subprocess.DEVNULL if mode == 'quiet' else stderr, start_new_session=True)
os.close(stdout)
os.close(stderr)
for t in threads:
    t.start()
if mode == 'tui':
    os.write(out, b'q\n')
try:
    p.communicate(timeout=10)
finally:
    if p.poll() is None:
        p.kill()
for t in threads:
    t.join()
sys.exit(p.returncode)
"#;

    fn fixture(name: &str) -> IsolatedEnv {
        let env = IsolatedEnv::new(name);
        env.storage.save_config(&ClientConfig::default()).unwrap();
        env.storage
            .save_state(&ClientState {
                installed_sbc_version: Some("0.7.0".into()),
                pending_upgrade: Some(PendingUpgrade {
                    sbc_version: Some("0.7.1".into()),
                    sing_box_version: None,
                    checked_at: "2026-12-08T14:00:00Z".into(),
                }),
                ..Default::default()
            })
            .unwrap();
        let layout = env.storage.layout();
        fs::create_dir_all(layout.cli_dir()).unwrap();
        let bin = layout.sbc_binary();
        fs::write(
            &bin,
            r#"#!/bin/sh
echo "$1" >> "$CALLS"
if [ "$1" = _upgrade-hint ] && [ -n "${FAIL_HINT-}" ]; then exit 1; fi
exec "$REAL_SBC" "$@"
"#,
        )
        .unwrap();
        fs::set_permissions(bin, fs::Permissions::from_mode(0o755)).unwrap();
        env
    }

    fn tty(env: &IsolatedEnv, mode: &str, args: &[&str]) -> Output {
        let mut cmd = Command::new("python3");
        cmd.args(["-c", PTY, mode])
            .args(args)
            .env("REAL_SBC", sbc_bin())
            .env("CALLS", env.root.join("calls"))
            .env("INIT", env.root.join("init"))
            .env("LC_ALL", if mode == "zh" { "zh_CN.UTF-8" } else { "C" })
            .env("TERM", "xterm-256color")
            .env("TOKIO_WORKER_THREADS", "2")
            .env("XDG_RUNTIME_DIR", env.root.join("runtime"))
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent");
        if mode == "fail" {
            cmd.env("FAIL_HINT", "1");
        }
        let out = env.invoke(&mut cmd);
        assert_eq!(out.status.success(), mode != "error", "{args:?}: {out:?}");
        out
    }

    fn pane(env: &IsolatedEnv, shell: &str, mode: &str) -> Output {
        let mut args = match shell {
            "bash" => vec!["bash", "--noprofile", "--norc"],
            _ => vec!["zsh", "-f"],
        };
        args.extend([
            "-ic",
            r#"
set -eua
. "$INIT"
case $- in *a*) ;; *) exit 9 ;; esac
test -z "${_sbc_init_allexport+x}"
if env | grep -q '^_sbc_'; then exit 8; fi
echo ready
"#,
        ]);
        let out = tty(env, mode, &args);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "ready",
            "{out:?}"
        );
        out
    }

    fn script(env: &IsolatedEnv, shell: &str, due: bool) {
        // A read-only init must not even replace an existing receipt or create a lock.
        let layout = env.storage.layout();
        let timestamps = || {
            [
                layout.config.clone(),
                layout.data.clone(),
                layout.config_file(),
                layout.state_file(),
                layout.runtime_dir(),
                layout.terminal_hint_receipt_file(),
                layout.terminal_hint_lock_file(),
            ]
            .map(|path| fs::metadata(path).and_then(|m| m.modified()).ok())
        };
        let before = timestamps();
        let out = env.run(&["init", shell]);
        assert_eq!(before, timestamps());
        assert!(out.status.success() && out.stderr.is_empty());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.starts_with("# sbc shell integration"));
        assert!(!text.contains("0.7.1"));
        assert_eq!(text.matches("_upgrade-hint").count(), usize::from(due));
        fs::write(env.root.join("init"), text).unwrap();
    }

    #[test]
    fn bash_and_zsh_start_only_due_helpers_and_tolerate_failure() {
        for shell in ["bash", "zsh"] {
            let env = fixture(shell);
            let layout = env.storage.layout();
            let receipt = layout.terminal_hint_receipt_file();
            let calls = || {
                fs::read_to_string(env.root.join("calls"))
                    .unwrap()
                    .lines()
                    .filter(|&a| a == "_upgrade-hint")
                    .count()
            };
            script(&env, shell, true);
            assert!(!layout.runtime_dir().exists());
            if shell == "zsh"
                && !cfg!(target_os = "macos")
                && Command::new("zsh")
                    .arg("--version")
                    .output()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                continue;
            }
            assert!(!env.root.join("calls").exists());
            let out = pane(&env, shell, "tty");
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                err.matches("sbc update available: sbc 0.7.1").count(),
                1,
                "{err}"
            );
            assert!(!err.contains('\x1b'));
            assert_eq!(calls(), 1);
            assert!(receipt.is_file());

            script(&env, shell, false);
            pane(&env, shell, "tty");
            assert_eq!(calls(), 1);
            let now = current_unix_secs();
            let backdate = |age: i64| {
                fs::write(&receipt, format!(r#"{{"shown_at_unix":{}}}"#, now - age)).unwrap()
            };
            backdate(86399);
            assert!(!is_terminal_hint_due_readonly(layout, now));
            backdate(86400);
            script(&env, shell, true);
            let zh = tty(&env, "zh", &[sbc_bin(), "logs"]);
            assert!(String::from_utf8_lossy(&zh.stderr).contains("发现可用更新：sbc 0.7.1"));
            assert!(!zh.stderr.contains(&27));
            backdate(86400);
            pane(&env, shell, "fail");
            assert_eq!(calls(), 2);
            fs::remove_file(layout.sbc_binary()).unwrap();
            pane(&env, shell, "tty");
            assert_eq!(calls(), 2);
            assert!(is_terminal_hint_due_readonly(layout, current_unix_secs()));
        }
    }

    #[test]
    fn simultaneous_panes_and_cli_share_one_claim() {
        let env = fixture("panes");
        script(&env, "bash", true);
        let barrier = std::sync::Barrier::new(4);
        let count = std::thread::scope(|scope| {
            let jobs: Vec<_> = ["bash", "bash", "logs", "logs"]
                .into_iter()
                .map(|cmd| {
                    let env = &env;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        let out = if cmd == "logs" {
                            tty(env, "tty", &[sbc_bin(), cmd])
                        } else {
                            pane(env, cmd, "tty")
                        };
                        String::from_utf8_lossy(&out.stderr)
                            .matches("sbc update available:")
                            .count()
                    })
                })
                .collect();
            jobs.into_iter().map(|j| j.join().unwrap()).sum::<usize>()
        });
        assert_eq!(count, 1);
        script(&env, "bash", false);
    }

    #[test]
    fn passive_cli_requires_success_and_all_three_terminals() {
        let env = fixture("cli-hints");
        let layout = env.storage.layout();
        let receipt = layout.terminal_hint_receipt_file();
        let bin = sbc_bin();
        for (mode, args) in [
            ("error", vec![bin, "upgrade"]),
            ("error", vec![bin, "refresh"]),
            ("pipe", vec![bin, "logs"]),
            ("redirect", vec![bin, "logs"]),
            ("quiet", vec![bin, "logs"]),
            ("quiet", vec![bin, "_upgrade-hint"]),
            ("tty", vec![bin, "_upgrade-hint", "--json"]),
            ("tty", vec![bin, "logs", "--json"]),
            ("tty", vec![bin, "status"]),
            ("tty", vec![bin, "version"]),
            ("tty", vec![bin, "init", "bash"]),
            ("tty", vec![bin, "env"]),
            ("tty", vec![bin, "completion", "bash"]),
            ("tui", vec![bin, "tui"]),
        ] {
            let out = tty(&env, mode, &args);
            if args[1] == "status" {
                assert!(String::from_utf8_lossy(&out.stdout).contains("sbc status"));
            }
            assert!(!String::from_utf8_lossy(&out.stderr).contains("sbc update available"));
            assert!(!receipt.exists(), "{args:?}");
        }
        let state = parse_json(&tty(&env, "tty", &[bin, "status", "--json"]));
        assert_eq!(state["sbc_version"], sbc::build_version());
        assert_eq!(state["installed_sbc_version"], "0.7.0");
        let hidden = env.run(&["_upgrade-hint"]);
        assert!(hidden.status.success() && hidden.stdout.is_empty() && hidden.stderr.is_empty());
        assert!(!receipt.exists());
        for expected in [1, 0] {
            let out = tty(&env, "tty", &[bin, "logs"]);
            assert!(out.stdout.is_empty() && !out.stderr.contains(&27));
            assert_eq!(
                String::from_utf8_lossy(&out.stderr)
                    .matches("sbc update available")
                    .count(),
                expected
            );
        }
        fs::remove_file(&receipt).unwrap();
        let mut state = env.storage.load_state().unwrap();
        let original = state.clone();
        state.pending_upgrade.as_mut().unwrap().sbc_version = Some("\x1b[31m\u{202e}".into());
        env.storage.save_state(&state).unwrap();
        script(&env, "zsh", false);
        assert!(tty(&env, "tty", &[bin, "_upgrade-hint"]).stderr.is_empty());
        assert!(!receipt.exists());
        env.storage.save_state(&original).unwrap();
        let mut cfg = env.storage.load_config().unwrap();
        cfg.schedules.upgrade_mode = UpgradeMode::Off;
        env.storage.save_config(&cfg).unwrap();
        script(&env, "bash", false);
        for cmd in ["logs", "_upgrade-hint"] {
            assert!(tty(&env, "tty", &[bin, cmd]).stderr.is_empty());
            assert!(!receipt.exists());
        }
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
    assert!(!String::from_utf8_lossy(&bare.stdout).contains("_verify-candidate"));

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
fn offline_check_is_read_only_and_rejects_a_missing_expected_snapshot() {
    let env = IsolatedEnv::new("candidate");
    env.seed_installed();
    let layout = env.storage.layout();
    let staging = env.root.join("candidate");
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("roles.json"), "null").unwrap();
    let files = [
        layout.config_file(),
        layout.credentials_file(),
        layout.state_file(),
    ];
    let before = files.each_ref().map(|f| fs::read(f).unwrap());
    let _writer = sbc_core::paths::FileLock::acquire(&layout.lock_file()).unwrap();
    let result = env.invoke(
        Command::new(sbc_bin())
            .arg("_verify-candidate")
            .arg("--config-dir")
            .arg(&layout.config)
            .arg("--data-dir")
            .arg(&layout.data)
            .arg("--candidate-dir")
            .arg(&staging)
            .arg("--core")
            .arg(staging.join("sing-box")),
    );
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("subscription changed"));
    assert_eq!(files.each_ref().map(|f| fs::read(f).unwrap()), before);
    assert!(!layout.runtime_config().exists());
}

#[test]
fn port_auto_saves_a_number_and_rejects_the_controller_port() {
    let env = IsolatedEnv::new("port");
    env.seed_installed();
    let mut creds = env.storage.load_credentials().unwrap().unwrap();
    creds.clash_api_port = 19091;
    env.storage.save_credentials(&creds).unwrap();

    let change = env.run(&["config", "port", "auto", "--json"]);
    assert!(change.status.success());
    let result = parse_json(&change);
    let port = result["listen_port"].as_u64().unwrap();
    assert!((1024..=65535).contains(&port));
    assert_ne!(port, 1080);
    assert_ne!(port, 19091);
    assert_eq!(result["reloaded"], false);
    for invalid in ["0", "1023", "19091", "65536", "random"] {
        assert!(!env.run(&["config", "port", invalid]).status.success());
    }
    let query = env.run(&["config", "port"]);
    assert_eq!(
        String::from_utf8_lossy(&query.stdout).trim(),
        port.to_string()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn port_change_does_not_start_a_stopped_service() {
    let env = IsolatedEnv::new("port-stopped");
    env.seed_installed();
    let mut cfg = env.storage.load_config().unwrap();
    cfg.capture_mode = CaptureMode::Proxy;
    env.storage.save_config(&cfg).unwrap();

    let out = Command::new(sbc_bin())
        .args(["config", "port", "auto"])
        .env("PATH", env.root.join("empty"))
        .env("XDG_CONFIG_HOME", env.root.join("xdg-config"))
        .env("XDG_DATA_HOME", env.root.join("xdg-data"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("sbc off"));
    assert_eq!(
        env.storage.load_config().unwrap().listen_port,
        cfg.listen_port
    );
}

#[test]
fn status_separates_recorded_usage_from_personal_quota() {
    let env = IsolatedEnv::new("status-usage");
    env.seed_installed();
    let mut state = env.storage.load_state().unwrap();
    let mut usage = sbm_model::Usage {
        version: ENVELOPE_VERSION,
        cycle_start: "2026-01-01".into(),
        cycle_end: "2026-01-31".into(),
        timezone: "UTC".into(),
        upload_bytes: 321,
        download_bytes: 0,
        total_bytes: 321,
        billed_bytes: 321,
        relay_multiplier: 1.0,
        nodes: vec![],
        plan_total_bytes: Some(900),
        account_quota: None,
        quota_protected_nodes: vec![],
        updated_at: "2026-01-08T00:00:00Z".into(),
    };
    for personal in [false, true] {
        if personal {
            usage.account_quota = Some(sbm_model::AccountQuotaUsage {
                node_id: "main".into(),
                limit_bytes: 500,
                billed_bytes: 125,
                resume_date: "2026-02-01".into(),
            });
        }
        state.usage = Some(usage.clone());
        env.storage.save_state(&state).unwrap();
        let out = env.run(&["status"]);
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("321 B [2026-01-01..2026-01-31]"), "{text}");
        for forbidden in ["unlimited", "无限额", "900 B", "321 B /"] {
            assert!(!text.contains(forbidden), "{text}");
        }
        assert_eq!(text.contains("125 B / 500 B (25.0%)"), personal, "{text}");
    }
}

#[test]
fn node_cli_persists_pairs_while_off_and_never_exports_endpoint_secrets() {
    let env = IsolatedEnv::new("nodes");
    env.seed_nodes();
    let list = env.run(&["node", "--json"]);
    let result = parse_json(&list);
    assert_eq!(result["mode"], "manual");
    assert_eq!(result["nodes"].as_array().unwrap().len(), 4);
    assert_eq!(result["saved_line"]["node"], "main");
    assert!(result["live_line"].is_null());
    let output = String::from_utf8(list.stdout).unwrap();
    for private in [
        SUB_TOKEN,
        "trojan-pw",
        "hy2-pw",
        "obfs-pw",
        "192.0.2.2",
        "private-note",
        "\"note\"",
    ] {
        assert!(!output.contains(private));
    }
    assert_eq!(
        String::from_utf8(env.run(&["__complete", "nodes"]).stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        ["main", "edge", "udp", "tcp"]
    );

    let first = parse_json(&env.run(&["node", "udp", "--json"]));
    assert_eq!(first["protocol"], "hysteria2");
    assert_eq!(first["hot_switched"], false);
    let carried = parse_json(&env.run(&["node", "edge", "--json"]));
    assert_eq!(carried["protocol"], "hysteria2");
    let fallback = parse_json(&env.run(&["node", "tcp", "--json"]));
    assert_eq!(fallback["protocol"], "trojan");
    let only = parse_json(&env.run(&["protocol", "--json"]));
    assert_eq!(only["available"], serde_json::json!(["trojan"]));
    let before = env.storage.load_config().unwrap();
    for args in [
        &["node", "missing"][..],
        &["node", "tcp", "--protocol", "hysteria2"],
        &["protocol", "hysteria2"],
        &["node", "--protocol", "trojan"],
    ] {
        assert!(!env.run(args).status.success(), "{args:?}");
        assert_eq!(env.storage.load_config().unwrap(), before);
    }
    let explicit = parse_json(&env.run(&["node", "edge", "--protocol", "hysteria2", "--json"]));
    assert_eq!(explicit["node"], "edge");
    assert_eq!(explicit["protocol"], "hysteria2");
    let protocol = parse_json(&env.run(&["protocol", "trojan", "--json"]));
    assert_eq!(protocol["node"], "edge");
    assert!(!env.storage.layout().runtime_config().exists());
    let rendered = env
        .storage
        .synthesize_config(
            Layout::current_os(),
            &env.storage.load_config().unwrap(),
            &env.storage.load_credentials().unwrap().unwrap(),
            &env.storage.load_state().unwrap(),
            false,
            None,
        )
        .unwrap()
        .to_value()
        .unwrap();
    assert_eq!(rendered["outbounds"][0]["default"], "edge:trojan");
}

#[test]
fn node_cli_displays_human_names_and_selects_by_unambiguous_name() {
    let env = IsolatedEnv::new("node-names");
    env.seed_nodes();
    let mut state = env.storage.load_state().unwrap();
    let nodes = &mut state.envelope.as_mut().unwrap().nodes;
    nodes[0].name = "LAX-A".to_string();
    nodes[1].name = "LAX-B".to_string();
    nodes[2].name = "Duplicate".to_string();
    nodes[3].name = "duplicate".to_string();
    env.storage.save_state(&state).unwrap();

    // Human table and status show display names alongside stable IDs; JSON adds `name`.
    let listed_json = parse_json(&env.run(&["node", "--json"]));
    assert_eq!(listed_json["nodes"][0]["id"], "main");
    assert_eq!(listed_json["nodes"][0]["name"], "LAX-A");
    assert_eq!(listed_json["nodes"][1]["id"], "edge");
    assert_eq!(listed_json["nodes"][1]["name"], "LAX-B");

    let listed = env.run(&["node"]);
    assert!(listed.status.success());
    let listed_stdout = String::from_utf8(listed.stdout).unwrap();
    assert!(listed_stdout.contains("LAX-A"));
    assert!(listed_stdout.contains("main"));
    assert!(listed_stdout.contains("LAX-B"));
    assert!(listed_stdout.contains("Duplicate (udp)"));
    assert!(listed_stdout.contains("duplicate (tcp)"));
    assert!(listed_stdout.contains("LAX-A / trojan"));

    // Selecting by unambiguous case-insensitive display name resolves to stable node ID.
    let switched = env.run(&["node", "lax-b", "--json"]);
    assert!(switched.status.success());
    let switched_json = parse_json(&switched);
    assert_eq!(switched_json["node"], "edge");
    assert_eq!(switched_json["name"], "LAX-B");
    assert_eq!(
        env.storage.load_config().unwrap().active_node.as_deref(),
        Some("edge")
    );

    let switched_back = env.run(&["node", "lax-a"]);
    assert!(switched_back.status.success());
    assert!(
        String::from_utf8(switched_back.stdout)
            .unwrap()
            .contains("LAX-A / trojan")
    );
    assert_eq!(
        env.storage.load_config().unwrap().active_node.as_deref(),
        Some("main")
    );

    // Ambiguous display names, whitespace-only, and control characters are rejected without mutating config.
    let before = env.storage.load_config().unwrap();
    let ambig = env.run(&["node", "duplicate"]);
    assert!(!ambig.status.success());
    let ambig_err = String::from_utf8(ambig.stderr).unwrap();
    assert!(ambig_err.contains("ambiguous"));
    assert!(ambig_err.contains("udp") && ambig_err.contains("tcp"));
    assert!(!env.run(&["node", "   "]).status.success());
    assert!(!env.run(&["node", "lax\na"]).status.success());
    assert_eq!(env.storage.load_config().unwrap(), before);

    // `sbc status` and `sbc protocol` show the human display name cleanly (sanitizing whitespace/ANSI).
    let mut state = env.storage.load_state().unwrap();
    state.envelope.as_mut().unwrap().nodes[0].name = " \x1b[31mLAX-A\x1b[0m ".to_string();
    state.envelope.as_mut().unwrap().nodes[1].name = "main".to_string();
    env.storage.save_state(&state).unwrap();
    let status_out = env.run(&["status"]);
    assert!(status_out.status.success());
    let status_text = String::from_utf8(status_out.stdout).unwrap();
    assert!(status_text.contains("LAX-A / trojan"), "{status_text}");
    assert!(!status_text.contains("\x1b[31m"));
    let proto_out = env.run(&["protocol", "hysteria2", "--json"]);
    assert!(proto_out.status.success());
    let proto_json = parse_json(&proto_out);
    assert_eq!(proto_json["node"], "main");
    assert_eq!(proto_json["name"], "LAX-A");
    // Exact ID wins over another node's display name.
    let exact_id = parse_json(&env.run(&["node", "main", "--json"]));
    assert_eq!(exact_id["node"], "main");
    assert_eq!(exact_id["name"], "LAX-A");
}

#[test]
fn legacy_single_node_empty_id_still_switches_protocol_and_formats_cleanly() {
    let env = IsolatedEnv::new("legacy-empty-id");
    env.seed_installed();
    let mut state = env.storage.load_state().unwrap();
    let only = &mut state.envelope.as_mut().unwrap().nodes[0];
    only.id.clear();
    only.name.clear();
    state.envelope.as_mut().unwrap().routing.default_node = None;
    env.storage.save_state(&state).unwrap();

    let switched = env.run(&["protocol", "hysteria2"]);
    assert!(switched.status.success());
    let switched_text = String::from_utf8(switched.stdout).unwrap();
    assert!(switched_text.contains("hysteria2"), "{switched_text}");
    assert!(!switched_text.contains("(default) /"));

    // Human labels omit `(default) / ` for legacy empty-id/empty-name nodes.
    let status_out = env.run(&["status"]);
    assert!(status_out.status.success());
    let status_text = String::from_utf8(status_out.stdout).unwrap();
    assert!(status_text.contains("hysteria2"), "{status_text}");
    assert!(!status_text.contains("(default) /"));
    let listed = env.run(&["node"]);
    assert!(listed.status.success());
    let listed_text = String::from_utf8(listed.stdout).unwrap();
    assert!(listed_text.contains("(default)"));
    assert!(!listed_text.contains("(default) /"));
}

#[test]
fn node_cli_respects_auto_and_pinned_even_with_more_nodes_in_the_envelope() {
    let env = IsolatedEnv::new("node-policy");
    env.seed_nodes();
    for mode in [
        sbm_model::NodeSelectionMode::Auto,
        sbm_model::NodeSelectionMode::Pinned,
    ] {
        let mut state = env.storage.load_state().unwrap();
        state.envelope.as_mut().unwrap().routing.node_selection_mode = mode;
        env.storage.save_state(&state).unwrap();
        let result = parse_json(&env.run(&["node", "--json"]));
        assert_eq!(result["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(result["nodes"][0]["id"], "main");
        assert!(!env.run(&["node", "edge"]).status.success());
        assert!(env.run(&["protocol", "hysteria2"]).status.success());
        assert!(env.storage.load_config().unwrap().active_node.is_none());
    }
}

#[cfg(target_os = "linux")]
fn fixture_service(env: &IsolatedEnv, action: &str, active: bool, pid: u32) -> Output {
    // Only the CLI under test sees this systemctl. The caller owns the
    // supervisor lock and supplies the new child's readiness receipt.
    let layout = env.storage.layout();
    let revision = env.storage.load_state().unwrap().proxy_revision().unwrap();
    sbc_core::paths::write_file_atomic(
        &env.root.join("systemctl"),
        br#"#!/bin/sh
case "$2" in
    is-active) test "$ACTIVE" = true ;;
    start|restart)
        if [ "$2" = start ] && [ "$ACTIVE" = true ]; then exit 0; fi
        test "$PID" != 0 || exit 1
        printf '%s\n' "$PID" > "$PID_FILE"
        printf '%s %s' "$PID" "$REVISION" > "$RECEIPT"
        ;;
    *) exit 1 ;;
esac
"#,
        0o755,
    )
    .unwrap();
    env.invoke(
        Command::new(sbc_bin())
            .args(["service", action, "--json"])
            .env("PATH", &env.root)
            .env("ACTIVE", active.to_string())
            .env("PID", pid.to_string())
            .env("REVISION", revision)
            .env("PID_FILE", layout.pid_file())
            .env("RECEIPT", layout.runtime_dir().join("proxy.snapshot")),
    )
}

#[cfg(target_os = "linux")]
#[test]
fn service_recovery_requires_a_fresh_start_or_restart_and_live_confirmation() {
    let env = IsolatedEnv::new("service-retry");
    env.seed_installed();
    let layout = env.storage.layout();
    fs::create_dir_all(layout.runtime_dir()).unwrap();
    let _owner = sbc_core::paths::FileLock::acquire(&layout.proxy_lock()).unwrap();
    let mut cfg = env.storage.load_config().unwrap();
    let mut state = env.storage.load_state().unwrap();
    state.pending_activation_retry = true;
    for (mode, action, active, pid, pending) in [
        (CaptureMode::Proxy, "start", false, 11, false),
        (CaptureMode::Proxy, "start", true, 11, true),
        (CaptureMode::Proxy, "restart", true, 0, true),
        (CaptureMode::Proxy, "restart", true, 12, false),
        (CaptureMode::Tun, "restart", false, 13, true),
        (CaptureMode::Tun, "restart", true, 14, false),
    ] {
        cfg.capture_mode = mode;
        env.storage.save_config(&cfg).unwrap();
        env.storage.save_state(&state).unwrap();
        let result = fixture_service(&env, action, active, pid);
        assert_eq!(result.status.success(), pid != 0, "{result:?}");
        assert_eq!(
            env.storage.load_state().unwrap().pending_activation_retry,
            pending
        );
    }
}

/// Exercise a real Clash selector with loopback control only: no service, inbounds,
/// NTP, remote rules, or external traffic. Endpoint synthesis is tested separately.
#[tokio::test]
async fn node_hot_switch_verifies_the_controller_and_rolls_back_on_write_failure() {
    use sbc_core::clash::{ClashClient, PROXY_SELECTOR};
    use std::time::Duration;

    let binary = std::env::var_os("SBM_TEST_SING_BOX")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.cache/sing-box-manager/bin/sing-box")
        });
    if !binary.is_file() {
        assert!(
            std::env::var("SBM_REQUIRE_SING_BOX").as_deref() != Ok("1"),
            "missing sing-box test binary"
        );
        return;
    }
    let env = IsolatedEnv::new("node-controller");
    env.seed_nodes();
    let mut cfg = env.storage.load_config().unwrap();
    cfg.capture_mode = CaptureMode::Proxy;
    env.storage.save_config(&cfg).unwrap();
    let mut creds = env.storage.load_credentials().unwrap().unwrap();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    creds.clash_api_port = socket.local_addr().unwrap().port();
    env.storage.save_credentials(&creds).unwrap();
    let client = ClashClient::new(creds.clash_api_port, creds.clash_api_secret.clone());
    let state = env.storage.load_state().unwrap();
    let config = env
        .storage
        .synthesize_config(Layout::current_os(), &cfg, &creds, &state, false, None)
        .unwrap();
    let config = serde_json::to_value(config).unwrap();
    let path = env.root.join("controller.json");
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let start = |config: &Value| {
        let selector = &config["outbounds"][0];
        let mut outbounds = vec![selector.clone()];
        for tag in selector["outbounds"].as_array().unwrap() {
            outbounds.push(serde_json::json!({"type":"direct", "tag":tag}));
        }
        // Preserve the synthesized cache settings, selector and default mode.
        let fixture = serde_json::json!({
            "outbounds": outbounds,
            "route": {"rules": [
                {"clash_mode": "china-direct", "action": "reject"},
                {"clash_mode": "gfw-proxy", "action": "reject"},
                {"clash_mode": "ai-only", "action": "reject"}
            ]},
            "experimental": config["experimental"],
        });
        fs::write(&path, serde_json::to_vec(&fixture).unwrap()).unwrap();
        Child(
            Command::new(binary.canonicalize().unwrap())
                .current_dir(&env.root)
                .arg("run")
                .arg("-c")
                .arg(&path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    drop(socket);
    // The controller fixture owns a verified snapshot just like the supervisor.
    let layout = env.storage.layout();
    fs::create_dir_all(layout.runtime_dir()).unwrap();
    let _owner = sbc_core::paths::FileLock::acquire(&layout.proxy_lock()).unwrap();
    let record = |pid: u32, state: &ClientState| {
        fs::write(layout.pid_file(), pid.to_string()).unwrap();
        fs::write(
            layout.runtime_dir().join("proxy.snapshot"),
            format!("{pid} {}", state.proxy_revision().unwrap()),
        )
        .unwrap();
    };
    let mut child = start(&config);
    record(child.0.id(), &state);
    client.wait_ready(Duration::from_secs(5)).await.unwrap();
    assert_eq!(
        client.selected(PROXY_SELECTOR).await.unwrap().0,
        "main:trojan"
    );
    // A ready controller and the previous receipt do not confirm a damaged subscription.
    let mut missing = state.clone();
    missing.rule_role_digests.clear();
    env.storage.save_state(&missing).unwrap();
    let status = sbc::commands::collect_status(&env.storage, false)
        .await
        .unwrap();
    assert!(status.core_ready);
    assert_eq!(
        status.proxy_snapshot,
        Some(sbc_core::supervisor::ProxySnapshot::Unknown)
    );
    assert!(status.live_route.is_none() && status.lines.live_line.is_none());
    let lines = parse_json(&env.run(&["node", "--json"]));
    assert!(lines["live_line"].is_null());
    assert_eq!(lines["saved_line"]["node"], "main");
    env.storage.save_state(&state).unwrap();

    #[cfg(target_os = "linux")]
    {
        let mut pending = state.clone();
        pending.pending_activation_retry = true;
        env.storage.save_state(&pending).unwrap();
        let before = sbc::commands::collect_status(&env.storage, false)
            .await
            .unwrap();
        assert!(before.pending_activation_retry && before.lines.live_line.is_none());
        // A different, ready child must restore status and all three hot
        // switches exercised below, not just clear a display warning.
        drop(child);
        child = start(&config);
        client.wait_ready(Duration::from_secs(5)).await.unwrap();
        let restart = fixture_service(&env, "restart", true, child.0.id());
        assert!(restart.status.success(), "{restart:?}");
        let after = sbc::commands::collect_status(&env.storage, false)
            .await
            .unwrap();
        assert!(!after.pending_activation_retry);
        assert_eq!(
            after.proxy_snapshot,
            Some(sbc_core::supervisor::ProxySnapshot::Applied)
        );
        assert_eq!(after.lines.live_line.unwrap().node, "main");
    }

    // Force the preference write to fail after the real controller has switched.
    // stdout is a pipe; the size limit applies only to regular files.
    #[cfg(unix)]
    {
        let no_writes = |args: &[&str]| {
            env.invoke(
                Command::new("sh")
                    .args([
                        "-c",
                        "trap '' XFSZ; ulimit -f 0; exec \"$@\"",
                        "sh",
                        sbc_bin(),
                    ])
                    .args(args),
            )
        };
        assert!(!no_writes(&["node", "edge", "--json"]).status.success());
        assert_eq!(env.storage.load_config().unwrap(), cfg);
        assert_eq!(
            client.selected(PROXY_SELECTOR).await.unwrap().0,
            "main:trojan"
        );
        client.set_mode(RouteStrategy::GfwProxy).await.unwrap();
        assert!(!no_writes(&["route", "ai", "--json"]).status.success());
        assert_eq!(env.storage.load_config().unwrap(), cfg);
        assert_eq!(client.modes().await.unwrap().0, RouteStrategy::GfwProxy);
        client.set_mode(RouteStrategy::ChinaDirect).await.unwrap();
    }

    client
        .select(PROXY_SELECTOR, "main:hysteria2")
        .await
        .unwrap();
    let before = parse_json(&env.run(&["node", "--json"]));
    assert_eq!(before["live_line"]["protocol"], "hysteria2");
    assert_eq!(before["saved_line"]["protocol"], "trojan");
    let changed = parse_json(&env.run(&["node", "edge", "--json"]));
    assert_eq!(changed["hot_switched"], true, "{changed}");
    assert_eq!(
        client.selected(PROXY_SELECTOR).await.unwrap().0,
        "edge:hysteria2"
    );
    assert_eq!(
        env.storage.load_config().unwrap().active_node.as_deref(),
        Some("edge")
    );
    let changed = parse_json(&env.run(&["protocol", "trojan", "--json"]));
    assert_eq!(changed["hot_switched"], true);
    assert_eq!(
        client.selected(PROXY_SELECTOR).await.unwrap().0,
        "edge:trojan"
    );
    assert_eq!(
        parse_json(&env.run(&["route", "gfw", "--json"]))["hot_switched"],
        true
    );
    assert_eq!(client.modes().await.unwrap().0, RouteStrategy::GfwProxy);
    assert!(child.0.try_wait().unwrap().is_none());
    drop(child);

    // Offline edits must override any old selector and mode on the first read
    // after restart, without a corrective Clash request.
    let mut cfg = env.storage.load_config().unwrap();
    cfg.capture_mode = CaptureMode::Off;
    env.storage.save_config(&cfg).unwrap();
    assert_eq!(
        parse_json(&env.run(&["protocol", "hysteria2", "--json"]))["hot_switched"],
        false
    );
    assert_eq!(
        parse_json(&env.run(&["route", "ai", "--json"]))["hot_switched"],
        false
    );
    let mut cfg = env.storage.load_config().unwrap();
    let saved = env
        .storage
        .synthesize_config(Layout::current_os(), &cfg, &creds, &state, false, None)
        .unwrap()
        .to_value()
        .unwrap();
    cfg.capture_mode = CaptureMode::Proxy;
    env.storage.save_config(&cfg).unwrap();
    let mut child = start(&saved);
    record(child.0.id(), &state);
    client.wait_ready(Duration::from_secs(5)).await.unwrap();
    assert_eq!(
        client.selected(PROXY_SELECTOR).await.unwrap().0,
        "edge:hysteria2"
    );
    assert_eq!(client.modes().await.unwrap().0, RouteStrategy::AiOnly);
    assert!(!env.root.join("cache.db").exists());
    assert!(env.run(&["protocol", "trojan"]).status.success());
    // A refreshed subscription can precede the new running selector.
    let mut state = env.storage.load_state().unwrap();
    let nodes = &mut state.envelope.as_mut().unwrap().nodes;
    let mut fresh = nodes[0].clone();
    fresh.id = "fresh".into();
    nodes.push(fresh);
    env.storage.save_state(&state).unwrap();
    // Even a current receipt must not bypass the real selector's choice list.
    record(child.0.id(), &state);
    let missing = env.run(&["node", "fresh", "--json"]);
    assert!(!missing.status.success());
    assert_eq!(
        env.storage.load_config().unwrap().active_node.as_deref(),
        Some("edge")
    );
    assert_eq!(
        client.selected(PROXY_SELECTOR).await.unwrap().0,
        "edge:trojan"
    );

    // TUN may still point at a previous generation. Do not redirect it or
    // mistake its live selector for an observation of the new subscription.
    let mut cfg = env.storage.load_config().unwrap();
    cfg.capture_mode = CaptureMode::Tun;
    env.storage.save_config(&cfg).unwrap();
    creds.tun_api_secret = creds.clash_api_secret.clone();
    env.storage.save_credentials(&creds).unwrap();
    state.active_tun = Some(sbc_core::storage::ActiveTunState {
        interface: "fixture".into(),
        api_port: creds.clash_api_port,
        source_hash: "previous".into(),
        ipv6_policy: "fixture".into(),
        since: "2026-01-01T00:00:00Z".into(),
        tun_update_available: true,
    });
    env.storage.save_state(&state).unwrap();
    let saved = parse_json(&env.run(&["node", "main", "--json"]));
    assert_eq!(saved["hot_switched"], false);
    let list = parse_json(&env.run(&["node", "--json"]));
    assert!(list["live_line"].is_null());
    assert_eq!(list["saved_line"]["node"], "main");
    assert_eq!(list["tun_reapply_needed"], true);
    assert_eq!(
        parse_json(&env.run(&["route", "gfw", "--json"]))["hot_switched"],
        false
    );
    assert_eq!(
        parse_json(&env.run(&["route", "--json"]))["active"],
        "ai-only"
    );
    assert_eq!(client.modes().await.unwrap().0, RouteStrategy::AiOnly);
    assert_eq!(
        client.selected(PROXY_SELECTOR).await.unwrap().0,
        "edge:trojan"
    );
    assert!(child.0.try_wait().unwrap().is_none());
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
    assert_eq!(sj.get("live_route"), Some(&Value::Null));
    assert_eq!(
        sj["route"],
        env.storage.load_config().unwrap().active_route.as_str()
    );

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

    // Config mutations: port, brutal, auth, schedule, link redaction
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

    for args in [
        vec!["config", "theme"],
        vec!["config", "theme", "rose-pine-dawn", "--json"],
    ] {
        let removed = env.run(&args);
        assert_eq!(removed.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&removed.stderr).contains("unrecognized subcommand 'theme'")
        );
        assert!(removed.stdout.is_empty());
    }
    let port = env.run(&["config", "port", "--json"]);
    assert!(port.status.success());
    assert_eq!(
        parse_json(&port),
        serde_json::json!({"schema_version": 1, "listen_port": 10809})
    );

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
    let mut app = AppState::new(Glyphs::UNICODE, ColorPolicy::Enabled);
    let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
    let press = |app: &mut AppState, c| app.handle_key(key(KeyCode::Char(c)));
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

    // No live connection: refuse instead of testing the host's default route.
    assert_eq!(press(&mut app, 'p'), None);
    assert_eq!(press(&mut app, 'd'), None);
    assert_eq!(press(&mut app, 's'), None);
    assert!(app.busy.is_none());
    press(&mut app, 'v');
    assert_eq!(app.page, Page::Diagnostics);
    assert_eq!(app.preset, CheckPreset::Default);
    press(&mut app, 'm');
    assert_eq!(app.preset, CheckPreset::China);
    press(&mut app, 'v');
    assert!(app.dual_stack);
    app.handle_key(key(KeyCode::Esc));

    // Recompute mouse targets after opening a submenu in a short terminal.
    let mut terminal = Terminal::new(TestBackend::new(80, 12)).unwrap();
    let mut click = |app: &mut AppState, row| {
        terminal.draw(|f| draw(f, app)).unwrap();
        app.handle_mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: app.list.rect.x + 1,
            row: app.list.rect.y + row,
            modifiers: KeyModifiers::NONE,
        });
    };
    press(&mut app, 'm');
    click(&mut app, 4);
    assert_eq!(app.choice, 4);
    app.handle_key(key(KeyCode::Enter));
    assert_eq!(app.popup, Some(Popup::Scopes));
    assert_eq!(app.choice, 0);
    click(&mut app, 1);
    assert_eq!(app.choice, 1);
    app.handle_key(key(KeyCode::Esc));
    assert!(app.busy.is_none());

    press(&mut app, 'm');
    press(&mut app, 'j');
    press(&mut app, ' ');
    assert_eq!(app.page, Page::Connections);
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
        Some(AppEffect::Close("c2".to_string()))
    );
    app.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
    assert_eq!(app.page, Page::Logs);
    app.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert!(!app.logs_follow);

    press(&mut app, '?');
    assert_eq!(app.popup, Some(Popup::Help));
    app.handle_key(key(KeyCode::Esc));
    assert!(app.popup.is_none());
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.page, Page::Home);
    app.logs = vec!["长".repeat(100)];
    // Render both the log text and the selector at extreme dimensions.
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
        for page in [Page::Logs, Page::Home] {
            app.page = page;
            terminal.draw(|f| draw(f, &mut app)).unwrap();
        }
    }

    app.handle_key(KeyEvent::new_with_kind(
        KeyCode::Char('m'),
        KeyModifiers::NONE,
        KeyEventKind::Release,
    ));
    assert!(app.popup.is_none());
}

#[test]
fn tui_popup_mouse_targets_match_visible_rows_and_clamp_at_both_ends() {
    let mut app = AppState::new(Glyphs::UNICODE, ColorPolicy::Enabled);
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    for (popup, count) in [
        (Popup::Menu, 6),
        (Popup::Route, 5),
        (Popup::Mode, if cfg!(target_os = "linux") { 2 } else { 1 }),
        (Popup::Subscription, 2),
        (Popup::ConfirmUpgrade, 2),
        (Popup::Scopes, 2),
        (Popup::Help, 0),
    ] {
        app.popup = Some(popup);
        app.choice = 0;
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let rect = app.list.rect;
        assert_eq!(popup.count(), count);
        assert_eq!(usize::from(rect.height), count);
        let mouse = |kind, offset| MouseEvent {
            kind,
            column: rect.x + 1,
            row: rect.y + offset,
            modifiers: KeyModifiers::NONE,
        };
        let click = |offset| mouse(MouseEventKind::Down(MouseButton::Left), offset);
        for _ in 0..10 {
            app.handle_mouse(mouse(MouseEventKind::ScrollDown, 0));
        }
        assert_eq!(app.choice, count.saturating_sub(1));
        for _ in 0..10 {
            app.handle_mouse(mouse(MouseEventKind::ScrollUp, 0));
        }
        assert_eq!(app.choice, 0);
        app.handle_mouse(click(rect.height));
        assert_eq!(app.choice, 0);
        for i in (0..rect.height).rev() {
            app.handle_mouse(click(i));
            assert_eq!(app.choice, usize::from(i));
        }
        assert_eq!(app.popup, Some(popup));
        assert!(app.busy.is_none());
    }
}
