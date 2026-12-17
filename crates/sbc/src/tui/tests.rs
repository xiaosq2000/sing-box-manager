//! Real state and renderer with isolated in-memory input.
use super::*;
use crate::commands::selection::Line;
use app::Popup;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use sbc_core::storage::{ActiveTunState, PendingUpgrade, SelectionFallback};
use sbm_model::{
    AccountSummary, ENVELOPE_VERSION, Envelope, Hysteria2Endpoint, NodeProtocols, NodeSpec,
    NodeTlsSpec, Protocol, ReleasePointer, RouteStrategy, RoutingSpec, Secret, TrojanEndpoint,
    Usage,
};

fn line(node: &str, protocol: Protocol) -> Line {
    Line {
        node: node.to_string(),
        protocol,
    }
}
fn populated_state() -> AppState {
    let mut app = AppState::new(Glyphs::UNICODE, ColorPolicy::Disabled);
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
        live_route: Some(RouteStrategy::ChinaDirect),
        lines: crate::commands::selection::LineStatus {
            live_line: Some(line("main", Protocol::Hysteria2)),
            saved_line: Some(line("main", Protocol::Hysteria2)),
            ..Default::default()
        },
        available_protocols: vec!["trojan".to_string(), "hysteria2".to_string()],
        shell_scope_saved: true,
        shell_scope_active: true,
        desktop_scope_saved: false,
        desktop_scope_state: "off".to_string(),
        sbc_version: "2.0.0".to_string(),
        sing_box_version: Some("1.14.3".to_string()),
        pending_upgrade: state.pending_upgrade.clone(),
        pending_activation_retry: state.pending_activation_retry,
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
    app
}

fn press(a: &mut AppState, c: char) -> Option<E> {
    a.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE))
}
fn screen(a: &mut AppState, width: u16, height: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| render::draw(f, a)).unwrap();
    let buf = term.backend().buffer();
    buf.content()
        .chunks(width as usize)
        .map(|line| {
            let mut text = String::new();
            let mut cells = line.iter();
            while let Some(cell) = cells.next() {
                text.push_str(cell.symbol());
                if sbm_ui::display_width(cell.symbol()) == 2 {
                    cells.next();
                }
            }
            text.trim_end().to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}
fn multi() -> AppState {
    let mut a = populated_state();
    let mut state = a.state.clone();
    let nodes = &mut state.envelope.as_mut().unwrap().nodes;
    let mut extra = nodes[0].clone();
    extra.id = "edge".into();
    extra.protocols.hysteria2 = None;
    nodes.push(extra);
    a.apply_snapshot(a.status.clone().unwrap(), a.config.clone(), state);
    press(&mut a, 'h');
    a
}

#[test]
fn single_node_does_not_diagnose_the_browsing_cursor() {
    let mut a = populated_state();
    assert_eq!(a.focus.protocol, Some(1));
    assert_eq!(press(&mut a, 'k'), None);
    assert_eq!(a.focused_line(), Some(line("main", Protocol::Trojan)));
    assert!(screen(&mut a, 80, 24).contains("TCP + TLS"));
    assert_eq!(press(&mut a, 'd'), Some(E::Diagnose));
    assert!(screen(&mut a, 80, 24).contains("当前连接 · hysteria2"));
    assert_eq!(press(&mut a, ' '), None);
    assert_eq!(press(&mut a, 'j'), None);
    assert!(!a.diag.visible);
    receive(&mut a, 1, Update::Latency(Some(39)));
    receive(&mut a, 1, Update::Done(Ok(None)));
    press(&mut a, 'v');
    assert!(screen(&mut a, 60, 20).contains("39 ms"));
    assert_eq!(press(&mut a, 's'), Some(E::Speed));
    let mut s = a.status.clone().unwrap();
    s.lines.live_line = Some(line("main", Protocol::Trojan));
    a.apply_snapshot(s, a.config.clone(), a.state.clone());
    assert!(a.diag.latency.is_none());
}

#[test]
fn unreadable_snapshot_drops_the_previous_live_claim_and_recovers() {
    let mut a = populated_state();
    let snapshot = (a.status.clone().unwrap(), a.config.clone(), a.state.clone());
    assert_eq!(press(&mut a, 'p'), Some(E::Probe));
    receive(&mut a, 1, Update::Unavailable("state unavailable".into()));
    assert!(a.live().is_none() && a.busy.is_none() && a.nodes.is_empty());
    assert_eq!(press(&mut a, 's'), None);
    receive(&mut a, 1, Update::Snapshot(Box::new(snapshot)));
    assert_eq!(a.live().unwrap().protocol, Protocol::Hysteria2);
    assert_eq!(a.focus.protocol, Some(1));
}

#[test]
fn moving_or_reordering_does_not_retarget_delays_or_confirm_switches() {
    let mut a = multi();
    assert_eq!(a.focus.protocol, None);
    assert_eq!(a.tags(), ["main:trojan", "main:hysteria2", "edge:trojan"]);
    assert_eq!(press(&mut a, 'p'), Some(E::Probe));
    press(&mut a, 'j');
    press(&mut a, 'l');
    assert_eq!(a.focused_line(), Some(line("edge", Protocol::Trojan)));
    receive(&mut a, 0, Update::Delay("edge:trojan".into(), Some(7)));
    receive(&mut a, 0, Update::Done(Ok(None)));
    assert!(a.delays.is_empty() && a.busy.is_some());
    receive(&mut a, 1, Update::Delay("main:trojan".into(), Some(55)));
    receive(&mut a, 1, Update::Delay("edge:trojan".into(), Some(81)));
    receive(&mut a, 1, Update::Done(Ok(None)));
    let view = screen(&mut a, 100, 24);
    assert!(view.contains("55 ms") && view.contains("81 ms"), "{view}");
    let mut state = a.state.clone();
    state.envelope.as_mut().unwrap().nodes.reverse();
    a.apply_snapshot(a.status.clone().unwrap(), a.config.clone(), state);
    assert!(a.delays.is_empty());
    assert_eq!(a.focus.node, 0);
    assert_eq!(
        press(&mut a, ' '),
        Some(E::Switch(line("edge", Protocol::Trojan)))
    );
}

#[test]
fn activation_retry_is_visible_even_when_the_old_service_survived() {
    let mut a = populated_state();
    a.status.as_mut().unwrap().pending_activation_retry = true;
    let view = screen(&mut a, 80, 24);
    assert!(view.contains("重试激活"), "{view}");
    let mut recovered = a.status.clone().unwrap();
    recovered.pending_activation_retry = false;
    recovered.proxy_snapshot = Some(sbc_core::supervisor::ProxySnapshot::Applied);
    a.apply_snapshot(recovered, a.config.clone(), a.state.clone());
    let view = screen(&mut a, 80, 24);
    assert!(!view.contains("重试激活"), "{view}");
    assert!(view.contains("main / hysteria2"), "{view}");
}

#[test]
fn diagnostic_actions_require_both_recovery_and_a_live_receipt() {
    use sbc_core::paths::FileLock;
    use sbc_core::storage::CredentialsStore;
    use std::fs;

    let dir = std::env::temp_dir().join(format!("sbc-tui-recovery-{}", std::process::id()));
    let layout = Layout::in_dir(&dir);
    let storage = ClientStorage::new(layout.clone());
    storage.save_config(&populated_state().config).unwrap();
    storage
        .save_credentials(&CredentialsStore {
            subscription_link: Secret::from("fixture"),
            local_proxy_auth: None,
            clash_api_port: 19091,
            clash_api_secret: Secret::from("fixture"),
            tun_api_secret: Secret::from("fixture"),
        })
        .unwrap();
    let mut state = ClientState {
        pending_activation_retry: true,
        rule_role_digests: sbm_config::REQUIRED_CLIENT_RULE_TAGS
            .map(|role| (role.into(), "a".repeat(64)))
            .into(),
        ..Default::default()
    };
    storage.save_state(&state).unwrap();
    fs::create_dir_all(layout.runtime_dir()).unwrap();
    let owner = FileLock::acquire(&layout.proxy_lock()).unwrap();
    fs::write(layout.pid_file(), "23").unwrap();
    fs::write(
        layout.runtime_dir().join("proxy.snapshot"),
        format!("23 {}", state.proxy_revision().unwrap()),
    )
    .unwrap();
    assert!(resolve_clash(&storage, true).is_err());
    state.pending_activation_retry = false;
    storage.save_state(&state).unwrap();
    assert!(resolve_clash(&storage, true).is_ok());
    drop(owner);
    assert!(resolve_clash(&storage, true).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pending_tun_and_unknown_route_do_not_claim_saved_values_are_live() {
    let mut a = populated_state();
    let mut cfg = a.config.clone();
    cfg.capture_mode = CaptureMode::Tun;
    let mut s = a.status.clone().unwrap();
    s.lines.live_line = None;
    s.live_route = None;
    s.lines.tun_reapply_needed = true;
    a.apply_snapshot(s, cfg, a.state.clone());
    let view = screen(&mut a, 80, 24);
    assert!(
        view.contains("线路未知") && view.contains("路由未知") && view.contains("旧快照"),
        "{view}"
    );
    assert!(press(&mut a, 'd').is_none() && press(&mut a, 's').is_none());
    press(&mut a, 'm');
    for _ in 0..3 {
        press(&mut a, 'j');
    }
    press(&mut a, ' ');
    assert_eq!(a.popup, Some(Popup::Mode));
    assert!(screen(&mut a, 80, 24).contains("main / hysteria2"));
}

#[test]
fn policy_filter_and_saved_selection_recover_from_revocation() {
    let mut a = multi();
    press(&mut a, 'j');
    press(&mut a, 'l');
    let mut cfg = a.config.clone();
    cfg.capture_mode = CaptureMode::Off;
    cfg.last_capture_tun = true;
    let mut state = a.state.clone();
    state.envelope.as_mut().unwrap().routing.node_selection_mode =
        sbm_model::NodeSelectionMode::Auto;
    let mut s = a.status.clone().unwrap();
    s.lines.live_line = None;
    s.lines.selection_fallback = Some(SelectionFallback::PolicyChanged);
    a.apply_snapshot(s, cfg, state);
    assert_eq!(a.nodes.len(), 1);
    assert_eq!(a.focused_line(), Some(line("main", Protocol::Hysteria2)));
    let view = screen(&mut a, 60, 20);
    assert!(
        view.contains("已保存") && view.contains("策略变更"),
        "{view}"
    );
    if cfg!(target_os = "linux") {
        assert_eq!(press(&mut a, 'o'), None);
        assert_eq!(a.popup, Some(Popup::Mode));
        assert_eq!(a.choice, 1);
    }
}

#[test]
fn compact_layout_and_all_dialogs_survive_small_splits_and_unicode() {
    let mut a = populated_state();
    a.logs = vec!["日志🐚abc".repeat(100)];
    for (w, h) in [
        (1, 1),
        (10, 2),
        (32, 10),
        (40, 12),
        (60, 18),
        (76, 15),
        (80, 24),
        (135, 42),
    ] {
        for _ in 0..2 {
            for page in [Page::Home, Page::Logs, Page::Connections, Page::Diagnostics] {
                a.page = page;
                a.popup = None;
                let view = screen(&mut a, w, h);
                if w >= 80 && page == Page::Home {
                    let last = view
                        .lines()
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rposition(|x| !x.is_empty());
                    assert!(last.is_some_and(|i| i <= 11), "{view}");
                }
            }
            for popup in [
                Popup::Help,
                Popup::Scopes,
                Popup::Route,
                Popup::Mode,
                Popup::Menu,
                Popup::Subscription,
                Popup::ConfirmUpgrade,
            ] {
                a.popup = Some(popup);
                screen(&mut a, w, h);
            }
            press(&mut a, 'L');
        }
    }
}

#[test]
fn every_popup_row_dispatches_the_action_it_displays() {
    fn choose(a: &mut AppState, popup: Popup, index: usize, label: &str) -> Option<E> {
        assert_eq!(a.popup, Some(popup));
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        a.handle_key(key(KeyCode::PageDown));
        assert_eq!(a.choice, popup.count() - 1);
        a.handle_key(key(KeyCode::PageUp));
        assert_eq!(a.choice, 0);
        for _ in 0..index {
            press(a, 'j');
        }
        assert_eq!(a.choice, index);
        let view = screen(a, 100, 30);
        let row = usize::from(a.list.rect.y) + index;
        assert!(view.lines().nth(row).unwrap().contains(label), "{view}");
        a.handle_key(key(KeyCode::Enter))
    }

    let menu = || {
        let mut a = populated_state();
        press(&mut a, 'L');
        press(&mut a, 'm');
        a
    };
    assert_eq!(
        choose(&mut menu(), Popup::Menu, 0, "Check live connection"),
        Some(E::Diagnose)
    );
    let mut a = menu();
    assert_eq!(choose(&mut a, Popup::Menu, 1, "Connections & logs"), None);
    assert_eq!(a.page, Page::Connections);
    assert_eq!(a.popup, None);

    let mut a = menu();
    choose(&mut a, Popup::Menu, 2, "Subscription & updates");
    assert_eq!(
        choose(
            &mut a,
            Popup::Subscription,
            0,
            "Refresh subscription & rules"
        ),
        Some(E::Refresh)
    );
    let mut a = menu();
    choose(&mut a, Popup::Menu, 2, "Subscription & updates");
    choose(&mut a, Popup::Subscription, 1, "Upgrade client & core");
    assert_eq!(a.choice, 0);
    assert_eq!(
        choose(&mut a, Popup::ConfirmUpgrade, 1, "Confirm"),
        Some(E::Upgrade)
    );

    let mut modes = vec![("Proxy", CaptureMode::Proxy)];
    if cfg!(target_os = "linux") {
        modes.push(("Linux TUN", CaptureMode::Tun));
    }
    assert_eq!(Popup::Mode.count(), modes.len());
    for (i, (label, mode)) in modes.into_iter().enumerate() {
        let mut a = menu();
        choose(&mut a, Popup::Menu, 3, "Capture mode");
        assert_eq!(
            choose(&mut a, Popup::Mode, i, label),
            Some(E::Capture(mode))
        );
    }
    for (i, label, effect) in [
        (0, "Shell", E::Shell(false)),
        (1, "Desktop", E::Desktop(true)),
    ] {
        let mut a = menu();
        choose(&mut a, Popup::Menu, 4, "Proxy scopes");
        assert_eq!(choose(&mut a, Popup::Scopes, i, label), Some(effect));
    }
    let mut a = menu();
    choose(&mut a, Popup::Menu, 5, "Shortcuts");
    assert_eq!(a.popup, Some(Popup::Help));
    assert!(screen(&mut a, 100, 30).contains("Compare line latency"));
    assert_eq!(press(&mut a, ' '), None);
    assert!(a.popup.is_none() && a.busy.is_none());

    for (i, route) in sbm_model::ROUTE_STRATEGIES.into_iter().enumerate() {
        let mut a = populated_state();
        press(&mut a, 'L');
        press(&mut a, 'r');
        assert_eq!(
            choose(&mut a, Popup::Route, i, route.as_str()),
            Some(E::Route(route))
        );
    }
}

#[test]
fn upgrade_defaults_to_cancel_and_route_opens_on_the_live_strategy() {
    let mut a = populated_state();
    press(&mut a, 'm');
    press(&mut a, 'j');
    press(&mut a, 'j');
    press(&mut a, ' ');
    assert_eq!(a.popup, Some(Popup::Subscription));
    press(&mut a, 'j');
    press(&mut a, ' ');
    assert_eq!(a.popup, Some(Popup::ConfirmUpgrade));
    assert_eq!(a.choice, 0);
    assert!(press(&mut a, ' ').is_none());
    assert!(a.popup.is_none() && a.busy.is_none());

    a.config.active_route = RouteStrategy::Direct;
    press(&mut a, 'r');
    assert_eq!(a.choice, 3);
    press(&mut a, 'j');
    assert_eq!(press(&mut a, ' '), Some(E::Route(RouteStrategy::Global)));
}

#[test]
fn live_connection_refresh_preserves_selection_by_id() {
    use sbc_core::clash::{ClashConnection, ClashConnectionMetadata};

    let conn = |id: &str| ClashConnection {
        id: id.to_string(),
        metadata: ClashConnectionMetadata {
            network: "tcp".to_string(),
            host: format!("{id}.example.invalid"),
            destination_ip: "198.51.100.1".to_string(),
            destination_port: "443".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut a = populated_state();
    a.page = Page::Connections;
    update_live(
        &mut a,
        Live::Connections(ConnectionsSnapshot {
            connections: vec![conn("c1"), conn("c2"), conn("c3")],
            ..Default::default()
        }),
    );
    press(&mut a, 'j');
    assert_eq!(a.details_index, 1);
    assert_eq!(press(&mut a, 'x'), Some(E::Close("c2".to_string())));
    a.busy = None;

    // Earlier connection closes and ordering shifts; cursor must stay on c2.
    update_live(
        &mut a,
        Live::Connections(ConnectionsSnapshot {
            connections: vec![conn("c3"), conn("c2")],
            ..Default::default()
        }),
    );
    assert_eq!(a.details_index, 1);
    assert_eq!(press(&mut a, 'x'), Some(E::Close("c2".to_string())));
    a.busy = None;

    // c2 moves to index 0.
    update_live(
        &mut a,
        Live::Connections(ConnectionsSnapshot {
            connections: vec![conn("c2"), conn("c3")],
            ..Default::default()
        }),
    );
    assert_eq!(a.details_index, 0);
    assert_eq!(press(&mut a, 'x'), Some(E::Close("c2".to_string())));
}
