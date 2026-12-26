//! Real state and renderer with isolated in-memory input.
use super::*;
use crate::commands::selection::Line;
use app::Popup;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use sbc_core::storage::{ActiveTunState, PendingUpgrade, SelectionFallback};
use sbc_core::update::UpdateReport;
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
                note: None,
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
        installed_sbc_version: None,
        sing_box_version: Some("1.14.3".to_string()),
        pending_upgrade: state.pending_upgrade.clone(),
        pending_activation_retry: state.pending_activation_retry,
        active_tun: state.active_tun.clone(),
        usage_fresh: true,
        quota_stale: false,
        usage_fetched_at: None,
        usage: Some(Usage {
            account_quota: None,
            quota_protected_nodes: vec![],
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

#[test]
fn status_reports_only_account_specific_suspension_causes() {
    let mut status = populated_state().status.unwrap();
    status.usage.as_mut().unwrap().quota_protected_nodes = vec![sbm_model::QuotaProtectedNode {
        node_id: "main".into(),
        decision: sbm_model::QuotaDecision::Suspended,
        enforcement: sbm_model::QuotaEnforcement::Verified,
        observation: sbm_model::QuotaObservation::Healthy,
        resume_date: None,
        node_protected: true,
        node_blocked: false,
        personal_exceeded: true,
        privileged_exempt: false,
        recovering: false,
    }];
    for blocked in [false, true] {
        status.usage.as_mut().unwrap().quota_protected_nodes[0].node_blocked = blocked;
        for (zh, personal, node) in [
            (true, "个人月配额已达上限", "节点流量保护"),
            (false, "Personal quota reached", "Node protection"),
        ] {
            let text = status.usage_lines(zh, false).join("\n");
            assert!(text.contains(personal));
            assert_eq!(text.contains(node), blocked);
        }
    }
}

#[test]
fn pending_receipt_does_not_imply_suspension() {
    for (decision, zh, en) in [
        ("allowed", "已允许 · 待确认", "Allowed · pending"),
        ("unknown", "限制未知", "Decision unknown"),
    ] {
        let mut status = populated_state().status.unwrap();
        status.usage.as_mut().unwrap().quota_protected_nodes.push(
            serde_json::from_value(serde_json::json!({
                "node_id": "main", "decision": decision, "enforcement": "pending",
                "observation": "degraded", "recovering": false
            }))
            .unwrap(),
        );
        for (lang, label, pending) in [(true, zh, "等待生效"), (false, en, "Pending")] {
            let text = status.usage_lines(lang, false).join("\n");
            assert!(text.contains(label) && !text.contains(pending), "{text}");
        }
    }
}

#[test]
fn pending_privileged_exemption_survives_rollover() {
    let mut status = populated_state().status.unwrap();
    status.usage.as_mut().unwrap().quota_protected_nodes.push(
        serde_json::from_value(serde_json::json!({
            "node_id": "main", "decision": "allowed", "enforcement": "pending",
            "observation": "healthy", "node_protected": true, "privileged_exempt": true
        }))
        .unwrap(),
    );
    for (zh, exempt, pending) in [
        (true, "节点保护豁免", "等待生效"),
        (false, "Exempt", "Pending"),
    ] {
        let text = status.usage_lines(zh, false).join("\n");
        assert!(text.contains(exempt) && !text.contains(pending));
    }
}

#[test]
fn compact_usage_omits_zero_limit_quota() {
    let mut status = populated_state().status.unwrap();
    let before = status.usage_lines(true, true);
    status.usage.as_mut().unwrap().account_quota = Some(sbm_model::AccountQuotaUsage {
        node_id: "main".into(),
        billed_bytes: 12,
        limit_bytes: 0,
        resume_date: "2026-02-01".into(),
    });
    assert_eq!(status.usage_lines(true, true), before);
}

#[test]
fn subscription_quota_is_bilingual_and_fits_compact_dialog() {
    let mut app = populated_state();
    app.popup = Some(Popup::Subscription);
    let status = app.status.as_mut().unwrap();
    status.usage_fresh = false;
    status.usage_fetched_at = Some("2026-01-11T10:00:00Z".into());
    let usage = status.usage.as_mut().unwrap();
    usage.account_quota = Some(sbm_model::AccountQuotaUsage {
        node_id: "main".into(),
        billed_bytes: 12,
        limit_bytes: 10,
        resume_date: "2026-02-01".into(),
    });
    usage.quota_protected_nodes.push(
        serde_json::from_value(serde_json::json!({
            "node_id": "main", "decision": "suspended", "enforcement": "verified",
            "observation": "degraded", "resume_date": "2026-02-01"
        }))
        .unwrap(),
    );
    for (zh, cached, personal, suspended, degraded) in [
        (true, "缓存", "个人月配额", "已暂停", "统计降级"),
        (false, "cached", "Personal", "Suspended", "degraded"),
    ] {
        app.ui.zh = zh;
        let cli = app
            .status
            .as_ref()
            .unwrap()
            .usage_lines(zh, false)
            .join("\n");
        let narrow = screen(&mut app, 32, 10);
        for label in [
            cached,
            personal,
            "120.0%",
            suspended,
            degraded,
            "2026-02-01",
        ] {
            assert!(cli.contains(label), "{cli}");
            assert!(narrow.contains(label), "{narrow}");
        }
        assert!(screen(&mut app, 80, 24).contains("2026-01-11T10:00:00Z"));
    }
    let status = app.status.as_mut().unwrap();
    status.usage_fresh = true;
    for (enforcement, recovering, zh, en) in [
        (
            sbm_model::QuotaEnforcement::Pending,
            false,
            "等待生效",
            "Pending",
        ),
        (
            sbm_model::QuotaEnforcement::Pending,
            true,
            "恢复处理中",
            "Recovering",
        ),
        (
            sbm_model::QuotaEnforcement::Unknown,
            false,
            "执行回执未知",
            "Receipt unknown",
        ),
    ] {
        let node = &mut status.usage.as_mut().unwrap().quota_protected_nodes[0];
        node.enforcement = enforcement;
        node.recovering = recovering;
        for (lang, label, fresh, suspended) in [
            (true, zh, "最新", "已暂停"),
            (false, en, "fresh", "Suspended"),
        ] {
            let text = status.usage_lines(lang, false).join("\n");
            assert!(text.contains(label) && text.contains(fresh) && !text.contains(suspended));
        }
    }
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
fn narrow_home_keeps_the_live_route_visible() {
    let mut a = populated_state();
    a.ui.zh = true;
    for protocol in [Protocol::Hysteria2, Protocol::Snell] {
        for (route, name) in [
            (RouteStrategy::Direct, "直连"),
            (RouteStrategy::ChinaDirect, "国内直连"),
            (RouteStrategy::Global, "全局代理"),
            (RouteStrategy::AiOnly, "仅 AI"),
            (RouteStrategy::GfwProxy, "GFW 代理"),
        ] {
            for node in ["main", "很长的节点名称用于检查截断"] {
                let status = a.status.as_mut().unwrap();
                status.live_route = Some(route);
                status.lines.live_line = Some(line(node, protocol));
                let view = screen(&mut a, 32, 10);
                let header = view.lines().nth(1).unwrap();
                assert!(header.ends_with(&format!("代理 · {name}")), "{view}");
            }
        }
    }
}

#[test]
fn protocol_guides_fit_the_preview_in_both_languages() {
    let mut a = populated_state();
    for zh in [true, false] {
        a.ui.zh = zh;
        for protocol in [
            Protocol::Snell,
            Protocol::Naive,
            Protocol::Hysteria2,
            Protocol::Trojan,
        ] {
            for tls in [true, false] {
                for line in render::guide(&a.ui, protocol, tls) {
                    assert!(
                        sbm_ui::display_width(line) <= if zh { 34 } else { 36 },
                        "{line}"
                    );
                }
            }
        }
    }
}

#[test]
fn trojan_preview_matches_node_tls_in_both_languages() {
    let mut a = populated_state();
    press(&mut a, 'k');
    assert_eq!(a.focused_line(), Some(line("main", Protocol::Trojan)));
    for zh in [true, false] {
        a.ui.zh = zh;
        let secure = a.t(
            "走标准 TLS，各类网络兼容性好。",
            "Standard TLS fits strict walls.",
        );
        let plain = a.t(
            "走普通 TCP，未启用节点 TLS。",
            "Plain TCP (node TLS disabled).",
        );
        for tls in [true, false] {
            a.nodes[0].tls = tls;
            let view = screen(&mut a, 80, 24);
            assert_eq!(view.contains("TCP + TLS"), tls, "{view}");
            assert_eq!(view.contains(secure), tls, "{view}");
            assert_eq!(view.contains(plain), !tls, "{view}");
        }
    }
}

#[test]
fn stale_tun_action_fits_small_dialogs() {
    let mut a = populated_state();
    a.popup = Some(Popup::Mode);
    for zh in [true, false] {
        a.ui.zh = zh;
        for (w, h, en) in [
            (32, 10, "Choose TUN to update"),
            (40, 12, "Choose TUN to update config"),
        ] {
            let view = screen(&mut a, w, h);
            assert!(
                view.lines()
                    .any(|line| line.trim() == a.t("重选 TUN 可更新配置", en)),
                "{view}"
            );
        }
    }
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
    assert!(view.contains("重试启用"), "{view}");
    let mut recovered = a.status.clone().unwrap();
    recovered.pending_activation_retry = false;
    recovered.proxy_snapshot = Some(sbc_core::supervisor::ProxySnapshot::Applied);
    a.apply_snapshot(recovered, a.config.clone(), a.state.clone());
    let view = screen(&mut a, 80, 24);
    assert!(!view.contains("重试启用"), "{view}");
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
    state.rule_role_digests.clear();
    storage.save_state(&state).unwrap();
    assert!(resolve_clash(&storage, true).is_err());
    assert!(resolve_clash(&storage, false).is_err());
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
        view.contains("线路未知") && view.contains("分流未知") && view.contains("TUN 配置待更新"),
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
        view.contains("已保存") && view.contains("规则已变更"),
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
fn route_description_follows_the_cursor_without_changing_the_live_route() {
    for zh in [true, false] {
        let mut a = populated_state();
        a.ui.zh = zh;
        press(&mut a, 'r');
        assert_eq!(a.popup, Some(Popup::Route));
        for (key, short, first, second) in [
            (
                'j',
                a.t("局域网和例外直连，其余代理", "Proxy except LAN & bypass"),
                a.t(
                    "除局域网与直连例外外全部走代理，",
                    "Proxy all traffic except LAN and bypasses;",
                ),
                a.t(
                    "适合临时排查访问异常。",
                    "useful for temporary troubleshooting.",
                ),
            ),
            (
                'k',
                a.t("国内直连，海外与 AI 走代理", "China direct, proxy rest"),
                a.t("白名单直连", "Allowlist direct"),
                a.t("日常最省心。", "overseas sites & AI via proxy."),
            ),
            (
                'k',
                a.t("仅被封站点与 AI 走代理", "Proxy blocked sites & AI"),
                a.t("黑名单代理", "Blocklist proxy"),
                a.t("更省流量。", "other overseas downloads go direct."),
            ),
            (
                'k',
                a.t("仅受限 AI 走代理", "Proxy region-locked AI"),
                a.t("港澳地区", "HK/MO"),
                a.t("HF/GitHub/数据集直连。", "HF & GitHub direct."),
            ),
            (
                'k',
                a.t("全部直连，含 AI", "All direct, including AI"),
                a.t("暂停分流", "Bypasses proxy"),
                a.t("适合排障对照。", "useful for baseline checks."),
            ),
        ] {
            assert_eq!(press(&mut a, key), None);
            assert_eq!(a.route(), RouteStrategy::ChinaDirect);
            for (w, h) in [(32, 10), (40, 12), (53, 11), (80, 24)] {
                let view = screen(&mut a, w, h);
                assert_eq!(a.list.rect.height, 5, "{view}");
                if w < 53 {
                    assert!(view.contains(short), "{view}");
                } else {
                    assert!(view.contains(first) && view.contains(second), "{view}");
                }
            }
        }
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
fn home_banner_and_upgrade_dialog_fit_with_warnings_in_both_languages() {
    for zh in [true, false] {
        let mut a = populated_state();
        a.ui.zh = zh;
        let status = a.status.as_mut().unwrap();
        status.pending_activation_retry = true;
        status.pending_upgrade.as_mut().unwrap().sing_box_version = Some("1.14.4".into());
        a.state.pending_upgrade = status.pending_upgrade.clone();
        for (w, h) in [(32, 10), (76, 15)] {
            a.notify("feedback");
            let view = screen(&mut a, w, h);
            for needle in [
                "sing-box",
                a.t("u 更新", "u Upgrade"),
                a.t("请重试启用", "Retry activation"),
                "feedback",
            ] {
                assert!(view.contains(needle), "{needle}: {view}");
            }
            assert!(
                view.lines()
                    .filter(|s| s.contains(a.t("u 更新", "u Upgrade")))
                    .count()
                    >= 2,
                "{view}"
            );
            if w >= 76 {
                assert!(
                    view.contains(a.t(
                        "发现新版本：sbc 2.0.1、sing-box 1.14.4",
                        "Update: sbc 2.0.1, sing-box 1.14.4"
                    )),
                    "{view}"
                );
            }
            assert_eq!(press(&mut a, 'u'), None);
            assert_eq!(a.popup, Some(Popup::ConfirmUpgrade));
            assert_eq!(a.choice, 0);
            let dialog = screen(&mut a, w, h);
            for needle in [
                a.t("上次检查", "Last check"),
                "sbc 2.0.0 → 2.0.1",
                "sing-box 1.14.3 → 1.14.4",
                a.t("重新检查", "Re-check"),
                a.t("连接可能短暂中断", "Connection may drop"),
                a.t("取消", "Cancel"),
                a.t("确认", "Confirm"),
            ] {
                assert!(dialog.contains(needle), "{needle}: {dialog}");
            }
            assert_eq!(press(&mut a, ' '), None);
            assert!(a.busy.is_none() && a.popup.is_none());
        }
        a.config.schedules.upgrade_mode = sbc_core::storage::UpgradeMode::Off;
        assert!(!screen(&mut a, 76, 15).contains("2.0.1"));
        press(&mut a, 'u');
        assert_eq!(a.popup, Some(Popup::ConfirmUpgrade));
        assert_eq!(press(&mut a, ' '), None);
        a.config.schedules.upgrade_mode = sbc_core::storage::UpgradeMode::Check;
        a.status.as_mut().unwrap().pending_upgrade = None;
        press(&mut a, 'u');
        assert_eq!(a.popup, Some(Popup::ConfirmUpgrade));
        assert_eq!(press(&mut a, ' '), None);
        assert_eq!(a.generation, 0);
    }
}

#[test]
fn confirmation_tracks_link_target_and_snapshot_availability() {
    let mut a = populated_state();
    press(&mut a, 'u');
    press(&mut a, 'j');
    let mut state = a.state.clone();
    let mut status = a.status.clone().unwrap();
    a.apply_snapshot(status.clone(), a.config.clone(), state.clone());
    assert_eq!(a.choice, 1);
    state.link_id = Some("other".into());
    a.apply_snapshot(status.clone(), a.config.clone(), state.clone());
    assert_eq!(a.choice, 0);
    press(&mut a, 'j');
    state.pending_upgrade.as_mut().unwrap().sbc_version = Some("2.0.2".into());
    status.pending_upgrade = state.pending_upgrade.clone();
    a.apply_snapshot(status.clone(), a.config.clone(), state.clone());
    assert_eq!(a.choice, 0);
    press(&mut a, 'j');
    receive(&mut a, 0, Update::Unavailable("offline".into()));
    assert_eq!(a.choice, 0);
    assert!(a.visible_pending_upgrade().is_none());
    assert!(!screen(&mut a, 76, 15).contains("2.0.2"));
    press(&mut a, 'j');
    a.apply_snapshot(status, a.config.clone(), state);
    assert_eq!(a.choice, 0);
    assert_eq!(press(&mut a, ' '), None);
}

#[test]
fn material_changes_cancel_upgrade_but_telemetry_preserves_confirmation() {
    for change in ["client", "core", "mode", "tun", "retry"] {
        let mut a = populated_state();
        press(&mut a, 'u');
        press(&mut a, 'j');
        let mut state = a.state.clone();
        let mut config = a.config.clone();
        let mut status = a.status.clone().unwrap();
        status.usage = None;
        status.last_refresh_at = None;
        a.apply_snapshot(status.clone(), config.clone(), state.clone());
        assert_eq!(a.choice, 1);
        match change {
            "client" => {
                state.installed_sbc_version = Some("2.0.1".into());
                status.installed_sbc_version = state.installed_sbc_version.clone();
            }
            "core" => {
                state.installed_sing_box_version = Some("1.14.4".into());
                status.sing_box_version = state.installed_sing_box_version.clone();
            }
            "mode" => config.capture_mode = CaptureMode::Off,
            "tun" => status.tun_active = !status.tun_active,
            "retry" => {
                state.pending_activation_retry = true;
                status.pending_activation_retry = true;
            }
            _ => unreachable!(),
        }
        a.apply_snapshot(status, config, state);
        assert_eq!(a.choice, 0, "{change}");
        assert_eq!(
            a.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            None
        );
        assert!(a.popup.is_none() && a.busy.is_none());
    }
}

#[test]
fn upgrade_confirmation_uses_the_installed_client_as_source() {
    let mut a = populated_state();
    let status = a.status.as_mut().unwrap();
    status.sbc_version = "0.7.0".into();
    status.installed_sbc_version = Some("0.7.1".into());
    status.pending_upgrade.as_mut().unwrap().sbc_version = Some("0.8.0".into());
    press(&mut a, 'u');
    for (w, h) in [(32, 10), (76, 15)] {
        let view = screen(&mut a, w, h);
        assert!(view.contains("sbc 0.7.1 → 0.8.0"), "{view}");
    }
}

#[test]
fn successful_activation_retry_is_not_a_noop() {
    for zh in [true, false] {
        let mut a = populated_state();
        a.ui.zh = zh;
        let report = UpdateReport {
            activation: sbc_core::update::ActivationStatus::Applied,
            tun_reapply_needed: true,
            ..Default::default()
        };
        receive(
            &mut a,
            0,
            Update::Done(Ok(Some(Feedback::Upgrade(Box::new(report))))),
        );
        let view = screen(&mut a, 32, 10);
        assert!(
            view.contains(a.t("服务已生效", "Service activated")),
            "{view}"
        );
        assert!(
            view.contains(a.t("请重新应用 TUN", "Reapply TUN")),
            "{view}"
        );
        assert!(!view.contains(a.t("已是最新版本", "Already up to date")));
    }
}

#[test]
fn coalesced_upgrade_progress_is_generation_scoped_and_cleared_on_completion() {
    use TransferEvent as T;
    let mut a = populated_state();
    press(&mut a, 'u');
    press(&mut a, 'j');
    assert_eq!(press(&mut a, ' '), Some(E::Upgrade));
    let (tx, mut rx) = watch::channel(None);
    upgrade_observer(0, tx.clone())(T::Activating);
    assert!(!sync_progress(&mut a, &mut rx));
    let send = upgrade_observer(a.generation, tx);
    let mut check = |a: &mut AppState, zh: &str, en: &str| {
        assert!(sync_progress(a, &mut rx));
        assert!(!sync_progress(a, &mut rx));
        for (w, h) in [(32, 10), (76, 15)] {
            for (lang, needle) in [(true, zh), (false, en)] {
                a.ui.zh = lang;
                let view = screen(a, w, h);
                assert!(view.contains(needle), "{needle}: {view}");
            }
        }
    };
    send(T::FetchingManifest);
    check(&mut a, "检查更新", "Fetching manifest");
    send(T::Started {
        resource: "sbc".into(),
        total_bytes: Some(8192),
    });
    for bytes_received in 1..=4096 {
        send(T::Bytes {
            bytes_received,
            total_bytes: None,
        });
    }
    check(&mut a, "下载 4.00 KiB 50%", "Download 4.00 KiB 50%");
    assert!(
        matches!(&a.upgrade_progress,Some(UpgradeProgress::Downloading{resource,..}) if resource == "sbc")
    );
    send(T::Retry {
        attempt: 2,
        max_attempts: 3,
        reason: "timeout".into(),
    });
    check(&mut a, "重试 2/3", "Retry 2/3");
    send(T::Started {
        resource: "sing-box".into(),
        total_bytes: None,
    });
    send(T::Bytes {
        bytes_received: 42,
        total_bytes: None,
    });
    check(&mut a, "下载 42 B", "Download 42 B");
    send(T::Verifying);
    check(&mut a, "校验中", "Verifying");
    send(T::Activating);
    check(&mut a, "正在生效", "Activating");
    receive(&mut a, 1, Update::Unavailable("offline".into()));
    assert!(a.upgrade_progress.is_none());
    send(T::Activating);
    assert!(!sync_progress(&mut a, &mut rx));
}

#[test]
fn upgrade_results_keep_retry_tun_software_and_reopen_independent() {
    for flags in 0..64 {
        let mut a = populated_state();
        a.ui.zh = false;
        let upgraded = flags & 1 != 0;
        let host = flags & 2 != 0 && upgraded;
        let tun = flags & 4 != 0;
        let software = flags & 8 != 0;
        let retry = flags & 48 != 0;
        let report = UpdateReport {
            upgraded,
            disk_committed: upgraded || retry,
            // A restarted TUN maintenance service can be pending without a retry.
            activation: if tun {
                sbc_core::update::ActivationStatus::Pending
            } else {
                Default::default()
            },
            sbc_updated: host,
            sing_box_updated: upgraded && !host,
            tun_reapply_needed: tun,
            software_only: software,
            pending_activation_retry: flags & 16 != 0,
            activation_error: (flags & 32 != 0).then(|| "failure".into()),
            ..Default::default()
        };
        a.busy = Some(E::Upgrade);
        a.upgrade_progress = Some(UpgradeProgress::Activating);
        receive(
            &mut a,
            0,
            Update::Done(Ok(Some(Feedback::Upgrade(Box::new(report))))),
        );
        assert!(a.upgrade_progress.is_none() && a.busy.is_none());
        for (w, h) in [(32, 10), (76, 15)] {
            let view = screen(&mut a, w, h);
            assert_eq!(
                view.contains("Already up to date"),
                !upgraded && !retry,
                "{view}"
            );
            assert_eq!(view.contains("Saved; retry activation"), retry, "{view}");
            assert_eq!(view.contains("Reopen sbc"), host, "{view}");
            assert_eq!(view.contains("Reapply TUN"), tun, "{view}");
            assert_eq!(view.contains("Software only"), software, "{view}");
        }
        a.notice = None;
        assert_eq!(a.needs_reopen(), host);
        let view = screen(&mut a, 32, 10);
        assert_eq!(view.contains("Reopen sbc"), host, "{view}");
        assert_eq!(view.contains("2.0.1"), !host, "{view}");
    }
}

#[test]
fn disk_version_must_be_strictly_newer_to_hide_pending_updates() {
    let mut a = populated_state();
    for (installed, newer) in [
        ("invalid", false),
        ("1.9.9", false),
        ("2.0.0+build", false),
        ("2.0.1", true),
    ] {
        a.status.as_mut().unwrap().installed_sbc_version = Some(installed.into());
        assert_eq!(a.needs_reopen(), newer);
        assert_eq!(a.visible_pending_upgrade().is_none(), newer);
        assert_eq!(
            screen(&mut a, 76, 15).contains("新版本已就绪 · 请重新打开 sbc"),
            newer
        );
    }
    let status = a.status.as_mut().unwrap();
    status.installed_sbc_version = None;
    status.pending_upgrade.as_mut().unwrap().sbc_version = Some("\x1b[0m\u{202e}".into());
    assert!(a.visible_pending_upgrade().is_none());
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
