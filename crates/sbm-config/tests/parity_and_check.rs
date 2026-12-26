//! Golden JSON parity tests against `tests/fixtures/profiles/*.json` and real
//! `sing-box check` validation across all four synthesized profile families.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sbm_config::{
    AI_ONLY_DIRECT_DOMAIN_SUFFIXES, BrutalBandwidth, ClashApiConfig, LocalClientOptions,
    LocalProxyAuth, ServerApiServiceConfig, ServerConfigInput, ServerRoster, ServerTlsConfig,
    ServerUserCredential, default_rule_sets, direct_exceptions_from_host, synthesize_desktop_mixed,
    synthesize_desktop_tun, synthesize_mobile_tun, synthesize_server,
};
use sbm_model::{
    AccountSummary, ClientOs, ENVELOPE_VERSION, Envelope, Hysteria2Endpoint, NaiveEndpoint,
    NodeProtocols, NodeSpec, NodeTlsSpec, Protocol, ReleasePointer, RouteStrategy, RoutingSpec,
    Secret, SnellEndpoint, TrojanEndpoint,
};
use serde_json::Value;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn load_golden(name: &str) -> Value {
    let path = workspace_root()
        .join("tests/fixtures/profiles")
        .join(format!("{name}.json"));
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read golden {}: {err}", path.display()));
    serde_json::from_str(&text).expect("parse golden JSON")
}

fn sample_envelope(include_snell: bool) -> Envelope {
    let protocols = NodeProtocols {
        trojan: Some(TrojanEndpoint {
            port: 8443,
            password: Secret::from("change-me"),
        }),
        hysteria2: Some(Hysteria2Endpoint {
            port: 58080,
            port_range: None,
            hop_interval: None,
            password: Secret::from("change-me"),
            obfs_type: "salamander".to_string(),
            obfs_password: Secret::from("change-me-obfs"),
            up_mbps: None,
            down_mbps: None,
        }),
        naive: Some(NaiveEndpoint {
            port: 9443,
            username: "u.1".to_string(),
            password: Secret::from("change-me"),
        }),
        snell: include_snell.then(|| SnellEndpoint {
            port: 10443,
            psk: Secret::from("synthetic-shared-snell-psk"),
            userkey: Secret::from("synthetic-snell-alice"),
            version: 6,
        }),
    };

    Envelope {
        version: ENVELOPE_VERSION,
        account: AccountSummary {
            username: "alice".to_string(),
        },
        release: ReleasePointer {
            build_id: "0000000000000000".to_string(),
            manifest_sha256: "1111111111111111".to_string(),
            sbc_version: "1.0.0".to_string(),
            minimum_sbc_version: "1.0.0".to_string(),
            sing_box_version: "1.14.3".to_string(),
            minimum_sing_box_version: "1.14.0".to_string(),
        },
        routing: RoutingSpec {
            default_route: RouteStrategy::ChinaDirect,
            default_protocol: if include_snell {
                Protocol::Snell
            } else {
                Protocol::Trojan
            },
            default_node: Some("main".to_string()),
            node_selection_mode: sbm_model::NodeSelectionMode::Manual,
            direct_exceptions: direct_exceptions_from_host(
                "vpn.example.com",
                &["portal.example.net".to_string()],
            ),
            rule_sets: default_rule_sets(),
        },
        nodes: vec![NodeSpec {
            note: None,
            id: "main".to_string(),
            name: "vpn.example.com".to_string(),
            host: "vpn.example.com".to_string(),
            ip: "8.8.8.8".to_string(),
            billing_multiplier: 1.0,
            tls: NodeTlsSpec {
                enabled: true,
                server_name: Some("vpn.example.com".to_string()),
            },
            protocols,
        }],
    }
}

fn sample_server_input(include_snell: bool, stats_enabled: bool) -> ServerConfigInput {
    let roster = ServerRoster {
        trojan: vec![
            ServerUserCredential {
                account_id: 1,
                principal: sbm_config::principal(1),
                username: "alice".to_string(),
                secret: Secret::from("change-me"),
                enabled: true,
            },
            ServerUserCredential {
                account_id: 3,
                principal: sbm_config::principal(3),
                username: "disabled-user".to_string(),
                secret: Secret::from("change-me"),
                enabled: false,
            },
        ],
        hysteria2: vec![
            ServerUserCredential {
                account_id: 1,
                principal: sbm_config::principal(1),
                username: "alice".to_string(),
                secret: Secret::from("change-me"),
                enabled: true,
            },
            ServerUserCredential {
                account_id: 3,
                principal: sbm_config::principal(3),
                username: "disabled-user".to_string(),
                secret: Secret::from("change-me"),
                enabled: false,
            },
        ],
        naive: vec![
            ServerUserCredential {
                account_id: 1,
                principal: sbm_config::principal(1),
                username: "alice".to_string(),
                secret: Secret::from("change-me"),
                enabled: true,
            },
            ServerUserCredential {
                account_id: 3,
                principal: sbm_config::principal(3),
                username: "disabled-user".to_string(),
                secret: Secret::from("change-me"),
                enabled: false,
            },
        ],
        snell: if include_snell {
            vec![
                ServerUserCredential {
                    account_id: 1,
                    principal: sbm_config::principal(1),
                    username: "alice".to_string(),
                    secret: Secret::from("synthetic-snell-alice"),
                    enabled: true,
                },
                ServerUserCredential {
                    account_id: 2,
                    principal: sbm_config::principal(2),
                    username: "bob".to_string(),
                    secret: Secret::from("synthetic-snell-bob"),
                    enabled: true,
                },
                ServerUserCredential {
                    account_id: 3,
                    principal: sbm_config::principal(3),
                    username: "disabled-user".to_string(),
                    secret: Secret::from("synthetic-snell-disabled"),
                    enabled: false,
                },
            ]
        } else {
            Vec::new()
        },
    };

    ServerConfigInput {
        trojan_port: 8443,
        hysteria2_port: 58080,
        naive_port: 9443,
        snell_port: include_snell.then_some(10443),
        tls: ServerTlsConfig {
            enabled: true,
            server_name: Some("vpn.example.com".to_string()),
            key_path: Some("/etc/letsencrypt/live/vpn.example.com/privkey.pem".to_string()),
            certificate_path: Some(
                "/etc/letsencrypt/live/vpn.example.com/fullchain.pem".to_string(),
            ),
        },
        hysteria2_obfs_password: Secret::from("change-me-obfs"),
        snell_psk: include_snell.then(|| Secret::from("synthetic-shared-snell-psk")),
        roster,
        api_service: stats_enabled.then(|| ServerApiServiceConfig {
            listen: "127.0.0.1".to_string(),
            listen_port: 19090,
            secret: Secret::from(""),
        }),
    }
}

#[test]
fn desktop_and_mobile_configs_match_all_golden_fixtures() {
    for (include_snell, prefix) in [(false, ""), (true, "-snell")] {
        let mut env = sample_envelope(include_snell);
        env.nodes[0].note = Some("presentation only".into());

        for os in [ClientOs::Linux, ClientOs::Darwin, ClientOs::Windows] {
            let rendered = synthesize_desktop_mixed(&env, &LocalClientOptions::defaults_for(os))
                .expect("synthesize desktop")
                .to_value()
                .expect("to value");
            let golden_name = format!("desktop{prefix}-{}", os.as_str());
            assert_eq!(
                rendered,
                load_golden(&golden_name),
                "mismatch for {golden_name}"
            );
        }

        let mobile = synthesize_mobile_tun(&env)
            .expect("synthesize mobile")
            .to_value()
            .expect("to value");
        let mobile_name = format!("mobile{prefix}");
        assert_eq!(
            mobile,
            load_golden(&mobile_name),
            "mismatch for {mobile_name}"
        );
    }
}

fn assert_ai_only_bypass(config: Value, modes: &[&str], dns: &str, outbound: &str) {
    let ai_sets = serde_json::json!(["AI-Anthropic", "AI-Geosite"]);
    let suffixes = serde_json::json!(AI_ONLY_DIRECT_DOMAIN_SUFFIXES);
    for (section, key, direct, proxy) in [
        ("dns", "server", dns, "google"),
        ("route", "outbound", outbound, "proxy"),
    ] {
        let rules = config[section]["rules"].as_array().unwrap();
        let ai_index = rules
            .iter()
            .position(|rule| rule.get("clash_mode").is_none() && rule["rule_set"] == ai_sets)
            .expect("unconditional AI rule");
        assert_eq!(rules[ai_index][key], proxy);

        // Collect every bypass, including any accidentally emitted for other modes.
        let mut bypass_modes = Vec::new();
        for (index, rule) in rules.iter().enumerate() {
            if rule["domain_suffix"].as_array().is_some_and(|domains| {
                domains
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|s| AI_ONLY_DIRECT_DOMAIN_SUFFIXES.contains(&s))
            }) {
                assert_eq!(rule["domain_suffix"], suffixes);
                assert!(index < ai_index, "{section} bypass must precede AI rule");
                assert_eq!(rule[key], direct);
                bypass_modes.push(rule["clash_mode"].as_str().expect("mode-scoped bypass"));
            }
        }
        assert_eq!(bypass_modes, modes, "{section} bypass modes");
        for mode in ["gfw-proxy", "china-direct", "global", "direct"] {
            assert!(rules.iter().any(|rule| rule["clash_mode"] == mode));
        }
    }
}

#[test]
fn ai_only_hosting_bypass_precedes_ai_rules_across_client_profiles() {
    let env = sample_envelope(false);
    let desktop_modes = &["ai-only", "ai"];
    for os in [ClientOs::Linux, ClientOs::Darwin, ClientOs::Windows] {
        let opts = LocalClientOptions::defaults_for(os);
        let mixed = synthesize_desktop_mixed(&env, &opts).unwrap();
        assert_ai_only_bypass(
            mixed.to_value().unwrap(),
            desktop_modes,
            "system",
            "direct-system",
        );
    }

    let opts = LocalClientOptions::defaults_for(ClientOs::Linux);
    let tun = synthesize_desktop_tun(&env, &opts).unwrap();
    assert_ai_only_bypass(tun.to_value().unwrap(), desktop_modes, "aliyun", "direct");

    let mobile = synthesize_mobile_tun(&env).unwrap();
    assert_ai_only_bypass(
        mobile.to_value().unwrap(),
        &["ai-only"],
        "system",
        "direct-system",
    );
}

#[test]
fn server_configs_match_goldens_without_legacy_v2ray_api() {
    for (include_snell, prefix) in [(false, ""), (true, "-snell")] {
        for stats_enabled in [false, true] {
            let rendered = synthesize_server(&sample_server_input(include_snell, stats_enabled))
                .expect("synthesize server")
                .to_value()
                .expect("to value");

            // 2.0 server configs intentionally drop legacy experimental.v2ray_api.
            assert!(rendered.get("experimental").is_none());

            let golden_name = format!("server{prefix}-stats-{stats_enabled}");
            let expected = load_golden(&golden_name);
            assert_eq!(rendered, expected, "mismatch for {golden_name}");
        }
    }
}

#[test]
fn desktop_local_overrides_and_tun_rules_synthesize_cleanly() {
    let mut env = sample_envelope(true);
    if let Some(hy2) = env.nodes[0].protocols.hysteria2.as_mut() {
        hy2.port_range = Some("20000:50000".to_string());
        hy2.hop_interval = Some("45s".to_string());
    }

    let mut opts = LocalClientOptions {
        os: ClientOs::Linux,
        listen_port: 1088,
        local_auth: Some(LocalProxyAuth {
            username: "local-user".to_string(),
            password: Secret::from("local-pass"),
        }),
        clash_api: Some(ClashApiConfig {
            external_controller: "127.0.0.1:19091".to_string(),
            secret: Secret::from("clash-secret"),
        }),
        active_route: Some(RouteStrategy::AiOnly),
        active_node: None,
        active_protocol: Some(Protocol::Hysteria2),
        brutal_override: Some(BrutalBandwidth {
            up_mbps: 100,
            down_mbps: 500,
        }),
        tun_rules_dir: None,
        rule_role_digests: None,
    };

    let mixed = synthesize_desktop_mixed(&env, &opts)
        .expect("mixed with overrides")
        .to_value()
        .expect("value");
    assert_eq!(mixed["inbounds"][0]["listen_port"], 1088);
    assert_eq!(mixed["inbounds"][0]["users"][0]["username"], "local-user");
    assert_eq!(mixed["inbounds"][0]["users"][0]["password"], "local-pass");
    assert_eq!(mixed["outbounds"][0]["default"], "hysteria2");
    assert_eq!(mixed["outbounds"][2]["server_ports"][0], "20000:50000");
    assert_eq!(mixed["outbounds"][2]["hop_interval"], "45s");
    assert_eq!(mixed["outbounds"][2]["up_mbps"], 100);
    assert_eq!(mixed["outbounds"][2]["down_mbps"], 500);
    assert_eq!(
        mixed["experimental"]["clash_api"]["default_mode"],
        "ai-only"
    );
    assert_eq!(
        mixed["experimental"]["clash_api"]["external_controller"],
        "127.0.0.1:19091"
    );
    assert_eq!(mixed["experimental"]["clash_api"]["secret"], "clash-secret");

    opts.tun_rules_dir = Some("/etc/sbc-tun/rules".into());
    let tun = synthesize_desktop_tun(&env, &opts)
        .expect("desktop tun")
        .to_value()
        .expect("value");
    assert!(tun["experimental"].get("cache_file").is_none());
    assert!(
        tun["route"]["rule_set"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| {
                s["type"] == "local"
                    && s["path"]
                        .as_str()
                        .unwrap()
                        .starts_with("/etc/sbc-tun/rules/")
            })
    );
    assert_eq!(tun["inbounds"][0]["type"], "tun");
    assert_eq!(tun["inbounds"][0]["interface_name"], "sbc-tun0");
    assert_eq!(tun["inbounds"][0]["auto_redirect"], true);
    assert_eq!(tun["inbounds"][0]["dns_mode"], "hijack");
    assert_eq!(tun["dns"]["strategy"], "ipv4_only");
    assert_eq!(tun["route"]["auto_detect_interface"], true);
    assert!(
        tun["dns"]["servers"]
            .as_array()
            .expect("dns servers")
            .iter()
            .all(|s| s["tag"] != "system")
    );
    assert!(
        tun["outbounds"]
            .as_array()
            .expect("outbounds")
            .iter()
            .all(|o| o["tag"] != "direct-system")
    );
}

#[test]
fn desktop_and_mobile_node_defaults_survive_reordering() {
    let mut env = sample_envelope(true);
    let mut edge = env.nodes[0].clone();
    edge.id = "edge".into();
    edge.ip = "192.0.2.24".into();
    edge.protocols.naive = None;
    env.nodes.push(edge);
    let mut opts = LocalClientOptions::defaults_for(ClientOs::Linux);
    opts.active_node = Some("edge".into());
    opts.active_protocol = Some(Protocol::Trojan);
    let nodes = sbm_config::ClientNodes::desktop(&env).unwrap();
    let (node, protocol) = nodes.resolve("edge:trojan").unwrap();
    assert_eq!((node.id.as_str(), protocol), ("edge", Protocol::Trojan));
    assert!(nodes.resolve("trojan").is_none());
    assert!(nodes.resolve("edge:naive").is_none());
    for cfg in [
        synthesize_desktop_mixed(&env, &opts),
        synthesize_desktop_tun(&env, &opts),
    ] {
        let cfg = serde_json::to_value(cfg.unwrap()).unwrap();
        let out = cfg["outbounds"].as_array().unwrap();
        assert_eq!(out[0]["default"], "edge:trojan");
        assert_eq!(
            out[0]["outbounds"],
            serde_json::json!([
                "main:trojan",
                "main:hysteria2",
                "main:naive",
                "main:snell",
                "edge:trojan",
                "edge:hysteria2",
                "edge:snell",
            ])
        );
        assert_eq!(out[5]["server"], "192.0.2.24");
        for (i, tag) in out[0]["outbounds"].as_array().unwrap().iter().enumerate() {
            assert_eq!(&out[i + 1]["tag"], tag);
        }
    }
    env.nodes[1].protocols.snell = None;
    env.nodes[0].name = "lax-a".into();
    env.nodes[1].name = "lax-b".into();
    let before = mobile_outbounds(&env);
    assert_eq!(
        before[0]["outbounds"],
        serde_json::json!(["lax-a", "lax-b"])
    );
    assert_eq!(before[0]["default"], "lax-a");
    assert_eq!(before[1]["default"], "lax-a · snell");
    assert_eq!(before[2]["default"], "lax-b · trojan");
    assert_eq!(before[7]["server"], "192.0.2.24");
    env.nodes.reverse();
    let cfg = serde_json::to_value(synthesize_desktop_mixed(&env, &opts).unwrap()).unwrap();
    assert_eq!(cfg["outbounds"][0]["default"], "edge:trojan");
    let after = mobile_outbounds(&env);
    assert_eq!(after[0]["outbounds"], serde_json::json!(["lax-b", "lax-a"]));
    assert_eq!(after[0]["default"], before[0]["default"]);
    assert_eq!(after[1], before[2]);
    assert_eq!(after[2], before[1]);
    opts.active_protocol = Some(Protocol::Naive);
    assert!(synthesize_desktop_mixed(&env, &opts).is_err());
}

#[test]
fn mobile_single_effective_node_is_flat_and_private() {
    let mut env = sample_envelope(true);
    let flat = serde_json::to_value(synthesize_mobile_tun(&env).unwrap()).unwrap();
    assert_eq!(flat, load_golden("mobile-snell"));
    assert_eq!(flat["outbounds"][0]["default"], "snell");
    let mut edge = env.nodes[0].clone();
    edge.id = "edge".into();
    edge.name = "Hidden node".into();
    edge.host = "hidden.example.org".into();
    edge.tls.server_name = Some(edge.host.clone());
    edge.ip = "192.0.2.33".into();
    edge.protocols = NodeProtocols::default();
    env.nodes.insert(0, edge);
    // Even in Manual mode, an empty-protocol node omitted from outbounds must not leak via direct_exceptions.
    env.routing
        .direct_exceptions
        .domains
        .push("HIDDEN.EXAMPLE.ORG".into());
    env.routing
        .direct_exceptions
        .ip_cidrs
        .push("192.0.2.33/32".into());
    assert_eq!(
        serde_json::to_value(synthesize_mobile_tun(&env).unwrap()).unwrap(),
        flat
    );
    env.nodes[0].protocols.trojan = Some(TrojanEndpoint {
        port: 443,
        password: Secret::from("hidden-edge-password"),
    });
    for mode in [
        sbm_model::NodeSelectionMode::Pinned,
        sbm_model::NodeSelectionMode::Auto,
    ] {
        env.routing.node_selection_mode = mode;
        assert_eq!(
            serde_json::to_value(synthesize_mobile_tun(&env).unwrap()).unwrap(),
            flat
        );
    }

    // Non-canonical IPv6 / shared host / operator direct_domain_suffixes must stay intact on the selected node.
    let mut shared = sample_envelope(true);
    shared.nodes[0].ip = "2001:db8::1".into();
    shared.nodes[0].host = "vpn.example.com".into();
    let mut hidden = shared.nodes[0].clone();
    hidden.id = "edge".into();
    hidden.host = " vpn.example.com ".into();
    hidden.ip = "2001:0db8::1".into();
    shared.nodes.push(hidden);
    shared.routing.node_selection_mode = sbm_model::NodeSelectionMode::Auto;
    shared.routing.direct_exceptions = sbm_model::DirectExceptions {
        domains: vec!["vpn.example.com".into()],
        domain_suffixes: vec!["vpn.example.com".into(), "example.org".into()],
        ip_cidrs: vec!["2001:db8::1/128".into()],
    };
    let rendered = serde_json::to_value(synthesize_mobile_tun(&shared).unwrap()).unwrap();
    let rendered_str = serde_json::to_string(&rendered).unwrap();
    assert!(rendered_str.contains("vpn.example.com"));
    assert!(rendered_str.contains("example.org"));
    assert!(rendered_str.contains("2001:db8::1/128"));

    // Distinct hidden IPv6 CIDR in non-canonical form is still scrubbed cleanly.
    shared.nodes[1].host = "secret-edge.example.net".into();
    shared.nodes[1].ip = "2001:db8::2".into();
    shared
        .routing
        .direct_exceptions
        .domains
        .push("SECRET-EDGE.EXAMPLE.NET.".into());
    shared
        .routing
        .direct_exceptions
        .ip_cidrs
        .push("2001:0db8::2/128".into());
    let scrubbed = serde_json::to_string(&synthesize_mobile_tun(&shared).unwrap()).unwrap();
    assert!(!scrubbed.to_ascii_lowercase().contains("secret-edge"));
    assert!(!scrubbed.contains("2001:0db8::2"));
    assert!(!scrubbed.contains("2001:db8::2"));
    assert!(scrubbed.contains("vpn.example.com"));
    assert!(scrubbed.contains("example.org"));
}

fn mobile_outbounds(env: &Envelope) -> Vec<Value> {
    let out = serde_json::to_value(synthesize_mobile_tun(env).unwrap().outbounds).unwrap();
    let out = out.as_array().unwrap();
    let tags: Vec<_> = out.iter().map(|o| o["tag"].as_str().unwrap()).collect();
    assert_eq!(
        tags.iter().collect::<std::collections::HashSet<_>>().len(),
        out.len()
    );
    assert_eq!(tags[0], "proxy");
    assert_eq!(&tags[tags.len() - 2..], ["direct", "direct-system"]);
    let groups = out[0]["outbounds"].as_array().unwrap();
    assert_eq!(groups.len(), env.nodes.len());
    for selector in &out[..=groups.len()] {
        assert_eq!(selector["type"], "selector");
        assert_eq!(selector["interrupt_exist_connections"], true);
        assert!(
            selector["outbounds"]
                .as_array()
                .unwrap()
                .contains(&selector["default"])
        );
    }
    let mut leaf = groups.len() + 1;
    for (i, node) in env.nodes.iter().enumerate() {
        let group = groups[i].as_str().unwrap();
        assert_eq!(tags[i + 1], group);
        let enabled = node.protocols.enabled_protocols();
        let expected: Vec<_> = enabled.iter().map(|p| format!("{group} · {p}")).collect();
        assert_eq!(out[i + 1]["outbounds"], serde_json::json!(expected));
        for (tag, p) in expected.iter().zip(enabled) {
            assert_eq!(tags[leaf], tag);
            assert_eq!(out[leaf]["type"], p.as_str());
            assert_eq!(out[leaf]["server"], node.ip);
            leaf += 1;
        }
    }
    assert_eq!(leaf + 2, out.len());
    out.clone()
}

#[test]
fn mobile_group_tags_are_sanitized_globally_unique_and_order_independent() {
    let check = |cases: &[(&str, &str, &str)]| {
        let mut env = sample_envelope(true);
        let template = env.nodes[0].clone();
        env.nodes = cases
            .iter()
            .map(|&(id, name, _)| NodeSpec {
                id: id.into(),
                name: name.into(),
                ..template.clone()
            })
            .collect();
        env.routing.default_node = Some(cases[0].0.into());
        let mut expected: Vec<_> = cases.iter().map(|c| c.2).collect();
        for _ in 0..2 {
            let out = mobile_outbounds(&env);
            assert_eq!(out[0]["outbounds"], serde_json::json!(expected));
            assert_eq!(out[0]["default"], cases[0].2);
            env.nodes.reverse();
            expected.reverse();
        }
    };
    check(&[("main", "lax", "lax (main)"), ("edge", "lax", "lax (edge)")]);
    check(&[
        ("main", "proxy", "proxy (main)"),
        ("a", "direct", "direct (a)"),
        ("b", "direct-system", "direct-system (b)"),
        ("c", "snell", "snell (c)"),
        ("d", "trojan", "trojan (d)"),
        ("e", "naive", "naive (e)"),
        ("f", "hysteria2", "hysteria2 (f)"),
    ]);
    check(&[
        ("main", "", "main"),
        ("a", " \t\n ", "a"),
        ("zw", "\u{200b}\u{2060}\u{feff}", "zw"),
        (
            "b",
            "\u{200e}\u{200f}\u{061c}\u{202a}\u{202e}\u{2066}\u{2069}",
            "b",
        ),
        ("c", "  東\u{202d}京 \u{2003}  l\0a\u{2067}x   ", "東京 lax"),
        ("d", "Tokyo\tJP\n01", "Tokyo JP 01"),
    ]);
    check(&[
        ("proxy", "", "proxy (proxy)"),
        ("direct", "", "direct (direct)"),
    ]);
    check(&[
        ("main", "lax", "lax (main)"),
        ("b", "lax · snell", "lax · snell (b)"),
    ]);
    check(&[
        ("main", "lax", "node:main"),
        ("b", "lax", "lax (b)"),
        ("c", "lax (main)", "lax (main) (c)"),
        ("k", "node:main", "node:main (k)"),
        ("m", "node:main · snell", "node:main · snell (m)"),
    ]);
}

#[test]
fn mobile_pinned_and_invalid_ids_fail_closed() {
    let mut env = sample_envelope(true);
    let mut other = env.nodes[0].clone();
    other.id = "other".into();
    env.nodes.push(other);

    env.routing.node_selection_mode = sbm_model::NodeSelectionMode::Pinned;
    env.routing.default_node = Some("missing".into());
    assert!(synthesize_mobile_tun(&env).is_err());

    env.routing.default_node = None;
    assert!(synthesize_mobile_tun(&env).is_err());

    env.routing.node_selection_mode = sbm_model::NodeSelectionMode::Manual;
    env.routing.default_node = Some("main".into());
    env.nodes[1].id.clear();
    assert!(synthesize_mobile_tun(&env).is_err());

    // Legacy single-node envelope with empty node ID stays valid and flat.
    let mut legacy = sample_envelope(true);
    legacy.nodes[0].id.clear();
    legacy.routing.default_node = None;
    let rendered = serde_json::to_value(synthesize_mobile_tun(&legacy).unwrap()).unwrap();
    assert_eq!(rendered["outbounds"][0]["default"], "snell");
}

#[test]
fn restricted_policies_never_expose_other_outbounds_or_accept_overrides() {
    let mut env = sample_envelope(false);
    let mut other = env.nodes[0].clone();
    other.id = "other".into();
    env.nodes.insert(0, other);
    for mode in [
        sbm_model::NodeSelectionMode::Auto,
        sbm_model::NodeSelectionMode::Pinned,
    ] {
        env.routing.node_selection_mode = mode;
        let mut opts = LocalClientOptions::defaults_for(ClientOs::Linux);
        let nodes = sbm_config::ClientNodes::desktop(&env).unwrap();
        assert_eq!(nodes.nodes.len(), 1);
        assert_eq!(nodes.resolve("trojan").unwrap().0.id, "main");
        opts.active_node = Some("other".into());
        assert!(synthesize_desktop_mixed(&env, &opts).is_err());
    }
    env.routing.default_node = Some("missing".into());
    assert!(sbm_config::ClientNodes::desktop(&env).is_err());
    env.routing.node_selection_mode = sbm_model::NodeSelectionMode::Manual;
    for id in ["main", "", "bad:id"] {
        env.nodes[0].id = id.to_owned();
        assert!(sbm_config::ClientNodes::desktop(&env).is_err());
    }
    env.nodes.remove(0);
    env.nodes[0].id.clear();
    assert!(
        sbm_config::ClientNodes::desktop(&env)
            .unwrap()
            .resolve("trojan")
            .is_some()
    );
}

#[test]
fn rejects_invalid_brutal_or_missing_protocol() {
    let env = sample_envelope(false);
    let mut bad_brutal = LocalClientOptions::defaults_for(ClientOs::Linux);
    bad_brutal.brutal_override = Some(BrutalBandwidth {
        up_mbps: 0,
        down_mbps: 100,
    });
    assert!(synthesize_desktop_mixed(&env, &bad_brutal).is_err());

    let mut bad_proto = LocalClientOptions::defaults_for(ClientOs::Linux);
    bad_proto.active_protocol = Some(Protocol::Snell);
    assert!(synthesize_desktop_mixed(&env, &bad_proto).is_err());
}

fn find_sing_box_binary() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("SBM_TEST_SING_BOX") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    let cached = workspace_root().join(".cache/sing-box-manager/bin/sing-box");
    cached.is_file().then_some(cached)
}

#[test]
fn desktop_ignores_remote_paths_and_requires_complete_valid_bindings() {
    let mut env = sample_envelope(false);
    env.routing.rule_sets.clear();
    let opts = LocalClientOptions::defaults_for(ClientOs::Linux);
    let mixed = synthesize_desktop_mixed(&env, &opts).unwrap();
    for (rule, expected) in mixed.route.rule_set.iter().zip(default_rule_sets()) {
        assert_eq!(rule.rule_set_type, "local");
        assert_eq!(rule.path.as_deref(), Some(expected.path.as_str()));
        assert!(rule.url.is_none());
    }
    env.routing.rule_sets = default_rule_sets();
    env.routing.rule_sets[0].path = "rules/../x.srs".into();
    let mut opts = opts;
    let mut roles = std::collections::BTreeMap::new();
    for tag in sbm_config::REQUIRED_CLIENT_RULE_TAGS {
        opts.rule_role_digests = Some(roles.clone());
        assert!(synthesize_desktop_mixed(&env, &opts).is_err());
        roles.insert(tag.to_owned(), "ab".repeat(32));
    }
    opts.rule_role_digests = Some(roles.clone());
    let rendered = synthesize_desktop_mixed(&env, &opts).unwrap();
    assert_eq!(rendered.route.rule_set.len(), 7);
    for rule in rendered.route.rule_set {
        assert_eq!(rule.path, Some(format!("rules/{}.srs", "ab".repeat(32))));
    }
    for path in [
        "rules/../x.srs",
        "rules/..\\x.srs",
        "rules/a:s.srs",
        "/tmp/x.srs",
        "rules/x",
    ] {
        roles.insert(sbm_config::GFWLIST_TAG.into(), path.into());
        opts.rule_role_digests = Some(roles.clone());
        assert!(synthesize_desktop_mixed(&env, &opts).is_err());
        assert!(synthesize_desktop_tun(&env, &opts).is_err());
    }
}

fn run_sing_box_check(binary: &Path, label: &str, json_text: &str) {
    let dir = env::temp_dir().join(format!("sbm-config-check-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    if label.starts_with("desktop-") {
        let src = dir.join("test-rule.json");
        let snapshot = dir.join("test-rule.srs");
        fs::create_dir_all(dir.join("rules")).unwrap();
        fs::write(
            &src,
            r#"{"version":3,"rules":[{"domain":["fixture.invalid"]}]}"#,
        )
        .unwrap();
        assert!(
            Command::new(binary)
                .args(["rule-set", "compile", "--output"])
                .arg(&snapshot)
                .arg(&src)
                .status()
                .unwrap()
                .success()
        );
        for rs in default_rule_sets() {
            fs::copy(&snapshot, dir.join(rs.path)).unwrap();
        }
    }
    let cfg_path = dir.join(format!("{label}.json"));
    fs::write(&cfg_path, json_text).expect("write config");

    let output = Command::new(binary)
        .args(["check", "-D"])
        .arg(&dir)
        .arg("-c")
        .arg(&cfg_path)
        .output()
        .unwrap_or_else(|err| panic!("spawn sing-box check for {label}: {err}"));

    let _ = fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "sing-box check failed for {label}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn generate_ephemeral_tls(binary: &Path, dir: &Path) -> (PathBuf, PathBuf) {
    let output = Command::new(binary)
        .args(["generate", "tls-keypair", "config-check.invalid"])
        .output()
        .expect("run sing-box generate tls-keypair");
    assert!(
        output.status.success(),
        "sing-box generate tls-keypair failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 pem");
    let cert_begin = concat!("-----BEGIN ", "CERTIFICATE-----");
    let cert_end_marker = concat!("-----END ", "CERTIFICATE-----");
    let key_begin = concat!("-----BEGIN ", "PRIVATE KEY-----");
    let key_end_marker = concat!("-----END ", "PRIVATE KEY-----");

    let cert_start = stdout.find(cert_begin).expect("pem cert start");
    let cert_end = stdout.find(cert_end_marker).expect("pem cert end") + cert_end_marker.len();
    let key_start = stdout.find(key_begin).expect("pem key start");
    let key_end = stdout.find(key_end_marker).expect("pem key end") + key_end_marker.len();

    let cert_path = dir.join("check.crt");
    let key_path = dir.join("check.key");
    fs::write(&cert_path, format!("{}\n", &stdout[cert_start..cert_end])).expect("write cert");
    fs::write(&key_path, format!("{}\n", &stdout[key_start..key_end])).expect("write key");
    (cert_path, key_path)
}

#[test]
fn all_synthesized_profiles_pass_real_sing_box_check() {
    let Some(binary) = find_sing_box_binary() else {
        if env::var("SBM_REQUIRE_SING_BOX").as_deref() == Ok("1") {
            panic!(
                "SBM_REQUIRE_SING_BOX=1 is set but .cache/sing-box-manager/bin/sing-box is missing"
            );
        }
        return;
    };

    let mut env = sample_envelope(true);
    if let Some(hy2) = env.nodes[0].protocols.hysteria2.as_mut() {
        hy2.port_range = Some("20000:50000".to_string());
    }

    let flat = synthesize_mobile_tun(&env)
        .unwrap()
        .to_json_pretty()
        .unwrap();
    run_sing_box_check(&binary, "mobile-tun-flat", &flat);
    let mut other = env.nodes[0].clone();
    other.id = "second".into();
    other.protocols.snell = None;
    other.ip = "192.0.2.91".into();
    other.protocols.naive = None;
    env.nodes.push(other);
    for os in [ClientOs::Linux, ClientOs::Darwin, ClientOs::Windows] {
        let mut opts = LocalClientOptions::defaults_for(os);
        opts.listen_port = 1088;
        opts.local_auth = Some(LocalProxyAuth {
            username: "sbc".to_string(),
            password: Secret::from("test-pass"),
        });
        opts.clash_api = Some(ClashApiConfig {
            external_controller: "127.0.0.1:19091".to_string(),
            secret: Secret::from("clash-test-secret"),
        });
        opts.brutal_override = Some(BrutalBandwidth {
            up_mbps: 50,
            down_mbps: 200,
        });
        let json = synthesize_desktop_mixed(&env, &opts)
            .expect("desktop mixed")
            .to_json_pretty()
            .expect("json");
        run_sing_box_check(&binary, &format!("desktop-mixed-{}", os.as_str()), &json);
    }

    let mut tun_opts = LocalClientOptions::defaults_for(ClientOs::Linux);
    tun_opts.clash_api = Some(ClashApiConfig {
        external_controller: "127.0.0.1:19092".to_string(),
        secret: Secret::from("tun-secret"),
    });
    let tun_json = synthesize_desktop_tun(&env, &tun_opts)
        .expect("desktop tun")
        .to_json_pretty()
        .expect("json");
    run_sing_box_check(&binary, "desktop-tun-linux", &tun_json);

    let mobile_json = synthesize_mobile_tun(&env)
        .expect("mobile tun")
        .to_json_pretty()
        .expect("json");
    run_sing_box_check(&binary, "mobile-tun-grouped", &mobile_json);

    // Server configs require TLS enabled for Hysteria2/Naive; use an ephemeral keypair
    // generated by `sing-box generate tls-keypair` to validate full TLS + Snell + services: api.
    let tls_dir = env::temp_dir().join(format!("sbm-config-tls-{}", std::process::id()));
    fs::create_dir_all(&tls_dir).expect("create tls temp dir");
    let (cert_path, key_path) = generate_ephemeral_tls(&binary, &tls_dir);

    for (include_snell, stats_enabled) in [(false, false), (true, false), (true, true)] {
        let mut srv = sample_server_input(include_snell, stats_enabled);
        srv.tls.enabled = true;
        srv.tls.certificate_path = Some(cert_path.to_string_lossy().into_owned());
        srv.tls.key_path = Some(key_path.to_string_lossy().into_owned());
        let json = synthesize_server(&srv)
            .expect("server config")
            .to_json_pretty()
            .expect("json");
        run_sing_box_check(
            &binary,
            &format!("server-snell-{include_snell}-stats-{stats_enabled}"),
            &json,
        );
    }

    let _ = fs::remove_dir_all(&tls_dir);
}

#[test]
fn empty_direct_exceptions_never_emit_catchall_direct_route() {
    let mut env = sample_envelope(true);
    env.routing.direct_exceptions = sbm_model::DirectExceptions::default();
    let opts = LocalClientOptions::defaults_for(ClientOs::Linux);
    let mixed = synthesize_desktop_mixed(&env, &opts)
        .expect("mixed with empty direct_exceptions")
        .to_value()
        .expect("value");
    let rules = mixed["route"]["rules"].as_array().expect("route rules");
    for rule in rules {
        let has_matcher = rule.get("clash_mode").is_some()
            || rule.get("domain").is_some()
            || rule.get("domain_suffix").is_some()
            || rule.get("ip_cidr").is_some()
            || rule.get("ip_is_private").is_some()
            || rule.get("rule_set").is_some()
            || rule.get("type").is_some()
            || rule.get("action").is_some();
        assert!(
            has_matcher,
            "unexpected unconditional catch-all route rule emitted: {rule}"
        );
    }
}
