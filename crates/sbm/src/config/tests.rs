use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use sbm_model::Protocol;

use super::*;

fn quota_fixture(stats: &str, main: &str, edge: &str) -> String {
    format!(
        "sing_box_version: 1.14.10
portal: {{node: main}}
traffic_stats: {{{stats}}}
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls: {{enabled: false}}
    {main}
  edge:
    host: edge.example.com
    ip: 198.51.100.2
    tls: {{enabled: false}}
    {edge}
"
    )
}

#[test]
fn legacy_quota_is_remote_only_and_unambiguous() {
    for (field, value, current) in [
        ("billing_day", "7", "billing_day"),
        ("plan_total", "1KiB", "plan_total_bytes"),
        ("plan_total_bytes", "1024", "plan_total"),
        ("privileged_reserve", "10%", "privileged_reserve"),
    ] {
        for raw_val in [value, "null"] {
            let legacy = format!("{field}: {raw_val}");
            let raw = quota_fixture(&legacy, "", "");
            for result in [
                ServerSettings::load_from_yaml_str(&raw, "fixture", None),
                ServerSettings::load_decrypted_sops_yaml_str(&raw, "fixture", None),
            ] {
                let err = result.unwrap_err();
                assert!(
                    err.contains(&format!("traffic_stats.{field} moved to"))
                        && err.contains("nodes.<id>"),
                    "{err}"
                );
            }
        }
        let legacy = format!("{field}: {value}");
        for (main_extra, edge_extra) in [
            (format!("{current}: {value}"), String::new()),
            ("plan_total_bytes: 2048".into(), String::new()),
            ("protection_source: provider".into(), String::new()),
            ("billing_day: null".into(), String::new()),
            (String::new(), "billing_day: 3".into()),
        ] {
            let mixed = quota_fixture(&legacy, &main_extra, &edge_extra);
            let err = ServerSettings::load_existing_remote_yaml_str(&mixed, "fixture").unwrap_err();
            assert!(err.contains("ambiguous"), "{err}");
        }
    }
    assert!(
        ServerSettings::load_from_yaml_str(
            &quota_fixture("plan_total: ''", "", ""),
            "fixture",
            None,
        )
        .unwrap_err()
        .contains("traffic_stats.plan_total moved to")
    );

    for key in ["plan_total", "plan_total_bytes"] {
        let raw = quota_fixture(
            &format!("enabled: true, billing_day: 7, {key}: 1KiB, privileged_reserve: 25%"),
            "",
            "",
        );
        let mut s = ServerSettings::load_existing_remote_yaml_str(&raw, "fixture").unwrap();
        assert_eq!(s.portal_node().billing_day, Some(7));
        assert_eq!(s.portal_node().plan_total_bytes, Some(1024));
        assert_eq!(
            s.resolved_plan_reserve().unwrap().unwrap().reserve_bytes(),
            256
        );
        let edge = &s.nodes["edge"];
        assert_eq!(edge.billing_day, None);
        assert_eq!(edge.plan_total_bytes, None);
        assert_eq!(edge.privileged_reserve, None);
        s.validate().unwrap();
        let runtime = s.to_remote_runtime_yaml().unwrap();
        ServerSettings::load_from_yaml_str(&runtime, "runtime.yaml", None).unwrap();
    }
}

#[test]
fn provider_projection_prevents_local_protection() {
    let provider = "provider: {type: kiwivm, veid: 123456, api_key_env: TEST_KEY}";
    let raw = quota_fixture("enabled: false", provider, "");
    let s = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap();
    assert!(s.requires_runtime_capability());
    for extra in ["", "\n    plan_total: 1GiB"] {
        let main = format!("{provider}\n    privileged_reserve: 10%{extra}");
        let raw = quota_fixture(
            if extra.is_empty() {
                "enabled: false"
            } else {
                "enabled: true"
            },
            &main,
            "",
        );
        let s = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap();
        assert!(s.resolved_plan_reserve().unwrap().is_none());
        let runtime = s.to_remote_runtime_yaml_for_root("/opt/sbm").unwrap();
        assert!(runtime.contains("protection_source: provider"));
        assert!(!runtime.contains("provider:") && !runtime.contains("TEST_KEY"));
        let remote = ServerSettings::load_from_yaml_str(&runtime, "runtime.yaml", None).unwrap();
        assert!(remote.portal_node().provider.is_none());
        assert!(remote.portal_node().is_provider_managed());
        assert!(remote.resolved_plan_reserve().unwrap().is_none());
        // Orphaned protection_source: provider without provider must not pass operator export.
        assert!(
            remote
                .to_remote_runtime_yaml_for_root("/opt/sbm")
                .unwrap_err()
                .contains("requires nodes.main.provider")
        );
    }
    // SOPS operator inventory rejects orphaned protection_source: provider.
    let orphan_raw = quota_fixture(
        "",
        "protection_source: provider\n    privileged_reserve: 10%",
        "",
    );
    assert!(
        ServerSettings::load_decrypted_sops_yaml_str(&orphan_raw, "inv.sops.yaml", None)
            .unwrap_err()
            .contains("requires nodes.main.provider")
    );
    // Plaintext load_operator also rejects orphaned protection_source: provider.
    let tmp_dir = std::env::temp_dir().join(format!("sbm-orphan-prov-{}", std::process::id()));
    fs::create_dir_all(&tmp_dir).unwrap();
    let inv_path = tmp_dir.join("inventory.yaml");
    fs::write(&inv_path, &orphan_raw).unwrap();
    assert!(
        ServerSettings::load_operator(Some(&inv_path), &tmp_dir, &BTreeMap::new())
            .unwrap_err()
            .contains("requires nodes.main.provider")
    );
    fs::remove_dir_all(&tmp_dir).unwrap();

    let raw = quota_fixture(
        "",
        &format!("{provider}\n    protection_source: local_meter"),
        "",
    );
    assert!(
        ServerSettings::load_from_yaml_str(&raw, "fixture", None)
            .unwrap_err()
            .contains("conflicts with provider")
    );
    // local_meter on portal without privileged_reserve is rejected.
    assert!(
        ServerSettings::load_from_yaml_str(
            &quota_fixture("enabled: true", "protection_source: local_meter", ""),
            "fixture",
            None,
        )
        .unwrap_err()
        .contains("requires nodes.main.privileged_reserve")
    );
    // Edge quota fields never leak into EdgeRuntimeConfig or alter node_spec_digest.
    let base_edge = ServerSettings::load_from_yaml_str(&quota_fixture("", "", ""), "base", None)
        .unwrap()
        .to_edge_runtime_config("edge")
        .unwrap();
    let rich_edge = ServerSettings::load_from_yaml_str(
        &quota_fixture(
            "enabled: true",
            "",
            &format!(
                "billing_day: 25\n    plan_total: 2TiB\n    privileged_reserve: 10%\n    {provider}"
            ),
        ),
        "rich",
        None,
    )
    .unwrap()
    .to_edge_runtime_config("edge")
    .unwrap();
    assert_eq!(base_edge.node_spec_digest(), rich_edge.node_spec_digest());
    let edge_yaml = serde_yaml_ng::to_string(&rich_edge).unwrap();
    for forbidden in [
        "billing_day",
        "plan_total",
        "privileged_reserve",
        "protection_source",
        "provider",
    ] {
        assert!(
            !edge_yaml.contains(forbidden),
            "{forbidden} leaked into EdgeRuntimeConfig"
        );
    }
}

#[test]
fn quota_validation_covers_non_portal_nodes() {
    for (input, message) in [
        ("billing_day: 0", "billing_day"),
        ("billing_day: 32", "billing_day"),
        ("plan_total: 0", "plan_total_bytes"),
        (
            "privileged_reserve: 10%",
            "on non-portal nodes requires a billing provider",
        ),
        (
            "protection_source: local_meter",
            "only supported on the portal node",
        ),
    ] {
        let raw = quota_fixture("enabled: true", "", input);
        let err = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap_err();
        assert!(
            err.contains("nodes.edge.") && err.contains(message),
            "{err}"
        );
    }
}

#[test]
fn connection_api_requires_literal_loopback_and_distinct_tcp_port() {
    for (addr, valid) in [
        ("0.0.0.0:19090", false),
        ("192.0.2.1:19090", false),
        ("192.168.1.1:19090", false),
        ("localhost:19090", false),
        ("::1:19090", false),
        ("[127.0.0.1]:19090", false),
        ("127.0.0.1:0", false),
        ("127.0.0.1:8443", false),
        ("127.0.0.1:8444", false),
        ("127.0.0.1:8445", false),
        ("127.0.0.1:47071", false),
        ("127.0.0.1:19090", true),
        (" 127.0.0.1:19090 ", true),
        ("[::1]:19090", true),
    ] {
        let raw = quota_fixture(
            "enabled: false",
            &format!(
                "trojan_port: 8443\n    naive_port: 8444\n    snell_port: 8445\n    connection_api_listen: '{addr}'"
            ),
            "",
        );
        let result = ServerSettings::load_from_yaml_str(&raw, "fixture", None);
        if valid {
            let s = result.unwrap();
            assert_eq!(s.portal_node().connection_api_listen, addr.trim());
        } else {
            let err = result.unwrap_err();
            assert!(
                err.contains("nodes.main.connection_api_listen")
                    || err.contains("portal.health_port"),
                "{addr}: {err}"
            );
        }
    }
    // Conflicts with portal.https http_port/https_port when HTTPS is active.
    for port in [80, 443] {
        let raw = format!(
            r#"
sing_box_version: 1.14.10
portal:
  host: vpn.example.com
  https:
    mode: acme
    email: admin@example.com
    http_port: 80
    https_port: 443
  health_host: 127.0.0.1
  health_port: 47071
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    connection_api_listen: 127.0.0.1:{port}
    tls:
      enabled: false
"#
        );
        let err = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap_err();
        assert!(
            err.contains("connection_api_listen") && err.contains("portal.https"),
            "{port}: {err}"
        );
    }
    // Historical RemoteRuntime still tolerates legacy localhost:19090 for upgrade/rollback.
    let legacy_remote = quota_fixture(
        "enabled: false",
        "connection_api_listen: localhost:19090",
        "",
    );
    ServerSettings::load_existing_remote_yaml_str(&legacy_remote, "legacy-runtime.yaml").unwrap();
}

#[test]
fn loads_public_example_inventory_yaml() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf();
    let settings = ServerSettings::load(Some(&root.join("config/inventory/example.yaml")))
        .expect("load example.yaml");
    assert_eq!(settings.sing_box_version, "1.14.10");
    assert_eq!(settings.default_protocol, Protocol::Snell);
    assert_eq!(settings.portal_node_id(), "main");
    assert_eq!(settings.portal.host, "vpn.example.com");
    assert_eq!(settings.portal_node().trojan_port, 8443);
    assert_eq!(settings.portal_node().hysteria2_port, 443);
    assert_eq!(
        settings.portal_node().tls.certificate_path.as_deref(),
        Some("/var/lib/sing-box-manager/tls/vpn.example.com/fullchain.pem")
    );
    assert_eq!(
        settings.connection_api_host_port().expect("host port"),
        ("127.0.0.1".to_string(), 19090)
    );
}

#[test]
fn validates_loopback_health_bind_node_ip_multiplier_and_database_path() {
    let yaml = r#"
sing_box_version: 1.14.3
default_protocol: trojan
database_path: /custom/state/sbm.db
portal:
  health_host: 127.0.0.1
  health_port: 47071
traffic_stats:
  enabled: true
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    connection_api_listen: 127.0.0.1:19090
    tls:
      enabled: false
"#;
    let mut parsed =
        ServerSettings::load_from_yaml_str(yaml, "fixture.yaml", None).expect("parse yaml");
    assert_eq!(parsed.database_path, PathBuf::from("/custom/state/sbm.db"));
    assert_eq!(parsed.portal_node_id(), "main");
    assert_eq!(parsed.portal.host, "vpn.example.com");

    for parent in [
        Path::new("/"),
        Path::new("/tmp"),
        Path::new("/var/lib"),
        Path::new("/tmp/sub/.."),
        parsed.database_path.parent().unwrap(),
        parsed.server_config_path.parent().unwrap(),
    ] {
        let mut bad = parsed.clone();
        bad.reconcile_status_path = parent.join("status.json");
        assert!(
            bad.validate()
                .unwrap_err()
                .contains("reconcile_status_path")
        );
    }
    for path in [
        "/var/lib/sbm-reconcile/..",
        "/var/lib/sing-box-manager/status.json",
        "/custom/trigger/status.json",
    ] {
        let mut bad = parsed.clone();
        bad.sync_trigger_path = "/custom/trigger/sync".into();
        bad.reconcile_status_path = path.into();
        assert!(
            bad.validate()
                .unwrap_err()
                .contains("reconcile_status_path")
        );
    }
    let mut dedicated = parsed.clone();
    dedicated.reconcile_status_path = "/tmp/reconcile/status.json".into();
    dedicated.validate().unwrap();

    for bad_rel_db in [
        "sbm.db",
        "config/sbm.db",
        "releases/sbm.db",
        "deployments/sbm.db",
    ] {
        let mut bad_db = parsed.clone();
        bad_db.database_path = PathBuf::from(bad_rel_db);
        assert!(
            bad_db.validate().is_err(),
            "relative database_path {bad_rel_db:?} must be rejected"
        );
    }
    let mut ok_rel_db = parsed.clone();
    ok_rel_db.database_path = PathBuf::from("data/sbm.db");
    assert!(ok_rel_db.validate().is_ok());

    // Reject public health bind
    let mut bad_bind = parsed.clone();
    bad_bind.portal.health_host = "0.0.0.0".to_string();
    assert!(bad_bind.validate().is_err());

    // Reject non-IP string in node.ip
    let mut bad_ip = parsed.clone();
    bad_ip.nodes.get_mut("main").unwrap().ip = "not-an-ip.example.com".to_string();
    assert!(bad_ip.validate().is_err());

    // Discount multiplier (0.5) is valid; <= 0.0 is rejected.
    parsed.nodes.get_mut("main").unwrap().billing_multiplier = 0.5;
    assert!(parsed.validate().is_ok());
    parsed.nodes.get_mut("main").unwrap().billing_multiplier = 0.0;
    assert!(parsed.validate().is_err());
}

#[test]
fn rejects_unknown_or_removed_secret_keys_and_redacts_yaml_syntax_errors() {
    let unknown = r#"
unknown_top_key: true
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
    let err = ServerSettings::load_from_yaml_str(unknown, "bad.sops.yaml", None)
        .expect_err("unknown keys must fail");
    assert!(err.contains("unknown_top_key"));

    for legacy_secret in [
        "client_signing_key: abc\nnodes:\n  main:\n    host: a.example.com\n    ip: 1.1.1.1\n",
        "portal:\n  subscription_secret: abc\nnodes:\n  main:\n    host: a.example.com\n    ip: 1.1.1.1\n",
        "nodes:\n  main:\n    host: a.example.com\n    ip: 1.1.1.1\n    connection_api_secret: abc\n",
        "nodes:\n  main:\n    host: a.example.com\n    ip: 1.1.1.1\n    hysteria2:\n      obfs_password: abc\n",
        "nodes:\n  main:\n    host: a.example.com\n    ip: 1.1.1.1\n    snell:\n      psk: abc\n",
    ] {
        assert!(
            ServerSettings::load_from_yaml_str(legacy_secret, "legacy.yaml", None).is_err(),
            "legacy secret field should be rejected: {legacy_secret}"
        );
    }

    let broken = "secret: [unterminated-super-secret-value\n";
    let syntax_err = ServerSettings::load_from_yaml_str(broken, "prod.sops.yaml", None)
        .expect_err("syntax error");
    assert!(syntax_err.contains("Invalid YAML syntax in prod.sops.yaml"));
    assert!(!syntax_err.contains("unterminated-super-secret-value"));
}

#[test]
fn snell_floor_uses_semver_precedence() {
    for tag in ["vv1.14.3", "1.14.0-rc1", "1.14.0-rc.1+build.1", "1.14.03"] {
        assert!(!version_at_least(tag, (1, 14, 0)), "{tag}");
    }
    for tag in ["1.14.0", "v1.14.0", "1.14.3+build.1", "v1.14.1-rc.1"] {
        assert!(version_at_least(tag, (1, 14, 0)), "{tag}");
    }
}

#[test]
fn smart_default_protocol_and_snell_port_validation_work() {
    let no_snell = r#"
sing_box_version: 1.14.3
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
    let parsed = ServerSettings::load_from_yaml_str(no_snell, "a.yaml", None).unwrap();
    assert_eq!(parsed.default_protocol, Protocol::Trojan);

    let with_snell = r#"
sing_box_version: 1.14.3
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    snell_port: 10443
    tls:
      enabled: false
"#;
    let parsed = ServerSettings::load_from_yaml_str(with_snell, "b.yaml", None).unwrap();
    assert_eq!(parsed.default_protocol, Protocol::Snell);

    // Multi-node where default_node lacks snell_port while portal.node has snell_port
    // must infer Trojan (not Snell) when default_protocol is omitted.
    let multi = r#"
sing_box_version: 1.14.3
default_node: jp
portal:
  node: hk
nodes:
  hk:
    host: hk.example.com
    ip: 198.51.100.1
    snell_port: 10443
    tls:
      enabled: false
  jp:
    host: jp.example.com
    ip: 198.51.100.2
    tls:
      enabled: false
"#;
    let parsed_multi = ServerSettings::load_from_yaml_str(multi, "multi.yaml", None).unwrap();
    assert_eq!(parsed_multi.default_protocol, Protocol::Trojan);
}

#[test]
fn portal_notes_are_normalized_redacted_and_preserved() {
    let base = "sing_box_version: 1.14.3\nportal: {host: vpn.example.org}\nnodes:\n  main:\n    host: vpn.example.org\n    ip: 192.0.2.1\n    tls: {enabled: false}\n";
    let with_contact = |value: &str| {
        ServerSettings::load_from_yaml_str(
            &base.replace("{host:", &format!("{{contact: '{value}', host:")),
            "fixture",
            None,
        )
    };
    let contact = with_contact("  private  ").unwrap();
    assert!(contact.requires_runtime_capability());
    let debug = format!("{:?}", contact.portal);
    assert!(debug.contains("[REDACTED]") && !debug.contains("private"));
    let yaml = contact.to_remote_runtime_yaml().unwrap();
    let remote = ServerSettings::load_existing_remote_yaml_str(&yaml, "fixture").unwrap();
    assert_eq!(remote.portal.contact.as_deref(), Some("private"));
    assert!(
        !with_contact("  ")
            .unwrap()
            .to_remote_runtime_yaml()
            .unwrap()
            .contains("contact:")
    );
    let error = with_contact("private/sub/token").unwrap_err();
    assert!(error.contains("portal.contact") && !error.contains("private"));
    for suffix in ["", "    note: null", "    note: '   '"] {
        let raw = format!("{base}{suffix}");
        let parsed = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap();
        assert!(!parsed.has_node_notes());
        assert!(!parsed.to_remote_runtime_yaml().unwrap().contains("note:"));
        assert!(
            !ServerSettings::load_existing_remote_yaml_str(&raw, "fixture")
                .unwrap()
                .has_node_notes()
        );
    }
    let raw = format!("{base}    note: '  香港专线  '\n    ssh_target: private-alias");
    let parsed = ServerSettings::load_from_yaml_str(&raw, "fixture", None).unwrap();
    assert!(parsed.has_node_notes());
    let debug = format!("{:?}", parsed.portal_node());
    assert!(debug.contains("note: Some(\"[REDACTED]\")"));
    assert!(!debug.contains("香港") && !debug.contains("private-alias"));
    let yaml = parsed.to_remote_runtime_yaml().unwrap();
    let remote = ServerSettings::load_existing_remote_yaml_str(&yaml, "fixture").unwrap();
    assert_eq!(remote.portal_node().note.as_deref(), Some("香港专线"));
    let invalid = format!("{base}    note: 'hidden/sub/token'");
    for result in [
        ServerSettings::load_from_yaml_str(&invalid, "fixture", None),
        ServerSettings::load_existing_remote_yaml_str(&invalid, "fixture"),
    ] {
        let err = result.unwrap_err();
        assert!(err.contains("note") && !err.contains("hidden"));
    }
}

#[test]
fn serializes_remote_runtime_yaml_stripping_workstation_paths_and_ssh_targets() {
    let yaml = r#"
sing_box_version: 1.14.3
upstream_cache_root: /tmp/custom-cache
portal:
  node: hk-01
  host: vpn.example.com
nodes:
  hk-01:
    name: Hong Kong 01
    ssh_target: sbm-hk-01
    host: vpn.example.com
    ip: 198.51.100.1
    billing_multiplier: 2.0
    snell_port: 10443
    tls:
      enabled: false
  jp-01:
    name: Japan 01
    ssh_target: sbm-jp-01
    host: jp.example.com
    ip: 198.51.100.2
    billing_multiplier: 1.0
    tls:
      enabled: false
"#;
    let parsed = ServerSettings::load_from_yaml_str(yaml, "prod.yaml", None).unwrap();
    assert_eq!(
        parsed.all_direct_exception_hosts(),
        vec!["vpn.example.com", "jp.example.com"]
    );
    let derived = parsed.to_remote_runtime_yaml().unwrap();
    assert!(!derived.contains("upstream_cache_root"));
    assert!(!derived.contains("/tmp/custom-cache"));
    assert!(!derived.contains("ssh_target"));
    assert!(!derived.contains("sbm-hk-01"));
    assert!(derived.contains("vpn.example.com"));
    assert!(derived.contains("jp.example.com"));

    // Derived YAML parses cleanly back into ServerSettings, resets privileged overrides,
    // and resolves relative database_path under remote_root.
    let mut with_overrides = parsed;
    with_overrides.database_path = PathBuf::from("data/sbm.db");
    with_overrides.sing_box_binary = PathBuf::from("/tmp/unprivileged/sing-box");
    with_overrides.server_config_path = PathBuf::from("/tmp/unprivileged/config.json");
    with_overrides.sync_trigger_path = PathBuf::from("/tmp/unprivileged/trigger");
    with_overrides.reconcile_status_path = PathBuf::from("/tmp/unprivileged/status.json");
    let derived_custom = with_overrides
        .to_remote_runtime_yaml_for_root("/srv/sbm")
        .unwrap();
    assert!(!derived_custom.contains("/tmp/unprivileged"));
    let reloaded =
        ServerSettings::load_from_yaml_str(&derived_custom, "runtime.yaml", None).unwrap();
    assert_eq!(reloaded.nodes.len(), 2);
    assert_eq!(reloaded.nodes["hk-01"].snell_port, Some(10443));
    assert_eq!(reloaded.nodes["hk-01"].ssh_target, None);
    assert_eq!(
        reloaded.database_path,
        PathBuf::from("/srv/sbm/data/sbm.db")
    );
    assert_eq!(
        reloaded.sing_box_binary,
        PathBuf::from(DEFAULT_SING_BOX_BINARY)
    );
}

#[test]
fn dotenv_parser_and_sops_suffix_detection_work() {
    assert!(is_sops_path(Path::new("config/inventory/prod.sops.yaml")));
    assert!(is_sops_path(Path::new("prod.sops.yml")));
    assert!(!is_sops_path(Path::new("config/inventory/example.yaml")));

    let dir = env::temp_dir().join(format!("sbm-dotenv-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
            dir.join(".env"),
            "# comment\nBASE_DIR=/opt/age\nGITHUB_TOKEN=\"example-token\"\nSOPS_AGE_KEY_FILE=\"${BASE_DIR}/keys.txt\"\nLITERAL='${BASE_DIR}/raw'\nexport SBM_CONFIG='config/a.sops.yaml'\nPLAIN=foo # trailing\n",
        )
        .unwrap();
    let map = load_local_env(&dir);
    assert_eq!(
        map.get("GITHUB_TOKEN").map(String::as_str),
        Some("example-token")
    );
    assert_eq!(
        map.get("SOPS_AGE_KEY_FILE").map(String::as_str),
        Some("/opt/age/keys.txt")
    );
    assert_eq!(
        map.get("LITERAL").map(String::as_str),
        Some("${BASE_DIR}/raw")
    );
    assert_eq!(
        map.get("SBM_CONFIG").map(String::as_str),
        Some("config/a.sops.yaml")
    );
    assert_eq!(map.get("PLAIN").map(String::as_str), Some("foo"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn typed_yaml_errors_never_disclose_scalar_values() {
    let bad_yaml = r#"
sing_box_version: 1.14.3
portal:
  health_port: "not-a-port-111111111111"
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
    let err = ServerSettings::load_from_yaml_str(bad_yaml, "prod.sops.yaml", None)
        .expect_err("string port must fail typed parse");
    assert!(!err.contains("111111111111"), "leaked scalar value: {err}");
}

#[test]
fn reserve_requires_enabled_plan_and_round_trips() {
    for (enabled, total, reserve, expected) in [
        (true, "1000", "12.5%", Some(125)),
        (true, "2KiB", "1.5KiB", Some(1536)),
        (false, "1000", "10%", None),
        (true, "null", "10%", None),
        (true, "1", "1%", None),
        (true, "10", "10B", None),
        (true, "10", "11B", None),
    ] {
        let yaml = format!(
            "sing_box_version: 1.14.10
traffic_stats:
  enabled: {enabled}
nodes:
  main:
    plan_total: {total}
    privileged_reserve: '{reserve}'
    host: vpn.example.com
    ip: 198.51.100.1
    tls: {{enabled: false}}"
        );
        let result = ServerSettings::load_from_yaml_str(&yaml, "test.yaml", None);
        let Some(bytes) = expected else {
            assert!(result.is_err(), "{yaml}");
            continue;
        };
        let settings = result.unwrap();
        let runtime = settings.to_remote_runtime_yaml().unwrap();
        let remote =
            ServerSettings::load_existing_remote_yaml_str(&runtime, "runtime.yaml").unwrap();
        assert_eq!(
            settings.portal_node().privileged_reserve,
            remote.portal_node().privileged_reserve
        );
        assert_eq!(
            remote
                .resolved_plan_reserve()
                .unwrap()
                .unwrap()
                .reserve_bytes(),
            bytes
        );
    }
}

#[test]
fn human_readable_plan_total_sizes_parse_and_round_trip() {
    assert_eq!(
        parse_byte_size("1000GiB").unwrap(),
        1000 * 1024 * 1024 * 1024
    );
    assert_eq!(parse_byte_size("1TiB").unwrap(), 1_099_511_627_776);
    assert_eq!(parse_byte_size("1000 GB").unwrap(), 1_000_000_000_000);
    assert_eq!(parse_byte_size("1.5TB").unwrap(), 1_500_000_000_000);
    assert_eq!(parse_byte_size("500mib").unwrap(), 500 * 1024 * 1024);
    assert_eq!(parse_byte_size("1024B").unwrap(), 1024);
    assert!(parse_byte_size("1000G").is_err());
    assert!(parse_byte_size("-5GiB").is_err());
    assert!(parse_byte_size("abc").is_err());

    // `plan_total` alias and `plan_total_bytes` both accept human sizes and raw integers.
    for (field, raw, expected) in [
        ("plan_total", "1000GiB", 1000 * 1024 * 1024 * 1024),
        ("plan_total_bytes", "1000GB", 1_000_000_000_000),
        ("plan_total_bytes", "1099511627776", 1_099_511_627_776),
    ] {
        let yaml = format!(
            r#"
sing_box_version: 1.14.3
traffic_stats:
  enabled: true
nodes:
  main:
    {field}: {raw}
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#
        );
        let parsed = ServerSettings::load_from_yaml_str(&yaml, "test.yaml", None).unwrap();
        assert_eq!(parsed.portal_node().plan_total_bytes, Some(expected));

        // Derived remote runtime.yaml always serializes canonical integer bytes.
        let derived = parsed.to_remote_runtime_yaml().unwrap();
        assert!(derived.contains(&format!("plan_total_bytes: {expected}")));
        let reloaded = ServerSettings::load_from_yaml_str(&derived, "runtime.yaml", None).unwrap();
        assert_eq!(reloaded.portal_node().plan_total_bytes, Some(expected));
    }

    // `plan_total: 0GiB` is rejected by `validate()`.
    let zero_yaml = r#"
sing_box_version: 1.14.3
traffic_stats:
  enabled: true
nodes:
  main:
    plan_total: 0GiB
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
    assert!(ServerSettings::load_from_yaml_str(zero_yaml, "test.yaml", None).is_err());
}

#[test]
fn existing_remote_runtime_yaml_tolerates_pre_0_8_0_sbc_floor_only() {
    let legacy_remote = r#"
minimum_sbc_version: 0.2.0
portal:
  host: vpn.example.com
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
    assert!(
        ServerSettings::load_from_yaml_str(legacy_remote, "new.yaml", None)
            .unwrap_err()
            .contains("minimum_sbc_version must be >=")
    );
    let loaded =
        ServerSettings::load_existing_remote_yaml_str(legacy_remote, "remote:runtime.yaml")
            .expect("existing v0.7.0 remote runtime.yaml must parse during upgrade");
    assert_eq!(loaded.minimum_sbc_version, "0.2.0");

    let invalid_semver = legacy_remote.replace("0.2.0", "not-semver");
    assert!(
        ServerSettings::load_existing_remote_yaml_str(&invalid_semver, "remote:runtime.yaml")
            .is_err()
    );
}

#[test]
fn provider_config_enforces_sops_provenance_validates_fields_and_strips_from_remote_outputs() {
    use crate::provider::{ProviderAuthError, ProviderAuthSource};
    use std::ffi::OsString;

    let base_sops = r#"
sing_box_version: 1.14.10
portal:
  node: main
nodes:
  main:
    name: lax-a
    host: vpn.example.com
    ip: 198.51.100.1
    provider:
      type: kiwivm
      veid: 123456
      api_key_env: KIWIVM_KEY_A
      api_key: super-secret-panel-key
    tls:
      enabled: false
  edge1:
    name: lax-b
    host: edge.example.com
    ip: 198.51.100.2
    provider:
      type: kiwivm
      veid: "654321"
      api_key_env: KIWIVM_KEY_B
    tls:
      enabled: false
"#;
    // 1. Plaintext loader MUST reject inline api_key — even if `source_path` ends in `.sops.yaml`!
    for path_hint in ["/tmp/inventory.yaml", "/tmp/inventory.sops.yaml"] {
        let plain_err = ServerSettings::load_from_yaml_str(
            base_sops,
            "inventory.yaml",
            Some(PathBuf::from(path_hint)),
        )
        .unwrap_err();
        assert!(
            plain_err.contains("SOPS-encrypted"),
            "path hint {path_hint}: {plain_err}"
        );
        assert!(!plain_err.contains("super-secret-panel-key"));
    }

    // Real file loader on a plaintext `.yaml` file must also reject inline api_key.
    let tmp_plain = env::temp_dir().join(format!(
        "sbm-config-plain-inline-test-{}.yaml",
        std::process::id()
    ));
    fs::write(&tmp_plain, base_sops).unwrap();
    let file_err = ServerSettings::load_file_with_dotenv(&tmp_plain, &BTreeMap::new()).unwrap_err();
    let _ = fs::remove_file(&tmp_plain);
    assert!(file_err.contains("SOPS-encrypted"));
    assert!(!file_err.contains("super-secret-panel-key"));

    // 2. Explicit SOPS-decrypted provenance allows inline api_key (and numeric YAML veid).
    let loaded = ServerSettings::load_decrypted_sops_yaml_str(
        base_sops,
        "inventory.sops.yaml",
        Some(PathBuf::from("/tmp/inventory.sops.yaml")),
    )
    .expect("SOPS-decrypted inventory with inline provider.api_key should load");
    let prov = loaded.nodes["main"].provider.as_ref().unwrap();
    assert_eq!(prov.kind_name(), "kiwivm");
    assert_eq!(prov.veid(), "123456");
    assert!(prov.has_inline_api_key());

    // Debug/Serialize never expose Secret api_key.
    assert!(!format!("{prov:?}").contains("super-secret-panel-key"));
    assert!(
        !serde_json::to_string(prov)
            .unwrap()
            .contains("super-secret-panel-key")
    );

    // Priority: process env wins over SOPS inline; whitespace-only env falls back to SOPS inline;
    // control characters or non-UTF-8 env fail closed with typed ProviderAuthError::Invalid.
    let (k_env, src_env) = prov
        .resolve_api_key_with(|k| {
            if k == "KIWIVM_KEY_A" {
                Ok(" from-rbw ".to_string())
            } else {
                Err(env::VarError::NotPresent)
            }
        })
        .unwrap();
    assert_eq!(src_env, ProviderAuthSource::Env);
    assert_eq!(k_env.expose_secret(), "from-rbw");
    let (k_ws, src_ws) = prov
        .resolve_api_key_with(|k| {
            if k == "KIWIVM_KEY_A" {
                Ok("   ".to_string())
            } else {
                Err(env::VarError::NotPresent)
            }
        })
        .unwrap();
    assert_eq!(src_ws, ProviderAuthSource::Sops);
    assert_eq!(k_ws.expose_secret(), "super-secret-panel-key");
    let (k_sops, src_sops) = prov
        .resolve_api_key_with(|_| Err(env::VarError::NotPresent))
        .unwrap();
    assert_eq!(src_sops, ProviderAuthSource::Sops);
    assert_eq!(k_sops.expose_secret(), "super-secret-panel-key");
    assert!(matches!(
        prov.resolve_api_key_with(|k| {
            if k == "KIWIVM_KEY_A" {
                Ok("abc\ndef".to_string())
            } else {
                Err(env::VarError::NotPresent)
            }
        }),
        Err(ProviderAuthError::Invalid { .. })
    ));
    assert_eq!(
        prov.auth_status_with(|k| {
            if k == "KIWIVM_KEY_A" {
                Ok("abc\u{0085}def".to_string())
            } else {
                Err(env::VarError::NotPresent)
            }
        }),
        "env_invalid"
    );
    assert_eq!(
        prov.auth_status_with(|k| {
            if k == "KIWIVM_KEY_A" {
                Err(env::VarError::NotUnicode(OsString::from("bad")))
            } else {
                Err(env::VarError::NotPresent)
            }
        }),
        "env_invalid"
    );
    assert_eq!(
        loaded.nodes["edge1"]
            .provider
            .as_ref()
            .unwrap()
            .auth_status_with(|_| Err(env::VarError::NotPresent)),
        "env_unset"
    );
    assert!(
        ServerSettings::load_existing_remote_yaml_str(base_sops, "remote:runtime.yaml")
            .unwrap_err()
            .contains("SOPS-encrypted")
    );

    // 3. Remote runtime.yaml and EdgeRuntimeConfig strictly strip `provider`.
    let remote_yaml = loaded.to_remote_runtime_yaml().unwrap();
    assert!(!remote_yaml.contains("provider:"));
    assert!(!remote_yaml.contains("kiwivm"));
    assert!(!remote_yaml.contains("123456"));
    assert!(!remote_yaml.contains("654321"));
    assert!(!remote_yaml.contains("KIWIVM_KEY"));
    assert!(!remote_yaml.contains("super-secret-panel-key"));

    let mut with_contact = loaded.clone();
    with_contact.portal.contact = Some("private-contact".into());
    let edge_cfg = with_contact.to_edge_runtime_config("edge1").unwrap();
    let edge_yaml = serde_yaml_ng::to_string(&edge_cfg).unwrap();
    assert!(!edge_yaml.contains("contact"));
    assert!(!edge_yaml.contains("provider"));
    assert!(!edge_yaml.contains("654321"));
    assert!(!edge_yaml.contains("KIWIVM_KEY_B"));

    // 4. Rejects non-numeric veid, bad env name, missing both key sources, and unknown fields (e.g. api_key_cmd).
    for bad_block in [
        "type: kiwivm\n      veid: abc\n      api_key_env: K",
        "type: kiwivm\n      veid: 123\n      api_key_env: 1BAD",
        "type: kiwivm\n      veid: 123",
        "type: kiwivm\n      veid: 123\n      api_key_cmd: rbw get x",
    ] {
        let bad_yaml = format!(
            "sing_box_version: 1.14.10\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    provider:\n      {bad_block}\n    tls:\n      enabled: false\n"
        );
        assert!(
            ServerSettings::load_decrypted_sops_yaml_str(
                &bad_yaml,
                "inventory.sops.yaml",
                Some(PathBuf::from("/tmp/inventory.sops.yaml")),
            )
            .is_err(),
            "expected failure for {bad_block}"
        );
    }
}

#[test]
fn notifications_and_quota_sync_enforce_sops_stripping_and_intervals() {
    let secret_sentinel = "SENTINEL-GMAIL-APP-PASSWORD-1234";
    let sops_yaml = format!(
        r#"
sing_box_version: 1.14.10
portal:
  node: main
notifications:
  email:
    host: smtp.gmail.com
    username: operator@gmail.com
    password: "{secret_sentinel}"
    to:
      - admin@um.edu.mo
      - ADMIN@UM.EDU.MO
quota_sync:
  interval: 30m
  alerts:
    failure_threshold: 3
    cooldown: 4h
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
  edge1:
    host: edge.example.com
    ip: 198.51.100.2
    access: explicit
    tls:
      enabled: false
"#
    );

    // 1. Plaintext and RemoteRuntime reject notifications.email.
    assert!(
        ServerSettings::load_from_yaml_str(&sops_yaml, "inventory.yaml", None)
            .unwrap_err()
            .contains("SOPS-encrypted")
    );
    assert!(
        ServerSettings::load_existing_remote_yaml_str(&sops_yaml, "runtime.yaml")
            .unwrap_err()
            .contains("workstation-only")
    );
    assert!(
            ServerSettings::load_existing_remote_yaml_str(
                "sing_box_version: 1.14.10\nnotifications: {}\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n",
                "runtime.yaml"
            )
            .unwrap_err()
            .contains("notifications")
        );
    assert!(
            ServerSettings::load_existing_remote_yaml_str(
                "sing_box_version: 1.14.10\nquota_sync:\n  alerts: null\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n",
                "runtime.yaml"
            )
            .unwrap_err()
            .contains("quota_sync.alerts")
        );

    // 2. SOPS-decrypted inventory loads cleanly, redacts Debug, deduplicates recipients,
    //    computes 3x interval freshness, and strictly strips secrets from Portal & Edge YAML.
    let loaded = ServerSettings::load_decrypted_sops_yaml_str(
        &sops_yaml,
        "inventory.sops.yaml",
        Some(PathBuf::from("/tmp/inventory.sops.yaml")),
    )
    .unwrap();
    let email = loaded.notifications.email.as_ref().unwrap();
    assert_eq!(email.effective_port(), 465);
    assert_eq!(email.effective_tls(), SmtpTlsMode::Implicit);
    assert_eq!(email.effective_from(), "operator@gmail.com");
    assert_eq!(email.effective_to(), vec!["admin@um.edu.mo"]);
    assert!(!format!("{loaded:?}").contains(secret_sentinel));
    assert_eq!(loaded.quota_sync.interval.minutes(), 30);
    assert_eq!(loaded.provider_freshness_secs(), 5400);
    assert!(loaded.has_custom_quota_sync_interval());
    assert!(loaded.requires_runtime_capability());
    let alerts = loaded.effective_quota_sync_alerts().unwrap();
    assert_eq!(alerts.failure_threshold, 3);
    assert_eq!(alerts.cooldown.secs(), 4 * 3600);
    assert!(alerts.notify_recovery);

    let remote_30m = loaded.to_remote_runtime_yaml().unwrap();
    assert!(remote_30m.contains("quota_sync:"));
    assert!(remote_30m.contains("interval: 30m"));
    assert!(!remote_30m.contains("notifications"));
    assert!(!remote_30m.contains("alerts"));
    assert!(!remote_30m.contains(secret_sentinel));
    assert!(!remote_30m.contains("smtp.gmail.com"));

    let edge_30m = loaded.to_edge_runtime_config("edge1").unwrap();
    let edge_yaml = serde_yaml_ng::to_string(&edge_30m).unwrap();
    assert!(!edge_yaml.contains("notifications"));
    assert!(!edge_yaml.contains("quota_sync"));
    assert!(!edge_yaml.contains(secret_sentinel));

    // 3. Default 15m interval omits top-level `quota_sync` completely from remote runtime.yaml,
    //    and changing interval does not mutate Edge node_spec_digest.
    let mut default_interval = loaded.clone();
    default_interval.quota_sync.interval = QuotaSyncInterval::DEFAULT;
    assert!(!default_interval.has_custom_quota_sync_interval());
    assert!(!default_interval.requires_runtime_capability());
    let remote_15m = default_interval.to_remote_runtime_yaml().unwrap();
    assert!(!remote_15m.contains("quota_sync"));
    let edge_15m = default_interval.to_edge_runtime_config("edge1").unwrap();
    assert_eq!(edge_30m.node_spec_digest(), edge_15m.node_spec_digest());

    // 4. Configuring notifications.email without quota_sync.alerts auto-enables default alerts;
    //    configuring enabled quota_sync.alerts without notifications.email fails validation.
    let auto_enabled = ServerSettings::load_decrypted_sops_yaml_str(
            &format!(
                "sing_box_version: 1.14.10\nnotifications:\n  email:\n    host: smtp.gmail.com\n    port: 587\n    username: op@gmail.com\n    password: \"{secret_sentinel}\"\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
            ),
            "inventory.sops.yaml",
            None,
        )
        .unwrap();
    let email_587 = auto_enabled.notifications.email.as_ref().unwrap();
    assert_eq!(email_587.effective_port(), 587);
    assert_eq!(email_587.effective_tls(), SmtpTlsMode::Starttls);
    assert_eq!(email_587.effective_to(), vec!["op@gmail.com"]);
    assert_eq!(
        auto_enabled.effective_quota_sync_alerts(),
        Some(QuotaSyncAlertSettings::default())
    );

    let orphan_alerts = "sing_box_version: 1.14.10\nquota_sync:\n  alerts:\n    failure_threshold: 2\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n";
    assert!(
        ServerSettings::load_from_yaml_str(orphan_alerts, "inventory.yaml", None)
            .unwrap_err()
            .contains("notifications.email")
    );
    let silenced_alerts = "sing_box_version: 1.14.10\nquota_sync:\n  alerts:\n    enabled: false\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n";
    let silenced =
        ServerSettings::load_from_yaml_str(silenced_alerts, "inventory.yaml", None).unwrap();
    assert!(silenced.effective_quota_sync_alerts().is_none());

    // 5. Interval allowlist, 1h -> 60m normalization, and rejected invalid intervals / port-tls mismatches / password_env.
    for (raw, mins) in [
        ("5m", 5),
        ("6m", 6),
        ("10m", 10),
        ("12m", 12),
        ("15m", 15),
        ("20m", 20),
        ("30m", 30),
        ("60m", 60),
        ("1h", 60),
    ] {
        let parsed = QuotaSyncInterval::parse(raw).unwrap();
        assert_eq!(parsed.minutes(), mins);
        assert_eq!(parsed.freshness_secs(), i64::from(mins) * 60 * 3);
    }
    for bad in [
        "0m", "1m", "7m", "17m", "45m", "90m", "2h", "", "+15m", "015m",
    ] {
        assert!(
            QuotaSyncInterval::parse(bad).is_err(),
            "expected err for {bad}"
        );
    }
    assert!(AlertCooldown::from_secs(901).is_err());
    assert_eq!(AlertCooldown::from_secs(900).unwrap().to_string(), "15m");
    for bad_email in [
        "host: smtp.gmail.com\n    port: 465\n    tls: starttls\n    username: op@gmail.com\n    password: x",
        "host: smtp.gmail.com\n    port: 587\n    tls: implicit\n    username: op@gmail.com\n    password: x",
        "host: smtp.gmail.com\n    username: op@gmail.com\n    password_env: SMTP_PASS",
        "host: smtp.gmail.com\n    username: plainuser\n    password: x",
        "host: smtp.gmail.com\n    username: op@gmail.com\n    password: \" leading\"",
        "host: smtp.gmail.com\n    username: op@gmail.com\n    password: \"trailing\\n\"",
        "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: not-an-email",
        "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: .alice@example.com",
        "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: alice..bob@example.com",
        "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: alice.@example.com",
        "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: alice@.example.com",
        "host: smtp.gmail.com\n    username: op@gmail.com\n    password: x\n    to: alice@localhost.",
    ] {
        let bad_yaml = format!(
            "sing_box_version: 1.14.10\nnotifications:\n  email:\n    {bad_email}\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
        );
        assert!(
            ServerSettings::load_decrypted_sops_yaml_str(&bad_yaml, "inv.sops.yaml", None).is_err(),
            "expected email error for {bad_email}"
        );
    }

    // 6. Malformed enum variant error must redact pasted secret values.
    let leaked_variant = format!(
        "sing_box_version: 1.14.10\nnotifications:\n  email:\n    host: smtp.gmail.com\n    tls: \"{secret_sentinel}\"\n    username: op@gmail.com\n    password: x\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
    );
    let err = ServerSettings::load_decrypted_sops_yaml_str(&leaked_variant, "inv.sops.yaml", None)
        .unwrap_err();
    assert!(
        !err.contains(secret_sentinel),
        "leaked secret in error: {err}"
    );

    // 7. SOPS ciphertext validator rejects selective encryption leaving password/api_key plaintext
    //    and accepts properly ENC[...]-wrapped secrets.
    let unencrypted_sops =
        "notifications:\n  email:\n    password: plaintext-secret\nsops:\n  version: \"3.9.0\"\n";
    assert!(
        verify_sops_inventory_ciphertext(unencrypted_sops, "inv.sops.yaml")
            .unwrap_err()
            .contains("not encrypted")
    );
    let encrypted_sops = "notifications:\n  email:\n    password: ENC[AES256_GCM,data:abc]\nnodes:\n  main:\n    provider:\n      api_key: ENC[AES256_GCM,data:def]\nsops:\n  version: \"3.9.0\"\n";
    verify_sops_inventory_ciphertext(encrypted_sops, "inv.sops.yaml").unwrap();
    assert!(
        verify_sops_inventory_ciphertext(
            "notifications:\n  email:\n    password: ENC[AES256_GCM,data:abc]\n",
            "inv.sops.yaml"
        )
        .unwrap_err()
        .contains("missing SOPS metadata")
    );

    // 8. VPS runtime loader (`load_vps_runtime`) rejects workstation-only keys even if empty/null,
    //    and rejects tagged YAML mapping keys.
    let tmp_dir = env::temp_dir().join(format!(
        "sbm-vps-runtime-{}",
        generate_hex_secret(8).unwrap()
    ));
    fs::create_dir_all(&tmp_dir).unwrap();
    for (name, extra) in [
        ("empty-notif.yaml", "notifications: {}\n"),
        ("null-notif.yaml", "notifications: null\n"),
        ("null-alerts.yaml", "quota_sync:\n  alerts: null\n"),
        (
            "disabled-alerts.yaml",
            "quota_sync:\n  alerts:\n    enabled: false\n",
        ),
        (
            "tagged-key.yaml",
            "? !custom quota_sync\n: {interval: 30m}\n",
        ),
    ] {
        let p = tmp_dir.join(name);
        fs::write(
                &p,
                format!(
                    "sing_box_version: 1.14.10\n{extra}nodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
                ),
            )
            .unwrap();
        assert!(
            ServerSettings::load_vps_runtime(Some(&p)).is_err(),
            "expected load_vps_runtime to reject {name}"
        );
    }
    let _ = fs::remove_dir_all(&tmp_dir);
}
