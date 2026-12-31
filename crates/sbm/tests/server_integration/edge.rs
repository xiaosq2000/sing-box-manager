use super::*;
#[cfg(unix)]
#[path = "edge/workstation.rs"]
mod workstation;
#[cfg(unix)]
use sbm::edge::{EdgeState, EdgeStatus, Push};
use sbm::{config::NodeAccessMode, edge::WireNodeRoster, operator::resolve_node_ssh_target};
#[cfg(unix)]
use std::io::Write;

fn fixture() -> (PathBuf, ServerSettings) {
    let (dir, mut s) = quota_policy::fixture();
    let mut n = s.portal_node().clone();
    n.access = Some(NodeAccessMode::Explicit);
    n.ssh_target = Some("edge-alias".into());
    n.name = "Edge".into();
    n.host = "edge.example.org".into();
    n.snell_port = None;
    n.tls = Default::default();
    s.nodes.insert("edge".into(), n);
    s.validate().unwrap();
    (dir, s)
}

async fn subscriber_quota(port: u16, url: &str) -> sbm_model::QuotaStatus {
    let (code, headers, body) = http_request(port, "GET", &format!("{url}quota"), &[]).await;
    assert_eq!(code, 200);
    assert_eq!(headers["cache-control"], "private, no-store");
    let status: sbm_model::QuotaStatus = serde_json::from_str(&body).unwrap();
    assert_eq!(status.version, ENVELOPE_VERSION);
    assert!(chrono::DateTime::parse_from_rfc3339(&status.observed_at).is_ok());
    status
}

#[tokio::test]
async fn subscriber_scope_follows_selection_not_portal_meter_or_default_node() {
    let (dir, mut s) = fixture();
    s.nodes.get_mut("edge").unwrap().name = "Main Node".into();
    let mut hidden = s.nodes["edge"].clone();
    hidden.name = "Private Site".into();
    hidden.host = "hidden.example.org".into();
    hidden.ssh_target = Some("private-alias".into());
    s.nodes.insert("hidden".into(), hidden);
    let mut db = Store::open(&s.database_path).unwrap();
    for id in ["edge", "main", "hidden"] {
        let obs = quota_policy::provider_fixture(&mut s, id);
        db.upsert_provider_observation(&obs).unwrap();
    }
    db.ensure_all_nodes_secrets(&s).unwrap();
    let alice = db.create_account("alice", &[Protocol::Trojan]).unwrap();
    let url = format!("/sub/{}/", alice.subscription_token.expose_secret());
    let usage_url = format!("{url}usage");
    let quota_url = format!("{url}quota");
    for enabled in [true, false] {
        s.traffic_stats.enabled = enabled;
        let (port, server) = wal_server(&s).await;
        for (mode, mixed) in [
            (NodeSelectionMode::Manual, true),
            (NodeSelectionMode::Auto, true),
            (NodeSelectionMode::Pinned, true),
            (NodeSelectionMode::Manual, false),
        ] {
            let mut allowed_nodes = vec!["edge".into()];
            if mixed {
                allowed_nodes.push("main".into());
            }
            db.set_account_node_policy(
                "alice",
                &AccountNodePolicy {
                    mode,
                    allowed_nodes,
                    preferred_node: Some("edge".into()),
                },
            )
            .unwrap();
            let both = mixed && mode == NodeSelectionMode::Manual;
            let quota = subscriber_quota(port, &url).await;
            assert_eq!(quota.timezone, s.traffic_stats.timezone);
            let ids: Vec<_> = quota.nodes.iter().map(|n| n.node_id.as_str()).collect();
            assert_eq!(
                ids,
                if both {
                    vec!["edge", "main"]
                } else {
                    vec!["edge"]
                }
            );
            assert!(
                quota
                    .nodes
                    .iter()
                    .all(|n| n.node_blocked && n.reset_at_unix.is_some())
            );
            let (code, _, body) = http_request(port, "GET", &usage_url, &[]).await;
            assert_eq!(code, if both && enabled { 200 } else { 404 });
            if code == 200 {
                let usage: Usage = serde_json::from_str(&body).unwrap();
                assert_eq!(usage.quota_protected_nodes, quota.nodes);
            }
            let (code, _, html) = http_request(port, "GET", &url, &[]).await;
            assert_eq!(code, 200);
            assert!(!html.contains("Private Site") && !html.contains("Main Node (hidden)"));
            assert_eq!(
                html.contains("<summary>个人用量</summary>"),
                both && enabled
            );
            assert_eq!(html.matches(r#"<aside class="notice""#).count(), ids.len());
            if both {
                for id in ids {
                    assert!(html.matches(&format!("Main Node ({id})")).count() >= 2);
                }
            } else {
                assert!(html.contains("Main Node 流量限制状态同步中"));
                assert!(!html.contains("Main Node ("));
            }
        }
        server.abort();
    }
    let (port, server) = wal_server(&s).await;
    db.set_account_enabled("alice", false).unwrap();
    assert_eq!(http_request(port, "GET", &quota_url, &[]).await.0, 404);
    let (code, _, html) = http_request(port, "GET", &url, &[]).await;
    assert_eq!(code, 404);
    assert!(!html.contains(r#"<aside class="notice""#));
    db.set_account_enabled("alice", true).unwrap();
    db.reset_subscription_link("alice").unwrap();
    assert_eq!(http_request(port, "GET", &quota_url, &[]).await.0, 404);
    server.abort();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn pure_edge_notice_distinguishes_valid_drifted_and_untrusted_receipts() {
    use sbm::quota::NodeEnforcementReceipt;
    use sbm_model::{
        QuotaDecision,
        QuotaEnforcement::{Pending, Unknown, Verified},
    };
    let (dir, mut s) = fixture();
    s.traffic_stats.enabled = false;
    let obs = quota_policy::provider_fixture(&mut s, "edge");
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    db.upsert_provider_observation(&obs).unwrap();
    let alice = db.create_account("alice", &[Protocol::Trojan]).unwrap();
    db.set_account_node_policy(
        "alice",
        &AccountNodePolicy {
            allowed_nodes: vec!["edge".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let url = format!("/sub/{}/", alice.subscription_token.expose_secret());
    let (port, server) = wal_server(&s).await;
    let wire = WireNodeRoster::export(&s, "edge").unwrap();
    let generation = wire.authorization_generation.unwrap();
    let now = Utc::now().timestamp();
    assert_eq!(
        subscriber_quota(port, &url).await.nodes[0].enforcement,
        Unknown
    );
    for (applied_generation, offset, drift, expected) in [
        (0, 0, false, Unknown),
        (generation, -2800, false, Unknown),
        (generation, 0, true, Pending),
        (generation, 0, false, Verified),
        (generation, 360, false, Unknown),
    ] {
        assert!(
            db.record_node_enforcement_receipt(&NodeEnforcementReceipt {
                node_id: "edge".into(),
                applied_generation,
                roster_digest: if drift {
                    "different".into()
                } else {
                    wire.roster_digest.clone()
                },
                verification_level: "verified_unchanged".into(),
                verified_at_unix: now + offset,
            })
            .unwrap()
        );
        let n = &subscriber_quota(port, &url).await.nodes[0];
        assert_eq!(n.enforcement, expected);
        assert_eq!(n.decision, QuotaDecision::Suspended);
        assert_eq!(n.reset_at_unix, Some(obs.next_reset_unix));
        assert!(n.node_blocked && !n.personal_exceeded && !n.privileged_exempt);
        let html = http_request(port, "GET", &url, &[]).await.2;
        assert!(html.contains(match expected {
            Verified => "Edge 当前处于流量保护期",
            Pending => "Edge 流量保护策略生效中",
            Unknown => "Edge 流量限制状态同步中",
        }));
    }
    db.set_account_privilege("alice", true).unwrap();
    let n = &subscriber_quota(port, &url).await.nodes[0];
    assert_eq!(n.decision, QuotaDecision::Allowed);
    assert!(n.privileged_exempt && !n.node_blocked);
    assert!(
        http_request(port, "GET", &url, &[])
            .await
            .2
            .contains("Edge 处于流量保护期，当前账户不受此次限制")
    );
    server.abort();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn edge_quota_isolates_cross_tenant_drift_manual_unprovisioned_and_public_router() {
    use sbm::quota::{NodeEnforcementReceipt, OverrideMode};
    use sbm_model::{QuotaDecision, QuotaEnforcement, QuotaObservation};
    let (dir, mut s) = fixture();
    s.traffic_stats.enabled = false;
    // Healthy, unprotected provider Edge + manual (non-provider) Edge + unprovisioned Edge.
    let mut obs = quota_policy::provider_fixture(&mut s, "edge");
    obs.used_bytes = 10; // below threshold (90)
    let mut manual_edge = s.nodes["edge"].clone();
    manual_edge.host = "manual.example.org".into();
    manual_edge.ssh_target = Some("manual-alias".into());
    manual_edge.name = "Manual Edge".into();
    manual_edge.provider = None;
    manual_edge.protection_source = None;
    manual_edge.privileged_reserve = None;
    manual_edge.plan_total_bytes = None;
    manual_edge.tls = Default::default();
    s.nodes.insert("manual".into(), manual_edge);
    let mut unprov = s.nodes["edge"].clone();
    unprov.host = "unprov.example.org".into();
    unprov.ssh_target = Some("unprov-alias".into());
    unprov.name = "Unprov Edge".into();
    unprov.tls = Default::default();
    s.nodes.insert("unprov".into(), unprov);
    s.validate().unwrap();

    let mut db = Store::open(&s.database_path).unwrap();
    // Provision secrets for main, edge, and manual, intentionally omitting unprov.
    let mut provisioned = s.clone();
    provisioned.nodes.remove("unprov");
    db.ensure_all_nodes_secrets(&provisioned).unwrap();
    db.upsert_provider_observation(&obs).unwrap();
    let mut unprov_obs = obs.clone();
    unprov_obs.node_id = "unprov".into();
    unprov_obs.used_bytes = 95;
    db.upsert_provider_observation(&unprov_obs).unwrap();

    let alice = db.create_account("alice", &[Protocol::Trojan]).unwrap();
    db.set_account_node_policy(
        "alice",
        &AccountNodePolicy {
            allowed_nodes: vec!["edge".into()],
            ..Default::default()
        },
    )
    .unwrap();
    // Verify Edge receipt matches current healthy roster.
    let wire = WireNodeRoster::export(&s, "edge").unwrap();
    let now = Utc::now().timestamp();
    db.record_node_enforcement_receipt(&NodeEnforcementReceipt {
        node_id: "edge".into(),
        applied_generation: wire.authorization_generation.unwrap(),
        roster_digest: wire.roster_digest,
        verification_level: "verified_unchanged".into(),
        verified_at_unix: now,
    })
    .unwrap();

    // Mutate another tenant on the healthy unprotected Edge, drifting global roster_digest.
    let bob = db.create_account("bob", &[Protocol::Trojan]).unwrap();
    db.set_account_node_policy(
        "bob",
        &AccountNodePolicy {
            allowed_nodes: vec!["edge".into()],
            ..Default::default()
        },
    )
    .unwrap();

    // Serve via build_public_router to verify public HTTPS route registration too.
    let app = sbm::server::build_public_router(AppState {
        client_observer: None,
        settings: Arc::new(s.clone()),
        readers: ReadOnlyStorePool::open(&s.database_path, 2).unwrap(),
        telemetry: ReadOnlyTelemetryPool::open_telemetry(&s.database_path, 2).unwrap(),
        tls: None,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // Cross-tenant drift on healthy unprotected Edge must NOT emit Allowed/Pending notice for alice.
    let alice_url = format!("/sub/{}/", alice.subscription_token.expose_secret());
    let alice_quota = subscriber_quota(port, &alice_url).await;
    assert!(alice_quota.nodes.is_empty(), "{alice_quota:?}");
    let (code, _, html) = http_request(port, "GET", &alice_url, &[]).await;
    assert_eq!(code, 200);
    assert!(!html.contains(r#"<aside class="notice""#));

    // Delayed quota sync on a healthy unprotected Edge keeps shared_usage.stale=true
    // with a calm inline note and emits neither /quota protection nodes nor a top banner.
    let mut stale_obs = obs.clone();
    stale_obs.observed_at_unix = now - 3600;
    stale_obs.observation_generation += 1;
    db.upsert_provider_observation(&stale_obs).unwrap();
    let stale_quota = subscriber_quota(port, &alice_url).await;
    assert!(stale_quota.nodes.is_empty(), "{stale_quota:?}");
    assert_eq!(stale_quota.shared_usage.len(), 1);
    assert!(stale_quota.shared_usage[0].stale);
    let (code, _, stale_html) = http_request(port, "GET", &alice_url, &[]).await;
    assert_eq!(code, 200);
    assert!(!stale_html.contains(r#"<aside class="notice""#));
    assert!(stale_html.contains("<small>流量统计数据可能有延迟</small>"));
    db.upsert_provider_observation(&obs).unwrap();

    // Empty effective_node_ids (Snell-only user on Snell-less Edge) returns 404 on /quota.
    let snell_only = db.create_account("snellonly", &[Protocol::Snell]).unwrap();
    db.set_account_node_policy(
        "snellonly",
        &AccountNodePolicy {
            allowed_nodes: vec!["edge".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        http_request(
            port,
            "GET",
            &format!(
                "/sub/{}/quota",
                snell_only.subscription_token.expose_secret()
            ),
            &[]
        )
        .await
        .0,
        404
    );

    // Non-provider manual Edge with Protect override + unprovisioned Edge (missing node_secrets).
    let cycle = sbm::reconcile::current_cycle_for(&s, "manual", Utc::now()).unwrap();
    db.set_node_quota_override(&cycle, OverrideMode::Protect)
        .unwrap();
    db.set_account_node_policy(
        "bob",
        &AccountNodePolicy {
            allowed_nodes: vec!["manual".into(), "unprov".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let bob_url = format!("/sub/{}/", bob.subscription_token.expose_secret());
    let bob_quota = subscriber_quota(port, &bob_url).await;
    assert_eq!(bob_quota.nodes.len(), 2);
    let manual_notice = &bob_quota.nodes[0];
    assert_eq!(manual_notice.node_id, "manual");
    assert_eq!(manual_notice.decision, QuotaDecision::Suspended);
    assert_eq!(manual_notice.enforcement, QuotaEnforcement::Unknown);
    assert_eq!(manual_notice.observation, QuotaObservation::Disabled);
    assert_eq!(manual_notice.reset_at_unix, None);
    let unprov_notice = &bob_quota.nodes[1];
    assert_eq!(unprov_notice.node_id, "unprov");
    assert_eq!(unprov_notice.decision, QuotaDecision::Suspended);
    assert_eq!(unprov_notice.enforcement, QuotaEnforcement::Unknown);
    assert_eq!(unprov_notice.observation, QuotaObservation::Healthy);
    assert_eq!(
        unprov_notice.reset_at_unix,
        Some(unprov_obs.next_reset_unix)
    );

    server.abort();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn multi_node_quota_cli_and_receipts() {
    use sbm::{
        provider::ProviderConfig,
        quota::{MonthlyQuota, NodeEnforcementReceipt},
    };
    use serde_json::{Value, json};
    let (dir, mut s) = fixture();
    s.nodes.get_mut("edge").unwrap().name.clear();
    s.nodes.get_mut("main").unwrap().name = "vpn.example.com".into();
    s.traffic_stats.timezone = "Asia/Shanghai".into();
    let mut manual = s.nodes["edge"].clone();
    manual.host = "manual-edge.example.org".into();
    manual.ssh_target = Some("manual-edge-alias".into());
    manual.name = "Manual Edge".into();
    manual.provider = None;
    manual.protection_source = None;
    manual.privileged_reserve = None;
    manual.plan_total_bytes = None;
    manual.tls = Default::default();
    s.nodes.insert("manual-edge".into(), manual);
    let mut obs = quota_policy::provider_fixture(&mut s, "edge");
    s.nodes.get_mut("edge").unwrap().provider = Some(ProviderConfig::Kiwivm {
        veid: "987654321".into(),
        api_key_env: Some("TEST_KIWIVM_KEY".into()),
        api_key: None,
    });
    s.validate().unwrap();
    obs.used_bytes = 30;
    fs::write(
        dir.join("fixture.yaml"),
        serde_yaml_ng::to_string(&s).unwrap(),
    )
    .unwrap();
    let mut missing_db_settings = s.clone();
    missing_db_settings.database_path = dir.join("missing.db");
    assert!(
        WireNodeRoster::export(&missing_db_settings, "main")
            .unwrap_err()
            .contains("portal")
    );
    let mut db = Store::open(&s.database_path).unwrap();
    assert!(sbm::reconcile::load_edge_quota_view(&s, &db, "main", chrono::Utc::now()).is_err());
    let cli = |args: &str, ok: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
            .current_dir(&dir)
            .env_clear()
            .env("HOME", &dir)
            .env("TEST_KIWIVM_KEY", "super-secret-kiwivm-api-key")
            .args(["--local", "--config", "fixture.yaml", "quota"])
            .args(args.split_whitespace())
            .output()
            .unwrap();
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.success(), ok, "{args}: {err}");
        if ok {
            String::from_utf8(out.stdout).unwrap()
        } else {
            err
        }
    };
    let run =
        |args: &str| serde_json::from_str::<Value>(&cli(&format!("{args} --json"), true)).unwrap();
    let edge = || run("status --node edge");
    let manual_edge = || run("status --node manual-edge");
    for action in ["protect", "allow", "auto"] {
        assert!(
            cli(action, false)
                .contains("multiple nodes configured (edge, main, manual-edge); specify --node")
        );
    }
    for action in ["status", "protect", "allow", "auto"] {
        assert!(cli(&format!("{action} --node absent"), false).contains("unknown node"));
    }
    assert!(
        cli("protect --node main --until 2099-01-01", false)
            .contains("only supported for provider-managed")
    );
    assert!(
        cli("protect --node manual-edge --until 2099-01-01", false).contains("non-provider nodes")
    );
    assert_eq!(manual_edge()["protection_source"], "manual");
    assert_eq!(manual_edge()["observation_health"], "disabled");
    assert!(manual_edge()["provider_observation"].is_null());
    assert_eq!(run("protect --node manual-edge")["sync_requested"], false);
    assert_eq!(manual_edge()["desired"]["node_protected"], true);
    assert_eq!(run("auto --node manual-edge")["sync_requested"], false);
    assert_eq!(manual_edge()["desired"]["node_protected"], false);
    assert!(cli("allow --node edge", false).contains("sbm quota sync --node edge"));
    assert!(cli("allow --node edge --until 2000-01-01", false).contains("in the future"));
    assert!(cli("protect --node edge --until bad", false).contains("YYYY-MM-DD"));
    assert_eq!(edge()["observation_health"], "uninitialized");
    for (args, instant) in [
        (
            "protect --node edge --until 2099-02-01",
            "2099-01-31T16:00:00Z",
        ),
        (
            "allow --node edge --until 2099-02-01T00:00:00Z",
            "2099-02-01T00:00:00Z",
        ),
    ] {
        let ts = chrono::DateTime::parse_from_rfc3339(instant)
            .unwrap()
            .timestamp();
        let saved = run(args);
        assert_eq!(saved["expires_at_unix"], ts);
        assert_eq!(saved["sync_requested"], false);
        assert_eq!(
            db.get_node_quota_override("edge")
                .unwrap()
                .unwrap()
                .expires_at_unix,
            Some(ts)
        );
        assert_eq!(
            edge()["desired"]["override_expires_at"],
            saved["expires_at"]
        );
    }
    let mut expired = obs.clone();
    expired.next_reset_unix = obs.observed_at_unix - 1;
    db.upsert_provider_observation(&expired).unwrap();
    assert!(cli("protect --node edge", false).contains("no active provider billing cycle"));
    assert_eq!(edge()["observation_health"], "degraded");
    obs.observation_generation += 1;
    db.upsert_provider_observation(&obs).unwrap();
    assert_eq!(run("auto --node edge")["sync_requested"], false);
    assert!(db.get_node_quota_override("edge").unwrap().is_none());
    let report = run("status");
    let portal = run("status --node main");
    for key in [
        "identity",
        "desired",
        "reserve_bytes",
        "threshold_bytes",
        "enforcement",
        "execution",
        "last_observation",
        "observation",
        "measurement",
        "quota_configured",
    ] {
        assert!(report.get(key).is_some(), "{key}");
        assert!(portal.get(key).is_some());
        assert_eq!(report[key], report["nodes"][1][key]);
    }
    assert_eq!(report["quota_configured"].as_bool(), Some(true));
    assert_eq!(report["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(report["nodes"][0], edge());
    assert_eq!(report["nodes"][1]["node_id"], "main");
    assert_eq!(report["nodes"][2], manual_edge());
    assert_eq!(edge()["threshold_bytes"], 90);
    assert_eq!(edge()["provider_observation"]["used_bytes"], 30);
    assert_eq!(edge()["enforcement"], "unknown");
    let raw_edge_json = cli("status --node edge --json", true);
    let raw_edge_detail = cli("status --node edge", true);
    for secret in [
        "987654321",
        "TEST_KIWIVM_KEY",
        "super-secret-kiwivm-api-key",
        "database_identity",
    ] {
        assert!(!raw_edge_json.contains(secret), "{secret}: {raw_edge_json}");
        assert!(
            !raw_edge_detail.contains(secret),
            "{secret}: {raw_edge_detail}"
        );
    }
    assert!(raw_edge_detail.contains("next_reset"));
    let table = cli("status", true);
    assert!(
        table.contains("Enforcement")
            && table.contains("[redacted]")
            && table.contains("manual")
            && !table.contains("vpn.example.com"),
        "{table}"
    );
    assert!(
        table
            .lines()
            .any(|line| line.split_whitespace().take(3).eq(["edge", "-", "edge"])),
        "{table}"
    );

    db.ensure_all_nodes_secrets(&s).unwrap();
    let alice = db
        .create_account_with_policy(
            "alice",
            &[Protocol::Trojan],
            false,
            None,
            Some((
                &s,
                AccountNodePolicy {
                    allowed_nodes: vec!["edge".into()],
                    ..Default::default()
                },
            )),
        )
        .unwrap();
    db.create_account_with_policy(
        "disabled-admin",
        &[Protocol::Trojan],
        true,
        None,
        Some((
            &s,
            AccountNodePolicy {
                allowed_nodes: vec!["edge".into()],
                ..Default::default()
            },
        )),
    )
    .unwrap();
    db.set_account_enabled("disabled-admin", false).unwrap();
    db.create_account("portalonly", &[Protocol::Trojan])
        .unwrap();
    db.create_account_with_options("admin", &[Protocol::Trojan], true, None)
        .unwrap();
    let wire = WireNodeRoster::export(&s, "edge").unwrap();
    let now = chrono::Utc::now().timestamp();
    let zero_receipt = NodeEnforcementReceipt {
        node_id: "edge".into(),
        applied_generation: 0,
        roster_digest: wire.roster_digest.clone(),
        verification_level: "verified_unchanged".into(),
        verified_at_unix: now,
    };
    assert!(db.record_node_enforcement_receipt(&zero_receipt).unwrap());
    assert_eq!(edge()["enforcement"], "unknown");
    let mut receipt = NodeEnforcementReceipt {
        node_id: "edge".into(),
        applied_generation: wire.authorization_generation.unwrap(),
        roster_digest: wire.roster_digest,
        verification_level: "verified_restarted".into(),
        verified_at_unix: now - 2800,
    };
    for (level, at, expected) in [
        ("verified_restarted", now - 2800, "unknown"),
        ("unverified", now, "unknown"),
        ("verified_unchanged", now, "verified"),
    ] {
        receipt.verification_level = level.into();
        receipt.verified_at_unix = at;
        assert!(db.record_node_enforcement_receipt(&receipt).unwrap());
        assert_eq!(edge()["enforcement"], expected);
    }
    db.set_account_quota("alice", Some(MonthlyQuota::new(100).unwrap()))
        .unwrap();
    assert!(db.authorization_generation().unwrap() > receipt.applied_generation);
    assert_eq!(edge()["enforcement"], "verified");
    assert_eq!(
        run("protect --node edge")["expires_at_unix"],
        obs.next_reset_unix
    );
    let protected = edge();
    assert_eq!(protected["enforcement"], "pending");
    assert_eq!(
        protected["desired"]["suspended_account_ids"],
        json!([alice.id])
    );
    assert_eq!(protected["desired"]["zero_privileged_warning"], true);
    run("allow --node edge");
    assert_eq!(edge()["enforcement"], "verified");
    receipt.verified_at_unix = now + 600;
    db.record_node_enforcement_receipt(&receipt).unwrap();
    assert_eq!(edge()["enforcement"], "unknown");
    receipt.applied_generation = db.authorization_generation().unwrap() + 1;
    receipt.verified_at_unix = now;
    db.record_node_enforcement_receipt(&receipt).unwrap();
    assert_eq!(edge()["enforcement"], "unknown");
    assert!(!s.sync_trigger_path.exists());
    assert_eq!(run("protect --node main")["sync_requested"], true);
    assert!(s.sync_trigger_path.exists());
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn record_edge_receipt_requires_existing_matching_portal_and_known_edge() {
    use serde_json::json;
    use std::io::Write;
    let (dir, s) = fixture();
    fs::write(
        dir.join("fixture.yaml"),
        serde_yaml_ng::to_string(&s).unwrap(),
    )
    .unwrap();
    let submit_raw = |raw: &[u8], extra_args: &[&str], ok| -> (serde_json::Value, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sbm"))
            .current_dir(&dir)
            .env("SBM_LOCAL", "1")
            .env("HOME", &dir)
            .args(extra_args)
            .args(["--config", "fixture.yaml", "_record-edge-receipt"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(raw).unwrap();
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.success(), ok, "{stderr}");
        let stdout = if ok {
            serde_json::from_slice(&out.stdout).unwrap()
        } else {
            serde_json::Value::Null
        };
        (stdout, stderr)
    };
    let submit = |payload: &serde_json::Value, ok| {
        submit_raw(&serde_json::to_vec(payload).unwrap(), &[], ok)
    };
    let mut payload = json!({"database_identity":"wrong", "receipt":{
        "node_id":"edge", "applied_generation":1, "roster_digest":"digest",
        "verification_level":"verified_unchanged", "verified_at_unix":123
    }});
    submit(&payload, false);
    assert!(!s.database_path.exists());
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let generation = db.authorization_generation().unwrap();
    submit(&payload, false);
    payload["database_identity"] = json!(db.database_identity().unwrap());
    payload["receipt"]["applied_generation"] = json!(generation);
    // Reject --remote forwarding explicitly.
    submit_raw(
        &serde_json::to_vec(&payload).unwrap(),
        &["--remote", "example.invalid"],
        false,
    );
    for id in [s.portal_node_id(), "unknown"] {
        let mut invalid = payload.clone();
        invalid["receipt"]["node_id"] = json!(id);
        submit(&invalid, false);
    }
    // Reject out-of-bounds generation, invalid verification_level, and far-future timestamp.
    for bad_gen in [0, generation + 1, i64::MAX] {
        let mut invalid = payload.clone();
        invalid["receipt"]["applied_generation"] = json!(bad_gen);
        submit(&invalid, false);
    }
    for bad_level in ["", "unverified", "custom"] {
        let mut invalid = payload.clone();
        invalid["receipt"]["verification_level"] = json!(bad_level);
        submit(&invalid, false);
    }
    for timestamp in [0, -1] {
        let mut invalid = payload.clone();
        invalid["receipt"]["verified_at_unix"] = json!(timestamp);
        submit(&invalid, false);
    }
    let mut future = payload.clone();
    future["receipt"]["verified_at_unix"] =
        json!(Utc::now().timestamp() + sbm::quota::PROVIDER_MAX_FUTURE_SKEW_SECS + 60);
    submit(&future, false);
    let mut invalid = payload.clone();
    invalid["unexpected"] = json!(true);
    submit(&invalid, false);
    let mut invalid = payload.clone();
    invalid["receipt"]["unexpected"] = json!(true);
    submit(&invalid, false);
    // Exact 4096 vs 4097 byte stdin boundary.
    let base_len = serde_json::to_vec(&payload).unwrap().len();
    let mut exact_4096 = payload.clone();
    exact_4096["receipt"]["roster_digest"] = json!("d".repeat(6 + 4096 - base_len));
    let exact_bytes = serde_json::to_vec(&exact_4096).unwrap();
    assert_eq!(exact_bytes.len(), 4096);
    let mut over_4097 = payload.clone();
    over_4097["receipt"]["roster_digest"] = json!("d".repeat(6 + 4097 - base_len));
    let over_bytes = serde_json::to_vec(&over_4097).unwrap();
    assert_eq!(over_bytes.len(), 4097);
    let (_, over_err) = submit_raw(&over_bytes, &[], false);
    assert!(over_err.contains("exceeds 4 KiB"), "{over_err}");
    assert!(db.get_node_enforcement_receipt("edge").unwrap().is_none());
    assert_eq!(
        submit_raw(&exact_bytes, &[], true).0,
        json!({"recorded":true})
    );
    let before = Utc::now().timestamp();
    assert_eq!(submit(&payload, true).0, json!({"recorded":true}));
    let verified = db
        .get_node_enforcement_receipt("edge")
        .unwrap()
        .unwrap()
        .verified_at_unix;
    assert!((before..=Utc::now().timestamp()).contains(&verified));
    payload["receipt"]["applied_generation"] = json!(generation - 1);
    assert_eq!(submit(&payload, true).0, json!({"recorded":false}));
    assert_eq!(
        db.get_node_enforcement_receipt("edge")
            .unwrap()
            .unwrap()
            .applied_generation,
        generation
    );
    assert_eq!(db.authorization_generation().unwrap(), generation);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn provider_admission_filters_wire_grants_and_restores_them() {
    use sbm::quota::OverrideMode;
    let (dir, mut s) = fixture();
    let mut obs = quota_policy::provider_fixture(&mut s, "edge");
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let create = |db: &mut Store, name, privileged| {
        let policy = AccountNodePolicy {
            allowed_nodes: vec!["edge".into()],
            ..Default::default()
        };
        db.create_account_with_policy(
            name,
            &[Protocol::Trojan],
            privileged,
            None,
            Some((&s, policy)),
        )
        .unwrap()
        .id
    };
    let alice = create(&mut db, "alice", false);
    let bob = create(&mut db, "bob", true);
    let grants = |s: &ServerSettings| {
        let wire = WireNodeRoster::export(s, "edge").unwrap();
        assert_eq!(wire.format_version, 1);
        serde_json::to_value(wire).unwrap()["roster"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["account_id"].as_i64().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(grants(&s), [alice, bob]);
    db.upsert_provider_observation(&obs).unwrap();
    assert_eq!(grants(&s), [bob]);
    let portal = sbm::reconcile::EffectiveRoster::load(&s, &db).unwrap();
    assert!(portal.quota_configured);
    assert!(!portal.decision.node_protected);
    assert!(portal.decision.suspended_account_ids.is_empty());
    let mut cycle = sbm::reconcile::current_cycle(&s, Utc::now()).unwrap();
    cycle.node_id = "edge".into();
    let expires = Some(obs.next_reset_unix);
    db.set_node_quota_override_with_expiry(&cycle, OverrideMode::Allow, expires)
        .unwrap();
    assert_eq!(grants(&s), [alice, bob]);
    db.clear_node_quota_override("edge", None).unwrap();
    obs.next_reset_unix = obs.observed_at_unix;
    obs.observation_generation += 1;
    db.upsert_provider_observation(&obs).unwrap();
    assert_eq!(grants(&s), [alice, bob]);
    db.set_node_quota_override_with_expiry(&cycle, OverrideMode::Protect, expires)
        .unwrap();
    assert_eq!(grants(&s), [bob]);

    // Non-provider Edge node must honor manual cycle-scoped OverrideMode::Protect
    // while ignoring stale provider (expires_at_unix: Some(_)) overrides.
    let edge = s.nodes.get_mut("edge").unwrap();
    edge.protection_source = None;
    edge.privileged_reserve = None;
    // The stale provider Protect override (expires_at_unix: Some) must NOT protect non-provider Edge.
    assert_eq!(grants(&s), [alice, bob]);
    let edge_cycle = sbm::reconcile::current_cycle_for(&s, "edge", Utc::now()).unwrap();
    db.set_node_quota_override(&edge_cycle, OverrideMode::Protect)
        .unwrap();
    assert_eq!(grants(&s), [bob]);
    db.set_node_quota_override(&edge_cycle, OverrideMode::Allow)
        .unwrap();
    assert_eq!(grants(&s), [alice, bob]);

    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn gc_uses_edge_runtime_and_generation_retention() {
    let (dir, s) = fixture();
    let runtime = dir.join("runtime.yaml");
    fs::write(
        &runtime,
        serde_yaml_ng::to_string(&s.to_edge_runtime_config("edge").unwrap()).unwrap(),
    )
    .unwrap();
    let manifest =
        sbm::release::ReleaseManifest::build("1.14.3".into(), vec![], vec![], vec![]).unwrap();
    let release = format!("rel-{}", &manifest.release_id[..12]);
    let package = dir.join("releases").join(&release);
    fs::create_dir_all(&package).unwrap();
    fs::write(
        package.join("manifest.json"),
        manifest.to_pretty_json().unwrap(),
    )
    .unwrap();
    for sequence in 1..=2 {
        let id = format!("dep-{sequence:06}");
        let dep = dir.join("deployments").join(&id);
        fs::create_dir_all(&dep).unwrap();
        fs::copy(&runtime, dep.join("runtime.yaml")).unwrap();
        fs::write(dep.join("meta.json"),serde_json::json!({
            "generation_id":id,"sequence":sequence,"role":"edge","node_id":"edge",
            "release_dir_name":release,"upstream_version":"1.14.3","deployed_at":"2026-01-01T00:00:00Z"
        }).to_string()).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
        .arg("--config")
        .arg(&runtime)
        .args([
            "gc",
            "--local",
            "--dry-run",
            "--json",
            "--keep",
            "1",
            "--root",
        ])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        result["kept_generations"],
        serde_json::json!(["dep-000002"])
    );
    assert_eq!(
        result["removed_generations"],
        serde_json::json!(["dep-000001"])
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn explicit_node_binds_ssh_overrides() {
    let (dir, mut s) = fixture();
    for (host, expected) in [
        (None, "edge-alias"),
        (Some("edge"), "edge-alias"),
        (Some("edge-alias"), "edge-alias"),
        (Some("edge.example.org"), "edge.example.org"),
        (Some("override"), "override"),
    ] {
        assert_eq!(
            resolve_node_ssh_target(host, &s, Some("edge")).unwrap(),
            ("edge".into(), expected.into())
        );
    }
    for target in ["edge", "edge-alias", "edge.example.org"] {
        assert!(
            resolve_node_ssh_target(Some(target), &s, Some("main"))
                .unwrap_err()
                .contains("conflict")
        );
    }
    assert!(resolve_node_ssh_target(Some("edge"), &s, Some("missing")).is_err());
    s.nodes.get_mut("edge").unwrap().ssh_target = Some("ssh://alice@[2001:db8::1]:2222".into());
    assert!(resolve_node_ssh_target(Some("2001:0db8::1"), &s, Some("main")).is_err());
    s.nodes.get_mut("edge").unwrap().ssh_target = Some("ssh://[::ffff:192.0.2.1]:22".into());
    assert!(resolve_node_ssh_target(Some("192.0.2.1"), &s, Some("main")).is_err());
    s.nodes.get_mut("edge").unwrap().ssh_target = None;
    assert_eq!(
        resolve_node_ssh_target(Some("edge"), &s, Some("edge"))
            .unwrap()
            .1,
        "edge.example.org"
    );
    s.nodes.remove("edge");
    assert_eq!(
        resolve_node_ssh_target(Some("override"), &s, None).unwrap(),
        ("main".into(), "override".into())
    );
    assert_eq!(resolve_node_ssh_target(None, &s, None).unwrap().0, "main");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn edge_spec_binds_runtime_except_staging() {
    let (dir, s) = fixture();
    let edge = s.to_edge_runtime_config("edge").unwrap();
    let digest = edge.node_spec_digest();
    let mut noted = s.clone();
    noted.nodes.get_mut("edge").unwrap().note = Some("private".into());
    let projection = noted.to_edge_runtime_config("edge").unwrap();
    assert_eq!(projection.node_spec_digest(), digest);
    assert_eq!(
        serde_yaml_ng::to_string(&projection).unwrap(),
        serde_yaml_ng::to_string(&edge).unwrap()
    );
    let changed = |mutate: fn(&mut sbm::edge::EdgeRuntimeConfig)| {
        let mut cfg = edge.clone();
        mutate(&mut cfg);
        assert_ne!(cfg.node_spec_digest(), digest);
    };
    changed(|c| c.node.host = "other.example.org".into());
    changed(|c| c.node.hysteria2_port_range = Some("21000:31000".into()));
    changed(|c| c.node.tls.certificate_path = Some("/other.crt".into()));
    changed(|c| c.node.tls.key_path = Some("/other.key".into()));
    changed(|c| c.acme.mode = sbm::config::HttpsMode::Off);
    changed(|c| c.acme.challenge = sbm::config::AcmeChallengeMode::Http);
    changed(|c| c.acme.http_port += 1);
    changed(|c| c.acme.https_port += 1);
    let mut staging = edge;
    staging.acme.staging = !staging.acme.staging;
    assert_eq!(staging.node_spec_digest(), digest);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn projection_access_resolution_and_acme_plan() {
    let (dir, mut s) = fixture();
    let edge = s.to_edge_runtime_config("edge").unwrap();
    let yaml = serde_yaml_ng::to_string(&edge).unwrap();
    for field in [
        "ssh_target",
        "connection_api",
        "billing_multiplier",
        "access:",
        "portal:",
        "database_path",
        "vpn.example.com",
    ] {
        assert!(!yaml.contains(field))
    }
    assert_eq!(
        edge.tls_storage_dir,
        Path::new(sbm::config::DEFAULT_TLS_DIR)
    );
    assert!(
        serde_yaml_ng::from_str::<sbm::edge::EdgeRuntimeConfig>(&format!("{yaml}database_path: x"))
            .is_err()
    );
    for alias in ["edge-alias", "edge.example.org"] {
        assert_eq!(
            resolve_node_ssh_target(Some(alias), &s, None).unwrap(),
            ("edge".into(), alias.into())
        );
    }
    assert!(resolve_node_ssh_target(Some("unlisted"), &s, None).is_err());
    s.nodes.get_mut("main").unwrap().ssh_target = Some("edge-alias".into());
    assert!(resolve_node_ssh_target(Some("edge-alias"), &s, None).is_err());
    assert_eq!(
        resolve_node_ssh_target(Some("edge"), &s, None).unwrap().1,
        "edge-alias"
    );
    s.default_node = Some("edge".into());
    assert!(s.validate().is_err());
    s.default_node = Some("main".into());
    s.nodes.get_mut("edge").unwrap().access = None;
    assert!(s.require_explicit_edge_access("edge").is_err());
    let mut c = edge.clone();
    c.node.hysteria2_port = 443;
    assert_eq!(c.listen_plan().unwrap().alpn_port, Some(443));
    c.node.trojan_port = 443;
    let plan = c.listen_plan().unwrap();
    assert_eq!((plan.alpn_port, plan.http_port), (None, Some(80)));
    let rules = sbm::provision::render_edge_ufw_command(&c).unwrap();
    assert!(rules.contains("443/udp") && rules.contains("80/tcp") && !rules.contains("health"));
    c.node.snell_port = Some(80);
    assert!(c.validate().is_err());
    c = edge.clone();
    c.acme.https_port = 8443;
    assert!(c.validate().is_err());
    s.nodes.get_mut("edge").unwrap().tls = Default::default();
    s.nodes.get_mut("edge").unwrap().host = "192.0.2.1".into();
    assert!(s.validate().is_err());
    s.portal.https.mode = sbm::config::HttpsMode::Off;
    // A previous ACME validation may have filled managed paths, not manual credentials.
    assert!(s.validate().is_err());
    s.nodes.get_mut("edge").unwrap().tls = Default::default();
    assert!(s.validate().is_err());
    let tls = &mut s.nodes.get_mut("edge").unwrap().tls;
    tls.certificate_path = Some("/manual/edge.crt".into());
    tls.key_path = Some("/manual/edge.key".into());
    s.validate().unwrap();
    let manual = s
        .to_edge_runtime_config("edge")
        .unwrap()
        .listen_plan()
        .unwrap();
    assert_eq!((manual.alpn_port, manual.http_port), (None, None));
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn node_notes_only_invalidate_authorized_sbc_responses() {
    let (dir, mut s) = fixture();
    let mut db = Store::open(&s.database_path).unwrap();
    let account = db.create_account("alice", &[Protocol::Trojan]).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let _telemetry = TelemetryStore::open(&telemetry_db_path(&s.database_path)).unwrap();
    let mobile = format!("/sub/{}", account.subscription_token.expose_secret());
    let desktop = format!("{mobile}?format=sbc");
    let mut render = |settings: &ServerSettings| {
        let input = sbm::sync::build_server_input(settings, &mut db).unwrap();
        serde_json::to_vec(&sbm_config::synthesize_server(&input).unwrap()).unwrap()
    };
    let config = render(&s);
    let (port, initial) = wal_server(&s).await;
    let (code, headers, baseline) = http_request(port, "GET", &desktop, &[]).await;
    assert_eq!(code, 200);
    assert!(!baseline.contains("\"note\""));
    let original = headers["etag"].clone();
    let (code, headers, profile) = http_request(port, "GET", &mobile, &[]).await;
    assert_eq!(code, 200);
    let mobile_tag = headers["etag"].clone();
    initial.abort();

    let mut previous = original.clone();
    for (note, hidden, changed) in [
        (None, "private-1", false),
        (Some("line A"), "private-1", true),
        (Some("line A"), "private-2", false),
        (Some("line B"), "private-2", true),
        (None, "private-2", true),
    ] {
        s.nodes.get_mut("main").unwrap().note = note.map(str::to_owned);
        s.nodes.get_mut("edge").unwrap().note = Some(hidden.into());
        assert_eq!(render(&s), config);
        let (port, server) = wal_server(&s).await;
        let (code, headers, body) = http_request(port, "GET", &desktop, &[]).await;
        assert_eq!(code, 200);
        let tag = &headers["etag"];
        assert_eq!(tag, &sbm_crypto::canonical_etag(body.as_bytes()));
        assert_eq!(tag != &previous, changed);
        assert!(!body.contains(hidden));
        let env: Envelope = serde_json::from_str(&body).unwrap();
        assert_eq!(env.nodes.len(), 1);
        assert_eq!(env.nodes[0].note.as_deref(), note);
        if note.is_none() {
            assert_eq!(body, baseline);
            assert_eq!(tag, &original);
        }
        for (validator, status) in [(&previous, if changed { 200 } else { 304 }), (tag, 304)] {
            assert_eq!(
                http_request(port, "GET", &desktop, &[("if-none-match", validator)])
                    .await
                    .0,
                status
            );
        }
        previous = tag.clone();
        let (code, headers, body) = http_request(port, "GET", &mobile, &[]).await;
        assert_eq!(code, 200);
        assert_eq!(headers["etag"], mobile_tag);
        assert_eq!(body, profile);
        server.abort();
    }
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn authorization_policy_and_export_are_consistent() {
    let (dir, s) = fixture();
    let mut db = Store::open(&s.database_path).unwrap();
    assert!(
        WireNodeRoster::export(&s, "edge")
            .unwrap_err()
            .contains("deploy")
    );
    db.ensure_all_nodes_secrets(&s).unwrap();
    let _telemetry = TelemetryStore::open(&telemetry_db_path(&s.database_path)).unwrap();
    let path = dir.join("fixture.yaml");
    fs::write(&path, serde_yaml_ng::to_string(&s).unwrap()).unwrap();
    let local = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sbm"))
            .current_dir(&dir)
            .env("HOME", &dir)
            .env("XDG_CONFIG_HOME", &dir)
            .env("SBM_LOCAL", "1")
            .args(["--config"])
            .arg(&path)
            .args(args)
            .output()
            .unwrap()
    };
    let check = local(&["check", "--json"]);
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let checked: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    let labels = checked["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["access"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(labels, ["explicit", "default (implicit)"]);
    let cli = |args: &[&str], success: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
            .args(["--local", "--config"])
            .arg(&path)
            .arg("account")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            success,
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stderr).unwrap()
    };
    cli(
        &[
            "add",
            "alice",
            "--protocols",
            "trojan",
            "--nodes",
            "default",
        ],
        true,
    );
    // Privilege on warns on stderr when explicit edges are still ungranted, without breaking JSON stdout.
    let priv_out = Command::new(env!("CARGO_BIN_EXE_sbm"))
        .args(["--local", "--config"])
        .arg(&path)
        .args(["account", "privilege", "alice", "on", "--json"])
        .output()
        .unwrap();
    assert!(priv_out.status.success());
    let priv_json: serde_json::Value = serde_json::from_slice(&priv_out.stdout).unwrap();
    assert_eq!(priv_json["privileged"], true);
    let priv_err = String::from_utf8_lossy(&priv_out.stderr);
    assert!(
        priv_err.contains("explicit node(s) (edge)"),
        "expected explicit-node hint on stderr, got: {priv_err}"
    );
    let priv_off_err = cli(&["privilege", "alice", "off"], true);
    assert!(
        !priv_off_err.contains("explicit node"),
        "privilege off must not emit explicit-node hint: {priv_off_err}"
    );
    // Pinned account receives mode-switch guidance rather than `--add-node`.
    cli(
        &["policy", "alice", "--mode", "pinned", "--prefer", "main"],
        true,
    );
    let pinned_priv_err = cli(&["privilege", "alice", "on"], true);
    assert!(
        pinned_priv_err.contains("switch from pinned mode"),
        "expected pinned mode guidance on stderr, got: {pinned_priv_err}"
    );
    // Once explicit edge is granted, privilege on emits no explicit-node notice.
    cli(
        &[
            "policy",
            "alice",
            "--mode",
            "manual",
            "--nodes",
            "main,edge",
        ],
        true,
    );
    let granted_priv_err = cli(&["privilege", "alice", "on"], true);
    assert!(
        !granted_priv_err.contains("explicit node"),
        "expected no notice once explicit node is granted, got: {granted_priv_err}"
    );
    cli(&["privilege", "alice", "off"], true);
    cli(
        &["policy", "alice", "--nodes", "default", "--prefer", "none"],
        true,
    );
    cli(
        &["add", "invalid", "--protocols", "snell", "--nodes", "edge"],
        false,
    );
    assert!(db.get_account("invalid").unwrap().is_none());
    // An update after INSERT (even in the same transaction) must not pass.
    rusqlite::Connection::open(&s.database_path).unwrap().execute_batch("CREATE TRIGGER initial_policy BEFORE INSERT ON accounts WHEN NEW.username='bob' AND instr(NEW.node_policy,'edge')=0 BEGIN SELECT RAISE(ABORT,'initial policy omitted'); END;").unwrap();
    cli(
        &["add", "bob", "--protocols", "trojan", "--nodes", "edge"],
        true,
    );
    let alice = db.get_account("alice").unwrap().unwrap();
    let bob = db.get_account("bob").unwrap().unwrap();
    assert_eq!(bob.node_policy.allowed_nodes, ["edge"]);
    let mut noted = s.clone();
    noted.nodes.get_mut("edge").unwrap().note = Some("private-edge".into());
    noted.portal.contact = Some("web-only-contact".into());
    let (port, server) = wal_server(&noted).await;
    for (account, allowed) in [(&alice, false), (&bob, true)] {
        for suffix in ["?format=sbc", "?format=mobile", "/"] {
            let (code, _, body) = http_request(
                port,
                "GET",
                &format!(
                    "/sub/{}{suffix}",
                    account.subscription_token.expose_secret()
                ),
                &[],
            )
            .await;
            assert_eq!(code, 200, "{suffix}");
            assert_eq!(
                body.contains("private-edge"),
                allowed && matches!(suffix, "?format=sbc" | "/")
            );
            assert_eq!(body.contains("web-only-contact"), suffix == "/");
            if suffix != "/" {
                assert_eq!(body.contains("edge.example.org"), allowed, "{suffix}")
            } else if !allowed {
                assert!(!body.contains("edge.example.org"))
            }
            if suffix == "?format=sbc" {
                let env: Envelope = serde_json::from_str(&body).unwrap();
                assert_eq!(
                    env.routing
                        .direct_exceptions
                        .domains
                        .contains(&"edge.example.org".into()),
                    allowed
                )
            }
        }
    }
    let export = || WireNodeRoster::export(&s, "edge").unwrap();
    let digest_only = local(&["_export-node", "--node", "edge", "--digest-only"]);
    assert!(digest_only.status.success());
    let summary: sbm::edge::NodeRosterDigest = serde_json::from_slice(&digest_only.stdout).unwrap();
    let wire = export();
    assert_eq!(summary.roster_digest, wire.roster_digest);
    let data = serde_json::to_string(&wire).unwrap();
    for field in [
        "alice",
        "bob",
        "username",
        "connection_api",
        "snell_psk",
        "subscription_token",
        "enabled",
    ] {
        assert!(!data.contains(field))
    }
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&data).unwrap()["roster"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let digest = wire.roster_digest.clone();
    let secret = db
        .account_credentials(bob.id)
        .unwrap()
        .pop()
        .unwrap()
        .secret;
    assert!(!data.contains(secret.expose_secret()));
    assert!(!format!("{wire:?}").contains(&digest));
    let sql = rusqlite::Connection::open(&s.database_path).unwrap();
    sql.execute(
        "UPDATE credentials SET enabled=0 WHERE account_id=?1",
        [bob.id],
    )
    .unwrap();
    assert_ne!(digest, export().roster_digest);
    sql.execute(
        "UPDATE credentials SET enabled=1 WHERE account_id=?1",
        [bob.id],
    )
    .unwrap();
    assert_eq!(digest, export().roster_digest);
    let policy = || db.get_account("alice").unwrap().unwrap().node_policy;
    cli(&["policy", "alice", "--prefer", "edge"], false);
    assert!(policy().preferred_node.is_none());
    let legacy = AccountNodePolicy {
        mode: NodeSelectionMode::Pinned,
        allowed_nodes: vec![],
        preferred_node: Some("edge".into()),
    };
    assert!(!legacy.allows_node("edge", NodeAccessMode::Explicit));
    cli(
        &["policy", "alice", "--mode", "pinned", "--prefer", "edge"],
        false,
    );
    cli(
        &[
            "policy", "alice", "--mode", "pinned", "--nodes", "default", "--prefer", "edge",
        ],
        false,
    );
    assert!(
        cli(
            &[
                "policy",
                "alice",
                "--mode",
                "pinned",
                "--nodes",
                "main,edge",
                "--prefer",
                "main"
            ],
            false
        )
        .contains("only one node")
    );
    assert_eq!(policy(), alice.node_policy);
    let note = cli(
        &[
            "policy",
            "alice",
            "--mode",
            "auto",
            "--add-node",
            "edge,edge",
            "--prefer",
            "edge",
        ],
        true,
    );
    assert!(note.contains("dynamic default") && note.contains("manual"));
    assert_eq!(policy().allowed_nodes, ["edge", "main"]);
    assert_eq!(policy().mode, NodeSelectionMode::Auto);
    cli(
        &[
            "policy",
            "alice",
            "--remove-node",
            "edge",
            "--prefer",
            "edge",
        ],
        false,
    );
    assert!(cli(&["policy", "alice", "--remove-node", "edge"], true).contains("cleared"));
    assert_eq!(policy().preferred_node, None);
    cli(&["policy", "alice", "--mode", "pinned"], true);
    cli(&["policy", "alice", "--add-node", "edge"], false);
    cli(&["policy", "alice", "--remove-node", "main"], false);
    cli(
        &["policy", "alice", "--mode", "manual", "--add-node", "edge"],
        true,
    );
    assert!(cli(&["policy", "alice", "--nodes", "all"], true).contains("not explicit"));
    assert!(policy().allowed_nodes.is_empty());
    cli(
        &[
            "policy", "bob", "--mode", "pinned", "--nodes", "edge", "--prefer", "edge",
        ],
        true,
    );
    cli(
        &["policy", "alice", "--mode", "pinned", "--prefer", "main"],
        true,
    );
    let mut expanded = s.clone();
    let mut extra = s.nodes["edge"].clone();
    extra.host = "extra.example.org".into();
    extra.tls = Default::default();
    extra.ssh_target = None;
    extra.access = Some(NodeAccessMode::Default);
    expanded.nodes.insert("extra".into(), extra);
    fs::write(&path, serde_yaml_ng::to_string(&expanded).unwrap()).unwrap();
    rusqlite::Connection::open(&s.database_path)
        .unwrap()
        .execute(
            "UPDATE accounts SET node_policy=? WHERE username='alice'",
            [r#"{"mode":"pinned","allowed_nodes":[],"preferred_node":"main"}"#],
        )
        .unwrap();
    cli(
        &["policy", "alice", "--mode", "manual", "--add-node", "edge"],
        true,
    );
    assert_eq!(policy().allowed_nodes, ["edge", "main"]);
    db.create_account("snellonly", &[Protocol::Snell]).unwrap();
    cli(&["policy", "snellonly", "--nodes", "edge"], false);
    server.abort();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn real_check_cas_and_tls_fingerprint_recovery() {
    use std::os::unix::fs::PermissionsExt;
    let Some(binary) = find_sing_box_binary() else {
        assert_ne!(env::var("SBM_REQUIRE_SING_BOX").as_deref(), Ok("1"));
        return;
    };
    let (dir, mut s) = fixture();
    let root = dir.join("vps");
    fs::create_dir(&root).unwrap();
    let (cert, key) = generate_ephemeral_tls(&binary, &root);
    let node = s.nodes.get_mut("edge").unwrap();
    let live_cert = root.join("fullchain.pem");
    std::os::unix::fs::symlink(&cert, &live_cert).unwrap();
    node.tls.certificate_path = Some(live_cert.display().to_string());
    node.tls.key_path = Some(key.display().to_string());
    node.snell_port = Some(18446);
    let cfg = s.to_edge_runtime_config("edge").unwrap();
    let runtime = root.join("config/inventory/runtime.yaml");
    let pending = root.join("deployments/.edge-cutover");
    let generation = root.join("deployments/dep-000001");
    let package = root.join("releases/rel-0123456789ab/server");
    for d in [runtime.parent().unwrap(), &pending, &generation, &package] {
        fs::create_dir_all(d).unwrap()
    }
    std::os::unix::fs::symlink(&binary, package.join("sing-box")).unwrap();
    fs::write(pending.join("target"), "dep-000001").unwrap();
    fs::write(generation.join("meta.json"),r#"{"generation_id":"dep-000001","sequence":1,"role":"edge","node_id":"edge","release_dir_name":"rel-0123456789ab","upstream_version":"1.14.3","deployed_at":"2026-01-01T00:00:00Z"}"#).unwrap();
    fs::write(
        generation.join("runtime.yaml"),
        serde_yaml_ng::to_string(&cfg).unwrap(),
    )
    .unwrap();
    fs::write(&runtime, serde_yaml_ng::to_string(&cfg).unwrap()).unwrap();
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let mut p = AccountNodePolicy::default();
    p.allowed_nodes.push("edge".into());
    db.create_account_with_policy("alice", &[Protocol::Trojan], false, None, Some((&s, p)))
        .unwrap();
    let export = || WireNodeRoster::export(&s, "edge").unwrap();
    let systemctl = root.join("systemctl");
    fs::write(
        &systemctl,
        r#"#!/bin/sh
set -eu
case "$1" in
is-active) test -e instance ;;
is-enabled) exit 1 ;;
show) cat instance ;;
restart) if test -f fail; then exit 1; fi; echo "$$" > instance ;;
stop) rm -f instance ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&systemctl, fs::Permissions::from_mode(0o755)).unwrap();
    let invoke = |cmd: &str, push: Option<Push>, ok: bool, allow_drift: bool| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sbm"));
        c.current_dir(&root)
            .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
            .arg("--config")
            .arg(&runtime)
            .arg(cmd)
            .arg("--sysroot")
            .arg(&root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if allow_drift {
            c.arg("--allow-spec-drift");
        }
        if cmd == "_apply-edge" {
            c.arg("--package-dir").arg(&package);
        }
        let mut child = c.spawn().unwrap();
        if let Some(push) = push {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(&push).unwrap())
                .unwrap()
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.success(),
            ok,
            "{cmd}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };
    let call = |cmd, push, ok| invoke(cmd, push, ok, false);
    let push = |revision| {
        let mut roster = export();
        Push {
            expected_revision: revision,
            force: false,
            authorization_generation: roster.authorization_generation.take(),
            roster,
        }
    };
    let receipt = root.join("var/lib/sbm-reconcile/status.json");
    let status = || serde_json::from_slice::<EdgeStatus>(&fs::read(&receipt).unwrap()).unwrap();
    let config = root.join("usr/local/etc/sing-box/config.json");
    for args in [
        &["tls", "ensure", "--local", "--no-sync"][..],
        &["tls", "status", "--local", "--json"][..],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_sbm"))
            .current_dir(&root)
            .arg("--config")
            .arg(&runtime)
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    assert!(!root.join("node-sync.trigger").exists());
    call("_reconcile-edge-tls", None, true);
    let denied = invoke("_apply-edge", None, false, true);
    assert!(String::from_utf8_lossy(&denied.stderr).contains("only for a staged rollback"));
    let applied = call("_apply-edge", Some(push(0)), true);
    let receipt_json = |out: std::process::Output| {
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    assert_eq!(receipt_json(applied)["outcome"], "restarted");
    assert!(!pending.exists());
    let denied = invoke("_apply-edge", None, false, true);
    assert!(
        String::from_utf8_lossy(&denied.stderr).contains("rollback requires staged generation")
    );
    assert_eq!(
        fs::read_link(root.join("releases/current")).unwrap(),
        Path::new("rel-0123456789ab")
    );
    assert_eq!(status().revision, 1);
    assert_eq!(
        fs::metadata(&receipt).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(
        fs::metadata(receipt.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    assert_eq!(
        fs::metadata(&config).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let rendered = fs::read_to_string(&config).unwrap();
    assert!(
        !rendered.contains("snell")
            && !rendered.contains("connection_api")
            && rendered.contains("u.")
    );
    let stale = push(1);
    let before = status();
    db.set_account_enabled("alice", false).unwrap();
    assert_ne!(before.roster_digest, export().roster_digest);
    fs::write(root.join("fail"), "").unwrap();
    let failed = call("_sync-edge", Some(push(1)), false);
    assert!(String::from_utf8_lossy(&failed.stderr).contains("old access may still be valid"));
    assert_eq!(fs::read_to_string(&config).unwrap(), rendered);
    assert_eq!(status().roster_digest, before.roster_digest);
    assert_eq!(status().revision, before.revision);
    fs::remove_file(root.join("fail")).unwrap();
    call("_sync-edge", Some(push(1)), true);
    assert_eq!(status().revision, 2);
    assert!(
        String::from_utf8_lossy(&call("_sync-edge", Some(stale), false).stderr)
            .contains("EDGE_REVISION_CONFLICT")
    );
    assert_eq!(
        receipt_json(call("_sync-edge", Some(push(2)), true))["outcome"],
        "unchanged"
    );
    assert_eq!(status().revision, 2);
    // Both operators observe revision 2. Revoke Alice before the enable push arrives.
    let absent = fs::read_to_string(&config).unwrap();
    assert!(!absent.contains("u.1"));
    let instance = fs::read(root.join("instance")).unwrap();
    let fence_path = receipt.with_file_name("edge-fence.json");
    let fence = || {
        serde_json::from_slice::<sbm::edge::EdgeAuthorizationFence>(&fs::read(&fence_path).unwrap())
            .unwrap()
    };
    assert_eq!(
        fence().applied_generation,
        db.authorization_generation().unwrap()
    );
    db.set_account_enabled("alice", true).unwrap();
    let delayed = push(2);
    assert!(serde_json::to_string(&delayed).unwrap().contains("u.1"));
    db.set_account_enabled("alice", false).unwrap();
    let fresh = push(2);
    let fresh_gen = fresh.authorization_generation.unwrap();
    assert!(fresh_gen > delayed.authorization_generation.unwrap());
    assert_eq!(fresh.roster.roster_digest, status().roster_digest);
    let reply = receipt_json(call("_sync-edge", Some(fresh), true));
    assert_eq!(reply["outcome"], "unchanged");
    assert_eq!(reply["applied_generation"], fresh_gen);
    assert_eq!(fence().applied_generation, fresh_gen);
    assert_eq!(
        fs::metadata(&fence_path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let state: EdgeState = serde_json::from_slice(&call("_edge-state", None, true).stdout).unwrap();
    assert!(state.supports_generation_fence);
    assert_eq!(state.applied_generation, Some(fresh_gen));
    assert_eq!(state.revision(), 2);
    let denied = call("_sync-edge", Some(delayed), false);
    assert!(String::from_utf8_lossy(&denied.stderr).contains("EDGE_STALE_GENERATION"));
    assert_eq!(fs::read_to_string(&config).unwrap(), absent);
    assert_eq!(fs::read(root.join("instance")).unwrap(), instance);
    assert_eq!(status().format_version, 1);
    assert_eq!(status().revision, 2);
    assert!(!fs::read_to_string(&receipt).unwrap().contains("generation"));

    // Unversioned push (authorization_generation: None) cannot bypass an active fence.
    let mut unversioned = push(2);
    unversioned.authorization_generation = None;
    unversioned.roster.authorization_generation = None;
    let denied_unversioned = call("_sync-edge", Some(unversioned), false);
    assert!(String::from_utf8_lossy(&denied_unversioned.stderr).contains("EDGE_STALE_GENERATION"));
    // Forced stale push is also rejected before mutating config.json.
    let mut forced_stale = push(2);
    forced_stale.force = true;
    forced_stale.authorization_generation = Some(fresh_gen - 1);
    forced_stale.roster.authorization_generation = None;
    let denied_forced = call("_sync-edge", Some(forced_stale), false);
    assert!(String::from_utf8_lossy(&denied_forced.stderr).contains("EDGE_STALE_GENERATION"));
    // Generation 0 is rejected as invalid.
    let mut zero_gen = push(2);
    zero_gen.authorization_generation = Some(0);
    zero_gen.roster.authorization_generation = None;
    call("_sync-edge", Some(zero_gen), false);

    let mut mismatch = push(2);
    mismatch.roster.authorization_generation = Some(fresh_gen + 1);
    call("_sync-edge", Some(mismatch), false);
    let saved = fs::read(&fence_path).unwrap();
    fs::write(&fence_path, "{").unwrap();
    call("_edge-state", None, false);
    call("_sync-edge", Some(push(2)), false);
    fs::write(&fence_path, saved).unwrap();

    // After a no-op unchanged sync (revision still 2), a concurrent stale push taken at
    // revision 2 must fail CAS once a real roster change commits revision 3.
    let stale_after_noop = push(2);
    db.set_account_enabled("alice", true).unwrap();
    assert_eq!(
        receipt_json(call("_sync-edge", Some(push(2)), true))["outcome"],
        "restarted"
    );
    assert_eq!(status().revision, 3);
    assert!(
        String::from_utf8_lossy(&call("_sync-edge", Some(stale_after_noop), false).stderr)
            .contains("EDGE_REVISION_CONFLICT")
    );
    db.set_account_enabled("alice", false).unwrap();
    assert_eq!(
        receipt_json(call("_sync-edge", Some(push(3)), true))["outcome"],
        "restarted"
    );
    assert_eq!(status().revision, 4);
    assert!(!fs::read_to_string(&config).unwrap().contains("u.1"));
    let mut state: EdgeState =
        serde_json::from_slice(&call("_edge-state", None, true).stdout).unwrap();
    assert_eq!(state.current_generation.as_deref(), Some("dep-000001"));
    assert!(sbm::edge::remote::compare(&export().summary(), &state).is_empty());
    state.live_config_sha256 = None;
    state.sing_box_invocation_id = None;
    let reasons = sbm::edge::remote::compare(&export().summary(), &state);
    assert!(reasons.contains(&"execution_digest") && reasons.contains(&"InvocationID"));
    state.runtime_node_spec_digest.clear();
    assert!(sbm::edge::remote::compare(&export().summary(), &state).contains(&"node_spec_digest"));
    let old = status().cert_pem_sha256;
    fs::OpenOptions::new()
        .append(true)
        .open(&cert)
        .unwrap()
        .write_all(b"\n")
        .unwrap();
    fs::write(root.join("fail"), "").unwrap();
    call("_reconcile-edge-tls", None, false);
    assert_eq!(status().cert_pem_sha256, old);
    fs::remove_file(root.join("fail")).unwrap();
    call("_reconcile-edge-tls", None, true);
    assert_ne!(status().cert_pem_sha256, old);
    assert_eq!(status().revision, 5);
    db.rotate_node_secrets("edge", &[sbm::store::NodeSecretKind::Hysteria2Obfs])
        .unwrap();
    assert!(sbm::edge::remote::compare(&export().summary(), &state).contains(&"roster_digest"));
    assert_eq!(
        receipt_json(call("_sync-edge", Some(push(5)), true))["outcome"],
        "restarted"
    );
    assert_eq!(status().revision, 6);

    // Stage a second generation, then restore the first against the newer live spec.
    let mut newer = s.clone();
    newer.nodes.get_mut("edge").unwrap().trojan_port += 100;
    let newer_cfg = newer.to_edge_runtime_config("edge").unwrap();
    let latest = |revision| Push {
        authorization_generation: None,
        expected_revision: revision,
        force: true,
        roster: WireNodeRoster::export(&newer, "edge").unwrap(),
    };
    let second = root.join("deployments/dep-000002");
    fs::create_dir(&second).unwrap();
    fs::create_dir(&pending).unwrap();
    fs::write(pending.join("target"), "dep-000002").unwrap();
    fs::write(second.join("meta.json"),r#"{"generation_id":"dep-000002","sequence":2,"role":"edge","node_id":"edge","previous_generation":"dep-000001","release_dir_name":"rel-0123456789ab","upstream_version":"1.14.3","deployed_at":"2026-01-02T00:00:00Z"}"#).unwrap();
    let yaml = serde_yaml_ng::to_string(&newer_cfg).unwrap();
    fs::write(second.join("runtime.yaml"), &yaml).unwrap();
    fs::write(&runtime, yaml).unwrap();
    db.set_account_enabled("alice", true).unwrap();
    call("_apply-edge", Some(latest(6)), true);
    assert!(fs::read_to_string(&config).unwrap().contains("u.1"));
    db.set_account_enabled("alice", false).unwrap();
    fs::create_dir(&pending).unwrap();
    fs::write(pending.join("target"), "dep-000001").unwrap();
    fs::write(pending.join("rollback"), "dep-000002").unwrap();
    fs::copy(generation.join("runtime.yaml"), &runtime).unwrap();
    invoke("_apply-edge", Some(latest(7)), true, true);
    assert_eq!(status().revision, 8);
    assert_eq!(status().node_spec_digest, cfg.node_spec_digest());
    assert_eq!(
        fs::read_link(root.join("deployments/previous")).unwrap(),
        Path::new("dep-000002")
    );
    let rolled: EdgeState =
        serde_json::from_slice(&call("_edge-state", None, true).stdout).unwrap();
    assert_eq!(rolled.current_generation.as_deref(), Some("dep-000001"));
    assert_eq!(
        sbm::edge::remote::compare(&latest(8).roster.summary(), &rolled),
        ["node_spec_digest"]
    );
    assert!(!fs::read_to_string(&config).unwrap().contains("u.1"));
    let checked = Command::new(&binary)
        .args(["check", "-c"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    call("_sync-edge", Some(latest(8)), false);
    fs::write(&config, "{}").unwrap();
    call("_reconcile-edge-tls", None, false);
    fs::remove_file(root.join("instance")).unwrap();
    call("_reconcile-edge-tls", None, true);
    assert!(!root.join("instance").exists());
    for path in [
        "var/lib/sing-box-manager/sbm.db",
        "var/lib/sing-box-manager/telemetry.db",
        "etc/systemd/system/sbm.service",
        "etc/systemd/system/sbm-sync.path",
        "etc/systemd/system/sbm-sync.timer",
    ] {
        assert!(!root.join(path).exists())
    }
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn shared_usage_enforces_scheme_a_authorization_provider_and_local_portal_meter() {
    let (dir, mut s) = fixture();
    let mut hidden = s.nodes["edge"].clone();
    hidden.name = "Hidden Node".into();
    hidden.host = "hidden.example.org".into();
    hidden.ssh_target = Some("hidden-alias".into());
    s.nodes.insert("hidden".into(), hidden);

    let now = Utc::now().timestamp();
    let total = 1000u64 << 30;
    let shared_cap = 900u64 << 30;
    let mut db = Store::open(&s.database_path).unwrap();
    for (id, used, observed_at, next_reset) in [
        // Portal: inside privileged reserve (950 / 1000 GiB) -> clamped to 900 / 900 for ordinary.
        ("main", 950 << 30, now - 60, now + 86_400 * 10),
        // Edge: healthy green tier (450 / 900 GiB = 50.0% for ordinary).
        ("edge", 450 << 30, now - 60, now + 86_400 * 15),
        // Hidden: unauthorized node must never appear.
        ("hidden", 100 << 30, now - 60, now + 86_400 * 20),
    ] {
        let mut obs = quota_policy::provider_fixture(&mut s, id);
        obs.used_bytes = used;
        obs.plan_total_bytes = total;
        obs.observed_at_unix = observed_at;
        obs.next_reset_unix = next_reset;
        db.upsert_provider_observation(&obs).unwrap();
    }
    db.ensure_all_nodes_secrets(&s).unwrap();

    let alice = db.create_account("alice", &[Protocol::Trojan]).unwrap();
    let bob = db.create_account("bob", &[Protocol::Trojan]).unwrap();
    db.set_account_privilege("bob", true).unwrap();
    for user in ["alice", "bob"] {
        db.set_account_node_policy(
            user,
            &AccountNodePolicy {
                mode: NodeSelectionMode::Manual,
                allowed_nodes: vec!["main".into(), "edge".into()],
                preferred_node: Some("main".into()),
            },
        )
        .unwrap();
    }

    let (port, server) = wal_server(&s).await;
    let alice_url = format!("/sub/{}/", alice.subscription_token.expose_secret());
    let bob_url = format!("/sub/{}/", bob.subscription_token.expose_secret());

    let alice_quota = subscriber_quota(port, &alice_url).await;
    let alice_ids: Vec<_> = alice_quota
        .shared_usage
        .iter()
        .map(|u| u.node_id.as_str())
        .collect();
    assert_eq!(alice_ids, vec!["edge", "main"]);
    let alice_edge = &alice_quota.shared_usage[0];
    let alice_main = &alice_quota.shared_usage[1];
    assert_eq!(
        (alice_edge.used_bytes, alice_edge.limit_bytes),
        (450 << 30, shared_cap)
    );
    assert_eq!(
        (alice_main.used_bytes, alice_main.limit_bytes),
        (shared_cap, shared_cap)
    );

    let bob_quota = subscriber_quota(port, &bob_url).await;
    let bob_main = bob_quota
        .shared_usage
        .iter()
        .find(|u| u.node_id == "main")
        .unwrap();
    assert_eq!(
        (bob_main.used_bytes, bob_main.limit_bytes),
        (950 << 30, total)
    );

    let (code, _, html) = http_request(port, "GET", &alice_url, &[]).await;
    assert_eq!(code, 200);
    assert!(html.contains(r#"<details id="nodes" open><summary>可用节点</summary>"#));
    assert!(html.contains(r#"<p class="nodes-caption">共享用量</p>"#));
    assert!(html.contains("<span>剩余 450 GiB</span><small>已用 50.0%</small>"));
    assert!(html.contains("<span>剩余 0 B</span><small>已用 100.0%</small>"));
    assert!(html.contains("重置日 "));
    assert!(html.contains(r#"fill="var(--success)""#));
    assert!(html.contains(r#"fill="var(--danger)""#));
    assert!(!html.contains("Hidden Node"));

    // Expired provider cycle is omitted instead of displaying stale past-cycle percentages.
    let mut expired = quota_policy::provider_fixture(&mut s, "edge");
    expired.used_bytes = 890 << 30;
    expired.plan_total_bytes = total;
    expired.observed_at_unix = now - 7200;
    expired.next_reset_unix = now - 60;
    expired.observation_generation += 1;
    db.upsert_provider_observation(&expired).unwrap();
    let after_expiry = subscriber_quota(port, &alice_url).await;
    assert_eq!(
        after_expiry
            .shared_usage
            .iter()
            .map(|u| u.node_id.as_str())
            .collect::<Vec<_>>(),
        vec!["main"]
    );
    server.abort();

    // Non-provider Portal node with plan_total (even without privileged_reserve) serves local-meter shared usage.
    s.nodes.get_mut("main").unwrap().provider = None;
    s.nodes.get_mut("main").unwrap().protection_source = None;
    s.nodes.get_mut("main").unwrap().privileged_reserve = None;
    s.nodes.get_mut("main").unwrap().billing_multiplier = 1.0;
    s.nodes.get_mut("main").unwrap().plan_total_bytes = Some(100 << 30);
    s.traffic_stats.enabled = true;
    let now_dt = Utc::now();
    let mut tdb =
        TelemetryStore::open(&sbm::telemetry::telemetry_db_path(&s.database_path)).unwrap();
    let today = sbm::time::local_date(now_dt, &s.traffic_stats.timezone).unwrap();
    tdb.apply_usage_deltas(
        &[UsageRowDelta {
            node_id: "main".into(),
            usage_date: today,
            account_id: alice.id,
            protocol: "trojan".into(),
            upload_bytes: 20 << 30,
            download_bytes: 55 << 30,
        }],
        &now_dt.to_rfc3339(),
    )
    .unwrap();
    tdb.record_collector_health("main", now_dt, true).unwrap();
    drop(tdb);
    let (port, server) = wal_server(&s).await;
    let local_quota = subscriber_quota(port, &alice_url).await;
    let local_main = local_quota
        .shared_usage
        .iter()
        .find(|u| u.node_id == "main")
        .unwrap();
    assert_eq!(local_main.used_bytes, 75 << 30);
    assert_eq!(local_main.limit_bytes, 100 << 30);
    assert!(!local_main.stale);
    let (code, _, html) = http_request(port, "GET", &alice_url, &[]).await;
    assert_eq!(code, 200);
    assert!(html.contains("<span>剩余 25.0 GiB</span><small>已用 75.0%</small>"));
    assert!(html.contains(r#"fill="var(--warn)""#));
    server.abort();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}
