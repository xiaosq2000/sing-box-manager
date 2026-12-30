use super::*;
use sbm::{
    quota::{MonthlyQuota, OverrideMode},
    reconcile::{
        EffectiveRoster, Execution, ObservationState::*, ReconcileStatus, VerificationLevel,
        current_cycle,
    },
    sync::export_roster_json,
};
pub(super) fn fixture() -> (PathBuf, ServerSettings) {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "sbm-quota-{}-{seq}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let settings = test_settings(&dir);
    (dir, settings)
}

pub(super) fn provider_fixture(
    s: &mut ServerSettings,
    id: &str,
) -> sbm::quota::ProviderObservation {
    let node = s.nodes.get_mut(id).unwrap();
    node.protection_source = Some(sbm::config::ProtectionSource::Provider);
    node.privileged_reserve = Some("10%".parse().unwrap());
    node.plan_total_bytes = Some(100);
    let now = Utc::now().timestamp();
    sbm::quota::ProviderObservation {
        node_id: id.into(),
        used_bytes: 90,
        plan_total_bytes: 100,
        next_reset_unix: now + 86400,
        provider_suspended: None,
        observed_at_unix: now,
        observation_generation: 1,
    }
}

fn publish(s: &ServerSettings, v: EffectiveRoster) {
    ReconcileStatus {
        identity: v.identity,
        decision: v.decision,
        execution: Execution {
            execution_digest: "fixture".into(),
            verification_level: VerificationLevel::VerifiedRestarted,
            service_instance: Some("instance".into()),
            verified_at: Some(Utc::now().to_rfc3339()),
        },
        observation: v.observation,
    }
    .publish(&s.reconcile_status_path)
    .unwrap();
}
#[cfg(unix)]
#[test]
fn portal_report_tracks_generation_receipt_and_live_tls() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (dir, mut s) = fixture();
    let runtime = dir.join("config/inventory/runtime.yaml");
    let generation = dir.join("deployments/dep-000003");
    fs::create_dir_all(runtime.parent().unwrap()).unwrap();
    fs::create_dir_all(&generation).unwrap();
    symlink("dep-000003", dir.join("deployments/current")).unwrap();
    let ctl = dir.join("systemctl");
    fs::write(
        &ctl,
        "#!/bin/sh\nif [ \"$1\" = show ]; then echo instance; fi\n",
    )
    .unwrap();
    fs::set_permissions(ctl, fs::Permissions::from_mode(0o755)).unwrap();
    let state = dir.join("state");
    fs::create_dir(&state).unwrap();
    s.database_path = state.join("sbm.db");
    s.portal.https.mode = sbm::config::HttpsMode::Manual;
    let cert = dir.join("cert.pem");
    symlink("archive.pem", &cert).unwrap();
    let pem = rcgen::generate_simple_self_signed(vec![s.portal.host.clone()])
        .unwrap()
        .cert
        .pem();
    fs::write(&cert, pem).unwrap();
    s.nodes.get_mut("main").unwrap().tls.certificate_path = Some(cert.display().to_string());
    s.portal.https.cert_path = Some(cert.display().to_string());
    s.portal.https.key_path = Some(dir.join("key.pem").display().to_string());
    fs::write(&runtime, serde_yaml_ng::to_string(&s).unwrap()).unwrap();
    fs::copy(&runtime, generation.join("runtime.yaml")).unwrap();
    fs::write(&s.server_config_path, "{}").unwrap();
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    publish(&s, EffectiveRoster::load(&s, &db).unwrap());
    let mut receipt = ReconcileStatus::read(&s.reconcile_status_path).unwrap();
    let digest = sbm::reconcile::read_public_cert_pem_digest(&cert).unwrap();
    receipt.execution.execution_digest = sbm::reconcile::execution_digest("{}", digest.as_deref());
    receipt.publish(&s.reconcile_status_path).unwrap();
    let report = || {
        let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
            .env_clear()
            .env("PATH", &dir)
            .env("HOME", &dir)
            .current_dir(&dir)
            .arg("--config")
            .arg(&runtime)
            .arg("_portal-state")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let row = report();
    assert_eq!(row["generation"], "dep-000003");
    assert_eq!(row["database_identity"], receipt.identity.database_identity);
    assert_eq!(row["execution_digest"], receipt.execution.execution_digest);
    assert_eq!(row["status"], "in_sync", "{row}");
    assert!(row["tls_days_remaining"].as_i64().unwrap() > 0);
    fs::remove_file(cert).unwrap();
    let row = report();
    assert_eq!(
        row["reasons"],
        serde_json::json!(["execution_digest", "tls"])
    );
    assert!(row["tls_days_remaining"].is_null());
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn locked_sync_reloads_runtime_and_rejects_generation_drift() {
    let (dir, mut s) = fixture();
    s.sing_box_binary = "/bin/true".into();
    let runtime = dir.join("config/inventory/runtime.yaml");
    let deployed = dir.join("deployments/current/runtime.yaml");
    for path in [&runtime, &deployed] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
    }
    let mut updated = s.clone();
    updated.nodes.get_mut("main").unwrap().trojan_port = 18449;
    fs::write(&runtime, serde_yaml_ng::to_string(&updated).unwrap()).unwrap();
    fs::write(&deployed, serde_yaml_ng::to_string(&s).unwrap()).unwrap();
    let sync = || {
        sbm::sync::sync_node_from_settings(
            &s,
            Some(&runtime),
            &SyncOptions {
                output_path: &s.server_config_path,
                sing_box_binary: &s.sing_box_binary,
                systemd_service: &s.sing_box_service,
                dry_run: false,
                reload_service: false,
                force: false,
                reconcile: false,
            },
        )
    };
    assert!(sync().unwrap_err().contains("generation"));
    assert!(!s.database_path.exists() && !s.server_config_path.exists());
    fs::copy(&runtime, &deployed).unwrap();
    let rendered: serde_json::Value = serde_json::from_str(&sync().unwrap()).unwrap();
    assert_eq!(rendered["inbounds"][0]["listen_port"], 18449);
    assert!(!s.reconcile_status_path.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn roster_exports_only_service_owned_certificate_digests() {
    use sbm::config::HttpsMode;
    let (dir, mut s) = fixture();
    let state = dir.join("state");
    fs::create_dir(&state).unwrap();
    s.database_path = state.join("sbm.db");
    Store::open(&s.database_path)
        .unwrap()
        .ensure_all_nodes_secrets(&s)
        .unwrap();
    for (mode, parent, exported) in [
        (HttpsMode::Manual, &dir, false),
        (HttpsMode::Manual, &state, true),
        (HttpsMode::Acme, &dir, true),
    ] {
        let path = parent.join("cert.pem");
        fs::write(&path, b"fixture").unwrap();
        s.portal.https.mode = mode;
        s.nodes.get_mut("main").unwrap().tls.certificate_path = Some(path.display().to_string());
        let wire: serde_json::Value =
            serde_json::from_str(&export_roster_json(&s, false, true).unwrap()).unwrap();
        let expected = if exported {
            sbm::reconcile::read_public_cert_pem_digest(&path).unwrap()
        } else {
            None
        };
        assert_eq!(wire["cert_pem_sha256"].as_str(), expected.as_deref());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn observation_matrix_re_evaluates_current_intent_without_crossing_identity_boundaries() {
    let (dir, mut s) = fixture();
    s.nodes.get_mut("main").unwrap().plan_total_bytes = Some(100);
    s.nodes.get_mut("main").unwrap().privileged_reserve = Some("10B".parse().unwrap());
    assert!(export_roster_json(&s, false, true).is_err());
    assert!(!s.database_path.exists());
    let mut db = Store::open(&s.database_path).unwrap();
    let alice = db
        .create_account_with_options(
            "alice",
            &[Protocol::Trojan],
            false,
            Some(MonthlyQuota::new(60).unwrap()),
        )
        .unwrap();
    let bob = db.create_account("bob", &[Protocol::Trojan]).unwrap();
    assert!(export_roster_json(&s, false, true).is_err());
    assert!(db.get_node_secrets("main").unwrap().is_none());
    db.ensure_all_nodes_secrets(&s).unwrap();
    let load = |db: &Store| EffectiveRoster::load(&s, db).unwrap();
    assert_eq!(load(&db).observation.state, Uninitialized);
    let tpath = telemetry_db_path(&s.database_path);
    let now = Utc::now();
    let add = |t: &mut TelemetryStore, id, bytes| {
        t.apply_usage_deltas(
            &[UsageRowDelta {
                node_id: "main".into(),
                usage_date: local_date(now, &s.traffic_stats.timezone).unwrap(),
                account_id: id,
                protocol: "trojan".into(),
                upload_bytes: bytes,
                download_bytes: 0,
            }],
            &now.to_rfc3339(),
        )
        .unwrap()
    };
    let mut t = TelemetryStore::open(&tpath).unwrap();
    assert_eq!(load(&db).observation.state, Healthy);
    add(&mut t, alice.id, 32);
    add(&mut t, bob.id, 14);
    assert_eq!(load(&db).observation.state, CollectorUnhealthy);
    for (connected, age, state) in [
        (false, 0, CollectorUnhealthy),
        (true, 181, CollectorUnhealthy),
        (true, 0, Healthy),
    ] {
        t.record_collector_health("main", now - chrono::Duration::seconds(age), connected)
            .unwrap();
        assert_eq!(load(&db).observation.state, state);
    }
    let view = load(&db);
    assert!(view.decision.automatic_protection && view.decision.zero_privileged_warning);
    assert_eq!(view.decision.personal_exceeded_ids, [alice.id]);
    assert_eq!(
        view.observation.last_known_account_billed_bytes,
        BTreeMap::from([(alice.id, 64)])
    );
    publish(&s, view);
    let wire: serde_json::Value =
        serde_json::from_str(&export_roster_json(&s, false, true).unwrap()).unwrap();
    assert_eq!(wire["warnings"].as_array().unwrap().len(), 1);
    assert_eq!(wire["roster"]["trojan"][0]["enabled"], false);
    drop(t);
    fs::rename(&tpath, dir.join("previous.db")).unwrap();
    assert_eq!(load(&db).observation.state, MissingAfterInitialized);
    fs::create_dir(&tpath).unwrap();
    assert_eq!(load(&db).observation.state, Unreadable);
    let cycle = current_cycle(&s, now).unwrap();
    db.set_node_quota_override(&cycle, OverrideMode::Allow)
        .unwrap();
    assert_eq!(load(&db).decision.suspended_account_ids, [alice.id]);
    db.set_account_quota("alice", Some(MonthlyQuota::new(65).unwrap()))
        .unwrap();
    assert!(load(&db).decision.suspended_account_ids.is_empty());
    db.clear_node_quota_override("main", Some(&cycle)).unwrap();
    db.set_account_privilege("alice", true).unwrap();
    assert_eq!(load(&db).decision.suspended_account_ids, [bob.id]);
    fs::remove_dir(&tpath).unwrap();
    let mut t = TelemetryStore::open(&tpath).unwrap();
    add(&mut t, bob.id, 60);
    let view = load(&db);
    assert_eq!(view.observation.state, Regressed);
    assert_eq!(view.observation.last_known_node_billed_bytes, Some(120));
    assert_eq!(
        view.observation.last_known_account_billed_bytes[&alice.id],
        64
    );
    drop(t);
    fs::rename(tpath, dir.join("new.db")).unwrap();
    let receipt = ReconcileStatus::read(&s.reconcile_status_path).unwrap();
    for field in 0..3 {
        let mut r = receipt.clone();
        match field {
            0 => r.identity.database_identity.push('x'),
            1 => r.identity.node_id.push('x'),
            _ => r.identity.cycle_identity.timezone.push('x'),
        };
        r.publish(&s.reconcile_status_path).unwrap();
        let v = load(&db);
        assert_eq!(v.observation.state, Uninitialized);
        assert!(v.decision.suspended_account_ids.is_empty());
    }
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn portal_provider_protection_without_local_statistics() {
    let (dir, mut s) = fixture();
    s.traffic_stats.enabled = false;
    let obs = provider_fixture(&mut s, "main");
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let alice = db.create_account("alice", &[Protocol::Trojan]).unwrap();
    db.upsert_provider_observation(&obs).unwrap();
    let roster = EffectiveRoster::load(&s, &db).unwrap();
    assert!(roster.quota_configured && roster.decision.automatic_protection);
    assert_eq!(roster.decision.suspended_account_ids, [alice.id]);
    publish(&s, roster);
    let (port, server) = wal_server(&s).await;
    let url = format!("/sub/{}/", alice.subscription_token.expose_secret());
    let (code, _, html) = http_request(port, "GET", &url, &[]).await;
    assert_eq!(code, 200);
    let reset = sbm::time::local_date(
        chrono::DateTime::from_timestamp(obs.next_reset_unix, 0).unwrap(),
        &s.traffic_stats.timezone,
    )
    .unwrap();
    assert!(html.contains(&format!(
        "Main Node 当前处于流量保护期，预计于 {reset} 恢复"
    )));
    let (code, _, body) = http_request(port, "GET", &format!("{url}quota"), &[]).await;
    assert_eq!(code, 200);
    let quota: sbm_model::QuotaStatus = serde_json::from_str(&body).unwrap();
    assert_eq!(quota.nodes[0].reset_at_unix, Some(obs.next_reset_unix));
    assert_eq!(
        http_request(port, "GET", &format!("{url}usage"), &[])
            .await
            .0,
        404
    );
    server.abort();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn portal_local_personal_meter_and_provider_reserve_are_independent() {
    use chrono::Datelike;
    let (dir, mut s) = fixture();
    let today = sbm::time::local_date(Utc::now(), &s.traffic_stats.timezone).unwrap();
    // Keep the local billing reset 10–25 days out so `now + 1d` stays before it on month-end days.
    s.nodes.get_mut("main").unwrap().billing_day = Some(if today.day() <= 15 { 25 } else { 10 });
    let mut obs = provider_fixture(&mut s, "main");
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let alice = db
        .create_account_with_options(
            "alice",
            &[Protocol::Trojan],
            false,
            Some(MonthlyQuota::new(100).unwrap()),
        )
        .unwrap();
    let bob = db.create_account("bob", &[Protocol::Trojan]).unwrap();
    let now = Utc::now();
    let cycle = current_cycle(&s, now).unwrap();
    let mut t = TelemetryStore::open(&telemetry_db_path(&s.database_path)).unwrap();
    t.apply_usage_deltas(
        &[UsageRowDelta {
            node_id: "main".into(),
            usage_date: cycle.cycle_start,
            account_id: alice.id,
            protocol: "trojan".into(),
            upload_bytes: 50,
            download_bytes: 0,
        }],
        &now.to_rfc3339(),
    )
    .unwrap();
    t.record_collector_health("main", now, true).unwrap();
    let load = |db: &Store| EffectiveRoster::load(&s, db).unwrap().decision;
    assert_eq!(load(&db).suspended_account_ids, [alice.id]);
    // Local billed bytes = 100. Provider bytes = 89, not 89 × local multiplier.
    obs.used_bytes = 89;
    db.upsert_provider_observation(&obs).unwrap();
    let d = load(&db);
    assert!(!d.node_protected);
    assert_eq!(d.personal_exceeded_ids, [alice.id]);
    assert_eq!(d.suspended_account_ids, [alice.id]);
    obs.used_bytes = 90;
    obs.observation_generation += 1;
    db.upsert_provider_observation(&obs).unwrap();
    assert_eq!(load(&db).suspended_account_ids, [alice.id, bob.id]);
    let (port, server) = wal_server(&s).await;
    let url = format!("/sub/{}/usage", bob.subscription_token.expose_secret());
    let status = || async {
        let (code, _, body) = http_request(port, "GET", &url, &[]).await;
        assert_eq!(code, 200);
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["quota_protected_nodes"][0]
            .clone()
    };
    let protected = status().await;
    assert_eq!(protected["node_blocked"], true);
    assert_eq!(protected["node_protected"], true);
    let reset = sbm::time::local_date(
        chrono::DateTime::from_timestamp(obs.next_reset_unix, 0).unwrap(),
        &s.traffic_stats.timezone,
    )
    .unwrap();
    assert_eq!(protected["resume_date"], reset.to_string());
    assert_eq!(protected["reset_at_unix"], obs.next_reset_unix);
    let alice_url = format!("/sub/{}/quota", alice.subscription_token.expose_secret());
    let both = || async {
        let (code, _, body) = http_request(port, "GET", &alice_url, &[]).await;
        assert_eq!(code, 200);
        let mut status: sbm_model::QuotaStatus = serde_json::from_str(&body).unwrap();
        let n = status.nodes.remove(0);
        assert!(n.personal_exceeded && n.node_blocked);
        n
    };
    assert_eq!(both().await.reset_at_unix, None);
    obs.next_reset_unix += 40 * 86400;
    obs.observation_generation += 1;
    db.upsert_provider_observation(&obs).unwrap();
    assert_eq!(both().await.reset_at_unix, Some(obs.next_reset_unix));
    db.set_account_privilege("bob", true).unwrap();
    let exempt = status().await;
    assert_eq!(exempt["privileged_exempt"], true);
    assert!(exempt.get("node_blocked").is_none());

    // Uninitialized provider reserve reports Degraded/Unknown for non-privileged user,
    // while a privileged user with personal quota + healthy local telemetry stays Healthy/Allowed
    // even when provider observation is expired.
    let (dir2, mut s2) = fixture();
    let mut expired_obs = provider_fixture(&mut s2, "main");
    let mut db2 = Store::open(&s2.database_path).unwrap();
    db2.ensure_all_nodes_secrets(&s2).unwrap();
    let regular = db2.create_account("regular", &[Protocol::Trojan]).unwrap();
    let priv_user = db2
        .create_account_with_options(
            "priv",
            &[Protocol::Trojan],
            true,
            Some(MonthlyQuota::new(1000).unwrap()),
        )
        .unwrap();
    let now2 = Utc::now();
    let cycle2 = current_cycle(&s2, now2).unwrap();
    let mut t2 = TelemetryStore::open(&telemetry_db_path(&s2.database_path)).unwrap();
    t2.apply_usage_deltas(
        &[UsageRowDelta {
            node_id: "main".into(),
            usage_date: cycle2.cycle_start,
            account_id: priv_user.id,
            protocol: "trojan".into(),
            upload_bytes: 10,
            download_bytes: 0,
        }],
        &now2.to_rfc3339(),
    )
    .unwrap();
    t2.record_collector_health("main", now2, true).unwrap();
    publish(&s2, EffectiveRoster::load(&s2, &db2).unwrap());
    let (port2, server2) = wal_server(&s2).await;
    // Before any provider observation exists, an unprotected node does not emit scary
    // subscriber notices for regular or privileged users.
    let (code, _, body) = http_request(
        port2,
        "GET",
        &format!("/sub/{}/usage", regular.subscription_token.expose_secret()),
        &[],
    )
    .await;
    assert_eq!(code, 200);
    let reg_usage: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        reg_usage["quota_protected_nodes"].is_null()
            || reg_usage["quota_protected_nodes"]
                .as_array()
                .is_some_and(Vec::is_empty),
        "unprotected node without provider observation should not emit a subscriber protection notice: {reg_usage}"
    );
    let (code, _, reg_html) = http_request(
        port2,
        "GET",
        &format!("/sub/{}/", regular.subscription_token.expose_secret()),
        &[],
    )
    .await;
    assert_eq!(code, 200);
    assert!(!reg_html.contains(r#"<aside class="notice""#));
    // Insert expired provider observation; privileged user with healthy local telemetry stays clean.
    expired_obs.next_reset_unix = expired_obs.observed_at_unix - 1;
    db2.upsert_provider_observation(&expired_obs).unwrap();
    publish(&s2, EffectiveRoster::load(&s2, &db2).unwrap());
    let (code, _, body) = http_request(
        port2,
        "GET",
        &format!(
            "/sub/{}/usage",
            priv_user.subscription_token.expose_secret()
        ),
        &[],
    )
    .await;
    assert_eq!(code, 200);
    let priv_usage: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        priv_usage["quota_protected_nodes"].is_null()
            || priv_usage["quota_protected_nodes"]
                .as_array()
                .is_some_and(Vec::is_empty),
        "privileged user with healthy personal telemetry should not get spurious provider degradation: {priv_usage}"
    );
    server2.abort();
    drop((db2, t2));
    fs::remove_dir_all(dir2).unwrap();

    server.abort();
    drop((db, t));
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn usage_scopes_personal_bytes_and_reports_evidence_independently() {
    let (dir, mut s) = fixture();
    let mut other = s.portal_node().clone();
    other.host = "other.example.com".into();
    other.access = Some(sbm::config::NodeAccessMode::Explicit);
    other.billing_multiplier = 1.0;
    s.nodes.insert("other".into(), other);
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let a = db
        .create_account_with_options(
            "alice",
            &[Protocol::Trojan],
            false,
            Some(MonthlyQuota::new(5).unwrap()),
        )
        .unwrap();
    db.set_account_node_policy(
        "alice",
        &AccountNodePolicy {
            mode: NodeSelectionMode::Manual,
            allowed_nodes: vec!["main".into(), "other".into()],
            preferred_node: None,
        },
    )
    .unwrap();
    let url = format!("/sub/{}/usage", a.subscription_token.expose_secret());
    let now = Utc::now();
    let cycle = current_cycle(&s, now).unwrap();
    let path = telemetry_db_path(&s.database_path);
    let mut t = TelemetryStore::open(&path).unwrap();
    t.apply_usage_deltas(
        &["main", "other"].map(|id| UsageRowDelta {
            node_id: id.into(),
            usage_date: cycle.cycle_start,
            account_id: a.id,
            protocol: "trojan".into(),
            upload_bytes: 4,
            download_bytes: 0,
        }),
        &now.to_rfc3339(),
    )
    .unwrap();
    t.record_collector_health("main", now, false).unwrap();
    let (port, server) = wal_server(&s).await;
    let usage = || async {
        let (code, _, body) = http_request(port, "GET", &url, &[]).await;
        assert_eq!(code, 200);
        serde_json::from_str::<serde_json::Value>(&body).unwrap()
    };
    let first = usage().await;
    assert_eq!(first["billed_bytes"], 12);
    assert_eq!(
        first["account_quota"],
        serde_json::json!({"node_id":"main","limit_bytes":5,"billed_bytes":8,"resume_date":cycle.cycle_end.succ_opt().unwrap().to_string()})
    );
    assert_eq!(first["quota_protected_nodes"][0]["enforcement"], "unknown");
    publish(&s, EffectiveRoster::load(&s, &db).unwrap());
    let verified = usage().await;
    let n = &verified["quota_protected_nodes"][0];
    assert_eq!(n["decision"], "suspended");
    assert_eq!(n["personal_exceeded"], true);
    assert_eq!(n["enforcement"], "verified");
    assert_eq!(n["observation"], "degraded");
    db.set_account_quota("alice", Some(MonthlyQuota::new(20).unwrap()))
        .unwrap();
    let recovering = usage().await;
    let n = &recovering["quota_protected_nodes"][0];
    assert_eq!(n["decision"], "allowed");
    assert_eq!(n["enforcement"], "pending");
    assert_eq!(n["recovering"], true);
    db.set_account_node_policy(
        "alice",
        &AccountNodePolicy {
            mode: NodeSelectionMode::Pinned,
            allowed_nodes: vec!["other".into()],
            preferred_node: Some("other".into()),
        },
    )
    .unwrap();
    assert_eq!(http_request(port, "GET", &url, &[]).await.0, 404);
    server.abort();
    drop(t);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn privileged_personal_suspension_uses_last_known_bytes_when_telemetry_falls_back() {
    let (dir, s) = fixture();
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let a = db
        .create_account_with_options(
            "alice",
            &[Protocol::Trojan],
            true,
            Some(MonthlyQuota::new(5).unwrap()),
        )
        .unwrap();
    let now = Utc::now();
    let cycle = current_cycle(&s, now).unwrap();
    db.set_node_quota_override(&cycle, OverrideMode::Protect)
        .unwrap();
    let path = telemetry_db_path(&s.database_path);
    let record = |upload_bytes| {
        let mut t = TelemetryStore::open(&path).unwrap();
        t.apply_usage_deltas(
            &[UsageRowDelta {
                node_id: "main".into(),
                usage_date: cycle.cycle_start,
                account_id: a.id,
                protocol: "trojan".into(),
                upload_bytes,
                download_bytes: 0,
            }],
            &now.to_rfc3339(),
        )
        .unwrap();
        t.record_collector_health("main", now, true).unwrap();
    };
    record(4);
    publish(&s, EffectiveRoster::load(&s, &db).unwrap());
    fs::rename(&path, dir.join("previous.db")).unwrap();
    let url = format!("/sub/{}/", a.subscription_token.expose_secret());
    for expected in [MissingAfterInitialized, Regressed] {
        if expected == Regressed {
            record(1);
        }
        let observation = EffectiveRoster::load(&s, &db).unwrap().observation;
        assert_eq!(observation.state, expected);
        let billed = observation.last_known_account_billed_bytes[&a.id];
        assert_eq!(billed, 8);
        let (port, server) = wal_server(&s).await;
        let (code, _, body) = http_request(port, "GET", &format!("{url}usage"), &[]).await;
        assert_eq!(code, 200);
        let usage: sbm_model::Usage = serde_json::from_str(&body).unwrap();
        assert_eq!(usage.account_quota.unwrap().billed_bytes, billed);
        let n = &usage.quota_protected_nodes[0];
        assert_eq!(n.decision, sbm_model::QuotaDecision::Suspended);
        assert_eq!(n.enforcement, sbm_model::QuotaEnforcement::Verified);
        assert!(n.node_protected && !n.node_blocked && n.personal_exceeded && !n.privileged_exempt);
        let (code, _, html) = http_request(port, "GET", &url, &[]).await;
        assert_eq!(code, 200);
        assert!(html.contains("当前账户本月 Main Node 流量配额已达上限"));
        assert!(!html.contains("流量保护期"));
        assert!(html.contains("个人配额\u{3000}8 B / 5 B · 160.0%</span>"));
        assert!(html.contains(r#"aria-label="个人配额使用率 160.0%""#));
        assert!(html.contains("width=\"600.00\""));
        server.abort();
    }
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn portal_preserves_both_causes_privilege_and_scope_during_telemetry_loss() {
    let (dir, mut s) = fixture();
    let mut other = s.portal_node().clone();
    other.host = "other.example.com".into();
    other.access = Some(sbm::config::NodeAccessMode::Explicit);
    s.nodes.insert("other".into(), other);
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let alice = db
        .create_account_with_options(
            "alice",
            &[Protocol::Trojan],
            false,
            Some(MonthlyQuota::new(5).unwrap()),
        )
        .unwrap();
    let now = Utc::now();
    let cycle = current_cycle(&s, now).unwrap();
    db.set_node_quota_override(&cycle, OverrideMode::Protect)
        .unwrap();
    let path = telemetry_db_path(&s.database_path);
    let mut t = TelemetryStore::open(&path).unwrap();
    t.apply_usage_deltas(
        &[UsageRowDelta {
            node_id: "main".into(),
            usage_date: cycle.cycle_start,
            account_id: alice.id,
            protocol: "trojan".into(),
            upload_bytes: 10,
            download_bytes: 0,
        }],
        &now.to_rfc3339(),
    )
    .unwrap();
    t.record_collector_health("main", now, true).unwrap();
    drop(t);
    publish(&s, EffectiveRoster::load(&s, &db).unwrap());
    fs::rename(&path, dir.join("unavailable.db")).unwrap();
    let url = format!("/sub/{}/", alice.subscription_token.expose_secret());
    let (port, server) = wal_server(&s).await;
    let html = || async {
        let (code, _, html) = http_request(port, "GET", &url, &[]).await;
        assert_eq!(code, 200);
        html
    };
    fs::create_dir(&path).unwrap();
    assert_eq!(
        http_request(port, "GET", &format!("{url}usage"), &[])
            .await
            .0,
        503
    );
    let both = html().await;
    assert!(
        both.contains("Main Node 当前处于流量保护期")
            && both.contains("当前账户本月 Main Node 流量配额已达上限")
            && both.contains("流量统计数据可能有延迟")
    );
    db.set_account_privilege("alice", true).unwrap();
    publish(&s, EffectiveRoster::load(&s, &db).unwrap());
    let personal = html().await;
    assert!(personal.contains("已达上限") && !personal.contains("不受此次限制"));
    db.set_node_quota_override(&cycle, OverrideMode::Allow)
        .unwrap();
    let personal = html().await;
    assert!(personal.contains("已达上限") && !personal.contains("流量保护策略生效中"));
    db.set_node_quota_override(&cycle, OverrideMode::Protect)
        .unwrap();
    db.set_account_quota("alice", None).unwrap();
    publish(&s, EffectiveRoster::load(&s, &db).unwrap());
    assert!(
        html()
            .await
            .contains("Main Node 处于流量保护期，当前账户不受此次限制")
    );
    db.set_account_node_policy(
        "alice",
        &AccountNodePolicy {
            mode: NodeSelectionMode::Pinned,
            allowed_nodes: vec!["other".into()],
            preferred_node: Some("other".into()),
        },
    )
    .unwrap();
    db.set_account_quota("alice", Some(MonthlyQuota::new(5).unwrap()))
        .unwrap();
    let excluded = html().await;
    assert!(!excluded.contains("当前账户本月 Main Node 流量配额已达上限"));
    assert!(!excluded.contains("流量保护期") && !excluded.contains("流量统计数据可能有延迟"));
    server.abort();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn portal_receipts_are_scoped_to_this_accounts_causes() {
    let (dir, mut s) = fixture();
    s.nodes.get_mut("main").unwrap().privileged_reserve = Some("10B".parse().unwrap());
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let alice = db.create_account("alice", &[Protocol::Trojan]).unwrap();
    db.create_account("bob", &[Protocol::Trojan]).unwrap();
    let cycle = current_cycle(&s, Utc::now()).unwrap();
    let url = format!("/sub/{}/", alice.subscription_token.expose_secret());
    let (port, server) = wal_server(&s).await;
    let html = || async {
        let (code, _, body) = http_request(port, "GET", &url, &[]).await;
        assert_eq!(code, 200);
        body
    };
    let mut previous = EffectiveRoster::load(&s, &db).unwrap();
    previous.identity.cycle_identity =
        current_cycle(&s, Utc::now() - chrono::Duration::days(32)).unwrap();
    publish(&s, previous);
    let rollover = html().await;
    assert!(!rollover.contains(r#"<aside class="notice""#));
    assert!(!rollover.contains("流量统计降级") && !rollover.contains("执行回执未知"));
    publish(&s, EffectiveRoster::load(&s, &db).unwrap());
    db.set_account_enabled("bob", false).unwrap();
    assert_eq!(
        EffectiveRoster::load(&s, &db).unwrap().enforcement(),
        "pending"
    );
    let unaffected = html().await;
    assert!(!unaffected.contains(r#"<aside class="notice""#));
    db.set_account_privilege("alice", true).unwrap();
    fs::remove_file(&s.reconcile_status_path).unwrap();
    let exempt = html().await;
    assert!(!exempt.contains(r#"<aside class="notice""#));
    publish(&s, EffectiveRoster::load(&s, &db).unwrap());
    db.set_node_quota_override(&cycle, OverrideMode::Protect)
        .unwrap();
    let pending = html().await;
    assert!(pending.contains("Main Node 处于流量保护期，当前账户不受此次限制"));
    assert!(!pending.contains("流量保护策略生效中") && !pending.contains("流量统计数据可能有延迟"));
    db.set_account_privilege("alice", false).unwrap();
    assert!(html().await.contains("Main Node 流量保护策略生效中"));
    publish(&s, EffectiveRoster::load(&s, &db).unwrap());
    db.set_account_enabled("bob", true).unwrap();
    db.set_account_privilege("bob", true).unwrap();
    assert_eq!(
        EffectiveRoster::load(&s, &db).unwrap().enforcement(),
        "pending"
    );
    let suspended = html().await;
    let date = cycle.cycle_end.succ_opt().unwrap();
    assert!(suspended.contains(&format!("Main Node 当前处于流量保护期，预计于 {date} 恢复")));
    assert!(!suspended.contains("流量保护策略生效中"));
    db.set_node_quota_override(&cycle, OverrideMode::Allow)
        .unwrap();
    let allowed = html().await;
    assert!(allowed.contains("流量限制恢复处理中"));
    assert!(!allowed.contains("流量统计数据可能有延迟"));
    let (code, _, body) = http_request(port, "GET", &format!("{url}usage"), &[]).await;
    assert_eq!(code, 200);
    let usage: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(usage["quota_protected_nodes"][0]["decision"], "allowed");
    server.abort();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn single_provider_portal_defaults_to_observed_cycle_without_local_statistics() {
    let (dir, mut s) = fixture();
    s.traffic_stats.enabled = false;
    let obs = provider_fixture(&mut s, "main");
    let mut db = Store::open(&s.database_path).unwrap();
    db.upsert_provider_observation(&obs).unwrap();
    fs::write(
        dir.join("fixture.yaml"),
        serde_yaml_ng::to_string(&s).unwrap(),
    )
    .unwrap();
    let cli = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
            .current_dir(&dir)
            .env_clear()
            .env("HOME", &dir)
            .args(["--local", "--config", "fixture.yaml", "quota"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let saved: serde_json::Value = serde_json::from_str(&cli(&["allow", "--json"])).unwrap();
    assert_eq!(saved["node_id"], "main");
    assert_eq!(saved["sync_requested"], true);
    assert_eq!(saved["expires_at_unix"], obs.next_reset_unix);
    assert!(s.sync_trigger_path.exists());
    let report: serde_json::Value = serde_json::from_str(&cli(&["status", "--json"])).unwrap();
    assert_eq!(report["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(report["observation"], "disabled");
    assert_eq!(report["observation_health"], "healthy");
    assert_eq!(report["desired"]["automatic_protection"], true);
    assert_eq!(report["desired"]["node_protected"], false);
    assert_eq!(
        report["desired"]["override_expires_at"],
        saved["expires_at"]
    );
    let detail = cli(&["status"]);
    assert!(
        detail.contains("90 B / 100 B") && detail.contains("next_reset"),
        "{detail}"
    );
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn manual_quota_cli_and_portal_when_statistics_are_disabled() {
    let (dir, mut s) = fixture();
    s.traffic_stats.enabled = false;
    s.nodes.get_mut("main").unwrap().ssh_target = Some("example.invalid".into());
    let path = dir.join("runtime.yaml");
    fs::write(&path, serde_yaml_ng::to_string(&s).unwrap()).unwrap();
    let cli = |action: &str| {
        Command::new(env!("CARGO_BIN_EXE_sbm"))
            .env("SBM_LOCAL", "1")
            .arg("--config")
            .arg(&path)
            .args(["quota", action, "--json"])
            .output()
            .unwrap()
    };
    assert!(!cli("status").status.success());
    assert!(!s.database_path.exists());
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    let alice = db.create_account("alice", &[Protocol::Trojan]).unwrap();
    let url = format!("/sub/{}/", alice.subscription_token.expose_secret());
    let (port, server) = wal_server(&s).await;
    let run = |action: &str| {
        let out = cli(action);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    db.set_account_quota("alice", Some(MonthlyQuota::new(5).unwrap()))
        .unwrap();
    let (code, _, body) = http_request(port, "GET", &url, &[]).await;
    assert_eq!(code, 200);
    assert!(!body.contains("流量限制状态同步中") && !body.contains("流量保护策略生效中"));
    assert_eq!(run("protect")["saved"], true);
    assert!(s.sync_trigger_path.is_file());
    assert_eq!(run("status")["enforcement"], "unknown");
    assert!(
        http_request(port, "GET", &url, &[])
            .await
            .2
            .contains("流量限制状态同步中")
    );
    let confirm = || publish(&s, EffectiveRoster::load(&s, &db).unwrap());
    confirm();
    let status = run("status");
    assert_eq!(status["observation"], "disabled");
    assert_eq!(status["enforcement"], "verified");
    assert!(
        http_request(port, "GET", &url, &[])
            .await
            .2
            .contains("Main Node 当前处于流量保护期，预计于")
    );
    assert_eq!(
        http_request(port, "GET", &format!("{url}usage"), &[])
            .await
            .0,
        404
    );
    run("allow");
    assert_eq!(run("status")["enforcement"], "pending");
    assert!(
        http_request(port, "GET", &url, &[])
            .await
            .2
            .contains("恢复处理中")
    );
    run("auto");
    assert!(db.get_node_quota_override("main").unwrap().is_none());
    confirm();
    assert!(
        !http_request(port, "GET", &url, &[])
            .await
            .2
            .contains("流量保护期")
    );
    server.abort();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn portal_provider_combined_with_personal_quota_same_day_and_manual_override_reset_unix() {
    use chrono::TimeZone;
    use sbm_model::QuotaStatus;
    let (dir, mut s) = fixture();
    s.traffic_stats.enabled = true;
    s.traffic_stats.timezone = "UTC".into();
    let mut obs = provider_fixture(&mut s, "main");
    let now = Utc::now();
    let cycle = current_cycle(&s, now).unwrap();
    let personal_resume = cycle.cycle_end.succ_opt().unwrap();
    // Provider resets at 18:00 UTC on the EXACT same calendar date as personal_resume!
    let same_day_reset = Utc
        .from_utc_datetime(&personal_resume.and_hms_opt(18, 0, 0).unwrap())
        .timestamp();
    obs.next_reset_unix = same_day_reset;
    obs.used_bytes = 95; // triggers automatic node protection

    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    db.upsert_provider_observation(&obs).unwrap();
    let alice = db.create_account("alice", &[Protocol::Trojan]).unwrap();
    db.set_account_quota("alice", Some(MonthlyQuota::new(5).unwrap()))
        .unwrap();
    let mut telemetry = TelemetryStore::open(&telemetry_db_path(&s.database_path)).unwrap();
    telemetry
        .apply_usage_deltas(
            &[UsageRowDelta {
                node_id: "main".into(),
                usage_date: cycle.cycle_start,
                account_id: alice.id,
                protocol: "trojan".into(),
                upload_bytes: 10,
                download_bytes: 0,
            }],
            &now.to_rfc3339(),
        )
        .unwrap();
    telemetry
        .record_collector_health("main", now, true)
        .unwrap();
    publish(&s, EffectiveRoster::load(&s, &db).unwrap());

    let (port, server) = wal_server(&s).await;
    let quota_url = format!("/sub/{}/quota", alice.subscription_token.expose_secret());
    let fetch = || async {
        let (code, _, body) = http_request(port, "GET", &quota_url, &[]).await;
        assert_eq!(code, 200);
        serde_json::from_str::<QuotaStatus>(&body).unwrap()
    };

    // Combined Portal provider + personal quota resetting on same calendar day preserves exact reset_at_unix.
    let combined = fetch().await;
    let n = &combined.nodes[0];
    assert!(n.node_blocked && n.personal_exceeded);
    assert_eq!(
        n.resume_date.as_deref(),
        Some(personal_resume.to_string().as_str())
    );
    assert_eq!(n.reset_at_unix, Some(same_day_reset));

    // Manual Protect outlasting both provider reset and personal quota emits override expiry.
    let later = same_day_reset + 10 * 86400;
    db.set_node_quota_override_with_expiry(&cycle, OverrideMode::Protect, Some(later))
        .unwrap();
    let extended = fetch().await;
    assert_eq!(extended.nodes[0].reset_at_unix, Some(later));
    assert_eq!(
        extended.nodes[0].resume_date.as_deref(),
        Some(
            chrono::DateTime::from_timestamp(later, 0)
                .unwrap()
                .date_naive()
                .to_string()
                .as_str()
        )
    );

    // Non-automatic manual Protect expiring earlier than provider reset (no personal quota exceeded)
    // emits the earlier override expiry rather than lingering until provider reset.
    db.set_account_quota("alice", None).unwrap();
    obs.used_bytes = 10;
    obs.observation_generation += 1;
    db.upsert_provider_observation(&obs).unwrap();
    let earlier = now.timestamp() + 3600;
    db.set_node_quota_override_with_expiry(&cycle, OverrideMode::Protect, Some(earlier))
        .unwrap();
    let shortened = fetch().await;
    assert_eq!(shortened.nodes[0].reset_at_unix, Some(earlier));

    server.abort();
    drop(telemetry);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}
