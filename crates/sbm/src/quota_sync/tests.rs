use super::*;
use crate::{
    edge::{EdgeReceiptWrite, Push, WireNodeRoster},
    quota::OverrideMode,
    reconcile::{self, Execution, ReconcileStatus, VerificationLevel},
    ssh::{CmdOutput, CmdRunner},
};
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

const EDGE: &str = "lax-b";
const RESET: i64 = 4_102_444_800; // Fixed billing cycle for repeated polls.

struct Fixture {
    dir: PathBuf,
    s: ServerSettings,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sbm-quota-{}",
            crate::config::generate_hex_secret(12).unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let mut s = ServerSettings::load_from_yaml_str(
            r#"
sing_box_version: 1.14.10
portal: {node: main}
traffic_stats: {enabled: false}
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    ssh_target: portal-test
    tls: {enabled: false}
    provider: {type: kiwivm, veid: 123456, api_key_env: MAIN_KEY}
    privileged_reserve: 10%
  lax-b:
    host: edge.example.com
    ip: 198.51.100.2
    ssh_target: edge-test
    access: default
    tls: {enabled: false}
    provider: {type: kiwivm, veid: 234567, api_key_env: EDGE_KEY}
    privileged_reserve: 10%
"#,
            "fixture",
            None,
        )
        .unwrap();
        s.database_path = dir.join("sbm.db");
        s.reconcile_status_path = dir.join("status.json");
        s.sync_trigger_path = dir.join("trigger");
        let mut db = Store::open(&s.database_path).unwrap();
        db.ensure_all_nodes_secrets(&s).unwrap();
        db.create_account("alice", &[sbm_model::Protocol::Trojan])
            .unwrap();
        Self { dir, s }
    }

    fn verify_portal(&self) {
        let db = Store::open_read_only(&self.s.database_path).unwrap();
        let view = EffectiveRoster::load(&self.s, &db).unwrap();
        let status = ReconcileStatus {
            identity: view.identity,
            decision: view.decision,
            observation: view.observation,
            execution: Execution {
                execution_digest: "config".into(),
                service_instance: Some("instance".into()),
                verification_level: VerificationLevel::VerifiedUnchanged,
                verified_at: Some(Utc::now().to_rfc3339()),
            },
        };
        fs::write(
            &self.s.reconcile_status_path,
            serde_json::to_vec(&status).unwrap(),
        )
        .unwrap();
    }

    fn request(&self, id: &str) -> Value {
        json!({"format_version":1,"database_identity":portal_info(&self.s).unwrap().database_identity,
            "node_id":id,"used_bytes":50,"plan_total_bytes":100,"next_reset_unix":RESET,
            "provider_suspended":true,"observation_generation":1})
    }

    fn send(&self, req: &Value) -> ProviderObservationIngestResponse {
        ingest(&self.s, req.to_string().as_bytes()).unwrap()
    }

    fn unconfigure_edge(&mut self) {
        let edge = self.s.nodes.get_mut(EDGE).unwrap();
        edge.provider = None;
        edge.protection_source = None;
        edge.privileged_reserve = None;
    }
}

#[test]
fn ingest_validates_before_mutation() {
    let mut f = Fixture::new();
    f.unconfigure_edge();
    let s = &f.s;
    let before = portal_info(s).unwrap();
    for (key, value) in [
        ("node_id", json!(EDGE)),
        ("node_id", json!("missing")),
        ("format_version", json!(2)),
        ("database_identity", json!("wrong")),
        ("plan_total_bytes", json!(0)),
        ("next_reset_unix", json!(0)),
        ("next_reset_unix", json!(i64::MAX)),
        ("observation_generation", json!(0)),
        ("used_bytes", json!(u64::MAX)),
        ("plan_total_bytes", json!(u64::MAX)),
        ("observed_at_unix", json!(1)),
    ] {
        let mut req = f.request("main");
        req[key] = value;
        assert!(ingest(s, req.to_string().as_bytes()).is_err(), "{key}");
    }
    let mut buf = f.request("main").to_string().into_bytes();
    buf.resize(MAX_PROVIDER_INGEST_BYTES + 1, b' ');
    assert!(matches!(ingest(s,&buf[..]),Err(e) if e.contains("64 KiB")));
    let after = portal_info(s).unwrap();
    assert_eq!(
        before.authorization_generation,
        after.authorization_generation
    );
    assert!(after.observations.is_empty());
    assert!(!s.sync_trigger_path.exists());
    let mut missing = s.clone();
    missing.database_path = f.dir.join("missing.db");
    assert!(ingest(&missing, f.request("main").to_string().as_bytes()).is_err());
    assert!(!missing.database_path.exists());
}

#[test]
fn portal_clock_trigger_and_snapshot_respect_manual_intent() {
    let f = Fixture::new();
    let s = &f.s;
    let before = portal_info(s).unwrap();
    assert_eq!(before.portal_enforcement, "unknown");
    let now = Utc::now().timestamp();
    let edge = f.send(&f.request(EDGE));
    assert!(edge.accepted && !edge.sync_requested && edge.node_protected.is_none());
    assert!(!s.sync_trigger_path.exists());
    let mut req = f.request("main");
    let initial = f.send(&req);
    assert!(initial.sync_requested && !initial.decision_changed);
    assert_eq!(initial.node_protected, Some(false));
    assert!(s.sync_trigger_path.exists());
    fs::remove_file(&s.sync_trigger_path).unwrap();
    f.verify_portal();
    req["observation_generation"] = json!(2);
    let heartbeat = f.send(&req);
    assert!(heartbeat.accepted && !heartbeat.sync_requested && !heartbeat.decision_changed);
    assert!(!f.send(&req).accepted);
    assert!(!s.sync_trigger_path.exists());
    let info = portal_info(s).unwrap();
    let mut db = Store::open_existing_rw(&s.database_path).unwrap();
    assert_eq!(info.database_identity, db.database_identity().unwrap());
    assert_eq!(
        info.authorization_generation,
        before.authorization_generation + 2
    );
    assert_eq!(info.portal_enforcement, "verified");
    assert_eq!(info.observations.len(), 2);
    let obs = &info.observations["main"];
    assert_eq!(obs.provider_suspended, Some(true));
    assert!((now..=Utc::now().timestamp()).contains(&obs.observed_at_unix));
    req["used_bytes"] = json!(99);
    assert!(matches!(ingest(s,req.to_string().as_bytes()),Err(e) if e.contains("conflicting")));
    req["observation_generation"] = json!(3);
    let transition = f.send(&req);
    assert!(transition.decision_changed && transition.sync_requested);
    assert_eq!(transition.node_protected, Some(true));
    assert!(s.sync_trigger_path.exists());
    let cycle = reconcile::current_cycle(s, Utc::now()).unwrap();
    for (generation, mode) in [(4, OverrideMode::Allow), (5, OverrideMode::Protect)] {
        let intent = db
            .set_node_quota_override_with_expiry(&cycle, mode, Some(now + 3600))
            .unwrap();
        req["observation_generation"] = json!(generation);
        assert_eq!(
            f.send(&req).node_protected,
            Some(mode == OverrideMode::Protect)
        );
        assert_eq!(db.get_node_quota_override("main").unwrap(), Some(intent));
    }
    assert!(db.get_account("alice").unwrap().unwrap().enabled);
}

struct MockSsh {
    s: ServerSettings,
    state: Value,
    info_error: Option<&'static str>,
    receipt_result: Option<Result<bool, &'static str>>,
    pushed_generation: Mutex<Option<i64>>,
    calls: Mutex<Vec<String>>,
}

impl MockSsh {
    fn new(s: &ServerSettings) -> Self {
        let d = WireNodeRoster::export(s, EDGE).unwrap().summary();
        let state = json!({
            "role":"edge","node_id":EDGE,"wire_version":1,"supports_generation_fence":true,
            "applied_generation":d.authorization_generation,"current_generation":"current",
            "generation_matches_runtime":true,"runtime_node_spec_digest":d.node_spec_digest,
            "sing_box_active":true,"sing_box_invocation_id":"instance","tls_status":"valid","live_config_sha256":"config",
            "status":{"format_version":1,"role":"edge","node_id":EDGE,"revision":1,
                "database_identity":d.database_identity,"node_spec_digest":d.node_spec_digest,"roster_digest":d.roster_digest,
                "config_sha256":"config","execution_digest":reconcile::execution_digest("config",None),
                "service_instance":"instance","verification_level":"verified_unchanged","verified_at":"now","updated_at":"now"}
        });
        Self {
            s: s.clone(),
            state,
            info_error: None,
            receipt_result: None,
            pushed_generation: Mutex::default(),
            calls: Mutex::default(),
        }
    }

    fn count(&self, suffix: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|cmd| cmd.ends_with(suffix))
            .count()
    }
}

impl CmdRunner for MockSsh {
    fn run(
        &self,
        program: &str,
        args: &[String],
        input: Option<&[u8]>,
    ) -> Result<CmdOutput, String> {
        assert_eq!(program, "ssh");
        assert!(args.iter().any(|a| a == "BatchMode=yes"));
        let cmd = args.last().unwrap();
        self.calls.lock().unwrap().push(cmd.clone());
        let s = &self.s;
        let result = if cmd.contains("identity.json") {
            if args[args.len() - 2] == "portal-test" {
                json!({"format_version":1,"role":"portal","node_id":"main"})
            } else {
                json!({"format_version":1,"role":"edge","node_id":EDGE})
            }
        } else if cmd == INFO {
            if let Some(message) = self.info_error {
                return Ok(CmdOutput {
                    exit_code: 1,
                    stderr: message.into(),
                    ..Default::default()
                });
            }
            json!(portal_info(s)?)
        } else if cmd == INGEST {
            match ingest(s, input.unwrap()) {
                Ok(response) => json!(response),
                Err(stderr) => {
                    return Ok(CmdOutput {
                        exit_code: 1,
                        stderr,
                        ..Default::default()
                    });
                }
            }
        } else if cmd.ends_with("_edge-state") {
            self.state.clone()
        } else if cmd.contains("_export-node") {
            let roster = WireNodeRoster::export(s, EDGE)?;
            if cmd.ends_with("--digest-only") {
                json!(roster.summary())
            } else {
                json!(roster)
            }
        } else if cmd.ends_with("_sync-edge") {
            let push: Push = serde_json::from_slice(input.unwrap()).unwrap();
            assert!(!push.force);
            *self.pushed_generation.lock().unwrap() = push.authorization_generation;
            let changed = self.state["status"]["roster_digest"] != push.roster.roster_digest;
            json!({
                "outcome": if changed {"restarted"} else {"unchanged"},
                "applied_generation": push.authorization_generation,
                "roster_digest": push.roster.roster_digest
            })
        } else if cmd.ends_with("_record-edge-receipt") {
            if let Some(result) = self.receipt_result {
                return Ok(CmdOutput {
                    stdout: json!({"recorded":result?}).to_string(),
                    ..Default::default()
                });
            }
            let write: EdgeReceiptWrite = serde_json::from_slice(input.unwrap()).unwrap();
            let mut db = Store::open_existing_rw(&s.database_path)?;
            assert_eq!(db.database_identity()?, write.database_identity);
            json!({"recorded":db.record_node_enforcement_receipt(&write.receipt)?})
        } else {
            panic!("unexpected command {cmd}")
        };
        Ok(CmdOutput {
            stdout: result.to_string(),
            ..Default::default()
        })
    }
}

fn billing(s: &ServerSettings, filter: Option<&str>) -> Result<BillingReport, String> {
    let now = Utc::now();
    let reset = chrono::DateTime::from_timestamp(RESET, 0).unwrap();
    let nodes = s
        .nodes
        .keys()
        .filter(|id| filter.is_none_or(|f| f == *id))
        .map(|id| {
            json!({
                "node_id":id, "name":id, "provider":"kiwivm", "status":"ok", "used_bytes":50,
                "plan_total_bytes":100, "remaining_bytes":50, "usage_percent":50.0,
                "provider_multiplier":1.0, "next_reset_at":reset.to_rfc3339(),
                "next_reset_unix":reset.timestamp()
            })
        })
        .collect::<Vec<_>>();
    Ok(serde_json::from_value(json!({
        "schema_version":1, "observed_at":now.to_rfc3339(), "timezone":"UTC", "nodes":nodes
    }))
    .unwrap())
}

fn execute(
    f: &Fixture,
    mock: &Arc<MockSsh>,
    dry_run: bool,
    node: Option<&str>,
    query: impl FnOnce(&ServerSettings, Option<&str>) -> Result<BillingReport, String>,
) -> Result<QuotaSyncReport, String> {
    run_with(
        &f.s,
        QuotaSyncOptions {
            node,
            dry_run,
            remote_root: crate::provision::DEFAULT_REMOTE_ROOT,
            lock_path: Some(&f.dir.join("lock")),
            inline_credentials_only: false,
            strip_ssh_auth_sock: false,
        },
        query,
        |host, remove| {
            for key in [
                "MAIN_KEY",
                "SOPS_AGE_KEY",
                "SOPS_AGE_KEY_FILE",
                "SOPS_AGE_KEY_CMD",
            ] {
                assert!(remove.iter().any(|k| k == key));
            }
            assert!(remove.contains(&"SBM_CLIENT_SIGNING_KEY".into()));
            if f.s.nodes[EDGE].provider.is_some() {
                assert!(remove.contains(&"EDGE_KEY".into()))
            }
            SshSession::with_unattended_runner(host, mock.clone())
        },
    )
}

#[test]
fn clean_edge_heartbeat_refreshes_without_export() {
    let f = Fixture::new();
    let mut seed = f.request(EDGE);
    seed["used_bytes"] = json!(49);
    let generation = f.send(&seed).authorization_generation;
    f.verify_portal();
    let mock = Arc::new(MockSsh::new(&f.s));
    let report = execute(&f, &mock, false, Some(EDGE), billing).unwrap();
    report.result().unwrap();
    assert_eq!(report.nodes[0].sync_action, "in_sync");
    assert_eq!(report.nodes[0].ingest_action, "ingested");
    let info = portal_info(&f.s).unwrap();
    assert_eq!(info.receipts[EDGE].verification_level, "verified_unchanged");
    let output = serde_json::to_string(&report).unwrap();
    for secret in [
        "veid",
        "api_key",
        "database_identity",
        "credentials",
        &info.database_identity,
    ] {
        assert!(!output.contains(secret));
    }
    assert_eq!(info.authorization_generation, generation);
    assert_eq!(info.observations[EDGE].used_bytes, 50);
    assert_eq!(info.observations[EDGE].observation_generation, 2);
    assert_eq!(mock.count("--digest-only"), 1);
    assert_eq!(
        mock.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|cmd| cmd.contains("_export-node"))
            .count(),
        1
    );
    assert_eq!(mock.count("_sync-edge"), 0);
    assert_eq!(mock.count("_record-edge-receipt"), 1);
}

#[test]
fn edge_protection_transition_pushes_and_records_restart() {
    let f = Fixture::new();
    let mock = Arc::new(MockSsh::new(&f.s));
    let report = execute(&f, &mock, false, Some(EDGE), |s, filter| {
        let mut report = billing(s, filter)?;
        let NodeBillingOutcome::Ok(m) = &mut report.nodes[0].outcome else {
            panic!()
        };
        m.used_bytes = 99;
        Ok(report)
    })
    .unwrap();
    report.result().unwrap();
    assert_eq!(report.nodes[0].drift_reasons, ["roster_digest"]);
    assert_eq!(report.nodes[0].sync_action, "pushed_restarted");
    assert_eq!(mock.count("_sync-edge"), 1);
    assert_eq!(
        portal_info(&f.s).unwrap().receipts[EDGE].verification_level,
        "verified_restarted"
    );
    assert!(!f.s.sync_trigger_path.exists());
}

#[test]
fn blocking_or_tls_only_drift_never_pushes_or_blocks_portal() {
    let f = Fixture::new();
    for (field, value, action) in [
        (
            "generation_matches_runtime",
            json!(false),
            "drift_unrecoverable",
        ),
        (
            "runtime_node_spec_digest",
            json!("other"),
            "drift_unrecoverable",
        ),
        ("tls_status", json!("expired"), "drift_tls"),
    ] {
        let mut mock = MockSsh::new(&f.s);
        mock.state[field] = value;
        let mock = Arc::new(mock);
        let report = execute(&f, &mock, false, None, billing).unwrap();
        assert!(report.result().is_err());
        assert_eq!(report.nodes[0].sync_action, action);
        assert_eq!(report.nodes[1].ingest_action, "ingested");
        assert_eq!(mock.count("_sync-edge"), 0);
    }
}

#[test]
fn trigger_failure_reports_committed_observation_without_echoing_path() {
    let mut f = Fixture::new();
    let mut req = f.request("main");
    req["used_bytes"] = json!(99);
    f.send(&req);
    f.verify_portal();
    assert_eq!(portal_info(&f.s).unwrap().portal_enforcement, "verified");
    f.s.sync_trigger_path = f.dir.clone(); // A directory cannot be written as a trigger.
    let mock = Arc::new(MockSsh::new(&f.s));
    let report = execute(&f, &mock, false, Some("main"), billing).unwrap();
    assert!(report.result().is_err());
    assert_eq!(report.nodes[0].ingest_action, "ingested");
    assert_eq!(report.nodes[0].sync_action, "error");
    let err = report.nodes[0].error.as_deref().unwrap();
    assert!(err.contains("saved in DB but sync trigger failed"));
    assert!(!err.contains(f.dir.to_str().unwrap()));
    assert_eq!(
        portal_info(&f.s).unwrap().observations["main"].used_bytes,
        50
    );
}

#[test]
fn portal_actions_follow_ingest_even_when_snapshot_is_outdated() {
    let mut f = Fixture::new();
    let snapshot = portal_info(&f.s).unwrap();
    let billing = billing(&f.s, Some("main")).unwrap().nodes.remove(0);
    let poll = |s: &ServerSettings| {
        let portal =
            SshSession::with_unattended_runner("portal-test", Arc::new(MockSsh::new(s))).unwrap();
        process_observation(&portal, &snapshot, billing.clone(), false)
    };
    let first = poll(&f.s);
    assert_eq!(first.sync_action, "triggered_sync");
    assert_eq!(first.ingest_action, "ingested");

    // Replaying the same snapshot sends the same observation generation.
    f.s.sync_trigger_path = f.dir.clone();
    let retry = poll(&f.s);
    assert_eq!(retry.ingest_action, "stale_ignored");
    assert_eq!(retry.sync_action, "error");
    assert_eq!(retry.error.as_deref(), Some(STALE_TRIGGER_FAILED));

    f.verify_portal();
    let recovered = poll(&f.s);
    assert_eq!(recovered.ingest_action, "stale_ignored");
    assert_eq!(recovered.sync_action, "in_sync");
    assert!(recovered.error.is_none());
}

#[test]
fn suspended_vendor_does_not_trigger_protection() {
    let f = Fixture::new();
    f.verify_portal();
    let mock = Arc::new(MockSsh::new(&f.s));
    let report = execute(&f, &mock, false, Some("main"), |s, filter| {
        let mut report = billing(s, filter)?;
        let row = &mut report.nodes[0];
        let NodeBillingOutcome::Ok(mut m) = row.outcome.clone() else {
            panic!()
        };
        m.suspended = Some(true);
        row.outcome = m.into_outcome();
        Ok(report)
    })
    .unwrap();
    report.result().unwrap();
    assert_eq!(report.nodes[0].provider_status, "suspended");
    assert_eq!(report.nodes[0].sync_action, "in_sync");
    assert_eq!(
        portal_info(&f.s).unwrap().observations["main"].provider_suspended,
        Some(true)
    );
    assert!(!f.s.sync_trigger_path.exists());
}

#[test]
fn provider_failure_isolated_and_redacted() {
    let f = Fixture::new();
    f.send(&f.request(EDGE));
    let mock = Arc::new(MockSsh::new(&f.s));
    let report = execute(&f, &mock, false, None, |s, filter| {
        let mut report = billing(s, filter)?;
        report.nodes[1].outcome = NodeBillingOutcome::Error {
            error: "sensitive fixture".into(),
        };
        Ok(report)
    })
    .unwrap();
    assert!(report.result().is_err());
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("sensitive fixture")
    );
    assert_eq!(report.nodes[0].ingest_action, "ingested");
    assert_eq!(report.nodes[0].sync_action, "in_sync");
    assert_eq!(report.nodes[1].provider_status, "error");
    assert_eq!(mock.count(INGEST), 1);
}

#[test]
fn non_provider_filter_repairs_drift_without_changing_billing() {
    let mut f = Fixture::new();
    f.unconfigure_edge();
    assert!(
        provider::query_billing(&f.s, Some(EDGE))
            .unwrap_err()
            .contains("no provider configured")
    );
    let mut mock = MockSsh::new(&f.s);
    mock.state["status"]["roster_digest"] = json!("old");
    mock.state["tls_status"] = json!("expired");
    let mock = Arc::new(mock);
    let report = execute(
        &f,
        &mock,
        false,
        Some(EDGE),
        provider::query_billing_for_sync,
    )
    .unwrap();
    report.result().unwrap();
    assert_eq!(report.nodes[0].provider_status, "unconfigured");
    assert_eq!(report.nodes[0].sync_action, "pushed_restarted");
    assert!(report.nodes[0].drift_reasons.contains(&"tls"));
    assert_eq!(mock.count(INGEST), 0);
}

#[test]
fn missing_fence_requires_initial_push_and_legacy_edge_fails_closed() {
    let f = Fixture::new();
    let mut mock = MockSsh::new(&f.s);
    mock.state["supports_generation_fence"] = json!(true);
    mock.state["applied_generation"] = Value::Null;
    let mock = Arc::new(mock);
    let dry = execute(&f, &mock, true, None, billing).unwrap();
    assert_eq!(dry.nodes[0].drift_reasons, ["missing_fence"]);
    assert_eq!(dry.nodes[0].sync_action, "would_push");
    assert_eq!(dry.nodes[1].sync_action, "would_trigger_sync");
    assert_eq!(
        mock.count(INGEST) + mock.count("_sync-edge") + mock.count("_record-edge-receipt"),
        0
    );
    assert!(!f.dir.join("lock").exists());
    let report = execute(&f, &mock, false, None, billing).unwrap();
    assert_eq!(report.nodes[0].sync_action, "pushed_unchanged");

    // Edge without authorization generation fencing support fails closed without pushing.
    let mut legacy_mock = MockSsh::new(&f.s);
    legacy_mock.state["supports_generation_fence"] = json!(false);
    legacy_mock.state["applied_generation"] = Value::Null;
    let legacy_mock = Arc::new(legacy_mock);
    let legacy_report = execute(&f, &legacy_mock, false, Some(EDGE), billing).unwrap();
    assert_eq!(legacy_report.nodes[0].sync_action, "error");
    assert!(
        legacy_report.nodes[0]
            .error
            .as_deref()
            .unwrap()
            .contains("authorization generation fencing")
    );
    assert_eq!(legacy_mock.count("_sync-edge"), 0);
}

#[test]
fn generation_tracks_protection_transitions_and_rollover() {
    let f = Fixture::new();
    let mut req = f.request(EDGE);
    let initial = f.send(&req).authorization_generation;
    for (generation, used, reset, bumps) in [
        (2, 89, RESET, 0),
        (3, 90, RESET, 1),
        (4, 99, RESET, 1),
        (5, 50, RESET, 2),
        (6, 50, RESET + 3600, 3),
    ] {
        req["observation_generation"] = json!(generation);
        req["used_bytes"] = json!(used);
        req["next_reset_unix"] = json!(reset);
        let response = f.send(&req);
        assert!(response.accepted);
        assert_eq!(response.authorization_generation, initial + bumps);
    }
}

#[test]
fn revoked_then_restored_roster_advances_fence_without_restart() {
    let f = Fixture::new();
    f.send(&f.request(EDGE));
    let mock = Arc::new(MockSsh::new(&f.s));
    let db = Store::open_existing_rw(&f.s.database_path).unwrap();
    for enabled in [false, true] {
        assert!(db.set_account_enabled("alice", enabled).unwrap());
    }
    let current = db.authorization_generation().unwrap();
    for (dry, action) in [(true, "would_push"), (false, "pushed_unchanged")] {
        let report = execute(&f, &mock, dry, Some(EDGE), billing).unwrap();
        report.result().unwrap();
        assert_eq!(report.nodes[0].drift_reasons, ["stale_fence"]);
        assert_eq!(report.nodes[0].sync_action, action);
        assert_eq!(mock.count("_sync-edge"), usize::from(!dry));
    }
    assert_eq!(*mock.pushed_generation.lock().unwrap(), Some(current));
    let receipt = db.get_node_enforcement_receipt(EDGE).unwrap().unwrap();
    assert_eq!(receipt.applied_generation, current);
    assert_eq!(receipt.verification_level, "verified_unchanged");
}

#[test]
fn invalid_edge_generations_fail_closed() {
    let f = Fixture::new();
    let current = f.send(&f.request(EDGE)).authorization_generation;
    for (fenced, applied, message) in [
        (true, 0, "invalid Edge applied_generation"),
        (true, -1, "invalid Edge applied_generation"),
        (
            true,
            current + 1,
            "Edge applied_generation exceeds Portal authorization_generation",
        ),
        (
            false,
            current,
            "Edge binary does not support authorization generation fencing; redeploy Edge",
        ),
    ] {
        let mut mock = MockSsh::new(&f.s);
        mock.state["supports_generation_fence"] = json!(fenced);
        mock.state["applied_generation"] = json!(applied);
        let mock = Arc::new(mock);
        for dry in [true, false] {
            let report = execute(&f, &mock, dry, Some(EDGE), billing).unwrap();
            assert_eq!(report.nodes[0].sync_action, "error");
            assert_eq!(report.nodes[0].error.as_deref(), Some(message));
        }
        assert_eq!(
            mock.count("_sync-edge") + mock.count("_record-edge-receipt"),
            0
        );
    }
}

#[test]
fn dry_portal_without_metrics_cannot_trigger_sync() {
    let f = Fixture::new();
    let mock = Arc::new(MockSsh::new(&f.s));
    for outcome in [
        NodeBillingOutcome::Unconfigured,
        NodeBillingOutcome::Error {
            error: "fixture".into(),
        },
    ] {
        let report = execute(&f, &mock, true, Some("main"), |s, filter| {
            let mut report = billing(s, filter)?;
            report.nodes[0].outcome = outcome;
            Ok(report)
        })
        .unwrap();
        assert_eq!(report.nodes[0].sync_action, "pending_local_reconcile");
        assert_eq!(report.nodes[0].ingest_action, "skipped");
    }
}

#[test]
fn push_preserves_outcome_but_reports_receipt_failure() {
    let f = Fixture::new();
    for (result, message) in [
        (
            Ok(false),
            "Portal rejected stale Edge receipt; retry quota sync",
        ),
        (
            Err("sensitive fixture"),
            "Edge synced but Portal receipt writeback failed; retry quota sync",
        ),
    ] {
        let mut mock = MockSsh::new(&f.s);
        mock.state["applied_generation"] = Value::Null;
        mock.receipt_result = Some(result);
        let report = execute(&f, &Arc::new(mock), false, Some(EDGE), billing).unwrap();
        assert!(report.result().is_err());
        assert_eq!(report.nodes[0].sync_action, "pushed_unchanged");
        assert_eq!(report.nodes[0].error.as_deref(), Some(message));
    }
}

#[test]
fn legacy_portal_or_unmigrated_db_requests_upgrade() {
    let f = Fixture::new();
    for message in [
        "unrecognized subcommand '_quota-sync-portal-info'",
        "v4 database: migrate first",
    ] {
        let mut mock = MockSsh::new(&f.s);
        mock.info_error = Some(message);
        assert_eq!(
            execute(&f, &Arc::new(mock), false, None, billing)
                .err()
                .as_deref(),
            Some(UPGRADE)
        );
    }
}

#[cfg(unix)]
#[test]
fn lock_rejects_symlink_and_restricts_permissions() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let f = Fixture::new();
    let path = f.dir.join("lock");
    fs::write(&path, "").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let link = f.dir.join("link");
    symlink(&path, &link).unwrap();
    assert!(lock(Some(&link)).is_err());
    let file = lock(Some(&path)).unwrap();
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn lock_excludes_writers_but_not_dry_run() {
    let f = Fixture::new();
    let mock = Arc::new(MockSsh::new(&f.s));
    let _guard = lock(Some(&f.dir.join("lock"))).unwrap();
    assert!(
        matches!(execute(&f,&mock,false,None,|_,_|panic!()),Err(e) if e.contains("already running"))
    );
    assert!(
        matches!(execute(&f,&mock,false,Some("unknown"),|_,_|panic!()),Err(e) if e.contains("unknown node"))
    );
    let report = execute(&f, &mock, true, None, billing).unwrap();
    assert!(
        report
            .nodes
            .iter()
            .all(|r| r.ingest_action == "would_ingest")
    );
    assert_eq!(
        mock.count(INGEST) + mock.count("_sync-edge") + mock.count("_record-edge-receipt"),
        0
    );
    assert!(portal_info(&f.s).unwrap().observations.is_empty());
}

#[test]
fn portal_info_and_edge_receipt_follow_configured_freshness_budget() {
    let mut f = Fixture::new();
    let default_info = portal_info(&f.s).unwrap();
    assert_eq!(default_info.freshness_secs, 2700);
    assert_eq!(default_info.effective_freshness_secs().unwrap(), 2700);

    // PortalInfo JSON missing freshness_secs fails closed.
    let missing_freshness_json = json!({
        "format_version": 1,
        "database_identity": default_info.database_identity,
        "portal_node_id": default_info.portal_node_id,
        "authorization_generation": default_info.authorization_generation,
        "portal_enforcement": default_info.portal_enforcement,
        "observations": {},
        "receipts": {},
    })
    .to_string();
    assert!(serde_json::from_str::<PortalInfo>(&missing_freshness_json).is_err());
    let mut invalid = default_info;
    invalid.freshness_secs = 0;
    assert!(invalid.effective_freshness_secs().is_err());
    invalid.freshness_secs = -10;
    assert!(invalid.effective_freshness_secs().is_err());

    // Switching quota_sync.interval to 30m extends PortalInfo and Edge receipt freshness to 90m
    // without mutating roster_digest or authorization_generation.
    let wire_before = WireNodeRoster::export(&f.s, EDGE).unwrap();
    f.s.quota_sync.interval = crate::config::QuotaSyncInterval::parse("30m").unwrap();
    let wire_after = WireNodeRoster::export(&f.s, EDGE).unwrap();
    assert_eq!(wire_before.roster_digest, wire_after.roster_digest);
    assert_eq!(
        wire_before.authorization_generation,
        wire_after.authorization_generation
    );
    let info_30m = portal_info(&f.s).unwrap();
    assert_eq!(info_30m.freshness_secs, 5400);
    assert_eq!(info_30m.effective_freshness_secs().unwrap(), 5400);

    let now = Utc::now();
    let mut db = Store::open(&f.s.database_path).unwrap();
    db.record_node_enforcement_receipt(&NodeEnforcementReceipt {
        node_id: EDGE.into(),
        applied_generation: wire_after.authorization_generation.unwrap(),
        roster_digest: wire_after.roster_digest,
        verification_level: "verified_unchanged".into(),
        verified_at_unix: now.timestamp() - 3600, // 60m old: stale under 45m, fresh under 90m
    })
    .unwrap();
    let fresh_view = reconcile::load_edge_quota_view(&f.s, &db, EDGE, now).unwrap();
    assert_eq!(fresh_view.enforcement, "verified");

    let stale_view =
        reconcile::load_edge_quota_view(&f.s, &db, EDGE, now + chrono::Duration::seconds(1801))
            .unwrap();
    assert_eq!(stale_view.enforcement, "unknown");
}

#[test]
fn run_outcome_classifies_busy_portal_transport_and_node_failures_and_releases_lock() {
    let f = Fixture::new();
    let lock_path = f.dir.join("outcome.lock");
    let opts = QuotaSyncOptions {
        node: None,
        dry_run: false,
        remote_root: crate::provision::DEFAULT_REMOTE_ROOT,
        lock_path: Some(&lock_path),
        inline_credentials_only: false,
        strip_ssh_auth_sock: false,
    };

    // 1. Busy lock yields Skipped(Busy) without invoking billing or SSH.
    let held_guard = lock(Some(&lock_path)).unwrap();
    let busy = run_outcome_with(
        &f.s,
        opts,
        |_, _| panic!("billing must not run when lock is busy"),
        |_, _| panic!("ssh must not run when lock is busy"),
    );
    assert!(matches!(busy, SyncOutcome::Skipped(SkipReason::Busy)));
    drop(held_guard);

    // 2. Portal command failure yields Failed(PortalUnavailable) and releases quota-sync.lock.
    let mut failing_portal = MockSsh::new(&f.s);
    failing_portal.info_error = Some("sudo: permission denied");
    let failing_portal = Arc::new(failing_portal);
    let portal_fail = run_outcome_with(&f.s, opts, billing, |host, _| {
        SshSession::with_unattended_runner(host, failing_portal.clone())
    });
    match portal_fail {
        SyncOutcome::Failed {
            failure, report, ..
        } => {
            assert_eq!(failure.kind, SyncFailureKind::PortalUnavailable);
            assert!(report.is_none());
        }
        other => panic!("expected PortalUnavailable failure, got {other:?}"),
    }
    drop(lock(Some(&lock_path)).expect("lock must be released after PortalUnavailable failure"));

    // 2b. Portal SSH transport failure (exit 255) yields Failed(PortalTransport) and releases lock.
    struct TransportFailRunner {
        inner: Arc<MockSsh>,
    }
    impl CmdRunner for TransportFailRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            input: Option<&[u8]>,
        ) -> Result<CmdOutput, String> {
            if args.last().is_some_and(|cmd| cmd == INFO) {
                return Ok(CmdOutput {
                    exit_code: 255,
                    stdout: String::new(),
                    stderr: "Permission denied (publickey).".into(),
                });
            }
            self.inner.run(program, args, input)
        }
    }
    let transport_fail_runner = Arc::new(TransportFailRunner {
        inner: Arc::new(MockSsh::new(&f.s)),
    });
    let transport_fail = run_outcome_with(&f.s, opts, billing, |host, _| {
        SshSession::with_unattended_runner(host, transport_fail_runner.clone())
    });
    match transport_fail {
        SyncOutcome::Failed {
            failure, report, ..
        } => {
            assert_eq!(failure.kind, SyncFailureKind::PortalTransport);
            assert!(report.is_none());
        }
        other => panic!("expected PortalTransport failure, got {other:?}"),
    }
    drop(lock(Some(&lock_path)).expect("lock must be released after PortalTransport failure"));

    // 3. Billing failure yields Failed(ProviderQuery) and releases quota-sync.lock.
    let mock_ok = Arc::new(MockSsh::new(&f.s));
    let billing_fail = run_outcome_with(
        &f.s,
        opts,
        |_, _| Err("upstream billing timeout".into()),
        |host, _| SshSession::with_unattended_runner(host, mock_ok.clone()),
    );
    match billing_fail {
        SyncOutcome::Failed {
            failure, report, ..
        } => {
            assert_eq!(failure.kind, SyncFailureKind::ProviderQuery);
            assert!(report.is_none());
        }
        other => panic!("expected ProviderQuery failure, got {other:?}"),
    }
    drop(lock(Some(&lock_path)).expect("lock must be released after ProviderBilling failure"));

    // 4. Node sync failure yields Failed(NodeSync) with report and releases quota-sync.lock.
    let node_fail = run_outcome_with(
        &f.s,
        opts,
        |s, filter| {
            let mut report = billing(s, filter)?;
            for row in &mut report.nodes {
                if row.node_id == EDGE {
                    row.outcome = NodeBillingOutcome::Error {
                        error: "simulated provider error".into(),
                    };
                }
            }
            Ok(report)
        },
        |host, _| SshSession::with_unattended_runner(host, mock_ok.clone()),
    );
    match node_fail {
        SyncOutcome::Failed {
            failure, report, ..
        } => {
            assert_eq!(failure.kind, SyncFailureKind::NodeSync);
            assert!(report.is_some());
        }
        other => panic!("expected NodeSync failure, got {other:?}"),
    }
    drop(lock(Some(&lock_path)).expect("lock must be released after NodeSync failure"));

    // 5. Healthy run yields Completed with portal freshness budget and releases lock.
    let completed = run_outcome_with(&f.s, opts, billing, |host, _| {
        SshSession::with_unattended_runner(host, mock_ok.clone())
    });
    match completed {
        SyncOutcome::Completed {
            report,
            portal_freshness_secs,
            freshness_drift,
        } => {
            assert_eq!(portal_freshness_secs, 2700);
            assert!(!freshness_drift);
            assert!(!report.freshness_drift);
            assert!(report.result().is_ok());
        }
        other => panic!("expected Completed, got {other:?}"),
    }
    drop(lock(Some(&lock_path)).expect("lock must be released after Completed"));

    // 6. Initial Portal SSH failure on identity.json (exit 255) is classified as PortalTransport,
    //    NOT PortalIdentity.
    struct InitialSshFailRunner;
    impl CmdRunner for InitialSshFailRunner {
        fn run(&self, _: &str, _: &[String], _: Option<&[u8]>) -> Result<CmdOutput, String> {
            Ok(CmdOutput {
                exit_code: 255,
                stdout: String::new(),
                stderr: "ssh: connect to host portal port 22: Connection timed out".into(),
            })
        }
    }
    let initial_fail = run_outcome_with(&f.s, opts, billing, |host, _| {
        SshSession::with_unattended_runner(host, Arc::new(InitialSshFailRunner))
    });
    match initial_fail {
        SyncOutcome::Failed { failure, .. } => {
            assert_eq!(failure.kind, SyncFailureKind::PortalTransport);
        }
        other => panic!("expected PortalTransport on initial SSH failure, got {other:?}"),
    }

    // 7. Missing inline provider api_key in unattended mode fails fast as Configuration.
    let inline_opts = QuotaSyncOptions {
        inline_credentials_only: true,
        ..opts
    };
    let inline_fail = run_outcome_with(
        &f.s,
        inline_opts,
        |_, _| panic!("billing should not run when inline api_key is missing"),
        |_, _| panic!("ssh should not run when inline api_key is missing"),
    );
    match inline_fail {
        SyncOutcome::Failed { failure, .. } => {
            assert_eq!(failure.kind, SyncFailureKind::Configuration);
            assert!(
                failure.summary.contains("SOPS inline provider api_key"),
                "{}",
                failure.summary
            );
        }
        other => panic!("expected Configuration failure for missing inline key, got {other:?}"),
    }

    // 8. Malformed SSH target or --remote-root never echoes raw endpoint/path in SyncFailure.
    let mut bad_ssh_fixture = Fixture::new();
    bad_ssh_fixture.s.nodes.get_mut("main").unwrap().ssh_target =
        Some("root@198.51.100.77 -p 2222".into());
    let bad_ssh_out = run_outcome_with(&bad_ssh_fixture.s, opts, billing, |host, _| {
        SshSession::with_unattended_runner(host, mock_ok.clone())
    });
    match bad_ssh_out {
        SyncOutcome::Failed { failure, .. } => {
            assert_eq!(failure.kind, SyncFailureKind::Configuration);
            assert!(!failure.summary.contains("198.51.100.77"));
            assert!(!failure.summary.contains("2222"));
        }
        other => panic!("expected sanitized Configuration failure, got {other:?}"),
    }
    let bad_root_out = run_outcome_with(
        &f.s,
        QuotaSyncOptions {
            remote_root: "/secret/bad/path;rm -rf /",
            ..opts
        },
        billing,
        |host, _| SshSession::with_unattended_runner(host, mock_ok.clone()),
    );
    match bad_root_out {
        SyncOutcome::Failed { failure, .. } => {
            assert_eq!(failure.kind, SyncFailureKind::Configuration);
            assert!(!failure.summary.contains("/secret/bad/path"));
        }
        other => panic!("expected sanitized remote_root failure, got {other:?}"),
    }

    // 9. Portal freshness drift (workstation 60m => 180m required vs 45m Portal)
    //    completes non-blockingly and flags freshness_drift, while missing freshness_secs fails closed.
    let mut drift_fixture = Fixture::new();
    drift_fixture.s.quota_sync.interval = crate::config::QuotaSyncInterval::parse("60m").unwrap();
    struct OverridePortalFreshnessRunner {
        inner: Arc<MockSsh>,
        override_freshness: Option<i64>,
    }
    impl CmdRunner for OverridePortalFreshnessRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            input: Option<&[u8]>,
        ) -> Result<CmdOutput, String> {
            let mut out = self.inner.run(program, args, input)?;
            if args.last().is_some_and(|cmd| cmd == INFO) && out.success() {
                let mut val: Value = serde_json::from_str(&out.stdout).unwrap();
                match self.override_freshness {
                    Some(secs) => {
                        val.as_object_mut()
                            .unwrap()
                            .insert("freshness_secs".into(), json!(secs));
                    }
                    None => {
                        val.as_object_mut().unwrap().remove("freshness_secs");
                    }
                }
                out.stdout = val.to_string();
            }
            Ok(out)
        }
    }
    let drift_runner = Arc::new(OverridePortalFreshnessRunner {
        inner: Arc::new(MockSsh::new(&drift_fixture.s)),
        override_freshness: Some(2700),
    });
    let drift_out = run_outcome_with(
        &drift_fixture.s,
        QuotaSyncOptions {
            lock_path: Some(&drift_fixture.dir.join("drift.lock")),
            ..opts
        },
        billing,
        |host, _| SshSession::with_unattended_runner(host, drift_runner.clone()),
    );
    match drift_out {
        SyncOutcome::Completed {
            report,
            portal_freshness_secs,
            freshness_drift,
            ..
        } => {
            assert_eq!(portal_freshness_secs, 2700);
            assert_eq!(report.required_freshness_secs, 10800);
            assert!(freshness_drift);
            assert!(report.freshness_drift);
        }
        other => panic!("expected non-blocking Completed with freshness_drift, got {other:?}"),
    }
    let missing_runner = Arc::new(OverridePortalFreshnessRunner {
        inner: Arc::new(MockSsh::new(&drift_fixture.s)),
        override_freshness: None,
    });
    match run_outcome_with(
        &drift_fixture.s,
        QuotaSyncOptions {
            lock_path: Some(&drift_fixture.dir.join("missing.lock")),
            ..opts
        },
        billing,
        |host, _| SshSession::with_unattended_runner(host, missing_runner.clone()),
    ) {
        SyncOutcome::Failed { failure, .. } => {
            assert_eq!(failure.kind, SyncFailureKind::PortalIncompatible);
        }
        other => panic!("expected PortalIncompatible when freshness_secs omitted, got {other:?}"),
    }
}
