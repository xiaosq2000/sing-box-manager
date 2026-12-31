use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::*;
use crate::deploy::DeploymentGenerationMeta;
use crate::provision::DEFAULT_REMOTE_ROOT;
use crate::ssh::{CmdOutput, CmdRunner};

struct ScriptedRollbackRunner {
    inventory_stdout: String,
    target_schema: i64,
    db_quota: bool,
    legacy: std::sync::atomic::AtomicBool,
    fail_binary_backup: std::sync::atomic::AtomicBool,
    target_manifest_json: String,
    live_runtime_yaml: String,
    snap_runtime_yaml: String,
    calls: Mutex<Vec<String>>,
    stdin_payloads: Mutex<Vec<String>>,
}

impl CmdRunner for ScriptedRollbackRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin_data: Option<&[u8]>,
    ) -> Result<CmdOutput, String> {
        let line = format!("{program} {}", args.join(" "));
        if line.contains("sync --help") {
            return Ok(CmdOutput {
                exit_code: 0,
                stdout: if line.contains("case ") {
                    if self.legacy.load(std::sync::atomic::Ordering::SeqCst) {
                        "legacy"
                    } else {
                        "supported"
                    }
                } else if self.legacy.load(std::sync::atomic::Ordering::SeqCst) {
                    "sync --dry-run"
                } else {
                    "sync --node --reconcile"
                }
                .into(),
                stderr: String::new(),
            });
        }
        self.calls.lock().unwrap().push(line.clone());
        if let Some(bytes) = stdin_data {
            self.stdin_payloads
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(bytes).to_string());
        }

        if line.contains("_runtime-capabilities") {
            return Ok(CmdOutput {
                exit_code: 2,
                ..Default::default()
            });
        }
        if line.contains("sudo ln -LT")
            && self
                .fail_binary_backup
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err("SSH failed before binary backup".into());
        }
        if line.contains("echo PENDING") {
            return Ok(CmdOutput {
                stdout: "CLEAR".into(),
                ..Default::default()
            });
        }
        if line.contains("quota status --json") {
            return Ok(CmdOutput {
                stdout: serde_json::json!({"quota_configured": self.db_quota}).to_string(),
                ..Default::default()
            });
        }
        if line.contains("db status --json") {
            return Ok(CmdOutput {
                stdout: serde_json::json!({
                    "schema_version": self.target_schema,
                    "user_version": crate::store::SCHEMA_VERSION
                })
                .to_string(),
                ..Default::default()
            });
        }
        if line.contains("CURRENT_GEN=%s") {
            return Ok(CmdOutput {
                exit_code: 0,
                stdout: self.inventory_stdout.clone(),
                stderr: String::new(),
            });
        }
        if line.contains("manifest.json") && line.contains("sudo cat") {
            return Ok(CmdOutput {
                exit_code: 0,
                stdout: self.target_manifest_json.clone(),
                stderr: String::new(),
            });
        }
        if line.contains("deployments/dep-") && line.contains("sudo cat") {
            return Ok(CmdOutput {
                exit_code: 0,
                stdout: self.snap_runtime_yaml.clone(),
                stderr: String::new(),
            });
        }
        if line.contains("config/inventory/runtime.yaml") && line.contains("sudo cat") {
            return Ok(CmdOutput {
                exit_code: 0,
                stdout: self.live_runtime_yaml.clone(),
                stderr: String::new(),
            });
        }
        Ok(CmdOutput::default())
    }
}

#[test]
fn capabilities_check_raw_keys_and_reject_invalid_success_responses() {
    struct Probe(&'static str);
    impl CmdRunner for Probe {
        fn run(&self, _: &str, args: &[String], _: Option<&[u8]>) -> Result<CmdOutput, String> {
            if args.join(" ").contains("check --help") && self.0 == "legacy-notes" {
                return Ok(CmdOutput {
                    stdout: "IPs, notes, TLS paths".into(),
                    ..Default::default()
                });
            }
            assert!(args.join(" ").contains("_runtime-capabilities"));
            Ok(CmdOutput {
                exit_code: if matches!(self.0, "" | "legacy-notes") {
                    2
                } else {
                    0
                },
                stdout: self.0.into(),
                ..Default::default()
            })
        }
    }
    let settings =
        ServerSettings::load_existing_remote_yaml_str(&sample_runtime_yaml(47071), "fixture")
            .unwrap();
    let verify = |reply, raw: &str| {
        let session =
            SshSession::with_runner("fixture.example.com", Arc::new(Probe(reply))).unwrap();
        verify_portal_runtime_compatibility(&session, "/bin/sbm", Some(raw), &settings)
    };
    let both = r#"{"schema_version":1,"runtime_fields":["nodes.note","portal.contact"]}"#;
    let contact = r#"{"schema_version":1,"runtime_fields":["portal.contact"]}"#;
    for raw in ["portal: {contact: null}", "portal: {contact: '   '}"] {
        assert!(verify("", raw).unwrap_err().contains("portal.contact"));
        verify(contact, raw).unwrap();
        for bad in [
            "not json",
            r#"[1,["portal.contact"]]"#,
            "{}",
            r#"{"schema_version":2,"runtime_fields":["portal.contact"]}"#,
            r#"{"schema_version":1,"runtime_fields":["portal.contact",1]}"#,
            r#"{"schema_version":1,"runtime_fields":["nodes.note"]}"#,
        ] {
            assert!(verify(bad, raw).is_err());
        }
    }
    let raw = "portal: {contact: null}\nnodes: {main: {note: null}}";
    assert!(verify(contact, raw).unwrap_err().contains("note"));
    verify(both, raw).unwrap();
    assert!(verify("invalid", "nodes: {main: {note: '  '}}").is_err());

    verify("legacy-notes", "nodes: {main: {note: null}}").unwrap();
    let quota = r#"{"schema_version":1,"runtime_fields":["nodes.quota"]}"#;
    let quota_sync = r#"{"schema_version":1,"runtime_fields":["quota_sync.interval"]}"#;
    for key in [
        "billing_day",
        "plan_total",
        "plan_total_bytes",
        "privileged_reserve",
        "protection_source",
    ] {
        let raw = format!("nodes: {{edge: {{{key}: null}}}}");
        for reply in ["", both] {
            assert!(verify(reply, &raw).unwrap_err().contains("nodes.quota"));
        }
        verify(quota, &raw).unwrap();
    }
    // Any raw snapshot containing top-level `quota_sync` (even with default 15m or null)
    // must fail closed on older binaries whose ServerSettings uses deny_unknown_fields.
    for raw in [
        "quota_sync: {interval: 30m}",
        "quota_sync: {interval: 15m}",
        "quota_sync: {}",
    ] {
        for reply in ["", both, quota] {
            assert!(
                verify(reply, raw)
                    .unwrap_err()
                    .contains("quota_sync.interval")
            );
        }
        verify(quota_sync, raw).unwrap();
    }
    let mut custom_sync = settings.clone();
    custom_sync.quota_sync.interval = crate::config::QuotaSyncInterval::parse("30m").unwrap();
    for reply in ["", both, quota, quota_sync] {
        let session =
            SshSession::with_runner("fixture.example.com", Arc::new(Probe(reply))).unwrap();
        let result = verify_portal_runtime_compatibility(&session, "/bin/sbm", None, &custom_sync);
        assert_eq!(result.is_ok(), reply == quota_sync);
    }
    // Default 15m without raw `quota_sync` key requires no capability probe at all.
    let default_sync = settings.clone();
    let session = SshSession::with_runner("fixture.example.com", Arc::new(Probe(""))).unwrap();
    verify_portal_runtime_compatibility(&session, "/bin/sbm", None, &default_sync).unwrap();

    // Tagged YAML mapping keys (`? !custom quota_sync`) must be rejected so they can never
    // bypass raw-key capability checks.
    let tagged = "? !custom quota_sync\n: {interval: 30m}\n";
    assert!(
        verify(quota_sync, tagged)
            .unwrap_err()
            .contains("tagged mapping keys")
    );
    let patched = patch_database_path(
        &format!(
            "{}\nquota_sync:\n  interval: 30m\n",
            sample_runtime_yaml(47071)
        ),
        "/var/lib/sing-box-manager/sbm.db",
    )
    .unwrap();
    assert!(
        verify(quota, &patched)
            .unwrap_err()
            .contains("quota_sync.interval")
    );
    verify(quota_sync, &patched).unwrap();
    let mut normalized = settings.clone();
    normalized.nodes.get_mut("main").unwrap().billing_day = Some(1);
    for reply in ["", both, quota] {
        let session =
            SshSession::with_runner("fixture.example.com", Arc::new(Probe(reply))).unwrap();
        let result = verify_portal_runtime_compatibility(&session, "/bin/sbm", None, &normalized);
        assert_eq!(result.is_ok(), reply == quota);
    }

    // Historical v0.7..v0.15 snapshot with legacy traffic_stats.{billing_day, plan_total_bytes}
    // projects onto target_settings in memory, yet writes zero `nodes.<id>` quota keys on
    // rollback and must succeed against both v0.15 (`both`) and pre-v0.15 (exit 2) binaries.
    let v15_raw = format!(
        "{}traffic_stats:\n  enabled: true\n  timezone: Asia/Shanghai\n  billing_day: 1\n  plan_total_bytes: 1024\n",
        sample_runtime_yaml(47071)
    );
    let v15_settings =
        ServerSettings::load_existing_remote_yaml_str(&v15_raw, "v15-snapshot").unwrap();
    assert!(v15_settings.has_node_quota_fields());
    for reply in ["", both] {
        let session =
            SshSession::with_runner("fixture.example.com", Arc::new(Probe(reply))).unwrap();
        verify_portal_runtime_compatibility(&session, "/bin/sbm", Some(&v15_raw), &v15_settings)
            .unwrap();
    }

    struct TransportFail;
    impl CmdRunner for TransportFail {
        fn run(&self, _: &str, _: &[String], _: Option<&[u8]>) -> Result<CmdOutput, String> {
            Ok(CmdOutput {
                exit_code: 1,
                stderr: "sudo: a password is required".into(),
                ..Default::default()
            })
        }
    }
    let session = SshSession::with_runner("fixture.example.com", Arc::new(TransportFail)).unwrap();
    let err = verify_portal_runtime_compatibility(
        &session,
        "/bin/sbm",
        Some("portal: {contact: null}"),
        &settings,
    )
    .unwrap_err();
    assert!(err.contains("exit 1") && err.contains("password is required"));
    assert!(!err.contains("upgrade sbm or remove portal.contact"));
}

#[test]
fn raw_patch_preserves_historical_fields_without_defaults() {
    let raw = format!(
        "{}database_path: /old/db\nhistorical: {{nested: 42}}\n",
        sample_runtime_yaml(47071)
    );
    let mut expected: serde_yaml_ng::Value = serde_yaml_ng::from_str(&raw).unwrap();
    expected["database_path"] = serde_yaml_ng::Value::String("/new/db".into());
    let actual: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&patch_database_path(&raw, "/new/db").unwrap()).unwrap();
    assert_eq!(expected, actual);
    assert!(actual.get("minimum_sbc_version").is_none());
}
fn sample_runtime_yaml(port: u16) -> String {
    format!(
        "sing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  health_host: 127.0.0.1\n  health_port: {port}\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
    )
}

fn sample_verified_manifest() -> (String, String) {
    use crate::release::{EXECUTABLE_ARCHIVE_MODE, ManifestMember};
    let manifest = ReleaseManifest::build(
        "1.14.3".to_string(),
        vec![
            ManifestMember {
                arcname: SERVER_SBM_FILENAME.to_string(),
                mode: EXECUTABLE_ARCHIVE_MODE,
                sha256: "a".repeat(64),
                size: 100,
                src: "server/sbm".to_string(),
            },
            ManifestMember {
                arcname: "sing-box".to_string(),
                mode: EXECUTABLE_ARCHIVE_MODE,
                sha256: "b".repeat(64),
                size: 200,
                src: "server/sing-box".to_string(),
            },
        ],
        Vec::new(),
        vec!["a".repeat(64), "b".repeat(64)],
    )
    .unwrap();
    let dir_name = format!("{RELEASE_DIR_PREFIX}{}", &manifest.release_id[..12]);
    (dir_name, manifest.to_pretty_json().unwrap())
}

#[test]
fn rollback_handles_config_only_same_release_generations_and_strict_order() {
    // Both dep-000001 and dep-000002 reference the SAME release binary (`same_rel`),
    // proving config-only deployments roll back cleanly!
    let (same_rel, manifest_json) = sample_verified_manifest();
    let meta_2 = DeploymentGenerationMeta {
        role: Default::default(),
        node_id: None,
        generation_id: "dep-000002".to_string(),
        sequence: 2,
        release_dir_name: same_rel.clone(),
        sbm_version: Some("0.3.0".to_string()),
        upstream_version: "1.14.3".to_string(),
        deployed_at: "2026-12-09T12:00:00Z".to_string(),
        previous_generation: Some("dep-000001".to_string()),
    };
    let meta_1 = DeploymentGenerationMeta {
        role: Default::default(),
        node_id: None,
        generation_id: "dep-000001".to_string(),
        sequence: 1,
        release_dir_name: same_rel.clone(),
        sbm_version: Some("0.3.0".to_string()),
        upstream_version: "1.14.3".to_string(),
        deployed_at: "2026-12-08T12:00:00Z".to_string(),
        previous_generation: None,
    };
    let b64_2 = STANDARD.encode(serde_json::to_vec(&meta_2).unwrap());
    let b64_1 = STANDARD.encode(serde_json::to_vec(&meta_1).unwrap());
    let inv_stdout = format!(
        "CURRENT_GEN=dep-000002\n\
             PREVIOUS_GEN=dep-000001\n\
             CURRENT_REL={same_rel}\n\
             GEN\tdep-000002\t1\t{b64_2}\n\
             GEN\tdep-000001\t1\t{b64_1}\n\
             REL\t{same_rel}\t1\t1\t1\n"
    );

    let old_runner = Arc::new(ScriptedRollbackRunner {
        // A v4 binary cannot roll back a migrated v5 database.
        target_schema: 4,
        db_quota: false,
        legacy: Default::default(),
        fail_binary_backup: Default::default(),
        inventory_stdout: inv_stdout.clone(),
        target_manifest_json: manifest_json.clone(),
        live_runtime_yaml: sample_runtime_yaml(47072),
        snap_runtime_yaml: sample_runtime_yaml(47071),
        calls: Mutex::default(),
        stdin_payloads: Mutex::default(),
    });
    let old_session = SshSession::with_runner("vps.example.com", old_runner.clone()).unwrap();
    assert!(
        !list_remote_generations(&old_session, DEFAULT_REMOTE_ROOT)
            .unwrap()
            .generations[1]
            .rollback_ready
    );
    assert!(
        rollback_remote(&old_session, &RollbackOptions::default())
            .unwrap_err()
            .contains("sbm-pre-")
    );
    assert!(
        !old_runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("_backup-db") || c.contains("systemctl") || c.contains("sudo mv"))
    );
    // No database quota and a quota-free target: live node intent alone blocks downgrade.
    let runner = Arc::new(ScriptedRollbackRunner {
        target_schema: crate::store::SCHEMA_VERSION,
        db_quota: false,
        legacy: true.into(),
        fail_binary_backup: false.into(),
        inventory_stdout: inv_stdout.clone(),
        target_manifest_json: manifest_json.clone(),
        live_runtime_yaml: sample_runtime_yaml(47072).replace(
            "  main:\n",
            "  main:\n    protection_source: provider\n    privileged_reserve: 10%\n",
        ),
        snap_runtime_yaml: sample_runtime_yaml(47071),
        calls: Default::default(),
        stdin_payloads: Default::default(),
    });
    let ssh = SshSession::with_runner("rollback", runner).unwrap();
    let err = rollback_remote(&ssh, &RollbackOptions::default()).unwrap_err();
    assert!(err.contains("quota enforcement is configured"), "{err}");

    // A pre-note binary with reconcile support can still restore its own note-less snapshot.
    for target_has_notes in [false, true] {
        let noted =
            |port| sample_runtime_yaml(port).replace("  main:\n", "  main:\n    note: private\n");
        let runner = Arc::new(ScriptedRollbackRunner {
            target_schema: crate::store::SCHEMA_VERSION,
            db_quota: false,
            legacy: false.into(),
            fail_binary_backup: false.into(),
            inventory_stdout: inv_stdout.clone(),
            target_manifest_json: manifest_json.clone(),
            live_runtime_yaml: noted(47072),
            snap_runtime_yaml: if target_has_notes {
                noted(47071)
            } else {
                sample_runtime_yaml(47071)
            },
            calls: Default::default(),
            stdin_payloads: Default::default(),
        });
        let ssh = SshSession::with_runner("rollback", runner.clone()).unwrap();
        let result = rollback_remote(&ssh, &RollbackOptions::default());
        let calls = runner.calls.lock().unwrap();
        assert_eq!(
            calls.iter().any(|c| c.contains("check --help")),
            target_has_notes
        );
        if target_has_notes {
            assert!(result.unwrap_err().contains("nodes.<id>.note"));
            assert!(
                calls
                    .iter()
                    .all(|c| !c.contains("systemctl") && !c.contains("_backup-db"))
            );
        } else {
            result.unwrap();
        }
    }
    for (live, snapshot, access_only, modern) in [
        (true, false, false, false),
        (false, true, false, false),
        (false, false, true, false),
        (true, true, false, true),
    ] {
        let runtime = |port, include| {
            let mut yaml = sample_runtime_yaml(port);
            if include {
                yaml = yaml.replace("portal:\n", "portal:\n  node: main\n");
                yaml.push_str("  edge:\n    access: explicit\n    host: edge.example.org\n    ip: 192.0.2.3\n    tls: {enabled: false}\n");
            }
            yaml
        };
        let legacy = Arc::new(ScriptedRollbackRunner {
            target_schema: crate::store::SCHEMA_VERSION,
            db_quota: false,
            legacy: (!modern).into(),
            fail_binary_backup: false.into(),
            inventory_stdout: inv_stdout.clone(),
            target_manifest_json: manifest_json.clone(),
            live_runtime_yaml: runtime(47072, live),
            snap_runtime_yaml: if access_only {
                sample_runtime_yaml(47071).replace("  main:\n", "  main:\n    access: default\n")
            } else {
                runtime(47071, snapshot)
            },
            calls: Default::default(),
            stdin_payloads: Default::default(),
        });
        let ssh = SshSession::with_runner("rollback", legacy.clone()).unwrap();
        if modern {
            rollback_remote(&ssh, &RollbackOptions::default()).unwrap();
            continue;
        }
        let err = rollback_remote(&ssh, &RollbackOptions::default()).unwrap_err();
        assert!(err.contains("unsafe downgrade"), "{err}");
        assert!(
            legacy
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|c| !c.contains("systemctl") && !c.contains("_backup-db"))
        );
    }
    let runner = Arc::new(ScriptedRollbackRunner {
        target_schema: crate::store::SCHEMA_VERSION,
        db_quota: true,
        legacy: std::sync::atomic::AtomicBool::new(true),
        fail_binary_backup: std::sync::atomic::AtomicBool::new(true),
        inventory_stdout: inv_stdout,
        target_manifest_json: manifest_json,
        live_runtime_yaml: sample_runtime_yaml(47072),
        snap_runtime_yaml: sample_runtime_yaml(47071),
        calls: Mutex::new(Vec::new()),
        stdin_payloads: Mutex::new(Vec::new()),
    });
    let session = SshSession::with_runner("vps.example.com", runner.clone()).unwrap();

    let inv = list_remote_generations(&session, DEFAULT_REMOTE_ROOT).unwrap();
    assert_eq!(inv.current_generation.as_deref(), Some("dep-000002"));
    assert_eq!(inv.previous_generation.as_deref(), Some("dep-000001"));
    assert_eq!(inv.generations.len(), 2);
    assert!(inv.generations[0].active);
    assert!(inv.generations[1].is_previous);

    for dry_run in [true, false] {
        let refused = rollback_remote(
            &session,
            &RollbackOptions {
                dry_run,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(refused.contains("quota enforcement is configured"));
    }
    assert!(
        !runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("_backup-db") || c.contains("systemctl"))
    );
    runner
        .legacy
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let err = rollback_remote(&session, &RollbackOptions::default()).unwrap_err();
    assert!(err.contains("SSH failed before binary backup"));
    {
        let mut calls = runner.calls.lock().unwrap();
        assert!(calls.last().unwrap().contains("sudo ln -LT"));
        assert!(
            calls
                .iter()
                .all(|c| !c.contains("sudo mv") && !c.contains("systemctl"))
        );
        calls.clear();
    }

    let res = rollback_remote(&session, &RollbackOptions::default()).unwrap();
    assert_eq!(res.from_generation.as_deref(), Some("dep-000002"));
    assert_eq!(res.to_generation, "dep-000001");
    assert_eq!(res.to_release, same_rel);

    let payloads = runner.stdin_payloads.lock().unwrap();
    let written_rt = payloads
        .iter()
        .find(|p| p.contains("sing_box_version:"))
        .expect("runtime.yaml payload");
    assert!(written_rt.contains("health_port: 47071"));

    let calls = runner.calls.lock().unwrap();
    assert!(
        calls
            .iter()
            .all(|c| !c.contains("cd '/opt/sing-box-manager' && sudo")
                && !c.contains("server-install.sh"))
    );
    let pos = |needle: &str| {
        calls
            .iter()
            .position(|c| c.contains(needle))
            .unwrap_or_else(|| panic!("expected command containing {needle:?}"))
    };
    let idx_verify = pos("sha256sum -c -");
    let idx_backup = pos("_backup-db");
    let idx_rt = pos(".runtime.yaml.rollback.tmp");
    let idx_sbm = pos("sudo install -o root -g root -m 0755");
    let idx_health = pos("127.0.0.1:47071/health/");
    let idx_apply = pos("_apply-node");
    let idx_flip = pos("ln -sfn 'dep-000001'");

    assert!(idx_verify < idx_backup);
    let backup = pos("sudo ln -LT");
    let drain = pos("sbm-sync.path sbm-sync.timer sbm-sync.service");
    assert!(idx_backup < backup && backup < drain && drain < idx_rt);
    assert!(calls[backup].contains("/sbm.prev."));
    assert!(idx_flip < pos("sudo rm -f '/usr/local/bin/sbm.prev."));
    assert!(idx_backup < idx_rt);
    assert!(idx_rt < idx_sbm);
    assert!(idx_sbm < idx_health);
    assert!(idx_health < idx_apply);
    assert!(idx_apply < idx_flip);
    let sync = pos("enable --now sbm-sync.path");
    assert!(idx_flip < sync && calls[sync].contains("sbm-sync.timer"));
    assert!(!calls[pos("enable --now sbm.service")].contains("sbm-sync"));
}

#[test]
fn parses_generation_and_release_selectors_and_rejects_traversal() {
    assert_eq!(
        parse_rollback_selector("dep-000003").unwrap(),
        RollbackSelector::Generation("dep-000003".to_string())
    );
    assert_eq!(
        parse_rollback_selector("dep-3").unwrap(),
        RollbackSelector::Generation("dep-000003".to_string())
    );
    assert_eq!(
        parse_rollback_selector("3").unwrap(),
        RollbackSelector::Generation("dep-000003".to_string())
    );
    assert_eq!(
        parse_rollback_selector("aaaaaaaaaaaa").unwrap(),
        RollbackSelector::Release("rel-aaaaaaaaaaaa".to_string())
    );
    assert_eq!(
        parse_rollback_selector("rel-aaaaaaaaaaaa").unwrap(),
        RollbackSelector::Release("rel-aaaaaaaaaaaa".to_string())
    );
    assert!(parse_rollback_selector("../escape").is_err());
    assert!(parse_rollback_selector("0").is_err());
}
