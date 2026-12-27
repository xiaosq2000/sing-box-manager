use super::*;
use crate::{
    config::NodeAccessMode,
    edge::{EdgeState, WireNodeRoster, remote},
    identity::HostIdentity,
    store::Store,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::sync::atomic::{AtomicBool, Ordering};

struct HostPair {
    settings: ServerSettings,
    calls: Mutex<Vec<String>>,
    identity: Mutex<String>,
    manifest: String,
    generations: Mutex<Vec<DeploymentGenerationMeta>>,
    conflict: AtomicBool,
    unreachable: AtomicBool,
    fail: AtomicBool,
    fault: Mutex<&'static str>,
    installed_spec: Mutex<Option<String>>,
}

impl CmdRunner for HostPair {
    fn run(
        &self,
        program: &str,
        args: &[String],
        input: Option<&[u8]>,
    ) -> Result<CmdOutput, String> {
        let line = format!("{program} {}", args.join(" "));
        let portal = args.iter().any(|arg| arg == "portal");
        let mut out = CmdOutput::default();
        let fault = *self.fault.lock().unwrap();
        self.calls.lock().unwrap().push(line.clone());
        if self.unreachable.load(Ordering::SeqCst) && !portal {
            return Err("unreachable".into());
        }
        if line.contains("CURRENT_GEN=%s") {
            let gens = self.generations.lock().unwrap();
            if let Some(active) = gens.last() {
                out.stdout = format!(
                    "CURRENT_GEN={}\nPREVIOUS_GEN={}\nCURRENT_REL={}\nREL\t{}\t1\t1\t1\n",
                    active.generation_id,
                    active.previous_generation.as_deref().unwrap_or_default(),
                    active.release_dir_name,
                    active.release_dir_name
                );
                for meta in gens.iter() {
                    out.stdout.push_str(&format!(
                        "GEN\t{}\t1\t{}\n",
                        meta.generation_id,
                        STANDARD.encode(serde_json::to_vec(meta).unwrap())
                    ));
                }
            }
        } else if line.contains("sudo cat") && line.contains("manifest.json") {
            out.stdout = self.manifest.clone();
        } else if line.contains("sudo cat") && line.contains("dep-000001/runtime.yaml") {
            let mut cfg = self.settings.to_edge_runtime_config("edge").unwrap();
            cfg.node.trojan_port += 100;
            if fault == "snell" {
                cfg.node.snell_port = Some(18449);
            }
            out.stdout = serde_yaml_ng::to_string(&cfg).unwrap();
        } else if line.contains("_apply-edge --help") {
            assert!(line.contains("sudo -n -u sbm "));
            if fault != "legacy" {
                out.stdout = "--allow-spec-drift".into()
            }
        } else if line.contains("cp -aT --remove-destination") {
            assert!(line.contains(r#"test "$(readlink deployments/current || true)" != "$2""#));
            assert!(line.contains(r#"rm -rf -- "deployments/$2""#));
            if line.ends_with("'dep-000002'") {
                assert!(line.contains(r#"if test -z "$3""#));
                *self.installed_spec.lock().unwrap() = None;
            } else {
                self.generations.lock().unwrap().pop().unwrap();
            }
        } else if line.contains("LEGACY_PORTAL") {
            out.stdout = if portal {
                serde_json::to_string(&HostIdentity::new(DeploymentRole::Portal, "main")).unwrap()
            } else {
                self.identity.lock().unwrap().clone()
            };
        } else if line.contains("mktemp /var/lib/sbm-reconcile/identity.json") {
            out.stdout = String::from_utf8(input.unwrap().to_vec()).unwrap();
            *self.identity.lock().unwrap() = out.stdout.clone();
        } else if line.contains("/etc/os-release") {
            out.stdout = "ID=debian".into()
        } else if line.contains("then echo PRESENT") {
            out.stdout = "ABSENT".into()
        } else if line.contains("SUDO_RSYNC") {
            out.stdout = "SUDO_RSYNC".into()
        } else if line.contains("_portal-state") {
            out.stdout = r#"{"node_id":"main","status":"in_sync"}"#.into()
        } else if line.contains("_edge-state") {
            let cfg = self.settings.to_edge_runtime_config("edge").unwrap();
            out.stdout = serde_json::to_string(&EdgeState {
                role: "edge".into(),
                node_id: "edge".into(),
                supports_generation_fence: true,
                applied_generation: None,
                wire_version: if fault == "wire" { 2 } else { 1 },
                current_generation: self
                    .generations
                    .lock()
                    .unwrap()
                    .last()
                    .map(|g| g.generation_id.clone()),
                generation_matches_runtime: true,
                runtime_node_spec_digest: self
                    .installed_spec
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| cfg.node_spec_digest()),
                status: None,
                sing_box_active: false,
                sing_box_invocation_id: None,
                tls_status: "missing".into(),
                tls_days_remaining: None,
                live_cert_pem_sha256: None,
                live_config_sha256: None,
            })
            .unwrap();
        } else if line.contains("_export-node") {
            assert!(portal);
            if fault == "removed" {
                out.exit_code = 1;
                return Ok(out);
            }
            let r = WireNodeRoster::export(&self.settings, "edge").unwrap();
            out.stdout = if line.contains("--digest-only") {
                serde_json::to_string(&r.summary()).unwrap()
            } else {
                serde_json::to_string(&r).unwrap()
            };
        } else if line.contains("_apply-edge") || line.contains("_sync-edge") {
            assert!(!portal);
            assert!(
                line.contains("BatchMode=yes")
                    && line.contains("ForwardAgent=no")
                    && line.contains("-T")
                    && line.contains("sudo -n")
            );
            let push: crate::edge::Push = serde_json::from_slice(input.unwrap()).unwrap();
            if line.contains("--allow-spec-drift") {
                let value: serde_json::Value = serde_json::from_slice(input.unwrap()).unwrap();
                assert_eq!(value["roster"]["roster"], serde_json::json!([]));
                assert_ne!(
                    Some(push.roster.node_spec_digest.clone()),
                    *self.installed_spec.lock().unwrap()
                );
            }
            assert_eq!(push.expected_revision, 0);
            assert!(!String::from_utf8_lossy(input.unwrap()).contains("connection_api"));
            if self.fail.load(Ordering::SeqCst) {
                out.exit_code = 1;
                out.stderr = "sensitive-test-diagnostic".into()
            } else if self.conflict.swap(false, Ordering::SeqCst) {
                out.exit_code = 1;
                out.stderr = crate::edge::CONFLICT.into()
            } else {
                out.stdout = serde_json::json!({
                    "outcome": "restarted",
                    "applied_generation": push.authorization_generation,
                    "roster_digest": push.roster.roster_digest,
                })
                .to_string();
            }
        } else if line.contains("_record-edge-receipt") {
            assert!(portal);
            out.stdout = r#"{"recorded":true}"#.into();
        } else if let Some(input) = input {
            let content = std::str::from_utf8(input).unwrap();
            if line.contains("runtime.yaml") {
                let cfg: crate::edge::EdgeRuntimeConfig = serde_yaml_ng::from_str(content).unwrap();
                cfg.validate().unwrap();
                if line.contains("config/inventory/runtime.yaml") {
                    *self.installed_spec.lock().unwrap() = Some(cfg.node_spec_digest());
                }
            }
            if line.contains("meta.json") {
                let meta: DeploymentGenerationMeta = serde_json::from_slice(input).unwrap();
                assert_eq!(meta.role, DeploymentRole::Edge);
                self.generations.lock().unwrap().push(meta);
            }
            if line.contains("sbm-tls.service.sbm.tmp") {
                for flag in [
                    "User=sbm",
                    "Group=sbm",
                    "AmbientCapabilities=CAP_NET_BIND_SERVICE",
                    "ProtectSystem=strict",
                    "TimeoutStartSec=180s",
                    "NoNewPrivileges=true",
                    "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
                    "--no-sync",
                    "ExecStartPost=+/usr/local/bin/sbm",
                ] {
                    assert!(content.contains(flag))
                }
            }
            assert!(
                !content.contains("sbm.db")
                    && !content.contains("telemetry.db")
                    && !content.contains("sbm-sync.")
                    && !content.contains("sbm.service")
            )
        }
        Ok(out)
    }
}

#[test]
fn isolated_bootstrap_release_cas_retry_status_and_wrong_host() {
    let dir = std::env::temp_dir().join(format!("sbm-edge-deploy-{}", std::process::id()));
    let (mut settings, release) = setup_fixture_repo(&dir);
    settings.database_path = dir.join("portal.db");
    let mut node = settings.portal_node().clone();
    node.access = Some(NodeAccessMode::Explicit);
    node.host = "edge.example.org".into();
    node.tls = Default::default();
    node.snell_port = None;
    settings.nodes.insert("edge".into(), node);
    settings.validate().unwrap();
    let mut db = Store::open(&settings.database_path).unwrap();
    db.ensure_all_nodes_secrets(&settings).unwrap();
    let policy = crate::store::AccountNodePolicy {
        allowed_nodes: vec!["edge".into()],
        ..Default::default()
    };
    db.create_account_with_policy(
        "revoked",
        &[sbm_model::Protocol::Trojan],
        false,
        None,
        Some((&settings, policy)),
    )
    .unwrap();
    let make_hosts = |settings: &ServerSettings| {
        Arc::new(HostPair {
            settings: settings.clone(),
            calls: Default::default(),
            identity: Default::default(),
            manifest: fs::read_to_string(
                dir.join("releases").join(&release).join(MANIFEST_FILENAME),
            )
            .unwrap(),
            generations: Default::default(),
            conflict: true.into(),
            unreachable: false.into(),
            fail: false.into(),
            fault: Mutex::new(""),
            installed_spec: Default::default(),
        })
    };
    let hosts = make_hosts(&settings);
    let connect = |id: &str| {
        SshSession::with_runner(if id == "edge" { "edge" } else { "portal" }, hosts.clone())
    };
    let edge = connect("edge").unwrap();
    let portal = connect("main").unwrap();
    let mut opts = DeployOptions::production(dir.clone(), Default::default());
    opts.bootstrap = true;
    for wrong in [
        "LEGACY_PORTAL",
        r#"{"format_version":1,"role":"portal","node_id":"main"}"#,
        r#"{"format_version":1,"role":"edge","node_id":"other"}"#,
    ] {
        *hosts.identity.lock().unwrap() = wrong.into();
        assert!(deploy_edge(&edge, &portal, &settings, "edge", &opts, None).is_err());
        assert!(
            hosts
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|c| c.contains("LEGACY_PORTAL"))
        );
    }
    hosts.identity.lock().unwrap().clear();
    let res = deploy_edge(&edge, &portal, &settings, "edge", &opts, Some("v0.3.0")).unwrap();
    assert_eq!(res.release_dir_name, release);
    let root = &opts.remote_root;
    remote::push(&portal, &edge, "edge", root, None, false).unwrap();
    {
        let mut calls = hosts.calls.lock().unwrap();
        let index = |s: &str| calls.iter().position(|c| c.contains(s)).unwrap();
        assert!(index("--digest-only") < index("useradd"));
        assert!(
            index("mkdir -m 0700 deployments/.edge-cutover") < index("dep-000001/runtime.yaml")
        );
        assert!(index("systemctl stop sbm-tls.timer") < index("systemctl start sbm-tls.service"));
        assert!(index("systemctl start sbm-tls.service") < index("_apply-edge"));
        assert!(
            calls
                .iter()
                .any(|s| s.contains("--include=/server/***") && s.contains("--exclude=*"))
        );
        assert_eq!(
            calls.iter().filter(|c| c.contains("_apply-edge")).count(),
            2
        );
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.contains("_export-node") && !c.contains("--digest-only"))
                .count(),
            3
        );
        assert!(!calls.iter().any(|c| c.contains("sbm-sync.")
            || c.contains("47071/tcp")
            || c.contains("telemetry.db")));
        calls.clear();
    }
    opts.bootstrap = false;
    let second = deploy_edge(&edge, &portal, &settings, "edge", &opts, None).unwrap();
    assert_eq!(second.generation_id, "dep-000002");
    let inv = crate::rollback::list_remote_generations(&edge, root).unwrap();
    assert_eq!(inv.current_generation.as_deref(), Some("dep-000002"));
    assert_eq!(inv.previous_generation.as_deref(), Some("dep-000001"));
    assert_eq!(inv.generations.len(), 2);
    assert!(inv.generations.iter().all(|g| g.rollback_ready));
    {
        let mut calls = hosts.calls.lock().unwrap();
        assert!(calls.iter().any(|c| c.contains("sha256sum -c")));
        assert!(!calls.iter().any(|c| c.contains("db status")));
        calls.clear();
    }
    hosts.unreachable.store(true, Ordering::SeqCst);
    let reports = remote::reports(&settings, root, connect).unwrap();
    assert_eq!(
        reports.iter().find(|v| v["node_id"] == "edge").unwrap()["status"],
        "unknown"
    );
    assert!(
        hosts
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|c| !c.contains("_export-node") || c.contains("--digest-only"))
    );
    hosts.unreachable.store(false, Ordering::SeqCst);
    hosts.fail.store(true, Ordering::SeqCst);
    let err = deploy_edge(&edge, &portal, &settings, "edge", &opts, None).unwrap_err();
    assert!(
        err.contains("restored previous deployment") && !err.contains("sensitive-test-diagnostic")
    );
    assert!(
        hosts
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("cp -aT --remove-destination"))
    );
    assert_eq!(hosts.generations.lock().unwrap().len(), 2);
    db.delete_account("revoked").unwrap();
    use crate::rollback::{RollbackOptions, rollback_edge_remote};
    let rollback = |dry_run, target: Option<&str>| {
        rollback_edge_remote(
            &edge,
            &portal,
            &settings,
            "edge",
            &RollbackOptions {
                remote_root: root.clone(),
                target: target.map(String::from),
                dry_run,
            },
        )
    };
    for (fault, expected) in [
        ("wire", "wire version"),
        ("legacy", "capability"),
        ("removed", "stale authorization"),
        ("snell", "snell_psk"),
    ] {
        *hosts.fault.lock().unwrap() = fault;
        hosts.calls.lock().unwrap().clear();
        let err = rollback(false, None).unwrap_err();
        assert!(err.contains(expected), "{fault}: {err}");
        let calls = hosts.calls.lock().unwrap();
        assert!(!calls.iter().any(|c| c.contains("mkdir -m")
            || c.contains("sudo tee")
            || c.contains("_apply-edge --package-dir")));
        if fault != "snell" {
            assert!(
                !calls
                    .iter()
                    .any(|c| c.contains("_export-node") && !c.contains("--digest-only"))
            )
        }
    }
    *hosts.fault.lock().unwrap() = "";
    hosts.calls.lock().unwrap().clear();
    assert!(rollback(true, Some(&release)).unwrap().dry_run);
    {
        let calls = hosts.calls.lock().unwrap();
        assert!(calls.iter().any(|c| c.contains("--digest-only")));
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("mkdir -m") || c.contains("sudo tee"))
        );
    }
    let err = rollback(false, Some("dep-000001")).unwrap_err();
    assert!(err.contains("old access may still be valid"), "{err}");
    assert!(
        hosts
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("cp -aT --remove-destination"))
    );
    assert_eq!(hosts.generations.lock().unwrap().len(), 2);
    hosts.fail.store(false, Ordering::SeqCst);
    hosts.calls.lock().unwrap().clear();
    let result = rollback(false, None).unwrap();
    assert_eq!(result.from_generation.as_deref(), Some("dep-000002"));
    assert_eq!(result.to_generation, "dep-000001");
    {
        let calls = hosts.calls.lock().unwrap();
        let last = |s: &str| calls.iter().rposition(|c| c.contains(s)).unwrap();
        assert!(last("sbm-tls.service") < last("_edge-state"));
        assert!(last("_edge-state") < last("_export-node"));
        assert!(last("_export-node") < last("--allow-spec-drift"));
    }
    let mut manual = settings.clone();
    let tls = &mut manual.nodes.get_mut("edge").unwrap().tls;
    tls.certificate_path = Some("/etc/manual/fullchain.pem".into());
    tls.key_path = Some("/etc/manual/privkey.pem".into());
    let hosts = make_hosts(&manual);
    let edge = SshSession::with_runner("edge", hosts.clone()).unwrap();
    let portal = SshSession::with_runner("portal", hosts.clone()).unwrap();
    deploy_edge(&edge, &portal, &manual, "edge", &opts, None).unwrap();
    let calls = hosts.calls.lock().unwrap();
    assert!(
        calls
            .iter()
            .any(|c| c.contains("install -d -o sbm -g sbm -m 0700 /var/lib/sing-box-manager/tls"))
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("systemctl start sbm-tls.service"))
    );
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}
