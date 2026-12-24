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
        } else if line.contains("cp -aT --remove-destination") {
            assert!(line.contains(r#"test "$(readlink deployments/current || true)" != "$2""#));
            assert!(line.contains(r#"rm -rf -- "deployments/$2""#));
            self.generations.lock().unwrap().pop().unwrap();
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
                wire_version: 1,
                current_generation: self
                    .generations
                    .lock()
                    .unwrap()
                    .last()
                    .map(|g| g.generation_id.clone()),
                generation_matches_runtime: true,
                runtime_node_spec_digest: cfg.node_spec_digest(),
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
            assert_eq!(push.expected_revision, 0);
            assert!(!String::from_utf8_lossy(input.unwrap()).contains("connection_api"));
            if self.fail.load(Ordering::SeqCst) {
                out.exit_code = 1;
                out.stderr = "sensitive-test-diagnostic".into()
            } else if self.conflict.swap(false, Ordering::SeqCst) {
                out.exit_code = 1;
                out.stderr = crate::edge::CONFLICT.into()
            }
        } else if let Some(input) = input {
            let content = std::str::from_utf8(input).unwrap();
            if line.contains("runtime.yaml") {
                let cfg: crate::edge::EdgeRuntimeConfig = serde_yaml_ng::from_str(content).unwrap();
                cfg.validate().unwrap();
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
    settings.nodes.insert("edge".into(), node);
    settings.validate().unwrap();
    let mut db = Store::open(&settings.database_path).unwrap();
    db.ensure_all_nodes_secrets(&settings).unwrap();
    let hosts = Arc::new(HostPair {
        settings: settings.clone(),
        calls: Default::default(),
        identity: Default::default(),
        manifest: fs::read_to_string(dir.join("releases").join(&release).join(MANIFEST_FILENAME))
            .unwrap(),
        generations: Default::default(),
        conflict: true.into(),
        unreachable: false.into(),
        fail: false.into(),
    });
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
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}
