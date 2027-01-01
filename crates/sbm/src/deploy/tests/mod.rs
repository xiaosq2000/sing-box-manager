use std::sync::{Arc, Mutex};

use super::*;
use crate::release::{
    CLIENT_DIR_NAME, CLIENT_MANIFEST_NAME, CLIENT_SIGNATURE_NAME, EXECUTABLE_ARCHIVE_MODE,
    MANIFEST_FILENAME, ManifestMember, REGULAR_ARCHIVE_MODE, ReleaseManifest,
    build_client_manifest_json, update_latest_release_symlink,
};
use crate::ssh::{CmdOutput, CmdRunner};

struct ScriptedDeployRunner {
    existing_remote_yaml: Option<String>,
    current_release: Option<String>,
    current_generation: Option<String>,
    max_seq: u64,
    has_live_sbm: bool,
    schema: (i64, i64),
    fail_backup: bool,
    capabilities_stdout: Option<&'static str>,
    marker: std::sync::atomic::AtomicBool,
    fail_once: Mutex<Option<&'static str>>,
    old_binary: Option<&'static str>,
    fail_health_once: std::sync::atomic::AtomicBool,
    writable_root: bool,
    calls: Mutex<Vec<String>>,
}

impl ScriptedDeployRunner {
    fn new(existing_remote_yaml: Option<String>, writable_root: bool) -> Self {
        Self {
            existing_remote_yaml,
            current_release: None,
            current_generation: None,
            max_seq: 0,
            has_live_sbm: false,
            schema: (5, 5),
            fail_backup: false,
            capabilities_stdout: None,
            marker: Default::default(),
            fail_once: Mutex::default(),
            old_binary: None,
            fail_health_once: std::sync::atomic::AtomicBool::new(false),
            writable_root,
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl CmdRunner for ScriptedDeployRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        stdin_data: Option<&[u8]>,
    ) -> Result<CmdOutput, String> {
        if args
            .join(" ")
            .contains("mktemp /var/lib/sbm-reconcile/identity.json")
        {
            return Ok(CmdOutput {
                stdout: String::from_utf8_lossy(stdin_data.unwrap()).into_owned(),
                ..Default::default()
            });
        }
        let line = format!("{program} {}", args.join(" "));
        self.calls.lock().unwrap().push(line.clone());
        if line.contains("/etc/os-release") {
            return Ok(CmdOutput {
                stdout: "ID=ubuntu".into(),
                ..Default::default()
            });
        }
        if line.contains("_runtime-capabilities") {
            return match self.capabilities_stdout {
                Some(stdout) => Ok(CmdOutput {
                    exit_code: 0,
                    stdout: stdout.into(),
                    stderr: String::new(),
                }),
                None => Ok(CmdOutput {
                    exit_code: 2,
                    ..Default::default()
                }),
            };
        }

        use std::sync::atomic::Ordering::SeqCst;
        let mut fail = self.fail_once.lock().unwrap();
        let after_migration = self
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("db migrate --json"));
        if fail.is_some_and(|s| {
            line.contains(s)
                || (s == "recovery status"
                    && line.contains("/sbm.prev.")
                    && line.contains("db status --json"))
                || (s == "post-commit status"
                    && after_migration
                    && line.contains("db status --json"))
        }) {
            fail.take();
            return Err("lost SSH reply".into());
        }
        if line.contains(".sbm-migration-in-progress") {
            if line.contains("echo PENDING") {
                return Ok(CmdOutput {
                    stdout: if self.marker.load(SeqCst) {
                        "PENDING"
                    } else {
                        "CLEAR"
                    }
                    .into(),
                    ..Default::default()
                });
            }
            self.marker.store(line.contains("touch "), SeqCst);
        }
        if line.contains("db status --json") {
            let (mut schema_version, original) = self.schema;
            let user_version = if after_migration {
                schema_version
            } else {
                original
            };
            if self.old_binary.is_some_and(|needle| line.contains(needle)) {
                schema_version -= 1;
            }
            return Ok(CmdOutput {
                stdout: serde_json::to_string(&crate::store::DbStatus {
                    schema_version,
                    user_version,
                })
                .unwrap(),
                ..Default::default()
            });
        }
        if self.fail_backup
            && !line.contains("_backup-db")
            && line.contains("test -s")
            && line.contains("/backups/sbm-migration-v")
        {
            return Err("empty backup".into());
        }
        if line.contains("CURRENT_REL=%s") {
            let mut stdout = format!(
                "CURRENT_REL={}\nCURRENT_GEN={}\nMAX_SEQ={}\nHAS_SBM={}\nHAS_RUNTIME={}\n",
                self.current_release.as_deref().unwrap_or(""),
                self.current_generation.as_deref().unwrap_or(""),
                self.max_seq
                    + self
                        .calls
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|c| c.contains("sudo mkdir ") && c.contains("deployments/dep-"))
                        .count() as u64,
                u8::from(self.has_live_sbm),
                u8::from(self.existing_remote_yaml.is_some()),
            );
            if let Some(ref yaml) = self.existing_remote_yaml {
                stdout.push_str("---RUNTIME---\n");
                stdout.push_str(yaml);
            }
            return Ok(CmdOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            });
        }
        if line.contains("echo WRITABLE; else echo SUDO_RSYNC") {
            return Ok(CmdOutput {
                exit_code: 0,
                stdout: if self.writable_root {
                    "WRITABLE\n".to_string()
                } else {
                    "SUDO_RSYNC\n".to_string()
                },
                stderr: String::new(),
            });
        }
        if line.contains("/health/")
            && self
                .fail_health_once
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(CmdOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "sbm.service failed health check\n".to_string(),
            });
        }
        Ok(CmdOutput::default())
    }
}

#[path = "edge.rs"]
mod edge_tests;

const FIXTURE_SIGNING_SEED: [u8; 32] = [0x42u8; 32];

fn fixture_pubkey_b64() -> String {
    sbm_crypto::encode_key_b64(&sbm_crypto::public_key_from_seed(&FIXTURE_SIGNING_SEED))
}

fn fixture_deploy_opts(dir: &Path) -> DeployOptions {
    let mut opts = DeployOptions::production(dir.to_path_buf(), BTreeMap::new());
    opts.trusted_public_keys = vec![fixture_pubkey_b64()];
    opts
}

fn setup_fixture_repo(dir: &Path) -> (ServerSettings, String) {
    let releases = dir.join("releases");
    let digest = sbm_crypto::sha256_hex(b"fake-sing-box-binary");
    let store_payload = releases.join("store/payload").join(&digest);
    fs::create_dir_all(&store_payload).unwrap();
    let sb_bytes = b"fake-sing-box-binary";
    fs::write(store_payload.join("sing-box"), sb_bytes).unwrap();

    let sbm_bytes = b"fake-bundled-sbm-binary";
    let sbc_archive_bytes = b"fake-sbc-archive-bytes";
    let sbc_archive_path = "sbc/sbc-linux-amd64.tar.gz";
    let sbc_archive_sha = sbm_crypto::sha256_hex(sbc_archive_bytes);
    let client_manifest_bytes = build_client_manifest_json(
        &[sbm_model::ManifestArtifact {
            kind: sbm_model::ArtifactKind::Sbc,
            platform: Some("linux-amd64".to_string()),
            tag: None,
            path: sbc_archive_path.to_string(),
            size: sbc_archive_bytes.len() as u64,
            sha256: sbc_archive_sha.clone(),
        }],
        "0.3.0",
        "1.14.3",
    )
    .unwrap();
    let parsed_client: sbm_model::ClientManifest =
        serde_json::from_slice(&client_manifest_bytes).unwrap();
    let seed_b64 = sbm_crypto::encode_key_b64(&FIXTURE_SIGNING_SEED);
    let sig_bytes = format!(
        "{}\n",
        sbm_crypto::sign_manifest_b64(&seed_b64, &client_manifest_bytes).unwrap()
    )
    .into_bytes();

    let manifest = ReleaseManifest::build(
        "1.14.3".to_string(),
        vec![
            ManifestMember {
                arcname: SERVER_SBM_FILENAME.to_string(),
                mode: EXECUTABLE_ARCHIVE_MODE,
                sha256: sbm_crypto::sha256_hex(sbm_bytes),
                size: sbm_bytes.len() as u64,
                src: format!("server/{SERVER_SBM_FILENAME}"),
            },
            ManifestMember {
                arcname: "sing-box".to_string(),
                mode: EXECUTABLE_ARCHIVE_MODE,
                sha256: sbm_crypto::sha256_hex(sb_bytes),
                size: sb_bytes.len() as u64,
                src: "server/sing-box".to_string(),
            },
        ],
        vec![
            ManifestMember {
                arcname: sbc_archive_path.to_string(),
                mode: REGULAR_ARCHIVE_MODE,
                sha256: sbc_archive_sha,
                size: sbc_archive_bytes.len() as u64,
                src: format!("{CLIENT_DIR_NAME}/{sbc_archive_path}"),
            },
            ManifestMember {
                arcname: CLIENT_MANIFEST_NAME.to_string(),
                mode: REGULAR_ARCHIVE_MODE,
                sha256: sbm_crypto::sha256_hex(&client_manifest_bytes),
                size: client_manifest_bytes.len() as u64,
                src: format!("{CLIENT_DIR_NAME}/{CLIENT_MANIFEST_NAME}"),
            },
            ManifestMember {
                arcname: CLIENT_SIGNATURE_NAME.to_string(),
                mode: REGULAR_ARCHIVE_MODE,
                sha256: sbm_crypto::sha256_hex(&sig_bytes),
                size: sig_bytes.len() as u64,
                src: format!("{CLIENT_DIR_NAME}/{CLIENT_SIGNATURE_NAME}"),
            },
        ],
        vec![digest.clone()],
    )
    .unwrap()
    .with_metadata(Some("0.3.0".to_string()), Some(parsed_client.build_id));
    let rel_name = format!("rel-{}", &manifest.release_id[..12]);
    let rel_dir = releases.join(&rel_name);
    fs::create_dir_all(rel_dir.join("server")).unwrap();
    fs::create_dir_all(rel_dir.join("client/sbc")).unwrap();
    fs::write(rel_dir.join("server").join(SERVER_SBM_FILENAME), sbm_bytes).unwrap();
    fs::write(
        rel_dir.join(CLIENT_DIR_NAME).join(sbc_archive_path),
        sbc_archive_bytes,
    )
    .unwrap();
    fs::write(
        rel_dir.join(CLIENT_DIR_NAME).join(CLIENT_MANIFEST_NAME),
        &client_manifest_bytes,
    )
    .unwrap();
    fs::write(
        rel_dir.join(CLIENT_DIR_NAME).join(CLIENT_SIGNATURE_NAME),
        &sig_bytes,
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        format!("../../store/payload/{digest}/sing-box"),
        rel_dir.join("server/sing-box"),
    )
    .unwrap();
    #[cfg(not(unix))]
    fs::write(rel_dir.join("server/sing-box"), sb_bytes).unwrap();

    fs::write(
        rel_dir.join(MANIFEST_FILENAME),
        manifest.to_pretty_json().unwrap(),
    )
    .unwrap();
    update_latest_release_symlink(&releases, &rel_name).unwrap();

    let yaml = r#"
sing_box_version: 1.14.3
portal:
  host: vpn.example.com
  health_host: 127.0.0.1
  health_port: 47071
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
    let settings = ServerSettings::load_from_yaml_str(yaml, "fixture.yaml", None).unwrap();
    (settings, rel_name)
}

fn live_runner(settings: &ServerSettings, schema: (i64, i64)) -> ScriptedDeployRunner {
    let mut runner =
        ScriptedDeployRunner::new(Some(settings.to_remote_runtime_yaml().unwrap()), false);
    runner.has_live_sbm = true;
    runner.current_release = Some("rel-111111111111".into());
    runner.current_generation = Some("dep-000003".into());
    runner.max_seq = 3;
    runner.schema = schema;
    runner
}

#[test]
fn deployment_checks_staged_binary_before_publishing_notes() {
    let dir = std::env::temp_dir().join(format!("sbm-note-deploy-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (mut settings, release) = setup_fixture_repo(&dir);
    let mut opts = fixture_deploy_opts(&dir);
    for (notes, capabilities, bootstrap) in [
        (false, None, false),
        (true, None, false),
        (
            true,
            Some(r#"{"schema_version":1,"runtime_fields":["portal.contact"]}"#),
            true,
        ),
        (
            true,
            Some(r#"{"schema_version":1,"runtime_fields":["nodes.note"]}"#),
            true,
        ),
    ] {
        opts.bootstrap = bootstrap;
        let mut runner = live_runner(&settings, (5, 5));
        runner.capabilities_stdout = capabilities;
        let runner = Arc::new(runner);
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        settings.nodes.get_mut("main").unwrap().note = notes.then(|| "private".into());
        let result = deploy_remote(&session, &settings, &opts);
        let calls = runner.calls.lock().unwrap();
        let probe = calls
            .iter()
            .position(|c| c.contains("_runtime-capabilities"));
        assert_eq!(probe.is_some(), notes);
        if let Some(index) = probe {
            assert!(calls[index].contains(&release));
        }
        let write = calls.iter().position(|c| c.contains(".runtime.yaml."));
        let supported = capabilities.is_some_and(|c| c.contains("nodes.note"));
        if notes && !supported {
            let err = result.unwrap_err();
            assert!(
                err.contains("nodes.<id>.note") || err.contains("_runtime-capabilities"),
                "{err}"
            );
            assert!(write.is_none());
        } else {
            result.unwrap();
            assert!(write.is_some() && probe < write);
        }
    }
    for field in ["portal.contact", "nodes.quota"] {
        settings.portal.contact = (field == "portal.contact").then(|| "private".into());
        settings.nodes.get_mut("main").unwrap().billing_day = (field == "nodes.quota").then_some(7);
        let mut runner = live_runner(&settings, (5, 5));
        runner.capabilities_stdout =
            Some(r#"{"schema_version":1,"runtime_fields":["nodes.note"]}"#);
        let runner = Arc::new(runner);
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        assert!(
            deploy_remote(&session, &settings, &opts)
                .unwrap_err()
                .contains(field)
        );
        let calls = runner.calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .any(|c| c.contains("_runtime-capabilities") && c.contains(&release))
        );
        assert!(!calls.iter().any(|c| c.contains(".runtime.yaml.")));
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_publication_restores_generation_before_resuming_sync() {
    let dir = std::env::temp_dir().join(format!("sbm-restore-sync-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (settings, _) = setup_fixture_repo(&dir);
    let runner = Arc::new(live_runner(&settings, (5, 5)));
    *runner.fail_once.lock().unwrap() = Some("ln -sfn 'dep-000004'");
    let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
    let opts = fixture_deploy_opts(&dir);
    let err = deploy_remote(&session, &settings, &opts).unwrap_err();
    assert!(err.contains("automatically rolled back"), "{err}");
    let calls = runner.calls.lock().unwrap();
    let last = |needle: &str| calls.iter().rposition(|c| c.contains(needle)).unwrap();
    let sync = calls
        .iter()
        .position(|c| c.contains("enable --now sbm-sync.path"))
        .unwrap();
    assert!(last("ln -sfn 'dep-000004'") < last("/health/"));
    assert!(last("/health/") < last("_apply-node"));
    assert!(last("_apply-node") < last("ln -sfn 'dep-000003'"));
    assert!(last("ln -sfn 'dep-000003'") < sync);
    assert!(calls[sync].contains("sbm-sync.timer"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn recovery_only_installs_this_operations_confirmed_compatible_backup() {
    let dir = std::env::temp_dir().join(format!("sbm-recovery-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (settings, _) = setup_fixture_repo(&dir);
    let opts = fixture_deploy_opts(&dir);
    for fault in ["sudo ln -LT", "incompatible backup", "recovery status"] {
        let mut runner = live_runner(&settings, (5, 5));
        if fault == "incompatible backup" {
            runner.old_binary = Some("/sbm.prev.");
        } else {
            *runner.fail_once.lock().unwrap() = Some(fault);
        }
        runner.fail_health_once = std::sync::atomic::AtomicBool::new(true);
        let runner = Arc::new(runner);
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        let err = deploy_remote(&session, &settings, &opts).unwrap_err();
        let calls = runner.calls.lock().unwrap();
        let save = calls.iter().find(|c| c.contains("sudo ln -LT")).unwrap();
        let backup = save.split_whitespace().last().unwrap();
        assert!(backup.contains("/sbm.prev."));
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("/sbm.prev'") || c.contains(".rb;"))
        );
        if fault == "sudo ln -LT" {
            assert!(err.contains("lost SSH reply"));
            assert_eq!(calls.last(), Some(save));
        } else {
            assert!(
                err.contains("automatic rollback ALSO failed")
                    && err.contains("refusing automatic schema downgrade"),
                "{err}"
            );
            let last = calls.last().unwrap();
            assert!(
                last.contains(backup) && last.contains("db status --json"),
                "{last}"
            );
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn migration_retry_never_repeats_a_commit_or_downgrades() {
    use std::sync::atomic::Ordering::SeqCst;
    let dir = std::env::temp_dir().join(format!("sbm-resume-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (settings, _) = setup_fixture_repo(&dir);
    let mut opts = fixture_deploy_opts(&dir);
    for fault in [
        "db migrate --json",
        "post-commit status",
        "sudo ln -LT",
        "_apply-node",
    ] {
        let runner = Arc::new(live_runner(&settings, (6, 5)));
        *runner.fail_once.lock().unwrap() = Some(fault);
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        opts.migrate = true;
        let err = deploy_remote(&session, &settings, &opts).unwrap_err();
        assert!(
            err.contains("lost SSH reply") && err.contains("--migrate"),
            "{err}"
        );
        assert!(runner.marker.load(SeqCst));
        let before = runner.calls.lock().unwrap().len();
        opts.migrate = false;
        assert!(
            deploy_remote(&session, &settings, &opts)
                .unwrap_err()
                .contains("--migrate")
        );
        {
            let calls = runner.calls.lock().unwrap();
            assert!(calls[before..].iter().all(|c| {
                c.contains("/var/lib/sbm-reconcile/identity.json")
                    || c.contains("CURRENT_REL=%s")
                    || c.contains("echo PENDING")
            }));
        }
        opts.migrate = true;
        *runner.fail_once.lock().unwrap() = Some("_apply-node");
        assert!(
            deploy_remote(&session, &settings, &opts)
                .unwrap_err()
                .contains("migration committed")
        );
        assert!(runner.marker.load(SeqCst));
        {
            let calls = runner.calls.lock().unwrap();
            assert!(!calls.iter().any(|c| c.contains("rm -rf")
                || c.contains(".rb;")
                || c.contains("ln -sfn")
                || c.contains("systemctl start ")
                || c.contains(" rm -f ")));
        }
        let res = deploy_remote(&session, &settings, &opts).unwrap();
        assert_eq!(res.generation_id, "dep-000006");
        assert!(!runner.marker.load(SeqCst));
        let calls = runner.calls.lock().unwrap();
        for needle in ["db migrate --json", "_backup-db"] {
            assert_eq!(calls.iter().filter(|c| c.contains(needle)).count(), 1);
        }
        let last = |needle: &str| calls.iter().rposition(|c| c.contains(needle)).unwrap();
        assert!(calls[last("_apply-node")].contains("--after-migration"));
        assert!(last("_apply-node") < last("/health/") && last("/health/") < last("ln -sfn"));
        assert!(last("ln -sfn") < last(".sbm-migration-in-progress"));
        assert!(calls[last(".sbm-migration-in-progress")].contains("rm -f"));
        let first_sync = calls
            .iter()
            .position(|c| c.contains("enable --now sbm-sync.path"))
            .unwrap();
        assert!(last(".sbm-migration-in-progress") < first_sync);
        assert!(last("/health/") < first_sync && last("_apply-node") < first_sync);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn current_v1_with_v2_database_requires_maintenance_even_without_marker() {
    let dir = std::env::temp_dir().join(format!("sbm-stale-current-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (settings, _) = setup_fixture_repo(&dir);
    let mut runner = live_runner(&settings, (6, 6));
    runner.old_binary = Some("/current/server/sbm");
    let runner = Arc::new(runner);
    let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
    let mut opts = fixture_deploy_opts(&dir);
    assert!(
        deploy_remote(&session, &settings, &opts)
            .unwrap_err()
            .contains("--migrate")
    );
    assert!(
        !runner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("systemctl") || c.contains("install -d"))
    );
    opts.migrate = true;
    deploy_remote(&session, &settings, &opts).unwrap();
    let calls = runner.calls.lock().unwrap();
    assert!(calls.iter().any(|c| c.contains("--after-migration")));
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("db migrate --json") || c.contains("_backup-db"))
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_backup_command_restarts_services_before_migration() {
    let dir = std::env::temp_dir().join(format!("sbm-backup-failure-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (settings, _) = setup_fixture_repo(&dir);
    let runner = Arc::new(live_runner(&settings, (6, 5)));
    *runner.fail_once.lock().unwrap() = Some("_backup-db");
    let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
    let mut opts = fixture_deploy_opts(&dir);
    opts.migrate = true;
    let err = deploy_remote(&session, &settings, &opts).unwrap_err();
    assert!(err.contains("restarted pre-migration services"));
    let calls = runner.calls.lock().unwrap();
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("db migrate --json") || c.contains(" touch "))
    );
    assert!(
        calls.last().unwrap().contains(
            "start sbm.service && sudo systemctl start sing-box.service && sudo systemctl start sbm-sync.path"
        )
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pending_marker_with_v1_read_never_restarts_old_services_on_backup_failure() {
    let dir =
        std::env::temp_dir().join(format!("sbm-pending-v1-backup-fail-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (settings, _) = setup_fixture_repo(&dir);
    let runner = Arc::new(live_runner(&settings, (6, 5)));
    runner
        .marker
        .store(true, std::sync::atomic::Ordering::SeqCst);
    *runner.fail_once.lock().unwrap() = Some("_backup-db");
    let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
    let mut opts = fixture_deploy_opts(&dir);
    opts.migrate = true;
    let err = deploy_remote(&session, &settings, &opts).unwrap_err();
    assert!(!err.contains("restarted pre-migration services"));
    let calls = runner.calls.lock().unwrap();
    assert!(
        !calls.iter().any(|c| c.contains("systemctl start")),
        "must never restart old services when a prior migration marker existed"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_runtime_rsync_never_restores_stale_runtime_prev() {
    let dir = std::env::temp_dir().join(format!("sbm-runtime-rsync-fail-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (settings, _) = setup_fixture_repo(&dir);
    let runner = Arc::new(live_runner(&settings, (5, 5)));
    *runner.fail_once.lock().unwrap() = Some(".runtime.yaml.");
    let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
    let opts = fixture_deploy_opts(&dir);
    let err = deploy_remote(&session, &settings, &opts).unwrap_err();
    assert!(err.contains("automatically rolled back"));
    let calls = runner.calls.lock().unwrap();
    assert!(
        calls
            .iter()
            .any(|c| c.contains("ln -LT") && c.contains("runtime.yaml.prev.")),
        "must create exclusive hard-link runtime backup before cutover"
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("runtime.yaml'.rb") || c.contains("runtime.yaml.rb")),
        "must not overwrite runtime.yaml during rollback when rsync failed before mv"
    );
    // Positive control: once runtime.yaml rsync succeeds and health fails, rollback restores it.
    let runner_ok_rsync = Arc::new(live_runner(&settings, (5, 5)));
    runner_ok_rsync
        .fail_health_once
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let session_ok =
        SshSession::with_runner("fixture.example.com", runner_ok_rsync.clone()).unwrap();
    let err_ok = deploy_remote(&session_ok, &settings, &opts).unwrap_err();
    assert!(err_ok.contains("automatically rolled back"));
    assert!(
        runner_ok_rsync
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("runtime.yaml'.rb")),
        "positive control: rollback after successful runtime rsync must restore backed-up yaml"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn migration_preflight_maintenance_order_and_irreversible_boundary() {
    let dir = std::env::temp_dir().join(format!("sbm-migrate-deploy-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (settings, _) = setup_fixture_repo(&dir);
    let run = |schema, migrate, fail_backup, fail_health, bad_yaml| {
        let mut opts = fixture_deploy_opts(&dir);
        opts.migrate = migrate;
        let mut runner = live_runner(&settings, schema);
        if bad_yaml {
            runner.existing_remote_yaml = Some("broken: [".into());
        }
        runner.fail_backup = fail_backup;
        runner.fail_health_once = std::sync::atomic::AtomicBool::new(fail_health);
        let runner = Arc::new(runner);
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        let result = deploy_remote(&session, &settings, &opts);
        let calls = runner.calls.lock().unwrap().clone();
        (result, calls)
    };
    for (schema, migrate, bad_yaml, hint) in [
        ((5, 4), true, false, "minimum supported schema"),
        ((5, 1), true, false, "minimum supported schema"),
        ((5, 6), true, false, "sbm-pre-"),
        ((6, 7), true, false, "sbm-pre-"),
        ((6, 5), false, false, "--migrate"),
        ((7, 6), false, false, "--migrate"),
        ((7, 5), false, false, "--migrate"),
        ((6, 5), true, true, "runtime.yaml"),
    ] {
        let (res, calls) = run(schema, migrate, false, false, bad_yaml);
        assert!(res.unwrap_err().contains(hint));
        assert!(
            calls
                .iter()
                .all(|c| c.contains("/var/lib/sbm-reconcile/identity.json")
                    || c.contains("CURRENT_REL=%s")
                    || c.contains("db status --json")
                    || c.contains("echo PENDING"))
        );
    }
    let (res, calls) = run((6, 5), true, true, false, false);
    assert!(res.unwrap_err().contains("empty backup"));
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("db migrate --json") || c.contains(" touch "))
    );
    assert!(
        calls.last().unwrap().contains(
            "start sbm.service && sudo systemctl start sing-box.service && sudo systemctl start sbm-sync.path"
        )
    );
    for (target, from) in [(6, 5), (7, 5), (7, 6)] {
        for fail in [false, true] {
            let (res, calls) = run((target, from), true, false, fail, false);
            let pos = |needle: &str| {
                calls
                    .iter()
                    .position(|c| c.contains(needle))
                    .unwrap_or_else(|| panic!("missing {needle}"))
            };
            let order = [
                "db status --json",
                "sbm-sync.path sbm-sync.timer sbm-sync.service",
                "stop sing-box.service",
                "stop sbm.service",
                "_backup-db",
                "test -r",
                "touch ",
                "db migrate --json",
                "_apply-node",
                "enable --now sbm.service",
                "/health/",
            ]
            .map(pos);
            assert!(order.windows(2).all(|p| p[0] < p[1]));
            assert!(
                calls[pos("stop sing-box.service")].contains("is-active --quiet sing-box.service")
            );
            let expected_prefix = format!("/backups/sbm-migration-v{from}-to-v{target}-");
            assert!(
                calls[pos("test -r")].contains("test -s")
                    && calls[pos("test -r")].contains("test -f")
                    && calls[pos("test -r")].contains(&expected_prefix)
            );
            assert!(calls[pos("db migrate --json")].contains("/server/sbm"));
            assert!(calls[pos("_apply-node")].contains("--after-migration"));
            if fail {
                assert!(res.unwrap_err().contains("migration committed"));
                assert!(
                    !calls
                        .iter()
                        .any(|c| c.contains("rm -rf") || c.contains("ln -sfn"))
                );
                assert!(calls[pos("/health/") + 1..].is_empty());
            } else {
                res.unwrap();
                assert!(pos("/health/") < pos("ln -sfn"));
            }
        }
    }
    // SSH lost after the v5 commit: current still runs v4. Resume without migrating twice.
    let mut stale = live_runner(&settings, (5, 5));
    stale.old_binary = Some("/current/server/sbm");
    let stale = Arc::new(stale);
    let session = SshSession::with_runner("fixture.example.com", stale.clone()).unwrap();
    let mut opts = fixture_deploy_opts(&dir);
    assert!(
        deploy_remote(&session, &settings, &opts)
            .unwrap_err()
            .contains("--migrate")
    );
    opts.migrate = true;
    deploy_remote(&session, &settings, &opts).unwrap();
    let calls = stale.calls.lock().unwrap();
    assert!(calls.iter().any(|c| c.contains("--after-migration")));
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("db migrate --json") || c.contains("_backup-db"))
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pure_rust_deploy_commits_sequential_generation_without_shell_scripts_or_unprivileged_cd() {
    let dir = std::env::temp_dir().join(format!("sbm-deploy-gen-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (settings, rel_name) = setup_fixture_repo(&dir);
    let opts = fixture_deploy_opts(&dir);

    let mut ok_raw = ScriptedDeployRunner::new(
        Some(
            "sing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  health_host: 127.0.0.1\n  health_port: 47071\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
                .into(),
        ),
        false,
    );
    ok_raw.current_release = Some("rel-111111111111".to_string());
    ok_raw.current_generation = Some("dep-000003".to_string());
    ok_raw.max_seq = 3;
    ok_raw.has_live_sbm = true;
    let ok_runner = Arc::new(ok_raw);
    let session_ok = SshSession::with_runner("vps.example.com", ok_runner.clone()).unwrap();
    let res = deploy_remote(&session_ok, &settings, &opts).unwrap();
    assert_eq!(res.generation_id, "dep-000004");
    assert_eq!(res.release_dir_name, rel_name);

    let calls = ok_runner.calls.lock().unwrap();
    assert!(
        calls.iter().any(|c| c.contains("--rsync-path=sudo rsync")),
        "non-writable root must switch to --rsync-path=sudo rsync"
    );
    // P0 safety invariant: NEVER run unprivileged `cd /opt/sing-box-manager && sudo`!
    assert!(
        calls
            .iter()
            .all(|c| !c.contains("cd '/opt/sing-box-manager' && sudo")),
        "must never execute unprivileged cd before sudo"
    );
    // Zero legacy shell scripts, VERSION, or release-info.json!
    assert!(
        calls.iter().all(|c| {
            !c.contains("server-install.sh")
                && !c.contains("release-info.json")
                && !c.contains("deployment-info.json")
                && !c.contains("/VERSION")
        }),
        "deploy must not invoke server-install.sh or write legacy mutable metadata"
    );

    let pos = |needle: &str| {
        calls
            .iter()
            .position(|c| c.contains(needle))
            .unwrap_or_else(|| panic!("expected command containing {needle:?}"))
    };
    let idx_backup = pos("_backup-db");
    let idx_store = pos("--files-from=");
    let idx_chown = pos("chown -R root:'sbm'");
    let idx_gen_stage = pos("deployments/dep-000004/meta.json");
    let idx_sbm = pos("sudo install -o root -g root -m 0755");
    let idx_runtime = pos(".deploy.tmp");
    let idx_units = pos("systemctl enable --now sbm.service");
    let idx_health = pos("/health/");
    let idx_apply = pos("_apply-node");
    let idx_gen_publish = pos("ln -sfn 'dep-000004'");

    assert!(idx_backup < idx_store);
    assert!(idx_store < idx_chown);
    assert!(idx_chown < idx_gen_stage);
    let drain = pos("sbm-sync.path sbm-sync.timer sbm-sync.service");
    assert!(idx_gen_stage < drain && drain < idx_sbm);
    assert!(!calls[idx_units].contains("sbm-sync"));
    assert!(idx_gen_publish < pos("enable --now sbm-sync.path sbm-sync.timer"));
    assert!(idx_sbm < idx_runtime);
    assert!(idx_runtime < idx_units);
    assert!(idx_units < idx_health);
    assert!(idx_health < idx_apply);
    assert!(idx_apply < idx_gen_publish);

    // Failing `/health/` during live cutover triggers automatic rollback and never commits generation.
    let mut fail_raw = ScriptedDeployRunner::new(
        Some(
            "sing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  health_host: 127.0.0.1\n  health_port: 47070\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
                .into(),
        ),
        true,
    );
    fail_raw.current_release = Some("rel-111111111111".to_string());
    fail_raw.current_generation = Some("dep-000003".to_string());
    fail_raw.max_seq = 3;
    fail_raw.has_live_sbm = true;
    fail_raw.fail_health_once = std::sync::atomic::AtomicBool::new(true);
    let fail_runner = Arc::new(fail_raw);
    let session_fail = SshSession::with_runner("vps.example.com", fail_runner.clone()).unwrap();
    let rb_err = deploy_remote(&session_fail, &settings, &opts).unwrap_err();
    assert!(rb_err.contains("automatically rolled back"));
    let fail_calls = fail_runner.calls.lock().unwrap();
    assert!(fail_calls.iter().all(|c| !c.contains("ln -sfn")));
    let probe = fail_calls
        .iter()
        .position(|c| c.contains("/sbm.prev.") && c.contains("db status --json"))
        .unwrap();
    assert!(fail_calls[probe + 1].contains("/sbm.prev.") && fail_calls[probe + 1].contains(".rb;"));

    // Tampered packaged file fails local preflight before opening SSH.
    fs::write(
        dir.join("releases")
            .join(&rel_name)
            .join("server")
            .join(SERVER_SBM_FILENAME),
        b"tampered-sbm-binary",
    )
    .unwrap();
    let tampered_runner = Arc::new(ScriptedDeployRunner::new(None, true));
    let session_tampered =
        SshSession::with_runner("vps.example.com", tampered_runner.clone()).unwrap();
    assert!(deploy_remote(&session_tampered, &settings, &opts).is_err());
    assert!(tampered_runner.calls.lock().unwrap().is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn portal_deploy_rejects_clientless_untrusted_tampered_and_incomplete_client_releases() {
    let dir = std::env::temp_dir().join(format!("sbm-portal-client-guard-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (settings, rel_name) = setup_fixture_repo(&dir);
    let releases = dir.join("releases");

    // 1. Default production trusted keys reject fixture-signed release before opening SSH.
    let runner1 = Arc::new(ScriptedDeployRunner::new(None, true));
    let session1 = SshSession::with_runner("fixture.example.com", runner1.clone()).unwrap();
    let prod_opts = DeployOptions::production(dir.clone(), BTreeMap::new());
    let err = deploy_remote(&session1, &settings, &prod_opts).unwrap_err();
    assert!(err.contains("Ed25519 signature verification"), "{err}");
    assert!(runner1.calls.lock().unwrap().is_empty());

    // 2. Tampered signature with recomputed release manifest fails Ed25519 check before SSH.
    let rel_dir = releases.join(&rel_name);
    let mut tampered_manifest =
        ReleaseManifest::load_and_verify(&rel_dir.join(MANIFEST_FILENAME)).unwrap();
    let bad_sig = format!("{}\n", "A".repeat(86));
    let bad_sig_bytes = bad_sig.as_bytes();
    let mut bad_members = tampered_manifest.client_members.clone();
    for m in &mut bad_members {
        if m.arcname == CLIENT_SIGNATURE_NAME {
            m.sha256 = sbm_crypto::sha256_hex(bad_sig_bytes);
            m.size = bad_sig_bytes.len() as u64;
        }
    }
    tampered_manifest = ReleaseManifest::build(
        tampered_manifest.upstream_version.clone(),
        tampered_manifest.server_members.clone(),
        bad_members,
        tampered_manifest.payload_digests.clone(),
    )
    .unwrap();
    let bad_rel_name = format!("rel-{}", &tampered_manifest.release_id[..12]);
    let bad_rel_dir = releases.join(&bad_rel_name);
    fs::create_dir_all(bad_rel_dir.join("server")).unwrap();
    fs::create_dir_all(bad_rel_dir.join("client/sbc")).unwrap();
    fs::copy(
        rel_dir.join("server").join(SERVER_SBM_FILENAME),
        bad_rel_dir.join("server").join(SERVER_SBM_FILENAME),
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        fs::read_link(rel_dir.join("server/sing-box")).unwrap(),
        bad_rel_dir.join("server/sing-box"),
    )
    .unwrap();
    fs::copy(
        rel_dir.join("client/sbc/sbc-linux-amd64.tar.gz"),
        bad_rel_dir.join("client/sbc/sbc-linux-amd64.tar.gz"),
    )
    .unwrap();
    fs::copy(
        rel_dir.join("client/manifest.json"),
        bad_rel_dir.join("client/manifest.json"),
    )
    .unwrap();
    fs::write(bad_rel_dir.join("client/manifest.json.sig"), bad_sig_bytes).unwrap();
    fs::write(
        bad_rel_dir.join(MANIFEST_FILENAME),
        tampered_manifest.to_pretty_json().unwrap(),
    )
    .unwrap();
    let mut opts = fixture_deploy_opts(&dir);
    opts.release = Some(bad_rel_name);
    let runner2 = Arc::new(ScriptedDeployRunner::new(None, true));
    let session2 = SshSession::with_runner("fixture.example.com", runner2.clone()).unwrap();
    let err2 = deploy_remote(&session2, &settings, &opts).unwrap_err();
    assert!(err2.contains("Ed25519 signature verification"), "{err2}");
    assert!(runner2.calls.lock().unwrap().is_empty());

    // 3. Clientless release (empty client_members) is rejected before SSH.
    let clientless_manifest = ReleaseManifest::build(
        tampered_manifest.upstream_version.clone(),
        tampered_manifest.server_members.clone(),
        Vec::new(),
        tampered_manifest.payload_digests.clone(),
    )
    .unwrap();
    let cl_name = format!("rel-{}", &clientless_manifest.release_id[..12]);
    let cl_dir = releases.join(&cl_name);
    fs::create_dir_all(cl_dir.join("server")).unwrap();
    fs::copy(
        rel_dir.join("server").join(SERVER_SBM_FILENAME),
        cl_dir.join("server").join(SERVER_SBM_FILENAME),
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        fs::read_link(rel_dir.join("server/sing-box")).unwrap(),
        cl_dir.join("server/sing-box"),
    )
    .unwrap();
    fs::write(
        cl_dir.join(MANIFEST_FILENAME),
        clientless_manifest.to_pretty_json().unwrap(),
    )
    .unwrap();
    opts.release = Some(cl_name);
    let runner3 = Arc::new(ScriptedDeployRunner::new(None, true));
    let session3 = SshSession::with_runner("fixture.example.com", runner3.clone()).unwrap();
    let err3 = deploy_remote(&session3, &settings, &opts).unwrap_err();
    assert!(err3.contains("missing signed client member"), "{err3}");
    assert!(runner3.calls.lock().unwrap().is_empty());

    // 4. Signed ClientManifest referencing an artifact omitted from client_members is rejected.
    let incomplete_members: Vec<ManifestMember> =
        ReleaseManifest::load_and_verify(&rel_dir.join(MANIFEST_FILENAME))
            .unwrap()
            .client_members
            .into_iter()
            .filter(|m| m.arcname == CLIENT_MANIFEST_NAME || m.arcname == CLIENT_SIGNATURE_NAME)
            .collect();
    let inc_manifest = ReleaseManifest::build(
        tampered_manifest.upstream_version.clone(),
        tampered_manifest.server_members.clone(),
        incomplete_members,
        tampered_manifest.payload_digests.clone(),
    )
    .unwrap();
    let inc_name = format!("rel-{}", &inc_manifest.release_id[..12]);
    let inc_dir = releases.join(&inc_name);
    fs::create_dir_all(inc_dir.join("server")).unwrap();
    fs::create_dir_all(inc_dir.join("client")).unwrap();
    fs::copy(
        rel_dir.join("server").join(SERVER_SBM_FILENAME),
        inc_dir.join("server").join(SERVER_SBM_FILENAME),
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        fs::read_link(rel_dir.join("server/sing-box")).unwrap(),
        inc_dir.join("server/sing-box"),
    )
    .unwrap();
    fs::copy(
        rel_dir.join("client/manifest.json"),
        inc_dir.join("client/manifest.json"),
    )
    .unwrap();
    fs::copy(
        rel_dir.join("client/manifest.json.sig"),
        inc_dir.join("client/manifest.json.sig"),
    )
    .unwrap();
    fs::write(
        inc_dir.join(MANIFEST_FILENAME),
        inc_manifest.to_pretty_json().unwrap(),
    )
    .unwrap();
    opts.release = Some(inc_name);
    let runner4 = Arc::new(ScriptedDeployRunner::new(None, true));
    let session4 = SshSession::with_runner("fixture.example.com", runner4.clone()).unwrap();
    let err4 = deploy_remote(&session4, &settings, &opts).unwrap_err();
    assert!(
        err4.contains("absent from release client_members"),
        "{err4}"
    );
    assert!(runner4.calls.lock().unwrap().is_empty());

    // 5. Artifact with omitted src (mismatching server/files.rs resolution) is rejected before SSH.
    let empty_src_members: Vec<ManifestMember> =
        ReleaseManifest::load_and_verify(&rel_dir.join(MANIFEST_FILENAME))
            .unwrap()
            .client_members
            .into_iter()
            .map(|mut m| {
                if m.arcname == "sbc/sbc-linux-amd64.tar.gz" {
                    m.src.clear();
                }
                m
            })
            .collect();
    let empty_src_manifest = ReleaseManifest::build(
        tampered_manifest.upstream_version.clone(),
        tampered_manifest.server_members.clone(),
        empty_src_members,
        tampered_manifest.payload_digests.clone(),
    )
    .unwrap();
    let es_name = format!("rel-{}", &empty_src_manifest.release_id[..12]);
    let es_dir = releases.join(&es_name);
    fs::create_dir_all(es_dir.join("server")).unwrap();
    fs::create_dir_all(es_dir.join("client/sbc")).unwrap();
    fs::copy(
        rel_dir.join("server").join(SERVER_SBM_FILENAME),
        es_dir.join("server").join(SERVER_SBM_FILENAME),
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        fs::read_link(rel_dir.join("server/sing-box")).unwrap(),
        es_dir.join("server/sing-box"),
    )
    .unwrap();
    fs::copy(
        rel_dir.join("client/sbc/sbc-linux-amd64.tar.gz"),
        es_dir.join("client/sbc/sbc-linux-amd64.tar.gz"),
    )
    .unwrap();
    fs::copy(
        rel_dir.join("client/manifest.json"),
        es_dir.join("client/manifest.json"),
    )
    .unwrap();
    fs::copy(
        rel_dir.join("client/manifest.json.sig"),
        es_dir.join("client/manifest.json.sig"),
    )
    .unwrap();
    fs::write(
        es_dir.join(MANIFEST_FILENAME),
        empty_src_manifest.to_pretty_json().unwrap(),
    )
    .unwrap();
    opts.release = Some(es_name);
    let runner_es = Arc::new(ScriptedDeployRunner::new(None, true));
    let session_es = SshSession::with_runner("fixture.example.com", runner_es.clone()).unwrap();
    let err_es = deploy_remote(&session_es, &settings, &opts).unwrap_err();
    assert!(err_es.contains("canonical path"), "{err_es}");
    assert!(runner_es.calls.lock().unwrap().is_empty());

    // 6. Legacy pre-0.8.0 remote runtime floor is rejected.
    let mut raw = live_runner(&settings, (5, 5));
    raw.existing_remote_yaml = Some(
        "minimum_sbc_version: 0.2.0\nsing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  health_host: 127.0.0.1\n  health_port: 47070\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
            .into(),
    );
    let session5 = SshSession::with_runner("fixture.example.com", Arc::new(raw)).unwrap();
    let err5 = deploy_remote(&session5, &settings, &fixture_deploy_opts(&dir)).unwrap_err();
    assert!(err5.contains("minimum_sbc_version"), "{err5}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deploy_prunes_in_tree_database_dir_from_root_chown_and_preserves_0600() {
    let dir = std::env::temp_dir().join(format!("sbm-in-tree-db-perms-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (mut settings, _) = setup_fixture_repo(&dir);
    settings.database_path = PathBuf::from("data/sbm.db");
    let mut raw = live_runner(&settings, (5, 5));
    raw.existing_remote_yaml = Some(
        "sing_box_version: 1.14.10\ndatabase_path: /opt/sing-box-manager/data/sbm.db\nportal:\n  host: vpn.example.com\n  health_host: 127.0.0.1\n  health_port: 47070\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
            .into(),
    );
    let runner = Arc::new(raw);
    let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
    let opts = fixture_deploy_opts(&dir);
    deploy_remote(&session, &settings, &opts).unwrap();

    let calls = runner.calls.lock().unwrap();
    let lockdown = calls
        .iter()
        .find(|c| c.contains("-path '/opt/sing-box-manager/data' -prune"))
        .expect("expected in-tree state subtree to be pruned during root lockdown");
    assert!(
        !lockdown.contains("chown -R root:"),
        "in-tree DB lockdown must never run unpruned recursive chown root: {lockdown}"
    );
    assert!(
        !lockdown.contains("chmod -R "),
        "in-tree DB lockdown must never run unpruned recursive chmod: {lockdown}"
    );
    assert!(
        lockdown.contains("sudo find '/opt/sing-box-manager/data' -type f -exec chmod 0600 {} +"),
        "in-tree state files must stay 0600: {lockdown}"
    );

    // Reserved in-tree absolute paths (e.g. /opt/sing-box-manager/config/sbm.db) must be rejected.
    let mut bad_settings = settings.clone();
    bad_settings.database_path = PathBuf::from("/opt/sing-box-manager/config/sbm.db");
    let err =
        lock_down_remote_root(&session, &bad_settings, "/opt/sing-box-manager", true).unwrap_err();
    assert!(err.contains("dedicated state directory"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}
