use super::*;
use crate::quota_sync::{QuotaSyncReport, SyncFailureKind};
use crate::{
    config::{QuotaSyncInterval, generate_hex_secret},
    ssh::CmdOutput,
};
use std::cell::RefCell;
use std::{ffi::OsStr, process::Command, time::Duration};

struct FakeSystemd {
    linux: bool,
    linger: Option<bool>,
    reachable: bool,
    fail_on: Option<&'static str>,
    timer_props: String,
    service_props: String,
    start_exit_code: i32,
    sops_path: PathBuf,
    ssh_path: PathBuf,
    calls: RefCell<Vec<String>>,
}

impl FakeSystemd {
    fn healthy() -> Self {
        Self {
                linux: true,
                linger: Some(true),
                reachable: true,
                fail_on: None,
                timer_props: "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=waiting\nNeedDaemonReload=no\nTimersCalendar={ OnCalendar=*-*-* *:00/15:00 ; next_elapse=Tue 2026-12-29 15:00:00 UTC }\nNextElapseUSecRealtime=Tue 2026-12-29 15:00:00 UTC\nLastTriggerUSec=Tue 2026-12-29 14:45:00 UTC\n".into(),
                service_props: "LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nNeedDaemonReload=no\nExecMainStatus=0\nExecMainExitTimestamp=Tue 2026-12-29 14:45:03 UTC\n".into(),
                start_exit_code: 0,
                sops_path: PathBuf::from("/usr/bin/sops"),
                ssh_path: PathBuf::from("/usr/bin/ssh"),
                calls: RefCell::new(Vec::new()),
            }
    }
}

impl SystemdRunner for FakeSystemd {
    fn is_linux(&self) -> bool {
        self.linux
    }

    fn run(&self, program: &str, args: &[&str], _timeout: Duration) -> Result<CmdOutput, String> {
        let joined = format!("{program} {}", args.join(" "));
        self.calls.borrow_mut().push(joined.clone());
        if let Some(needle) = self.fail_on
            && joined.contains(needle)
        {
            return Ok(CmdOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("simulated failure on {needle}"),
            });
        }
        if program == "loginctl" {
            return match self.linger {
                Some(true) => Ok(CmdOutput {
                    exit_code: 0,
                    stdout: "yes\n".into(),
                    stderr: String::new(),
                }),
                Some(false) => Ok(CmdOutput {
                    exit_code: 0,
                    stdout: "no\n".into(),
                    stderr: String::new(),
                }),
                None => Ok(CmdOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: "unavailable".into(),
                }),
            };
        }
        if args.contains(&"show-environment") {
            return if self.reachable {
                Ok(CmdOutput::default())
            } else {
                Ok(CmdOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: "Failed to connect to bus".into(),
                })
            };
        }
        if args.contains(&"show") && args.contains(&TIMER_UNIT_NAME) {
            return Ok(CmdOutput {
                exit_code: 0,
                stdout: self.timer_props.clone(),
                stderr: String::new(),
            });
        }
        if args.contains(&"show") && args.contains(&SERVICE_UNIT_NAME) {
            return Ok(CmdOutput {
                exit_code: 0,
                stdout: self.service_props.clone(),
                stderr: String::new(),
            });
        }
        if args.contains(&"start") && args.contains(&SERVICE_UNIT_NAME) {
            return Ok(CmdOutput {
                exit_code: self.start_exit_code,
                stdout: String::new(),
                stderr: if self.start_exit_code == 0 {
                    String::new()
                } else {
                    "Job failed".into()
                },
            });
        }
        Ok(CmdOutput::default())
    }

    fn current_user(&self) -> Option<String> {
        Some("operator".into())
    }

    fn resolve_binary(&self, name: &str) -> Option<PathBuf> {
        match name {
            "sops" => Some(self.sops_path.clone()),
            "ssh" => Some(self.ssh_path.clone()),
            _ => Some(PathBuf::from(format!("/usr/bin/{name}"))),
        }
    }
}

fn setup_sops_fixture(
    dir: &Path,
    yaml_body: &str,
    key_content: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let bin_dir = dir.join("sbm-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let sbm_bin = bin_dir.join("sbm");
    fs::write(&sbm_bin, "#!/bin/sh\nexit 0\n").unwrap();

    let key_path = dir.join("age-keys.txt");
    fs::write(&key_path, key_content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let inv_path = dir.join("inventory.sops.yaml");
    fs::write(&inv_path, yaml_body).unwrap();
    (sbm_bin, inv_path, key_path)
}

#[test]
fn calendar_expressions_and_rendered_units_validate_for_all_eight_intervals() {
    let cases = [
        ("5m", "*:0/5", 30),
        ("6m", "*:0/6", 36),
        ("10m", "*:0/10", 60),
        ("12m", "*:0/12", 60),
        ("15m", "*:0/15", 60),
        ("20m", "*:0/20", 60),
        ("30m", "*:0/30", 60),
        ("60m", "*:00", 60),
    ];
    let has_analyze =
        resolve_binary_on_path("systemd-analyze", env::var_os("PATH").as_deref()).is_some();

    for (raw, expected_cal, expected_delay) in cases {
        let interval = QuotaSyncInterval::parse(raw).unwrap();
        assert_eq!(calendar_expr(interval), expected_cal);
        assert_eq!(randomized_delay_secs(interval), expected_delay);

        let rendered = render_timer_units(&QuotaTimerUnitParams {
            interval,
            sbm_binary: PathBuf::from("/usr/bin/true"),
            inventory_path: PathBuf::from("/etc/sbm/inventory.sops.yaml"),
            age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
            sops_binary: PathBuf::from("/nonexistent-dir/sops"),
            ssh_binary: PathBuf::from("/nonexistent-dir/ssh"),
        })
        .unwrap();
        assert_eq!(
            rendered.service,
            format!(
                "# sbm-managed: quota-sync-timer
# sbm-schema: 1
# sbm-interval: {raw}
# sbm-inventory: /etc/sbm/inventory.sops.yaml
# sbm-binary: /usr/bin/true
# sbm-age-key: /etc/sbm/age/keys.txt
[Unit]
Description=Sync sbm provider quotas and reconcile enforcement

[Service]
Type=oneshot
UnsetEnvironment=SOPS_AGE_KEY SOPS_AGE_KEY_CMD SSH_AUTH_SOCK
Environment=PATH=/nonexistent-dir:/usr/local/bin:/usr/bin:/bin
Environment=SOPS_AGE_KEY_FILE=/etc/sbm/age/keys.txt
ExecStart=/usr/bin/true --config /etc/sbm/inventory.sops.yaml quota sync --notify
TimeoutStartSec=300
NoNewPrivileges=yes
"
            )
        );
        assert_eq!(
            rendered.timer,
            format!(
                "# sbm-managed: quota-sync-timer
# sbm-schema: 1
# sbm-interval: {raw}
# sbm-inventory: /etc/sbm/inventory.sops.yaml
[Unit]
Description=Sync sbm quotas every {raw}

[Timer]
OnCalendar={expected_cal}
AccuracySec=15s
RandomizedDelaySec={expected_delay}s
Persistent=true
Unit=sbm-quota-sync.service

[Install]
WantedBy=timers.target
"
            )
        );
        assert!(rendered.service.contains(MANAGED_MARKER));
        assert!(rendered.timer.contains(MANAGED_MARKER));
        assert!(
            rendered
                .service
                .contains("UnsetEnvironment=SOPS_AGE_KEY SOPS_AGE_KEY_CMD SSH_AUTH_SOCK")
        );
        assert!(rendered.service.contains(
            "ExecStart=/usr/bin/true --config /etc/sbm/inventory.sops.yaml quota sync --notify"
        ));
        assert!(
            rendered
                .timer
                .contains(&format!("OnCalendar={expected_cal}"))
        );
        assert!(rendered.timer.contains("AccuracySec=15s"));
        assert!(
            rendered
                .timer
                .contains(&format!("RandomizedDelaySec={expected_delay}s"))
        );
        assert!(rendered.timer.contains("Persistent=true"));

        if has_analyze && cfg!(target_os = "linux") {
            let cal_out = Command::new("systemd-analyze")
                .args(["calendar", expected_cal])
                .output()
                .expect("run systemd-analyze calendar");
            assert!(
                cal_out.status.success(),
                "systemd-analyze calendar {expected_cal} failed: {}",
                String::from_utf8_lossy(&cal_out.stderr)
            );
        }
    }

    // Static unit verification with `systemd-analyze --user verify` on Linux.
    if has_analyze && cfg!(target_os = "linux") {
        let dir = env::temp_dir().join(format!(
            "sbm-unit-verify-{}",
            generate_hex_secret(8).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rendered = render_timer_units(&QuotaTimerUnitParams {
            interval: QuotaSyncInterval::parse("60m").unwrap(),
            sbm_binary: PathBuf::from("/usr/bin/true"),
            inventory_path: PathBuf::from("/etc/sbm/inventory.sops.yaml"),
            age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
            sops_binary: PathBuf::from("/nonexistent-dir/sops"),
            ssh_binary: PathBuf::from("/nonexistent-dir/ssh"),
        })
        .unwrap();
        let svc = dir.join(SERVICE_UNIT_NAME);
        let tmr = dir.join(TIMER_UNIT_NAME);
        fs::write(&svc, &rendered.service).unwrap();
        fs::write(&tmr, &rendered.timer).unwrap();
        let out = Command::new("systemd-analyze")
            .args(["--user", "verify"])
            .arg(&svc)
            .arg(&tmr)
            .output()
            .expect("run systemd-analyze verify");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "systemd-analyze verify failed: {stderr}"
        );
        assert!(
            !stderr.contains("sbm-quota-sync"),
            "systemd-analyze warned about our units: {stderr}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn path_validation_rejects_injection_and_dev_binaries() {
    for bad in [
        "relative/path",
        "/tmp/bad%h/sbm",
        "/tmp/bad$USER/sbm",
        "/tmp/has space/sbm",
        "/tmp/has\nnewline/sbm",
        "/tmp/quote\"dir/sbm",
        "/tmp/semi;dir/sbm",
    ] {
        assert!(
            validate_systemd_path("test", Path::new(bad)).is_err(),
            "must reject {bad:?}"
        );
    }
    assert!(
        validate_stable_sbm_binary(Path::new("/srv/repo/target/debug/sbm"))
            .unwrap_err()
            .contains("development build")
    );
    assert!(
        validate_stable_sbm_binary(Path::new("/srv/repo/target/release/sbm"))
            .unwrap_err()
            .contains("development build")
    );
    assert!(validate_stable_sbm_binary(Path::new("/usr/local/bin/sbm")).is_ok());
}

#[cfg(unix)]
#[test]
fn path_resolution_preserves_symlinks_and_prevents_sbm_sibling_shadowing() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = env::temp_dir().join(format!("sbm-path-res-{}", generate_hex_secret(8).unwrap()));
    let store_dir = dir.join("store");
    let snap_bin = dir.join("snap-bin");
    let ssh_dir = dir.join("ssh-bin");
    let sbm_dir = dir.join("sbm-dir");
    for d in [&store_dir, &snap_bin, &ssh_dir, &sbm_dir] {
        fs::create_dir_all(d).unwrap();
    }
    let real_sops = store_dir.join("sops-3.9.0");
    fs::write(&real_sops, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&real_sops, fs::Permissions::from_mode(0o755)).unwrap();
    // Symlinked `snap-bin/sops -> store/sops-3.9.0` (analogous to /snap/bin/sops -> /usr/bin/snap)
    let linked_sops = snap_bin.join("sops");
    symlink(&real_sops, &linked_sops).unwrap();

    let real_ssh = ssh_dir.join("ssh");
    fs::write(&real_ssh, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&real_ssh, fs::Permissions::from_mode(0o755)).unwrap();

    // Put a rogue `sops` beside `sbm` in `sbm_dir` — must NOT enter PATH or shadow `snap_bin/sops`!
    let sbm_bin = sbm_dir.join("sbm");
    let rogue_sops = sbm_dir.join("sops");
    for p in [&sbm_bin, &rogue_sops] {
        fs::write(p, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Non-executable file earlier on PATH is skipped.
    let nonexec_dir = dir.join("nonexec");
    fs::create_dir_all(&nonexec_dir).unwrap();
    fs::write(nonexec_dir.join("sops"), "not executable").unwrap();
    fs::set_permissions(nonexec_dir.join("sops"), fs::Permissions::from_mode(0o644)).unwrap();

    let lookup_path = format!(
        "{}:{}:{}",
        nonexec_dir.display(),
        snap_bin.display(),
        ssh_dir.display()
    );
    let found_sops = resolve_binary_on_path("sops", Some(OsStr::new(&lookup_path))).unwrap();
    assert_eq!(found_sops, linked_sops);

    let rendered = render_timer_units(&QuotaTimerUnitParams {
        interval: QuotaSyncInterval::parse("15m").unwrap(),
        sbm_binary: sbm_bin,
        inventory_path: PathBuf::from("/etc/sbm/inventory.sops.yaml"),
        age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
        sops_binary: found_sops,
        ssh_binary: real_ssh,
    })
    .unwrap();
    let path_env = rendered
        .service
        .lines()
        .find_map(|line| line.strip_prefix("Environment=PATH="))
        .unwrap();
    assert!(path_env.contains(&snap_bin.display().to_string()));
    assert!(!path_env.contains(&sbm_dir.display().to_string()));
    assert!(!path_env.contains(&store_dir.display().to_string()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oneshot_service_health_requires_loaded_and_treats_inactive_success_as_healthy() {
    assert!(is_oneshot_service_healthy(
        "loaded",
        "inactive",
        "success",
        Some(0)
    ));
    assert!(is_oneshot_service_healthy(
        "loaded",
        "activating",
        "success",
        Some(0)
    ));
    assert!(!is_oneshot_service_healthy(
        "not-found",
        "inactive",
        "success",
        Some(0)
    ));
    assert!(!is_oneshot_service_healthy("loaded", "inactive", "", None));
    assert!(!is_oneshot_service_healthy(
        "loaded",
        "failed",
        "exit-code",
        Some(1)
    ));
    assert!(!is_oneshot_service_healthy(
        "loaded",
        "inactive",
        "timeout",
        Some(0)
    ));
    assert!(!is_oneshot_service_healthy(
        "loaded",
        "inactive",
        "success",
        Some(1)
    ));
}

#[test]
fn status_works_without_decryptable_inventory_and_checks_schedule_reload_and_inventory_binding() {
    let dir = env::temp_dir().join(format!(
        "sbm-timer-status-{}",
        generate_hex_secret(8).unwrap()
    ));
    let unit_dir = dir.join("systemd/user");
    fs::create_dir_all(&unit_dir).unwrap();
    let state_path = dir.join("state/quota-sync-alert.json");
    fs::create_dir_all(state_path.parent().unwrap()).unwrap();

    let rendered = render_timer_units(&QuotaTimerUnitParams {
        interval: QuotaSyncInterval::parse("15m").unwrap(),
        sbm_binary: PathBuf::from("/usr/local/bin/sbm"),
        inventory_path: PathBuf::from("/etc/sbm/inventory.sops.yaml"),
        age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
        sops_binary: PathBuf::from("/nonexistent-dir/sops"),
        ssh_binary: PathBuf::from("/nonexistent-dir/ssh"),
    })
    .unwrap();
    fs::write(unit_dir.join(SERVICE_UNIT_NAME), &rendered.service).unwrap();
    fs::write(unit_dir.join(TIMER_UNIT_NAME), &rendered.timer).unwrap();

    // 1. Healthy managed timer even when inventory cannot be decrypted!
    let fake = FakeSystemd::healthy();
    let st = status_with(
        &fake,
        Some(&unit_dir),
        Some(&state_path),
        Err("sops decryption failed: missing Age key".into()),
    );
    assert_eq!(st.health, TimerHealth::Healthy);
    assert!(st.installed && st.managed);
    assert!(st.service.as_ref().unwrap().healthy);
    assert!(st.inventory_error.is_some());

    // 2. Drop-in overriding OnCalendar (TimersCalendar != *:00/15:00) + NeedDaemonReload=yes
    //    are caught even when metadata comments still say 15m!
    let mut fake_dropin = FakeSystemd::healthy();
    fake_dropin.timer_props = "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=waiting\nNeedDaemonReload=yes\nTimersCalendar={ OnCalendar=*-*-* *:00/30:00 ; next_elapse=Tue 2026-12-29 15:00:00 UTC }\n".into();
    let st_dropin = status_with(
        &fake_dropin,
        Some(&unit_dir),
        Some(&state_path),
        Ok(DesiredTimerConfig {
            interval: "15m".into(),
            calendar: "*:0/15".into(),
            normalized_calendar_suffix: "*:00/15:00".into(),
            required_freshness_secs: 2700,
            alerts_enabled: true,
            inventory_path: "/etc/sbm/inventory.sops.yaml".into(),
        }),
    );
    assert_eq!(st_dropin.health, TimerHealth::Warning);
    assert!(
        st_dropin
            .drift_reasons
            .iter()
            .any(|d| d.contains("effective systemd OnCalendar"))
    );
    assert!(
        st_dropin
            .drift_reasons
            .iter()
            .any(|d| d.contains("daemon-reload needed"))
    );

    // 3. Alert state from a DIFFERENT inventory does NOT mark this timer Failed!
    let foreign_alert = AlertState {
        inventory_path: Some("/etc/sbm/other-fleet.sops.yaml".into()),
        consecutive_failures: 5,
        last_failure_kind: Some(SyncFailureKind::PortalTransport),
        portal_freshness_drift: true,
        ..AlertState::default()
    };
    fs::write(&state_path, serde_json::to_vec(&foreign_alert).unwrap()).unwrap();
    let st_mismatch = status_with(
        &fake,
        Some(&unit_dir),
        Some(&state_path),
        Err("unavailable".into()),
    );
    assert!(st_mismatch.alert_state_mismatched_inventory);
    assert_eq!(st_mismatch.health, TimerHealth::Warning);
    assert!(
        !st_mismatch
            .issues
            .iter()
            .any(|i| i.contains("5 consecutive sync failure"))
    );

    // 4. Matching-inventory alert state failures mark Failed.
    let matching_alert = AlertState {
        inventory_path: Some("/etc/sbm/inventory.sops.yaml".into()),
        consecutive_failures: 2,
        last_failure_kind: Some(SyncFailureKind::PortalTransport),
        last_portal_freshness_secs: Some(2700),
        portal_freshness_drift: true,
        ..AlertState::default()
    };
    fs::write(&state_path, serde_json::to_vec(&matching_alert).unwrap()).unwrap();
    let mut fake_failed = FakeSystemd::healthy();
    fake_failed.service_props = "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=1\n".into();
    let st_fail = status_with(
        &fake_failed,
        Some(&unit_dir),
        Some(&state_path),
        Err("unavailable".into()),
    );
    assert_eq!(st_fail.health, TimerHealth::Failed);
    assert!(!st_fail.service.as_ref().unwrap().healthy);
    assert!(
        st_fail
            .issues
            .iter()
            .any(|i| i.contains("2 consecutive sync failure"))
    );

    // 5. `check_summary_with` short-circuits with ZERO subprocesses when NotInstalled.
    let empty_dir = dir.join("empty-systemd");
    let fake_zero = FakeSystemd::healthy();
    let s30 = ServerSettings::load_from_yaml_str(
            "sing_box_version: 1.14.10\nquota_sync:\n  interval: 30m\nnodes:\n  main:\n    host: main.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n",
            "fixture.yaml",
            None,
        )
        .unwrap();
    let summary = check_summary_with(&fake_zero, &s30, Some(&empty_dir), None).unwrap();
    assert!(!summary.installed);
    assert_eq!(summary.health, TimerHealth::NotInstalled);
    assert!(
        fake_zero.calls.borrow().is_empty(),
        "NotInstalled check must run zero subprocesses, ran: {:?}",
        fake_zero.calls.borrow()
    );

    // 6. local_interval_drift_notice_in detects deploy-time interval lag.
    let notice = local_interval_drift_notice_in(&unit_dir, &s30).unwrap();
    assert!(notice.contains("15m") && notice.contains("30m"), "{notice}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn uninstall_protects_absent_foreign_and_failing_disable_then_removes_managed() {
    let dir = env::temp_dir().join(format!(
        "sbm-timer-uninstall-{}",
        generate_hex_secret(8).unwrap()
    ));
    let unit_dir = dir.join("systemd/user");
    fs::create_dir_all(&unit_dir).unwrap();
    let state_path = dir.join("state/quota-sync-alert.json");
    let alert_lock = dir.join("state/quota-sync-alert.lock");
    fs::create_dir_all(state_path.parent().unwrap()).unwrap();
    fs::write(&state_path, "{}").unwrap();

    // 1. NotInstalled uninstall MUST NOT invoke disable/stop/reset-failed!
    let fake_absent = FakeSystemd::healthy();
    let absent_res = uninstall_with(&fake_absent, &unit_dir, None).unwrap();
    assert!(!absent_res.removed_service && !absent_res.removed_timer);
    assert!(
        !fake_absent
            .calls
            .borrow()
            .iter()
            .any(|c| c.contains("disable") || c.contains("stop") || c.contains("reset-failed")),
        "absent uninstall must not touch systemd units: {:?}",
        fake_absent.calls.borrow()
    );

    // 2. Unmanaged local unit MUST NOT be removed.
    fs::write(
        unit_dir.join(SERVICE_UNIT_NAME),
        "[Unit]\nDescription=Manual unit\n",
    )
    .unwrap();
    let err = uninstall_with(
        &FakeSystemd::healthy(),
        &unit_dir,
        Some((&state_path, &alert_lock)),
    )
    .unwrap_err();
    assert!(err.contains("unmanaged"), "{err}");
    assert!(unit_dir.join(SERVICE_UNIT_NAME).exists());
    assert!(state_path.exists());

    // Write managed units.
    let rendered = render_timer_units(&QuotaTimerUnitParams {
        interval: QuotaSyncInterval::parse("15m").unwrap(),
        sbm_binary: PathBuf::from("/usr/local/bin/sbm"),
        inventory_path: PathBuf::from("/etc/sbm/inventory.sops.yaml"),
        age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
        sops_binary: PathBuf::from("/nonexistent-dir/sops"),
        ssh_binary: PathBuf::from("/nonexistent-dir/ssh"),
    })
    .unwrap();
    fs::write(unit_dir.join(SERVICE_UNIT_NAME), &rendered.service).unwrap();
    fs::write(unit_dir.join(TIMER_UNIT_NAME), &rendered.timer).unwrap();

    // 3. Foreign FragmentPath (/etc/systemd/user/...) refuses uninstall!
    let mut fake_foreign = FakeSystemd::healthy();
    fake_foreign.timer_props = "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=waiting\nFragmentPath=/etc/systemd/user/sbm-quota-sync.timer\n".into();
    assert!(
        uninstall_with(&fake_foreign, &unit_dir, None)
            .unwrap_err()
            .contains("unmanaged")
    );

    // 4. Failing `disable --now` returns Err and leaves managed files intact.
    let mut fake_disable_fail = FakeSystemd::healthy();
    fake_disable_fail.fail_on = Some("disable --now");
    assert!(
        uninstall_with(&fake_disable_fail, &unit_dir, None)
            .unwrap_err()
            .contains("disable --now")
    );
    assert!(unit_dir.join(SERVICE_UNIT_NAME).exists());
    assert!(unit_dir.join(TIMER_UNIT_NAME).exists());

    // 5. Clean managed uninstall removes both units and purges alert state under lock.
    let fake_ok = FakeSystemd::healthy();
    let res = uninstall_with(&fake_ok, &unit_dir, Some((&state_path, &alert_lock))).unwrap();
    assert!(res.removed_service && res.removed_timer && res.purged_alert_state);
    assert!(!unit_dir.join(SERVICE_UNIT_NAME).exists());
    assert!(!unit_dir.join(TIMER_UNIT_NAME).exists());
    assert!(!state_path.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn run_now_rejects_mismatched_config_separates_exit_codes_and_detects_busy_skip() {
    let dir = env::temp_dir().join(format!("sbm-timer-run-{}", generate_hex_secret(8).unwrap()));
    let unit_dir = dir.join("systemd/user");
    fs::create_dir_all(&unit_dir).unwrap();
    let state_path = dir.join("state/quota-sync-alert.json");
    fs::create_dir_all(state_path.parent().unwrap()).unwrap();
    let fake = FakeSystemd::healthy();

    assert!(
        run_now_with(
            &fake,
            &unit_dir,
            Some(&state_path),
            None,
            Err("unavailable".into())
        )
        .unwrap_err()
        .contains("not installed")
    );

    let rendered = render_timer_units(&QuotaTimerUnitParams {
        interval: QuotaSyncInterval::parse("15m").unwrap(),
        sbm_binary: PathBuf::from("/usr/local/bin/sbm"),
        inventory_path: PathBuf::from("/etc/sbm/inventory-a.sops.yaml"),
        age_key_path: PathBuf::from("/etc/sbm/age/keys.txt"),
        sops_binary: PathBuf::from("/nonexistent-dir/sops"),
        ssh_binary: PathBuf::from("/nonexistent-dir/ssh"),
    })
    .unwrap();
    fs::write(unit_dir.join(SERVICE_UNIT_NAME), &rendered.service).unwrap();
    fs::write(unit_dir.join(TIMER_UNIT_NAME), &rendered.timer).unwrap();

    // Explicit `--config` pointing to inventory-b MUST be rejected BEFORE starting service.
    let err_mismatch = run_now_with(
        &fake,
        &unit_dir,
        Some(&state_path),
        Some("/etc/sbm/inventory-b.sops.yaml"),
        Err("unavailable".into()),
    )
    .unwrap_err();
    assert!(err_mismatch.contains("bound to"), "{err_mismatch}");
    assert!(
        !fake
            .calls
            .borrow()
            .iter()
            .any(|c| c.contains("start sbm-quota-sync.service"))
    );

    // Stale systemd unit cache (NeedDaemonReload=yes) MUST reject BEFORE starting service.
    let mut fake_reload = FakeSystemd::healthy();
    fake_reload.service_props = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nNeedDaemonReload=yes\nExecMainStatus=0\n".into();
    let err_reload = run_now_with(
        &fake_reload,
        &unit_dir,
        Some(&state_path),
        Some("/etc/sbm/inventory-a.sops.yaml"),
        Err("unavailable".into()),
    )
    .unwrap_err();
    assert!(err_reload.contains("NeedDaemonReload"), "{err_reload}");
    assert!(
        !fake_reload
            .calls
            .borrow()
            .iter()
            .any(|c| c.contains("start sbm-quota-sync.service"))
    );

    // Distinct systemctl exit code (1) vs service ExecMainStatus (42).
    let mut fake_fail42 = FakeSystemd::healthy();
    fake_fail42.start_exit_code = 1;
    fake_fail42.service_props = "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=42\n".into();
    let fail_out = run_now_with(
        &fake_fail42,
        &unit_dir,
        Some(&state_path),
        Some("/etc/sbm/inventory-a.sops.yaml"),
        Err("unavailable".into()),
    )
    .unwrap();
    assert!(!fail_out.succeeded);
    assert_eq!(fail_out.systemctl_exit_code, 1);
    assert_eq!(fail_out.service_exit_code, Some(42));
    assert_eq!(fail_out.service_result.as_deref(), Some("exit-code"));

    // Active/activating service after `systemctl start` MUST NOT report succeeded.
    let mut fake_still_activating = FakeSystemd::healthy();
    fake_still_activating.service_props =
            "LoadState=loaded\nActiveState=activating\nSubState=start\nResult=success\nExecMainStatus=0\n"
                .into();
    let act_out = run_now_with(
        &fake_still_activating,
        &unit_dir,
        Some(&state_path),
        Some("/etc/sbm/inventory-a.sops.yaml"),
        Err("unavailable".into()),
    )
    .unwrap();
    assert!(!act_out.succeeded);

    // Lock-busy skip (systemctl exits 0 while service records consecutive_busy 0 -> 1 without
    // advancing last_success_at) MUST set skipped_busy=true and succeeded=false!
    struct BusyOnStartRunner {
        inner: FakeSystemd,
        state_path: PathBuf,
    }
    impl SystemdRunner for BusyOnStartRunner {
        fn is_linux(&self) -> bool {
            true
        }
        fn run(
            &self,
            program: &str,
            args: &[&str],
            timeout: Duration,
        ) -> Result<CmdOutput, String> {
            if args.contains(&"start") && args.contains(&SERVICE_UNIT_NAME) {
                let busy_state = AlertState {
                    inventory_path: Some("/etc/sbm/inventory-a.sops.yaml".into()),
                    consecutive_busy: 1,
                    ..AlertState::default()
                };
                fs::write(&self.state_path, serde_json::to_vec(&busy_state).unwrap()).unwrap();
            }
            self.inner.run(program, args, timeout)
        }
        fn current_user(&self) -> Option<String> {
            self.inner.current_user()
        }
        fn resolve_binary(&self, name: &str) -> Option<PathBuf> {
            self.inner.resolve_binary(name)
        }
    }
    let _ = fs::remove_file(&state_path);
    let busy_runner = BusyOnStartRunner {
        inner: FakeSystemd::healthy(),
        state_path: state_path.clone(),
    };
    let busy_out = run_now_with(
        &busy_runner,
        &unit_dir,
        Some(&state_path),
        None,
        Err("unavailable".into()),
    )
    .unwrap();
    assert!(busy_out.skipped_busy);
    assert!(!busy_out.succeeded);

    // Foreign-bound alert state left untouched by a busy skip MUST also set skipped_busy=true!
    let foreign_state = AlertState {
        inventory_path: Some("/etc/sbm/other-fleet.sops.yaml".into()),
        consecutive_failures: 1,
        ..AlertState::default()
    };
    fs::write(&state_path, serde_json::to_vec(&foreign_state).unwrap()).unwrap();
    let foreign_skip = run_now_with(
        &fake,
        &unit_dir,
        Some(&state_path),
        Some("/etc/sbm/inventory-a.sops.yaml"),
        Err("unavailable".into()),
    )
    .unwrap();
    assert!(foreign_skip.skipped_busy);
    assert!(!foreign_skip.succeeded);

    let _ = fs::remove_file(&state_path);
    let clean = run_now_with(
        &fake,
        &unit_dir,
        Some(&state_path),
        Some("/etc/sbm/inventory-a.sops.yaml"),
        Err("unavailable".into()),
    )
    .unwrap();
    assert!(clean.succeeded && !clean.skipped_busy);
    assert_eq!(clean.systemctl_exit_code, 0);
    assert_eq!(clean.service_exit_code, Some(0));

    // Strict calendar matching rejects weekday-only overrides, missing calendars, and duplicates.
    assert!(timers_calendar_matches_exact(
        &["{ OnCalendar=*-*-* *:00/15:00 ; next_elapse=x }".into()],
        "*:00/15:00"
    ));
    assert!(!timers_calendar_matches_exact(
        &["{ OnCalendar=Mon *-*-* *:00/15:00 ; next_elapse=x }".into()],
        "*:00/15:00"
    ));
    assert!(!timers_calendar_matches_exact(&[], "*:00/15:00"));
    assert!(!timers_calendar_matches_exact(
        &[
            "{ OnCalendar=*-*-* *:00/15:00 ; next_elapse=x }".into(),
            "{ OnCalendar=*-*-* *:00/30:00 ; next_elapse=y }".into(),
        ],
        "*:00/15:00"
    ));
    assert!(!is_benign_unit_missing(
        "Failed to connect to bus: No such file or directory"
    ));
    assert!(is_benign_unit_missing(
        "Unit sbm-quota-sync.timer not loaded."
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn install_preflight_sops_isolation_exact_key_mode_and_pure_edge() {
    use std::os::unix::fs::PermissionsExt;
    let dir = env::temp_dir().join(format!(
        "sbm-timer-install-{}",
        generate_hex_secret(8).unwrap()
    ));
    let unit_dir = dir.join("user");
    let dotfiles = dir.join("dotfiles");
    fs::create_dir_all(&dotfiles).unwrap();
    std::os::unix::fs::symlink(&dotfiles, &unit_dir).unwrap();

    let pure_edge_yaml = "\
sing_box_version: 1.14.10
portal:
  node: main
quota_sync:
  interval: 30m
nodes:
  main:
    host: main.example.com
    ip: 198.51.100.1
    ssh_target: root@main.example.com
    tls:
      enabled: false
  edge1:
    host: edge1.example.com
    ip: 198.51.100.2
    ssh_target: root@edge1.example.com
    access: default
    tls:
      enabled: false
sops:
  age: []
";
    let (sbm_bin, inv_path, key_path) = setup_sops_fixture(&dir, pure_edge_yaml, "VALID-AGE-KEY\n");

    // Build mock `sops` that FAILS if SOPS_AGE_KEY or SOPS_AGE_KEY_CMD is set, or if
    // SOPS_AGE_KEY_FILE does not contain VALID-AGE-KEY!
    let mock_bin = dir.join("mock-bin");
    fs::create_dir_all(&mock_bin).unwrap();
    let mock_sops = mock_bin.join("sops");
    fs::write(
            &mock_sops,
            "#!/bin/sh\n\
             if [ -n \"${SOPS_AGE_KEY:-}\" ] || [ -n \"${SOPS_AGE_KEY_CMD:-}\" ]; then\n\
               echo 'leaked interactive age env' >&2; exit 2;\n\
             fi\n\
             grep -q 'VALID-AGE-KEY' \"$SOPS_AGE_KEY_FILE\" || { echo 'wrong key file' >&2; exit 3; }\n\
             awk '/^sops:/{exit} {sub(/ENC[[]fixture[]]/, \"fixture\"); print}' \"$2\"\n",
        )
        .unwrap();
    fs::set_permissions(&mock_sops, fs::Permissions::from_mode(0o755)).unwrap();
    let mock_ssh = mock_bin.join("ssh");
    fs::write(&mock_ssh, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&mock_ssh, fs::Permissions::from_mode(0o755)).unwrap();

    let make_fake = || {
        let mut f = FakeSystemd::healthy();
        f.sops_path = mock_sops.clone();
        f.ssh_path = mock_ssh.clone();
        f.timer_props =
            "LoadState=not-found\nUnitFileState=\nActiveState=inactive\nSubState=dead\n".into();
        f.service_props =
            "LoadState=not-found\nActiveState=inactive\nSubState=dead\nResult=\n".into();
        f
    };

    // 1. Exact Age key mode enforcement: reject 0644, 0700, 0200, 0000; accept 0400 & 0600.
    for bad_mode in [0o644, 0o700, 0o200, 0o000] {
        fs::set_permissions(&key_path, fs::Permissions::from_mode(bad_mode)).unwrap();
        let err = validate_age_key_file(&key_path).unwrap_err();
        assert!(err.contains("expected 0600"), "mode {bad_mode:04o}: {err}");
    }
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(validate_age_key_file(&key_path).is_ok());
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 2. Wrong key file MUST fail preflight even if interactive shell had SOPS_AGE_KEY set.
    if env::var_os("SBM_ISOLATED_SOPS_CHILD").is_none() {
        let status = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "quota_timer::tests::install_preflight_sops_isolation_exact_key_mode_and_pure_edge",
            ])
            .env("SBM_ISOLATED_SOPS_CHILD", "1")
            .env("SOPS_AGE_KEY", "INTERACTIVE-KEY-MUST-BE-REMOVED")
            .env("SOPS_AGE_KEY_CMD", "echo must-be-removed")
            .status()
            .unwrap();
        assert!(status.success());
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let inputs = InstallInputs {
        unit_dir: &unit_dir,
        sbm_binary: &sbm_bin,
        inventory_path: &inv_path,
        age_key_path: &key_path,
        adopt: false,
        shell_has_inline_age_key: true,
    };
    let wrong_key = dir.join("wrong-age.txt");
    fs::write(&wrong_key, "WRONG-KEY\n").unwrap();
    fs::set_permissions(&wrong_key, fs::Permissions::from_mode(0o600)).unwrap();
    let err_wrong_key = install_with(
        &make_fake(),
        &InstallInputs {
            age_key_path: &wrong_key,
            ..inputs
        },
        |_| unreachable!(),
        |_| unreachable!(),
    )
    .unwrap_err();
    assert!(err_wrong_key.contains("wrong key file"), "{err_wrong_key}");

    let plain = dir.join("inventory.yaml");
    fs::write(&plain, pure_edge_yaml).unwrap();
    let err = install_with(
        &make_fake(),
        &InstallInputs {
            inventory_path: &plain,
            ..inputs
        },
        |_| unreachable!(),
        |_| unreachable!(),
    )
    .unwrap_err();
    assert!(err.contains("SOPS-encrypted"), "{err}");

    let env_only = pure_edge_yaml.replace(
        "    access: default",
        "    access: default\n    provider: {type: kiwivm, veid: 123456, api_key_env: TEST_KEY}",
    );
    fs::write(&inv_path, env_only).unwrap();
    let err = install_with(
        &make_fake(),
        &inputs,
        |_| unreachable!(),
        |_| unreachable!(),
    )
    .unwrap_err();
    assert!(
        err.contains("inline provider api_key") && err.contains("edge1"),
        "{err}"
    );

    let smtp = pure_edge_yaml.replace("nodes:", "notifications:\n  email: {host: smtp.example.com, port: 587, username: op@example.com, password: 'ENC[fixture]'}\nnodes:");
    fs::write(&inv_path, smtp).unwrap();
    let err = install_with(
        &make_fake(),
        &inputs,
        |_| {
            Err(notify::DeliveryError {
                kind: notify::DeliveryErrorKind::Auth,
                message: "fixture failure".into(),
            })
        },
        |_| unreachable!(),
    )
    .unwrap_err();
    assert!(err.contains("SMTP preflight failed (auth)"), "{err}");
    assert!(!unit_dir.join(SERVICE_UNIT_NAME).exists());
    fs::write(&inv_path, pure_edge_yaml).unwrap();

    let make_ok_outcome = |portal_fresh: i64, required_fresh: i64| SyncOutcome::Completed {
        report: QuotaSyncReport {
            schema_version: 1,
            dry_run: true,
            observed_at: "2026-12-29T00:00:00Z".into(),
            required_freshness_secs: required_fresh,
            portal_freshness_secs: portal_fresh,
            freshness_drift: portal_fresh < required_fresh,
            nodes: vec![],
        },
        portal_freshness_secs: portal_fresh,
        freshness_drift: portal_fresh < required_fresh,
    };

    let stale = install_with(
        &make_fake(),
        &inputs,
        |_| unreachable!(),
        |_| make_ok_outcome(2700, 5400),
    )
    .unwrap_err();
    assert!(stale.contains("Portal freshness budget"), "{stale}");

    let manual_svc = "[Unit]\nDescription=Private manual unit\n";
    let svc_path = unit_dir.join(SERVICE_UNIT_NAME);
    fs::write(&svc_path, manual_svc).unwrap();

    let err = install_with(&make_fake(), &inputs, |_| Ok(()), |_| unreachable!()).unwrap_err();
    assert!(err.contains("--adopt"), "{err}");
    assert_eq!(fs::read_to_string(&svc_path).unwrap(), manual_svc);
    let inputs = InstallInputs {
        adopt: true,
        ..inputs
    };
    let mut foreign = make_fake();
    foreign
        .service_props
        .push_str("FragmentPath=/etc/systemd/user/sbm-quota-sync.service\n");
    let err = install_with(&foreign, &inputs, |_| Ok(()), |_| unreachable!()).unwrap_err();
    assert!(err.contains("unmanaged"), "{err}");
    assert_eq!(fs::read_to_string(&svc_path).unwrap(), manual_svc);

    let mut fake_ok = make_fake();
    fake_ok.linger = Some(false);

    let report = install_with(
        &fake_ok,
        &inputs,
        |_| unreachable!(),
        |_| make_ok_outcome(5400, 5400),
    )
    .unwrap();
    assert!(report.adopted);
    assert_eq!(report.interval, "30m");
    assert_eq!(report.calendar, "*:0/30");
    assert_eq!(report.linger_enabled, Some(false));
    assert_eq!(report.warnings.len(), 2);

    for command in ["daemon-reload", "enable --now"] {
        let mut failing = make_fake();
        failing.fail_on = Some(command);
        let err = install_with(
            &failing,
            &inputs,
            |_| Ok(()),
            |_| make_ok_outcome(5400, 5400),
        )
        .unwrap_err();
        assert!(err.contains(command), "{err}");
        assert!(matches!(
            inspect_unit_files(&unit_dir),
            Ok(UnitFilesState::Managed {
                service_exists: true,
                timer_exists: true,
                ..
            })
        ));
    }
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn symlinked_unit_directory_accepts_managed_units_but_not_linked_files() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = env::temp_dir().join(format!(
        "sbm-linked-units-{}",
        generate_hex_secret(8).unwrap()
    ));
    let target = dir.join("dotfiles");
    let link = dir.join("user");
    fs::create_dir_all(&target).unwrap();
    symlink(&target, &link).unwrap();
    fs::create_dir_all(&link).unwrap();
    let mut fake = FakeSystemd::healthy();
    for (name, props) in [
        (TIMER_UNIT_NAME, &mut fake.timer_props),
        (SERVICE_UNIT_NAME, &mut fake.service_props),
    ] {
        let path = target.join(name);
        atomic_write_unit_file(&link.join(name), MANAGED_MARKER).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        props.push_str(&format!("FragmentPath={}\n", path.display()));
    }
    let st = status_with(
        &fake,
        Some(&link),
        Some(&dir.join("absent")),
        Err("unavailable".into()),
    );
    assert!(st.managed && st.installed);
    uninstall_with(&fake, &link, None).unwrap();
    assert!(matches!(
        inspect_unit_files(&link),
        Ok(UnitFilesState::NotInstalled)
    ));
    let svc = link.join(SERVICE_UNIT_NAME);
    fs::write(&svc, vec![b'x'; 64 * 1024 + 1]).unwrap();
    assert!(inspect_unit_files(&link).is_err());
    symlink(&svc, link.join(TIMER_UNIT_NAME)).unwrap();
    fs::write(&svc, MANAGED_MARKER).unwrap();
    assert!(inspect_unit_files(&link).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn foreign_service_is_unmanaged_and_never_started_or_stopped() {
    let dir = env::temp_dir().join(format!("sbm-foreign-{}", generate_hex_secret(8).unwrap()));
    fs::create_dir_all(&dir).unwrap();
    for name in [TIMER_UNIT_NAME, SERVICE_UNIT_NAME] {
        fs::write(dir.join(name), MANAGED_MARKER).unwrap();
    }
    let mut fake = FakeSystemd::healthy();
    fake.service_props.push_str(
        "FragmentPath=/etc/systemd/user/sbm-quota-sync.service\nActiveState=activating\n",
    );
    let st = status_with(&fake, Some(&dir), None, Err("unavailable".into()));
    assert!(st.installed && !st.managed);
    assert_eq!(st.health, TimerHealth::Failed);
    assert!(
        run_now_with(&fake, &dir, None, None, Err("unavailable".into()))
            .unwrap_err()
            .contains("unmanaged")
    );
    assert!(
        uninstall_with(&fake, &dir, None)
            .unwrap_err()
            .contains("unmanaged")
    );
    assert!(
        !fake
            .calls
            .borrow()
            .iter()
            .any(|c| c.contains("start ") || c.contains("disable ") || c.contains("stop "))
    );
    fs::remove_dir_all(dir).unwrap();
}
