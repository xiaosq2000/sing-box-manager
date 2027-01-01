use super::*;
use std::os::unix::fs::PermissionsExt;

// The child PATH contains only this fixture: even a malformed mock cannot run OpenSSH.
const SSH: &str = r##"#!/bin/sh
set -eu
case "$*" in *' -O exit '*) exit 0;; *--no-edge-sync*) exit 71;; esac
case "$*" in *' edge-alias '*) id=edge;; *' second-alias '*) id=second;; *) id=main;; esac
case "$*" in
 */var/lib/sbm-reconcile/identity.json*)
 role=edge; if test "$id" = main; then role=portal; fi
 echo identity-$id >> calls
 printf '{"format_version":1,"node_id":"%s","role":"%s"}' "$id" "$role";;
 *_portal-state*) echo '{"node_id":"main","status":"in_sync","reasons":[],"generation":"dep-000003"}';;
 *_edge-state*)
 if test "$FAULT" = partial && test "$id" = second; then exit 255; fi
 /bin/cat "$id.state";;
 *_export-node*)
 case "$*" in *second*) id=second;; *) id=edge;; esac
 case "$*" in *--digest-only*) exec "$SBM" --local --config fixture.yaml _export-node --node "$id" --digest-only;; esac
 if test "$FAULT-$id" = stale-second && ! test -f delayed.push; then /bin/cat delayed.roster; exit 0; fi
 exec "$SBM" --local --config fixture.yaml _export-node --node "$id";;
 *_record-edge-receipt*)
 test "$id" = main
 if test "$FAULT" = no-writeback; then /bin/cat >/dev/null; exit 1; fi
 exec "$SBM" --local --config fixture.yaml _record-edge-receipt;;
 *_sync-edge*)
 echo push-$id >>calls
 if test "$FAULT-$id" = stale-second; then
   if ! test -f delayed.push; then
     /bin/cat > delayed.push
     echo EDGE_STALE_GENERATION >&2
     exit 1
   fi
   /bin/cat > second.push
   /bin/cat second.reply
   exit 0
 fi
 if test "$FAULT-$id" = bad-digest-second; then
   /bin/cat > second.push
   echo '{"outcome":"unchanged","applied_generation":1,"roster_digest":"forged"}'
   exit 0
 fi
 if test "$FAULT-$id" = missing-digest-second; then
   /bin/cat > second.push
   echo '{"outcome":"unchanged","applied_generation":1}'
   exit 0
 fi
 if test "$FAULT-$id" = bad-gen-second; then
   /bin/cat > second.push
   echo '{"outcome":"unchanged","applied_generation":999999,"roster_digest":"forged"}'
   exit 0
 fi
 /bin/cat > "$id.push"
 /bin/cat "$id.reply";;
 *)
 case "$*" in *'-o ForwardAgent=no -o ServerAliveInterval=15 -o ServerAliveCountMax=3 '*) ;; *) exit 72;; esac
 echo mutation >>calls
 case "$FAULT" in
 invalid) echo 'invalid user' >&2; exit 1;;
 trigger) echo 'sbm: portal_commit=committed_trigger_failed' >&2; exit 1;;
 drop) exit 255;;
 137|143|101) exit "$FAULT";;
 esac
 printf '{"portal":true}\n';;
esac
"##;

#[test]
fn workstation_commit_states_and_sequential_fanout() {
    let (dir, mut s) = fixture();
    let mut node = s.nodes["edge"].clone();
    node.host = "second.example.org".into();
    node.tls = Default::default();
    node.ssh_target = Some("second-alias".into());
    s.nodes.insert("second".into(), node);
    s.nodes.get_mut("main").unwrap().ssh_target = Some("portal-alias".into());
    s.validate().unwrap();
    fs::write(
        dir.join("fixture.yaml"),
        serde_yaml_ng::to_string(&s).unwrap(),
    )
    .unwrap();
    Store::open(&s.database_path)
        .unwrap()
        .ensure_all_nodes_secrets(&s)
        .unwrap();
    for id in ["edge", "second"] {
        let cfg = s.to_edge_runtime_config(id).unwrap();
        let state = serde_json::json!({"role":"edge","node_id":id,"wire_version":1,"supports_generation_fence":true,"current_generation":"dep-000001","generation_matches_runtime":true,"runtime_node_spec_digest":cfg.node_spec_digest(),"sing_box_active":true,"tls_status":"valid"});
        fs::write(dir.join(format!("{id}.state")), state.to_string()).unwrap();
    }
    fs::write(dir.join("ssh"), SSH).unwrap();
    fs::set_permissions(dir.join("ssh"), fs::Permissions::from_mode(0o755)).unwrap();
    let update_edge_replies = |s: &ServerSettings| {
        for (id, outcome) in [("edge", "restarted"), ("second", "unchanged")] {
            let live = WireNodeRoster::export(s, id).unwrap();
            fs::write(
                dir.join(format!("{id}.reply")),
                serde_json::json!({
                    "outcome": outcome,
                    "applied_generation": live.authorization_generation.unwrap(),
                    "roster_digest": live.roster_digest,
                    "verified_at_unix": 123,
                })
                .to_string(),
            )
            .unwrap();
        }
    };
    update_edge_replies(&s);
    let run = |args: &[&str], fault: &str, ok: bool| {
        fs::write(dir.join("calls"), "").unwrap();
        let exe = env!("CARGO_BIN_EXE_sbm");
        let out = Command::new(exe)
            .current_dir(&dir)
            .env_clear()
            .env("PATH", &dir)
            .env("HOME", &dir)
            .env("SBM", exe)
            .env("FAULT", fault)
            .env(
                "SBM_REMOTE",
                if fault == "env" || fault == "missing" {
                    "portal-alias"
                } else {
                    ""
                },
            )
            .args(if matches!(fault, "missing" | "ambient") {
                vec![]
            } else {
                vec!["--config", "fixture.yaml"]
            })
            .args(args)
            .output()
            .unwrap();
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.success(), ok, "{args:?} {err}");
        let calls = fs::read_to_string(dir.join("calls")).unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        if ok && !args.contains(&"sync") {
            assert_eq!(stdout, "{\"portal\":true}\n")
        }
        (calls, err, stdout)
    };
    for local in [false, true] {
        let mut args = vec!["quota", "sync", "--node", "missing", "--dry-run"];
        if local {
            args.push("--local");
        }
        let (calls, err, _) = run(&args, "env", false);
        assert!(calls.is_empty(), "{calls}");
        assert!(err.contains("unknown node"), "{err}");
    }
    for (args, expected) in [
        (
            "quota protect --node edge",
            "mutation\nidentity-main\nidentity-edge\npush-edge\n",
        ),
        (
            "quota allow --node edge",
            "mutation\nidentity-main\nidentity-edge\npush-edge\n",
        ),
        (
            "quota auto --node edge",
            "mutation\nidentity-main\nidentity-edge\npush-edge\n",
        ),
        ("quota protect --node main", "mutation\n"),
        ("quota allow --node main", "mutation\n"),
        ("quota auto --node main", "mutation\n"),
        ("quota protect --node edge --no-edge-sync", "mutation\n"),
    ] {
        let (calls, err, _) = run(&args.split_whitespace().collect::<Vec<_>>(), "", true);
        assert_eq!(calls, expected);
        if args.contains("--no-edge-sync") {
            assert!(
                err.contains("if 'edge' is an Edge node, run 'sbm sync --node edge'"),
                "{err}"
            );
        }
    }
    let (calls, err, _) = run(&["quota", "protect", "--node", "main"], "missing", true);
    assert_eq!(calls, "mutation\n");
    assert!(
        err.contains("If 'main' is an Edge node, run sbm sync --node main with an inventory."),
        "{err}"
    );
    let all = "mutation\nidentity-main\nidentity-edge\npush-edge\nidentity-second\npush-second\n";
    for args in [
        "add alice --show-link --json",
        "enable alice",
        "privilege alice on",
        "privilege alice off",
        "disable alice",
        "rotate alice",
        "delete alice",
        "policy alice --nodes default --json",
        "policy alice --add-node edge",
        "policy alice --remove-node edge",
        "policy alice --mode manual",
        "policy alice --prefer none",
    ] {
        let args = format!("account {args}");
        let (calls, err, _) = run(&args.split_whitespace().collect::<Vec<_>>(), "", true);
        assert_eq!(calls, all);
        assert!(
            err.contains("Portal: saved")
                && err.contains("Edge edge: synced (restarted)")
                && err.contains("Edge second: unchanged")
        );
    }
    for args in [
        "list",
        "show alice",
        "link alice",
        "reset-link alice",
        "quota alice unlimited",
        "policy alice --json",
    ] {
        let args = format!("account {args}");
        assert_eq!(
            run(&args.split_whitespace().collect::<Vec<_>>(), "", true).0,
            "mutation\n"
        );
    }
    let (calls, err, _) = run(&["account", "delete", "alice", "--no-edge-sync"], "", true);
    assert_eq!(calls, "mutation\n");
    assert!(err.contains("sbm sync --all-edges"));
    assert_eq!(run(&["account", "delete", "alice"], "env", true).0, all);
    let (calls, err, _) = run(&["account", "delete", "alice"], "missing", true);
    assert_eq!(calls, "mutation\n");
    assert!(err.contains("cannot discover edges"));
    let (calls, err, _) = run(
        &[
            "secret",
            "rotate",
            "all",
            "--node",
            "edge",
            "--no-edge-sync",
        ],
        "",
        true,
    );
    assert_eq!(calls, "mutation\n");
    assert!(err.contains("sbm sync --node edge"));
    let remote =
        |host: &str, fault, ok| run(&["--remote", host, "account", "delete", "alice"], fault, ok);
    let (calls, err, _) = remote("edge-alias", "", false);
    assert!(
        calls.is_empty() && err.contains("matches node 'edge'"),
        "{err}"
    );
    let (calls, err, _) = run(
        &[
            "--remote",
            "edge-alias",
            "account",
            "delete",
            "alice",
            "--no-edge-sync",
        ],
        "",
        false,
    );
    assert!(
        calls.is_empty() && err.contains("matches node 'edge'"),
        "{err}"
    );
    let op = dir.join(".config/sbm");
    fs::create_dir_all(&op).unwrap();
    fs::copy(dir.join("fixture.yaml"), op.join("inventory.yaml")).unwrap();
    let (calls, err, _) = remote("staging-portal", "ambient", true);
    assert_eq!(calls, "mutation\n");
    assert!(
        err.contains("does not match") && err.contains("--config <path>"),
        "{err}"
    );
    assert_eq!(remote("user@PORTAL-ALIAS", "ambient", true).0, all);
    fs::write(op.join("config.toml"), "inventory = 'missing.yaml'").unwrap();
    let (calls, err, _) = run(
        &[
            "--remote",
            "staging-portal",
            "account",
            "delete",
            "alice",
            "--no-edge-sync",
        ],
        "ambient",
        true,
    );
    assert_eq!(calls, "mutation\n");
    assert!(err.contains("skipped edge sync"));
    for fault in ["invalid", "drop", "137", "143", "101", "trigger", "partial"] {
        let (calls, err, _) = run(
            &["--remote", "portal-alias", "account", "delete", "alice"],
            fault,
            false,
        );
        match fault {
            "invalid" => {
                assert_eq!(calls, "mutation\n");
                assert!(err.contains("invalid user"))
            }
            "partial" => {
                assert!(calls.contains("push-edge"));
                assert!(err.contains("FAILED") && err.contains("sbm sync --node second"))
            }
            _ => {
                assert_eq!(calls, all);
                assert!(err.contains(if fault != "trigger" {
                    "commit state unknown"
                } else {
                    "trigger failed"
                }))
            }
        }
    }
    for (id, expected) in [
        (
            "edge",
            "mutation\nidentity-main\nidentity-edge\npush-edge\n",
        ),
        ("main", "mutation\n"),
    ] {
        assert_eq!(
            run(
                &["secret", "rotate", "all", "--node", id, "--json"],
                "",
                true
            )
            .0,
            expected
        );
    }
    let (calls, err, _) = run(&["--remote", "host", "sync", "--all-edges"], "", false);
    assert!(calls.is_empty() && err.contains("omit --remote"));
    for fault in ["", "partial"] {
        let (_, _, raw) = run(&["sync", "--all-edges", "--json"], fault, fault.is_empty());
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["nodes"][0]["outcome"], "restarted");
        assert_eq!(
            v["nodes"][1]["outcome"],
            if fault.is_empty() {
                "unchanged"
            } else {
                "failed"
            }
        );
    }
    let (_, warning, _) = run(&["sync", "--all-edges"], "no-writeback", true);
    assert!(warning.contains("WARNING: Edge edge synced, but Portal receipt writeback failed"));
    let stale = WireNodeRoster::export(&s, "second").unwrap();
    fs::write(
        dir.join("delayed.roster"),
        serde_json::to_vec(&stale).unwrap(),
    )
    .unwrap();
    let mut db = Store::open_existing_rw(&s.database_path).unwrap();
    db.rotate_node_secrets("second", &[sbm::store::NodeSecretKind::Hysteria2Obfs])
        .unwrap();
    let generation = db.authorization_generation().unwrap();
    assert!(generation > stale.authorization_generation.unwrap());
    update_edge_replies(&s);
    let (calls, err, _) = run(&["sync", "--all-edges"], "stale", true);
    assert!(!err.contains("writeback failed"));
    assert_eq!(calls.matches("identity-second").count(), 2);
    assert_eq!(calls.matches("push-second").count(), 2);
    for (file, expected) in [
        ("edge.push", generation),
        ("delayed.push", stale.authorization_generation.unwrap()),
        ("second.push", generation),
    ] {
        let push: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join(file)).unwrap()).unwrap();
        assert_eq!(push["authorization_generation"], expected);
        assert!(push["roster"].get("authorization_generation").is_none());
    }
    let edge_receipt = db.get_node_enforcement_receipt("edge").unwrap().unwrap();
    assert_eq!(edge_receipt.applied_generation, generation);
    assert_eq!(edge_receipt.verification_level, "verified_restarted");
    assert_eq!(
        edge_receipt.roster_digest,
        WireNodeRoster::export(&s, "edge").unwrap().roster_digest
    );
    let modern = db.get_node_enforcement_receipt("second").unwrap().unwrap();
    assert_eq!(modern.applied_generation, generation);
    assert_eq!(modern.verification_level, "verified_unchanged");
    assert_eq!(
        modern.roster_digest,
        WireNodeRoster::export(&s, "second").unwrap().roster_digest
    );
    // Trusted workstation clock is written (not untrusted Edge's hardcoded 123).
    assert!(modern.verified_at_unix > 1_700_000_000);
    // Mismatched Edge reply digest, missing digest, or forged applied_generation fails closed.
    let (_, bad_digest_err, _) = run(&["sync", "--node", "second"], "bad-digest", false);
    assert!(bad_digest_err.contains("mismatch"), "{bad_digest_err}");
    let (_, missing_digest_err, _) = run(&["sync", "--node", "second"], "missing-digest", false);
    assert!(
        missing_digest_err.contains("invalid edge receipt"),
        "{missing_digest_err}"
    );
    let (_, bad_gen_err, _) = run(&["sync", "--node", "second"], "bad-gen", false);
    assert!(
        bad_gen_err.contains("applied_generation mismatch"),
        "{bad_gen_err}"
    );
    drop(db);
    let edge_host = s.nodes["edge"].host.clone();
    s.nodes.get_mut("main").unwrap().name = "LAX-A".into();
    s.nodes.get_mut("edge").unwrap().name = format!("Edge ({edge_host})");
    fs::write(
        dir.join("fixture.yaml"),
        serde_yaml_ng::to_string(&s).unwrap(),
    )
    .unwrap();
    let (_, _, raw) = run(&["sync", "--status", "--json"], "partial", true);
    let status: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let rows = status["nodes"].as_array().unwrap();
    assert_eq!(rows[0]["role"], "edge");
    assert_eq!(rows[0]["name"], "[redacted]");
    assert_eq!(rows[0]["generation"], "dep-000001");
    assert_eq!(rows[1]["role"], "portal");
    assert_eq!(rows[1]["name"], "LAX-A");
    assert_eq!(rows[2]["status"], "unknown");
    assert!(!raw.contains(&edge_host));
    for row in rows {
        for key in [
            "name",
            "revision",
            "database_identity",
            "node_spec_digest",
            "roster_digest",
            "execution_digest",
            "tls_days_remaining",
        ] {
            assert!(row.get(key).is_some());
        }
    }
    let (_, _, table) = run(&["sync", "--status"], "partial", true);
    assert!(
        table.contains("Name")
            && table.contains("LAX-A")
            && table.contains("[redacted]")
            && !table.contains(&edge_host)
            && table.contains("Generation")
            && table.contains("Reasons")
            && table.contains("unknown")
    );
    s.nodes.retain(|id, _| id == "main");
    fs::write(
        dir.join("fixture.yaml"),
        serde_yaml_ng::to_string(&s).unwrap(),
    )
    .unwrap();
    let (calls, err, _) = run(&["sync", "--all-edges"], "", true);
    assert!(calls.is_empty() && err.contains("No edge nodes"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn portal_trigger_failure_marks_commit_and_preserves_json() {
    let (dir, s) = fixture();
    fs::create_dir(&s.sync_trigger_path).unwrap();
    fs::write(
        dir.join("fixture.yaml"),
        serde_yaml_ng::to_string(&s).unwrap(),
    )
    .unwrap();
    for args in [
        "account add alice --show-link --json",
        "account policy alice --nodes edge --json",
        "secret rotate all --json",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
            .current_dir(&dir)
            .env_clear()
            .env("HOME", &dir)
            .args(["--local", "--config", "fixture.yaml"])
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert!(!out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.lines()
                .any(|l| l == "sbm: portal_commit=committed_trigger_failed"),
            "{err}"
        );
        assert!(serde_json::from_slice::<serde_json::Value>(&out.stdout).is_ok());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn edge_rotation_is_scoped_and_never_triggers_portal() {
    let (dir, mut s) = fixture();
    let path = dir.join("fixture.yaml");
    let mut db = Store::open(&s.database_path).unwrap();
    db.ensure_all_nodes_secrets(&s).unwrap();
    for snell in [None, Some(18446)] {
        s.nodes.get_mut("edge").unwrap().snell_port = snell;
        fs::write(&path, serde_yaml_ng::to_string(&s).unwrap()).unwrap();
        for kind in ["connection_api", "all", "hysteria2_obfs", "snell_psk"] {
            let digest = || WireNodeRoster::export(&s, "edge").unwrap().roster_digest;
            let before = digest();
            let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
                .current_dir(&dir)
                .env_clear()
                .env("HOME", &dir)
                .args([
                    "--local",
                    "--config",
                    "fixture.yaml",
                    "secret",
                    "rotate",
                    kind,
                    "--node",
                    "edge",
                    "--json",
                ])
                .output()
                .unwrap();
            assert!(!s.sync_trigger_path.exists());
            if kind == "connection_api" {
                assert!(!out.status.success());
                assert_eq!(before, digest());
                continue;
            }
            assert!(out.status.success());
            let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(v["restart_sbm_service_required"], false);
            assert_eq!(v["node_id"], "edge");
            let kinds = v["rotated"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["kind"].as_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                kinds,
                match kind {
                    "all" if snell.is_some() => vec!["hysteria2_obfs", "snell_psk"],
                    "all" => vec!["hysteria2_obfs"],
                    _ => vec![kind],
                }
            );
            assert!(String::from_utf8_lossy(&out.stderr).contains("sbm sync --node edge"));
            if kind != "snell_psk" || snell.is_some() {
                assert_ne!(before, digest())
            }
        }
    }
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}
