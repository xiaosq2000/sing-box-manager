use super::*;
use crate::quota::{
    CycleIdentity, MonthlyQuota, NodeEnforcementReceipt, OverrideMode, ProviderObservation,
};
use crate::telemetry::TelemetryStore;
use sbm_model::Protocol;

fn fixture_db(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sbm-{label}-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    dir.join("sbm.db")
}

#[cfg(unix)]
#[test]
fn refuse_root_for_service_wal_even_on_read_only_open() {
    let path = Path::new(crate::config::DEFAULT_STATE_DIR).join("sbm.db");
    assert!(
        Store::check_service_owner(&path, true)
            .unwrap_err()
            .contains("root-owned WAL")
    );
    Store::check_service_owner(&path, false).unwrap();
    Store::check_service_owner(Path::new("/tmp/fixture.db"), true).unwrap();
    if rustix::process::geteuid().is_root() {
        assert!(
            Store::open_read_only(&path)
                .err()
                .unwrap()
                .contains("root-owned WAL")
        );
    }
}

#[cfg(unix)]
#[test]
fn cold_read_only_wal_needs_sidecars_and_uses_memory_for_temp() {
    use std::os::unix::fs::PermissionsExt;
    let path = fixture_db("cold-wal");
    let dir = path.parent().unwrap();
    drop(Store::open(&path).unwrap());
    assert!(!dir.join("sbm.db-shm").exists());
    if !rustix::process::geteuid().is_root() {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
        let cold = Store::open_read_only(&path);
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(cold.is_err());
        assert!(!dir.join("sbm.db-shm").exists());
        assert!(!dir.join("sbm.db-wal").exists());
    }
    let ro = Store::open_read_only(&path).unwrap();
    assert_eq!(
        ro.conn
            .query_row("PRAGMA temp_store", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    drop(ro);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn legacy_and_future_schema_versions_fail_closed_and_existing_rw_never_bootstraps() {
    let missing = fixture_db("missing-rw");
    assert!(Store::open_existing_rw(&missing).is_err());
    assert!(!missing.exists());
    fs::remove_dir_all(missing.parent().unwrap()).unwrap();

    for ver in [1_i64, 2, 3, 4, 6] {
        let path = fixture_db(&format!("schema-v{ver}"));
        let c = Connection::open(&path).unwrap();
        c.execute_batch(&format!("PRAGMA user_version={ver};"))
            .unwrap();
        drop(c);
        assert_eq!(Store::status(&path).unwrap().user_version, ver);
        assert!(Store::open(&path).is_err());
        assert!(Store::open_read_only(&path).is_err());
        assert!(Store::open_existing_rw(&path).is_err());
        let err = Store::migrate_file(&path).unwrap_err();
        if ver < SCHEMA_VERSION {
            assert!(err.contains("minimum supported schema"), "v{ver}: {err}");
        } else {
            assert!(err.contains("future"), "v{ver}: {err}");
        }
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}

#[test]
fn authorization_generation_tracks_dataplane_mutations_atomically() {
    let mut db = Store::open_in_memory().unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 1);
    db.ensure_node_secrets("main").unwrap();
    db.ensure_node_secrets("main").unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 2);
    db.rotate_node_secrets("main", &[NodeSecretKind::SnellPsk])
        .unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 3);
    db.create_account("alice", &[Protocol::Trojan]).unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 4);
    db.set_account_enabled("alice", false).unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 5);
    db.set_account_privilege("alice", true).unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 6);
    db.set_account_quota("alice", Some(MonthlyQuota::new(20).unwrap()))
        .unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 7);
    db.set_account_node_policy(
        "alice",
        &AccountNodePolicy {
            allowed_nodes: vec!["edge".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 8);
    db.rotate_credentials("alice", None).unwrap();
    db.reset_subscription_link("alice").unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 9);
    db.delete_account("alice").unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 10);
    db.conn
        .execute("DELETE FROM authorization_generation", [])
        .unwrap();
    assert!(db.create_account("bob", &[Protocol::Trojan]).is_err());
    assert!(db.get_account("bob").unwrap().is_none());
}

#[test]
fn provider_ordering_and_receipt_writeback_are_independent() {
    let mut db = Store::open_in_memory().unwrap();
    let mut obs = ProviderObservation {
        node_id: "edge".into(),
        used_bytes: 90,
        plan_total_bytes: 100,
        next_reset_unix: 500,
        provider_suspended: Some(false),
        observed_at_unix: 100,
        observation_generation: 2,
    };
    for invalid in [
        ProviderObservation {
            used_bytes: u64::MAX,
            ..obs.clone()
        },
        ProviderObservation {
            plan_total_bytes: u64::MAX,
            ..obs.clone()
        },
        ProviderObservation {
            plan_total_bytes: 0,
            ..obs.clone()
        },
        ProviderObservation {
            observation_generation: 0,
            ..obs.clone()
        },
        ProviderObservation {
            next_reset_unix: 0,
            ..obs.clone()
        },
        ProviderObservation {
            observed_at_unix: 0,
            ..obs.clone()
        },
    ] {
        assert!(db.upsert_provider_observation(&invalid).is_err());
    }
    assert!(db.upsert_provider_observation(&obs).unwrap());
    assert!(!db.upsert_provider_observation(&obs).unwrap());
    let original = obs.clone();
    obs.observed_at_unix += 1;
    assert!(!db.upsert_provider_observation(&obs).unwrap());
    obs.used_bytes += 1;
    assert_eq!(
        db.upsert_provider_observation(&obs).unwrap_err(),
        "conflicting provider observation at same generation"
    );
    obs.observation_generation = 1;
    assert!(!db.upsert_provider_observation(&obs).unwrap());
    assert_eq!(db.get_provider_observation("edge").unwrap(), Some(original));
    assert_eq!(db.authorization_generation().unwrap(), 2);
    obs.observation_generation = 3;
    assert!(db.upsert_provider_observation(&obs).unwrap());
    assert_eq!(db.list_provider_observations().unwrap()["edge"], obs);
    assert_eq!(db.authorization_generation().unwrap(), 3);

    let mut r = NodeEnforcementReceipt {
        node_id: "edge".into(),
        applied_generation: 2,
        roster_digest: "digest".into(),
        verification_level: "verified".into(),
        verified_at_unix: 101,
    };
    assert!(db.record_node_enforcement_receipt(&r).unwrap());
    r.verified_at_unix += 1;
    assert!(db.record_node_enforcement_receipt(&r).unwrap());
    assert_eq!(
        db.get_node_enforcement_receipt("edge").unwrap(),
        Some(r.clone())
    );
    r.applied_generation = 3;
    assert!(db.record_node_enforcement_receipt(&r).unwrap());
    let stale = NodeEnforcementReceipt {
        applied_generation: 2,
        ..r.clone()
    };
    assert!(!db.record_node_enforcement_receipt(&stale).unwrap());
    assert_eq!(db.list_node_enforcement_receipts().unwrap()["edge"], r);
    assert_eq!(db.authorization_generation().unwrap(), 3);
}

#[test]
fn account_options_are_atomic_and_overrides_match_full_cycle() {
    let mut store = Store::open_in_memory().unwrap();
    assert_ne!(
        store.database_identity().unwrap(),
        Store::open_in_memory()
            .unwrap()
            .database_identity()
            .unwrap()
    );
    let quota = Some(MonthlyQuota::new(i64::MAX as u64).unwrap());
    assert!(
        store
            .create_account_with_options("alice", &[Protocol::Naive; 2], true, quota)
            .is_err()
    );
    assert!(store.list_accounts().unwrap().is_empty());
    let a = store
        .create_account_with_options("alice", &[Protocol::Naive], true, quota)
        .unwrap();
    assert!(a.privileged);
    assert_eq!(a.monthly_quota_bytes, Some(i64::MAX as u64));
    assert_eq!(
        store
            .find_account_by_token(a.subscription_token.expose_secret())
            .unwrap()
            .unwrap(),
        a
    );
    assert_eq!(store.list_accounts().unwrap(), [a]);
    assert!(store.delete_account("alice").unwrap());
    let b = store.create_account("alice", &[Protocol::Naive]).unwrap();
    assert!(!b.privileged && b.monthly_quota_bytes.is_none());
    let mut cycle = CycleIdentity {
        node_id: "main".into(),
        timezone: "UTC".into(),
        billing_day: 1,
        cycle_start: "2026-01-01".parse().unwrap(),
        cycle_end: "2026-01-31".parse().unwrap(),
    };
    let initial = store
        .set_node_quota_override(&cycle, OverrideMode::Protect)
        .unwrap();
    assert_eq!(
        store.get_node_quota_override("main").unwrap(),
        Some(initial.clone())
    );
    cycle.timezone = "Asia/Shanghai".into();
    let next = store
        .set_node_quota_override(&cycle, OverrideMode::Allow)
        .unwrap();
    assert!(
        !store
            .clear_node_quota_override("main", Some(&initial.cycle))
            .unwrap()
    );
    assert_eq!(store.get_node_quota_override("main").unwrap(), Some(next));
    assert!(
        store
            .clear_node_quota_override("main", Some(&cycle))
            .unwrap()
    );
    assert!(!store.clear_node_quota_override("main", None).unwrap());
}

#[test]
fn fresh_credentials_db_refuses_to_auto_pair_with_orphaned_telemetry() {
    let path = fixture_db("orphan-telemetry");
    let tpath = telemetry_db_path(&path);
    drop(TelemetryStore::open(&tpath).unwrap());
    let err = Store::open(&path).err().unwrap();
    assert!(err.contains("orphaned telemetry"), "{err}");
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn serve_secret_bootstrap_performs_zero_rw_opens_on_normal_startup() {
    let path = fixture_db("serve-ro-boot");
    let mut settings = ServerSettings::load_from_yaml_str(
        r#"
sing_box_version: 1.14.10
default_protocol: trojan
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#,
        "fixture.yaml",
        None,
    )
    .unwrap();
    settings.database_path = path.clone();

    // Cold bootstrap creates DB & secrets.
    let boot = Store::load_or_bootstrap_serve_secrets(&path, &settings).unwrap();
    assert!(boot.contains_key("main"));

    // Hold an external writer lock on sbm.db: normal restart MUST succeed without RW open!
    let mut blocker = Connection::open(&path).unwrap();
    let tx = blocker
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    let normal = Store::load_or_bootstrap_serve_secrets(&path, &settings).unwrap();
    assert_eq!(
        normal["main"].connection_api.expose_secret(),
        boot["main"].connection_api.expose_secret()
    );
    tx.commit().unwrap();
    drop(blocker);

    // Adding a second node triggers brief RW bootstrap only for the missing node.
    settings
        .nodes
        .insert("aux".into(), settings.nodes["main"].clone());
    let expanded = Store::load_or_bootstrap_serve_secrets(&path, &settings).unwrap();
    assert_eq!(expanded.len(), 2);
    assert_eq!(
        expanded["main"].connection_api.expose_secret(),
        boot["main"].connection_api.expose_secret()
    );
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn rotate_reserves_writer_before_reading_accounts_or_credentials() {
    let path = fixture_db("rotate");
    let mut store = Store::open(&path).unwrap();
    let mut other = Store::open(&path).unwrap();
    store.conn.busy_timeout(std::time::Duration::ZERO).unwrap();
    let tx = other
        .conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx.execute_batch(
        "INSERT INTO accounts VALUES(1,'alice',1,'token','{}','t','t',0,NULL);
INSERT INTO credentials(account_id,protocol,secret) VALUES(1,'naive','old');",
    )
    .unwrap();
    // A read before BEGIN IMMEDIATE would instead return 'account not found'.
    assert!(
        store
            .rotate_credentials("alice", None)
            .unwrap_err()
            .contains("begin rotate tx")
    );
    tx.commit().unwrap();
    assert_eq!(
        store.rotate_credentials("alice", None).unwrap(),
        [Protocol::Naive]
    );
    assert_ne!(
        store.account_credentials(1).unwrap()[0]
            .secret
            .expose_secret(),
        "old"
    );
    drop(store);
    drop(other);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn ordinary_rotation_never_prunes_the_migration_archive() {
    let path = fixture_db("retention");
    drop(Store::open(&path).unwrap());
    let dir = path.with_file_name("backups");
    fs::create_dir_all(&dir).unwrap();
    let archive = dir.join("sbm-migration-v5-to-v6-20260101T000000Z.db");
    fs::write(&archive, b"migration-archive-bytes").unwrap();
    let original = fs::read(&archive).unwrap();
    for i in 0..6 {
        Store::backup_database_file(&path, &dir.join(format!("sbm-pre-{i}.db")), Some(5)).unwrap();
    }
    assert_eq!(fs::read(&archive).unwrap(), original);
    assert_eq!(
        fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|f| f.file_name().to_string_lossy().starts_with("sbm-pre-"))
            .count(),
        5
    );
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn hot_backup_works_on_live_wal_db_and_prunes_old_backups() {
    let dir = std::env::temp_dir().join(format!("sbm-backup-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("sbm.db");
    let mut store = Store::open(&db_path).unwrap();
    store.create_account("alice", &[Protocol::Trojan]).unwrap();

    let backups = dir.join("backups");
    for i in 1..=4 {
        let dst = backups.join(format!("sbm-pre-rel-000{i}-20261209T00000{i}Z.db"));
        Store::backup_database_file(&db_path, &dst, Some(2)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
    }

    // Missing source DB fails closed without creating a file.
    let missing = dir.join("does-not-exist.db");
    assert!(Store::backup_database_file(&missing, &backups.join("x.db"), Some(2)).is_err());
    assert!(!missing.exists());

    let remaining: Vec<String> = fs::read_dir(&backups)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(remaining.len(), 2);

    // Verify the retained backup opens cleanly and holds alice.
    let restored = Store::open_read_only(&backups.join(&remaining[0])).unwrap();
    assert_eq!(restored.list_accounts().unwrap().len(), 1);
    assert_eq!(restored.list_accounts().unwrap()[0].username, "alice");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn symlinked_credentials_db_works_consistently_and_rejects_telemetry_aliases() {
    let dir = std::env::temp_dir().join(format!(
        "sbm-f03-symlinks-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir_all(dir.join("real")).unwrap();
    let real_db = dir.join("real/real-sbm.db");
    let link_db = dir.join("sbm.db");
    let mut store = Store::open(&real_db).unwrap();
    store.create_account("alice", &[Protocol::Trojan]).unwrap();
    drop(store);
    std::os::unix::fs::symlink(&real_db, &link_db).unwrap();

    // 1. Symlinked sbm.db pointing to a regular file works consistently across status/migrate/open/ro.
    assert_eq!(
        Store::status(&link_db).unwrap().user_version,
        SCHEMA_VERSION
    );
    let report = Store::migrate_file(&link_db).unwrap();
    assert!(report.backup.is_none());
    let ro = Store::open_read_only(&link_db).unwrap();
    assert_eq!(ro.list_accounts().unwrap().len(), 1);
    drop(ro);
    drop(Store::open(&link_db).unwrap());

    // 2. Symlinked telemetry.db -> sbm.db must be rejected before any DDL or migration!
    let dir2 = dir.join("alias");
    fs::create_dir(&dir2).unwrap();
    let db2 = dir2.join("sbm.db");
    drop(Store::open(&db2).unwrap());
    let t2 = telemetry_db_path(&db2);
    std::os::unix::fs::symlink(&db2, &t2).unwrap();
    assert!(Store::migrate_file(&db2).is_err());
    assert!(
        Store::status(&db2)
            .unwrap_err()
            .contains("resolves to credentials")
    );
    assert!(TelemetryStore::open(&t2).is_err());
    assert!(TelemetryStore::open_read_only(&t2).is_err());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn migrate_file_on_v5_is_pure_read_only_noop_under_active_writer() {
    let path = fixture_db("f13-v5-noop");
    drop(Store::open(&path).unwrap());

    // Hold an external BEGIN IMMEDIATE writer transaction on v5 sbm.db.
    let mut blocker = Connection::open(&path).unwrap();
    let tx = blocker
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();

    let start = std::time::Instant::now();
    let report = Store::migrate_file(&path).unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(1),
        "v5 migrate_file must return immediately without contending on WAL writer"
    );
    assert!(report.backup.is_none());

    tx.commit().unwrap();
    drop(blocker);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn open_existing_rw_enforces_wal_and_receipt_prevents_same_generation_regression() {
    let path = fixture_db("v5-wal-and-receipt");
    let backup = path.with_file_name("restored.db");
    let db = Store::open(&path).unwrap();
    db.hot_backup_to(&backup, None).unwrap();
    drop(db);
    // VACUUM INTO creates a rollback-journal (delete) DB; open_existing_rw must upgrade to WAL.
    let mut restored = Store::open_existing_rw(&backup).unwrap();
    let mode: String = restored
        .conn
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert!(mode.eq_ignore_ascii_case("wal"), "journal_mode={mode}");
    // Non-regular file (directory) fails cleanly.
    assert!(Store::open_existing_rw(path.parent().unwrap()).is_err());

    // Invalid node_id or empty verification_level rejected.
    assert!(
        restored
            .upsert_provider_observation(&ProviderObservation {
                node_id: "../bad".into(),
                used_bytes: 1,
                plan_total_bytes: 10,
                next_reset_unix: 1_900_000_000,
                provider_suspended: None,
                observed_at_unix: 1_800_000_000,
                observation_generation: 1,
            })
            .is_err()
    );
    assert!(
        restored
            .record_node_enforcement_receipt(&NodeEnforcementReceipt {
                node_id: "../bad".into(),
                applied_generation: 1,
                roster_digest: "abc".into(),
                verification_level: "verified".into(),
                verified_at_unix: 100,
            })
            .is_err()
    );
    assert!(
        restored
            .record_node_enforcement_receipt(&NodeEnforcementReceipt {
                node_id: "edge".into(),
                applied_generation: 1,
                roster_digest: "abc".into(),
                verification_level: String::new(),
                verified_at_unix: 100,
            })
            .is_err()
    );

    // Same-generation older verified_at_unix must NOT overwrite newer receipt.
    let newer = NodeEnforcementReceipt {
        node_id: "edge".into(),
        applied_generation: 5,
        roster_digest: "digest-2".into(),
        verification_level: "verified_restarted".into(),
        verified_at_unix: 200,
    };
    let older_same_gen = NodeEnforcementReceipt {
        roster_digest: "digest-1".into(),
        verified_at_unix: 100,
        ..newer.clone()
    };
    assert!(restored.record_node_enforcement_receipt(&newer).unwrap());
    assert!(
        !restored
            .record_node_enforcement_receipt(&older_same_gen)
            .unwrap()
    );
    assert_eq!(
        restored
            .get_node_enforcement_receipt("edge")
            .unwrap()
            .unwrap(),
        newer
    );
    // Higher generation always wins even if verified_at_unix is earlier due to clock skew.
    let higher_gen = NodeEnforcementReceipt {
        applied_generation: 6,
        roster_digest: "digest-3".into(),
        verified_at_unix: 150,
        ..newer.clone()
    };
    assert!(
        restored
            .record_node_enforcement_receipt(&higher_gen)
            .unwrap()
    );
    assert_eq!(
        restored
            .get_node_enforcement_receipt("edge")
            .unwrap()
            .unwrap(),
        higher_gen
    );
    drop(restored);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
