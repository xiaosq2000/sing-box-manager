use super::migrate::verify_grouped_migration_conservation;
use super::*;
use crate::config::NodeAccessMode;
use crate::quota::{
    CycleIdentity, MonthlyQuota, NodeEnforcementReceipt, OverrideMode, ProviderObservation,
};
use crate::telemetry::{DomainRowDelta, TelemetryStore, UsageRowDelta};
use chrono::NaiveDate;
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
fn v3_upgrade_preserves_live_telemetry_wal_or_absence_and_resumes_after_commit() {
    for live in [true, false] {
        let path = fixture_db("upgrade-v3");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(SCHEMA_V3_SQL).unwrap();
        conn.execute_batch(
            "PRAGMA user_version=3;
              INSERT INTO accounts VALUES(1,'alice',1,'tok','{}','t','t');
              INSERT INTO credentials VALUES(8,1,'naive','seed',1);
              INSERT INTO node_secrets VALUES('main','connection_api','fixture','t');
              UPDATE sqlite_sequence SET seq=50 WHERE name IN ('accounts','credentials');
              CREATE INDEX preserved ON credentials(account_id);",
        )
        .unwrap();
        drop(conn);
        let tpath = telemetry_db_path(&path);
        let wal = tpath.with_file_name("telemetry.db-wal");
        let telemetry = live.then(|| {
            let t = TelemetryStore::open(&tpath).unwrap();
            t.conn()
                .execute_batch(
                    "PRAGMA wal_autocheckpoint=0;
                    INSERT INTO daily_usage VALUES ('main','2026-01-01',1,'naive',1,2,'t');
                    PRAGMA wal_checkpoint(TRUNCATE);
                    UPDATE daily_usage SET upload_bytes=42;",
                )
                .unwrap();
            assert!(fs::metadata(&wal).unwrap().len() > 32);
            t
        });
        let snapshot = || (fs::read(&tpath).ok(), fs::read(&wal).ok());
        let before = snapshot();
        let report = Store::migrate_file(&path).unwrap();
        assert!(report.telemetry_db.is_none());
        assert_eq!(
            Store::status(&report.backup.unwrap()).unwrap().user_version,
            3
        );
        let mut store = Store::open(&path).unwrap();
        let identity = store.database_identity().unwrap();
        assert_eq!(identity.len(), 32);
        assert!(identity.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(Store::status(&path).unwrap().user_version, SCHEMA_VERSION);
        assert_eq!(store.list_node_secrets().unwrap()[0].node_id, "main");
        assert!(Store::migrate_file(&path).unwrap().backup.is_none());
        assert_eq!(
            Store::open_read_only(&path)
                .unwrap()
                .database_identity()
                .unwrap(),
            identity
        );
        assert_eq!(snapshot(), before);
        if let Some(t) = telemetry {
            assert_eq!(
                t.conn()
                    .query_row("SELECT upload_bytes FROM daily_usage", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                42
            );
        }
        let alice = store.get_account("alice").unwrap().unwrap();
        assert!(!alice.privileged && alice.monthly_quota_bytes.is_none());
        assert_eq!(alice.protocols, [Protocol::Naive]);
        assert_eq!(
            store.create_account("bob", &[Protocol::Naive]).unwrap().id,
            51
        );
        assert_eq!(
            store
                .conn
                .query_row(
                    "SELECT max(id) FROM credentials INDEXED BY preserved",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            51
        );
        drop(store);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}

#[test]
fn v2_split_failures_before_and_after_publication_roll_back_with_recovery_guidance() {
    for published in [false, true] {
        let path = fixture_db("split-fault");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../../tests/fixtures/sbm-v2.sql"))
            .unwrap();
        // Fail export before publication, or force v4 DDL to fail after publication.
        conn.execute_batch(if published {
            "CREATE TABLE database_identity (dummy TEXT)"
        } else {
            "DROP TABLE daily_domains"
        })
        .unwrap();
        drop(conn);
        let error = Store::migrate_file(&path).unwrap_err();
        assert!(
            error.contains("keep services stopped") && error.contains("move aside"),
            "{error}"
        );
        assert_eq!(Store::status(&path).unwrap().user_version, 2);
        assert_eq!(telemetry_db_path(&path).exists(), published);
        if published {
            assert!(
                Store::migrate_file(&path)
                    .unwrap_err()
                    .contains("refusing to overwrite")
            );
        }
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}

#[test]
fn v4_upgrade_preserves_authorization_and_existing_rw_never_bootstraps() {
    let path = fixture_db("upgrade-v4");
    assert!(Store::open_existing_rw(&path).is_err());
    assert!(!path.exists());
    let c = Connection::open(&path).unwrap();
    c.execute_batch(SCHEMA_V3_SQL).unwrap();
    migrate_v3_to_v4(&c).unwrap();
    c.execute_batch("PRAGMA user_version=4;
            INSERT INTO accounts VALUES(7,'alice',1,'tok','{}','t','t',1,123);
            INSERT INTO credentials VALUES(8,7,'trojan','seed',1);
            INSERT INTO node_secrets VALUES('main','connection_api','fixture','t');
            INSERT INTO node_quota_overrides VALUES('main','UTC',1,'2028-01-01','2028-01-31','allow','t');").unwrap();
    drop(c);
    assert!(Store::open_existing_rw(&path).is_err());
    let report = Store::migrate_file(&path).unwrap();
    assert_eq!(
        Store::status(&report.backup.unwrap()).unwrap().user_version,
        4
    );
    let mut db = Store::open_existing_rw(&path).unwrap();
    assert_eq!(db.authorization_generation().unwrap(), 1);
    let a = db.get_account("alice").unwrap().unwrap();
    assert!(a.privileged);
    assert_eq!(a.monthly_quota_bytes, Some(123));
    assert_eq!(
        db.account_credentials(a.id).unwrap()[0]
            .secret
            .expose_secret(),
        "seed"
    );
    assert_eq!(db.list_node_secrets().unwrap()[0].node_id, "main");
    let old = db.get_node_quota_override("main").unwrap().unwrap();
    assert_eq!(old.mode, OverrideMode::Allow);
    assert_eq!(old.expires_at_unix, None);
    let new = db
        .set_node_quota_override_with_expiry(&old.cycle, OverrideMode::Protect, Some(100))
        .unwrap();
    assert_eq!(db.get_node_quota_override("main").unwrap(), Some(new));
    assert_eq!(db.authorization_generation().unwrap(), 2);
    db.set_node_quota_override(&old.cycle, OverrideMode::Allow)
        .unwrap();
    assert_eq!(
        db.get_node_quota_override("main")
            .unwrap()
            .unwrap()
            .expires_at_unix,
        None
    );
    assert_eq!(db.authorization_generation().unwrap(), 3);
    assert!(db.clear_node_quota_override("main", None).unwrap());
    assert!(!db.clear_node_quota_override("main", None).unwrap());
    assert_eq!(db.authorization_generation().unwrap(), 4);
    drop(db);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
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
fn chained_v1_to_v5_migration_splits_telemetry_and_isolates_reused_names() {
    let path = fixture_db("migration-v1-v5");
    let c = Connection::open(&path).unwrap();
    c.execute_batch(include_str!("../../tests/fixtures/sbm-v1.sql"))
        .unwrap();
    c.execute_batch("PRAGMA journal_mode=WAL;
INSERT INTO accounts VALUES(42,'u_123',1,'token','{}','t','t');
INSERT INTO credentials(account_id,protocol,secret) VALUES(42,'naive','secret');
INSERT INTO node_secrets VALUES('main','connection_api','fixture','t');
INSERT INTO deleted_accounts VALUES('gone','t');
INSERT INTO daily_usage VALUES('main','2026-01-01','u_123','naive',20,30,'t'),('main','2026-01-01','gone','naive',3,4,'t');
INSERT INTO daily_domains VALUES
  ('main','2026-01-01','u_123','naive','example.org',10,15,1,'2026-01-01T01:00:00Z'),
  ('main','2026-01-01','u_123','trojan','example.org',10,15,2,'2026-01-01T02:00:00Z'),
  ('main','2026-01-01','gone','naive','test.org',3,4,1,'t');
INSERT INTO connection_checkpoints VALUES('main','active','u_123','naive','example.org',17,25,0,'t'),('main','deleted','gone','naive','test.org',3,4,0,'t');").unwrap();

    assert!(Store::open(&path).err().unwrap().contains("sbm db migrate"));
    assert!(Store::open_read_only(&path).is_err());
    assert_eq!(Store::status(&path).unwrap().user_version, 1);

    let report = Store::migrate_file(&path).unwrap();
    let backup = report.backup.unwrap();
    assert_eq!(Store::status(&backup).unwrap().user_version, 1);
    let tpath = report.telemetry_db.unwrap();
    assert_eq!(tpath, telemetry_db_path(&path));
    assert!(tpath.is_file());

    // 1 daily_usage row + 1 coalesced daily_domains row = 2 migrated rows;
    // 1 live checkpoint discarded; 3 orphan v1 rows (usage+domain+checkpoint for 'gone').
    assert_eq!(report.migrated_rows, 2);
    assert_eq!(report.discarded_checkpoints, 1);
    assert_eq!(report.orphan_rows, 3);
    assert_eq!((report.migrated_bytes, report.orphan_bytes), (50, 7));

    let fresh = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(user_version(&fresh).unwrap(), SCHEMA_VERSION);
    let migrated = Store::open_existing_rw(&path).unwrap();
    assert_eq!(migrated.list_node_secrets().unwrap()[0].node_id, "main");
    assert_eq!(
        migrated.account_credentials(42).unwrap()[0]
            .secret
            .expose_secret(),
        "secret"
    );
    drop(migrated);
    for dropped in [
        "daily_usage",
        "daily_domains",
        "connection_checkpoints",
        "deleted_accounts",
    ] {
        assert!(
            fresh.prepare(&format!("SELECT 1 FROM {dropped}")).is_err(),
            "{dropped} must be dropped from sbm.db v3"
        );
    }
    drop(fresh);
    // Repeated migration on v5 is a pure no-op and never touches telemetry.db.
    let noop = Store::migrate_file(&path).unwrap();
    assert!(noop.backup.is_none());
    assert!(noop.telemetry_db.is_none());

    // Verify coalesced daily_domains & daily_usage in telemetry.db.
    let telemetry = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
    let day = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
    let series = telemetry.user_daily_series_by_id(42, day, 1).unwrap();
    assert_eq!((series[0].upload_bytes, series[0].download_bytes), (20, 30));
    let domains = telemetry.user_top_domains_by_id(42, day, day, 10).unwrap();
    assert_eq!(domains.len(), 1);
    assert_eq!(domains[0].domain, "example.org");
    assert_eq!(
        (
            domains[0].upload_bytes,
            domains[0].download_bytes,
            domains[0].connections
        ),
        (20, 30, 3)
    );
    drop(telemetry);

    // Delete & recreate username -> new AUTOINCREMENT id > 42, old account telemetry invisible.
    let mut store = Store::open(&path).unwrap();
    let roster = store
        .build_server_roster("main", NodeAccessMode::Default, false)
        .unwrap();
    assert_eq!(roster.naive[0].principal, "u.42");
    assert!(store.delete_account("u_123").unwrap());
    let replacement = store.create_account("u_123", &[Protocol::Naive]).unwrap();
    assert!(replacement.id > 42);

    let mut tw = TelemetryStore::open(&tpath).unwrap();
    tw.apply_usage_deltas(
        &[UsageRowDelta {
            node_id: "main".into(),
            usage_date: day,
            account_id: replacement.id,
            protocol: "naive".into(),
            upload_bytes: 5,
            download_bytes: 0,
        }],
        "2026-01-01T03:00:00Z",
    )
    .unwrap();
    tw.apply_domain_deltas(
        &[DomainRowDelta {
            node_id: "main".into(),
            usage_date: day,
            account_id: replacement.id,
            domain: "new.example".into(),
            upload_bytes: 5,
            download_bytes: 0,
            connections: 1,
        }],
        "2026-01-01T03:00:00Z",
    )
    .unwrap();

    let names = store.account_names().unwrap();
    let summary = tw.operator_traffic_summary(&names, day, day).unwrap();
    assert_eq!(summary.len(), 1);
    assert_eq!(
        (summary[0].username.as_str(), summary[0].upload_bytes),
        ("u_123", 5)
    );
    let top_domains = tw.operator_top_domains(&names, day, day, 10).unwrap();
    assert_eq!(top_domains.len(), 1);
    assert_eq!(top_domains[0].domain, "new.example");

    drop((tw, store, c));
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn v2_to_v5_migration_coalesces_protocols_and_validates_fk_before_drop() {
    let path = fixture_db("migration-v2-v5");
    let c = Connection::open(&path).unwrap();
    c.execute_batch(include_str!("../../tests/fixtures/sbm-v2.sql"))
        .unwrap();
    c.execute_batch(
        "INSERT INTO accounts VALUES(7,'alice',1,'tok','{}','t','t');
INSERT INTO credentials(account_id,protocol,secret) VALUES(7,'trojan','sec');
INSERT INTO daily_usage VALUES('main','2026-02-01',7,'trojan',100,200,'t');
INSERT INTO daily_domains VALUES
  ('main','2026-02-01',7,'trojan','api.example',1,3,1,'2026-02-01T01:00:00Z'),
  ('main','2026-02-01',7,'naive','api.example',2,4,1,'2026-02-01T02:00:00Z');
INSERT INTO connection_checkpoints VALUES('main','cp1',7,'trojan','api.example',3,7,0,'t');",
    )
    .unwrap();
    drop(c);

    let report = Store::migrate_file(&path).unwrap();
    assert_eq!(report.migrated_rows, 2);
    assert_eq!(report.discarded_checkpoints, 1);
    assert_eq!(report.migrated_bytes, 300);
    let tpath = report.telemetry_db.unwrap();
    let t = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
    let day = NaiveDate::from_ymd_opt(2026, 2, 1).unwrap();
    let domains = t.user_top_domains_by_id(7, day, day, 5).unwrap();
    assert_eq!(domains.len(), 1);
    assert_eq!(
        (
            domains[0].upload_bytes,
            domains[0].download_bytes,
            domains[0].connections
        ),
        (3, 7, 2)
    );
    drop(t);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn v2_migration_fails_closed_on_invalid_fk_or_existing_telemetry_collision() {
    // Case 1: invalid FK in v2 daily_usage must fail BEFORE drop and leave no telemetry.db.
    let path = fixture_db("v2-invalid-fk");
    let c = Connection::open(&path).unwrap();
    c.execute_batch(include_str!("../../tests/fixtures/sbm-v2.sql"))
        .unwrap();
    c.execute_batch(
        "PRAGMA foreign_keys=OFF;
INSERT INTO daily_usage VALUES('main','2026-02-01',999,'trojan',10,20,'t');",
    )
    .unwrap();
    drop(c);
    assert!(
        Store::migrate_file(&path)
            .unwrap_err()
            .contains("foreign_key_check")
    );
    assert_eq!(Store::status(&path).unwrap().user_version, 2);
    assert!(!telemetry_db_path(&path).exists());
    fs::remove_dir_all(path.parent().unwrap()).unwrap();

    // Case 2: existing telemetry.db or stray sidecar must refuse no-clobber migration.
    let path2 = fixture_db("v2-collision");
    let c2 = Connection::open(&path2).unwrap();
    c2.execute_batch(include_str!("../../tests/fixtures/sbm-v2.sql"))
        .unwrap();
    drop(c2);
    let tpath2 = telemetry_db_path(&path2);
    fs::write(&tpath2, b"unrelated-data").unwrap();
    assert!(
        Store::migrate_file(&path2)
            .unwrap_err()
            .contains("refusing to overwrite existing telemetry")
    );
    assert_eq!(fs::read(&tpath2).unwrap(), b"unrelated-data");
    assert_eq!(Store::status(&path2).unwrap().user_version, 2);
    fs::remove_dir_all(path2.parent().unwrap()).unwrap();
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
fn failed_foreign_key_check_rolls_back_the_whole_migration() {
    let path = fixture_db("invalid-fk");
    let c = Connection::open(&path).unwrap();
    c.execute_batch(include_str!("../../tests/fixtures/sbm-v1.sql"))
        .unwrap();
    c.execute_batch("PRAGMA foreign_keys=OFF; INSERT INTO credentials(account_id,protocol,secret) VALUES(999,'naive','secret');").unwrap();
    assert!(
        Store::migrate_file(&path)
            .unwrap_err()
            .contains("foreign_key_check")
    );
    assert_eq!(user_version(&c).unwrap(), 1);
    assert!(c.prepare("SELECT username FROM daily_usage").is_ok());
    assert!(!telemetry_db_path(&path).exists());
    drop(c);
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
    Connection::open(&path)
        .unwrap()
        .execute_batch(include_str!("../../tests/fixtures/sbm-v1.sql"))
        .unwrap();
    let archive = Store::migrate_file(&path).unwrap().backup.unwrap();
    assert!(
        archive
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("sbm-migration-v1-to-v5-")
    );
    let original = fs::read(&archive).unwrap();
    let dir = archive.parent().unwrap();
    for i in 0..6 {
        Store::backup_database_file(&path, &dir.join(format!("sbm-pre-{i}.db")), Some(5)).unwrap();
    }
    assert_eq!(fs::read(&archive).unwrap(), original);
    assert_eq!(
        fs::read_dir(dir)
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
    let c = Connection::open(&real_db).unwrap();
    c.execute_batch(include_str!("../../tests/fixtures/sbm-v2.sql"))
        .unwrap();
    c.execute_batch(
        "INSERT INTO accounts VALUES(1,'alice',1,'tok','{}','t','t');
INSERT INTO credentials(account_id,protocol,secret) VALUES(1,'trojan','sec');",
    )
    .unwrap();
    drop(c);
    std::os::unix::fs::symlink(&real_db, &link_db).unwrap();

    // 1. Symlinked sbm.db pointing to a regular file works consistently across status/migrate/open/ro.
    assert_eq!(Store::status(&link_db).unwrap().user_version, 2);
    let report = Store::migrate_file(&link_db).unwrap();
    assert!(report.telemetry_db.unwrap().is_file());
    assert_eq!(
        Store::status(&link_db).unwrap().user_version,
        SCHEMA_VERSION
    );
    let ro = Store::open_read_only(&link_db).unwrap();
    assert_eq!(ro.list_accounts().unwrap().len(), 1);
    drop(ro);
    drop(Store::open(&link_db).unwrap());

    // 2. Symlinked telemetry.db -> sbm.db must be rejected before any DDL or migration!
    let dir2 = dir.join("alias");
    fs::create_dir(&dir2).unwrap();
    let db2 = dir2.join("sbm.db");
    let c2 = Connection::open(&db2).unwrap();
    c2.execute_batch(include_str!("../../tests/fixtures/sbm-v2.sql"))
        .unwrap();
    drop(c2);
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
fn grouped_conservation_check_rejects_swapped_account_totals() {
    let src = Connection::open_in_memory().unwrap();
    src.execute_batch(include_str!("../../tests/fixtures/sbm-v2.sql"))
        .unwrap();
    src.execute_batch(
        "INSERT INTO accounts VALUES(1,'a',1,'t1','{}','t','t'),(2,'b',1,'t2','{}','t','t');
INSERT INTO daily_usage VALUES
  ('main','2026-02-01',1,'trojan',100,10,'t'),
  ('main','2026-02-01',2,'trojan',300,20,'t');
INSERT INTO daily_domains VALUES
  ('main','2026-02-01',1,'trojan','a.example',100,10,1,'t'),
  ('main','2026-02-01',2,'trojan','a.example',300,20,2,'t');",
    )
    .unwrap();

    // Swapped daily_usage rows (same global count=2 and total=400/30) must fail!
    let dst_bad_usage = TelemetryStore::open_in_memory().unwrap();
    dst_bad_usage
        .conn()
        .execute_batch(
            "INSERT INTO daily_usage VALUES
  ('main','2026-02-01',1,'trojan',300,10,'t'),
  ('main','2026-02-01',2,'trojan',100,20,'t');
INSERT INTO daily_domains VALUES
  ('main','2026-02-01',1,'a.example',100,10,1,'t'),
  ('main','2026-02-01',2,'a.example',300,20,2,'t');",
        )
        .unwrap();
    let err_u =
        verify_grouped_migration_conservation(&src, dst_bad_usage.conn(), 2, 2).unwrap_err();
    assert!(
        err_u.contains("daily_usage per-key migration mismatch"),
        "{err_u}"
    );

    // Swapped daily_domains rows (same global totals) must also fail!
    let dst_bad_domains = TelemetryStore::open_in_memory().unwrap();
    dst_bad_domains
        .conn()
        .execute_batch(
            "INSERT INTO daily_usage VALUES
  ('main','2026-02-01',1,'trojan',100,10,'t'),
  ('main','2026-02-01',2,'trojan',300,20,'t');
INSERT INTO daily_domains VALUES
  ('main','2026-02-01',1,'a.example',300,10,1,'t'),
  ('main','2026-02-01',2,'a.example',100,20,2,'t');",
        )
        .unwrap();
    let err_d =
        verify_grouped_migration_conservation(&src, dst_bad_domains.conn(), 2, 2).unwrap_err();
    assert!(
        err_d.contains("daily_domains per-key migration mismatch"),
        "{err_d}"
    );
}

#[test]
fn v2_migration_fails_closed_on_each_stray_destination_sidecar() {
    for suffix in ["-wal", "-shm", "-journal"] {
        let path = fixture_db(&format!("v2-sidecar{}", suffix));
        let c = Connection::open(&path).unwrap();
        c.execute_batch(include_str!("../../tests/fixtures/sbm-v2.sql"))
            .unwrap();
        drop(c);
        let tpath = telemetry_db_path(&path);
        let mut sidecar_os = tpath.as_os_str().to_os_string();
        sidecar_os.push(suffix);
        let sidecar = std::path::PathBuf::from(sidecar_os);
        fs::write(&sidecar, b"preexisting-sidecar").unwrap();

        let err = Store::migrate_file(&path).unwrap_err();
        assert!(
            err.contains("refusing to overwrite existing telemetry artifact"),
            "{suffix}: {err}"
        );
        assert_eq!(Store::status(&path).unwrap().user_version, 2);
        assert!(!tpath.exists());
        assert_eq!(fs::read(&sidecar).unwrap(), b"preexisting-sidecar");
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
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
    assert!(report.telemetry_db.is_none());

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
