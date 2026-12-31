use std::collections::{BTreeMap, HashMap};

use super::*;
use crate::config::ServerSettings;
use crate::quota::CycleIdentity;
use crate::time::billing_cycle_for_date;

#[test]
fn clients_classifier_closed_keys_and_versions() {
    use ClientKey::*;
    use ClientRouteKind::*;
    let mut keys = std::collections::BTreeSet::new();
    for (platform, key, stored) in [
        ("linux-amd64", SbcLinuxAmd64, "sbc:linux-amd64"),
        ("linux-arm64", SbcLinuxArm64, "sbc:linux-arm64"),
        ("darwin-amd64", SbcDarwinAmd64, "sbc:darwin-amd64"),
        ("darwin-arm64", SbcDarwinArm64, "sbc:darwin-arm64"),
        ("windows-amd64", SbcWindowsAmd64, "sbc:windows-amd64"),
        ("windows-arm64", SbcWindowsArm64, "sbc:windows-arm64"),
        ("freebsd-riscv64", SbcOther, "sbc:other"),
    ] {
        let ua = format!("sbc/0.23.0 ({platform})");
        for route in [SbcSubscription, SbcMetadata] {
            let c = classify_client_request(route, Some(&ua), Some(" 1.14.0-rc.1+dev "));
            assert_eq!(c.client_key, key);
            assert_eq!(c.client_version.as_deref(), Some("0.23.0"));
            assert_eq!(c.core_version.as_deref(), Some("1.14.0-rc.1+dev"));
        }
        assert_eq!(key.as_str(), stored);
        keys.insert(key);
    }
    for (app, key) in [("SFA", Sfa), ("SFI", Sfi), ("SFM", Sfm), ("SFT", Sft)] {
        for (suffix, version, core) in [
            ("", None, None),
            (" (iOS)", None, None),
            (" (iOS) (sing-box 1.15.0)", None, Some("1.15.0")),
            (" (iOS) sing-box 1.15.0", None, None),
            ("(sing-box 1.14)", None, Some("1.14")),
            ("/1.2_3+dev", Some("1.2_3+dev"), None),
            (
                "/2.0 (app; sing-box 1.14.3-rc; os)",
                Some("2.0"),
                Some("1.14.3-rc"),
            ),
        ] {
            let ua = format!(" {app}{suffix} ");
            let c = classify_client_request(MobileSubscription, Some(&ua), Some("9.9.9"));
            assert_eq!(c.client_key, key);
            assert_eq!(c.client_version.as_deref(), version);
            assert_eq!(c.core_version.as_deref(), core);
        }
        assert_eq!(key.as_str(), app.to_ascii_lowercase());
        keys.insert(key);
    }
    for (route, ua, key, stored, core) in [
        (SbcMetadata, None, SbcLegacy, "sbc-legacy", None),
        (
            MobileSubscription,
            None,
            MobileUnknown,
            "mobile-unknown",
            None,
        ),
        (
            MobileSubscription,
            Some("sing-box/1.14.3 (Android)"),
            SingBox,
            "sing-box",
            Some("1.14.3"),
        ),
    ] {
        let c = classify_client_request(route, ua, Some("9.9.9"));
        assert_eq!(c.client_key, key);
        assert_eq!(key.as_str(), stored);
        assert_eq!(c.client_version, None);
        assert_eq!(c.core_version.as_deref(), core);
        keys.insert(key);
    }
    assert_eq!(keys.len(), 14);
    for key in keys {
        assert_eq!(ClientKey::from_str_key(key.as_str()), Some(key));
        assert_eq!(key.is_sbc(), key.as_str().starts_with("sbc"));
        assert_ne!(key.is_sbc(), key.is_mobile());
    }
    assert_eq!(ClientKey::from_str_key("sbc:arbitrary"), None);
}

#[test]
fn clients_classifier_rejects_malformed_untrusted_headers() {
    use ClientKey::*;
    use ClientRouteKind::*;
    let at_limit = format!("1.2.3+{}", "x".repeat(26));
    let long = format!("{at_limit}x");
    for ua in [
        "sbc/0.23.0",
        "sbc/v1.2.3 (a)",
        "SBC/1.2.3 (a)",
        " sbc/1.2.3 (a)",
        "sbc/1.2.3 (a) ",
        "sbc/1.2.3  (a)",
        "sbc/1.2.3 ()",
        "sbc/1.2.3 (a b)",
        "sbc/1.2.3 (a) (b)",
        "sbc/1.2.3 (a\tb)",
        "sbc/1.2.3 (é)",
        "sbc/1.2.3 (a(b)",
        &format!("sbc/{long} (linux-amd64)"),
        &format!("sbc/1.2.3 ({long})"),
    ] {
        let c = classify_client_request(SbcSubscription, Some(ua), Some("1.2.3"));
        assert_eq!(
            (c.client_key, c.client_version, c.core_version),
            (SbcLegacy, None, None),
            "{ua}"
        );
    }
    for ua in [
        "sfa/1",
        "SFAKE/1",
        "SFI\t1",
        "Mozilla SFA/1",
        "sbc/1.2.3 (linux-amd64)",
        "sing-box/",
    ] {
        assert_eq!(
            classify_client_request(MobileSubscription, Some(ua), None).client_key,
            MobileUnknown
        );
    }
    for invalid in ["a1", "1.2.3/$", "1.2.3\x01", "1é", &long] {
        let sbc =
            classify_client_request(SbcMetadata, Some("sbc/0.23.0 (linux-amd64)"), Some(invalid));
        assert_eq!(sbc.client_key, SbcLinuxAmd64);
        assert_eq!(sbc.core_version, None);
        let ua = format!("SFA/{invalid} (sing-box {invalid})");
        let c = classify_client_request(MobileSubscription, Some(&ua), None);
        assert_eq!(
            (c.client_key, c.client_version, c.core_version),
            (Sfa, None, None)
        );
        let ua = format!("sing-box/{invalid}");
        assert_eq!(
            classify_client_request(MobileSubscription, Some(&ua), None).client_key,
            MobileUnknown
        );
    }
    for (route, ua) in [
        (SbcSubscription, format!("sbc/{at_limit} (linux-arm64)")),
        (
            MobileSubscription,
            format!("SFT/{at_limit}(sing-box {at_limit})"),
        ),
    ] {
        let c = classify_client_request(route, Some(&ua), Some(&at_limit));
        assert_eq!(c.client_version.as_ref(), Some(&at_limit));
        assert_eq!(c.core_version.as_ref(), Some(&at_limit));
    }
    let bogus_core = classify_client_request(
        MobileSubscription,
        Some("SFA/2.0 (not-sing-box 1.14.3)"),
        None,
    );
    assert_eq!(
        (
            bogus_core.client_key,
            bogus_core.client_version,
            bogus_core.core_version
        ),
        (Sfa, Some("2.0".into()), None)
    );
}

fn client_at(at: DateTime<Utc>) -> ClientObservation {
    ClientObservation {
        account_id: 1,
        client_key: ClientKey::SbcLinuxArm64,
        client_version: Some("0.23.0".into()),
        core_version: Some("1.14.3".into()),
        first_seen_at: at,
        last_seen_at: at,
        last_subscription_at: Some(at),
    }
}

#[test]
fn clients_observer_coalesces_and_drops_only_new_keys_at_capacity() {
    let observer = ClientObserver::new();
    let t = Utc::now();
    observer.record(client_at(t));
    for id in 2..=MAX_PENDING_CLIENT_KEYS + 1 {
        observer.record(ClientObservation {
            account_id: id as i64,
            ..client_at(t)
        });
    }
    observer.record(ClientObservation {
        core_version: None,
        ..client_at(t)
    });
    let (batch, dropped) = observer.take_all();
    assert_eq!(dropped, 1);
    assert_eq!(batch.len(), MAX_PENDING_CLIENT_KEYS);
    assert!(
        batch
            .iter()
            .find(|d| d.account_id == 1)
            .unwrap()
            .core_version
            .is_none()
    );
    assert_eq!(observer.take_all(), (vec![], 0));
}

fn stored_client(store: &TelemetryStore) -> ClientObservation {
    store
        .conn()
        .query_row(
            "SELECT client_version, core_version, first_seen_at, last_seen_at, last_subscription_at
         FROM account_clients WHERE account_id=1 AND client_key='sbc:linux-arm64'",
            [],
            |r| {
                Ok(ClientObservation {
                    client_version: r.get(0)?,
                    core_version: r.get(1)?,
                    first_seen_at: r.get::<_, String>(2)?.parse().unwrap(),
                    last_seen_at: r.get::<_, String>(3)?.parse().unwrap(),
                    last_subscription_at: r
                        .get::<_, Option<String>>(4)?
                        .map(|s| s.parse().unwrap()),
                    account_id: 1,
                    client_key: ClientKey::SbcLinuxArm64,
                })
            },
        )
        .unwrap()
}

#[test]
fn clients_merge_and_upsert_keep_one_latest_tuple_even_on_ties() {
    let mut store = TelemetryStore::open_in_memory().unwrap();
    let now = "2026-04-01T13:45:12Z".parse().unwrap();
    let cutoff = client_retention_cutoff(now);
    let old = client_at(cutoff);
    let sub = client_at(now - ChronoDuration::seconds(1));
    let metadata = ClientObservation {
        client_version: Some("0.24.0".into()),
        core_version: None,
        last_subscription_at: None,
        ..client_at(now)
    };
    let mut merged = sub.clone();
    store
        .apply_client_deltas(std::slice::from_ref(&sub), cutoff)
        .unwrap();
    for incoming in [metadata.clone(), old, sub, client_at(now), metadata.clone()] {
        merged.merge(incoming.clone());
        store.apply_client_deltas(&[incoming], cutoff).unwrap();
        assert_eq!(stored_client(&store), merged);
    }
    assert_eq!(
        merged,
        ClientObservation {
            first_seen_at: cutoff,
            last_subscription_at: Some(now),
            ..metadata
        }
    );
}

#[test]
fn clients_upsert_resets_expired_history_before_prune_and_prunes_strictly() {
    let mut store = TelemetryStore::open_in_memory().unwrap();
    let now = "2026-04-01T13:45:12Z".parse().unwrap();
    let cutoff = client_retention_cutoff(now);
    assert_eq!(
        crate::time::format_utc_rfc3339(cutoff),
        "2026-03-02T13:45:12Z"
    );
    let expired = cutoff - ChronoDuration::seconds(1);
    let metadata = ClientObservation {
        core_version: None,
        last_subscription_at: None,
        ..client_at(now)
    };
    store
        .apply_client_deltas(
            &[
                client_at(expired),
                ClientObservation {
                    account_id: 2,
                    ..client_at(expired)
                },
                ClientObservation {
                    account_id: 3,
                    ..client_at(cutoff)
                },
            ],
            expired,
        )
        .unwrap();
    store
        .apply_client_deltas(std::slice::from_ref(&metadata), cutoff)
        .unwrap();
    assert_eq!(stored_client(&store), metadata);
    assert_eq!(store.prune_expired_clients(cutoff).unwrap(), 1);
    assert_eq!(store.prune_expired_clients(cutoff).unwrap(), 0);
    assert_eq!(store.prune_expired_clients(now).unwrap(), 1);
    assert_eq!(stored_client(&store), metadata);
    // An active key can still have an expired subscription.
    store
        .apply_client_deltas(&[client_at(now)], cutoff)
        .unwrap();
    let later = now + ChronoDuration::days(31);
    let next = ClientObservation {
        last_subscription_at: None,
        ..client_at(later)
    };
    store
        .apply_client_deltas(
            &[ClientObservation {
                last_subscription_at: None,
                ..client_at(later - ChronoDuration::days(2))
            }],
            cutoff,
        )
        .unwrap();
    store
        .apply_client_deltas(&[next], client_retention_cutoff(later))
        .unwrap();
    let row = stored_client(&store);
    assert_eq!(row.first_seen_at, now);
    assert_eq!(row.last_subscription_at, None);
}

fn clients_report(
    db: Option<&TelemetryStore>,
    user: Option<&str>,
    all: bool,
) -> Result<ClientsReport, String> {
    let accounts = ["zoe", "amy", "bob", "carol", "idle", "banned", "alex"]
        .into_iter()
        .enumerate()
        .map(|(i, name)| crate::store::AccountMeta {
            id: i as i64 + 1,
            username: name.into(),
            enabled: name != "banned",
        })
        .collect::<Vec<_>>();
    let mut stats = portal_settings().traffic_stats;
    stats.enabled = true;
    stats.timezone = "Asia/Shanghai".into();
    TelemetryStore::build_clients_report(
        db,
        &accounts,
        user,
        all,
        "main",
        &stats,
        "2026-04-01T17:00:00Z".parse().unwrap(),
    )
}

fn clients_fixture() -> TelemetryStore {
    let db = TelemetryStore::open_in_memory().unwrap();
    db.conn()
        .execute_batch(
            "INSERT INTO account_clients VALUES
        (1,'sbc:linux-arm64','0.23.0','1.14.10','t','2026-04-01T16:00:00Z','2026-03-02T16:59:59Z'),
        (1,'sbc:linux-amd64','0.23.0','1.14.10','t','2026-04-01T16:00:00Z','2026-04-01T17:00:01Z'),
        (1,'sfi','1.12.1',NULL,'t','2026-03-02T17:00:00Z','2026-03-02T17:00:00Z'),
        (2,'sbc-legacy',NULL,NULL,'t','2026-04-01T15:00:00Z',NULL),
        (2,'mobile-unknown',NULL,NULL,'t','2026-04-01T14:00:00Z',NULL),
        (5,'sfa','expired',NULL,'t','2026-03-02T16:59:59Z',NULL),
        (5,'sft','future-ts',NULL,'t','2026-04-01T17:00:01Z',NULL),
        (5,'future-key','future',NULL,'t','2026-04-01T16:00:00Z',NULL),
        (6,'sfm','disabled',NULL,'t','2026-04-01T16:00:00Z',NULL),
        (7,'sing-box',NULL,'1.14.10','t','2026-04-01T16:00:00Z',NULL),
        (99,'sfa','deleted',NULL,'t','2026-04-01T16:00:00Z',NULL);
        INSERT INTO daily_source_ips VALUES
        ('main','2026-04-02',1,'192.0.2.1',1,2,1,'t'),
        ('main','2026-04-02',3,'192.0.2.2',1,2,1,'t'),
        ('main','2026-04-01',4,'192.0.2.3',1,2,1,'t'),
        ('main','2026-03-27',4,'192.0.2.4',1,2,1,'t'),
        ('edge','2026-04-01',5,'192.0.2.5',1,2,1,'t'),
        ('main','2026-03-26',5,'192.0.2.6',1,2,1,'t'),
        ('main','2026-04-01',6,'198.51.100.7',1,2,1,'t'),
        ('main','2026-04-01',6,'2001:db8:abcd::1',3,4,1,'t'),
        ('main','2026-04-01',99,'203.0.113.9',1,2,1,'t');",
        )
        .unwrap();
    db
}

#[test]
fn clients_overview_coverage_distribution_and_order_respect_both_windows() {
    let db = clients_fixture();
    let report = clients_report(Some(&db), None, false).unwrap();
    assert_eq!(report.status, ClientsStatus::Ok);
    assert_eq!(report.client_window_start, "2026-03-02T17:00:00Z");
    assert_eq!(report.client_window_end, "2026-04-01T17:00:00Z");
    assert_eq!(report.source_window_start, "2026-03-27");
    assert_eq!(report.source_window_end, "2026-04-02");
    assert_eq!(
        report.coverage,
        Some(ClientsCoverage {
            enabled_accounts: 6,
            observed_accounts: 3,
            dataplane_only_accounts: 2,
            idle_accounts: 1,
        })
    );
    assert_eq!(
        serde_json::to_value(&report.distribution).unwrap(),
        serde_json::json!({
            "sbc_versions": {"0.23.0": 1, "legacy": 1},
            "mobile_clients": {"sfi 1.12.1": 1, "mobile-unknown": 1, "sing-box": 1},
            "core_versions": {"1.14.10": 2, "unknown": 2}
        })
    );
    let names = |r: &ClientsReport| {
        r.accounts
            .iter()
            .map(|a| a.username.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&report), ["alex", "zoe", "amy", "carol", "bob"]);
    let clients = &report.accounts[1].clients;
    assert_eq!(
        clients
            .iter()
            .map(|c| c.client_key.as_str())
            .collect::<Vec<_>>(),
        ["sbc:linux-amd64", "sbc:linux-arm64", "sfi"]
    );
    assert_eq!(clients[0].last_subscription_at, None);
    assert_eq!(clients[1].last_subscription_at, None);
    assert_eq!(
        clients[2].last_subscription_at.as_deref(),
        Some(report.client_window_start.as_str())
    );
    assert_eq!(report.accounts[3].distinct_source_ips, 2);
    assert_eq!(report.accounts[3].distinct_prefixes, 1);
    let all = clients_report(Some(&db), None, true).unwrap();
    assert_eq!(names(&all), ["alex", "zoe", "amy", "carol", "bob", "idle"]);
    assert_eq!(all.coverage, report.coverage);
    assert_eq!(all.distribution, report.distribution);
    assert!(all.sources.is_none());
}

#[test]
fn clients_target_preserves_disabled_history_and_redacts_before_serialization() {
    let db = clients_fixture();
    let mut report = clients_report(Some(&db), Some("banned"), false).unwrap();
    assert_eq!(report.user_enabled, Some(false));
    assert_eq!(report.status, ClientsStatus::Ok);
    assert_eq!(report.accounts.len(), 1);
    assert_eq!(report.accounts[0].clients[0].client_key, "sfm");
    assert_eq!(report.accounts[0].distinct_source_ips, 2);
    assert!(report.coverage.is_none() && report.distribution.is_none());
    report.apply_redaction();
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["redacted"], true);
    assert_eq!(json["sources"][0]["source_ip"], "2001:db8:*::*");
    assert_eq!(json["sources"][0]["prefix"], "2001:db8:*::/48");
    assert_eq!(json["sources"][1]["source_ip"], "198.51.*.*");
    assert_eq!(json["sources"][1]["prefix"], "198.51.*.0/24");
    assert_eq!(json["accounts"][0]["distinct_prefixes"], 2);
    for raw in ["198.51.100", "2001:db8:abcd", "203.0.113"] {
        assert!(!json.to_string().contains(raw));
    }
    let idle = clients_report(Some(&db), Some("idle"), false).unwrap();
    assert_eq!(idle.status, ClientsStatus::NoRecords);
    assert_eq!(idle.accounts.len(), 1);
    assert_eq!(
        serde_json::to_value(idle).unwrap()["sources"],
        serde_json::json!([])
    );
    assert_eq!(
        clients_report(Some(&db), Some("gone"), false).unwrap_err(),
        "account not found: gone"
    );
}

#[test]
fn clients_missing_or_legacy_telemetry_preserves_independent_source_status() {
    let missing = clients_report(None, None, false).unwrap();
    assert_eq!(missing.status, ClientsStatus::NoTelemetry);
    assert_eq!(missing.sources_status, SourcesStatus::NoTelemetry);
    assert!(!missing.telemetry_present);
    let db = clients_fixture();
    db.conn()
        .execute(
            "DELETE FROM account_clients WHERE account_id NOT IN (6, 99)",
            [],
        )
        .unwrap();
    let empty = clients_report(Some(&db), None, false).unwrap();
    assert_eq!(empty.status, ClientsStatus::NoRecords);
    assert!(empty.telemetry_present);
    db.conn()
        .execute_batch("DROP TABLE account_clients")
        .unwrap();
    let legacy = clients_report(Some(&db), None, false).unwrap();
    assert_eq!(legacy.status, ClientsStatus::NoTelemetry);
    assert_eq!(legacy.sources_status, SourcesStatus::Ok);
    assert_eq!(legacy.coverage.unwrap().dataplane_only_accounts, 3);
    assert_eq!(legacy.accounts.len(), 3);
    assert!(!db.has_table("account_clients").unwrap());
}

#[test]
fn usage_upsert_recovers_negative_cells_without_resetting_valid_counters() {
    let mut store = TelemetryStore::open_in_memory().unwrap();
    store
        .conn()
        .execute_batch(
            "INSERT INTO daily_usage VALUES ('main', '2026-01-01', 1, 'trojan', -5, 10, 't')",
        )
        .unwrap();
    let delta = UsageRowDelta {
        node_id: "main".into(),
        usage_date: NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
        account_id: 1,
        protocol: "trojan".into(),
        upload_bytes: 3,
        download_bytes: 4,
    };
    store.apply_usage_deltas(&[delta], "now").unwrap();
    let counters: (i64, i64) = store
        .conn()
        .query_row(
            "SELECT upload_bytes, download_bytes FROM daily_usage",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(counters, (3, 14));
}

fn portal_settings() -> ServerSettings {
    serde_yaml_ng::from_str(
        "portal: {node: main}\nnodes: {main: {host: example.test, ip: 192.0.2.1}}",
    )
    .unwrap()
}

#[test]
fn portal_billing_rounds_each_scope_once_and_saturates() {
    let mut settings = portal_settings();
    settings.nodes.get_mut("main").unwrap().billing_multiplier = 0.5;
    let store = TelemetryStore::open_in_memory().unwrap();
    store
        .conn()
        .execute_batch(
            "INSERT INTO daily_usage VALUES
          ('main','2026-01-01',1,'trojan',1,0,'t'),
          ('main','2026-01-31',1,'naive',0,1,'t'),
          ('main','2026-01-10',2,'naive',1,0,'t'),
          ('main','2026-01-10',99,'snell',0,1,'t'),
          ('main','2026-02-01',1,'naive',100,0,'t'),
          ('other','2026-01-01',1,'naive',100,0,'t');",
        )
        .unwrap();
    let cycle = billing_cycle_for_date("2026-01-01".parse().unwrap(), 1);
    let billed = store.portal_cycle_billed_usage(&settings, &cycle).unwrap();
    assert_eq!(
        billed.cycle,
        CycleIdentity::new(
            "main",
            &settings.traffic_stats.timezone,
            settings.portal_node().effective_billing_day(),
            &cycle
        )
    );
    assert_eq!(billed.node_billed_bytes, 2);
    assert_eq!(
        billed.account_billed_bytes,
        BTreeMap::from([(1, 1), (2, 1), (99, 1)])
    );
    settings.nodes.get_mut("main").unwrap().billing_multiplier = 1.0;
    store
        .conn()
        .execute(
            "UPDATE daily_usage SET upload_bytes=?1,download_bytes=?1",
            [i64::MAX],
        )
        .unwrap();
    let billed = store.portal_cycle_billed_usage(&settings, &cycle).unwrap();
    assert_eq!(billed.node_billed_bytes, u64::MAX);
    assert_eq!(billed.account_billed_bytes[&1], u64::MAX);
}

#[test]
fn legacy_read_only_telemetry_has_no_heartbeat_until_writer_upgrade() {
    let path = std::env::temp_dir().join(format!("sbm-legacy-health-{}.db", std::process::id()));
    let store = TelemetryStore::open(&path).unwrap();
    store
        .conn()
        .execute_batch("DROP TABLE collector_health")
        .unwrap();
    drop(store);
    let reader = TelemetryStore::open_read_only(&path).unwrap().unwrap();
    assert_eq!(reader.collector_health().unwrap(), None);
    let mut writer = TelemetryStore::open(&path).unwrap();
    let now = Utc::now();
    writer.record_collector_health("main", now, true).unwrap();
    writer.record_collector_health("other", now, false).unwrap();
    assert_eq!(
        reader.collector_health().unwrap(),
        Some(CollectorHealth {
            node_id: "other".into(),
            updated_at: now,
            connected: false
        })
    );
    drop(reader);
    drop(writer);
    fs::remove_file(path).unwrap();
}

#[test]
fn portal_shares_do_not_exceed_one_hundred_even_before_rounding() {
    let store = TelemetryStore::open_in_memory().unwrap();
    let mut names = HashMap::new();
    for id in 1..=12 {
        names.insert(id, id.to_string());
        store
            .conn()
            .execute(
                "INSERT INTO daily_usage VALUES ('main', '2026-01-01', ?1, 'trojan', 1, 0, 't')",
                [id],
            )
            .unwrap();
    }
    let cycle = billing_cycle_for_date(NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(), 1);
    let summary =
        TelemetryStore::portal_cycle_summary(Some(&store), &names, &portal_settings(), &cycle)
            .unwrap();
    assert_eq!(summary.users.len(), 12);
    // Subtract the integer parts first so all twelve fractional parts sum exactly.
    let fraction = summary
        .users
        .iter()
        .map(|user| user.share_percent - 8.0)
        .sum::<f64>();
    assert!(fraction <= 4.0 && fraction > 3.999999999999);
}

#[test]
fn portal_summary_sanitizes_invalid_billing_settings() {
    let mut settings = portal_settings();
    settings.nodes.get_mut("main").unwrap().plan_total_bytes = Some(0);
    let store = TelemetryStore::open_in_memory().unwrap();
    store
        .conn()
        .execute_batch(
            "INSERT INTO daily_usage VALUES ('main', '2026-01-01', 1, 'trojan', 3, 4, 't')",
        )
        .unwrap();
    let cycle = billing_cycle_for_date(NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(), 1);
    for multiplier in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        settings.nodes.get_mut("main").unwrap().billing_multiplier = multiplier;
        let summary =
            TelemetryStore::portal_cycle_summary(Some(&store), &HashMap::new(), &settings, &cycle)
                .unwrap();
        assert_eq!(summary.node.billing_multiplier, 1.0);
        assert_eq!(summary.node.billed_bytes, 7);
        assert_eq!(summary.plan_total_bytes, None);
        assert_eq!(summary.quota_percent, None);
        assert_eq!(summary.remaining_bytes, None);
    }
}

#[test]
fn telemetry_db_path_is_collision_free() {
    assert_eq!(
        telemetry_db_path(Path::new("/var/lib/sing-box-manager/sbm.db")),
        PathBuf::from("/var/lib/sing-box-manager/telemetry.db")
    );
    assert_eq!(
        telemetry_db_path(Path::new("/tmp/foo.db")),
        PathBuf::from("/tmp/foo.db.telemetry.db")
    );
    assert_eq!(
        telemetry_db_path(Path::new("/tmp/foo.sqlite")),
        PathBuf::from("/tmp/foo.sqlite.telemetry.db")
    );
    assert_ne!(
        telemetry_db_path(Path::new("/tmp/foo.db")),
        telemetry_db_path(Path::new("/tmp/foo.sqlite"))
    );
}

#[test]
fn global_domains_filter_deleted_accounts_before_grouping_and_limit() {
    let mut telemetry = TelemetryStore::open_in_memory().unwrap();
    let day = NaiveDate::from_ymd_opt(2026, 12, 20).unwrap();
    telemetry
        .apply_domain_deltas(
            &[
                DomainRowDelta {
                    node_id: "main".into(),
                    usage_date: day,
                    account_id: 99, // deleted account
                    domain: "gone.example".into(),
                    upload_bytes: 500,
                    download_bytes: 500,
                    connections: 3,
                },
                DomainRowDelta {
                    node_id: "main".into(),
                    usage_date: day,
                    account_id: 99, // deleted account on shared domain
                    domain: "shared.example".into(),
                    upload_bytes: 20,
                    download_bytes: 3,
                    connections: 2,
                },
                DomainRowDelta {
                    node_id: "main".into(),
                    usage_date: day,
                    account_id: 1, // active account
                    domain: "shared.example".into(),
                    upload_bytes: 4,
                    download_bytes: 6,
                    connections: 1,
                },
            ],
            "2026-12-20T00:00:00Z",
        )
        .unwrap();

    let active = HashMap::from([(1_i64, "alice".to_string())]);
    let rows = telemetry
        .operator_top_domains(&active, day, day, 1)
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].domain, "shared.example");
    assert_eq!(rows[0].upload_bytes, 4);
    assert_eq!(rows[0].download_bytes, 6);
    assert_eq!(rows[0].connections, 1);
}

#[test]
fn deleted_account_overflow_rows_never_break_active_summary_or_domains() {
    let telemetry = TelemetryStore::open_in_memory().unwrap();
    let day1 = NaiveDate::from_ymd_opt(2026, 12, 20).unwrap();
    let day2 = NaiveDate::from_ymd_opt(2026, 12, 21).unwrap();
    // Deleted account 99 has two i64::MAX rows whose SQL SUM() would overflow signed 64-bit int.
    telemetry
        .conn()
        .execute_batch(&format!(
            "INSERT INTO daily_usage VALUES
                    ('main', '{day1}', 99, 'trojan', {max}, {max}, 't'),
                    ('main', '{day2}', 99, 'trojan', {max}, {max}, 't'),
                    ('main', '{day1}', 1, 'trojan', 100, 200, 't');
                 INSERT INTO daily_domains VALUES
                    ('main', '{day1}', 99, 'overflow.example', {max}, {max}, {max}, 't'),
                    ('main', '{day2}', 99, 'overflow.example', {max}, {max}, {max}, 't'),
                    ('main', '{day1}', 1, 'live.example', 100, 200, 2, 't');",
            max = i64::MAX,
        ))
        .unwrap();

    let active = HashMap::from([(1_i64, "alice".to_string())]);
    let summary = telemetry
        .operator_traffic_summary(&active, day1, day2)
        .unwrap();
    assert_eq!(summary.len(), 1);
    assert_eq!(
        (summary[0].username.as_str(), summary[0].total_bytes),
        ("alice", 300)
    );

    let domains = telemetry
        .operator_top_domains(&active, day1, day2, 10)
        .unwrap();
    assert_eq!(domains.len(), 1);
    assert_eq!(
        (domains[0].domain.as_str(), domains[0].total_bytes()),
        ("live.example", 300)
    );
}

#[test]
fn batched_domain_pruning_clears_over_5000_expired_rows_and_preserves_cutoff() {
    let mut telemetry = TelemetryStore::open_in_memory().unwrap();
    let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
    let cutoff = domain_retention_start(today); // inclusive: today - 89
    let expired = cutoff - ChronoDuration::days(1);

    let mut deltas = Vec::with_capacity(5_050);
    for i in 0..5_010 {
        deltas.push(DomainRowDelta {
            node_id: "main".into(),
            usage_date: expired,
            account_id: 1,
            domain: format!("old-{i}.example"),
            upload_bytes: 1,
            download_bytes: 1,
            connections: 1,
        });
    }
    deltas.push(DomainRowDelta {
        node_id: "main".into(),
        usage_date: cutoff,
        account_id: 1,
        domain: "edge-keep.example".into(),
        upload_bytes: 10,
        download_bytes: 20,
        connections: 1,
    });
    deltas.push(DomainRowDelta {
        node_id: "main".into(),
        usage_date: today,
        account_id: 1,
        domain: "today.example".into(),
        upload_bytes: 30,
        download_bytes: 40,
        connections: 2,
    });
    telemetry
        .apply_domain_deltas(&deltas, "2026-12-23T00:00:00Z")
        .unwrap();

    let (deleted, backlog) = telemetry
        .prune_expired_domains(today, PRUNE_BATCH_SIZE, 10)
        .unwrap();
    assert_eq!(deleted, 5_010);
    assert!(!backlog);

    let active = HashMap::from([(1_i64, "alice".to_string())]);
    let kept = telemetry
        .operator_top_domains(&active, expired, today, 10)
        .unwrap();
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[0].domain, "today.example");
    assert_eq!(kept[1].domain, "edge-keep.example");
}

#[test]
fn open_read_only_returns_none_for_missing_file_and_errors_for_directory() {
    let dir = std::env::temp_dir().join(format!(
        "sbm-telemetry-ro-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    assert!(
        TelemetryStore::open_read_only(&dir.join("telemetry.db"))
            .unwrap()
            .is_none()
    );
    // A directory at the target path is a real error, not absence.
    assert!(TelemetryStore::open_read_only(&dir).is_err());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn intersect_domain_window_reports_truncation_and_empty_expired_cycles() {
    let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
    let cutoff = domain_retention_start(today);

    // Fully inside 90d window
    let (win, trunc) = intersect_domain_window(cutoff, today, today);
    assert_eq!(win, Some((cutoff, today)));
    assert!(!trunc);

    // Partially older than cutoff
    let old_start = cutoff - ChronoDuration::days(10);
    let (win, trunc) = intersect_domain_window(old_start, today, today);
    assert_eq!(win, Some((cutoff, today)));
    assert!(trunc);

    // Completely expired
    let old_end = cutoff - ChronoDuration::days(1);
    let (win, trunc) = intersect_domain_window(old_start, old_end, today);
    assert_eq!(win, None);
    assert!(trunc);
}

#[test]
fn parse_canonical_ip_prefix_and_redaction_cover_v4_v6_and_mapped() {
    // Strict SocketAddr / bare IpAddr parsing + IPv4-mapped IPv6 folding.
    assert_eq!(
        parse_canonical_ip("198.51.100.42:54321").map(|ip| ip.to_string()),
        Some("198.51.100.42".into())
    );
    assert_eq!(
        parse_canonical_ip("[::ffff:198.51.100.42]:54321").map(|ip| ip.to_string()),
        Some("198.51.100.42".into())
    );
    assert_eq!(
        parse_canonical_ip("::ffff:198.51.100.42").map(|ip| ip.to_string()),
        Some("198.51.100.42".into())
    );
    assert_eq!(
        parse_canonical_ip("[2001:0db8:abcd:1234::1]:443").map(|ip| ip.to_string()),
        Some("2001:db8:abcd:1234::1".into())
    );
    assert_eq!(
        parse_canonical_ip("2001:db8::1").map(|ip| ip.to_string()),
        Some("2001:db8::1".into())
    );
    // Malformed / domain / non-SocketAddr strings must be rejected (never strip_port).
    for bad in [
        "",
        "example.com:443",
        "198.51.100.42:notaport",
        "[2001:db8::1]",
        "not-an-ip",
        "fe80::1%eth0",
    ] {
        assert!(
            parse_canonical_ip(bad).is_none(),
            "expected None for {bad:?}"
        );
    }

    let v4 = parse_canonical_ip("198.51.100.42").unwrap();
    let v6 = parse_canonical_ip("2001:db8:abcd:1234::1").unwrap();
    assert_eq!(source_ip_prefix(v4), "198.51.100.0/24");
    assert_eq!(source_ip_prefix(v6), "2001:db8:abcd::/48");
    assert_eq!(redact_ip(v4), "198.51.*.*");
    assert_eq!(redact_ip(v6), "2001:db8:*::*");
    assert_eq!(redact_prefix_str("198.51.100.0/24"), "198.51.*.0/24");
    assert_eq!(redact_prefix_str("2001:db8:abcd::/48"), "2001:db8:*::/48");
    assert_eq!(redact_destination("93.184.216.34:443"), "93.184.*.*:443");
    assert_eq!(
        redact_destination("[2001:db8:abcd::1]:443"),
        "[2001:db8:*::*]:443"
    );
    assert_eq!(
        redact_destination("api.example.com:443"),
        "api.example.com:443"
    );
}

#[test]
fn sources_report_filters_scope_node_and_deleted_accounts_and_dedups_full_window() {
    let mut telemetry = TelemetryStore::open_in_memory().unwrap();
    let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
    let day_in_win = source_ip_retention_start(today); // today - 6 (inclusive)
    let day_expired = day_in_win - ChronoDuration::days(1); // today - 7 (excluded)

    telemetry
        .apply_source_ip_deltas(
            &[
                // Alice on main across two days in window, same IP + mapped IPv6 + same /24 + IPv6.
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: day_in_win,
                    account_id: 1,
                    source_ip: "198.51.100.10".into(),
                    upload_bytes: 100,
                    download_bytes: 200,
                    connections: 1,
                },
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 1,
                    source_ip: "::ffff:198.51.100.10".into(), // folds into 198.51.100.10
                    upload_bytes: 50,
                    download_bytes: 50,
                    connections: 2,
                },
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 1,
                    source_ip: "198.51.100.20".into(), // same /24 prefix as .10
                    upload_bytes: 10,
                    download_bytes: 20,
                    connections: 1,
                },
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 1,
                    source_ip: "2001:db8:abcd:1::1".into(),
                    upload_bytes: 5,
                    download_bytes: 5,
                    connections: 1,
                },
                // Expired row (today - 7) must be excluded by query window.
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: day_expired,
                    account_id: 1,
                    source_ip: "203.0.113.99".into(),
                    upload_bytes: 999,
                    download_bytes: 999,
                    connections: 9,
                },
                // Other node row must be excluded by scope_node = "main".
                SourceIpRowDelta {
                    node_id: "hk".into(),
                    usage_date: today,
                    account_id: 1,
                    source_ip: "203.0.113.5".into(),
                    upload_bytes: 777,
                    download_bytes: 777,
                    connections: 7,
                },
            ],
            "2026-12-23T00:00:00Z",
        )
        .unwrap();
    // Deleted account 99 with overflow rows must never leak or crash aggregation.
    telemetry
        .conn()
        .execute_batch(&format!(
            "INSERT INTO daily_source_ips VALUES
                    ('main', '{today}', 99, '192.0.2.1', {max}, {max}, {max}, 't'),
                    ('main', '{day_in_win}', 99, '192.0.2.1', {max}, {max}, {max}, 't');",
            max = i64::MAX
        ))
        .unwrap();

    let active = HashMap::from([(1_i64, "alice".to_string())]);
    let mut report = TelemetryStore::build_sources_report(
        Some(&telemetry),
        &active,
        Some((1, "alice".into())),
        "main",
        "UTC",
        today,
        true,
    )
    .unwrap();
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.status, SourcesStatus::Ok);
    assert_eq!(report.distinct_source_ips, 3);
    assert_eq!(report.distinct_ipv4_24_prefixes, 1);
    assert_eq!(report.distinct_ipv6_48_prefixes, 1);
    assert_eq!(report.distinct_prefixes, 2);
    assert_eq!(report.raw_total_bytes, 440);
    assert_eq!(report.connections, 5);
    let sources = report.sources.as_ref().unwrap();
    assert_eq!(sources.len(), 3);
    assert_eq!(sources[0].source_ip, "198.51.100.10");
    assert_eq!(sources[0].raw_total_bytes, 400);
    assert_eq!(sources[0].first_seen_date, day_in_win.to_string());
    assert_eq!(sources[0].last_seen_date, today.to_string());

    // Pre-serialization redaction masks IPs & prefixes while preserving cardinality metrics.
    report.apply_redaction();
    assert!(report.redacted);
    assert_eq!(report.distinct_source_ips, 3);
    assert_eq!(report.distinct_prefixes, 2);
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("198.51.100.10"));
    assert!(!json.contains("198.51.100.0/24"));
    assert!(!json.contains("2001:db8:abcd"));
    assert!(json.contains("198.51.*.*"));
    assert!(json.contains("198.51.*.0/24"));
    assert!(json.contains("2001:db8:*::/48"));

    // 7-day TTL pruning removes day_expired while preserving day_in_win (today - 6).
    let (deleted, backlog) = telemetry
        .prune_expired_source_ips(today, PRUNE_BATCH_SIZE, 10)
        .unwrap();
    assert_eq!(deleted, 1);
    assert!(!backlog);
    let remaining: i64 = telemetry
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM daily_source_ips WHERE usage_date < ?1",
            params![day_in_win.to_string()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 0);
}

#[test]
fn sources_report_handles_missing_table_and_disabled_stats_honestly() {
    let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
    let active = HashMap::from([(1_i64, "alice".to_string())]);

    // Missing telemetry.db -> NoTelemetry (never "ok" with 0 traffic).
    let missing =
        TelemetryStore::build_sources_report(None, &active, None, "main", "UTC", today, true)
            .unwrap();
    assert_eq!(missing.status, SourcesStatus::NoTelemetry);
    assert!(!missing.telemetry_present);

    // Stats disabled -> StatsDisabled.
    let disabled =
        TelemetryStore::build_sources_report(None, &active, None, "main", "UTC", today, false)
            .unwrap();
    assert_eq!(disabled.status, SourcesStatus::StatsDisabled);
    assert!(!disabled.traffic_stats_enabled);

    // Pre-PR2 telemetry.db lacking daily_source_ips table degrades cleanly on read-only open.
    let pre_pr2 = TelemetryStore::open_in_memory().unwrap();
    pre_pr2
        .conn()
        .execute_batch("DROP TABLE daily_source_ips;")
        .unwrap();
    let compat = TelemetryStore::build_sources_report(
        Some(&pre_pr2),
        &active,
        None,
        "main",
        "UTC",
        today,
        true,
    )
    .unwrap();
    assert_eq!(compat.status, SourcesStatus::NoTelemetry);
    assert!(!compat.telemetry_present);

    // Existing but empty daily_source_ips table reports NoRecords (never Ok with 0 traffic).
    let mut empty_tbl = TelemetryStore::open_in_memory().unwrap();
    let empty_rep = TelemetryStore::build_sources_report(
        Some(&empty_tbl),
        &active,
        None,
        "main",
        "UTC",
        today,
        true,
    )
    .unwrap();
    assert_eq!(empty_rep.status, SourcesStatus::NoRecords);
    assert!(empty_rep.telemetry_present);

    // Only out-of-window (expired & future), other-node, or deleted-account rows -> NoRecords.
    let expired = source_ip_retention_start(today) - ChronoDuration::days(1);
    let future = today + ChronoDuration::days(1);
    empty_tbl
        .apply_source_ip_deltas(
            &[
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: expired,
                    account_id: 1,
                    source_ip: "198.51.100.1".into(),
                    upload_bytes: 10,
                    download_bytes: 10,
                    connections: 1,
                },
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: future,
                    account_id: 1,
                    source_ip: "198.51.100.2".into(),
                    upload_bytes: 10,
                    download_bytes: 10,
                    connections: 1,
                },
                SourceIpRowDelta {
                    node_id: "aux".into(),
                    usage_date: today,
                    account_id: 1,
                    source_ip: "198.51.100.3".into(),
                    upload_bytes: 10,
                    download_bytes: 10,
                    connections: 1,
                },
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 99,
                    source_ip: "198.51.100.4".into(),
                    upload_bytes: 10,
                    download_bytes: 10,
                    connections: 1,
                },
            ],
            "2026-12-23T00:00:00Z",
        )
        .unwrap();
    let no_match = TelemetryStore::build_sources_report(
        Some(&empty_tbl),
        &active,
        None,
        "main",
        "UTC",
        today,
        true,
    )
    .unwrap();
    assert_eq!(no_match.status, SourcesStatus::NoRecords);

    // Valid zero-byte observation (connections == 1) IS a real observation -> Ok.
    empty_tbl
        .apply_source_ip_deltas(
            &[SourceIpRowDelta {
                node_id: "main".into(),
                usage_date: today,
                account_id: 1,
                source_ip: "198.51.100.5".into(),
                upload_bytes: 0,
                download_bytes: 0,
                connections: 1,
            }],
            "2026-12-23T00:00:00Z",
        )
        .unwrap();
    let zero_byte_obs = TelemetryStore::build_sources_report(
        Some(&empty_tbl),
        &active,
        Some((1, "alice".into())),
        "main",
        "UTC",
        today,
        true,
    )
    .unwrap();
    assert_eq!(zero_byte_obs.status, SourcesStatus::Ok);
    assert_eq!(zero_byte_obs.distinct_source_ips, 1);
    assert_eq!(zero_byte_obs.connections, 1);
    assert_eq!(zero_byte_obs.raw_total_bytes, 0);
}

#[test]
fn targeted_sources_enforce_active_accounts_index_plan_and_saturating_counters() {
    let mut telemetry = TelemetryStore::open_in_memory().unwrap();
    let today = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();

    // Seed alice (id=1), bob (id=2) sharing an IP, and deleted/stale id=7.
    telemetry
        .apply_source_ip_deltas(
            &[
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 1,
                    source_ip: "198.51.100.10".into(),
                    upload_bytes: i64::MAX as u64,
                    download_bytes: (i64::MAX as u64) + 1,
                    connections: 1,
                },
                // Second increment overflowing i64::MAX must saturate at i64::MAX INTEGER (never REAL!).
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 1,
                    source_ip: "198.51.100.10".into(),
                    upload_bytes: 500,
                    download_bytes: 500,
                    connections: i64::MAX as u64,
                },
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 2,
                    source_ip: "198.51.100.10".into(), // shared with alice
                    upload_bytes: 10,
                    download_bytes: 20,
                    connections: 1,
                },
                SourceIpRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 7,
                    source_ip: "203.0.113.7".into(),
                    upload_bytes: 99,
                    download_bytes: 99,
                    connections: 3,
                },
            ],
            "2026-12-23T00:00:00Z",
        )
        .unwrap();

    // Verify SQLite kept integer storage type (not REAL) after saturation.
    let col_type: String = telemetry
        .conn()
        .query_row(
            "SELECT typeof(upload_bytes) FROM daily_source_ips WHERE account_id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(col_type, "integer");

    // F03: Target absent from active_accounts OR mismatched username returns NoRecords (zero leak).
    let active = HashMap::from([(1_i64, "alice".to_string()), (2_i64, "bob".to_string())]);
    let missing_target = TelemetryStore::build_sources_report(
        Some(&telemetry),
        &active,
        Some((7, "deleted_user".into())),
        "main",
        "UTC",
        today,
        true,
    )
    .unwrap();
    assert_eq!(missing_target.status, SourcesStatus::NoRecords);
    assert!(missing_target.sources.as_ref().unwrap().is_empty());

    let renamed_mismatch = TelemetryStore::build_sources_report(
        Some(&telemetry),
        &active,
        Some((1, "not_alice".into())),
        "main",
        "UTC",
        today,
        true,
    )
    .unwrap();
    assert_eq!(renamed_mismatch.status, SourcesStatus::NoRecords);

    let empty_active = TelemetryStore::build_sources_report(
        Some(&telemetry),
        &HashMap::new(),
        Some((1, "alice".into())),
        "main",
        "UTC",
        today,
        true,
    )
    .unwrap();
    assert_eq!(empty_active.status, SourcesStatus::NoRecords);

    // Global multi-user shared IP deduplicates to 1 distinct IP across 2 users!
    let global = TelemetryStore::build_sources_report(
        Some(&telemetry),
        &active,
        None,
        "main",
        "UTC",
        today,
        true,
    )
    .unwrap();
    assert_eq!(global.status, SourcesStatus::Ok);
    assert_eq!(global.distinct_source_ips, 1);
    assert_eq!(global.distinct_prefixes, 1);
    assert_eq!(global.users.len(), 2);

    // F05: Verify targeted SQL query plan restricts by account_id index.
    let plan: String = telemetry
        .conn()
        .query_row(
            "EXPLAIN QUERY PLAN
                 SELECT usage_date, account_id, source_ip, upload_bytes, download_bytes, connections
                 FROM daily_source_ips
                 WHERE node_id = 'main' AND usage_date >= '2026-12-17' AND usage_date <= '2026-12-23' AND account_id = 1",
            [],
            |r| r.get(3),
        )
        .unwrap();
    assert!(
        plan.contains("idx_daily_source_ips_account_date") || plan.contains("account_id=?"),
        "expected targeted query plan to use account_id index, got: {plan}"
    );

    // Verify limit clamping actually caps when > MAX_QUERY_LIMIT rows exist.
    {
        let tx = telemetry.conn_mut().transaction().unwrap();
        let mut stmt = tx
            .prepare("INSERT INTO daily_domains VALUES ('main', ?1, 1, ?2, 1, 1, 1, 't')")
            .unwrap();
        for i in 0..=(MAX_QUERY_LIMIT + 4) {
            stmt.execute(params![today.to_string(), format!("d{i}.example")])
                .unwrap();
        }
        drop(stmt);
        tx.commit().unwrap();
    }
    let capped_user = telemetry
        .user_top_domains_by_id(1, today, today, usize::MAX)
        .unwrap();
    assert_eq!(capped_user.len(), MAX_QUERY_LIMIT);
    let capped_global = telemetry
        .operator_top_domains(&active, today, today, usize::MAX)
        .unwrap();
    assert_eq!(capped_global.len(), MAX_QUERY_LIMIT);
}

#[test]
fn redact_destination_masks_scoped_ipv6_and_preserves_hostnames() {
    assert_eq!(redact_destination("198.51.100.42:443"), "198.51.*.*:443");
    assert_eq!(
        redact_destination("[2001:db8:abcd::1]:443"),
        "[2001:db8:*::*]:443"
    );
    assert_eq!(
        redact_destination("[fe80::1234:5678%3]:443"),
        "[fe80:0:*::*]:443"
    );
    assert_eq!(
        redact_destination("[fe80::1234:5678%eth0]:443"),
        "[fe80:0:*::*]:443"
    );
    assert_eq!(redact_destination("fe80::1234:5678%eth0"), "fe80:0:*::*");
    assert_eq!(
        redact_destination("api.example.com:443"),
        "api.example.com:443"
    );
}
