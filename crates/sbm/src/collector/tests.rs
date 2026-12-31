use std::collections::HashMap;
use std::fs;
use std::sync::Mutex;
use std::time::Instant;

use chrono::{DateTime, NaiveDate};

use super::writer::{TelemetryWriterState, WriterMailboxState};
use super::*;
use crate::proto::{Connection, ConnectionEvent, EVENT_CLOSED, EVENT_NEW, EVENT_UPDATE};
use crate::telemetry::{
    TelemetryStore, UsageRowDelta, domain_retention_start, source_ip_retention_start,
    telemetry_db_path, try_acquire_telemetry_lock,
};

fn sample_conn(id: &str, inbound: &str, user: &str, dest: &str, up: i64, down: i64) -> Connection {
    Connection {
        id: id.to_string(),
        inbound: inbound.to_string(),
        inbound_type: inbound.to_string(),
        ip_version: 4,
        network: "tcp".to_string(),
        source: "198.51.100.1:50000".to_string(),
        destination: dest.to_string(),
        domain: String::new(),
        protocol: String::new(),
        user: user.to_string(),
        from_outbound: String::new(),
        created_at: 1_700_000_000_000,
        closed_at: 0,
        uplink: up,
        downlink: down,
        uplink_total: up,
        downlink_total: down,
        rule: String::new(),
        outbound: "direct".to_string(),
        outbound_type: "direct".to_string(),
        chain_list: Vec::new(),
    }
}

#[test]
fn rejects_legacy_names_and_ambiguous_principals() {
    assert!(sbm_model::validate_username("u_123").is_ok());
    assert!(sbm_model::validate_username("u.123").is_err());
    for bad in [
        "alice",
        "u_123",
        "trojan:alice",
        "naive:u.123",
        "u.0",
        "u.-1",
        "u.01",
        "u.+1",
        " u.1",
    ] {
        assert!(
            parse_protocol_and_user(&sample_conn("1", "trojan", bad, "", 0, 0)).is_none(),
            "{bad}"
        );
    }
    assert_eq!(
        parse_protocol_and_user(&sample_conn("1", "naive", "u.123", "", 0, 0)),
        Some(("naive".into(), 123))
    );
}

#[test]
fn first_reset_baselines_active_and_closed_ring_without_backfill() {
    let now = Utc::now();
    let mut tracker = ConnectionTracker::new("main".into(), "UTC".into(), true);

    // Pre-reset frames must be ignored.
    tracker.apply_frame(
        &ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_NEW,
                id: "pre".into(),
                connection: Some(sample_conn("pre", "trojan", "u.1", "a.example:443", 50, 60)),
                ..Default::default()
            }],
        },
        now,
    );
    assert!(tracker.drain_rollups().is_empty());

    assert!(!tracker.is_initialized());
    let mut old_closed = sample_conn("closed1", "trojan", "u.1", "old.example:443", 900, 1200);
    old_closed.closed_at = now.timestamp_millis();

    // First valid reset=true baselines both active & closed ring without charging history.
    tracker.apply_frame(
        &ConnectionEvents {
            reset: true,
            events: vec![
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: String::new(), // tests fallback to connection.id
                    connection: Some(sample_conn(
                        "active1",
                        "trojan",
                        "u.1",
                        "api.example:443",
                        100,
                        400,
                    )),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "closed1".into(),
                    connection: Some(old_closed.clone()),
                    ..Default::default()
                },
            ],
        },
        now,
    );
    assert!(tracker.drain_rollups().is_empty());

    assert!(tracker.is_initialized());
    // Update on active1 charges only incremental bytes.
    tracker.apply_frame(
        &ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_UPDATE,
                id: "active1".into(),
                uplink_delta: 20,
                downlink_delta: 80,
                ..Default::default()
            }],
        },
        now,
    );
    // Same-process reconnect reset=true replays closed1 (ignored) and active1 now closed at 150/550 (+30/+70).
    let mut active1_closed = sample_conn("active1", "trojan", "u.1", "api.example:443", 150, 550);
    active1_closed.closed_at = now.timestamp_millis();
    tracker.apply_frame(
        &ConnectionEvents {
            reset: true,
            events: vec![
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "closed1".into(),
                    connection: Some(old_closed),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "active1".into(),
                    connection: Some(active1_closed),
                    ..Default::default()
                },
            ],
        },
        now,
    );

    let rollup = tracker.drain_rollups();
    assert_eq!(rollup.usage.len(), 1);
    assert_eq!(
        (rollup.usage[0].upload_bytes, rollup.usage[0].download_bytes),
        (50, 150)
    );
    assert_eq!(rollup.domains.len(), 1);
    assert_eq!(rollup.domains[0].domain, "api.example");
    assert_eq!(
        (
            rollup.domains[0].upload_bytes,
            rollup.domains[0].download_bytes,
            rollup.domains[0].connections
        ),
        (50, 150, 0)
    );
}

#[test]
fn midnight_rollover_and_repeated_close_and_identity_mismatch() {
    let before_midnight = DateTime::parse_from_rfc3339("2026-11-30T15:59:50Z")
        .unwrap()
        .with_timezone(&Utc); // 2026-11-30 23:59:50+08:00
    let after_midnight = DateTime::parse_from_rfc3339("2026-11-30T16:00:10Z")
        .unwrap()
        .with_timezone(&Utc); // 2026-12-01 00:00:10+08:00

    let mut tracker = ConnectionTracker::new("main".into(), "Asia/Shanghai".into(), true);
    // Empty opening reset transitions to initialized.
    tracker.apply_frame(
        &ConnectionEvents {
            reset: true,
            events: vec![],
        },
        before_midnight,
    );

    // New connection before local midnight.
    tracker.apply_frame(
        &ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c1".into(),
                connection: Some(sample_conn(
                    "c1",
                    "trojan",
                    "trojan:u.1",
                    "stream.example:443",
                    10,
                    20,
                )),
                ..Default::default()
            }],
        },
        before_midnight,
    );

    // Conflicting identity on EVENT_CLOSED must NOT consume active state.
    tracker.apply_frame(
        &ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_CLOSED,
                id: "c1".into(),
                connection: Some(sample_conn("c1", "trojan", "u.2", "", 999, 999)),
                uplink_delta: 50,
                ..Default::default()
            }],
        },
        after_midnight,
    );
    assert!(tracker.active.contains_key("c1"));

    // Update after local midnight attributes increment to 2026-12-01 without re-counting connection.
    tracker.apply_frame(
        &ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_UPDATE,
                id: "c1".into(),
                uplink_delta: 5,
                downlink_delta: 15,
                ..Default::default()
            }],
        },
        after_midnight,
    );

    // Close with authoritative total 18/40 (+3/+5 above 15/35); delta field is ignored when total present.
    let close_ev = ConnectionEvents {
        reset: false,
        events: vec![ConnectionEvent {
            r#type: EVENT_CLOSED,
            id: "c1".into(),
            connection: Some(sample_conn("c1", "trojan", "u.1", "", 18, 40)),
            uplink_delta: 999,
            downlink_delta: 999,
            closed_at: after_midnight.timestamp_millis(),
        }],
    };
    tracker.apply_frame(&close_ev, after_midnight);
    // Repeated close must NOT double-charge.
    tracker.apply_frame(
        &ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_CLOSED,
                id: "c1".into(),
                uplink_delta: 100,
                downlink_delta: 100,
                ..Default::default()
            }],
        },
        after_midnight,
    );

    let mut rollup = tracker.drain_rollups();
    rollup.usage.sort_by_key(|u| u.usage_date);
    assert_eq!(rollup.usage.len(), 2);
    assert_eq!(
        (
            rollup.usage[0].usage_date.to_string(),
            rollup.usage[0].upload_bytes,
            rollup.usage[0].download_bytes
        ),
        ("2026-11-30".into(), 10, 20)
    );
    assert_eq!(
        (
            rollup.usage[1].usage_date.to_string(),
            rollup.usage[1].upload_bytes,
            rollup.usage[1].download_bytes
        ),
        ("2026-12-01".into(), 8, 20)
    );

    rollup.domains.sort_by_key(|d| d.usage_date);
    assert_eq!(rollup.domains.len(), 2);
    assert_eq!(rollup.domains[0].connections, 1);
    assert_eq!(rollup.domains[1].connections, 0);
}

#[test]
fn live_tracker_tracks_active_only_and_clears_on_reset() {
    let mut live = LiveTracker::new();
    let names = HashMap::from([(1_i64, "alice".to_string())]);
    let mut closed = sample_conn("c2", "trojan", "u.1", "done.example:443", 500, 500);
    closed.closed_at = 1_700_000_001_000;
    live.apply_frame(&ConnectionEvents {
        reset: true,
        events: vec![
            ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c1".into(),
                connection: Some(sample_conn("c1", "trojan", "u.1", "a.example:443", 10, 20)),
                ..Default::default()
            },
            ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c2".into(),
                connection: Some(closed),
                ..Default::default()
            },
        ],
    });
    let views = live.live_connections(&names, Some(1));
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].id, "c1");
    assert_eq!(views[0].upload_bytes, 10);

    live.apply_frame(&ConnectionEvents {
        reset: false,
        events: vec![ConnectionEvent {
            r#type: EVENT_UPDATE,
            id: "c1".into(),
            uplink_delta: 5,
            downlink_delta: 10,
            ..Default::default()
        }],
    });
    assert_eq!(live.live_connections(&names, None)[0].upload_bytes, 15);

    live.apply_frame(&ConnectionEvents {
        reset: true,
        events: vec![],
    });
    assert!(live.live_connections(&names, None).is_empty());
}

#[test]
fn heartbeat_requires_connected_stream_and_writer_lock_even_when_idle() {
    let dir = std::env::temp_dir().join(format!("sbm-heartbeat-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("telemetry.db");
    let mut writer = TelemetryWriterState::new(path.clone(), None);
    let mailbox = WriterMailbox::new();
    let tick = || {
        mailbox.submit_flush(TelemetryRollup::default(), Utc::now());
        mailbox.inner.0.lock().unwrap().heartbeat.take()
    };
    assert!(tick().is_none());
    mailbox.set_connected_node(Some("main".into()));
    writer.heartbeat(tick());
    assert!(!path.exists());
    assert!(writer.ensure_lock());
    writer.heartbeat(tick());
    let reader = TelemetryStore::open_read_only(&path).unwrap().unwrap();
    let first = reader.collector_health().unwrap().unwrap();
    assert!(first.connected);
    assert_eq!(first.node_id, "main");
    mailbox.set_connected_node(None);
    writer.heartbeat(tick());
    assert_eq!(reader.collector_health().unwrap(), Some(first));
    drop(reader);
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_usage_flush_does_not_refresh_collector_health() {
    let dir = std::env::temp_dir().join(format!("sbm-failed-flush-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("telemetry.db");
    let mut writer = TelemetryWriterState::new(path.clone(), None);
    let now = Utc::now();
    let tick = |at| Some(("main".into(), at));
    writer.flush_and_heartbeat(TelemetryRollup::default(), &now.to_rfc3339(), tick(now));
    let reader = TelemetryStore::open_read_only(&path).unwrap().unwrap();
    let first = reader.collector_health().unwrap().unwrap();
    let mut invalid = TelemetryRollup::default();
    invalid.usage.push(UsageRowDelta {
        node_id: String::new(),
        usage_date: now.date_naive(),
        account_id: 1,
        protocol: "trojan".into(),
        upload_bytes: 1,
        download_bytes: 0,
    });
    let later = now + chrono::Duration::seconds(60);
    writer.flush_and_heartbeat(invalid, &later.to_rfc3339(), tick(later));
    assert_eq!(reader.collector_health().unwrap().as_ref(), Some(&first));

    // A successful commit of the surviving rows must not mask either buffer's loss.
    let mut overflow = TelemetryRollup::default();
    for id in 1..=MAX_PENDING_USAGE_KEYS + 1 {
        overflow.usage.push(UsageRowDelta {
            node_id: "main".into(),
            usage_date: now.date_naive(),
            account_id: id as i64,
            protocol: "trojan".into(),
            upload_bytes: 1,
            download_bytes: 0,
        });
    }
    let mut mailbox = WriterMailboxState::new();
    mailbox.merge_rollup(overflow.clone(), later.to_rfc3339());
    let (limited, recorded_at) = mailbox.take_rollup();
    assert!(limited.dropped_usage);
    assert!(!mailbox.take_rollup().0.dropped_usage);
    for rollup in [limited, overflow] {
        writer.flush_and_heartbeat(rollup, &recorded_at, tick(later));
        assert!(writer.retained_usage.is_empty());
        assert_eq!(reader.collector_health().unwrap().as_ref(), Some(&first));
    }
    drop(reader);
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn writer_retention_policy_across_lock_busy_corrupt_unwritable_and_commit_failure() {
    let dir = std::env::temp_dir().join(format!(
        "sbm-tw-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let db_path = dir.join("sbm.db");
    let tpath = telemetry_db_path(&db_path);
    let day = NaiveDate::from_ymd_opt(2026, 12, 23).unwrap();
    let make_rollup = |up: u64, down: u64| TelemetryRollup {
        usage: vec![UsageRowDelta {
            node_id: "main".into(),
            usage_date: day,
            account_id: 1,
            protocol: "trojan".into(),
            upload_bytes: up,
            download_bytes: down,
        }],
        ..Default::default()
    };

    // 1. Unowned advisory lock MUST NOT buffer or retain usage (prevents F01 double-charge).
    let held = try_acquire_telemetry_lock(&tpath).unwrap().unwrap();
    let mut writer = TelemetryWriterState::new(tpath.clone(), Some(db_path.clone()));
    assert!(!writer.ensure_lock());
    writer.flush(make_rollup(100, 200), "2026-12-23T00:00:00Z");
    assert!(writer.retained_usage.is_empty());

    // 2. Acquire lock -> normal commit succeeds.
    drop(held);
    writer.flush(make_rollup(100, 200), "2026-12-23T00:01:00Z");
    assert!(writer.retained_usage.is_empty());

    // 3. Transient pre-commit SQLite BUSY retains usage and commits once cleared.
    let mut blocker = rusqlite::Connection::open(&tpath).unwrap();
    let tx = blocker
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    writer.flush(make_rollup(50, 50), "2026-12-23T00:02:00Z");
    assert_eq!(writer.retained_usage.len(), 1);
    tx.rollback().unwrap();
    drop(blocker);

    writer.flush(TelemetryRollup::default(), "2026-12-23T00:03:00Z");
    assert!(writer.retained_usage.is_empty());

    // 4. Permanent / uncertain commit failure (e.g. invalid node_id) drops usage (never retries forever).
    writer.flush(
        TelemetryRollup {
            usage: vec![UsageRowDelta {
                node_id: String::new(),
                usage_date: day,
                account_id: 1,
                protocol: "trojan".into(),
                upload_bytes: 77,
                download_bytes: 0,
            }],
            ..Default::default()
        },
        "2026-12-23T00:04:00Z",
    );
    assert!(writer.retained_usage.is_empty());

    // 5. Corrupt telemetry.db drops usage on open failure rather than retaining indefinitely.
    writer.close_store();
    let saved = fs::read(&tpath).unwrap();
    fs::write(&tpath, b"not-a-valid-sqlite-database").unwrap();
    writer.flush(make_rollup(99, 99), "2026-12-23T00:05:00Z");
    assert!(writer.retained_usage.is_empty());

    // 6. Unwritable telemetry.db drops usage on open failure (when non-root).
    fs::write(&tpath, &saved).unwrap();
    #[cfg(unix)]
    if !rustix::process::geteuid().is_root() {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tpath, fs::Permissions::from_mode(0o400)).unwrap();
        writer.flush(make_rollup(88, 88), "2026-12-23T00:06:00Z");
        assert!(writer.retained_usage.is_empty());
        fs::set_permissions(&tpath, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Only committed usage (100/200 + 50/50 = 150/250) persisted.
    let ro = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
    let series = ro.user_daily_series_by_id(1, day, 1).unwrap();
    assert_eq!(
        (series[0].upload_bytes, series[0].download_bytes),
        (150, 250)
    );
    drop((ro, writer));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn reconnect_reset_never_backfills_unknown_or_evicted_closed_entries() {
    let now = Utc::now();
    let mut tracker =
        ConnectionTracker::new("main".into(), "UTC".into(), true).with_max_seen_closed(2);

    let closed_conn = |id: &str, up: i64, down: i64| {
        let mut c = sample_conn(id, "trojan", "u.1", "hist.example:443", up, down);
        c.closed_at = now.timestamp_millis();
        c
    };

    // First reset baselines 1 active connection + 3 closed connections (evicting c_old1 from seen_closed(2)).
    tracker.apply_frame(
        &ConnectionEvents {
            reset: true,
            events: vec![
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_live".into(),
                    connection: Some(sample_conn(
                        "c_live",
                        "trojan",
                        "u.1",
                        "live.example:443",
                        100,
                        200,
                    )),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_old1".into(),
                    connection: Some(closed_conn("c_old1", 500, 600)),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_old2".into(),
                    connection: Some(closed_conn("c_old2", 700, 800)),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_old3".into(),
                    connection: Some(closed_conn("c_old3", 900, 1000)),
                    ..Default::default()
                },
            ],
        },
        now,
    );
    assert!(tracker.drain_rollups().is_empty());

    // Reconnect reset replays:
    // - c_live still active at 130/260 -> ONLY +30/+60 delta, 0 conns
    // - c_old1 (evicted from seen_closed!) -> 0 bytes, 0 conns
    // - c_unknown_closed -> 0 bytes, 0 conns
    // - c_unknown_active at 400/500 -> baseline only (0 bytes, 0 conns)
    tracker.apply_frame(
        &ConnectionEvents {
            reset: true,
            events: vec![
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_live".into(),
                    connection: Some(sample_conn(
                        "c_live",
                        "trojan",
                        "u.1",
                        "live.example:443",
                        130,
                        260,
                    )),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_old1".into(),
                    connection: Some(closed_conn("c_old1", 500, 600)),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_unknown_closed".into(),
                    connection: Some(closed_conn("c_unknown_closed", 1000, 2000)),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_unknown_active".into(),
                    connection: Some(sample_conn(
                        "c_unknown_active",
                        "trojan",
                        "u.1",
                        "new.example:443",
                        400,
                        500,
                    )),
                    ..Default::default()
                },
            ],
        },
        now,
    );
    let r1 = tracker.drain_rollups();
    assert_eq!(r1.usage.len(), 1);
    assert_eq!(
        (r1.usage[0].upload_bytes, r1.usage[0].download_bytes),
        (30, 60)
    );
    assert_eq!(r1.domains.len(), 1);
    assert_eq!(r1.domains[0].domain, "live.example");
    assert_eq!(r1.domains[0].connections, 0);

    // Subsequent update on c_unknown_active charges only incremental delta above its 400/500 baseline!
    tracker.apply_frame(
        &ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_UPDATE,
                id: "c_unknown_active".into(),
                uplink_delta: 11,
                downlink_delta: 22,
                ..Default::default()
            }],
        },
        now,
    );
    // Second reconnect repeating all closed entries produces zero extra bytes or connections.
    tracker.apply_frame(
        &ConnectionEvents {
            reset: true,
            events: vec![
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_old1".into(),
                    connection: Some(closed_conn("c_old1", 500, 600)),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_old2".into(),
                    connection: Some(closed_conn("c_old2", 700, 800)),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_old3".into(),
                    connection: Some(closed_conn("c_old3", 900, 1000)),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c_unknown_closed".into(),
                    connection: Some(closed_conn("c_unknown_closed", 1000, 2000)),
                    ..Default::default()
                },
            ],
        },
        now,
    );
    let r2 = tracker.drain_rollups();
    assert_eq!(r2.usage.len(), 1);
    assert_eq!(
        (r2.usage[0].upload_bytes, r2.usage[0].download_bytes),
        (11, 22)
    );
    assert_eq!(r2.domains.len(), 1);
    assert_eq!(r2.domains[0].domain, "new.example");
    assert_eq!(r2.domains[0].connections, 0);
}

#[test]
fn identity_mismatch_is_ignored_across_all_event_variants_and_live_tracker() {
    let now = Utc::now();
    let mut tracker = ConnectionTracker::new("main".into(), "UTC".into(), true);
    let mut live = LiveTracker::new();
    let names = HashMap::from([(1_i64, "alice".to_string()), (2_i64, "bob".to_string())]);

    let init = ConnectionEvents {
        reset: true,
        events: vec![],
    };
    tracker.apply_frame(&init, now);
    live.apply_frame(&init);

    // Establish active connection c1 for account 1 (trojan).
    let open_ev = ConnectionEvents {
        reset: false,
        events: vec![ConnectionEvent {
            r#type: EVENT_NEW,
            id: "c1".into(),
            connection: Some(sample_conn("c1", "trojan", "u.1", "a.example:443", 10, 20)),
            ..Default::default()
        }],
    };
    tracker.apply_frame(&open_ev, now);
    live.apply_frame(&open_ev);

    // Conflicting variants for c1 under account 2 (or different protocol):
    // 1) Active EVENT_NEW, 2) Closed EVENT_NEW, 3) EVENT_UPDATE with connection, 4) EVENT_CLOSED.
    let mut conflict_closed_new = sample_conn("c1", "trojan", "u.2", "evil.example:443", 999, 999);
    conflict_closed_new.closed_at = now.timestamp_millis();
    let conflict_events = vec![
        ConnectionEvent {
            r#type: EVENT_NEW,
            id: "c1".into(),
            connection: Some(sample_conn(
                "c1",
                "trojan",
                "u.2",
                "evil.example:443",
                500,
                500,
            )),
            ..Default::default()
        },
        ConnectionEvent {
            r#type: EVENT_NEW,
            id: "c1".into(),
            connection: Some(conflict_closed_new),
            ..Default::default()
        },
        ConnectionEvent {
            r#type: EVENT_UPDATE,
            id: "c1".into(),
            connection: Some(sample_conn("c1", "naive", "u.1", "a.example:443", 50, 50)),
            uplink_delta: 400,
            downlink_delta: 400,
            ..Default::default()
        },
        ConnectionEvent {
            r#type: EVENT_CLOSED,
            id: "c1".into(),
            connection: Some(sample_conn(
                "c1",
                "trojan",
                "u.2",
                "evil.example:443",
                999,
                999,
            )),
            uplink_delta: 400,
            downlink_delta: 400,
            closed_at: now.timestamp_millis(),
        },
    ];
    for ev in conflict_events {
        let frame = ConnectionEvents {
            reset: false,
            events: vec![ev],
        };
        tracker.apply_frame(&frame, now);
        live.apply_frame(&frame);
    }

    // c1 must still belong to alice with original 10/20 bytes in both LiveTracker and ConnectionTracker!
    let live_views = live.live_connections(&names, None);
    assert_eq!(live_views.len(), 1);
    assert_eq!(live_views[0].username, "alice");
    assert_eq!(
        (live_views[0].upload_bytes, live_views[0].download_bytes),
        (10, 20)
    );
    assert!(tracker.active.contains_key("c1"));
    assert!(!tracker.seen_closed.contains("c1"));

    // Legitimate close for alice must still reconcile cleanly.
    let mut legit_close = sample_conn("c1", "trojan", "u.1", "a.example:443", 15, 30);
    legit_close.closed_at = now.timestamp_millis();
    let close_frame = ConnectionEvents {
        reset: false,
        events: vec![ConnectionEvent {
            r#type: EVENT_CLOSED,
            id: "c1".into(),
            connection: Some(legit_close),
            closed_at: now.timestamp_millis(),
            ..Default::default()
        }],
    };
    tracker.apply_frame(&close_frame, now);
    live.apply_frame(&close_frame);
    assert!(live.live_connections(&names, None).is_empty());

    let rollup = tracker.drain_rollups();
    assert_eq!(rollup.usage.len(), 1);
    assert_eq!(rollup.usage[0].account_id, 1);
    assert_eq!(
        (rollup.usage[0].upload_bytes, rollup.usage[0].download_bytes),
        (15, 30)
    );
}

#[tokio::test]
async fn competing_collectors_never_double_charge_across_lock_handoff() {
    use tokio::net::TcpListener;

    let dir = std::env::temp_dir().join(format!(
        "sbm-f01-handoff-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let db_path = dir.join("sbm.db");
    let tpath = telemetry_db_path(&db_path);

    // Synthetic HTTP/2 gRPC server that streams an opening reset + one update frame per phase.
    let (phase_tx, _) = tokio::sync::broadcast::channel::<ConnectionEvents>(16);
    let latest_total = Arc::new(Mutex::new((0_i64, 0_i64)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv_tx = phase_tx.clone();
    let srv_total = Arc::clone(&latest_total);

    let grpc_srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let rx = srv_tx.subscribe();
            let init_totals = *srv_total.lock().unwrap();
            tokio::spawn(async move {
                let rx_slot = Arc::new(Mutex::new(Some(rx)));
                let service = hyper::service::service_fn(move |_req: Request<Incoming>| {
                    let rx = rx_slot.lock().unwrap().take();
                    async move {
                        let (body_tx, body_rx) = tokio::sync::mpsc::channel::<
                            Result<hyper::body::Frame<Bytes>, std::convert::Infallible>,
                        >(16);
                        let init_frame = ConnectionEvents {
                            reset: true,
                            events: if init_totals.0 > 0 || init_totals.1 > 0 {
                                vec![ConnectionEvent {
                                    r#type: EVENT_NEW,
                                    id: "c1".into(),
                                    connection: Some(sample_conn(
                                        "c1",
                                        "trojan",
                                        "u.1",
                                        "api.example:443",
                                        init_totals.0,
                                        init_totals.1,
                                    )),
                                    ..Default::default()
                                }]
                            } else {
                                vec![]
                            },
                        };
                        let _ = body_tx
                            .send(Ok(hyper::body::Frame::data(Bytes::from(
                                encode_grpc_frame(&init_frame),
                            ))))
                            .await;
                        if let Some(mut rx) = rx {
                            tokio::spawn(async move {
                                while let Ok(ev) = rx.recv().await {
                                    let data = Bytes::from(encode_grpc_frame(&ev));
                                    if body_tx
                                        .send(Ok(hyper::body::Frame::data(data)))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            });
                        }
                        struct ChannelBody {
                            rx: tokio::sync::mpsc::Receiver<
                                Result<hyper::body::Frame<Bytes>, std::convert::Infallible>,
                            >,
                        }
                        impl hyper::body::Body for ChannelBody {
                            type Data = Bytes;
                            type Error = std::convert::Infallible;
                            fn poll_frame(
                                mut self: std::pin::Pin<&mut Self>,
                                cx: &mut std::task::Context<'_>,
                            ) -> std::task::Poll<
                                Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>,
                            > {
                                self.rx.poll_recv(cx)
                            }
                        }
                        let resp = http::Response::builder()
                            .status(200)
                            .header(header::CONTENT_TYPE, "application/grpc")
                            .body(ChannelBody { rx: body_rx })
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });

    let make_cfg = || CollectorConfig {
        node_id: "main".into(),
        listen_addr: addr.clone(),
        secret: String::new(),
        timezone: "UTC".into(),
        record_domains: true,
    };
    let make_wcfg = || {
        let mut w = TelemetryWriterConfig::new(tpath.clone(), "UTC".into());
        w.credentials_path = Some(db_path.clone());
        w.flush_interval = Duration::from_millis(30);
        w.prune_interval = Duration::from_secs(3600);
        w.shutdown_timeout = Duration::from_secs(2);
        w
    };

    let (stop_a_tx, stop_a_rx) = watch::channel(false);
    let svc_a = tokio::spawn(run_telemetry_service(
        Some(make_cfg()),
        make_wcfg(),
        stop_a_rx,
    ));
    // Wait until A has subscribed to the stream (meaning A owns the lock).
    for _ in 0..50 {
        if phase_tx.receiver_count() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(phase_tx.receiver_count(), 1);

    // Start competing service B while A owns the lock: B MUST NOT subscribe yet!
    let (stop_b_tx, stop_b_rx) = watch::channel(false);
    let svc_b = tokio::spawn(run_telemetry_service(
        Some(make_cfg()),
        make_wcfg(),
        stop_b_rx,
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        phase_tx.receiver_count(),
        1,
        "competing collector B must not subscribe while A owns telemetry.db.lock"
    );

    // Emit 100/200 bytes while A owns the lock.
    *latest_total.lock().unwrap() = (100, 200);
    let _ = phase_tx.send(ConnectionEvents {
        reset: false,
        events: vec![ConnectionEvent {
            r#type: EVENT_NEW,
            id: "c1".into(),
            connection: Some(sample_conn(
                "c1",
                "trojan",
                "u.1",
                "api.example:443",
                100,
                200,
            )),
            ..Default::default()
        }],
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Shut down A -> A flushes 100/200 and releases lock.
    let _ = stop_a_tx.send(true);
    svc_a.await.unwrap();

    // Wait for B to self-heal, acquire lock, and subscribe (receives reset=true baselining 100/200).
    for _ in 0..80 {
        if phase_tx.receiver_count() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(phase_tx.receiver_count(), 1);
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Emit +50/+70 more bytes -> B must charge ONLY +50/+70!
    *latest_total.lock().unwrap() = (150, 270);
    let _ = phase_tx.send(ConnectionEvents {
        reset: false,
        events: vec![ConnectionEvent {
            r#type: EVENT_UPDATE,
            id: "c1".into(),
            uplink_delta: 50,
            downlink_delta: 70,
            ..Default::default()
        }],
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = stop_b_tx.send(true);
    svc_b.await.unwrap();
    grpc_srv.abort();

    let ro = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
    let today = Utc::now().date_naive();
    let series = ro.user_daily_series_by_id(1, today, 1).unwrap();
    assert_eq!(
        (series[0].upload_bytes, series[0].download_bytes),
        (150, 270),
        "overlapping handoff must attribute exact 150/270 bytes with zero double-charge"
    );
    drop(ro);
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn stalled_writer_shutdown_completes_within_budget_without_hanging_runtime() {
    let dir = std::env::temp_dir().join(format!(
        "sbm-f04-shutdown-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let tpath = telemetry_db_path(&dir.join("sbm.db"));
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));

    let mut wcfg = TelemetryWriterConfig::new(tpath.clone(), "UTC".into());
    wcfg.flush_interval = Duration::from_millis(20);
    wcfg.shutdown_timeout = Duration::from_millis(120);
    wcfg.on_flush_hook = Some(Arc::new(move || {
        if let Some(tx) = entered_tx.lock().unwrap().take() {
            let _ = tx.send(());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
        }
    }));

    // Run a dedicated Tokio runtime on a separate thread to verify runtime drop NEVER hangs!
    let runtime_finished = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let shutdown_start = rt.block_on(async move {
            let (stop_tx, stop_rx) = watch::channel(false);
            let svc = tokio::spawn(run_telemetry_service(None, wcfg, stop_rx));
            tokio::time::sleep(Duration::from_millis(30)).await;
            let start = Instant::now();
            let _ = stop_tx.send(true);
            tokio::time::timeout(Duration::from_secs(2), entered_rx)
                .await
                .expect("timed out waiting for worker flush hook")
                .expect("worker flush hook channel closed");
            svc.await.unwrap();
            start
        });
        drop(rt);
        shutdown_start.elapsed()
    });

    let elapsed = runtime_finished.join().unwrap();
    assert!(
        elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(1),
        "shutdown + Tokio runtime drop took {elapsed:?}, expected ~120ms bounded timeout"
    );
    // Release the detached test worker thread cleanly before removing tempdir.
    let _ = release_tx.send(());
    std::thread::sleep(Duration::from_millis(50));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn clients_prune_on_tick_and_drain_before_deadline_on_shutdown() {
    use crate::telemetry::{ClientKey, ClientObservation, ClientObserver};
    let dir = std::env::temp_dir().join(format!(
        "sbm-client-prune-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("telemetry.db");
    let mut db = TelemetryStore::open(&path).unwrap();
    let observer = ClientObserver::new();
    let mut cfg = TelemetryWriterConfig::new(path.clone(), "UTC".into());
    cfg.client_observer = Some(observer.clone());
    cfg.prune_interval = Duration::from_millis(25);
    let (stop, rx) = watch::channel(false);
    let service = tokio::spawn(run_telemetry_service(None, cfg, rx));

    let obs = |at| ClientObservation {
        account_id: 1,
        client_key: ClientKey::SbcLegacy,
        client_version: None,
        core_version: None,
        first_seen_at: at,
        last_seen_at: at,
        last_subscription_at: None,
    };
    let expired = Utc::now() - chrono::Duration::days(31);
    // Insert after the initial prune; the next tick must clean it up without any requests.
    tokio::time::sleep(Duration::from_millis(60)).await;
    db.apply_client_deltas(&[obs(expired)], expired).unwrap();
    let count = || {
        db.conn()
            .query_row("SELECT COUNT(*) FROM account_clients", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        while count() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    observer.record(obs(Utc::now()));
    stop.send(true).unwrap();
    service.await.unwrap();
    assert_eq!(count(), 1);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn stats_disabled_self_heals_lock_and_drains_large_expired_domain_backlog() {
    let dir = std::env::temp_dir().join(format!(
        "sbm-f09-f10-prune-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let tpath = telemetry_db_path(&dir.join("sbm.db"));

    // Seed 100,005 expired daily_domains rows (> PRUNE_BATCH_SIZE * 20 = 100,000) + 1 fresh row.
    let today = Utc::now().date_naive();
    let expired_date = (domain_retention_start(today) - chrono::Duration::days(1)).to_string();
    let today_str = today.to_string();
    let mut tw = TelemetryStore::open(&tpath).unwrap();
    {
        let tx = tw
            .conn_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let mut stmt = tx
            .prepare(
                "INSERT INTO daily_domains (node_id, usage_date, account_id, domain, upload_bytes, download_bytes, connections, updated_at)
                 VALUES ('main', ?1, 1, ?2, 1, 1, 1, '2026-01-01T00:00:00Z')",
            )
            .unwrap();
        for i in 0..100_005_usize {
            stmt.execute(rusqlite::params![&expired_date, format!("d{i}.example")])
                .unwrap();
        }
        stmt.execute(rusqlite::params![&today_str, "keep.example"])
            .unwrap();
        drop(stmt);
        tx.commit().unwrap();
    }
    drop(tw);

    // Hold external advisory lock initially while starting stats-disabled / --no-collector service.
    let held = try_acquire_telemetry_lock(&tpath).unwrap().unwrap();
    let mut wcfg = TelemetryWriterConfig::new(tpath.clone(), "UTC".into());
    wcfg.flush_interval = Duration::from_millis(30);
    wcfg.prune_interval = Duration::from_secs(3600); // Hourly tick must NOT be needed!
    wcfg.shutdown_timeout = Duration::from_secs(3);

    let (stop_tx, stop_rx) = watch::channel(false);
    let svc = tokio::spawn(run_telemetry_service(None, wcfg, stop_rx));
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Release lock -> worker self-heals on flush_interval (30ms) and drains ALL 100,005 rows!
    drop(held);
    let mut remaining = usize::MAX;
    for _ in 0..100 {
        let ro = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
        remaining = ro
            .conn()
            .query_row("SELECT COUNT(*) FROM daily_domains", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap() as usize;
        drop(ro);
        if remaining == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = stop_tx.send(true);
    svc.await.unwrap();

    assert_eq!(
        remaining, 1,
        "stats-disabled service must self-heal lock and drain all 100,005 expired rows without waiting an hour"
    );
    let ro = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
    let kept: String = ro
        .conn()
        .query_row("SELECT domain FROM daily_domains", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, "keep.example");
    drop(ro);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn connection_tracker_records_canonical_source_ips_and_isolates_malformed_sources() {
    let before_midnight = DateTime::parse_from_rfc3339("2026-12-22T15:59:50Z")
        .unwrap()
        .with_timezone(&Utc); // 2026-12-22 23:59:50+08:00
    let after_midnight = DateTime::parse_from_rfc3339("2026-12-22T16:00:10Z")
        .unwrap()
        .with_timezone(&Utc); // 2026-12-23 00:00:10+08:00

    // Even with record_domains = false, daily_source_ips must still be populated.
    let mut tracker = ConnectionTracker::new("main".into(), "Asia/Shanghai".into(), false);
    tracker.apply_frame(
        &ConnectionEvents {
            reset: true,
            events: vec![],
        },
        before_midnight,
    );

    let mut mapped_conn = sample_conn("c1", "trojan", "u.1", "a.example:443", 10, 20);
    mapped_conn.source = "[::ffff:198.51.100.7]:51234".into();
    let mut bad_src_conn = sample_conn("c2", "trojan", "u.1", "b.example:443", 30, 40);
    bad_src_conn.source = "not-an-ip:badport".into();
    let mut v6_conn = sample_conn("c3", "trojan", "u.1", "c.example:443", 5, 15);
    v6_conn.source = "[2001:0db8:abcd::1]:443".into();

    tracker.apply_frame(
        &ConnectionEvents {
            reset: false,
            events: vec![
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c1".into(),
                    connection: Some(mapped_conn),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c2".into(),
                    connection: Some(bad_src_conn),
                    ..Default::default()
                },
                ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c3".into(),
                    connection: Some(v6_conn),
                    ..Default::default()
                },
            ],
        },
        before_midnight,
    );

    // Post-midnight update on c1 attributes incremental bytes to 2026-12-23 with 0 new conns.
    tracker.apply_frame(
        &ConnectionEvents {
            reset: false,
            events: vec![ConnectionEvent {
                r#type: EVENT_UPDATE,
                id: "c1".into(),
                uplink_delta: 7,
                downlink_delta: 8,
                ..Default::default()
            }],
        },
        after_midnight,
    );

    let mut rollup = tracker.drain_rollups();
    assert!(rollup.domains.is_empty());
    // All 3 connections (including c2 with malformed source) must be counted in daily_usage!
    let total_up: u64 = rollup.usage.iter().map(|u| u.upload_bytes).sum();
    let total_down: u64 = rollup.usage.iter().map(|u| u.download_bytes).sum();
    assert_eq!((total_up, total_down), (52, 83));

    // Only canonical valid sources (198.51.100.7 across two local days + 2001:db8:abcd::1) appear.
    rollup.sources.sort_by(|a, b| {
        a.usage_date
            .cmp(&b.usage_date)
            .then_with(|| a.source_ip.cmp(&b.source_ip))
    });
    assert_eq!(rollup.sources.len(), 3);
    assert_eq!(
        (
            rollup.sources[0].usage_date.to_string(),
            rollup.sources[0].source_ip.as_str(),
            rollup.sources[0].upload_bytes,
            rollup.sources[0].download_bytes,
            rollup.sources[0].connections
        ),
        ("2026-12-22".into(), "198.51.100.7", 10, 20, 1)
    );
    assert_eq!(
        (
            rollup.sources[1].usage_date.to_string(),
            rollup.sources[1].source_ip.as_str(),
            rollup.sources[1].upload_bytes,
            rollup.sources[1].download_bytes,
            rollup.sources[1].connections
        ),
        ("2026-12-22".into(), "2001:db8:abcd::1", 5, 15, 1)
    );
    assert_eq!(
        (
            rollup.sources[2].usage_date.to_string(),
            rollup.sources[2].source_ip.as_str(),
            rollup.sources[2].upload_bytes,
            rollup.sources[2].download_bytes,
            rollup.sources[2].connections
        ),
        ("2026-12-23".into(), "198.51.100.7", 7, 8, 0)
    );
}

#[test]
fn live_tracker_extracts_canonical_source_ip_and_redacts_before_serialization() {
    let mut live = LiveTracker::new();
    let names = HashMap::from([(1_i64, "alice".to_string())]);
    let mut c1 = sample_conn("c1", "trojan", "u.1", "93.184.216.34:443", 10, 20);
    c1.domain = "api.example.com".into();
    c1.source = "[::ffff:198.51.100.42]:50000".into();

    let mut c2 = sample_conn("c2", "naive", "u.1", "docs.example.com:443", 5, 5);
    c2.source = "malformed-source".into();

    live.apply_frame(&ConnectionEvents {
        reset: true,
        events: vec![
            ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c1".into(),
                connection: Some(c1),
                ..Default::default()
            },
            ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c2".into(),
                connection: Some(c2),
                ..Default::default()
            },
        ],
    });

    let views = live.live_connections(&names, None);
    assert_eq!(views.len(), 2);
    assert_eq!(views[0].source_ip.as_deref(), Some("198.51.100.42"));
    assert_eq!(views[1].source_ip, None);

    let r0 = views[0].redacted();
    assert_eq!(r0.source_ip.as_deref(), Some("198.51.*.*"));
    assert_eq!(r0.destination, "93.184.*.*:443");
    assert_eq!(r0.domain, "api.example.com");

    let r1 = views[1].redacted();
    assert_eq!(r1.source_ip, None);
    assert_eq!(r1.destination, "docs.example.com:443");

    // F01: Scoped IPv6 destinations (both numeric & named zone) must NEVER leak via `domain`
    // or `destination` in either table or JSON output!
    for raw_scoped in ["[fe80::1234:5678%3]:443", "[fe80::1234:5678%eth0]:443"] {
        let mut scoped = sample_conn("c_scoped", "trojan", "u.1", raw_scoped, 10, 10);
        scoped.domain.clear();
        scoped.source = "[2001:db8:abcd::9]:55555".into();
        assert!(
            extract_domain(&scoped).is_empty(),
            "scoped IPv6 {raw_scoped} must not be classified as a domain"
        );
        let mut live_s = LiveTracker::new();
        live_s.apply_frame(&ConnectionEvents {
            reset: true,
            events: vec![ConnectionEvent {
                r#type: EVENT_NEW,
                id: "c_scoped".into(),
                connection: Some(scoped),
                ..Default::default()
            }],
        });
        let redacted = live_s.live_connections(&names, None)[0].redacted();
        let json = serde_json::to_string(&redacted).unwrap();
        assert!(!json.contains("1234:5678"), "{raw_scoped}: {json}");
        assert!(!json.contains("eth0"), "{raw_scoped}: {json}");
        assert!(!json.contains("abcd"), "{raw_scoped}: {json}");
        assert_eq!(redacted.domain, "");
        assert_eq!(redacted.destination, "[fe80:0:*::*]:443");
    }
}

#[test]
fn conflicting_source_address_keeps_first_valid_source_across_all_close_variants() {
    let now = Utc::now();
    for mode in ["event_closed", "closed_new", "reconnect_closed"] {
        let mut tracker = ConnectionTracker::new("main".into(), "UTC".into(), false);
        tracker.apply_frame(
            &ConnectionEvents {
                reset: true,
                events: vec![],
            },
            now,
        );
        let mut open = sample_conn("c1", "trojan", "u.1", "a.example:443", 100, 0);
        open.source = "198.51.100.1:50000".into();
        tracker.apply_frame(
            &ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "c1".into(),
                    connection: Some(open),
                    ..Default::default()
                }],
            },
            now,
        );
        let _ = tracker.drain_rollups();

        let mut closing = sample_conn("c1", "trojan", "u.1", "a.example:443", 150, 0);
        closing.source = "203.0.113.9:60000".into();
        closing.closed_at = now.timestamp_millis();

        match mode {
            "event_closed" => tracker.apply_frame(
                &ConnectionEvents {
                    reset: false,
                    events: vec![ConnectionEvent {
                        r#type: EVENT_CLOSED,
                        id: "c1".into(),
                        connection: Some(closing),
                        closed_at: now.timestamp_millis(),
                        ..Default::default()
                    }],
                },
                now,
            ),
            "closed_new" => tracker.apply_frame(
                &ConnectionEvents {
                    reset: false,
                    events: vec![ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c1".into(),
                        connection: Some(closing),
                        ..Default::default()
                    }],
                },
                now,
            ),
            "reconnect_closed" => tracker.apply_frame(
                &ConnectionEvents {
                    reset: true,
                    events: vec![ConnectionEvent {
                        r#type: EVENT_NEW,
                        id: "c1".into(),
                        connection: Some(closing),
                        ..Default::default()
                    }],
                },
                now,
            ),
            _ => unreachable!(),
        }
        let r = tracker.drain_rollups();
        assert_eq!(r.sources.len(), 1, "{mode}");
        assert_eq!(r.sources[0].source_ip, "198.51.100.1", "{mode}");
        assert_eq!(r.sources[0].upload_bytes, 50, "{mode}");
    }
}

#[tokio::test]
async fn pruning_failure_on_one_table_never_blocks_independent_table_cleanup() {
    let today = Utc::now().date_naive();
    let dom_expired = (domain_retention_start(today) - chrono::Duration::days(1)).to_string();
    let src_expired = (source_ip_retention_start(today) - chrono::Duration::days(1)).to_string();

    // Case 1: daily_domains delete trigger aborts -> daily_source_ips still drains completely.
    let dir1 = std::env::temp_dir().join(format!(
        "sbm-f04-domfail-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir1).unwrap();
    let tpath1 = telemetry_db_path(&dir1.join("sbm.db"));
    {
        let mut tw = TelemetryStore::open(&tpath1).unwrap();
        tw.conn_mut()
            .execute_batch(&format!(
                "INSERT INTO daily_domains VALUES ('main', '{dom_expired}', 1, 'bad.example', 1, 1, 1, 't');
                 CREATE TRIGGER fail_dom_delete BEFORE DELETE ON daily_domains
                 BEGIN SELECT RAISE(ABORT, 'injected domain delete failure'); END;"
            ))
            .unwrap();
        let tx = tw.conn_mut().transaction().unwrap();
        let mut stmt = tx
            .prepare("INSERT INTO daily_source_ips VALUES ('main', ?1, 1, ?2, 1, 1, 1, 't')")
            .unwrap();
        for i in 0..5_015_u32 {
            let ip = format!("198.51.{}.{}", (i / 250) % 250, (i % 250) + 1);
            stmt.execute(rusqlite::params![&src_expired, ip]).unwrap();
        }
        drop(stmt);
        tx.commit().unwrap();
    }
    let mut wcfg1 = TelemetryWriterConfig::new(tpath1.clone(), "UTC".into());
    wcfg1.flush_interval = Duration::from_millis(20);
    wcfg1.prune_interval = Duration::from_secs(3600);
    let (stop1_tx, stop1_rx) = watch::channel(false);
    let svc1 = tokio::spawn(run_telemetry_service(None, wcfg1, stop1_rx));
    let mut src_rem = usize::MAX;
    for _ in 0..100 {
        let ro = TelemetryStore::open_read_only(&tpath1).unwrap().unwrap();
        src_rem = ro
            .conn()
            .query_row("SELECT COUNT(*) FROM daily_source_ips", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap() as usize;
        drop(ro);
        if src_rem == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let _ = stop1_tx.send(true);
    svc1.await.unwrap();
    assert_eq!(
        src_rem, 0,
        "daily_source_ips must still drain completely even when daily_domains delete fails"
    );
    fs::remove_dir_all(&dir1).unwrap();

    // Case 2: daily_source_ips delete trigger aborts -> multi-batch daily_domains still drains.
    let dir2 = std::env::temp_dir().join(format!(
        "sbm-f04-srcfail-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir2).unwrap();
    let tpath2 = telemetry_db_path(&dir2.join("sbm.db"));
    {
        let mut tw = TelemetryStore::open(&tpath2).unwrap();
        tw.conn_mut()
            .execute_batch(&format!(
                "INSERT INTO daily_source_ips VALUES ('main', '{src_expired}', 1, '198.51.100.1', 1, 1, 1, 't');
                 CREATE TRIGGER fail_src_delete BEFORE DELETE ON daily_source_ips
                 BEGIN SELECT RAISE(ABORT, 'injected source delete failure'); END;"
            ))
            .unwrap();
        let tx = tw.conn_mut().transaction().unwrap();
        let mut stmt = tx
            .prepare("INSERT INTO daily_domains VALUES ('main', ?1, 1, ?2, 1, 1, 1, 't')")
            .unwrap();
        for i in 0..5_015_u32 {
            stmt.execute(rusqlite::params![&dom_expired, format!("old{i}.example")])
                .unwrap();
        }
        drop(stmt);
        tx.commit().unwrap();
    }
    let mut wcfg2 = TelemetryWriterConfig::new(tpath2.clone(), "UTC".into());
    wcfg2.flush_interval = Duration::from_millis(20);
    wcfg2.prune_interval = Duration::from_secs(3600);
    let (stop2_tx, stop2_rx) = watch::channel(false);
    let svc2 = tokio::spawn(run_telemetry_service(None, wcfg2, stop2_rx));
    let mut dom_rem = usize::MAX;
    for _ in 0..100 {
        let ro = TelemetryStore::open_read_only(&tpath2).unwrap().unwrap();
        dom_rem = ro
            .conn()
            .query_row("SELECT COUNT(*) FROM daily_domains", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap() as usize;
        drop(ro);
        if dom_rem == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let _ = stop2_tx.send(true);
    svc2.await.unwrap();
    assert_eq!(
        dom_rem, 0,
        "daily_domains must still drain completely even when daily_source_ips delete fails"
    );
    fs::remove_dir_all(&dir2).unwrap();
}

#[tokio::test]
async fn stats_disabled_drains_expired_source_ips_7d_backlog() {
    let dir = std::env::temp_dir().join(format!(
        "sbm-pr2-src-prune-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let tpath = telemetry_db_path(&dir.join("sbm.db"));

    let today = Utc::now().date_naive();
    let keep_edge = source_ip_retention_start(today); // today - 6
    let expired = keep_edge - chrono::Duration::days(1); // today - 7
    let mut tw = TelemetryStore::open(&tpath).unwrap();
    {
        let tx = tw
            .conn_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let mut stmt = tx
            .prepare(
                "INSERT INTO daily_source_ips (node_id, usage_date, account_id, source_ip, upload_bytes, download_bytes, connections, updated_at)
                 VALUES ('main', ?1, 1, ?2, 1, 1, 1, '2026-01-01T00:00:00Z')",
            )
            .unwrap();
        for i in 0..5_020_u32 {
            let ip = format!("198.51.{}.{}", (i / 250) % 250, (i % 250) + 1);
            stmt.execute(rusqlite::params![expired.to_string(), ip])
                .unwrap();
        }
        stmt.execute(rusqlite::params![keep_edge.to_string(), "203.0.113.10"])
            .unwrap();
        stmt.execute(rusqlite::params![today.to_string(), "203.0.113.11"])
            .unwrap();
        drop(stmt);
        tx.commit().unwrap();
    }
    drop(tw);

    let mut wcfg = TelemetryWriterConfig::new(tpath.clone(), "UTC".into());
    wcfg.flush_interval = Duration::from_millis(20);
    wcfg.prune_interval = Duration::from_secs(3600);
    wcfg.shutdown_timeout = Duration::from_secs(3);

    let (stop_tx, stop_rx) = watch::channel(false);
    let svc = tokio::spawn(run_telemetry_service(None, wcfg, stop_rx));
    let mut remaining = usize::MAX;
    for _ in 0..100 {
        let ro = TelemetryStore::open_read_only(&tpath).unwrap().unwrap();
        remaining = ro
            .conn()
            .query_row("SELECT COUNT(*) FROM daily_source_ips", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap() as usize;
        drop(ro);
        if remaining == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let _ = stop_tx.send(true);
    svc.await.unwrap();
    assert_eq!(remaining, 2);
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn client_observations_survive_lock_handoff_and_notify_lock_owner() {
    use crate::telemetry::{ClientKey, ClientObservation, ClientObserver};

    let dir = std::env::temp_dir().join(format!(
        "sbm-cl-handoff-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let tpath = telemetry_db_path(&dir.join("sbm.db"));
    let held = try_acquire_telemetry_lock(&tpath).unwrap().unwrap();

    let observer = ClientObserver::new();
    let now = Utc::now();
    observer.record(ClientObservation {
        account_id: 7,
        client_key: ClientKey::Sfi,
        client_version: Some("1.12.1".into()),
        core_version: Some("1.11.3".into()),
        first_seen_at: now,
        last_seen_at: now,
        last_subscription_at: Some(now),
    });

    let mut wcfg = TelemetryWriterConfig::new(tpath.clone(), "UTC".into());
    wcfg.flush_interval = Duration::from_millis(20);
    wcfg.prune_interval = Duration::from_secs(3600);
    wcfg.shutdown_timeout = Duration::from_secs(3);
    wcfg.client_observer = Some(observer.clone());

    let mailbox = WriterMailbox::new();
    let done = Arc::new(tokio::sync::Notify::new());
    let (lock_tx, mut lock_rx) = watch::channel(false);
    let worker = writer::spawn_worker(&wcfg, mailbox.clone(), Arc::clone(&done), lock_tx).unwrap();

    // Let several flush intervals elapse while locked: observations must NOT be dropped.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(!*lock_rx.borrow());
    assert!(!tpath.exists());

    // Release lock: worker must notify lock_owned_tx AND flush buffered clients.
    drop(held);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !*lock_rx.borrow() {
            lock_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("worker must notify lock ownership after handoff");

    let mut count = 0i64;
    for _ in 0..50 {
        if let Ok(Some(ro)) = TelemetryStore::open_read_only(&tpath) {
            count = ro
                .conn()
                .query_row("SELECT COUNT(*) FROM account_clients", [], |r| r.get(0))
                .unwrap_or(0);
            if count == 1 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(count, 1);

    let done_fut = done.notified();
    tokio::pin!(done_fut);
    done_fut.as_mut().enable();
    if !mailbox.submit_shutdown(TelemetryRollup::default(), "2026-12-31T00:00:00Z".into()) {
        tokio::time::timeout(Duration::from_secs(2), done_fut)
            .await
            .unwrap();
    }
    worker.join().unwrap();
    fs::remove_dir_all(&dir).unwrap();
}
