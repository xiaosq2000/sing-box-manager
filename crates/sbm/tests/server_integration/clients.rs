use super::*;
use sbm::telemetry::{ClientObserver, telemetry_lock_path};
use tokio::time::{sleep, timeout};

fn settings_fixture(stats: bool) -> (PathBuf, ServerSettings, TelemetryWriterConfig) {
    let dir = env::temp_dir().join(format!(
        "sbm-clients-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let mut settings = test_settings(&dir);
    settings.traffic_stats.enabled = stats;
    let mut writer =
        TelemetryWriterConfig::new(telemetry_db_path(&settings.database_path), "UTC".into());
    writer.credentials_path = Some(settings.database_path.clone());
    writer.client_observer = Some(ClientObserver::new());
    writer.flush_interval = Duration::from_millis(25);
    let client = settings.releases_root.join("current/client");
    fs::create_dir_all(client.join("rules")).unwrap();
    let manifest = serde_json::json!({
        "version": MANIFEST_VERSION, "build_id": "build-fixture", "sbc_version": "0.23.0",
        "sing_box_version": "1.14.3", "minimum_sing_box_version": "1.14.0",
        "artifacts": [{"kind":"rule-set", "tag":"test", "path":"rules/test.srs", "size":4, "sha256":sbm_crypto::sha256_hex(b"rule")}]
    });
    fs::write(client.join("manifest.json"), manifest.to_string()).unwrap();
    fs::write(client.join("manifest.json.sig"), "fixture").unwrap();
    fs::write(client.join("rules/test.srs"), "rule").unwrap();
    (dir, settings, writer)
}

#[test]
fn clients_cli_read_only_views_json_and_redaction() {
    let (dir, mut settings, _) = settings_fixture(true);
    settings.traffic_stats.timezone = "UTC".into();
    let config = dir.join("runtime.yaml");
    fs::write(&config, serde_yaml_ng::to_string(&settings).unwrap()).unwrap();
    let credentials = &settings.database_path;
    let telemetry = telemetry_db_path(credentials);
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sbm"))
            .args(["--local", "--config"])
            .arg(&config)
            .arg("clients")
            .args(args)
            .output()
            .unwrap()
    };
    let output = |args: &[&str]| {
        let out = run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let json = |args: &[&str]| serde_json::from_str::<serde_json::Value>(&output(args)).unwrap();
    assert!(!run(&["--json"]).status.success());
    assert!(!credentials.exists() && !telemetry.exists());
    drop(Store::open(credentials).unwrap());
    rusqlite::Connection::open(credentials).unwrap().execute_batch(
        "INSERT INTO accounts (id, username, enabled, subscription_token, created_at, updated_at) VALUES
        (1,'alice',1,'fixture-only-1','t','t'), (2,'bob',1,'fixture-only-2','t','t'),
        (3,'carol',1,'fixture-only-3','t','t'), (4,'disabled-user',0,'fixture-only-4','t','t');"
    ).unwrap();
    let snapshot = |p: &Path| {
        (
            fs::metadata(p).unwrap().modified().unwrap(),
            fs::read(p).unwrap(),
        )
    };
    let original = snapshot(credentials);
    let missing = json(&["--json"]);
    assert_eq!(missing["status"], "no_telemetry");
    assert_eq!(missing["telemetry_present"], false);
    assert!(!telemetry.exists());

    drop(TelemetryStore::open(&telemetry).unwrap());
    let now = Utc::now();
    {
        let db = rusqlite::Connection::open(&telemetry).unwrap();
        db.execute(
            "INSERT INTO account_clients VALUES
             (1,'sbc:linux-arm64','0.23.0','1.14.10',?1,?1,?1),
             (1,'sfi','1.12.1',NULL,?1,?1,NULL),
             (4,'sbc-legacy',NULL,NULL,?1,?1,NULL)",
            [sbm::time::format_utc_rfc3339(now)],
        )
        .unwrap();
        db.execute(
            "INSERT INTO daily_source_ips VALUES
             ('main',?1,1,'198.51.100.42',100,200,1,'t'),
             ('main',?1,1,'2001:db8:abcd::1',300,400,2,'t'),
             ('main',?1,2,'192.0.2.10',1,2,1,'t'),
             ('main',?1,4,'203.0.113.22',1,2,1,'t')",
            [now.date_naive().to_string()],
        )
        .unwrap();
    }
    let recorded = snapshot(&telemetry);
    let overview = output(&[]);
    for expected in [
        "portal-wide 30d",
        "main 7d dataplane",
        "3 enabled · 1 observed (30d) · 1 dataplane-only (7d) · 1 idle",
        "sbc:linux-arm64 0.23.0",
        "sfi 1.12.1",
        "2 IPs / 2 pfx",
        "bob",
        "unobserved",
    ] {
        assert!(overview.contains(expected), "{overview}");
    }
    assert!(!overview.contains("carol") && !overview.contains("disabled-user"));
    let all = output(&["--all"]);
    assert_eq!(all.matches("alice").count(), 2);
    assert!(all.contains("Last Sub") && all.contains("(unobserved · 7d traffic)"));
    assert!(all.contains("carol") && all.contains("(none)") && !all.contains("disabled-user"));
    let target = output(&["alice"]);
    for expected in [
        "Clients · alice",
        "alice (enabled)",
        "First Seen",
        "Raw Total",
        "198.51.100.42",
        "2001:db8:abcd::/48",
    ] {
        assert!(target.contains(expected), "{target}");
    }
    let disabled = output(&["disabled-user"]);
    assert!(disabled.contains("disabled-user (disabled)") && disabled.contains("sbc-legacy"));
    assert!(disabled.contains("203.0.113.22"));

    let global = json(&["--json"]);
    assert_eq!(global["schema_version"], 1);
    assert_eq!(global["status"], "ok");
    assert_eq!(global["sources_status"], "ok");
    assert_eq!(global["client_scope"], "portal_wide_control_plane");
    assert_eq!(global["source_scope"], "portal_node_dataplane");
    assert_eq!(global["coverage"]["idle_accounts"], 1);
    assert_eq!(global["accounts"].as_array().unwrap().len(), 2);
    assert!(global.get("sources").is_none() && global.get("user").is_none());
    assert!(!global.to_string().contains("fixture-only"));
    let expanded = json(&["--all", "--json"]);
    assert_eq!(expanded["all"], true);
    assert_eq!(expanded["accounts"].as_array().unwrap().len(), 3);
    let masked = json(&["alice", "--redact", "--json"]);
    assert_eq!(masked["user_enabled"], true);
    assert_eq!(masked["redacted"], true);
    assert!(masked.get("coverage").is_none() && masked.get("distribution").is_none());
    assert_eq!(masked["sources"].as_array().unwrap().len(), 2);
    for text in [masked.to_string(), output(&["--redact", "alice"])] {
        for raw in ["198.51.100", "2001:db8:abcd", "fixture-only"] {
            assert!(!text.contains(raw));
        }
        for redacted in [
            "198.51.*.*",
            "198.51.*.0/24",
            "2001:db8:*::*",
            "2001:db8:*::/48",
        ] {
            assert!(text.contains(redacted), "{text}");
        }
    }
    let conflict = run(&["--all", "alice"]);
    assert_eq!(conflict.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("cannot be used with"));
    let missing = run(&["nobody"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("account not found: nobody"));
    assert!(snapshot(&telemetry) == recorded);

    // A pre-upgrade database must retain its sources without acquiring the new table.
    rusqlite::Connection::open(&telemetry)
        .unwrap()
        .execute_batch("DROP TABLE account_clients")
        .unwrap();
    let legacy = snapshot(&telemetry);
    let retained = json(&["disabled-user", "--json"]);
    assert_eq!(retained["status"], "no_telemetry");
    assert_eq!(retained["sources_status"], "ok");
    assert_eq!(retained["user_enabled"], false);
    assert_eq!(retained["sources"][0]["source_ip"], "203.0.113.22");
    assert!(snapshot(&telemetry) == legacy);
    assert!(snapshot(credentials) == original);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn idle_and_excluded_requests_never_create_telemetry_db() {
    let (dir, settings, mut writer) = settings_fixture(false);
    writer.prune_interval = Duration::from_millis(30);
    let path = writer.telemetry_path.clone();
    let mut store = Store::open(&settings.database_path).unwrap();
    let account = store.create_account("alice", &[Protocol::Trojan]).unwrap();
    let sub = format!("/sub/{}", account.subscription_token.expose_secret());
    let (port, server) = observed_server(&settings, writer.client_observer.clone()).await;
    let (stop, rx) = tokio::sync::watch::channel(false);
    let service = tokio::spawn(run_telemetry_service(None, writer, rx));
    timeout(Duration::from_secs(3), async {
        while !telemetry_lock_path(&path).exists() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    sleep(Duration::from_millis(90)).await;
    assert!(!path.exists());

    let headers = [("user-agent", "sbc/0.23.0 (windows-arm64)")];
    // Authenticated, but missing node secrets prevent a successful response.
    assert_eq!(http_request(port, "GET", &sub, &headers).await.0, 503);
    store.ensure_all_nodes_secrets(&settings).unwrap();
    for (method, suffix, status) in [
        ("HEAD", "", 200),
        ("HEAD", "?format=sbc", 200),
        ("HEAD", "/quota", 200),
        ("HEAD", "/files/manifest.json", 200),
        ("GET", "/", 200),
        ("GET", "/files/manifest.json.sig", 200),
        ("GET", "/files/rules/test.srs", 200),
        ("GET", "/files/missing", 404),
        ("GET", "/usage", 404),
        ("GET", "?format=no", 400),
    ] {
        assert_eq!(
            http_request(port, method, &format!("{sub}{suffix}"), &headers)
                .await
                .0,
            status,
            "{method} {suffix}"
        );
    }
    assert_eq!(
        http_request(port, "GET", "/sub/bad-token", &headers)
            .await
            .0,
        404
    );
    store.set_account_enabled("alice", false).unwrap();
    for suffix in ["", "?format=sbc", "/quota", "/files/manifest.json"] {
        assert_eq!(
            http_request(port, "GET", &format!("{sub}{suffix}"), &headers)
                .await
                .0,
            404
        );
    }
    stop.send(true).unwrap();
    service.await.unwrap();
    assert!(!path.exists(), "even shutdown must have nothing to flush");
    server.abort();
    let _ = server.await;
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

async fn verify_capture(stats: bool, collector: Option<CollectorConfig>) {
    let (dir, settings, writer) = settings_fixture(stats);
    let path = writer.telemetry_path.clone();
    let mut store = Store::open(&settings.database_path).unwrap();
    store.ensure_all_nodes_secrets(&settings).unwrap();
    let account = store.create_account("alice", &[Protocol::Trojan]).unwrap();
    let sub = format!("/sub/{}", account.subscription_token.expose_secret());
    let (port, server) = observed_server(&settings, writer.client_observer.clone()).await;
    let (stop, rx) = tokio::sync::watch::channel(false);
    let connected = collector.is_some();
    let service = tokio::spawn(run_telemetry_service(collector, writer, rx));
    if connected {
        timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(Some(db)) = TelemetryStore::open_read_only(&path)
                    && let Ok(Some(health)) = db.collector_health()
                    && health.connected
                {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("idle connected heartbeat before the first client request");
    }
    let sbc = format!("{sub}?format=sbc");
    let (status, headers, _) = http_request(
        port,
        "GET",
        &sbc,
        &[
            ("user-agent", "sbc/0.23.0 (linux-amd64)"),
            ("x-sbc-core-version", "1.14.3"),
        ],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        http_request(
            port,
            "GET",
            &sbc,
            &[
                ("user-agent", "sbc/0.23.1 (linux-arm64)"),
                ("if-none-match", &headers["etag"])
            ]
        )
        .await
        .0,
        304
    );
    for (suffix, ua) in [
        ("/quota", "sbc/0.23.2 (darwin-amd64)"),
        ("/files/manifest.json", "sbc/0.23.3 (darwin-arm64)"),
        ("", "SFI/2.0 (sing-box 1.14.3; iOS)"),
        ("", "SFA/3.0"),
        ("", "other-private-UA"),
        ("?format=mobile", "SFM/4.0"),
    ] {
        assert_eq!(
            http_request(
                port,
                "GET",
                &format!("{sub}{suffix}"),
                &[("user-agent", ua)]
            )
            .await
            .0,
            200,
            "{suffix}"
        );
    }
    let mut expected = vec![
        ("sbc:linux-amd64", Some("0.23.0"), Some("1.14.3"), true),
        ("sbc:linux-arm64", Some("0.23.1"), None, true),
        ("sbc:darwin-amd64", Some("0.23.2"), None, false),
        ("sbc:darwin-arm64", Some("0.23.3"), None, false),
        ("sfi", Some("2.0"), Some("1.14.3"), true),
        ("sfa", Some("3.0"), None, true),
        ("sfm", Some("4.0"), None, true),
        ("mobile-unknown", None, None, true),
    ];
    if stats {
        let usage = format!("{sub}/usage");
        assert_eq!(http_request(port, "HEAD", &usage, &[]).await.0, 200);
        assert_eq!(
            http_request(
                port,
                "GET",
                &usage,
                &[("user-agent", "sbc/0.23.4 (windows-amd64)")]
            )
            .await
            .0,
            200
        );
        expected.push(("sbc:windows-amd64", Some("0.23.4"), None, false));
    }
    // Read-only polling proves periodic persistence, not just the shutdown drain.
    let db = timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(db) = rusqlite::Connection::open_with_flags(
                &path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            ) && let Ok(n) = db.query_row("SELECT COUNT(*) FROM account_clients", [], |r| {
                r.get::<_, i64>(0)
            }) && n >= expected.len() as i64
            {
                break db;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("client flush before shutdown");
    stop.send(true).unwrap();
    service.await.unwrap();
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM account_clients", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        expected.len() as i64
    );
    for (key, app, core, subscription) in expected {
        let row = db
            .query_row(
                "SELECT client_version, core_version, last_subscription_at IS NOT NULL
             FROM account_clients WHERE account_id=?1 AND client_key=?2",
                rusqlite::params![account.id, key],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            (row.0.as_deref(), row.1.as_deref(), row.2),
            (app, core, subscription),
            "{key}"
        );
    }
    server.abort();
    let _ = server.await;
    drop((store, db));
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn subscriptions_and_metadata_flush_with_traffic_stats_disabled() {
    verify_capture(false, None).await;
}

#[tokio::test]
async fn usage_and_other_allowlisted_gets_flush_without_grpc() {
    verify_capture(true, None).await;
}

#[tokio::test]
async fn clients_flush_alongside_idle_connected_grpc_heartbeats() {
    use sbm::proto::{ConnectionEvents, encode_grpc_frame};
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = CollectorConfig {
        node_id: "main".into(),
        listen_addr: api.local_addr().unwrap().to_string(),
        secret: String::new(),
        timezone: "UTC".into(),
        record_domains: false,
    };
    let grpc = tokio::spawn(async move {
        let (socket, _) = api.accept().await.unwrap();
        let service = hyper::service::service_fn(|_| async {
            // A reset with no events followed by a stream that stays open.
            let reset = ConnectionEvents {
                reset: true,
                events: vec![],
            };
            let body = http_body_util::Full::new(bytes::Bytes::from(encode_grpc_frame(&reset)))
                .with_trailers(std::future::pending());
            Ok::<_, std::convert::Infallible>(hyper::Response::new(body))
        });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(TokioIo::new(socket), service)
            .await;
    });
    verify_capture(true, Some(cfg)).await;
    grpc.abort();
}
