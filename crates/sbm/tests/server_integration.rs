//! Native Rust integration tests for `sbm`:
//! - Split SQLite WAL credentials (`sbm.db v5`) & telemetry (`telemetry.db`) constraints
//! - Strictly read-only `sbm serve` HTTP lifecycle (envelope, /usage ETag isolation, mobile, portal, files)
//! - Real upstream `sing-box 1.14.10` `sbm sync` + live HTTP/2 gRPC `SubscribeConnections` stream test

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::TokioIo;
use sbm::collector::{
    CollectorConfig, ConnectionStream, ConnectionTracker, LiveTracker, TelemetryWriterConfig,
    run_telemetry_service,
};
use sbm::config::{
    HttpsSettings, Hysteria2Settings, NodeSettings, PortalSettings, RoutingSettings,
    ServerSettings, TlsSettings, TrafficStatsSettings,
};
use sbm::proto::{DEFAULT_STREAM_INTERVAL_NS, EVENT_CLOSED, EVENT_NEW, EVENT_UPDATE};
use sbm::server::{AppState, ReadOnlyStorePool, ReadOnlyTelemetryPool, build_router};
use sbm::store::{AccountNodePolicy, Store};
use sbm::sync::{SyncOptions, sync_node};
use sbm::telemetry::{DomainRowDelta, TelemetryStore, UsageRowDelta, telemetry_db_path};
use sbm::time::local_date;
use sbm_model::{ENVELOPE_VERSION, Envelope, MANIFEST_VERSION, NodeSelectionMode, Protocol, Usage};
use tokio::net::{TcpListener, TcpStream};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn free_loopback_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn test_settings(dir: &Path) -> ServerSettings {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        "main".to_string(),
        NodeSettings {
            note: None,
            access: None,
            name: "Main Node".to_string(),
            host: "vpn.example.com".to_string(),
            ip: "127.0.0.1".to_string(),
            ssh_target: None,
            provider: None,
            billing_day: None,
            plan_total_bytes: Some(100 * 1024 * 1024 * 1024),
            privileged_reserve: None,
            protection_source: None,
            billing_multiplier: 2.0,
            trojan_port: 18443,
            hysteria2_port: 18444,
            hysteria2_port_range: Some("20000:50000".to_string()),
            naive_port: 18445,
            snell_port: Some(18446),
            connection_api_listen: "127.0.0.1:19090".to_string(),
            tls: TlsSettings {
                enabled: true,
                server_name: Some("vpn.example.com".to_string()),
                key_path: Some("/tmp/dummy.key".to_string()),
                certificate_path: Some("/tmp/dummy.crt".to_string()),
            },
            hysteria2: Hysteria2Settings {
                up_mbps: Some(50),
                down_mbps: Some(200),
            },
        },
    );
    let mut s = ServerSettings {
        sing_box_version: "1.14.3".to_string(),
        minimum_sbc_version: "1.0.0".to_string(),
        default_protocol: Protocol::Snell,
        default_node: Some("main".to_string()),
        config_root: dir.join("config"),
        releases_root: dir.join("releases"),
        upstream_cache_root: dir.join("upstream"),
        portal: PortalSettings {
            contact: None,
            host: "vpn.example.com".to_string(),
            node: "main".to_string(),
            allowed_hosts: vec!["127.0.0.1".to_string(), "localhost".to_string()],
            https: HttpsSettings::default(),
            static_dir: None,
            health_host: "127.0.0.1".to_string(),
            health_port: 0,
        },
        routing: RoutingSettings {
            direct_domain_suffixes: vec!["portal.example.net".to_string()],
        },
        notifications: Default::default(),
        quota_sync: Default::default(),
        traffic_stats: {
            let mut stats = TrafficStatsSettings::default();
            stats.enabled = true;
            stats.record_domains = true;
            stats.show_user_domains = true;
            stats.domain_top_n = 20;
            stats
        },
        nodes,
        database_path: dir.join("sbm.db"),
        sync_trigger_path: dir.join("node-sync.trigger"),
        server_config_path: dir.join("server-config.json"),
        reconcile_status_path: dir.join("receipt/status.json"),
        sing_box_binary: PathBuf::from("/usr/local/bin/sing-box"),
        sing_box_service: "sing-box.service".to_string(),
        config_path: None,
    };
    s.validate().expect("valid test settings");
    s
}

async fn http_request(
    port: u16,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, HashMap<String, String>, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect test server");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "vpn.example.com");
    for (k, v) in extra_headers {
        req = req.header(*k, *v);
    }
    let resp = sender
        .send_request(req.body(Empty::<bytes::Bytes>::new()).unwrap())
        .await
        .expect("send request");
    let status = resp.status().as_u16();
    let mut headers = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(val) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), val.to_string());
        }
    }
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&body_bytes).into_owned(),
    )
}

async fn wal_server(settings: &ServerSettings) -> (u16, tokio::task::JoinHandle<()>) {
    observed_server(settings, None).await
}

async fn observed_server(
    settings: &ServerSettings,
    client_observer: Option<sbm::telemetry::ClientObserver>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let app = build_router(AppState {
        client_observer,
        settings: Arc::new(settings.clone()),
        readers: ReadOnlyStorePool::open(&settings.database_path, 2).unwrap(),
        telemetry: ReadOnlyTelemetryPool::open_telemetry(&settings.database_path, 2).unwrap(),
        tls: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (
        port,
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }),
    )
}

#[tokio::test]
async fn wal_gets_never_generate_secrets_or_wait_for_the_writer() {
    let dir = env::temp_dir().join(format!(
        "sbm-wal-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    let settings = test_settings(&dir);
    let mut store = Store::open(&settings.database_path).unwrap();
    let alice = store.create_account("alice", &[Protocol::Trojan]).unwrap();
    let sub = format!("/sub/{}", alice.subscription_token.expose_secret());
    let (port, server) = wal_server(&settings).await;
    let other = rusqlite::Connection::open(&settings.database_path).unwrap();
    for path in [sub.clone(), format!("{sub}/")] {
        assert_eq!(http_request(port, "GET", &path, &[]).await.0, 503);
        assert_eq!(
            other
                .query_row("SELECT COUNT(*) FROM node_secrets", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    let client = dir.join("releases/current/client");
    fs::create_dir_all(&client).unwrap();
    let manifest = sbm_model::ClientManifest {
        version: MANIFEST_VERSION,
        build_id: "deadbeef1234".into(),
        sbc_version: "1.0.0".into(),
        sing_box_version: "1.14.3".into(),
        minimum_sing_box_version: "1.14.0".into(),
        artifacts: Vec::new(),
    };
    fs::write(
        client.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let file = format!("{sub}/files/manifest.json");
    let usage = format!("{sub}/usage");
    for path in [&usage, &file] {
        assert_eq!(http_request(port, "GET", path, &[]).await.0, 200);
    }
    store.ensure_all_nodes_secrets(&settings).unwrap();
    other
        .execute_batch("BEGIN IMMEDIATE; DELETE FROM node_secrets;")
        .unwrap();

    // Opening reset=true baselines 100 B (not backfilled); the subsequent UPDATE adds 120 B
    // which flushes to sibling telemetry.db even while an external writer holds sbm.db!
    let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = CollectorConfig {
        node_id: "main".into(),
        timezone: "UTC".into(),
        record_domains: true,
        secret: String::new(),
        listen_addr: api.local_addr().unwrap().to_string(),
    };
    let tpath = telemetry_db_path(&settings.database_path);
    let writer_cfg = TelemetryWriterConfig::new(tpath.clone(), "UTC".into());
    let (stop, rx) = tokio::sync::watch::channel(false);
    let collector = tokio::spawn(run_telemetry_service(Some(cfg), writer_cfg, rx));
    let (socket, _) = tokio::time::timeout(Duration::from_secs(3), api.accept())
        .await
        .unwrap()
        .unwrap();
    let grpc = tokio::spawn(async move {
        use sbm::proto::{Connection, ConnectionEvent, ConnectionEvents, encode_grpc_frame};
        let service = hyper::service::service_fn(|_| async {
            let baseline = ConnectionEvents {
                reset: true,
                events: vec![ConnectionEvent {
                    r#type: EVENT_NEW,
                    id: "held".into(),
                    connection: Some(Connection {
                        id: "held".into(),
                        user: "u.1".into(),
                        inbound_type: "trojan".into(),
                        uplink: 100,
                        uplink_total: 100,
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
            };
            let delta = ConnectionEvents {
                reset: false,
                events: vec![ConnectionEvent {
                    r#type: EVENT_UPDATE,
                    id: "held".into(),
                    uplink_delta: 120,
                    ..Default::default()
                }],
            };
            let mut payload = encode_grpc_frame(&baseline);
            payload.extend_from_slice(&encode_grpc_frame(&delta));
            Ok::<_, std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(
                bytes::Bytes::from(payload),
            )))
        });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(TokioIo::new(socket), service)
            .await;
    });
    let _reconnect = tokio::time::timeout(Duration::from_secs(3), api.accept())
        .await
        .unwrap()
        .unwrap();
    let start = std::time::Instant::now();
    let page = format!("{sub}/");

    let results = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            http_request(port, "GET", &sub, &[]),
            http_request(port, "GET", &page, &[]),
            http_request(port, "GET", &usage, &[]),
            http_request(port, "GET", &file, &[]),
            http_request(port, "GET", "/health/", &[])
        )
    })
    .await
    .unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(
        [
            results.0.0,
            results.1.0,
            results.2.0,
            results.3.0,
            results.4.0
        ],
        [200; 5]
    );
    // Collector flushes to telemetry.db completely unblocked by the write lock held on sbm.db!
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(3), collector)
        .await
        .unwrap()
        .unwrap();
    other.execute_batch("ROLLBACK").unwrap();
    let tdb = rusqlite::Connection::open(&tpath).unwrap();
    assert_eq!(
        tdb.query_row("SELECT sum(upload_bytes) FROM daily_usage", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        120
    );
    drop(tdb);
    grpc.abort();
    server.abort();
    let _ = server.await;
    drop(other);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn wal_auth_usage_credentials_and_roster_follow_one_generation() {
    let dir = env::temp_dir().join(format!(
        "sbm-snapshot-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    let settings = test_settings(&dir);
    let mut store = Store::open(&settings.database_path).unwrap();
    store.ensure_all_nodes_secrets(&settings).unwrap();
    let bob = store.create_account("bob", &[Protocol::Trojan]).unwrap();
    let alice = store.create_account("alice", &[Protocol::Naive]).unwrap();
    let new_token = sbm::store::random_subscription_token().unwrap();
    let (port, server) = wal_server(&settings).await;
    let bob_path = format!("/sub/{}?format=sbc", bob.subscription_token.expose_secret());
    let usage_path = format!("/sub/{}/usage", alice.subscription_token.expose_secret());
    let mut db = rusqlite::Connection::open(&settings.database_path).unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    let today = local_date(Utc::now(), "Asia/Shanghai").unwrap();
    let mut tstore = TelemetryStore::open(&telemetry_db_path(&settings.database_path)).unwrap();
    tstore
        .apply_usage_deltas(
            &[
                UsageRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 2,
                    protocol: "naive".into(),
                    upload_bytes: 2,
                    download_bytes: 0,
                },
                UsageRowDelta {
                    node_id: "main".into(),
                    usage_date: today,
                    account_id: 3,
                    protocol: "naive".into(),
                    upload_bytes: 3,
                    download_bytes: 0,
                },
            ],
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
    drop(tstore);
    // Two atomic generations: replace Alice (same name, distinct id/token/usage)
    // and rotate Bob's credential together with a visible generation marker.
    let mut switch = move |old: bool| {
        let (id, token, name) = if old {
            (2, alice.subscription_token.expose_secret(), "bob")
        } else {
            (3, new_token.expose_secret(), "robert")
        };
        let tx = db.transaction().unwrap();
        tx.execute("DELETE FROM accounts WHERE username='alice'", [])
            .unwrap();
        tx.execute("INSERT INTO accounts(id,username,subscription_token,created_at,updated_at) VALUES (?1,'alice',?2,'now','now')",rusqlite::params![id,token]).unwrap();
        tx.execute(
            "INSERT INTO credentials(account_id,protocol,secret) VALUES (?1,'naive','fixture')",
            [id],
        )
        .unwrap();
        tx.execute("UPDATE accounts SET username=?1 WHERE id=1", [name])
            .unwrap();
        tx.execute(
            "UPDATE credentials SET secret=?1 WHERE account_id=1",
            [name],
        )
        .unwrap();
        tx.commit().unwrap();
    };
    let mut expected = HashMap::new();
    for old in [false, true] {
        switch(old);
        let roster = store
            .build_server_roster("main", sbm::config::NodeAccessMode::Default, false)
            .unwrap();
        let user = &roster.trojan[0];
        expected.insert(
            user.username.clone(),
            (user.secret.clone(), roster.naive[0].account_id),
        );
        assert_eq!(
            http_request(port, "GET", &usage_path, &[]).await.0,
            if old { 200 } else { 404 }
        );
    }
    let (stop, rx) = std::sync::mpsc::channel::<()>();
    let writer = std::thread::spawn(move || {
        let mut old = false;
        while matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)) {
            switch(old);
            old = !old;
        }
    });
    for _ in 0..64 {
        let roster = store
            .build_server_roster("main", sbm::config::NodeAccessMode::Default, false)
            .unwrap();
        let user = &roster.trojan[0];
        let (secret, id) = &expected[&user.username];
        assert_eq!(user.secret.expose_secret(), secret.expose_secret());
        assert_eq!(roster.naive[0].account_id, *id);
        let (profile, usage) = tokio::join!(
            http_request(port, "GET", &bob_path, &[]),
            http_request(port, "GET", &usage_path, &[])
        );
        assert_eq!(profile.0, 200);
        let envelope: Envelope = serde_json::from_str(&profile.2).unwrap();
        assert_eq!(
            envelope.nodes[0]
                .protocols
                .trojan
                .as_ref()
                .unwrap()
                .password
                .expose_secret(),
            expected[&envelope.account.username].0.expose_secret()
        );
        match usage.0 {
            200 => assert_eq!(
                serde_json::from_str::<Usage>(&usage.2)
                    .unwrap()
                    .upload_bytes,
                2
            ),
            404 => (),
            code => panic!("unexpected status {code}"),
        }
    }
    drop(stop);
    writer.join().unwrap();
    server.abort();
    let _ = server.await;
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sbm_serve_http_lifecycle_is_read_only_and_preserves_etag_isolation() {
    let dir = env::temp_dir().join(format!("sbm-serve-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("releases/current/client/rules")).expect("mkdir releases");

    // Publish the full v1 shape consumed by v0.4 clients, signed with a fixture key.
    let seed = [0x32; 32];
    let public = sbm_crypto::encode_key_b64(&sbm_crypto::public_key_from_seed(&seed));
    let mut manifest = sbm_model::ClientManifest {
        version: MANIFEST_VERSION,
        build_id: "deadbeef1234".into(),
        sbc_version: "1.0.0-test".into(),
        sing_box_version: "1.14.3".into(),
        minimum_sing_box_version: "1.14.0".into(),
        artifacts: sbm_config::default_rule_sets()
            .into_iter()
            .map(|rule| sbm_model::ManifestArtifact {
                kind: sbm_model::ArtifactKind::RuleSet,
                tag: Some(rule.tag),
                platform: None,
                path: rule.path,
                size: 4,
                sha256: sbm_crypto::sha256_hex(b"DATA"),
            })
            .collect(),
    };
    let publish = |manifest: &sbm_model::ClientManifest| {
        let bytes = serde_json::to_vec(manifest).unwrap();
        let signature =
            sbm_crypto::sign_manifest_b64(&sbm_crypto::encode_key_b64(&seed), &bytes).unwrap();
        fs::write(dir.join("releases/current/client/manifest.json"), &bytes).unwrap();
        fs::write(
            dir.join("releases/current/client/manifest.json.sig"),
            signature,
        )
        .unwrap();
        sbm_crypto::sha256_hex(&bytes)
    };
    let original_digest = publish(&manifest);
    let rule_path = &manifest.artifacts[0].path;
    fs::write(dir.join("releases/current/client").join(rule_path), b"DATA").unwrap();
    fs::write(dir.join("releases/current/client/unlisted.txt"), b"NOPE").unwrap();

    let settings = Arc::new(test_settings(&dir));
    let mut store = Store::open(&settings.database_path).expect("open store");
    let acc = store
        .create_account(
            "alice",
            &[
                Protocol::Trojan,
                Protocol::Hysteria2,
                Protocol::Naive,
                Protocol::Snell,
            ],
        )
        .expect("create alice");
    let token = acc.subscription_token.expose_secret().clone();
    store.ensure_all_nodes_secrets(&settings).unwrap();

    let app = build_router(AppState {
        client_observer: None,
        settings: Arc::clone(&settings),
        readers: ReadOnlyStorePool::open(&settings.database_path, 2).unwrap(),
        telemetry: ReadOnlyTelemetryPool::open_telemetry(&settings.database_path, 2).unwrap(),
        tls: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. /health/
    let (code, _, body) = http_request(port, "GET", "/health/", &[]).await;
    assert_eq!(code, 200);
    assert!(body.contains(r#""status":"ok""#));

    // 2. Envelope + ETag + 304
    let sub_url = format!("/sub/{token}?format=sbc");
    let (code, hdrs, body) = http_request(port, "GET", &sub_url, &[]).await;
    assert_eq!(code, 200);
    assert_eq!(
        hdrs.get("cache-control").map(String::as_str),
        Some("private, no-store")
    );
    assert_eq!(
        hdrs.get("referrer-policy").map(String::as_str),
        Some("no-referrer")
    );
    let etag = hdrs.get("etag").cloned().expect("etag header");
    let env: Envelope = serde_json::from_str(&body).expect("parse Envelope");
    assert_eq!(env.version, ENVELOPE_VERSION);
    assert_eq!(env.account.username, "alice");
    assert_eq!(env.nodes[0].ip, "127.0.0.1");
    assert_eq!(
        env.nodes[0].protocols.naive.as_ref().unwrap().username,
        format!("u.{}", acc.id)
    );
    assert_eq!(env.release.minimum_sbc_version, "1.0.0");
    assert_eq!(env.release.manifest_sha256, original_digest);
    assert_eq!(env.release.build_id, manifest.build_id);
    assert_eq!(env.release.sbc_version, manifest.sbc_version);
    assert_eq!(env.release.sing_box_version, manifest.sing_box_version);
    assert_eq!(
        env.release.minimum_sing_box_version,
        manifest.minimum_sing_box_version
    );
    assert_eq!(env.routing.rule_sets, sbm_config::default_rule_sets());
    for rule in &env.routing.rule_sets {
        assert_eq!(
            manifest
                .find_rule_set_by_path(&rule.path)
                .unwrap()
                .tag
                .as_ref(),
            Some(&rule.tag)
        );
    }

    // Mutate traffic usage -> /usage reflects new bytes, while Envelope ETag STILL hits 304!
    {
        let now = Utc::now();
        let today = local_date(now, "Asia/Shanghai").unwrap();
        let ts = now.to_rfc3339();
        let mut telemetry =
            TelemetryStore::open(&telemetry_db_path(&settings.database_path)).unwrap();
        telemetry
            .apply_usage_deltas(
                &[UsageRowDelta {
                    node_id: "main".to_string(),
                    usage_date: today,
                    account_id: acc.id,
                    protocol: "snell".to_string(),
                    upload_bytes: 1024,
                    download_bytes: 4096,
                }],
                &ts,
            )
            .unwrap();
        telemetry
            .apply_domain_deltas(
                &[DomainRowDelta {
                    node_id: "main".to_string(),
                    usage_date: today,
                    account_id: acc.id,
                    domain: "api.anthropic.com".to_string(),
                    upload_bytes: 1024,
                    download_bytes: 4096,
                    connections: 2,
                }],
                &ts,
            )
            .unwrap();
    }

    let (code_304, _, _) = http_request(port, "GET", &sub_url, &[("if-none-match", &etag)]).await;
    assert_eq!(code_304, 304, "traffic updates must not bust Envelope ETag");

    let (code_usage, _, body_usage) =
        http_request(port, "GET", &format!("/sub/{token}/usage"), &[]).await;
    assert_eq!(code_usage, 200);
    let usage: Usage = serde_json::from_str(&body_usage).expect("parse Usage");
    assert_eq!(usage.upload_bytes, 1024);
    assert_eq!(usage.download_bytes, 4096);
    assert_eq!(usage.total_bytes, 5120);
    assert_eq!(usage.billed_bytes, 10240);
    assert_eq!(usage.nodes.len(), 1);
    assert_eq!(usage.nodes[0].node_id, "main");

    // 3. Unknown subscription format is cleanly rejected with 400 Bad Request.
    let (code_bad_fmt, _, _) =
        http_request(port, "GET", &format!("/sub/{token}?format=unknown"), &[]).await;
    assert_eq!(code_bad_fmt, 400);

    // 4. Mobile profile + reject ?protocol=
    let (code_mob, _, body_mob) =
        http_request(port, "GET", &format!("/sub/{token}?format=mobile"), &[]).await;
    assert_eq!(code_mob, 200);
    assert!(body_mob.contains(r#""type":"tun""#));
    let (code_bad_mob, _, _) = http_request(
        port,
        "GET",
        &format!("/sub/{token}?format=mobile&protocol=trojan"),
        &[],
    )
    .await;
    assert_eq!(code_bad_mob, 400);

    // 5. Zero-CDN Portal HTML with iOS User-Agent
    let (code_page, hdrs_page, html) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/"),
        &[(
            "user-agent",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)",
        )],
    )
    .await;
    assert_eq!(code_page, 200);
    assert!(
        hdrs_page
            .get("content-type")
            .is_some_and(|v| v.contains("text/html"))
    );
    assert!(html.contains(r#"id="os-ios" checked"#));
    assert!(html.contains("api.anthropic.com"));

    // 6. Manifest-allowlisted files + traversal rejection
    let (code_m, _, v1_manifest) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/manifest.json"),
        &[],
    )
    .await;
    assert_eq!(code_m, 200);
    let (code_srs, _, srs_body) =
        http_request(port, "GET", &format!("/sub/{token}/files/{rule_path}"), &[]).await;
    assert_eq!(code_srs, 200);
    assert_eq!(srs_body, "DATA");

    // The old v1 client matches the exact bytes to the Envelope. The new
    // client can verify a later publication independently of that pointer.
    assert_eq!(
        sbm_crypto::sha256_hex(v1_manifest.as_bytes()),
        env.release.manifest_sha256
    );
    let v1: sbm_model::ClientManifest = serde_json::from_str(&v1_manifest).unwrap();
    assert_eq!(v1, manifest);
    let signature_path = format!("/sub/{token}/files/manifest.json.sig");
    let (_, _, old_sig) = http_request(port, "GET", &signature_path, &[]).await;
    assert!(sbm_crypto::verify_manifest_b64(
        &[&public],
        v1_manifest.as_bytes(),
        &old_sig
    ));
    manifest.build_id = "another-release".into();
    manifest.sbc_version = "1.1.0".into();
    assert_ne!(publish(&manifest), env.release.manifest_sha256);
    let (_, _, next) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/manifest.json"),
        &[],
    )
    .await;
    let (_, _, signature) = http_request(port, "GET", &signature_path, &[]).await;
    assert!(!sbm_crypto::verify_manifest_b64(
        &[&public],
        next.as_bytes(),
        &old_sig
    ));
    assert!(sbm_crypto::verify_manifest_b64(
        &[&public],
        next.as_bytes(),
        &signature
    ));
    let (_, _, next_env) = http_request(port, "GET", &sub_url, &[]).await;
    let next_env: Envelope = serde_json::from_str(&next_env).unwrap();
    assert_eq!(
        next_env.release.manifest_sha256,
        sbm_crypto::sha256_hex(next.as_bytes())
    );
    assert_eq!(next_env.routing, env.routing);
    assert_eq!(next_env.nodes, env.nodes);
    let (code_unlisted, _, _) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/unlisted.txt"),
        &[],
    )
    .await;
    assert_eq!(code_unlisted, 404);
    let (code_trav, _, _) =
        http_request(port, "GET", &format!("/sub/{token}/files/../sbm.db"), &[]).await;
    assert_eq!(code_trav, 404);

    // 7. Strictly read-only HTTP proof (zero write methods, zero /admin/)
    let (code_post, _, _) = http_request(port, "POST", &sub_url, &[]).await;
    assert_eq!(code_post, 405);
    let (code_admin, _, _) = http_request(port, "GET", "/admin/", &[]).await;
    assert_eq!(code_admin, 404);

    srv.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[path = "server_integration/clients.rs"]
mod clients;
#[path = "server_integration/edge.rs"]
mod edge;
#[path = "server_integration/quota_policy.rs"]
mod quota_policy;

#[cfg(target_os = "linux")]
#[path = "server_integration/quota_kernel.rs"]
mod quota_kernel;

fn find_sing_box_binary() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("SBM_TEST_SING_BOX") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let cached = workspace_root().join(".cache/sing-box-manager/bin/sing-box");
    cached.is_file().then_some(cached)
}

fn generate_ephemeral_tls(binary: &Path, dir: &Path) -> (PathBuf, PathBuf) {
    let output = Command::new(binary)
        .args(["generate", "tls-keypair", "vpn.example.com"])
        .output()
        .expect("run sing-box generate tls-keypair");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let cert_begin = concat!("-----BEGIN ", "CERTIFICATE-----");
    let cert_end_m = concat!("-----END ", "CERTIFICATE-----");
    let key_begin = concat!("-----BEGIN ", "PRIVATE KEY-----");
    let key_end_m = concat!("-----END ", "PRIVATE KEY-----");

    let cert = &stdout
        [stdout.find(cert_begin).unwrap()..stdout.find(cert_end_m).unwrap() + cert_end_m.len()];
    let key =
        &stdout[stdout.find(key_begin).unwrap()..stdout.find(key_end_m).unwrap() + key_end_m.len()];
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    fs::write(&cert_path, format!("{cert}\n")).unwrap();
    fs::write(&key_path, format!("{key}\n")).unwrap();
    (cert_path, key_path)
}

#[tokio::test]
async fn real_sing_box_server_sync_and_subscribe_connections_grpc_stream() {
    let Some(binary) = find_sing_box_binary() else {
        if env::var("SBM_REQUIRE_SING_BOX").as_deref() == Ok("1") {
            panic!("SBM_REQUIRE_SING_BOX=1 set but sing-box binary is missing");
        }
        return;
    };

    let dir = env::temp_dir().join(format!("sbm-real-sb-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let (cert_path, key_path) = generate_ephemeral_tls(&binary, &dir);
    let api_port = free_loopback_port();
    let trojan_port = free_loopback_port();
    let hy2_port = free_loopback_port();
    let naive_port = free_loopback_port();
    let snell_port = free_loopback_port();

    let mut settings = test_settings(&dir);
    let main = settings.nodes.get_mut("main").unwrap();
    main.trojan_port = trojan_port;
    main.hysteria2_port = hy2_port;
    main.naive_port = naive_port;
    main.snell_port = Some(snell_port);
    main.tls.certificate_path = Some(cert_path.to_string_lossy().into_owned());
    main.tls.key_path = Some(key_path.to_string_lossy().into_owned());
    main.connection_api_listen = format!("127.0.0.1:{api_port}");

    let mut store = Store::open(&settings.database_path).unwrap();
    store
        .create_account(
            "alice",
            &[
                Protocol::Trojan,
                Protocol::Hysteria2,
                Protocol::Naive,
                Protocol::Snell,
            ],
        )
        .unwrap();

    // Synthesize + `sing-box check` + atomic swap via `sync_node` (auto-seeds `node_secrets`).
    sync_node(
        &settings,
        &mut store,
        &SyncOptions {
            output_path: &settings.server_config_path,
            sing_box_binary: &binary,
            systemd_service: "sing-box.service",
            dry_run: false,
            reload_service: false,
            force: false,
            reconcile: false,
        },
    )
    .expect("sync_node must validate and write server config");
    assert!(settings.server_config_path.is_file());
    let live_api_secret = store
        .get_node_secrets("main")
        .unwrap()
        .expect("node_secrets seeded by sync_node")
        .connection_api;

    // Verify pinned sing-box version when SBM_REQUIRE_SING_BOX=1.
    let ver_out = Command::new(&binary)
        .arg("version")
        .output()
        .expect("run sing-box version");
    assert!(ver_out.status.success());
    let ver_stdout = String::from_utf8_lossy(&ver_out.stdout);
    if env::var("SBM_REQUIRE_SING_BOX").as_deref() == Ok("1") {
        let example = sbm::config::ServerSettings::load(Some(
            &workspace_root().join("config/inventory/example.yaml"),
        ))
        .expect("load example.yaml");
        assert!(
            ver_stdout.contains(&example.sing_box_version),
            "cached sing-box ({ver_stdout}) must match pinned example version {}",
            example.sing_box_version
        );
    }

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // Start a tiny local TCP echo origin that stays open until EOF so we observe the full
    // active -> update -> closed -> reconnect lifecycle on the real gRPC stream.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_srv = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((mut sock, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 256];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    // Keep the real synthesized server config (already validated by `sing-box check`),
    // adding only a test-only `hosts` resolver + `override_port` route for `echo.invalid`
    // so `Destination` preserves `echo.invalid` (matching real domain traffic).
    let mut run_cfg: serde_json::Value =
        serde_json::from_slice(&fs::read(&settings.server_config_path).unwrap()).unwrap();
    if let Some(servers) = run_cfg
        .get_mut("dns")
        .and_then(|d| d.get_mut("servers"))
        .and_then(serde_json::Value::as_array_mut)
    {
        servers.push(serde_json::json!({
            "type": "hosts",
            "tag": "test-hosts",
            "predefined": {
                "echo.invalid": ["127.0.0.1"]
            }
        }));
    }
    if let Some(route) = run_cfg
        .get_mut("route")
        .and_then(serde_json::Value::as_object_mut)
    {
        route.insert(
            "default_domain_resolver".to_string(),
            serde_json::json!("test-hosts"),
        );
    }
    if let Some(rules) = run_cfg
        .get_mut("route")
        .and_then(|r| r.get_mut("rules"))
        .and_then(serde_json::Value::as_array_mut)
    {
        rules.insert(
            0,
            serde_json::json!({
                "domain": ["echo.invalid"],
                "action": "route",
                "outbound": "direct"
            }),
        );
        rules.insert(
            0,
            serde_json::json!({
                "domain": ["echo.invalid"],
                "action": "route-options",
                "override_port": echo_port
            }),
        );
    }
    let run_cfg_path = dir.join("server-echo.json");
    fs::write(&run_cfg_path, serde_json::to_vec(&run_cfg).unwrap()).unwrap();

    // Launch real upstream `sing-box` 1.14.10 server (guarded against panics via ChildGuard).
    let _server_guard = ChildGuard(
        Command::new(&binary)
            .args(["run", "-c"])
            .arg(&run_cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sing-box server"),
    );

    let listen_addr = format!("127.0.0.1:{api_port}");
    let mut connected = None;
    for _ in 0..40 {
        if let Ok(stream) = ConnectionStream::connect(
            &listen_addr,
            live_api_secret.expose_secret(),
            200_000_000, // 200ms stream interval for fast active->closed test
        )
        .await
        {
            connected = Some(stream);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let mut stream = connected.unwrap_or_else(|| {
        panic!("failed to connect to real sing-box services:api gRPC listener on {listen_addr}")
    });

    let first_frame = tokio::time::timeout(Duration::from_secs(5), stream.next_frame())
        .await
        .expect("opening SubscribeConnections frame timed out")
        .expect("decode opening frame")
        .expect("expected initial ConnectionEvents frame");
    assert!(
        first_frame.reset,
        "opening SubscribeConnections frame from real sing-box 1.14 must have reset=true"
    );

    let mut tracker = ConnectionTracker::new("main".into(), "UTC".into(), true);
    let mut live = LiveTracker::new();
    let names = store.account_names().unwrap();
    tracker.apply_frame(&first_frame, Utc::now());
    live.apply_frame(&first_frame);

    // Exercise a real proxied connection (sing-box client -> Trojan server -> echo.invalid)
    // and verify active -> live view -> update -> closed -> reconnect replay on the real stream.
    let roster = store
        .build_server_roster("main", sbm::config::NodeAccessMode::Default, false)
        .unwrap();
    let trojan_pw = roster.trojan[0].secret.expose_secret().clone();
    let client_socks_port = free_loopback_port();
    let client_cfg_path = dir.join("client.json");
    let client_cfg = serde_json::json!({
        "log": { "level": "error" },
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": client_socks_port
        }],
        "outbounds": [{
            "type": "trojan",
            "tag": "proxy",
            "server": "127.0.0.1",
            "server_port": trojan_port,
            "password": trojan_pw,
            "tls": {
                "enabled": true,
                "server_name": "vpn.example.com",
                "insecure": true
            }
        }]
    });
    fs::write(
        &client_cfg_path,
        serde_json::to_vec_pretty(&client_cfg).unwrap(),
    )
    .unwrap();
    let _client_guard = ChildGuard(
        Command::new(&binary)
            .args(["run", "-c"])
            .arg(&client_cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sing-box test client"),
    );

    // 1. Open SOCKS5 tunnel to echo.invalid:80, send first payload, and KEEP socket open.
    let mut socks = {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = None;
        for _ in 0..40 {
            if let Ok(conn) = TcpStream::connect(("127.0.0.1", client_socks_port)).await {
                s = Some(conn);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut s = s.expect("connect to local test client socks5");
        tokio::time::timeout(Duration::from_secs(5), async {
            s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut greeting = [0u8; 2];
            s.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x00]);
            let host = b"echo.invalid";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
            req.extend_from_slice(host);
            req.extend_from_slice(&80u16.to_be_bytes());
            s.write_all(&req).await.unwrap();
            let mut resp = [0u8; 10];
            s.read_exact(&mut resp).await.unwrap();
            assert_eq!(
                resp[1], 0x00,
                "SOCKS5 connect via real Trojan server failed"
            );
            let msg1 = b"hello-sing-box-1.14.10-active";
            s.write_all(msg1).await.unwrap();
            let mut echoed = vec![0u8; msg1.len()];
            s.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, msg1);
        })
        .await
        .expect("SOCKS5 handshake / initial echo timed out");
        s
    };

    // 2. While socket is open, assert LiveTracker observes the active connection with non-empty source.
    let mut saw_active_with_source = false;
    let active_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < active_deadline {
        let Ok(Ok(Some(frame))) =
            tokio::time::timeout(Duration::from_millis(500), stream.next_frame()).await
        else {
            continue;
        };
        for ev in &frame.events {
            if let Some(c) = &ev.connection
                && c.closed_at == 0
                && !c.source.is_empty()
            {
                saw_active_with_source = true;
            }
        }
        tracker.apply_frame(&frame, Utc::now());
        live.apply_frame(&frame);
        let views = live.live_connections(&names, None);
        if saw_active_with_source && !views.is_empty() {
            assert_eq!(views[0].username, "alice");
            assert_eq!(views[0].protocol, "trojan");
            assert_eq!(views[0].source_ip.as_deref(), Some("127.0.0.1"));
            assert!(
                views[0].domain == "echo.invalid" || views[0].destination.contains("echo.invalid"),
                "expected live view to reflect echo.invalid, got {:?}",
                views[0]
            );
            break;
        }
    }
    assert!(
        saw_active_with_source && !live.live_connections(&names, None).is_empty(),
        "expected LiveTracker to observe active proxied connection with non-empty source"
    );

    // 3. Send a second payload, then close the socket and observe EVENT_CLOSED + LiveTracker emptying.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(5), async {
            let msg2 = b"second-payload-before-close";
            socks.write_all(msg2).await.unwrap();
            let mut echoed = vec![0u8; msg2.len()];
            socks.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, msg2);
        })
        .await
        .expect("second echo payload timed out");
        drop(socks);
    }

    let mut saw_closed = false;
    let close_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < close_deadline {
        let Ok(Ok(Some(frame))) =
            tokio::time::timeout(Duration::from_millis(500), stream.next_frame()).await
        else {
            continue;
        };
        if frame.events.iter().any(|ev| {
            ev.r#type == EVENT_CLOSED || ev.connection.as_ref().is_some_and(|c| c.closed_at > 0)
        }) {
            saw_closed = true;
        }
        tracker.apply_frame(&frame, Utc::now());
        live.apply_frame(&frame);
        if saw_closed && live.live_connections(&names, None).is_empty() {
            break;
        }
    }
    assert!(
        saw_closed && live.live_connections(&names, None).is_empty(),
        "expected closed connection event and empty LiveTracker after socket close"
    );

    let first_rollup = tracker.drain_rollups();
    assert!(
        !first_rollup.usage.is_empty(),
        "expected non-zero real proxied usage delta"
    );
    let total_bytes: u64 = first_rollup
        .usage
        .iter()
        .map(|u| u.upload_bytes + u.download_bytes)
        .sum();
    assert!(total_bytes > 0);
    let echo_dom = first_rollup
        .domains
        .iter()
        .find(|d| d.domain == "echo.invalid")
        .expect("expected echo.invalid domain delta");
    assert_eq!(echo_dom.connections, 1);
    let local_src = first_rollup
        .sources
        .iter()
        .find(|s| s.source_ip == "127.0.0.1")
        .expect("expected 127.0.0.1 source_ip delta from real sing-box stream");
    assert_eq!(local_src.connections, 1);
    assert!(local_src.upload_bytes + local_src.download_bytes > 0);

    // 4. Reconnect a second stream -> reset=true replays closed ring with source;
    //    same tracker must NOT duplicate usage OR domain connection counts!
    drop(stream);
    let mut stream2 = ConnectionStream::connect(
        &listen_addr,
        live_api_secret.expose_secret(),
        DEFAULT_STREAM_INTERVAL_NS,
    )
    .await
    .expect("reconnect SubscribeConnections");
    let reconnect_frame = tokio::time::timeout(Duration::from_secs(5), stream2.next_frame())
        .await
        .expect("reconnect frame timed out")
        .expect("decode reconnect frame")
        .expect("expected reconnect ConnectionEvents");
    assert!(reconnect_frame.reset);
    assert!(
        reconnect_frame.events.iter().any(|ev| {
            ev.connection
                .as_ref()
                .is_some_and(|c| c.closed_at > 0 && !c.source.is_empty())
        }),
        "reconnect reset frame from real sing-box must include closed connection with source"
    );
    tracker.apply_frame(&reconnect_frame, Utc::now());
    assert!(
        tracker.drain_rollups().is_empty(),
        "reconnecting and replaying closed ring must not duplicate usage or domain counts"
    );
    drop(stream2);

    // 5. Wrong bearer secret must be rejected (initial headers or gRPC status trailer).
    let bad_rejected =
        match ConnectionStream::connect(&listen_addr, "wrong-secret", DEFAULT_STREAM_INTERVAL_NS)
            .await
        {
            Err(_) => true,
            Ok(mut bad_stream) => bad_stream.next_frame().await.is_err(),
        };
    assert!(
        bad_rejected,
        "real sing-box services:api must reject invalid bearer secret"
    );

    echo_srv.abort();
    drop(_client_guard);
    drop(_server_guard);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sbm_serve_supports_release_layout_and_enforces_host_allowlist() {
    let dir = env::temp_dir().join(format!("sbm-release-layout-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let rel = dir.join("releases/current");
    fs::create_dir_all(rel.join("client/sbc/linux-amd64")).expect("mkdir client/sbc");
    fs::create_dir_all(rel.join("rules")).expect("mkdir rules");

    let sbc_bytes = b"opaque-sbc-archive-payload";
    let rule_bytes = b"fake-srs-rule-payload";
    fs::write(rel.join("client/sbc/linux-amd64/sbc.tar.gz"), sbc_bytes).unwrap();
    fs::write(rel.join("rules/geosite-cn.srs"), rule_bytes).unwrap();
    fs::write(rel.join("client/unlisted.bin"), b"NOPE").unwrap();

    // Signed ClientManifest (`version: 2`, `artifacts` allowlist).
    let client_manifest = serde_json::json!({
        "version": MANIFEST_VERSION,
        "build_id": "build-rel-layout",
        "sbc_version": "1.0.0+02466ad71a2b",
        "sing_box_version": "1.14.3",
        "minimum_sing_box_version": "1.14.0",
        "artifacts": [
            {"kind": "sbc", "platform": "linux-amd64", "path": "sbc/linux-amd64/sbc.tar.gz", "size": sbc_bytes.len(), "sha256": sbm_crypto::sha256_hex(sbc_bytes)},
            {"kind": "rule-set", "tag": "GeoSite-CN", "path": "rules/geosite-cn.srs", "size": rule_bytes.len(), "sha256": sbm_crypto::sha256_hex(rule_bytes)}
        ]
    });
    let client_manifest_bytes = serde_json::to_vec_pretty(&client_manifest).unwrap();
    let client_manifest_sha = sbm_crypto::sha256_hex(&client_manifest_bytes);
    fs::write(rel.join("client/manifest.json"), &client_manifest_bytes).unwrap();
    fs::write(rel.join("client/manifest.json.sig"), b"sig-ok\n").unwrap();

    // Release-level manifest.json mapping public arcnames to release-relative src paths,
    // including an extra member NOT listed in signed client/manifest.json (must stay blocked!).
    fs::write(rel.join("client/unsigned-extra.bin"), b"UNSIGNED").unwrap();
    let top_manifest = serde_json::json!({
        "manifest_version": 1,
        "upstream_version": "1.14.3",
        "client_members": [
            {"arcname": "manifest.json", "src": "client/manifest.json", "mode": 420, "size": client_manifest_bytes.len(), "sha256": client_manifest_sha},
            {"arcname": "manifest.json.sig", "src": "client/manifest.json.sig", "mode": 420, "size": 7, "sha256": sbm_crypto::sha256_hex(b"sig-ok\n")},
            {"arcname": "sbc/linux-amd64/sbc.tar.gz", "src": "client/sbc/linux-amd64/sbc.tar.gz", "mode": 420, "size": sbc_bytes.len(), "sha256": sbm_crypto::sha256_hex(sbc_bytes)},
            {"arcname": "rules/geosite-cn.srs", "src": "rules/geosite-cn.srs", "mode": 420, "size": rule_bytes.len(), "sha256": sbm_crypto::sha256_hex(rule_bytes)},
            {"arcname": "unsigned-extra.bin", "src": "client/unsigned-extra.bin", "mode": 420, "size": 8, "sha256": sbm_crypto::sha256_hex(b"UNSIGNED")}
        ]
    });
    fs::write(
        rel.join("manifest.json"),
        serde_json::to_vec_pretty(&top_manifest).unwrap(),
    )
    .unwrap();

    let settings = Arc::new(test_settings(&dir));
    let mut store = Store::open(&settings.database_path).unwrap();
    let acc = store
        .create_account("alice", &[Protocol::Trojan, Protocol::Snell])
        .unwrap();
    let token = acc.subscription_token.expose_secret().clone();

    store.ensure_all_nodes_secrets(&settings).unwrap();
    let app = build_router(AppState {
        client_observer: None,
        settings: Arc::clone(&settings),
        readers: ReadOnlyStorePool::open(&settings.database_path, 2).unwrap(),
        telemetry: ReadOnlyTelemetryPool::open_telemetry(&settings.database_path, 2).unwrap(),
        tls: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    assert_eq!(
        http_request(
            port,
            "GET",
            &format!("/sub/{token}/files/sbc/linux-amd64/sbc"),
            &[]
        )
        .await
        .0,
        404
    );
    // 1. Rust sbc archive and rules under <release>/rules/ must both resolve with Content-Length.
    let (code, hdrs, body) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/sbc/linux-amd64/sbc.tar.gz"),
        &[],
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(body.as_bytes(), sbc_bytes);
    assert_eq!(
        hdrs.get("content-length").map(String::as_str),
        Some(sbc_bytes.len().to_string().as_str())
    );

    let (code, _, body) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/rules/geosite-cn.srs"),
        &[],
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(body.as_bytes(), rule_bytes);

    let (code, _, _) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/unlisted.bin"),
        &[],
    )
    .await;
    assert_eq!(code, 404);
    let (code, _, _) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/unsigned-extra.bin"),
        &[],
    )
    .await;
    assert_eq!(code, 404);

    // 2. Envelope reflects the Rust sbc SemVer and build_id + 64-char manifest digest.
    let (code, _, body) = http_request(port, "GET", &format!("/sub/{token}?format=sbc"), &[]).await;
    assert_eq!(code, 200);
    let env: Envelope = serde_json::from_str(&body).unwrap();
    assert_eq!(env.release.sbc_version, "1.0.0+02466ad71a2b");
    assert_eq!(env.release.build_id, "build-rel-layout");
    assert_eq!(env.release.manifest_sha256, client_manifest_sha);

    // 3. Portal page renders sbc commands and ALWAYS uses canonical https://<deployment.host>.
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(format!("/sub/{token}/"))
        .header("host", "127.0.0.1:47071")
        .header("x-forwarded-proto", "http")
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let html =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert!(html.contains("ipcheck.ing"));
    assert!(!html.contains("可在面板中开启桌面范围"));
    assert!(html.contains("sbc mode tun"));
    assert!(html.contains("https://vpn.example.com/install.sh"));
    assert!(!html.contains("http://127.0.0.1"));

    // 4. Unexpected Host header must be rejected with 400 Bad Request.
    let stream2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender2, conn2) = hyper::client::conn::http1::handshake(TokioIo::new(stream2))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn2.await;
    });
    let evil_req = Request::builder()
        .method("GET")
        .uri(format!("/sub/{token}/"))
        .header("host", "evil.attacker.example")
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let evil_resp = sender2.send_request(evil_req).await.unwrap();
    assert_eq!(evil_resp.status().as_u16(), 400);

    // 5. Server-only release (no client/manifest.json) must NOT expose the operator manifest.
    fs::remove_dir_all(rel.join("client")).unwrap();
    let (code, _, _) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/manifest.json"),
        &[],
    )
    .await;
    assert_eq!(code, 404);

    srv.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cli_live_filters_principals_and_reports_current_names() {
    use sbm::proto::{Connection, ConnectionEvent, ConnectionEvents, encode_grpc_frame};
    let dir = env::temp_dir().join(format!(
        "sbm-live-cli-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut settings = test_settings(&dir);
    settings
        .nodes
        .get_mut("main")
        .unwrap()
        .connection_api_listen = listener.local_addr().unwrap().to_string();
    let config = dir.join("runtime.yaml");
    fs::write(&config, serde_yaml_ng::to_string(&settings).unwrap()).unwrap();
    let mut store = Store::open(&settings.database_path).unwrap();
    store.ensure_all_nodes_secrets(&settings).unwrap();
    store.create_account("u_123", &[Protocol::Naive]).unwrap();
    store.create_account("alice", &[Protocol::Naive]).unwrap();
    drop(store);
    let server = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|_| async {
                    let events = [
                        (
                            "0",
                            "u.1",
                            "[::ffff:198.51.100.10]:50000",
                            "api.example.com",
                            "93.184.216.10:443",
                        ),
                        (
                            "1",
                            "u.2",
                            "[::ffff:198.51.100.42]:51234",
                            "api.example.com",
                            "93.184.216.34:443",
                        ),
                        ("2", "u.2", "malformed-source", "", "203.0.113.9:8443"),
                        (
                            "3",
                            "u.2",
                            "[2001:db8:abcd::7]:50007",
                            "",
                            "[fe80::1234:5678%eth0]:443",
                        ),
                        (
                            "4",
                            "alice",
                            "198.51.100.99:40000",
                            "ignored.example",
                            "1.1.1.1:443",
                        ),
                        (
                            "5",
                            "u_123",
                            "198.51.100.99:40001",
                            "ignored.example",
                            "1.1.1.1:443",
                        ),
                    ]
                    .into_iter()
                    .map(|(id, user, src, dom, dst)| ConnectionEvent {
                        id: id.into(),
                        connection: Some(Connection {
                            user: user.into(),
                            inbound_type: "naive".into(),
                            source: src.into(),
                            domain: dom.into(),
                            destination: dst.into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    })
                    .collect();
                    let bytes = encode_grpc_frame(&ConnectionEvents {
                        reset: true,
                        events,
                    });
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Full::new(hyper::body::Bytes::from(bytes)),
                    ))
                });
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(TokioIo::new(socket), svc)
                        .await;
            });
        }
    });
    let cfg_for_plain = config.clone();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_sbm"))
            .args(["--local", "--config"])
            .arg(cfg_for_plain)
            .args(["live", "--user", "alice", "--once", "--json"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let views: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(views.len(), 3);
    assert_eq!(views[0]["username"], "alice");
    assert_eq!(views[0]["id"], "1");
    assert_eq!(views[0]["source_ip"], "198.51.100.42");
    assert_eq!(views[0]["destination"], "93.184.216.34:443");
    assert_eq!(views[1]["id"], "2");
    assert!(views[1]["source_ip"].is_null());
    assert_eq!(views[2]["id"], "3");
    assert_eq!(views[2]["domain"], "");

    // `--json --redact` must mask BOTH `source_ip` and bare/scoped-IP `destination` even when `domain` is set.
    let cfg_for_redact = config.clone();
    let redacted_out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_sbm"))
            .args(["--local", "--config"])
            .arg(cfg_for_redact)
            .args(["live", "--user", "alice", "--once", "--json", "--redact"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(redacted_out.status.success());
    let redacted_text = String::from_utf8_lossy(&redacted_out.stdout);
    assert!(!redacted_text.contains("198.51.100.42"));
    assert!(!redacted_text.contains("93.184.216.34"));
    assert!(!redacted_text.contains("203.0.113.9"));
    assert!(!redacted_text.contains("1234:5678"));
    assert!(!redacted_text.contains("eth0"));
    assert!(!redacted_text.contains("abcd"));
    let rviews: Vec<serde_json::Value> = serde_json::from_slice(&redacted_out.stdout).unwrap();
    assert_eq!(rviews[0]["source_ip"], "198.51.*.*");
    assert_eq!(rviews[0]["destination"], "93.184.*.*:443");
    assert_eq!(rviews[0]["domain"], "api.example.com");
    assert_eq!(rviews[1]["destination"], "203.0.*.*:8443");
    assert_eq!(rviews[2]["source_ip"], "2001:db8:*::*");
    assert_eq!(rviews[2]["destination"], "[fe80:0:*::*]:443");
    assert_eq!(rviews[2]["domain"], "");

    // Table mode with `--redact` displays the Source column and never prints raw or scoped IPs.
    let table_out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_sbm"))
            .args(["--local", "--config"])
            .arg(config)
            .args(["live", "--user", "alice", "--once", "--redact"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    server.abort();
    assert!(table_out.status.success());
    let table_text = String::from_utf8_lossy(&table_out.stdout);
    assert!(table_text.contains("Source"));
    assert!(table_text.contains("198.51.*.*"));
    assert!(table_text.contains("203.0.*.*:8443"));
    assert!(table_text.contains("[fe80:0:*::*]:443"));
    assert!(!table_text.contains("198.51.100.42"));
    assert!(!table_text.contains("203.0.113.9"));
    assert!(!table_text.contains("1234:5678"));
    assert!(!table_text.contains("eth0"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_readers_neither_initialize_nor_modify_the_database() {
    let dir = env::temp_dir().join(format!(
        "sbm-cli-ro-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let settings = test_settings(&dir);
    let path = &settings.database_path;
    let config = dir.join("runtime.yaml");
    fs::write(&config, serde_yaml_ng::to_string(&settings).unwrap()).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sbm"))
            .args(["--local", "--config"])
            .arg(&config)
            .args(args)
            .output()
            .unwrap()
    };
    let cases: &[&[&str]] = &[
        &["account", "list"],
        &["account", "show", "alice"],
        &["traffic", "summary"],
        &["traffic", "user", "alice"],
        &["traffic", "domains"],
        &["traffic", "domains", "--user", "alice"],
        &["traffic", "sources"],
        &["traffic", "sources", "alice"],
        &["live", "--once"],
    ];
    for args in cases {
        assert!(!run(args).status.success());
        assert!(!path.exists(), "{args:?} created the database");
    }
    let mut store = Store::open(path).unwrap();
    store.create_account("alice", &[Protocol::Trojan]).unwrap();
    drop(store);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o440)).unwrap();
    }
    let before = fs::read(path).unwrap();
    for args in cases {
        let output = run(args);
        let err = String::from_utf8_lossy(&output.stderr);
        if args[0] == "live" {
            assert!(!output.status.success());
            assert!(
                err.contains("sbm serve") && err.contains("sbm sync"),
                "{err}"
            );
        } else {
            assert!(output.status.success(), "{args:?}: {err}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o440
            );
        }
        assert!(fs::read(path).unwrap() == before);
        let conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM node_secrets", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert!(
            Store::open_read_only(path)
                .unwrap()
                .get_node_secrets("main")
                .unwrap()
                .is_none()
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn metering_saturates_sqlite_cells_and_rust_aggregates() {
    use sbm::telemetry::billed_bytes_for_raw;
    use sbm::time::billing_cycle_for_date;
    let settings = test_settings(&env::temp_dir().join("sbm-in-memory-metering"));
    let now = Utc::now();
    let day = local_date(now, &settings.traffic_stats.timezone).unwrap();
    let cycle = billing_cycle_for_date(day, 1);
    let mut store = TelemetryStore::open_in_memory().unwrap();
    let max = i64::MAX as u64;
    for (i, node) in ["main", "aux", "other"].into_iter().enumerate() {
        for bytes in [u64::MAX, 1] {
            let usage = UsageRowDelta {
                node_id: "main".into(),
                usage_date: day,
                account_id: 1,
                protocol: i.to_string(),
                upload_bytes: bytes,
                download_bytes: max - 1,
            };
            store.apply_usage_deltas(&[usage], "now").unwrap();
            let domain = DomainRowDelta {
                node_id: node.into(),
                usage_date: day,
                account_id: 1,
                domain: "example.test".into(),
                upload_bytes: bytes,
                download_bytes: max - 1,
                connections: bytes,
            };
            store.apply_domain_deltas(&[domain], "now").unwrap();
        }
        let expected = max.saturating_mul(i as u64 + 1);
        let usage = store.user_usage_by_id(1, &settings, now).unwrap();
        assert_eq!(
            (usage.upload_bytes, usage.download_bytes, usage.billed_bytes),
            (expected, expected, u64::MAX)
        );
        let daily = &store.user_daily_series_by_id(1, day, 1).unwrap()[0];
        assert_eq!(
            (daily.upload_bytes, daily.download_bytes),
            (expected, expected)
        );
        let domain = &store.user_top_domains_by_id(1, day, day, 1).unwrap()[0];
        assert_eq!(
            (
                domain.upload_bytes,
                domain.download_bytes,
                domain.connections
            ),
            (expected, expected, expected)
        );
    }
    let summary =
        TelemetryStore::portal_cycle_summary(Some(&store), &HashMap::new(), &settings, &cycle)
            .unwrap();
    assert_eq!(summary.node.deleted_billed_bytes, u64::MAX);
    assert_eq!(summary.remaining_bytes, Some(0));
    assert!(summary.quota_percent.unwrap() > 100.0);
    store
        .apply_usage_deltas(
            &[UsageRowDelta {
                node_id: "main".into(),
                usage_date: day,
                account_id: 2,
                protocol: "trojan".into(),
                upload_bytes: u64::MAX,
                download_bytes: u64::MAX,
            }],
            "now",
        )
        .unwrap();
    let names = HashMap::from([(1, "alice".into()), (2, "bob".into())]);
    let active =
        TelemetryStore::portal_cycle_summary(Some(&store), &names, &settings, &cycle).unwrap();
    assert_eq!(active.users.len(), 2);
    assert_eq!(
        active.users.iter().map(|u| u.share_percent).sum::<f64>(),
        100.0
    );
    assert_eq!(billed_bytes_for_raw(max, 1.0), max);
    assert_eq!(billed_bytes_for_raw(u64::MAX, f64::MAX), u64::MAX);
    for (multiplier, billed) in [(0.5, 2), (1.0, 3), (1.5, 5), (2.0, 6)] {
        assert_eq!(billed_bytes_for_raw(3, multiplier), billed);
    }
}

#[test]
fn cli_summary_separates_portal_and_legacy_scopes() {
    let dir = env::temp_dir().join(format!(
        "sbm-summary-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let mut settings = test_settings(&dir);
    settings.nodes.get_mut("main").unwrap().billing_multiplier = 0.5;
    settings.nodes.get_mut("main").unwrap().plan_total_bytes = Some(10);
    let config = dir.join("runtime.yaml");
    fs::write(&config, serde_yaml_ng::to_string(&settings).unwrap()).unwrap();
    let mut store = Store::open(&settings.database_path).unwrap();
    let alice = store.create_account("alice", &[Protocol::Trojan]).unwrap();
    let bob = store.create_account("bob", &[Protocol::Trojan]).unwrap();
    let gone = store.create_account("gone", &[Protocol::Trojan]).unwrap();
    store.set_account_enabled("bob", false).unwrap();
    store.delete_account("gone").unwrap();
    drop(store);
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
            .args(["--local", "--config"])
            .arg(&config)
            .args(["traffic", "summary"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let json = |args: &[&str]| serde_json::from_str::<serde_json::Value>(&run(args)).unwrap();
    let path = telemetry_db_path(&settings.database_path);
    let empty = json(&["--json"]);
    assert_eq!(empty["portal_summary"]["remaining_bytes"], 10);
    assert!(!path.exists());
    let today = local_date(Utc::now(), &settings.traffic_stats.timezone).unwrap();
    let old = "2020-02-29".parse().unwrap();
    let delta = |account_id, node: &str, usage_date, upload_bytes| UsageRowDelta {
        account_id,
        node_id: node.into(),
        usage_date,
        protocol: "trojan".into(),
        upload_bytes,
        download_bytes: 0,
    };
    let mut telemetry = TelemetryStore::open(&path).unwrap();
    telemetry
        .apply_usage_deltas(
            &[
                delta(alice.id, "main", today, 1),
                delta(bob.id, "main", today, 1),
                delta(alice.id, "aux", today, 99),
                delta(alice.id, "main", old, 2),
                delta(gone.id, "main", old, 6),
            ],
            "now",
        )
        .unwrap();
    drop(telemetry);
    let current = json(&["--json", "--cycle", empty["cycle_month"].as_str().unwrap()]);
    assert_eq!(current["is_current_cycle"], true);
    assert_eq!(current["recomputed_with_current_config"], false);
    assert_eq!(current["timezone"], "Asia/Shanghai");
    assert_eq!(current["users"][0]["total_bytes"], 100);
    assert_eq!(current["portal_summary"]["raw_bytes"], 2);
    assert_eq!(current["portal_summary"]["billed_bytes"], 1);
    assert_eq!(current["portal_summary"]["quota_percent"], 10.0);
    assert_eq!(current["portal_users"][1]["username"], "bob");
    for user in current["portal_users"].as_array().unwrap() {
        assert_eq!(user["billed_bytes"], 1);
        assert_eq!(user["share_percent"], 50.0);
    }
    let text = run(&[]);
    for label in [
        "Scope Node",
        "main (0.5x)",
        "Quota",
        "Resets",
        "Billed",
        "Share",
        "All nodes",
    ] {
        assert!(text.contains(label), "{text}");
    }
    assert!(!text.contains("deleted"));
    let hist = json(&["--cycle", "2020-02", "--json"]);
    assert_eq!(hist["is_current_cycle"], false);
    assert_eq!(hist["recomputed_with_current_config"], true);
    assert_eq!(hist["portal_summary"]["deleted_billed_bytes"], 3);
    assert_eq!(hist["portal_summary"]["active_billed_bytes"], 1);
    assert_eq!(hist["portal_summary"]["remaining_bytes"], 6);
    assert_eq!(hist["portal_summary"]["resume_date"], "2020-03-01");
    assert_eq!(hist["portal_users"].as_array().unwrap().len(), 1);
    assert_eq!(hist["portal_users"][0]["share_percent"], 25.0);
    let text = run(&["--cycle", "2020-02"]);
    assert!(
        text.contains("historical; recomputed with current config") && text.contains("deleted)")
    );
    assert!(!text.contains("Resets"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_traffic_sources_and_domains_user_contracts() {
    use sbm::telemetry::{
        DomainRowDelta, SourceIpRowDelta, TelemetryStore, source_ip_retention_start,
        telemetry_db_path,
    };

    let dir = env::temp_dir().join(format!(
        "sbm-traffic-pr2-cli-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let mut settings = test_settings(&dir);
    settings.traffic_stats.enabled = true;
    settings.traffic_stats.record_domains = true;
    settings.traffic_stats.timezone = "UTC".into();
    let config = dir.join("runtime.yaml");
    fs::write(&config, serde_yaml_ng::to_string(&settings).unwrap()).unwrap();

    let mut store = Store::open(&settings.database_path).unwrap();
    let alice = store.create_account("alice", &[Protocol::Trojan]).unwrap();
    let bob = store.create_account("bob", &[Protocol::Trojan]).unwrap();
    let gone = store.create_account("gone", &[Protocol::Trojan]).unwrap();
    store.delete_account("gone").unwrap();
    drop(store);

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sbm"))
            .args(["--local", "--config"])
            .arg(&config)
            .args(args)
            .output()
            .unwrap()
    };

    // 1. Before telemetry.db exists: `sbm traffic sources` reports `no_telemetry` (never 0 traffic).
    let no_tel_json = run(&["traffic", "sources", "--json"]);
    assert!(no_tel_json.status.success());
    let no_tel: serde_json::Value = serde_json::from_slice(&no_tel_json.stdout).unwrap();
    assert_eq!(no_tel["schema_version"], 1);
    assert_eq!(no_tel["status"], "no_telemetry");
    assert_eq!(no_tel["telemetry_present"], false);
    assert_eq!(no_tel["scope_node"], "main");
    let no_tel_table = run(&["traffic", "sources"]);
    assert!(no_tel_table.status.success());
    assert!(
        String::from_utf8_lossy(&no_tel_table.stdout).contains("no source IP telemetry available")
    );

    // 1b. Existing but empty telemetry.db reports `no_records` (never claiming 0 traffic!).
    drop(TelemetryStore::open(&telemetry_db_path(&settings.database_path)).unwrap());
    let empty_json = run(&["traffic", "sources", "--json"]);
    assert!(empty_json.status.success());
    let empty_val: serde_json::Value = serde_json::from_slice(&empty_json.stdout).unwrap();
    assert_eq!(empty_val["status"], "no_records");
    assert_eq!(empty_val["telemetry_present"], true);
    let empty_table = run(&["traffic", "sources"]);
    assert!(empty_table.status.success());
    let empty_table_txt = String::from_utf8_lossy(&empty_table.stdout);
    assert!(empty_table_txt.contains("no source IP observations recorded"));
    assert!(!empty_table_txt.contains("Raw 0 B"));

    // 2. Seed telemetry across nodes, dates, active & deleted accounts.
    let today = Utc::now().date_naive();
    let in_win = source_ip_retention_start(today);
    let expired_src = in_win - chrono::Duration::days(1);
    let mut tw = TelemetryStore::open(&telemetry_db_path(&settings.database_path)).unwrap();
    tw.apply_source_ip_deltas(
        &[
            SourceIpRowDelta {
                node_id: "main".into(),
                usage_date: in_win,
                account_id: alice.id,
                source_ip: "198.51.100.10".into(),
                upload_bytes: 100,
                download_bytes: 200,
                connections: 1,
            },
            SourceIpRowDelta {
                node_id: "main".into(),
                usage_date: today,
                account_id: alice.id,
                source_ip: "::ffff:198.51.100.10".into(),
                upload_bytes: 50,
                download_bytes: 50,
                connections: 2,
            },
            SourceIpRowDelta {
                node_id: "main".into(),
                usage_date: today,
                account_id: alice.id,
                source_ip: "2001:db8:abcd:1::1".into(),
                upload_bytes: 10,
                download_bytes: 10,
                connections: 1,
            },
            // Excluded: outside 7-day window.
            SourceIpRowDelta {
                node_id: "main".into(),
                usage_date: expired_src,
                account_id: alice.id,
                source_ip: "203.0.113.88".into(),
                upload_bytes: 999,
                download_bytes: 999,
                connections: 9,
            },
            // Excluded: different node (`aux` != `scope_node` `main`).
            SourceIpRowDelta {
                node_id: "aux".into(),
                usage_date: today,
                account_id: alice.id,
                source_ip: "203.0.113.77".into(),
                upload_bytes: 888,
                download_bytes: 888,
                connections: 8,
            },
            // Excluded: deleted account.
            SourceIpRowDelta {
                node_id: "main".into(),
                usage_date: today,
                account_id: gone.id,
                source_ip: "192.0.2.55".into(),
                upload_bytes: 500,
                download_bytes: 500,
                connections: 5,
            },
        ],
        "2026-12-23T00:00:00Z",
    )
    .unwrap();
    tw.apply_domain_deltas(
        &[
            DomainRowDelta {
                node_id: "main".into(),
                usage_date: today,
                account_id: alice.id,
                domain: "alice.example".into(),
                upload_bytes: 40,
                download_bytes: 60,
                connections: 2,
            },
            DomainRowDelta {
                node_id: "main".into(),
                usage_date: today,
                account_id: bob.id,
                domain: "bob.example".into(),
                upload_bytes: 400,
                download_bytes: 600,
                connections: 5,
            },
        ],
        "2026-12-23T00:00:00Z",
    )
    .unwrap();
    drop(tw);

    // 3. `sbm traffic sources --json` & `sbm traffic sources alice --json --redact`.
    let src_global = run(&["traffic", "sources", "--json"]);
    assert!(src_global.status.success());
    let gval: serde_json::Value = serde_json::from_slice(&src_global.stdout).unwrap();
    assert_eq!(gval["schema_version"], 1);
    assert_eq!(gval["status"], "ok");
    assert_eq!(gval["bytes_basis"], "raw_dataplane");
    assert_eq!(gval["distinct_source_ips"], 2);
    assert_eq!(gval["distinct_ipv4_24_prefixes"], 1);
    assert_eq!(gval["distinct_ipv6_48_prefixes"], 1);
    assert_eq!(gval["distinct_prefixes"], 2);
    assert_eq!(gval["raw_total_bytes"], 420);
    assert!(gval.get("sources").is_none());

    let src_alice = run(&["traffic", "sources", "alice", "--json", "--redact"]);
    assert!(src_alice.status.success());
    let alice_txt = String::from_utf8_lossy(&src_alice.stdout);
    assert!(!alice_txt.contains("198.51.100.10"));
    assert!(!alice_txt.contains("2001:db8:abcd"));
    let aval: serde_json::Value = serde_json::from_slice(&src_alice.stdout).unwrap();
    assert_eq!(aval["redacted"], true);
    assert_eq!(aval["user"], "alice");
    assert_eq!(aval["distinct_source_ips"], 2);
    assert_eq!(aval["sources"].as_array().unwrap().len(), 2);

    // Unknown user MUST fail cleanly.
    let bad_src_user = run(&["traffic", "sources", "nobody"]);
    assert!(!bad_src_user.status.success());
    assert!(String::from_utf8_lossy(&bad_src_user.stderr).contains("account not found"));

    // 4. `sbm traffic domains --user alice` preserves legacy JSON array, isolates user, clamps limit,
    //    and reports 90-day truncation on stderr for old cycles.
    let dom_alice = run(&[
        "traffic",
        "domains",
        "--user",
        "alice",
        "--limit",
        "999999999",
        "--json",
    ]);
    assert!(dom_alice.status.success());
    let darr: Vec<serde_json::Value> = serde_json::from_slice(&dom_alice.stdout).unwrap();
    assert_eq!(darr.len(), 1);
    assert_eq!(darr[0]["domain"], "alice.example");

    let dom_old = run(&[
        "traffic", "domains", "--user", "alice", "--cycle", "2020-01", "--json",
    ]);
    assert!(dom_old.status.success());
    let d_old_arr: Vec<serde_json::Value> = serde_json::from_slice(&dom_old.stdout).unwrap();
    assert!(d_old_arr.is_empty());
    assert!(String::from_utf8_lossy(&dom_old.stderr).contains("retained for 90 days"));

    let bad_dom_user = run(&["traffic", "domains", "--user", "nobody", "--json"]);
    assert!(!bad_dom_user.status.success());
    assert!(String::from_utf8_lossy(&bad_dom_user.stderr).contains("account not found"));

    // 5. Stats disabled reports explicit `stats_disabled` status.
    settings.traffic_stats.enabled = false;
    fs::write(&config, serde_yaml_ng::to_string(&settings).unwrap()).unwrap();
    let disabled_out = run(&["traffic", "sources", "--json"]);
    assert!(disabled_out.status.success());
    let dval: serde_json::Value = serde_json::from_slice(&disabled_out.stdout).unwrap();
    assert_eq!(dval["status"], "stats_disabled");
    assert_eq!(dval["traffic_stats_enabled"], false);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_db_status_and_explicit_migration() {
    let dir = env::temp_dir().join(format!(
        "sbm-db-cli-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    let db = dir.join("sbm.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(include_str!("fixtures/sbm-v1.sql"))
        .unwrap();
    let invoke = |action: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
            .args(["db", action, "--json", "--database-path"])
            .arg(&db)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    assert_eq!(
        invoke("status"),
        serde_json::json!({"schema_version":5,"user_version":1})
    );
    let report = invoke("migrate");
    assert_eq!(
        Store::status(Path::new(report["backup"].as_str().unwrap()))
            .unwrap()
            .user_version,
        1
    );
    assert!(Path::new(report["telemetry_db"].as_str().unwrap()).is_file());
    assert_eq!(invoke("status")["user_version"], 5);
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("PRAGMA user_version=6")
        .unwrap();
    assert_eq!(invoke("status")["user_version"], 6);
    assert!(Store::open_read_only(&db).err().unwrap().contains("future"));
    assert!(Store::open(&db).is_err());
    assert!(Store::migrate_file(&db).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn store_read_only_rotate_guard_and_purge_traffic() {
    let dir = env::temp_dir().join(format!("sbm-store-guards-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // open_read_only must NOT create missing files.
    let missing_db = dir.join("missing.db");
    assert!(Store::open_read_only(&missing_db).is_err());
    assert!(!missing_db.exists());

    let db_path = dir.join("sbm.db");
    let mut store = Store::open(&db_path).unwrap();
    let alice = store.create_account("alice", &[Protocol::Trojan]).unwrap();

    // Rotating a protocol not held by alice must fail instead of granting Snell.
    let err = store
        .rotate_credentials("alice", Some(Protocol::Snell))
        .expect_err("must not grant unheld protocol via rotate");
    assert!(err.contains("does not have"));
    assert_eq!(
        store.get_account("alice").unwrap().unwrap().protocols,
        vec![Protocol::Trojan]
    );

    // Seed daily_usage rows across a historical cycle in sibling telemetry.db.
    let hist_date = chrono::NaiveDate::from_ymd_opt(2025, 6, 15).unwrap();
    let mut telemetry = TelemetryStore::open(&telemetry_db_path(&db_path)).unwrap();
    telemetry
        .apply_usage_deltas(
            &[UsageRowDelta {
                node_id: "main".to_string(),
                usage_date: hist_date,
                account_id: alice.id,
                protocol: "trojan".to_string(),
                upload_bytes: 700,
                download_bytes: 1300,
            }],
            "2025-06-15T12:00:00Z",
        )
        .unwrap();

    let hist_cycle = sbm::time::billing_cycle_for_month("2025-06", 1).unwrap();
    let active = store.account_names().unwrap();
    let hist_summary = telemetry
        .operator_traffic_summary_for_cycle(&active, &hist_cycle)
        .unwrap();
    assert_eq!(hist_summary.len(), 1);
    assert_eq!(hist_summary[0].username, "alice");
    assert_eq!(hist_summary[0].total_bytes, 2000);

    // Read-only connection can read accounts and rejects mutations.
    let ro = Store::open_read_only(&db_path).expect("open read-only");
    assert_eq!(ro.list_accounts().unwrap().len(), 1);
    assert!(ro.set_account_enabled("alice", false).is_err());
    drop(ro);

    // Deleting an account immediately hides its telemetry (even if a late collector flush arrives).
    assert!(store.delete_account("alice").unwrap());
    telemetry
        .apply_usage_deltas(
            &[UsageRowDelta {
                node_id: "main".to_string(),
                usage_date: hist_date,
                account_id: alice.id,
                protocol: "trojan".to_string(),
                upload_bytes: 500,
                download_bytes: 500,
            }],
            "2025-06-15T12:01:00Z",
        )
        .unwrap();
    let active_after = store.account_names().unwrap();
    assert!(
        telemetry
            .operator_traffic_summary_for_cycle(&active_after, &hist_cycle)
            .unwrap()
            .is_empty()
    );
    drop(telemetry);

    // NodeSecretSet redacts secrets on standalone JSON serialization.
    let sec_set = store.ensure_node_secrets("main").unwrap();
    let sec_json = serde_json::to_string(&sec_set).unwrap();
    assert!(!sec_json.contains(sec_set.connection_api.expose_secret()));
    assert!(sec_json.contains("[REDACTED]"));

    // Sync dry-run redaction never leaks credential values.
    let redacted = sbm::sync::redact_server_config_json(
        r#"{"inbounds":[{"type":"snell","psk":"real-psk","users":[{"name":"u","userkey":"real-uk"}]}],"services":[{"type":"api","secret":"real-api-secret"}]}"#,
    )
    .unwrap();
    assert!(!redacted.contains("real-psk"));
    assert!(!redacted.contains("real-uk"));
    assert!(!redacted.contains("real-api-secret"));
    assert!(redacted.contains("[REDACTED]"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn multi_node_policy_isolation_derived_credentials_and_weighted_billing() {
    let dir = env::temp_dir().join(format!("sbm-multinode-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mut settings = test_settings(&dir);
    settings.portal.host = "portal.example.com".to_string();
    settings.portal.node = "jp-1".to_string();
    settings.default_node = Some("jp-1".to_string());
    settings.nodes.clear();

    let base_node = |name: &str, host: &str, ip: &str, mult: f64, has_snell: bool| NodeSettings {
        note: None,
        access: None,
        name: name.to_string(),
        host: host.to_string(),
        ip: ip.to_string(),
        ssh_target: None,
        provider: None,
        billing_day: None,
        plan_total_bytes: None,
        privileged_reserve: None,
        protection_source: None,
        billing_multiplier: mult,
        trojan_port: 8443,
        hysteria2_port: 443,
        hysteria2_port_range: None,
        naive_port: 9443,
        snell_port: has_snell.then_some(10443),
        connection_api_listen: "127.0.0.1:19090".to_string(),
        tls: TlsSettings {
            enabled: false,
            server_name: None,
            key_path: None,
            certificate_path: None,
        },
        hysteria2: Hysteria2Settings::default(),
    };
    settings.nodes.insert(
        "jp-1".to_string(),
        base_node("Tokyo", "jp.example.com", "198.51.100.1", 2.0, true),
    );
    settings.nodes.insert(
        "us-1".to_string(),
        base_node("Los Angeles", "us.example.com", "198.51.100.2", 1.0, false),
    );
    settings.validate().expect("valid multi-node settings");

    let mut store = Store::open(&settings.database_path).unwrap();
    let alice = store
        .create_account("alice", &[Protocol::Trojan, Protocol::Snell])
        .unwrap();
    let bob = store
        .create_account("bob", &[Protocol::Trojan, Protocol::Snell])
        .unwrap();

    // Alice: manual mode across both nodes, prefers us-1.
    store
        .set_account_node_policy(
            "alice",
            &AccountNodePolicy {
                mode: NodeSelectionMode::Manual,
                allowed_nodes: vec!["jp-1".to_string(), "us-1".to_string()],
                preferred_node: Some("us-1".to_string()),
            },
        )
        .unwrap();
    // Bob: pinned exclusively to jp-1 (must NEVER appear on us-1 roster or Envelope).
    store
        .set_account_node_policy(
            "bob",
            &AccountNodePolicy {
                mode: NodeSelectionMode::Pinned,
                allowed_nodes: Vec::new(),
                preferred_node: Some("jp-1".to_string()),
            },
        )
        .unwrap();

    // 1. Server roster isolation & derived credentials match Envelope per node.
    let jp_roster = store
        .build_server_roster("jp-1", sbm::config::NodeAccessMode::Default, true)
        .unwrap();
    let us_roster = store
        .build_server_roster("us-1", sbm::config::NodeAccessMode::Default, false)
        .unwrap();
    assert_eq!(jp_roster.trojan.len(), 2);
    assert_eq!(us_roster.trojan.len(), 1);
    assert_eq!(us_roster.trojan[0].username, "alice");
    let alice_jp_pw = jp_roster
        .trojan
        .iter()
        .find(|u| u.username == "alice")
        .unwrap()
        .secret
        .expose_secret()
        .clone();
    let alice_us_pw = us_roster.trojan[0].secret.expose_secret().clone();
    assert_ne!(
        alice_jp_pw, alice_us_pw,
        "per-node HMAC credentials must differ across nodes"
    );

    // 2. Multi-node weighted billing: jp-1 (2x) + us-1 (1x).
    let now = Utc::now();
    let today = local_date(now, "Asia/Shanghai").unwrap();
    let mut telemetry = TelemetryStore::open(&telemetry_db_path(&settings.database_path)).unwrap();
    telemetry
        .apply_usage_deltas(
            &[
                UsageRowDelta {
                    node_id: "jp-1".to_string(),
                    usage_date: today,
                    account_id: alice.id,
                    protocol: "trojan".to_string(),
                    upload_bytes: 100,
                    download_bytes: 900,
                },
                UsageRowDelta {
                    node_id: "us-1".to_string(),
                    usage_date: today,
                    account_id: alice.id,
                    protocol: "trojan".to_string(),
                    upload_bytes: 200,
                    download_bytes: 800,
                },
            ],
            &now.to_rfc3339(),
        )
        .unwrap();

    store.ensure_all_nodes_secrets(&settings).unwrap();
    let app = build_router(AppState {
        client_observer: None,
        readers: ReadOnlyStorePool::open(&settings.database_path, 2).unwrap(),
        telemetry: ReadOnlyTelemetryPool::open_telemetry(&settings.database_path, 2).unwrap(),
        settings: Arc::new(settings),
        tls: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let req_portal = |path: String| async move {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header("host", "portal.example.com")
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    };

    // Alice's Envelope: sees jp-1 + us-1, default_node=us-1, mode=Manual, default_protocol=Trojan
    // (because us-1 has no Snell!), derived passwords match exact per-node rosters,
    // and direct_exceptions includes portal.example.com + jp.example.com + us.example.com!
    let alice_tok = alice.subscription_token.expose_secret().clone();
    let (code, body) = req_portal(format!("/sub/{alice_tok}?format=sbc")).await;
    assert_eq!(code, 200);
    let alice_env: Envelope = serde_json::from_str(&body).unwrap();
    assert_eq!(alice_env.nodes.len(), 2);
    assert_eq!(alice_env.routing.default_node.as_deref(), Some("us-1"));
    assert_eq!(
        alice_env.routing.node_selection_mode,
        NodeSelectionMode::Manual
    );
    assert_eq!(alice_env.routing.default_protocol, Protocol::Trojan);
    let env_jp = alice_env.nodes.iter().find(|n| n.id == "jp-1").unwrap();
    let env_us = alice_env.nodes.iter().find(|n| n.id == "us-1").unwrap();
    assert_eq!(
        env_jp
            .protocols
            .trojan
            .as_ref()
            .unwrap()
            .password
            .expose_secret(),
        &alice_jp_pw
    );
    assert_eq!(
        env_us
            .protocols
            .trojan
            .as_ref()
            .unwrap()
            .password
            .expose_secret(),
        &alice_us_pw
    );
    assert!(
        alice_env
            .routing
            .direct_exceptions
            .domains
            .contains(&"portal.example.com".to_string())
    );
    assert!(
        alice_env
            .routing
            .direct_exceptions
            .domains
            .contains(&"jp.example.com".to_string())
    );
    assert!(
        alice_env
            .routing
            .direct_exceptions
            .domains
            .contains(&"us.example.com".to_string())
    );

    // Alice's /usage: 1000 * 2.0 (jp-1) + 1000 * 1.0 (us-1) = 3000 billed_bytes.
    let (code_u, body_u) = req_portal(format!("/sub/{alice_tok}/usage")).await;
    assert_eq!(code_u, 200);
    let usage: Usage = serde_json::from_str(&body_u).unwrap();
    assert_eq!(usage.total_bytes, 2000);
    assert_eq!(usage.billed_bytes, 3000);
    assert_eq!(usage.nodes.len(), 2);

    // Bob's Envelope: pinned to jp-1 ONLY, and NEVER leaks us.example.com in direct_exceptions!
    let bob_tok = bob.subscription_token.expose_secret().clone();
    let (code_b, body_b) = req_portal(format!("/sub/{bob_tok}?format=sbc")).await;
    assert_eq!(code_b, 200);
    let bob_env: Envelope = serde_json::from_str(&body_b).unwrap();
    assert_eq!(bob_env.nodes.len(), 1);
    assert_eq!(bob_env.nodes[0].id, "jp-1");
    assert_eq!(bob_env.routing.default_node.as_deref(), Some("jp-1"));
    assert_eq!(
        bob_env.routing.node_selection_mode,
        NodeSelectionMode::Pinned
    );
    assert!(
        bob_env
            .routing
            .direct_exceptions
            .domains
            .contains(&"portal.example.com".to_string())
    );
    assert!(
        bob_env
            .routing
            .direct_exceptions
            .domains
            .contains(&"jp.example.com".to_string())
    );
    assert!(
        !bob_env
            .routing
            .direct_exceptions
            .domains
            .contains(&"us.example.com".to_string()),
        "unauthorized node hostnames must never leak in direct_exceptions"
    );

    // Fail-closed policy guards: pinned without target allows zero nodes, malformed JSON errors,
    // mismatched traffic batch node_id is rejected, and reserved node ids `all`/`none` fail validation.
    let orphan_pin = AccountNodePolicy {
        mode: NodeSelectionMode::Pinned,
        allowed_nodes: Vec::new(),
        preferred_node: None,
    };
    assert!(!orphan_pin.allows_node("jp-1", sbm::config::NodeAccessMode::Default));
    assert!(sbm_model::validate_node_id("all").is_err());
    assert!(sbm_model::validate_node_id("none").is_err());
    assert!(
        telemetry
            .apply_usage_deltas(
                &[UsageRowDelta {
                    node_id: "".to_string(),
                    usage_date: today,
                    account_id: alice.id,
                    protocol: "trojan".to_string(),
                    upload_bytes: 10,
                    download_bytes: 10,
                }],
                &now.to_rfc3339(),
            )
            .is_err()
    );
    drop(telemetry);
    {
        let conn = rusqlite::Connection::open(dir.join("sbm.db")).unwrap();
        conn.execute(
            "UPDATE accounts SET node_policy = '{bad-json' WHERE username = 'bob'",
            [],
        )
        .unwrap();
    }
    assert!(
        store.get_account("bob").is_err(),
        "corrupted node_policy JSON must fail closed"
    );

    srv.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_key_secret_account_links_qr_and_redaction() {
    let dir = env::temp_dir().join(format!("sbm-cli-ergo-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let db_path = dir.join("sbm.db");
    let trigger_path = dir.join("node-sync.trigger");
    let cfg_path = dir.join("runtime.yaml");
    let xdg_dir = dir.join("xdg");

    fs::write(
        &cfg_path,
        format!(
            r#"sing_box_version: 1.14.3
default_protocol: snell
database_path: {}
sync_trigger_path: {}
portal:
  host: vpn.example.com
traffic_stats:
  enabled: true
  timezone: Asia/Shanghai
nodes:
  main:
    billing_day: 3
    plan_total_bytes: 1181116006400
    host: vpn.example.com
    ip: 198.51.100.1
    billing_multiplier: 2
    snell_port: 10443
    tls:
      enabled: false
"#,
            db_path.display(),
            trigger_path.display(),
        ),
    )
    .unwrap();

    let sbm_bin = env!("CARGO_BIN_EXE_sbm");

    // 1. `sbm config use <path>` / `sbm config show --json` / `sbm key init` / `sbm key pubkey`.
    let bind_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_REMOTE")
        .env_remove("SBM_CONFIG")
        .env_remove("SBM_LOCAL")
        .args(["config", "use", cfg_path.to_str().unwrap()])
        .output()
        .expect("run sbm config use");
    assert!(
        bind_out.status.success(),
        "sbm config use failed: {}",
        String::from_utf8_lossy(&bind_out.stderr)
    );

    let show_cfg = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_REMOTE")
        .env_remove("SBM_CONFIG")
        .env_remove("SBM_LOCAL")
        .args(["config", "show", "--json"])
        .output()
        .expect("run sbm config show");
    assert!(show_cfg.status.success());
    let cfg_json: serde_json::Value = serde_json::from_slice(&show_cfg.stdout).unwrap();
    assert_eq!(
        cfg_json["saved_inventory"].as_str(),
        Some(fs::canonicalize(&cfg_path).unwrap().to_str().unwrap())
    );

    let key_file = dir.join("signing.key");
    let key_init = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .args([
            "key",
            "init",
            "--output",
            key_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run sbm key init");
    assert!(key_init.status.success());
    let key_json: serde_json::Value = serde_json::from_slice(&key_init.stdout).unwrap();
    let generated_pub = key_json["public_key"].as_str().unwrap().to_string();
    assert!(!generated_pub.is_empty());

    let key_pub = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .args([
            "key",
            "pubkey",
            "--signing-key",
            key_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run sbm key pubkey");
    assert!(key_pub.status.success());
    let pub_json: serde_json::Value = serde_json::from_slice(&key_pub.stdout).unwrap();
    assert_eq!(pub_json["public_key"], generated_pub);

    // 2. Without `--config` (resolved via `sbm config use`!), `sbm account add` and `sbm secret list|rotate` work seamlessly.
    let add_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CONFIG")
        .env("NO_COLOR", "1")
        .args([
            "account",
            "add",
            "alice",
            "--privileged",
            "--quota",
            "1.5KiB",
            "--show-link",
            "--json",
        ])
        .output()
        .expect("run sbm account add");
    assert!(
        add_out.status.success(),
        "sbm account add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let added: serde_json::Value =
        serde_json::from_slice(&add_out.stdout).expect("parse account add json");
    assert_eq!(added["username"], "alice");
    assert_eq!(added["privileged"], true);
    assert_eq!(added["monthly_quota_bytes"], 1536);
    let sub_url = added["subscription_url"]
        .as_str()
        .expect("subscription_url")
        .to_string();
    assert!(sub_url.starts_with("https://vpn.example.com/sub/"));
    let sub_token = sub_url
        .strip_prefix("https://vpn.example.com/sub/")
        .unwrap();
    assert_eq!(sub_token.len(), 22);
    assert_eq!(added["portal_url"], format!("{sub_url}/"));
    assert!(
        added["mobile_import_uri"]
            .as_str()
            .unwrap()
            .starts_with("sing-box://import-remote-profile?url=")
    );

    // `sbm account list --json` MUST redact `subscription_token`!
    let list_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CONFIG")
        .args(["account", "list", "--json"])
        .output()
        .expect("run sbm account list --json");
    assert!(list_out.status.success());
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        !list_str.contains(sub_token),
        "account list --json must never leak raw subscription_token"
    );
    let list_val: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_val[0]["subscription_token"], "[REDACTED]");
    assert_eq!(list_val[0]["privileged"], true);
    assert_eq!(list_val[0]["monthly_quota_bytes"], 1536);
    let account = |args: &[&str]| {
        Command::new(sbm_bin)
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .env_remove("SBM_CONFIG")
            .arg("account")
            .args(args)
            .output()
            .unwrap()
    };
    for args in [&["list"][..], &["show", "alice"]] {
        let out = account(args);
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("Privileged") && text.contains("true") && text.contains("1536"));
    }
    for invalid in ["0", "9223372036854775808"] {
        assert!(!account(&["quota", "alice", invalid]).status.success());
        assert!(
            !account(&["add", "invalid", "--quota", invalid])
                .status
                .success()
        );
    }
    for (args, privileged, limit) in [
        (vec!["show", "alice"], true, Some(1536)),
        (vec!["privilege", "alice", "off"], false, Some(1536)),
        (vec!["quota", "alice", "1GiB"], false, Some(1 << 30)),
        (vec!["quota", "alice", "unlimited"], false, None),
    ] {
        let mut args = args;
        args.push("--json");
        let out = account(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let row: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(row["privileged"], privileged);
        assert_eq!(row["monthly_quota_bytes"], serde_json::json!(limit));
    }

    // `sbm secret list --json` and `sbm secret rotate snell_psk --json` manage node_secrets without leaking values.
    let sec_list = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CONFIG")
        .args(["secret", "list", "--json"])
        .output()
        .expect("run sbm secret list");
    assert!(sec_list.status.success());
    let sec_rows: serde_json::Value = serde_json::from_slice(&sec_list.stdout).unwrap();
    assert_eq!(sec_rows.as_array().unwrap().len(), 3);
    assert!(sec_rows[0].get("secret").is_none());

    let sec_rot = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CONFIG")
        .args(["secret", "rotate", "snell_psk", "--json"])
        .output()
        .expect("run sbm secret rotate");
    assert!(sec_rot.status.success());
    let rot_json: serde_json::Value = serde_json::from_slice(&sec_rot.stdout).unwrap();
    assert_eq!(rot_json["node_id"], "main");
    assert_eq!(rot_json["restart_sbm_service_required"], false);

    // 3. `sbm account show alice --json` returns unified status, links, and usage.
    let show_json = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CONFIG")
        .args(["account", "show", "alice", "--json"])
        .output()
        .expect("run sbm account show --json");
    assert!(
        show_json.status.success(),
        "sbm account show --json failed: {}",
        String::from_utf8_lossy(&show_json.stderr)
    );
    let shown: serde_json::Value =
        serde_json::from_slice(&show_json.stdout).expect("parse account show json");
    assert_eq!(shown["username"], "alice");
    assert_eq!(shown["enabled"], true);
    assert_eq!(shown["subscription_url"], sub_url);
    assert_eq!(shown["usage"]["plan_total_bytes"], 1_181_116_006_400_u64);

    // 3b. `sbm account reset-link alice --json` rotates token immediately.
    let reset_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CONFIG")
        .args(["account", "reset-link", "alice", "--json"])
        .output()
        .expect("run sbm account reset-link");
    assert!(reset_out.status.success());
    let reset_json: serde_json::Value = serde_json::from_slice(&reset_out.stdout).unwrap();
    assert_ne!(reset_json["subscription_url"], sub_url);

    // 4. `sbm account show alice --qr` with NO_COLOR=1 emits clean UTF-8 QR.
    let show_qr = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CONFIG")
        .env("NO_COLOR", "1")
        .args(["account", "show", "alice", "--qr"])
        .output()
        .expect("run sbm account show --qr");
    assert!(
        show_qr.status.success(),
        "sbm account show --qr failed: {}",
        String::from_utf8_lossy(&show_qr.stderr)
    );
    let qr_text = String::from_utf8_lossy(&show_qr.stdout);
    assert!(qr_text.contains("Portal"));
    assert!(qr_text.contains("Mobile URI"));
    assert!(qr_text.contains('█'));
    assert!(!qr_text.contains('\x1b'));

    // 4b. `sbm account policy` fails closed on ambiguous pin and blank --nodes/--prefer,
    //     and locks both `preferred_node` and `allowed_nodes` when pinning explicitly.
    let bad_pin = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "account",
            "policy",
            "alice",
            "--mode",
            "pinned",
        ])
        .output()
        .expect("run ambiguous pin");
    assert!(
        !bad_pin.status.success(),
        "pinned without target node must fail closed"
    );
    let bad_blank_nodes = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "account",
            "policy",
            "alice",
            "--nodes",
            "",
        ])
        .output()
        .expect("run blank --nodes");
    assert!(
        !bad_blank_nodes.status.success(),
        "blank --nodes must be rejected instead of widening to all nodes"
    );

    let policy_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "account",
            "policy",
            "alice",
            "--mode",
            "pinned",
            "--prefer",
            "main",
            "--json",
        ])
        .output()
        .expect("run sbm account policy");
    assert!(
        policy_out.status.success(),
        "sbm account policy failed: {}",
        String::from_utf8_lossy(&policy_out.stderr)
    );
    let pol_json: serde_json::Value =
        serde_json::from_slice(&policy_out.stdout).expect("parse policy json");
    assert_eq!(pol_json["node_policy"]["mode"], "pinned");
    assert_eq!(pol_json["node_policy"]["preferred_node"], "main");
    assert_eq!(
        pol_json["node_policy"]["allowed_nodes"],
        serde_json::json!(["main"])
    );
    assert_eq!(pol_json["updated"], true);

    // 5. `sbm config clear` removes saved config cleanly.
    let clear_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .args(["config", "clear"])
        .output()
        .expect("run sbm config clear");
    assert!(clear_out.status.success());
    assert!(!xdg_dir.join("sbm/config.toml").exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn default_minimum_sbc_version_uses_explicit_floor_and_rejects_removed_client_upgrade() {
    let parsed = ServerSettings::load_from_yaml_str(
        "portal:\n  host: vpn.example.com\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 203.0.113.10\n",
        "minimal.yaml",
        None,
    )
    .expect("parse minimal ServerSettings");
    assert_eq!(
        parsed.minimum_sbc_version,
        sbm::config::DEFAULT_MINIMUM_SBC_VERSION
    );

    assert_eq!(parsed.minimum_sbc_version, "0.7.0");
    for (version, accepted) in [
        ("0.2.0", false),
        ("0.6.9", false),
        ("0.7.0-rc.1", false),
        ("0.7.0-rc.1+build", false),
        ("0.7.0", true),
        ("0.7.0+build", true),
        ("0.8.0", true),
        ("  0.7.0  ", true),
        ("  0.6.9  ", false),
        ("", false),
        ("not-a-semver", false),
        ("0.7", false),
        ("0.07.0", false),
        ("0.7.0+", false),
    ] {
        let yaml = format!(
            "minimum_sbc_version: \"{version}\"\nportal:\n  host: vpn.example.com\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 203.0.113.10\n"
        );
        let result = ServerSettings::load_from_yaml_str(&yaml, "floor.yaml", None);
        if accepted {
            assert_eq!(result.unwrap().minimum_sbc_version, version.trim());
        } else {
            assert!(result.unwrap_err().contains("minimum_sbc_version"));
        }
    }

    // Custom minimum_sbc_version propagates cleanly into derived remote runtime.yaml.
    let mut custom = parsed;
    custom.minimum_sbc_version = "0.8.0".to_string();
    let derived = custom.to_remote_runtime_yaml().unwrap();
    let reloaded = ServerSettings::load_from_yaml_str(&derived, "runtime.yaml", None).unwrap();
    assert_eq!(reloaded.minimum_sbc_version, "0.8.0");

    // Removed legacy `client_upgrade:` block is rejected cleanly.
    let with_legacy = "client_upgrade:\n  policy: suggested\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 203.0.113.10\n";
    let err = ServerSettings::load_from_yaml_str(with_legacy, "legacy.yaml", None).unwrap_err();
    assert!(err.contains("client_upgrade"), "unexpected error: {err}");
}

#[test]
fn snell_runtime_rejects_wrong_psk_wrong_userkey_and_disabled_user() {
    use std::io::{Read, Write};
    use std::net::TcpStream as StdTcpStream;
    use std::thread;

    let sb_bin = workspace_root().join(".cache/sing-box-manager/bin/sing-box");
    if !sb_bin.is_file() {
        assert!(
            env::var("SBM_REQUIRE_SING_BOX").as_deref() != Ok("1"),
            "missing pinned sing-box binary at {}",
            sb_bin.display()
        );
        return;
    }

    let dir = env::temp_dir().join(format!("sbm-snell-neg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Start a tiny local HTTP origin returning "snell-ok".
    let origin = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in origin.incoming().flatten() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nsnell-ok",
            );
        }
    });

    // Build a real sing-box Snell v6 server with only `alice` enabled (`bob` disabled & omitted).
    let snell_port = free_loopback_port();
    let srv_cfg = serde_json::json!({
        "log": { "level": "error" },
        "inbounds": [{
            "type": "snell",
            "tag": "snell-in",
            "listen": "127.0.0.1",
            "listen_port": snell_port,
            "version": 6,
            "mode": "default",
            "psk": "valid-snell-shared-psk",
            "users": [{ "name": "snell:alice", "userkey": "alice-valid-userkey" }]
        }],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "rules": [
                {
                    "action": "route-options",
                    "override_address": "127.0.0.1",
                    "override_port": origin_port
                },
                { "network": "tcp", "ip_cidr": ["127.0.0.1/32"], "port": [origin_port], "action": "route", "outbound": "direct" },
                { "action": "reject" }
            ]
        }
    });
    let srv_path = dir.join("server.json");
    fs::write(&srv_path, serde_json::to_vec(&srv_cfg).unwrap()).unwrap();
    let mut srv_child = Command::new(&sb_bin)
        .args(["run", "-c", srv_path.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn snell server");

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if StdTcpStream::connect(("127.0.0.1", snell_port)).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    let probe_client = |label: &str, psk: &str, userkey: Option<&str>| -> bool {
        let proxy_port = free_loopback_port();
        let mut out_obj = serde_json::json!({
            "type": "snell",
            "tag": "proxy",
            "server": "127.0.0.1",
            "server_port": snell_port,
            "version": 6,
            "mode": "default",
            "psk": psk
        });
        if let Some(uk) = userkey {
            out_obj["userkey"] = serde_json::Value::String(uk.to_string());
        }
        let cli_cfg = serde_json::json!({
            "log": { "level": "error" },
            "inbounds": [{ "type": "http", "listen": "127.0.0.1", "listen_port": proxy_port }],
            "outbounds": [out_obj],
            "route": { "final": "proxy" }
        });
        let cli_path = dir.join(format!("client-{label}.json"));
        fs::write(&cli_path, serde_json::to_vec(&cli_cfg).unwrap()).unwrap();
        let mut child = Command::new(&sb_bin)
            .args(["run", "-c", cli_path.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn snell client");

        let ready_deadline = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < ready_deadline {
            if StdTcpStream::connect(("127.0.0.1", proxy_port)).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        let mut reached = false;
        if let Ok(mut s) = StdTcpStream::connect(("127.0.0.1", proxy_port)) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = s.write_all(
                b"GET http://snell.invalid/ HTTP/1.1\r\nHost: snell.invalid\r\nConnection: close\r\n\r\n",
            );
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            reached = String::from_utf8_lossy(&resp).ends_with("snell-ok");
        }
        let _ = child.kill();
        let _ = child.wait();
        reached
    };

    assert!(
        probe_client(
            "valid",
            "valid-snell-shared-psk",
            Some("alice-valid-userkey")
        ),
        "valid Snell v6 credentials must reach origin"
    );
    assert!(
        !probe_client(
            "wrong-psk",
            "wrong-snell-shared-psk",
            Some("alice-valid-userkey")
        ),
        "wrong Snell PSK must be rejected"
    );
    assert!(
        !probe_client(
            "wrong-uk",
            "valid-snell-shared-psk",
            Some("wrong-userkey-value")
        ),
        "wrong Snell userkey must be rejected"
    );
    assert!(
        !probe_client("missing-uk", "valid-snell-shared-psk", None),
        "missing Snell userkey must be rejected"
    );
    assert!(
        !probe_client(
            "disabled-user",
            "valid-snell-shared-psk",
            Some("bob-disabled-userkey")
        ),
        "disabled user key must be rejected"
    );

    let _ = srv_child.kill();
    let _ = srv_child.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn runtime_capabilities_need_no_configuration() {
    let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
        .args([
            "--config",
            "/nonexistent/fixture.yaml",
            "_runtime-capabilities",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
        serde_json::json!({"schema_version": 1, "runtime_fields": ["nodes.note", "portal.contact", "nodes.quota", "quota_sync.interval"]})
    );
}

#[test]
fn forwarded_vps_mutations_reject_workstation_only_keys_before_db_or_trigger_writes() {
    let dir = env::temp_dir().join(format!(
        "sbm-forwarded-runtime-guard-{}",
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("state/sbm.db");
    let trigger_path = dir.join("state/node-sync.trigger");
    fs::create_dir_all(db_path.parent().unwrap()).unwrap();
    let mut store = Store::open(&db_path).unwrap();
    store.create_account("alice", &[Protocol::Trojan]).unwrap();
    drop(store);

    let bad_runtime = dir.join("runtime.yaml");
    fs::write(
        &bad_runtime,
        format!(
            "sing_box_version: 1.14.10\ndatabase_path: {}\nsync_trigger_path: {}\nquota_sync:\n  alerts:\n    enabled: false\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n",
            db_path.display(),
            trigger_path.display()
        ),
    )
    .unwrap();

    for args in [
        vec!["account", "disable", "alice"],
        vec!["quota", "protect"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
            .env("SBM_LOCAL", "1")
            .env("SBM_FORWARDED", "1")
            .arg("--config")
            .arg(&bad_runtime)
            .args(&args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected forwarded {args:?} to fail on workstation-only key"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("quota_sync.alerts"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let store = Store::open(&db_path).unwrap();
    let alice = store.get_account("alice").unwrap().unwrap();
    assert!(
        alice.enabled,
        "DB must remain untouched on rejected runtime"
    );
    assert!(
        store.get_node_quota_override("main").unwrap().is_none(),
        "quota override must remain untouched on rejected runtime"
    );
    assert!(
        !trigger_path.exists(),
        "sync trigger must not be written on rejected runtime"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sbm_check_validates_zero_secret_inventory_and_rejects_untrusted_signing_keys() {
    let dir = env::temp_dir().join(format!("sbm-check-cli-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let xdg_dir = dir.join("xdg");

    let help = Command::new(env!("CARGO_BIN_EXE_sbm"))
        .args(["check", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success() && String::from_utf8_lossy(&help.stdout).contains("notes"));
    let valid_cfg = dir.join("valid.yaml");
    fs::write(
        &valid_cfg,
        r#"sing_box_version: 1.14.3
traffic_stats: {enabled: true}
default_protocol: snell
default_node: n1
portal:
  node: n1
  contact: "  Private contact  "
  host: n1.example.com
  https:
    mode: acme
    challenge: alpn
nodes:
  n1:
    plan_total: 1000
    privileged_reserve: '12.5%'
    name: Main
    note: "  Private line  "
    ssh_target: my-vps
    host: n1.example.com
    ip: 198.51.100.10
    billing_multiplier: 2.0
    hysteria2_port: 443
    snell_port: 10443
"#,
    )
    .unwrap();

    let sbm_bin = env!("CARGO_BIN_EXE_sbm");
    let out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CLIENT_SIGNING_KEY")
        .env("NO_COLOR", "1")
        .args(["check", "--config", valid_cfg.to_str().unwrap(), "--json"])
        .output()
        .expect("run sbm check --json");
    assert!(
        out.status.success(),
        "sbm check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("parse check json");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["redacted"], true);
    assert!(parsed["client_signing_public_key"].is_null());
    assert_eq!(parsed["portal"]["host"], "[redacted]");
    assert_eq!(parsed["portal"]["origin"], "https://[redacted]");
    assert_eq!(parsed["nodes"][0]["id"], "n1");
    assert_eq!(parsed["nodes"][0]["note"], "[redacted]");
    assert!(!stdout.contains("Private line"));
    assert_eq!(parsed["portal"]["contact"], "[redacted]");
    assert!(!stdout.contains("Private contact"));
    assert_eq!(parsed["nodes"][0]["host"], "[redacted]");
    assert_eq!(parsed["nodes"][0]["ip"], "[redacted]");
    assert_eq!(parsed["nodes"][0]["tls_cert_path"], "[redacted]");
    assert_eq!(parsed["nodes"][0]["tls_key_path"], "[redacted]");
    assert_eq!(parsed["nodes"][0]["snell_enabled"], true);
    assert_eq!(parsed["nodes"][0]["ssh_target_configured"], true);
    assert_eq!(parsed["nodes"][0]["ports"]["hysteria2"], 443);
    assert!(!stdout.contains("n1.example.com"));
    assert!(!stdout.contains("198.51.100.10"));

    assert_eq!(parsed["traffic_stats"].as_object().unwrap().len(), 3);
    assert_eq!(parsed["nodes"][0]["billing_day"], 1);
    assert_eq!(parsed["nodes"][0]["plan_total_bytes"], 1000);
    assert_eq!(parsed["nodes"][0]["protection_source"], "local_meter");
    assert_eq!(parsed["nodes"][0]["privileged_reserve_bytes"], 125);
    assert_eq!(parsed["nodes"][0]["protection_trigger_bytes"], 875);

    let revealed = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CLIENT_SIGNING_KEY")
        .env("NO_COLOR", "1")
        .args([
            "check",
            "--config",
            valid_cfg.to_str().unwrap(),
            "--json",
            "--reveal",
        ])
        .output()
        .expect("run sbm check --json --reveal");
    assert!(revealed.status.success());
    let revealed_json: serde_json::Value =
        serde_json::from_slice(&revealed.stdout).expect("parse revealed check json");
    assert_eq!(revealed_json["redacted"], false);
    assert_eq!(revealed_json["portal"]["host"], "n1.example.com");
    assert_eq!(revealed_json["portal"]["origin"], "https://n1.example.com");
    assert_eq!(revealed_json["nodes"][0]["host"], "n1.example.com");
    assert_eq!(revealed_json["nodes"][0]["note"], "Private line");
    assert_eq!(revealed_json["portal"]["contact"], "Private contact");
    assert_eq!(revealed_json["nodes"][0]["ip"], "198.51.100.10");

    let human = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CLIENT_SIGNING_KEY")
        .env("NO_COLOR", "1")
        .args(["check", "--config", valid_cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(human.status.success());
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("reserve 125 bytes, trigger at 875 billed bytes"));
    assert!(
        human_stdout
            .lines()
            .any(|line| line.contains("Contact") && line.contains("[redacted]"))
    );
    assert!(!human_stdout.contains("Private contact"));
    assert!(human_stdout.contains("notes") && !human_stdout.contains("Private line"));
    assert!(
        human_stdout
            .lines()
            .any(|line| line.contains("Note (n1)") && line.contains("[redacted]"))
    );
    assert!(human_stdout.contains("https://[redacted]"));
    assert!(human_stdout.contains("--reveal"));
    assert!(!human_stdout.contains("n1.example.com"));
    assert!(!human_stdout.contains("198.51.100.10"));

    let human_revealed = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CLIENT_SIGNING_KEY")
        .env("NO_COLOR", "1")
        .args(["check", "--config", valid_cfg.to_str().unwrap(), "--reveal"])
        .output()
        .unwrap();
    assert!(human_revealed.status.success());
    let human_revealed_stdout = String::from_utf8_lossy(&human_revealed.stdout);
    assert!(human_revealed_stdout.contains("n1.example.com"));
    assert!(human_revealed_stdout.contains("Private line"));
    assert!(human_revealed_stdout.contains("Private contact"));
    assert!(human_revealed_stdout.contains("198.51.100.10"));

    // `sbm config` exposes plaintext vs SOPS encryption status in both text and JSON.
    let cfg_json = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("NO_COLOR", "1")
        .args([
            "config",
            "--config",
            valid_cfg.to_str().unwrap(),
            "show",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cfg_json.status.success());
    let cfg_val: serde_json::Value = serde_json::from_slice(&cfg_json.stdout).unwrap();
    assert_eq!(cfg_val["effective_inventory_encrypted"], false);
    let cfg_human = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("NO_COLOR", "1")
        .args(["config", "--config", valid_cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(cfg_human.status.success());
    assert!(String::from_utf8_lossy(&cfg_human.stdout).contains("plaintext"));

    // `.sops.yaml` reports SOPS encryption; missing/unbound inventories report null and omit `Encryption`.
    let sops_placeholder = dir.join("prod.sops.yaml");
    fs::write(&sops_placeholder, "sops: {}\n").unwrap();
    let sops_cfg_json = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("NO_COLOR", "1")
        .args([
            "config",
            "--config",
            sops_placeholder.to_str().unwrap(),
            "show",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(sops_cfg_json.status.success());
    let sops_val: serde_json::Value = serde_json::from_slice(&sops_cfg_json.stdout).unwrap();
    assert_eq!(sops_val["effective_inventory_encrypted"], true);
    let sops_cfg_human = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("NO_COLOR", "1")
        .args(["config", "--config", sops_placeholder.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(sops_cfg_human.status.success());
    assert!(String::from_utf8_lossy(&sops_cfg_human.stdout).contains("SOPS"));

    let missing_cfg = dir.join("missing.yaml");
    let missing_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("NO_COLOR", "1")
        .args([
            "config",
            "--config",
            missing_cfg.to_str().unwrap(),
            "show",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(missing_out.status.success());
    let missing_val: serde_json::Value = serde_json::from_slice(&missing_out.stdout).unwrap();
    assert!(missing_val["effective_inventory_encrypted"].is_null());

    let empty_home = dir.join("empty-home");
    fs::create_dir_all(&empty_home).unwrap();
    let unbound = Command::new(sbm_bin)
        .current_dir(&empty_home)
        .env("HOME", &empty_home)
        .env("XDG_CONFIG_HOME", &empty_home)
        .env("NO_COLOR", "1")
        .args(["config", "show", "--json"])
        .output()
        .unwrap();
    assert!(unbound.status.success());
    let unbound_val: serde_json::Value = serde_json::from_slice(&unbound.stdout).unwrap();
    assert!(unbound_val["effective_inventory_encrypted"].is_null());
    let unbound_human = Command::new(sbm_bin)
        .current_dir(&empty_home)
        .env("HOME", &empty_home)
        .env("XDG_CONFIG_HOME", &empty_home)
        .env("NO_COLOR", "1")
        .args(["config"])
        .output()
        .unwrap();
    assert!(unbound_human.status.success());
    assert!(!String::from_utf8_lossy(&unbound_human.stdout).contains("Encryption"));

    // Embedded hostnames, IPs, trailing dots, non-443 portal origin, and host-bearing config paths are redacted.
    let leak_cfg = dir.join("portal.secret.example.yaml");
    fs::write(
        &leak_cfg,
        r#"sing_box_version: 1.14.10
portal:
  node: main
  host: portal.secret.example
  https:
    mode: manual
    https_port: 18443
    cert_path: /etc/tls/portal.secret.example/fullchain.pem
    key_path: /etc/tls/portal.secret.example/privkey.pem
nodes:
  main:
    name: "LAX (portal.secret.example.)"
    host: node-a.secret.example
    ip: 198.51.100.20
    snell_port: 10443
    tls:
      enabled: true
      certificate_path: /etc/tls/node-a.secret.example/fullchain.pem
      key_path: /etc/tls/node-a.secret.example/privkey.pem
  b:
    access: explicit
    name: "US 203.0.113.55"
    host: node-b.secret.example
    ip: 203.0.113.55
    tls:
      enabled: true
      certificate_path: /etc/tls/node-b.secret.example/fullchain.pem
      key_path: /etc/tls/node-b.secret.example/privkey.pem
  c:
    access: explicit
    name: "LAX-C"
    host: node-c.secret.example
    ip: 192.0.2.99
    tls:
      enabled: true
      certificate_path: /etc/tls/node-c.secret.example/fullchain.pem
      key_path: /etc/tls/node-c.secret.example/privkey.pem
"#,
    )
    .unwrap();
    let redacted_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_CLIENT_SIGNING_KEY")
        .env("NO_COLOR", "1")
        .args(["check", "--config", leak_cfg.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        redacted_out.status.success(),
        "{}",
        String::from_utf8_lossy(&redacted_out.stderr)
    );
    let redacted_raw = String::from_utf8(redacted_out.stdout).unwrap();
    let redacted_val: serde_json::Value = serde_json::from_str(&redacted_raw).unwrap();
    assert_eq!(redacted_val["portal"]["origin"], "https://[redacted]:18443");
    assert_eq!(redacted_val["config_path"], "[redacted]");
    let by_id = |id: &str| {
        redacted_val["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(by_id("main")["name"], "[redacted]");
    assert_eq!(by_id("b")["name"], "[redacted]");
    assert_eq!(by_id("c")["name"], "LAX-C");
    for secret in [
        "portal.secret.example",
        "node-a.secret.example",
        "node-b.secret.example",
        "node-c.secret.example",
        "198.51.100.20",
        "203.0.113.55",
        "192.0.2.99",
    ] {
        assert!(!redacted_raw.contains(secret), "leaked {secret}");
    }

    // Untrusted signing key is caught immediately by `sbm check` without leaking the seed!
    let seed = [0x42u8; 32];
    let seed_b64 = sbm_crypto::encode_key_b64(&seed);
    let untrusted_key = dir.join("untrusted.key");
    fs::write(&untrusted_key, format!("{seed_b64}\n")).unwrap();
    let bad_key = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .args([
            "check",
            "--config",
            valid_cfg.to_str().unwrap(),
            "--signing-key",
            untrusted_key.to_str().unwrap(),
        ])
        .output()
        .expect("run sbm check with untrusted key");
    assert!(!bad_key.status.success());
    let bad_key_err = String::from_utf8_lossy(&bad_key.stderr);
    assert!(bad_key_err.contains("TRUSTED_MANIFEST_PUBLIC_KEYS"));
    assert!(!bad_key_err.contains(&seed_b64));

    // Legacy/unknown keys fail cleanly with the offending field name and zero leaked values.
    let legacy_cfg = dir.join("legacy.yaml");
    fs::write(
        &legacy_cfg,
        r#"sing_box_version: 1.14.3
vps_info:
  kiwi_api_key: super-secret-kiwi-key
nodes:
  n1:
    host: n1.example.com
    ip: 198.51.100.10
"#,
    )
    .unwrap();
    let bad = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .args(["check", "--config", legacy_cfg.to_str().unwrap()])
        .output()
        .expect("run sbm check on legacy yaml");
    assert!(!bad.status.success());
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(bad_err.contains("vps_info"), "unexpected stderr: {bad_err}");
    assert!(!bad_err.contains("super-secret-kiwi-key"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_notify_and_quota_sync_notify_workstation_guards() {
    let dir = env::temp_dir().join(format!(
        "sbm-notify-guards-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    fs::create_dir_all(&dir).unwrap();
    let xdg_dir = dir.join("xdg-config");
    fs::create_dir_all(&xdg_dir).unwrap();
    let cfg = dir.join("inventory.yaml");
    fs::write(
        &cfg,
        r#"sing_box_version: 1.14.3
nodes:
  main:
    host: main.example.com
    ip: 198.51.100.10
    ssh_target: root@main.example.com
"#,
    )
    .unwrap();
    // Place a `.env` in cwd pointing SBM_CONFIG to the fixture so we can prove
    // `sbm quota sync --notify` completely skips `.env`.
    fs::write(dir.join(".env"), format!("SBM_CONFIG={}\n", cfg.display())).unwrap();

    let sbm_bin = env!("CARGO_BIN_EXE_sbm");
    let run = |args: &[&str]| {
        Command::new(sbm_bin)
            .current_dir(&dir)
            .env_remove("SBM_CONFIG")
            .env_remove("SBM_REMOTE")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("XDG_RUNTIME_DIR")
            .env("XDG_CONFIG_HOME", &xdg_dir)
            .env("XDG_STATE_HOME", &xdg_dir)
            .args(args)
            .output()
            .expect("run sbm")
    };

    // 1. `sbm notify test --remote` is rejected immediately.
    let remote = run(&["notify", "test", "--remote", "vps"]);
    assert!(!remote.status.success());
    assert!(String::from_utf8_lossy(&remote.stderr).contains("omit --remote"));

    // 2. `sbm notify test` without notifications.email gives a clear actionable error.
    let missing_email = run(&["notify", "test", "--config", cfg.to_str().unwrap()]);
    assert!(!missing_email.status.success());
    assert!(
        String::from_utf8_lossy(&missing_email.stderr)
            .contains("notifications.email is not configured")
    );

    // 3. `sbm quota sync --notify` forbids `--node` and `--dry-run`.
    let with_node = run(&[
        "quota",
        "sync",
        "--notify",
        "--node",
        "main",
        "--config",
        cfg.to_str().unwrap(),
    ]);
    assert!(!with_node.status.success());
    assert!(
        String::from_utf8_lossy(&with_node.stderr).contains("cannot combine --notify with --node")
    );

    let with_dry_run = run(&[
        "quota",
        "sync",
        "--notify",
        "--dry-run",
        "--config",
        cfg.to_str().unwrap(),
    ]);
    assert!(!with_dry_run.status.success());
    assert!(
        String::from_utf8_lossy(&with_dry_run.stderr)
            .contains("cannot combine --notify with --dry-run")
    );

    // 4. `sbm quota sync --notify` does NOT read `.env` (`SBM_CONFIG` inside `.env` is ignored).
    let no_dotenv = run(&["quota", "sync", "--notify"]);
    assert!(!no_dotenv.status.success());
    assert!(
        String::from_utf8_lossy(&no_dotenv.stderr).contains("missing inventory config"),
        "expected missing inventory config when .env is ignored, got: {}",
        String::from_utf8_lossy(&no_dotenv.stderr)
    );

    // 5. `sbm quota timer` rejects `--remote` and `status --json` works without an inventory.
    let timer_remote = run(&["quota", "timer", "status", "--remote", "vps"]);
    assert!(!timer_remote.status.success());
    assert!(String::from_utf8_lossy(&timer_remote.stderr).contains("omit --remote"));

    let timer_status = run(&["quota", "timer", "status", "--json"]);
    assert!(
        timer_status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&timer_status.stderr)
    );
    let timer_val: serde_json::Value =
        serde_json::from_slice(&timer_status.stdout).expect("valid timer status json");
    assert_eq!(timer_val["installed"], false);
    assert!(timer_val["inventory_error"].is_string());

    // 6. `sbm check --json` reports static quota_sync metadata cleanly.
    let check_out = run(&["check", "--config", cfg.to_str().unwrap(), "--json"]);
    assert!(
        check_out.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_val: serde_json::Value =
        serde_json::from_slice(&check_out.stdout).expect("valid check json");
    assert_eq!(check_val["quota_sync"]["interval"], "15m");
    assert_eq!(check_val["quota_sync"]["freshness_secs"], 2700);
    assert_eq!(check_val["quota_sync"]["alerts_enabled"], false);
    assert!(check_val["notifications"]["email"].is_null());

    let _ = fs::remove_dir_all(&dir);
}
