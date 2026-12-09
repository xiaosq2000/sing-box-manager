//! Native Rust integration tests for M1.2:
//! - Unified SQLite WAL store & account/credential constraints
//! - Lossless `sbm migrate-legacy` parity against `tests/fixtures/traffic-v2.sql`
//! - Strictly read-only `sbm serve` HTTP lifecycle (v2, /usage ETag isolation, v1 compat, mobile, portal, files)
//! - Real upstream `sing-box 1.14.3` `sbm sync` + live HTTP/2 gRPC `SubscribeConnections` stream test

use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::TokioIo;
use sbm::collector::ConnectionStream;
use sbm::config::{
    ControlPlaneSettings, DeploymentSettings, Hysteria2Settings, ServerSettings, SnellSettings,
    TlsSettings, TrafficStatsSettings, WebSettings,
};
use sbm::migrate::{MigrateOptions, migrate_legacy};
use sbm::proto::DEFAULT_STREAM_INTERVAL_NS;
use sbm::server::{AppState, build_router};
use sbm::store::{Store, TrafficBatch, UsageDelta};
use sbm::sync::{SyncOptions, sync_node};
use sbm::time::{billing_cycle_for_date, local_date};
use sbm_crypto::subscription_token;
use sbm_model::{EnvelopeV2, Protocol, Secret, UsageV2};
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
    let mut s = ServerSettings {
        sing_box_version: "1.14.3".to_string(),
        minimum_sbc_version: "2.0.0".to_string(),
        default_protocol: Protocol::Snell,
        config_root: dir.join("config"),
        releases_root: dir.join("releases"),
        upstream_cache_root: dir.join("upstream"),
        client_signing_key: None,
        web: WebSettings {
            subscription_secret: Some(Secret::from("test-secret")),
            allowed_hosts: vec!["127.0.0.1".to_string(), "localhost".to_string()],
        },
        control_plane: ControlPlaneSettings {
            port: 0,
            host: "127.0.0.1".to_string(),
        },
        client_upgrade: Default::default(),
        traffic_stats: TrafficStatsSettings {
            enabled: true,
            timezone: "Asia/Shanghai".to_string(),
            billing_day: 1,
            relay_multiplier: 2.0,
            plan_total_bytes: Some(100 * 1024 * 1024 * 1024),
            connection_api_listen: "127.0.0.1:19090".to_string(),
            connection_api_secret: Secret::from("test-api-secret"),
            record_domains: true,
            show_user_domains: true,
            domain_top_n: 20,
            database_path: None,
        },
        deployment: DeploymentSettings {
            host: "vpn.example.com".to_string(),
            ip: "127.0.0.1".to_string(),
            direct_domain_suffixes: vec!["portal.example.net".to_string()],
            trojan_port: 18443,
            hysteria2_port: 18444,
            hysteria2_port_range: Some("20000:50000".to_string()),
            naive_port: 18445,
            snell_port: Some(18446),
            tls: TlsSettings {
                enabled: true,
                server_name: Some("vpn.example.com".to_string()),
                key_path: Some("/tmp/dummy.key".to_string()),
                certificate_path: Some("/tmp/dummy.crt".to_string()),
            },
        },
        hysteria2: Hysteria2Settings {
            obfs_password: Secret::from("change-me-obfs"),
            up_mbps: Some(50),
            down_mbps: Some(200),
        },
        snell: SnellSettings {
            psk: Some(Secret::from("synthetic-shared-snell-psk")),
        },
        database_path: dir.join("sbm.db"),
        sync_trigger_path: dir.join("node-sync.trigger"),
        server_config_path: dir.join("server-config.json"),
        sing_box_binary: PathBuf::from("/usr/local/bin/sing-box"),
        sing_box_service: "sing-box.service".to_string(),
        install_script_dir: Some(workspace_root().join("scripts/client")),
        config_path: None,
    };
    s.validate().expect("valid test settings");
    s
}

#[test]
fn migrate_legacy_preserves_counters_and_exact_traffic_bytes() {
    let dir = env::temp_dir().join(format!("sbm-migrate-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    // 1. Build legacy traffic DB from real tests/fixtures/traffic-v2.sql
    let legacy_db_path = dir.join("traffic-stats.sqlite3");
    let schema_sql = fs::read_to_string(workspace_root().join("tests/fixtures/traffic-v2.sql"))
        .expect("read traffic-v2.sql");
    {
        let conn = rusqlite::Connection::open(&legacy_db_path).expect("open legacy db");
        conn.execute_batch(&schema_sql).expect("apply v2 schema");
        conn.execute_batch(
            r#"
            INSERT INTO daily_usage VALUES
              ('2026-12-01', 'alice', 'trojan', 1000, 4000, '2026-12-01T12:00:00Z'),
              ('2026-12-02', 'alice', 'snell',  2500, 7500, '2026-12-02T12:00:00Z'),
              ('2026-12-02', 'bob',   'naive',   500, 1500, '2026-12-02T12:00:00Z');
            INSERT INTO monthly_usage VALUES
              ('2026-12', 'alice', 'trojan', 1000, 4000, '2026-12-01T12:00:00Z'),
              ('2026-12', 'alice', 'snell',  2500, 7500, '2026-12-02T12:00:00Z'),
              ('2026-12', 'bob',   'naive',   500, 1500, '2026-12-02T12:00:00Z');
            INSERT INTO daily_domain_usage VALUES
              ('2026-12-01', 'alice', 'trojan', 'api.anthropic.com', 1000, 4000, 12, '2026-12-01T12:00:00Z'),
              ('2026-12-01', 'alice', 'trojan', '__other__',          100,  200,  1, '2026-12-01T12:00:00Z'),
              ('2026-12-01', 'alice', 'trojan', '__unattributed__',    50,   50,  0, '2026-12-01T12:00:00Z');
            "#,
        )
        .expect("seed legacy traffic");
    }

    // 2. Write synthetic legacy PG account export preserving subscription_counter = 42
    let accounts_path = dir.join("accounts.json");
    fs::write(
        &accounts_path,
        serde_json::json!([
            {
                "username": "alice",
                "enabled": true,
                "subscription_counter": 42,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-12-01T00:00:00Z",
                "credentials": [
                    { "protocol": "trojan", "secret": "alice-trojan-pass", "enabled": true },
                    { "protocol": "snell",  "secret": "alice-snell-key",   "enabled": true }
                ]
            },
            {
                "username": "bob",
                "enabled": false,
                "subscription_counter": 99,
                "created_at": "2026-01-02T00:00:00Z",
                "updated_at": "2026-12-01T00:00:00Z",
                "credentials": [
                    { "protocol": "naive", "secret": "bob-naive-pass", "enabled": true }
                ]
            }
        ])
        .to_string(),
    )
    .expect("write accounts export");

    let mut store = Store::open(&dir.join("sbm.db")).expect("open target store");

    // Dry-run leaves DB empty.
    let dry = migrate_legacy(
        &mut store,
        Some(&accounts_path),
        Some(&legacy_db_path),
        MigrateOptions {
            dry_run: true,
            force: false,
        },
    )
    .expect("dry run");
    assert!(dry.dry_run);
    assert_eq!(dry.accounts_imported, 2);
    assert_eq!(dry.daily_upload_bytes, 4000);
    assert_eq!(dry.daily_download_bytes, 13000);
    assert_eq!(dry.domain_rows_imported, 1); // reserved sentinels excluded
    assert!(store.list_accounts().unwrap().is_empty());

    // Real import + one-shot refusal + forced rerun idempotency check.
    let real = migrate_legacy(
        &mut store,
        Some(&accounts_path),
        Some(&legacy_db_path),
        MigrateOptions {
            dry_run: false,
            force: false,
        },
    )
    .expect("real migrate");
    assert_eq!(real.accounts_imported, 2);
    assert_eq!(real.credentials_imported, 3);
    assert_eq!(real.daily_rows_imported, 3);
    assert_eq!(real.monthly_rows_imported, 3);
    assert_eq!(real.domain_rows_imported, 1);

    // Existing Python token for ("test-secret", "alice", 42) must resolve cleanly!
    let derived = subscription_token("test-secret", "alice", 42);
    assert!(derived.starts_with("ZY3J") && derived.ends_with("rfcg"));
    let found = store
        .find_account_by_token("test-secret", &derived)
        .unwrap()
        .expect("alice token must match");
    assert_eq!(found.username, "alice");
    assert_eq!(found.subscription_counter, 42);

    // Disabled bob must NOT resolve.
    let bob_token = subscription_token("test-secret", "bob", 99);
    assert!(
        store
            .find_account_by_token("test-secret", &bob_token)
            .unwrap()
            .is_none()
    );

    // Second migration without --force must be refused to protect live state.
    let rerun_err = migrate_legacy(
        &mut store,
        Some(&accounts_path),
        Some(&legacy_db_path),
        MigrateOptions {
            dry_run: false,
            force: false,
        },
    )
    .expect_err("second migrate without force must fail");
    assert!(rerun_err.contains("--force"));

    // Forced rerun stays idempotent with identical totals.
    let _ = migrate_legacy(
        &mut store,
        Some(&accounts_path),
        Some(&legacy_db_path),
        MigrateOptions {
            dry_run: false,
            force: true,
        },
    )
    .expect("second forced migrate");
    let summary = store
        .operator_traffic_summary(
            chrono::NaiveDate::from_ymd_opt(2026, 12, 1).unwrap(),
            chrono::NaiveDate::from_ymd_opt(2026, 12, 31).unwrap(),
        )
        .unwrap();
    assert_eq!(summary.len(), 2);
    assert_eq!(summary[0].username, "alice");
    assert_eq!(summary[0].upload_bytes, 3500);
    assert_eq!(summary[0].download_bytes, 11500);

    let _ = fs::remove_dir_all(&dir);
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

#[tokio::test]
async fn sbm_serve_http_lifecycle_is_read_only_and_preserves_etag_isolation() {
    let dir = env::temp_dir().join(format!("sbm-serve-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("releases/current/client/rules")).expect("mkdir releases");

    // Create a signed-style ClientManifestV2 fixture for /files/ allowlist tests.
    let manifest_json = serde_json::json!({
        "version": 2,
        "build_id": "deadbeef1234",
        "sbc_version": "2.0.0-test",
        "sing_box_version": "1.14.3",
        "minimum_sing_box_version": "1.14.0",
        "artifacts": [
            {
                "kind": "rule-set",
                "tag": "GeoSite-CN",
                "path": "rules/GeoSite-CN.srs",
                "size": 4,
                "sha256": "0000"
            }
        ]
    });
    fs::write(
        dir.join("releases/current/client/manifest.json"),
        manifest_json.to_string(),
    )
    .unwrap();
    fs::write(
        dir.join("releases/current/client/manifest.json.sig"),
        "sig\n",
    )
    .unwrap();
    fs::write(
        dir.join("releases/current/client/rules/GeoSite-CN.srs"),
        b"DATA",
    )
    .unwrap();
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
    let token = subscription_token("test-secret", &acc.username, acc.subscription_counter);
    let shared_store = Arc::new(Mutex::new(store));

    let app = build_router(AppState {
        settings: Arc::clone(&settings),
        store: Arc::clone(&shared_store),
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

    // 2. EnvelopeV2 + ETag + 304
    let sub_v2 = format!("/sub/{token}?format=sbc-v2");
    let (code, hdrs, body) = http_request(port, "GET", &sub_v2, &[]).await;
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
    let env: EnvelopeV2 = serde_json::from_str(&body).expect("parse EnvelopeV2");
    assert_eq!(env.version, 2);
    assert_eq!(env.account.username, "alice");
    assert_eq!(env.nodes[0].ip, "127.0.0.1");
    assert_eq!(env.release.minimum_sbc_version, "2.0.0");

    // Mutate traffic usage -> /usage reflects new bytes, while EnvelopeV2 ETag STILL hits 304!
    {
        let now = Utc::now();
        let today = local_date(now, "Asia/Shanghai").unwrap();
        let cycle = billing_cycle_for_date(today, 1);
        let mut guard = shared_store.lock().unwrap();
        guard
            .apply_traffic_batch(&TrafficBatch {
                deltas: vec![UsageDelta {
                    usage_date: today,
                    cycle_month: cycle.cycle_month,
                    username: "alice".to_string(),
                    protocol: "snell".to_string(),
                    domain: Some("api.anthropic.com".to_string()),
                    upload_bytes: 1024,
                    download_bytes: 4096,
                    connections: 2,
                }],
                upsert_checkpoints: Vec::new(),
                remove_checkpoints: Vec::new(),
                record_domains: true,
                recorded_at: now.to_rfc3339(),
            })
            .unwrap();
    }

    let (code_304, _, _) = http_request(port, "GET", &sub_v2, &[("if-none-match", &etag)]).await;
    assert_eq!(
        code_304, 304,
        "traffic updates must not bust EnvelopeV2 ETag"
    );

    let (code_usage, _, body_usage) =
        http_request(port, "GET", &format!("/sub/{token}/usage"), &[]).await;
    assert_eq!(code_usage, 200);
    let usage: UsageV2 = serde_json::from_str(&body_usage).expect("parse UsageV2");
    assert_eq!(usage.upload_bytes, 1024);
    assert_eq!(usage.download_bytes, 4096);
    assert_eq!(usage.total_bytes, 5120);

    // 3. Retired Phase 1 v1 adapter (?format=sbc) is cleanly rejected with 400 Bad Request.
    let (code_v1, _, _) = http_request(
        port,
        "GET",
        &format!("/sub/{token}?format=sbc&os=linux&sing-box=1.14.3"),
        &[],
    )
    .await;
    assert_eq!(code_v1, 400);

    // 4. Mobile profile + reject legacy ?protocol=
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
    let (code_m, _, _) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/manifest.json"),
        &[],
    )
    .await;
    assert_eq!(code_m, 200);
    let (code_srs, _, srs_body) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/rules/GeoSite-CN.srs"),
        &[],
    )
    .await;
    assert_eq!(code_srs, 200);
    assert_eq!(srs_body, "DATA");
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
    let (code_post, _, _) = http_request(port, "POST", &sub_v2, &[]).await;
    assert_eq!(code_post, 405);
    let (code_admin, _, _) = http_request(port, "GET", "/admin/", &[]).await;
    assert_eq!(code_admin, 404);

    srv.abort();
    let _ = fs::remove_dir_all(&dir);
}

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
    settings.deployment.trojan_port = trojan_port;
    settings.deployment.hysteria2_port = hy2_port;
    settings.deployment.naive_port = naive_port;
    settings.deployment.snell_port = Some(snell_port);
    settings.deployment.tls.certificate_path = Some(cert_path.to_string_lossy().into_owned());
    settings.deployment.tls.key_path = Some(key_path.to_string_lossy().into_owned());
    settings.traffic_stats.connection_api_listen = format!("127.0.0.1:{api_port}");
    settings.traffic_stats.connection_api_secret = Secret::from("live-api-secret");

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

    // Synthesize + `sing-box check` + atomic swap via `sync_node`.
    sync_node(
        &settings,
        &store,
        &SyncOptions {
            output_path: &settings.server_config_path,
            sing_box_binary: &binary,
            systemd_service: "sing-box.service",
            dry_run: false,
            reload_service: false,
        },
    )
    .expect("sync_node must validate and write server config");
    assert!(settings.server_config_path.is_file());

    // Launch real upstream `sing-box` 1.14.3 server!
    let mut child = Command::new(&binary)
        .args(["run", "-c"])
        .arg(&settings.server_config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sing-box server");

    let listen_addr = format!("127.0.0.1:{api_port}");
    let mut connected = None;
    for _ in 0..40 {
        if let Ok(stream) =
            ConnectionStream::connect(&listen_addr, "live-api-secret", DEFAULT_STREAM_INTERVAL_NS)
                .await
        {
            connected = Some(stream);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let mut stream = match connected {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "failed to connect to real sing-box services:api gRPC listener on {listen_addr}"
            );
        }
    };

    let first_frame = tokio::time::timeout(Duration::from_secs(5), stream.next_frame())
        .await
        .expect("opening SubscribeConnections frame timed out")
        .expect("decode opening frame")
        .expect("expected initial ConnectionEvents frame");
    assert!(
        first_frame.reset,
        "opening SubscribeConnections frame from real sing-box 1.14 must have reset=true"
    );

    // Wrong bearer secret must be rejected (initial headers or gRPC status trailer).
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

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sbm_serve_supports_v2_release_layout_and_enforces_host_allowlist() {
    let dir = env::temp_dir().join(format!("sbm-v2-layout-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let rel = dir.join("releases/current");
    fs::create_dir_all(rel.join("client/sbc/linux-amd64")).expect("mkdir client/sbc");
    fs::create_dir_all(rel.join("rules")).expect("mkdir rules");

    let sbc_bytes = b"fake-rust-sbc-binary-payload";
    let rule_bytes = b"fake-srs-rule-payload";
    fs::write(rel.join("client/sbc/linux-amd64/sbc"), sbc_bytes).unwrap();
    fs::write(rel.join("rules/geosite-cn.srs"), rule_bytes).unwrap();
    fs::write(rel.join("client/unlisted.bin"), b"NOPE").unwrap();

    // Signed Phase 2 ClientManifestV2 (`version: 2`, `artifacts` allowlist).
    let client_manifest = serde_json::json!({
        "version": 2,
        "build_id": "build-v2-layout",
        "sbc_version": "2.0.0-alpha.0+02466ad71a2b",
        "sing_box_version": "1.14.3",
        "minimum_sing_box_version": "1.14.0",
        "artifacts": [
            {"kind": "sbc", "platform": "linux-amd64", "path": "sbc/linux-amd64/sbc", "size": sbc_bytes.len(), "sha256": sbm_crypto::sha256_hex(sbc_bytes)},
            {"kind": "rule-set", "tag": "GeoSite-CN", "path": "rules/geosite-cn.srs", "size": rule_bytes.len(), "sha256": sbm_crypto::sha256_hex(rule_bytes)}
        ]
    });
    let client_manifest_bytes = serde_json::to_vec_pretty(&client_manifest).unwrap();
    let client_manifest_sha = sbm_crypto::sha256_hex(&client_manifest_bytes);
    fs::write(rel.join("client/manifest.json"), &client_manifest_bytes).unwrap();
    fs::write(rel.join("client/manifest.json.sig"), b"sig-v2\n").unwrap();

    // Release-level manifest.json mapping public arcnames to release-relative src paths,
    // including an extra member NOT listed in signed client/manifest.json (must stay blocked!).
    fs::write(rel.join("client/unsigned-extra.bin"), b"UNSIGNED").unwrap();
    let top_manifest = serde_json::json!({
        "manifest_version": 3,
        "upstream_version": "1.14.3",
        "client_members": [
            {"arcname": "manifest.json", "src": "client/manifest.json", "mode": 420, "size": client_manifest_bytes.len(), "sha256": client_manifest_sha},
            {"arcname": "manifest.json.sig", "src": "client/manifest.json.sig", "mode": 420, "size": 7, "sha256": sbm_crypto::sha256_hex(b"sig-v2\n")},
            {"arcname": "sbc/linux-amd64/sbc", "src": "client/sbc/linux-amd64/sbc", "mode": 493, "size": sbc_bytes.len(), "sha256": sbm_crypto::sha256_hex(sbc_bytes)},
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
    let token = subscription_token("test-secret", &acc.username, acc.subscription_counter);

    let app = build_router(AppState {
        settings: Arc::clone(&settings),
        store: Arc::new(Mutex::new(store)),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Rust sbc binary and rules under <release>/rules/ must both resolve with Content-Length.
    let (code, hdrs, body) = http_request(
        port,
        "GET",
        &format!("/sub/{token}/files/sbc/linux-amd64/sbc"),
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

    // 2. EnvelopeV2 reflects the Rust sbc SemVer and v2 build_id + 64-char manifest digest.
    let (code, _, body) =
        http_request(port, "GET", &format!("/sub/{token}?format=sbc-v2"), &[]).await;
    assert_eq!(code, 200);
    let env: EnvelopeV2 = serde_json::from_str(&body).unwrap();
    assert_eq!(env.release.sbc_version, "2.0.0-alpha.0+02466ad71a2b");
    assert_eq!(env.release.build_id, "build-v2-layout");
    assert_eq!(env.release.manifest_sha256, client_manifest_sha);

    // 3. Portal page renders sbc 2.0 commands and ALWAYS uses canonical https://<deployment.host>.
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
    assert!(html.contains("sbc scope desktop on"));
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

#[test]
fn store_read_only_rotate_guard_purge_traffic_and_monthly_fallback() {
    let dir = env::temp_dir().join(format!("sbm-store-guards-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // open_read_only must NOT create missing files.
    let missing_db = dir.join("missing.db");
    assert!(Store::open_read_only(&missing_db).is_err());
    assert!(!missing_db.exists());

    let db_path = dir.join("sbm.db");
    let mut store = Store::open(&db_path).unwrap();
    store.create_account("alice", &[Protocol::Trojan]).unwrap();

    // Rotating a protocol not held by alice must fail instead of granting Snell.
    let err = store
        .rotate_credentials("alice", Some(Protocol::Snell))
        .expect_err("must not grant unheld protocol via rotate");
    assert!(err.contains("does not have"));
    assert_eq!(
        store.get_account("alice").unwrap().unwrap().protocols,
        vec![Protocol::Trojan]
    );

    // Import historical monthly-only legacy cycle + verify summary fallback & purge_traffic.
    let legacy_db = dir.join("legacy-monthly.sqlite3");
    {
        let conn = rusqlite::Connection::open(&legacy_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE monthly_usage (
                cycle_month TEXT NOT NULL,
                username TEXT NOT NULL,
                protocol TEXT NOT NULL,
                upload_bytes INTEGER NOT NULL,
                download_bytes INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (cycle_month, username, protocol)
             );
             INSERT INTO monthly_usage VALUES ('2025-06', 'alice', 'trojan', 700, 1300, '2025-06-30T23:59:59Z');",
        )
        .unwrap();
    }
    migrate_legacy(
        &mut store,
        None,
        Some(&legacy_db),
        MigrateOptions {
            dry_run: false,
            force: true,
        },
    )
    .expect("import monthly-only legacy db");

    let hist_cycle = sbm::time::billing_cycle_for_month("2025-06", 1).unwrap();
    let hist_summary = store
        .operator_traffic_summary_for_cycle(&hist_cycle)
        .unwrap();
    assert_eq!(hist_summary.len(), 1);
    assert_eq!(hist_summary[0].username, "alice");
    assert_eq!(hist_summary[0].total_bytes, 2000);

    // Read-only connection can read accounts and rejects mutations.
    let ro = Store::open_read_only(&db_path).expect("open read-only");
    assert_eq!(ro.list_accounts().unwrap().len(), 1);
    assert!(ro.set_account_enabled("alice", false).is_err());
    drop(ro);

    // Deleting with purge_traffic = true removes historical rows cleanly.
    assert!(store.delete_account("alice", true).unwrap());
    assert!(
        store
            .operator_traffic_summary_for_cycle(&hist_cycle)
            .unwrap()
            .is_empty()
    );

    // Dry-run catches duplicate Snell keys and unrecognized legacy DB schemas.
    let dup_accounts = dir.join("dup-snell.json");
    fs::write(
        &dup_accounts,
        serde_json::json!([
            {
                "username": "u1",
                "enabled": true,
                "subscription_counter": 1,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "credentials": [{"protocol": "snell", "secret": "shared-key", "enabled": true}]
            },
            {
                "username": "u2",
                "enabled": true,
                "subscription_counter": 2,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "credentials": [{"protocol": "snell", "secret": "shared-key", "enabled": true}]
            }
        ])
        .to_string(),
    )
    .unwrap();
    let mut mem = Store::open_in_memory().unwrap();
    assert!(
        migrate_legacy(
            &mut mem,
            Some(&dup_accounts),
            None,
            MigrateOptions {
                dry_run: true,
                force: false,
            },
        )
        .is_err()
    );

    let bogus_db = dir.join("bogus.sqlite3");
    {
        let conn = rusqlite::Connection::open(&bogus_db).unwrap();
        conn.execute("CREATE TABLE unrelated (id INTEGER)", [])
            .unwrap();
    }
    assert!(
        migrate_legacy(
            &mut mem,
            None,
            Some(&bogus_db),
            MigrateOptions {
                dry_run: true,
                force: false,
            },
        )
        .is_err()
    );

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

#[test]
fn cli_account_show_add_links_qr_and_remote_config() {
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
web:
  subscription_secret: cli-ergo-test-secret
traffic_stats:
  enabled: true
  timezone: Asia/Shanghai
  billing_day: 3
  relay_multiplier: 2
  plan_total_bytes: 1181116006400
deployment:
  host: vpn.example.com
  ip: 198.51.100.1
  snell_port: 10443
  tls:
    enabled: false
snell:
  psk: test-shared-snell-psk-value
"#,
            db_path.display(),
            trigger_path.display(),
        ),
    )
    .unwrap();

    let sbm_bin = env!("CARGO_BIN_EXE_sbm");

    // 1. `sbm remote <host>` / `sbm remote` / `sbm remote --clear` under isolated XDG_CONFIG_HOME.
    let set_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_REMOTE")
        .env_remove("SBM_CONFIG")
        .env_remove("SBM_LOCAL")
        .args(["remote", "vps"])
        .output()
        .expect("run sbm remote vps");
    assert!(
        set_out.status.success(),
        "sbm remote vps failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );

    let show_remote = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env_remove("SBM_REMOTE")
        .env_remove("SBM_CONFIG")
        .env_remove("SBM_LOCAL")
        .args(["remote"])
        .output()
        .expect("run sbm remote");
    assert!(show_remote.status.success());
    let show_remote_text = String::from_utf8_lossy(&show_remote.stdout);
    assert!(show_remote_text.contains("vps (via config)"));

    // 2. `sbm --config ... account add alice --show-link --json` stays local despite saved remote.
    let add_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("NO_COLOR", "1")
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "account",
            "add",
            "alice",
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
    let sub_url = added["subscription_url"]
        .as_str()
        .expect("subscription_url");
    assert!(sub_url.starts_with("https://vpn.example.com/sub/"));
    assert_eq!(added["portal_url"], format!("{sub_url}/"));
    assert!(
        added["mobile_import_uri"]
            .as_str()
            .unwrap()
            .starts_with("sing-box://import-remote-profile?url=")
    );

    // 3. `sbm --config ... account show alice --json` returns unified status, links, and usage.
    let show_json = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "account",
            "show",
            "alice",
            "--json",
        ])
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

    // 4. `sbm --config ... account show alice --qr` with NO_COLOR=1 emits clean UTF-8 QR.
    let show_qr = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("NO_COLOR", "1")
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "account",
            "show",
            "alice",
            "--qr",
        ])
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

    // 5. `sbm remote --clear` removes saved config cleanly.
    let clear_out = Command::new(sbm_bin)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .args(["remote", "--clear"])
        .output()
        .expect("run sbm remote --clear");
    assert!(clear_out.status.success());
    assert!(!xdg_dir.join("sbm/config.toml").exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn default_minimum_sbc_version_matches_workspace_package_version() {
    let parsed: ServerSettings =
        serde_yaml_ng::from_str("deployment:\n  host: vpn.example.com\n  ip: 203.0.113.10\n")
            .expect("parse minimal ServerSettings");
    assert_eq!(parsed.minimum_sbc_version, env!("CARGO_PKG_VERSION"));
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
