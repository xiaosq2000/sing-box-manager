use super::*;
use crate::telemetry::{DomainRowDelta, TelemetryStore, UsageRowDelta, telemetry_db_path};
use axum::http::Method;
use std::time::Duration;

fn fixture() -> (AppState, Store, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "sbm-readers-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    let mut settings = ServerSettings::load_from_yaml_str(
        r#"
sing_box_version: 1.14.10
default_protocol: trojan
portal:
  health_host: 127.0.0.1
traffic_stats:
  enabled: true
  record_domains: true
  show_user_domains: true
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    connection_api_listen: 127.0.0.1:19090
    tls:
      enabled: false
"#,
        "fixture.yaml",
        None,
    )
    .unwrap();
    settings.database_path = dir.join("sbm.db");
    settings.releases_root = dir.join("releases");
    let mut writer = Store::open(&settings.database_path).unwrap();
    writer.ensure_all_nodes_secrets(&settings).unwrap();
    let state = AppState {
        client_observer: None,
        readers: ReadOnlyStorePool::open(&settings.database_path, 1).unwrap(),
        telemetry: ReadOnlyTelemetryPool::open_telemetry(&settings.database_path, 1).unwrap(),
        settings: Arc::new(settings),
        tls: None,
    };
    (state, writer, dir)
}

// The first credential lookup follows the token scan (or roster account read).
// Complete a commit on a separate connection before allowing it to proceed.
fn before_credentials(state: &AppState, hook: impl FnOnce() + Send + 'static) {
    state.readers.idle.lock().unwrap()[0]
        .before_credentials
        .replace(Some(Box::new(hook)));
}

#[tokio::test]
async fn cancelling_a_request_does_not_return_a_busy_reader_early() {
    let (mut state, mut writer, dir) = fixture();
    state.readers.acquire_timeout = Duration::from_millis(40);
    let token = writer
        .create_account("alice", &[Protocol::Trojan])
        .unwrap()
        .subscription_token
        .expose_secret()
        .clone();
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    before_credentials(&state, move || {
        entered.send(()).unwrap();
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    let request = tokio::spawn(subscription_usage(
        State(state.clone()),
        AxumPath(token.clone()),
        Method::GET,
        HeaderMap::new(),
    ));
    ready.await.unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    let (health_response, usage) = tokio::join!(
        health(State(state.clone())),
        subscription_usage(
            State(state.clone()),
            AxumPath(token.clone()),
            Method::GET,
            HeaderMap::new()
        )
    );
    assert_eq!(health_response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(usage.status(), StatusCode::SERVICE_UNAVAILABLE);
    release.send(()).unwrap();
    let permit = tokio::time::timeout(Duration::from_secs(2), state.readers.permits.acquire())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.readers.idle.lock().unwrap().len(), 1);
    drop(permit);
    assert_eq!(
        subscription_usage(
            State(state.clone()),
            AxumPath(token),
            Method::GET,
            HeaderMap::new()
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(state.readers.permits.available_permits(), 1);
    drop((state, writer));
    fs::remove_dir_all(dir).unwrap();
}

fn replace_account(settings: &ServerSettings, upload: u64) -> String {
    let mut writer = Store::open(&settings.database_path).unwrap();
    writer.delete_account("alice").unwrap();
    let account = writer.create_account("alice", &[Protocol::Trojan]).unwrap();
    record_traffic(settings, account.id, "main", upload);
    account.subscription_token.expose_secret().clone()
}

fn record_traffic(settings: &ServerSettings, account_id: i64, node: &str, upload: u64) {
    let now = Utc::now();
    let day = local_date(now, &settings.traffic_stats.timezone).unwrap();
    let ts = now.to_rfc3339();
    let mut telemetry = TelemetryStore::open(&telemetry_db_path(&settings.database_path)).unwrap();
    telemetry
        .apply_usage_deltas(
            &[UsageRowDelta {
                node_id: node.into(),
                account_id,
                protocol: "trojan".into(),
                usage_date: day,
                upload_bytes: upload,
                download_bytes: 0,
            }],
            &ts,
        )
        .unwrap();
    telemetry
        .apply_domain_deltas(
            &[DomainRowDelta {
                node_id: node.into(),
                account_id,
                usage_date: day,
                domain: format!("generation-{upload}.example.org"),
                upload_bytes: upload,
                download_bytes: 0,
                connections: 1,
            }],
            &ts,
        )
        .unwrap();
}

async fn portal_html(state: &AppState, token: &str) -> String {
    let page = get(state, token.into(), "page").await;
    assert_eq!(page.status(), StatusCode::OK);
    String::from_utf8(
        axum::body::to_bytes(page.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

async fn assert_edge_only(state: &AppState, account_id: i64, token: &str) {
    record_traffic(&state.settings, account_id, "main", 123);
    assert_eq!(
        get(state, token.into(), "usage").await.status(),
        StatusCode::NOT_FOUND
    );
    let html = portal_html(state, token).await;
    for forbidden in [
        "class=\"metrics-row\"",
        "近 30 天流量趋势",
        "热门访问域名",
        "generation-123.example.org",
        "流量限制状态同步中",
        "执行回执未知",
    ] {
        assert!(!html.contains(forbidden), "{forbidden}");
    }
}

#[tokio::test]
async fn disabled_stats_hide_usage_but_not_manual_protection() {
    let (mut state, mut writer, dir) = fixture();
    let settings = Arc::make_mut(&mut state.settings);
    settings.traffic_stats.enabled = false;
    let account = writer.create_account("alice", &[Protocol::Trojan]).unwrap();
    let token = account.subscription_token.expose_secret();
    writer
        .set_node_quota_override(
            &crate::reconcile::current_cycle(settings, Utc::now()).unwrap(),
            crate::quota::OverrideMode::Protect,
        )
        .unwrap();
    assert_eq!(
        get(&state, token.clone(), "usage").await.status(),
        StatusCode::NOT_FOUND
    );
    let html = portal_html(&state, token).await;
    assert!(html.contains("流量限制状态同步中"));
    assert!(html.contains(r#"<aside class="notice" role="status">"#));
    assert!(
        !html.contains("<summary>个人用量</summary>")
            && !html.contains("<summary>联系管理员</summary>")
    );
    drop((state, writer));
    fs::remove_dir_all(dir).unwrap();
}

async fn get(state: &AppState, token: String, kind: &str) -> Response {
    let state = State(state.clone());
    match kind {
        "mobile" => {
            subscription(
                state,
                AxumPath(token),
                Query(HashMap::new()),
                Method::GET,
                HeaderMap::new(),
            )
            .await
        }
        "sbc" => {
            subscription(
                state,
                AxumPath(token),
                Query(HashMap::from([("format".into(), "sbc".into())])),
                Method::GET,
                HeaderMap::new(),
            )
            .await
        }
        "page" => subscription_page(state, AxumPath(token), HeaderMap::new()).await,
        "usage" => subscription_usage(state, AxumPath(token), Method::GET, HeaderMap::new()).await,
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn subscriber_usage_follows_selectable_nodes_consistently() {
    let (mut state, mut writer, dir) = fixture();
    let settings = Arc::make_mut(&mut state.settings);
    let main = settings.nodes.get_mut("main").unwrap();
    main.name = "lax-a".into();
    main.note = Some("Main note".into());
    let mut edge = main.clone();
    edge.note = Some("Edge note".into());
    settings.portal.contact = Some("Admin <private>".into());
    edge.name = "lax-b".into();
    edge.host = "edge.example.com".into();
    edge.ip = "198.51.100.2".into();
    settings.nodes.insert("lax-b".into(), edge);
    writer.ensure_all_nodes_secrets(settings).unwrap();
    // Active manual protection override ensures non-portal banner suppression checks are non-vacuous.
    writer
        .set_node_quota_override(
            &crate::reconcile::current_cycle(settings, Utc::now()).unwrap(),
            crate::quota::OverrideMode::Protect,
        )
        .unwrap();

    for (username, includes_portal) in [("alice", true), ("bob", false)] {
        let account = writer
            .create_account(username, &[Protocol::Trojan])
            .unwrap();
        let token = account.subscription_token.expose_secret().clone();
        let mut allowed_nodes = vec!["lax-b".into()];
        if includes_portal {
            allowed_nodes.push("main".into());
        }
        writer
            .set_account_node_policy(
                username,
                &crate::store::AccountNodePolicy {
                    mode: sbm_model::NodeSelectionMode::Manual,
                    allowed_nodes,
                    preferred_node: None,
                },
            )
            .unwrap();

        let page = portal_html(&state, &token).await;
        let nodes = page
            .split_once(r#"<details id="nodes">"#)
            .unwrap()
            .1
            .split_once("</details>")
            .unwrap()
            .0;
        assert!(nodes.contains("lax-b") && nodes.contains("Edge note"));
        assert!(!nodes.to_lowercase().contains("trojan"));
        assert_eq!(nodes.contains("Main note"), includes_portal);
        assert_eq!(page.contains("先选节点、再选线路"), includes_portal);
        assert!(page.contains("Admin &#60;private&#62;") && page.contains("联系管理员"));
        if includes_portal {
            assert!(nodes.contains("lax-a</strong><small>默认"));
            assert!(nodes.find("lax-b").unwrap() < nodes.find("lax-a").unwrap());
            Arc::make_mut(&mut state.settings)
                .nodes
                .get_mut("main")
                .unwrap()
                .name = " lax-b ".into();
            let duplicate = portal_html(&state, &token).await;
            assert!(duplicate.contains("lax-b (main)") && duplicate.contains("lax-b (lax-b)"));
            Arc::make_mut(&mut state.settings)
                .nodes
                .get_mut("main")
                .unwrap()
                .name = "lax-a".into();
            record_traffic(&state.settings, account.id, "main", 123);
            record_traffic(&state.settings, account.id, "lax-b", 456);
            record_traffic(&state.settings, account.id, "revoked-edge", 789);
            let html = portal_html(&state, &token).await;
            // All three page panels agree on selectable nodes {main, lax-b} = 579 B and exclude revoked-edge.
            assert!(html.contains("· 上传 579 B · 下载 0 B · 合计 579 B</title>"));
            assert!(html.contains("generation-123.example.org"));
            assert!(html.contains("generation-456.example.org"));
            assert!(!html.contains("generation-789.example.org"));
            assert!(html.contains("流量限制状态同步中"));
            check_generation(get(&state, token.clone(), "usage").await, "usage", 579).await;
        } else {
            assert_edge_only(&state, account.id, &token).await;
            // Pure-Edge must bypass telemetry completely: 404 on /usage & 200 on page even when
            // telemetry.db is corrupt or the sole telemetry reader permit is exhausted.
            let tpath = telemetry_db_path(&state.settings.database_path);
            let backup = fs::read(&tpath).unwrap();
            {
                let _exhausted = state.telemetry.permits.acquire().await.unwrap();
                assert_eq!(
                    get(&state, token.clone(), "usage").await.status(),
                    StatusCode::NOT_FOUND
                );
                assert_eq!(
                    get(&state, token.clone(), "page").await.status(),
                    StatusCode::OK
                );
            }
            state.telemetry.idle.lock().unwrap().clear();
            fs::write(&tpath, b"corrupt-sqlite").unwrap();
            assert_eq!(
                get(&state, token.clone(), "usage").await.status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                get(&state, token.clone(), "page").await.status(),
                StatusCode::OK
            );
            fs::write(&tpath, &backup).unwrap();
        }
        let response = get(&state, token.clone(), "mobile").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().contains_key("subscription-userinfo"),
            includes_portal
        );
        let etag = response.headers()[header::ETAG].clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let out = &body["outbounds"];
        assert_eq!(out[0]["tag"], "proxy");
        if includes_portal {
            assert_eq!(out[0]["outbounds"], json!(["lax-b", "lax-a"]));
            assert_eq!(out[0]["default"], "lax-a");
            assert_eq!(out[1]["outbounds"], json!(["lax-b · trojan"]));
            assert_eq!(out[2]["outbounds"], json!(["lax-a · trojan"]));
            assert_eq!(out[3]["tag"], "lax-b · trojan");
            assert_eq!(out[3]["server"], "198.51.100.2");
            assert_eq!(out[4]["tag"], "lax-a · trojan");
            assert_eq!(out[4]["server"], "198.51.100.1");
            assert_ne!(out[3]["password"], out[4]["password"]);

            let explicit = subscription(
                State(state.clone()),
                AxumPath(token.clone()),
                Query(HashMap::from([("format".into(), "mobile".into())])),
                Method::GET,
                HeaderMap::new(),
            )
            .await;
            assert_eq!(explicit.status(), StatusCode::OK);
            assert_eq!(explicit.headers()[header::ETAG], etag);
            assert!(explicit.headers().contains_key("subscription-userinfo"));
        } else {
            assert_eq!(out[0]["outbounds"], json!(["trojan"]));
            assert_eq!(out[1]["server"], "198.51.100.2");
        }

        let mut headers = HeaderMap::new();
        headers.insert(header::IF_NONE_MATCH, etag.clone());
        let cached = subscription(
            State(state.clone()),
            AxumPath(token.clone()),
            Query(HashMap::new()),
            Method::GET,
            headers,
        )
        .await;
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(cached.headers()[header::ETAG], etag);
        assert_eq!(
            cached.headers().contains_key("subscription-userinfo"),
            includes_portal
        );

        if includes_portal {
            Arc::make_mut(&mut state.settings)
                .nodes
                .get_mut("main")
                .unwrap()
                .name = "renamed".into();
            let renamed = get(&state, token.clone(), "mobile").await;
            assert_eq!(renamed.status(), StatusCode::OK);
            assert_ne!(renamed.headers()[header::ETAG], etag);
            writer
                .set_account_node_policy(
                    username,
                    &crate::store::AccountNodePolicy {
                        mode: sbm_model::NodeSelectionMode::Manual,
                        allowed_nodes: vec!["main".into()],
                        preferred_node: None,
                    },
                )
                .unwrap();
            for kind in ["mobile", "usage"] {
                check_generation(get(&state, token.clone(), kind).await, kind, 123).await;
            }
            let narrowed = portal_html(&state, &token).await;
            assert!(narrowed.contains("· 上传 123 B · 下载 0 B · 合计 123 B</title>"));
            assert!(narrowed.contains("generation-123.example.org"));
            assert!(narrowed.contains("renamed") && !narrowed.contains("Edge note"));
            assert!(narrowed.contains("建议在配置详情中开启自动更新。"));
            assert!(!narrowed.contains("generation-456.example.org"));
            Arc::make_mut(&mut state.settings)
                .nodes
                .get_mut("main")
                .unwrap()
                .name = "lax-a".into();
        }
    }

    // Auto preferring portal excludes non-effective lax-b rows from /usage, mobile, and Web page.
    {
        let account = writer
            .create_account("auto-portal", &[Protocol::Trojan])
            .unwrap();
        let token = account.subscription_token.expose_secret().clone();
        writer
            .set_account_node_policy(
                "auto-portal",
                &crate::store::AccountNodePolicy {
                    mode: sbm_model::NodeSelectionMode::Auto,
                    allowed_nodes: vec!["main".into(), "lax-b".into()],
                    preferred_node: Some("main".into()),
                },
            )
            .unwrap();
        record_traffic(&state.settings, account.id, "main", 123);
        record_traffic(&state.settings, account.id, "lax-b", 456);
        for kind in ["mobile", "usage"] {
            check_generation(get(&state, token.clone(), kind).await, kind, 123).await;
        }
        let html = portal_html(&state, &token).await;
        assert!(html.contains("· 上传 123 B · 下载 0 B · 合计 123 B</title>"));
        assert!(html.contains("generation-123.example.org"));
        assert!(!html.contains("generation-456.example.org"));
    }

    // Pinned with missing or invalid preferred_node fails closed with 404 across all endpoints.
    for (username, preferred) in [
        ("pinned-none", None),
        ("pinned-missing", Some("missing".into())),
    ] {
        let account = writer
            .create_account(username, &[Protocol::Trojan])
            .unwrap();
        let token = account.subscription_token.expose_secret().clone();
        writer
            .set_account_node_policy(
                username,
                &crate::store::AccountNodePolicy {
                    mode: sbm_model::NodeSelectionMode::Pinned,
                    allowed_nodes: vec!["main".into(), "lax-b".into()],
                    preferred_node: preferred,
                },
            )
            .unwrap();
        for kind in ["usage", "page", "mobile"] {
            assert_eq!(
                get(&state, token.clone(), kind).await.status(),
                StatusCode::NOT_FOUND,
                "{username} {kind}"
            );
        }
    }

    // Auto / Pinned selecting lax-b MUST preserve portal.host in direct exceptions (even when
    // portal.host == main.host) AND omit Subscription-Userinfo because portal is absent from mobile outbounds.
    let portal_host = state.settings.portal.host.clone();
    for (username, mode) in [
        ("auto-edge", sbm_model::NodeSelectionMode::Auto),
        ("pinned-edge", sbm_model::NodeSelectionMode::Pinned),
    ] {
        let account = writer
            .create_account(username, &[Protocol::Trojan])
            .unwrap();
        let token = account.subscription_token.expose_secret().clone();
        writer
            .set_account_node_policy(
                username,
                &crate::store::AccountNodePolicy {
                    mode,
                    allowed_nodes: vec!["main".into(), "lax-b".into()],
                    preferred_node: Some("lax-b".into()),
                },
            )
            .unwrap();
        assert_edge_only(&state, account.id, &token).await;
        let resp = get(&state, token, "mobile").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key("subscription-userinfo"));
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["outbounds"][0]["outbounds"], json!(["trojan"]));
        assert_eq!(body["outbounds"][1]["server"], "198.51.100.2");
        let text = serde_json::to_string(&body).unwrap();
        assert!(
            text.contains(&portal_host),
            "portal.host must stay in mobile direct exceptions for {username}"
        );
    }

    // Snell-only account where only lax-b enables snell_port emits only lax-b and omits Subscription-Userinfo.
    {
        let settings = Arc::make_mut(&mut state.settings);
        settings.nodes.get_mut("main").unwrap().snell_port = None;
        settings.nodes.get_mut("lax-b").unwrap().snell_port = Some(10443);
        let account = writer
            .create_account("snell-edge", &[Protocol::Snell])
            .unwrap();
        let token = account.subscription_token.expose_secret().clone();
        assert_edge_only(&state, account.id, &token).await;
        let resp = get(&state, token, "mobile").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key("subscription-userinfo"));
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["outbounds"][0]["outbounds"], json!(["snell"]));
        assert_eq!(body["outbounds"][1]["server"], "198.51.100.2");
    }

    // Portal with access=explicit and empty allowed_nodes grants only default-access edge lax-b.
    {
        let settings = Arc::make_mut(&mut state.settings);
        settings.nodes.get_mut("main").unwrap().access =
            Some(crate::config::NodeAccessMode::Explicit);
        settings.nodes.get_mut("lax-b").unwrap().access =
            Some(crate::config::NodeAccessMode::Default);
        let account = writer
            .create_account("default-edge-only", &[Protocol::Trojan])
            .unwrap();
        let token = account.subscription_token.expose_secret().clone();
        assert_edge_only(&state, account.id, &token).await;
        let resp = get(&state, token, "mobile").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key("subscription-userinfo"));
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["outbounds"][0]["outbounds"], json!(["trojan"]));
        assert_eq!(body["outbounds"][1]["server"], "198.51.100.2");
    }

    drop((state, writer));
    fs::remove_dir_all(dir).unwrap();
}

async fn check_generation(response: Response, kind: &str, upload: u64) {
    assert_eq!(response.status(), StatusCode::OK);
    if kind == "mobile" {
        assert_eq!(
            response.headers()["subscription-userinfo"],
            format!("upload={upload}; download=0")
        );
        return;
    }
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    if kind == "usage" {
        assert_eq!(
            serde_json::from_slice::<sbm_model::Usage>(&bytes)
                .unwrap()
                .upload_bytes,
            upload
        );
    } else {
        let page = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(page.contains(&format!("generation-{upload}.example.org")));
        assert!(page.contains(&format!(
            "· 上传 {upload} B · 下载 0 B · 合计 {upload} B</title>"
        )));
    }
}

#[tokio::test]
async fn replacement_committed_between_auth_and_credentials_never_tears_a_request() {
    let (state, writer, dir) = fixture();
    for kind in ["mobile", "page", "usage"] {
        let old = replace_account(&state.settings, 111);
        let settings = state.settings.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        before_credentials(&state, move || {
            tx.send(replace_account(&settings, 222)).unwrap();
        });
        check_generation(get(&state, old.clone(), kind).await, kind, 111).await;
        let new = rx.await.unwrap();
        assert_eq!(get(&state, old, kind).await.status(), StatusCode::NOT_FOUND);
        check_generation(get(&state, new, kind).await, kind, 222).await;
    }
    drop((writer, state));
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn portal_and_subscriptions_degrade_gracefully_across_missing_available_and_corrupt_telemetry()
 {
    let (state, mut writer, dir) = fixture();
    let acc = writer.create_account("alice", &[Protocol::Trojan]).unwrap();
    let token = acc.subscription_token.expose_secret().clone();
    let tpath = telemetry_db_path(&state.settings.database_path);
    assert!(!tpath.exists());

    // 1. Confirmed absent telemetry -> empty usage on /usage & mobile, empty state on portal page.
    let mobile_empty = get(&state, token.clone(), "mobile").await;
    assert_eq!(mobile_empty.status(), StatusCode::OK);
    let etag_empty = mobile_empty.headers()[header::ETAG].clone();
    assert_eq!(
        mobile_empty.headers()["subscription-userinfo"],
        "upload=0; download=0"
    );
    let usage_empty = get(&state, token.clone(), "usage").await;
    assert_eq!(usage_empty.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(usage_empty.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<sbm_model::Usage>(&bytes)
            .unwrap()
            .total_bytes,
        0
    );
    let page_empty = get(&state, token.clone(), "page").await;
    assert_eq!(page_empty.status(), StatusCode::OK);
    let html_empty = String::from_utf8(
        axum::body::to_bytes(page_empty.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html_empty.contains(r#"class="metrics-row""#));
    assert!(html_empty.contains("近 30 天流量趋势"));
    assert!(!html_empty.contains("热门访问域名"));

    // 2. Telemetry file appears lazily without restarting server -> immediately visible.
    let now = Utc::now();
    let day = local_date(now, &state.settings.traffic_stats.timezone).unwrap();
    let mut tw = TelemetryStore::open(&tpath).unwrap();
    tw.apply_usage_deltas(
        &[UsageRowDelta {
            node_id: "main".into(),
            account_id: acc.id,
            protocol: "trojan".into(),
            usage_date: day,
            upload_bytes: 333,
            download_bytes: 0,
        }],
        &now.to_rfc3339(),
    )
    .unwrap();
    tw.apply_domain_deltas(
        &[DomainRowDelta {
            node_id: "main".into(),
            account_id: acc.id,
            usage_date: day,
            domain: "healthy.example".into(),
            upload_bytes: 333,
            download_bytes: 0,
            connections: 2,
        }],
        &now.to_rfc3339(),
    )
    .unwrap();
    drop(tw);
    check_generation(get(&state, token.clone(), "usage").await, "usage", 333).await;
    let page_healthy = get(&state, token.clone(), "page").await;
    assert_eq!(page_healthy.status(), StatusCode::OK);
    let html_healthy = String::from_utf8(
        axum::body::to_bytes(page_healthy.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html_healthy.contains(r#"class="metrics-row""#));
    assert!(html_healthy.contains("近 30 天流量趋势"));
    assert!(html_healthy.contains("热门访问域名"));
    assert!(html_healthy.contains("healthy.example"));

    // 3. Exhaust sole telemetry permit, spawn a telemetry-dependent request (which MUST release
    //    the sole credential reader before waiting on telemetry), and verify /health/ & ?format=sbc
    //    still obtain the sole credential reader and succeed immediately!
    let exhausted = state.telemetry.permits.acquire().await.unwrap();
    let waiting_usage = tokio::spawn(get_owned(state.clone(), token.clone(), "usage"));
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(health(State(state.clone())).await.status(), StatusCode::OK);
    assert_eq!(
        get(&state, token.clone(), "sbc").await.status(),
        StatusCode::OK
    );
    drop(exhausted);
    assert_eq!(waiting_usage.await.unwrap().status(), StatusCode::OK);

    // 4. Corrupt telemetry.db (and clear cached handle) -> ?format=sbc 200, mobile 200 without
    //    header (same ETag), mobile If-None-Match -> 304 without header, portal 200 omitting
    //    usage/chart/domains, /usage 503 (never 404 or fabricated zero!).
    let valid_backup = fs::read(&tpath).unwrap();
    state.telemetry.idle.lock().unwrap().clear();
    fs::write(&tpath, b"not-a-valid-sqlite-file").unwrap();

    assert_eq!(
        get(&state, token.clone(), "sbc").await.status(),
        StatusCode::OK
    );
    let mobile_bad = get(&state, token.clone(), "mobile").await;
    assert_eq!(mobile_bad.status(), StatusCode::OK);
    assert_eq!(mobile_bad.headers()[header::ETAG], etag_empty);
    assert!(!mobile_bad.headers().contains_key("subscription-userinfo"));

    let mut inm_headers = HeaderMap::new();
    inm_headers.insert(header::IF_NONE_MATCH, etag_empty.clone());
    let mobile_304 = subscription(
        State(state.clone()),
        AxumPath(token.clone()),
        Query(HashMap::new()),
        Method::GET,
        inm_headers,
    )
    .await;
    assert_eq!(mobile_304.status(), StatusCode::NOT_MODIFIED);
    assert!(!mobile_304.headers().contains_key("subscription-userinfo"));

    let page_bad = get(&state, token.clone(), "page").await;
    assert_eq!(page_bad.status(), StatusCode::OK);
    let html = String::from_utf8(
        axum::body::to_bytes(page_bad.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!html.contains(r#"class="metrics-row""#));
    assert!(!html.contains("<summary>个人用量</summary>"));
    assert!(!html.contains("近 30 天流量趋势"));
    assert!(!html.contains("热门访问域名"));
    assert!(!html.contains("healthy.example"));

    assert_eq!(
        get(&state, token.clone(), "usage").await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // 5. Recovery from corrupt -> valid telemetry without restarting app or clearing pool manually.
    fs::write(&tpath, &valid_backup).unwrap();
    check_generation(get(&state, token.clone(), "usage").await, "usage", 333).await;

    drop((writer, state));
    fs::remove_dir_all(dir).unwrap();
}

async fn get_owned(state: AppState, token: String, kind: &'static str) -> Response {
    get(&state, token, kind).await
}

async fn profile_secret(state: &AppState, token: &str) -> Secret<String> {
    let response = subscription(
        State(state.clone()),
        AxumPath(token.to_owned()),
        Query(HashMap::from([("format".into(), "sbc".into())])),
        Method::GET,
        HeaderMap::new(),
    )
    .await;
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let profile: Envelope = serde_json::from_slice(&bytes).unwrap();
    profile.nodes[0]
        .protocols
        .trojan
        .as_ref()
        .unwrap()
        .password
        .clone()
}

#[tokio::test]
async fn rotation_between_account_and_credentials_preserves_profile_and_roster() {
    let (state, mut writer, dir) = fixture();
    let account = writer.create_account("alice", &[Protocol::Trojan]).unwrap();
    let token = account.subscription_token.expose_secret();
    let rotate = || {
        let path = state.settings.database_path.clone();
        before_credentials(&state, move || {
            Store::open(&path)
                .unwrap()
                .rotate_credentials("alice", None)
                .unwrap();
        });
    };
    let first = profile_secret(&state, token).await;
    rotate();
    assert_eq!(profile_secret(&state, token).await, first);
    let second = profile_secret(&state, token).await;
    assert_ne!(first, second);
    rotate();
    let roster = || {
        state.readers.read(|store| {
            store.build_server_roster("main", crate::config::NodeAccessMode::Default, false)
        })
    };
    assert_eq!(roster().await.unwrap().trojan[0].secret, second);
    let third = roster().await.unwrap().trojan[0].secret.clone();
    assert_ne!(second, third);
    assert_eq!(profile_secret(&state, token).await, third);
    drop((writer, state));
    fs::remove_dir_all(dir).unwrap();
}
