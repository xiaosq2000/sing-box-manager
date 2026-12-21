use super::*;
use crate::store::{TrafficBatch, UsageDelta};
use std::time::Duration;

fn fixture() -> (AppState, Store, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "sbm-readers-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap()
    ));
    let mut settings = ServerSettings::load_from_yaml_str(
        r#"
sing_box_version: 1.14.3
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
        readers: ReadOnlyStorePool::open(&settings.database_path, 1).unwrap(),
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
    ));
    ready.await.unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    let (health_response, usage) = tokio::join!(
        health(State(state.clone())),
        subscription_usage(State(state.clone()), AxumPath(token.clone()))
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
        subscription_usage(State(state.clone()), AxumPath(token))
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
    let now = Utc::now();
    writer
        .apply_traffic_batch(&TrafficBatch {
            node_id: "main".into(),
            record_domains: true,
            recorded_at: now.to_rfc3339(),
            deltas: vec![UsageDelta {
                node_id: "main".into(),
                account_id: account.id,
                protocol: "trojan".into(),
                usage_date: local_date(now, &settings.traffic_stats.timezone).unwrap(),
                domain: Some(format!("generation-{upload}.example.org")),
                upload_bytes: upload,
                download_bytes: 0,
                connections: 1,
            }],
            ..Default::default()
        })
        .unwrap();
    account.subscription_token.expose_secret().clone()
}

async fn get(state: &AppState, token: String, kind: &str) -> Response {
    let state = State(state.clone());
    match kind {
        "mobile" => {
            subscription(
                state,
                AxumPath(token),
                Query(HashMap::new()),
                HeaderMap::new(),
            )
            .await
        }
        "page" => subscription_page(state, AxumPath(token), HeaderMap::new()).await,
        "usage" => subscription_usage(state, AxumPath(token)).await,
        _ => unreachable!(),
    }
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

async fn profile_secret(state: &AppState, token: &str) -> Secret<String> {
    let response = subscription(
        State(state.clone()),
        AxumPath(token.to_owned()),
        Query(HashMap::from([("format".into(), "sbc".into())])),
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
        state
            .readers
            .read(|store| store.build_server_roster("main", false))
    };
    assert_eq!(roster().await.unwrap().trojan[0].secret, second);
    let third = roster().await.unwrap().trojan[0].secret.clone();
    assert_ne!(second, third);
    assert_eq!(profile_secret(&state, token).await, third);
    drop((writer, state));
    fs::remove_dir_all(dir).unwrap();
}
