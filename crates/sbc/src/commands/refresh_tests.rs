//! Loopback-only subscriptions. No service manager, real client state or external requests.
use sbc_core::paths::Layout;
use sbc_core::storage::{
    ActiveTunState, AuthMode, CaptureMode, ClientConfig, ClientState, ClientStorage,
    CredentialsStore, SelectionFallback,
};
use sbm_config::default_rule_sets;
use sbm_crypto::{encode_key_b64, public_key_from_seed, sha256_hex, sign_manifest_b64};
use sbm_model::{
    ArtifactKind, ClientManifest, ENVELOPE_VERSION, MANIFEST_VERSION, ManifestArtifact, Protocol,
    Secret,
};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::{perform_refresh_locked, perform_upgrade_with_keys};

const SEED: [u8; 32] = [0x43; 32];

async fn serve(
    rules: Vec<u8>,
    etag: &'static str,
    include_edge: bool,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let link = format!(
        "http://{}/sub/Gs7Ne0JyRFlItsrdAAky8w",
        listener.local_addr().unwrap()
    );
    let manifest = serde_json::to_vec(&ClientManifest {
        version: MANIFEST_VERSION,
        build_id: etag.into(),
        sbc_version: "0.3.1".into(),
        sing_box_version: "1.14.3".into(),
        minimum_sing_box_version: "1.14.0".into(),
        artifacts: default_rule_sets()
            .into_iter()
            .map(|rs| ManifestArtifact {
                kind: ArtifactKind::RuleSet,
                platform: None,
                tag: Some(rs.tag),
                path: rs.path,
                size: rules.len() as u64,
                sha256: sha256_hex(&rules),
            })
            .collect(),
    })
    .unwrap();
    let signature = sign_manifest_b64(&encode_key_b64(&SEED), &manifest).unwrap();
    let node = |id| {
        json!({
            "id": id, "name": id, "host": "example.invalid", "ip": "192.0.2.12",
            "tls": {"enabled": false}, "protocols": {"trojan": {"port": 8443, "password": "fixture"}}
        })
    };
    let mut nodes = vec![node("main")];
    if include_edge {
        nodes.push(node("edge"));
    }
    let envelope = serde_json::to_vec(&json!({
        "version": ENVELOPE_VERSION,
        "account": {"username":"fixture"},
        "release": {"build_id":etag, "manifest_sha256":sha256_hex(&manifest),
            "sbc_version":"0.3.1","minimum_sbc_version":"0.3.0",
            "sing_box_version":"1.14.3","minimum_sing_box_version":"1.14.0"},
        "routing": {"default_route":"china-direct","default_protocol":"trojan",
            "default_node":"main", "rule_sets":[]},
        "nodes":nodes,
    }))
    .unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let mut n = 0;
            while n < buf.len() && !buf[..n].ends_with(b"\r\n\r\n") {
                let len = stream.read(&mut buf[n..]).await.unwrap();
                if len == 0 {
                    break;
                }
                n += len;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap();
            let (status, body): (&str, &[u8]) = if path.ends_with("?format=sbc") {
                if req
                    .to_ascii_lowercase()
                    .contains(&format!("if-none-match: \"{etag}\""))
                {
                    ("304 Not Modified", &[])
                } else {
                    ("200 OK", &envelope)
                }
            } else if path.ends_with("/manifest.json") {
                ("200 OK", &manifest)
            } else if path.ends_with("/manifest.json.sig") {
                ("200 OK", signature.as_bytes())
            } else if path.ends_with(".srs") {
                ("200 OK", &rules)
            } else {
                ("404 Not Found", &[])
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nETag: \"{etag}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        }
    });
    (link, server)
}

#[tokio::test]
async fn signed_refresh_validates_before_commit_repairs_snapshots_and_reconciles_revocation() {
    let binary = std::env::var_os("SBM_TEST_SING_BOX")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.cache/sing-box-manager/bin/sing-box")
        });
    if !binary.is_file() {
        assert!(std::env::var("SBM_REQUIRE_SING_BOX").as_deref() != Ok("1"));
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "sbc-refresh-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let storage = ClientStorage::new(Layout::in_dir(&dir));
    let layout = storage.layout();
    fs::create_dir_all(layout.bin_dir()).unwrap();
    fs::copy(&binary, layout.sing_box_binary()).unwrap();
    let src = dir.join("fixture.json");
    let srs = dir.join("fixture.srs");
    fs::write(
        &src,
        r#"{"version":3,"rules":[{"domain":["fixture.invalid"]}]}"#,
    )
    .unwrap();
    assert!(
        Command::new(binary)
            .args(["rule-set", "compile", "--output"])
            .arg(&srs)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let good = fs::read(srs).unwrap();
    let (link, portal) = serve(good.clone(), "first", true).await;
    let key = encode_key_b64(&public_key_from_seed(&SEED));
    let keys = [key.as_str()];
    let refresh = || perform_refresh_locked(&storage, None, &keys);
    let creds = CredentialsStore {
        subscription_link: Secret::from(link),
        local_proxy_auth: None,
        clash_api_port: 19091,
        clash_api_secret: Secret::from("fixture"),
        tun_api_secret: Secret::from("tun"),
    };
    storage.save_credentials(&creds).unwrap();
    let mut cfg = ClientConfig {
        auth_mode: AuthMode::Off,
        capture_mode: CaptureMode::Off,
        ..Default::default()
    };
    storage.save_config(&cfg).unwrap();
    storage.save_state(&ClientState::default()).unwrap();
    let original_creds = fs::read(layout.credentials_file()).unwrap();
    let legacy = layout.data.join(&default_rule_sets()[0].path);
    fs::create_dir_all(layout.rules_dir()).unwrap();
    fs::write(&legacy, &good).unwrap();
    let summary = refresh().await.unwrap();
    assert_eq!(fs::read(&legacy).unwrap(), good);
    assert_eq!(fs::read(layout.credentials_file()).unwrap(), original_creds);
    fs::remove_file(legacy).unwrap();
    // Seven logical rules share one content object in this fixture.
    assert_eq!(summary.updated_rules, 1);
    assert_eq!(
        storage.load_state().unwrap().rule_digests.len(),
        default_rule_sets().len()
    );
    assert!(!refresh().await.unwrap().updated);

    // Never accept a 304 for missing or corrupted local bytes.
    let snapshot = layout
        .rules_dir()
        .join(format!("{}.srs", sha256_hex(&good)));
    fs::remove_file(&snapshot).unwrap();
    assert_eq!(refresh().await.unwrap().updated_rules, 1);
    fs::write(&snapshot, b"corrupt").unwrap();
    assert_eq!(refresh().await.unwrap().updated_rules, 1);
    assert_eq!(fs::read(&snapshot).unwrap(), good);
    portal.abort();

    cfg.active_node = Some("edge".into());
    cfg.active_protocol = Some(Protocol::Trojan);
    cfg.capture_mode = CaptureMode::Tun;
    storage.save_config(&cfg).unwrap();
    let mut before = storage.load_state().unwrap();
    before.active_tun = Some(ActiveTunState {
        interface: "fixture".into(),
        api_port: 19091,
        source_hash: "original".into(),
        ipv6_policy: "fixture".into(),
        since: "fixture".into(),
        tun_update_available: false,
    });
    storage.save_state(&before).unwrap();
    let config_bytes = fs::read(layout.config_file()).unwrap();

    // Valid signature and matching SHA-256, but invalid .srs. sing-box check
    // must reject this before the ETag, preferences or live files are touched.
    let (link, portal) = serve(b"not an srs".to_vec(), "broken", false).await;
    let bad = sbc_core::trust::SubscriptionLink::parse(&link).unwrap();
    let err = perform_refresh_locked(&storage, Some(&bad), &keys)
        .await
        .unwrap_err();
    assert_eq!(fs::read(layout.credentials_file()).unwrap(), original_creds);
    assert!(err.contains("sing-box check failed"), "{err}");
    assert_eq!(storage.load_state().unwrap(), before);
    assert_eq!(storage.load_config().unwrap(), cfg);
    assert_eq!(fs::read(&snapshot).unwrap(), good);
    assert!(!layout.runtime_config().exists());
    portal.abort();

    let (link, portal) = serve(good.clone(), "second", false).await;
    let next = sbc_core::trust::SubscriptionLink::parse(&link).unwrap();
    let summary = perform_refresh_locked(&storage, Some(&next), &keys)
        .await
        .unwrap();
    assert_eq!(
        storage
            .load_credentials()
            .unwrap()
            .unwrap()
            .subscription_link
            .expose_secret(),
        &link
    );
    assert!(summary.tun_reapply_needed && summary.updated);
    let state = storage.load_state().unwrap();
    assert_eq!(state.etag.as_deref(), Some("\"second\""));
    assert!(state.active_tun.as_ref().unwrap().tun_update_available);
    assert_eq!(fs::read(layout.config_file()).unwrap(), config_bytes);
    assert_eq!(state.fallback(&cfg), Some(SelectionFallback::NodeRemoved));
    let lines = super::selection::line_status(&cfg, &state, None);
    assert_eq!(lines.saved_line.unwrap().node, "main");
    assert!(!layout.runtime_config().exists());
    let summary = refresh().await.unwrap();
    assert!(summary.tun_reapply_needed && !summary.updated);
    portal.abort();

    // A repeated 200 response (even with a different ETag) does not by itself
    // mean the core needs a restart. Restoring authorization never reselects edge.
    let (link, portal) = serve(good, "third", true).await;
    let next = sbc_core::trust::SubscriptionLink::parse(&link).unwrap();
    perform_refresh_locked(&storage, Some(&next), &keys)
        .await
        .unwrap();
    let state = storage.load_state().unwrap();
    assert_eq!(state.selection(&cfg), (None, None));
    let repeated = perform_refresh_locked(&storage, Some(&next), &keys)
        .await
        .unwrap();
    assert!(!repeated.updated);
    assert_eq!(repeated.updated_rules, 0);
    let (_, hot) = super::apply_line_change(&storage, Some("edge"), None)
        .await
        .unwrap();
    assert!(!hot);
    let cfg = storage.load_config().unwrap();
    assert_eq!(state.fallback(&cfg), None);
    assert_eq!(state.selection(&cfg).0, Some("edge"));
    portal.abort();
    fs::remove_dir_all(&dir).unwrap();
}

async fn serve_upgrade_portal(
    sbc_version: &'static str,
    sbc_bytes: Vec<u8>,
    rules: Vec<u8>,
    etag: &'static str,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let link = format!(
        "http://{}/sub/Gs7Ne0JyRFlItsrdAAky8w",
        listener.local_addr().unwrap()
    );
    let platform = sbc_core::paths::current_platform_tag();
    let sbc_path = format!("sbc/{platform}/sbc");
    let mut artifacts: Vec<ManifestArtifact> = default_rule_sets()
        .into_iter()
        .map(|rs| ManifestArtifact {
            kind: ArtifactKind::RuleSet,
            platform: None,
            tag: Some(rs.tag),
            path: rs.path,
            size: rules.len() as u64,
            sha256: sha256_hex(&rules),
        })
        .collect();
    artifacts.push(ManifestArtifact {
        kind: ArtifactKind::Sbc,
        platform: Some(platform.into()),
        tag: None,
        path: sbc_path.clone(),
        size: sbc_bytes.len() as u64,
        sha256: sha256_hex(&sbc_bytes),
    });
    let manifest = serde_json::to_vec(&ClientManifest {
        version: MANIFEST_VERSION,
        build_id: etag.into(),
        sbc_version: sbc_version.into(),
        sing_box_version: "1.14.3".into(),
        minimum_sing_box_version: "1.14.0".into(),
        artifacts,
    })
    .unwrap();
    let signature = sign_manifest_b64(&encode_key_b64(&SEED), &manifest).unwrap();
    let envelope = serde_json::to_vec(&json!({
        "version": ENVELOPE_VERSION,
        "account": {"username":"fixture"},
        "release": {"build_id":etag, "manifest_sha256":sha256_hex(&manifest),
            "sbc_version":sbc_version,"minimum_sbc_version":"0.3.0",
            "sing_box_version":"1.14.3","minimum_sing_box_version":"1.14.0"},
        "routing": {"default_route":"china-direct","default_protocol":"trojan",
            "default_node":"main", "rule_sets":[]},
        "nodes":[{
            "id": "main", "name": "main", "host": "example.invalid", "ip": "192.0.2.12",
            "tls": {"enabled": false}, "protocols": {"trojan": {"port": 8443, "password": "fixture"}}
        }],
    }))
    .unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let mut n = 0;
            while n < buf.len() && !buf[..n].ends_with(b"\r\n\r\n") {
                let len = stream.read(&mut buf[n..]).await.unwrap();
                if len == 0 {
                    break;
                }
                n += len;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap();
            let (status, body): (&str, &[u8]) = if path.ends_with("?format=sbc") {
                ("200 OK", &envelope)
            } else if path.ends_with("/manifest.json") {
                ("200 OK", &manifest)
            } else if path.ends_with("/manifest.json.sig") {
                ("200 OK", signature.as_bytes())
            } else if path.ends_with(&sbc_path) {
                ("200 OK", &sbc_bytes)
            } else if path.ends_with(".srs") {
                ("200 OK", &rules)
            } else {
                ("404 Not Found", &[])
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nETag: \"{etag}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        }
    });
    (link, server)
}

#[tokio::test]
#[cfg(unix)]
async fn upgrade_runs_post_upgrade_refresh_via_new_binary_and_tolerates_refresh_failure() {
    let dir = std::env::temp_dir().join(format!(
        "sbc-upgrade-refresh-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let storage = ClientStorage::new(Layout::in_dir(&dir));
    let layout = storage.layout();
    fs::create_dir_all(layout.bin_dir()).unwrap();
    fs::create_dir_all(layout.sbc_binary().parent().unwrap()).unwrap();
    fs::write(layout.sing_box_binary(), b"fake-sb").unwrap();
    fs::write(layout.sbc_binary(), b"old-sbc").unwrap();
    storage
        .save_config(&ClientConfig {
            auth_mode: AuthMode::Off,
            capture_mode: CaptureMode::Off,
            ..Default::default()
        })
        .unwrap();
    let key = encode_key_b64(&public_key_from_seed(&SEED));
    let keys = [key.as_str()];

    // 1. When sbc binary changes, invoke the newly installed binary with `refresh --json`.
    let ok_script = br#"#!/bin/sh
if [ "$1" != "refresh" ] || [ "$2" != "--json" ]; then
  echo "unexpected args: $*" >&2
  exit 2
fi
printf '{"schema_version":1,"updated":true,"updated_rules":2,"proxy_snapshot":"applied","tun_reapply_needed":true,"last_refresh_at":"2026-12-17T00:00:00Z"}\n'
"#
    .to_vec();
    let (link, portal) = serve_upgrade_portal("0.4.1", ok_script, b"r".to_vec(), "u1").await;
    storage
        .save_credentials(&CredentialsStore {
            subscription_link: Secret::from(link),
            local_proxy_auth: None,
            clash_api_port: 19091,
            clash_api_secret: Secret::from("fixture"),
            tun_api_secret: Secret::from("tun"),
        })
        .unwrap();
    storage
        .save_state(&ClientState {
            installed_sbc_version: Some("0.4.0".into()),
            installed_sing_box_version: Some("1.14.3".into()),
            ..Default::default()
        })
        .unwrap();

    let summary = perform_upgrade_with_keys(&storage, false, &keys)
        .await
        .unwrap();
    assert!(summary.upgraded);
    assert!(summary.sbc_updated);
    assert!(summary.refreshed);
    assert!(summary.refresh_updated);
    assert_eq!(summary.rules_updated, 2);
    assert_eq!(
        summary.proxy_snapshot,
        Some(sbc_core::supervisor::ProxySnapshot::Applied)
    );
    assert!(summary.tun_reapply_needed);
    assert!(summary.refresh_error.is_none());
    portal.abort();

    // 2. When post-upgrade refresh fails, binary upgrade still succeeds and redacts tokens.
    let fail_script = br#"#!/bin/sh
echo "failed fetching http://127.0.0.1/sub/Gs7Ne0JyRFlItsrdAAky8w" >&2
exit 1
"#
    .to_vec();
    let (link, portal) = serve_upgrade_portal("0.4.2", fail_script, b"r".to_vec(), "u2").await;
    storage
        .save_credentials(&CredentialsStore {
            subscription_link: Secret::from(link),
            local_proxy_auth: None,
            clash_api_port: 19091,
            clash_api_secret: Secret::from("fixture"),
            tun_api_secret: Secret::from("tun"),
        })
        .unwrap();
    let summary = perform_upgrade_with_keys(&storage, false, &keys)
        .await
        .unwrap();
    assert!(summary.upgraded);
    assert!(summary.sbc_updated);
    assert_eq!(summary.sbc_version, "0.4.2");
    assert!(!summary.refreshed);
    let err = summary.refresh_error.as_deref().unwrap();
    assert!(!err.contains("Gs7Ne0JyRFlItsrdAAky8w"), "{err}");
    assert!(err.contains("failed fetching"), "{err}");
    portal.abort();
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn upgrade_runs_in_process_refresh_when_binaries_are_current() {
    let binary = std::env::var_os("SBM_TEST_SING_BOX")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.cache/sing-box-manager/bin/sing-box")
        });
    if !binary.is_file() {
        assert!(std::env::var("SBM_REQUIRE_SING_BOX").as_deref() != Ok("1"));
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "sbc-upgrade-inproc-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let storage = ClientStorage::new(Layout::in_dir(&dir));
    let layout = storage.layout();
    fs::create_dir_all(layout.bin_dir()).unwrap();
    fs::create_dir_all(layout.sbc_binary().parent().unwrap()).unwrap();
    fs::copy(&binary, layout.sing_box_binary()).unwrap();
    fs::write(layout.sbc_binary(), b"current-sbc").unwrap();
    storage
        .save_config(&ClientConfig {
            auth_mode: AuthMode::Off,
            capture_mode: CaptureMode::Off,
            ..Default::default()
        })
        .unwrap();
    let src = dir.join("fixture.json");
    let srs = dir.join("fixture.srs");
    fs::write(
        &src,
        r#"{"version":3,"rules":[{"domain":["fixture.invalid"]}]}"#,
    )
    .unwrap();
    assert!(
        Command::new(&binary)
            .args(["rule-set", "compile", "--output"])
            .arg(&srs)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let good = fs::read(&srs).unwrap();
    let (link, portal) = serve_upgrade_portal("0.4.2", b"unused".to_vec(), good, "u3").await;
    storage
        .save_credentials(&CredentialsStore {
            subscription_link: Secret::from(link),
            local_proxy_auth: None,
            clash_api_port: 19091,
            clash_api_secret: Secret::from("fixture"),
            tun_api_secret: Secret::from("tun"),
        })
        .unwrap();
    storage
        .save_state(&ClientState {
            installed_sbc_version: Some("0.4.2".into()),
            installed_sing_box_version: Some("1.14.3".into()),
            ..Default::default()
        })
        .unwrap();
    let key = encode_key_b64(&public_key_from_seed(&SEED));
    let keys = [key.as_str()];
    let summary = perform_upgrade_with_keys(&storage, false, &keys)
        .await
        .unwrap();
    assert!(!summary.upgraded);
    assert!(!summary.sbc_updated);
    assert!(summary.refreshed);
    assert!(summary.refresh_updated);
    assert!(summary.refresh_error.is_none());
    let state = storage.load_state().unwrap();
    assert_eq!(state.etag.as_deref(), Some("\"u3\""));
    assert!(state.envelope.is_some());
    assert_eq!(state.rule_digests.len(), default_rule_sets().len());
    portal.abort();
    fs::remove_dir_all(&dir).unwrap();
}
