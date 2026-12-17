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
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::{perform_refresh_locked, perform_upgrade_locked};

const SEED: [u8; 32] = [0x43; 32];

fn fixture_envelope(floor: &str, include_edge: bool) -> sbm_model::Envelope {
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
    serde_json::from_value(json!({
        "version": ENVELOPE_VERSION,
        "account": {"username":"fixture"},
        "release": {"build_id":"independent", "manifest_sha256":"0".repeat(64),
            "sbc_version":"0.3.1","minimum_sbc_version":floor,
            "sing_box_version":"1.14.3","minimum_sing_box_version":"1.14.0"},
        "routing": {"default_route":"china-direct","default_protocol":"trojan",
            "default_node":"main", "rule_sets":[{"tag":"ignored","path":"rules/../ignored","url":"https://example.invalid/ignored"}]},
        "nodes":nodes,
    }))
    .unwrap()
}

fn fixture_credentials(link: String) -> CredentialsStore {
    CredentialsStore {
        subscription_link: Secret::from(link),
        local_proxy_auth: None,
        clash_api_port: 19091,
        clash_api_secret: Secret::from("fixture"),
        tun_api_secret: Secret::from("tun"),
    }
}

async fn serve(
    rules: Vec<u8>,
    etag: &'static str,
    include_edge: bool,
) -> (String, tokio::task::JoinHandle<()>, Arc<AtomicUsize>) {
    serve_with_archive(rules, etag, include_edge, None).await
}

async fn serve_with_archive(
    rules: Vec<u8>,
    etag: &'static str,
    include_edge: bool,
    archive: Option<Vec<u8>>,
) -> (String, tokio::task::JoinHandle<()>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let link = format!(
        "http://{}/sub/Gs7Ne0JyRFlItsrdAAky8w",
        listener.local_addr().unwrap()
    );
    let mut manifest = ClientManifest {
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
            .chain(archive.as_ref().map(|bytes| ManifestArtifact {
                kind: ArtifactKind::SingBox,
                platform: Some(sbc_core::paths::current_platform_tag().into()),
                tag: None,
                path: "sing-box/fixture.tar.gz".into(),
                size: bytes.len() as u64,
                sha256: sha256_hex(bytes),
            }))
            .collect(),
    };
    if etag == "missing-role" {
        manifest.artifacts.pop();
    }
    if etag == "rollback-core" {
        manifest.sing_box_version = "1.14.2".into();
    }
    let sbc_bytes = b"fixture sbc";
    manifest.artifacts.push(ManifestArtifact {
        kind: ArtifactKind::Sbc,
        platform: Some(sbc_core::paths::current_platform_tag().into()),
        tag: None,
        path: "sbc/test/sbc".into(),
        size: sbc_bytes.len() as u64,
        sha256: sha256_hex(sbc_bytes),
    });
    let signature = sign_manifest_b64(
        &encode_key_b64(&SEED),
        &serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    if etag == "wrong-signature" {
        manifest.build_id = "another".into();
    }
    let manifest = serde_json::to_vec(&manifest).unwrap();
    let floor = if etag == "raised-floor" {
        "99.0.0"
    } else {
        "0.3.0"
    };
    let envelope = serde_json::to_vec(&fixture_envelope(floor, include_edge)).unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let envelope_requests = Arc::clone(&requests);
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
                envelope_requests.fetch_add(1, Ordering::Relaxed);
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
            } else if path.ends_with("/usage") {
                ("503 Service Unavailable", &[])
            } else if path.ends_with("/sbc/test/sbc") {
                ("200 OK", sbc_bytes)
            } else if path.ends_with("/fixture.tar.gz") {
                ("200 OK", archive.as_ref().unwrap())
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
    (link, server, requests)
}

#[cfg(unix)]
#[tokio::test]
async fn same_version_upgrade_checks_before_migration_and_repairs_libraries_without_losing_tun() {
    use flate2::{Compression, write::GzEncoder};
    use sbc_core::paths::write_file_atomic;
    use std::os::unix::fs::MetadataExt;

    fn pack(script: &[u8]) -> Vec<u8> {
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (name, data) in [("sing-box", script), ("libcronet.so", b"companion")] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(&mut header, name, data).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    let root = std::env::temp_dir().join(format!("sbc-signed-migration-{}", std::process::id()));
    let layout = Layout::in_dir(&root);
    let storage = ClientStorage::new(layout.clone());
    let cfg = ClientConfig {
        listen_port: 18945,
        auth_mode: AuthMode::Off,
        capture_mode: CaptureMode::Tun,
        active_node: Some("edge".into()),
        selection_revision: 27,
        ..Default::default()
    };
    storage.save_config(&cfg).unwrap();
    let key = encode_key_b64(&public_key_from_seed(&SEED));
    let keys = [key.as_str()];
    let upgrade = || super::perform_upgrade_locked(&storage, false, &keys);
    write_file_atomic(&layout.sbc_binary(), b"fixture sbc", 0o755).unwrap();
    let legacy = b"#!/bin/sh\nexit 0\n";
    write_file_atomic(&layout.legacy_sing_box_binary(), legacy, 0o755).unwrap();
    let (link, portal, requests) = serve_with_archive(
        b"rules".to_vec(),
        "old",
        false,
        Some(pack(b"#!/bin/sh\nexit 1\n")),
    )
    .await;
    let mut creds = fixture_credentials(link);
    storage.save_credentials(&creds).unwrap();
    storage
        .save_state(&ClientState {
            installed_sbc_version: Some("0.3.1".into()),
            installed_sing_box_version: Some("1.14.3".into()),
            ..Default::default()
        })
        .unwrap();
    perform_refresh_locked(&storage, None, &keys).await.unwrap();
    assert_eq!(requests.swap(0, Ordering::Relaxed), 1);
    let mut before = storage.load_state().unwrap();
    before.active_tun = Some(ActiveTunState {
        interface: "fixture".into(),
        api_port: 19091,
        source_hash: "old".into(),
        ipv6_policy: "fixture".into(),
        since: "fixture".into(),
        tun_update_available: false,
    });
    storage.save_state(&before).unwrap();
    assert!(upgrade().await.unwrap_err().contains("check failed"));
    assert_eq!(storage.load_state().unwrap(), before);
    assert_eq!(requests.load(Ordering::Relaxed), 0);
    assert!(!layout.store_dir().exists());
    assert_eq!(fs::read(layout.legacy_sing_box_binary()).unwrap(), legacy);
    portal.abort();

    let script = br#"#!/bin/sh
test "$1" = check && test -f "$5" && test -f "${0%/*}/libcronet.so"
"#;
    let archive = pack(script);
    let hash = sha256_hex(&archive);
    let (link, portal, requests) =
        serve_with_archive(b"rules".to_vec(), "new", false, Some(archive)).await;
    creds.subscription_link = Secret::from(link);
    storage.save_credentials(&creds).unwrap();
    let summary = upgrade().await.unwrap();
    assert!(summary.sing_box_updated && summary.tun_reapply_needed);
    let after = storage.load_state().unwrap();
    assert_eq!(after.active_core.as_ref().unwrap().archive_sha256, hash);
    assert_eq!(after.fallback(&cfg), Some(SelectionFallback::NodeRemoved));
    assert_eq!(after.active_tun.as_ref().unwrap().source_hash, "old");
    assert_eq!(storage.load_config().unwrap(), cfg);
    assert_eq!(storage.load_credentials().unwrap(), Some(creds.clone()));
    let binary = storage.resolve_active_core_binary(&after).unwrap();
    let inode = fs::metadata(&binary).unwrap().ino();
    let repeated = upgrade().await.unwrap();
    assert!(!repeated.upgraded && repeated.tun_reapply_needed);
    assert_eq!(fs::metadata(&binary).unwrap().ino(), inode);

    assert_eq!(requests.load(Ordering::Relaxed), 0);

    // Once selected, refresh and validation cannot silently use the legacy binary.
    fs::write(layout.legacy_sing_box_binary(), b"not executable").unwrap();
    perform_refresh_locked(&storage, None, &keys).await.unwrap();
    let library = binary.with_file_name("libcronet.so");
    fs::write(&library, b"corrupt").unwrap();
    assert!(perform_refresh_locked(&storage, None, &keys).await.is_err());
    assert!(upgrade().await.unwrap().sing_box_updated);
    assert_eq!(fs::read(&library).unwrap(), b"companion");
    assert_eq!(storage.load_state().unwrap().active_core, after.active_core);
    fs::remove_file(&binary).unwrap();
    assert!(upgrade().await.unwrap().sing_box_updated);
    storage.resolve_active_core_binary(&after).unwrap();
    portal.abort();

    // A rolled-back portal cannot replace an intact core or repair a damaged
    // one. Repairing only sbc must not dirty a matching privileged snapshot.
    let (link, portal, requests) = serve_with_archive(
        b"rules".to_vec(),
        "rollback-core",
        false,
        Some(pack(legacy)),
    )
    .await;
    creds.subscription_link = Secret::from(link);
    storage.save_credentials(&creds).unwrap();
    let mut applied = storage.load_state().unwrap();
    applied.active_tun.as_mut().unwrap().tun_update_available = false;
    storage.save_state(&applied).unwrap();
    fs::remove_file(layout.sbc_binary()).unwrap();
    let summary = upgrade().await.unwrap();
    assert!(summary.sbc_updated && !summary.sing_box_updated && !summary.tun_reapply_needed);
    assert_eq!(summary.sing_box_version, "1.14.3");
    assert_eq!(storage.load_state().unwrap().active_core, after.active_core);
    fs::write(&library, b"corrupt").unwrap();
    assert!(upgrade().await.unwrap_err().contains("refusing downgrade"));
    assert_eq!(requests.load(Ordering::Relaxed), 0);
    fs::write(&library, b"companion").unwrap();
    portal.abort();

    // A different signed archive at equal version cannot authorize even a repair.
    let (link, portal, _) =
        serve_with_archive(b"rules".to_vec(), "other", false, Some(pack(legacy))).await;
    creds.subscription_link = Secret::from(link);
    storage.save_credentials(&creds).unwrap();
    let pinned = storage.load_state().unwrap();
    for damaged in [false, true] {
        if damaged {
            fs::write(&binary, b"damaged").unwrap();
        }
        let bytes = fs::read(&binary).unwrap();
        assert!(
            upgrade()
                .await
                .unwrap_err()
                .contains("different archive digest")
        );
        assert_eq!(storage.load_state().unwrap(), pinned);
        assert_eq!(fs::read(&binary).unwrap(), bytes);
    }
    portal.abort();
    fs::remove_dir_all(root).unwrap();
}

fn real_rule_fixture() -> Option<(PathBuf, ClientStorage, Vec<u8>)> {
    let binary = std::env::var_os("SBM_TEST_SING_BOX")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.cache/sing-box-manager/bin/sing-box")
        });
    if !binary.is_file() {
        assert!(std::env::var("SBM_REQUIRE_SING_BOX").as_deref() != Ok("1"));
        return None;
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
    fs::copy(&binary, layout.legacy_sing_box_binary()).unwrap();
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
    Some((dir, storage, fs::read(srs).unwrap()))
}

#[tokio::test]
async fn upgrade_heals_cached_bindings_without_requesting_the_raised_floor_subscription() {
    let Some((dir, storage, good)) = real_rule_fixture() else {
        return;
    };
    let layout = storage.layout();
    let digest = sha256_hex(&good);
    fs::create_dir_all(layout.rules_dir()).unwrap();
    fs::write(layout.rules_dir().join(format!("{digest}.srs")), &good).unwrap();
    fs::create_dir_all(layout.cli_dir()).unwrap();
    fs::write(layout.sbc_binary(), b"old sbc").unwrap();
    let (link, portal, requests) = serve(good, "raised-floor", false).await;
    let key = encode_key_b64(&public_key_from_seed(&SEED));
    let keys = [key.as_str()];
    storage
        .save_credentials(&fixture_credentials(link.clone()))
        .unwrap();
    storage
        .save_config(&ClientConfig {
            auth_mode: AuthMode::Off,
            capture_mode: CaptureMode::Off,
            ..Default::default()
        })
        .unwrap();
    let mut env = fixture_envelope("0.3.0", false);
    env.routing.rule_sets = default_rule_sets();
    let mut state = ClientState {
        envelope: Some(env),
        link_id: Some(sha256_hex(link.as_bytes())),
        installed_sbc_version: Some("0.3.0".into()),
        installed_sing_box_version: Some("1.14.4".into()),
        ..Default::default()
    };
    // All seven signed roles share one already published content object.
    state
        .rule_role_digests
        .insert(sbm_config::GFWLIST_TAG.into(), digest.clone());
    storage.save_state(&state).unwrap();
    let err = perform_refresh_locked(&storage, None, &keys)
        .await
        .unwrap_err();
    assert!(err.contains("99.0.0"), "{err}");
    assert_eq!(requests.swap(0, Ordering::Relaxed), 1);
    assert_eq!(storage.load_state().unwrap(), state);

    let upgrade = || perform_upgrade_locked(&storage, false, &keys);
    let result = upgrade().await.unwrap();
    assert!(result.sbc_updated);
    assert_eq!(result.rules_updated, 0);
    let mut healed = storage.load_state().unwrap();
    let expected = sbm_config::REQUIRED_CLIENT_RULE_TAGS
        .map(|tag| (tag.into(), digest.clone()))
        .into();
    assert_eq!(healed.rule_role_digests, expected);
    assert_eq!(healed.envelope, state.envelope);

    // An incomplete v0.4 leaf map must also be repaired, even without a binary change.
    healed.rule_role_digests.clear();
    let first = default_rule_sets().remove(0);
    healed.rule_digests.insert(
        sbm_config::rule_snapshot_leaf(&first.path).unwrap().into(),
        digest,
    );
    storage.save_state(&healed).unwrap();
    let result = upgrade().await.unwrap();
    assert!(result.upgraded && !result.sbc_updated);
    assert_eq!(result.rules_updated, 0);
    assert_eq!(storage.load_state().unwrap().rule_role_digests, expected);
    assert!(!upgrade().await.unwrap().upgraded);

    // A software-only check has no subscription bindings to compare.
    healed.envelope = None;
    storage.save_state(&healed).unwrap();
    assert!(!upgrade().await.unwrap().upgraded);
    assert_eq!(requests.load(Ordering::Relaxed), 0);
    portal.abort();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn signed_refresh_validates_before_commit_repairs_snapshots_and_reconciles_revocation() {
    let Some((dir, storage, good)) = real_rule_fixture() else {
        return;
    };
    let layout = storage.layout();
    let (link, portal, _) = serve(good.clone(), "first", true).await;
    let key = encode_key_b64(&public_key_from_seed(&SEED));
    let keys = [key.as_str()];
    let refresh = || perform_refresh_locked(&storage, None, &keys);
    let creds = fixture_credentials(link);
    storage.save_credentials(&creds).unwrap();
    let mut cfg = ClientConfig {
        auth_mode: AuthMode::Off,
        capture_mode: CaptureMode::Off,
        ..Default::default()
    };
    storage.save_config(&cfg).unwrap();
    storage
        .save_state(&ClientState {
            installed_sing_box_version: Some("1.14.3".into()),
            ..Default::default()
        })
        .unwrap();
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
        storage.load_state().unwrap().rule_role_digests.len(),
        default_rule_sets().len()
    );
    assert!(!refresh().await.unwrap().updated);

    // A valid 304 and intact cached files still require comparing the role bindings.
    let mut prior = storage.load_state().unwrap();
    let old_digest = sha256_hex(b"previous");
    fs::write(
        layout.rules_dir().join(format!("{old_digest}.srs")),
        b"previous",
    )
    .unwrap();
    prior
        .rule_role_digests
        .insert(sbm_config::GFWLIST_TAG.into(), old_digest);
    assert!(storage.snapshots_intact(&prior));
    storage.save_state(&prior).unwrap();
    let rebound = refresh().await.unwrap();
    assert!(rebound.updated);
    assert_eq!(rebound.updated_rules, 0);
    assert_eq!(
        storage.load_state().unwrap().rule_role_digests[sbm_config::GFWLIST_TAG],
        sha256_hex(&good)
    );

    // Subscription 304 does not mask missing or corrupt rules.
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
    before.usage = Some(serde_json::from_value(json!({
        "version": ENVELOPE_VERSION, "cycle_start":"start", "cycle_end":"end",
        "timezone":"UTC", "upload_bytes":1, "download_bytes":2, "total_bytes":3, "updated_at":"old"
    })).unwrap());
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

    for (case, message) in [
        ("wrong-signature", "not signed"),
        ("missing-role", "required rule"),
        ("raised-floor", "sbc upgrade"),
    ] {
        let (link, portal, _) = serve(good.clone(), case, false).await;
        let mixed = sbc_core::trust::SubscriptionLink::parse(&link).unwrap();
        let err = perform_refresh_locked(&storage, Some(&mixed), &keys)
            .await
            .unwrap_err();
        assert!(err.contains(message), "{case}: {err}");
        assert_eq!(storage.load_state().unwrap(), before);
        assert_eq!(fs::read(layout.credentials_file()).unwrap(), original_creds);
        portal.abort();
    }

    // Valid signature and matching SHA-256, but invalid .srs. sing-box check
    // must reject this before the ETag, preferences or live files are touched.
    let (link, portal, _) = serve(b"not an srs".to_vec(), "broken", false).await;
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

    let (link, portal, _) = serve(good.clone(), "second", false).await;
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
    assert!(state.usage.is_none());
    assert_eq!(state.link_id, Some(next.link_id()));
    assert!(
        !fs::read_to_string(layout.state_file())
            .unwrap()
            .contains("Gs7Ne0JyRFlItsrdAAky8w")
    );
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
    let (link, portal, _) = serve(good, "third", true).await;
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

    // The signed portal rolls back both versions. A check is not an install.
    let mut state = storage.load_state().unwrap();
    fs::create_dir_all(layout.cli_dir()).unwrap();
    fs::write(layout.sbc_binary(), b"newer sbc").unwrap();
    state.installed_sbc_version = Some("0.5.0".into());
    state.installed_sbc_sha256 = Some(sha256_hex(b"newer sbc"));
    state.installed_sing_box_version = Some("1.14.4".into());
    storage.save_state(&state).unwrap();
    let upgrade = || perform_upgrade_locked(&storage, false, &keys);
    let skipped = upgrade().await.unwrap();
    assert!(!skipped.upgraded);
    assert_eq!(
        (
            skipped.sbc_version.as_str(),
            skipped.sing_box_version.as_str()
        ),
        ("0.5.0", "1.14.4")
    );
    assert_eq!(fs::read(layout.sbc_binary()).unwrap(), b"newer sbc");

    state.installed_sbc_version = Some("0.3.1".into());
    storage.save_state(&state).unwrap();
    assert!(upgrade().await.unwrap_err().contains("different digest"));
    assert_eq!(storage.load_state().unwrap(), state);
    assert_eq!(fs::read(layout.sbc_binary()).unwrap(), b"newer sbc");
    state.installed_sbc_sha256 = Some(sha256_hex(b"fixture sbc"));
    storage.save_state(&state).unwrap();
    assert!(upgrade().await.unwrap().sbc_updated);
    assert_eq!(fs::read(layout.sbc_binary()).unwrap(), b"fixture sbc");
    assert!(!upgrade().await.unwrap().upgraded);
    state.installed_sing_box_version = Some("1.14.0-rc.1".into());
    storage.save_state(&state).unwrap();
    assert!(refresh().await.unwrap_err().contains("require sing-box"));
    assert_eq!(storage.load_state().unwrap(), state);
    portal.abort();
    fs::remove_dir_all(&dir).unwrap();
}
