//! End-to-end integration tests for M3.1 Rust `sbm release`, `sbm gc`, `sbm provision`,
//! `sbm deploy`, and live `sbm release` -> `sbm serve` interoperability.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use flate2::Compression;
use flate2::write::GzEncoder;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::TokioIo;
use sbm::config::{ServerSettings, load_local_env};
use sbm::deploy::{DeployOptions, deploy_remote};
use sbm::gc::{collect_releases, format_gc_summary};
use sbm::http_client::ReleaseHttpClient;
use sbm::operator::LoadedSigningKey;
use sbm::release::{
    CLIENT_DIR_NAME, CLIENT_MANIFEST_NAME, CLIENT_SIGNATURE_NAME, MANIFEST_FILENAME, PLATFORMS,
    PlatformSpec, ReleaseBuilderOptions, ReleaseManifest, build_release,
    resolve_latest_release_dir_name,
};
use sbm::server::{AppState, build_router};
use sbm::ssh::{CmdOutput, CmdRunner, SshSession};
use sbm::store::Store;
use sbm_config::default_rule_sets;
use sbm_crypto::{encode_key_b64, public_key_from_seed, sha256_hex, verify_manifest_b64};
use sbm_model::{
    ClientManifest, Envelope, MANIFEST_VERSION, Protocol, SUPPORTED_PROTOCOLS, Secret,
};
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn find_sing_box() -> PathBuf {
    let p = workspace_root().join(".cache/sing-box-manager/bin/sing-box");
    assert!(
        p.is_file(),
        "pinned sing-box binary missing at {}; run `pixi run fetch-sing-box`",
        p.display()
    );
    p
}

fn pack_tar_gz(dir_name: &str, binary_bytes: &[u8]) -> Vec<u8> {
    let enc = GzEncoder::new(Vec::new(), Compression::fast());
    let mut tar = tar::Builder::new(enc);
    let mut hdr = tar::Header::new_gnu();
    hdr.set_size(binary_bytes.len() as u64);
    hdr.set_mode(0o755);
    hdr.set_cksum();
    tar.append_data(&mut hdr, format!("{dir_name}/sing-box"), binary_bytes)
        .unwrap();
    tar.into_inner().unwrap().finish().unwrap()
}

fn pack_zip(dir_name: &str, binary_bytes: &[u8]) -> Vec<u8> {
    let mut cur = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cur);
        zw.start_file(
            format!("{dir_name}/sing-box.exe"),
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zw.write_all(binary_bytes).unwrap();
        zw.finish().unwrap();
    }
    cur.into_inner()
}

fn compile_valid_srs(sing_box: &Path, work_dir: &Path) -> Vec<u8> {
    let src = work_dir.join("fixture-rule.json");
    let out = work_dir.join("fixture-rule.srs");
    fs::write(
        &src,
        r#"{"version":3,"rules":[{"domain":["fixture.invalid"]}]}"#,
    )
    .unwrap();
    let status = Command::new(sing_box)
        .args(["rule-set", "compile", "--output"])
        .arg(&out)
        .arg(&src)
        .status()
        .expect("compile fixture rule-set");
    assert!(status.success(), "sing-box rule-set compile failed");
    fs::read(&out).unwrap()
}

#[derive(Default)]
struct MockGithubStats {
    release_api_hits: usize,
    sbm_release_api_hits: usize,
    commit_api_hits: usize,
    raw_file_hits: usize,
    saw_auth_on_raw: bool,
    saw_auth_on_api: bool,
}

fn start_mock_github_server(
    version: &str,
    assets: HashMap<String, Vec<u8>>,
    sbm_releases: HashMap<String, (String, HashMap<String, Vec<u8>>)>,
    srs_bytes: Vec<u8>,
) -> (u16, Arc<Mutex<MockGithubStats>>) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stats = Arc::new(Mutex::new(MockGithubStats::default()));
    let stats_bg = Arc::clone(&stats);
    let ver = version.to_string();
    let commit_sha = "0123456789abcdef0123456789abcdef01234567".to_string();

    std::thread::spawn(move || {
        let mut asset_entries = Vec::new();
        for (name, bytes) in &assets {
            asset_entries.push(json!({
                "name": name,
                "browser_download_url": format!("http://127.0.0.1:{port}/download/{name}"),
                "digest": format!("sha256:{}", sha256_hex(bytes)),
            }));
        }
        let release_json = serde_json::to_vec(&json!({ "assets": asset_entries })).unwrap();
        let commit_json = serde_json::to_vec(&json!({ "sha": commit_sha })).unwrap();

        let mut sbm_release_jsons: HashMap<String, Vec<u8>> = HashMap::new();
        let mut sbm_downloads: HashMap<String, Vec<u8>> = HashMap::new();
        for (route_key, (tag_name, files)) in &sbm_releases {
            let mut entries = Vec::new();
            for (name, bytes) in files {
                let dl_key = format!("{route_key}/{name}");
                entries.push(json!({
                    "name": name,
                    "browser_download_url": format!("http://127.0.0.1:{port}/sbm-dl/{dl_key}"),
                }));
                sbm_downloads.insert(dl_key, bytes.clone());
            }
            let payload = serde_json::to_vec(&json!({
                "tag_name": tag_name,
                "assets": entries,
            }))
            .unwrap();
            sbm_release_jsons.insert(route_key.clone(), payload);
        }

        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = vec![0u8; 8192];
            let Ok(n) = std::io::Read::read(&mut s, &mut buf) else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let has_auth = req
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("authorization:"));

            let (status, body) =
                if path == format!("/api/repos/SagerNet/sing-box/releases/tags/v{ver}") {
                    let mut g = stats_bg.lock().unwrap();
                    g.release_api_hits += 1;
                    if has_auth {
                        g.saw_auth_on_api = true;
                    }
                    ("200 OK", release_json.clone())
                } else if let Some(rest) =
                    path.strip_prefix("/api/repos/xiaosq2000/sing-box-manager/releases/")
                {
                    let mut g = stats_bg.lock().unwrap();
                    g.sbm_release_api_hits += 1;
                    if has_auth {
                        g.saw_auth_on_api = true;
                    }
                    if let Some(payload) = sbm_release_jsons.get(rest) {
                        ("200 OK", payload.clone())
                    } else {
                        ("404 Not Found", b"not found".to_vec())
                    }
                } else if let Some(dl_key) = path.strip_prefix("/sbm-dl/") {
                    if let Some(bytes) = sbm_downloads.get(dl_key) {
                        ("200 OK", bytes.clone())
                    } else {
                        ("404 Not Found", b"missing".to_vec())
                    }
                } else if path.starts_with("/api/repos/") && path.contains("/commits/") {
                    let mut g = stats_bg.lock().unwrap();
                    g.commit_api_hits += 1;
                    if has_auth {
                        g.saw_auth_on_api = true;
                    }
                    ("200 OK", commit_json.clone())
                } else if let Some(name) = path.strip_prefix("/download/") {
                    if let Some(bytes) = assets.get(name) {
                        ("200 OK", bytes.clone())
                    } else {
                        ("404 Not Found", b"missing".to_vec())
                    }
                } else if path.starts_with("/raw/") && path.ends_with(".srs") {
                    let mut g = stats_bg.lock().unwrap();
                    g.raw_file_hits += 1;
                    if has_auth {
                        g.saw_auth_on_raw = true;
                    }
                    ("200 OK", srs_bytes.clone())
                } else {
                    ("404 Not Found", b"not found".to_vec())
                };

            let hdr = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(&body);
        }
    });

    (port, stats)
}

async fn http_get(port: u16, path: &str) -> (u16, Vec<u8>) {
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
        .header("host", "127.0.0.1")
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

#[test]
fn rust_release_builder_produces_verified_release_served_by_sbm_serve() {
    let sing_box = find_sing_box();
    let sb_bytes = fs::read(&sing_box).unwrap();

    let work = std::env::temp_dir().join(format!("sbm-m31-release-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).unwrap();

    // Copy `Cargo.toml` into scratch workspace root so `build_release` runs completely isolated.
    fs::copy(workspace_root().join("Cargo.toml"), work.join("Cargo.toml")).unwrap();

    let version = "1.14.3";
    let srs_bytes = compile_valid_srs(&sing_box, &work);

    // Pack real sing-box for linux-amd64 and lightweight fixtures for windows-amd64 (2 platforms keeps test fast).
    let platforms: Vec<PlatformSpec> = PLATFORMS
        .iter()
        .copied()
        .filter(|p| p.name == "linux-amd64" || p.name == "windows-amd64")
        .collect();
    let mut assets = HashMap::new();
    assets.insert(
        platforms[0].archive_filename(version),
        pack_tar_gz(&platforms[0].extracted_dir_name(version), &sb_bytes),
    );
    assets.insert(
        platforms[1].archive_filename(version),
        pack_zip(
            &platforms[1].extracted_dir_name(version),
            b"fake-win-sing-box",
        ),
    );

    // Prepare prebuilt GitHub Release fixtures (`v1.0.0` valid, `v1.0.1` tampered checksum).
    let pre_sbm = b"prebuilt-sbm-linux-amd64-1.0.0".to_vec();
    let pre_sbc_linux = b"prebuilt-sbc-linux-amd64-1.0.0".to_vec();
    let pre_sbc_win = b"prebuilt-sbc-windows-amd64-1.0.0".to_vec();
    let valid_sums = format!(
        "{}  sbc-linux-amd64\n{}  sbc-windows-amd64.exe\n{}  sbm-linux-amd64\n",
        sha256_hex(&pre_sbc_linux),
        sha256_hex(&pre_sbc_win),
        sha256_hex(&pre_sbm),
    );
    let mut good_sbm_files = HashMap::new();
    good_sbm_files.insert("sbm-linux-amd64".to_string(), pre_sbm.clone());
    good_sbm_files.insert("sbc-linux-amd64".to_string(), pre_sbc_linux.clone());
    good_sbm_files.insert("sbc-windows-amd64.exe".to_string(), pre_sbc_win.clone());
    good_sbm_files.insert("SHA256SUMS".to_string(), valid_sums.into_bytes());

    let mut bad_sbm_files = good_sbm_files.clone();
    bad_sbm_files.insert(
        "sbm-linux-amd64".to_string(),
        b"tampered-sbm-binary".to_vec(),
    );

    let mut sbm_releases = HashMap::new();
    sbm_releases.insert(
        "tags/v1.0.0".to_string(),
        ("v1.0.0".to_string(), good_sbm_files),
    );
    sbm_releases.insert(
        "tags/v1.0.1".to_string(),
        ("v1.0.1".to_string(), bad_sbm_files),
    );

    let (mock_port, stats) = start_mock_github_server(version, assets, sbm_releases, srs_bytes);

    let seed = [0x77u8; 32];
    let seed_b64 = encode_key_b64(&seed);
    let pub_b64 = encode_key_b64(&public_key_from_seed(&seed));

    let inv_yaml = r#"
sing_box_version: 1.14.3
portal:
  host: vpn.example.com
  allowed_hosts:
    - localhost
    - 127.0.0.1
  health_host: 127.0.0.1
  health_port: 47071
traffic_stats:
  enabled: true
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.10
    trojan_port: 8443
    hysteria2_port: 58080
    naive_port: 9443
    snell_port: 10443
    connection_api_listen: 127.0.0.1:19090
    tls:
      enabled: true
      key_path: /nonexistent/privkey.pem
      certificate_path: /nonexistent/fullchain.pem
"#;
    let settings = ServerSettings::load_from_yaml_str(inv_yaml, "fixture.yaml", None).unwrap();

    let mut dotenv = BTreeMap::new();
    dotenv.insert("GITHUB_TOKEN".to_string(), "example-token".to_string());

    let loaded_key = LoadedSigningKey {
        seed_b64: Secret::new(seed_b64),
        public_key_b64: pub_b64.clone(),
        source: "test-fixture".to_string(),
    };

    let opts = ReleaseBuilderOptions {
        project_root: work.clone(),
        dotenv: dotenv.clone(),
        http: ReleaseHttpClient {
            allow_bearer_on_loopback: true,
            ..ReleaseHttpClient::default()
        },
        github_api_base: format!("http://127.0.0.1:{mock_port}/api"),
        raw_github_base: format!("http://127.0.0.1:{mock_port}/raw"),
        platforms: platforms.clone(),
        sbc_builder: Arc::new(|_, plat, ver, out| {
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(out, format!("fake-sbc-{}-{ver}", plat.name)).unwrap();
            Ok(())
        }),
        sbm_builder: Arc::new(|_, ver, out| {
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(out, format!("fake-sbm-{ver}")).unwrap();
            Ok(())
        }),
        from_release: None,
        release_repo: sbm::release::DEFAULT_RELEASE_REPO.to_string(),
        signing_key: Some(loaded_key.clone()),
        trusted_public_keys: vec![pub_b64.clone()],
    };

    // 0. Mismatched trusted_public_keys MUST fail immediately before building or signing.
    let mismatch_opts = ReleaseBuilderOptions {
        project_root: work.clone(),
        dotenv: dotenv.clone(),
        http: ReleaseHttpClient::default(),
        github_api_base: opts.github_api_base.clone(),
        raw_github_base: opts.raw_github_base.clone(),
        platforms: platforms.clone(),
        sbc_builder: Arc::clone(&opts.sbc_builder),
        sbm_builder: Arc::clone(&opts.sbm_builder),
        from_release: None,
        release_repo: opts.release_repo.clone(),
        signing_key: Some(loaded_key.clone()),
        trusted_public_keys: vec!["different-trusted-pubkey=".to_string()],
    };
    let mismatch_err = build_release(&settings, &mismatch_opts).unwrap_err();
    assert!(
        mismatch_err.contains("TRUSTED_MANIFEST_PUBLIC_KEYS"),
        "expected trust mismatch error, got: {mismatch_err}"
    );

    // 1. First release build: fetches assets, validates server config with ephemeral TLS via `sing-box check`,
    //    bundles `server/sbm`, downloads & validates all 7 `.srs` rules, signs `ClientManifest`, and publishes `rel-<id[:12]>`,
    //    without writing any plaintext `server/config.json` into `releases/`.
    let first = build_release(&settings, &opts).expect("first build_release");
    assert!(!first.reused_existing_release);
    assert!(first.has_client_downloads);
    assert!(first.release_dir.join(MANIFEST_FILENAME).is_file());
    assert!(first.server_package_dir.join("sbm").is_file());
    assert!(
        !first.server_package_dir.join("config.json").exists(),
        "releases/rel-*/server/ must never contain plaintext config.json"
    );
    assert!(
        !first.server_package_dir.join("server-install.sh").exists(),
        "releases/rel-*/server/ must not bundle legacy bash installers"
    );
    assert!(
        !first.release_dir.join("rules/files.txt").exists(),
        "legacy rules/files.txt must not be emitted"
    );
    assert!(
        !work.join("config/generated/release-info.json").exists(),
        "legacy config/generated/release-info.json must not be emitted"
    );
    assert_eq!(
        resolve_latest_release_dir_name(&work.join("releases")).unwrap(),
        Some(first.release_dir_name.clone())
    );

    // Security check: GITHUB_TOKEN sent to API, NEVER to raw.githubusercontent.com!
    {
        let st = stats.lock().unwrap();
        assert_eq!(st.release_api_hits, 1);
        assert!(st.commit_api_hits >= 1);
        assert_eq!(st.raw_file_hits, default_rule_sets().len());
        assert!(st.saw_auth_on_api);
        assert!(
            !st.saw_auth_on_raw,
            "Authorization header leaked to raw host!"
        );
    }

    #[cfg(unix)]
    {
        assert!(
            fs::symlink_metadata(first.server_package_dir.join("sing-box"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    // Verify top-level self-describing release manifest + Ed25519 ClientManifest.
    let rel_manifest =
        ReleaseManifest::load_and_verify(&first.release_dir.join(MANIFEST_FILENAME)).unwrap();
    assert_eq!(rel_manifest.release_id, first.release_id);
    assert!(rel_manifest.sbm_version.is_some());
    assert!(rel_manifest.client_build_id.is_some());

    let cm_bytes = fs::read(
        first
            .release_dir
            .join(CLIENT_DIR_NAME)
            .join(CLIENT_MANIFEST_NAME),
    )
    .unwrap();
    let cm_sig = fs::read_to_string(
        first
            .release_dir
            .join(CLIENT_DIR_NAME)
            .join(CLIENT_SIGNATURE_NAME),
    )
    .unwrap();
    assert!(verify_manifest_b64(
        &[pub_b64.as_str()],
        &cm_bytes,
        cm_sig.trim()
    ));
    let parsed_cm: ClientManifest = serde_json::from_slice(&cm_bytes).unwrap();
    assert_eq!(parsed_cm.version, MANIFEST_VERSION);
    assert_eq!(parsed_cm.minimum_sing_box_version, "1.14.0");

    // 2. Second release build reuses cached upstream archives (zero new release API hits) and identical release_id!
    let second = build_release(&settings, &opts).expect("second build_release");
    assert!(second.reused_existing_release);
    assert_eq!(second.release_id, first.release_id);
    assert_eq!(
        stats.lock().unwrap().release_api_hits,
        1,
        "cached upstream archives must skip GitHub Release API"
    );

    // 3. Wire the Rust-built release directly into live `sbm::server::build_router` and verify
    //    `/sub/<token>?format=sbc`, `/files/manifest.json`, `/files/sbc/linux-amd64/sbc`, and `/files/rules/*.srs`!
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut srv_settings = settings.clone();
        srv_settings.releases_root = work.join("releases");
        srv_settings.config_root = work.join("config");
        srv_settings.database_path = work.join("sbm.db");

        // Create `releases/current` symlink matching `sbm deploy`.
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            &first.release_dir_name,
            srv_settings.releases_root.join("current"),
        )
        .unwrap();

        let mut store = Store::open(&srv_settings.database_path).unwrap();
        store.ensure_all_nodes_secrets(&srv_settings).unwrap();
        let acct = store.create_account("alice", &SUPPORTED_PROTOCOLS).unwrap();
        let token = acct.subscription_token.expose_secret().clone();

        let app = build_router(AppState {
            settings: Arc::new(srv_settings),
            store: Arc::new(Mutex::new(store)),
            tls: None,
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let srv_port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (code, body) = http_get(srv_port, &format!("/sub/{token}?format=sbc")).await;
        assert_eq!(code, 200);
        let env: Envelope = serde_json::from_slice(&body).unwrap();
        assert_eq!(env.release.manifest_sha256, sha256_hex(&cm_bytes));
        assert_eq!(env.release.build_id, parsed_cm.build_id);
        assert_eq!(env.routing.default_protocol, Protocol::Snell);

        let (code, fetched_cm) =
            http_get(srv_port, &format!("/sub/{token}/files/manifest.json")).await;
        assert_eq!(code, 200);
        assert_eq!(fetched_cm, cm_bytes);

        let (code, fetched_sbc) =
            http_get(srv_port, &format!("/sub/{token}/files/sbc/linux-amd64/sbc")).await;
        assert_eq!(code, 200);
        assert!(String::from_utf8_lossy(&fetched_sbc).starts_with("fake-sbc-linux-amd64-"));

        let sample_rule_path = &default_rule_sets()[0].path;
        let (code, fetched_rule) =
            http_get(srv_port, &format!("/sub/{token}/files/{sample_rule_path}")).await;
        assert_eq!(code, 200);
        assert!(!fetched_rule.is_empty());

        // Embedded install.sh / install.ps1 served cleanly even with no `sing_box_manager/` on disk!
        let (code, sh_bytes) = http_get(srv_port, "/install.sh").await;
        assert_eq!(code, 200);
        assert!(String::from_utf8_lossy(&sh_bytes).contains("Downloading sbc for"));
        let (code, ps1_bytes) = http_get(srv_port, "/install.ps1").await;
        assert_eq!(code, 200);
        assert!(String::from_utf8_lossy(&ps1_bytes).contains("Install-Sbc"));

        handle.abort();
    });

    // 4. Verify `collect_releases` (GC) respects `releases/latest` & `releases/current` cleanly.
    let gc_res = collect_releases(&work.join("releases"), None, 1, true).unwrap();
    assert_eq!(gc_res.kept_releases, vec![first.release_dir_name.clone()]);
    assert!(gc_res.removed_releases.is_empty());
    assert!(format_gc_summary(&gc_res).contains("Kept releases:"));

    // 5. Verify `deploy_remote` `--dry-run` works cleanly on the Rust-built release with zero remote mutations.
    struct DryRunRunner(Mutex<Vec<String>>);
    impl CmdRunner for DryRunRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            _stdin: Option<&[u8]>,
        ) -> Result<CmdOutput, String> {
            self.0
                .lock()
                .unwrap()
                .push(format!("{program} {}", args.join(" ")));
            Ok(CmdOutput::default())
        }
    }
    let dry_runner = Arc::new(DryRunRunner(Mutex::new(Vec::new())));
    let session = SshSession::with_runner("vps.example.com", dry_runner.clone()).unwrap();
    let mut deploy_opts = DeployOptions::production(work.clone(), load_local_env(&work));
    deploy_opts.dry_run = true;
    let dep = deploy_remote(&session, &settings, &deploy_opts).unwrap();
    assert!(dep.dry_run);
    let dry_cmds = dry_runner.0.lock().unwrap();
    assert!(
        dry_cmds
            .iter()
            .any(|c| c.starts_with("rsync ") && c.contains("--dry-run"))
    );
    assert!(
        dry_cmds
            .iter()
            .all(|c| !c.contains("ln -sfn") && !c.contains("systemctl restart")),
        "dry-run must not mutate remote services or current symlink"
    );

    // 6. `--from-release v1.0.0` downloads & SHA-256 verifies prebuilt binaries from GitHub Release,
    //    signs locally with clean SemVer `1.0.0`, and never invokes local `sbc_builder`/`sbm_builder`.
    let from_rel_opts = ReleaseBuilderOptions {
        project_root: work.clone(),
        dotenv,
        http: ReleaseHttpClient {
            allow_bearer_on_loopback: true,
            ..ReleaseHttpClient::default()
        },
        github_api_base: format!("http://127.0.0.1:{mock_port}/api"),
        raw_github_base: format!("http://127.0.0.1:{mock_port}/raw"),
        platforms,
        sbc_builder: Arc::new(|_, _, _, _| {
            Err("sbc_builder must not be called when --from-release is set".to_string())
        }),
        sbm_builder: Arc::new(|_, _, _| {
            Err("sbm_builder must not be called when --from-release is set".to_string())
        }),
        from_release: Some("v1.0.0".to_string()),
        release_repo: sbm::release::DEFAULT_RELEASE_REPO.to_string(),
        signing_key: Some(loaded_key),
        trusted_public_keys: vec![pub_b64],
    };
    let tagged_rel = build_release(&settings, &from_rel_opts).expect("from-release v1.0.0");
    assert_eq!(tagged_rel.sbm_version, "1.0.0");
    assert_eq!(
        fs::read(tagged_rel.server_package_dir.join("sbm")).unwrap(),
        pre_sbm
    );
    let tagged_cm: ClientManifest = serde_json::from_slice(
        &fs::read(
            tagged_rel
                .release_dir
                .join(CLIENT_DIR_NAME)
                .join(CLIENT_MANIFEST_NAME),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(tagged_cm.sbc_version, "1.0.0");
    assert_eq!(stats.lock().unwrap().sbm_release_api_hits, 1);

    // 7. Tampered binary in `--from-release v1.0.1` fails SHA256SUMS verification fail-closed.
    let bad_rel_opts = ReleaseBuilderOptions {
        from_release: Some("v1.0.1".to_string()),
        ..from_rel_opts
    };
    let bad_err = build_release(&settings, &bad_rel_opts).unwrap_err();
    assert!(
        bad_err.contains("failed sha256 verification"),
        "expected sha256 mismatch error, got: {bad_err}"
    );

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn sbm_cli_units_and_reject_remote_flag_on_local_operator_commands() {
    let sbm_bin = env!("CARGO_BIN_EXE_sbm");
    let out_dir = std::env::temp_dir().join(format!("sbm-units-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&out_dir);

    let out = Command::new(sbm_bin)
        .args(["units", "--out-dir", out_dir.to_str().unwrap()])
        .output()
        .expect("run sbm units");
    assert!(out.status.success(), "sbm units failed");
    for unit in [
        "sing-box.service",
        "sbm.service",
        "sbm-sync.path",
        "sbm-sync.service",
    ] {
        assert!(out_dir.join(unit).is_file(), "missing rendered unit {unit}");
    }
    assert!(!out_dir.join("certbot-renew.service").exists());
    assert!(!out_dir.join("certbot-renew.timer").exists());

    // Passing --remote to `sbm release` or `sbm deploy` must fail with a clear hint.
    let bad_rel = Command::new(sbm_bin)
        .args(["--remote", "vps", "release"])
        .output()
        .expect("run sbm --remote vps release");
    assert!(!bad_rel.status.success());
    assert!(
        String::from_utf8_lossy(&bad_rel.stderr).contains("always runs locally"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&bad_rel.stderr)
    );

    let _ = fs::remove_dir_all(&out_dir);
}
