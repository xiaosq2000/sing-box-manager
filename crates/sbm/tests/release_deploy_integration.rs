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

const LINUX_ARCHIVE: &str = "sbc-linux-amd64.tar.gz";
const WINDOWS_ARCHIVE: &str = "sbc-windows-amd64.zip";

fn cli_tar(name: &[u8], kind: tar::EntryType) -> Vec<u8> {
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let mut header = tar::Header::new_gnu();
    header.as_mut_bytes()[..name.len()].copy_from_slice(name);
    header.set_entry_type(kind);
    header.set_size(5);
    header.set_cksum();
    tar.append(&header, &b"linux"[..]).unwrap();
    tar.into_inner().unwrap().finish().unwrap()
}

fn cli_zip(names: &[&str]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for name in names {
        zip.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(name.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn with_checksums(mut files: HashMap<String, Vec<u8>>) -> HashMap<String, Vec<u8>> {
    files.remove("SHA256SUMS");
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{}  {name}\n", sha256_hex(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}

// Clone the first directory record without adding a third local entry.
fn aliased_zip() -> Vec<u8> {
    let mut bytes = cli_zip(&["sbc.exe", "sbc-host.exe"]);
    let end = bytes.len() - 22;
    let start = u32::from_le_bytes(bytes[end + 16..end + 20].try_into().unwrap()) as usize;
    let record = bytes[start..start + 46 + b"sbc.exe".len()].to_vec();
    bytes[end + 8..end + 12].copy_from_slice(&[3, 0, 3, 0]);
    bytes[end + 12..end + 16].copy_from_slice(&((end - start + record.len()) as u32).to_le_bytes());
    bytes.splice(end..end, record);
    assert_eq!(
        zip::ZipArchive::new(std::io::Cursor::new(&bytes))
            .unwrap()
            .len(),
        2
    );
    bytes
}

fn unicode_path_zip(local: bool) -> Vec<u8> {
    let mut bytes = cli_zip(&["alt.exe", "sbc-host.exe"]);
    let mut crc = flate2::Crc::new();
    crc.update(b"alt.exe");
    let mut field = b"\x75\x70\x0c\0\x01".to_vec();
    field.extend(crc.sum().to_le_bytes());
    field.extend(b"sbc.exe");
    let end = bytes.len() - 22;
    let start = u32::from_le_bytes(bytes[end + 16..end + 20].try_into().unwrap()) as usize;
    let (length, offset) = if local {
        let second = start + 46 + 7 + 42;
        let pos = u32::from_le_bytes(bytes[second..second + 4].try_into().unwrap());
        bytes[second..second + 4].copy_from_slice(&(pos + field.len() as u32).to_le_bytes());
        bytes[end + 16..end + 20].copy_from_slice(&((start + field.len()) as u32).to_le_bytes());
        (28, 30 + 7)
    } else {
        bytes[end + 12..end + 16]
            .copy_from_slice(&((end - start + field.len()) as u32).to_le_bytes());
        (start + 30, start + 46 + 7)
    };
    bytes[length..length + 2].copy_from_slice(&(field.len() as u16).to_le_bytes());
    bytes.splice(offset..offset, field);
    bytes
}

fn archive_fixture() -> HashMap<String, Vec<u8>> {
    with_checksums(HashMap::from([
        ("sbm-linux-amd64".into(), b"server".to_vec()),
        (
            "sbc-linux-arm64.tar.gz".into(),
            cli_tar(b"sbc", tar::EntryType::Regular),
        ),
        (
            "sbc-darwin-amd64.tar.gz".into(),
            cli_tar(b"sbc", tar::EntryType::Regular),
        ),
        (
            "sbc-darwin-arm64.tar.gz".into(),
            cli_tar(b"sbc", tar::EntryType::Regular),
        ),
        (
            LINUX_ARCHIVE.into(),
            cli_tar(b"sbc", tar::EntryType::Regular),
        ),
        (
            WINDOWS_ARCHIVE.into(),
            cli_zip(&["sbc.exe", "sbc-host.exe"]),
        ),
    ]))
}

fn write_assets(dir: &Path, files: &HashMap<String, Vec<u8>>) {
    for (name, bytes) in files {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        sbm::release::set_unix_mode(&path, 0o600).unwrap();
    }
}

async fn serve_release(
    settings: &ServerSettings,
    root: &Path,
    release_name: &str,
) -> (u16, String, tokio::task::JoinHandle<()>) {
    let mut settings = settings.clone();
    settings.releases_root = root.join("releases");
    static SERVER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let id = SERVER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    settings.database_path = root.join(format!("{release_name}-{id}.db"));
    settings.config_root = root.join("config");
    assert_eq!(
        resolve_latest_release_dir_name(&settings.releases_root)
            .unwrap()
            .as_deref(),
        Some(release_name)
    );
    let current = settings.releases_root.join("current");
    if current.is_symlink() {
        fs::remove_file(&current).unwrap();
    }
    std::os::unix::fs::symlink(release_name, current).unwrap();

    let mut store = Store::open(&settings.database_path).unwrap();
    store.ensure_all_nodes_secrets(&settings).unwrap();
    let acct = store.create_account("alice", &SUPPORTED_PROTOCOLS).unwrap();
    let app = build_router(AppState {
        client_observer: None,
        readers: sbm::server::ReadOnlyStorePool::open(&settings.database_path, 2).unwrap(),
        telemetry: sbm::server::ReadOnlyTelemetryPool::open_telemetry(&settings.database_path, 2)
            .unwrap(),
        settings: Arc::new(settings),
        tls: None,
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (
        port,
        acct.subscription_token.expose_secret().clone(),
        handle,
    )
}

fn assert_archive_served(settings: &ServerSettings, opts: &ReleaseBuilderOptions) {
    let result = build_release(settings, opts).unwrap();
    assert_eq!(
        fs::read(result.server_package_dir.join("sbm")).unwrap(),
        b"server"
    );
    let files = archive_fixture();
    assert_clients_served(
        settings,
        opts,
        &result,
        &files[LINUX_ARCHIVE],
        &files[WINDOWS_ARCHIVE],
    );
}

fn assert_clients_served(
    settings: &ServerSettings,
    opts: &ReleaseBuilderOptions,
    result: &sbm::release::ReleaseResult,
    linux: &[u8],
    windows: &[u8],
) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (port, token, handle) =
                serve_release(settings, &opts.project_root, &result.release_dir_name).await;
            let prefix = format!("/sub/{token}/files");
            let (status, bytes) = http_get(port, &format!("{prefix}/manifest.json")).await;
            assert_eq!(status, 200);
            let signature = fs::read_to_string(
                result
                    .release_dir
                    .join(CLIENT_DIR_NAME)
                    .join(CLIENT_SIGNATURE_NAME),
            )
            .unwrap();
            assert!(verify_manifest_b64(
                &[opts.trusted_public_keys[0].as_str()],
                &bytes,
                signature.trim()
            ));
            let manifest: ClientManifest = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(manifest.version, 2);
            assert_eq!(
                http_get(port, &format!("{prefix}/sbc/linux-amd64/sbc"))
                    .await
                    .0,
                404
            );
            assert_eq!(manifest.sbc_version, result.sbm_version);
            for (platform, expected) in [("linux-amd64", linux), ("windows-amd64", windows)] {
                let path = sbm_model::ClientOs::from_platform_tag(platform)
                    .unwrap()
                    .host_archive_portal_path(platform);
                let artifact = manifest.artifacts.iter().find(|a| a.path == path).unwrap();
                assert_eq!(artifact.size, expected.len() as u64);
                assert_eq!(artifact.sha256, sha256_hex(expected));
                let (status, bytes) = http_get(port, &format!("{prefix}/{path}")).await;
                assert_eq!(status, 200);
                assert_eq!(bytes, expected);
            }
            handle.abort();
        });
}

fn assert_rejected(settings: &ServerSettings, opts: &ReleaseBuilderOptions, reason: &str) {
    let root = opts.project_root.join("releases");
    let before = resolve_latest_release_dir_name(&root).unwrap();
    let err = build_release(settings, opts).unwrap_err();
    assert!(err.contains(reason), "expected {reason}, got {err}");
    assert_eq!(resolve_latest_release_dir_name(&root).unwrap(), before);
}

fn check_local_archives(settings: &ServerSettings, mut opts: ReleaseBuilderOptions) {
    use std::os::unix::fs::PermissionsExt;
    let dir = opts.project_root.join("prebuilt");
    fs::create_dir(&dir).unwrap();
    let good = archive_fixture();
    write_assets(&dir, &good);
    opts.from_release = None;
    opts.prebuilt_dir = Some(dir.clone());
    opts.prebuilt_version = Some("0.6.0-rc.1".into());
    assert_archive_served(settings, &opts);
    for (name, bytes) in &good {
        let path = dir.join(name);
        assert_eq!(fs::read(&path).unwrap(), *bytes);
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    for version in ["0.5.1", "0.5.9", "0.5.99-rc.1"] {
        opts.prebuilt_version = Some(version.into());
        assert_rejected(settings, &opts, ">= 0.6.0-0");
    }
    opts.prebuilt_version = Some("0.6.0".into());
    assert_archive_served(settings, &opts);
    let mut bare = HashMap::from([("sbm-linux-amd64".into(), b"server".to_vec())]);
    for p in sbm::release::PLATFORMS {
        let name = if p.name.starts_with("windows-") {
            format!("sbc-{}.exe", p.name)
        } else {
            format!("sbc-{}", p.name)
        };
        bare.insert(name, b"bare".to_vec());
    }
    write_assets(&dir, &with_checksums(bare));
    assert_rejected(settings, &opts, "SHA256SUMS missing");
    write_assets(&dir, &good);
    fs::write(dir.join(WINDOWS_ARCHIVE), b"tampered").unwrap();
    assert_rejected(settings, &opts, "failed sha256 verification");

    let mut invalid = good.clone();
    invalid.insert(WINDOWS_ARCHIVE.into(), Vec::new());
    write_assets(&dir, &with_checksums(invalid));
    assert_rejected(settings, &opts, "nonempty regular file");

    let mut missing = good.clone();
    missing.remove(WINDOWS_ARCHIVE);
    write_assets(&dir, &with_checksums(missing));
    assert_rejected(settings, &opts, "SHA256SUMS missing");

    let sums = &good["SHA256SUMS"];
    fs::write(dir.join("SHA256SUMS"), [sums.as_slice(), sums].concat()).unwrap();
    assert_rejected(settings, &opts, "duplicate entry");

    let mut mixed = good.clone();
    mixed.remove(LINUX_ARCHIVE);
    mixed.insert("sbc-linux-amd64".into(), b"bare".to_vec());
    write_assets(&dir, &with_checksums(mixed));
    assert_rejected(settings, &opts, "SHA256SUMS missing");
    // ZipWriter forbids duplicates. Rename an equal-length member in both
    // headers so the central index appears to contain just two names.
    let mut duplicate = cli_zip(&["sbc.exe", "sbc-host.exe", "dup.exe"]);
    for i in 0..=duplicate.len() - 7 {
        if &duplicate[i..i + 7] == b"dup.exe" {
            duplicate[i..i + 7].copy_from_slice(b"sbc.exe");
        }
    }
    assert_eq!(
        zip::ZipArchive::new(std::io::Cursor::new(&duplicate))
            .unwrap()
            .len(),
        2
    );
    for (name, bytes, reason) in [
        (WINDOWS_ARCHIVE, duplicate, "ZIP headers"),
        (WINDOWS_ARCHIVE, aliased_zip(), "ZIP headers"),
        (
            WINDOWS_ARCHIVE,
            unicode_path_zip(false),
            "ZIP Unicode Path override",
        ),
        (
            WINDOWS_ARCHIVE,
            unicode_path_zip(true),
            "ZIP Unicode Path override",
        ),
        (WINDOWS_ARCHIVE, cli_zip(&["sbc.exe"]), "sbc-host.exe"),
        (
            WINDOWS_ARCHIVE,
            cli_zip(&["sbc.exe", "sbc-host.exe", "extra"]),
            "sbc-host.exe",
        ),
        (
            LINUX_ARCHIVE,
            cli_tar(b"sbc", tar::EntryType::Symlink),
            "regular sbc",
        ),
        (
            LINUX_ARCHIVE,
            cli_tar(b"./sbc", tar::EntryType::Regular),
            "regular sbc",
        ),
    ] {
        let mut bad = good.clone();
        bad.insert(name.into(), bytes);
        write_assets(&dir, &with_checksums(bad));
        assert_rejected(settings, &opts, reason);
    }
    write_assets(&dir, &good);
    fs::rename(dir.join(LINUX_ARCHIVE), dir.join("real")).unwrap();
    std::os::unix::fs::symlink("real", dir.join(LINUX_ARCHIVE)).unwrap();
    assert_rejected(settings, &opts, "regular file");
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
    requests: usize,
    release_api_hits: usize,
    sbm_release_api_hits: usize,
    commit_api_hits: usize,
    raw_file_hits: usize,
    mutate_cache: Option<PathBuf>,
    prebuilt_downloads: usize,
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
            if tag_name == "v0.5.8" {
                entries.push(entries[0].clone());
            }
            let payload = serde_json::to_vec(&json!({
                "tag_name": tag_name,
                "assets": entries,
            }))
            .unwrap();
            sbm_release_jsons.insert(route_key.clone(), payload);
        }

        for stream in listener.incoming().flatten() {
            stats_bg.lock().unwrap().requests += 1;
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
                    if !dl_key.ends_with("/SHA256SUMS") {
                        stats_bg.lock().unwrap().prebuilt_downloads += 1;
                    }
                    if let Some(bytes) = sbm_downloads.get(dl_key) {
                        ("200 OK", bytes.clone())
                    } else {
                        ("404 Not Found", b"missing".to_vec())
                    }
                } else if path.starts_with("/api/repos/") && path.contains("/commits/") {
                    let mut g = stats_bg.lock().unwrap();
                    // Rule resolution runs after all prebuilts are staged but before packaging.
                    if let Some(cache) = g.mutate_cache.take() {
                        for name in ["sbm-linux-amd64", LINUX_ARCHIVE, WINDOWS_ARCHIVE] {
                            let path = cache.join(name);
                            assert!(path.is_file());
                            fs::write(path, b"changed after verification").unwrap();
                        }
                    }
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

    let good_sbm_files = archive_fixture();
    let pre_sbm = good_sbm_files["sbm-linux-amd64"].clone();
    let pre_sbc_linux = good_sbm_files[LINUX_ARCHIVE].clone();
    let pre_sbc_win = good_sbm_files[WINDOWS_ARCHIVE].clone();
    let mut bad_sbm_files = good_sbm_files.clone();
    bad_sbm_files.insert(
        "sbm-linux-amd64".to_string(),
        b"tampered-sbm-binary".to_vec(),
    );

    let mut sbm_releases = HashMap::new();
    for tag in ["v0.5.9", "v0.5.8"] {
        sbm_releases.insert(format!("tags/{tag}"), (tag.to_owned(), archive_fixture()));
    }
    sbm_releases.insert(
        "tags/v0.6.0-rc.1".into(),
        ("v0.6.0-rc.1".into(), good_sbm_files.clone()),
    );
    sbm_releases.insert(
        "tags/v0.6.0".to_string(),
        ("v0.6.0".to_string(), good_sbm_files),
    );
    sbm_releases.insert(
        "tags/v0.6.1".to_string(),
        ("v0.6.1".to_string(), bad_sbm_files),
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
        http: ReleaseHttpClient::default().with_allow_bearer_on_loopback(true),
        github_api_base: format!("http://127.0.0.1:{mock_port}/api"),
        raw_github_base: format!("http://127.0.0.1:{mock_port}/raw"),
        platforms: platforms.clone(),
        sbc_builder: Arc::new(|_, plat, _, out| {
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(
                out,
                if plat.is_zip {
                    cli_zip(&["sbc.exe", "sbc-host.exe"])
                } else {
                    cli_tar(b"sbc", tar::EntryType::Regular)
                },
            )
            .unwrap();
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
        prebuilt_dir: None,
        prebuilt_version: None,
        release_repo: sbm::release::DEFAULT_RELEASE_REPO.to_string(),
        signing_key: Some(loaded_key.clone()),
        trusted_public_keys: vec![pub_b64.clone()],
    };

    // 0. Missing or mismatched signing key MUST fail immediately before any network calls.
    let missing_key_opts = ReleaseBuilderOptions {
        signing_key: None,
        ..opts.clone()
    };
    assert_rejected(
        &settings,
        &missing_key_opts,
        "offline Ed25519 manifest signing key is required",
    );
    assert_eq!(stats.lock().unwrap().requests, 0);

    let mut production = ReleaseBuilderOptions::production(work.clone(), dotenv.clone());
    production.github_api_base.clone_from(&opts.github_api_base);
    production.signing_key = Some(loaded_key.clone());
    production
        .trusted_public_keys
        .clone_from(&opts.trusted_public_keys);
    assert_rejected(&settings, &production, "--prebuilt-dir");
    assert_eq!(stats.lock().unwrap().requests, 0);

    let mismatch_opts = ReleaseBuilderOptions {
        trusted_public_keys: vec!["different-trusted-pubkey=".to_string()],
        ..opts.clone()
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

    // Deleting client/manifest.json.sig inside an existing release dir must NOT be silently reused;
    // re-running `build_release` detects the damage and republishes the complete signed release.
    let sig_file = first
        .release_dir
        .join(CLIENT_DIR_NAME)
        .join(CLIENT_SIGNATURE_NAME);
    fs::remove_file(&sig_file).unwrap();
    let healed = build_release(&settings, &opts).expect("self-heal damaged release");
    assert_eq!(healed.release_id, first.release_id);
    assert!(!healed.reused_existing_release);
    assert!(sig_file.is_file());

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
        let (srv_port, token, handle) =
            serve_release(&settings, &work, &first.release_dir_name).await;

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

        let (code, fetched_sbc) = http_get(
            srv_port,
            &format!("/sub/{token}/files/sbc/linux-amd64/sbc.tar.gz"),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(fetched_sbc, archive_fixture()[LINUX_ARCHIVE]);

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
    // Production trusted keys reject a release signed with a test fixture key BEFORE touching SSH.
    let untrusted_err = deploy_remote(&session, &settings, &deploy_opts).unwrap_err();
    assert!(
        untrusted_err.contains("Ed25519 signature verification"),
        "expected Ed25519 verification error, got: {untrusted_err}"
    );
    assert!(dry_runner.0.lock().unwrap().is_empty());

    deploy_opts.trusted_public_keys = vec![pub_b64.clone()];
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

    // 6. `--from-release v0.6.0` downloads & SHA-256 verifies prebuilt binaries from GitHub Release,
    //    signs locally with clean SemVer `0.6.0`, and never invokes local `sbc_builder`/`sbm_builder`.
    let mut from_rel_opts = ReleaseBuilderOptions {
        sbc_builder: Arc::new(|_, _, _, _| panic!("unexpected sbc build")),
        sbm_builder: Arc::new(|_, _, _| panic!("unexpected sbm build")),
        from_release: Some("v0.6.0".to_string()),
        ..opts
    };
    let cache = work
        .join(&settings.upstream_cache_root)
        .join("sbm-releases")
        .join(&from_rel_opts.release_repo)
        .join("v0.6.0");
    stats.lock().unwrap().mutate_cache = Some(cache.clone());
    let tagged_rel = build_release(&settings, &from_rel_opts).expect("from-release v0.6.0");
    assert_eq!(tagged_rel.sbm_version, "0.6.0");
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
    assert_eq!(tagged_cm.sbc_version, "0.6.0");
    assert_eq!(stats.lock().unwrap().sbm_release_api_hits, 1);

    assert_eq!(stats.lock().unwrap().prebuilt_downloads, 6);
    for (name, bytes) in [
        ("sbm-linux-amd64", &pre_sbm),
        (LINUX_ARCHIVE, &pre_sbc_linux),
        (WINDOWS_ARCHIVE, &pre_sbc_win),
    ] {
        assert_eq!(
            fs::read(cache.join(name)).unwrap(),
            b"changed after verification"
        );
        fs::write(cache.join(name), bytes).unwrap();
    }
    stats.lock().unwrap().mutate_cache = Some(cache);
    let hit = build_release(&settings, &from_rel_opts).unwrap();
    assert!(stats.lock().unwrap().mutate_cache.is_none());
    assert_eq!(stats.lock().unwrap().prebuilt_downloads, 6);
    assert_eq!(hit.release_id, tagged_rel.release_id);
    assert_eq!(
        fs::read(hit.server_package_dir.join("sbm")).unwrap(),
        pre_sbm
    );
    assert_clients_served(
        &settings,
        &from_rel_opts,
        &hit,
        &pre_sbc_linux,
        &pre_sbc_win,
    );
    from_rel_opts.from_release = Some("v0.6.0-rc.1".into());
    assert_archive_served(&settings, &from_rel_opts);

    // 7. Tampered binary in `--from-release v0.6.1` fails SHA256SUMS verification fail-closed.
    from_rel_opts.from_release = Some("v0.6.1".into());
    assert_rejected(&settings, &from_rel_opts, "failed sha256 verification");
    from_rel_opts.from_release = Some("v0.5.8".into());
    assert_rejected(&settings, &from_rel_opts, "duplicate GitHub release asset");
    from_rel_opts.from_release = Some("v0.5.9".into());
    assert_rejected(&settings, &from_rel_opts, ">= 0.6.0-0");
    check_local_archives(&settings, from_rel_opts);

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn cli_rejects_invalid_prebuilt_options() {
    for command in ["release", "deploy"] {
        for args in [
            &["--prebuilt-dir", "."][..],
            &["--prebuilt-version", "0.5.9"],
            &["--prebuilt-dir", ".", "--prebuilt-version", "v0.5.9"],
            &["--prebuilt-dir", ".", "--prebuilt-version", "0.5.9+build"],
            &[
                "--prebuilt-dir",
                ".",
                "--prebuilt-version",
                "0.5.9",
                "--from-release",
                "latest",
            ],
            &[
                "--prebuilt-dir",
                ".",
                "--prebuilt-version",
                "0.5.9",
                "--release",
                "rel-0123456789ab",
            ],
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_sbm"))
                .arg(command)
                .args(args)
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(2),
                "{command} {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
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

    // Plain `sbm version` preserves exact release.yml stdout contract; `--json` emits schema_version 1.
    let ver_plain = Command::new(sbm_bin)
        .arg("version")
        .output()
        .expect("run sbm version");
    assert!(ver_plain.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver_plain.stdout).trim(),
        format!("sbm {}", env!("CARGO_PKG_VERSION"))
    );
    let ver_json = Command::new(sbm_bin)
        .args(["version", "--json"])
        .output()
        .expect("run sbm version --json");
    assert!(ver_json.status.success());
    let parsed_ver: serde_json::Value =
        serde_json::from_slice(&ver_json.stdout).expect("parse sbm version --json");
    assert_eq!(parsed_ver["schema_version"], 1);
    assert_eq!(parsed_ver["current_version"], env!("CARGO_PKG_VERSION"));

    // Passing --remote to `sbm version --check` must fail locally without network calls.
    let bad_ver = Command::new(sbm_bin)
        .args(["--remote", "vps", "version", "--check"])
        .output()
        .expect("run sbm --remote vps version --check");
    assert!(!bad_ver.status.success());
    assert!(
        String::from_utf8_lossy(&bad_ver.stderr).contains("omit --remote"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&bad_ver.stderr)
    );

    let _ = fs::remove_dir_all(&out_dir);
}

fn isolated_sbm_cmd(sbm_bin: &str, work_dir: &Path, home_dir: &Path) -> Command {
    let mut cmd = Command::new(sbm_bin);
    cmd.current_dir(work_dir);
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("SBM_")
            || upper.starts_with("SOPS_")
            || matches!(
                upper.as_str(),
                "GITHUB_TOKEN"
                    | "GH_TOKEN"
                    | "HTTP_PROXY"
                    | "HTTPS_PROXY"
                    | "ALL_PROXY"
                    | "NO_PROXY"
            )
        {
            cmd.env_remove(&key);
        }
    }
    cmd.env("HOME", home_dir)
        .env("XDG_CONFIG_HOME", home_dir.join(".config"));
    cmd
}

#[test]
fn sbm_provider_check_and_billing_cli_are_isolated_offline_and_enforce_sops() {
    let sbm_bin = env!("CARGO_BIN_EXE_sbm");
    let root = std::env::temp_dir().join(format!(
        "sbm-provider-cli-isolated-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let work_dir = root.join("work");
    let home_dir = root.join("home");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(home_dir.join(".config")).unwrap();

    // 1. Passing --remote to `sbm billing` must fail locally without network or SSH calls.
    let bad_billing = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
        .args(["--remote", "vps", "billing"])
        .output()
        .expect("run sbm --remote vps billing");
    assert!(!bad_billing.status.success());
    let bad_billing_err = String::from_utf8_lossy(&bad_billing.stderr);
    assert!(
        bad_billing_err.contains("omit --remote"),
        "unexpected stderr: {bad_billing_err}"
    );
    assert!(
        bad_billing_err.contains("managed VPSes"),
        "unexpected stderr: {bad_billing_err}"
    );

    // 2. `sbm check` validates provider offline (passes with env_unset, ignores `.env`,
    //    redacts veid by default, reveals veid with --reveal, never prints secrets).
    let inv_ok = work_dir.join("provider-env.yaml");
    fs::write(
        &inv_ok,
        r#"sing_box_version: 1.14.10
nodes:
  main:
    name: lax-a
    host: vpn.example.com
    ip: 198.51.100.1
    provider:
      type: kiwivm
      veid: "778899"
      api_key_env: SBM_TEST_UNSET_KIWIVM_KEY
    tls:
      enabled: false
"#,
    )
    .unwrap();
    // `.env` MUST NEVER supply `api_key_env` for `sbm check` or `sbm billing`.
    fs::write(
        work_dir.join(".env"),
        "SBM_TEST_UNSET_KIWIVM_KEY=dotenv-must-be-ignored\n",
    )
    .unwrap();

    let chk_redacted = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
        .args(["--config", inv_ok.to_str().unwrap(), "check", "--json"])
        .output()
        .expect("run sbm check --json");
    assert!(
        chk_redacted.status.success(),
        "sbm check failed: {}",
        String::from_utf8_lossy(&chk_redacted.stderr)
    );
    let chk_stdout = String::from_utf8_lossy(&chk_redacted.stdout);
    assert!(
        !chk_stdout.contains("778899"),
        "veid leaked without --reveal"
    );
    let chk_val: serde_json::Value = serde_json::from_str(&chk_stdout).unwrap();
    assert_eq!(
        chk_val["client_signing_public_key"],
        serde_json::Value::Null
    );
    assert_eq!(chk_val["nodes"][0]["provider"]["type"], "kiwivm");
    assert_eq!(chk_val["nodes"][0]["provider"]["veid"], "[redacted]");
    assert_eq!(chk_val["nodes"][0]["provider"]["auth_status"], "env_unset");

    // Process env supplies `api_key_env` -> auth_status=env, secret never printed even with --reveal.
    let chk_env = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
        .args([
            "--config",
            inv_ok.to_str().unwrap(),
            "check",
            "--json",
            "--reveal",
        ])
        .env("SBM_TEST_UNSET_KIWIVM_KEY", "live-panel-secret-xyz")
        .output()
        .expect("run sbm check --json --reveal with env");
    assert!(chk_env.status.success());
    let env_stdout = String::from_utf8_lossy(&chk_env.stdout);
    assert!(!env_stdout.contains("live-panel-secret-xyz"));
    let rev_val: serde_json::Value = serde_json::from_str(&env_stdout).unwrap();
    assert_eq!(rev_val["nodes"][0]["provider"]["veid"], "778899");
    assert_eq!(rev_val["nodes"][0]["provider"]["auth_status"], "env");

    let chk_tbl = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
        .args(["--config", inv_ok.to_str().unwrap(), "check"])
        .env("SBM_TEST_UNSET_KIWIVM_KEY", "live-panel-secret-xyz")
        .output()
        .expect("run sbm check table");
    assert!(chk_tbl.status.success());
    let tbl_out = String::from_utf8_lossy(&chk_tbl.stdout);
    assert!(tbl_out.contains("kiwivm (env)"));
    assert!(!tbl_out.contains("778899"));
    assert!(!tbl_out.contains("live-panel-secret-xyz"));

    // Invalid control char in exported env var reports `env_invalid`, never `env_unset`.
    let chk_invalid_env = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
        .args(["--config", inv_ok.to_str().unwrap(), "check", "--json"])
        .env("SBM_TEST_UNSET_KIWIVM_KEY", "bad\nkey")
        .output()
        .expect("run sbm check with control char env");
    assert!(chk_invalid_env.status.success());
    let inv_env_val: serde_json::Value = serde_json::from_slice(&chk_invalid_env.stdout).unwrap();
    assert_eq!(
        inv_env_val["nodes"][0]["provider"]["auth_status"],
        "env_invalid"
    );

    // 3. Offline `sbm billing` CLI contract: env_unset prints full valid JSON + exits non-zero (ignores .env);
    //    all-unconfigured exits 0; `--node` unknown/unconfigured exits non-zero.
    let bill_unset = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
        .args(["--config", inv_ok.to_str().unwrap(), "billing", "--json"])
        .output()
        .expect("run sbm billing --json with unset env");
    assert!(!bill_unset.status.success());
    let bill_val: serde_json::Value =
        serde_json::from_slice(&bill_unset.stdout).expect("parse billing error JSON");
    assert_eq!(bill_val["schema_version"], 1);
    assert_eq!(bill_val["nodes"][0]["status"], "error");
    assert!(
        bill_val["nodes"][0]["error"]
            .as_str()
            .unwrap()
            .contains("SBM_TEST_UNSET_KIWIVM_KEY")
    );

    let inv_unconf = work_dir.join("provider-none.yaml");
    fs::write(
        &inv_unconf,
        r#"sing_box_version: 1.14.10
nodes:
  main:
    name: lax-a
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#,
    )
    .unwrap();
    let bill_unconf = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
        .args([
            "--config",
            inv_unconf.to_str().unwrap(),
            "billing",
            "--json",
        ])
        .output()
        .expect("run sbm billing on unconfigured inventory");
    assert!(bill_unconf.status.success());
    let unconf_val: serde_json::Value = serde_json::from_slice(&bill_unconf.stdout).unwrap();
    assert_eq!(unconf_val["nodes"][0]["status"], "unconfigured");
    for bad_node in ["missing", "main"] {
        let out = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
            .args([
                "--config",
                inv_unconf.to_str().unwrap(),
                "billing",
                "--node",
                bad_node,
            ])
            .output()
            .expect("run sbm billing --node error");
        assert!(!out.status.success(), "--node {bad_node} should fail");
    }

    // 4. Plaintext inventory MUST reject inline `api_key` without echoing the secret.
    let inv_plain_secret = work_dir.join("provider-plain-secret.yaml");
    let inline_yaml = r#"sing_box_version: 1.14.10
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    provider:
      type: kiwivm
      veid: "778899"
      api_key: plaintext-not-allowed
    tls:
      enabled: false
"#;
    fs::write(&inv_plain_secret, inline_yaml).unwrap();
    let chk_bad = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
        .args(["--config", inv_plain_secret.to_str().unwrap(), "check"])
        .output()
        .expect("run sbm check on plaintext inline api_key");
    assert!(!chk_bad.status.success());
    let bad_stderr = String::from_utf8_lossy(&chk_bad.stderr);
    assert!(bad_stderr.contains("SOPS-encrypted"));
    assert!(!bad_stderr.contains("plaintext-not-allowed"));

    // 5. Unix-only end-to-end loader provenance & non-UTF-8 env checks:
    //    a synthetic stub `sops` binary proves `load_file_with_dotenv` permits inline `api_key`
    //    for decrypted `.sops.yaml` and `.sops.yml` files while never leaking the secret.
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let bad_utf8 = OsStr::from_bytes(b"bad-\xff-key");
        let chk_non_utf8 = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
            .args(["--config", inv_ok.to_str().unwrap(), "check", "--json"])
            .env("SBM_TEST_UNSET_KIWIVM_KEY", bad_utf8)
            .output()
            .expect("run sbm check with non-UTF-8 env");
        assert!(chk_non_utf8.status.success());
        let non_utf8_val: serde_json::Value = serde_json::from_slice(&chk_non_utf8.stdout).unwrap();
        assert_eq!(
            non_utf8_val["nodes"][0]["provider"]["auth_status"],
            "env_invalid"
        );

        let fake_bin = root.join("fake-bin");
        fs::create_dir_all(&fake_bin).unwrap();
        let fake_sops = fake_bin.join("sops");
        fs::write(
            &fake_sops,
            "#!/bin/sh\n[ \"$1\" = \"--decrypt\" ] || exit 2\nsed -e 's/ENC\\[AES256_GCM,data:mock-api-key\\]/plaintext-not-allowed/' -e '/^sops:/,$d' \"$2\"\n",
        )
        .unwrap();
        fs::set_permissions(&fake_sops, fs::Permissions::from_mode(0o755)).unwrap();
        let test_path = match std::env::var_os("PATH") {
            Some(existing) => {
                let mut joined = fake_bin.as_os_str().to_os_string();
                joined.push(":");
                joined.push(existing);
                joined
            }
            None => fake_bin.as_os_str().to_os_string(),
        };

        let encrypted_sops_yaml = format!(
            "{}\nsops:\n  version: \"3.9.0\"\n",
            inline_yaml.replace("plaintext-not-allowed", "ENC[AES256_GCM,data:mock-api-key]")
        );
        for suffix in ["inventory.sops.yaml", "inventory.sops.yml"] {
            let sops_inv = work_dir.join(suffix);
            fs::write(&sops_inv, &encrypted_sops_yaml).unwrap();
            let chk_sops = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
                .env("PATH", &test_path)
                .args(["--config", sops_inv.to_str().unwrap(), "check", "--json"])
                .output()
                .expect("run sbm check on SOPS fixture");
            assert!(
                chk_sops.status.success(),
                "{suffix} failed: {}",
                String::from_utf8_lossy(&chk_sops.stderr)
            );
            let sops_stdout = String::from_utf8_lossy(&chk_sops.stdout);
            assert!(!sops_stdout.contains("plaintext-not-allowed"));
            let sops_val: serde_json::Value = serde_json::from_str(&sops_stdout).unwrap();
            assert_eq!(sops_val["nodes"][0]["provider"]["inline_api_key"], true);
            assert_eq!(sops_val["nodes"][0]["provider"]["auth_status"], "sops");
        }

        // Selective-encryption SOPS file leaving api_key plaintext must be rejected before decrypt.
        let partial_sops = work_dir.join("partial.sops.yaml");
        fs::write(
            &partial_sops,
            format!("{inline_yaml}\nsops:\n  version: \"3.9.0\"\n"),
        )
        .unwrap();
        let chk_partial = isolated_sbm_cmd(sbm_bin, &work_dir, &home_dir)
            .env("PATH", &test_path)
            .args([
                "--config",
                partial_sops.to_str().unwrap(),
                "check",
                "--json",
            ])
            .output()
            .expect("run sbm check on partially encrypted SOPS fixture");
        assert!(!chk_partial.status.success());
        assert!(
            String::from_utf8_lossy(&chk_partial.stderr).contains("not encrypted"),
            "{}",
            String::from_utf8_lossy(&chk_partial.stderr)
        );
    }

    let _ = fs::remove_dir_all(&root);
}
