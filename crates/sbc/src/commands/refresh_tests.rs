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

use sbc_core::service::ServiceManager;
use sbc_core::update::UpdateExecutor;
use std::sync::atomic::AtomicBool;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn piped_install_only_animates_when_requested_and_clears_before_errors() {
    use std::io::Write;
    use std::process::Stdio;

    let (link, server, _) = serve(Vec::new(), "revoked", false).await;
    let home = std::env::temp_dir().join(format!("sbc-progress-{}", std::process::id()));
    for (hint, json) in [
        (None, false),
        (Some("0"), false),
        (Some("1"), true),
        (Some("1"), false),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbc"));
        cmd.args(["install", "--no-rc"])
            .env_remove("SBC_PROGRESS")
            .env_remove("NO_COLOR")
            .env("LC_ALL", "C")
            .env("TERM", "xterm")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for key in ["HOME", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_DATA_HOME"] {
            cmd.env(key, &home);
        }
        if let Some(value) = hint {
            cmd.env("SBC_PROGRESS", value);
        }
        if json {
            cmd.arg("--json");
        }
        let mut child = cmd.spawn().unwrap();
        writeln!(child.stdin.take().unwrap(), "{link}").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        for stream in [&stdout, &stderr] {
            assert!(!stream.contains('\x1b') && !stream.contains("Gs7Ne0JyRFlItsrdAAky8w"));
        }
        assert!(!stdout.contains('\r'));
        let animated = !json && hint == Some("1");
        assert_eq!(stderr.contains('\r'), animated);
        assert_eq!(stderr.contains("Fetching subscription"), animated);
        if json {
            assert!(stderr.is_empty());
            let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert!(value["error"].as_str().unwrap().contains("HTTP 404"));
        } else {
            assert!(stdout.is_empty());
            assert!(stderr.rsplit('\r').next().unwrap().contains("HTTP 404"));
            if animated {
                let (frames, _) = stderr.rsplit_once('\r').unwrap();
                assert!(frames.is_ascii());
                assert!(frames.rsplit('\r').next().unwrap().trim().is_empty());
            }
        }
    }
    server.abort();
}

#[derive(Default)]
struct Service {
    active: AtomicBool,
    starts: AtomicUsize,
    stops: AtomicUsize,
    restarts: AtomicUsize,
    fail: AtomicBool,
    storage: Option<ClientStorage>,
    owner: std::sync::Mutex<Option<sbc_core::paths::FileLock>>,
}

impl ServiceManager for Service {
    fn install(&self) -> Result<(), String> {
        panic!("unexpected install")
    }
    fn start(&self) -> Result<(), String> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.activate()
    }
    fn stop(&self) -> Result<(), String> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        self.active.store(false, Ordering::SeqCst);
        self.owner.lock().unwrap().take();
        Ok(())
    }
    fn remove(&self) -> Result<(), String> {
        panic!("unexpected remove")
    }
    fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }
    fn restart(&self) -> Result<(), String> {
        self.restarts.fetch_add(1, Ordering::SeqCst);
        self.activate()
    }
}
impl Service {
    fn assert_not_started(&self) {
        assert_eq!(self.starts.load(Ordering::SeqCst), 0);
        assert_eq!(self.restarts.load(Ordering::SeqCst), 0);
    }
    fn activate(&self) -> Result<(), String> {
        let fail = self.fail.load(Ordering::SeqCst);
        self.active.store(!fail, Ordering::SeqCst);
        if fail {
            Err("fixture restart failed".into())
        } else {
            // The receipt is independent of the restart request itself.
            if let Some(storage) = &self.storage {
                let layout = storage.layout();
                let state = storage.load_state().unwrap();
                assert!(state.pending_activation_retry);
                fs::create_dir_all(layout.runtime_dir()).unwrap();
                *self.owner.lock().unwrap() =
                    Some(sbc_core::paths::FileLock::acquire(&layout.proxy_lock()).unwrap());
                fs::write(layout.pid_file(), "12345").unwrap();
                fs::write(
                    layout.runtime_dir().join("proxy.snapshot"),
                    format!("12345 {}", state.proxy_revision().unwrap()),
                )
                .unwrap();
            }
            Ok(())
        }
    }
}

fn executor<'a>(
    storage: &'a ClientStorage,
    service: &'a Service,
    key: &'a str,
) -> UpdateExecutor<'a> {
    UpdateExecutor {
        storage,
        service,
        keys: vec![key],
        current_exe: env!("CARGO_BIN_EXE_sbc").into(),
    }
}

// Exercise a real candidate process without serving a full debug binary on
// every Unix fixture request. The native lifecycle fixture serves the real exe.
fn candidate_bytes() -> Vec<u8> {
    #[cfg(unix)]
    return format!(
        "#!/bin/sh\nexec '{}' \"$@\"\n",
        env!("CARGO_BIN_EXE_sbc").replace('\'', "'\\''")
    )
    .into_bytes();
    #[cfg(windows)]
    return fs::read(env!("CARGO_BIN_EXE_sbc")).unwrap();
}

const SEED: [u8; 32] = [0x43; 32];

fn fixture_version() -> &'static str {
    if cfg!(windows) {
        sbc_core::model::build_version()
    } else {
        "0.8.0"
    }
}

fn service_bytes() -> &'static [u8] {
    static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BYTES.get_or_init(|| fs::read(env!("CARGO_BIN_EXE_sbc-host")).unwrap())
}

fn host_archive(cli: &[u8]) -> Vec<u8> {
    if cfg!(windows) {
        let os = Layout::current_os();
        return host_zip(&[
            (os.host_service_entry(), service_bytes()),
            (os.host_cli(), cli),
        ]);
    }
    host_tar(&[(b"sbc", tar::EntryType::Regular, cli)])
}

fn host_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in entries {
        zip.start_file(
            *name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn host_tar(entries: &[(&[u8], tar::EntryType, &[u8])]) -> Vec<u8> {
    use flate2::{Compression, write::GzEncoder};
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (path, kind, bytes) in entries {
        let mut h = tar::Header::new_gnu();
        h.as_mut_bytes()[..path.len()].copy_from_slice(path);
        h.set_size(bytes.len() as u64);
        h.set_mode(0o755);
        h.set_entry_type(*kind);
        h.set_cksum();
        tar.append(&h, *bytes).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

fn host_snapshot(cli: &[u8]) -> sbc_core::storage::HostSnapshot {
    let os = Layout::current_os();
    let files = os
        .host_members()
        .iter()
        .map(|&name| {
            (
                name.into(),
                sha256_hex(if name == os.host_cli() {
                    cli
                } else {
                    service_bytes()
                }),
            )
        })
        .collect();
    sbc_core::storage::HostSnapshot {
        archive_sha256: sha256_hex(&host_archive(cli)),
        files,
    }
}

#[test]
fn malicious_signed_hosts_leave_installation_untouched() {
    use sbm_model::ClientOs;
    use tar::EntryType::{Link, Regular, Symlink};
    let root = std::env::temp_dir().join(format!("sbc-invalid-host-{}", std::process::id()));
    let layout = Layout::in_dir(&root);
    let storage = ClientStorage::new(layout.clone());
    storage.save_state(&ClientState::default()).unwrap();
    sbc_core::paths::write_file_atomic(&layout.sbc_binary(), b"original", 0o755).unwrap();
    let state = fs::read(layout.state_file()).unwrap();
    let reject = |os: ClientOs, bytes: Vec<u8>| {
        let artifact = ManifestArtifact {
            kind: ArtifactKind::Sbc,
            platform: None,
            tag: None,
            path: os.host_archive_portal_path("fixture"),
            sha256: sha256_hex(&bytes),
            size: bytes.len() as u64,
        };
        assert!(sbc_core::store::StagedHost::from_archive(&layout, os, &artifact, &bytes).is_err());
        assert_eq!(fs::read(layout.state_file()).unwrap(), state);
        assert_eq!(fs::read(layout.sbc_binary()).unwrap(), b"original");
        assert_eq!(fs::read_dir(layout.cli_dir()).unwrap().count(), 1);
        assert!(
            !fs::read_dir(&layout.data)
                .unwrap()
                .flatten()
                .any(|p| p.file_name().to_string_lossy().starts_with(".stage-"))
        );
    };
    let unix = if cfg!(unix) {
        Layout::current_os()
    } else {
        ClientOs::Linux
    };
    for (name, kind) in [
        ("../sbc", Regular),
        ("./sbc", Regular),
        ("sbc", Symlink),
        ("sbc", Link),
    ] {
        reject(unix, host_tar(&[(name.as_bytes(), kind, b"bad")]));
    }
    reject(
        unix,
        host_tar(&[(b"sbc", Regular, b"x"), (b"extra", Regular, b"x")]),
    );
    let mut junk = host_tar(&[(b"sbc", Regular, b"x")]);
    junk.push(1);
    reject(unix, junk);
    let windows = ClientOs::Windows;
    reject(windows, host_zip(&[("sbc.exe", b"x")]));
    let zip = host_zip(&[("sbc.exe", b"x"), ("sbc-host.exe", b"y")]);
    let cd = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let mut duplicate = zip.clone();
    let record = duplicate[cd..cd + 53].to_vec();
    let end = duplicate.len() - 22;
    let size = (end - cd + record.len()) as u32;
    duplicate[end + 12..end + 16].copy_from_slice(&size.to_le_bytes());
    duplicate.splice(end..end, record);
    reject(windows, duplicate);
    for local in [true, false] {
        let mut unicode = zip.clone();
        let end = unicode.len() - 22;
        let (pos, offset) = if local {
            let second = cd + 53 + 42;
            let next = u32::from_le_bytes(unicode[second..second + 4].try_into().unwrap()) + 4;
            unicode[second..second + 4].copy_from_slice(&next.to_le_bytes());
            unicode[end + 16..end + 20].copy_from_slice(&((cd + 4) as u32).to_le_bytes());
            (28, 37)
        } else {
            unicode[end + 12..end + 16].copy_from_slice(&((end - cd + 4) as u32).to_le_bytes());
            (cd + 30, cd + 53)
        };
        unicode[pos..pos + 2].copy_from_slice(&4u16.to_le_bytes());
        unicode.splice(offset..offset, [0x75, 0x70, 0, 0]);
        reject(windows, unicode);
    }
    let mut corrupt = zip;
    corrupt[37] ^= 1;
    reject(windows, corrupt);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(windows)]
#[test]
fn staged_windows_host_reports_the_signed_version_in_an_isolated_profile() {
    let path = Path::new(env!("CARGO_BIN_EXE_sbc-host"));
    sbc_core::store::probe_windows_host(path, fixture_version()).unwrap();
    assert!(sbc_core::store::probe_windows_host(path, "wrong-version").is_err());
}

#[test]
fn windows_headers_reject_zip64_offset_aliases_and_sentinels() {
    use std::io::Cursor;
    let os = sbm_model::ClientOs::Windows;
    let zip = host_zip(&[(os.host_cli(), b"x"), (os.host_service_entry(), b"y")]);
    let check = |bytes: &[u8]| sbm_model::check_windows_headers(&mut Cursor::new(bytes));
    check(&zip).unwrap();
    let end = zip.len() - 22;
    let cd = u32::from_le_bytes(zip[end + 16..end + 20].try_into().unwrap()) as usize;
    let second = cd + 46 + os.host_cli().len();
    // A ZIP64 offset of zero aliases the first local record even though the
    // second central record still has its original literal offset.
    for local in [false, true] {
        let mut alias = zip.clone();
        let (length, at) = if local {
            alias[end + 16..end + 20].copy_from_slice(&((cd + 12) as u32).to_le_bytes());
            let offset =
                u32::from_le_bytes(alias[second + 42..second + 46].try_into().unwrap()) as usize;
            (offset + 28, offset + 30 + os.host_service_entry().len())
        } else {
            alias[end + 12..end + 16].copy_from_slice(&((end - cd + 12) as u32).to_le_bytes());
            (second + 30, end)
        };
        alias[length..length + 2].copy_from_slice(&12u16.to_le_bytes());
        alias.splice(at..at, [1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(check(&alias).unwrap_err().to_string().contains("ZIP64"));
    }
    for (offset, width) in [
        (18, 4),
        (22, 4),
        (cd + 20, 4),
        (cd + 24, 4),
        (cd + 34, 2),
        (cd + 42, 4),
        (end + 8, 2),
        (end + 10, 2),
        (end + 12, 4),
        (end + 16, 4),
    ] {
        let mut invalid = zip.clone();
        invalid[offset..offset + width].fill(0xff);
        assert!(check(&invalid).is_err());
    }
}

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
            "sbc_version":"0.8.0","minimum_sbc_version":floor,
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

#[derive(Default)]
struct Requests {
    envelopes: AtomicUsize,
    not_modified: AtomicUsize,
    usage: AtomicUsize,
    usage_core_versions: std::sync::Mutex<Vec<String>>,
    sbc: AtomicUsize,
    core: AtomicUsize,
    rules: AtomicUsize,
}

async fn serve(
    rules: Vec<u8>,
    etag: &'static str,
    include_edge: bool,
) -> (String, tokio::task::JoinHandle<()>, Arc<Requests>) {
    serve_with_archive(rules, etag, include_edge, None).await
}

async fn serve_with_archive(
    rules: Vec<u8>,
    etag: &'static str,
    include_edge: bool,
    archive: Option<Vec<u8>>,
) -> (String, tokio::task::JoinHandle<()>, Arc<Requests>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let link = format!(
        "http://{}/sub/Gs7Ne0JyRFlItsrdAAky8w",
        listener.local_addr().unwrap()
    );
    let mut manifest = ClientManifest {
        version: if etag == "old-manifest" {
            1
        } else {
            MANIFEST_VERSION
        },
        build_id: etag.into(),
        sbc_version: fixture_version().into(),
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
    if archive.is_none() {
        // This core is older than the installation in upgrade fixtures.
        manifest.artifacts.push(ManifestArtifact {
            kind: ArtifactKind::SingBox,
            platform: Some(sbc_core::paths::current_platform_tag().into()),
            tag: None,
            path: "sing-box/fixture.tar.gz".into(),
            size: 1,
            sha256: sha256_hex(b"x"),
        });
    }
    if etag == "missing-role" {
        manifest.artifacts.remove(0);
    }
    if etag == "rollback-core" {
        manifest.sing_box_version = "1.14.2".into();
    }
    if etag == "incompatible" {
        manifest.minimum_sing_box_version = "9.0.0".into();
    }
    let cli = match etag {
        "candidate-fails" => b"#!/bin/sh\nexit 42\n".to_vec(),
        "no-receipt" => b"#!/bin/sh\nexit 0\n".to_vec(),
        _ => candidate_bytes(),
    };
    let sbc_bytes = host_archive(&cli);
    let host_path =
        Layout::current_os().host_archive_portal_path(sbc_core::paths::current_platform_tag());
    let host_suffix = format!("/{host_path}");
    manifest.artifacts.push(ManifestArtifact {
        kind: ArtifactKind::Sbc,
        platform: Some(sbc_core::paths::current_platform_tag().into()),
        tag: None,
        path: host_path,
        size: sbc_bytes.len() as u64,
        sha256: sha256_hex(&sbc_bytes),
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
        "0.7.0"
    };
    let mut envelope = fixture_envelope(floor, include_edge);
    if etag == "notes" {
        envelope.nodes[0].note = Some("new note".into());
    }
    let envelope = serde_json::to_vec(&envelope).unwrap();
    let requests = Arc::new(Requests::default());
    let counts = Arc::clone(&requests);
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
            for (key, value) in req.lines().filter_map(|line| line.split_once(':')) {
                if path.ends_with("/usage") && key.eq_ignore_ascii_case("x-sbc-core-version") {
                    counts
                        .usage_core_versions
                        .lock()
                        .unwrap()
                        .push(value.trim().into());
                }
                if path.ends_with(&host_suffix) || path.ends_with("/fixture.tar.gz") {
                    assert!(!key.eq_ignore_ascii_case("user-agent"));
                    assert!(!key.eq_ignore_ascii_case("x-sbc-core-version"));
                }
            }
            for (suffix, counter) in [
                ("?format=sbc", &counts.envelopes),
                ("/usage", &counts.usage),
                (host_suffix.as_str(), &counts.sbc),
                ("/fixture.tar.gz", &counts.core),
                (".srs", &counts.rules),
            ] {
                if path.ends_with(suffix) {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
            let (status, body): (&str, &[u8]) = if path.ends_with("?format=sbc") {
                let request = req.to_ascii_lowercase();
                if etag == "revoked" {
                    ("404 Not Found", &[])
                } else if etag == "unexpected-304"
                    || (etag == "second" && request.contains("if-none-match:"))
                    || request.contains(&format!("if-none-match: \"{etag}\""))
                {
                    counts.not_modified.fetch_add(1, Ordering::Relaxed);
                    ("304 Not Modified", &[])
                } else {
                    ("200 OK", &envelope)
                }
            } else if path.ends_with("/manifest.json") && etag == "catalog-down" {
                ("503 Service Unavailable", &[])
            } else if path.ends_with("/manifest.json") {
                ("200 OK", &manifest)
            } else if path.ends_with("/manifest.json.sig") {
                ("200 OK", signature.as_bytes())
            } else if path.ends_with("/quota") && etag == "pure-edge" {
                ("200 OK", br#"{"version":1,"observed_at":"2026-01-01T00:00:00Z","timezone":"UTC","nodes":[{"node_id":"edge","decision":"suspended","enforcement":"verified","observation":"healthy","node_blocked":true,"resume_date":"2099-01-01","reset_at_unix":4070908800}]}"#)
            } else if path.ends_with("/quota") && etag == "clear-quota" {
                ("200 OK", br#"{"version":1,"observed_at":"2026-01-01T00:00:00Z","timezone":"UTC","nodes":[]}"#)
            } else if path.ends_with("/quota") && etag == "split-quota-503" {
                ("503 Service Unavailable", &[])
            } else if path.ends_with("/usage")
                && matches!(etag, "legacy-quota" | "clear-quota" | "split-quota-503")
            {
                ("200 OK", br#"{"version":1,"cycle_start":"start","cycle_end":"end","timezone":"UTC","upload_bytes":1,"download_bytes":2,"total_bytes":3,"updated_at":"new","quota_protected_nodes":[{"node_id":"main","decision":"suspended","enforcement":"verified","observation":"healthy","resume_date":"2099-01-01"}]}"#)
            } else if path.ends_with("/usage") && etag == "usage" {
                ("200 OK", br#"{"version":1,"cycle_start":"start","cycle_end":"end","timezone":"UTC","upload_bytes":1,"download_bytes":2,"total_bytes":3,"updated_at":"new"}"#)
            } else if path.ends_with("/usage") && matches!(etag, "disabled" | "pure-edge") {
                ("404 Not Found", &[])
            } else if path.ends_with("/usage") && etag == "malformed" {
                ("200 OK", b"invalid")
            } else if path.ends_with("/usage") {
                ("503 Service Unavailable", &[])
            } else if path.ends_with(&host_suffix) && etag == "tampered-sbc" {
                ("200 OK", b"unverified")
            } else if path.ends_with(&host_suffix) {
                ("200 OK", &sbc_bytes)
            } else if path.ends_with("/fixture.tar.gz") {
                ("200 OK", archive.as_ref().unwrap())
            } else if path.ends_with(".srs") && etag == "rules-down" {
                ("503 Service Unavailable", &[])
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

fn publish_core(layout: &Layout, bytes: &[u8], path: &str) -> sbc_core::storage::CoreSnapshot {
    let artifact = ManifestArtifact {
        kind: ArtifactKind::SingBox,
        platform: Some(sbc_core::paths::current_platform_tag().into()),
        tag: None,
        path: path.into(),
        size: bytes.len() as u64,
        sha256: sha256_hex(bytes),
    };
    sbc_core::store::StagedCore::from_archive(layout, &artifact, bytes)
        .unwrap()
        .publish(layout)
        .unwrap()
}

#[cfg(unix)]
fn pack(script: &[u8]) -> Vec<u8> {
    use flate2::{Compression, write::GzEncoder};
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

#[cfg(unix)]
#[tokio::test]
async fn upgrade_repairs_missing_core_and_damaged_libraries_without_losing_tun() {
    use sbc_core::paths::write_file_atomic;
    use std::os::unix::fs::MetadataExt;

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
    let service = Service::default();
    let executor = executor(&storage, &service, &key);
    let upgrade = || executor.upgrade();
    write_file_atomic(&layout.sbc_binary(), b"fixture sbc", 0o755).unwrap();
    let script_old = b"#!/bin/sh\ngrep inbounds >/dev/null\n";
    let bare = layout.data.join("bin/sing-box");
    write_file_atomic(&bare, script_old, 0o755).unwrap();
    let initial_core = publish_core(&layout, &pack(script_old), "fixture.tar.gz");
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
            active_core: Some(initial_core),
            installed_sbc_version: Some("0.7.0".into()),
            installed_sing_box_version: Some("1.14.3".into()),
            ..Default::default()
        })
        .unwrap();
    executor.refresh(None).await.unwrap();
    assert_eq!(requests.envelopes.swap(0, Ordering::Relaxed), 1);
    let mut before = storage.load_state().unwrap();
    before.active_core = None;
    storage.save_state(&before).unwrap();
    assert!(
        storage
            .resolve_active_core_binary(&before)
            .unwrap_err()
            .contains("sbc upgrade")
    );
    assert!(
        executor
            .refresh(None)
            .await
            .unwrap_err()
            .contains("sbc upgrade")
    );
    assert_eq!(requests.envelopes.swap(0, Ordering::Relaxed), 1);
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
    assert_eq!(requests.envelopes.load(Ordering::Relaxed), 0);
    assert_eq!(fs::read(&bare).unwrap(), script_old);
    portal.abort();

    let script = br#"#!/bin/sh
test "$1" = check && test "$5" = stdin && test -f "${0%/*}/libcronet.so" && grep inbounds >/dev/null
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

    assert_eq!(requests.envelopes.load(Ordering::Relaxed), 0);

    // A bare binary is never a substitute for the selected object.
    fs::write(&bare, b"not executable").unwrap();
    executor.refresh(None).await.unwrap();
    let library = binary.with_file_name("libcronet.so");
    fs::write(&library, b"corrupt").unwrap();
    assert!(executor.refresh(None).await.is_err());
    assert!(upgrade().await.unwrap().sing_box_updated);
    assert_eq!(fs::read(&library).unwrap(), b"companion");
    assert_eq!(storage.load_state().unwrap().active_core, after.active_core);
    fs::remove_file(&binary).unwrap();
    assert!(upgrade().await.unwrap().sing_box_updated);
    storage.resolve_active_core_binary(&after).unwrap();
    portal.abort();

    // A rolled-back portal cannot replace an intact core or repair a damaged
    // one. A user service replacement only marks the privileged snapshot pending.
    let (link, portal, requests) = serve_with_archive(
        b"rules".to_vec(),
        "rollback-core",
        false,
        Some(pack(script_old)),
    )
    .await;
    creds.subscription_link = Secret::from(link);
    storage.save_credentials(&creds).unwrap();
    let mut applied = storage.load_state().unwrap();
    applied.active_tun.as_mut().unwrap().tun_update_available = false;
    storage.save_state(&applied).unwrap();
    fs::remove_file(layout.sbc_binary()).unwrap();
    let summary = upgrade().await.unwrap();
    assert!(summary.sbc_updated && !summary.sing_box_updated && summary.tun_reapply_needed);
    assert_eq!(summary.sing_box_version, "1.14.3");
    assert_eq!(storage.load_state().unwrap().active_core, after.active_core);
    fs::write(&library, b"corrupt").unwrap();
    assert!(upgrade().await.unwrap_err().contains("refusing downgrade"));
    assert_eq!(requests.envelopes.load(Ordering::Relaxed), 0);
    fs::write(&library, b"companion").unwrap();
    portal.abort();

    // A different signed archive at equal version cannot authorize even a repair.
    let (link, portal, _) =
        serve_with_archive(b"rules".to_vec(), "other", false, Some(pack(script_old))).await;
    creds.subscription_link = Secret::from(link);
    storage.save_credentials(&creds).unwrap();
    let pinned = storage.load_state().unwrap();
    for damaged in [false, true] {
        if damaged {
            fs::write(&binary, b"damaged").unwrap();
        }
        let bytes = fs::read(&binary).unwrap();
        assert!(upgrade().await.unwrap_err().contains("different digest"));
        assert_eq!(storage.load_state().unwrap(), pinned);
        assert_eq!(fs::read(&binary).unwrap(), bytes);
    }
    portal.abort();
    fs::remove_dir_all(root).unwrap();
}

// A fake core makes every check observable. Real sing-box rejection, role
// binding, selector fallback, and envelope compatibility are tested below.
#[cfg(unix)]
mod boundaries {
    use super::*;
    use sbc_core::notify::{DeliveryOutcome, DesktopNotifier};
    use sbc_core::paths::{FileLock, write_file_atomic};
    use sbc_core::supervisor::{MaintenanceRunner, ProxySnapshot, Tick};
    use sbc_core::trust::SubscriptionLink;
    use sbc_core::update::{ActivationStatus, ScheduledOutcome, UpdateIntent, UpgradeNotice};
    use sbc_platform::UpdateMaintenance;

    struct Fixture {
        root: PathBuf,
        original_binary: PathBuf,
        storage: ClientStorage,
        server: tokio::task::JoinHandle<()>,
        requests: Arc<Requests>,
        key: String,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.abort();
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    impl Fixture {
        async fn new(case: &'static str, with_subscription: bool) -> Self {
            let root = std::env::temp_dir().join(format!(
                "sbc-update-{}-{case}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let layout = Layout::in_dir(&root);
            let storage = ClientStorage::new(layout.clone());
            let archive = if case == "raised-floor" {
                pack(
                    br#"#!/bin/sh
set -eu
grep inbounds >/dev/null
checks="$3/../checks"
set -- "$3"/rules/*.srs
echo "$#" >> "$checks"
test "$#" = 1 && grep -qx 'new rules' "$1"
"#,
                )
            } else {
                pack(b"#!/bin/sh\ngrep . >/dev/null\n")
            };
            let initial = pack(
                b"#!/bin/sh\necho check >> \"${0%/*}/../../sing-box.calls\"\ngrep . >/dev/null\n",
            );
            let core = publish_core(&layout, &initial, "fixture.tar.gz");
            let original_binary = layout.core_snapshot_binary(&core.content_id).unwrap();
            let replace_core = matches!(
                case,
                "raised-floor" | "candidate-fails" | "no-receipt" | "interrupt" | "core-only"
            );
            let archive = if replace_core { archive } else { initial };
            let (link, server, requests) =
                serve_with_archive(b"new rules".to_vec(), case, false, Some(archive)).await;
            let id = SubscriptionLink::parse(&link).unwrap().link_id();
            storage
                .save_credentials(&fixture_credentials(link))
                .unwrap();
            storage
                .save_config(&ClientConfig {
                    capture_mode: CaptureMode::Proxy,
                    auth_mode: AuthMode::Off,
                    active_node: Some("edge".into()),
                    ..Default::default()
                })
                .unwrap();
            let mut state = ClientState {
                link_id: Some(id),
                installed_sbc_version: Some("0.7.0".into()),
                active_host: Some(host_snapshot(b"old sbc")),
                active_core: Some(core),
                installed_sing_box_version: Some(
                    if replace_core { "1.14.2" } else { "1.14.3" }.into(),
                ),
                ..Default::default()
            };
            if with_subscription {
                state.envelope = Some(fixture_envelope("0.7.0", true));
                state.etag = (case != "unexpected-304").then(|| "\"previous\"".into());
                let digest = sha256_hex(b"old rules");
                state.rule_role_digests = sbm_config::REQUIRED_CLIENT_RULE_TAGS
                    .map(|r| (r.to_string(), digest.clone()))
                    .into();
                write_file_atomic(
                    &layout.rules_dir().join(format!("{digest}.srs")),
                    b"old rules",
                    0o600,
                )
                .unwrap();
            }
            storage.save_state(&state).unwrap();
            write_file_atomic(&layout.sbc_binary(), b"old sbc", 0o755).unwrap();
            Self {
                original_binary,
                root,
                storage,
                server,
                requests,
                key: encode_key_b64(&public_key_from_seed(&SEED)),
            }
        }

        fn committed(&self) -> Vec<Vec<u8>> {
            let l = self.storage.layout();
            [
                l.config_file(),
                l.credentials_file(),
                l.state_file(),
                l.sbc_binary(),
                self.original_binary.clone(),
            ]
            .map(|path| fs::read(path).unwrap())
            .into()
        }

        fn calls(&self) -> usize {
            fs::read_to_string(self.storage.layout().data.join("sing-box.calls"))
                .unwrap_or_default()
                .lines()
                .count()
        }
    }

    #[tokio::test]
    async fn emergency_refresh_keeps_only_verified_rules_and_never_turns_revocation_into_304() {
        for case in [
            "old-manifest",
            "catalog-down",
            "rules-down",
            "incompatible",
            "revoked",
            "unexpected-304",
        ] {
            let f = Fixture::new(case, true).await;
            let svc = Service::default();
            let update = executor(&f.storage, &svc, &f.key);
            let before = f.committed();
            let old = f.storage.load_state().unwrap();
            if case == "old-manifest" {
                assert!(
                    update
                        .upgrade()
                        .await
                        .unwrap_err()
                        .contains("download manifest version 1 is not supported")
                );
                assert_eq!(f.committed(), before);
                assert_eq!(f.requests.sbc.load(Ordering::Relaxed), 0);
            }
            if matches!(case, "revoked" | "unexpected-304") {
                assert!(update.refresh(None).await.is_err());
                assert_eq!(f.committed(), before);
                assert_eq!(f.calls(), 0);
                continue;
            }
            let result = update.refresh(None).await.unwrap();
            assert!(result.rules_not_updated && result.updated && result.disk_committed);
            assert_eq!(result.updated_rules, 0);
            let state = f.storage.load_state().unwrap();
            assert_eq!(state.rule_role_digests, old.rule_role_digests);
            assert_eq!(state.envelope.unwrap().nodes.len(), 1);
            assert_eq!(f.calls(), 1);
            assert_eq!(f.requests.envelopes.load(Ordering::Relaxed), 1);
            assert_eq!(
                update
                    .scheduled(UpdateIntent::ScheduledRefresh)
                    .await
                    .unwrap(),
                ScheduledOutcome::Refreshed {
                    rules_not_updated: true
                }
            );
            assert_eq!(f.calls(), 1);
            f.storage.save_state(&old).unwrap();
            let blob = f
                .storage
                .layout()
                .rules_dir()
                .join(format!("{}.srs", sha256_hex(b"old rules")));
            for corrupt in [true, false] {
                if corrupt {
                    fs::write(&blob, "bad").unwrap();
                } else {
                    fs::remove_file(&blob).unwrap();
                }
                assert!(update.refresh(None).await.is_err());
                assert_eq!(f.committed(), before);
            }
        }
    }

    #[tokio::test]
    async fn same_node_id_on_a_new_account_never_inherits_authorization() {
        let f = Fixture::new("account", true).await;
        let svc = Service::default();
        let update = executor(&f.storage, &svc, &f.key);
        let (link, server, _) = serve(b"old rules".to_vec(), "second", true).await;
        let link = SubscriptionLink::parse(&link).unwrap();
        let cfg = f.storage.load_config().unwrap();
        assert_eq!(
            f.storage.load_state().unwrap().selection(&cfg).0,
            Some("edge")
        );
        let result = update.refresh(Some(&link)).await.unwrap();
        assert!(result.subscription_verified);
        let state = f.storage.load_state().unwrap();
        assert_eq!(state.selection(&cfg), (None, None));
        assert_eq!(state.link_id.as_deref(), Some(link.link_id().as_str()));
        assert_eq!(state.etag.as_deref(), Some("\"second\""));
        assert!(state.usage.is_none());
        server.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_status_and_refresh_handle_optional_quota_independently() {
        for case in [
            "pure-edge",
            "legacy-quota",
            "clear-quota",
            "split-quota-503",
        ] {
            let f = Fixture::new(case, true).await;
            let layout = f.storage.layout();
            let mut state = f.storage.load_state().unwrap();
            state.envelope_schema_revision = sbc_core::storage::ENVELOPE_CACHE_REVISION;
            state.etag = Some(format!("\"{case}\""));
            if case == "pure-edge" {
                let env = state.envelope.as_mut().unwrap();
                env.nodes.remove(0);
                env.routing.default_node = Some("edge".into());
            } else if case == "split-quota-503" {
                // Stale empty cached /quota must not mask fresh /usage notices when /quota returns 503.
                state.quota_status = Some(sbm_model::QuotaStatus {
                    version: 1,
                    observed_at: "2026-01-01T00:00:00Z".into(),
                    timezone: "UTC".into(),
                    nodes: vec![],
                    shared_usage: vec![],
                });
                state.quota_fetched_at = Some("2026-01-01T00:00:00Z".into());
                state.quota_fetch_started_at = Some("2026-01-01T00:00:00Z".into());
            }
            f.storage.save_state(&state).unwrap();
            // Map the CLI's isolated XDG roots to the fixture, not the host profile.
            let config = f.root.join("xdg-config");
            let data = f.root.join("xdg-data");
            fs::create_dir(&config).unwrap();
            fs::create_dir(&data).unwrap();
            fs::rename(&layout.config, config.join("sbc")).unwrap();
            fs::rename(&layout.data, data.join("sbc")).unwrap();
            let run = |args: &[&str]| {
                let out = Command::new(env!("CARGO_BIN_EXE_sbc"))
                    .args(args)
                    .env_clear()
                    .env("HOME", &f.root)
                    .env("PATH", &f.root)
                    .env("XDG_CONFIG_HOME", &config)
                    .env("XDG_DATA_HOME", &data)
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{case} {args:?}: {out:?}");
                String::from_utf8(out.stdout).unwrap()
            };
            let status: serde_json::Value =
                serde_json::from_str(&run(&["status", "--json"])).unwrap();
            let text = run(&["status"]);
            if case == "pure-edge" {
                assert!(status["usage"].is_null());
                assert_eq!(status["quota_fresh"], true);
                assert_eq!(status["quota_nodes"][0]["node_id"], "edge");
                assert!(
                    text.contains("Suspended · edge")
                        && text.contains("Fetched ")
                        && !text.contains("Recorded usage"),
                    "{text}"
                );
                assert!(run(&["refresh"]).contains("Suspended · edge"));
                assert_eq!(f.requests.not_modified.load(Ordering::Relaxed), 1);
            } else {
                assert_eq!(status["usage"]["total_bytes"], 3);
                assert_eq!(status["usage_fresh"], true);
                assert_eq!(
                    status["quota_fetched_at"].is_string(),
                    matches!(case, "clear-quota" | "split-quota-503")
                );
                let expects_notice = matches!(case, "legacy-quota" | "split-quota-503");
                assert_eq!(
                    text.contains("Suspended · main"),
                    expects_notice,
                    "{case}: {text}"
                );
                assert_eq!(
                    run(&["refresh"]).contains("Suspended · main"),
                    expects_notice
                );
            }
        }
    }

    #[tokio::test]
    async fn status_and_refresh_share_usage_cache_rules() {
        for case in ["usage", "disabled", "unavailable", "malformed"] {
            let f = Fixture::new(case, true).await;
            let mut old = f.storage.load_state().unwrap();
            old.installed_sing_box_version = Some("1.14.10".into());
            old.usage_fetched_at = Some("2026-01-01T00:00:00Z".into());
            old.usage = Some(serde_json::from_value(json!({
                "version": 1, "cycle_start": "start", "cycle_end": "end", "timezone": "UTC",
                "upload_bytes": 0, "download_bytes": 2, "total_bytes": 2, "updated_at": "2025-12-31T00:00:00Z",
                "quota_protected_nodes": [{
                    "node_id": "main", "decision": "suspended", "enforcement": "verified",
                    "observation": "degraded", "resume_date": "2000-01-01"
                }]
            })).unwrap());
            f.storage.save_state(&old).unwrap();
            let status = sbc::commands::collect_status(&f.storage, true)
                .await
                .unwrap();
            assert_eq!(*f.requests.usage_core_versions.lock().unwrap(), ["1.14.10"]);
            assert_eq!(status.usage_fresh, case == "usage");
            assert!(
                status
                    .usage
                    .as_ref()
                    .is_none_or(|u| u.quota_protected_nodes.is_empty())
            );
            let check = |state: ClientState| match case {
                "usage" => {
                    let usage = state.usage.unwrap();
                    assert_eq!(usage.total_bytes, 3);
                    assert_ne!(state.usage_fetched_at.as_ref().unwrap(), &usage.updated_at);
                    assert!(state.usage_fetch_started_at.is_some());
                }
                "disabled" => assert!(
                    state.usage.is_none()
                        && state.usage_fetched_at.is_none()
                        && state.usage_fetch_started_at.is_some()
                ),
                _ => {
                    assert_eq!(state.usage, old.usage);
                    assert_eq!(state.usage_fetched_at, old.usage_fetched_at);
                }
            };
            let state = f.storage.load_state().unwrap();
            assert_eq!(status.usage_fetched_at, state.usage_fetched_at);
            check(state);
            f.storage.save_state(&old).unwrap();
            let svc = Service::default();
            executor(&f.storage, &svc, &f.key)
                .scheduled(UpdateIntent::ScheduledRefresh)
                .await
                .unwrap();
            assert_eq!(
                *f.requests.usage_core_versions.lock().unwrap(),
                ["1.14.10", "1.14.10"]
            );
            check(f.storage.load_state().unwrap());
        }
    }

    #[tokio::test]
    async fn legacy_etag_recovers_notes_without_verification_reload_or_tun_reapply() {
        let f = Fixture::new("notes", true).await;
        let svc = Service::default();
        let update = executor(&f.storage, &svc, &f.key);
        update.refresh(None).await.unwrap();
        let calls = f.calls();
        let mut state = f.storage.load_state().unwrap();
        let rev = state.proxy_revision().unwrap();
        // A v0.12 client kept the ETag but dropped the unknown wire field.
        state.envelope.as_mut().unwrap().nodes[0].note = None;
        state.envelope_schema_revision = 0;
        state.active_tun = Some(ActiveTunState {
            interface: "fixture".into(),
            api_port: 19091,
            source_hash: rev.clone(),
            ipv6_policy: "fixture".into(),
            since: "fixture".into(),
            tun_update_available: false,
        });
        svc.active.store(true, Ordering::SeqCst);
        for old in [None, Some("old note")] {
            state.envelope.as_mut().unwrap().nodes[0].note = old.map(str::to_owned);
            if old.is_some() {
                state.etag = Some("\"previous\"".into());
            }
            f.storage.save_state(&state).unwrap();
            let report = update.refresh(None).await.unwrap();
            assert!(report.disk_committed && !report.updated && !report.subscription_verified);
            assert!(!report.tun_reapply_needed);
            assert_eq!(report.activation, ActivationStatus::NotRequested);
            state = f.storage.load_state().unwrap();
            assert_eq!(state.envelope_schema_revision, 1);
            assert_eq!(
                state.envelope.as_ref().unwrap().nodes[0].note.as_deref(),
                Some("new note")
            );
            assert_eq!(state.proxy_revision().unwrap(), rev);
            assert!(!state.active_tun.as_ref().unwrap().tun_update_available);
            let hits = f.requests.not_modified.load(Ordering::Relaxed);
            update.refresh(None).await.unwrap();
            assert_eq!(f.requests.not_modified.load(Ordering::Relaxed), hits + 1);
        }
        assert_eq!(f.calls(), calls);
        assert_eq!(svc.restarts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn usage_only_and_scheduled_checks_do_not_verify_or_activate() {
        let f = Fixture::new("usage", true).await;
        let svc = Service::default();
        let update = executor(&f.storage, &svc, &f.key);
        let layout = f.storage.layout();
        let lock = FileLock::acquire(&layout.lock_file()).unwrap();
        for intent in [
            UpdateIntent::ScheduledRefresh,
            UpdateIntent::ScheduledUpgradeCheck,
        ] {
            assert_eq!(
                update.scheduled(intent).await.unwrap(),
                ScheduledOutcome::Busy
            );
        }
        drop(lock);
        let before = f.committed();
        assert_eq!(
            update
                .scheduled(UpdateIntent::ScheduledUpgradeCheck)
                .await
                .unwrap(),
            ScheduledOutcome::Checked {
                link_id: f.storage.load_state().unwrap().link_id.unwrap(),
                notice: Some(UpgradeNotice {
                    sbc_version: Some("0.8.0".into()),
                    sing_box_version: None
                }),
            }
        );
        assert_eq!(f.requests.envelopes.load(Ordering::Relaxed), 0);
        let state = f.storage.load_state().unwrap();
        let notice = state.pending_upgrade.unwrap();
        assert_eq!(notice.sbc_version.as_deref(), Some("0.8.0"));
        assert_eq!(notice.sing_box_version, None);
        assert_eq!(f.committed()[3..], before[3..]);
        assert_eq!(fs::read_dir(layout.store_dir()).unwrap().count(), 1);
        let first = update.refresh(None).await.unwrap();
        assert_eq!(first.updated_rules, 1);
        assert_eq!(f.calls(), 1);
        let mut state = f.storage.load_state().unwrap();
        state.usage = None;
        f.storage.save_state(&state).unwrap();
        svc.active.store(true, Ordering::SeqCst);
        let only = update.refresh(None).await.unwrap();
        assert!(only.disk_committed && !only.updated && !only.subscription_verified);
        assert_eq!(only.activation, ActivationStatus::NotRequested);
        assert_eq!(
            f.storage.load_state().unwrap().usage.unwrap().total_bytes,
            3
        );
        assert_eq!(f.calls(), 1);
        assert_eq!(svc.restarts.load(Ordering::SeqCst), 0);
    }

    struct Notifier<F>(F);

    impl<F: Fn(&UpgradeNotice) -> DeliveryOutcome + Send + Sync> DesktopNotifier for Notifier<F> {
        fn notify_upgrade(&self, notice: &UpgradeNotice) -> DeliveryOutcome {
            (self.0)(notice)
        }
    }

    // Keep the loopback portal running while the synchronous supervisor callbacks
    // drive their own current-thread runtimes.
    fn portal_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
    }

    impl Fixture {
        fn maintenance<F>(&self, notify: F) -> UpdateMaintenance<Service, Notifier<F>>
        where
            F: Fn(&UpgradeNotice) -> DeliveryOutcome + Send + Sync,
        {
            let mut runner =
                UpdateMaintenance::new(self.storage.clone(), Service::default(), Notifier(notify));
            runner.keys = Some(vec![self.key.clone()]);
            runner.now_unix = Arc::new(|| 100);
            runner
        }
    }

    #[test]
    fn signed_checks_project_the_verified_link_and_repeat_a_noop_at_seven_days() {
        let rt = portal_runtime();
        for (sbc, core) in [(true, false), (false, true), (true, true), (false, false)] {
            let f = rt.block_on(Fixture::new("scheduled", true));
            let mut state = f.storage.load_state().unwrap();
            let link_id = state.link_id.replace("previous".into()).unwrap();
            state.pending_activation_retry = true;
            if !sbc {
                state.installed_sbc_version = Some("0.8.0".into());
                state.active_host = None;
            }
            if core {
                state.installed_sing_box_version = Some("1.14.2".into());
            }
            f.storage.save_state(&state).unwrap();
            let notice = (sbc || core).then(|| UpgradeNotice {
                sbc_version: sbc.then(|| "0.8.0".into()),
                sing_box_version: core.then(|| "1.14.3".into()),
            });
            let calls = AtomicUsize::new(0);
            let mut runner = f.maintenance(|target| {
                assert_eq!(Some(target), notice.as_ref());
                calls.fetch_add(1, Ordering::Relaxed);
                DeliveryOutcome::Accepted
            });
            let check = || {
                let update = executor(&f.storage, &runner.service, &f.key);
                assert_eq!(
                    rt.block_on(update.scheduled(UpdateIntent::ScheduledUpgradeCheck))
                        .unwrap(),
                    ScheduledOutcome::Checked {
                        link_id: link_id.clone(),
                        notice: notice.clone()
                    }
                );
            };
            check();
            assert_eq!(runner.run_upgrade_check(), Ok(Tick::Done));
            // Make a spurious CommitState observable even within one wall-clock second.
            let mut first = f.storage.load_state().unwrap();
            if let Some(pending) = &mut first.pending_upgrade {
                pending.checked_at = "2000-01-01T00:00:00Z".into();
                f.storage.save_state(&first).unwrap();
            }
            runner.now_unix = Arc::new(|| 100 + 604_799);
            assert_eq!(runner.run_upgrade_check(), Ok(Tick::Done));
            assert_eq!(calls.load(Ordering::Relaxed), usize::from(sbc || core));
            runner.now_unix = Arc::new(|| 100 + 604_800);
            check();
            assert_eq!(runner.run_upgrade_check(), Ok(Tick::Done));
            assert_eq!(calls.load(Ordering::Relaxed), 2 * usize::from(sbc || core));
            let after = f.storage.load_state().unwrap();
            assert!(after.pending_activation_retry);
            assert_eq!(after.pending_upgrade, first.pending_upgrade);
            assert_eq!(f.calls(), 0);
            runner.service.assert_not_started();
            assert_eq!(runner.service.stops.load(Ordering::Relaxed), 0);
            for requests in [
                &f.requests.sbc,
                &f.requests.core,
                &f.requests.rules,
                &f.requests.envelopes,
                &f.requests.usage,
            ] {
                assert_eq!(requests.load(Ordering::Relaxed), 0);
            }
        }
    }

    #[test]
    fn failed_disabled_and_busy_checks_leave_desktop_receipts_alone() {
        use sbc_core::storage::UpgradeMode;
        let rt = portal_runtime();
        for case in ["wrong-signature", "catalog-down"] {
            let f = rt.block_on(Fixture::new(case, true));
            let layout = f.storage.layout();
            let receipt = layout.desktop_notify_receipt_file();
            write_file_atomic(&receipt, b"unchanged", 0o600).unwrap();
            let runner = f.maintenance(|_| panic!("unexpected notification"));
            let update = executor(&f.storage, &runner.service, &f.key);
            let lock = FileLock::acquire(&layout.lock_file()).unwrap();
            assert_eq!(runner.run_upgrade_check(), Ok(Tick::Busy));
            assert_eq!(runner.run_refresh(), Ok(Tick::Busy));
            drop(lock);
            assert!(runner.run_upgrade_check().is_err());
            for (capture, mode) in [
                (CaptureMode::Off, UpgradeMode::Check),
                (CaptureMode::Proxy, UpgradeMode::Off),
            ] {
                let mut cfg = f.storage.load_config().unwrap();
                cfg.capture_mode = capture;
                cfg.schedules.upgrade_mode = mode;
                f.storage.save_config(&cfg).unwrap();
                assert_eq!(
                    rt.block_on(update.scheduled(UpdateIntent::ScheduledUpgradeCheck))
                        .unwrap(),
                    ScheduledOutcome::Skipped
                );
                assert_eq!(runner.run_upgrade_check(), Ok(Tick::Done));
            }
            assert_eq!(fs::read(receipt).unwrap(), b"unchanged");
            assert!(!layout.desktop_notify_lock_file().exists());
        }
    }

    #[test]
    fn delivery_and_receipt_failures_do_not_retry_the_catalog() {
        let rt = portal_runtime();
        let f = rt.block_on(Fixture::new("delivery", true));
        let layout = f.storage.layout();
        for outcome in [
            DeliveryOutcome::Skipped,
            DeliveryOutcome::Failed("private detail".into()),
        ] {
            let runner = f.maintenance(|_| outcome.clone());
            assert_eq!(runner.run_upgrade_check(), Ok(Tick::Done));
            assert!(!layout.desktop_notify_receipt_file().exists());
        }
        let runner = f.maintenance(|_| {
            fs::create_dir(layout.desktop_notify_receipt_file()).unwrap();
            DeliveryOutcome::Accepted
        });
        assert_eq!(runner.run_upgrade_check(), Ok(Tick::Done));
        let log = fs::read_to_string(layout.log_file()).unwrap();
        assert!(log.contains("notification failed") && log.contains("receipt unavailable"));
        assert!(!log.contains("private detail"));
        assert!(!log.contains("upgrade-notify.json"));
    }

    #[test]
    fn manual_upgrade_ends_only_the_desktop_reminder_window() {
        use sbc_core::notify::try_claim_terminal_hint;
        let rt = portal_runtime();
        let f = rt.block_on(Fixture::new("manual-withdrawal", true));
        let layout = f.storage.layout();
        let initial = f.storage.load_state().unwrap();
        let calls = AtomicUsize::new(0);
        let runner = f.maintenance(|notice| {
            assert_eq!(notice.sbc_version.as_deref(), Some("0.8.0"));
            assert!(notice.sing_box_version.is_none());
            calls.fetch_add(1, Ordering::Relaxed);
            DeliveryOutcome::Accepted
        });
        assert!(try_claim_terminal_hint(layout, 100).unwrap());
        assert_eq!(runner.run_upgrade_check(), Ok(Tick::Done));
        assert!(layout.desktop_notify_receipt_file().is_file());
        let update = executor(&f.storage, &runner.service, &f.key);
        assert!(rt.block_on(update.upgrade()).unwrap().sbc_updated);
        let mut state = f.storage.load_state().unwrap();
        assert!(state.pending_upgrade.is_none());
        assert!(!layout.desktop_notify_receipt_file().exists());

        // Restore the old host so the same signed catalog advertises A again.
        write_file_atomic(&layout.sbc_binary(), b"old sbc", 0o755).unwrap();
        state.installed_sbc_version = initial.installed_sbc_version;
        state.active_host = initial.active_host;
        f.storage.save_state(&state).unwrap();
        assert_eq!(runner.run_upgrade_check(), Ok(Tick::Done));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert!(!try_claim_terminal_hint(layout, 101).unwrap());
        assert!(try_claim_terminal_hint(layout, 100 + 86_400).unwrap());
    }

    #[test]
    fn overlapping_tun_checks_deduplicate_without_blocking_manual_upgrade() {
        use std::sync::{Mutex, mpsc};
        use std::time::Duration;
        let rt = portal_runtime();
        let f = rt.block_on(Fixture::new("overlap", true));
        let mut cfg = f.storage.load_config().unwrap();
        cfg.capture_mode = CaptureMode::Tun;
        f.storage.save_config(&cfg).unwrap();
        let (entered, waiting) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let resume = Mutex::new(resume);
        let timeout = Duration::from_secs(10);
        let first = f.maintenance(|_| {
            entered.send(()).unwrap();
            resume
                .lock()
                .unwrap()
                .recv_timeout(timeout)
                .expect("writer blocked by notification");
            DeliveryOutcome::Accepted
        });
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| first.run_upgrade_check());
            waiting.recv_timeout(timeout).unwrap();
            let second = f.maintenance(|_| panic!("duplicate delivery"));
            assert_eq!(second.run_upgrade_check(), Ok(Tick::Done));
            let update = executor(&f.storage, &second.service, &f.key);
            let report = rt.block_on(update.upgrade()).unwrap();
            assert!(report.upgraded && report.sbc_updated);
            release.send(()).unwrap();
            assert_eq!(worker.join().unwrap(), Ok(Tick::Done));
        });
    }

    #[tokio::test]
    async fn raised_floor_upgrade_rechecks_intact_rules_without_refetching_software() {
        let f = Fixture::new("raised-floor", true).await;
        let layout = f.storage.layout();
        let mut before = f.storage.load_state().unwrap();
        for (tag, digest) in &mut before.rule_role_digests {
            let bytes = format!("old format: {tag}");
            *digest = sha256_hex(bytes.as_bytes());
            fs::write(layout.rules_dir().join(format!("{digest}.srs")), bytes).unwrap();
        }
        before.installed_sing_box_version = Some("1.14.2".into());
        f.storage.save_state(&before).unwrap();
        assert!(f.storage.snapshots_intact(&before));
        let svc = Service::default();
        let update = executor(&f.storage, &svc, &f.key);
        assert!(update.refresh(None).await.unwrap_err().contains("99.0.0"));
        assert_eq!(f.requests.envelopes.swap(0, Ordering::Relaxed), 1);
        assert_eq!(f.storage.load_state().unwrap(), before);

        let report = update.upgrade().await.unwrap();
        assert!(report.sbc_updated && report.sing_box_updated && report.subscription_verified);
        assert_eq!(report.updated_rules, 1);
        let after = f.storage.load_state().unwrap();
        assert_eq!(after.envelope, before.envelope);
        assert_eq!(after.etag, before.etag);
        assert!(f.storage.snapshots_intact(&before) && f.storage.snapshots_intact(&after));
        assert!(
            after
                .rule_role_digests
                .values()
                .all(|d| d == &sha256_hex(b"new rules"))
        );
        f.storage.resolve_active_core_binary(&after).unwrap();
        assert_eq!(fs::read(layout.sbc_binary()).unwrap(), candidate_bytes());
        assert!(!update.upgrade().await.unwrap().upgraded);
        // The same verified binaries checked seven distinct old blobs, then
        // one shared manifest blob. A repeat must do neither check again.
        assert_eq!(
            fs::read_to_string(layout.data.join("checks")).unwrap(),
            "7\n1\n"
        );
        assert_eq!(f.requests.envelopes.load(Ordering::Relaxed), 0);
        assert_eq!(f.requests.usage.load(Ordering::Relaxed), 0);
        assert_eq!(f.requests.sbc.load(Ordering::Relaxed), 1);
        assert_eq!(f.requests.core.load(Ordering::Relaxed), 1);
        assert_eq!(f.requests.rules.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn rejected_candidates_and_unreadable_snapshots_do_not_publish_or_self_replace() {
        for case in [
            "tampered-sbc",
            "candidate-fails",
            "no-receipt",
            "corrupt-cache",
            "incompatible-cache",
        ] {
            let f = Fixture::new(case, true).await;
            let layout = f.storage.layout();
            if case == "corrupt-cache" {
                fs::write(layout.state_file(), b"{").unwrap();
            }
            if case == "incompatible-cache" {
                let mut state = f.storage.load_state().unwrap();
                state.envelope = Some(fixture_envelope("99.0.0", false));
                f.storage.save_state(&state).unwrap();
            }
            let before = f.committed();
            let svc = Service::default();
            let err = executor(&f.storage, &svc, &f.key)
                .upgrade()
                .await
                .unwrap_err();
            if case == "tampered-sbc" {
                assert_eq!(f.requests.sbc.load(Ordering::Relaxed), 1);
                assert_eq!(f.requests.rules.load(Ordering::Relaxed), 0);
            } else {
                assert!(err.contains("transitional version or reinstall"), "{err}");
            }
            if matches!(case, "candidate-fails" | "no-receipt") {
                assert_eq!(f.requests.sbc.load(Ordering::Relaxed), 1);
                assert_eq!(f.requests.core.load(Ordering::Relaxed), 1);
                assert_eq!(f.requests.rules.load(Ordering::Relaxed), 1);
                assert!(
                    !layout
                        .rules_dir()
                        .join(format!("{}.srs", sha256_hex(b"new rules")))
                        .exists()
                );
            }
            assert_eq!(f.requests.envelopes.load(Ordering::Relaxed), 0);
            assert_eq!(f.committed(), before);
            assert_eq!(fs::read_dir(layout.store_dir()).unwrap().count(), 1);
            assert!(
                !fs::read_dir(&layout.data)
                    .unwrap()
                    .flatten()
                    .any(|e| e.file_name().to_string_lossy().starts_with(".stage-"))
            );
        }
    }

    #[tokio::test]
    async fn upgrade_repairs_invalid_installed_versions_without_a_host_snapshot() {
        for invalid in ["", "not-a-semver"] {
            let f = Fixture::new("repair-version", true).await;
            let mut state = f.storage.load_state().unwrap();
            state.installed_sbc_version = Some(invalid.into());
            state.active_host = None;
            f.storage.save_state(&state).unwrap();
            let svc = Service::default();
            let update = executor(&f.storage, &svc, &f.key);
            let report = update.upgrade().await.unwrap();
            assert!(report.sbc_updated && report.subscription_verified && !report.sing_box_updated);
            let repaired = f.storage.load_state().unwrap();
            assert_eq!(
                repaired.installed_sbc_version.as_deref(),
                Some(fixture_version())
            );
            assert_eq!(
                repaired.active_host,
                Some(host_snapshot(&candidate_bytes()))
            );
            assert_eq!(repaired.active_core, state.active_core);
            assert!(!update.upgrade().await.unwrap().upgraded);
        }
    }

    #[tokio::test]
    async fn software_only_is_not_subscription_validation_with_or_without_state() {
        for absent in [true, false] {
            let f = Fixture::new("software", false).await;
            if absent {
                fs::remove_file(f.storage.layout().state_file()).unwrap();
            }
            let svc = Service::default();
            let report = executor(&f.storage, &svc, &f.key).upgrade().await.unwrap();
            assert!(report.software_only && !report.subscription_verified && report.upgraded);
            assert_eq!(f.requests.envelopes.load(Ordering::Relaxed), 0);
            let state = f.storage.load_state().unwrap();
            assert!(state.envelope.is_none() && state.active_core.is_some());
            assert!(!state.has_rule_snapshots());
        }
    }

    #[tokio::test]
    async fn interruption_after_object_publication_and_after_self_replacement_is_recoverable() {
        let f = Fixture::new("interrupt", true).await;
        let layout = f.storage.layout();
        let svc = Service::default();
        let update = executor(&f.storage, &svc, &f.key);
        let mut old = f.storage.load_state().unwrap();
        old.rule_role_digests.clear();
        f.storage.save_state(&old).unwrap();
        // Force failure between publishing the core and the new rules.
        let blob = layout
            .rules_dir()
            .join(format!("{}.srs", sha256_hex(b"new rules")));
        fs::create_dir(&blob).unwrap();
        assert!(update.upgrade().await.unwrap_err().contains("non-file"));
        assert_eq!(f.storage.load_state().unwrap(), old);
        assert_eq!(fs::read(layout.sbc_binary()).unwrap(), b"old sbc");
        assert_eq!(fs::read_dir(layout.store_dir()).unwrap().count(), 2);
        fs::remove_dir(&blob).unwrap();
        // Block the entry rename after all objects are published.
        fs::remove_file(layout.sbc_binary()).unwrap();
        fs::create_dir(layout.sbc_binary()).unwrap();
        assert!(update.upgrade().await.is_err());
        assert_eq!(fs::read(&blob).unwrap(), b"new rules");
        assert_eq!(f.storage.load_state().unwrap(), old);
        fs::remove_dir(layout.sbc_binary()).unwrap();
        // Model interruption after replacement but before the state rename.
        write_file_atomic(&layout.sbc_binary(), &candidate_bytes(), 0o755).unwrap();
        assert!(update.upgrade().await.unwrap().disk_committed);
        let state = f.storage.load_state().unwrap();
        assert!(f.storage.snapshots_intact(&state));
        f.storage.resolve_active_core_binary(&state).unwrap();
        assert_eq!(state.active_host, Some(host_snapshot(&candidate_bytes())));
        assert!(!update.upgrade().await.unwrap().upgraded);
        assert_eq!(f.requests.envelopes.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn core_only_upgrade_uses_running_interpreter_not_the_installed_entry() {
        let f = Fixture::new("core-only", true).await;
        let svc = Service::default();
        let mut state = f.storage.load_state().unwrap();
        // Intact but deliberately not runnable. A rolled-back portal cannot
        // supply the interpreter; the entry must not be invoked or replaced.
        state.installed_sbc_version = Some("0.9.0".into());
        f.storage.save_state(&state).unwrap();
        let report = executor(&f.storage, &svc, &f.key).upgrade().await.unwrap();
        assert!(report.sing_box_updated && report.subscription_verified && !report.sbc_updated);
        assert_eq!(
            fs::read(f.storage.layout().sbc_binary()).unwrap(),
            b"old sbc"
        );
        assert_eq!(f.requests.envelopes.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn scheduled_refresh_cannot_restart_its_own_supervisor_before_recording_the_receipt() {
        let f = Fixture::new("defer", true).await;
        let svc = Service {
            storage: Some(f.storage.clone()),
            ..Default::default()
        };
        let update = executor(&f.storage, &svc, &f.key);
        update.refresh(None).await.unwrap();
        svc.active.store(true, Ordering::SeqCst);
        let mut state = f.storage.load_state().unwrap();
        state.pending_activation_retry = true;
        f.storage.save_state(&state).unwrap();
        let err = update
            .scheduled(UpdateIntent::ScheduledRefresh)
            .await
            .unwrap_err();
        assert!(err.contains("retry with sbc refresh"), "{err}");
        assert!(f.storage.load_state().unwrap().pending_activation_retry);
        assert_eq!(svc.restarts.load(Ordering::SeqCst), 0);
        let retry = update.refresh(None).await.unwrap();
        assert_eq!(retry.activation, ActivationStatus::Applied);
        assert!(!retry.updated && !retry.pending_activation_retry);
        assert_eq!(svc.restarts.load(Ordering::SeqCst), 1);
        assert_eq!(f.calls(), 1);
    }

    #[tokio::test]
    async fn failed_restart_after_commit_retries_once_with_unchanged_files_and_a_live_receipt() {
        let f = Fixture::new("restart", true).await;
        let svc = Service {
            storage: Some(f.storage.clone()),
            ..Default::default()
        };
        svc.active.store(true, Ordering::SeqCst);
        svc.fail.store(true, Ordering::SeqCst);
        let update = executor(&f.storage, &svc, &f.key);
        let failed = update.upgrade().await.unwrap();
        assert!(failed.disk_committed && failed.upgraded && failed.pending_activation_retry);
        assert_eq!(failed.activation, ActivationStatus::Failed);
        assert_eq!(
            failed.activation_error.as_deref(),
            Some("fixture restart failed")
        );
        assert_eq!(svc.restarts.load(Ordering::SeqCst), 1);
        assert!(!svc.is_active());
        let state = f.storage.load_state().unwrap();
        assert!(state.active_core.is_some() && state.pending_activation_retry);
        svc.fail.store(false, Ordering::SeqCst);
        let retry = update.upgrade().await.unwrap();
        assert!(!retry.upgraded && !retry.disk_committed && !retry.subscription_verified);
        assert_eq!(retry.activation, ActivationStatus::Applied);
        assert_eq!(retry.proxy_snapshot, Some(ProxySnapshot::Applied));
        assert!(!retry.pending_activation_retry);
        assert!(!f.storage.load_state().unwrap().pending_activation_retry);
        assert_eq!(
            update.upgrade().await.unwrap().activation,
            ActivationStatus::NotRequested
        );
        assert_eq!(svc.restarts.load(Ordering::SeqCst), 2);
        assert_eq!(f.requests.envelopes.load(Ordering::Relaxed), 0);
        // A successful first check carries the old compatible rules forward.
        assert_eq!(f.requests.rules.load(Ordering::Relaxed), 0);
    }
}

fn real_rule_fixture() -> Option<(PathBuf, ClientStorage, Vec<u8>)> {
    let binary = std::env::var_os("SBM_TEST_SING_BOX")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../.cache/sing-box-manager/bin")
                .join(format!("sing-box{}", std::env::consts::EXE_SUFFIX))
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
    let name = format!("sing-box{}", std::env::consts::EXE_SUFFIX);
    let archive = host_zip(&[(&name, &fs::read(&binary).unwrap())]);
    let core = publish_core(layout, &archive, "fixture.zip");
    storage
        .save_state(&ClientState {
            active_core: Some(core),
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
    let service = Service::default();
    let executor = executor(&storage, &service, &key);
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
    let mut env = fixture_envelope("0.7.0", false);
    env.routing.rule_sets = default_rule_sets();
    let mut state = ClientState {
        envelope: Some(env),
        link_id: Some(sha256_hex(link.as_bytes())),
        installed_sbc_version: Some("0.7.0".into()),
        installed_sing_box_version: Some("1.14.4".into()),
        ..storage.load_state().unwrap()
    };
    // All seven signed roles share one already published content object.
    state
        .rule_role_digests
        .insert(sbm_config::GFWLIST_TAG.into(), digest.clone());
    storage.save_state(&state).unwrap();
    let err = executor.refresh(None).await.unwrap_err();
    assert!(err.contains("99.0.0"), "{err}");
    assert_eq!(requests.envelopes.swap(0, Ordering::Relaxed), 1);
    assert_eq!(storage.load_state().unwrap(), state);

    let upgrade = || executor.upgrade();
    let result = upgrade().await.unwrap();
    assert!(result.sbc_updated);
    assert_eq!(result.updated_rules, 0);
    let mut healed = storage.load_state().unwrap();
    let expected = sbm_config::REQUIRED_CLIENT_RULE_TAGS
        .map(|tag| (tag.into(), digest.clone()))
        .into();
    assert_eq!(healed.rule_role_digests, expected);
    assert_eq!(healed.envelope, state.envelope);

    // Missing role bindings require signed repair even with unchanged binaries.
    healed.rule_role_digests.clear();
    assert!(
        storage
            .check_local_rules(&healed)
            .unwrap_err()
            .contains("sbc refresh")
    );
    storage.save_state(&healed).unwrap();
    let result = upgrade().await.unwrap();
    assert!(result.upgraded && !result.sbc_updated);
    assert_eq!(result.updated_rules, 0);
    assert_eq!(storage.load_state().unwrap().rule_role_digests, expected);
    assert!(!upgrade().await.unwrap().upgraded);

    // A software-only check has no subscription bindings to compare.
    healed.envelope = None;
    storage.save_state(&healed).unwrap();
    assert!(!upgrade().await.unwrap().upgraded);
    assert_eq!(requests.envelopes.load(Ordering::Relaxed), 0);
    service.assert_not_started();
    assert_eq!(
        service.stops.load(Ordering::SeqCst),
        usize::from(cfg!(windows))
    );
    portal.abort();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn signed_refresh_validates_before_commit_repairs_snapshots_and_reconciles_revocation() {
    let Some((dir, storage, good)) = real_rule_fixture() else {
        return;
    };
    let layout = storage.layout();
    let (link, portal, requests) = serve(good.clone(), "first", true).await;
    let key = encode_key_b64(&public_key_from_seed(&SEED));
    let service = Service::default();
    let executor = executor(&storage, &service, &key);
    let refresh = || executor.refresh(None);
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
            ..storage.load_state().unwrap()
        })
        .unwrap();
    let original_creds = fs::read(layout.credentials_file()).unwrap();
    // Even matching bytes at every old logical path are not a cache hit.
    let legacy = default_rule_sets()
        .into_iter()
        .map(|rule| layout.data.join(rule.path))
        .collect::<Vec<_>>();
    fs::create_dir_all(layout.rules_dir()).unwrap();
    for path in &legacy {
        fs::write(path, &good).unwrap();
    }
    let summary = refresh().await.unwrap();
    assert_eq!(requests.rules.load(Ordering::Relaxed), 1);
    let blob = layout
        .rules_dir()
        .join(format!("{}.srs", sha256_hex(&good)));
    assert_eq!(fs::read(&blob).unwrap(), good);
    assert_eq!(fs::read(layout.credentials_file()).unwrap(), original_creds);
    fs::remove_file(&blob).unwrap();
    assert_eq!(refresh().await.unwrap().updated_rules, 1);
    assert_eq!(requests.rules.load(Ordering::Relaxed), 2);
    assert_eq!(fs::read(&blob).unwrap(), good);
    for path in legacy {
        assert_eq!(fs::read(&path).unwrap(), good);
        fs::remove_file(path).unwrap();
    }
    // Seven logical rules share one content object in this fixture.
    assert_eq!(summary.updated_rules, 1);
    assert_eq!(
        storage.load_state().unwrap().rule_role_digests.len(),
        default_rule_sets().len()
    );
    assert!(!refresh().await.unwrap().updated);
    assert_eq!(requests.rules.load(Ordering::Relaxed), 2);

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
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = events.clone();
    let repair = executor
        .refresh_with_progress(
            None,
            Some(Arc::new(move |event| {
                log.lock().unwrap().push(event);
            })),
        )
        .await
        .unwrap();
    assert_eq!(repair.updated_rules, 1);
    {
        use sbc_core::portal::TransferEvent::*;
        let events = events.lock().unwrap();
        assert!(events.starts_with(&[FetchingSubscription, FetchingUsage, FetchingManifest]));
        assert!(events.iter().any(
            |event| matches!(event, Started {resource, ..} if resource.starts_with("rules (1/"))
        ));
        assert!(events.ends_with(&[Completed, Verifying]));
    }
    fs::write(&snapshot, b"corrupt").unwrap();
    assert_eq!(refresh().await.unwrap().updated_rules, 1);
    assert_eq!(fs::read(&snapshot).unwrap(), good);
    portal.abort();

    cfg.active_node = Some("edge".into());
    cfg.active_protocol = Some(Protocol::Trojan);
    cfg.capture_mode = CaptureMode::Tun;
    storage.save_config(&cfg).unwrap();
    let mut before = storage.load_state().unwrap();
    before.usage_fetched_at = Some("2026-01-01T00:00:01Z".into());
    before.usage_fetch_started_at = Some("2026-01-01T00:00:00Z".into());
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
        ("revoked", "404"),
        ("unexpected-304", "unexpected 304"),
        ("wrong-signature", "not signed"),
        ("missing-role", "required rule"),
        ("raised-floor", "sbc upgrade"),
    ] {
        let (link, portal, _) = serve(good.clone(), case, false).await;
        let mixed = sbc_core::trust::SubscriptionLink::parse(&link).unwrap();
        let err = executor.refresh(Some(&mixed)).await.unwrap_err();
        assert!(err.contains(message), "{case}: {err}");
        assert_eq!(storage.load_state().unwrap(), before);
        assert_eq!(fs::read(layout.credentials_file()).unwrap(), original_creds);
        portal.abort();
    }

    // Valid signature and matching SHA-256, but invalid .srs. sing-box check
    // must reject this before the ETag, preferences or live files are touched.
    let (link, portal, _) = serve(b"not an srs".to_vec(), "broken", false).await;
    let bad = sbc_core::trust::SubscriptionLink::parse(&link).unwrap();
    let err = executor.refresh(Some(&bad)).await.unwrap_err();
    assert_eq!(fs::read(layout.credentials_file()).unwrap(), original_creds);
    assert!(err.contains("sing-box check failed"), "{err}");
    assert_eq!(storage.load_state().unwrap(), before);
    assert_eq!(storage.load_config().unwrap(), cfg);
    assert_eq!(fs::read(&snapshot).unwrap(), good);
    assert!(!layout.runtime_config().exists());
    portal.abort();

    let (link, portal, _) = serve(good.clone(), "second", false).await;
    let next = sbc_core::trust::SubscriptionLink::parse(&link).unwrap();
    let summary = executor.refresh(Some(&next)).await.unwrap();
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
    assert!(state.usage_fetched_at.is_none() && state.usage_fetch_started_at.is_none());
    assert_eq!(state.link_id, Some(next.link_id()));
    assert!(
        !fs::read_to_string(layout.state_file())
            .unwrap()
            .contains("Gs7Ne0JyRFlItsrdAAky8w")
    );
    assert!(state.active_tun.as_ref().unwrap().tun_update_available);
    assert_eq!(fs::read(layout.config_file()).unwrap(), config_bytes);
    assert_eq!(state.fallback(&cfg), Some(SelectionFallback::NodeRemoved));
    assert_eq!(state.selection(&cfg), (None, None));
    assert!(!layout.runtime_config().exists());
    let summary = refresh().await.unwrap();
    assert!(summary.tun_reapply_needed && !summary.updated);
    portal.abort();

    // A repeated 200 response (even with a different ETag) does not by itself
    // mean the core needs a restart. Restoring authorization never reselects edge.
    let (link, portal, _) = serve(good, "third", true).await;
    let next = sbc_core::trust::SubscriptionLink::parse(&link).unwrap();
    executor.refresh(Some(&next)).await.unwrap();
    let state = storage.load_state().unwrap();
    assert_eq!(state.selection(&cfg), (None, None));
    let repeated = executor.refresh(Some(&next)).await.unwrap();
    assert!(!repeated.updated);
    assert_eq!(repeated.updated_rules, 0);
    let (_, hot) = sbc::commands::apply_line_change(&storage, Some("edge"), None)
        .await
        .unwrap();
    assert!(!hot);
    let cfg = storage.load_config().unwrap();
    assert_eq!(state.fallback(&cfg), None);
    assert_eq!(state.selection(&cfg).0, Some("edge"));

    // The signed portal rolls back both versions. A check is not an install.
    let mut state = storage.load_state().unwrap();
    fs::create_dir_all(layout.cli_dir()).unwrap();
    sbc_core::paths::write_file_atomic(&layout.sbc_binary(), b"newer sbc", 0o755).unwrap();
    state.installed_sbc_version = Some("99.0.0".into());
    state.active_host = Some(host_snapshot(b"newer sbc"));
    if cfg!(windows) {
        sbc_core::paths::write_file_atomic(
            &layout
                .cli_dir()
                .join(Layout::current_os().host_service_entry()),
            service_bytes(),
            0o755,
        )
        .unwrap();
    }
    state.installed_sing_box_version = Some("1.14.4".into());
    storage.save_state(&state).unwrap();
    let upgrade = || executor.upgrade();
    let skipped = upgrade().await.unwrap();
    assert!(!skipped.upgraded);
    assert_eq!(
        (
            skipped.sbc_version.as_str(),
            skipped.sing_box_version.as_str()
        ),
        ("99.0.0", "1.14.4")
    );
    assert_eq!(fs::read(layout.sbc_binary()).unwrap(), b"newer sbc");

    state.installed_sbc_version = Some(fixture_version().into());
    storage.save_state(&state).unwrap();
    assert!(upgrade().await.unwrap_err().contains("different digest"));
    assert_eq!(storage.load_state().unwrap(), state);
    assert_eq!(fs::read(layout.sbc_binary()).unwrap(), b"newer sbc");
    state.active_host = Some(host_snapshot(&candidate_bytes()));
    storage.save_state(&state).unwrap();
    assert!(upgrade().await.unwrap().sbc_updated);
    assert_eq!(fs::read(layout.sbc_binary()).unwrap(), candidate_bytes());
    assert!(!upgrade().await.unwrap().upgraded);
    state.installed_sing_box_version = Some("1.14.0-rc.1".into());
    storage.save_state(&state).unwrap();
    assert!(refresh().await.unwrap().rules_not_updated);
    service.assert_not_started();
    portal.abort();
    fs::remove_dir_all(&dir).unwrap();
}
