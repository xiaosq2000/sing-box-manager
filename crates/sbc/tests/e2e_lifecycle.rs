//! Cross-platform disposable-host E2E lifecycle test for `sbc`.
//!
//! Runs on `ubuntu-latest`, `macos-latest`, and `windows-latest` when `SBC_E2E=1`:
//! - Drives the real hosted installer (`install.sh` on Unix, `install.ps1` on Windows PS 5.1 & 7)
//! - Exercises the real OS user service manager (`systemd --user`, `launchd`, Windows Task Scheduler)
//! - Routes real HTTP traffic through `sbc` -> `sing-box` client -> upstream `sing-box` (`trojan` & `snell` v6)
//! - Verifies zero-restart route & protocol hot-switching, tampered manifest rejection,
//!   signed binary self-upgrade (including Windows `.old-*` retirement), ETag 304 refresh, and full uninstall.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use sbc_core::paths::{Layout, current_platform_tag};
use sbm_config::{default_rule_sets, direct_exceptions_from_host};
use sbm_crypto::{encode_key_b64, public_key_from_seed, sha256_hex, sign_manifest_b64};
use sbm_model::{
    AccountSummary, ArtifactKind, ClientManifest, ENVELOPE_VERSION, Envelope, MANIFEST_VERSION,
    ManifestArtifact, NodeProtocols, NodeSpec, NodeTlsSpec, Protocol, ReleasePointer,
    RouteStrategy, RoutingSpec, RuleSetRef, Secret, SnellEndpoint, TrojanEndpoint, Usage,
    minimum_sing_box_version,
};
use serde_json::{Value, json};
use tar::Builder as TarBuilder;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

const E2E_TOKEN: &str = "e2eToken-e2eToken-e2eT";
const E2E_VER_OLD: &str = "1.0.0-e2e.1";
const E2E_VER_NEW: &str = "1.0.0-e2e.2";
const E2E_SEED: [u8; 32] = [0x5au8; 32];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn find_sing_box_binary(root: &Path) -> PathBuf {
    if let Ok(explicit) = env::var("SBC_E2E_SING_BOX")
        && !explicit.trim().is_empty()
    {
        let p = PathBuf::from(explicit);
        assert!(p.is_file(), "SBC_E2E_SING_BOX not found: {}", p.display());
        return p;
    }
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let candidate = root
        .join(".cache")
        .join("sing-box-manager")
        .join("bin")
        .join(format!("sing-box{suffix}"));
    assert!(
        candidate.is_file(),
        "pinned sing-box binary missing at {}; set SBC_E2E_SING_BOX or run `pixi run fetch-sing-box`",
        candidate.display()
    );
    candidate
}

fn detect_sing_box_version(binary: &Path) -> String {
    let out = Command::new(binary)
        .arg("version")
        .output()
        .expect("run sing-box version");
    assert!(out.status.success(), "sing-box version failed");
    let first = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    first
        .split_whitespace()
        .nth(2)
        .unwrap_or("1.14.3")
        .to_string()
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn pack_sing_box_archive(binary: &Path, version: &str, platform: &str) -> (String, Vec<u8>) {
    let raw = fs::read(binary).expect("read sing-box binary");
    let dir_name = format!("sing-box-{version}-{platform}");
    if cfg!(windows) {
        let filename = format!("{dir_name}.zip");
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut cursor);
            zip.start_file(
                format!("{dir_name}/sing-box.exe"),
                SimpleFileOptions::default(),
            )
            .expect("zip start_file");
            zip.write_all(&raw).expect("zip write");
            zip.finish().expect("zip finish");
        }
        (filename, cursor.into_inner())
    } else {
        let filename = format!("{dir_name}.tar.gz");
        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut tar = TarBuilder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(raw.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append_data(&mut header, format!("{dir_name}/sing-box"), raw.as_slice())
            .expect("tar append");
        let encoder = tar.into_inner().expect("tar finish");
        (filename, encoder.finish().expect("gzip finish"))
    }
}

fn build_disposable_sbc(root: &Path, target_dir: &Path, pub_b64: &str, version: &str) -> Vec<u8> {
    let status = Command::new("cargo")
        .current_dir(root)
        .args([
            "build",
            "--locked",
            "-p",
            "sbc",
            "--bin",
            "sbc",
            "--features",
            "e2e-test-hooks",
            "--target-dir",
        ])
        .arg(target_dir)
        .env("SBC_E2E_TRUSTED_PUBLIC_KEY", pub_b64)
        .env("SBC_VERSION", version)
        .status()
        .expect("spawn cargo build for disposable sbc");
    assert!(
        status.success(),
        "cargo build disposable sbc {version} failed"
    );
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let path = target_dir.join("debug").join(format!("sbc{suffix}"));
    fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn compile_fixture_rule_sets(
    sing_box: &Path,
    work_dir: &Path,
    rule_sets: &[RuleSetRef],
) -> Vec<(RuleSetRef, Vec<u8>)> {
    let mut compiled = Vec::with_capacity(rule_sets.len());
    for (idx, rule) in rule_sets.iter().enumerate() {
        let src = work_dir.join(format!("rule-{idx}.json"));
        let out = work_dir.join(format!("rule-{idx}.srs"));
        let body = match rule.tag.as_str() {
            "GFWList" => r#"{"version":3,"rules":[{"domain":["e2e.invalid"]}]}"#.to_string(),
            "GeoIP-CN" => r#"{"version":3,"rules":[{"ip_cidr":["198.18.0.10/32"]}]}"#.to_string(),
            tag => format!(
                r#"{{"version":3,"rules":[{{"domain":["{}.fixture.invalid"]}}]}}"#,
                tag.to_ascii_lowercase()
            ),
        };
        fs::write(&src, body).expect("write rule source");
        let status = Command::new(sing_box)
            .args(["rule-set", "compile", "--output"])
            .arg(&out)
            .arg(&src)
            .status()
            .expect("compile fixture rule-set");
        assert!(
            status.success(),
            "sing-box rule-set compile failed for {}",
            rule.tag
        );
        compiled.push((rule.clone(), fs::read(&out).expect("read compiled .srs")));
    }
    compiled
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn start_target_site(marker: &'static str) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind target site");
    let port = listener.local_addr().unwrap().port();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{marker}",
        marker.len()
    )
    .into_bytes();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = s.write_all(&response);
        }
    });
    port
}

fn start_upstream_sing_box(
    sing_box: &Path,
    work_dir: &Path,
    trojan_port: u16,
    snell_port: u16,
    trojan_site_port: u16,
    snell_site_port: u16,
) -> ChildGuard {
    let cfg = json!({
        "log": { "level": "warn" },
        "inbounds": [
            {
                "type": "trojan",
                "tag": "trojan-in",
                "listen": "127.0.0.1",
                "listen_port": trojan_port,
                "users": [{ "name": "alice", "password": "e2e-trojan-password" }]
            },
            {
                "type": "snell",
                "tag": "snell-in",
                "listen": "127.0.0.1",
                "listen_port": snell_port,
                "version": 6,
                "mode": "default",
                "psk": "e2e-snell-psk-value",
                "users": [{ "name": "alice", "userkey": "e2e-snell-user-key" }]
            }
        ],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "rules": [
                {
                    "inbound": ["trojan-in"],
                    "action": "route-options",
                    "override_address": "127.0.0.1",
                    "override_port": trojan_site_port
                },
                {
                    "inbound": ["snell-in"],
                    "action": "route-options",
                    "override_address": "127.0.0.1",
                    "override_port": snell_site_port
                },
                {
                    "network": "tcp",
                    "ip_cidr": ["127.0.0.1/32"],
                    "port": [trojan_site_port, snell_site_port],
                    "action": "route",
                    "outbound": "direct"
                },
                { "action": "reject" }
            ]
        }
    });
    let cfg_path = work_dir.join("upstream-server.json");
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    let guard = ChildGuard(Some(
        Command::new(sing_box)
            .args(["run", "-c"])
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn upstream sing-box"),
    ));

    // Wait for both Trojan and Snell ports to listen.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", trojan_port)).is_ok()
            && TcpStream::connect(("127.0.0.1", snell_port)).is_ok()
        {
            return guard;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("upstream sing-box did not open trojan/snell ports in time");
}

struct PortalState {
    envelope_requests: usize,
    envelope: Envelope,
    etag: String,
    usage: Usage,
    manifest_bytes: Vec<u8>,
    manifest_sig: String,
    files: HashMap<String, Vec<u8>>,
    install_ps1: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn build_signed_manifest(
    seed_b64: &str,
    sbc_ver: &str,
    sb_ver: &str,
    platform: &str,
    sbc_bytes: &[u8],
    sb_archive_name: &str,
    sb_archive_bytes: &[u8],
    compiled_rules: &[(RuleSetRef, Vec<u8>)],
) -> (Vec<u8>, String, String) {
    let mut artifacts = vec![
        ManifestArtifact {
            kind: ArtifactKind::Sbc,
            platform: Some(platform.to_string()),
            tag: None,
            path: format!("sbc/{platform}/sbc"),
            size: sbc_bytes.len() as u64,
            sha256: sha256_hex(sbc_bytes),
        },
        ManifestArtifact {
            kind: ArtifactKind::SingBox,
            platform: Some(platform.to_string()),
            tag: None,
            path: format!("sing-box/{sb_archive_name}"),
            size: sb_archive_bytes.len() as u64,
            sha256: sha256_hex(sb_archive_bytes),
        },
    ];
    for (rule, bytes) in compiled_rules {
        artifacts.push(ManifestArtifact {
            kind: ArtifactKind::RuleSet,
            platform: None,
            tag: Some(rule.tag.clone()),
            path: rule.path.clone(),
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
        });
    }
    let manifest = ClientManifest {
        version: MANIFEST_VERSION,
        build_id: format!("e2e-{sbc_ver}"),
        sbc_version: sbc_ver.to_string(),
        sing_box_version: sb_ver.to_string(),
        minimum_sing_box_version: minimum_sing_box_version(sb_ver).unwrap(),
        artifacts,
    };
    let raw = serde_json::to_vec(&manifest).unwrap();
    let sig = sign_manifest_b64(seed_b64, &raw).unwrap();
    let digest = sha256_hex(&raw);
    (raw, format!("{sig}\n"), digest)
}

fn start_mock_portal(state: Arc<Mutex<PortalState>>) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock portal");
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = Arc::clone(&state);
            thread::spawn(move || handle_portal_conn(stream, st));
        }
    });
    port
}

fn handle_portal_conn(mut stream: TcpStream, state: Arc<Mutex<PortalState>>) {
    let mut req_buf = vec![0u8; 8192];
    let Ok(n) = stream.read(&mut req_buf) else {
        return;
    };
    let req_str = String::from_utf8_lossy(&req_buf[..n]);
    let first_line = req_str.lines().next().unwrap_or("");
    let path_and_query = first_line.split_whitespace().nth(1).unwrap_or("/");
    let if_none_match = req_str.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("if-none-match")
            .then(|| v.trim().to_string())
    });

    let mut guard = state.lock().unwrap();
    let sub_prefix = format!("/sub/{E2E_TOKEN}");

    let (status, content_type, extra_hdr, body): (&str, &str, String, Vec<u8>) =
        if path_and_query == "/install.ps1" {
            (
                "200 OK",
                "text/plain; charset=utf-8",
                String::new(),
                guard.install_ps1.clone(),
            )
        } else if path_and_query == format!("{sub_prefix}?format=sbc") {
            guard.envelope_requests += 1;
            if if_none_match.as_deref() == Some(guard.etag.as_str()) {
                (
                    "304 Not Modified",
                    "application/json",
                    format!("ETag: {}\r\n", guard.etag),
                    Vec::new(),
                )
            } else {
                (
                    "200 OK",
                    "application/json",
                    format!("ETag: {}\r\n", guard.etag),
                    serde_json::to_vec(&guard.envelope).unwrap(),
                )
            }
        } else if path_and_query == format!("{sub_prefix}/usage") {
            (
                "200 OK",
                "application/json",
                String::new(),
                serde_json::to_vec(&guard.usage).unwrap(),
            )
        } else if let Some(rel) = path_and_query.strip_prefix(&format!("{sub_prefix}/files/")) {
            if rel == "manifest.json" {
                (
                    "200 OK",
                    "application/json",
                    String::new(),
                    guard.manifest_bytes.clone(),
                )
            } else if rel == "manifest.json.sig" {
                (
                    "200 OK",
                    "text/plain",
                    String::new(),
                    guard.manifest_sig.as_bytes().to_vec(),
                )
            } else if let Some(bytes) = guard.files.get(rel) {
                (
                    "200 OK",
                    "application/octet-stream",
                    String::new(),
                    bytes.clone(),
                )
            } else {
                (
                    "404 Not Found",
                    "text/plain",
                    String::new(),
                    b"not found".to_vec(),
                )
            }
        } else {
            (
                "404 Not Found",
                "text/plain",
                String::new(),
                b"not found".to_vec(),
            )
        };
    drop(guard);

    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_hdr}Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&body);
}

fn fetch_via_http_proxy(proxy_port: u16, url: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port))
        .map_err(|e| format!("connect local proxy :{proxy_port}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let req = format!("GET {url} HTTP/1.1\r\nHost: e2e.invalid\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write proxy req: {e}"))?;
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("read proxy resp: {e}"))?;
    Ok(String::from_utf8_lossy(&resp).to_string())
}

fn wait_for_proxy_page(proxy_port: u16, expected_marker: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut last = String::new();
    while Instant::now() < deadline {
        match fetch_via_http_proxy(proxy_port, "http://e2e.invalid/") {
            Ok(resp) if resp.contains("200 OK") && resp.ends_with(expected_marker) => return,
            Ok(resp) => last = resp,
            Err(err) => last = err,
        }
        thread::sleep(Duration::from_millis(250));
    }
    panic!(
        "HTTP proxy on 127.0.0.1:{proxy_port} never returned `{expected_marker}`; last={last:?}"
    );
}

fn run_sbc(sbc: &Path, args: &[&str]) -> Output {
    Command::new(sbc)
        .args(args)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("spawn {} {:?}: {e}", sbc.display(), args))
}

fn run_sbc_json(sbc: &Path, args: &[&str]) -> Value {
    let out = run_sbc(sbc, args);
    assert!(
        out.status.success(),
        "sbc {:?} failed (exit {:?}):\nstdout={}\nstderr={}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "sbc {:?} invalid JSON: {e}\nstdout={}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn wait_for_applied_snapshot(sbc: &Path) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let status = run_sbc_json(sbc, &["status", "--json"]);
        if status["proxy_snapshot"] == "applied" && status["core_ready"] == true {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "proxy did not confirm the new snapshot"
        );
        thread::sleep(Duration::from_millis(200));
    }
}

fn read_pid(layout: &Layout) -> Option<String> {
    fs::read_to_string(layout.pid_file())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(not(windows))]
fn run_installer_unix(root: &Path, work_dir: &Path, link: &str) {
    let tty_file = work_dir.join("tty-link");
    fs::write(&tty_file, format!("{link}\n")).expect("write tty link file");
    let installer = root.join("scripts").join("client").join("install.sh");
    let out = Command::new("sh")
        .arg(&installer)
        .args(["--no-rc", "--shell", "bash", "--auth", "off"])
        .env("SBC_INSTALL_TTY", &tty_file)
        .stdin(Stdio::null())
        .output()
        .expect("run install.sh");
    assert!(
        out.status.success(),
        "install.sh failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(E2E_TOKEN)
            && !String::from_utf8_lossy(&out.stderr).contains(E2E_TOKEN),
        "install.sh leaked subscription token"
    );
}

#[cfg(windows)]
fn run_installer_windows(engine: &str, portal_port: u16, link: &str) {
    // Substitute the interactive Read-SbcLink call in-memory before invoking Install-Sbc so we
    // test the real hosted install.ps1 under -ExecutionPolicy Restricted without triggering
    // ConvertTo-SecureString module autoloading.
    let ps = format!(
        "$ErrorActionPreference='Stop'; \
         $src = Invoke-RestMethod 'http://127.0.0.1:{portal_port}/install.ps1'; \
         $patched = $src.Replace('$link = Read-SbcLink', '$link = ''{link}'''); \
         if ($patched -eq $src) {{ throw 'install.ps1 prompt hook not found' }}; \
         & ([scriptblock]::Create($patched)) -Auth off"
    );
    let out = Command::new(engine)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Restricted",
            "-Command",
            &ps,
        ])
        .env("SBC_ALLOW_ADMIN", "1")
        .output()
        .unwrap_or_else(|e| panic!("spawn {engine}: {e}"));
    assert!(
        out.status.success(),
        "{engine} install.ps1 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(E2E_TOKEN)
            && !String::from_utf8_lossy(&out.stderr).contains(E2E_TOKEN),
        "{engine} install.ps1 leaked subscription token"
    );
}

#[test]
fn three_os_install_proxy_hotswitch_upgrade_refresh_and_uninstall() {
    if env::var("SBC_E2E").as_deref() != Ok("1") {
        eprintln!("skipping disposable-host E2E test (set SBC_E2E=1 on CI/disposable VM)");
        return;
    }

    let layout = Layout::default_for_current_os().expect("resolve OS layout");
    for occupied in [
        layout.config.as_path(),
        layout.data.as_path(),
        layout.sbc_binary().as_path(),
        layout.credentials_file().as_path(),
    ] {
        assert!(
            !occupied.exists(),
            "refusing to run disposable-host E2E: existing sbc installation found at {}",
            occupied.display()
        );
    }

    let root = repo_root();
    let work_dir = env::temp_dir().join(format!("sbc-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).unwrap();

    let sing_box = find_sing_box_binary(&root);
    let sb_version = detect_sing_box_version(&sing_box);
    let platform = current_platform_tag();
    let (sb_archive_name, sb_archive_bytes) =
        pack_sing_box_archive(&sing_box, &sb_version, platform);
    let rule_sets = default_rule_sets();
    let compiled_rules = compile_fixture_rule_sets(&sing_box, &work_dir, &rule_sets);

    let seed_b64 = encode_key_b64(&E2E_SEED);
    let pub_b64 = encode_key_b64(&public_key_from_seed(&E2E_SEED));
    let target_dir = root.join("target").join("e2e-sbc-build");
    let sbc_old = build_disposable_sbc(&root, &target_dir, &pub_b64, E2E_VER_OLD);
    let sbc_new = build_disposable_sbc(&root, &target_dir, &pub_b64, E2E_VER_NEW);

    let trojan_site_port = start_target_site("reached-trojan");
    let snell_site_port = start_target_site("reached-snell");
    let trojan_port = pick_free_port();
    let snell_port = pick_free_port();
    let _upstream = start_upstream_sing_box(
        &sing_box,
        &work_dir,
        trojan_port,
        snell_port,
        trojan_site_port,
        snell_site_port,
    );

    let (manifest_old, sig_old, digest_old) = build_signed_manifest(
        &seed_b64,
        E2E_VER_OLD,
        &sb_version,
        platform,
        &sbc_old,
        &sb_archive_name,
        &sb_archive_bytes,
        &compiled_rules,
    );
    let (manifest_new, sig_new, digest_new) = build_signed_manifest(
        &seed_b64,
        E2E_VER_NEW,
        &sb_version,
        platform,
        &sbc_new,
        &sb_archive_name,
        &sb_archive_bytes,
        &compiled_rules,
    );

    let make_envelope = |sbc_ver: &str, digest: &str| Envelope {
        version: ENVELOPE_VERSION,
        account: AccountSummary {
            username: "e2e-alice".to_string(),
        },
        release: ReleasePointer {
            build_id: format!("e2e-{sbc_ver}"),
            manifest_sha256: digest.to_string(),
            sbc_version: sbc_ver.to_string(),
            minimum_sbc_version: E2E_VER_OLD.to_string(),
            sing_box_version: sb_version.clone(),
            minimum_sing_box_version: minimum_sing_box_version(&sb_version).unwrap(),
        },
        routing: RoutingSpec {
            default_route: RouteStrategy::ChinaDirect,
            default_protocol: Protocol::Trojan,
            default_node: Some("e2e-main".to_string()),
            node_selection_mode: sbm_model::NodeSelectionMode::Manual,
            direct_exceptions: direct_exceptions_from_host("127.0.0.1", &[]),
            rule_sets: rule_sets.clone(),
        },
        nodes: vec![NodeSpec {
            id: "e2e-main".to_string(),
            name: "127.0.0.1".to_string(),
            host: "127.0.0.1".to_string(),
            ip: "127.0.0.1".to_string(),
            billing_multiplier: 1.0,
            tls: NodeTlsSpec {
                enabled: false,
                server_name: None,
            },
            protocols: NodeProtocols {
                trojan: Some(TrojanEndpoint {
                    port: trojan_port,
                    password: Secret::from("e2e-trojan-password"),
                }),
                snell: Some(SnellEndpoint {
                    port: snell_port,
                    psk: Secret::from("e2e-snell-psk-value"),
                    userkey: Secret::from("e2e-snell-user-key"),
                    version: 6,
                }),
                ..NodeProtocols::default()
            },
        }],
    };

    let mut files = HashMap::new();
    files.insert(format!("sbc/{platform}/sbc"), sbc_old.clone());
    files.insert(
        format!("sing-box/{sb_archive_name}"),
        sb_archive_bytes.clone(),
    );
    for (rule, bytes) in &compiled_rules {
        files.insert(rule.path.clone(), bytes.clone());
    }

    let install_ps1 = fs::read(root.join("scripts").join("client").join("install.ps1"))
        .expect("read install.ps1");

    let portal_state = Arc::new(Mutex::new(PortalState {
        envelope_requests: 0,
        envelope: make_envelope(E2E_VER_OLD, &digest_old),
        etag: "\"etag-1\"".to_string(),
        usage: Usage {
            version: ENVELOPE_VERSION,
            cycle_start: "2026-12-01".to_string(),
            cycle_end: "2026-12-31".to_string(),
            timezone: "UTC".to_string(),
            upload_bytes: 1_000_000,
            download_bytes: 4_000_000,
            total_bytes: 5_000_000,
            billed_bytes: 5_000_000,
            relay_multiplier: 1.0,
            plan_total_bytes: Some(100_000_000_000),
            updated_at: "2026-12-09T00:00:00Z".to_string(),
            nodes: Vec::new(),
        },
        manifest_bytes: manifest_old.clone(),
        manifest_sig: sig_old.clone(),
        files,
        install_ps1,
    }));

    let portal_port = start_mock_portal(Arc::clone(&portal_state));
    let sub_link = format!("http://127.0.0.1:{portal_port}/sub/{E2E_TOKEN}");

    // Ensure cleanup only for an installation created by this test run.
    struct UninstallGuard {
        layout: Layout,
        armed: bool,
    }
    impl Drop for UninstallGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            if thread::panicking()
                && let Ok(log_text) = fs::read_to_string(self.layout.log_file())
            {
                let tail: Vec<&str> = log_text.lines().rev().take(40).collect();
                eprintln!(
                    "--- sing-box.log tail ({}) ---",
                    self.layout.log_file().display()
                );
                for line in tail.into_iter().rev() {
                    eprintln!("{line}");
                }
            }
            let sbc = self.layout.sbc_binary();
            if sbc.is_file() {
                let _ = Command::new(&sbc).args(["uninstall", "--yes"]).status();
            }
        }
    }
    let mut cleanup = UninstallGuard {
        layout: layout.clone(),
        armed: false,
    };

    // 1. Run real platform installer.
    cleanup.armed = true;
    #[cfg(windows)]
    run_installer_windows("powershell.exe", portal_port, &sub_link);
    #[cfg(not(windows))]
    run_installer_unix(&root, &work_dir, &sub_link);

    let sbc_bin = layout.sbc_binary();
    assert!(sbc_bin.is_file(), "installed sbc binary missing");
    let storage = sbc_core::storage::ClientStorage::new(layout.clone());
    let initial = storage.load_state().unwrap();
    let core = initial
        .active_core
        .as_ref()
        .expect("install must select an immutable core");
    assert_eq!(core.archive_sha256, sha256_hex(&sb_archive_bytes));
    assert_eq!(
        core.binary_sha256,
        sha256_hex(&fs::read(&sing_box).unwrap())
    );
    assert_eq!(
        storage.resolve_active_core_binary(&initial).unwrap(),
        layout.core_snapshot_binary(&core.content_id).unwrap()
    );
    assert!(!layout.legacy_sing_box_binary().exists());

    // 2. Verify version, status, and real proxied traffic over Trojan.
    let ver_out = run_sbc(&sbc_bin, &["version"]);
    assert!(ver_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver_out.stdout).trim(),
        format!("sbc {E2E_VER_OLD}")
    );

    let st = wait_for_applied_snapshot(&sbc_bin);
    assert_eq!(st["schema_version"], 1);
    assert_eq!(st["installed"], true);
    assert_eq!(st["capture_mode"], "proxy");
    assert_eq!(st["service_active"], true);
    assert_eq!(st["core_ready"], true);
    assert_eq!(st["route"], "china-direct");
    assert_eq!(st["protocol"], "trojan");
    assert_eq!(st["usage"]["total_bytes"], 5_000_000);
    let proxy_port = st["listen_port"].as_u64().unwrap() as u16;
    wait_for_proxy_page(proxy_port, "reached-trojan");

    // 3. Hot-switch route & protocol (`trojan` -> `snell` v6) without restarting sing-box.
    let pid_before = read_pid(&layout).expect("sing-box pid file present");
    let route_res = run_sbc_json(&sbc_bin, &["route", "gfw", "--json"]);
    assert_eq!(route_res["route"], "gfw-proxy");
    assert_eq!(route_res["hot_switched"], true);

    let proto_res = run_sbc_json(&sbc_bin, &["protocol", "snell", "--json"]);
    assert_eq!(proto_res["protocol"], "snell");
    assert_eq!(proto_res["hot_switched"], true);

    let pid_after = read_pid(&layout).expect("sing-box pid file after switch");
    assert_eq!(
        pid_before, pid_after,
        "hot-switching route/protocol unexpectedly restarted sing-box"
    );
    wait_for_proxy_page(proxy_port, "reached-snell");

    // 4. Configure schedules and verify tampered manifest rejection during upgrade.
    let sch_r = run_sbc_json(
        &sbc_bin,
        &[
            "config",
            "schedule",
            "refresh",
            "off",
            "--interval",
            "30m",
            "--json",
        ],
    );
    assert_eq!(sch_r["schedules"]["refresh_enabled"], false);
    assert_eq!(sch_r["schedules"]["refresh_interval_secs"], 1800);
    let restarted = wait_for_applied_snapshot(&sbc_bin);
    assert_eq!(restarted["protocol"], "snell");
    assert_eq!(restarted["route"], "gfw-proxy");

    {
        let mut g = portal_state.lock().unwrap();
        g.manifest_sig = "invalid-signature\n".to_string();
    }
    let bad_upg = run_sbc(&sbc_bin, &["upgrade", "--json"]);
    assert!(
        !bad_upg.status.success(),
        "tampered manifest must be rejected"
    );
    wait_for_proxy_page(proxy_port, "reached-snell");

    // A portal floor too new for the running process cannot block upgrading
    // against its last committed snapshot. A signed but non-runnable candidate
    // still may not replace either entry or state.
    let broken = b"not an executable";
    let (bytes, sig, _) = build_signed_manifest(
        &seed_b64,
        E2E_VER_NEW,
        &sb_version,
        platform,
        broken,
        &sb_archive_name,
        &sb_archive_bytes,
        &compiled_rules,
    );
    {
        let mut g = portal_state.lock().unwrap();
        g.files
            .insert(format!("sbc/{platform}/sbc"), broken.to_vec());
        g.manifest_bytes = bytes;
        g.manifest_sig = sig;
        g.envelope = make_envelope(E2E_VER_NEW, &digest_new);
        g.envelope.release.minimum_sbc_version = E2E_VER_NEW.into();
        g.etag = "\"etag-2\"".to_string();
    }
    let saved = fs::read(layout.state_file()).unwrap();
    let entry = fs::read(&sbc_bin).unwrap();
    let rejected = run_sbc(&sbc_bin, &["refresh", "--json"]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stdout).contains("sbc upgrade"));
    let requests = portal_state.lock().unwrap().envelope_requests;
    let rejected = run_sbc(&sbc_bin, &["upgrade", "--json"]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stdout).contains("transitional"));
    assert_eq!(fs::read(layout.state_file()).unwrap(), saved);
    assert_eq!(fs::read(&sbc_bin).unwrap(), entry);
    wait_for_proxy_page(proxy_port, "reached-snell");

    // 5. Publish valid signed upgrade (`1.0.0-e2e.2`) and verify atomic self-replacement.
    {
        let mut g = portal_state.lock().unwrap();
        g.files
            .insert(format!("sbc/{platform}/sbc"), sbc_new.clone());
        g.manifest_bytes = manifest_new;
        g.manifest_sig = sig_new;
    }
    let upg_res = run_sbc_json(&sbc_bin, &["upgrade", "--json"]);
    assert_eq!(portal_state.lock().unwrap().envelope_requests, requests);
    assert_eq!(upg_res["schema_version"], 1);
    assert_eq!(upg_res["disk_committed"], true);
    assert_eq!(upg_res["subscription_verified"], true);
    assert_eq!(upg_res["software_only"], false);
    assert_eq!(upg_res["upgraded"], true);
    assert_eq!(upg_res["sbc_updated"], true);
    assert_eq!(upg_res["sbc_version"], E2E_VER_NEW);
    assert_eq!(
        storage.load_state().unwrap().active_core,
        initial.active_core
    );
    sbc_core::store::verify_core_snapshot(&layout, core).unwrap();

    let ver_new = run_sbc(&sbc_bin, &["version"]);
    assert_eq!(
        String::from_utf8_lossy(&ver_new.stdout).trim(),
        format!("sbc {E2E_VER_NEW}")
    );
    wait_for_proxy_page(proxy_port, "reached-snell");

    wait_for_applied_snapshot(&sbc_bin);
    let after_upgrade = read_pid(&layout).unwrap();
    let repeat = run_sbc_json(&sbc_bin, &["upgrade", "--json"]);
    assert_eq!(repeat["upgraded"], false);
    assert_eq!(repeat["activation"], "not_requested");
    assert_eq!(portal_state.lock().unwrap().envelope_requests, requests);
    assert_eq!(read_pid(&layout).as_deref(), Some(after_upgrade.as_str()));

    // 6. Release-only 200 and 304 both preserve the running snapshot.
    let ref1 = run_sbc_json(&sbc_bin, &["refresh", "--json"]);
    assert_eq!(ref1["updated"], false);
    wait_for_applied_snapshot(&sbc_bin);
    let stable = read_pid(&layout).unwrap();
    portal_state.lock().unwrap().usage.total_bytes += 1;
    let ref2 = run_sbc_json(&sbc_bin, &["refresh", "--json"]);
    assert_eq!(ref2["activation"], "not_requested");
    assert_eq!(ref2["subscription_verified"], false);
    assert_eq!(
        storage.load_state().unwrap().usage.unwrap().total_bytes,
        5_000_001
    );
    assert_eq!(ref2["updated"], false);
    assert_eq!(ref2["proxy_snapshot"], "applied");
    assert_eq!(read_pid(&layout).as_deref(), Some(stable.as_str()));
    wait_for_proxy_page(proxy_port, "reached-snell");

    // Reuse the already cached e2e.invalid set as the reject filter. No new
    // download is necessary, but the changed binding must change real traffic.
    let mut blocked = compiled_rules.clone();
    let deny = blocked
        .iter()
        .find(|(r, _)| r.tag == sbm_config::GFWLIST_TAG)
        .unwrap()
        .1
        .clone();
    blocked
        .iter_mut()
        .find(|(r, _)| r.tag == sbm_config::ADGUARD_RULE_SET_TAG)
        .unwrap()
        .1 = deny;
    for (etag, rules) in [("deny", &blocked), ("restore", &compiled_rules)] {
        let (bytes, signature, _digest) = build_signed_manifest(
            &seed_b64,
            E2E_VER_NEW,
            &sb_version,
            platform,
            &sbc_new,
            &sb_archive_name,
            &sb_archive_bytes,
            rules,
        );
        {
            let mut g = portal_state.lock().unwrap();
            g.manifest_bytes = bytes;
            g.manifest_sig = signature;
            // Leave ETag and Envelope unchanged: rules can change on a 304.
            for (rule, bytes) in rules {
                g.files.insert(rule.path.clone(), bytes.clone());
            }
        }
        let changed = run_sbc_json(&sbc_bin, &["refresh", "--json"]);
        assert_eq!(changed["updated"], true);
        assert_eq!(changed["updated_rules"], 0);
        let status = wait_for_applied_snapshot(&sbc_bin);
        assert_eq!(status["protocol"], "snell");
        if etag == "deny" {
            let response = fetch_via_http_proxy(proxy_port, "http://e2e.invalid/");
            assert!(!response.is_ok_and(|body| body.contains("reached-snell")));
            assert_eq!(wait_for_applied_snapshot(&sbc_bin)["protocol"], "snell");
        } else {
            wait_for_proxy_page(proxy_port, "reached-snell");
        }
    }

    // 7. Full uninstall removes service, sing-box, and config/data directories.
    let uninst = run_sbc_json(&sbc_bin, &["uninstall", "--yes", "--json"]);
    assert_eq!(uninst["uninstalled"], true);

    let wait_for_clean_uninstall = |layout: &Layout| {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if !layout.config.exists() && !layout.data.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(300));
        }
        assert!(
            !layout.config.exists(),
            "uninstall left config dir {}",
            layout.config.display()
        );
        assert!(
            !layout.data.exists(),
            "uninstall left data dir {}",
            layout.data.display()
        );
    };
    wait_for_clean_uninstall(&layout);

    // 8. On Windows, also verify real install.ps1 bootstrap + status + uninstall under PowerShell 7 (`pwsh`).
    #[cfg(windows)]
    if Command::new("pwsh")
        .args(["-NoProfile", "-NonInteractive", "-Command", "exit 0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        run_installer_windows("pwsh", portal_port, &sub_link);
        let pwsh_st = run_sbc_json(&sbc_bin, &["status", "--json"]);
        assert_eq!(pwsh_st["installed"], true);
        assert_eq!(pwsh_st["service_active"], true);
        assert_eq!(pwsh_st["core_ready"], true);
        let pwsh_uninst = run_sbc_json(&sbc_bin, &["uninstall", "--yes", "--json"]);
        assert_eq!(pwsh_uninst["uninstalled"], true);
        wait_for_clean_uninstall(&layout);
    }

    cleanup.armed = false;
    let _ = fs::remove_dir_all(&work_dir);
}
