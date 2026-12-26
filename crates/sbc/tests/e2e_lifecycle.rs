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
const SECOND_TOKEN: &str = "e2eToken-e2eToken-e2eB";
const BASELINE: &str = "0.7.0";
const E2E_VER_OLD: &str = "0.8.0-rc.1";
const E2E_VER_NEW: &str = "0.8.0";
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

fn pack(members: &[(&str, &[u8])]) -> Vec<u8> {
    if cfg!(windows) {
        let mut zip = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for &(name, bytes) in members {
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(bytes).unwrap();
        }
        zip.finish().unwrap().into_inner()
    } else {
        let mut tar = TarBuilder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for &(name, bytes) in members {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar.append_data(&mut header, name, bytes).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }
}

fn extension() -> &'static str {
    if cfg!(windows) { "zip" } else { "tar.gz" }
}

fn host_path() -> String {
    Layout::current_os().host_archive_portal_path(current_platform_tag())
}

struct HostPackage {
    bytes: Vec<u8>,
    hashes: HashMap<String, String>,
}

impl HostPackage {
    fn build(root: &Path, target: &Path, key: &str, version: &str) -> Self {
        let mut cargo = Command::new("cargo");
        cargo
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
            .arg(target)
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .env("SBC_E2E_TRUSTED_PUBLIC_KEY", key)
            .env("SBC_VERSION", version);
        let paired = cfg!(windows);
        if paired {
            cargo.args(["--bin", "sbc-host"]);
        }
        assert!(
            cargo.status().unwrap().success(),
            "failed to build sbc {version}"
        );
        let read = |name: &str| fs::read(target.join("debug").join(name)).unwrap();
        let cli = read(if cfg!(windows) { "sbc.exe" } else { "sbc" });
        let host = paired.then(|| read("sbc-host.exe"));
        Self::archive(&cli, host.as_deref())
    }

    fn archive(cli: &[u8], host: Option<&[u8]>) -> Self {
        let members = if let Some(host) = host {
            vec![("sbc-host.exe", host), ("sbc.exe", cli)]
        } else {
            vec![("sbc", cli)]
        };
        Self {
            bytes: pack(&members),
            hashes: members
                .iter()
                .map(|&(name, bytes)| (name.to_owned(), sha256_hex(bytes)))
                .collect(),
        }
    }

    fn verify(&self, layout: &Layout) {
        let state = read_json(layout.state_file());
        let host = &state["active_host"];
        assert_eq!(host["archive_sha256"], sha256_hex(&self.bytes));
        assert_eq!(host["files"], json!(self.hashes));
        for (name, digest) in &self.hashes {
            assert_eq!(&file_hash(layout.cli_dir().join(name)), digest);
        }
        check_service(layout);
    }
}

fn read_json(path: PathBuf) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn file_hash(path: PathBuf) -> String {
    sha256_hex(&fs::read(path).unwrap())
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
    host_requests: usize,
    not_modified: usize,
    token: &'static str,
    install_sh: Vec<u8>,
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
            path: host_path(),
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
    let sub_prefix = format!("/sub/{}", guard.token);
    if path_and_query.starts_with(&format!("{sub_prefix}/files/sbc/")) {
        guard.host_requests += 1;
    }

    let (status, content_type, extra_hdr, body): (&str, &str, String, Vec<u8>) =
        if path_and_query == "/install.sh" {
            (
                "200 OK",
                "text/plain",
                String::new(),
                guard.install_sh.clone(),
            )
        } else if path_and_query == "/install.ps1" {
            (
                "200 OK",
                "text/plain; charset=utf-8",
                String::new(),
                guard.install_ps1.clone(),
            )
        } else if path_and_query == format!("{sub_prefix}?format=sbc") {
            guard.envelope_requests += 1;
            if if_none_match.as_deref() == Some(guard.etag.as_str()) {
                guard.not_modified += 1;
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
fn run_installer_unix(port: u16, work_dir: &Path, link: &str, fresh: bool) {
    let tty_file = work_dir.join("tty-link");
    fs::write(&tty_file, format!("{link}\n")).expect("write tty link file");
    let installer = work_dir.join("install.sh");
    assert!(
        Command::new("curl")
            .args(["-fsS", "--noproxy", "*", "-o"])
            .arg(&installer)
            .arg(format!("http://127.0.0.1:{port}/install.sh"))
            .status()
            .unwrap()
            .success()
    );
    let mut command = Command::new("sh");
    // Exercise the headless Linux path even on a GNOME developer machine.
    // The lifecycle test must not persist settings in the user's dconf database.
    command
        .env_remove("GNOME_DESKTOP_SESSION_ID")
        .env_remove("XDG_CURRENT_DESKTOP")
        .env_remove("DESKTOP_SESSION")
        .arg(&installer)
        .args(["--no-rc", "--shell", "bash"]);
    if fresh {
        command.args(["--auth", "off"]);
    }
    let out = command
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
    assert!(no_token(&out), "install.sh leaked subscription token");
}

#[cfg(windows)]
fn run_installer_windows(engine: &str, portal_port: u16, link: &str, fresh: bool) {
    // Substitute the interactive Read-SbcLink call in-memory before invoking Install-Sbc so we
    // test the real hosted install.ps1 under -ExecutionPolicy Restricted without triggering
    // ConvertTo-SecureString module autoloading.
    let auth = if fresh { "-Auth off" } else { "" };
    let ps = format!(
        "$ErrorActionPreference='Stop'; \
         $src = Invoke-RestMethod 'http://127.0.0.1:{portal_port}/install.ps1'; \
         $patched = $src.Replace('$link = Read-SbcLink', '$link = [Console]::In.ReadLine()'); \
         if ($patched -eq $src) {{ throw 'install.ps1 prompt hook not found' }}; \
         & ([scriptblock]::Create($patched)) {auth}"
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
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {engine}: {e}"));
    let out = send_link(out, link);
    assert!(
        out.status.success(),
        "{engine} install.ps1 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        no_token(&out),
        "{engine} install.ps1 leaked subscription token"
    );
}

fn no_token(out: &Output) -> bool {
    [&out.stdout, &out.stderr].into_iter().all(|bytes| {
        let text = String::from_utf8_lossy(bytes);
        !text.contains(E2E_TOKEN) && !text.contains(SECOND_TOKEN)
    })
}

fn send_link(mut child: Child, link: &str) -> Output {
    writeln!(child.stdin.take().unwrap(), "{link}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(no_token(&out), "subscription token in output");
    out
}

#[cfg(windows)]
fn powershell(script: &str) -> String {
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("$ErrorActionPreference='Stop'; {script}"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[cfg(windows)]
fn check_host_toast(storage: &sbc_core::storage::ClientStorage, version: &str) {
    use sbc_core::service::ServiceManager;

    let layout = storage.layout();
    let service = sbc_platform::detect_service(layout).unwrap();
    let history = r#"
        $id = 'io.sbc.client'
        $history = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime]::History
    "#;
    powershell(&format!("{history} $history.Clear($id)"));
    // Force the installed scheduled task's startup catch-up, not a check in the test process.
    service.stop().unwrap();
    {
        let _lock = sbc_core::paths::FileLock::acquire(&layout.lock_file()).unwrap();
        let mut state = storage.load_state().unwrap();
        state.last_upgrade_check_at = None;
        storage.save_state(&state).unwrap();
    }
    service.start().unwrap();
    wait_for_applied_snapshot(&layout.sbc_binary());
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if let Ok(bytes) = fs::read(layout.desktop_notify_receipt_file())
            && let Ok(receipt) = serde_json::from_slice::<Value>(&bytes)
            && receipt["sbc_version"] == version
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no accepted host toast for {version}"
        );
        thread::sleep(Duration::from_millis(250));
    }
    powershell(&format!(
        r#"
        {history}
        try {{
            $deadline = [DateTime]::UtcNow.AddSeconds(15)
            do {{
                foreach ($toast in $history.GetHistory($id)) {{
                    if ($toast.Content.GetXml().Contains('sbc {version}')) {{ return }}
                }}
                Start-Sleep -Milliseconds 250
            }} while ([DateTime]::UtcNow -lt $deadline)
            throw 'Expected upgrade toast missing from History'
        }} finally {{ $history.Clear($id) }}
    "#
    ));
}

#[cfg(windows)]
fn check_service(_layout: &Layout) {
    let task = powershell(
        r#"
        [xml]$xml = Export-ScheduledTask -TaskName sbc
        $user = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = $xml.Task.Principals.Principal
        if ($principal.UserId -notin @($user.User.Value,$user.Name)) { throw 'Unexpected task user' }
        $action = $xml.Task.Actions.Exec
        $cli = Join-Path $env:LOCALAPPDATA 'sbc\cli'
        if (@($action).Count -ne 1) { throw 'Unexpected task actions' }
        if ($action.Command -eq (Join-Path $cli 'sbc-host.exe') -and !$action.Arguments) {
            $key = 'HKCU:\Software\Classes\AppUserModelId\io.sbc.client'
            if (!(Get-ItemProperty $key).DisplayName) { throw 'Missing AUMID DisplayName' }
            if (([Environment]::GetEnvironmentVariable('Path','User') -split ';') -notcontains $cli) { throw 'Missing CLI PATH' }
            'host'
        } else { throw 'Unexpected scheduled task action' }
        $xml.Task.Principals.Principal.LogonType
    "#,
    );
    let mut lines = task.lines();
    assert_eq!(lines.next(), Some("host"));
    let logon = lines.next();
    let session = sbc_platform::windows::session::task_session();
    eprintln!("Windows runner desktop: {session:?}");
    match logon {
        Some("S4U") => {
            eprintln!("S4U headless task; no interactive desktop coverage");
            assert_eq!(session, sbc_platform::DesktopSession::Headless);
        }
        Some("InteractiveToken") => {
            assert!(matches!(session, sbc_platform::DesktopSession::Interactive));
            eprintln!("InteractiveToken desktop task");
        }
        other => panic!("unexpected task principal {other:?}"),
    }
}

#[cfg(unix)]
fn service_path(layout: &Layout) -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from(env::var_os("HOME").unwrap())
            .join("Library/LaunchAgents/io.sbc.service.plist")
    } else {
        layout
            .config
            .parent()
            .unwrap()
            .join("systemd/user/sbc.service")
    }
}

#[cfg(unix)]
fn check_service(layout: &Layout) {
    let definition = fs::read_to_string(service_path(layout)).unwrap();
    assert!(
        definition.contains(layout.sbc_binary().to_str().unwrap()) && definition.contains("run")
    );
}

// WinInet disable turns off the proxy but retains the inactive server and
// bypass list. Verify teardown before restoring the runner's exact typed values.
#[cfg(windows)]
mod wininet {
    use sbc_platform::windows::win32::{
        INTERNET_SETTINGS_KEY, NotifyKind, RegValue, WindowsRegistry, native::NativeWindowsRegistry,
    };
    use std::collections::BTreeMap;

    const KEYS: [&str; 4] = [
        "ProxyEnable",
        "ProxyServer",
        "ProxyOverride",
        "AutoConfigURL",
    ];

    pub struct Backup(BTreeMap<String, RegValue>);

    impl Backup {
        fn read() -> BTreeMap<String, RegValue> {
            NativeWindowsRegistry
                .read_values(INTERNET_SETTINGS_KEY, &KEYS)
                .unwrap()
        }

        pub fn capture() -> Self {
            Self(Self::read())
        }

        pub fn has_foreign_proxy(&self) -> bool {
            self.0
                .get("AutoConfigURL")
                .is_some_and(|v| !v.text.trim().is_empty())
                || self.0.get("ProxyEnable").is_some_and(|v| v.text == "1")
        }

        fn restore(&self) -> Result<(), String> {
            // PAC is observed for conflicts, never written by sbc or the fixture.
            let changes = KEYS
                .into_iter()
                .filter(|key| *key != "AutoConfigURL")
                .map(|key| (key.to_owned(), self.0.get(key).cloned()))
                .collect();
            NativeWindowsRegistry.apply_values(
                INTERNET_SETTINGS_KEY,
                &changes,
                NotifyKind::DesktopWinInet,
            )
        }

        pub fn verify_and_restore(&self) {
            let current = Self::read();
            if current == self.0 {
                return;
            }
            assert!(!self.has_foreign_proxy(), "foreign proxy changed");
            assert!(
                current.get("ProxyEnable").is_none_or(|v| v.text != "1"),
                "uninstall left WinInet enabled"
            );
            self.restore().unwrap();
        }
    }

    impl Drop for Backup {
        fn drop(&mut self) {
            if std::thread::panicking() {
                let _ = self.restore();
            }
        }
    }
}

#[cfg(windows)]
fn scope_snapshot() -> String {
    powershell(
        r#"
        $internet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        $internet.ProxyEnable
        $internet.ProxyServer
        $internet.ProxyOverride
        $internet.AutoConfigURL
        foreach ($key in 'Path','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY') {
            [Environment]::GetEnvironmentVariable($key,'User')
        }
    "#,
    )
}

#[cfg(unix)]
fn scope_snapshot() -> String {
    let home = PathBuf::from(env::var_os("HOME").unwrap());
    [".bashrc", ".bash_profile", ".zshrc"]
        .map(|rc| sha256_hex(&fs::read(home.join(rc)).unwrap_or_default()))
        .join(":")
}

fn assert_removed(layout: &Layout, scopes: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while layout.config.exists() || layout.data.exists() {
        assert!(
            Instant::now() < deadline,
            "uninstall left client directories"
        );
        thread::sleep(Duration::from_millis(300));
    }
    assert!(
        scope_snapshot() == scopes,
        "uninstall did not restore PATH or proxy scopes"
    );
    #[cfg(windows)]
    powershell(
        r#"
        if (Get-ScheduledTask -TaskName sbc -ErrorAction SilentlyContinue) { throw 'Task remains' }
        if (Test-Path 'HKCU:\Software\Classes\AppUserModelId\io.sbc.client') { throw 'AUMID remains' }
        if (Test-Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\io.sbc.client') { throw 'Toast settings remain' }
        $root = Join-Path $env:LOCALAPPDATA 'sbc\*'
        if (Get-Process | Where-Object { $_.Path -like $root }) { throw 'Client process remains' }
    "#,
    );
    #[cfg(unix)]
    {
        assert!(!service_path(layout).exists());
        let result = Command::new("ps")
            .args(["-ax", "-o", "command="])
            .output()
            .unwrap();
        assert!(result.status.success());
        assert!(!String::from_utf8_lossy(&result.stdout).contains(layout.data.to_str().unwrap()));
        let loaded = if cfg!(target_os = "macos") {
            Command::new("launchctl")
                .args(["list", "io.sbc.service"])
                .output()
                .unwrap()
        } else {
            Command::new("systemctl")
                .args(["--user", "is-active", "sbc.service"])
                .output()
                .unwrap()
        };
        assert!(!loaded.status.success(), "service remains loaded");
    }
}

fn reject_upgrade(layout: &Layout) -> String {
    let snapshot = || {
        let mut hashes = vec![
            file_hash(layout.state_file()),
            file_hash(layout.sbc_binary()),
        ];
        let host = layout.cli_dir().join("sbc-host.exe");
        if host.exists() {
            hashes.push(file_hash(host));
        }
        (hashes, read_pid(layout).expect("running proxy"))
    };
    let before = snapshot();
    let result = run_sbc(&layout.sbc_binary(), &["upgrade", "--json"]);
    assert!(!result.status.success());
    assert_eq!(snapshot(), before);
    assert_eq!(
        run_sbc_json(&layout.sbc_binary(), &["status", "--json"])["service_active"],
        true
    );
    String::from_utf8_lossy(&result.stdout).into_owned()
}

#[test]
fn three_os_install_proxy_hotswitch_upgrade_refresh_and_uninstall() {
    if env::var("SBC_E2E").as_deref() != Ok("1") {
        eprintln!("skipping disposable-host E2E test (set SBC_E2E=1 on CI/disposable VM)");
        return;
    }

    #[cfg(windows)]
    let interactive = {
        let session = sbc_platform::detect_desktop_session();
        if ["GITHUB_ACTIONS", "CI"]
            .iter()
            .any(|key| env::var(key).as_deref() == Ok("true"))
        {
            assert_eq!(
                session,
                sbc_platform::DesktopSession::Interactive,
                "Windows CI requires an interactive desktop for toast coverage"
            );
        }
        session == sbc_platform::DesktopSession::Interactive
    };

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
    let dir = format!("sing-box-{sb_version}-{platform}");
    let sb_archive_name = format!("{dir}.{}", extension());
    let member = format!("{dir}/sing-box{}", env::consts::EXE_SUFFIX);
    let sb_archive_bytes = pack(&[(&member, &fs::read(&sing_box).unwrap())]);
    let rule_sets = default_rule_sets();
    let compiled_rules = compile_fixture_rule_sets(&sing_box, &work_dir, &rule_sets);

    let seed_b64 = encode_key_b64(&E2E_SEED);
    let pub_b64 = encode_key_b64(&public_key_from_seed(&E2E_SEED));
    let target_dir = root.join("target").join("e2e-sbc-build");
    assert_eq!(MANIFEST_VERSION, 2, "archive lifecycle requires schema 2");
    let baseline_root = env::var_os("SBC_E2E_V070_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join(".v070-src"));
    assert!(
        baseline_root.join("Cargo.toml").is_file(),
        "set SBC_E2E_V070_SRC to a v0.7.0 (337fd51) checkout"
    );
    let baseline = HostPackage::build(
        &baseline_root,
        &root.join("target/e2e-v070-build"),
        &pub_b64,
        BASELINE,
    );
    let sbc_old = HostPackage::build(&root, &target_dir, &pub_b64, E2E_VER_OLD);
    let sbc_new = HostPackage::build(&root, &target_dir, &pub_b64, E2E_VER_NEW);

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

    let make_envelope = |sbc_ver: &str, digest: &str| Envelope {
        version: ENVELOPE_VERSION,
        account: AccountSummary {
            username: "e2e-alice".to_string(),
        },
        release: ReleasePointer {
            build_id: format!("e2e-{sbc_ver}"),
            manifest_sha256: digest.to_string(),
            sbc_version: sbc_ver.to_string(),
            minimum_sbc_version: BASELINE.to_string(),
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
            note: None,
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
    files.insert(
        format!("sing-box/{sb_archive_name}"),
        sb_archive_bytes.clone(),
    );
    for (rule, bytes) in &compiled_rules {
        files.insert(rule.path.clone(), bytes.clone());
    }

    let portal_state = Arc::new(Mutex::new(PortalState {
        token: E2E_TOKEN,
        envelope_requests: 0,
        host_requests: 0,
        not_modified: 0,
        envelope: make_envelope(E2E_VER_OLD, ""),
        etag: String::new(),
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
            account_quota: None,
            quota_protected_nodes: vec![],
            updated_at: "2026-12-09T00:00:00Z".to_string(),
            nodes: Vec::new(),
        },
        manifest_bytes: Vec::new(),
        manifest_sig: String::new(),
        files,
        install_ps1: Vec::new(),
        install_sh: Vec::new(),
    }));

    let publish = |version: &str, package: &HostPackage| {
        let (manifest, sig, digest) = build_signed_manifest(
            &seed_b64,
            version,
            &sb_version,
            platform,
            &package.bytes,
            &sb_archive_name,
            &sb_archive_bytes,
            &compiled_rules,
        );
        let source = if version == BASELINE {
            &baseline_root
        } else {
            &root
        };
        let scripts = source.join("scripts/client");
        let mut g = portal_state.lock().unwrap();
        g.install_ps1 = fs::read(scripts.join("install.ps1")).unwrap();
        g.install_sh = fs::read(scripts.join("install.sh")).unwrap();
        g.manifest_bytes = manifest;
        g.manifest_sig = sig;
        g.files.retain(|path, _| !path.starts_with("sbc/"));
        g.files.insert(host_path(), package.bytes.clone());
        g.envelope = make_envelope(version, &digest);
        g.etag = format!("\"{digest}\"");
    };
    let portal_port = start_mock_portal(Arc::clone(&portal_state));
    let sub_link = format!("http://127.0.0.1:{portal_port}/sub/{E2E_TOKEN}");
    let second_link = format!("http://127.0.0.1:{portal_port}/sub/{SECOND_TOKEN}");
    let install = |link: &str| {
        let fresh = !layout.sbc_binary().exists();
        #[cfg(windows)]
        run_installer_windows("powershell.exe", portal_port, link, fresh);
        #[cfg(not(windows))]
        run_installer_unix(portal_port, &work_dir, link, fresh);
    };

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
    // Drop after UninstallGuard on panic.
    #[cfg(windows)]
    let wininet = wininet::Backup::capture();
    let mut cleanup = UninstallGuard {
        layout: layout.clone(),
        armed: false,
    };

    let scopes = scope_snapshot();
    cleanup.armed = true;
    let sbc_bin = layout.sbc_binary();
    let storage = sbc_core::storage::ClientStorage::new(layout.clone());
    let uninstall = || {
        assert_eq!(
            run_sbc_json(&sbc_bin, &["uninstall", "--yes", "--json"])["uninstalled"],
            true
        );
        #[cfg(windows)]
        wininet.verify_and_restore();
        assert_removed(&layout, &scopes);
    };
    let host_requests = || portal_state.lock().unwrap().host_requests;

    let set_link = |token, link: &str, extra_args: &[&str]| {
        portal_state.lock().unwrap().token = token;
        let child = Command::new(&sbc_bin)
            .args(["config", "link", "set"])
            .args(extra_args)
            .arg("--json")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = send_link(child, link);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(read_json(layout.credentials_file())["subscription_link"] == link);
    };

    for off in [true, false] {
        portal_state.lock().unwrap().token = E2E_TOKEN;
        publish(BASELINE, &baseline);
        install(&sub_link);
        baseline.verify(&layout);
        let original = storage.load_state().unwrap();
        assert_eq!(original.installed_sbc_version.as_deref(), Some(BASELINE));
        storage.resolve_active_core_binary(&original).unwrap();
        assert!(storage.snapshots_intact(&original));
        let live = wait_for_applied_snapshot(&sbc_bin);
        let port = live["listen_port"].as_u64().unwrap() as u16;
        wait_for_proxy_page(port, "reached-trojan");

        // Recreate the committed window before optional credential compaction.
        set_link(SECOND_TOKEN, &second_link, &[]);
        let stage_committed_link = || {
            let mut creds = read_json(layout.credentials_file());
            assert!(creds["subscription_link"] == second_link);
            assert_eq!(
                read_json(layout.state_file())["link_id"],
                sha256_hex(second_link.as_bytes())
            );
            creds["subscription_link"] = json!(sub_link);
            creds["pending_link"] = json!(second_link);
            fs::write(
                layout.credentials_file(),
                serde_json::to_vec(&creds).unwrap(),
            )
            .unwrap();
        };
        stage_committed_link();
        run_sbc_json(&sbc_bin, &["refresh", "--json"]);
        wait_for_applied_snapshot(&sbc_bin);
        wait_for_proxy_page(port, "reached-trojan");

        if off {
            assert_eq!(
                run_sbc_json(&sbc_bin, &["upgrade", "--json"])["upgraded"],
                false
            );
            run_sbc_json(&sbc_bin, &["refresh", "--json"]);
            wait_for_proxy_page(port, "reached-trojan");
            run_sbc_json(&sbc_bin, &["route", "gfw", "--json"]);
            run_sbc_json(&sbc_bin, &["protocol", "snell", "--json"]);
            run_sbc_json(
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
            run_sbc_json(&sbc_bin, &["off", "--json"]);
            run_sbc_json(&sbc_bin, &["config", "auth", "on", "--json"]);
            stage_committed_link();
        } else {
            assert_eq!(wait_for_applied_snapshot(&sbc_bin)["service_active"], true);
        }
        let settings = storage.load_config().unwrap();
        let saved = storage.load_credentials().unwrap().unwrap();
        if off {
            assert!(saved.local_proxy_auth.is_some());
        }
        assert!(read_json(layout.credentials_file())["pending_link"] == second_link);
        publish(E2E_VER_NEW, &sbc_new);
        // Run the real 0.7.0 updater against the new archive and its candidate receipt.
        let requests = portal_state.lock().unwrap().envelope_requests;
        let report = run_sbc_json(&sbc_bin, &["upgrade", "--json"]);
        assert_eq!(report["sbc_updated"], true);
        assert_eq!(report["subscription_verified"], true);
        assert_eq!(report["sbc_version"], E2E_VER_NEW);
        assert_eq!(portal_state.lock().unwrap().envelope_requests, requests);
        sbc_new.verify(&layout);
        assert_eq!(
            storage.load_state().unwrap().active_core,
            original.active_core
        );
        if off {
            // No running service can mask a missing snapshot or race this fixture.
            let mut damaged = storage.load_state().unwrap();
            damaged.active_core = None;
            damaged.rule_role_digests.clear();
            storage.save_state(&damaged).unwrap();
            let repair = run_sbc_json(&sbc_bin, &["upgrade", "--json"]);
            assert_eq!(repair["sing_box_updated"], true);
            assert_eq!(repair["subscription_verified"], true);
            let repaired = storage.load_state().unwrap();
            assert_eq!(repaired.active_core, original.active_core);
            storage.resolve_active_core_binary(&repaired).unwrap();
            assert!(storage.snapshots_intact(&repaired));
        } else {
            wait_for_applied_snapshot(&sbc_bin);
            wait_for_proxy_page(port, "reached-trojan");
        }
        // Windows must recover the committed link without a prompt.
        install(if cfg!(windows) { "" } else { &second_link });
        sbc_new.verify(&layout);
        assert_eq!(settings, storage.load_config().unwrap());
        assert!(storage.load_credentials().unwrap().unwrap() == saved);
        assert!(read_json(layout.credentials_file())["subscription_link"] == second_link);
        if off {
            let status = run_sbc_json(&sbc_bin, &["status", "--json"]);
            assert_eq!(status["capture_mode"], "off");
            assert_eq!(status["service_active"], false);
            #[cfg(windows)]
            powershell(
                "if (Get-Process -Name sbc-host -ErrorAction SilentlyContinue) { throw 'Host started while off' }",
            );
            #[cfg(unix)]
            assert!(read_pid(&layout).is_none());
            assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
        } else {
            assert_eq!(wait_for_applied_snapshot(&sbc_bin)["service_active"], true);
            wait_for_proxy_page(port, "reached-trojan");
        }
        uninstall();
    }

    // Independent recovery: no upgrade runs between the baseline install and reinstall.
    portal_state.lock().unwrap().token = E2E_TOKEN;
    publish(BASELINE, &baseline);
    install(&sub_link);
    baseline.verify(&layout);
    wait_for_applied_snapshot(&sbc_bin);
    run_sbc_json(&sbc_bin, &["off", "--json"]);
    let mut damaged = storage.load_state().unwrap();
    let original_core = damaged.active_core.clone();
    let original_roles = damaged.rule_role_digests.clone();
    let core_binary = storage.resolve_active_core_binary(&damaged).unwrap();
    let rule = original_roles.values().next().unwrap();
    fs::remove_file(core_binary).unwrap();
    fs::remove_file(layout.rules_dir().join(format!("{rule}.srs"))).unwrap();
    damaged.installed_sbc_version = Some("not-a-semver".into());
    damaged.active_host = None;
    damaged.active_core = None;
    damaged.rule_role_digests.clear();
    storage.save_state(&damaged).unwrap();
    publish(E2E_VER_NEW, &sbc_new);
    install(&sub_link);
    sbc_new.verify(&layout);
    let restored = storage.load_state().unwrap();
    assert_eq!(restored.installed_sbc_version.as_deref(), Some(E2E_VER_NEW));
    assert_eq!(restored.active_core, original_core);
    assert_eq!(restored.rule_role_digests, original_roles);
    storage.resolve_active_core_binary(&restored).unwrap();
    assert!(storage.snapshots_intact(&restored));
    run_sbc_json(&sbc_bin, &["on", "--json"]);
    let live = wait_for_applied_snapshot(&sbc_bin);
    wait_for_proxy_page(
        live["listen_port"].as_u64().unwrap() as u16,
        "reached-trojan",
    );
    uninstall();

    publish(E2E_VER_OLD, &sbc_old);
    install(&sub_link);
    sbc_old.verify(&layout);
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

    assert!(initial.usage_fetch_started_at.is_some());
    assert_ne!(
        initial.usage_fetched_at.as_ref().unwrap(),
        &initial.usage.as_ref().unwrap().updated_at
    );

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
    #[cfg(windows)]
    if wininet.has_foreign_proxy() {
        assert_eq!(st["desktop_scope_state"], "other");
        assert_eq!(st["desktop_scope_saved"], false);
    } else {
        assert_eq!(st["desktop_scope_saved"], true);
        assert_eq!(st["desktop_scope_state"], "on");
    }
    #[cfg(unix)]
    assert_eq!(st["desktop_scope_saved"], false);
    assert_eq!(st["service_active"], true);
    assert_eq!(st["core_ready"], true);
    assert_eq!(st["route"], "china-direct");
    assert_eq!(st["protocol"], "trojan");
    assert_eq!(st["usage"]["total_bytes"], 5_000_000);
    assert_eq!(st["usage_fresh"], true);
    assert!(st["usage_fetched_at"].is_string());
    let proxy_port = st["listen_port"].as_u64().unwrap() as u16;
    wait_for_proxy_page(proxy_port, "reached-trojan");

    for (token, link) in [(SECOND_TOKEN, &second_link), (E2E_TOKEN, &sub_link)] {
        set_link(token, link, &[]);
        assert_eq!(
            read_json(layout.state_file())["link_id"],
            sha256_hex(link.as_bytes())
        );
        wait_for_applied_snapshot(&sbc_bin);
        wait_for_proxy_page(proxy_port, "reached-trojan");
    }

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

    // Fail first on an archive digest mismatch, then on a signed but unusable CLI.
    publish(E2E_VER_NEW, &sbc_new);
    #[cfg(windows)]
    if interactive {
        check_host_toast(&storage, E2E_VER_NEW);
    }
    portal_state
        .lock()
        .unwrap()
        .files
        .get_mut(&host_path())
        .unwrap()[0] ^= 1;
    let downloads = host_requests();
    reject_upgrade(&layout);
    assert!(host_requests() > downloads);
    wait_for_proxy_page(proxy_port, "reached-snell");

    let host = cfg!(windows).then(|| fs::read(target_dir.join("debug/sbc-host.exe")).unwrap());
    let broken = HostPackage::archive(b"not an executable", host.as_deref());
    publish(E2E_VER_NEW, &broken);
    portal_state
        .lock()
        .unwrap()
        .envelope
        .release
        .minimum_sbc_version = E2E_VER_NEW.into();
    let saved = file_hash(layout.state_file());
    let rejected = run_sbc(&sbc_bin, &["refresh", "--json"]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stdout).contains("sbc upgrade"));
    assert_eq!(file_hash(layout.state_file()), saved);
    let requests = portal_state.lock().unwrap().envelope_requests;
    let downloads = host_requests();
    let error = reject_upgrade(&layout);
    assert!(host_requests() > downloads);
    assert!(error.contains("transitional"), "{error}");
    wait_for_proxy_page(proxy_port, "reached-snell");

    // Upgrade from the committed snapshot even when the envelope floor is too high.
    publish(E2E_VER_NEW, &sbc_new);
    portal_state
        .lock()
        .unwrap()
        .envelope
        .release
        .minimum_sbc_version = E2E_VER_NEW.into();
    #[cfg(windows)]
    let legacy_xml = {
        let path = layout.tasks_dir().join("sbc.xml");
        fs::create_dir_all(layout.tasks_dir()).unwrap();
        fs::write(&path, "legacy").unwrap();
        path
    };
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

    sbc_new.verify(&layout);
    let ver_new = run_sbc(&sbc_bin, &["version"]);
    assert_eq!(
        String::from_utf8_lossy(&ver_new.stdout).trim(),
        format!("sbc {E2E_VER_NEW}")
    );
    wait_for_proxy_page(proxy_port, "reached-snell");

    wait_for_applied_snapshot(&sbc_bin);
    #[cfg(windows)]
    assert!(
        fs::read_to_string(layout.log_file())
            .unwrap()
            .contains(&format!("sbc-host {E2E_VER_NEW} starting"))
    );
    #[cfg(windows)]
    assert!(!legacy_xml.exists(), "archive upgrade left legacy task XML");
    let after_upgrade = read_pid(&layout).unwrap();
    let repeat = run_sbc_json(&sbc_bin, &["upgrade", "--json"]);
    assert_eq!(repeat["upgraded"], false);
    assert_eq!(repeat["activation"], "not_requested");
    assert_eq!(portal_state.lock().unwrap().envelope_requests, requests);
    assert_eq!(read_pid(&layout).as_deref(), Some(after_upgrade.as_str()));

    #[cfg(windows)]
    if interactive {
        // Only the signed catalog is consulted; the next archive must never be fetched.
        let downloads = host_requests();
        let next = "0.8.1";
        publish(next, &sbc_new);
        check_host_toast(&storage, next);
        assert_eq!(host_requests(), downloads);
        publish(E2E_VER_NEW, &sbc_new);
    }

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
            &sbc_new.bytes,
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

    // A valid older archive is a downgrade, not a manifest error.
    publish(BASELINE, &baseline);
    let downloads = host_requests();
    let skipped = run_sbc_json(&sbc_bin, &["upgrade", "--json"]);
    assert_eq!(skipped["upgraded"], false);
    assert_eq!(host_requests(), downloads);
    sbc_new.verify(&layout);
    let previous = portal_state.lock().unwrap().not_modified;
    for expected in [previous, previous + 1] {
        run_sbc_json(&sbc_bin, &["refresh", "--json"]);
        assert_eq!(portal_state.lock().unwrap().not_modified, expected);
        wait_for_proxy_page(proxy_port, "reached-snell");
    }
    publish(E2E_VER_NEW, &sbc_new);

    uninstall();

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
        run_installer_windows("pwsh", portal_port, &sub_link, true);
        let pwsh_st = run_sbc_json(&sbc_bin, &["status", "--json"]);
        assert_eq!(pwsh_st["installed"], true);
        assert_eq!(pwsh_st["service_active"], true);
        assert_eq!(pwsh_st["core_ready"], true);
        sbc_new.verify(&layout);
        uninstall();
    }

    cleanup.armed = false;
    let _ = fs::remove_dir_all(&work_dir);
}
