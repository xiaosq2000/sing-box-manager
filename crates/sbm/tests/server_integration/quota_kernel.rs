//! Exercise the production CLI and real kernel; only systemd is simulated.
use super::*;
use sbm::reconcile::{ReconcileStatus, VerificationLevel, execution_digest};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpStream as Stream,
    os::unix::fs::PermissionsExt,
    process::Child,
    thread,
    time::Instant,
};

struct Kernel(Child);
impl Drop for Kernel {
    fn drop(&mut self) {
        if let Some(pid) = rustix::process::Pid::from_raw(self.0.id() as i32) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        let _ = self.0.wait();
    }
}
fn start(binary: &Path, path: &Path) -> Kernel {
    Kernel(
        Command::new(binary)
            .args(["run", "-c"])
            .arg(path)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    )
}
struct Fixture {
    echo_port: u16,
    dir: PathBuf,
    settings: ServerSettings,
    server: Option<Kernel>,
}
impl Fixture {
    fn sync(&mut self, args: &[&str]) {
        let result = self.run_sync(args);
        assert!(
            result.success(),
            "sync failed: {args:?}: {}",
            fs::read_to_string(self.dir.join("sync.log")).unwrap()
        );
    }
    fn run_sync(&mut self, args: &[&str]) -> std::process::ExitStatus {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbm"));
        cmd.env(
            "PATH",
            format!("{}:{}", self.dir.display(), env::var("PATH").unwrap()),
        )
        .env("FIXTURE", &self.dir)
        .arg("--config")
        .arg(self.dir.join("runtime.yaml"))
        .arg("sync")
        .args(args);
        let log = fs::File::create(self.dir.join("sync.log")).unwrap();
        let mut child = cmd.stdout(Stdio::null()).stderr(log).spawn().unwrap();
        let request = self.dir.join("restart");
        let start_time = Instant::now();
        loop {
            if request.exists() {
                self.server = None;
                // Production denies private destinations. Allow only the fixture echo port
                // in a runtime copy and bind the generated inbounds to loopback only.
                let mut config = self.config();
                for inbound in config["inbounds"].as_array_mut().unwrap() {
                    inbound["listen"] = json!("127.0.0.1");
                }
                let direct = config["outbounds"][0]["tag"].clone();
                config["route"]["rules"].as_array_mut().unwrap().insert(0,json!({"ip_cidr":["127.0.0.1/32"],"port":[self.echo_port],"action":"route","outbound":direct}));
                config["log"]["level"] = json!("fatal");
                let runtime = self.dir.join("loopback.json");
                fs::write(&runtime, config.to_string()).unwrap();
                let kernel = start(&self.settings.sing_box_binary, &runtime);
                fs::write(self.dir.join("instance"), kernel.0.id().to_string()).unwrap();
                self.server = Some(kernel);
                fs::remove_file(&request).unwrap();
            }
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            assert!(start_time.elapsed() < Duration::from_secs(20));
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn receipt(&self) -> ReconcileStatus {
        ReconcileStatus::read(&self.settings.reconcile_status_path).unwrap()
    }
    fn config(&self) -> Value {
        serde_json::from_slice(&fs::read(&self.settings.server_config_path).unwrap()).unwrap()
    }
    fn probe_certificate(&self, expected: &Path) {
        let out = Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{}", self.settings.portal_node().trojan_port),
                "-servername",
                "vpn.example.com",
                "-showcerts",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout)
                .contains(fs::read_to_string(expected).unwrap().trim())
        );
    }
}
fn echo(stream: &mut Stream) -> bool {
    let mut buf = [0; 10];
    stream.write_all(b"echo-probe").is_ok()
        && stream.read_exact(&mut buf).is_ok()
        && &buf == b"echo-probe"
}
fn assert_cut(stream: &mut Stream, protocol: &str) {
    // After a restart the client may need a transport idle timeout (notably
    // QUIC) to propagate EOF to its local TCP relay. Silence is not a pass.
    stream
        .set_read_timeout(Some(Duration::from_secs(40)))
        .unwrap();
    let _ = stream.write_all(b"echo-probe");
    match stream.read(&mut [0; 10]) {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected revoked {protocol} stream to close, got {other:?}"),
    }
}
fn probe(port: u16, expected: bool, context: &str) -> Stream {
    let mut stream = Stream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    assert_eq!(echo(&mut stream), expected, "{context}");
    stream
}
const PROTOCOLS: [&str; 4] = ["trojan", "hysteria2", "naive", "snell"];
fn streams(ports: &[u16], expected: bool) -> Vec<Stream> {
    ports
        .iter()
        .zip(PROTOCOLS)
        .map(|(p, name)| probe(*p, expected, name))
        .collect()
}
fn clients(f: &Fixture, echo_port: u16) -> (Kernel, Vec<u16>) {
    let mut ins = vec![];
    let mut outs = vec![];
    let mut rules = vec![];
    let mut ports = vec![];
    let config = f.config();
    for i in 0..13 {
        let protocol = if i == 12 { "snell" } else { PROTOCOLS[i % 4] };
        let inbound = config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["type"] == protocol)
            .unwrap();
        let user = &inbound["users"][i / 4];
        let tag = format!("p{i}");
        let port = free_loopback_port();
        ports.push(port);
        ins.push(json!({"type":"direct","tag":tag,"listen":"127.0.0.1","listen_port":port,"override_address":"127.0.0.1","override_port":echo_port}));
        let mut out = json!({"type":protocol,"tag":tag,"server":"127.0.0.1","server_port":inbound["listen_port"]});
        if protocol != "snell" {
            out["password"] = user["password"].clone();
            out["tls"] = json!({"enabled":true,"server_name":"vpn.example.com","certificate_path":f.dir.join("server.crt")});
        }
        match protocol {
            "trojan" => out["multiplex"] = json!({"enabled":true}),
            "hysteria2" => out["obfs"] = inbound["obfs"].clone(),
            "naive" => out["username"] = user["username"].clone(),
            _ => {
                out["psk"] = inbound["psk"].clone();
                out["version"] = json!(6);
                if i != 12 {
                    out["userkey"] = user["userkey"].clone();
                }
            }
        }
        outs.push(out);
        rules.push(json!({"inbound":[tag],"action":"route","outbound":tag}));
    }
    let path = f.dir.join("clients.json");
    fs::write(
        &path,
        json!({"log":{"level":"fatal"},"inbounds":ins,"outbounds":outs,"route":{"rules":rules}})
            .to_string(),
    )
    .unwrap();
    let mut client = start(&f.settings.sing_box_binary, &path);
    for _ in 0..100 {
        assert!(client.0.try_wait().unwrap().is_none());
        if Stream::connect(("127.0.0.1", ports[12])).is_ok() {
            return (client, ports);
        }
        thread::sleep(Duration::from_millis(30));
    }
    panic!("client readiness timeout")
}
#[test]
fn real_four_protocol_reconcile_restart_and_certificate_rotation() {
    let Some(binary) = find_sing_box_binary() else {
        assert_ne!(
            env::var("SBM_REQUIRE_SING_BOX").as_deref(),
            Ok("1"),
            "missing sing-box"
        );
        return;
    };
    assert!(
        String::from_utf8_lossy(
            &Command::new(&binary)
                .arg("version")
                .output()
                .unwrap()
                .stdout
        )
        .contains("sing-box version 1.14.10")
    );
    let dir = env::temp_dir().join(format!(
        "sbm-kernel-{}-{}",
        std::process::id(),
        Utc::now().timestamp_micros()
    ));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let shim = dir.join("systemctl");
    fs::write(
        &shim,
        r#"#!/bin/sh
set -eu
cd "$FIXTURE"
case $1 in
 is-active) test -s instance && kill -0 "$(cat instance)" ;;
 show) cat instance ;;
 restart)
   if test -e fail-once; then rm fail-once; exit 1; fi
   touch restart; while test -e restart; do sleep 0.01; done ;;
 *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(shim, fs::Permissions::from_mode(0o700)).unwrap();
    let mut s = test_settings(&dir);
    s.sing_box_binary = binary.clone();
    s.sing_box_version = "1.14.10".into();
    s.traffic_stats.enabled = false;
    let (cert, key) = generate_ephemeral_tls(&binary, &dir);
    let node = s.nodes.get_mut("main").unwrap();
    node.tls.certificate_path = Some(cert.display().to_string());
    node.tls.key_path = Some(key.display().to_string());
    node.hysteria2_port_range = None;
    node.trojan_port = free_loopback_port();
    node.naive_port = free_loopback_port();
    node.snell_port = Some(free_loopback_port());
    node.hysteria2_port = free_loopback_port();
    fs::write(
        dir.join("runtime.yaml"),
        serde_yaml_ng::to_string(&s).unwrap(),
    )
    .unwrap();
    let mut db = Store::open(&s.database_path).unwrap();
    for name in ["ordinary", "priority", "disabled"] {
        db.create_account(
            name,
            &[
                Protocol::Trojan,
                Protocol::Hysteria2,
                Protocol::Naive,
                Protocol::Snell,
            ],
        )
        .unwrap();
    }
    db.set_account_privilege("priority", true).unwrap();
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = listener.local_addr().unwrap().port();
    let mut f = Fixture {
        echo_port,
        dir: dir.clone(),
        settings: s,
        server: None,
    };
    f.sync(&["--reconcile"]);
    assert!(f.server.is_none() && !f.settings.reconcile_status_path.exists());
    f.sync(&["--force"]);
    let initial = f.receipt().execution.service_instance;
    f.sync(&["--force"]);
    assert_ne!(initial, f.receipt().execution.service_instance);
    let original = fs::read(&f.settings.reconcile_status_path).unwrap();
    f.sync(&["--dry-run"]);
    f.sync(&["--no-reload"]);
    f.sync(&[
        "--output",
        dir.join("custom.json").to_str().unwrap(),
        "--no-reload",
    ]);
    assert_eq!(
        fs::read(&f.settings.reconcile_status_path).unwrap(),
        original
    );
    let first = f.receipt();
    f.probe_certificate(&cert);
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let _ = std::io::copy(&mut stream.try_clone().unwrap(), &mut stream);
            });
        }
    });
    let (_clients, ports) = clients(&f, echo_port);
    let mut ordinary = streams(&ports[..4], true);
    let mut retained = streams(&ports[4..8], true);
    streams(&ports[8..12], true);
    f.sync(&["--reconcile"]);
    assert_eq!(
        f.receipt().execution.verification_level,
        VerificationLevel::VerifiedUnchanged
    );
    assert_eq!(
        f.receipt().execution.verified_at,
        first.execution.verified_at
    );
    let cycle = sbm::reconcile::current_cycle(&f.settings, Utc::now()).unwrap();
    db.set_node_quota_override(&cycle, sbm::quota::OverrideMode::Protect)
        .unwrap();
    db.set_account_enabled("disabled", false).unwrap();
    let marker = dir.join("sbm.db.migrating");
    fs::write(&marker, []).unwrap();
    f.sync(&["--reconcile"]);
    assert!(!f.receipt().decision.node_protected);
    fs::remove_file(marker).unwrap();
    f.sync(&["--reconcile"]);
    assert!(f.receipt().decision.node_protected);
    assert_ne!(
        first.execution.service_instance,
        f.receipt().execution.service_instance
    );
    for (stream, protocol) in ordinary.iter_mut().zip(PROTOCOLS) {
        assert_cut(stream, protocol);
    }
    retained.clear();
    retained = streams(&ports[4..8], true);
    streams(&ports[..4], false);
    db.set_account_privilege("priority", false).unwrap();
    f.sync(&["--reconcile"]);
    assert!(f.receipt().decision.zero_privileged_warning);
    assert!(
        f.config()["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["type"] != "snell" && v["type"] != "naive")
    );
    for (stream, protocol) in retained.iter_mut().zip(PROTOCOLS) {
        assert_cut(stream, protocol);
    }
    assert!(
        fs::read_to_string(dir.join("sync.log"))
            .unwrap()
            .contains("zero effective privileged")
    );
    f.sync(&["--reconcile"]);
    assert!(
        !fs::read_to_string(dir.join("sync.log"))
            .unwrap()
            .contains("zero effective privileged")
    );
    streams(&ports[4..8], false);
    probe(ports[12], false, "PSK only");
    // A retained Trojan-only user must not reintroduce an empty Snell or Naive inbound.
    db.create_account_with_options("partial", &[Protocol::Trojan], true, None)
        .unwrap();
    f.sync(&["--reconcile"]);
    assert!(!f.receipt().decision.zero_privileged_warning);
    let partial = f.config();
    let inbounds = partial["inbounds"].as_array().unwrap();
    assert_eq!(inbounds.len(), 2);
    assert_eq!(
        inbounds.iter().find(|v| v["type"] == "trojan").unwrap()["users"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    probe(ports[12], false, "PSK only with partial roster");
    db.set_node_quota_override(&cycle, sbm::quota::OverrideMode::Allow)
        .unwrap();
    f.sync(&["--reconcile"]);
    streams(&ports[..4], true);
    streams(&ports[8..12], false);
    let old = f.receipt().execution;
    let next = dir.join("acme");
    fs::create_dir(&next).unwrap();
    let (new_cert, new_key) = generate_ephemeral_tls(&binary, &next);
    fs::rename(new_cert, &cert).unwrap();
    fs::remove_file(&key).unwrap();
    let digest = execution_digest(
        &fs::read_to_string(&f.settings.server_config_path).unwrap(),
        sbm::reconcile::read_public_cert_pem_digest(&cert)
            .unwrap()
            .as_deref(),
    );
    assert_ne!(digest, old.execution_digest);
    fs::rename(new_key, &key).unwrap();
    f.sync(&["--reconcile"]);
    assert_ne!(old.service_instance, f.receipt().execution.service_instance);
    assert_eq!(digest, f.receipt().execution.execution_digest);
    f.probe_certificate(&cert);
    let before = fs::read(&f.settings.reconcile_status_path).unwrap();
    let config = fs::read(&f.settings.server_config_path).unwrap();
    db.set_account_enabled("priority", false).unwrap();
    fs::write(dir.join("fail-once"), []).unwrap();
    assert!(!f.run_sync(&["--reconcile"]).success());
    assert_eq!(config, fs::read(&f.settings.server_config_path).unwrap());
    assert_eq!(before, fs::read(&f.settings.reconcile_status_path).unwrap());
    drop(_clients);
    drop(f);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}
