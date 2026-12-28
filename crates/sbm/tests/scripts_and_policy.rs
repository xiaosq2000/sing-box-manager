//! Contract & public-repository policy tests ported to Rust for M3.2 (100% Python removal):
//! - `scripts/client/install.sh` POSIX syntax, credential-off-cmdline (curl + wget), download/redirect/empty failures
//! - `scripts/client/install.ps1` Windows PowerShell 5.1 compatibility, ASCII/no-BOM, `-UseBasicParsing`, naming & no-exit
//! - `sbm _apply-node` pure-Rust stateful scratch-sysroot (`--sysroot`) rollback, check, and synthesis
//! - Public repository safeguards (parsed `.gitleaks.toml` allowlists, `check-public-tree.py --history` synthetic history test,
//!   strict workflow permissions/triggers/matrix/SHA-pins, zero Go/Python package files, zero mutating git, valid Markdown links)

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_yaml_ng::Value as YamlValue;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn tracked_files() -> Vec<String> {
    let out = Command::new("git")
        .current_dir(workspace_root())
        .args(["ls-files", "-z"])
        .output()
        .expect("run git ls-files");
    assert!(out.status.success(), "git ls-files failed");
    String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn run_install_sh_fixture(
    work: &Path,
    args: &[&str],
    answer: &str,
    system: &str,
    machine: &str,
    with_curl: bool,
    with_wget: bool,
    extra_env: &[(&str, &str)],
) -> (Output, String) {
    let bin_dir = work.join("bin");
    let _ = fs::remove_dir_all(&bin_dir);
    fs::create_dir_all(&bin_dir).unwrap();

    for tool in [
        "cat", "chmod", "cp", "grep", "mktemp", "rm", "sed", "sh", "tar", "gzip", "tr",
    ] {
        let which = Command::new("sh")
            .args(["-c", &format!("command -v {tool}")])
            .output()
            .unwrap();
        assert!(which.status.success(), "missing POSIX tool {tool}");
        let target = PathBuf::from(String::from_utf8_lossy(&which.stdout).trim());
        std::os::unix::fs::symlink(target, bin_dir.join(tool)).unwrap();
    }

    const FAKE_CURL: &str = r#"#!/bin/sh
url="" out="" config="" write_out="" prev=""
for arg in "$@"; do
    case "$prev" in
    -o | --output) out=$arg ;;
    -w | --write-out) write_out=$arg ;;
    -K) if [ "$arg" = - ]; then config=$(cat); fi ;;
    esac
    case "$arg" in http://* | https://*) url=$arg ;; esac
    prev=$arg
done
if [ -n "$config" ]; then
    url=$(printf '%s\n' "$config" | sed -n 's/^url = "\(.*\)"$/\1/p')
fi
printf 'curl args: %s\ncurl url: %s\n' "$*" "$url" >> "$FAKE_LOG"
if [ -n "${FAKE_DOWNLOAD_FAILS:-}" ]; then exit 22; fi
code=${FAKE_HTTP_CODE:-200}
case "$url" in
*/files/sbc/*)
    if [ -n "${FAKE_EMPTY_BODY:-}" ]; then : > "$out"; else cp "$FAKE_SBC" "$out"; fi
    if [ -n "$write_out" ]; then printf '%s' "$code"; fi
    ;;
*) exit 22 ;;
esac
"#;

    const FAKE_WGET: &str = r#"#!/bin/sh
if [ "$1" = --help ]; then
    if [ -z "${FAKE_OLD_WGET:-}" ]; then echo '  --show-progress'; fi
    exit 0
fi
url="" out="" prev=""
for arg in "$@"; do
    case "$prev" in
    -O) out=$arg ;;
    -i) if [ "$arg" = - ]; then IFS= read -r url || true; fi ;;
    esac
    case "$arg" in http://* | https://*) url=$arg ;; esac
    prev=$arg
done
printf 'wget args: %s\nwget url: %s\n' "$*" "$url" >> "$FAKE_LOG"
if [ -n "${FAKE_DOWNLOAD_FAILS:-}" ]; then exit 1; fi
case "$url" in
*/files/sbc/*)
    if [ -n "${FAKE_EMPTY_BODY:-}" ]; then : > "$out"; else cp "$FAKE_SBC" "$out"; fi
    ;;
*) exit 1 ;;
esac
"#;

    const FAKE_SBC: &str = r#"#!/bin/sh
printf 'sbc %s\n' "$*" >> "$FAKE_LOG"
if [ "$1" = install ]; then
    [ "$2" = --archive ] && [ "$3" = "${0%/*}/sbc.tar.gz" ] && [ -r "$3" ] && [ -s "$3" ] || exit 9
    IFS= read -r link || true
    printf 'sbc stdin: %s\n' "$link" >> "$FAKE_LOG"
fi
"#;

    if with_curl {
        write_executable(&bin_dir.join("curl"), FAKE_CURL);
    }
    if with_wget {
        write_executable(&bin_dir.join("wget"), FAKE_WGET);
    }
    write_executable(
        &bin_dir.join("uname"),
        &format!("#!/bin/sh\ncase \"$1\" in -s) echo {system} ;; -m) echo {machine} ;; esac\n"),
    );
    write_executable(&bin_dir.join("stty"), "#!/bin/sh\nexit 0\n");
    write_executable(&work.join("sbc"), FAKE_SBC);
    assert!(
        Command::new("tar")
            .current_dir(work)
            .args(["-czf", "sbc.tar.gz", "sbc"])
            .status()
            .unwrap()
            .success()
    );

    let tty = work.join("tty");
    fs::write(&tty, format!("{answer}\n")).unwrap();
    let log = work.join("fake.log");
    let _ = fs::remove_file(&log);
    let home = work.join("home");
    fs::create_dir_all(&home).unwrap();

    let script = workspace_root().join("scripts/client/install.sh");
    let mut cmd = Command::new(bin_dir.join("sh"));
    cmd.arg(&script)
        .args(args)
        .env_clear()
        .env("PATH", &bin_dir)
        .env("HOME", &home)
        .env("SBC_INSTALL_TTY", &tty)
        .env("FAKE_LOG", &log)
        .env("FAKE_SBC", work.join("sbc.tar.gz"))
        .stdin(Stdio::null());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    #[cfg(target_os = "linux")]
    if extra_env.contains(&("FAKE_TTY", "1")) {
        // A fresh PTY master satisfies isatty(2) without touching the user's terminal.
        cmd.stderr(
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/ptmx")
                .unwrap(),
        );
    }
    let out = cmd.output().expect("run install.sh");
    let log_text = fs::read_to_string(&log).unwrap_or_default();
    (out, log_text)
}

#[cfg(unix)]
fn assert_no_token_in_argv(log: &str, token: &str) {
    for line in log.lines() {
        if (line.starts_with("curl args:")
            || line.starts_with("wget args:")
            || line.starts_with("sbc "))
            && !line.starts_with("sbc stdin:")
        {
            assert!(!line.contains(token), "credential leaked into args: {line}");
        }
    }
}

#[test]
#[cfg(unix)]
fn install_sh_contract_keeps_credentials_off_command_lines_and_validates_inputs() {
    let script = workspace_root().join("scripts/client/install.sh");
    let text = fs::read_to_string(&script).unwrap();
    assert!(text.is_ascii(), "install.sh must remain pure-English ASCII");
    let syntax = Command::new("sh")
        .arg("-n")
        .arg(&script)
        .status()
        .expect("sh -n install.sh");
    assert!(syntax.success(), "install.sh failed POSIX sh -n check");

    let work = std::env::temp_dir().join(format!("sbm-install-sh-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).unwrap();

    let tok = "abcdefghijklmnopqrstuv";
    let link = format!("https://vpn.example.com/sub/{tok}");

    // 1. curl happy path with CLI flags keeps token strictly on stdin.
    let (out, log) = run_install_sh_fixture(
        &work,
        &[
            "--shell", "zsh", "--no-rc", "--auth", "on", "--route", "ai-only", "-p", "snell",
        ],
        &format!("  {link}/ "),
        "Linux",
        "x86_64",
        true,
        false,
        &[],
    );
    assert!(
        out.status.success(),
        "install.sh failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr,
        b"Subscription link: \nDownloading sbc for linux-amd64...\n"
    );
    assert!(log.contains("curl args: -sS "));
    assert!(log.contains("sbc install --archive "));
    assert!(!log.contains("--progress-bar"));
    assert!(log.contains("--noproxy *"));
    assert!(log.contains("--proto =https"));
    assert!(log.contains("--max-redirs 0"));
    assert!(log.contains(&format!(
        "curl url: {link}/files/sbc/linux-amd64/sbc.tar.gz\n"
    )));
    assert!(
        log.contains("sbc.tar.gz --shell zsh --no-rc --auth on --route ai-only --protocol snell\n")
    );
    assert!(log.contains(&format!("sbc stdin: {link}")));
    assert_no_token_in_argv(&log, tok);

    // 2. wget fallback keeps link off command lines too.
    let (out, log) = run_install_sh_fixture(&work, &[], &link, "Darwin", "arm64", false, true, &[]);
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr,
        b"Subscription link: \nDownloading sbc for darwin-arm64...\n"
    );
    assert!(log.contains("wget args: -q "));
    assert!(!log.contains("--show-progress"));
    assert!(log.contains("--no-proxy"));
    assert!(log.contains("--max-redirect=0"));
    assert!(log.contains(&format!(
        "wget url: {link}/files/sbc/darwin-arm64/sbc.tar.gz\n"
    )));
    assert!(log.contains(&format!("sbc stdin: {link}")));
    assert_no_token_in_argv(&log, tok);

    #[cfg(target_os = "linux")]
    for (curl, old_wget) in [(true, false), (false, false), (false, true)] {
        let mut env = vec![("FAKE_TTY", "1")];
        if old_wget {
            env.push(("FAKE_OLD_WGET", "1"));
        }
        let (out, log) =
            run_install_sh_fixture(&work, &[], &link, "Linux", "x86_64", curl, !curl, &env);
        assert!(out.status.success() && out.stdout.is_empty());
        assert_no_token_in_argv(&log, tok);
        if curl {
            assert!(log.contains("curl args: -S --progress-bar "));
            assert!(!log.contains("-sS"));
            assert!(log.contains("-w %{http_code} -K - -o "));
        } else {
            assert!(log.contains("wget args: -q "));
            assert_eq!(log.contains("--show-progress"), !old_wget);
        }
    }

    // 3. Download failures, HTTP redirects, and empty bodies stop before executing `sbc install`.
    for (with_curl, with_wget, env_pairs) in [
        (true, false, vec![("FAKE_DOWNLOAD_FAILS", "1")]),
        (
            true,
            false,
            vec![("FAKE_HTTP_CODE", "302"), ("FAKE_EMPTY_BODY", "1")],
        ),
        (false, true, vec![("FAKE_EMPTY_BODY", "1")]),
        (false, false, vec![]),
    ] {
        let (out, log) = run_install_sh_fixture(
            &work,
            &[],
            &link,
            "Linux",
            "x86_64",
            with_curl,
            with_wget,
            &env_pairs,
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(
            !log.contains("sbc install"),
            "sbc ran despite download failure"
        );
    }

    // 4. Invalid links stop before downloading.
    for bad in [
        "",
        "not-a-link",
        &format!("http://vpn.example.com/sub/{tok}"),
        &format!("http://localhost:8080@evil.com/sub/{tok}"),
        &format!("https://user:pass@vpn.example.com/sub/{tok}"),
        &format!("https://vpn.example.com/sub/{tok}?format=sbc"),
        "https://vpn.example.com/sub/short",
    ] {
        let (out, log) =
            run_install_sh_fixture(&work, &[], bad, "Linux", "x86_64", true, false, &[]);
        assert_eq!(out.status.code(), Some(1), "bad link accepted: {bad}");
        assert!(log.is_empty(), "bad link triggered download: {bad}");
    }

    // 5. Loopback HTTP allowed; --help exits 0; unknown flag exits 2.
    let loop_link = format!("http://127.0.0.1:8080/sub/{tok}");
    let (out, log) =
        run_install_sh_fixture(&work, &[], &loop_link, "Linux", "aarch64", true, false, &[]);
    assert!(out.status.success());
    assert!(!log.contains("--proto =https"));
    assert!(log.contains("/files/sbc/linux-arm64/sbc.tar.gz\n"));

    let (help_out, _) = run_install_sh_fixture(
        &work,
        &["--help"],
        &link,
        "Linux",
        "x86_64",
        true,
        false,
        &[],
    );
    assert_eq!(help_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help_out.stdout).contains("Usage: install.sh"));

    let (unk_out, _) = run_install_sh_fixture(
        &work,
        &["--fish"],
        &link,
        "Linux",
        "x86_64",
        true,
        false,
        &[],
    );
    assert_eq!(unk_out.status.code(), Some(2));

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn install_ps1_preserves_windows_powershell_51_compatibility() {
    let ps1_path = workspace_root().join("scripts/client/install.ps1");
    let raw = fs::read(&ps1_path).expect("read scripts/client/install.ps1");
    assert!(
        !raw.starts_with(&[0xef, 0xbb, 0xbf]),
        "pure-ASCII install.ps1 must not carry UTF-8 BOM"
    );
    let text = String::from_utf8(raw).expect("install.ps1 UTF-8");
    assert!(text.is_ascii(), "install.ps1 must be pure-English ASCII");
    assert!(text.contains("credentials.json"));
    assert!(text.contains("--auth") && text.contains("--route") && text.contains("--protocol"));

    assert!(text.contains("New-Object Text.UTF8Encoding($false)"));
    for stream in ["StandardOutput", "StandardError"] {
        assert!(text.contains(&format!("$process.StartInfo.{stream}Encoding = $utf8")));
    }
    assert_eq!(
        text.matches("$link = Read-SbcLink").count(),
        1,
        "Windows E2E prompt hook"
    );
    assert!(text.contains("Read-Host 'Subscription link' -AsSecureString"));

    let forbidden_ps7 = [
        "$IsWindows",
        "$IsLinux",
        "$IsMacOS",
        "$PSStyle",
        "-AsHashtable",
        "-Parallel",
        "-SkipHttpErrorCheck",
        "-AllowUnencryptedAuthentication",
        "-Authentication",
        "-LeafBase",
        "Join-String",
        "Get-Error",
        "Test-Json",
        "ConvertFrom-SecureString",
        "??",
        "&&",
        "||",
        "`u{",
    ];
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        for needle in forbidden_ps7 {
            assert!(
                !line.contains(needle),
                "install.ps1:{} contains PowerShell 7+ construct {needle:?}: {trimmed}",
                idx + 1
            );
        }
        if line.contains("Invoke-WebRequest") {
            assert!(
                line.contains("-UseBasicParsing"),
                "install.ps1:{} Invoke-WebRequest must include -UseBasicParsing for PowerShell 5.1",
                idx + 1
            );
        }
        assert!(
            !(trimmed == "exit" || trimmed.starts_with("exit ")),
            "install.ps1:{} must not call `exit` in an in-memory scriptblock",
            idx + 1
        );
        if let Some(rest) = trimmed.strip_prefix("function ") {
            let fn_name = rest.split_whitespace().next().unwrap_or("");
            assert!(
                fn_name.contains("-Sbc"),
                "install.ps1:{} function {fn_name:?} must follow <Verb>-Sbc<Noun> naming",
                idx + 1
            );
        }
    }
}

#[test]
#[cfg(target_os = "linux")]
fn sbm_apply_node_handles_stateful_rollback_and_synthesis_in_scratch_sysroot() {
    use std::os::unix::fs::PermissionsExt;

    let work = std::env::temp_dir().join(format!("sbm-apply-node-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    let sysroot = work.join("sysroot");
    let pkg = work.join("package");
    let tools = work.join("tools");
    fs::create_dir_all(&pkg).unwrap();
    fs::create_dir_all(&tools).unwrap();

    write_executable(
        &pkg.join("sing-box"),
        "#!/usr/bin/env bash\n[[ \"${CHECK_FAIL:-0}\" != 1 ]]\n",
    );

    let db_path = work.join("sbm.db");
    let cfg_yaml = work.join("runtime.yaml");
    fs::write(
        &cfg_yaml,
        format!(
            r#"sing_box_version: 1.14.3
database_path: {}
portal:
  host: vpn.example.com
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    snell_port: 10443
    tls:
      enabled: true
      key_path: /tmp/dummy.key
      certificate_path: /tmp/dummy.crt
"#,
            db_path.display()
        ),
    )
    .unwrap();

    // Seed existing node state in scratch sysroot.
    fs::create_dir_all(sysroot.join("etc/systemd/system")).unwrap();
    fs::create_dir_all(sysroot.join("usr/local/bin")).unwrap();
    fs::create_dir_all(sysroot.join("usr/local/etc/sing-box")).unwrap();
    fs::write(
        sysroot.join("etc/systemd/system/sing-box.service"),
        "old-unit",
    )
    .unwrap();
    fs::write(sysroot.join("usr/local/bin/sing-box"), "old-binary").unwrap();
    fs::write(
        sysroot.join("usr/local/etc/sing-box/config.json"),
        r#"{"inbounds":[{"type":"trojan","tag":"old-cfg"}]}"#,
    )
    .unwrap();

    // Stateful fake systemctl tracking active/enabled and failing ONLY the first restart when FAIL_FIRST_RESTART=1.
    let active_flag = work.join("svc.active");
    let enabled_flag = work.join("svc.enabled");
    let restart_count = work.join("svc.restarts");
    fs::write(&active_flag, "1").unwrap();
    fs::write(&enabled_flag, "1").unwrap();
    fs::write(&restart_count, "0").unwrap();

    write_executable(
        &tools.join("systemctl"),
        r#"#!/usr/bin/env bash
set -euo pipefail
verb=$1
case "$verb" in
  is-active) [[ -f "$ACTIVE_FLAG" ]] ;;
  show) echo "fixture-$(<"$RESTART_COUNT")" ;;
  is-enabled) [[ -f "$ENABLED_FLAG" ]] ;;
  stop) rm -f "$ACTIVE_FLAG" ;;
  disable) rm -f "$ENABLED_FLAG" ;;
  enable) touch "$ENABLED_FLAG" ;;
  restart)
    n=$(($(cat "$RESTART_COUNT") + 1))
    printf '%s\n' "$n" > "$RESTART_COUNT"
    if [[ "${FAIL_FIRST_RESTART:-0}" == 1 && "$n" -eq 1 ]]; then
      rm -f "$ACTIVE_FLAG"
      exit 1
    fi
    touch "$ACTIVE_FLAG"
    ;;
  daemon-reload) exit 0 ;;
  *) exit 0 ;;
esac
"#,
    );

    let path_env = format!(
        "{}:{}",
        tools.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let sbm_bin = env!("CARGO_BIN_EXE_sbm");
    let run_apply = |extra: &[(&str, &str)]| {
        let mut cmd = Command::new(sbm_bin);
        cmd.args([
            "--config",
            cfg_yaml.to_str().unwrap(),
            "_apply-node",
            "--package-dir",
            pkg.to_str().unwrap(),
            "--sysroot",
            sysroot.to_str().unwrap(),
        ])
        .env("PATH", &path_env)
        .env("ACTIVE_FLAG", &active_flag)
        .env("ENABLED_FLAG", &enabled_flag)
        .env("RESTART_COUNT", &restart_count);
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    };

    // 1. Failing `sing-box check` leaves old binary, old config, & active service untouched.
    let fail_check = run_apply(&[("CHECK_FAIL", "1")]);
    assert!(!fail_check.status.success());
    assert_eq!(
        fs::read_to_string(sysroot.join("usr/local/bin/sing-box")).unwrap(),
        "old-binary"
    );
    assert!(active_flag.is_file());

    // 2. Post-swap first `systemctl restart` failure rolls back binary, config, unit, AND restarts previously active unit!
    fs::write(&restart_count, "0").unwrap();
    let fail_start = run_apply(&[("FAIL_FIRST_RESTART", "1")]);
    assert!(!fail_start.status.success());
    assert_eq!(
        fs::read_to_string(sysroot.join("usr/local/bin/sing-box")).unwrap(),
        "old-binary"
    );
    assert_eq!(
        fs::read_to_string(sysroot.join("etc/systemd/system/sing-box.service")).unwrap(),
        "old-unit"
    );
    assert!(
        fs::read_to_string(sysroot.join("usr/local/etc/sing-box/config.json"))
            .unwrap()
            .contains("old-cfg")
    );
    assert!(
        active_flag.is_file() && enabled_flag.is_file(),
        "rollback must restore active and enabled service state"
    );
    assert_eq!(
        fs::read_to_string(&restart_count).unwrap().trim(),
        "2",
        "expected initial failed restart + rollback restart"
    );

    // 3. Clean apply synthesizes config from SQLite `node_secrets` + account roster, installs
    //    `sing-box.service` + Hysteria2 sysctl + `0600` `config.json` + `.sync.lock`.
    sbm::store::Store::open(&db_path)
        .unwrap()
        .create_account("alice", &sbm_model::SUPPORTED_PROTOCOLS)
        .unwrap();
    let receipt_path = sysroot.join("var/lib/sbm-reconcile/status.json");
    assert!(!receipt_path.exists());
    let ok_apply = run_apply(&[]);
    assert!(
        ok_apply.status.success(),
        "_apply-node failed: {}",
        String::from_utf8_lossy(&ok_apply.stderr)
    );
    let receipt = sbm::reconcile::ReconcileStatus::read(&receipt_path).unwrap();
    assert_eq!(
        receipt.execution.verification_level,
        sbm::reconcile::VerificationLevel::VerifiedRestarted
    );
    assert!(receipt.execution.verified());
    let live_cfg = sysroot.join("usr/local/etc/sing-box/config.json");
    let rendered = fs::read_to_string(&live_cfg).unwrap();
    assert!(
        rendered.contains("\"snell\"")
            && rendered.contains("\"trojan\"")
            && rendered.contains("\"hysteria2\"")
            && rendered.contains("\"naive\"")
    );
    assert_eq!(
        fs::metadata(&live_cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(sysroot.join("usr/local/etc/sing-box/.sync.lock").is_file());
    assert!(
        sysroot
            .join("etc/sysctl.d/99-sing-box-hysteria2.conf")
            .is_file()
    );
    assert!(
        fs::read_to_string(sysroot.join("etc/systemd/system/sing-box.service"))
            .unwrap()
            .contains("ExecStart=/usr/local/bin/sing-box run")
    );

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn public_repository_and_clean_slate_invariants_hold() {
    let root = workspace_root();
    let files = tracked_files();

    // 1. Zero Go sources and zero retired Python package/test/pin files remain tracked.
    let forbidden_legacy: Vec<&String> = files
        .iter()
        .filter(|p| {
            p.ends_with(".go")
                || *p == "go.mod"
                || *p == "go.sum"
                || *p == "pyproject.toml"
                || *p == ".python-version"
                || p.starts_with("sing_box_manager/")
                || (p.starts_with("tests/") && p.ends_with(".py"))
                || *p == "scripts/server-install.sh"
                || *p == "scripts/server-uninstall.sh"
                || *p == "scripts/sing-box.service"
                || *p == "scripts/lib/ui.sh"
        })
        .collect();
    assert!(
        forbidden_legacy.is_empty(),
        "retired Go/Python files remain tracked: {forbidden_legacy:?}"
    );

    // 2. Parse `.gitleaks.toml` and verify EVERY allowlist is strictly path+value+rule scoped.
    let gitleaks_raw =
        fs::read_to_string(root.join(".gitleaks.toml")).expect("read .gitleaks.toml");
    let gitleaks: toml::Value = toml::from_str(&gitleaks_raw).expect("parse .gitleaks.toml");
    assert_eq!(
        gitleaks
            .get("extend")
            .and_then(|e| e.get("useDefault"))
            .and_then(toml::Value::as_bool),
        Some(true)
    );
    let allowlists = gitleaks
        .get("allowlists")
        .and_then(toml::Value::as_array)
        .expect("gitleaks allowlists array");
    for entry in allowlists {
        assert_eq!(
            entry.get("condition").and_then(toml::Value::as_str),
            Some("AND")
        );
        assert_eq!(
            entry.get("regexTarget").and_then(toml::Value::as_str),
            Some("secret")
        );
        let rules: Vec<&str> = entry
            .get("targetRules")
            .and_then(toml::Value::as_array)
            .expect("targetRules")
            .iter()
            .filter_map(toml::Value::as_str)
            .collect();
        assert_eq!(rules, vec!["generic-api-key"]);
        let paths = entry
            .get("paths")
            .and_then(toml::Value::as_array)
            .expect("paths");
        assert!(!paths.is_empty());
        for p in paths {
            let s = p.as_str().expect("path string");
            assert!(s.ends_with('$'), "allowlist path must be $-anchored: {s}");
        }
        let regexes = entry
            .get("regexes")
            .and_then(toml::Value::as_array)
            .expect("regexes");
        assert!(!regexes.is_empty());
        for r in regexes {
            let s = r.as_str().expect("regex string");
            assert!(
                s.starts_with('^') && s.ends_with('$'),
                "allowlist regex must be ^...$ anchored: {s}"
            );
        }
    }

    // 3. Scan EVERY GitHub workflow: exact read-only permissions, main-only triggers, hosted runners, 40-hex SHAs.
    let allowed_runners = ["ubuntu-latest", "macos-latest", "windows-latest"];
    for entry in fs::read_dir(root.join(".github/workflows")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("yml") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let raw = fs::read_to_string(&path).unwrap();
        let doc: YamlValue = serde_yaml_ng::from_str(&raw).unwrap();

        let perms = doc["permissions"]
            .as_mapping()
            .expect("top-level permissions mapping");
        assert_eq!(
            perms.len(),
            1,
            "{name}: permissions must only grant contents: read"
        );
        assert_eq!(
            perms
                .get(YamlValue::String("contents".into()))
                .and_then(YamlValue::as_str),
            Some("read")
        );

        let on_map = doc
            .get(YamlValue::String("on".into()))
            .or_else(|| doc.get(YamlValue::Bool(true)))
            .and_then(YamlValue::as_mapping)
            .expect("workflow on mapping");
        if name == "release.yml" {
            let tags: Vec<&str> = on_map
                .get(YamlValue::String("push".into()))
                .and_then(|t| t.get("tags"))
                .and_then(YamlValue::as_sequence)
                .expect("release.yml push.tags")
                .iter()
                .filter_map(YamlValue::as_str)
                .collect();
            assert_eq!(tags, vec!["v*"], "{name}:push tags");
            assert!(
                !on_map.contains_key(YamlValue::String("pull_request".into())),
                "{name} must not trigger on pull_request"
            );
        } else {
            for trigger in ["push", "pull_request"] {
                let branches: Vec<&str> = on_map
                    .get(YamlValue::String(trigger.into()))
                    .and_then(|t| t.get("branches"))
                    .and_then(YamlValue::as_sequence)
                    .expect("branches")
                    .iter()
                    .filter_map(YamlValue::as_str)
                    .collect();
                assert_eq!(branches, vec!["main"], "{name}:{trigger} branches");
            }
        }

        let jobs = doc["jobs"].as_mapping().expect("jobs mapping");
        for (job_name, job) in jobs {
            let runner = job["runs-on"].as_str().unwrap_or("");
            if runner == "${{ matrix.os }}" {
                let matrix_oses = job["strategy"]["matrix"]["os"]
                    .as_sequence()
                    .expect("matrix.os sequence");
                assert!(!matrix_oses.is_empty());
                for os in matrix_oses {
                    let s = os.as_str().unwrap_or("");
                    assert!(
                        allowed_runners.contains(&s),
                        "{name}:{job_name:?} non-hosted matrix OS {s:?}"
                    );
                }
            } else {
                assert!(
                    allowed_runners.contains(&runner),
                    "{name}:{job_name:?} non-hosted runner {runner:?}"
                );
            }
            if let Some(steps) = job["steps"].as_sequence() {
                for step in steps {
                    if let Some(uses) = step["uses"].as_str()
                        && !uses.starts_with("./")
                    {
                        let sha = uses.rsplit_once('@').map(|(_, s)| s).unwrap_or("");
                        assert!(
                            sha.len() == 40
                                && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                            "{name}:{job_name:?} action {uses:?} must pin a 40-char commit SHA"
                        );
                    }
                }
            }
        }
    }

    // 4. Verify `scripts/dev/check-public-tree.py --history` catches deleted operational files in a synthetic repo.
    let synth = std::env::temp_dir().join(format!("sbm-pub-tree-{}", std::process::id()));
    let _ = fs::remove_dir_all(&synth);
    fs::create_dir_all(&synth).unwrap();
    let git_in = |args: &[&str]| {
        let st = Command::new("git")
            .current_dir(&synth)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    git_in(&["init", "-q"]);
    git_in(&["config", "user.name", "Fixture"]);
    git_in(&["config", "user.email", "fixture@example.com"]);
    fs::write(synth.join("runtime.sops.yaml"), "synthetic\n").unwrap();
    git_in(&["add", "runtime.sops.yaml"]);
    git_in(&["-c", "commit.gpgsign=false", "commit", "-qm", "Add fixture"]);
    git_in(&["rm", "-q", "runtime.sops.yaml"]);
    git_in(&[
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "Remove fixture",
    ]);
    let hist_out = Command::new("python3")
        .current_dir(&synth)
        .arg(root.join("scripts/dev/check-public-tree.py"))
        .arg("--history")
        .output()
        .expect("run check-public-tree.py --history");
    assert!(
        !hist_out.status.success(),
        "check-public-tree.py --history must reject deleted runtime.sops.yaml"
    );
    assert!(String::from_utf8_lossy(&hist_out.stdout).contains("runtime.sops.yaml"));
    let _ = fs::remove_dir_all(&synth);

    // 5. Release builder never executes mutating git commands.
    let release_dir = root.join("crates/sbm/src/release");
    let mut dirs = vec![release_dir.clone()];
    let mut checked = 0;
    while let Some(dir) = dirs.pop() {
        for entry in
            fs::read_dir(&dir).unwrap_or_else(|err| panic!("read {}: {err}", dir.display()))
        {
            let entry =
                entry.unwrap_or_else(|err| panic!("read entry in {}: {err}", dir.display()));
            let path = entry.path();
            if entry
                .file_type()
                .unwrap_or_else(|err| panic!("inspect {}: {err}", path.display()))
                .is_dir()
            {
                dirs.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let source = fs::read_to_string(&path)
                    .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
                checked += 1;
                for bad in [
                    "\"checkout\"",
                    "\"reset\"",
                    "\"restore\"",
                    "\"clean\"",
                    "\"stash\"",
                ] {
                    assert!(
                        !source.contains(bad),
                        "{} must not invoke mutating git command {bad}",
                        path.display()
                    );
                }
            }
        }
    }
    assert!(
        checked > 0,
        "no Rust sources under {}",
        release_dir.display()
    );

    // 6. Public examples are not gitignored, while operational paths are ignored.
    for example in [
        "config/inventory/example.yaml",
        ".sops.example.yaml",
        ".env.example",
    ] {
        let status = Command::new("git")
            .current_dir(&root)
            .args(["check-ignore", "--no-index", example])
            .status()
            .unwrap();
        assert_eq!(
            status.code(),
            Some(1),
            "public example is ignored: {example}"
        );
    }
    for secret_path in [
        ".env.backup",
        ".sops.yaml",
        "config/inventory/runtime.yaml",
        "config/inventory/runtime.sops.yaml",
        "config/generated/auth-users.json",
        "data/traffic-stats.sqlite3",
        "private.pem",
        "state.db",
    ] {
        let status = Command::new("git")
            .current_dir(&root)
            .args(["check-ignore", "--no-index", secret_path])
            .status()
            .unwrap();
        assert!(
            status.success(),
            "operational path is NOT gitignored: {secret_path}"
        );
    }

    // 7. All local Markdown links resolve cleanly.
    let mut broken = Vec::new();
    let mut seen_docs = BTreeSet::new();
    for rel in &files {
        if !rel.ends_with(".md") || !seen_docs.insert(rel.as_str()) {
            continue;
        }
        let doc_path = root.join(rel);
        let Ok(content) = fs::read_to_string(&doc_path) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            let mut rest = line;
            while let Some(open) = rest.find("](") {
                rest = &rest[open + 2..];
                let Some(close) = rest.find(')') else {
                    break;
                };
                let raw_target = rest[..close].trim();
                rest = &rest[close + 1..];
                if raw_target.is_empty()
                    || raw_target.contains("://")
                    || raw_target.starts_with('#')
                    || raw_target.starts_with("mailto:")
                {
                    continue;
                }
                let path_part = raw_target.split('#').next().unwrap_or("");
                if path_part.is_empty() {
                    continue;
                }
                let resolved = doc_path.parent().unwrap_or(&root).join(path_part);
                if !resolved.exists() {
                    broken.push(format!("{rel}:{}: broken link {raw_target:?}", idx + 1));
                }
            }
        }
    }
    assert!(
        broken.is_empty(),
        "Broken local Markdown links:\n{}",
        broken.join("\n")
    );
}

#[test]
fn ci_macos_scope_and_workflow_matrices_match_policy() {
    let root = workspace_root();
    let script = root.join("scripts/dev/ci-macos-scope.py");
    assert!(script.is_file(), "missing {}", script.display());

    let run_scope = |event: &str,
                     has_label: bool,
                     paths: &[&str]|
     -> (String, String, String, String, String) {
        let out_file = std::env::temp_dir().join(format!(
            "sbm-macos-scope-{}-{}.out",
            std::process::id(),
            event
        ));
        let _ = fs::remove_file(&out_file);
        let mut cmd = Command::new("python3");
        cmd.current_dir(&root)
            .arg(&script)
            .args([
                "--event",
                event,
                "--has-label",
                if has_label { "true" } else { "false" },
                "--github-output",
            ])
            .arg(&out_file)
            .arg("--paths")
            .args(paths);
        let output = cmd.output().expect("run ci-macos-scope.py");
        assert!(
            output.status.success(),
            "ci-macos-scope.py failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let raw = fs::read_to_string(&out_file).expect("read github-output file");
        let _ = fs::remove_file(&out_file);
        let run_macos = raw
            .lines()
            .find_map(|line| line.strip_prefix("run_macos="))
            .expect("missing run_macos= output")
            .to_string();
        let run_macos_e2e = raw
            .lines()
            .find_map(|line| line.strip_prefix("run_macos_e2e="))
            .expect("missing run_macos_e2e= output")
            .to_string();
        let run_e2e = raw
            .lines()
            .find_map(|line| line.strip_prefix("run_e2e="))
            .expect("missing run_e2e= output")
            .to_string();
        let run_rust = raw
            .lines()
            .find_map(|line| line.strip_prefix("run_rust="))
            .expect("missing run_rust= output")
            .to_string();
        assert_eq!(
            raw.lines().count(),
            4,
            "GITHUB_OUTPUT must emit only fixed run_macos/run_macos_e2e/run_e2e/run_rust booleans: {raw:?}"
        );
        (run_macos, run_macos_e2e, run_e2e, run_rust, stdout)
    };

    // 1. Manual workflow_dispatch always runs all scopes; push events are path-scoped.
    let (m, me, e, r, _) = run_scope("workflow_dispatch", false, &["README.md"]);
    assert_eq!(
        (m.as_str(), me.as_str(), e.as_str(), r.as_str()),
        ("true", "true", "true", "true")
    );
    let (m, me, e, r, _) = run_scope("push", false, &["README.md"]);
    assert_eq!(
        (m.as_str(), me.as_str(), e.as_str(), r.as_str()),
        ("false", "false", "false", "false")
    );
    let (m, me, e, r, _) = run_scope("push", false, &["crates/sbc-platform/src/macos/desktop.rs"]);
    assert_eq!(
        (m.as_str(), me.as_str(), e.as_str(), r.as_str()),
        ("true", "true", "true", "true")
    );

    // 2. Docs-only PRs skip Rust builds/tests, macOS, and E2E; non-doc changes keep run_rust=true.
    let (m, me, e, r, _) = run_scope(
        "pull_request",
        false,
        &[
            "README.md",
            "AGENTS.md",
            "SECURITY.md",
            "LICENSE",
            "docs/roadmap.md",
        ],
    );
    assert_eq!(
        (m.as_str(), me.as_str(), e.as_str(), r.as_str()),
        ("false", "false", "false", "false")
    );
    let (m, me, e, r, _) = run_scope(
        "pull_request",
        false,
        &["docs/roadmap.md", "crates/sbm/src/lib.rs"],
    );
    assert_eq!(
        (m.as_str(), me.as_str(), e.as_str(), r.as_str()),
        ("false", "false", "false", "true")
    );
    // Unknown markdown paths and non-markdown files under docs/ fail closed to run_rust=true.
    for fail_closed in ["CHANGELOG.md", "docs/script.sh", "docs/../Cargo.toml"] {
        let (_, _, _, r, _) = run_scope("pull_request", false, &[fail_closed]);
        assert_eq!(r, "true", "expected run_rust=true for {fail_closed}");
    }
    let (m, me, e, r, _) = run_scope("pull_request", false, &["pixi.toml", "pixi.lock"]);
    assert_eq!(
        (m.as_str(), me.as_str(), e.as_str(), r.as_str()),
        ("false", "false", "false", "true")
    );
    let (m, me, e, r, _) = run_scope("pull_request", true, &["README.md"]);
    assert_eq!(
        (m.as_str(), me.as_str(), e.as_str(), r.as_str()),
        ("true", "true", "false", "false")
    );

    // 3. Non-macOS sbc PRs run Linux/Windows E2E without queuing macOS unless labeled;
    //    macOS build-only paths run CI/build-macos without queuing the heavy 11-min e2e-macos job.
    let (m, me, e, r, _) = run_scope("pull_request", false, &["crates/sbc/src/tui/app.rs"]);
    assert_eq!(
        (m.as_str(), me.as_str(), e.as_str(), r.as_str()),
        ("false", "false", "true", "true")
    );
    let (m, me, e, r, _) = run_scope("pull_request", true, &["crates/sbc/src/tui/app.rs"]);
    assert_eq!(
        (m.as_str(), me.as_str(), e.as_str(), r.as_str()),
        ("true", "true", "true", "true")
    );

    for build_only_path in [
        "crates/sbm-config/src/lib.rs",
        "crates/sbc/src/tui/mod.rs",
        "crates/sbc-platform/src/linux/desktop.rs",
        "crates/sbc-platform/src/windows/win32.rs",
        "xtask/src/main.rs",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
    ] {
        let (m, me, _, r, _) = run_scope("pull_request", false, &[build_only_path]);
        assert_eq!(
            (m.as_str(), me.as_str(), r.as_str()),
            ("true", "false", "true"),
            "expected macOS build-only match for {build_only_path}"
        );
    }

    let (m, me, e, r, _) = run_scope("pull_request", false, &["crates/sbc-platform/src/host.rs"]);
    assert_eq!(
        (m.as_str(), me.as_str(), e.as_str(), r.as_str()),
        ("true", "true", "true", "true")
    );

    // 4. macOS runtime, installer, dependency, and workflow files trigger both macOS build and E2E.
    for path in [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "crates/sbc-core/src/service.rs",
        "crates/sbc-core/src/scopes.rs",
        "crates/sbc-core/src/shell.rs",
        "crates/sbc-core/src/state_machine.rs",
        "crates/sbc/src/commands.rs",
        "crates/sbc/src/install_ops.rs",
        "crates/sbc/src/platform.rs",
        "crates/sbc/src/snapshots.rs",
        "crates/sbc/tests/cli_and_tui.rs",
        "crates/sbc/tests/e2e_lifecycle.rs",
        "crates/sbc-platform/src/macos/desktop.rs",
        "scripts/client/install.sh",
        ".cargo/config.toml",
        ".github/workflows/sbc.yml",
    ] {
        let (m, me, _, r, _) = run_scope("pull_request", false, &[path]);
        assert_eq!(
            (m.as_str(), me.as_str(), r.as_str()),
            ("true", "true", "true"),
            "expected full macOS scope match for {path}"
        );
    }
    for dep_manifest in [
        "crates/sbm-config/Cargo.toml",
        "crates/sbm-crypto/Cargo.toml",
        "crates/sbm-model/Cargo.toml",
        "crates/sbm-ui/Cargo.toml",
    ] {
        let (m, me, _, r, _) = run_scope("pull_request", false, &[dep_manifest]);
        assert_eq!(
            (m.as_str(), me.as_str(), r.as_str()),
            ("true", "false", "true"),
            "expected macOS build-only match for {dep_manifest}"
        );
    }

    // 5. Untrusted PR filenames containing legacy runner commands must never echo to stdout.
    let (m, _, _, r, stdout) = run_scope("pull_request", false, &["xtask/##[add-mask]true"]);
    assert_eq!((m.as_str(), r.as_str()), ("true", "true"));
    assert!(
        !stdout.contains("##["),
        "scope helper must never echo untrusted filenames to stdout: {stdout:?}"
    );

    // 6. Synthetic Git merge, rename (--no-renames), and non-UTF-8 fail-safe fixtures.
    let git_fixture = Command::new("python3")
        .current_dir(&root)
        .args([
            "-c",
            r##"
import importlib.util, subprocess, tempfile
from pathlib import Path

script = Path("scripts/dev/ci-macos-scope.py").resolve()
with tempfile.TemporaryDirectory(prefix="sbm-ci-scope-") as td:
    def git(*args):
        subprocess.run(["git", *args], cwd=td, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.com")
    Path(td, "scripts/client").mkdir(parents=True)
    Path(td, "scripts/client/install.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    Path(td, "README.md").write_text("base\n", encoding="utf-8")
    git("add", ".")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "base")

    # Branch 1: rename a macOS-scoped file outside scope (must still trigger macOS via --no-renames).
    git("checkout", "-qb", "pr-rename")
    git("mv", "scripts/client/install.sh", "docs_moved_install.sh")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "rename install.sh")
    git("checkout", "-q", "main")
    Path(td, "README.md").write_text("main-advanced\n", encoding="utf-8")
    git("add", "README.md")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "advance main")
    git("-c", "commit.gpgsign=false", "merge", "--no-ff", "-qm", "merge rename", "pr-rename")
    out = subprocess.check_output(
        ["python3", str(script), "--event", "pull_request", "--has-label", "false", "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert "run_macos=true" in out and "run_macos_e2e=true" in out and "run_e2e=true" in out, out
    assert "docs_moved_install.sh" not in out and "install.sh" not in out, out

    # Branch 1b: pure workspace version bump skips macOS & E2E on both pull_request and push,
    # unless overridden by ci:macos; any dependency/source/checksum edit triggers full CI.
    git("checkout", "-q", "main")
    Path(td, "Cargo.toml").write_text(
        '[workspace]\nmembers = ["a"]\n\n[workspace.package]\nversion = "0.8.1"\n',
        encoding="utf-8",
    )
    Path(td, "pixi.toml").write_text(
        '[workspace]\nname = "demo"\nversion = "0.8.1"\n',
        encoding="utf-8",
    )
    Path(td, "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "a"\nversion = "0.8.1"\n\n'
        '[[package]]\nname = "dep"\nversion = "1.0.0"\nsource = "registry+https://example"\nchecksum = "abcd"\n',
        encoding="utf-8",
    )
    git("add", "Cargo.toml", "pixi.toml", "Cargo.lock")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "seed manifests")
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()

    Path(td, "Cargo.toml").write_text(
        '[workspace]\nmembers = ["a"]\n\n[workspace.package]\nversion = "0.8.2"\n',
        encoding="utf-8",
    )
    Path(td, "pixi.toml").write_text(
        '[workspace]\nname = "demo"\nversion = "0.8.2"\n',
        encoding="utf-8",
    )
    Path(td, "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "a"\nversion = "0.8.2"\n\n'
        '[[package]]\nname = "dep"\nversion = "1.0.0"\nsource = "registry+https://example"\nchecksum = "abcd"\n',
        encoding="utf-8",
    )
    git("add", "Cargo.toml", "pixi.toml", "Cargo.lock")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "chore(release): set version to 0.8.2")
    bump_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()

    out_push_bump = subprocess.check_output(
        ["python3", str(script), "--event", "push", "--push-before", base_sha, "--push-after", bump_sha, "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert "run_macos=false" in out_push_bump and "run_macos_e2e=false" in out_push_bump and "run_e2e=false" in out_push_bump, out_push_bump
    assert "reason=version_bump_only" in out_push_bump, out_push_bump

    out_pr_bump = subprocess.check_output(
        ["python3", str(script), "--event", "pull_request", "--base-sha", base_sha, "--head-sha", bump_sha, "--has-label", "false", "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert "run_macos=false" in out_pr_bump and "run_macos_e2e=false" in out_pr_bump and "run_e2e=false" in out_pr_bump, out_pr_bump

    out_pr_bump_labeled = subprocess.check_output(
        ["python3", str(script), "--event", "pull_request", "--base-sha", base_sha, "--head-sha", bump_sha, "--has-label", "true", "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert "run_macos=true" in out_pr_bump_labeled and "run_macos_e2e=true" in out_pr_bump_labeled and "run_e2e=false" in out_pr_bump_labeled, out_pr_bump_labeled

    # Fail safe on all-zero before SHA (new branch push).
    out_push_zero = subprocess.check_output(
        ["python3", str(script), "--event", "push", "--push-before", "0" * 40, "--push-after", bump_sha, "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert "run_macos=true" in out_push_zero and "run_macos_e2e=true" in out_push_zero and "run_e2e=true" in out_push_zero, out_push_zero

    # Prerelease RC version bump (Pixi '-' -> '.' normalization matching xtask).
    Path(td, "Cargo.toml").write_text(
        '[workspace]\nmembers = ["a"]\n\n[workspace.package]\nversion = "0.9.0-rc.1"\n',
        encoding="utf-8",
    )
    Path(td, "pixi.toml").write_text(
        '[workspace]\nname = "demo"\nversion = "0.9.0.rc.1"\n',
        encoding="utf-8",
    )
    Path(td, "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "a"\nversion = "0.9.0-rc.1"\n\n'
        '[[package]]\nname = "dep"\nversion = "1.0.0"\nsource = "registry+https://example"\nchecksum = "abcd"\n',
        encoding="utf-8",
    )
    git("add", "Cargo.toml", "pixi.toml", "Cargo.lock")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "chore(release): set version to 0.9.0-rc.1")
    rc_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()
    out_rc = subprocess.check_output(
        ["python3", str(script), "--event", "push", "--push-before", bump_sha, "--push-after", rc_sha, "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert "run_macos=false" in out_rc and "run_macos_e2e=false" in out_rc and "run_e2e=false" in out_rc and "run_rust=true" in out_rc, out_rc

    # Release version bump alongside docs/roadmap.md still qualifies as version_bump_only
    # (runs Rust builds/tests, skips redundant macOS & sbc E2E).
    Path(td, "docs").mkdir(exist_ok=True)
    Path(td, "docs/roadmap.md").write_text("# roadmap\n", encoding="utf-8")
    git("add", "docs/roadmap.md")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "chore(release): update roadmap baseline")
    rc_docs_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()
    out_rc_docs = subprocess.check_output(
        ["python3", str(script), "--event", "push", "--push-before", bump_sha, "--push-after", rc_docs_sha, "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert (
        "run_macos=false" in out_rc_docs
        and "run_macos_e2e=false" in out_rc_docs
        and "run_e2e=false" in out_rc_docs
        and "run_rust=true" in out_rc_docs
        and "reason=version_bump_only" in out_rc_docs
    ), out_rc_docs

    # Docs-only commit on main skips Rust builds/tests as well as macOS & E2E.
    out_docs_only = subprocess.check_output(
        ["python3", str(script), "--event", "push", "--push-before", rc_sha, "--push-after", rc_docs_sha, "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert (
        "run_macos=false" in out_docs_only
        and "run_macos_e2e=false" in out_docs_only
        and "run_e2e=false" in out_docs_only
        and "run_rust=false" in out_docs_only
        and "rust_reason=docs_only" in out_docs_only
    ), out_docs_only

    # Mode change (100644 -> 100755) alongside a bump must NOT qualify as version-only.
    Path(td, "Cargo.toml").chmod(0o755)
    git("add", "Cargo.toml")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "chmod cargo toml")
    mode_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()
    out_mode = subprocess.check_output(
        ["python3", str(script), "--event", "push", "--push-before", bump_sha, "--push-after", mode_sha, "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert "run_macos=true" in out_mode and "run_macos_e2e=true" in out_mode and "run_e2e=true" in out_mode, out_mode
    Path(td, "Cargo.toml").chmod(0o644)
    git("add", "Cargo.toml")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "restore cargo toml mode")

    # TOML type change (int 4 -> float 4.0) must NOT qualify as version-only.
    Path(td, "Cargo.lock").write_text(
        'version = 4.0\n\n[[package]]\nname = "a"\nversion = "0.9.0-rc.1"\n\n'
        '[[package]]\nname = "dep"\nversion = "1.0.0"\nsource = "registry+https://example"\nchecksum = "abcd"\n',
        encoding="utf-8",
    )
    git("add", "Cargo.lock")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "tamper lock type")
    type_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()
    out_type = subprocess.check_output(
        ["python3", str(script), "--event", "push", "--push-before", bump_sha, "--push-after", type_sha, "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert "run_macos=true" in out_type and "run_macos_e2e=true" in out_type and "run_e2e=true" in out_type, out_type

    # Dependency/checksum edit alongside version bump must NOT be treated as version-only.
    Path(td, "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "a"\nversion = "0.8.2"\n\n'
        '[[package]]\nname = "dep"\nversion = "1.0.1"\nsource = "registry+https://example"\nchecksum = "ef01"\n',
        encoding="utf-8",
    )
    git("add", "Cargo.lock")
    git("-c", "commit.gpgsign=false", "commit", "-qm", "tamper dep")
    dep_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()
    out_dep = subprocess.check_output(
        ["python3", str(script), "--event", "push", "--push-before", base_sha, "--push-after", dep_sha, "--github-output", ""],
        cwd=td,
        text=True,
    )
    assert "run_macos=true" in out_dep and "run_macos_e2e=true" in out_dep and "run_e2e=true" in out_dep, out_dep

    # Branch 2: non-UTF-8 path in git diff must fail safe to true instead of crashing.
    spec = importlib.util.spec_from_file_location("scope", str(script))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    orig_run = mod.subprocess.run
    class FakeResult:
        def __init__(self, rc, stdout=b""):
            self.returncode = rc
            self.stdout = stdout
    def fake_run(cmd, **kwargs):
        if "rev-parse" in cmd:
            return FakeResult(0)
        return FakeResult(0, b"bad-\xff-name\x00")
    mod.subprocess.run = fake_run
    assert mod.git_changed_paths("", "") is None
    assert mod.decide_macos("pull_request", False, None)[0] is True
    assert mod.decide_macos_e2e("pull_request", False, None)[0] is True
    assert mod.decide_sbc_e2e("pull_request", None)[0] is True
    assert mod.decide_rust("pull_request", None)[0] is True
    assert mod.decide_rust("pull_request", [])[0] is True
    mod.subprocess.run = orig_run
"##,
        ])
        .output()
        .expect("run synthetic git scope fixtures");
    assert!(
        git_fixture.status.success(),
        "synthetic git scope fixture failed:\n{}",
        String::from_utf8_lossy(&git_fixture.stderr)
    );

    // 7. Every exact path exists, and every macOS/Darwin runtime file under sbc/sbc-core/sbc-platform/sbm-config is covered.
    let probe = Command::new("python3")
        .current_dir(&root)
        .args([
            "-c",
            r#"
import importlib.util, pathlib

spec = importlib.util.spec_from_file_location("scope", "scripts/dev/ci-macos-scope.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

missing = [
    p
    for p in sorted(mod.MACOS_EXACT_PATHS | mod.MACOS_E2E_EXACT_PATHS | mod.SBC_E2E_EXACT_PATHS)
    if not pathlib.Path(p).exists()
]
assert not missing, f"stale exact paths in ci-macos-scope.py: {missing}"
assert mod.MACOS_E2E_EXACT_PATHS <= mod.MACOS_EXACT_PATHS | {
    p for p in mod.MACOS_E2E_EXACT_PATHS if p.startswith(mod.MACOS_PREFIXES)
}, "MACOS_E2E_EXACT_PATHS must be covered by MACOS_EXACT_PATHS or MACOS_PREFIXES"

uncovered = []
for base in ("crates/sbc/src", "crates/sbc-core/src", "crates/sbc-platform/src", "crates/sbm-config/src"):
    for f in pathlib.Path(base).rglob("*.rs"):
        text = f.read_text(encoding="utf-8")
        if ('target_os = "macos"' in text or "ClientOs::Darwin" in text) and not mod.matches_macos_path(
            f.as_posix()
        ):
            uncovered.append(f.as_posix())
assert not uncovered, f"macOS/Darwin runtime files missing from ci-macos-scope.py: {uncovered}"
"#,
        ])
        .output()
        .expect("verify ci-macos-scope.py path invariants");
    assert!(
        probe.status.success(),
        "ci-macos-scope.py invariant check failed:\n{}",
        String::from_utf8_lossy(&probe.stderr)
    );

    // 8. Validate complete workflow matrices, permissions, upload fail-closed flags, and release chain.
    let load_wf = |name: &str| -> YamlValue {
        let raw = fs::read_to_string(root.join(".github/workflows").join(name)).unwrap();
        serde_yaml_ng::from_str(&raw).unwrap()
    };

    for wf_name in ["ci.yml", "sbc.yml", "release.yml"] {
        let doc = load_wf(wf_name);
        let jobs = doc["jobs"].as_mapping().expect("jobs mapping");
        for (job_key, job) in jobs {
            let jname = job_key.as_str().unwrap_or("");
            if let Some(perm_val) = job.get("permissions") {
                assert!(
                    wf_name == "release.yml" && jname == "publish",
                    "{wf_name}:{jname} must not elevate job-level permissions: {perm_val:?}"
                );
                let perms = perm_val
                    .as_mapping()
                    .expect("release.yml:publish permissions must be a mapping");
                assert_eq!(perms.len(), 1);
                assert_eq!(
                    perms
                        .get(YamlValue::String("contents".into()))
                        .and_then(YamlValue::as_str),
                    Some("write")
                );
            }
            if let Some(steps) = job["steps"].as_sequence() {
                for step in steps {
                    if let Some(uses) = step["uses"].as_str()
                        && uses.starts_with("actions/upload-artifact@")
                    {
                        assert_eq!(
                            step["with"]["if-no-files-found"].as_str(),
                            Some("error"),
                            "{wf_name}:{jname} upload-artifact must set if-no-files-found: error"
                        );
                    }
                }
            }
        }
    }

    // sbc.yml must not filter triggers with workflow-level paths (so main pushes and ci:macos override reach scope).
    let sbc_doc = load_wf("sbc.yml");
    let sbc_on = sbc_doc
        .get(YamlValue::String("on".into()))
        .or_else(|| sbc_doc.get(YamlValue::Bool(true)))
        .and_then(YamlValue::as_mapping)
        .expect("sbc.yml on");
    for trigger in ["push", "pull_request"] {
        assert!(
            sbc_on
                .get(YamlValue::String(trigger.into()))
                .and_then(|t| t.get("paths"))
                .is_none(),
            "sbc.yml:{trigger} must not define workflow-level paths filters"
        );
    }

    fn steps(job: &YamlValue) -> &[YamlValue] {
        job["steps"].as_sequence().expect("job steps")
    }

    fn scripts(job: &YamlValue) -> String {
        steps(job)
            .iter()
            .filter_map(|s| s["run"].as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn require(script: &str, checks: &[&str]) {
        for check in checks {
            assert!(script.contains(check), "missing workflow check: {check}");
        }
    }

    let verifier = fs::read_to_string(root.join("scripts/dev/verify-windows-package.ps1")).unwrap();
    assert!(verifier.is_ascii());
    require(
        &verifier,
        &[
            "version",
            "--help",
            "ZipFile]::OpenRead",
            "FullName -cne 'sbc-host.exe'",
            "FullName -cne 'sbc.exe'",
            "Get-FileHash",
            "PEReader",
            "Machine]::Amd64",
            "Subsystem]::WindowsGui",
            "Subsystem]::WindowsCui",
            "ProcessStartInfo",
            "UseShellExecute = $false",
            "LOCALAPPDATA",
            "WaitForExit(30000)",
            "Kill($true)",
            "capture mode is off",
            "config.toml",
            "Invoke-IsolatedHost) -eq 0",
        ],
    );

    let ci = load_wf("ci.yml");
    let release = load_wf("release.yml");
    for doc in [&ci, &release] {
        let jobs = &doc["jobs"];
        let linux = &jobs["build-linux"];
        let mac = &jobs["build-macos"];
        let win = &jobs["build-windows"];
        assert_eq!(linux["runs-on"], "ubuntu-latest");
        assert_eq!(mac["runs-on"], "macos-latest");
        assert_eq!(win["runs-on"], "windows-latest");
        assert!(mac.get("strategy").is_none());
        let rows = linux["strategy"]["matrix"]["include"]
            .as_sequence()
            .unwrap();
        let actual: Vec<_> = rows
            .iter()
            .map(|row| {
                (
                    row["package"].as_str().unwrap(),
                    row["platform"].as_str().unwrap(),
                    row["target"].as_str().unwrap(),
                    row["asset"].as_str().unwrap(),
                    row["verify_linux"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                (
                    "sbc",
                    "linux-amd64",
                    "x86_64-unknown-linux-musl",
                    "sbc-linux-amd64.tar.gz",
                    true
                ),
                (
                    "sbc",
                    "linux-arm64",
                    "aarch64-unknown-linux-musl",
                    "sbc-linux-arm64.tar.gz",
                    false
                ),
                (
                    "sbm",
                    "linux-amd64",
                    "x86_64-unknown-linux-musl",
                    "sbm-linux-amd64",
                    true
                ),
            ]
        );

        let linux_run = scripts(linux);
        let mac_run = scripts(mac);
        let win_run = scripts(win);
        require(
            &linux_run,
            &[
                "cargo xtask \"build-${{ matrix.package }}\"",
                "--repro-check",
                "sha256sum -c",
                "readelf -h",
                "readelf -l",
                "readelf -d",
                "mktemp -d",
                "INTERP",
                "NEEDED",
                "matrix.verify_linux",
            ],
        );
        require(
            &mac_run,
            &[
                "arches=(arm64 amd64)",
                "shasum -a 256 -c",
                "lipo -archs",
                "codesign --verify --strict",
                "otool -L",
                "NR < 2",
                r"^\/(usr\/lib|System\/Library)\/",
            ],
        );
        assert!(!mac_run.contains("--deep"));
        require(
            &win_run,
            &[
                "x86_64-pc-windows-msvc",
                "--dist",
                "scripts/dev/verify-windows-package.ps1",
                "-ZipPath",
                "-CompiledDir",
                "-Version $ver",
            ],
        );
        for (job, key) in [
            (
                linux,
                "linux-${{ matrix.package }}-${{ matrix.platform }}-${{ hashFiles('pixi.lock') }}",
            ),
            (mac, "macos"),
            (win, "windows"),
        ] {
            assert!(
                steps(job)
                    .iter()
                    .any(|step| step["with"]["shared-key"] == key)
            );
        }
        let targets = steps(mac)
            .iter()
            .find_map(|s| s["with"]["targets"].as_str())
            .unwrap();
        assert!(targets.contains("aarch64-apple-darwin,x86_64-apple-darwin"));
        for run in [&linux_run, &mac_run] {
            require(run, &["--dist", "version", "--help"]);
        }
    }

    let jobs = &ci["jobs"];
    let mac = &jobs["build-macos"];
    assert_eq!(mac["needs"], "scope");
    assert_eq!(mac["if"], "needs.scope.outputs.run_macos != 'false'");
    for rust_job in ["rust-check", "build-linux", "build-windows"] {
        assert_eq!(
            jobs[rust_job]["needs"], "scope",
            "ci.yml:{rust_job} must depend on scope"
        );
        assert_eq!(
            jobs[rust_job]["if"],
            "needs.scope.result == 'success' && needs.scope.outputs.run_rust != 'false'",
            "ci.yml:{rust_job} must gate on run_rust"
        );
    }
    assert!(
        scripts(&jobs["lint"]).contains("scripts/dev/check-markdown-links.py"),
        "ci.yml:lint must verify local Markdown links for docs-only PRs"
    );
    // Workflow-level concurrency cancels only pull_request runs; push runs keep unique
    // run groups (with no job-level push cancellation) so out-of-order pushes can never
    // cancel verification of a newer commit.
    assert_eq!(
        ci["concurrency"]["cancel-in-progress"],
        "${{ github.event_name == 'pull_request' }}"
    );
    assert_eq!(
        sbc_doc["concurrency"]["cancel-in-progress"],
        "${{ github.event_name == 'pull_request' }}"
    );
    assert!(mac.get("concurrency").is_none());
    assert!(sbc_doc["jobs"]["e2e"].get("concurrency").is_none());
    assert!(sbc_doc["jobs"]["e2e-macos"].get("concurrency").is_none());
    assert!(
        sbc_doc["jobs"]["e2e-macos"]["if"]
            .as_str()
            .unwrap()
            .contains("needs.scope.outputs.run_macos_e2e != 'false'")
    );
    assert_eq!(
        ci["jobs"]["scope"]["outputs"]["run_macos"],
        "${{ steps.macos-scope.outputs.run_macos }}"
    );
    assert_eq!(
        ci["jobs"]["scope"]["outputs"]["run_rust"],
        "${{ steps.macos-scope.outputs.run_rust }}"
    );
    assert_eq!(
        sbc_doc["jobs"]["scope"]["outputs"]["run_macos_e2e"],
        "${{ steps.macos-scope.outputs.run_macos_e2e }}"
    );
    assert_eq!(
        sbc_doc["jobs"]["scope"]["outputs"]["run_e2e"],
        "${{ steps.macos-scope.outputs.run_e2e }}"
    );
    for doc in [&ci, &sbc_doc] {
        let scope_step = steps(&doc["jobs"]["scope"])
            .iter()
            .find(|s| s["id"].as_str() == Some("macos-scope"))
            .expect("macos-scope step");
        assert_eq!(
            scope_step["env"]["PUSH_BEFORE_SHA"],
            "${{ github.event.before }}"
        );
        assert_eq!(scope_step["env"]["PUSH_AFTER_SHA"], "${{ github.sha }}");
        let checkout = steps(&doc["jobs"]["scope"])
            .iter()
            .find(|s| {
                s["uses"]
                    .as_str()
                    .is_some_and(|u| u.starts_with("actions/checkout@"))
            })
            .expect("scope checkout step");
        assert_eq!(checkout["with"]["fetch-depth"], 0);
    }
    require(
        &scripts(mac),
        &[
            "pull_request",
            "arches=(arm64)",
            "--target aarch64-apple-darwin --fast",
        ],
    );
    require(
        &scripts(&jobs["build-linux"]),
        &[
            "pull_request",
            "tier=--fast",
            "== main",
            "tier=--repro-check",
        ],
    );
    let win = &jobs["build-windows"];
    let defender = steps(win)
        .iter()
        .find(|step| {
            step["run"]
                .as_str()
                .is_some_and(|s| s.contains("Add-MpPreference"))
        })
        .unwrap();
    assert_eq!(
        defender["if"],
        "github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.repository"
    );
    assert!(
        steps(win)
            .iter()
            .any(|s| s["run"] == "cargo test -p sbc-core -p sbc-platform -p sbc --locked")
    );
    require(&scripts(win), &["pull_request", "--fast"]);

    let jobs = &release["jobs"];
    assert_eq!(jobs.as_mapping().unwrap().len(), 6);
    require(
        &scripts(&jobs["verify"]),
        &[
            "check-version --tag",
            "cargo fmt",
            "cargo clippy",
            "cargo test --workspace --locked",
        ],
    );
    require(
        &scripts(&jobs["build-linux"]),
        &["--repro-check", "repro=PASS"],
    );
    for (job, artifact) in [
        ("build-linux", "release-asset-${{ matrix.asset }}"),
        ("build-macos", "release-assets-macos"),
        ("build-windows", "release-assets-windows"),
        ("assemble", "release-assets"),
    ] {
        let producer = &jobs[job];
        if job != "assemble" {
            let run = scripts(producer);
            assert!(!run.contains("--fast"));
            assert!(run.contains("--version \"$ver\""));
        }
        assert!(steps(producer).iter().any(|s| {
            s["uses"]
                .as_str()
                .is_some_and(|u| u.starts_with("actions/upload-artifact@"))
                && s["with"]["name"] == artifact
        }));
    }
    let assemble = &jobs["assemble"];
    let publish = &jobs["publish"];
    assert_eq!(
        assemble["needs"].as_sequence().unwrap(),
        &["verify", "build-linux", "build-macos", "build-windows"]
    );
    assert_eq!(publish["needs"].as_sequence().unwrap(), &["assemble"]);
    assert_eq!(publish["permissions"]["contents"], "write");
    assert!(
        steps(assemble)
            .iter()
            .all(|s| s["with"]["merge-multiple"] != true)
    );
    let assembled = scripts(assemble);
    let published = scripts(publish);
    require(&assembled, &["cmp -", "sha256sum -c SHA256SUMS"]);
    require(
        &published,
        &["--verify-tag", "--prerelease", "sha256sum -c SHA256SUMS"],
    );
    let expected = [
        "sbc-darwin-amd64.tar.gz",
        "sbc-darwin-arm64.tar.gz",
        "sbc-linux-amd64.tar.gz",
        "sbc-linux-arm64.tar.gz",
        "sbc-windows-amd64.zip",
        "sbm-linux-amd64",
    ];
    let assets: Vec<_> = assembled
        .lines()
        .filter(|line| line.starts_with("collect "))
        .flat_map(|line| line.split_whitespace().skip(2))
        .collect();
    assert_eq!(assets, expected);
    for asset in expected {
        assert!(published.split_whitespace().any(|arg| arg == asset));
    }
}
