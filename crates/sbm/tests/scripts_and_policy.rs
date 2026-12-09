//! Contract & public-repository policy tests ported to Rust for M3.2 (100% Python removal):
//! - `scripts/client/install.sh` POSIX syntax, credential-off-cmdline (curl + wget), download/redirect/empty failures
//! - `scripts/client/install.ps1` Windows PowerShell 5.1 compatibility, ASCII/no-BOM, `-UseBasicParsing`, naming & no-exit
//! - `scripts/server-install.sh` stateful scratch-sysroot (`SBM_SERVER_ROOT`) rollback, `-p`, `--config-file`, `--preserve-config`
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

    for tool in ["cat", "chmod", "cp", "mktemp", "rm", "sed", "sh", "tr"] {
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
    write_executable(&work.join("fake-sbc"), FAKE_SBC);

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
        .env("FAKE_SBC", work.join("fake-sbc"))
        .stdin(Stdio::null());
    for (k, v) in extra_env {
        cmd.env(k, v);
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
    assert!(log.contains("--proto =https"));
    assert!(log.contains("--max-redirs 0"));
    assert!(log.contains(&format!("curl url: {link}/files/sbc/linux-amd64/sbc")));
    assert!(
        log.contains(
            "sbc install --shell zsh --no-rc --auth on --route ai-only --protocol snell\n"
        )
    );
    assert!(log.contains(&format!("sbc stdin: {link}")));
    assert_no_token_in_argv(&log, tok);

    // 2. wget fallback keeps link off command lines too.
    let (out, log) = run_install_sh_fixture(&work, &[], &link, "Darwin", "arm64", false, true, &[]);
    assert!(out.status.success());
    assert!(log.contains("--max-redirect=0"));
    assert!(log.contains(&format!("wget url: {link}/files/sbc/darwin-arm64/sbc")));
    assert!(log.contains(&format!("sbc stdin: {link}")));
    assert_no_token_in_argv(&log, tok);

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
    assert!(log.contains("/files/sbc/linux-arm64/sbc"));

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
fn server_install_sh_handles_stateful_rollback_filtering_and_config_file() {
    use std::os::unix::fs::PermissionsExt;

    let root = workspace_root();
    let work = std::env::temp_dir().join(format!("sbm-srv-inst-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    let sysroot = work.join("sysroot");
    let pkg = work.join("package");
    let tools = work.join("tools");
    fs::create_dir_all(pkg.join("lib")).unwrap();
    fs::create_dir_all(&tools).unwrap();

    for name in [
        "server-install.sh",
        "server-uninstall.sh",
        "sing-box.service",
    ] {
        fs::copy(root.join("scripts").join(name), pkg.join(name)).unwrap();
    }
    fs::copy(root.join("scripts/lib/ui.sh"), pkg.join("lib/ui.sh")).unwrap();
    let inst_path = pkg.join("server-install.sh");
    let inst_raw = fs::read_to_string(&inst_path).unwrap();
    assert!(
        !inst_raw.contains("python3"),
        "server-install.sh must not depend on python3"
    );
    let patched = inst_raw.replace("if [[ $EUID -ne 0 ]]; then", "if false; then");
    write_executable(&inst_path, &patched);

    // Trap any accidental python3 invocation in PATH.
    write_executable(&tools.join("python3"), "#!/usr/bin/env bash\nexit 99\n");

    fs::write(
        pkg.join("config.json"),
        r#"{"inbounds":[{"type":"trojan","tag":"trojan"},{"type":"hysteria2","tag":"hysteria2"}]}"#,
    )
    .unwrap();
    write_executable(
        &pkg.join("sing-box"),
        "#!/usr/bin/env bash\n[[ \"${CHECK_FAIL:-0}\" != 1 ]]\n",
    );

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
        r#"{"inbounds":[{"type":"snell","tag":"snell"}]}"#,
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
    let run_inst = |args: &[&str], extra: &[(&str, &str)]| {
        let mut cmd = Command::new("bash");
        cmd.arg(&inst_path)
            .args(args)
            .env("PATH", &path_env)
            .env("SBM_BIN", env!("CARGO_BIN_EXE_sbm"))
            .env("SBM_SERVER_ROOT", &sysroot)
            .env("ACTIVE_FLAG", &active_flag)
            .env("ENABLED_FLAG", &enabled_flag)
            .env("RESTART_COUNT", &restart_count);
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    };

    // 1. Failing `sing-box check` leaves old binary & active service untouched.
    let fail_check = run_inst(
        &["--package-dir", pkg.to_str().unwrap()],
        &[("CHECK_FAIL", "1")],
    );
    assert!(!fail_check.status.success());
    assert_eq!(
        fs::read_to_string(sysroot.join("usr/local/bin/sing-box")).unwrap(),
        "old-binary"
    );
    assert!(active_flag.is_file());

    // 2. Post-swap first `systemctl restart` failure rolls back files AND restarts previously active unit!
    fs::write(&restart_count, "0").unwrap();
    let fail_start = run_inst(
        &["--package-dir", pkg.to_str().unwrap()],
        &[("FAIL_FIRST_RESTART", "1")],
    );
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
        active_flag.is_file() && enabled_flag.is_file(),
        "rollback must restore active and enabled service state"
    );
    assert_eq!(
        fs::read_to_string(&restart_count).unwrap().trim(),
        "2",
        "expected initial failed restart + rollback restart"
    );

    // 3. `--preserve-config` succeeds and retains existing config with mode 0600 + `.sync.lock`.
    let ok_preserve = run_inst(
        &["--package-dir", pkg.to_str().unwrap(), "--preserve-config"],
        &[],
    );
    assert!(ok_preserve.status.success());
    let live_cfg = sysroot.join("usr/local/etc/sing-box/config.json");
    assert!(fs::read_to_string(&live_cfg).unwrap().contains("\"snell\""));
    assert_eq!(
        fs::metadata(&live_cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(sysroot.join("usr/local/etc/sing-box/.sync.lock").is_file());

    // 4. `-p trojan` filters packaged inbounds strictly to trojan via `sbm _filter-config`;
    //    missing protocol (`-p snell`) fails closed without modifying live config.
    let ok_proto = run_inst(
        &["--package-dir", pkg.to_str().unwrap(), "-p", "trojan"],
        &[],
    );
    assert!(
        ok_proto.status.success(),
        "server-install.sh -p trojan failed: {}",
        String::from_utf8_lossy(&ok_proto.stderr)
    );
    let filtered = fs::read_to_string(&live_cfg).unwrap();
    assert!(filtered.contains("\"trojan\"") && !filtered.contains("\"hysteria2\""));
    assert_eq!(
        fs::metadata(&live_cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let bad_proto = run_inst(
        &["--package-dir", pkg.to_str().unwrap(), "-p", "snell"],
        &[],
    );
    assert!(!bad_proto.status.success());
    assert!(
        String::from_utf8_lossy(&bad_proto.stderr)
            .contains("Selected protocol missing from server config: snell")
    );
    assert!(
        fs::read_to_string(&live_cfg)
            .unwrap()
            .contains("\"trojan\"")
    );

    let custom = work.join("db-synced.json");
    fs::write(&custom, r#"{"inbounds":[{"type":"naive","tag":"naive"}]}"#).unwrap();
    let ok_custom = run_inst(
        &[
            "--package-dir",
            pkg.to_str().unwrap(),
            "--config-file",
            custom.to_str().unwrap(),
        ],
        &[],
    );
    assert!(ok_custom.status.success());
    assert!(fs::read_to_string(&live_cfg).unwrap().contains("\"naive\""));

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
    let release_rs = fs::read_to_string(root.join("crates/sbm/src/release.rs")).unwrap();
    for bad in [
        "\"checkout\"",
        "\"reset\"",
        "\"restore\"",
        "\"clean\"",
        "\"stash\"",
    ] {
        assert!(
            !release_rs.contains(bad),
            "release.rs must not invoke mutating git command {bad}"
        );
    }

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
