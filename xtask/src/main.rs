//! Native release builds, deterministic packaging and workspace version checks.

use std::env;
use std::fs;
use std::io::{self, Cursor};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Clone, Copy, Debug)]
struct Target {
    platform: &'static str,
    triple: &'static str,
    host: &'static str,
}

const TARGETS: &[Target] = &[
    Target {
        platform: "linux-amd64",
        triple: "x86_64-unknown-linux-musl",
        host: "linux",
    },
    Target {
        platform: "linux-arm64",
        triple: "aarch64-unknown-linux-musl",
        host: "linux",
    },
    Target {
        platform: "darwin-arm64",
        triple: "aarch64-apple-darwin",
        host: "macos",
    },
    Target {
        platform: "darwin-amd64",
        triple: "x86_64-apple-darwin",
        host: "macos",
    },
    Target {
        platform: "windows-amd64",
        triple: "x86_64-pc-windows-msvc",
        host: "windows",
    },
];

impl Target {
    fn asset(self, package: &str) -> String {
        let suffix = match (package, self.host) {
            ("sbm", _) => "",
            (_, "windows") => ".zip",
            _ => ".tar.gz",
        };
        format!("{package}-{}{suffix}", self.platform)
    }

    fn binaries(self, package: &str) -> &'static [&'static str] {
        match (package, self.host) {
            ("sbm", _) => &["sbm"],
            (_, "windows") => &["sbc-host.exe", "sbc.exe"],
            _ => &["sbc"],
        }
    }
}

fn select_targets(host: &str, package: &str, specs: &[String]) -> Result<Vec<Target>, String> {
    let supported = TARGETS
        .iter()
        .copied()
        .filter(|t| package == "sbc" || t.platform == "linux-amd64");
    if specs.is_empty() {
        let defaults: Vec<_> = supported.filter(|t| t.host == host).collect();
        if defaults.is_empty() {
            return Err(format!("no supported {package} targets on {host}"));
        }
        return Ok(defaults);
    }
    specs
        .iter()
        .map(|spec| {
            let target = supported
                .clone()
                .find(|t| spec == t.platform || spec == t.triple)
                .ok_or_else(|| format!("unknown {package} target: {spec}"))?;
            if target.host != host {
                return Err(format!(
                    "{spec} requires a {} host, not {host}",
                    target.host
                ));
            }
            Ok(target)
        })
        .collect()
}

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate workspace root".to_string())
}

fn deterministic_encoded_rustflags(root: &Path, target: &str) -> String {
    let mut flags = vec![
        format!("--remap-path-prefix={}=/src", root.display()),
        "--remap-path-prefix=/tmp=/tmp".to_string(),
    ];

    if let Ok(cargo_home) = env::var("CARGO_HOME")
        && !cargo_home.is_empty()
    {
        flags.push(format!("--remap-path-prefix={cargo_home}=/cargo"));
    } else if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        flags.push(format!("--remap-path-prefix={home}/.cargo=/cargo"));
        flags.push(format!("--remap-path-prefix={home}/.rustup=/rustup"));
    }

    if let Ok(rustup_home) = env::var("RUSTUP_HOME")
        && !rustup_home.is_empty()
    {
        flags.push(format!("--remap-path-prefix={rustup_home}=/rustup"));
    }

    if target.contains("linux-musl") || target.contains("windows-msvc") {
        flags.push("-C".to_string());
        flags.push("target-feature=+crt-static".to_string());
    }

    if let Ok(encoded) = env::var("CARGO_ENCODED_RUSTFLAGS")
        && !encoded.is_empty()
    {
        flags.extend(
            encoded
                .split('\x1f')
                .filter(|s| !s.is_empty())
                .map(String::from),
        );
    } else if let Ok(existing) = env::var("RUSTFLAGS")
        && !existing.trim().is_empty()
    {
        flags.extend(existing.split_whitespace().map(String::from));
    }

    flags.join("\x1f")
}

#[derive(Default)]
struct Options {
    fast: bool,
    repro_check: bool,
    version: Option<String>,
    out_dir: Option<PathBuf>,
    dist: Option<PathBuf>,
}

fn build_command(
    root: &Path,
    package: &str,
    target: Target,
    target_dir: &Path,
    options: &Options,
) -> Command {
    let mut cmd = Command::new("cargo");
    let linux = target.host == "linux";
    cmd.current_dir(root)
        .arg(if linux { "zigbuild" } else { "build" })
        .args(["--release", "--locked", "-p", package, "--bin", package]);
    if target.host == "windows" {
        cmd.args(["--bin", "sbc-host"]);
    }
    cmd.args(["--target", target.triple, "--target-dir"])
        .arg(target_dir)
        .env("CARGO_INCREMENTAL", "0")
        .env("SOURCE_DATE_EPOCH", "0")
        .env_remove("RUSTFLAGS")
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            deterministic_encoded_rustflags(root, target.triple),
        );
    for (key, _) in env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("SBC_E2E_")
        {
            cmd.env_remove(key);
        }
    }
    if linux {
        cmd.env("CFLAGS", "-g0");
    }
    if options.fast {
        cmd.env("CARGO_PROFILE_RELEASE_LTO", "off")
            .env("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "16");
    }
    if let Some(ver) = &options.version {
        cmd.env(
            if package == "sbm" {
                "SBM_VERSION"
            } else {
                "SBC_VERSION"
            },
            ver,
        );
    }
    cmd
}

fn tar_gz(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let gzip = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::default());
    let mut archive = tar::Builder::new(gzip);
    let mut header = tar::Header::new_ustar();
    header.set_path("sbc")?;
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(bytes.len() as u64);
    header.set_mode(0o755);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_username("")?;
    header.set_groupname("")?;
    header.set_cksum();
    archive.append(&header, bytes)?;
    archive.into_inner()?.finish()
}

fn windows_zip(dir: &Path, members: &[&str]) -> io::Result<Vec<u8>> {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0).unwrap())
        .unix_permissions(0o755);
    for &name in members {
        archive.start_file(name, options)?;
        io::copy(&mut fs::File::open(dir.join(name))?, &mut archive)?;
    }
    Ok(archive.finish()?.into_inner())
}

// Never reuse a previous target tree or sign a file in Cargo's output directory.
fn with_scratch<T>(parent: &Path, work: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
    let dir = parent.join(format!("xtask-tmp-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let result = work(&dir);
    let cleanup = fs::remove_dir_all(&dir);
    let value = result?;
    cleanup?;
    Ok(value)
}

fn build_once(
    root: &Path,
    package: &str,
    target: Target,
    target_dir: &Path,
    options: &Options,
) -> io::Result<Vec<u8>> {
    let status = build_command(root, package, target, target_dir, options).status()?;
    if !status.success() {
        return Err(io::Error::other(format!("cargo failed: {status}")));
    }
    let dir = target_dir.join(target.triple).join("release");
    match (package, target.host) {
        ("sbm", _) => fs::read(dir.join("sbm")),
        (_, "windows") => windows_zip(&dir, target.binaries(package)),
        (_, "macos") => with_scratch(target_dir, |stage| {
            let bin = stage.join("sbc");
            fs::copy(dir.join("sbc"), &bin)?;
            let status = Command::new("codesign")
                .args(["--force", "--sign", "-"])
                .arg(&bin)
                .status()?;
            if !status.success() {
                return Err(io::Error::other(format!("codesign failed: {status}")));
            }
            tar_gz(&fs::read(bin)?)
        }),
        _ => tar_gz(&fs::read(dir.join("sbc"))?),
    }
}

fn build_target(root: &Path, package: &str, target: Target, options: &Options) -> io::Result<()> {
    let target_dir = root.join("target/xtask-build");
    let build = |dir: &Path| build_once(root, package, target, dir, options);
    let bytes = build(&target_dir)?;
    let asset = target.asset(package);
    let sha = sbm_crypto::sha256_hex(&bytes);
    let repro = if options.repro_check {
        let second = with_scratch(&root.join("target"), build)?;
        if bytes != second {
            return Err(io::Error::other(format!(
                "non-deterministic {asset}: {sha} != {}",
                sbm_crypto::sha256_hex(&second)
            )));
        }
        "PASS"
    } else {
        "SKIP"
    };

    let triple = target.triple;
    let compiled = target_dir.join(triple).join("release");
    if let Some(out) = &options.out_dir {
        let dest = out.join(package).join(triple);
        fs::create_dir_all(&dest)?;
        for name in target.binaries(package) {
            fs::copy(compiled.join(name), dest.join(name))?;
        }
    }
    if let Some(dist) = &options.dist {
        fs::create_dir_all(dist)?;
        let dest = dist.join(&asset);
        fs::write(&dest, &bytes)?;
        if package == "sbm" {
            fs::set_permissions(dest, fs::metadata(compiled.join("sbm"))?.permissions())?;
        }
        fs::write(
            dist.join(format!("{asset}.sha256")),
            format!("{sha}  {asset}\n"),
        )?;
    }
    println!(
        "OK package={package} platform={} target={triple} asset={asset} size={} sha256={sha} repro={repro}",
        target.platform,
        bytes.len()
    );
    Ok(())
}

/// Validate strict SemVer `MAJOR.MINOR.PATCH[-PRERELEASE]` (no leading `v`, no `+build`).
fn validate_semver(ver: &str) -> Result<(), String> {
    if ver.is_empty() || ver.starts_with('v') || ver.contains('+') {
        return Err(format!(
            "invalid SemVer {ver:?}: expected MAJOR.MINOR.PATCH[-PRERELEASE] without leading 'v' or '+build'"
        ));
    }
    let (core, pre) = match ver.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (ver, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(format!(
            "invalid SemVer {ver:?}: expected three numeric core components"
        ));
    }
    for part in parts {
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit())
            || part.parse::<u64>().is_err()
        {
            return Err(format!(
                "invalid SemVer {ver:?}: invalid numeric component {part:?}"
            ));
        }
    }
    if let Some(pre) = pre {
        if pre.is_empty() {
            return Err(format!("invalid SemVer {ver:?}: empty prerelease"));
        }
        for ident in pre.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(format!(
                    "invalid SemVer {ver:?}: invalid prerelease identifier {ident:?}"
                ));
            }
            if ident.bytes().all(|b| b.is_ascii_digit())
                && ident.len() > 1
                && ident.starts_with('0')
            {
                return Err(format!(
                    "invalid SemVer {ver:?}: numeric prerelease identifier has leading zero: {ident:?}"
                ));
            }
        }
    }
    Ok(())
}

fn read_toml_section_version(path: &Path, section_header: &str) -> Result<String, String> {
    let raw = fs::read_to_string(path).map_err(|err| format!("read {}: {err}", path.display()))?;
    let mut in_section = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_section = trimmed == section_header;
            continue;
        }
        if in_section && let Some(rest) = trimmed.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(after_eq) = rest.strip_prefix('=') {
                let val = after_eq.trim().trim_matches('"').trim_matches('\'');
                if !val.is_empty() {
                    return Ok(val.to_string());
                }
            }
        }
    }
    Err(format!(
        "could not find `version = \"...\"` under {section_header} in {}",
        path.display()
    ))
}

fn replace_toml_section_version(
    path: &Path,
    section_header: &str,
    new_version: &str,
) -> Result<(), String> {
    let raw = fs::read_to_string(path).map_err(|err| format!("read {}: {err}", path.display()))?;
    let mut in_section = false;
    let mut replaced = false;
    let mut out = String::with_capacity(raw.len() + 16);
    for segment in raw.split_inclusive('\n') {
        let (line, nl) = match segment.strip_suffix("\r\n") {
            Some(l) => (l, "\r\n"),
            None => match segment.strip_suffix('\n') {
                Some(l) => (l, "\n"),
                None => (segment, ""),
            },
        };
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_section = trimmed == section_header;
            out.push_str(line);
            out.push_str(nl);
            continue;
        }
        if in_section
            && !replaced
            && let Some(rest) = trimmed.strip_prefix("version")
            && rest.trim_start().starts_with('=')
        {
            out.push_str(&format!("version = \"{new_version}\"{nl}"));
            replaced = true;
            continue;
        }
        out.push_str(line);
        out.push_str(nl);
    }
    if !replaced {
        return Err(format!(
            "could not replace `version` under {section_header} in {}",
            path.display()
        ));
    }
    fs::write(path, out).map_err(|err| format!("write {}: {err}", path.display()))
}

/// Conda/Pixi workspace versions forbid `-`, so SemVer prereleases map `-` to `.`
/// (e.g. `0.4.0-rc.1` -> `0.4.0.rc.1`).
fn pixi_version_for_semver(semver: &str) -> String {
    semver.replace('-', ".")
}

fn check_version(root: &Path, expected_tag: Option<&str>) -> Result<String, String> {
    let cargo_ver = read_toml_section_version(&root.join("Cargo.toml"), "[workspace.package]")?;
    let pixi_ver = read_toml_section_version(&root.join("pixi.toml"), "[workspace]")?;
    validate_semver(&cargo_ver)?;
    let expected_pixi = pixi_version_for_semver(&cargo_ver);
    if pixi_ver != expected_pixi {
        return Err(format!(
            "version mismatch: Cargo.toml has {cargo_ver:?} (expected pixi.toml {expected_pixi:?}) while pixi.toml has {pixi_ver:?}"
        ));
    }
    if let Some(tag) = expected_tag {
        let expected = format!("v{cargo_ver}");
        if tag != expected {
            return Err(format!(
                "tag mismatch: git tag {tag:?} does not match workspace version {expected:?}"
            ));
        }
    }
    Ok(cargo_ver)
}

fn bump_version(root: &Path, new_version: &str, update_lock: bool) -> Result<(), String> {
    validate_semver(new_version)?;
    replace_toml_section_version(&root.join("Cargo.toml"), "[workspace.package]", new_version)?;
    let pixi_ver = pixi_version_for_semver(new_version);
    replace_toml_section_version(&root.join("pixi.toml"), "[workspace]", &pixi_ver)?;
    if update_lock {
        let status = Command::new("cargo")
            .current_dir(root)
            .args(["update", "--workspace", "--offline"])
            .status()
            .map_err(|err| format!("run cargo update --workspace --offline: {err}"))?;
        if !status.success() {
            return Err(format!(
                "cargo update --workspace --offline failed with status {status}"
            ));
        }
    }
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Usage:
  cargo xtask <build-sbc|build-sbm> [--target <triple|platform>] [options]
  cargo xtask check-cross [options]
  cargo xtask bump-version <X.Y.Z[-prerelease]>
  cargo xtask check-version [--tag vX.Y.Z]
Build options: [--version <ver>] [--fast] [--repro-check] [--out-dir <dir>] [--dist <dir>]"
    );
}

fn run() -> Result<(), String> {
    let root = workspace_root()?;
    let mut args = env::args().skip(1);
    let Some(subcommand) = args.next() else {
        print_usage();
        return Err("missing subcommand".to_string());
    };

    if subcommand == "bump-version" {
        let Some(new_version) = args.next() else {
            return Err("bump-version requires <X.Y.Z[-prerelease]>".to_string());
        };
        if let Some(extra) = args.next() {
            return Err(format!("unexpected argument to bump-version: {extra}"));
        }
        bump_version(&root, &new_version, true)?;
        println!(
            "OK bumped workspace version (Cargo.toml, pixi.toml, Cargo.lock) to {new_version}"
        );
        return Ok(());
    }

    if subcommand == "check-version" {
        let mut expected_tag: Option<String> = None;
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--tag" => {
                    expected_tag = Some(
                        args.next()
                            .ok_or_else(|| "--tag requires a value (e.g. v1.0.0)".to_string())?,
                    );
                }
                "-h" | "--help" => {
                    print_usage();
                    return Ok(());
                }
                other => return Err(format!("unknown argument to check-version: {other}")),
            }
        }
        let ver = check_version(&root, expected_tag.as_deref())?;
        println!("OK version={ver}");
        return Ok(());
    }

    let mut targets = Vec::new();
    let mut options = Options::default();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} requires a value"));
        match arg.as_str() {
            "--fast" => options.fast = true,
            "--repro-check" => options.repro_check = true,
            "--target" => targets.push(value()?),
            "--targets" => targets.extend(value()?.split(',').map(|s| s.trim().to_owned())),
            "--out-dir" => options.out_dir = Some(value()?.into()),
            "--dist" => options.dist = Some(value()?.into()),
            "--version" => options.version = Some(value()?),
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let host = env::consts::OS;
    if host != "linux" && (options.repro_check || subcommand == "check-cross") {
        return Err("check-cross and --repro-check require a Linux host".into());
    }
    let packages: &[&str] = match subcommand.as_str() {
        "build-sbc" => &["sbc"],
        "build-sbm" => &["sbm"],
        "check-cross" if targets.is_empty() => &["sbc", "sbm"],
        "check-cross" => return Err("check-cross always builds all Linux release targets".into()),
        other => return Err(format!("unknown subcommand: {other}")),
    };
    for &package in packages {
        for target in select_targets(host, package, &targets)? {
            build_target(&root, package, target, &options)
                .map_err(|err| format!("{package}/{}: {err}", target.triple))?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_all_targets_before_building() {
        for (host, platforms) in [
            ("linux", vec!["linux-amd64", "linux-arm64"]),
            ("macos", vec!["darwin-arm64", "darwin-amd64"]),
            ("windows", vec!["windows-amd64"]),
        ] {
            let defaults = select_targets(host, "sbc", &[]).unwrap();
            assert_eq!(
                defaults.iter().map(|t| t.platform).collect::<Vec<_>>(),
                platforms
            );
            for target in TARGETS {
                for spec in [target.triple, target.platform] {
                    assert_eq!(
                        select_targets(host, "sbc", &[spec.into()]).is_ok(),
                        target.host == host
                    );
                }
            }
        }
        assert!(
            select_targets("linux", "sbc", &["linux-arm64".into(), "bogus".into()])
                .unwrap_err()
                .contains("unknown")
        );
        assert!(select_targets("linux", "sbm", &["linux-arm64".into()]).is_err());
        assert!(select_targets("macos", "sbm", &[]).is_err());
        assert_eq!(select_targets("linux", "sbm", &[]).unwrap().len(), 1);
    }

    #[test]
    fn fast_build_selects_both_windows_binaries_once() {
        let root = Path::new(".");
        let win = select_targets("windows", "sbc", &[]).unwrap()[0];
        let cmd = build_command(
            root,
            "sbc",
            win,
            root,
            &Options {
                fast: true,
                ..Options::default()
            },
        );
        let args: Vec<_> = cmd.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(
            &args[..9],
            &[
                "build",
                "--release",
                "--locked",
                "-p",
                "sbc",
                "--bin",
                "sbc",
                "--bin",
                "sbc-host"
            ]
        );
        let setting = |key: &str| {
            cmd.get_envs()
                .find(|(k, _)| *k == key)
                .unwrap()
                .1
                .unwrap()
                .to_str()
                .unwrap()
        };
        assert_eq!(setting("CARGO_PROFILE_RELEASE_LTO"), "off");
        assert_eq!(setting("CARGO_PROFILE_RELEASE_CODEGEN_UNITS"), "16");
        assert!(setting("CARGO_ENCODED_RUSTFLAGS").contains("target-feature=+crt-static"));
        let full = build_command(root, "sbc", win, root, &Options::default());
        assert!(
            !full
                .get_envs()
                .any(|(k, _)| k == "CARGO_PROFILE_RELEASE_LTO")
        );
    }

    #[test]
    fn reproducible_tar_metadata_and_payload() {
        use std::io::Read;
        let bytes = tar_gz(b"client").unwrap();
        assert_eq!(bytes, tar_gz(b"client").unwrap());
        let gzip = flate2::read::GzDecoder::new(bytes.as_slice());
        let header = gzip.header().unwrap();
        assert_eq!(header.mtime(), 0);
        assert!(header.filename().is_none());
        let mut archive = tar::Archive::new(gzip);
        let mut entries = archive.entries().unwrap();
        let mut entry = entries.next().unwrap().unwrap();
        let h = entry.header();
        assert_eq!(&*h.path_bytes(), b"sbc");
        assert!(h.entry_type().is_file());
        assert_eq!(h.mode().unwrap(), 0o755);
        assert_eq!(h.mtime().unwrap(), 0);
        assert_eq!(h.uid().unwrap(), 0);
        assert_eq!(h.gid().unwrap(), 0);
        assert_eq!(h.username().unwrap(), Some(""));
        assert_eq!(h.groupname().unwrap(), Some(""));
        let mut payload = Vec::new();
        entry.read_to_end(&mut payload).unwrap();
        assert_eq!(payload, b"client");
        assert!(entries.next().is_none());
    }

    #[test]
    fn reproducible_zip_metadata_and_order() {
        use std::io::Read;
        let win = select_targets("windows", "sbc", &[]).unwrap()[0];
        let names = win.binaries("sbc");
        let bytes = with_scratch(&env::temp_dir(), |dir| {
            for name in names {
                fs::write(dir.join(name), name.as_bytes())?;
            }
            let bytes = windows_zip(dir, names)?;
            assert_eq!(bytes, windows_zip(dir, names)?);
            Ok(bytes)
        })
        .unwrap();
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        assert_eq!(zip.len(), 2);
        for (i, name) in ["sbc-host.exe", "sbc.exe"].iter().enumerate() {
            let mut entry = zip.by_index(i).unwrap();
            assert_eq!(entry.name(), *name);
            assert_eq!(entry.compression(), zip::CompressionMethod::Deflated);
            assert_eq!(entry.unix_mode(), Some(0o100755));
            let time = entry.last_modified().unwrap();
            assert_eq!(
                (
                    time.year(),
                    time.month(),
                    time.day(),
                    time.hour(),
                    time.minute(),
                    time.second()
                ),
                (1980, 1, 1, 0, 0, 0)
            );
            let mut payload = String::new();
            entry.read_to_string(&mut payload).unwrap();
            assert_eq!(payload, *name);
        }
    }

    #[test]
    fn validates_bumps_and_checks_workspace_versions() {
        assert!(validate_semver("1.0.0").is_ok());
        assert!(validate_semver("1.2.3-rc.1").is_ok());
        assert!(validate_semver("v1.0.0").is_err());
        assert!(validate_semver("1.0.0+deadbeef").is_err());
        assert!(validate_semver("01.0.0").is_err());
        assert!(validate_semver("1.0").is_err());

        let dir = env::temp_dir().join(format!("xtask-ver-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace.package]\nedition = \"2024\"\nversion = \"0.1.0\"\n\n[workspace.dependencies]\nserde = \"1.0\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("pixi.toml"),
            "[workspace]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\nage = \">=1\"\n",
        )
        .unwrap();

        assert_eq!(check_version(&dir, Some("v0.1.0")).unwrap(), "0.1.0");
        assert!(check_version(&dir, Some("v0.2.0")).is_err());

        bump_version(&dir, "0.4.0-rc.1", false).unwrap();
        assert_eq!(
            check_version(&dir, Some("v0.4.0-rc.1")).unwrap(),
            "0.4.0-rc.1"
        );
        assert!(
            fs::read_to_string(dir.join("pixi.toml"))
                .unwrap()
                .contains("version = \"0.4.0.rc.1\"")
        );

        bump_version(&dir, "1.0.0", false).unwrap();
        assert_eq!(check_version(&dir, Some("v1.0.0")).unwrap(), "1.0.0");
        assert!(
            fs::read_to_string(dir.join("Cargo.toml"))
                .unwrap()
                .contains("serde = \"1.0\"")
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
