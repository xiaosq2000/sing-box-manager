//! Workspace build automation and deterministic cross-compilation entrypoint.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Release target triples for the `sbc` client binary (all built via `cargo-zigbuild` on Linux).
const CLIENT_TARGETS: &[(&str, &str)] = &[
    ("linux-amd64", "x86_64-unknown-linux-musl"),
    ("linux-arm64", "aarch64-unknown-linux-musl"),
    ("darwin-amd64", "x86_64-apple-darwin"),
    ("darwin-arm64", "aarch64-apple-darwin"),
    ("windows-amd64", "x86_64-pc-windows-gnu"),
];

const SERVER_DEFAULT_TARGET: &str = "x86_64-unknown-linux-musl";

const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_UUID: u32 = 0x1b;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CS_ADHOC_FLAG: u32 = 0x2;
const CS_HASHTYPE_SHA256: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Builder {
    Native,
    Zigbuild,
}

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate workspace root".to_string())
}

fn select_builder(target: &str) -> Builder {
    let host_os = env::consts::OS;
    let host_arch = env::consts::ARCH;

    let is_native_windows = host_os == "windows" && target.contains("windows");
    let is_native_macos = host_os == "macos" && target.contains("apple-darwin");
    let is_native_gnu_linux = host_os == "linux"
        && target.contains("unknown-linux-gnu")
        && ((host_arch == "x86_64" && target.starts_with("x86_64-"))
            || (host_arch == "aarch64" && target.starts_with("aarch64-")));

    if is_native_windows || is_native_macos || is_native_gnu_linux {
        Builder::Native
    } else {
        Builder::Zigbuild
    }
}

fn binary_name(package: &str, target: &str) -> String {
    if target.contains("windows") {
        format!("{package}.exe")
    } else {
        package.to_string()
    }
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

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| format!("Mach-O truncated at offset {offset}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| format!("CodeSignature truncated at offset {offset}"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Replace Zig's random 16-byte Mach-O `LC_UUID` with a deterministic content-derived
/// UUID and refresh the affected SHA-256 page hash(es) in an ad-hoc `LC_CODE_SIGNATURE`.
fn normalize_macho_determinism(bytes: &mut [u8]) -> Result<(), String> {
    if bytes.len() < 32 || read_u32_le(bytes, 0)? != MH_MAGIC_64 {
        return Err("expected 64-bit little-endian Mach-O executable".to_string());
    }

    let ncmds = read_u32_le(bytes, 16)? as usize;
    let mut off = 32usize;
    let mut uuid_offset: Option<usize> = None;
    let mut sig_range: Option<(usize, usize)> = None;

    for _ in 0..ncmds {
        let cmd = read_u32_le(bytes, off)?;
        let cmdsize = read_u32_le(bytes, off + 4)? as usize;
        if cmdsize < 8 || off + cmdsize > bytes.len() {
            return Err(format!(
                "invalid Mach-O load command size {cmdsize} at {off}"
            ));
        }
        if cmd == LC_UUID {
            if cmdsize < 24 {
                return Err("LC_UUID load command shorter than 24 bytes".to_string());
            }
            uuid_offset = Some(off + 8);
        } else if cmd == LC_CODE_SIGNATURE {
            if cmdsize < 16 {
                return Err("LC_CODE_SIGNATURE load command shorter than 16 bytes".to_string());
            }
            let dataoff = read_u32_le(bytes, off + 8)? as usize;
            let datasize = read_u32_le(bytes, off + 12)? as usize;
            if dataoff + datasize > bytes.len() {
                return Err("LC_CODE_SIGNATURE range exceeds file length".to_string());
            }
            sig_range = Some((dataoff, datasize));
        }
        off += cmdsize;
    }

    let Some(uuid_off) = uuid_offset else {
        return Ok(());
    };

    // Derive deterministic RFC 4122 v5-shaped UUID from the entire image excluding
    // LC_UUID and any trailing LC_CODE_SIGNATURE blob.
    bytes[uuid_off..uuid_off + 16].fill(0);
    let hash_end = sig_range.map_or(bytes.len(), |(dataoff, _)| dataoff);
    let content_digest = sbm_crypto::sha256_bytes(&bytes[..hash_end]);
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&content_digest[..16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    bytes[uuid_off..uuid_off + 16].copy_from_slice(&uuid);

    let Some((cs_off, cs_len)) = sig_range else {
        return Ok(());
    };

    // Refresh SHA-256 page hashes inside an ad-hoc CodeDirectory blob.
    if cs_len < 12 || read_u32_be(bytes, cs_off)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return Err("unexpected Mach-O code signature superblob magic".to_string());
    }
    let blob_count = read_u32_be(bytes, cs_off + 8)? as usize;
    for idx in 0..blob_count {
        let entry = cs_off + 12 + idx * 8;
        let blob_type = read_u32_be(bytes, entry)?;
        let rel_off = read_u32_be(bytes, entry + 4)? as usize;
        if blob_type != 0 {
            continue;
        }
        let cd = cs_off + rel_off;
        if read_u32_be(bytes, cd)? != CSMAGIC_CODEDIRECTORY {
            return Err("unexpected CodeDirectory magic".to_string());
        }
        let flags = read_u32_be(bytes, cd + 12)?;
        if flags & CS_ADHOC_FLAG == 0 {
            return Err("refusing to modify non-ad-hoc Mach-O code signature".to_string());
        }
        let hash_offset = read_u32_be(bytes, cd + 16)? as usize;
        let n_code_slots = read_u32_be(bytes, cd + 28)? as usize;
        let code_limit = read_u32_be(bytes, cd + 32)? as usize;
        let hash_size = *bytes
            .get(cd + 36)
            .ok_or_else(|| "CodeDirectory truncated at hashSize".to_string())?
            as usize;
        let hash_type = *bytes
            .get(cd + 37)
            .ok_or_else(|| "CodeDirectory truncated at hashType".to_string())?;
        let page_size_log2 = *bytes
            .get(cd + 39)
            .ok_or_else(|| "CodeDirectory truncated at pageSize".to_string())?;

        if hash_type != CS_HASHTYPE_SHA256 || hash_size != 32 {
            return Err(format!(
                "unsupported CodeDirectory hash type={hash_type} size={hash_size}"
            ));
        }
        if page_size_log2 == 0 || page_size_log2 >= 24 {
            return Err(format!(
                "unexpected CodeDirectory pageSize log2={page_size_log2}"
            ));
        }
        let page_size = 1usize << page_size_log2;
        let first_page = uuid_off / page_size;
        let last_page = (uuid_off + 15) / page_size;
        for page in first_page..=last_page {
            if page >= n_code_slots {
                return Err(format!(
                    "LC_UUID page {page} exceeds nCodeSlots {n_code_slots}"
                ));
            }
            let page_start = page * page_size;
            let page_end = (page_start + page_size).min(code_limit);
            let digest = sbm_crypto::sha256_bytes(&bytes[page_start..page_end]);
            let slot_off = cd + hash_offset + page * hash_size;
            let slot = bytes
                .get_mut(slot_off..slot_off + hash_size)
                .ok_or_else(|| "CodeDirectory hash slot out of bounds".to_string())?;
            slot.copy_from_slice(&digest);
        }
    }

    Ok(())
}

fn resolve_target_triple(spec: &str) -> &str {
    CLIENT_TARGETS
        .iter()
        .find(|(short, _)| *short == spec)
        .map_or(spec, |(_, triple)| *triple)
}

fn build_once(
    root: &Path,
    package: &str,
    target: &str,
    target_dir: &Path,
    version_override: Option<&str>,
) -> Result<(PathBuf, String, u64), String> {
    let builder = select_builder(target);
    let mut cmd = Command::new("cargo");
    match builder {
        Builder::Native => {
            cmd.arg("build");
        }
        Builder::Zigbuild => {
            cmd.arg("zigbuild");
        }
    }

    cmd.current_dir(root)
        .args([
            "--release",
            "--locked",
            "-p",
            package,
            "--target",
            target,
            "--target-dir",
        ])
        .arg(target_dir)
        .env("CARGO_INCREMENTAL", "0")
        .env("SOURCE_DATE_EPOCH", "0")
        .env_remove("RUSTFLAGS")
        .env_remove("SBC_E2E_TRUSTED_PUBLIC_KEY")
        .env_remove("SBC_E2E_CA_CERT_PATH")
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            deterministic_encoded_rustflags(root, target),
        );
    if let Some(ver) = version_override {
        cmd.env("SBC_VERSION", ver);
    }

    if target.contains("linux-musl") {
        // Ensure C build scripts (ring, bundled sqlite) do not inherit stray host
        // flags and produce deterministic object paths.
        cmd.env("CFLAGS", "-g0");
    }

    println!(
        "==> Building {package} for {target} via {builder:?} (target-dir: {})",
        target_dir.display()
    );
    let status = cmd
        .status()
        .map_err(|err| format!("spawn cargo for {package}/{target}: {err}"))?;
    if !status.success() {
        return Err(format!(
            "build failed for {package} ({target}) with status {status}"
        ));
    }

    let bin_path = target_dir
        .join(target)
        .join("release")
        .join(binary_name(package, target));
    let mut bytes = fs::read(&bin_path)
        .map_err(|err| format!("read built artifact {}: {err}", bin_path.display()))?;

    if target.contains("apple-darwin") && builder == Builder::Zigbuild {
        normalize_macho_determinism(&mut bytes)?;
        fs::write(&bin_path, &bytes)
            .map_err(|err| format!("write normalized Mach-O {}: {err}", bin_path.display()))?;
    }

    let sha256 = sbm_crypto::sha256_hex(&bytes);
    let size = bytes.len() as u64;
    Ok((bin_path, sha256, size))
}

fn build_target(
    root: &Path,
    package: &str,
    target_spec: &str,
    repro_check: bool,
    out_dir: Option<&Path>,
    version_override: Option<&str>,
) -> Result<(), String> {
    let target = resolve_target_triple(target_spec);
    let base_target_dir = root.join("target").join("xtask-build");
    let (bin_a, sha_a, size_a) =
        build_once(root, package, target, &base_target_dir, version_override)?;

    let repro_status = if repro_check {
        let second_dir = root
            .join("target")
            .join(format!("xtask-repro-{}", std::process::id()));
        if second_dir.exists() {
            fs::remove_dir_all(&second_dir)
                .map_err(|err| format!("clean {}: {err}", second_dir.display()))?;
        }
        let (_bin_b, sha_b, size_b) =
            build_once(root, package, target, &second_dir, version_override)?;
        let _ = fs::remove_dir_all(&second_dir);
        if sha_a != sha_b || size_a != size_b {
            return Err(format!(
                "non-deterministic build for {package} ({target}): first={sha_a} ({size_a} B), second={sha_b} ({size_b} B)"
            ));
        }
        "PASS"
    } else {
        "SKIP"
    };

    if let Some(dest_root) = out_dir {
        let platform_dir = dest_root.join(package).join(target);
        fs::create_dir_all(&platform_dir)
            .map_err(|err| format!("create {}: {err}", platform_dir.display()))?;
        let dest = platform_dir.join(binary_name(package, target));
        fs::copy(&bin_a, &dest).map_err(|err| format!("copy to {}: {err}", dest.display()))?;
    }

    println!(
        "OK package={package} target={target} size={size_a} sha256={sha_a} repro={repro_status}"
    );
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Usage:\n\
         \x20 cargo xtask build-sbc [--target <triple|platform> | --all] [--version <ver>] [--repro-check] [--out-dir <dir>]\n\
         \x20 cargo xtask build-sbm [--target <triple>] [--repro-check] [--out-dir <dir>]\n\
         \x20 cargo xtask check-cross [--repro-check] [--targets <csv>]"
    );
}

fn run() -> Result<(), String> {
    let root = workspace_root()?;
    let mut args = env::args().skip(1);
    let Some(subcommand) = args.next() else {
        print_usage();
        return Err("missing subcommand".to_string());
    };

    let mut targets: Vec<String> = Vec::new();
    let mut build_all = false;
    let mut repro_check = false;
    let mut out_dir: Option<PathBuf> = None;
    let mut version_override: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--all" => build_all = true,
            "--repro-check" => repro_check = true,
            "--target" => {
                let value = args.next().ok_or_else(|| {
                    "--target requires a target triple or platform name".to_string()
                })?;
                targets.push(value);
            }
            "--targets" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--targets requires a comma-separated list".to_string())?;
                for item in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    targets.push(item.to_string());
                }
            }
            "--out-dir" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--out-dir requires a directory path".to_string())?;
                out_dir = Some(PathBuf::from(value));
            }
            "--version" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--version requires a version string".to_string())?;
                version_override = Some(value);
            }
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    match subcommand.as_str() {
        "build-sbc" => {
            if build_all || targets.is_empty() {
                targets = CLIENT_TARGETS
                    .iter()
                    .map(|(_, triple)| (*triple).to_string())
                    .collect();
            }
            for target in &targets {
                build_target(
                    &root,
                    "sbc",
                    target,
                    repro_check,
                    out_dir.as_deref(),
                    version_override.as_deref(),
                )?;
            }
            Ok(())
        }
        "build-sbm" => {
            if targets.is_empty() {
                targets.push(SERVER_DEFAULT_TARGET.to_string());
            }
            for target in &targets {
                build_target(
                    &root,
                    "sbm",
                    target,
                    repro_check,
                    out_dir.as_deref(),
                    version_override.as_deref(),
                )?;
            }
            Ok(())
        }
        "check-cross" => {
            if targets.is_empty() {
                targets = CLIENT_TARGETS
                    .iter()
                    .map(|(_, triple)| (*triple).to_string())
                    .collect();
            }
            for target in &targets {
                build_target(
                    &root,
                    "sbc",
                    target,
                    repro_check,
                    out_dir.as_deref(),
                    version_override.as_deref(),
                )?;
            }
            build_target(
                &root,
                "sbm",
                SERVER_DEFAULT_TARGET,
                repro_check,
                out_dir.as_deref(),
                None,
            )?;
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand: {other}"))
        }
    }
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

    fn synthetic_macho(random_uuid: [u8; 16], with_adhoc_sig: bool) -> Vec<u8> {
        let code_limit = 4096usize;
        let cs_len = if with_adhoc_sig { 12 + 8 + 44 + 32 } else { 0 };
        let mut buf = vec![0u8; code_limit + cs_len];
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        let ncmds: u32 = if with_adhoc_sig { 2 } else { 1 };
        buf[16..20].copy_from_slice(&ncmds.to_le_bytes());

        // LC_UUID at offset 32
        buf[32..36].copy_from_slice(&LC_UUID.to_le_bytes());
        buf[36..40].copy_from_slice(&24u32.to_le_bytes());
        buf[40..56].copy_from_slice(&random_uuid);

        if with_adhoc_sig {
            // LC_CODE_SIGNATURE at offset 56
            buf[56..60].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
            buf[60..64].copy_from_slice(&16u32.to_le_bytes());
            buf[64..68].copy_from_slice(&(code_limit as u32).to_le_bytes());
            buf[68..72].copy_from_slice(&(cs_len as u32).to_le_bytes());

            // SuperBlob at code_limit
            let cs = code_limit;
            buf[cs..cs + 4].copy_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
            buf[cs + 4..cs + 8].copy_from_slice(&(cs_len as u32).to_be_bytes());
            buf[cs + 8..cs + 12].copy_from_slice(&1u32.to_be_bytes());
            buf[cs + 12..cs + 16].copy_from_slice(&0u32.to_be_bytes());
            buf[cs + 16..cs + 20].copy_from_slice(&20u32.to_be_bytes());

            // CodeDirectory at cs + 20
            let cd = cs + 20;
            buf[cd..cd + 4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
            buf[cd + 4..cd + 8].copy_from_slice(&((44 + 32) as u32).to_be_bytes());
            buf[cd + 8..cd + 12].copy_from_slice(&0x0002_0400u32.to_be_bytes());
            buf[cd + 12..cd + 16].copy_from_slice(&CS_ADHOC_FLAG.to_be_bytes());
            buf[cd + 16..cd + 20].copy_from_slice(&44u32.to_be_bytes());
            buf[cd + 28..cd + 32].copy_from_slice(&1u32.to_be_bytes());
            buf[cd + 32..cd + 36].copy_from_slice(&(code_limit as u32).to_be_bytes());
            buf[cd + 36] = 32;
            buf[cd + 37] = CS_HASHTYPE_SHA256;
            buf[cd + 39] = 12; // 4096-byte pages
        }
        buf
    }

    #[test]
    fn normalizes_macho_uuid_and_refreshes_adhoc_page_hash() {
        let mut a = synthetic_macho([0x11; 16], true);
        let mut b = synthetic_macho([0x99; 16], true);
        normalize_macho_determinism(&mut a).expect("normalize a");
        normalize_macho_determinism(&mut b).expect("normalize b");
        assert_eq!(a, b);

        let expected_page0 = sbm_crypto::sha256_bytes(&a[0..4096]);
        let slot_off = 4096 + 20 + 44;
        assert_eq!(&a[slot_off..slot_off + 32], &expected_page0);
    }

    #[test]
    fn normalizes_macho_without_code_signature() {
        let mut a = synthetic_macho([0xaa; 16], false);
        let mut b = synthetic_macho([0xbb; 16], false);
        normalize_macho_determinism(&mut a).expect("normalize a");
        normalize_macho_determinism(&mut b).expect("normalize b");
        assert_eq!(a, b);
    }
}
