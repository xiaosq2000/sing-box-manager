use super::archive::validate_host_archive;
use super::manifest::{ManifestMember, build_client_manifest_json};
use super::{
    CLIENT_DIR_NAME, CLIENT_MANIFEST_NAME, CLIENT_SIGNATURE_NAME, EXECUTABLE_ARCHIVE_MODE,
    NATIVE_BUILD_HINT, PAYLOAD_DIR_NAME, PlatformSpec, REGULAR_ARCHIVE_MODE, RENDERED_CONFIG_MODE,
    ReleaseBuilderOptions, SERVER_DIR_NAME, SERVER_SBM_FILENAME, command_exists, set_unix_mode,
    sha256_file, write_file_with_mode,
};
use crate::config::ServerSettings;
use crate::store::NodeSecretSet;
use crate::sync::build_server_input_from_roster;
use chrono::Utc;
use sbm_config::{ServerRoster, default_rule_sets, synthesize_server};
use sbm_crypto::sign_manifest_b64;
use sbm_model::{ArtifactKind, ClientManifest, ManifestArtifact};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

/// Read workspace `[workspace.package].version` from `Cargo.toml` and append `+<sha>[.dirty]`.
pub fn compute_sbc_version(
    project_root: &Path,
    commit_sha: &str,
    dirty: bool,
) -> Result<String, String> {
    let cargo_path = project_root.join("Cargo.toml");
    let raw = fs::read_to_string(&cargo_path)
        .map_err(|err| format!("read {}: {err}", cargo_path.display()))?;
    let mut in_workspace_pkg = false;
    let mut base_version = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_workspace_pkg = trimmed == "[workspace.package]";
            continue;
        }
        if in_workspace_pkg && let Some(rest) = trimmed.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(after_eq) = rest.strip_prefix('=') {
                let val = after_eq.trim().trim_matches('"').trim_matches('\'');
                if !val.is_empty() {
                    base_version = Some(val.to_string());
                    break;
                }
            }
        }
    }
    let base = base_version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    let short: String = commit_sha.chars().take(12).collect();
    let meta = if dirty {
        format!("{short}.dirty")
    } else {
        short
    };
    Ok(format!("{base}+{meta}"))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_server_package(
    settings: &ServerSettings,
    staging_dir: &Path,
    store_root: &Path,
    linux_amd64_dir: &Path,
    linux_sing_box: &Path,
    sbm_binary: &Path,
    payload_digests: &mut BTreeSet<String>,
) -> Result<Vec<ManifestMember>, String> {
    let server_dir = staging_dir.join(SERVER_DIR_NAME);
    fs::create_dir_all(&server_dir)
        .map_err(|err| format!("create server staging dir {}: {err}", server_dir.display()))?;

    // Bundle the verified static Linux `sbm` binary via content-addressed payload storage.
    let sbm_digest = link_payload_into(store_root, &server_dir, sbm_binary, SERVER_SBM_FILENAME)?;
    payload_digests.insert(sbm_digest);

    // Symlink every regular file from the linux-amd64 upstream directory (`sing-box`, `libcronet.so`, etc.)
    // through content-addressed `releases/store/payload/<sha256>/<filename>`.
    let mut entries: Vec<PathBuf> = fs::read_dir(linux_amd64_dir)
        .map_err(|err| format!("read {}: {err}", linux_amd64_dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    entries.sort();
    for src in entries {
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("non-UTF-8 upstream file: {}", src.display()))?;
        let digest = link_payload_into(store_root, &server_dir, &src, name)?;
        payload_digests.insert(digest);
    }

    // Validate synthesized server topology against `sing-box check` in an ephemeral temp dir
    // using synthetic placeholder secrets; never write `server/config.json` into `releases/`.
    let input = build_server_input_from_roster(
        settings,
        &NodeSecretSet::synthetic_for_validation(),
        ServerRoster::default(),
    )?;
    let server_cfg =
        synthesize_server(&input).map_err(|err| format!("synthesize server config: {err}"))?;
    let cfg_value = server_cfg.to_value().map_err(|e| e.to_string())?;
    validate_server_config(linux_sing_box, &cfg_value)?;

    // Collect normalized server_members across `server/`.
    let mut members = Vec::new();
    collect_directory_members(&server_dir, &server_dir, staging_dir, &mut members)?;
    Ok(members)
}

/// Validate a rendered server config with `<sing-box> check -D <tmp> -c <tmp/config.json>`,
/// substituting an ephemeral self-signed TLS keypair via `sing-box generate tls-keypair` when
/// configured TLS paths do not exist on the build host. Never prints checker stdout/stderr.
pub fn validate_server_config(sing_box: &Path, config: &Value) -> Result<(), String> {
    let tmp_dir = std::env::temp_dir().join(format!(
        "sbm-check-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::create_dir_all(&tmp_dir)
        .map_err(|err| format!("create check temp dir {}: {err}", tmp_dir.display()))?;
    set_unix_mode(&tmp_dir, 0o700)?;

    struct DirGuard(PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = DirGuard(tmp_dir.clone());

    let mut candidate = config.clone();
    let needs_ephemeral_tls = candidate
        .get("inbounds")
        .and_then(Value::as_array)
        .is_some_and(|inbounds| {
            inbounds.iter().any(|inb| {
                let Some(tls) = inb.get("tls").and_then(Value::as_object) else {
                    return false;
                };
                if !tls.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
                    return false;
                }
                let cert_missing = tls
                    .get("certificate_path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| !Path::new(p).is_file());
                let key_missing = tls
                    .get("key_path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| !Path::new(p).is_file());
                cert_missing || key_missing
            })
        });

    if needs_ephemeral_tls {
        let (cert_path, key_path) = generate_ephemeral_tls(sing_box, &tmp_dir)?;
        if let Some(inbounds) = candidate.get_mut("inbounds").and_then(Value::as_array_mut) {
            for inb in inbounds {
                if let Some(tls) = inb.get_mut("tls").and_then(Value::as_object_mut)
                    && tls.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                {
                    tls.insert(
                        "certificate_path".to_string(),
                        Value::String(cert_path.to_string_lossy().to_string()),
                    );
                    tls.insert(
                        "key_path".to_string(),
                        Value::String(key_path.to_string_lossy().to_string()),
                    );
                }
            }
        }
    }

    let cfg_path = tmp_dir.join("config.json");
    let raw = serde_json::to_vec(&candidate).map_err(|e| e.to_string())?;
    write_file_with_mode(&cfg_path, &raw, RENDERED_CONFIG_MODE)?;

    // Discard stdout/stderr completely so server credentials can never leak on check failure.
    let status = Command::new(sing_box)
        .args(["check", "-D"])
        .arg(&tmp_dir)
        .arg("-c")
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| format!("run sing-box check: {err}"))?;
    if !status.success() {
        return Err("server/config.json failed sing-box check".to_string());
    }
    Ok(())
}

fn generate_ephemeral_tls(sing_box: &Path, dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    let out = Command::new(sing_box)
        .args(["generate", "tls-keypair", "config-check.invalid"])
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("run sing-box generate tls-keypair: {err}"))?;
    if !out.status.success() {
        return Err("sing-box generate tls-keypair failed".to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let key_end_marker = concat!("-----END ", "PRIVATE KEY-----");
    let key_end = text
        .find(key_end_marker)
        .ok_or_else(|| "tls-keypair output missing PRIVATE KEY block".to_string())?
        + key_end_marker.len();
    let cert_start = text
        .find("-----BEGIN CERTIFICATE-----")
        .ok_or_else(|| "tls-keypair output missing CERTIFICATE block".to_string())?;
    let key_pem = format!("{}\n", text[..key_end].trim());
    let cert_pem = format!("{}\n", text[cert_start..].trim());
    let key_path = dir.join("ephemeral.key");
    let cert_path = dir.join("ephemeral.crt");
    write_file_with_mode(&key_path, key_pem.as_bytes(), RENDERED_CONFIG_MODE)?;
    write_file_with_mode(&cert_path, cert_pem.as_bytes(), RENDERED_CONFIG_MODE)?;
    Ok((cert_path, key_path))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_client_downloads(
    settings: &ServerSettings,
    opts: &ReleaseBuilderOptions,
    staging_dir: &Path,
    store_root: &Path,
    download_paths: &BTreeMap<String, (PathBuf, String)>,
    rule_snapshot_paths: &[PathBuf],
    signing_key_b64: &str,
    sbc_ver: &str,
    prebuilt_sbc: Option<&BTreeMap<String, PathBuf>>,
    payload_digests: &mut BTreeSet<String>,
) -> Result<(Vec<ManifestMember>, String), String> {
    let client_dir = staging_dir.join(CLIENT_DIR_NAME);
    fs::create_dir_all(&client_dir)
        .map_err(|err| format!("create client dir {}: {err}", client_dir.display()))?;

    let rule_tags_by_leaf: BTreeMap<String, String> = default_rule_sets()
        .into_iter()
        .filter_map(|rs| {
            let leaf = Path::new(&rs.path).file_name()?.to_str()?.to_string();
            Some((leaf, rs.tag))
        })
        .collect();

    let mut members: Vec<ManifestMember> = Vec::new();
    let mut artifacts: Vec<ManifestArtifact> = Vec::new();

    let mut record_member = |path: &Path,
                             arcname: String,
                             mode: u32,
                             digest: Option<String>|
     -> Result<ManifestMember, String> {
        let size = fs::metadata(path)
            .map_err(|err| format!("stat {}: {err}", path.display()))?
            .len();
        let sha256 = match digest {
            Some(d) => d,
            None => sha256_file(path)?,
        };
        let src = path
            .strip_prefix(staging_dir)
            .map_err(|_| format!("{} is outside staging dir", path.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        let member = ManifestMember {
            arcname,
            mode,
            sha256,
            size,
            src,
        };
        members.push(member.clone());
        Ok(member)
    };

    for platform in &opts.platforms {
        let os = sbm_model::ClientOs::from_platform_tag(platform.name)
            .ok_or("unknown client platform")?;
        let path = os.host_archive_portal_path(platform.name);
        let sbc_out = client_dir.join(&path);
        if let Some(prebuilt_map) = prebuilt_sbc {
            let src = prebuilt_map
                .get(platform.name)
                .ok_or_else(|| format!("missing prebuilt sbc archive for {}", platform.name))?;
            if let Some(parent) = sbc_out.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("create {}: {err}", parent.display()))?;
            }
            fs::copy(src, &sbc_out).map_err(|err| {
                format!(
                    "copy prebuilt sbc {} -> {}: {err}",
                    src.display(),
                    sbc_out.display()
                )
            })?;
        } else {
            (opts.sbc_builder)(&opts.project_root, platform, sbc_ver, &sbc_out)?;
        }
        set_unix_mode(&sbc_out, REGULAR_ARCHIVE_MODE)?;
        let sbc_member = record_member(&sbc_out, path, REGULAR_ARCHIVE_MODE, None)?;
        artifacts.push(ManifestArtifact {
            kind: ArtifactKind::Sbc,
            platform: Some(platform.name.to_string()),
            tag: None,
            path: sbc_member.arcname,
            size: sbc_member.size,
            sha256: sbc_member.sha256,
        });

        let (archive_path, _) = download_paths
            .get(platform.name)
            .ok_or_else(|| format!("missing sing-box archive for {}", platform.name))?;
        let archive_name = archive_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid archive filename: {}", archive_path.display()))?;
        let sb_dir = client_dir.join("sing-box");
        let digest = link_payload_into(store_root, &sb_dir, archive_path, archive_name)?;
        payload_digests.insert(digest.clone());
        let sb_member = record_member(
            &sb_dir.join(archive_name),
            format!("sing-box/{archive_name}"),
            REGULAR_ARCHIVE_MODE,
            Some(digest),
        )?;
        artifacts.push(ManifestArtifact {
            kind: ArtifactKind::SingBox,
            platform: Some(platform.name.to_string()),
            tag: None,
            path: sb_member.arcname,
            size: sb_member.size,
            sha256: sb_member.sha256,
        });
    }

    for snapshot in rule_snapshot_paths {
        if snapshot.extension().and_then(|e| e.to_str()) != Some("srs") {
            continue;
        }
        let leaf = snapshot
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid rule snapshot name: {}", snapshot.display()))?;
        let rule_member = record_member(
            snapshot,
            format!("rules/{leaf}"),
            REGULAR_ARCHIVE_MODE,
            None,
        )?;
        artifacts.push(ManifestArtifact {
            kind: ArtifactKind::RuleSet,
            platform: None,
            tag: rule_tags_by_leaf.get(leaf).cloned(),
            path: rule_member.arcname,
            size: rule_member.size,
            sha256: rule_member.sha256,
        });
    }

    let manifest_bytes =
        build_client_manifest_json(&artifacts, sbc_ver, &settings.sing_box_version)?;
    let parsed_manifest: ClientManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("parse generated ClientManifest: {e}"))?;
    let sig_b64 = sign_manifest_b64(signing_key_b64, &manifest_bytes)?;
    let manifest_path = client_dir.join(CLIENT_MANIFEST_NAME);
    let sig_path = client_dir.join(CLIENT_SIGNATURE_NAME);
    write_file_with_mode(&manifest_path, &manifest_bytes, REGULAR_ARCHIVE_MODE)?;
    write_file_with_mode(
        &sig_path,
        format!("{sig_b64}\n").as_bytes(),
        REGULAR_ARCHIVE_MODE,
    )?;
    record_member(
        &manifest_path,
        CLIENT_MANIFEST_NAME.to_string(),
        REGULAR_ARCHIVE_MODE,
        None,
    )?;
    record_member(
        &sig_path,
        CLIENT_SIGNATURE_NAME.to_string(),
        REGULAR_ARCHIVE_MODE,
        None,
    )?;
    Ok((members, parsed_manifest.build_id))
}

struct XtaskDir(PathBuf);
impl Drop for XtaskDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_xtask(
    project_root: &Path,
    version: &str,
    output: &Path,
    platform: Option<&PlatformSpec>,
) -> Result<XtaskDir, String> {
    let name = platform.map_or("sbm", |p| p.name);
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("create {}: {err}", parent.display()))?;
    }
    let tmp_dir = std::env::temp_dir().join(format!(
        "sbm-xtask-{name}-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::create_dir_all(&tmp_dir)
        .map_err(|err| format!("create xtask temp dir {}: {err}", tmp_dir.display()))?;
    let dir = XtaskDir(tmp_dir);
    let use_pixi = command_exists("pixi") && !command_exists("cargo-zigbuild");
    let mut cmd = if use_pixi {
        let mut c = Command::new("pixi");
        c.args(["run", "-e", "rust-cross", "cargo"]);
        c
    } else {
        Command::new("cargo")
    };
    cmd.current_dir(project_root).arg("xtask");
    let (task, build) = if let Some(platform) = platform {
        cmd.args([
            "build-sbc",
            "--target",
            platform.target_triple,
            "--version",
            version,
            "--dist",
        ])
        .env_remove("SBC_E2E_TRUSTED_PUBLIC_KEY")
        .env_remove("SBC_E2E_CA_CERT_PATH");
        (
            format!("build-sbc for {}", platform.name),
            format!(
                "sbc build for {} ({})",
                platform.name, platform.target_triple
            ),
        )
    } else {
        cmd.args(["build-sbm", "--version", version, "--out-dir"]);
        ("build-sbm".to_string(), "sbm build".to_string())
    };
    let out = cmd
        .arg(&dir.0)
        .output()
        .map_err(|err| format!("spawn xtask {task}: {err}"))?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        let fallback = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "Rust {build} failed: {}",
            if detail.trim().is_empty() {
                fallback.trim()
            } else {
                detail.trim()
            }
        ));
    }
    Ok(dir)
}

/// Default production static Linux `sbm` builder invoking `cargo xtask build-sbm`.
pub fn default_build_sbm(project_root: &Path, version: &str, output: &Path) -> Result<(), String> {
    let dir = run_xtask(project_root, version, output, None)?;
    let built = dir
        .0
        .join("sbm")
        .join("x86_64-unknown-linux-musl")
        .join("sbm");
    fs::copy(&built, output).map_err(|err| {
        format!(
            "copy built sbm {} -> {}: {err}",
            built.display(),
            output.display()
        )
    })?;
    set_unix_mode(output, EXECUTABLE_ARCHIVE_MODE)?;
    Ok(())
}

/// Default production `sbc` cross-compiler invoking `cargo xtask build-sbc` (via `pixi run -e rust-cross`
/// when `pixi` is available and `cargo-zigbuild` is not already on `PATH`).
pub fn default_build_sbc(
    project_root: &Path,
    platform: &PlatformSpec,
    version: &str,
    output: &Path,
) -> Result<(), String> {
    if !platform.can_build_locally() {
        return Err(format!(
            "cannot build {} on {}: {NATIVE_BUILD_HINT}",
            platform.target_triple,
            std::env::consts::OS
        ));
    }
    let dir = run_xtask(project_root, version, output, Some(platform))?;
    let os =
        sbm_model::ClientOs::from_platform_tag(platform.name).ok_or("unknown client platform")?;
    let built = dir
        .0
        .join(format!("sbc-{}{}", platform.name, os.host_archive_ext()));
    validate_host_archive(&built, platform.is_zip)?;
    fs::copy(&built, output).map_err(|err| {
        format!(
            "copy built sbc {} -> {}: {err}",
            built.display(),
            output.display()
        )
    })?;
    set_unix_mode(output, REGULAR_ARCHIVE_MODE)?;
    Ok(())
}

/// Store `source` under `releases/store/payload/<sha256>/<filename>` and place a relative
/// symlink inside `dest_dir/<filename>`, returning the SHA-256 hex digest.
pub fn link_payload_into(
    store_root: &Path,
    dest_dir: &Path,
    source: &Path,
    filename: &str,
) -> Result<String, String> {
    let digest = sha256_file(source)?;
    let stored_dir = store_root.join(PAYLOAD_DIR_NAME).join(&digest);
    fs::create_dir_all(&stored_dir)
        .map_err(|err| format!("create payload store dir {}: {err}", stored_dir.display()))?;
    let stored = stored_dir.join(filename);
    let already_valid =
        stored.is_file() && sha256_file(&stored).is_ok_and(|existing| existing == digest);
    if !already_valid {
        let tmp = stored_dir.join(format!(".{filename}.{}.tmp", std::process::id()));
        fs::copy(source, &tmp).map_err(|err| {
            format!(
                "copy payload {} -> {}: {err}",
                source.display(),
                tmp.display()
            )
        })?;
        let mode = normalized_file_mode(source)?;
        set_unix_mode(&tmp, mode)?;
        fs::rename(&tmp, &stored)
            .map_err(|err| format!("commit payload {}: {err}", stored.display()))?;
    }
    fs::create_dir_all(dest_dir).map_err(|err| format!("create {}: {err}", dest_dir.display()))?;
    let link_path = dest_dir.join(filename);
    if fs::symlink_metadata(&link_path).is_ok() {
        let _ = fs::remove_file(&link_path);
    }
    let rel_target = relative_path(dest_dir, &stored)?;
    create_symlink(&rel_target, &link_path)?;
    Ok(digest)
}

fn relative_path(from_dir: &Path, to_file: &Path) -> Result<PathBuf, String> {
    let from = normalize_lexical(from_dir);
    let to = normalize_lexical(to_file);
    let from_parts: Vec<Component<'_>> = from.components().collect();
    let to_parts: Vec<Component<'_>> = to.components().collect();
    let common = from_parts
        .iter()
        .zip(to_parts.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut rel = PathBuf::new();
    for _ in common..from_parts.len() {
        rel.push("..");
    }
    for part in &to_parts[common..] {
        rel.push(part.as_os_str());
    }
    Ok(rel)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(unix)]
fn create_symlink(target: &Path, link: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(target, link).map_err(|err| {
        format!(
            "create symlink {} -> {}: {err}",
            link.display(),
            target.display()
        )
    })
}

#[cfg(not(unix))]
fn create_symlink(target: &Path, link: &Path) -> Result<(), String> {
    let resolved = link.parent().unwrap_or_else(|| Path::new(".")).join(target);
    fs::copy(&resolved, link).map_err(|err| {
        format!(
            "copy payload fallback {} -> {}: {err}",
            resolved.display(),
            link.display()
        )
    })?;
    Ok(())
}

fn collect_directory_members(
    base_dir: &Path,
    dir: &Path,
    staging_dir: &Path,
    out: &mut Vec<ManifestMember>,
) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| format!("read {}: {err}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        let meta = fs::metadata(&path).map_err(|err| format!("stat {}: {err}", path.display()))?;
        if meta.is_dir() {
            collect_directory_members(base_dir, &path, staging_dir, out)?;
        } else if meta.is_file() {
            let arcname = path
                .strip_prefix(base_dir)
                .map_err(|_| format!("{} outside {}", path.display(), base_dir.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            let src = path
                .strip_prefix(staging_dir)
                .map_err(|_| format!("{} outside {}", path.display(), staging_dir.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            let mode = normalized_file_mode(&path)?;
            let sha256 = sha256_file(&path)?;
            out.push(ManifestMember {
                arcname,
                mode,
                sha256,
                size: meta.len(),
                src,
            });
        }
    }
    Ok(())
}

fn normalized_file_mode(path: &Path) -> Result<u32, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|err| format!("stat {}: {err}", path.display()))?
            .permissions()
            .mode();
        Ok(if mode & 0o111 != 0 {
            EXECUTABLE_ARCHIVE_MODE
        } else {
            REGULAR_ARCHIVE_MODE
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(REGULAR_ARCHIVE_MODE)
    }
}
