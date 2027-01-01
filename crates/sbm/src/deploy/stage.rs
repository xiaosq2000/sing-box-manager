use std::fs;
use std::path::Path;

use chrono::Utc;

use super::DeploymentGenerationMeta;
use crate::config::{SERVICE_USER, ServerSettings};
use crate::release::{
    CLIENT_DIR_NAME, CLIENT_MANIFEST_NAME, CLIENT_SIGNATURE_NAME, MANIFEST_FILENAME,
    ManifestMember, PAYLOAD_DIR_NAME, RELEASE_DIR_PREFIX, RELEASE_ID_SHORT_LEN,
    RENDERED_CONFIG_MODE, ReleaseManifest, SERVER_DIR_NAME, SERVER_SBM_FILENAME, sha256_file,
    validate_release_dir_name, write_file_with_mode,
};
use crate::ssh::{SshSession, shell_quote};

/// Verify local `release_dir` integrity BEFORE touching SSH:
/// - `release_dir_name` matches `rel-<manifest.release_id[:12]>`
/// - `server/sbm` and `server/sing-box` are both present in `manifest.server_members`
/// - every `server_members` & `client_members` file exists, matches size & SHA-256,
///   and any symlink resolves strictly inside canonical `store/payload/`.
pub fn verify_local_release_artifacts(
    release_dir_name: &str,
    local_release_dir: &Path,
    local_store_dir: &Path,
) -> Result<ReleaseManifest, String> {
    validate_release_dir_name(release_dir_name)?;
    let local_manifest_path = local_release_dir.join(MANIFEST_FILENAME);
    let local_server_dir = local_release_dir.join(SERVER_DIR_NAME);
    let local_payload_dir = local_store_dir.join(PAYLOAD_DIR_NAME);
    if !local_release_dir.is_dir()
        || !local_manifest_path.is_file()
        || !local_server_dir.is_dir()
        || !local_payload_dir.is_dir()
    {
        return Err(format!(
            "local release {} is incomplete; pass `--from-release latest` or run `sbm release` first",
            local_release_dir.display()
        ));
    }

    let manifest = ReleaseManifest::load_and_verify(&local_manifest_path)?;
    let expected_dir_name = format!(
        "{RELEASE_DIR_PREFIX}{}",
        &manifest.release_id[..RELEASE_ID_SHORT_LEN]
    );
    if release_dir_name != expected_dir_name {
        return Err(format!(
            "release directory {release_dir_name:?} does not match manifest release_id ({expected_dir_name})"
        ));
    }

    for required in [SERVER_SBM_FILENAME, "sing-box"] {
        let Some(member) = manifest
            .server_members
            .iter()
            .find(|m| m.arcname == required)
        else {
            return Err(format!(
                "local release {release_dir_name} manifest is missing required server member {required:?}"
            ));
        };
        let expected_src = format!("{SERVER_DIR_NAME}/{required}");
        if !member.src.is_empty() && member.src != expected_src {
            return Err(format!(
                "server member {required:?} must reside at canonical path {expected_src:?} (got {:?})",
                member.src
            ));
        }
    }

    let canon_release = fs::canonicalize(local_release_dir)
        .map_err(|err| format!("canonicalize {}: {err}", local_release_dir.display()))?;
    let canon_payload = fs::canonicalize(&local_payload_dir)
        .map_err(|err| format!("canonicalize {}: {err}", local_payload_dir.display()))?;
    let declared_digests: std::collections::BTreeSet<&str> = manifest
        .payload_digests
        .iter()
        .map(String::as_str)
        .collect();

    let verify_member = |member: &ManifestMember, default_prefix: &str| -> Result<(), String> {
        let rel = if member.src.is_empty() {
            format!("{default_prefix}/{}", member.arcname)
        } else {
            member.src.clone()
        };
        if rel.starts_with('/') || rel.contains("..") || rel.contains('\\') {
            return Err(format!("unsafe member path in manifest: {rel:?}"));
        }
        let path = local_release_dir.join(&rel);
        let sym_meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("missing packaged file {}: {err}", path.display()))?;
        let canon = fs::canonicalize(&path)
            .map_err(|err| format!("resolve packaged file {}: {err}", path.display()))?;
        if sym_meta.file_type().is_symlink() {
            let link_target = fs::read_link(&path)
                .map_err(|err| format!("read symlink {}: {err}", path.display()))?;
            if link_target.is_absolute() {
                return Err(format!(
                    "packaged symlink {} must be relative (got absolute {})",
                    path.display(),
                    link_target.display()
                ));
            }
            if !canon.starts_with(&canon_payload) {
                return Err(format!(
                    "packaged symlink {} escapes payload store {}",
                    path.display(),
                    canon_payload.display()
                ));
            }
            let rel_in_payload = canon.strip_prefix(&canon_payload).map_err(|_| {
                format!(
                    "packaged symlink {} outside payload store {}",
                    path.display(),
                    canon_payload.display()
                )
            })?;
            let digest_dir = rel_in_payload
                .components()
                .next()
                .and_then(|c| c.as_os_str().to_str())
                .unwrap_or("");
            if !declared_digests.contains(digest_dir) {
                return Err(format!(
                    "packaged symlink {} references payload digest {digest_dir:?} omitted from manifest.payload_digests",
                    path.display()
                ));
            }
        } else if !canon.starts_with(&canon_release) {
            return Err(format!(
                "packaged file {} escapes release directory",
                path.display()
            ));
        }
        let meta = fs::metadata(&path)
            .map_err(|err| format!("stat packaged file {}: {err}", path.display()))?;
        if !meta.is_file() || meta.len() != member.size {
            return Err(format!(
                "packaged file {} size mismatch (expected {}, got {})",
                path.display(),
                member.size,
                meta.len()
            ));
        }
        let actual_sha = sha256_file(&path)?;
        if actual_sha != member.sha256 {
            return Err(format!(
                "packaged file {} sha256 mismatch (expected {}, got {actual_sha})",
                path.display(),
                member.sha256
            ));
        }
        Ok(())
    };

    for m in &manifest.server_members {
        verify_member(m, SERVER_DIR_NAME)?;
    }
    for m in &manifest.client_members {
        verify_member(m, CLIENT_DIR_NAME)?;
    }

    Ok(manifest)
}

/// Verify that a local release carries complete, Ed25519-signed Portal client downloads
/// (`client/manifest.json` + `client/manifest.json.sig`) trusted by `trusted_public_keys`,
/// and that every declared `ClientManifest` artifact exists in `manifest.client_members`
/// with matching size and SHA-256.
pub fn verify_local_portal_client_release(
    release_dir_name: &str,
    local_release_dir: &Path,
    manifest: &ReleaseManifest,
    trusted_public_keys: &[String],
) -> Result<(), String> {
    let client_members_by_arcname: std::collections::BTreeMap<&str, &ManifestMember> = manifest
        .client_members
        .iter()
        .map(|m| (m.arcname.as_str(), m))
        .collect();

    for required in [CLIENT_MANIFEST_NAME, CLIENT_SIGNATURE_NAME] {
        let Some(member) = client_members_by_arcname.get(required) else {
            return Err(format!(
                "local release {release_dir_name} is missing signed client member {CLIENT_DIR_NAME}/{required}; rebuild with an offline signing key via `sbm release`"
            ));
        };
        let expected_src = format!("{CLIENT_DIR_NAME}/{required}");
        if member.src != expected_src {
            return Err(format!(
                "client member {required:?} must reside at canonical path {expected_src:?} (got {:?})",
                member.src
            ));
        }
    }

    let manifest_path = local_release_dir
        .join(CLIENT_DIR_NAME)
        .join(CLIENT_MANIFEST_NAME);
    let sig_path = local_release_dir
        .join(CLIENT_DIR_NAME)
        .join(CLIENT_SIGNATURE_NAME);
    let manifest_bytes = fs::read(&manifest_path)
        .map_err(|err| format!("read {}: {err}", manifest_path.display()))?;
    let sig_text = fs::read_to_string(&sig_path)
        .map_err(|err| format!("read {}: {err}", sig_path.display()))?;

    let trusted_refs: Vec<&str> = trusted_public_keys.iter().map(String::as_str).collect();
    if !sbm_crypto::verify_manifest_b64(&trusted_refs, &manifest_bytes, &sig_text) {
        return Err(format!(
            "local release {release_dir_name} {CLIENT_DIR_NAME}/{CLIENT_MANIFEST_NAME} failed Ed25519 signature verification against TRUSTED_MANIFEST_PUBLIC_KEYS"
        ));
    }

    let client_manifest: sbm_model::ClientManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|err| {
            format!(
                "parse local release {release_dir_name} {CLIENT_DIR_NAME}/{CLIENT_MANIFEST_NAME}: {err}"
            )
        })?;
    if client_manifest.version != sbm_model::MANIFEST_VERSION {
        return Err(format!(
            "local release {release_dir_name} {CLIENT_DIR_NAME}/{CLIENT_MANIFEST_NAME} has unsupported version {} (expected {})",
            client_manifest.version,
            sbm_model::MANIFEST_VERSION
        ));
    }
    if let Some(expected_build_id) = manifest.client_build_id.as_deref()
        && expected_build_id != client_manifest.build_id
    {
        return Err(format!(
            "local release {release_dir_name} client_build_id ({expected_build_id}) does not match {CLIENT_DIR_NAME}/{CLIENT_MANIFEST_NAME} build_id ({})",
            client_manifest.build_id
        ));
    }
    if client_manifest.artifacts.is_empty() {
        return Err(format!(
            "local release {release_dir_name} {CLIENT_DIR_NAME}/{CLIENT_MANIFEST_NAME} declares no client artifacts"
        ));
    }
    for art in &client_manifest.artifacts {
        let Some(member) = client_members_by_arcname.get(art.path.as_str()) else {
            return Err(format!(
                "local release {release_dir_name} {CLIENT_DIR_NAME}/{CLIENT_MANIFEST_NAME} references artifact {:?} absent from release client_members",
                art.path
            ));
        };
        let expected_src = if art.path.starts_with("rules/") {
            art.path.clone()
        } else {
            format!("{CLIENT_DIR_NAME}/{}", art.path)
        };
        if member.src != expected_src {
            return Err(format!(
                "local release {release_dir_name} client artifact {:?} must reside at canonical path {expected_src:?} (got {:?})",
                art.path, member.src
            ));
        }
        if member.size != art.size || member.sha256 != art.sha256 {
            return Err(format!(
                "local release {release_dir_name} artifact {:?} metadata mismatch between {CLIENT_DIR_NAME}/{CLIENT_MANIFEST_NAME} and release manifest",
                art.path
            ));
        }
    }
    Ok(())
}

pub(super) fn remote_preflight(
    session: &SshSession,
    remote_root: &str,
    remote_releases_root: &str,
    remote_payload_dir: &str,
    remote_deployments_root: &str,
    dry_run: bool,
) -> Result<Option<String>, String> {
    let dir_probe = if dry_run {
        format!(
            "if [ -w {r} ] || ( [ ! -e {r} ] && [ -w \"$(dirname {r})\" ] ); then echo WRITABLE; else echo SUDO_RSYNC; fi",
            r = shell_quote(remote_root)
        )
    } else {
        format!(
            "sudo install -d -o root -g {u} -m 0750 {r}; if [ -w {r} ]; then echo WRITABLE; else echo SUDO_RSYNC; fi",
            u = shell_quote(SERVICE_USER),
            r = shell_quote(remote_root),
        )
    };
    let check_cmd = format!(
        "set -eu; \
         command -v rsync >/dev/null 2>&1 || {{ echo 'missing remote command: rsync' >&2; exit 1; }}; \
         command -v systemctl >/dev/null 2>&1 || {{ echo 'missing remote command: systemctl' >&2; exit 1; }}; \
         command -v sudo >/dev/null 2>&1 || {{ echo 'missing remote command: sudo' >&2; exit 1; }}; \
         sudo -n true >/dev/null 2>&1 || {{ echo 'passwordless sudo is required on remote host' >&2; exit 1; }}; \
         {dir_probe}"
    );
    let out = session.run_remote(&check_cmd, None)?;
    let rsync_path = match out.stdout.trim() {
        "WRITABLE" => None,
        "SUDO_RSYNC" => Some("sudo rsync".to_string()),
        "" => None,
        other => {
            return Err(format!(
                "unexpected remote preflight response on {}: {other:?}",
                session.hostname()
            ));
        }
    };

    let remote_inv_dir = format!("{remote_root}/config/inventory");
    let mkdir_cmd = format!(
        "sudo install -d -o root -g {u} -m 0750 {rel} {payload} {deps} {inv}",
        u = shell_quote(SERVICE_USER),
        rel = shell_quote(remote_releases_root),
        payload = shell_quote(remote_payload_dir),
        deps = shell_quote(remote_deployments_root),
        inv = shell_quote(&remote_inv_dir),
    );
    if dry_run {
        eprintln!("[dry-run] ssh {} {mkdir_cmd}", session.hostname());
    } else {
        session.run_remote(&mkdir_cmd, None)?;
    }
    Ok(rsync_path)
}

pub(crate) fn resolve_remote_db_path(settings: &ServerSettings, remote_root: &str) -> String {
    if settings.database_path.is_absolute() {
        settings.database_path.to_string_lossy().to_string()
    } else {
        format!(
            "{remote_root}/{}",
            settings
                .database_path
                .to_string_lossy()
                .trim_start_matches('/')
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sync_referenced_payloads_and_release_dir(
    session: &SshSession,
    local_store_dir: &Path,
    local_release_dir: &Path,
    payload_digests: &[String],
    server_only: bool,
    remote_payload_dir: &str,
    remote_release_dir: &str,
    dry_run: bool,
    rsync_path: Option<&str>,
) -> Result<(), String> {
    let host = session.hostname();
    let local_payload_dir = local_store_dir.join(PAYLOAD_DIR_NAME);
    if !payload_digests.is_empty() {
        let list_tmp = std::env::temp_dir().join(format!(
            "sbm-payload-list-{}-{}.txt",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let body = format!("{}\n", payload_digests.join("\n"));
        write_file_with_mode(&list_tmp, body.as_bytes(), RENDERED_CONFIG_MODE)?;
        let res = session.run_rsync(
            &[
                "-a".into(),
                "-r".into(),
                "-s".into(),
                "--partial".into(),
                "--partial-dir=.rsync-partial".into(),
                format!("--files-from={}", list_tmp.display()),
                format!("{}/", local_payload_dir.to_string_lossy()),
                format!("{host}:{remote_payload_dir}/"),
            ],
            dry_run,
            rsync_path,
        );
        let _ = fs::remove_file(&list_tmp);
        res?;
    }

    let mut filters: Vec<String> = if server_only {
        vec![
            "--include=/server/***".into(),
            "--include=/manifest.json".into(),
            "--exclude=*".into(),
        ]
    } else {
        vec![]
    };
    filters.extend([
        "-a".into(),
        "-z".into(),
        "-s".into(),
        "--delete".into(),
        "--delay-updates".into(),
        format!("{}/", local_release_dir.to_string_lossy()),
        format!("{host}:{remote_release_dir}/"),
    ]);
    session.run_rsync(&filters, dry_run, rsync_path)?;
    Ok(())
}

pub(super) fn lock_down_remote_root(
    session: &SshSession,
    settings: &ServerSettings,
    remote_root: &str,
    dry_run: bool,
) -> Result<(), String> {
    let db_path = resolve_remote_db_path(settings, remote_root);
    let in_tree_state_dir = match Path::new(&db_path).parent() {
        Some(p) => {
            let parent = p.to_string_lossy().trim_end_matches('/').to_string();
            let root_prefix = format!("{remote_root}/");
            if parent == remote_root {
                return Err(format!(
                    "database_path ({db_path}) must reside inside a dedicated state directory, never directly under {remote_root}"
                ));
            }
            if let Some(rel_parent) = parent.strip_prefix(&root_prefix) {
                let first_seg = rel_parent.split('/').next().unwrap_or("");
                if rel_parent.is_empty()
                    || rel_parent
                        .split('/')
                        .any(|s| s.is_empty() || s == "." || s == "..")
                    || matches!(first_seg, "config" | "releases" | "deployments")
                    || parent.chars().any(|c| matches!(c, '*' | '?' | '[' | ']'))
                {
                    return Err(format!(
                        "in-tree database_path ({db_path}) must reside inside a dedicated state directory under {remote_root}, never under config/releases/deployments or glob paths"
                    ));
                }
                Some(parent)
            } else {
                None
            }
        }
        None => None,
    };

    let u_q = shell_quote(SERVICE_USER);
    let root_q = shell_quote(remote_root);
    let cmd = if let Some(state_dir) = in_tree_state_dir {
        let p_q = shell_quote(&state_dir);
        format!(
            "set -eu; \
             sudo find {root_q} -path {p_q} -prune -o -exec chown -h root:{u_q} {{}} +; \
             sudo find {root_q} -path {p_q} -prune -o ! -type l -exec chmod u+rwX,g+rX,g-w,o-rwx {{}} +; \
             sudo install -d -o {u_q} -g {u_q} -m 0750 {p_q}; \
             sudo chown -Rh {u_q}:{u_q} {p_q}; \
             sudo find {p_q} -type d -exec chmod 0750 {{}} +; \
             sudo find {p_q} -type f -exec chmod 0600 {{}} +"
        )
    } else {
        format!(
            "set -eu; sudo chown -R root:{u_q} {root_q}; sudo chmod -R u+rwX,g+rX,g-w,o-rwx {root_q}"
        )
    };
    if dry_run {
        eprintln!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, None)?;
    }
    Ok(())
}

/// Exclusively reserve and stage an immutable deployment generation `deployments/dep-<seq>/`
/// (`runtime.yaml` + `meta.json`) BEFORE live cutover begins.
pub(super) fn stage_deployment_generation(
    session: &SshSession,
    remote_deployments_root: &str,
    derived_runtime_yaml: &str,
    meta: &DeploymentGenerationMeta,
    dry_run: bool,
) -> Result<(), String> {
    let gen_dir = format!("{remote_deployments_root}/{}", meta.generation_id);
    let gen_rt = format!("{gen_dir}/runtime.yaml");
    let gen_meta = format!("{gen_dir}/meta.json");

    let mut meta_json = serde_json::to_string_pretty(meta)
        .map_err(|err| format!("serialize deployment generation meta: {err}"))?;
    meta_json.push('\n');

    if dry_run {
        eprintln!(
            "[dry-run] stage generation {} -> {} on {}",
            meta.generation_id,
            meta.release_dir_name,
            session.hostname()
        );
        return Ok(());
    }

    // Exclusive `sudo mkdir {gen}` (NOT `install -d` or `mkdir -p`) guarantees two concurrent
    // deploys can NEVER overwrite an existing immutable generation directory!
    let write_rt_cmd = format!(
        "set -eu; \
         sudo install -d -o root -g {u} -m 0750 {deps}; \
         sudo mkdir {gen}; \
         sudo chown root:{u} {gen}; \
         sudo chmod 0750 {gen}; \
         sudo tee {rt}.tmp >/dev/null; \
         sudo chown root:{u} {rt}.tmp; \
         sudo chmod 0640 {rt}.tmp; \
         sudo mv -f {rt}.tmp {rt}",
        u = shell_quote(SERVICE_USER),
        deps = shell_quote(remote_deployments_root),
        gen = shell_quote(&gen_dir),
        rt = shell_quote(&gen_rt),
    );
    session.run_remote(&write_rt_cmd, Some(derived_runtime_yaml.as_bytes()))?;

    let write_meta_cmd = format!(
        "set -eu; \
         sudo tee {meta}.tmp >/dev/null; \
         sudo chown root:{u} {meta}.tmp; \
         sudo chmod 0640 {meta}.tmp; \
         sudo mv -f {meta}.tmp {meta}",
        meta = shell_quote(&gen_meta),
        u = shell_quote(SERVICE_USER),
    );
    session.run_remote(&write_meta_cmd, Some(meta_json.as_bytes()))?;
    Ok(())
}
