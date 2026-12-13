//! Pure-Rust atomic VPS deployment (`sbm deploy [host]`) with sequential immutable deployment
//! generations (`deployments/dep-<seq>/`), referenced-only content-addressed `store/payload/`
//! synchronization, pre-deploy SQLite hot backups, and automatic cutover rollback.
//!
//! Strict safety & ordering invariants:
//! 1. Local preflight: resolve target `rel-<id[:12]>` (`--release` or `releases/latest`), verify
//!    `manifest.json` (`ReleaseManifest::load_and_verify`), verify `server/sbm` & `server/sing-box`
//!    and every member's size/SHA-256 on disk, and constrain symlinks to `releases/store/payload/`.
//! 2. Optional `--bootstrap` provisioning (Ubuntu/Debian check, `sbm` user, initial `runtime.yaml`, UFW).
//! 3. Remote preflight (`rsync`, `systemctl`, `sudo`, plus `--rsync-path=sudo rsync` fallback for
//!    non-root sudo-capable SSH users — never executing unprivileged `cd <remote_root>` before `sudo`).
//! 4. Probe live state (`deployments/current`, highest `dep-<seq>`, `releases/current`, `sbm` binary,
//!    `runtime.yaml`) and take a WAL-safe pre-deploy SQLite hot backup as `sudo -u sbm`.
//! 5. Sync ONLY the `store/payload/<digest>` entries referenced by `manifest.payload_digests` plus
//!    `rel-<id[:12]>/`, and lock down `<remote_root>` (`root:sbm 0750`).
//! 6. Transactional live cutover (with automatic self-healing rollback on failure):
//!    - Back up `/usr/local/bin/sbm` -> `sbm.prev` and install verified `rel-<id[:12]>/server/sbm`.
//!    - Back up `runtime.yaml` -> `runtime.yaml.prev` and install zero-secret `runtime.yaml` (`0640`).
//!    - Install hardened systemd units (`sbm.service`, `sbm-sync.path`, `sbm-sync.service`).
//!    - Restart `sbm.service` and poll loopback `/health/` (`tls_ready: true` when HTTPS is enabled
//!      so ACME certificates exist on disk before `sing-box check`).
//!    - Apply dataplane via pure-Rust `sudo /usr/local/bin/sbm --config <cfg> _apply-node`.
//! 7. Commit immutable generation `deployments/dep-<seq>/` (`runtime.yaml` + `meta.json`) and
//!    atomically flip `releases/current`, `deployments/previous`, and `deployments/current`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::config::{HttpsMode, SERVICE_USER, ServerSettings};
use crate::provision::{
    DEFAULT_REMOTE_ROOT, ProvisionOptions, install_managed_units, loopback_url_host,
    provision_remote, validate_remote_root,
};
use crate::release::{
    MANIFEST_FILENAME, ManifestMember, PAYLOAD_DIR_NAME, RELEASE_DIR_PREFIX, RELEASE_ID_SHORT_LEN,
    RENDERED_CONFIG_MODE, ReleaseManifest, SERVER_DIR_NAME, SERVER_SBM_FILENAME, STORE_DIR_NAME,
    resolve_latest_release_dir_name, resolve_under_root, sha256_file, validate_release_dir_name,
    write_file_with_mode,
};
use crate::ssh::{SshSession, shell_quote};

pub const REMOTE_SBM_BINARY: &str = "/usr/local/bin/sbm";
pub const REMOTE_SBM_BINARY_PREV: &str = "/usr/local/bin/sbm.prev";
pub const DEPLOYMENTS_DIR_NAME: &str = "deployments";
pub const GENERATION_DIR_PREFIX: &str = "dep-";
pub const REMOTE_RUNTIME_PREV_NAME: &str = "runtime.yaml.prev";
pub const DB_BACKUPS_KEEP: usize = 5;

/// Format a sequential generation directory name (`dep-000001`).
pub fn format_generation_id(sequence: u64) -> String {
    format!("{GENERATION_DIR_PREFIX}{sequence:06}")
}

/// Parse a `dep-<digits>` generation directory name into its positive sequence number (`>= 1`).
pub fn parse_generation_sequence(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(GENERATION_DIR_PREFIX)?;
    if digits.is_empty() || digits.len() > 12 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = digits.parse::<u64>().ok()?;
    (seq >= 1).then_some(seq)
}

/// Validate a safe single-component generation directory name (`dep-<digits>`).
pub fn validate_generation_dir_name(name: &str) -> Result<u64, String> {
    parse_generation_sequence(name)
        .ok_or_else(|| format!("invalid deployment generation name: {name:?}"))
}

/// Normalize a user-supplied release identifier (`rel-<12hex>` or bare `<12hex>`).
pub fn normalize_release_dir_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let candidate = if trimmed.starts_with(RELEASE_DIR_PREFIX) {
        trimmed.to_string()
    } else {
        format!("{RELEASE_DIR_PREFIX}{trimmed}")
    };
    validate_release_dir_name(&candidate)?;
    Ok(candidate)
}

/// Immutable metadata stored inside `<remote_root>/deployments/dep-<seq>/meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentGenerationMeta {
    pub generation_id: String,
    pub sequence: u64,
    pub release_dir_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbm_version: Option<String>,
    pub upstream_version: String,
    pub deployed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_generation: Option<String>,
}

/// Options controlling [`deploy_remote`].
#[derive(Debug, Clone)]
pub struct DeployOptions {
    pub remote_root: String,
    /// Optional explicit local release (`rel-<12hex>` or `<12hex>`); defaults to `releases/latest`.
    pub release: Option<String>,
    pub bootstrap: bool,
    pub acme_staging: bool,
    pub dry_run: bool,
    pub project_root: PathBuf,
    pub dotenv: BTreeMap<String, String>,
}

impl DeployOptions {
    pub fn production(project_root: PathBuf, dotenv: BTreeMap<String, String>) -> Self {
        Self {
            remote_root: DEFAULT_REMOTE_ROOT.to_string(),
            release: None,
            bootstrap: false,
            acme_staging: false,
            dry_run: false,
            project_root,
            dotenv,
        }
    }
}

/// Summary returned by [`deploy_remote`].
#[derive(Debug, Clone, Serialize)]
pub struct DeployResult {
    pub hostname: String,
    pub remote_root: String,
    pub generation_id: String,
    pub release_dir_name: String,
    pub release_id: String,
    pub dry_run: bool,
}

/// Execute a full atomic VPS deployment over an active [`SshSession`].
pub fn deploy_remote(
    session: &SshSession,
    settings: &ServerSettings,
    opts: &DeployOptions,
) -> Result<DeployResult, String> {
    let remote_root = validate_remote_root(&opts.remote_root)?;
    if settings.portal.health_port < 1024 {
        return Err(format!(
            "portal.health_port must be 1024..=65535 for deployment (got {})",
            settings.portal.health_port
        ));
    }

    // 1. Resolve & cryptographically verify local release artifacts before opening SSH commands.
    let releases_root = resolve_under_root(&opts.project_root, &settings.releases_root);
    let release_dir_name = match opts.release.as_deref() {
        Some(explicit) => normalize_release_dir_arg(explicit)?,
        None => resolve_latest_release_dir_name(&releases_root)?.ok_or_else(|| {
            format!(
                "no local release found at {}/latest; pass `--from-release latest` or run `sbm release` first",
                releases_root.display()
            )
        })?,
    };
    let local_release_dir = releases_root.join(&release_dir_name);
    let local_store_dir = releases_root.join(STORE_DIR_NAME);
    let manifest =
        verify_local_release_artifacts(&release_dir_name, &local_release_dir, &local_store_dir)?;

    let mut effective_settings = settings.clone();
    if opts.acme_staging {
        effective_settings.portal.https.staging = true;
    }
    let settings = &effective_settings;

    let remote_releases_rel = relative_or_default(&settings.releases_root, "releases");
    let remote_releases_root = format!("{remote_root}/{remote_releases_rel}");
    let remote_store_dir = format!("{remote_releases_root}/{STORE_DIR_NAME}");
    let remote_payload_dir = format!("{remote_store_dir}/{PAYLOAD_DIR_NAME}");
    let remote_release_dir = format!("{remote_releases_root}/{release_dir_name}");
    let remote_deployments_root = format!("{remote_root}/{DEPLOYMENTS_DIR_NAME}");

    // 2. Probe live VPS state BEFORE optional `--bootstrap` provisioning so a failed first-ever
    //    bootstrap deploy never misclassifies `provision_remote`'s newly created `runtime.yaml`
    //    as an existing healthy deployment.
    let live_before = if opts.dry_run {
        probe_remote_live_state(
            session,
            &remote_root,
            &remote_releases_root,
            &remote_deployments_root,
        )
        .unwrap_or_default()
    } else {
        probe_remote_live_state(
            session,
            &remote_root,
            &remote_releases_root,
            &remote_deployments_root,
        )?
    };
    let next_seq = live_before.max_generation_seq.saturating_add(1);
    let generation_id = format_generation_id(next_seq);

    // 3. Optional bootstrap provisioning.
    if opts.bootstrap {
        provision_remote(
            session,
            settings,
            &ProvisionOptions {
                remote_root: remote_root.clone(),
                acme_staging: opts.acme_staging,
                dry_run: opts.dry_run,
            },
        )?;
    }

    // 4. Remote preflight (detects whether `--rsync-path=sudo rsync` is needed) & pre-deploy SQLite backup.
    let rsync_path = remote_preflight(
        session,
        &remote_root,
        &remote_releases_root,
        &remote_payload_dir,
        &remote_deployments_root,
        opts.dry_run,
    )?;

    if !opts.dry_run && live_before.has_sbm {
        let effective_live_settings = live_before.previous_settings.as_ref().unwrap_or(settings);
        let db_path = resolve_remote_db_path(effective_live_settings, &remote_root);
        backup_remote_db_if_present(session, &remote_root, &db_path, &generation_id)?;
    }

    // 5. Sync ONLY referenced `store/payload/<digest>` directories + `rel-<id[:12]>/`,
    //    lock down `<remote_root>`, and stage immutable `deployments/dep-<seq>/{runtime.yaml, meta.json}`
    //    exclusively (`mkdir`, never overwriting an existing generation!) BEFORE live cutover.
    sync_referenced_payloads_and_release_dir(
        session,
        &local_store_dir,
        &local_release_dir,
        &manifest.payload_digests,
        &remote_payload_dir,
        &remote_release_dir,
        opts.dry_run,
        rsync_path.as_deref(),
    )?;
    lock_down_remote_root(session, settings, &remote_root, opts.dry_run)?;

    let derived_runtime_yaml = settings.to_remote_runtime_yaml_for_root(&remote_root)?;
    let gen_meta = DeploymentGenerationMeta {
        generation_id: generation_id.clone(),
        sequence: next_seq,
        release_dir_name: release_dir_name.clone(),
        sbm_version: manifest.sbm_version.clone(),
        upstream_version: manifest.upstream_version.clone(),
        deployed_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        previous_generation: live_before.current_generation.clone(),
    };
    stage_deployment_generation(
        session,
        &remote_deployments_root,
        &derived_runtime_yaml,
        &gen_meta,
        opts.dry_run,
    )?;

    // 6. Transactional live cutover + symlink publication with automatic self-healing rollback on failure.
    let mut mutated = CutoverMutations::default();
    let cutover_res = run_live_cutover(
        session,
        settings,
        &derived_runtime_yaml,
        &remote_root,
        &remote_releases_root,
        &remote_deployments_root,
        &remote_release_dir,
        &gen_meta,
        opts.dry_run,
        rsync_path.as_deref(),
        &mut mutated,
    );
    if let Err(deploy_err) = cutover_res {
        if !opts.dry_run {
            let staged_gen_dir = format!("{remote_deployments_root}/{generation_id}");
            let _ = session.run_remote(
                &format!("sudo rm -rf {}", shell_quote(&staged_gen_dir)),
                None,
            );
        }
        if !opts.dry_run && live_before.has_previous_live_state() && mutated.any() {
            match auto_rollback_live_cutover(
                session,
                settings,
                &remote_root,
                &remote_releases_root,
                &remote_deployments_root,
                &live_before,
                &mutated,
            ) {
                Ok(target_note) => {
                    return Err(format!(
                        "{deploy_err}; automatically rolled back live services ({target_note})"
                    ));
                }
                Err(rb_err) => {
                    return Err(format!(
                        "{deploy_err}; automatic rollback ALSO failed: {rb_err}"
                    ));
                }
            }
        }
        return Err(deploy_err);
    }

    Ok(DeployResult {
        hostname: session.hostname().to_string(),
        remote_root,
        generation_id,
        release_dir_name,
        release_id: manifest.release_id,
        dry_run: opts.dry_run,
    })
}

fn relative_or_default(path: &Path, fallback: &str) -> String {
    if path.is_relative() {
        let s = path.to_string_lossy().trim_matches('/').to_string();
        if !s.is_empty() && !s.contains("..") {
            return s;
        }
    }
    fallback.to_string()
}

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
        verify_member(m, "client")?;
    }

    Ok(manifest)
}

fn remote_preflight(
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

#[derive(Debug, Default, Clone)]
pub(crate) struct RemoteLiveState {
    pub current_release: Option<String>,
    pub current_generation: Option<String>,
    pub max_generation_seq: u64,
    pub has_sbm: bool,
    pub has_runtime: bool,
    pub previous_settings: Option<ServerSettings>,
}

impl RemoteLiveState {
    pub fn has_previous_live_state(&self) -> bool {
        self.has_sbm
            || self.has_runtime
            || self.current_release.is_some()
            || self.current_generation.is_some()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct CutoverMutations {
    pub sbm_binary: bool,
    pub runtime_yaml: bool,
    pub sing_box: bool,
    pub units: bool,
    pub symlinks: bool,
}

impl CutoverMutations {
    pub fn any(&self) -> bool {
        self.sbm_binary || self.runtime_yaml || self.sing_box || self.units || self.symlinks
    }
}

fn probe_remote_live_state(
    session: &SshSession,
    remote_root: &str,
    remote_releases_root: &str,
    remote_deployments_root: &str,
) -> Result<RemoteLiveState, String> {
    let cur_rel_link = format!("{remote_releases_root}/current");
    let cur_gen_link = format!("{remote_deployments_root}/current");
    let runtime_cfg = format!("{remote_root}/config/inventory/runtime.yaml");
    let inner_script = format!(
        "set -eu; \
         cur_rel=''; \
         if test -L {cur_rel}; then cur_rel=$(basename \"$(readlink {cur_rel})\"); fi; \
         cur_gen=''; \
         if test -L {cur_gen}; then cur_gen=$(basename \"$(readlink {cur_gen})\"); fi; \
         max_seq=0; \
         if test -d {deps}; then \
           for g in {deps}/dep-*; do \
             if ! test -d \"$g\" || test -L \"$g\"; then continue; fi; \
             gname=$(basename \"$g\"); \
             digits=${{gname#dep-}}; \
             case \"$digits\" in \
               ''|*[!0-9]*) ;; \
               *) \
                 val=$(printf '%s' \"$digits\" | sed 's/^0*//'); \
                 if [ -z \"$val\" ]; then val=0; fi; \
                 if [ \"$val\" -gt \"$max_seq\" ]; then max_seq=$val; fi ;; \
             esac; \
           done; \
         fi; \
         has_sbm=0; if test -f {bin}; then has_sbm=1; fi; \
         has_rt=0; if test -f {rt}; then has_rt=1; fi; \
         printf 'CURRENT_REL=%s\\nCURRENT_GEN=%s\\nMAX_SEQ=%s\\nHAS_SBM=%s\\nHAS_RUNTIME=%s\\n' \
           \"$cur_rel\" \"$cur_gen\" \"$max_seq\" \"$has_sbm\" \"$has_rt\"; \
         if [ \"$has_rt\" = 1 ]; then printf '%s\\n' '---RUNTIME---'; cat {rt}; fi",
        cur_rel = shell_quote(&cur_rel_link),
        cur_gen = shell_quote(&cur_gen_link),
        deps = shell_quote(remote_deployments_root),
        bin = shell_quote(REMOTE_SBM_BINARY),
        rt = shell_quote(&runtime_cfg),
    );
    let cmd = format!("sudo sh -eu -c {}", shell_quote(&inner_script));
    let out = session.run_remote(&cmd, None)?;
    let (header_part, runtime_part) = match out.stdout.split_once("---RUNTIME---\n") {
        Some((h, r)) => (h, Some(r)),
        None => (out.stdout.as_str(), None),
    };
    let mut state = RemoteLiveState::default();
    for line in header_part.lines() {
        if let Some(val) = line.strip_prefix("CURRENT_REL=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() && validate_release_dir_name(trimmed).is_ok() {
                state.current_release = Some(trimmed.to_string());
            }
        } else if let Some(val) = line.strip_prefix("CURRENT_GEN=") {
            let trimmed = val.trim();
            if let Ok(seq) = validate_generation_dir_name(trimmed) {
                state.current_generation = Some(trimmed.to_string());
                state.max_generation_seq = state.max_generation_seq.max(seq);
            }
        } else if let Some(val) = line.strip_prefix("MAX_SEQ=") {
            if let Ok(seq) = val.trim().parse::<u64>() {
                state.max_generation_seq = state.max_generation_seq.max(seq);
            }
        } else if let Some(val) = line.strip_prefix("HAS_SBM=") {
            state.has_sbm = val.trim() == "1";
        } else if let Some(val) = line.strip_prefix("HAS_RUNTIME=") {
            state.has_runtime = val.trim() == "1";
        }
    }
    if let Some(yaml) = runtime_part
        && !yaml.trim().is_empty()
        && let Ok(parsed) = ServerSettings::load_from_yaml_str(yaml, "remote:runtime.yaml", None)
    {
        state.previous_settings = Some(parsed);
    }
    Ok(state)
}

/// Take a WAL-safe SQLite hot backup strictly as `sudo -u sbm` into `<db_parent>/backups/`,
/// retaining the newest [`DB_BACKUPS_KEEP`] pre-deploy backups.
///
/// Never runs `cd <remote_root>` before `sudo` (so non-root `sudo` SSH users outside the `sbm`
/// group never hit `Permission denied` on `0750 root:sbm` `<remote_root>`).
pub(crate) fn backup_remote_db_if_present(
    session: &SshSession,
    remote_root: &str,
    db_path: &str,
    label: &str,
) -> Result<(), String> {
    let runtime_cfg = format!("{remote_root}/config/inventory/runtime.yaml");
    let db_parent = Path::new(db_path)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/var/lib/sing-box-manager".to_string());
    let backup_dir = format!("{}/backups", db_parent.trim_end_matches('/'));
    let safe_label: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let backup_path = format!("{backup_dir}/sbm-pre-{safe_label}-{ts}.db");
    let inner_as_sbm = format!(
        "cd {root} && exec {bin} --config {cfg} _backup-db --output {out} --keep {keep}",
        root = shell_quote(remote_root),
        bin = shell_quote(REMOTE_SBM_BINARY),
        cfg = shell_quote(&runtime_cfg),
        out = shell_quote(&backup_path),
        keep = DB_BACKUPS_KEEP,
    );
    let cmd = format!(
        "set -eu; \
         if sudo test -f {db} && sudo test -x {bin} && sudo test -f {cfg}; then \
           sudo -u {u} sh -eu -c {inner}; \
         fi",
        db = shell_quote(db_path),
        bin = shell_quote(REMOTE_SBM_BINARY),
        cfg = shell_quote(&runtime_cfg),
        u = shell_quote(SERVICE_USER),
        inner = shell_quote(&inner_as_sbm),
    );
    session.run_remote(&cmd, None)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sync_referenced_payloads_and_release_dir(
    session: &SshSession,
    local_store_dir: &Path,
    local_release_dir: &Path,
    payload_digests: &[String],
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

    session.run_rsync(
        &[
            "-a".into(),
            "-z".into(),
            "-s".into(),
            "--delete".into(),
            "--delay-updates".into(),
            format!("{}/", local_release_dir.to_string_lossy()),
            format!("{host}:{remote_release_dir}/"),
        ],
        dry_run,
        rsync_path,
    )?;
    Ok(())
}

fn lock_down_remote_root(
    session: &SshSession,
    settings: &ServerSettings,
    remote_root: &str,
    dry_run: bool,
) -> Result<(), String> {
    let db_path = resolve_remote_db_path(settings, remote_root);
    let in_tree_db_fix = match Path::new(&db_path).parent() {
        Some(p) => {
            let parent = p.to_string_lossy().trim_end_matches('/').to_string();
            if parent == remote_root {
                return Err(format!(
                    "database_path ({db_path}) must reside inside a dedicated state directory, never directly under {remote_root}"
                ));
            }
            if parent.starts_with(&format!("{remote_root}/")) {
                let p_q = shell_quote(&parent);
                let u_q = shell_quote(SERVICE_USER);
                format!(
                    "; sudo install -d -o {u_q} -g {u_q} -m 0750 {p_q}; sudo chown -R {u_q}:{u_q} {p_q}; sudo chmod 0750 {p_q}"
                )
            } else {
                String::new()
            }
        }
        None => String::new(),
    };

    let cmd = format!(
        "set -eu; sudo chown -R root:{u} {root}; sudo chmod -R u+rwX,g+rX,g-w,o-rwx {root}{in_tree_db_fix}",
        u = shell_quote(SERVICE_USER),
        root = shell_quote(remote_root),
    );
    if dry_run {
        eprintln!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, None)?;
    }
    Ok(())
}

fn install_sbm_binary_for_cutover(
    session: &SshSession,
    remote_release_dir: &str,
    dry_run: bool,
) -> Result<(), String> {
    let bundled = format!("{remote_release_dir}/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}");
    let staged_new = format!("{REMOTE_SBM_BINARY}.new");
    let cmd = format!(
        "set -eu; \
         if sudo test -f {bin}; then sudo cp -p {bin} {prev}; fi; \
         sudo install -o root -g root -m 0755 {src} {new_bin}; \
         sudo mv -f {new_bin} {bin}",
        bin = shell_quote(REMOTE_SBM_BINARY),
        prev = shell_quote(REMOTE_SBM_BINARY_PREV),
        src = shell_quote(&bundled),
        new_bin = shell_quote(&staged_new),
    );
    if dry_run {
        eprintln!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, None)?;
    }
    Ok(())
}

fn sync_remote_runtime_config(
    session: &SshSession,
    derived_yaml: &str,
    remote_root: &str,
    dry_run: bool,
    rsync_path: Option<&str>,
) -> Result<(), String> {
    let remote_inv_dir = format!("{remote_root}/config/inventory");
    let remote_target = format!("{remote_inv_dir}/runtime.yaml");
    let remote_prev = format!("{remote_inv_dir}/{REMOTE_RUNTIME_PREV_NAME}");
    let remote_staged = format!(
        "{remote_inv_dir}/.runtime.yaml.{}.deploy.tmp",
        std::process::id()
    );

    if dry_run {
        eprintln!("[dry-run] sync derived zero-secret runtime.yaml to {remote_target}");
        return Ok(());
    }

    let local_tmp = std::env::temp_dir().join(format!(
        "sbm-runtime-{}-{}.yaml",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    write_file_with_mode(&local_tmp, derived_yaml.as_bytes(), RENDERED_CONFIG_MODE)?;

    session.run_remote(
        &format!(
            "sudo install -d -o root -g {u} -m 0750 {dir}",
            u = shell_quote(SERVICE_USER),
            dir = shell_quote(&remote_inv_dir),
        ),
        None,
    )?;

    let rsync_res = session.run_rsync(
        &[
            "-a".into(),
            "-z".into(),
            "-s".into(),
            local_tmp.to_string_lossy().into_owned(),
            format!("{}:{remote_staged}", session.hostname()),
        ],
        false,
        rsync_path,
    );
    let _ = fs::remove_file(&local_tmp);
    rsync_res?;

    let install_cmd = format!(
        "set -eu; \
         if sudo test -f {dst}; then sudo install -o root -g {u} -m 0640 {dst} {prev}; fi; \
         sudo chown root:{u} {src}; \
         sudo chmod 0640 {src}; \
         sudo mv -f {src} {dst}",
        u = shell_quote(SERVICE_USER),
        prev = shell_quote(&remote_prev),
        src = shell_quote(&remote_staged),
        dst = shell_quote(&remote_target),
    );
    session.run_remote(&install_cmd, None)?;
    Ok(())
}

/// Build the pure-Rust remote command that applies `sing-box` binary, unit, sysctl, and config.
pub fn build_node_apply_command(remote_root: &str, remote_release_dir: &str) -> String {
    let server_dir = format!("{remote_release_dir}/{SERVER_DIR_NAME}");
    let runtime_cfg = format!("{remote_root}/config/inventory/runtime.yaml");
    format!(
        "sudo {sbm} --config {cfg} _apply-node --package-dir {srv}",
        sbm = shell_quote(REMOTE_SBM_BINARY),
        cfg = shell_quote(&runtime_cfg),
        srv = shell_quote(&server_dir),
    )
}

pub(crate) fn apply_and_verify_sing_box(
    session: &SshSession,
    remote_root: &str,
    remote_release_dir: &str,
    dry_run: bool,
) -> Result<(), String> {
    let cmd = build_node_apply_command(remote_root, remote_release_dir);
    if dry_run {
        eprintln!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, None)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_live_cutover(
    session: &SshSession,
    settings: &ServerSettings,
    derived_runtime_yaml: &str,
    remote_root: &str,
    remote_releases_root: &str,
    remote_deployments_root: &str,
    remote_release_dir: &str,
    gen_meta: &DeploymentGenerationMeta,
    dry_run: bool,
    rsync_path: Option<&str>,
    mutated: &mut CutoverMutations,
) -> Result<(), String> {
    mutated.sbm_binary = true;
    install_sbm_binary_for_cutover(session, remote_release_dir, dry_run)?;

    mutated.runtime_yaml = true;
    sync_remote_runtime_config(
        session,
        derived_runtime_yaml,
        remote_root,
        dry_run,
        rsync_path,
    )?;

    // Start & verify `sbm.service` (including TLS readiness) BEFORE `sing-box` so cold-boot ACME
    // issues `/var/lib/sing-box-manager/tls/<host>/{fullchain,privkey}.pem` before `sing-box check`.
    mutated.units = true;
    install_managed_units(session, settings, remote_root, dry_run)?;

    restart_and_verify_sbm(session, settings, dry_run)?;

    mutated.sing_box = true;
    apply_and_verify_sing_box(session, remote_root, remote_release_dir, dry_run)?;

    mutated.symlinks = true;
    if dry_run {
        eprintln!(
            "[dry-run] publish generation {} -> {} on {}",
            gen_meta.generation_id,
            gen_meta.release_dir_name,
            session.hostname()
        );
    } else {
        flip_active_generation_symlinks(
            session,
            remote_releases_root,
            remote_deployments_root,
            &gen_meta.generation_id,
            &gen_meta.release_dir_name,
            gen_meta.previous_generation.as_deref(),
        )?;
    }

    Ok(())
}

pub(crate) fn restart_and_verify_sbm(
    session: &SshSession,
    settings: &ServerSettings,
    dry_run: bool,
) -> Result<(), String> {
    let url_host = loopback_url_host(&settings.portal.health_host);
    let port = settings.portal.health_port;
    let health_url = format!("http://{url_host}:{port}/health/");
    let require_tls_ready = settings.portal.https.mode != HttpsMode::Off;
    let cmd = if require_tls_ready {
        format!(
            "set -eu; \
             sudo systemctl restart sbm.service; \
             for _ in $(seq 1 240); do \
               body=$(curl -fsS -g --max-time 2 {url} 2>/dev/null || true); \
               if printf '%s' \"$body\" | grep -q '\"status\":\"ok\"' && printf '%s' \"$body\" | grep -q '\"tls_ready\":true'; then exit 0; fi; \
               sleep 0.5; \
             done; \
             sudo systemctl status sbm.service --no-pager >&2 || true; \
             exit 1",
            url = shell_quote(&health_url),
        )
    } else {
        format!(
            "set -eu; \
             sudo systemctl restart sbm.service; \
             for _ in $(seq 1 20); do \
               if curl -fsS -g --max-time 2 {url} >/dev/null 2>&1; then exit 0; fi; \
               sleep 0.5; \
             done; \
             sudo systemctl status sbm.service --no-pager >&2 || true; \
             exit 1",
            url = shell_quote(&health_url),
        )
    };
    if dry_run {
        eprintln!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, None)?;
    }
    Ok(())
}

pub(crate) fn auto_rollback_live_cutover(
    session: &SshSession,
    fallback_settings: &ServerSettings,
    remote_root: &str,
    remote_releases_root: &str,
    remote_deployments_root: &str,
    live_before: &RemoteLiveState,
    mutated: &CutoverMutations,
) -> Result<String, String> {
    let mut notes = Vec::new();
    let runtime_target = format!("{remote_root}/config/inventory/runtime.yaml");
    let runtime_prev = format!("{remote_root}/config/inventory/{REMOTE_RUNTIME_PREV_NAME}");

    if mutated.sbm_binary && live_before.has_sbm {
        let cmd = format!(
            "set -eu; \
             if sudo test -f {prev}; then \
               sudo install -o root -g root -m 0755 {prev} {bin}.rb; \
               sudo mv -f {bin}.rb {bin}; \
             fi",
            prev = shell_quote(REMOTE_SBM_BINARY_PREV),
            bin = shell_quote(REMOTE_SBM_BINARY),
        );
        session.run_remote(&cmd, None)?;
        notes.push("restored sbm binary");
    }

    if mutated.runtime_yaml && live_before.has_runtime {
        let cmd = format!(
            "set -eu; \
             if sudo test -f {prev}; then \
               sudo install -o root -g {u} -m 0640 {prev} {dst}.rb; \
               sudo mv -f {dst}.rb {dst}; \
             fi",
            u = shell_quote(SERVICE_USER),
            prev = shell_quote(&runtime_prev),
            dst = shell_quote(&runtime_target),
        );
        session.run_remote(&cmd, None)?;
        notes.push("restored runtime.yaml");
    }

    let restore_settings = live_before
        .previous_settings
        .as_ref()
        .unwrap_or(fallback_settings);

    if (mutated.units || mutated.sbm_binary || mutated.runtime_yaml) && live_before.has_sbm {
        install_managed_units(session, restore_settings, remote_root, false)?;
        restart_and_verify_sbm(session, restore_settings, false)?;
        notes.push("restarted healthy sbm.service");
    }

    if mutated.sing_box
        && let Some(ref prev_rel) = live_before.current_release
    {
        let prev_rel_dir = format!("{remote_releases_root}/{prev_rel}");
        apply_and_verify_sing_box(session, remote_root, &prev_rel_dir, false)?;
        notes.push("restored sing-box.service");
    }

    if mutated.symlinks
        && let (Some(prev_gen), Some(prev_rel)) = (
            live_before.current_generation.as_deref(),
            live_before.current_release.as_deref(),
        )
    {
        flip_active_generation_symlinks(
            session,
            remote_releases_root,
            remote_deployments_root,
            prev_gen,
            prev_rel,
            None,
        )?;
        notes.push("restored generation symlinks");
    }

    if let Some(ref prev_gen) = live_before.current_generation {
        Ok(format!("{prev_gen}: {}", notes.join(", ")))
    } else if let Some(ref prev_rel) = live_before.current_release {
        Ok(format!("{prev_rel}: {}", notes.join(", ")))
    } else {
        Ok(notes.join(", "))
    }
}

/// Exclusively reserve and stage an immutable deployment generation `deployments/dep-<seq>/`
/// (`runtime.yaml` + `meta.json`) BEFORE live cutover begins.
fn stage_deployment_generation(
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

/// Atomically flip `releases/current`, `deployments/previous`, and `deployments/current` during rollback.
pub(crate) fn flip_active_generation_symlinks(
    session: &SshSession,
    remote_releases_root: &str,
    remote_deployments_root: &str,
    target_generation: &str,
    target_release_dir_name: &str,
    previous_generation: Option<&str>,
) -> Result<(), String> {
    let rel_current = format!("{remote_releases_root}/current");
    let dep_current = format!("{remote_deployments_root}/current");
    let dep_previous = format!("{remote_deployments_root}/previous");
    let prev_flip = match previous_generation {
        Some(prev) if prev != target_generation => format!(
            "sudo ln -sfn {t} {l}; ",
            t = shell_quote(prev),
            l = shell_quote(&dep_previous),
        ),
        _ => String::new(),
    };
    let cmd = format!(
        "set -eu; \
         sudo ln -sfn {rel_name} {rel_cur}; \
         {prev_flip}\
         sudo ln -sfn {gen_id} {dep_cur}",
        rel_name = shell_quote(target_release_dir_name),
        rel_cur = shell_quote(&rel_current),
        prev_flip = prev_flip,
        gen_id = shell_quote(target_generation),
        dep_cur = shell_quote(&dep_current),
    );
    session.run_remote(&cmd, None)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::release::{EXECUTABLE_ARCHIVE_MODE, update_latest_release_symlink};
    use crate::ssh::{CmdOutput, CmdRunner};

    struct ScriptedDeployRunner {
        existing_remote_yaml: Option<String>,
        current_release: Option<String>,
        current_generation: Option<String>,
        max_seq: u64,
        has_live_sbm: bool,
        fail_health_once: std::sync::atomic::AtomicBool,
        writable_root: bool,
        calls: Mutex<Vec<String>>,
    }

    impl ScriptedDeployRunner {
        fn new(existing_remote_yaml: Option<String>, writable_root: bool) -> Self {
            Self {
                existing_remote_yaml,
                current_release: None,
                current_generation: None,
                max_seq: 0,
                has_live_sbm: false,
                fail_health_once: std::sync::atomic::AtomicBool::new(false),
                writable_root,
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl CmdRunner for ScriptedDeployRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            _stdin_data: Option<&[u8]>,
        ) -> Result<CmdOutput, String> {
            let line = format!("{program} {}", args.join(" "));
            self.calls.lock().unwrap().push(line.clone());

            if line.contains("CURRENT_REL=%s") {
                let mut stdout = format!(
                    "CURRENT_REL={}\nCURRENT_GEN={}\nMAX_SEQ={}\nHAS_SBM={}\nHAS_RUNTIME={}\n",
                    self.current_release.as_deref().unwrap_or(""),
                    self.current_generation.as_deref().unwrap_or(""),
                    self.max_seq,
                    u8::from(self.has_live_sbm),
                    u8::from(self.existing_remote_yaml.is_some()),
                );
                if let Some(ref yaml) = self.existing_remote_yaml {
                    stdout.push_str("---RUNTIME---\n");
                    stdout.push_str(yaml);
                }
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                });
            }
            if line.contains("echo WRITABLE; else echo SUDO_RSYNC") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: if self.writable_root {
                        "WRITABLE\n".to_string()
                    } else {
                        "SUDO_RSYNC\n".to_string()
                    },
                    stderr: String::new(),
                });
            }
            if line.contains("/health/")
                && self
                    .fail_health_once
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Ok(CmdOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: "sbm.service failed health check\n".to_string(),
                });
            }
            Ok(CmdOutput::default())
        }
    }

    fn setup_fixture_repo(dir: &Path) -> (ServerSettings, String) {
        let releases = dir.join("releases");
        let digest = "a".repeat(64);
        let store_payload = releases.join("store/payload").join(&digest);
        fs::create_dir_all(&store_payload).unwrap();
        let sb_bytes = b"fake-sing-box-binary";
        fs::write(store_payload.join("sing-box"), sb_bytes).unwrap();

        let sbm_bytes = b"fake-bundled-sbm-binary";
        let manifest = ReleaseManifest::build(
            "1.14.3".to_string(),
            vec![
                ManifestMember {
                    arcname: SERVER_SBM_FILENAME.to_string(),
                    mode: EXECUTABLE_ARCHIVE_MODE,
                    sha256: sbm_crypto::sha256_hex(sbm_bytes),
                    size: sbm_bytes.len() as u64,
                    src: format!("server/{SERVER_SBM_FILENAME}"),
                },
                ManifestMember {
                    arcname: "sing-box".to_string(),
                    mode: EXECUTABLE_ARCHIVE_MODE,
                    sha256: sbm_crypto::sha256_hex(sb_bytes),
                    size: sb_bytes.len() as u64,
                    src: "server/sing-box".to_string(),
                },
            ],
            Vec::new(),
            vec![digest.clone()],
        )
        .unwrap()
        .with_metadata(Some("0.3.0".to_string()), None);
        let rel_name = format!("rel-{}", &manifest.release_id[..12]);
        let rel_dir = releases.join(&rel_name);
        fs::create_dir_all(rel_dir.join("server")).unwrap();
        fs::write(rel_dir.join("server").join(SERVER_SBM_FILENAME), sbm_bytes).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            format!("../../store/payload/{digest}/sing-box"),
            rel_dir.join("server/sing-box"),
        )
        .unwrap();
        #[cfg(not(unix))]
        fs::write(rel_dir.join("server/sing-box"), sb_bytes).unwrap();

        fs::write(
            rel_dir.join(MANIFEST_FILENAME),
            manifest.to_pretty_json().unwrap(),
        )
        .unwrap();
        update_latest_release_symlink(&releases, &rel_name).unwrap();

        let yaml = r#"
sing_box_version: 1.14.3
portal:
  host: vpn.example.com
  health_host: 127.0.0.1
  health_port: 47071
nodes:
  main:
    host: vpn.example.com
    ip: 198.51.100.1
    tls:
      enabled: false
"#;
        let settings = ServerSettings::load_from_yaml_str(yaml, "fixture.yaml", None).unwrap();
        (settings, rel_name)
    }

    #[test]
    fn pure_rust_deploy_commits_sequential_generation_without_shell_scripts_or_unprivileged_cd() {
        let dir = std::env::temp_dir().join(format!("sbm-deploy-gen-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (settings, rel_name) = setup_fixture_repo(&dir);
        let opts = DeployOptions::production(dir.clone(), BTreeMap::new());

        let mut ok_raw = ScriptedDeployRunner::new(
            Some(
                "sing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  health_host: 127.0.0.1\n  health_port: 47071\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
                    .into(),
            ),
            false,
        );
        ok_raw.current_release = Some("rel-111111111111".to_string());
        ok_raw.current_generation = Some("dep-000003".to_string());
        ok_raw.max_seq = 3;
        ok_raw.has_live_sbm = true;
        let ok_runner = Arc::new(ok_raw);
        let session_ok = SshSession::with_runner("vps.example.com", ok_runner.clone()).unwrap();
        let res = deploy_remote(&session_ok, &settings, &opts).unwrap();
        assert_eq!(res.generation_id, "dep-000004");
        assert_eq!(res.release_dir_name, rel_name);

        let calls = ok_runner.calls.lock().unwrap();
        assert!(
            calls.iter().any(|c| c.contains("--rsync-path=sudo rsync")),
            "non-writable root must switch to --rsync-path=sudo rsync"
        );
        // P0 safety invariant: NEVER run unprivileged `cd /opt/sing-box-manager && sudo`!
        assert!(
            calls
                .iter()
                .all(|c| !c.contains("cd '/opt/sing-box-manager' && sudo")),
            "must never execute unprivileged cd before sudo"
        );
        // Zero legacy shell scripts, VERSION, or release-info.json!
        assert!(
            calls.iter().all(|c| {
                !c.contains("server-install.sh")
                    && !c.contains("release-info.json")
                    && !c.contains("deployment-info.json")
                    && !c.contains("/VERSION")
            }),
            "deploy must not invoke server-install.sh or write legacy mutable metadata"
        );

        let pos = |needle: &str| {
            calls
                .iter()
                .position(|c| c.contains(needle))
                .unwrap_or_else(|| panic!("expected command containing {needle:?}"))
        };
        let idx_backup = pos("_backup-db");
        let idx_store = pos("--files-from=");
        let idx_chown = pos("chown -R root:'sbm'");
        let idx_gen_stage = pos("deployments/dep-000004/meta.json");
        let idx_sbm = pos("/server/sbm");
        let idx_runtime = pos(".deploy.tmp");
        let idx_units = pos("systemctl enable --now sbm.service");
        let idx_health = pos("/health/");
        let idx_apply = pos("_apply-node");
        let idx_gen_publish = pos("ln -sfn 'dep-000004'");

        assert!(idx_backup < idx_store);
        assert!(idx_store < idx_chown);
        assert!(idx_chown < idx_gen_stage);
        assert!(idx_gen_stage < idx_sbm);
        assert!(idx_sbm < idx_runtime);
        assert!(idx_runtime < idx_units);
        assert!(idx_units < idx_health);
        assert!(idx_health < idx_apply);
        assert!(idx_apply < idx_gen_publish);

        // Failing `/health/` during live cutover triggers automatic rollback and never commits generation.
        let mut fail_raw = ScriptedDeployRunner::new(
            Some(
                "sing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  health_host: 127.0.0.1\n  health_port: 47070\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
                    .into(),
            ),
            true,
        );
        fail_raw.current_release = Some("rel-111111111111".to_string());
        fail_raw.current_generation = Some("dep-000003".to_string());
        fail_raw.max_seq = 3;
        fail_raw.has_live_sbm = true;
        fail_raw.fail_health_once = std::sync::atomic::AtomicBool::new(true);
        let fail_runner = Arc::new(fail_raw);
        let session_fail = SshSession::with_runner("vps.example.com", fail_runner.clone()).unwrap();
        let rb_err = deploy_remote(&session_fail, &settings, &opts).unwrap_err();
        assert!(rb_err.contains("automatically rolled back"));
        let fail_calls = fail_runner.calls.lock().unwrap();
        assert!(fail_calls.iter().all(|c| !c.contains("ln -sfn")));

        // Tampered packaged file fails local preflight before opening SSH.
        fs::write(
            dir.join("releases")
                .join(&rel_name)
                .join("server")
                .join(SERVER_SBM_FILENAME),
            b"tampered-sbm-binary",
        )
        .unwrap();
        let tampered_runner = Arc::new(ScriptedDeployRunner::new(None, true));
        let session_tampered =
            SshSession::with_runner("vps.example.com", tampered_runner.clone()).unwrap();
        assert!(deploy_remote(&session_tampered, &settings, &opts).is_err());
        assert!(tampered_runner.calls.lock().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
