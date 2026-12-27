//! Deploy immutable generations, verifying local artifacts and probing the live
//! runtime and target binary's database compatibility before provisioning.
//!
//! Same-schema cutovers start sbm first for ACME and may automatically roll back.
//! A migration stops the dataplane before writers and verifies the offline hot backup.
//! From the migration request onward, preserve recovery material even on a lost
//! SSH reply. Start the new dataplane before sbm; publish only after health checks.

mod edge;
pub use edge::deploy_edge;
pub(crate) use edge::{CutoverSource, EdgeCutover};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::config::{HttpsMode, SERVICE_USER, ServerSettings};
use crate::provision::{
    DEFAULT_REMOTE_ROOT, ProvisionOptions, install_managed_units, loopback_url_host,
    prepare_remote, start_sync_activators, validate_remote_root,
};
use crate::release::{
    MANIFEST_FILENAME, ManifestMember, PAYLOAD_DIR_NAME, RELEASE_DIR_PREFIX, RELEASE_ID_SHORT_LEN,
    RENDERED_CONFIG_MODE, ReleaseManifest, SERVER_DIR_NAME, SERVER_SBM_FILENAME, STORE_DIR_NAME,
    resolve_latest_release_dir_name, resolve_under_root, sha256_file, validate_release_dir_name,
    write_file_with_mode,
};
use crate::ssh::{SshSession, shell_quote};

pub const REMOTE_SBM_BINARY: &str = "/usr/local/bin/sbm";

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentRole {
    #[default]
    Portal,
    Edge,
}
impl DeploymentRole {
    fn is_portal(&self) -> bool {
        *self == Self::Portal
    }
}
/// Immutable metadata stored inside `<remote_root>/deployments/dep-<seq>/meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentGenerationMeta {
    #[serde(default, skip_serializing_if = "DeploymentRole::is_portal")]
    pub role: DeploymentRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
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
    pub migrate: bool,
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
            migrate: false,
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

    for id in settings.nodes.keys() {
        settings.require_explicit_edge_access(id)?;
    }
    let identity =
        crate::identity::HostIdentity::new(DeploymentRole::Portal, settings.portal_node_id());
    let claimed = identity.verify(session)?;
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
    //    bootstrap deploy never misclassifies `prepare_remote`'s newly created `runtime.yaml`
    //    as an existing healthy deployment.
    let live_before = probe_remote_live_state(
        session,
        &remote_root,
        &remote_releases_root,
        &remote_deployments_root,
    )?;
    let next_seq = live_before.max_generation_seq.saturating_add(1);
    let generation_id = format_generation_id(next_seq);

    let db_path = resolve_remote_db_path(settings, &remote_root);
    if let Some(live) = &live_before.previous_settings
        && resolve_remote_db_path(live, &remote_root) != db_path
    {
        return Err("refusing to change live database_path during deploy".into());
    }
    let pending = !opts.dry_run && migration_pending(session, &db_path)?;
    let maintenance_plan = if !opts.dry_run
        && (live_before.has_sbm || pending || live_before.current_release.is_some())
    {
        if pending && !opts.migrate {
            return Err(RESUME.into());
        }
        let binary = fs::read(
            local_release_dir
                .join(SERVER_DIR_NAME)
                .join(SERVER_SBM_FILENAME),
        )
        .map_err(|e| format!("read target sbm: {e}"))?;
        let status = probe_schema(session, &db_path, Candidate::Upload(&binary))?;
        match (status.user_version, status.schema_version) {
            (db, target) if db > 0 && db < target && !live_before.has_sbm => {
                return Err(format!(
                    "restore the missing v{db} sbm for hot backup before retrying --migrate"
                ));
            }
            (db, target) if db > 0 && db < target && opts.migrate => {
                Some(MigrationPlan { from: db, target })
            }
            (db, target) if db > 0 && db < target => {
                return Err(format!(
                    "database v{db} requires a maintenance window to migrate to v{target}: use sbm deploy --migrate"
                ));
            }
            (db, target) if db > 0 && db == target => {
                // A manual migration or an interrupted older deploy may lack a marker.
                // The installed binary may already be new while current is still an older schema.
                let current = format!(
                    "{remote_releases_root}/current/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}"
                );
                let resume = pending
                    || !live_before.has_sbm
                    || require_matching_schema(session, &db_path, &current).is_err();
                if resume {
                    if !opts.migrate {
                        return Err(RESUME.into());
                    }
                    Some(MigrationPlan {
                        from: target,
                        target,
                    })
                } else {
                    None
                }
            }
            _ => return Err(format!("unsupported schema transition; {RECOVERY}")),
        }
    } else {
        if !opts.dry_run {
            session
                .run_remote(&format!("sudo test ! -e {}", shell_quote(&db_path)), None)
                .map_err(|_| format!("existing database without a live sbm; {RECOVERY}"))?;
        }
        None
    };
    let migrating = maintenance_plan.is_some();
    // 3. Optional bootstrap provisioning.
    if opts.bootstrap {
        prepare_remote(
            session,
            settings,
            &ProvisionOptions {
                remote_root: remote_root.clone(),
                acme_staging: opts.acme_staging,
                dry_run: opts.dry_run,
            },
            // Defer capability-dependent runtime.yaml until the staged candidate passes its probe.
            !settings.requires_runtime_capability(),
        )?;
    }

    if !opts.bootstrap && !claimed && !opts.dry_run {
        identity.claim(session)?;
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

    if !opts.dry_run && live_before.has_sbm && !migrating {
        backup_remote_db(
            session,
            &remote_root,
            &db_path,
            BackupKind::Ordinary(&generation_id),
        )?;
    }

    // 5. Sync ONLY referenced `store/payload/<digest>` directories + `rel-<id[:12]>/`,
    //    lock down `<remote_root>`, and stage immutable `deployments/dep-<seq>/{runtime.yaml, meta.json}`
    //    exclusively (`mkdir`, never overwriting an existing generation!) BEFORE live cutover.
    sync_referenced_payloads_and_release_dir(
        session,
        &local_store_dir,
        &local_release_dir,
        &manifest.payload_digests,
        false,
        &remote_payload_dir,
        &remote_release_dir,
        opts.dry_run,
        rsync_path.as_deref(),
    )?;
    lock_down_remote_root(session, settings, &remote_root, opts.dry_run)?;

    let derived_runtime_yaml = settings.to_remote_runtime_yaml_for_root(&remote_root)?;
    if !opts.dry_run {
        let candidate = format!("{remote_release_dir}/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}");
        crate::rollback::verify_portal_runtime_compatibility(
            session,
            &candidate,
            Some(&derived_runtime_yaml),
            settings,
        )?;
    }
    let gen_meta = DeploymentGenerationMeta {
        role: DeploymentRole::Portal,
        node_id: Some(settings.portal_node_id().into()),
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

    // No automatic cleanup or downgrade once a migration may have committed.
    if let Some(plan) = maintenance_plan {
        migrate_remote(
            session,
            &remote_root,
            &remote_release_dir,
            &db_path,
            plan,
            pending,
        )
        .map_err(|e| {
            format!("{e}; retained {generation_id}; check database status and retry with --migrate")
        })?;
    }
    let mut mutated = CutoverMutations::default();
    if !opts.dry_run && live_before.has_sbm {
        mutated.backup_sbm(session).map_err(|e| {
            if migrating {
                format!("{e}; retained {generation_id}; {RESUME}")
            } else {
                e
            }
        })?;
    }
    if !opts.dry_run && live_before.has_runtime {
        mutated.backup_runtime(session, &remote_root).map_err(|e| {
            if migrating {
                format!("{e}; retained {generation_id}; {RESUME}")
            } else {
                e
            }
        })?;
    }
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
        migrating,
    );
    let capable = match cutover_res {
        Ok(capable) => capable,
        Err(deploy_err) => {
            if migrating {
                return Err(format!(
                    "{deploy_err}; migration committed, retained {generation_id}; {RESUME}; {RECOVERY}"
                ));
            }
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
    };

    if migrating {
        session
            .run_remote(
                &format!("sudo -u {SERVICE_USER} rm -f {}", marker_path(&db_path)),
                None,
            )
            .map_err(|e| {
                format!(
                    "generation published but failed to clear maintenance marker: {e}; {RESUME}"
                )
            })?;
    }
    start_sync_activators(session, capable, opts.dry_run)?;
    mutated.discard_backup(session);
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

#[derive(Debug, Default)]
pub(crate) struct CutoverMutations {
    sbm_backup: Option<String>,
    runtime_backup: Option<String>,
    pub runtime_yaml: bool,
    pub sing_box: bool,
    pub units: bool,
    pub symlinks: bool,
}

impl CutoverMutations {
    // A hard link pins the exact installed inode across the atomic rename. ln
    // fails on any collision. Do not arm recovery until SSH confirms success.
    pub(crate) fn backup_sbm(&mut self, session: &SshSession) -> Result<(), String> {
        let path = format!(
            "{REMOTE_SBM_BINARY}.prev.{}",
            crate::config::generate_hex_secret(16)?
        );
        session.run_remote(
            &format!(
                "sudo ln -LT {} {}",
                shell_quote(REMOTE_SBM_BINARY),
                shell_quote(&path)
            ),
            None,
        )?;
        self.sbm_backup = Some(path);
        Ok(())
    }

    pub(crate) fn backup_runtime(
        &mut self,
        session: &SshSession,
        remote_root: &str,
    ) -> Result<(), String> {
        let target = format!("{remote_root}/config/inventory/runtime.yaml");
        let path = format!("{target}.prev.{}", crate::config::generate_hex_secret(16)?);
        session.run_remote(
            &format!(
                "sudo ln -LT {} {}",
                shell_quote(&target),
                shell_quote(&path)
            ),
            None,
        )?;
        self.runtime_backup = Some(path);
        Ok(())
    }

    pub(crate) fn discard_backup(&self, session: &SshSession) {
        for (label, backup) in [
            ("sbm", self.sbm_backup.as_deref()),
            ("runtime.yaml", self.runtime_backup.as_deref()),
        ] {
            if let Some(path) = backup
                && let Err(e) =
                    session.run_remote(&format!("sudo rm -f {}", shell_quote(path)), None)
            {
                eprintln!("could not remove temporary {label} backup {path}: {e}");
            }
        }
    }

    pub fn any(&self) -> bool {
        self.sbm_backup.is_some()
            || self.runtime_yaml
            || self.sing_box
            || self.units
            || self.symlinks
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
    if state.has_runtime
        || state.has_sbm
        || state.current_release.is_some()
        || state.current_generation.is_some()
    {
        let yaml = runtime_part.ok_or("missing live runtime.yaml")?;
        state.previous_settings = Some(ServerSettings::load_existing_remote_yaml_str(
            yaml,
            "remote:runtime.yaml",
        )?);
    }
    Ok(state)
}

pub(crate) const RECOVERY: &str = "refusing automatic schema downgrade; stop all writers and sing-box, explicitly restore backups/sbm-migration-v*-to-v*-*.db (or a verified pre-migration backups/sbm-pre-*.db) with matching binaries, clear stale -wal/-shm files, move aside old telemetry.db* (or <db>.telemetry.db*) files when rewinding the credentials database, and restart the dataplane and collector";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MigrationPlan {
    from: i64,
    target: i64,
}

enum Candidate<'a> {
    Upload(&'a [u8]),
    Remote(&'a str),
}

/// Run the actual candidate (not its manifest version) as the database owner.
/// Deploy probes a disposable copy before provisioning or touching the live tree.
fn probe_schema(
    session: &SshSession,
    db_path: &str,
    candidate: Candidate<'_>,
) -> Result<crate::store::DbStatus, String> {
    let args = format!("db status --json --database-path {}", shell_quote(db_path));
    let (cmd, upload) = match candidate {
        Candidate::Upload(bytes) => {
            let script = format!(
                r#"tmp=$(mktemp /var/tmp/sbm-probe.XXXXXXXX); trap 'rm -f "$tmp"' EXIT; cat > "$tmp"; chmod 755 "$tmp"; sudo -u {SERVICE_USER} "$tmp" {args}"#
            );
            (
                format!("sudo sh -eu -c {}", shell_quote(&script)),
                Some(bytes),
            )
        }
        Candidate::Remote(path) => (
            format!("sudo -u {SERVICE_USER} {} {args}", shell_quote(path)),
            None,
        ),
    };
    let out = session
        .run_remote(&cmd, upload)
        .map_err(|e| format!("target db status unavailable: {e}; {RECOVERY}"))?;
    let status: crate::store::DbStatus = serde_json::from_str(&out.stdout)
        .map_err(|_| format!("invalid target db status; {RECOVERY}"))?;
    if status.user_version <= 0 || status.user_version > status.schema_version {
        return Err(format!(
            "database v{} vs target v{}; {RECOVERY}",
            status.user_version, status.schema_version
        ));
    }
    Ok(status)
}

pub(crate) fn require_matching_schema(
    session: &SshSession,
    db: &str,
    binary: &str,
) -> Result<i64, String> {
    let status = probe_schema(session, db, Candidate::Remote(binary))?;
    if status.user_version != status.schema_version {
        return Err(format!("recovery requires matching schemas; {RECOVERY}"));
    }
    Ok(status.user_version)
}

pub(crate) const RESUME: &str = "unfinished migration or incompatible current release; resume maintenance with sbm deploy --migrate";

fn marker_path(db: &str) -> String {
    shell_quote(
        &Path::new(db)
            .with_file_name(".sbm-migration-in-progress")
            .to_string_lossy(),
    )
}

pub(crate) fn migration_pending(session: &SshSession, db: &str) -> Result<bool, String> {
    let script = format!(
        "if test -e {}; then echo PENDING; else echo CLEAR; fi",
        marker_path(db)
    );
    let out = session.run_remote(&format!("sudo sh -eu -c {}", shell_quote(&script)), None)?;
    match out.stdout.trim() {
        "PENDING" => Ok(true),
        "CLEAR" => Ok(false),
        _ => Err("invalid migration marker probe response".into()),
    }
}

fn migrate_remote(
    session: &SshSession,
    root: &str,
    release: &str,
    db: &str,
    plan: MigrationPlan,
    already_pending: bool,
) -> Result<(), String> {
    let candidate = format!("{release}/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}");
    let status = probe_schema(session, db, Candidate::Remote(&candidate))?;
    if (status.user_version, status.schema_version) != (plan.from, plan.target) {
        return Err("unexpected schema change before maintenance".into());
    }
    let resuming = plan.from == plan.target;
    let marker = marker_path(db);
    let mark = || {
        session
            .run_remote(&format!("sudo -u {SERVICE_USER} touch {marker}"), None)
            .map(|_| ())
    };
    // On a retry the target schema is already irreversible, even if no marker survived.
    if resuming {
        mark()?;
    }
    let prepare = || -> Result<(), String> {
        crate::provision::drain_sync(session)?;
        session.run_remote(
            "set -eu; sudo systemctl stop sing-box.service; ! sudo systemctl is-active --quiet sing-box.service",
            None,
        )?;
        session.run_remote("sudo systemctl stop sbm.service", None)?;
        if !resuming {
            backup_remote_db(
                session,
                root,
                db,
                BackupKind::Migration {
                    from: plan.from,
                    target: plan.target,
                },
            )?;
            mark()?;
        }
        Ok(())
    };
    if let Err(err) = prepare() {
        // If a prior migration marker existed, an earlier db migrate may still be running or
        // have committed after our read probe; never restart old services in that case.
        if resuming || already_pending {
            return Err(err);
        }
        // Nothing irreversible was requested. Bring the collector up before accepting traffic.
        let restart = "sudo systemctl start sbm.service && sudo systemctl start sing-box.service && sudo systemctl start sbm-sync.path && if test -f /etc/systemd/system/sbm-sync.timer; then sudo systemctl start sbm-sync.timer; fi";
        session.run_remote(restart, None).map_err(|restore| {
            format!("{err}; failed to restart pre-migration services: {restore}")
        })?;
        return Err(format!("{err}; restarted pre-migration services"));
    }
    if resuming {
        return Ok(());
    }
    // A lost SSH reply is indistinguishable from a committed migration.
    let cmd = format!(
        "sudo -u {SERVICE_USER} {} db migrate --json --database-path {}",
        shell_quote(&candidate),
        shell_quote(db)
    );
    let report = session
        .run_remote(&cmd, None)
        .map_err(|e| format!("migration outcome uncertain: {e}; {RESUME}"))?;
    eprintln!("db migrate: {}", report.stdout.trim());
    let after = probe_schema(session, db, Candidate::Remote(&candidate))?;
    if after.user_version != plan.target || after.schema_version != plan.target {
        return Err(format!("migration verification failed; {RECOVERY}"));
    }
    Ok(())
}

pub(crate) enum BackupKind<'a> {
    Ordinary(&'a str),
    Migration { from: i64, target: i64 },
}

/// Take a WAL-safe SQLite hot backup strictly as `sudo -u sbm` into `<db_parent>/backups/`,
/// retaining the newest [`DB_BACKUPS_KEEP`] pre-deploy backups.
///
/// Never runs `cd <remote_root>` before `sudo` (so non-root `sudo` SSH users outside the `sbm`
/// group never hit `Permission denied` on `0750 root:sbm` `<remote_root>`).
pub(crate) fn backup_remote_db(
    session: &SshSession,
    remote_root: &str,
    db_path: &str,
    kind: BackupKind<'_>,
) -> Result<(), String> {
    let runtime_cfg = format!("{remote_root}/config/inventory/runtime.yaml");
    let db_parent = Path::new(db_path)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/var/lib/sing-box-manager".to_string());
    let backup_dir = format!("{}/backups", db_parent.trim_end_matches('/'));
    let prefix = match kind {
        BackupKind::Ordinary(label) => {
            let safe_label: String = label
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            format!("sbm-pre-{safe_label}")
        }
        BackupKind::Migration { from, target } => format!("sbm-migration-v{from}-to-v{target}"),
    };
    let ts = Utc::now().format("%Y%m%dT%H%M%S%.9fZ");
    let backup_path = format!("{backup_dir}/{prefix}-{ts}.db");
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
         sudo test -s {db}; sudo test -x {bin}; sudo test -f {cfg}; sudo test ! -e {out}; \
         sudo -u {u} sh -eu -c {inner}",
        out = shell_quote(&backup_path),
        db = shell_quote(db_path),
        bin = shell_quote(REMOTE_SBM_BINARY),
        cfg = shell_quote(&runtime_cfg),
        u = shell_quote(SERVICE_USER),
        inner = shell_quote(&inner_as_sbm),
    );
    session.run_remote(&cmd, None)?;
    let verify = format!(
        "set -eu; sudo -u {u} test -f {out}; sudo -u {u} test -s {out}; sudo -u {u} test -r {out}",
        u = shell_quote(SERVICE_USER),
        out = shell_quote(&backup_path)
    );
    session
        .run_remote(&verify, None)
        .map_err(|e| format!("missing, unreadable or empty backup {backup_path}: {e}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sync_referenced_payloads_and_release_dir(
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

fn lock_down_remote_root(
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

pub(crate) fn install_sbm_binary_for_cutover(
    session: &SshSession,
    remote_release_dir: &str,
    dry_run: bool,
) -> Result<(), String> {
    let bundled = format!("{remote_release_dir}/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}");
    let staged_new = format!(
        "{REMOTE_SBM_BINARY}.new.{}",
        crate::config::generate_hex_secret(16)?
    );
    let cmd = format!(
        "set -eu; sudo install -o root -g root -m 0755 {src} {new_bin}; sudo mv -f {new_bin} {bin}",
        bin = shell_quote(REMOTE_SBM_BINARY),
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
    mutated: &mut CutoverMutations,
) -> Result<(), String> {
    let remote_inv_dir = format!("{remote_root}/config/inventory");
    let remote_target = format!("{remote_inv_dir}/runtime.yaml");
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

    mutated.runtime_yaml = true;
    let install_cmd = format!(
        "set -eu; \
         sudo chown root:{u} {src}; \
         sudo chmod 0640 {src}; \
         sudo mv -f {src} {dst}",
        u = shell_quote(SERVICE_USER),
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
    migrating: bool,
) -> Result<bool, String> {
    if !dry_run && !migrating {
        crate::provision::drain_sync(session)?;
    }
    install_sbm_binary_for_cutover(session, remote_release_dir, dry_run)?;

    sync_remote_runtime_config(
        session,
        derived_runtime_yaml,
        remote_root,
        dry_run,
        rsync_path,
        mutated,
    )?;

    if migrating {
        mutated.sing_box = true;
        session.run_remote(
            &format!(
                "{} --after-migration",
                build_node_apply_command(remote_root, remote_release_dir)
            ),
            None,
        )?;
    }
    // Start & verify `sbm.service` (including TLS readiness) BEFORE `sing-box` so cold-boot ACME
    // issues `/var/lib/sing-box-manager/tls/<host>/{fullchain,privkey}.pem` before `sing-box check`.
    mutated.units = true;
    let capable = install_managed_units(session, settings, remote_root, dry_run)?;

    restart_and_verify_sbm(session, settings, dry_run)?;

    if !migrating {
        mutated.sing_box = true;
        apply_and_verify_sing_box(session, remote_root, remote_release_dir, dry_run)?;
    }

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

    Ok(capable)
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
    crate::provision::drain_sync(session)?;
    let mut notes = Vec::new();
    let runtime_target = format!("{remote_root}/config/inventory/runtime.yaml");

    let restore_settings = live_before
        .previous_settings
        .as_ref()
        .unwrap_or(fallback_settings);
    if let Some(backup) = &mutated.sbm_backup {
        let db = resolve_remote_db_path(restore_settings, remote_root);
        if migration_pending(session, &db)? {
            return Err(RESUME.into());
        }
        require_matching_schema(session, &db, backup)?;
        let cmd = format!(
            "set -eu; sudo install -o root -g root -m 0755 {prev} {prev}.rb; sudo mv -f {prev}.rb {bin}",
            prev = shell_quote(backup),
            bin = shell_quote(REMOTE_SBM_BINARY),
        );
        session.run_remote(&cmd, None)?;
        notes.push("restored sbm binary");
    }

    if mutated.runtime_yaml
        && live_before.has_runtime
        && let Some(prev) = &mutated.runtime_backup
    {
        let cmd = format!(
            "set -eu; \
             sudo install -o root -g {u} -m 0640 {prev} {dst}.rb; \
             sudo mv -f {dst}.rb {dst}",
            u = shell_quote(SERVICE_USER),
            prev = shell_quote(prev),
            dst = shell_quote(&runtime_target),
        );
        session.run_remote(&cmd, None)?;
        notes.push("restored runtime.yaml");
    }

    let mut restored_capability = None;
    if (mutated.units || mutated.sbm_backup.is_some() || mutated.runtime_yaml)
        && live_before.has_sbm
    {
        restored_capability = Some(install_managed_units(
            session,
            restore_settings,
            remote_root,
            false,
        )?);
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

    if let Some(capable) = restored_capability {
        start_sync_activators(session, capable, false)?;
    }
    mutated.discard_backup(session);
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
        schema: (i64, i64),
        fail_backup: bool,
        note_support: bool,
        marker: std::sync::atomic::AtomicBool,
        fail_once: Mutex<Option<&'static str>>,
        old_binary: Option<&'static str>,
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
                schema: (2, 2),
                fail_backup: false,
                note_support: false,
                marker: Default::default(),
                fail_once: Mutex::default(),
                old_binary: None,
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
            stdin_data: Option<&[u8]>,
        ) -> Result<CmdOutput, String> {
            if args
                .join(" ")
                .contains("mktemp /var/lib/sbm-reconcile/identity.json")
            {
                return Ok(CmdOutput {
                    stdout: String::from_utf8_lossy(stdin_data.unwrap()).into_owned(),
                    ..Default::default()
                });
            }
            let line = format!("{program} {}", args.join(" "));
            if line.contains("sync --help") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: "supported".into(),
                    stderr: String::new(),
                });
            }
            self.calls.lock().unwrap().push(line.clone());
            if line.contains("/etc/os-release") {
                return Ok(CmdOutput {
                    stdout: "ID=ubuntu".into(),
                    ..Default::default()
                });
            }
            if line.contains("_runtime-capabilities") {
                return Ok(CmdOutput {
                    exit_code: 2,
                    ..Default::default()
                });
            }
            if line.contains("check --help") {
                return Ok(CmdOutput {
                    stdout: if self.note_support {
                        "IPs, notes, TLS paths"
                    } else {
                        "IPs, TLS paths"
                    }
                    .into(),
                    ..Default::default()
                });
            }

            use std::sync::atomic::Ordering::SeqCst;
            let mut fail = self.fail_once.lock().unwrap();
            let after_migration = self
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.contains("db migrate --json"));
            if fail.is_some_and(|s| {
                line.contains(s)
                    || (s == "recovery status"
                        && line.contains("/sbm.prev.")
                        && line.contains("db status --json"))
                    || (s == "post-commit status"
                        && after_migration
                        && line.contains("db status --json"))
            }) {
                fail.take();
                return Err("lost SSH reply".into());
            }
            if line.contains(".sbm-migration-in-progress") {
                if line.contains("echo PENDING") {
                    return Ok(CmdOutput {
                        stdout: if self.marker.load(SeqCst) {
                            "PENDING"
                        } else {
                            "CLEAR"
                        }
                        .into(),
                        ..Default::default()
                    });
                }
                self.marker.store(line.contains("touch "), SeqCst);
            }
            if line.contains("db status --json") {
                let (mut schema_version, original) = self.schema;
                let user_version = if after_migration {
                    schema_version
                } else {
                    original
                };
                if self.old_binary.is_some_and(|needle| line.contains(needle)) {
                    schema_version -= 1;
                }
                return Ok(CmdOutput {
                    stdout: serde_json::to_string(&crate::store::DbStatus {
                        schema_version,
                        user_version,
                    })
                    .unwrap(),
                    ..Default::default()
                });
            }
            if self.fail_backup
                && !line.contains("_backup-db")
                && line.contains("test -s")
                && line.contains("/backups/sbm-migration-v")
            {
                return Err("empty backup".into());
            }
            if line.contains("CURRENT_REL=%s") {
                let mut stdout = format!(
                    "CURRENT_REL={}\nCURRENT_GEN={}\nMAX_SEQ={}\nHAS_SBM={}\nHAS_RUNTIME={}\n",
                    self.current_release.as_deref().unwrap_or(""),
                    self.current_generation.as_deref().unwrap_or(""),
                    self.max_seq
                        + self
                            .calls
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|c| c.contains("sudo mkdir ") && c.contains("deployments/dep-"))
                            .count() as u64,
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

    #[path = "edge.rs"]
    mod edge_tests;

    fn setup_fixture_repo(dir: &Path) -> (ServerSettings, String) {
        let releases = dir.join("releases");
        let digest = sbm_crypto::sha256_hex(b"fake-sing-box-binary");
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

    fn live_runner(settings: &ServerSettings, schema: (i64, i64)) -> ScriptedDeployRunner {
        let mut runner =
            ScriptedDeployRunner::new(Some(settings.to_remote_runtime_yaml().unwrap()), false);
        runner.has_live_sbm = true;
        runner.current_release = Some("rel-111111111111".into());
        runner.current_generation = Some("dep-000003".into());
        runner.max_seq = 3;
        runner.schema = schema;
        runner
    }

    #[test]
    fn deployment_checks_staged_binary_before_publishing_notes() {
        let dir = std::env::temp_dir().join(format!("sbm-note-deploy-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (mut settings, release) = setup_fixture_repo(&dir);
        let mut opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        for (notes, supported, bootstrap) in [
            (false, false, false),
            (true, false, false),
            (true, false, true),
            (true, true, true),
        ] {
            opts.bootstrap = bootstrap;
            let mut runner = live_runner(&settings, (2, 2));
            runner.note_support = supported;
            let runner = Arc::new(runner);
            let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
            settings.nodes.get_mut("main").unwrap().note = notes.then(|| "private".into());
            let result = deploy_remote(&session, &settings, &opts);
            let calls = runner.calls.lock().unwrap();
            let probe = calls.iter().position(|c| c.contains("check --help"));
            assert_eq!(probe.is_some(), notes);
            if let Some(index) = probe {
                assert!(calls[index].contains(&release));
            }
            let write = calls.iter().position(|c| c.contains(".runtime.yaml."));
            if notes && !supported {
                assert!(result.unwrap_err().contains("nodes.<id>.note"));
                assert!(write.is_none());
            } else {
                result.unwrap();
                assert!(write.is_some() && probe < write);
            }
        }
        for field in ["portal.contact", "nodes.quota"] {
            settings.portal.contact = (field == "portal.contact").then(|| "private".into());
            settings.nodes.get_mut("main").unwrap().billing_day =
                (field == "nodes.quota").then_some(7);
            let runner = Arc::new(live_runner(&settings, (2, 2)));
            let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
            assert!(
                deploy_remote(&session, &settings, &opts)
                    .unwrap_err()
                    .contains(field)
            );
            let calls = runner.calls.lock().unwrap();
            assert!(
                calls
                    .iter()
                    .any(|c| c.contains("_runtime-capabilities") && c.contains(&release))
            );
            assert!(
                !calls
                    .iter()
                    .any(|c| c.contains("check --help") || c.contains(".runtime.yaml."))
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_publication_restores_generation_before_resuming_sync() {
        let dir = std::env::temp_dir().join(format!("sbm-restore-sync-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (settings, _) = setup_fixture_repo(&dir);
        let runner = Arc::new(live_runner(&settings, (2, 2)));
        *runner.fail_once.lock().unwrap() = Some("ln -sfn 'dep-000004'");
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        let opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        let err = deploy_remote(&session, &settings, &opts).unwrap_err();
        assert!(err.contains("automatically rolled back"), "{err}");
        let calls = runner.calls.lock().unwrap();
        let last = |needle: &str| calls.iter().rposition(|c| c.contains(needle)).unwrap();
        let sync = calls
            .iter()
            .position(|c| c.contains("enable --now sbm-sync.path"))
            .unwrap();
        assert!(last("ln -sfn 'dep-000004'") < last("/health/"));
        assert!(last("/health/") < last("_apply-node"));
        assert!(last("_apply-node") < last("ln -sfn 'dep-000003'"));
        assert!(last("ln -sfn 'dep-000003'") < sync);
        assert!(calls[sync].contains("sbm-sync.timer"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn recovery_only_installs_this_operations_confirmed_compatible_backup() {
        let dir = std::env::temp_dir().join(format!("sbm-recovery-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (settings, _) = setup_fixture_repo(&dir);
        let opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        for fault in ["sudo ln -LT", "incompatible backup", "recovery status"] {
            let mut runner = live_runner(&settings, (2, 2));
            if fault == "incompatible backup" {
                runner.old_binary = Some("/sbm.prev.");
            } else {
                *runner.fail_once.lock().unwrap() = Some(fault);
            }
            runner.fail_health_once = std::sync::atomic::AtomicBool::new(true);
            let runner = Arc::new(runner);
            let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
            let err = deploy_remote(&session, &settings, &opts).unwrap_err();
            let calls = runner.calls.lock().unwrap();
            let save = calls.iter().find(|c| c.contains("sudo ln -LT")).unwrap();
            let backup = save.split_whitespace().last().unwrap();
            assert!(backup.contains("/sbm.prev."));
            assert!(
                !calls
                    .iter()
                    .any(|c| c.contains("/sbm.prev'") || c.contains(".rb;"))
            );
            if fault == "sudo ln -LT" {
                assert!(err.contains("lost SSH reply"));
                assert_eq!(calls.last(), Some(save));
            } else {
                assert!(
                    err.contains("automatic rollback ALSO failed")
                        && err.contains("refusing automatic schema downgrade"),
                    "{err}"
                );
                let last = calls.last().unwrap();
                assert!(
                    last.contains(backup) && last.contains("db status --json"),
                    "{last}"
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn migration_retry_never_repeats_a_commit_or_downgrades() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = std::env::temp_dir().join(format!("sbm-resume-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (settings, _) = setup_fixture_repo(&dir);
        let mut opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        for fault in [
            "db migrate --json",
            "post-commit status",
            "sudo ln -LT",
            "_apply-node",
        ] {
            let runner = Arc::new(live_runner(&settings, (2, 1)));
            *runner.fail_once.lock().unwrap() = Some(fault);
            let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
            opts.migrate = true;
            let err = deploy_remote(&session, &settings, &opts).unwrap_err();
            assert!(
                err.contains("lost SSH reply") && err.contains("--migrate"),
                "{err}"
            );
            assert!(runner.marker.load(SeqCst));
            let before = runner.calls.lock().unwrap().len();
            opts.migrate = false;
            assert!(
                deploy_remote(&session, &settings, &opts)
                    .unwrap_err()
                    .contains("--migrate")
            );
            {
                let calls = runner.calls.lock().unwrap();
                assert!(calls[before..].iter().all(|c| c.contains("LEGACY_PORTAL")
                    || c.contains("CURRENT_REL=%s")
                    || c.contains("echo PENDING")));
            }
            opts.migrate = true;
            *runner.fail_once.lock().unwrap() = Some("_apply-node");
            assert!(
                deploy_remote(&session, &settings, &opts)
                    .unwrap_err()
                    .contains("migration committed")
            );
            assert!(runner.marker.load(SeqCst));
            {
                let calls = runner.calls.lock().unwrap();
                assert!(!calls.iter().any(|c| c.contains("rm -rf")
                    || c.contains(".rb;")
                    || c.contains("ln -sfn")
                    || c.contains("systemctl start ")
                    || c.contains(" rm -f ")));
            }
            let res = deploy_remote(&session, &settings, &opts).unwrap();
            assert_eq!(res.generation_id, "dep-000006");
            assert!(!runner.marker.load(SeqCst));
            let calls = runner.calls.lock().unwrap();
            for needle in ["db migrate --json", "_backup-db"] {
                assert_eq!(calls.iter().filter(|c| c.contains(needle)).count(), 1);
            }
            let last = |needle: &str| calls.iter().rposition(|c| c.contains(needle)).unwrap();
            assert!(calls[last("_apply-node")].contains("--after-migration"));
            assert!(last("_apply-node") < last("/health/") && last("/health/") < last("ln -sfn"));
            assert!(last("ln -sfn") < last(".sbm-migration-in-progress"));
            assert!(calls[last(".sbm-migration-in-progress")].contains("rm -f"));
            let first_sync = calls
                .iter()
                .position(|c| c.contains("enable --now sbm-sync.path"))
                .unwrap();
            assert!(last(".sbm-migration-in-progress") < first_sync);
            assert!(last("/health/") < first_sync && last("_apply-node") < first_sync);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn current_v1_with_v2_database_requires_maintenance_even_without_marker() {
        let dir = std::env::temp_dir().join(format!("sbm-stale-current-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (settings, _) = setup_fixture_repo(&dir);
        let mut runner = live_runner(&settings, (2, 2));
        runner.old_binary = Some("/current/server/sbm");
        let runner = Arc::new(runner);
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        let mut opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        assert!(
            deploy_remote(&session, &settings, &opts)
                .unwrap_err()
                .contains("--migrate")
        );
        assert!(
            !runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.contains("systemctl") || c.contains("install -d"))
        );
        opts.migrate = true;
        deploy_remote(&session, &settings, &opts).unwrap();
        let calls = runner.calls.lock().unwrap();
        assert!(calls.iter().any(|c| c.contains("--after-migration")));
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("db migrate --json") || c.contains("_backup-db"))
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_backup_command_restarts_services_before_migration() {
        let dir = std::env::temp_dir().join(format!("sbm-backup-failure-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (settings, _) = setup_fixture_repo(&dir);
        let runner = Arc::new(live_runner(&settings, (2, 1)));
        *runner.fail_once.lock().unwrap() = Some("_backup-db");
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        let mut opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        opts.migrate = true;
        let err = deploy_remote(&session, &settings, &opts).unwrap_err();
        assert!(err.contains("restarted pre-migration services"));
        let calls = runner.calls.lock().unwrap();
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("db migrate --json") || c.contains(" touch "))
        );
        assert!(
            calls.last().unwrap().contains(
                "start sbm.service && sudo systemctl start sing-box.service && sudo systemctl start sbm-sync.path"
            )
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pending_marker_with_v1_read_never_restarts_old_services_on_backup_failure() {
        let dir =
            std::env::temp_dir().join(format!("sbm-pending-v1-backup-fail-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (settings, _) = setup_fixture_repo(&dir);
        let runner = Arc::new(live_runner(&settings, (2, 1)));
        runner
            .marker
            .store(true, std::sync::atomic::Ordering::SeqCst);
        *runner.fail_once.lock().unwrap() = Some("_backup-db");
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        let mut opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        opts.migrate = true;
        let err = deploy_remote(&session, &settings, &opts).unwrap_err();
        assert!(!err.contains("restarted pre-migration services"));
        let calls = runner.calls.lock().unwrap();
        assert!(
            !calls.iter().any(|c| c.contains("systemctl start")),
            "must never restart old services when a prior migration marker existed"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_runtime_rsync_never_restores_stale_runtime_prev() {
        let dir =
            std::env::temp_dir().join(format!("sbm-runtime-rsync-fail-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (settings, _) = setup_fixture_repo(&dir);
        let runner = Arc::new(live_runner(&settings, (2, 2)));
        *runner.fail_once.lock().unwrap() = Some(".runtime.yaml.");
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        let opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        let err = deploy_remote(&session, &settings, &opts).unwrap_err();
        assert!(err.contains("automatically rolled back"));
        let calls = runner.calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .any(|c| c.contains("ln -LT") && c.contains("runtime.yaml.prev.")),
            "must create exclusive hard-link runtime backup before cutover"
        );
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("runtime.yaml'.rb") || c.contains("runtime.yaml.rb")),
            "must not overwrite runtime.yaml during rollback when rsync failed before mv"
        );
        // Positive control: once runtime.yaml rsync succeeds and health fails, rollback restores it.
        let runner_ok_rsync = Arc::new(live_runner(&settings, (2, 2)));
        runner_ok_rsync
            .fail_health_once
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let session_ok =
            SshSession::with_runner("fixture.example.com", runner_ok_rsync.clone()).unwrap();
        let err_ok = deploy_remote(&session_ok, &settings, &opts).unwrap_err();
        assert!(err_ok.contains("automatically rolled back"));
        assert!(
            runner_ok_rsync
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.contains("runtime.yaml'.rb")),
            "positive control: rollback after successful runtime rsync must restore backed-up yaml"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn migration_preflight_maintenance_order_and_irreversible_boundary() {
        let dir = std::env::temp_dir().join(format!("sbm-migrate-deploy-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (settings, _) = setup_fixture_repo(&dir);
        let run = |schema, migrate, fail_backup, fail_health, bad_yaml| {
            let mut opts = DeployOptions::production(dir.clone(), BTreeMap::new());
            opts.migrate = migrate;
            let mut runner = live_runner(&settings, schema);
            if bad_yaml {
                runner.existing_remote_yaml = Some("broken: [".into());
            }
            runner.fail_backup = fail_backup;
            runner.fail_health_once = std::sync::atomic::AtomicBool::new(fail_health);
            let runner = Arc::new(runner);
            let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
            let result = deploy_remote(&session, &settings, &opts);
            let calls = runner.calls.lock().unwrap().clone();
            (result, calls)
        };
        for (schema, migrate, bad_yaml, hint) in [
            ((1, 2), true, false, "sbm-pre-"),
            ((2, 3), true, false, "sbm-pre-"),
            ((2, 1), false, false, "--migrate"),
            ((3, 2), false, false, "--migrate"),
            ((3, 1), false, false, "--migrate"),
            ((3, 2), true, true, "runtime.yaml"),
        ] {
            let (res, calls) = run(schema, migrate, false, false, bad_yaml);
            assert!(res.unwrap_err().contains(hint));
            assert!(calls.iter().all(|c| c.contains("LEGACY_PORTAL")
                || c.contains("CURRENT_REL=%s")
                || c.contains("db status --json")
                || c.contains("echo PENDING")));
        }
        let (res, calls) = run((3, 2), true, true, false, false);
        assert!(res.unwrap_err().contains("empty backup"));
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("db migrate --json") || c.contains(" touch "))
        );
        assert!(
            calls.last().unwrap().contains(
                "start sbm.service && sudo systemctl start sing-box.service && sudo systemctl start sbm-sync.path"
            )
        );
        for (target, from) in [(3, 2), (3, 1), (4, 3), (5, 4)] {
            for fail in [false, true] {
                let (res, calls) = run((target, from), true, false, fail, false);
                let pos = |needle: &str| {
                    calls
                        .iter()
                        .position(|c| c.contains(needle))
                        .unwrap_or_else(|| panic!("missing {needle}"))
                };
                let order = [
                    "db status --json",
                    "sbm-sync.path sbm-sync.timer sbm-sync.service",
                    "stop sing-box.service",
                    "stop sbm.service",
                    "_backup-db",
                    "test -r",
                    "touch ",
                    "db migrate --json",
                    "_apply-node",
                    "enable --now sbm.service",
                    "/health/",
                ]
                .map(pos);
                assert!(order.windows(2).all(|p| p[0] < p[1]));
                assert!(
                    calls[pos("stop sing-box.service")]
                        .contains("is-active --quiet sing-box.service")
                );
                let expected_prefix = format!("/backups/sbm-migration-v{from}-to-v{target}-");
                assert!(
                    calls[pos("test -r")].contains("test -s")
                        && calls[pos("test -r")].contains("test -f")
                        && calls[pos("test -r")].contains(&expected_prefix)
                );
                assert!(calls[pos("db migrate --json")].contains("/server/sbm"));
                assert!(calls[pos("_apply-node")].contains("--after-migration"));
                if fail {
                    assert!(res.unwrap_err().contains("migration committed"));
                    assert!(
                        !calls
                            .iter()
                            .any(|c| c.contains("rm -rf") || c.contains("ln -sfn"))
                    );
                    assert!(calls[pos("/health/") + 1..].is_empty());
                } else {
                    res.unwrap();
                    assert!(pos("/health/") < pos("ln -sfn"));
                }
            }
        }
        // SSH lost after the v5 commit: current still runs v4. Resume without migrating twice.
        let mut stale = live_runner(&settings, (5, 5));
        stale.old_binary = Some("/current/server/sbm");
        let stale = Arc::new(stale);
        let session = SshSession::with_runner("fixture.example.com", stale.clone()).unwrap();
        let mut opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        assert!(
            deploy_remote(&session, &settings, &opts)
                .unwrap_err()
                .contains("--migrate")
        );
        opts.migrate = true;
        deploy_remote(&session, &settings, &opts).unwrap();
        let calls = stale.calls.lock().unwrap();
        assert!(calls.iter().any(|c| c.contains("--after-migration")));
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("db migrate --json") || c.contains("_backup-db"))
        );
        fs::remove_dir_all(dir).unwrap();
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
        let idx_sbm = pos("sudo install -o root -g root -m 0755");
        let idx_runtime = pos(".deploy.tmp");
        let idx_units = pos("systemctl enable --now sbm.service");
        let idx_health = pos("/health/");
        let idx_apply = pos("_apply-node");
        let idx_gen_publish = pos("ln -sfn 'dep-000004'");

        assert!(idx_backup < idx_store);
        assert!(idx_store < idx_chown);
        assert!(idx_chown < idx_gen_stage);
        let drain = pos("sbm-sync.path sbm-sync.timer sbm-sync.service");
        assert!(idx_gen_stage < drain && drain < idx_sbm);
        assert!(!calls[idx_units].contains("sbm-sync"));
        assert!(idx_gen_publish < pos("enable --now sbm-sync.path sbm-sync.timer"));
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
        let probe = fail_calls
            .iter()
            .position(|c| c.contains("/sbm.prev.") && c.contains("db status --json"))
            .unwrap();
        assert!(
            fail_calls[probe + 1].contains("/sbm.prev.") && fail_calls[probe + 1].contains(".rb;")
        );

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

    #[test]
    fn deploy_migrate_accepts_pre_0_8_0_remote_runtime_floor() {
        let dir =
            std::env::temp_dir().join(format!("sbm-migrate-legacy-floor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (settings, _) = setup_fixture_repo(&dir);
        let mut raw = live_runner(&settings, (2, 1));
        raw.existing_remote_yaml = Some(
            "minimum_sbc_version: 0.2.0\nsing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  health_host: 127.0.0.1\n  health_port: 47070\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
                .into(),
        );
        let runner = Arc::new(raw);
        let session = SshSession::with_runner("fixture.example.com", runner).unwrap();
        let mut opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        opts.migrate = true;
        let res = deploy_remote(&session, &settings, &opts).unwrap();
        assert_eq!(res.generation_id, "dep-000004");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deploy_prunes_in_tree_database_dir_from_root_chown_and_preserves_0600() {
        let dir = std::env::temp_dir().join(format!("sbm-in-tree-db-perms-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (mut settings, _) = setup_fixture_repo(&dir);
        settings.database_path = PathBuf::from("data/sbm.db");
        let mut raw = live_runner(&settings, (3, 3));
        raw.existing_remote_yaml = Some(
            "sing_box_version: 1.14.10\ndatabase_path: /opt/sing-box-manager/data/sbm.db\nportal:\n  host: vpn.example.com\n  health_host: 127.0.0.1\n  health_port: 47070\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
                .into(),
        );
        let runner = Arc::new(raw);
        let session = SshSession::with_runner("fixture.example.com", runner.clone()).unwrap();
        let opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        deploy_remote(&session, &settings, &opts).unwrap();

        let calls = runner.calls.lock().unwrap();
        let lockdown = calls
            .iter()
            .find(|c| c.contains("-path '/opt/sing-box-manager/data' -prune"))
            .expect("expected in-tree state subtree to be pruned during root lockdown");
        assert!(
            !lockdown.contains("chown -R root:"),
            "in-tree DB lockdown must never run unpruned recursive chown root: {lockdown}"
        );
        assert!(
            !lockdown.contains("chmod -R "),
            "in-tree DB lockdown must never run unpruned recursive chmod: {lockdown}"
        );
        assert!(
            lockdown
                .contains("sudo find '/opt/sing-box-manager/data' -type f -exec chmod 0600 {} +"),
            "in-tree state files must stay 0600: {lockdown}"
        );

        // Reserved in-tree absolute paths (e.g. /opt/sing-box-manager/config/sbm.db) must be rejected.
        let mut bad_settings = settings.clone();
        bad_settings.database_path = PathBuf::from("/opt/sing-box-manager/config/sbm.db");
        let err = lock_down_remote_root(&session, &bad_settings, "/opt/sing-box-manager", true)
            .unwrap_err();
        assert!(err.contains("dedicated state directory"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }
}
