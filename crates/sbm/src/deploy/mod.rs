//! Deploy immutable generations, verifying local artifacts and probing the live
//! runtime and target binary's database compatibility before provisioning.
//!
//! Same-schema cutovers start sbm first for ACME and may automatically roll back.
//! A migration stops the dataplane before writers and verifies the offline hot backup.
//! From the migration request onward, preserve recovery material even on a lost
//! SSH reply. Start the new dataplane before sbm; publish only after health checks.

mod cutover;
mod edge;
mod generation;
mod migrate;
mod stage;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::Serialize;

pub use cutover::build_node_apply_command;
use cutover::run_live_cutover;
pub(crate) use cutover::{
    CutoverMutations, apply_and_verify_sing_box, auto_rollback_live_cutover,
    flip_active_generation_symlinks, install_sbm_binary_for_cutover, restart_and_verify_sbm,
};
pub use edge::deploy_edge;
pub(crate) use edge::{CutoverSource, EdgeCutover};
pub use generation::{
    DEPLOYMENTS_DIR_NAME, DeploymentGenerationMeta, DeploymentRole, GENERATION_DIR_PREFIX,
    format_generation_id, normalize_release_dir_arg, parse_generation_sequence,
    validate_generation_dir_name,
};
pub(crate) use migrate::{
    BackupKind, RECOVERY, RESUME, RemoteLiveState, backup_remote_db, migration_pending,
    require_matching_schema,
};
use migrate::{
    Candidate, MigrationPlan, marker_path, migrate_remote, probe_remote_live_state, probe_schema,
};
pub(crate) use stage::resolve_remote_db_path;
use stage::{
    lock_down_remote_root, remote_preflight, stage_deployment_generation,
    sync_referenced_payloads_and_release_dir,
};
pub use stage::{verify_local_portal_client_release, verify_local_release_artifacts};

use crate::config::{SERVICE_USER, ServerSettings};
use crate::provision::{
    DEFAULT_REMOTE_ROOT, ProvisionOptions, prepare_remote, start_sync_activators,
    validate_remote_root,
};
use crate::release::{
    PAYLOAD_DIR_NAME, SERVER_DIR_NAME, SERVER_SBM_FILENAME, STORE_DIR_NAME,
    resolve_latest_release_dir_name, resolve_under_root,
};
use crate::ssh::{SshSession, shell_quote};

pub const REMOTE_SBM_BINARY: &str = "/usr/local/bin/sbm";
pub const REMOTE_RUNTIME_PREV_NAME: &str = "runtime.yaml.prev";
pub const DB_BACKUPS_KEEP: usize = 5;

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
    /// Public keys trusted to verify `client/manifest.json.sig` before Portal deployment.
    pub trusted_public_keys: Vec<String>,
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
            trusted_public_keys: sbm_crypto::TRUSTED_MANIFEST_PUBLIC_KEYS
                .iter()
                .map(|k| (*k).to_string())
                .collect(),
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
    verify_local_portal_client_release(
        &release_dir_name,
        &local_release_dir,
        &manifest,
        &opts.trusted_public_keys,
    )?;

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
            (db, _) if db > 0 && db < crate::store::MIN_SUPPORTED_SCHEMA_VERSION => {
                return Err(format!(
                    "unsupported legacy sbm.db schema version {db}: minimum supported schema is v{}",
                    crate::store::MIN_SUPPORTED_SCHEMA_VERSION
                ));
            }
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
    if let Err(deploy_err) = cutover_res {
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
    start_sync_activators(session, opts.dry_run)?;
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

#[cfg(test)]
mod tests;
