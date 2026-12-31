//! One-click atomic VPS rollback (`sbm rollback [host] [--list] [--to <dep-id|rel-id>]`)
//! backed by sequential immutable deployment generations (`deployments/dep-<seq>/`).
//!
//! Because each deployment generation snapshots `{ release_dir_name, runtime.yaml, meta.json }`
//! under its own `dep-<seq>/` directory, `sbm rollback` atomically reverts BOTH binary upgrades
//! AND config-only deployments!

mod inventory;

pub use inventory::{
    RemoteGenerationEntry, RemoteGenerationInventory, RollbackOptions, RollbackResult,
    RollbackSelector, list_remote_generations, parse_rollback_selector, select_rollback_generation,
};

use crate::config::{SERVICE_USER, ServerSettings};
use crate::deploy::{
    BackupKind, CutoverMutations, DEPLOYMENTS_DIR_NAME, RECOVERY, RESUME, RemoteLiveState,
    apply_and_verify_sing_box, auto_rollback_live_cutover, backup_remote_db,
    flip_active_generation_symlinks, install_sbm_binary_for_cutover, migration_pending,
    require_matching_schema, resolve_remote_db_path, restart_and_verify_sbm,
    validate_generation_dir_name,
};
use crate::provision::{install_managed_units, validate_remote_root};
use crate::release::{
    MANIFEST_FILENAME, RELEASE_DIR_PREFIX, RELEASE_ID_SHORT_LEN, ReleaseManifest, SERVER_DIR_NAME,
    SERVER_SBM_FILENAME,
};
use crate::ssh::{SshSession, shell_quote};

pub(crate) fn verify_portal_runtime_compatibility(
    session: &SshSession,
    binary: &str,
    raw_runtime_yaml: Option<&str>,
    settings: &ServerSettings,
) -> Result<(), String> {
    let mut notes = settings.has_node_notes();
    let mut contact = settings.has_portal_contact();
    // When raw_runtime_yaml is supplied (deploy derived YAML or rollback historical snapshot),
    // derive node-quota and quota_sync capabilities strictly from keys actually written in YAML so
    // rolling back to a historical snapshot never falsely requires newer capabilities, while a
    // snapshot containing an explicit `quota_sync` block (even with `interval: 15m`) still fails
    // closed against binaries with `deny_unknown_fields`.
    let mut quota = raw_runtime_yaml.is_none() && settings.has_node_quota_fields();
    let mut quota_sync_interval =
        raw_runtime_yaml.is_none() && settings.has_custom_quota_sync_interval();
    // Rollback preserves the original keys, even those normalized away by validation.
    if let Some(raw) = raw_runtime_yaml {
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(raw)
            .map_err(|_| "cannot inspect runtime.yaml for required capabilities")?;
        crate::config::reject_tagged_yaml_keys(&yaml, "runtime.yaml")?;
        contact |= yaml["portal"].get("contact").is_some();
        quota_sync_interval |= yaml.get("quota_sync").is_some();
        if let Some(nodes) = yaml["nodes"].as_mapping() {
            for node in nodes.values() {
                notes |= node.get("note").is_some();
                quota |= [
                    "billing_day",
                    "plan_total",
                    "plan_total_bytes",
                    "privileged_reserve",
                    "protection_source",
                ]
                .iter()
                .any(|key| node.get(*key).is_some());
            }
        }
    }
    if !notes && !contact && !quota && !quota_sync_interval {
        return Ok(());
    }

    #[derive(serde::Deserialize)]
    struct Capabilities {
        schema_version: u32,
        runtime_fields: Vec<String>,
    }
    let command = format!(
        "sudo -n -u sbm {} _runtime-capabilities",
        shell_quote(binary)
    );
    let quota_sync_error = "target sbm lacks confirmed support for quota_sync.interval; upgrade sbm or use default 15m interval";
    let quota_error = "target sbm lacks confirmed support for nodes.quota; upgrade sbm or select a snapshot without node quota fields";
    let note_error = "target sbm cannot read nodes.<id>.note in runtime.yaml";
    let contact_error = "target sbm lacks confirmed support for portal.contact; upgrade sbm or remove portal.contact";
    let out = session.run_remote_raw(&command, None)?;
    if !out.success() {
        if out.exit_code == 2 {
            if quota_sync_interval {
                return Err(quota_sync_error.into());
            }
            if quota {
                return Err(quota_error.into());
            }
            if contact {
                return Err(contact_error.into());
            }
            // v0.13.x and v0.14 support notes but predate the machine-readable probe.
            return supports_node_notes(session, binary)?
                .then_some(())
                .ok_or_else(|| note_error.into());
        }
        let detail = out.stderr.trim();
        return Err(if detail.is_empty() {
            format!(
                "remote sbm _runtime-capabilities probe failed with exit code {}",
                out.exit_code
            )
        } else {
            format!(
                "remote sbm _runtime-capabilities probe failed (exit {}): {detail}",
                out.exit_code
            )
        });
    }
    // Serde also accepts a positional array for a struct; the wire format is an object.
    if !out.stdout.trim_start().starts_with('{') {
        return Err("invalid sbm _runtime-capabilities response".into());
    }
    let caps: Capabilities = serde_json::from_str(&out.stdout)
        .map_err(|_| "invalid sbm _runtime-capabilities response")?;
    if caps.schema_version != 1 {
        return Err("unsupported sbm _runtime-capabilities schema".into());
    }
    if quota_sync_interval
        && !caps
            .runtime_fields
            .iter()
            .any(|field| field == "quota_sync.interval")
    {
        return Err(quota_sync_error.into());
    }
    if quota
        && !caps
            .runtime_fields
            .iter()
            .any(|field| field == "nodes.quota")
    {
        return Err(quota_error.into());
    }
    if contact
        && !caps
            .runtime_fields
            .iter()
            .any(|field| field == "portal.contact")
    {
        return Err(contact_error.into());
    }
    if notes
        && !caps
            .runtime_fields
            .iter()
            .any(|field| field == "nodes.note")
    {
        return Err(note_error.into());
    }
    Ok(())
}

fn supports_node_notes(session: &SshSession, binary: &str) -> Result<bool, String> {
    let out = session.run_remote(
        &format!("sudo -n -u sbm {} check --help", shell_quote(binary)),
        None,
    )?;
    Ok(out
        .stdout
        .split(|c: char| !c.is_alphabetic())
        .any(|word| word == "notes"))
}

fn supports_edge_access(session: &SshSession, binary: &str) -> Result<bool, String> {
    let out = session.run_remote(
        &format!("sudo -n -u sbm {} sync --help", shell_quote(binary)),
        None,
    )?;
    Ok(out.stdout.split_whitespace().any(|s| s == "--node"))
}
fn check_rollback_schema(session: &SshSession, dir: &str, db: &str) -> Result<i64, String> {
    let binary = format!("{dir}/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}");
    require_matching_schema(session, db, &binary)
}

fn patch_database_path(raw: &str, db: &str) -> Result<String, String> {
    use serde_yaml_ng::Value;
    let mut value: Value = serde_yaml_ng::from_str(raw).map_err(|_| "invalid snapshot YAML")?;
    value
        .as_mapping_mut()
        .ok_or("expected a snapshot mapping")?
        .insert(
            Value::String("database_path".into()),
            Value::String(db.into()),
        );
    serde_yaml_ng::to_string(&value).map_err(|_| "cannot serialize patched snapshot".into())
}

/// Restore only a retained binary and runtime. Authorization always comes from Portal.
pub fn rollback_edge_remote(
    edge: &SshSession,
    portal: &SshSession,
    s: &ServerSettings,
    id: &str,
    opts: &RollbackOptions,
) -> Result<RollbackResult, String> {
    use crate::{
        deploy::{CutoverSource, DeploymentRole, EdgeCutover},
        edge::{EdgeRuntimeConfig, remote},
    };
    s.require_explicit_edge_access(id)?;
    if id == s.portal_node_id() {
        return Err("expected non-Portal target".into());
    }
    let root = validate_remote_root(&opts.remote_root)?;
    remote::verified_portal(s, portal)?;
    let state = remote::state(edge, id, &root)?;
    let inv = list_remote_generations(edge, &root)?;
    let source = inv
        .current_generation
        .as_deref()
        .ok_or("missing active edge generation")?;
    validate_generation_dir_name(source)?;
    if state.current_generation.as_deref() != Some(source)
        || !inv.generations.iter().any(|g| {
            g.active
                && g.role == DeploymentRole::Edge
                && g.node_id.as_deref().is_none_or(|n| n == id)
        })
    {
        return Err("incompatible active edge generation".into());
    }
    let target = select_rollback_generation(&inv, opts.target.as_deref())?.clone();
    if target.role != DeploymentRole::Edge
        || target.node_id.as_deref().is_some_and(|n| n != id)
        || !target.rollback_ready
    {
        return Err("incomplete or incompatible edge rollback target".into());
    }
    let release = format!("{root}/releases/{}", target.release_dir_name);
    verify_remote_target_release_integrity(edge, &release, &target.release_dir_name)?;
    let yaml = read_remote_required_file(
        edge,
        &format!("{root}/deployments/{}/runtime.yaml", target.generation_id),
    )?;
    let cfg: EdgeRuntimeConfig =
        serde_yaml_ng::from_str(&yaml).map_err(|_| "invalid edge generation runtime")?;
    cfg.validate()?;
    cfg.validate_installed_paths()?;
    if cfg.node_id != id {
        return Err("edge rollback runtime node_id mismatch".into());
    }
    let help = edge.run_remote(
        &format!(
            "sudo -n -u sbm {} _apply-edge --help",
            shell_quote(&format!("{release}/server/sbm"))
        ),
        None,
    )?;
    if !help.stdout.contains("--allow-spec-drift") {
        return Err("target sbm lacks rollback capability --allow-spec-drift".into());
    }
    let live = remote::digest(portal, id).map_err(|e| {
        format!("edge node '{id}' is absent from portal inventory or its node_secrets cannot be verified; refusing to roll back or start with stale authorization: {e}")
    })?;
    if cfg.node.snell_port.is_some() {
        remote::live_roster(portal, id)?.render_for(&cfg, true)?;
    }
    if live.node_spec_digest != cfg.node_spec_digest() {
        eprintln!(
            "WARNING: Edge {id} rollback node_spec_digest differs from Portal; status will show drift until redeployed"
        );
    }
    if !opts.dry_run {
        EdgeCutover {
            edge,
            portal,
            root: &root,
            generation_id: &target.generation_id,
            remote_release: &release,
            cfg: &cfg,
            yaml: &yaml,
        }
        .run(CutoverSource::RollbackFrom(source))?;
    }
    Ok(RollbackResult {
        hostname: edge.hostname().into(),
        remote_root: root,
        from_generation: inv.current_generation,
        to_generation: target.generation_id,
        from_release: inv.current_release,
        to_release: target.release_dir_name,
        sbm_version: target.sbm_version,
        dry_run: opts.dry_run,
    })
}

/// Execute a one-click atomic generation rollback on the remote VPS.
pub fn rollback_remote(
    session: &SshSession,
    opts: &RollbackOptions,
) -> Result<RollbackResult, String> {
    let remote_root = validate_remote_root(&opts.remote_root)?;
    let inventory = list_remote_generations(session, &remote_root)?;
    let target = select_rollback_generation(&inventory, opts.target.as_deref())?.clone();

    if target.role != crate::deploy::DeploymentRole::Portal {
        return Err("edge rollback requires a matching workstation inventory and Portal".into());
    }
    if !target.rollback_ready {
        return Err(format!(
            "generation {} ({}) on {} is incomplete or incompatible (runtime.yaml={}, manifest={}, server/sbm={}, server/sing-box={}); {RECOVERY}",
            target.generation_id,
            target.release_dir_name,
            session.hostname(),
            target.has_runtime_yaml,
            target.has_manifest,
            target.has_sbm,
            target.has_sing_box,
        ));
    }

    let releases_root = format!("{remote_root}/releases");
    let deployments_root = format!("{remote_root}/{DEPLOYMENTS_DIR_NAME}");
    let target_release_dir = format!("{releases_root}/{}", target.release_dir_name);
    let target_gen_dir = format!("{deployments_root}/{}", target.generation_id);

    // 1. Cryptographically verify target release manifest and SHA-256 of `server/sbm` + `server/sing-box`.
    verify_remote_target_release_integrity(session, &target_release_dir, &target.release_dir_name)?;

    // 2. Read live `runtime.yaml` to preserve `database_path` and capture previous settings for recovery.
    let live_runtime_path = format!("{remote_root}/config/inventory/runtime.yaml");
    let live_yaml = read_remote_required_file(session, &live_runtime_path)?;
    let live_settings =
        ServerSettings::load_existing_remote_yaml_str(&live_yaml, "remote:runtime.yaml")?;

    crate::identity::HostIdentity::new(
        crate::deploy::DeploymentRole::Portal,
        live_settings.portal_node_id(),
    )
    .verify(session)?;
    let db_path = resolve_remote_db_path(&live_settings, &remote_root);
    if migration_pending(session, &db_path)? {
        return Err(RESUME.into());
    }
    let schema = check_rollback_schema(session, &target_release_dir, &db_path)?;
    let snap_yaml = read_remote_required_file(session, &format!("{target_gen_dir}/runtime.yaml"))?;
    let merged_runtime_yaml = patch_database_path(&snap_yaml, &db_path)?;
    let target_settings = ServerSettings::load_existing_remote_yaml_str(
        &merged_runtime_yaml,
        "remote:merged-rollback-runtime.yaml",
    )?;
    let target_binary = format!("{target_release_dir}/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}");
    if live_settings.portal_node_id() != target_settings.portal_node_id()
        || target
            .node_id
            .as_deref()
            .is_some_and(|id| id != live_settings.portal_node_id())
    {
        return Err("rollback node_id differs from live Portal".into());
    }
    verify_portal_runtime_compatibility(
        session,
        &target_binary,
        Some(&merged_runtime_yaml),
        &target_settings,
    )?;
    if (live_settings.nodes.len() > 1
        || target_settings.nodes.len() > 1
        || target_settings.portal_node().access.is_some())
        && !supports_edge_access(session, &target_binary)?
    {
        return Err("unsafe downgrade: database v4 compatibility does not imply runtime or authorization compatibility. Stop and verify all Edge dataplanes, remove edges and access fields from inventory, deploy the single-node Portal, then roll back to a compatible single-node generation.".into());
    }
    if !crate::provision::supports_reconcile(session, &target_binary)? {
        // Only pre-v4 databases are guaranteed not to contain quota intent.
        let configured = if schema >= 4 {
            let cmd = format!(
                "sudo -u {SERVICE_USER} env SBM_LOCAL=1 /usr/local/bin/sbm --config {} quota status --json",
                shell_quote(&live_runtime_path)
            );
            let out = session.run_remote(&cmd, None)?;
            serde_json::from_str::<serde_json::Value>(&out.stdout)
                .map_err(|_| "invalid quota status")?["quota_configured"]
                .as_bool()
                .ok_or("cannot verify quota configuration")?
        } else {
            false
        };
        if configured
            || live_settings.any_node_has_privileged_reserve()
            || target_settings.any_node_has_privileged_reserve()
        {
            return Err(
                "rollback target lacks sync --reconcile; quota enforcement is configured".into(),
            );
        }
    }
    if opts.dry_run {
        eprintln!(
            "[dry-run] rollback {} from {} ({}) to {} ({})",
            session.hostname(),
            inventory.current_generation.as_deref().unwrap_or("(none)"),
            inventory.current_release.as_deref().unwrap_or("(none)"),
            target.generation_id,
            target.release_dir_name,
        );
        return Ok(RollbackResult {
            hostname: session.hostname().to_string(),
            remote_root,
            from_generation: inventory.current_generation,
            to_generation: target.generation_id,
            from_release: inventory.current_release,
            to_release: target.release_dir_name,
            sbm_version: target.sbm_version,
            dry_run: true,
        });
    }

    backup_remote_db(
        session,
        &remote_root,
        &db_path,
        BackupKind::Ordinary(&format!("rollback-to-{}", target.generation_id)),
    )?;

    // 5. Transactional live cutover with automatic self-healing recovery on failure.
    let live_before = RemoteLiveState {
        current_release: inventory.current_release.clone(),
        current_generation: inventory.current_generation.clone(),
        max_generation_seq: target.sequence,
        has_sbm: true,
        has_runtime: true,
        previous_settings: Some(live_settings.clone()),
    };
    let mut mutated = CutoverMutations::default();
    mutated.backup_sbm(session)?;
    mutated.backup_runtime(session, &remote_root)?;
    let cutover_res: Result<(), String> = (|| {
        crate::provision::drain_sync(session)?;
        mutated.runtime_yaml = true;
        install_remote_runtime_yaml_with_backup(session, &remote_root, &merged_runtime_yaml)?;

        install_sbm_binary_for_cutover(session, &target_release_dir, false)?;

        mutated.units = true;
        let capable = install_managed_units(session, &target_settings, &remote_root, false)?;

        restart_and_verify_sbm(session, &target_settings, false)?;

        mutated.sing_box = true;
        apply_and_verify_sing_box(session, &remote_root, &target_release_dir, false)?;

        mutated.symlinks = true;
        flip_active_generation_symlinks(
            session,
            &releases_root,
            &deployments_root,
            &target.generation_id,
            &target.release_dir_name,
            inventory.current_generation.as_deref(),
        )?;

        crate::provision::start_sync_activators(session, capable, false)
    })();

    if let Err(rb_cutover_err) = cutover_res {
        if mutated.any() {
            match auto_rollback_live_cutover(
                session,
                &live_settings,
                &remote_root,
                &releases_root,
                &deployments_root,
                &live_before,
                &mutated,
            ) {
                Ok(note) => {
                    return Err(format!(
                        "rollback to {} failed ({rb_cutover_err}); automatically restored previous live state ({note})",
                        target.generation_id
                    ));
                }
                Err(rec_err) => {
                    return Err(format!(
                        "rollback to {} failed ({rb_cutover_err}); automatic recovery ALSO failed: {rec_err}",
                        target.generation_id
                    ));
                }
            }
        }
        return Err(rb_cutover_err);
    }

    mutated.discard_backup(session);
    Ok(RollbackResult {
        hostname: session.hostname().to_string(),
        remote_root,
        from_generation: inventory.current_generation,
        to_generation: target.generation_id,
        from_release: inventory.current_release,
        to_release: target.release_dir_name,
        sbm_version: target.sbm_version,
        dry_run: false,
    })
}

fn verify_remote_target_release_integrity(
    session: &SshSession,
    target_release_dir: &str,
    expected_dir_name: &str,
) -> Result<(), String> {
    let manifest_raw = read_remote_required_file(
        session,
        &format!("{target_release_dir}/{MANIFEST_FILENAME}"),
    )?;
    let manifest = ReleaseManifest::parse_and_verify(&manifest_raw).map_err(|err| {
        format!("remote target release {expected_dir_name} manifest failed verification: {err}")
    })?;
    let expected_from_id = format!(
        "{RELEASE_DIR_PREFIX}{}",
        &manifest.release_id[..RELEASE_ID_SHORT_LEN]
    );
    if expected_from_id != expected_dir_name {
        return Err(format!(
            "remote target release directory {expected_dir_name} does not match manifest release_id ({expected_from_id})"
        ));
    }

    let mut checks = Vec::new();
    for required_member in [SERVER_SBM_FILENAME, "sing-box"] {
        let member = manifest
            .server_members
            .iter()
            .find(|m| m.arcname == required_member)
            .ok_or_else(|| {
                format!(
                    "target release {expected_dir_name} manifest is missing server member {required_member:?}"
                )
            })?;
        let rel_path = if member.src.is_empty() {
            format!("{SERVER_DIR_NAME}/{required_member}")
        } else {
            member.src.clone()
        };
        if rel_path != format!("{SERVER_DIR_NAME}/{required_member}") {
            return Err("noncanonical server member path".into());
        }
        let remote_file = format!("{target_release_dir}/{rel_path}");
        checks.push(format!("{}  {remote_file}", member.sha256));
    }
    let check_payload = format!("{}\n", checks.join("\n"));
    session
        .run_remote("sudo sha256sum -c - >/dev/null", Some(check_payload.as_bytes()))
        .map_err(|err| {
            format!(
                "target release {expected_dir_name} failed remote SHA-256 verification before rollback: {err}"
            )
        })?;
    Ok(())
}

fn read_remote_required_file(session: &SshSession, remote_path: &str) -> Result<String, String> {
    let out = session.run_remote(
        &format!(
            "set -eu; sudo test -f {p} && sudo cat {p}",
            p = shell_quote(remote_path)
        ),
        None,
    )?;
    Ok(out.stdout)
}

fn install_remote_runtime_yaml_with_backup(
    session: &SshSession,
    remote_root: &str,
    yaml_content: &str,
) -> Result<(), String> {
    let inv_dir = format!("{remote_root}/config/inventory");
    let dst = format!("{inv_dir}/runtime.yaml");
    let tmp = format!("{inv_dir}/.runtime.yaml.rollback.tmp");

    let cmd = format!(
        "set -eu; \
         sudo install -d -o root -g {u} -m 0750 {dir}; \
         sudo tee {tmp} >/dev/null; \
         sudo chown root:{u} {tmp}; \
         sudo chmod 0640 {tmp}; \
         sudo mv -f {tmp} {dst}",
        u = shell_quote(SERVICE_USER),
        dir = shell_quote(&inv_dir),
        dst = shell_quote(&dst),
        tmp = shell_quote(&tmp),
    );
    session.run_remote(&cmd, Some(yaml_content.as_bytes()))?;
    Ok(())
}

#[cfg(test)]
mod tests;
