use std::fs;

use chrono::Utc;

use super::{
    DeploymentGenerationMeta, REMOTE_SBM_BINARY, RESUME, RemoteLiveState, migration_pending,
    require_matching_schema, resolve_remote_db_path,
};
use crate::config::{HttpsMode, SERVICE_USER, ServerSettings};
use crate::provision::{install_managed_units, loopback_url_host, start_sync_activators};
use crate::release::{
    RENDERED_CONFIG_MODE, SERVER_DIR_NAME, SERVER_SBM_FILENAME, write_file_with_mode,
};
use crate::ssh::{SshSession, shell_quote};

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
pub(super) fn run_live_cutover(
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
