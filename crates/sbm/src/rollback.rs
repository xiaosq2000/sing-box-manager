//! One-click atomic VPS rollback (`sbm rollback <host> [--list | <rel>]`).
//!
//! Safety invariants:
//! - Preflights target release on the VPS (`manifest.json`, `server/sbm`, `server/sing-box`,
//!   `server/sing-box.service`) BEFORE touching any live file or service.
//! - Takes a WAL-safe pre-rollback SQLite hot backup as `sudo -u sbm` (zero root-owned WALs).
//! - Preserves live `sbm.db` (accounts/credentials/traffic) and live `web.subscription_secret`.
//! - Restores `server/sbm`, `runtime.yaml` snapshot (if present), `sing-box.service` (via
//!   `sbm sync --no-reload`), hardened systemd units, verifies `/health/` and Nginx, and ONLY
//!   then flips `releases/current`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use serde::Serialize;

use crate::config::{SERVICE_USER, ServerSettings, extract_preserved_subscription_secret};
use crate::deploy::{
    CutoverMutations, DEPLOY_SNAPSHOTS_DIR, DeploySnapshotMeta, REMOTE_RUNTIME_PREV_NAME,
    REMOTE_SBM_BINARY, REMOTE_SBM_BINARY_PREV, RemoteLiveState, auto_rollback_live_cutover,
    backup_remote_db_if_present, flip_active_release_symlink, install_and_verify_sing_box,
    resolve_remote_db_path, restart_and_verify_sbm, write_deploy_snapshot,
};
use crate::provision::{
    DEFAULT_REMOTE_ROOT, install_managed_units, install_nginx_log_redaction,
    update_nginx_upstream_port, validate_remote_root,
};
use crate::release::{
    MANIFEST_FILENAME, RELEASE_DIR_PREFIX, RELEASE_ID_SHORT_LEN, ReleaseManifest, SERVER_DIR_NAME,
    SERVER_SBM_FILENAME, validate_release_dir_name,
};
use crate::ssh::{SshSession, shell_quote};

/// Options controlling [`rollback_remote`].
#[derive(Debug, Clone)]
pub struct RollbackOptions {
    pub remote_root: String,
    /// Optional explicit target release (`rel-<12hex>` or bare `<12hex>`).
    /// When `None`, rolls back to the previous deployed release automatically.
    pub target: Option<String>,
    pub dry_run: bool,
}

impl Default for RollbackOptions {
    fn default() -> Self {
        Self {
            remote_root: DEFAULT_REMOTE_ROOT.to_string(),
            target: None,
            dry_run: false,
        }
    }
}

/// One retained release discovered on the VPS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteReleaseEntry {
    pub release_dir_name: String,
    pub active: bool,
    pub mtime_unix: u64,
    pub has_manifest: bool,
    pub has_sbm: bool,
    pub has_sing_box: bool,
    pub has_runtime_snapshot: bool,
    pub rollback_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbm_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_release: Option<String>,
}

/// Complete retained release inventory on the VPS (`sbm rollback <host> --list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteReleaseInventory {
    pub hostname: String,
    pub remote_root: String,
    pub current: Option<String>,
    pub releases: Vec<RemoteReleaseEntry>,
}

/// Summary returned by [`rollback_remote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RollbackResult {
    pub hostname: String,
    pub remote_root: String,
    pub from_release: Option<String>,
    pub to_release: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbm_version: Option<String>,
    pub restored_runtime_snapshot: bool,
    pub dry_run: bool,
}

/// Normalize a user-supplied release target (`rel-<12hex>` or bare `<12hex>`).
pub fn normalize_release_target(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let candidate = if trimmed.starts_with(RELEASE_DIR_PREFIX) {
        trimmed.to_string()
    } else {
        format!("{RELEASE_DIR_PREFIX}{trimmed}")
    };
    validate_release_dir_name(&candidate)?;
    Ok(candidate)
}

/// Inspect retained releases and deploy snapshots on the remote VPS.
pub fn list_remote_releases(
    session: &SshSession,
    remote_root_raw: &str,
) -> Result<RemoteReleaseInventory, String> {
    let remote_root = validate_remote_root(remote_root_raw)?;
    let releases_root = format!("{remote_root}/releases");
    let snaps_root = format!("{releases_root}/{DEPLOY_SNAPSHOTS_DIR}");
    let cur_link = format!("{releases_root}/current");

    // Run the entire discovery script inside `sudo sh` so non-root sudo-capable SSH users
    // can enumerate `<remote_root>/releases/rel-*` even when `<remote_root>` is `0750 root:sbm`.
    let inner_script = format!(
        "set -eu; \
         cur=''; \
         if test -L {cur}; then cur=$(basename \"$(readlink {cur})\"); fi; \
         printf 'CURRENT=%s\\n' \"$cur\"; \
         if ! test -d {rroot}; then exit 0; fi; \
         for d in {rroot}/rel-*; do \
           if ! test -d \"$d\" || test -L \"$d\"; then continue; fi; \
           name=$(basename \"$d\"); \
           mtime=$(stat -c '%Y' \"$d\" 2>/dev/null || echo 0); \
           hm=0; if test -f \"$d/{mf}\"; then hm=1; fi; \
           hsbm=0; if test -f \"$d/{srv}/{sbm}\"; then hsbm=1; fi; \
           hsb=0; if test -f \"$d/{srv}/sing-box\" && test -f \"$d/{srv}/sing-box.service\"; then hsb=1; fi; \
           hrt=0; if test -f {snaps}/\"$name\"/runtime.yaml; then hrt=1; fi; \
           mb64=''; \
           if test -f {snaps}/\"$name\"/meta.json; then \
             mb64=$(cat {snaps}/\"$name\"/meta.json | base64 | tr -d '\\n'); \
           fi; \
           printf 'REL\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' \"$name\" \"$mtime\" \"$hm\" \"$hsbm\" \"$hsb\" \"$hrt\" \"$mb64\"; \
         done",
        cur = shell_quote(&cur_link),
        rroot = shell_quote(&releases_root),
        mf = MANIFEST_FILENAME,
        srv = SERVER_DIR_NAME,
        sbm = SERVER_SBM_FILENAME,
        snaps = shell_quote(&snaps_root),
    );
    let cmd = format!("sudo sh -eu -c {}", shell_quote(&inner_script));
    let out = session.run_remote(&cmd, None)?;
    parse_remote_inventory(session.hostname(), &remote_root, &out.stdout)
}

fn parse_remote_inventory(
    hostname: &str,
    remote_root: &str,
    stdout: &str,
) -> Result<RemoteReleaseInventory, String> {
    let mut current: Option<String> = None;
    let mut releases: Vec<RemoteReleaseEntry> = Vec::new();

    for line in stdout.lines() {
        if let Some(val) = line.strip_prefix("CURRENT=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() && validate_release_dir_name(trimmed).is_ok() {
                current = Some(trimmed.to_string());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("REL\t") {
            let cols: Vec<&str> = rest.split('\t').collect();
            if cols.len() < 7 {
                continue;
            }
            let name = cols[0].trim().to_string();
            if validate_release_dir_name(&name).is_err() {
                continue;
            }
            let mtime_unix = cols[1].trim().parse::<u64>().unwrap_or(0);
            let has_manifest = cols[2].trim() == "1";
            let has_sbm = cols[3].trim() == "1";
            let has_sing_box = cols[4].trim() == "1";
            let has_runtime_snapshot = cols[5].trim() == "1";
            let meta_b64 = cols[6].trim();
            let meta: Option<DeploySnapshotMeta> = if meta_b64.is_empty() {
                None
            } else {
                STANDARD
                    .decode(meta_b64)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            };
            releases.push(RemoteReleaseEntry {
                active: current.as_deref() == Some(name.as_str()),
                release_dir_name: name,
                mtime_unix,
                has_manifest,
                has_sbm,
                has_sing_box,
                has_runtime_snapshot,
                rollback_ready: has_manifest && has_sbm && has_sing_box,
                sbm_version: meta.as_ref().and_then(|m| m.sbm_version.clone()),
                upstream_version: meta.as_ref().map(|m| m.upstream_version.clone()),
                deployed_at: meta.as_ref().map(|m| m.deployed_at.clone()),
                previous_release: meta.as_ref().and_then(|m| m.previous_release.clone()),
            });
        }
    }

    // Sort newest deployed_at / mtime first, tie-broken by release_dir_name desc.
    releases.sort_by(|a, b| {
        b.deployed_at
            .cmp(&a.deployed_at)
            .then_with(|| b.mtime_unix.cmp(&a.mtime_unix))
            .then_with(|| b.release_dir_name.cmp(&a.release_dir_name))
    });

    Ok(RemoteReleaseInventory {
        hostname: hostname.to_string(),
        remote_root: remote_root.to_string(),
        current,
        releases,
    })
}

/// Select the rollback target release from `inventory`.
pub fn select_rollback_target<'a>(
    inventory: &'a RemoteReleaseInventory,
    explicit: Option<&str>,
) -> Result<&'a RemoteReleaseEntry, String> {
    if let Some(raw) = explicit {
        let normalized = normalize_release_target(raw)?;
        let entry = inventory
            .releases
            .iter()
            .find(|r| r.release_dir_name == normalized)
            .ok_or_else(|| {
                format!(
                    "release {normalized} not found on {} under {}/releases; run `sbm rollback {} --list`",
                    inventory.hostname, inventory.remote_root, inventory.hostname
                )
            })?;
        if inventory.current.as_deref() == Some(entry.release_dir_name.as_str()) {
            return Err(format!(
                "release {} is already active on {}",
                entry.release_dir_name, inventory.hostname
            ));
        }
        return Ok(entry);
    }

    // Automatic selection: prefer `previous_release` recorded on the active release's snapshot.
    if let Some(ref cur_name) = inventory.current
        && let Some(cur_entry) = inventory
            .releases
            .iter()
            .find(|r| r.release_dir_name == *cur_name)
        && let Some(ref prev_name) = cur_entry.previous_release
        && prev_name != cur_name
        && let Some(prev_entry) = inventory
            .releases
            .iter()
            .find(|r| r.release_dir_name == *prev_name && r.rollback_ready)
    {
        return Ok(prev_entry);
    }

    // Fallback: newest previously-deployed, rollback-ready retained release other than current.
    // Requiring `deployed_at.is_some()` prevents bare `sbm rollback` from selecting a failed,
    // never-activated release directory left on disk after an aborted deploy.
    inventory
        .releases
        .iter()
        .find(|r| {
            inventory.current.as_deref() != Some(r.release_dir_name.as_str())
                && r.rollback_ready
                && r.deployed_at.is_some()
        })
        .ok_or_else(|| {
            format!(
                "no previously deployed rollback-ready release found on {} under {}/releases",
                inventory.hostname, inventory.remote_root
            )
        })
}

/// Execute a one-click atomic rollback on the remote VPS.
pub fn rollback_remote(
    session: &SshSession,
    opts: &RollbackOptions,
) -> Result<RollbackResult, String> {
    let remote_root = validate_remote_root(&opts.remote_root)?;
    let inventory = list_remote_releases(session, &remote_root)?;
    let target = select_rollback_target(&inventory, opts.target.as_deref())?.clone();

    if !target.rollback_ready {
        return Err(format!(
            "release {} on {} is incomplete (manifest={}, server/sbm={}, server/sing-box={}); refusing rollback",
            target.release_dir_name,
            session.hostname(),
            target.has_manifest,
            target.has_sbm,
            target.has_sing_box,
        ));
    }

    let releases_root = format!("{remote_root}/releases");
    let target_release_dir = format!("{releases_root}/{}", target.release_dir_name);
    let snap_dir = format!(
        "{releases_root}/{DEPLOY_SNAPSHOTS_DIR}/{}",
        target.release_dir_name
    );
    let generated_dir = format!("{remote_root}/config/generated");

    if opts.dry_run {
        println!(
            "[dry-run] rollback {} from {} to {} (restore_runtime_snapshot={})",
            session.hostname(),
            inventory.current.as_deref().unwrap_or("(none)"),
            target.release_dir_name,
            target.has_runtime_snapshot
        );
        return Ok(RollbackResult {
            hostname: session.hostname().to_string(),
            remote_root,
            from_release: inventory.current,
            to_release: target.release_dir_name,
            sbm_version: target.sbm_version,
            restored_runtime_snapshot: target.has_runtime_snapshot,
            dry_run: true,
        });
    }

    // 1. Verify target release manifest integrity and SHA-256 of bundled `server/sbm` &
    //    `server/sing-box` BEFORE touching any live file or executing any retained binary as root.
    verify_remote_target_release_integrity(session, &target_release_dir, &target.release_dir_name)?;

    // 2. Fail-closed read of live `runtime.yaml` to preserve `web.subscription_secret`,
    //    live `database_path`, and previous settings for recovery if rollback fails mid-cutover.
    let live_runtime_path = format!("{remote_root}/config/inventory/runtime.yaml");
    let live_yaml = read_remote_required_file(session, &live_runtime_path)?;
    let live_secret = extract_preserved_subscription_secret(&live_yaml)?;
    let live_settings =
        ServerSettings::load_from_yaml_str(&live_yaml, "remote:runtime.yaml", None)?;

    // 3. Take a WAL-safe pre-rollback SQLite hot backup (`sudo -u sbm`).
    let db_path = resolve_remote_db_path(&live_settings, &remote_root);
    backup_remote_db_if_present(
        session,
        &remote_root,
        &db_path,
        &format!("rollback-to-{}", target.release_dir_name),
    )?;

    // 4. Prepare target settings (restoring snapshot runtime.yaml if present while strictly
    //    preserving live `web.subscription_secret` AND live `database_path`).
    let (target_settings, merged_runtime_yaml) = if target.has_runtime_snapshot {
        let snap_yaml = read_remote_required_file(session, &format!("{snap_dir}/runtime.yaml"))?;
        let mut parsed =
            ServerSettings::load_from_yaml_str(&snap_yaml, "remote:snapshot/runtime.yaml", None)?;
        parsed.database_path = live_settings.database_path.clone();
        parsed.traffic_stats.database_path = live_settings.traffic_stats.database_path.clone();
        let merged = parsed.derive_remote_runtime_yaml(live_secret.as_deref())?;
        let effective = ServerSettings::load_from_yaml_str(
            &merged,
            "remote:merged-rollback-runtime.yaml",
            None,
        )?;
        (effective, Some(merged))
    } else {
        (live_settings.clone(), None)
    };
    let restored_runtime_snapshot = merged_runtime_yaml.is_some();

    // 5. Transactional live cutover with automatic self-healing back to the pre-rollback state
    //    if target `sing-box`, `sbm.service` `/health/`, or Nginx fails!
    let live_before = RemoteLiveState {
        current_release: inventory.current.clone(),
        has_sbm: true,
        has_runtime: true,
        previous_settings: Some(live_settings.clone()),
    };
    let mut mutated = CutoverMutations::default();
    let cutover_res: Result<(), String> = (|| {
        if let Some(ref merged) = merged_runtime_yaml {
            install_remote_runtime_yaml_with_backup(session, &remote_root, merged)?;
            mutated.runtime_yaml = true;
        }

        let bundled_sbm = format!("{target_release_dir}/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}");
        let install_sbm_cmd = format!(
            "set -eu; \
             if sudo test -f {bin}; then sudo cp -p {bin} {prev}; fi; \
             sudo install -o root -g root -m 0755 {src} {bin}",
            bin = shell_quote(REMOTE_SBM_BINARY),
            prev = shell_quote(REMOTE_SBM_BINARY_PREV),
            src = shell_quote(&bundled_sbm),
        );
        session.run_remote(&install_sbm_cmd, None)?;
        mutated.sbm_binary = true;

        install_and_verify_sing_box(
            session,
            &target_settings,
            &remote_root,
            &target_release_dir,
            &[],
            false,
        )?;
        mutated.sing_box = true;

        install_managed_units(session, &target_settings, &remote_root, false)?;
        mutated.units = true;

        restart_and_verify_sbm(session, &target_settings, false)?;

        update_nginx_upstream_port(session, &target_settings, false)?;
        mutated.nginx = true;
        install_nginx_log_redaction(session, false)?;
        Ok(())
    })();

    if let Err(rb_cutover_err) = cutover_res {
        if mutated.any() {
            match auto_rollback_live_cutover(
                session,
                &live_settings,
                &remote_root,
                &releases_root,
                &live_before,
                &mutated,
            ) {
                Ok(note) => {
                    return Err(format!(
                        "rollback to {} failed ({rb_cutover_err}); automatically restored previous live state ({note})",
                        target.release_dir_name
                    ));
                }
                Err(rec_err) => {
                    return Err(format!(
                        "rollback to {} failed ({rb_cutover_err}); automatic recovery ALSO failed: {rec_err}",
                        target.release_dir_name
                    ));
                }
            }
        }
        return Err(rb_cutover_err);
    }

    // 6. Flip `releases/current` -> target release ONLY after health + Nginx pass.
    flip_active_release_symlink(session, &releases_root, &target.release_dir_name, false)?;

    // 7. Restore snapshot metadata (`release-info.json`, `VERSION`, `deployment-info.json`)
    //    and update target snapshot's `previous_release` pointer so re-rollback works cleanly.
    let restore_meta_cmd = format!(
        "set -eu; \
         if sudo test -f {snap}/release-info.json; then \
           sudo install -o root -g {u} -m 0640 {snap}/release-info.json {gen}/release-info.json; \
         fi; \
         if sudo test -f {snap}/VERSION; then \
           sudo install -o root -g {u} -m 0644 {snap}/VERSION {root}/VERSION; \
         fi; \
         if sudo test -f {snap}/deployment-info.json; then \
           sudo install -o root -g {u} -m 0640 {snap}/deployment-info.json {gen}/deployment-info.json; \
         fi",
        snap = shell_quote(&snap_dir),
        u = shell_quote(SERVICE_USER),
        gen = shell_quote(&generated_dir),
        root = shell_quote(&remote_root),
    );
    session.run_remote(&restore_meta_cmd, None)?;

    let updated_meta = DeploySnapshotMeta {
        release_dir_name: target.release_dir_name.clone(),
        previous_release: inventory.current.clone(),
        sbm_version: target.sbm_version.clone(),
        upstream_version: target
            .upstream_version
            .clone()
            .unwrap_or_else(|| target_settings.sing_box_version.clone()),
        deployed_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        protocols: Vec::new(),
    };
    write_deploy_snapshot(
        session,
        &remote_root,
        &releases_root,
        &generated_dir,
        &updated_meta,
        false,
    )?;

    Ok(RollbackResult {
        hostname: session.hostname().to_string(),
        remote_root,
        from_release: inventory.current,
        to_release: target.release_dir_name,
        sbm_version: target.sbm_version,
        restored_runtime_snapshot,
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
    let prev = format!("{inv_dir}/{REMOTE_RUNTIME_PREV_NAME}");
    let tmp = format!("{inv_dir}/.runtime.yaml.rollback.tmp");

    let cmd = format!(
        "set -eu; \
         sudo install -d -o root -g {u} -m 0750 {dir}; \
         if sudo test -f {dst}; then sudo install -o root -g {u} -m 0640 {dst} {prev}; fi; \
         sudo tee {tmp} >/dev/null && sudo chown root:{u} {tmp} && sudo chmod 0640 {tmp} && sudo mv -f {tmp} {dst}",
        u = shell_quote(SERVICE_USER),
        dir = shell_quote(&inv_dir),
        dst = shell_quote(&dst),
        prev = shell_quote(&prev),
        tmp = shell_quote(&tmp),
    );
    session.run_remote(&cmd, Some(yaml_content.as_bytes()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::ssh::{CmdOutput, CmdRunner};

    struct ScriptedRollbackRunner {
        inventory_stdout: String,
        target_manifest_json: String,
        live_runtime_yaml: String,
        snap_runtime_yaml: String,
        calls: Mutex<Vec<String>>,
        stdin_payloads: Mutex<Vec<String>>,
    }

    impl CmdRunner for ScriptedRollbackRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            stdin_data: Option<&[u8]>,
        ) -> Result<CmdOutput, String> {
            let line = format!("{program} {}", args.join(" "));
            self.calls.lock().unwrap().push(line.clone());
            if let Some(bytes) = stdin_data {
                self.stdin_payloads
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(bytes).to_string());
            }

            if line.contains("CURRENT=%s") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: self.inventory_stdout.clone(),
                    stderr: String::new(),
                });
            }
            if line.contains("manifest.json") && line.contains("sudo cat") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: self.target_manifest_json.clone(),
                    stderr: String::new(),
                });
            }
            if line.contains(".deploy-snapshots") && line.contains("sudo cat") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: self.snap_runtime_yaml.clone(),
                    stderr: String::new(),
                });
            }
            if line.contains("config/inventory/runtime.yaml") && line.contains("sudo cat") {
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: self.live_runtime_yaml.clone(),
                    stderr: String::new(),
                });
            }
            Ok(CmdOutput::default())
        }
    }

    fn sample_runtime_yaml(port: u16, secret: &str) -> String {
        format!(
            "sing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  subscription_secret: {secret}\n  health_host: 127.0.0.1\n  health_port: {port}\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
        )
    }

    fn sample_verified_manifest() -> (String, String) {
        use crate::release::{EXECUTABLE_ARCHIVE_MODE, ManifestMember};
        let manifest = ReleaseManifest::build(
            "1.14.3".to_string(),
            vec![
                ManifestMember {
                    arcname: SERVER_SBM_FILENAME.to_string(),
                    mode: EXECUTABLE_ARCHIVE_MODE,
                    sha256: "a".repeat(64),
                    size: 100,
                    src: "server/sbm".to_string(),
                },
                ManifestMember {
                    arcname: "sing-box".to_string(),
                    mode: EXECUTABLE_ARCHIVE_MODE,
                    sha256: "b".repeat(64),
                    size: 200,
                    src: "server/sing-box".to_string(),
                },
            ],
            Vec::new(),
            vec!["a".repeat(64), "b".repeat(64)],
        )
        .unwrap();
        let dir_name = format!("{RELEASE_DIR_PREFIX}{}", &manifest.release_id[..12]);
        (dir_name, manifest.to_pretty_json().unwrap())
    }

    #[test]
    fn rollback_lists_selects_previous_preserves_secret_and_follows_strict_order() {
        let (old_rel, old_manifest_json) = sample_verified_manifest();
        let meta_new = DeploySnapshotMeta {
            release_dir_name: "rel-bbbbbbbbbbbb".to_string(),
            previous_release: Some(old_rel.clone()),
            sbm_version: Some("1.0.1".to_string()),
            upstream_version: "1.14.3".to_string(),
            deployed_at: "2026-12-09T12:00:00Z".to_string(),
            protocols: Vec::new(),
        };
        let meta_old = DeploySnapshotMeta {
            release_dir_name: old_rel.clone(),
            previous_release: None,
            sbm_version: Some("1.0.0".to_string()),
            upstream_version: "1.14.3".to_string(),
            deployed_at: "2026-12-08T12:00:00Z".to_string(),
            protocols: Vec::new(),
        };
        let b64_new = STANDARD.encode(serde_json::to_vec(&meta_new).unwrap());
        let b64_old = STANDARD.encode(serde_json::to_vec(&meta_old).unwrap());
        let inv_stdout = format!(
            "CURRENT=rel-bbbbbbbbbbbb\n\
             REL\trel-bbbbbbbbbbbb\t1765281600\t1\t1\t1\t1\t{b64_new}\n\
             REL\t{old_rel}\t1765195200\t1\t1\t1\t1\t{b64_old}\n"
        );

        let runner = Arc::new(ScriptedRollbackRunner {
            inventory_stdout: inv_stdout,
            target_manifest_json: old_manifest_json,
            live_runtime_yaml: sample_runtime_yaml(47072, "live-kept-secret"),
            snap_runtime_yaml: sample_runtime_yaml(47071, "stale-old-secret"),
            calls: Mutex::new(Vec::new()),
            stdin_payloads: Mutex::new(Vec::new()),
        });
        let session = SshSession::with_runner("vps.example.com", runner.clone()).unwrap();

        let inv = list_remote_releases(&session, DEFAULT_REMOTE_ROOT).unwrap();
        assert_eq!(inv.current.as_deref(), Some("rel-bbbbbbbbbbbb"));
        assert_eq!(inv.releases.len(), 2);
        assert!(inv.releases[0].active);
        assert_eq!(inv.releases[1].sbm_version.as_deref(), Some("1.0.0"));

        let res = rollback_remote(&session, &RollbackOptions::default()).unwrap();
        assert_eq!(res.from_release.as_deref(), Some("rel-bbbbbbbbbbbb"));
        assert_eq!(res.to_release, old_rel);
        assert!(res.restored_runtime_snapshot);

        // Live subscription_secret MUST be preserved even if snapshot had an older secret,
        // and target port 47071 must be restored!
        let payloads = runner.stdin_payloads.lock().unwrap();
        let written_rt = payloads
            .iter()
            .find(|p| p.contains("sing_box_version:"))
            .expect("runtime.yaml payload");
        assert!(written_rt.contains("live-kept-secret"));
        assert!(!written_rt.contains("stale-old-secret"));
        assert!(written_rt.contains("health_port: 47071"));

        let calls = runner.calls.lock().unwrap();
        let pos = |needle: &str| {
            calls
                .iter()
                .position(|c| c.contains(needle))
                .unwrap_or_else(|| panic!("expected command containing {needle:?}"))
        };
        let idx_verify = pos("sha256sum -c -");
        let idx_backup = pos("_backup-db");
        let idx_rt = pos(".runtime.yaml.rollback.tmp");
        let idx_sbm = pos(&format!("{old_rel}/server/sbm"));
        let idx_sb = pos("server-install.sh");
        let idx_health = pos("127.0.0.1:47071/health/");
        let idx_nginx = pos("proxy_pass http://127.0.0.1:47071;");
        let idx_flip = pos(&format!("ln -sfn '{old_rel}'"));

        assert!(idx_verify < idx_backup);
        assert!(idx_backup < idx_rt);
        assert!(idx_rt < idx_sbm);
        assert!(idx_sbm < idx_sb);
        assert!(idx_sb < idx_health);
        assert!(idx_health < idx_nginx);
        assert!(idx_nginx < idx_flip);
    }

    #[test]
    fn normalize_target_and_reject_incomplete_unverified_or_active_target() {
        assert_eq!(
            normalize_release_target("aaaaaaaaaaaa").unwrap(),
            "rel-aaaaaaaaaaaa"
        );
        assert_eq!(
            normalize_release_target("rel-aaaaaaaaaaaa").unwrap(),
            "rel-aaaaaaaaaaaa"
        );
        assert!(normalize_release_target("../escape").is_err());

        // rel-cccccccccccc has files on disk but NO deploy snapshot (simulating a failed/uncommitted deploy)
        // -> bare automatic rollback must refuse to select it!
        let inv_stdout = "CURRENT=rel-bbbbbbbbbbbb\n\
                          REL\trel-cccccccccccc\t300\t1\t1\t1\t0\t\n\
                          REL\trel-bbbbbbbbbbbb\t200\t1\t1\t1\t1\t\n\
                          REL\trel-aaaaaaaaaaaa\t100\t1\t0\t1\t0\t\n"
            .to_string();
        let runner = Arc::new(ScriptedRollbackRunner {
            inventory_stdout: inv_stdout,
            target_manifest_json: String::new(),
            live_runtime_yaml: sample_runtime_yaml(47071, "sec"),
            snap_runtime_yaml: String::new(),
            calls: Mutex::new(Vec::new()),
            stdin_payloads: Mutex::new(Vec::new()),
        });
        let session = SshSession::with_runner("vps.example.com", runner).unwrap();

        // Bare rollback refuses un-snapshotted failed deploy candidate.
        assert!(
            rollback_remote(&session, &RollbackOptions::default())
                .unwrap_err()
                .contains("no previously deployed")
        );

        // Active release rejected.
        assert!(
            rollback_remote(
                &session,
                &RollbackOptions {
                    target: Some("rel-bbbbbbbbbbbb".to_string()),
                    ..RollbackOptions::default()
                },
            )
            .unwrap_err()
            .contains("already active")
        );

        // Incomplete release (missing server/sbm) rejected fail-closed.
        assert!(
            rollback_remote(
                &session,
                &RollbackOptions {
                    target: Some("rel-aaaaaaaaaaaa".to_string()),
                    ..RollbackOptions::default()
                },
            )
            .unwrap_err()
            .contains("incomplete")
        );
    }
}
