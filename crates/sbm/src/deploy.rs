//! Atomic VPS deployment (`sbm deploy <host>`) shipping the static Rust `sbm` binary,
//! content-addressed `releases/` store, and 3 hardened systemd units (zero Nginx, zero Certbot,
//! zero Python), with pre-deploy SQLite hot backups, per-release snapshots, and automatic rollback.
//!
//! Strict safety & ordering invariants:
//! 1. Local preflight: bind `release-info.json` to `manifest.json` (`ReleaseManifest::load_and_verify`),
//!    verify EVERY `server_members` & `client_members` file size/SHA-256 on disk, and constrain
//!    all payload symlinks to canonical `releases/store/payload/`.
//! 2. Optional `--bootstrap` provisioning (Ubuntu/Debian check, `sbm` user, initial `runtime.yaml`, UFW).
//! 3. Remote preflight (`rsync`, `systemctl`, `sudo`, plus `--rsync-path=sudo rsync` fallback for
//!    non-root sudo-capable SSH users).
//! 4. Probe live state (`releases/current`, existing `sbm` binary, `runtime.yaml`, `sbm.db`) and
//!    take a WAL-safe pre-deploy SQLite hot backup as `sudo -u sbm` (retaining last 5 backups).
//! 5. Sync non-live artifacts (`scripts/`, content-addressed `store/` excluding `upstream/`,
//!    `rel-<id[:12]>/`, staged metadata) and lock down `<root>` (`root:sbm`).
//! 6. Transactional live cutover (with automatic rollback on failure if a previous deployment existed):
//!    - Back up live `/usr/local/bin/sbm` -> `sbm.prev` and `runtime.yaml` -> `runtime.yaml.prev`.
//!    - Install `/usr/local/bin/sbm` from verified `rel-<id[:12]>/server/sbm` (skipped on `--skip-code`).
//!    - Merge preserved remote `portal.subscription_secret` (fail-closed) and atomically install `runtime.yaml` (`0640`).
//!    - Install the 3 managed systemd units (`sbm.service`, `sbm-sync.path`, `sbm-sync.service`).
//!    - Restart `sbm.service` and poll loopback `/health/` (waiting for `tls_ready: true` when TLS is enabled,
//!      ensuring ACME issues/loads certificates BEFORE `sing-box` runs `sing-box check`).
//!    - Install & verify `sing-box.service` (using `cd <root> && sbm sync --no-reload` when `sbm.db` exists).
//! 7. Commit (only after all cutover checks pass):
//!    - Flip `releases/current` symlink.
//!    - Commit `release-info.json`, `VERSION`, and `deployment-info.json` (`0640`).
//!    - Persist per-release rollback snapshot under `releases/.deploy-snapshots/<rel>/`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{
    HttpsMode, SERVICE_USER, ServerSettings, extract_preserved_subscription_secret, resolve_env_var,
};
use crate::provision::{
    DEFAULT_REMOTE_ROOT, ProvisionOptions, install_managed_units, loopback_url_host,
    provision_remote, validate_remote_root,
};
use crate::release::{
    DeploymentInfo, MANIFEST_FILENAME, ManifestMember, PAYLOAD_DIR_NAME, RELEASE_DIR_PREFIX,
    RELEASE_ID_SHORT_LEN, RENDERED_CONFIG_MODE, ReleaseInfo, ReleaseManifest, SERVER_DIR_NAME,
    SERVER_SBM_FILENAME, STORE_DIR_NAME, command_exists, resolve_under_root, sha256_file,
    validate_release_dir_name, write_file_with_mode,
};
use crate::ssh::{SshSession, shell_quote};

pub const REMOTE_SBM_BINARY: &str = "/usr/local/bin/sbm";
pub const REMOTE_SBM_BINARY_PREV: &str = "/usr/local/bin/sbm.prev";
pub const DEPLOY_SNAPSHOTS_DIR: &str = ".deploy-snapshots";
pub const REMOTE_RUNTIME_PREV_NAME: &str = "runtime.yaml.prev";
pub const DB_BACKUPS_KEEP: usize = 5;
const DEFAULT_BUILT_SBM_REL: &str = "target/xtask-build/x86_64-unknown-linux-musl/release/sbm";

/// Metadata stored inside `<remote_root>/releases/.deploy-snapshots/<rel>/meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploySnapshotMeta {
    pub release_dir_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_release: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbm_version: Option<String>,
    pub upstream_version: String,
    pub deployed_at: String,
    #[serde(default)]
    pub protocols: Vec<String>,
}

/// Injectable static `sbm` binary builder `(project_root, dotenv) -> Result<PathBuf, String>`.
pub type SbmBinaryBuilderFn =
    Arc<dyn Fn(&Path, &BTreeMap<String, String>) -> Result<PathBuf, String> + Send + Sync>;

/// Options controlling [`deploy_remote`].
pub struct DeployOptions {
    pub remote_root: String,
    pub protocols: Vec<String>,
    pub bootstrap: bool,
    pub acme_staging: bool,
    pub skip_code: bool,
    pub dry_run: bool,
    pub project_root: PathBuf,
    pub dotenv: BTreeMap<String, String>,
    pub sbm_builder: SbmBinaryBuilderFn,
}

impl DeployOptions {
    pub fn production(project_root: PathBuf, dotenv: BTreeMap<String, String>) -> Self {
        Self {
            remote_root: DEFAULT_REMOTE_ROOT.to_string(),
            protocols: Vec::new(),
            bootstrap: false,
            acme_staging: false,
            skip_code: false,
            dry_run: false,
            project_root,
            dotenv,
            sbm_builder: Arc::new(default_resolve_or_build_sbm_binary),
        }
    }
}

/// Summary returned by [`deploy_remote`].
#[derive(Debug, Clone)]
pub struct DeployResult {
    pub hostname: String,
    pub remote_root: String,
    pub release_dir_name: String,
    pub release_id: Option<String>,
    pub dry_run: bool,
}

/// Execute a full atomic VPS deployment over an active [`SshSession`].
pub fn deploy_remote(
    session: &SshSession,
    settings: &ServerSettings,
    opts: &DeployOptions,
) -> Result<DeployResult, String> {
    if opts.bootstrap && opts.skip_code {
        return Err("cannot combine --bootstrap and --skip-code".to_string());
    }
    let remote_root = validate_remote_root(&opts.remote_root)?;
    if settings.portal.health_port < 1024 {
        return Err(format!(
            "portal.health_port must be 1024..=65535 for deployment (got {})",
            settings.portal.health_port
        ));
    }
    validate_protocols(&opts.protocols)?;

    // 1. Validate local release artifacts, manifest integrity, member digests, and payload symlinks.
    let releases_root = resolve_under_root(&opts.project_root, &settings.releases_root);
    let config_root = resolve_under_root(&opts.project_root, &settings.config_root);
    let release_info_path = config_root.join("generated").join("release-info.json");
    let release_info = ReleaseInfo::read(&release_info_path).map_err(|err| {
        format!("failed to read local release metadata ({err}); run `sbm release` before deploying")
    })?;
    let local_release_dir = releases_root.join(&release_info.release_dir_name);
    let local_store_dir = releases_root.join(STORE_DIR_NAME);
    let manifest = verify_local_release_artifacts(
        &release_info,
        &local_release_dir,
        &local_store_dir,
        &opts.protocols,
    )?;
    let has_bundled_sbm = manifest
        .server_members
        .iter()
        .any(|m| m.arcname == SERVER_SBM_FILENAME);

    let mut effective_settings = settings.clone();
    if opts.acme_staging {
        effective_settings.portal.https.staging = true;
    }
    let settings = &effective_settings;

    // 2. Optional bootstrap provisioning.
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

    let remote_releases_rel = relative_or_default(&settings.releases_root, "releases");
    let remote_config_rel = relative_or_default(&settings.config_root, "config");
    let remote_releases_root = format!("{remote_root}/{remote_releases_rel}");
    let remote_store_dir = format!("{remote_releases_root}/{STORE_DIR_NAME}");
    let remote_release_dir = format!("{remote_releases_root}/{}", release_info.release_dir_name);
    let remote_generated_dir = format!("{remote_root}/{remote_config_rel}/generated");

    // 3. Remote preflight (returns `Some("sudo rsync")` when login user cannot write `<remote_root>` directly).
    let rsync_path = remote_preflight(
        session,
        &remote_root,
        &remote_releases_root,
        &remote_store_dir,
        &remote_generated_dir,
        &opts.protocols,
        opts.bootstrap,
        opts.dry_run,
    )?;

    // 4. Probe live VPS state and take a WAL-safe pre-deploy SQLite hot backup (`sudo -u sbm`).
    let live_before = if opts.dry_run {
        RemoteLiveState::default()
    } else {
        probe_remote_live_state(session, settings, &remote_root, &remote_releases_root)?
    };
    if !opts.dry_run && live_before.has_sbm {
        let effective_live_settings = live_before.previous_settings.as_ref().unwrap_or(settings);
        let db_path = resolve_remote_db_path(effective_live_settings, &remote_root);
        backup_remote_db_if_present(
            session,
            &remote_root,
            &db_path,
            &release_info.release_dir_name,
        )?;
    }

    // 5. Sync non-live artifacts FIRST (zero impact on currently running services):
    //    support scripts (`--skip-code` bypasses), content-addressed `store/`, and `rel-<id[:12]>/`.
    if !opts.skip_code {
        sync_support_scripts(session, opts, &remote_root, rsync_path.as_deref())?;
    }
    sync_store_and_release_dir(
        session,
        &local_store_dir,
        &local_release_dir,
        &remote_store_dir,
        &remote_release_dir,
        opts.dry_run,
        rsync_path.as_deref(),
    )?;

    // 6. Stage `release-info.json.tmp` and `VERSION.tmp`.
    let remote_release_info = format!("{remote_generated_dir}/release-info.json");
    let remote_version_file = format!("{remote_root}/VERSION");
    stage_release_metadata(
        session,
        &release_info_path,
        &release_info,
        &remote_release_info,
        &remote_version_file,
        opts.dry_run,
        rsync_path.as_deref(),
    )?;

    // 7. Lock down `<remote_root>` to `root:sbm` read-only (keeping any in-tree DB dir writable by `sbm`).
    lock_down_remote_root(session, settings, &remote_root, opts.dry_run)?;

    // 8. Transactional live cutover with automatic rollback on failure if a previous deployment existed.
    let mut mutated = CutoverMutations::default();
    let cutover_res = run_live_cutover(
        session,
        settings,
        opts,
        &remote_root,
        &remote_release_dir,
        has_bundled_sbm,
        rsync_path.as_deref(),
        &mut mutated,
    );
    if let Err(deploy_err) = cutover_res {
        if !opts.dry_run && live_before.has_previous_live_state() && mutated.any() {
            match auto_rollback_live_cutover(
                session,
                settings,
                &remote_root,
                &remote_releases_root,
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

    // 9. Commit ONLY after all cutover checks (sing-box + sbm /health/ + Nginx) passed:
    //    flip `releases/current`, commit metadata, and persist per-release rollback snapshot.
    flip_active_release_symlink(
        session,
        &remote_releases_root,
        &release_info.release_dir_name,
        opts.dry_run,
    )?;

    commit_remote_metadata(
        session,
        &remote_root,
        &remote_generated_dir,
        &remote_release_info,
        &remote_version_file,
        &release_info,
        opts.dry_run,
    )?;

    let prev_rel = live_before
        .current_release
        .filter(|prev| prev != &release_info.release_dir_name);
    let snap_meta = DeploySnapshotMeta {
        release_dir_name: release_info.release_dir_name.clone(),
        previous_release: prev_rel,
        sbm_version: release_info.sbm_version.clone(),
        upstream_version: release_info.upstream_version.clone(),
        deployed_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        protocols: opts.protocols.clone(),
    };
    write_deploy_snapshot(
        session,
        &remote_root,
        &remote_releases_root,
        &remote_generated_dir,
        &snap_meta,
        opts.dry_run,
    )?;

    Ok(DeployResult {
        hostname: session.hostname().to_string(),
        remote_root,
        release_dir_name: release_info.release_dir_name,
        release_id: release_info.release_id,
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
/// - `release_info.release_id` matches `manifest.release_id` (when recorded)
/// - every `server_members` & `client_members` file exists, matches size & SHA-256,
///   and any symlink resolves strictly inside canonical `store/payload/`.
pub fn verify_local_release_artifacts(
    release_info: &ReleaseInfo,
    local_release_dir: &Path,
    local_store_dir: &Path,
    protocols: &[String],
) -> Result<ReleaseManifest, String> {
    validate_release_dir_name(&release_info.release_dir_name)?;
    let local_manifest_path = local_release_dir.join(MANIFEST_FILENAME);
    let local_server_dir = local_release_dir.join(SERVER_DIR_NAME);
    let local_payload_dir = local_store_dir.join(PAYLOAD_DIR_NAME);
    if !local_release_dir.is_dir()
        || !local_manifest_path.is_file()
        || !local_server_dir.is_dir()
        || !local_payload_dir.is_dir()
    {
        return Err(format!(
            "local release {} is incomplete; run `sbm release` first",
            local_release_dir.display()
        ));
    }

    let manifest = ReleaseManifest::load_and_verify(&local_manifest_path)?;
    let expected_dir_name = format!(
        "{RELEASE_DIR_PREFIX}{}",
        &manifest.release_id[..RELEASE_ID_SHORT_LEN]
    );
    if release_info.release_dir_name != expected_dir_name {
        return Err(format!(
            "release-info.json dir {:?} does not match manifest release_id ({expected_dir_name})",
            release_info.release_dir_name
        ));
    }
    if let Some(ref info_id) = release_info.release_id
        && info_id != &manifest.release_id
    {
        return Err(format!(
            "release-info.json release_id ({info_id}) does not match manifest ({})",
            manifest.release_id
        ));
    }

    let canon_release = fs::canonicalize(local_release_dir)
        .map_err(|err| format!("canonicalize {}: {err}", local_release_dir.display()))?;
    let canon_payload = fs::canonicalize(&local_payload_dir)
        .map_err(|err| format!("canonicalize {}: {err}", local_payload_dir.display()))?;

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
            if !canon.starts_with(&canon_payload) {
                return Err(format!(
                    "packaged symlink {} escapes payload store {}",
                    path.display(),
                    canon_payload.display()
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

    if !protocols.is_empty() {
        validate_requested_protocols_in_server_config(
            &local_server_dir.join("config.json"),
            protocols,
        )?;
    }

    Ok(manifest)
}

fn validate_protocols(protocols: &[String]) -> Result<(), String> {
    for proto in protocols {
        if !matches!(proto.as_str(), "trojan" | "hysteria2" | "naive" | "snell") {
            return Err(format!(
                "unsupported protocol {proto:?}; expected one of trojan, hysteria2, naive, snell"
            ));
        }
    }
    Ok(())
}

fn validate_requested_protocols_in_server_config(
    config_path: &Path,
    protocols: &[String],
) -> Result<(), String> {
    let raw = fs::read_to_string(config_path)
        .map_err(|err| format!("read {}: {err}", config_path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|err| format!("parse {}: {err}", config_path.display()))?;
    let present: Vec<&str> = val
        .get("inbounds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("type").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    let missing: Vec<&str> = protocols
        .iter()
        .map(String::as_str)
        .filter(|p| !present.contains(p))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "requested protocol(s) missing from packaged server/config.json: {}",
            missing.join(", ")
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn remote_preflight(
    session: &SshSession,
    remote_root: &str,
    remote_releases_root: &str,
    remote_store_dir: &str,
    remote_generated_dir: &str,
    protocols: &[String],
    bootstrap: bool,
    dry_run: bool,
) -> Result<Option<String>, String> {
    let root_q = shell_quote(remote_root);
    // On `--bootstrap --dry-run`, the remote root may not exist yet because dry-run skipped creating it.
    let dir_probe = if bootstrap && dry_run {
        format!("if test -w {root_q} 2>/dev/null; then echo WRITABLE; else echo SUDO_RSYNC; fi")
    } else {
        format!(
            "if ! sudo test -d {root_q}; then echo 'remote root missing; re-run with --bootstrap' >&2; exit 1; fi; \
             if test -w {root_q}; then echo WRITABLE; else echo SUDO_RSYNC; fi"
        )
    };
    let check_cmd = format!(
        "set -eu; \
         command -v rsync >/dev/null; \
         command -v systemctl >/dev/null; \
         command -v sudo >/dev/null; \
         {dir_probe}"
    );
    let out = session.run_remote(&check_cmd, None)?;
    let rsync_path = match out.stdout.trim() {
        "WRITABLE" => None,
        "SUDO_RSYNC" => Some("sudo rsync".to_string()),
        "" => None, // permissive for minimal mock runners
        other => {
            return Err(format!(
                "unexpected remote preflight response on {}: {other:?}",
                session.hostname()
            ));
        }
    };

    if !protocols.is_empty() && !bootstrap {
        let probe = session.run_remote(
            "if sudo test -f /usr/local/etc/sing-box/config.json; then echo EXISTS; else echo ABSENT; fi",
            None,
        )?;
        match probe.stdout.trim() {
            "EXISTS" => {
                return Err(
                    "refusing --protocol on an already-configured node without --bootstrap (accounts live in sbm.db)"
                        .to_string(),
                );
            }
            "ABSENT" | "" => {}
            other => {
                return Err(format!(
                    "unexpected node config probe response on {}: {other:?}",
                    session.hostname()
                ));
            }
        }
    }

    let mkdir_cmd = format!(
        "sudo install -d -o root -g {u} -m 0750 {rel} {store} {gen}",
        u = shell_quote(SERVICE_USER),
        rel = shell_quote(remote_releases_root),
        store = shell_quote(remote_store_dir),
        gen = shell_quote(remote_generated_dir),
    );
    if dry_run {
        println!("[dry-run] ssh {} {mkdir_cmd}", session.hostname());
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

fn default_resolve_or_build_sbm_binary(
    project_root: &Path,
    dotenv: &BTreeMap<String, String>,
) -> Result<PathBuf, String> {
    if let Some(explicit) = resolve_env_var("SBM_RUST_BINARY", dotenv)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(&explicit);
        if !p.is_file() {
            return Err(format!("SBM_RUST_BINARY does not exist: {}", p.display()));
        }
        return Ok(p);
    }

    let use_pixi = command_exists("pixi") && !command_exists("cargo-zigbuild");
    let mut cmd = if use_pixi {
        let mut c = Command::new("pixi");
        c.args(["run", "-e", "rust-cross", "cargo", "xtask", "build-sbm"]);
        c
    } else {
        let mut c = Command::new("cargo");
        c.args(["xtask", "build-sbm"]);
        c
    };
    cmd.current_dir(project_root);
    let status = cmd
        .status()
        .map_err(|err| format!("spawn build-sbm: {err}"))?;
    if !status.success() {
        return Err(format!("building static Rust sbm binary failed ({status})"));
    }
    let built = project_root.join(DEFAULT_BUILT_SBM_REL);
    if !built.is_file() {
        return Err(format!(
            "expected built Rust sbm binary missing at {}",
            built.display()
        ));
    }
    Ok(built)
}

#[derive(Debug, Default, Clone)]
pub(crate) struct RemoteLiveState {
    pub current_release: Option<String>,
    pub has_sbm: bool,
    pub has_runtime: bool,
    pub previous_settings: Option<ServerSettings>,
}

impl RemoteLiveState {
    pub fn has_previous_live_state(&self) -> bool {
        self.has_sbm || self.has_runtime || self.current_release.is_some()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct CutoverMutations {
    pub sbm_binary: bool,
    pub runtime_yaml: bool,
    pub sing_box: bool,
    pub units: bool,
}

impl CutoverMutations {
    pub fn any(&self) -> bool {
        self.sbm_binary || self.runtime_yaml || self.sing_box || self.units
    }
}

fn probe_remote_live_state(
    session: &SshSession,
    _settings: &ServerSettings,
    remote_root: &str,
    remote_releases_root: &str,
) -> Result<RemoteLiveState, String> {
    let cur_link = format!("{remote_releases_root}/current");
    let runtime_cfg = format!("{remote_root}/config/inventory/runtime.yaml");
    let cmd = format!(
        "set -eu; \
         cur=''; \
         if sudo test -L {cur}; then cur=$(basename \"$(sudo readlink {cur})\"); fi; \
         has_sbm=0; if sudo test -f {bin}; then has_sbm=1; fi; \
         has_rt=0; if sudo test -f {rt}; then has_rt=1; fi; \
         printf 'CURRENT=%s\\nHAS_SBM=%s\\nHAS_RUNTIME=%s\\n' \"$cur\" \"$has_sbm\" \"$has_rt\"; \
         if [ \"$has_rt\" = 1 ]; then printf '%s\\n' '---RUNTIME---'; sudo cat {rt}; fi",
        cur = shell_quote(&cur_link),
        bin = shell_quote(REMOTE_SBM_BINARY),
        rt = shell_quote(&runtime_cfg),
    );
    let out = session.run_remote(&cmd, None)?;
    let (header_part, runtime_part) = match out.stdout.split_once("---RUNTIME---\n") {
        Some((h, r)) => (h, Some(r)),
        None => (out.stdout.as_str(), None),
    };
    let mut state = RemoteLiveState::default();
    for line in header_part.lines() {
        if let Some(val) = line.strip_prefix("CURRENT=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() && validate_release_dir_name(trimmed).is_ok() {
                state.current_release = Some(trimmed.to_string());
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
/// Runs from `<remote_root>` so relative `database_path` entries resolve identically to `sbm.service`,
/// and lets `sbm` create `backups/` as unprivileged user `sbm` (never `root install -d` on a
/// service-writable directory).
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
    let cmd = format!(
        "set -eu; \
         if sudo test -f {db} && sudo test -x {bin} && sudo test -f {cfg}; then \
           cd {root} && sudo -u {u} {bin} --config {cfg} _backup-db --output {out} --keep {keep}; \
         fi",
        root = shell_quote(remote_root),
        db = shell_quote(db_path),
        bin = shell_quote(REMOTE_SBM_BINARY),
        cfg = shell_quote(&runtime_cfg),
        u = shell_quote(SERVICE_USER),
        out = shell_quote(&backup_path),
        keep = DB_BACKUPS_KEEP,
    );
    session.run_remote(&cmd, None)?;
    Ok(())
}

fn sync_support_scripts(
    session: &SshSession,
    opts: &DeployOptions,
    remote_root: &str,
    rsync_path: Option<&str>,
) -> Result<(), String> {
    let host = session.hostname();
    for rel in ["scripts"] {
        let local_dir = opts.project_root.join(rel);
        if !local_dir.is_dir() {
            continue;
        }
        let remote_dir = format!("{remote_root}/{rel}");
        if !opts.dry_run {
            session.run_remote(
                &format!(
                    "sudo install -d -o root -g {} -m 0750 {}",
                    shell_quote(SERVICE_USER),
                    shell_quote(&remote_dir)
                ),
                None,
            )?;
        }
        session.run_rsync(
            &[
                "-a".into(),
                "-z".into(),
                "-s".into(),
                "--delete".into(),
                "--delay-updates".into(),
                format!("{}/", local_dir.to_string_lossy()),
                format!("{host}:{remote_dir}/"),
            ],
            opts.dry_run,
            rsync_path,
        )?;
    }
    Ok(())
}

fn install_sbm_binary_for_cutover(
    session: &SshSession,
    opts: &DeployOptions,
    remote_root: &str,
    remote_release_dir: &str,
    has_bundled_sbm: bool,
    rsync_path: Option<&str>,
) -> Result<(), String> {
    let host = session.hostname();
    if has_bundled_sbm {
        let bundled = format!("{remote_release_dir}/{SERVER_DIR_NAME}/{SERVER_SBM_FILENAME}");
        let cmd = format!(
            "set -eu; \
             if sudo test -f {bin}; then sudo cp -p {bin} {prev}; fi; \
             sudo install -o root -g root -m 0755 {src} {bin}",
            bin = shell_quote(REMOTE_SBM_BINARY),
            prev = shell_quote(REMOTE_SBM_BINARY_PREV),
            src = shell_quote(&bundled),
        );
        if opts.dry_run {
            println!("[dry-run] ssh {host} {cmd}");
        } else {
            session.run_remote(&cmd, None)?;
        }
        return Ok(());
    }

    // Fallback when deploying a custom release fixture without a bundled `server/sbm`.
    let binary_opt = if opts.dry_run {
        let explicit = resolve_env_var("SBM_RUST_BINARY", &opts.dotenv)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| opts.project_root.join(DEFAULT_BUILT_SBM_REL));
        explicit.is_file().then_some(explicit)
    } else {
        Some((opts.sbm_builder)(&opts.project_root, &opts.dotenv)?)
    };
    if let Some(local_bin) = binary_opt {
        let remote_tmp = format!("{remote_root}/.sbm.bin.tmp");
        session.run_rsync(
            &[
                "-a".into(),
                "-z".into(),
                "-s".into(),
                local_bin.to_string_lossy().into_owned(),
                format!("{host}:{remote_tmp}"),
            ],
            opts.dry_run,
            rsync_path,
        )?;
        let install_bin_cmd = format!(
            "set -eu; \
             if sudo test -f {bin}; then sudo cp -p {bin} {prev}; fi; \
             sudo install -o root -g root -m 0755 {tmp} {bin}; \
             sudo rm -f {tmp}",
            bin = shell_quote(REMOTE_SBM_BINARY),
            prev = shell_quote(REMOTE_SBM_BINARY_PREV),
            tmp = shell_quote(&remote_tmp),
        );
        if opts.dry_run {
            println!("[dry-run] ssh {host} {install_bin_cmd}");
        } else {
            session.run_remote(&install_bin_cmd, None)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_live_cutover(
    session: &SshSession,
    settings: &ServerSettings,
    opts: &DeployOptions,
    remote_root: &str,
    remote_release_dir: &str,
    has_bundled_sbm: bool,
    rsync_path: Option<&str>,
    mutated: &mut CutoverMutations,
) -> Result<(), String> {
    if !opts.skip_code {
        install_sbm_binary_for_cutover(
            session,
            opts,
            remote_root,
            remote_release_dir,
            has_bundled_sbm,
            rsync_path,
        )?;
        mutated.sbm_binary = true;

        sync_remote_runtime_config(session, settings, remote_root, opts.dry_run, rsync_path)?;
        mutated.runtime_yaml = true;
    }

    // Start & verify `sbm.service` (including TLS readiness) BEFORE `sing-box` so cold-boot ACME
    // issues `/var/lib/sing-box-manager/tls/<host>/{fullchain,privkey}.pem` before `sing-box check`.
    install_managed_units(session, settings, remote_root, opts.dry_run)?;
    mutated.units = true;

    restart_and_verify_sbm(session, settings, opts.dry_run)?;

    install_and_verify_sing_box(
        session,
        settings,
        remote_root,
        remote_release_dir,
        &opts.protocols,
        opts.dry_run,
    )?;
    mutated.sing_box = true;

    Ok(())
}

pub(crate) fn auto_rollback_live_cutover(
    session: &SshSession,
    fallback_settings: &ServerSettings,
    remote_root: &str,
    remote_releases_root: &str,
    live_before: &RemoteLiveState,
    mutated: &CutoverMutations,
) -> Result<String, String> {
    let mut notes = Vec::new();
    let runtime_target = format!("{remote_root}/config/inventory/runtime.yaml");
    let runtime_prev = format!("{remote_root}/config/inventory/{REMOTE_RUNTIME_PREV_NAME}");

    if mutated.sbm_binary && live_before.has_sbm {
        let cmd = format!(
            "set -eu; sudo install -o root -g root -m 0755 {prev} {bin}",
            prev = shell_quote(REMOTE_SBM_BINARY_PREV),
            bin = shell_quote(REMOTE_SBM_BINARY),
        );
        session.run_remote(&cmd, None)?;
        notes.push("restored sbm binary");
    }

    if mutated.runtime_yaml && live_before.has_runtime {
        let cmd = format!(
            "set -eu; sudo install -o root -g {u} -m 0640 {prev} {dst}",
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

    if mutated.units || mutated.sbm_binary || mutated.runtime_yaml {
        install_managed_units(session, restore_settings, remote_root, false)?;
        restart_and_verify_sbm(session, restore_settings, false)?;
        notes.push("restarted healthy sbm.service");
    }

    if (mutated.sing_box || mutated.runtime_yaml || mutated.units)
        && let Some(ref prev_rel) = live_before.current_release
    {
        let prev_rel_dir = format!("{remote_releases_root}/{prev_rel}");
        install_and_verify_sing_box(
            session,
            restore_settings,
            remote_root,
            &prev_rel_dir,
            &[],
            false,
        )?;
        notes.push("restored sing-box.service");
    }

    if let Some(ref prev_rel) = live_before.current_release {
        Ok(format!("{prev_rel}: {}", notes.join(", ")))
    } else {
        Ok(notes.join(", "))
    }
}

pub(crate) fn write_deploy_snapshot(
    session: &SshSession,
    remote_root: &str,
    remote_releases_root: &str,
    remote_generated_dir: &str,
    meta: &DeploySnapshotMeta,
    dry_run: bool,
) -> Result<(), String> {
    let snap_dir = format!(
        "{remote_releases_root}/{DEPLOY_SNAPSHOTS_DIR}/{}",
        meta.release_dir_name
    );
    let runtime_cfg = format!("{remote_root}/config/inventory/runtime.yaml");
    let rel_info = format!("{remote_generated_dir}/release-info.json");
    let dep_info = format!("{remote_generated_dir}/deployment-info.json");
    let ver_file = format!("{remote_root}/VERSION");
    let meta_path = format!("{snap_dir}/meta.json");
    let meta_tmp = format!("{meta_path}.sbm.tmp");
    let mut meta_json = serde_json::to_string_pretty(meta)
        .map_err(|err| format!("serialize deploy snapshot meta: {err}"))?;
    meta_json.push('\n');

    let cmd = format!(
        "set -eu; \
         sudo install -d -o root -g {u} -m 0750 {snaps_root} {snap}; \
         if sudo test -f {rt}; then sudo install -o root -g {u} -m 0640 {rt} {snap_rt}; fi; \
         if sudo test -f {ri}; then sudo install -o root -g {u} -m 0640 {ri} {snap_ri}; fi; \
         if sudo test -f {di}; then sudo install -o root -g {u} -m 0640 {di} {snap_di}; fi; \
         if sudo test -f {vf}; then sudo install -o root -g {u} -m 0644 {vf} {snap_vf}; fi; \
         sudo tee {meta_tmp} >/dev/null && sudo chown root:{u} {meta_tmp} && sudo chmod 0640 {meta_tmp} && sudo mv -f {meta_tmp} {meta_dst}",
        u = shell_quote(SERVICE_USER),
        snaps_root = shell_quote(&format!("{remote_releases_root}/{DEPLOY_SNAPSHOTS_DIR}")),
        snap = shell_quote(&snap_dir),
        rt = shell_quote(&runtime_cfg),
        snap_rt = shell_quote(&format!("{snap_dir}/runtime.yaml")),
        ri = shell_quote(&rel_info),
        snap_ri = shell_quote(&format!("{snap_dir}/release-info.json")),
        di = shell_quote(&dep_info),
        snap_di = shell_quote(&format!("{snap_dir}/deployment-info.json")),
        vf = shell_quote(&ver_file),
        snap_vf = shell_quote(&format!("{snap_dir}/VERSION")),
        meta_tmp = shell_quote(&meta_tmp),
        meta_dst = shell_quote(&meta_path),
    );
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, Some(meta_json.as_bytes()))?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sync_store_and_release_dir(
    session: &SshSession,
    local_store_dir: &Path,
    local_release_dir: &Path,
    remote_store_dir: &str,
    remote_release_dir: &str,
    dry_run: bool,
    rsync_path: Option<&str>,
) -> Result<(), String> {
    let host = session.hostname();
    session.run_rsync(
        &[
            "-a".into(),
            "-s".into(),
            "--partial".into(),
            "--partial-dir=.rsync-partial".into(),
            "--exclude=upstream/".into(),
            format!("{}/", local_store_dir.to_string_lossy()),
            format!("{host}:{remote_store_dir}/"),
        ],
        dry_run,
        rsync_path,
    )?;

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

fn render_version_file(info: &ReleaseInfo) -> String {
    let mut lines = vec![
        format!("release_id={}", info.release_id.as_deref().unwrap_or("")),
        format!("release_dir={}", info.release_dir_name),
        format!("commit_sha={}", info.commit_sha),
        format!("dirty={}", if info.dirty { "true" } else { "false" }),
        format!("date={}", info.date),
        format!("upstream_version={}", info.upstream_version),
    ];
    if let Some(ref cid) = info.client_build_id {
        lines.push(format!("client_build_id={cid}"));
    }
    format!("{}\n", lines.join("\n"))
}

fn stage_release_metadata(
    session: &SshSession,
    local_release_info_path: &Path,
    info: &ReleaseInfo,
    remote_release_info: &str,
    remote_version_file: &str,
    dry_run: bool,
    rsync_path: Option<&str>,
) -> Result<(), String> {
    let host = session.hostname();
    session.run_rsync(
        &[
            "-a".into(),
            "-z".into(),
            "-s".into(),
            local_release_info_path.to_string_lossy().into_owned(),
            format!("{host}:{remote_release_info}.tmp"),
        ],
        dry_run,
        rsync_path,
    )?;

    let tmp_ver = std::env::temp_dir().join(format!(
        "sbm-version-{}-{}.tmp",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    write_file_with_mode(&tmp_ver, render_version_file(info).as_bytes(), 0o644)?;
    let res = session.run_rsync(
        &[
            "-a".into(),
            "-z".into(),
            "-s".into(),
            tmp_ver.to_string_lossy().into_owned(),
            format!("{host}:{remote_version_file}.tmp"),
        ],
        dry_run,
        rsync_path,
    );
    let _ = fs::remove_file(&tmp_ver);
    res?;
    Ok(())
}

fn lock_down_remote_root(
    session: &SshSession,
    settings: &ServerSettings,
    remote_root: &str,
    dry_run: bool,
) -> Result<(), String> {
    let db_path = resolve_remote_db_path(settings, remote_root);
    let in_tree_db_fix = Path::new(&db_path)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|parent| {
            parent == remote_root || parent.starts_with(&format!("{remote_root}/"))
        })
        .map(|parent| {
            let p_q = shell_quote(&parent);
            let u_q = shell_quote(SERVICE_USER);
            format!(
                " && if sudo test -d {p_q}; then sudo chown -R {u_q}:{u_q} {p_q} && sudo chmod 0750 {p_q}; fi"
            )
        })
        .unwrap_or_default();

    let cmd = format!(
        "sudo chown -R root:{u} {root} && sudo chmod -R u+rwX,g+rX,g-w,o-rwx {root}{in_tree_db_fix}",
        u = shell_quote(SERVICE_USER),
        root = shell_quote(remote_root),
    );
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, None)?;
    }
    Ok(())
}

fn sync_remote_runtime_config(
    session: &SshSession,
    settings: &ServerSettings,
    remote_root: &str,
    dry_run: bool,
    rsync_path: Option<&str>,
) -> Result<(), String> {
    let remote_inv_dir = format!("{remote_root}/config/inventory");
    let remote_target = format!("{remote_inv_dir}/runtime.yaml");
    let remote_prev = format!("{remote_inv_dir}/{REMOTE_RUNTIME_PREV_NAME}");
    let remote_staged = format!("{remote_inv_dir}/.runtime.yaml.deploy.tmp");

    if dry_run {
        println!(
            "[dry-run] sync derived runtime.yaml to {remote_target} (preserving existing remote portal.subscription_secret)"
        );
        return Ok(());
    }

    // Fail-closed read of existing remote `runtime.yaml`: SSH/sudo failure NEVER falls back to rotating secrets.
    let probe = session.run_remote(
        &format!(
            "set -eu; if sudo test -f {p}; then echo PRESENT; sudo cat {p}; else echo ABSENT; fi",
            p = shell_quote(&remote_target)
        ),
        None,
    )?;
    let preserved = if let Some(rest) = probe.stdout.strip_prefix("PRESENT\n") {
        extract_preserved_subscription_secret(rest)?
    } else if probe.stdout.trim() == "ABSENT" {
        None
    } else {
        return Err(format!(
            "unexpected runtime.yaml read response on {}; refusing to risk rotating subscription_secret",
            session.hostname()
        ));
    };

    let derived = settings.derive_remote_runtime_yaml(preserved.as_deref())?;
    let local_tmp = std::env::temp_dir().join(format!(
        "sbm-runtime-{}-{}.yaml",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    write_file_with_mode(&local_tmp, derived.as_bytes(), RENDERED_CONFIG_MODE)?;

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

    // Back up existing `runtime.yaml` -> `runtime.yaml.prev` (0640) before atomic replace.
    let install_cmd = format!(
        "set -eu; \
         if sudo test -f {dst}; then sudo install -o root -g {u} -m 0640 {dst} {prev}; fi; \
         sudo chown root:{u} {src} && sudo chmod 0640 {src} && sudo mv -f {src} {dst}",
        u = shell_quote(SERVICE_USER),
        prev = shell_quote(&remote_prev),
        src = shell_quote(&remote_staged),
        dst = shell_quote(&remote_target),
    );
    session.run_remote(&install_cmd, None)?;
    Ok(())
}

/// Build the remote shell snippet that installs/restarts `sing-box.service` while
/// preserving database-managed configs when `sbm.db` exists.
pub fn build_node_install_command(
    settings: &ServerSettings,
    remote_root: &str,
    remote_release_dir: &str,
    protocols: &[String],
) -> String {
    let server_dir = format!("{remote_release_dir}/{SERVER_DIR_NAME}");
    let runtime_cfg = format!("{remote_root}/config/inventory/runtime.yaml");
    let installer = format!("{remote_root}/scripts/server-install.sh");
    let db_path = resolve_remote_db_path(settings, remote_root);
    let proto_flags = protocols
        .iter()
        .map(|p| format!("-p {}", shell_quote(p)))
        .collect::<Vec<_>>()
        .join(" ");
    let fresh_cmd = if proto_flags.is_empty() {
        format!(
            "cd {} && sudo ./server-install.sh",
            shell_quote(&server_dir)
        )
    } else {
        format!(
            "cd {} && sudo ./server-install.sh {proto_flags}",
            shell_quote(&server_dir)
        )
    };

    let db_filter_step = if proto_flags.is_empty() {
        String::new()
    } else {
        format!(
            "sudo {sbm} _filter-config --input \"$staged\" --output \"$staged\" {proto_flags}; ",
            sbm = shell_quote(REMOTE_SBM_BINARY),
        )
    };

    format!(
        "set -eu; \
         cd {root}; \
         if sudo test -f {db}; then \
           tmp=$(mktemp -d); \
           trap 'sudo rm -rf \"$tmp\"' EXIT; \
           staged=\"$tmp/config.json\"; \
           sudo {sbm} --config {cfg} sync --no-reload --sing-box {sb} --output \"$staged\"; \
           {db_filter}\
           sudo bash {inst} --package-dir {srv} --config-file \"$staged\"; \
         elif sudo test -f /usr/local/etc/sing-box/config.json; then \
           sudo bash {inst} --package-dir {srv} --preserve-config; \
         else \
           ({fresh}); \
         fi; \
         sudo systemctl is-active --quiet {svc}",
        root = shell_quote(remote_root),
        db = shell_quote(&db_path),
        sbm = shell_quote(REMOTE_SBM_BINARY),
        cfg = shell_quote(&runtime_cfg),
        sb = shell_quote(&format!("{server_dir}/sing-box")),
        db_filter = db_filter_step,
        inst = shell_quote(&installer),
        srv = shell_quote(&server_dir),
        fresh = fresh_cmd,
        svc = shell_quote(&settings.sing_box_service),
    )
}

pub(crate) fn install_and_verify_sing_box(
    session: &SshSession,
    settings: &ServerSettings,
    remote_root: &str,
    remote_release_dir: &str,
    protocols: &[String],
    dry_run: bool,
) -> Result<(), String> {
    let cmd = build_node_install_command(settings, remote_root, remote_release_dir, protocols);
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, None)?;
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
        println!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, None)?;
    }
    Ok(())
}

pub(crate) fn flip_active_release_symlink(
    session: &SshSession,
    remote_releases_root: &str,
    release_dir_name: &str,
    dry_run: bool,
) -> Result<(), String> {
    let cmd = format!(
        "sudo ln -sfn {target} {link}",
        target = shell_quote(release_dir_name),
        link = shell_quote(&format!("{remote_releases_root}/current")),
    );
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, None)?;
    }
    Ok(())
}

fn commit_remote_metadata(
    session: &SshSession,
    _remote_root: &str,
    remote_generated_dir: &str,
    remote_release_info: &str,
    remote_version_file: &str,
    release_info: &ReleaseInfo,
    dry_run: bool,
) -> Result<(), String> {
    let mv_cmd = format!(
        "sudo mv -f {ri_tmp} {ri} && sudo mv -f {v_tmp} {v}",
        ri_tmp = shell_quote(&format!("{remote_release_info}.tmp")),
        ri = shell_quote(remote_release_info),
        v_tmp = shell_quote(&format!("{remote_version_file}.tmp")),
        v = shell_quote(remote_version_file),
    );
    if dry_run {
        println!("[dry-run] ssh {} {mv_cmd}", session.hostname());
        return Ok(());
    }
    session.run_remote(&mv_cmd, None)?;

    if let Some(ref rid) = release_info.release_id {
        let dep_info = DeploymentInfo {
            release_id: rid.clone(),
            commit_sha: release_info.commit_sha.clone(),
            dirty: release_info.dirty,
            deployed_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            client_build_id: release_info.client_build_id.clone(),
        };
        let payload = dep_info.to_pretty_json()?;
        let remote_dep_info = format!("{remote_generated_dir}/deployment-info.json");
        let tmp = format!("{remote_dep_info}.sbm.tmp");
        let cmd = format!(
            "sudo tee {tmp_q} >/dev/null && sudo chown root:{u} {tmp_q} && sudo chmod 0640 {tmp_q} && sudo mv -f {tmp_q} {dst_q}",
            tmp_q = shell_quote(&tmp),
            u = shell_quote(SERVICE_USER),
            dst_q = shell_quote(&remote_dep_info),
        );
        session.run_remote(&cmd, Some(payload.as_bytes()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::release::REGULAR_ARCHIVE_MODE;
    use crate::ssh::{CmdOutput, CmdRunner};

    struct ScriptedDeployRunner {
        existing_remote_yaml: Option<String>,
        current_release: Option<String>,
        has_live_sbm: bool,
        fail_runtime_read: bool,
        fail_health_once: std::sync::atomic::AtomicBool,
        writable_root: bool,
        calls: Mutex<Vec<String>>,
    }

    impl ScriptedDeployRunner {
        fn new(existing_remote_yaml: Option<String>, writable_root: bool) -> Self {
            Self {
                existing_remote_yaml,
                current_release: None,
                has_live_sbm: false,
                fail_runtime_read: false,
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

            if line.contains("HAS_SBM=%s") {
                let mut stdout = format!(
                    "CURRENT={}\nHAS_SBM={}\nHAS_RUNTIME={}\n",
                    self.current_release.as_deref().unwrap_or(""),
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
            if line.contains("sudo cat") && line.contains("runtime.yaml") {
                if self.fail_runtime_read {
                    return Ok(CmdOutput {
                        exit_code: 255,
                        stdout: String::new(),
                        stderr: "ssh failed\n".to_string(),
                    });
                }
                let stdout = match &self.existing_remote_yaml {
                    Some(yaml) => format!("PRESENT\n{yaml}"),
                    None => "ABSENT\n".to_string(),
                };
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout,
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

    fn setup_fixture_repo(dir: &Path) -> (ServerSettings, PathBuf) {
        let releases = dir.join("releases");
        let store_payload = releases.join("store/payload").join("a".repeat(64));
        fs::create_dir_all(&store_payload).unwrap();
        fs::write(store_payload.join("sing-box"), b"fake-sb").unwrap();

        let cfg_bytes = br#"{"inbounds":[{"type":"trojan"},{"type":"hysteria2"}]}"#;
        let sbm_bytes = b"fake-bundled-sbm-binary";
        let manifest = ReleaseManifest::build(
            "1.14.3".to_string(),
            vec![
                ManifestMember {
                    arcname: "config.json".to_string(),
                    mode: REGULAR_ARCHIVE_MODE,
                    sha256: sbm_crypto::sha256_hex(cfg_bytes),
                    size: cfg_bytes.len() as u64,
                    src: "server/config.json".to_string(),
                },
                ManifestMember {
                    arcname: SERVER_SBM_FILENAME.to_string(),
                    mode: crate::release::EXECUTABLE_ARCHIVE_MODE,
                    sha256: sbm_crypto::sha256_hex(sbm_bytes),
                    size: sbm_bytes.len() as u64,
                    src: format!("server/{SERVER_SBM_FILENAME}"),
                },
            ],
            Vec::new(),
            vec!["a".repeat(64)],
        )
        .unwrap();
        let rel_name = format!("rel-{}", &manifest.release_id[..12]);
        let rel_dir = releases.join(&rel_name);
        fs::create_dir_all(rel_dir.join("server")).unwrap();
        fs::write(rel_dir.join("server/config.json"), cfg_bytes).unwrap();
        fs::write(rel_dir.join("server").join(SERVER_SBM_FILENAME), sbm_bytes).unwrap();
        fs::write(
            rel_dir.join(MANIFEST_FILENAME),
            manifest.to_pretty_json().unwrap(),
        )
        .unwrap();
        fs::create_dir_all(dir.join("scripts")).unwrap();
        fs::write(dir.join("scripts/server-install.sh"), "#!/bin/sh\n").unwrap();

        let info_path = dir.join("config/generated/release-info.json");
        ReleaseInfo {
            release_dir_name: rel_name,
            commit_sha: "deadbeef".to_string(),
            dirty: false,
            date: "20261209".to_string(),
            upstream_version: "1.14.3".to_string(),
            sbm_version: Some("1.0.0".to_string()),
            deployment_host: Some("vpn.example.com".to_string()),
            release_id: Some(manifest.release_id),
            client_build_id: None,
        }
        .write(&info_path)
        .unwrap();

        let fake_sbm = dir.join("fake-sbm");
        fs::write(&fake_sbm, b"fake-rust-sbm-binary").unwrap();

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
        (settings, fake_sbm)
    }

    #[test]
    fn deploy_fails_closed_on_secret_read_preserves_order_and_auto_rolls_back() {
        let dir = std::env::temp_dir().join(format!("sbm-deploy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (settings, fake_sbm) = setup_fixture_repo(&dir);

        let fake_bin_c = fake_sbm.clone();
        let opts = DeployOptions {
            sbm_builder: Arc::new(move |_, _| Ok(fake_bin_c.clone())),
            ..DeployOptions::production(dir.clone(), BTreeMap::new())
        };

        // 1. SSH failure reading existing remote runtime.yaml fails CLOSED (never silently rotates secret).
        let mut read_err = ScriptedDeployRunner::new(None, true);
        read_err.fail_runtime_read = true;
        let session_read_err =
            SshSession::with_runner("vps.example.com", Arc::new(read_err)).unwrap();
        assert!(deploy_remote(&session_read_err, &settings, &opts).is_err());

        // 2. Clean deploy via non-root sudo user backs up live DB, installs bundled server/sbm,
        //    saves snapshot, uses `--rsync-path=sudo rsync`, and executes in strict order.
        let mut ok_raw = ScriptedDeployRunner::new(
            Some(
                "sing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  subscription_secret: keep-me-secret\n  health_host: 127.0.0.1\n  health_port: 47071\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
                    .into(),
            ),
            false,
        );
        ok_raw.current_release = Some("rel-111111111111".to_string());
        ok_raw.has_live_sbm = true;
        let ok_runner = Arc::new(ok_raw);
        let session_ok = SshSession::with_runner("vps.example.com", ok_runner.clone()).unwrap();
        let res = deploy_remote(&session_ok, &settings, &opts).unwrap();
        assert_eq!(res.hostname, "vps.example.com");

        let calls = ok_runner.calls.lock().unwrap();
        assert!(
            calls.iter().any(|c| c.contains("--rsync-path=sudo rsync")),
            "non-writable root must switch to --rsync-path=sudo rsync"
        );
        let pos = |needle: &str| {
            calls
                .iter()
                .position(|c| c.contains(needle))
                .unwrap_or_else(|| panic!("expected command containing {needle:?}"))
        };
        let idx_backup = pos("_backup-db");
        let idx_store = pos("--exclude=upstream/");
        let idx_chown = pos("chown -R root:'sbm'");
        let idx_sbm = pos("/server/sbm");
        let idx_runtime = pos(".runtime.yaml.deploy.tmp");
        let idx_units = pos("systemctl enable --now sbm.service");
        let idx_health = pos("/health/");
        let idx_singbox = pos("server-install.sh");
        let idx_flip = pos("ln -sfn");
        let idx_commit = pos("deployment-info.json");
        let idx_snap = pos(DEPLOY_SNAPSHOTS_DIR);

        assert!(idx_backup < idx_store);
        assert!(idx_store < idx_chown);
        assert!(idx_chown < idx_sbm);
        assert!(idx_sbm < idx_runtime);
        assert!(idx_runtime < idx_units);
        assert!(idx_units < idx_health);
        assert!(idx_health < idx_singbox);
        assert!(idx_singbox < idx_flip);
        assert!(idx_flip < idx_commit);
        assert!(idx_commit < idx_snap);
        assert!(
            calls
                .iter()
                .all(|c| !c.contains("nginx") && !c.contains("certbot")),
            "deploy must not reference nginx or certbot"
        );

        // 3. Failing `/health/` during live cutover triggers automatic rollback and never flips `current`.
        let mut fail_raw = ScriptedDeployRunner::new(
            Some(
                "sing_box_version: 1.14.3\nportal:\n  host: vpn.example.com\n  subscription_secret: keep-me-secret\n  health_host: 127.0.0.1\n  health_port: 47070\nnodes:\n  main:\n    host: vpn.example.com\n    ip: 198.51.100.1\n    tls:\n      enabled: false\n"
                    .into(),
            ),
            true,
        );
        fail_raw.current_release = Some("rel-111111111111".to_string());
        fail_raw.has_live_sbm = true;
        fail_raw.fail_health_once = std::sync::atomic::AtomicBool::new(true);
        let fail_runner = Arc::new(fail_raw);
        let session_fail = SshSession::with_runner("vps.example.com", fail_runner.clone()).unwrap();
        let rb_err = deploy_remote(&session_fail, &settings, &opts).unwrap_err();
        assert!(
            rb_err.contains("automatically rolled back"),
            "expected automatic rollback message, got: {rb_err}"
        );
        let fail_calls = fail_runner.calls.lock().unwrap();
        assert!(
            fail_calls.iter().any(|c| c.contains(
                "install -o root -g root -m 0755 '/usr/local/bin/sbm.prev' '/usr/local/bin/sbm'"
            )),
            "auto-rollback must restore sbm.prev"
        );
        assert!(
            fail_calls.iter().any(|c| c.contains("runtime.yaml.prev")
                && c.contains("install -o root -g 'sbm' -m 0640")),
            "auto-rollback must restore runtime.yaml.prev"
        );
        assert!(
            fail_calls
                .iter()
                .any(|c| c.contains("127.0.0.1:47070/health/")),
            "auto-rollback must verify health on previous portal.health_port 47070"
        );
        assert!(
            fail_calls.iter().all(|c| !c.contains("ln -sfn")),
            "failed deploy must NEVER flip releases/current"
        );

        // 4. `--skip-code` preserves live runtime.yaml (does not rewrite runtime.yaml).
        let skip_runner = Arc::new(ScriptedDeployRunner::new(None, true));
        let session_skip = SshSession::with_runner("vps.example.com", skip_runner.clone()).unwrap();
        let mut skip_opts = DeployOptions::production(dir.clone(), BTreeMap::new());
        skip_opts.skip_code = true;
        deploy_remote(&session_skip, &settings, &skip_opts).unwrap();
        assert!(
            skip_runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|c| !c.contains(".runtime.yaml.deploy.tmp")),
            "--skip-code must not overwrite remote runtime.yaml"
        );

        // 5. Tampered packaged file fails local preflight before SSH.
        let rel_dir_name = ReleaseInfo::read(&dir.join("config/generated/release-info.json"))
            .unwrap()
            .release_dir_name;
        fs::write(
            dir.join("releases")
                .join(&rel_dir_name)
                .join("server/config.json"),
            b"{\"tampered\":true}",
        )
        .unwrap();
        let tampered_runner = Arc::new(ScriptedDeployRunner::new(None, true));
        let session_tampered =
            SshSession::with_runner("vps.example.com", tampered_runner.clone()).unwrap();
        let tampered_err = deploy_remote(&session_tampered, &settings, &opts).unwrap_err();
        assert!(
            tampered_err.contains("mismatch"),
            "unexpected error: {tampered_err}"
        );
        assert!(tampered_runner.calls.lock().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
