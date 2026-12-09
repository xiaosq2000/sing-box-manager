//! Atomic VPS deployment (`sbm deploy <host>`) shipping the static Rust `sbm` binary,
//! content-addressed `releases/` store, hardened systemd units, and zero-Python Nginx config.
//!
//! Strict safety & ordering invariants:
//! 1. Local preflight: bind `release-info.json` to `manifest.json` (`ReleaseManifest::load_and_verify`),
//!    verify EVERY `server_members` & `client_members` file size/SHA-256 on disk, and constrain
//!    all payload symlinks to canonical `releases/store/payload/`.
//! 2. Legacy 1.x migration guard (strictly fail-closed via one checked remote probe, reading
//!    `sbm.db` strictly as `sudo -u sbm` — zero root-owned WALs!) BEFORE bootstrap, binary upload,
//!    or flipping `releases/current`.
//! 3. Optional `--bootstrap` provisioning (preserving any existing Certbot HTTPS site).
//! 4. Remote preflight (`rsync`, `systemctl`, `sudo`, plus `--rsync-path=sudo rsync` fallback for
//!    non-root sudo-capable SSH users).
//! 5. Binary & support scripts rsync (skipped on `--skip-code`) + content-addressed `store/`
//!    (`--exclude=upstream/`) + `rel-<id[:12]>/`.
//! 6. Lock down `<root>` (`root:sbm`, `u+rwX,g+rX,g-w,o-rwx`) while preserving `sbm:sbm` ownership
//!    on any custom in-tree `database_path.parent()`.
//! 7. Apply & verify:
//!    - Merge preserved remote `web.subscription_secret` (fail-closed; skipped on `--skip-code`/`--dry-run`) and atomically install `runtime.yaml` (`0640`).
//!    - Install & verify `sing-box.service` (using `cd <root> && sbm sync --no-reload` when `sbm.db` exists).
//!    - Install all 5 managed systemd units & disable (without deleting) legacy 1.x units.
//!    - Restart `sbm.service` and poll `/health/` with explicit `-H 'Host: localhost'` (20 × 0.5s).
//!    - Update Nginx upstream port & install quoted `/sub/[token]` log redaction.
//!    - Flip `releases/current` ONLY after `sbm.service` health + Nginx pass.
//!    - Commit `release-info.json`, `VERSION`, and `deployment-info.json` (`0640`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use chrono::Utc;
use serde_json::Value;

use crate::config::{
    DEFAULT_STATE_DIR, SERVICE_USER, ServerSettings, extract_preserved_subscription_secret,
    resolve_env_var,
};
use crate::provision::{
    DEFAULT_REMOTE_ROOT, ProvisionOptions, install_managed_units, install_nginx_log_redaction,
    loopback_url_host, provision_remote, update_nginx_upstream_port, validate_remote_root,
};
use crate::release::{
    DeploymentInfo, MANIFEST_FILENAME, ManifestMember, PAYLOAD_DIR_NAME, RELEASE_DIR_PREFIX,
    RELEASE_ID_SHORT_LEN, RENDERED_CONFIG_MODE, ReleaseInfo, ReleaseManifest, SERVER_DIR_NAME,
    STORE_DIR_NAME, command_exists, resolve_under_root, sha256_file, validate_release_dir_name,
    write_file_with_mode,
};
use crate::ssh::{SshSession, shell_quote};
use crate::systemd::LEGACY_V1_UNITS;

pub const REMOTE_SBM_BINARY: &str = "/usr/local/bin/sbm";
pub const REMOTE_SBM_BINARY_PREV: &str = "/usr/local/bin/sbm.prev";
const DEFAULT_BUILT_SBM_REL: &str = "target/xtask-build/x86_64-unknown-linux-musl/release/sbm";

/// Injectable static `sbm` binary builder `(project_root, dotenv) -> Result<PathBuf, String>`.
pub type SbmBinaryBuilderFn =
    Arc<dyn Fn(&Path, &BTreeMap<String, String>) -> Result<PathBuf, String> + Send + Sync>;

/// Options controlling [`deploy_remote`].
pub struct DeployOptions {
    pub remote_root: String,
    pub protocols: Vec<String>,
    pub bootstrap: bool,
    pub skip_code: bool,
    pub dry_run: bool,
    pub certbot_email: Option<String>,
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
            skip_code: false,
            dry_run: false,
            certbot_email: None,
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
    if settings.control_plane.port < 1024 {
        return Err(format!(
            "control_plane.port must be 1024..=65535 for deployment (got {})",
            settings.control_plane.port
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
    verify_local_release_artifacts(
        &release_info,
        &local_release_dir,
        &local_store_dir,
        &opts.protocols,
    )?;

    // 2. Legacy 1.x migration guard runs FIRST (even before `--bootstrap` touches Nginx/units!).
    if !opts.dry_run {
        check_legacy_migration_guard(session, settings, &remote_root)?;
    }

    // 3. Optional bootstrap provisioning.
    if opts.bootstrap {
        provision_remote(
            session,
            settings,
            &ProvisionOptions {
                remote_root: remote_root.clone(),
                certbot_email: opts.certbot_email.clone(),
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

    // 4. Remote preflight (returns `Some("sudo rsync")` when login user cannot write `<remote_root>` directly).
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

    // 5. Sync static Rust `sbm` binary + support scripts (`--skip-code` bypasses).
    if !opts.skip_code {
        sync_sbm_binary_and_support_tree(session, opts, &remote_root, rsync_path.as_deref())?;
    }

    // 6. Sync content-addressed `store/` (excluding build-host `upstream/`) + `rel-<id[:12]>/`.
    sync_store_and_release_dir(
        session,
        &local_store_dir,
        &local_release_dir,
        &remote_store_dir,
        &remote_release_dir,
        opts.dry_run,
        rsync_path.as_deref(),
    )?;

    // 7. Stage `release-info.json.tmp` and `VERSION.tmp`.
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

    // 8. Lock down `<remote_root>` to `root:sbm` read-only (keeping any in-tree DB dir writable by `sbm`).
    lock_down_remote_root(session, settings, &remote_root, opts.dry_run)?;

    // 9. Strict apply & verify sequence:
    // 9a. Merge preserved remote `web.subscription_secret` and atomically install `runtime.yaml`
    //     (skipped on `--skip-code` to match Python release-only rollouts).
    if !opts.skip_code {
        sync_remote_runtime_config(
            session,
            settings,
            &remote_root,
            opts.dry_run,
            rsync_path.as_deref(),
        )?;
    }

    // 9b. Install & verify `sing-box.service`.
    install_and_verify_sing_box(
        session,
        settings,
        &remote_root,
        &remote_release_dir,
        &opts.protocols,
        opts.dry_run,
    )?;

    // 9c. Install all 5 managed systemd units & disable legacy 1.x units.
    install_managed_units(session, settings, &remote_root, opts.dry_run)?;

    // 9d. Restart `sbm.service` and poll `/health/` (20 x 0.5s).
    restart_and_verify_sbm(session, settings, opts.dry_run)?;

    // 9e. Update Nginx upstream port and install quoted `/sub/[token]` log redaction.
    update_nginx_upstream_port(session, settings, opts.dry_run)?;
    install_nginx_log_redaction(session, opts.dry_run)?;

    // 9f. Flip active `releases/current` symlink ONLY after health + Nginx pass.
    flip_active_release_symlink(
        session,
        &remote_releases_root,
        &release_info.release_dir_name,
        opts.dry_run,
    )?;

    // 9g. Commit `release-info.json`, `VERSION`, and `deployment-info.json` (`0640`).
    commit_remote_metadata(
        session,
        &remote_root,
        &remote_generated_dir,
        &remote_release_info,
        &remote_version_file,
        &release_info,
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

fn check_legacy_migration_guard(
    session: &SshSession,
    settings: &ServerSettings,
    remote_root: &str,
) -> Result<(), String> {
    let legacy_unit = format!("/etc/systemd/system/{}", LEGACY_V1_UNITS[0]);
    let db_path = resolve_remote_db_path(settings, remote_root);
    let legacy_q = shell_quote(&legacy_unit);
    let db_q = shell_quote(&db_path);
    let user_q = shell_quote(SERVICE_USER);

    // Single checked remote probe: fails closed on ANY SSH, sudo, or unexpected output.
    // Inspects sbm.db strictly read-only as `sudo -u sbm` (never as root!).
    let probe_cmd = format!(
        "set -eu; \
         if ! sudo test -e {legacy_q}; then \
           echo ABSENT; \
           exit 0; \
         fi; \
         if ! sudo -u {user_q} test -f {db_q}; then \
           echo NEED_MIGRATION; \
           exit 0; \
         fi; \
         val=''; \
         if command -v sqlite3 >/dev/null 2>&1; then \
           val=$(sudo -u {user_q} sqlite3 -readonly {db_q} \"SELECT value FROM stats_metadata WHERE key = 'legacy_migration_completed_at' LIMIT 1;\" 2>/dev/null || true); \
         elif command -v python3 >/dev/null 2>&1; then \
           val=$(sudo -u {user_q} python3 -c \"import sqlite3,sys; c=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True); r=c.execute(\\\"SELECT value FROM stats_metadata WHERE key='legacy_migration_completed_at' LIMIT 1\\\").fetchone(); print(r[0] if r and r[0] else '')\" {db_q} 2>/dev/null || true); \
         else \
           echo 'cannot inspect sbm.db: neither sqlite3 nor python3 found' >&2; \
           exit 1; \
         fi; \
         if [ -n \"$val\" ]; then echo MIGRATED; else echo NEED_MIGRATION; fi"
    );
    let out = session.run_remote(&probe_cmd, None)?;
    match out.stdout.trim() {
        "ABSENT" | "MIGRATED" => Ok(()),
        "NEED_MIGRATION" => {
            let legacy_units = LEGACY_V1_UNITS.join(" ");
            Err(format!(
                "Legacy 1.x control-plane unit detected on {} ({legacy_unit}), and {db_path} \
                 has no completed legacy migration marker. Refusing blind cutover.\n\
                 Migrate legacy accounts and traffic first:\n\
                   1. Quiesce legacy 1.x writers on the VPS:\n\
                      sudo systemctl stop {legacy_units} || true\n\
                   2. Copy scripts/export-legacy-pg.sh and the static Linux sbm binary to the VPS \
                      (build locally with `pixi run -e rust-cross build-sbm-rust`), then export PostgreSQL accounts:\n\
                      sudo -u postgres bash /tmp/export-legacy-pg.sh /tmp/sbm-legacy-accounts.json && \
                      sudo chown {SERVICE_USER}:{SERVICE_USER} /tmp/sbm-legacy-accounts.json\n\
                   3. Import into sbm.db explicitly via `--db` as user {SERVICE_USER}:\n\
                      sudo -u {SERVICE_USER} /tmp/sbm migrate-legacy --db {db_path} \
                      --accounts-json /tmp/sbm-legacy-accounts.json \
                      --legacy-traffic-db {DEFAULT_STATE_DIR}/traffic-stats.sqlite3",
                session.hostname(),
            ))
        }
        other => Err(format!(
            "unexpected legacy migration guard response on {}: {other:?}; aborting fail-closed",
            session.hostname()
        )),
    }
}

fn resolve_remote_db_path(settings: &ServerSettings, remote_root: &str) -> String {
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

fn sync_sbm_binary_and_support_tree(
    session: &SshSession,
    opts: &DeployOptions,
    remote_root: &str,
    rsync_path: Option<&str>,
) -> Result<(), String> {
    let host = session.hostname();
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

    // Sync support scripts (`scripts/` and `sing_box_manager/web/client/` if present locally).
    for rel in ["scripts", "sing_box_manager/web/client"] {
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
    let remote_staged = format!("{remote_inv_dir}/.runtime.yaml.deploy.tmp");

    if dry_run {
        println!(
            "[dry-run] sync derived runtime.yaml to {remote_target} (preserving existing remote web.subscription_secret)"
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

    // Same-directory atomic replace via chown + chmod + mv -f.
    let install_cmd = format!(
        "sudo chown root:{u} {src} && sudo chmod 0640 {src} && sudo mv -f {src} {dst}",
        u = shell_quote(SERVICE_USER),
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

    format!(
        "set -eu; \
         cd {root}; \
         if sudo test -f {db}; then \
           tmp=$(mktemp -d); \
           trap 'sudo rm -rf \"$tmp\"' EXIT; \
           staged=\"$tmp/config.json\"; \
           sudo {sbm} --config {cfg} sync --no-reload --sing-box {sb} --output \"$staged\"; \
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
        inst = shell_quote(&installer),
        srv = shell_quote(&server_dir),
        fresh = fresh_cmd,
        svc = shell_quote(&settings.sing_box_service),
    )
}

fn install_and_verify_sing_box(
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

fn restart_and_verify_sbm(
    session: &SshSession,
    settings: &ServerSettings,
    dry_run: bool,
) -> Result<(), String> {
    let url_host = loopback_url_host(&settings.control_plane.host);
    let port = settings.control_plane.port;
    let health_url = format!("http://{url_host}:{port}/health/");
    let cmd = format!(
        "set -eu; \
         sudo systemctl restart sbm.service; \
         for _ in $(seq 1 20); do \
           if curl -fsS -g -H 'Host: localhost' --max-time 2 {url} >/dev/null 2>&1; then exit 0; fi; \
           sleep 0.5; \
         done; \
         sudo systemctl status sbm.service --no-pager >&2 || true; \
         exit 1",
        url = shell_quote(&health_url),
    );
    if dry_run {
        println!("[dry-run] ssh {} {cmd}", session.hostname());
    } else {
        session.run_remote(&cmd, None)?;
    }
    Ok(())
}

fn flip_active_release_symlink(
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
        migration_status: &'static str,
        existing_remote_yaml: Option<String>,
        fail_migration_probe: bool,
        fail_runtime_read: bool,
        writable_root: bool,
        calls: Mutex<Vec<String>>,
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

            if line.contains("legacy_migration_completed_at") {
                if self.fail_migration_probe {
                    return Ok(CmdOutput {
                        exit_code: 255,
                        stdout: String::new(),
                        stderr: "Permission denied\n".to_string(),
                    });
                }
                return Ok(CmdOutput {
                    exit_code: 0,
                    stdout: format!("{}\n", self.migration_status),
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
            Ok(CmdOutput::default())
        }
    }

    fn setup_fixture_repo(dir: &Path) -> (ServerSettings, PathBuf) {
        let releases = dir.join("releases");
        let store_payload = releases.join("store/payload").join("a".repeat(64));
        fs::create_dir_all(&store_payload).unwrap();
        fs::write(store_payload.join("sing-box"), b"fake-sb").unwrap();

        let cfg_bytes = br#"{"inbounds":[{"type":"trojan"},{"type":"hysteria2"}]}"#;
        let manifest = ReleaseManifest::build_v3(
            "1.14.3".to_string(),
            vec![ManifestMember {
                arcname: "config.json".to_string(),
                mode: REGULAR_ARCHIVE_MODE,
                sha256: sbm_crypto::sha256_hex(cfg_bytes),
                size: cfg_bytes.len() as u64,
                src: "server/config.json".to_string(),
            }],
            Vec::new(),
            vec!["a".repeat(64)],
        )
        .unwrap();
        let rel_name = format!("rel-{}", &manifest.release_id[..12]);
        let rel_dir = releases.join(&rel_name);
        fs::create_dir_all(rel_dir.join("server")).unwrap();
        fs::write(rel_dir.join("server/config.json"), cfg_bytes).unwrap();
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
control_plane:
  host: 127.0.0.1
  port: 47071
deployment:
  host: vpn.example.com
  ip: 198.51.100.1
  tls:
    enabled: false
"#;
        let settings = ServerSettings::load_from_yaml_str(yaml, "fixture.yaml", None).unwrap();
        (settings, fake_sbm)
    }

    #[test]
    fn deploy_fails_closed_on_migration_probe_and_secret_read_and_preserves_order() {
        let dir = std::env::temp_dir().join(format!("sbm-deploy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (settings, fake_sbm) = setup_fixture_repo(&dir);

        let fake_bin_c = fake_sbm.clone();
        let opts = DeployOptions {
            sbm_builder: Arc::new(move |_, _| Ok(fake_bin_c.clone())),
            ..DeployOptions::production(dir.clone(), BTreeMap::new())
        };

        // 1. Legacy 1.x without migration marker fails BEFORE any rsync upload and cites positional export path.
        let blocked_runner = Arc::new(ScriptedDeployRunner {
            migration_status: "NEED_MIGRATION",
            existing_remote_yaml: None,
            fail_migration_probe: false,
            fail_runtime_read: false,
            writable_root: true,
            calls: Mutex::new(Vec::new()),
        });
        let session_blocked =
            SshSession::with_runner("vps.example.com", blocked_runner.clone()).unwrap();
        let err = deploy_remote(&session_blocked, &settings, &opts).unwrap_err();
        assert!(err.contains("legacy migration marker"));
        assert!(err.contains("export-legacy-pg.sh /tmp/sbm-legacy-accounts.json"));
        assert!(
            blocked_runner
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|c| !c.starts_with("rsync ")),
            "migration guard must fail before any rsync upload"
        );

        // 2. SSH failure during migration probe fails CLOSED (never returns Ok).
        let ssh_err_runner = Arc::new(ScriptedDeployRunner {
            migration_status: "ABSENT",
            existing_remote_yaml: None,
            fail_migration_probe: true,
            fail_runtime_read: false,
            writable_root: true,
            calls: Mutex::new(Vec::new()),
        });
        let session_err = SshSession::with_runner("vps.example.com", ssh_err_runner).unwrap();
        assert!(deploy_remote(&session_err, &settings, &opts).is_err());

        // 3. SSH failure reading existing remote runtime.yaml fails CLOSED (never silently rotates secret).
        let read_err_runner = Arc::new(ScriptedDeployRunner {
            migration_status: "MIGRATED",
            existing_remote_yaml: None,
            fail_migration_probe: false,
            fail_runtime_read: true,
            writable_root: true,
            calls: Mutex::new(Vec::new()),
        });
        let session_read_err = SshSession::with_runner("vps.example.com", read_err_runner).unwrap();
        assert!(deploy_remote(&session_read_err, &settings, &opts).is_err());

        // 4. Clean/migrated deploy via non-root sudo user uses `--rsync-path=sudo rsync` and executes in strict order.
        let ok_runner = Arc::new(ScriptedDeployRunner {
            migration_status: "MIGRATED",
            existing_remote_yaml: Some("web:\n  subscription_secret: keep-me-secret\n".into()),
            fail_migration_probe: false,
            fail_runtime_read: false,
            writable_root: false,
            calls: Mutex::new(Vec::new()),
        });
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
        let idx_store = pos("--exclude=upstream/");
        let idx_chown = pos("chown -R root:'sbm'");
        let idx_runtime = pos("runtime.yaml");
        let idx_singbox = pos("server-install.sh");
        let idx_units = pos("systemctl enable --now sbm.service");
        let idx_health = pos("/health/");
        let idx_nginx = pos("sing-box-manager-log.conf");
        let idx_flip = pos("ln -sfn");
        let idx_commit = pos("deployment-info.json");

        assert!(idx_store < idx_chown);
        assert!(idx_chown < idx_runtime);
        assert!(idx_runtime < idx_singbox);
        assert!(idx_singbox < idx_units);
        assert!(idx_units < idx_health);
        assert!(idx_health < idx_nginx);
        assert!(idx_nginx < idx_flip);
        assert!(idx_flip < idx_commit);

        // 5. `--skip-code` preserves live runtime.yaml (does not rewrite runtime.yaml).
        let skip_runner = Arc::new(ScriptedDeployRunner {
            migration_status: "ABSENT",
            existing_remote_yaml: None,
            fail_migration_probe: false,
            fail_runtime_read: false,
            writable_root: true,
            calls: Mutex::new(Vec::new()),
        });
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

        // 6. Tampered packaged file fails local preflight before SSH.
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
        let tampered_runner = Arc::new(ScriptedDeployRunner {
            migration_status: "ABSENT",
            existing_remote_yaml: None,
            fail_migration_probe: false,
            fail_runtime_read: false,
            writable_root: true,
            calls: Mutex::new(Vec::new()),
        });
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
