use std::path::Path;

use chrono::Utc;

use super::{DB_BACKUPS_KEEP, REMOTE_SBM_BINARY, validate_generation_dir_name};
use crate::config::{SERVICE_USER, ServerSettings};
use crate::release::{SERVER_DIR_NAME, SERVER_SBM_FILENAME, validate_release_dir_name};
use crate::ssh::{SshSession, shell_quote};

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

pub(super) fn probe_remote_live_state(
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
pub(super) struct MigrationPlan {
    pub(super) from: i64,
    pub(super) target: i64,
}

pub(super) enum Candidate<'a> {
    Upload(&'a [u8]),
    Remote(&'a str),
}

/// Run the actual candidate (not its manifest version) as the database owner.
/// Deploy probes a disposable copy before provisioning or touching the live tree.
pub(super) fn probe_schema(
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

pub(super) fn marker_path(db: &str) -> String {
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

pub(super) fn migrate_remote(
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
