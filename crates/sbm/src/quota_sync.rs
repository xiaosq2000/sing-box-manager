//! Narrow Portal observation endpoints and workstation-only quota reconciliation.
use crate::{
    config::{ServerSettings, generate_hex_secret},
    edge::remote::{self, EdgeSyncOutcome, ReceiptWriteback},
    identity::IdentityVerifyError,
    operator::{ensure_owned_private_dir_0700, resolve_node_ssh_target},
    provider::{self, BillingReport, NodeBillingOutcome, NodeBillingRow},
    quota::{NodeEnforcementReceipt, ProviderObservation, provider_observation_protects},
    reconcile::EffectiveRoster,
    ssh::SshSession,
    store::Store,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

pub const QUOTA_SYNC_SCHEMA_VERSION: u32 = 1;
pub const MAX_PROVIDER_INGEST_BYTES: usize = 64 * 1024;
const INFO: &str = "sudo -n -u sbm env SBM_LOCAL=1 /usr/local/bin/sbm _quota-sync-portal-info";
const INGEST: &str =
    "sudo -n -u sbm env SBM_LOCAL=1 /usr/local/bin/sbm _ingest-provider-observation";
const SAVED_TRIGGER_FAILED: &str = "provider observation saved in DB but sync trigger failed";
const STALE_TRIGGER_FAILED: &str =
    "stale provider observation ignored, but Portal sync trigger failed";
const UPGRADE: &str =
    "Portal does not support v0.16 quota sync; deploy Portal with --migrate first";

#[derive(Serialize, Deserialize)]
pub struct PortalInfo {
    pub format_version: u32,
    pub database_identity: String,
    pub portal_node_id: String,
    pub authorization_generation: i64,
    pub portal_enforcement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness_secs: Option<i64>,
    pub observations: BTreeMap<String, ProviderObservation>,
    pub receipts: BTreeMap<String, NodeEnforcementReceipt>,
}

impl PortalInfo {
    /// Effective Portal freshness budget in seconds.
    ///
    /// Legacy v0.16–v0.17 Portals omit `freshness_secs` and enforce the historical 45m budget.
    pub fn effective_freshness_secs(&self) -> Result<i64, String> {
        match self.freshness_secs {
            None => Ok(crate::quota::PROVIDER_FRESHNESS_SECS),
            Some(secs) if secs > 0 => Ok(secs),
            Some(_) => Err("Portal returned invalid freshness_secs".into()),
        }
    }
}

pub fn portal_info(s: &ServerSettings) -> Result<PortalInfo, String> {
    Store::open_read_only(&s.database_path)?.read_snapshot(|db| {
        let view = EffectiveRoster::in_snapshot(s, db)?;
        Ok(PortalInfo {
            format_version: 1,
            portal_enforcement: view.enforcement().into(),
            database_identity: view.identity.database_identity,
            portal_node_id: s.portal_node_id().into(),
            authorization_generation: db.authorization_generation()?,
            freshness_secs: Some(s.provider_freshness_secs()),
            observations: db.list_provider_observations()?,
            receipts: db.list_node_enforcement_receipts()?,
        })
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderObservationIngestRequest {
    pub format_version: u32,
    pub database_identity: String,
    pub node_id: String,
    pub used_bytes: u64,
    pub plan_total_bytes: u64,
    pub next_reset_unix: i64,
    pub provider_suspended: Option<bool>,
    pub observation_generation: i64,
}

#[derive(Serialize, Deserialize)]
pub struct ProviderObservationIngestResponse {
    pub accepted: bool,
    pub authorization_generation: i64,
    pub decision_changed: bool,
    pub sync_requested: bool,
    pub node_protected: Option<bool>,
}

pub fn ingest(
    s: &ServerSettings,
    input: impl Read,
) -> Result<ProviderObservationIngestResponse, String> {
    let mut buf = Vec::new();
    input
        .take(MAX_PROVIDER_INGEST_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "read provider observation")?;
    if buf.len() > MAX_PROVIDER_INGEST_BYTES {
        return Err("provider observation exceeds 64 KiB".into());
    }
    let req: ProviderObservationIngestRequest =
        serde_json::from_slice(&buf).map_err(|_| "invalid provider observation request")?;
    if req.format_version != 1 {
        return Err("unsupported provider observation version".into());
    }
    let node = s.node(&req.node_id).ok_or("unknown node")?;
    if !node.is_provider_managed() {
        return Err("node is not provider-managed".into());
    }
    if req.plan_total_bytes == 0
        || req.next_reset_unix <= 0
        || chrono::DateTime::<Utc>::from_timestamp(req.next_reset_unix, 0).is_none()
        || req.observation_generation < 1
        || i64::try_from(req.used_bytes).is_err()
        || i64::try_from(req.plan_total_bytes).is_err()
    {
        return Err("invalid provider observation".into());
    }
    let mut db = Store::open_existing_rw(&s.database_path)?;
    if db.database_identity()? != req.database_identity {
        return Err("Portal database identity mismatch".into());
    }
    let before = (req.node_id == s.portal_node_id())
        .then(|| EffectiveRoster::load(s, &db).map(|v| v.decision.decision_digest))
        .transpose()?;
    let obs = ProviderObservation {
        node_id: req.node_id,
        used_bytes: req.used_bytes,
        plan_total_bytes: req.plan_total_bytes,
        next_reset_unix: req.next_reset_unix,
        provider_suspended: req.provider_suspended,
        observed_at_unix: Utc::now().timestamp(),
        observation_generation: req.observation_generation,
    };
    let protects = |o: &ProviderObservation| {
        provider_observation_protects(o, node.privileged_reserve, obs.observed_at_unix)
    };
    let accepted = db.upsert_provider_observation_with(&obs, |old| {
        old.is_none_or(|old| {
            old.next_reset_unix != obs.next_reset_unix || protects(old) != protects(&obs)
        })
    })?;
    let mut response = ProviderObservationIngestResponse {
        accepted,
        authorization_generation: db.authorization_generation()?,
        decision_changed: false,
        sync_requested: false,
        node_protected: None,
    };
    if let Some(before) = before {
        let after = EffectiveRoster::load(s, &db)?;
        response.decision_changed = before != after.decision.decision_digest;
        response.node_protected = Some(after.decision.node_protected);
        response.sync_requested = response.decision_changed || after.enforcement() != "verified";
        if response.sync_requested {
            crate::sync::request_node_sync(&s.sync_trigger_path).map_err(|e| {
                let message = if accepted {
                    SAVED_TRIGGER_FAILED
                } else {
                    STALE_TRIGGER_FAILED
                };
                format!("{message}: {e}")
            })?;
        }
    }
    Ok(response)
}

#[derive(Debug, Clone, Copy)]
pub struct QuotaSyncOptions<'a> {
    pub node: Option<&'a str>,
    pub dry_run: bool,
    pub remote_root: &'a str,
    pub lock_path: Option<&'a Path>,
    /// Strictly ignore `api_key_env` and require SOPS inline provider keys (unattended timer runs).
    pub inline_credentials_only: bool,
    /// Strip `SSH_AUTH_SOCK` from SSH child processes so unattended/preflight runs verify key auth
    /// without relying on an interactive desktop or forwarded SSH agent.
    pub strip_ssh_auth_sock: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncFailureKind {
    Configuration,
    ProviderQuery,
    PortalTransport,
    PortalIdentity,
    PortalUnavailable,
    PortalIncompatible,
    NodeSync,
    Internal,
}

impl SyncFailureKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::ProviderQuery => "provider_query",
            Self::PortalTransport => "portal_transport",
            Self::PortalIdentity => "portal_identity",
            Self::PortalUnavailable => "portal_unavailable",
            Self::PortalIncompatible => "portal_incompatible",
            Self::NodeSync => "node_sync",
            Self::Internal => "internal",
        }
    }

    /// Allowlisted human description safe for outbound alert emails and persisted alert state.
    pub const fn safe_alert_description(self) -> &'static str {
        match self {
            Self::Configuration => {
                "workstation configuration or inline credential error; run sbm check and verify SOPS inline provider api_key"
            }
            Self::ProviderQuery => {
                "provider billing query failed; run sbm billing on the workstation"
            }
            Self::PortalTransport => {
                "Portal SSH connection failed; check network connectivity and SSH keys"
            }
            Self::PortalIdentity => {
                "Portal host identity verification failed; verify Portal deployment"
            }
            Self::PortalUnavailable => {
                "Portal quota state command failed; check sudo permissions and Portal service"
            }
            Self::PortalIncompatible => {
                "Portal version is incompatible with quota sync; deploy updated Portal release"
            }
            Self::NodeSync => {
                "one or more nodes failed during quota sync; inspect node status table below"
            }
            Self::Internal => {
                "internal workstation quota sync lock or runtime error; check local permissions"
            }
        }
    }
}

/// Strictly ordered sequence token stamped inside `quota-sync.lock` before releasing it.
///
/// Guarantees total outcome ordering across non-nested `quota-sync.lock` -> `quota-sync-alert.lock`
/// handoffs without relying on wall-clock timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRunOrder {
    pub lock_epoch: String,
    pub seq: u64,
}

impl std::fmt::Display for SyncFailureKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncFailure {
    pub kind: SyncFailureKind,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    Busy,
}

#[derive(Debug)]
pub enum SyncOutcome {
    Completed {
        report: QuotaSyncReport,
        portal_freshness_secs: i64,
        freshness_drift: bool,
        order: Option<SyncRunOrder>,
    },
    Failed {
        failure: SyncFailure,
        report: Option<QuotaSyncReport>,
        portal_freshness_secs: Option<i64>,
        freshness_drift: bool,
        order: Option<SyncRunOrder>,
    },
    Skipped(SkipReason),
}

impl SyncOutcome {
    pub fn order(&self) -> Option<&SyncRunOrder> {
        match self {
            Self::Completed { order, .. } | Self::Failed { order, .. } => order.as_ref(),
            Self::Skipped(_) => None,
        }
    }
}

#[derive(Debug)]
pub(crate) enum LockError {
    Busy(String),
    Io(String),
}

impl LockError {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::Busy(m) | Self::Io(m) => m,
        }
    }
}

pub(crate) struct FileLock(std::fs::File);

impl FileLock {
    /// Atomically increment the persistent `<epoch>:<seq>` token stored inside this exclusively
    /// locked file, providing a total causal order across sequential non-nested locks.
    fn advance_sequence(&mut self) -> Result<SyncRunOrder, String> {
        let mut raw = String::new();
        self.0
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek lock sequence: {e}"))?;
        let mut bounded = (&self.0).take(128);
        bounded
            .read_to_string(&mut raw)
            .map_err(|e| format!("read lock sequence: {e}"))?;
        let (epoch, prev_seq) = parse_lock_sequence(&raw).unwrap_or_else(|| {
            let new_epoch = generate_hex_secret(8).unwrap_or_else(|_| "0000000000000000".into());
            (new_epoch, 0)
        });
        let next = SyncRunOrder {
            lock_epoch: epoch,
            seq: prev_seq.saturating_add(1),
        };
        let encoded = format!("{}:{}\n", next.lock_epoch, next.seq);
        self.0
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("rewind lock sequence: {e}"))?;
        self.0
            .set_len(0)
            .map_err(|e| format!("truncate lock sequence: {e}"))?;
        self.0
            .write_all(encoded.as_bytes())
            .and_then(|()| self.0.flush())
            .map_err(|e| format!("write lock sequence: {e}"))?;
        Ok(next)
    }
}

fn parse_lock_sequence(raw: &str) -> Option<(String, u64)> {
    let trimmed = raw.trim();
    let (epoch, seq_str) = trimmed.split_once(':')?;
    if epoch.is_empty() || epoch.len() > 64 || !epoch.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let seq = seq_str.parse::<u64>().ok()?;
    Some((epoch.to_string(), seq))
}

impl std::ops::Deref for FileLock {
    type Target = std::fs::File;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Explicitly unlock the open file description so a concurrently forked
        // child waiting for execve() cannot transiently hold the flock open.
        let _ = self.0.unlock();
    }
}

pub(crate) fn acquire_file_lock(
    path: &Path,
    label: &str,
    blocking: bool,
) -> Result<FileLock, LockError> {
    #[cfg(unix)]
    use rustix::fs::OFlags;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let error = |e: std::io::Error| LockError::Io(format!("{label} lock {}: {e}", path.display()));
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_owned_private_dir_0700(parent).map_err(LockError::Io)?;
    }
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    let file = options
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(error)?;
    #[cfg(unix)]
    {
        let meta = file.metadata().map_err(error)?;
        if !meta.is_file() || meta.nlink() != 1 || meta.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(LockError::Io(format!(
                "unsafe {label} lock: {}",
                path.display()
            )));
        }
    }
    if blocking {
        file.lock().map_err(error)?;
    } else {
        file.try_lock().map_err(|e| match e {
            fs::TryLockError::WouldBlock => LockError::Busy(format!(
                "another sbm {label} process is already running (lock held: {})",
                path.display()
            )),
            fs::TryLockError::Error(e) => error(e),
        })?;
    }
    let lock = FileLock(file);
    #[cfg(unix)]
    lock.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(error)?;
    Ok(lock)
}

fn env_dir(key: &str) -> Option<std::path::PathBuf> {
    let value = std::env::var_os(key)?;
    match value.to_str() {
        Some(s) if s.trim().is_empty() => None,
        Some(s) => Some(s.trim().into()),
        None => Some(value.into()),
    }
}

#[cfg(not(unix))]
fn default_lock_path() -> std::path::PathBuf {
    env_dir("LOCALAPPDATA")
        .or_else(|| env_dir("APPDATA"))
        .unwrap_or_else(std::env::temp_dir)
        .join("sbm/quota-sync.lock")
}

#[cfg(unix)]
fn default_lock_path() -> std::path::PathBuf {
    if let Some(runtime) = env_dir("XDG_RUNTIME_DIR") {
        return runtime.join("sbm/quota-sync.lock");
    }
    if let Some(cache) =
        env_dir("XDG_CACHE_HOME").or_else(|| env_dir("HOME").map(|home| home.join(".cache")))
    {
        return cache.join("sbm/quota-sync.lock");
    }
    std::env::temp_dir()
        .join(format!(
            "sbm-runtime-{}",
            rustix::process::getuid().as_raw()
        ))
        .join("quota-sync.lock")
}

fn lock(custom: Option<&Path>) -> Result<FileLock, LockError> {
    let path = custom.map(Path::to_owned).unwrap_or_else(default_lock_path);
    acquire_file_lock(&path, "quota sync", false)
}

#[derive(Debug, Serialize)]
pub struct QuotaSyncReport {
    pub schema_version: u32,
    pub dry_run: bool,
    pub observed_at: String,
    pub required_freshness_secs: i64,
    pub portal_freshness_secs: i64,
    pub freshness_drift: bool,
    pub nodes: Vec<QuotaSyncNodeReport>,
}

impl QuotaSyncReport {
    pub fn result(&self) -> Result<(), String> {
        if self.nodes.iter().any(|row| row.error.is_some()) {
            return Err("one or more nodes failed during quota sync".into());
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct QuotaSyncNodeReport {
    pub node_id: String,
    pub name: String,
    pub role: &'static str,
    pub provider: Option<String>,
    pub provider_status: &'static str,
    pub used_bytes: Option<u64>,
    pub plan_total_bytes: Option<u64>,
    pub next_reset_at: Option<String>,
    pub ingest_action: &'static str,
    pub sync_action: &'static str,
    pub drift_reasons: Vec<&'static str>,
    pub error: Option<String>,
}

impl QuotaSyncNodeReport {
    fn fail(&mut self, error: &str) {
        match &mut self.error {
            Some(prev) => {
                prev.push_str("; ");
                prev.push_str(error);
            }
            None => self.error = Some(error.into()),
        }
    }
}

fn scrubbed_envs(s: &ServerSettings) -> Vec<String> {
    s.nodes
        .values()
        .filter_map(|n| n.provider.as_ref()?.api_key_env())
        .chain([
            "SBM_CLIENT_SIGNING_KEY",
            "SOPS_AGE_KEY",
            "SOPS_AGE_KEY_FILE",
            "SOPS_AGE_KEY_CMD",
        ])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

pub fn run(s: &ServerSettings, opts: QuotaSyncOptions<'_>) -> Result<QuotaSyncReport, String> {
    let query = if opts.inline_credentials_only {
        provider::query_billing_for_sync_inline_only
    } else {
        provider::query_billing_for_sync
    };
    run_with(s, opts, query, SshSession::connect_unattended)
}

/// Run workstation quota sync and return a typed [`SyncOutcome`] covering pre-report failures,
/// per-node failures, and lock contention; `quota-sync.lock` is released before returning.
pub fn run_outcome(s: &ServerSettings, opts: QuotaSyncOptions<'_>) -> SyncOutcome {
    let query = if opts.inline_credentials_only {
        provider::query_billing_for_sync_inline_only
    } else {
        provider::query_billing_for_sync
    };
    run_outcome_with(s, opts, query, SshSession::connect_unattended)
}

fn run_with(
    s: &ServerSettings,
    opts: QuotaSyncOptions<'_>,
    query: impl FnOnce(&ServerSettings, Option<&str>) -> Result<BillingReport, String>,
    connect: impl Fn(&str, Vec<String>) -> Result<SshSession, String>,
) -> Result<QuotaSyncReport, String> {
    match run_outcome_with(s, opts, query, connect) {
        SyncOutcome::Completed { report, .. } => Ok(report),
        SyncOutcome::Failed {
            report: Some(report),
            ..
        } => Ok(report),
        SyncOutcome::Failed {
            failure,
            report: None,
            ..
        } => Err(failure.summary),
        SyncOutcome::Skipped(SkipReason::Busy) => {
            let path = opts
                .lock_path
                .map(Path::to_owned)
                .unwrap_or_else(default_lock_path);
            Err(format!(
                "another sbm quota sync process is already running (lock held: {})",
                path.display()
            ))
        }
    }
}

fn stamp_order(lock_guard: &mut Option<FileLock>) -> Result<Option<SyncRunOrder>, String> {
    match lock_guard.as_mut() {
        Some(g) => g.advance_sequence().map(Some),
        None => Ok(None),
    }
}

fn fail_global(
    kind: SyncFailureKind,
    summary: impl Into<String>,
    lock_guard: &mut Option<FileLock>,
) -> SyncOutcome {
    let summary = summary.into();
    match stamp_order(lock_guard) {
        Ok(order) => SyncOutcome::Failed {
            failure: SyncFailure { kind, summary },
            report: None,
            portal_freshness_secs: None,
            freshness_drift: false,
            order,
        },
        Err(_) => SyncOutcome::Failed {
            failure: SyncFailure {
                kind: SyncFailureKind::Internal,
                summary: "failed to persist quota-sync.lock sequence token".into(),
            },
            report: None,
            portal_freshness_secs: None,
            freshness_drift: false,
            order: None,
        },
    }
}

fn run_outcome_with(
    s: &ServerSettings,
    opts: QuotaSyncOptions<'_>,
    query: impl FnOnce(&ServerSettings, Option<&str>) -> Result<BillingReport, String>,
    connect: impl Fn(&str, Vec<String>) -> Result<SshSession, String>,
) -> SyncOutcome {
    let mut lock_guard: Option<FileLock> = None;
    let filter = opts.node.map(str::trim);
    if let Some(id) = filter
        && !s.nodes.contains_key(id)
    {
        return fail_global(
            SyncFailureKind::Configuration,
            format!("unknown node {id:?}"),
            &mut lock_guard,
        );
    }
    let root = match crate::provision::validate_remote_root(opts.remote_root) {
        Ok(root) => root,
        Err(_) => {
            return fail_global(
                SyncFailureKind::Configuration,
                "invalid --remote-root path",
                &mut lock_guard,
            );
        }
    };
    if !opts.dry_run {
        match lock(opts.lock_path) {
            Ok(guard) => lock_guard = Some(guard),
            Err(LockError::Busy(_)) => return SyncOutcome::Skipped(SkipReason::Busy),
            Err(LockError::Io(_)) => {
                return fail_global(
                    SyncFailureKind::Internal,
                    "unable to acquire quota-sync.lock; check local permissions",
                    &mut lock_guard,
                );
            }
        }
    }
    if opts.inline_credentials_only {
        let missing: Vec<&str> = s
            .nodes
            .iter()
            .filter(|(id, _)| filter.is_none_or(|f| f == id.as_str()))
            .filter_map(|(id, node)| {
                node.provider
                    .as_ref()
                    .filter(|p| !p.has_inline_api_key())
                    .map(|_| id.as_str())
            })
            .collect();
        if !missing.is_empty() {
            return fail_global(
                SyncFailureKind::Configuration,
                format!(
                    "unattended --notify sync requires SOPS inline provider api_key for node(s): {} (api_key_env is disabled)",
                    missing.join(", ")
                ),
                &mut lock_guard,
            );
        }
    }
    let billing = match query(s, filter) {
        Ok(b) => b,
        Err(_) => {
            return fail_global(
                SyncFailureKind::ProviderQuery,
                "provider billing query failed; run sbm billing",
                &mut lock_guard,
            );
        }
    };
    let mut remove = scrubbed_envs(s);
    if opts.strip_ssh_auth_sock && !remove.iter().any(|k| k == "SSH_AUTH_SOCK") {
        remove.push("SSH_AUTH_SOCK".to_string());
    }
    let session = |id: &str| -> Result<SshSession, &'static str> {
        let (_, host) = resolve_node_ssh_target(None, s, Some(id))
            .map_err(|_| "invalid or missing SSH target configuration; run sbm check")?;
        connect(&host, remove.clone())
            .map_err(|_| "invalid or missing SSH target configuration; run sbm check")
    };
    let portal = match session(s.portal_node_id()) {
        Ok(p) => p,
        Err(msg) => return fail_global(SyncFailureKind::Configuration, msg, &mut lock_guard),
    };
    match remote::verify_portal_classified(s, &portal) {
        Ok(()) => {}
        Err(IdentityVerifyError::Transport(_)) => {
            return fail_global(
                SyncFailureKind::PortalTransport,
                "Portal SSH unavailable",
                &mut lock_guard,
            );
        }
        Err(IdentityVerifyError::Command(_)) => {
            return fail_global(
                SyncFailureKind::PortalUnavailable,
                "cannot verify Portal identity; check sudo permissions and Portal deployment",
                &mut lock_guard,
            );
        }
        Err(IdentityVerifyError::Mismatch(_)) => {
            return fail_global(
                SyncFailureKind::PortalIdentity,
                "cannot verify Portal identity; check Portal deployment",
                &mut lock_guard,
            );
        }
    }
    let out = match portal.run_remote_raw(INFO, None) {
        Ok(out) => out,
        Err(_) => {
            return fail_global(
                SyncFailureKind::PortalTransport,
                "Portal SSH unavailable",
                &mut lock_guard,
            );
        }
    };
    if !out.success() {
        if out.exit_code == 255 {
            return fail_global(
                SyncFailureKind::PortalTransport,
                "Portal SSH unavailable",
                &mut lock_guard,
            );
        }
        if out.stderr.contains("unrecognized subcommand") || out.stderr.contains("migrate") {
            return fail_global(
                SyncFailureKind::PortalIncompatible,
                UPGRADE,
                &mut lock_guard,
            );
        }
        return fail_global(
            SyncFailureKind::PortalUnavailable,
            "cannot read Portal quota state; check sudo permissions and Portal deployment",
            &mut lock_guard,
        );
    }
    let info: PortalInfo = match serde_json::from_str(&out.stdout) {
        Ok(info) => info,
        Err(_) => {
            return fail_global(
                SyncFailureKind::PortalIncompatible,
                UPGRADE,
                &mut lock_guard,
            );
        }
    };
    if info.format_version != 1 {
        return fail_global(
            SyncFailureKind::PortalIncompatible,
            UPGRADE,
            &mut lock_guard,
        );
    }
    if info.portal_node_id != s.portal_node_id() {
        return fail_global(
            SyncFailureKind::PortalIdentity,
            "Portal node mismatch",
            &mut lock_guard,
        );
    }
    let portal_freshness_secs = match info.effective_freshness_secs() {
        Ok(secs) => secs,
        Err(err) => return fail_global(SyncFailureKind::PortalIncompatible, err, &mut lock_guard),
    };
    let required_freshness_secs = s.provider_freshness_secs();
    let freshness_drift = portal_freshness_secs < required_freshness_secs;
    let mut nodes = Vec::new();
    for billing_row in billing.nodes {
        let mut row = process_observation(&portal, &info, billing_row, opts.dry_run);
        if row.role == "edge" {
            match reconcile_edge(s, &portal, &info, &mut row, &root, opts.dry_run, &session) {
                Ok(action) => row.sync_action = action,
                Err(err) => row.fail(&err),
            }
        }
        nodes.push(row);
    }
    let report = QuotaSyncReport {
        schema_version: QUOTA_SYNC_SCHEMA_VERSION,
        dry_run: opts.dry_run,
        observed_at: billing.observed_at,
        required_freshness_secs,
        portal_freshness_secs,
        freshness_drift,
        nodes,
    };
    let order = match stamp_order(&mut lock_guard) {
        Ok(order) => order,
        Err(_) => {
            return SyncOutcome::Failed {
                failure: SyncFailure {
                    kind: SyncFailureKind::Internal,
                    summary: "failed to persist quota-sync.lock sequence token".into(),
                },
                report: Some(report),
                portal_freshness_secs: Some(portal_freshness_secs),
                freshness_drift,
                order: None,
            };
        }
    };
    let failed_ids: Vec<&str> = report
        .nodes
        .iter()
        .filter(|r| r.error.is_some())
        .map(|r| r.node_id.as_str())
        .collect();
    if failed_ids.is_empty() {
        SyncOutcome::Completed {
            report,
            portal_freshness_secs,
            freshness_drift,
            order,
        }
    } else {
        SyncOutcome::Failed {
            failure: SyncFailure {
                kind: SyncFailureKind::NodeSync,
                summary: format!(
                    "one or more nodes failed during quota sync ({})",
                    failed_ids.join(", ")
                ),
            },
            report: Some(report),
            portal_freshness_secs: Some(portal_freshness_secs),
            freshness_drift,
            order,
        }
    }
}

fn process_observation(
    portal: &SshSession,
    info: &PortalInfo,
    billing: NodeBillingRow,
    dry: bool,
) -> QuotaSyncNodeReport {
    let (provider_status, metrics) = match billing.outcome {
        NodeBillingOutcome::Ok(m) => ("ok", Some(m)),
        NodeBillingOutcome::Suspended(m) => ("suspended", Some(m)),
        NodeBillingOutcome::Unconfigured => ("unconfigured", None),
        NodeBillingOutcome::Error { .. } => ("error", None),
    };
    let local = billing.node_id == info.portal_node_id;
    let mut row = QuotaSyncNodeReport {
        node_id: billing.node_id,
        name: billing.name,
        provider: billing.provider,
        role: if local { "portal" } else { "edge" },
        provider_status,
        used_bytes: metrics.as_ref().map(|m| m.used_bytes),
        plan_total_bytes: metrics.as_ref().map(|m| m.plan_total_bytes),
        next_reset_at: metrics.as_ref().map(|m| m.next_reset_at.clone()),
        ingest_action: "skipped",
        sync_action: "error",
        drift_reasons: vec![],
        error: (provider_status == "error")
            .then(|| "provider query failed; check sbm billing".into()),
    };
    if local {
        row.sync_action = match (info.portal_enforcement.as_str(), dry && metrics.is_some()) {
            ("verified", _) => "in_sync",
            (_, true) => "would_trigger_sync",
            _ => "pending_local_reconcile",
        };
    }
    if let Some(metrics) = metrics {
        if dry {
            row.ingest_action = "would_ingest";
            return row;
        }
        let req = ProviderObservationIngestRequest {
            format_version: 1,
            database_identity: info.database_identity.clone(),
            node_id: row.node_id.clone(),
            used_bytes: metrics.used_bytes,
            plan_total_bytes: metrics.plan_total_bytes,
            next_reset_unix: metrics.next_reset_unix,
            provider_suspended: metrics.suspended,
            observation_generation: info
                .observations
                .get(&row.node_id)
                .map_or(1, |o| o.observation_generation.saturating_add(1)),
        };
        match send_observation(portal, &req) {
            Ok(resp) => {
                row.ingest_action = if resp.accepted {
                    "ingested"
                } else {
                    "stale_ignored"
                };
                if local {
                    row.sync_action = if resp.sync_requested {
                        "triggered_sync"
                    } else {
                        "in_sync"
                    };
                }
            }
            Err(err) => {
                if local {
                    row.sync_action = "error";
                }
                row.ingest_action = match err {
                    SAVED_TRIGGER_FAILED if local => "ingested",
                    STALE_TRIGGER_FAILED if local => "stale_ignored",
                    _ => "error",
                };
                row.fail(err)
            }
        }
    }
    row
}

// Never copy remote diagnostics or arbitrary provider errors into reports.
fn send_observation(
    portal: &SshSession,
    req: &ProviderObservationIngestRequest,
) -> Result<ProviderObservationIngestResponse, &'static str> {
    let payload = serde_json::to_vec(req).map_err(|_| "encode provider observation")?;
    let out = portal
        .run_remote_raw(INGEST, Some(&payload))
        .map_err(|_| "Portal SSH transport failure")?;
    if !out.success() {
        for message in [
            "conflicting provider observation at same generation",
            SAVED_TRIGGER_FAILED,
            STALE_TRIGGER_FAILED,
            "Portal database identity mismatch",
            "node is not provider-managed",
            "unknown node",
            "invalid provider observation",
        ] {
            if out.stderr.contains(message) {
                return Err(message);
            }
        }
        return Err(if out.stderr.contains("unrecognized subcommand") {
            UPGRADE
        } else {
            "Portal observation ingestion failed; check SSH and Portal deployment"
        });
    }
    serde_json::from_str(&out.stdout).map_err(|_| "invalid Portal ingestion response")
}

fn reconcile_edge(
    s: &ServerSettings,
    portal: &SshSession,
    info: &PortalInfo,
    row: &mut QuotaSyncNodeReport,
    root: &str,
    dry: bool,
    session: &impl Fn(&str) -> Result<SshSession, &'static str>,
) -> Result<&'static str, String> {
    let id = &row.node_id;
    s.require_explicit_edge_access(id)
        .map_err(|_| "invalid Edge access configuration; run sbm check".to_string())?;
    s.to_edge_runtime_config(id)
        .map_err(|_| "invalid Edge runtime configuration; run sbm check".to_string())?;
    let digest = remote::digest(portal, id)?;
    let edge = session(id).map_err(|msg| msg.to_string())?;
    let state = remote::state(&edge, id, root)
        .map_err(|_| "cannot inspect Edge; check SSH, identity and deployment")?;
    let reasons = &mut row.drift_reasons;
    *reasons = remote::compare(&digest, &state);
    if reasons.contains(&"generation") || reasons.contains(&"node_spec_digest") {
        row.sync_action = "drift_unrecoverable";
        return Err("generation or node specification drift; deploy Portal then Edge".into());
    }
    if reasons == &["tls"] {
        row.sync_action = "drift_tls";
        return Err("TLS needs attention; run sbm tls ensure or redeploy".into());
    }
    if reasons.is_empty() {
        row.sync_action = "error";
        let current = digest.authorization_generation;
        let applied = if state.supports_generation_fence {
            match state.applied_generation {
                Some(g) if g < 1 => return Err("invalid Edge applied_generation".into()),
                Some(g) if current.is_some_and(|cur| g > cur) => {
                    return Err(
                        "Edge applied_generation exceeds Portal authorization_generation".into(),
                    );
                }
                Some(g) if current.is_some_and(|cur| g < cur) => {
                    // Matching bytes cannot rule out an intervening A→B→A revocation.
                    reasons.push("stale_fence");
                    None
                }
                None => {
                    reasons.push("missing_fence");
                    None
                }
                generation => generation,
            }
        } else {
            if state.applied_generation.is_some() {
                return Err("unexpected applied_generation from legacy Edge".into());
            }
            let receipt = info.receipts.get(id).filter(|r| {
                r.roster_digest == digest.roster_digest
                    && r.applied_generation >= 1
                    && current.is_none_or(|cur| r.applied_generation <= cur)
            });
            if receipt.is_none() {
                reasons.push("missing_portal_receipt");
            }
            receipt.map(|r| r.applied_generation)
        };
        if let Some(applied_generation) = applied {
            if !dry {
                let receipt = NodeEnforcementReceipt {
                    node_id: id.clone(),
                    applied_generation,
                    roster_digest: digest.roster_digest,
                    verified_at_unix: Utc::now().timestamp(),
                    verification_level: "verified_unchanged".into(),
                };
                match remote::record_edge_receipt(portal, &digest.database_identity, &receipt) {
                    Ok(true) => {}
                    Ok(false) => row.fail("Portal rejected stale Edge receipt; retry quota sync"),
                    Err(_) => row
                        .fail("Edge verified but Portal receipt refresh failed; retry quota sync"),
                }
            }
            return Ok("in_sync");
        }
    }
    if dry {
        return Ok("would_push");
    }
    // Push rechecks host identity via a non-secret channel. Do not forward
    // arbitrary host output, even on a failed second handshake.
    let (outcome, writeback) = remote::push_with_receipt(portal, &edge, id, root, None, false, None)
        .map_err(|_| "Edge push failed; old access may still be valid; check deployment and retry sbm sync --node")?;
    match writeback {
        ReceiptWriteback::StaleRejected => {
            row.fail("Portal rejected stale Edge receipt; retry quota sync")
        }
        ReceiptWriteback::Failed(_) => {
            row.fail("Edge synced but Portal receipt writeback failed; retry quota sync")
        }
        ReceiptWriteback::NotApplicable | ReceiptWriteback::Recorded => {}
    }
    Ok(match outcome {
        EdgeSyncOutcome::Restarted => "pushed_restarted",
        EdgeSyncOutcome::Unchanged => "pushed_unchanged",
    })
}

#[cfg(test)]
mod tests;
