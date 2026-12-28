//! A single portal admission snapshot and a separate, secret-free root receipt.
use crate::{
    config::ServerSettings,
    quota::{
        AccountPolicyInput, ActiveNodeOverride, BilledUsage, CycleIdentity, MonthlyQuota,
        NodeEnforcementReceipt, NodePolicyInput, NodeProtectionSourceInput, OverrideMode,
        PROVIDER_MAX_FUTURE_SKEW_SECS, PersonalQuotaInput, PolicyEvaluation, ProviderObservation,
        UsageObservation, evaluate_node_policy,
    },
    store::{AccountWithCredentials, NodeQuotaOverride, NodeSecretSet, Store},
    telemetry::{TelemetryStore, telemetry_db_path},
    time::{billing_cycle_for_date, local_date},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::Path,
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Identity {
    pub format_version: u32,
    pub node_id: String,
    pub database_identity: String,
    pub cycle_identity: CycleIdentity,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decision {
    pub decision_digest: String,
    pub automatic_protection: bool,
    pub node_protected: bool,
    pub override_mode: Option<OverrideMode>,
    pub personal_exceeded_ids: Vec<i64>,
    pub suspended_account_ids: Vec<i64>,
    pub zero_privileged_warning: bool,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerificationLevel {
    VerifiedRestarted,
    VerifiedUnchanged,
    Unverified,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Execution {
    pub execution_digest: String,
    pub service_instance: Option<String>,
    pub verification_level: VerificationLevel,
    pub verified_at: Option<String>,
}
impl Execution {
    pub fn verified(&self) -> bool {
        self.verification_level != VerificationLevel::Unverified
            && self
                .service_instance
                .as_ref()
                .is_some_and(|s| !s.is_empty())
            && self
                .verified_at
                .as_ref()
                .is_some_and(|s| DateTime::parse_from_rfc3339(s).is_ok())
            && !self.execution_digest.is_empty()
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ObservationState {
    Uninitialized,
    Healthy,
    MissingAfterInitialized,
    Unreadable,
    Regressed,
    CollectorUnhealthy,
    Disabled,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Observation {
    pub state: ObservationState,
    pub evaluated_at: String,
    pub last_known_node_billed_bytes: Option<u64>,
    pub last_known_account_billed_bytes: BTreeMap<i64, u64>,
    pub degraded_reason: Option<String>,
}
impl Observation {
    pub fn health(&self) -> &'static str {
        match self.state {
            ObservationState::Healthy => "healthy",
            ObservationState::Disabled => "disabled",
            _ => "degraded",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReconcileStatus {
    pub identity: Identity,
    pub decision: Decision,
    pub execution: Execution,
    pub observation: Observation,
}
impl Identity {
    pub(crate) fn initialized(&self, receipt: Option<&ReconcileStatus>) -> bool {
        receipt.is_some_and(|p| {
            p.identity == *self && p.observation.last_known_node_billed_bytes.is_some()
        })
    }
}
impl ReconcileStatus {
    pub(crate) fn verified_for(&self, identity: &Identity, now: DateTime<Utc>) -> bool {
        self.identity.database_identity == identity.database_identity
            && self.identity.node_id == identity.node_id
            && self.execution.verified()
            && DateTime::parse_from_rfc3339(&self.observation.evaluated_at).is_ok_and(|observed| {
                (now - observed.to_utc()).abs() <= chrono::Duration::seconds(180)
            })
    }
    pub fn read(path: &Path) -> Option<Self> {
        let receipt: Self = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
        (receipt.identity.format_version == 1).then_some(receipt)
    }
    pub fn publish(&self, path: &Path) -> Result<(), String> {
        let data = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        publish_file(path, &data).map_err(|e| format!("publish {}: {e}", path.display()))
    }
}
#[cfg(unix)]
fn group_id(groups: &str, name: &str) -> io::Result<u32> {
    groups
        .lines()
        .find_map(|line| {
            let mut f = line.split(':');
            if f.next()? != name {
                return None;
            }
            let gid = f.nth(1)?.parse::<u32>().ok()?;
            (gid != u32::MAX).then_some(gid)
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing service group"))
}
#[cfg(unix)]
use rustix::process::Gid;

pub(crate) fn publish_file(path: &Path, data: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    let group_gid = if rustix::process::geteuid().is_root() {
        let groups = fs::read_to_string("/etc/group").map_err(|e| e.to_string())?;
        Some(Gid::from_raw(
            group_id(&groups, crate::config::SERVICE_USER).map_err(|e| e.to_string())?,
        ))
    } else {
        None
    };
    publish_file_with_group(
        path,
        data,
        #[cfg(unix)]
        group_gid,
    )
}

fn publish_file_with_group(
    path: &Path,
    data: &[u8],
    #[cfg(unix)] group_gid: Option<Gid>,
) -> Result<(), String> {
    let mut random = [0; 16];
    getrandom::getrandom(&mut random).map_err(|e| e.to_string())?;
    let suffix = u128::from_le_bytes(random);
    let publish = || -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(io::ErrorKind::InvalidInput)?;
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        let dir = fs::File::open(parent)?;
        #[cfg(unix)]
        let secure = {
            use std::os::unix::fs::PermissionsExt;
            move |file: &fs::File, mode| -> io::Result<()> {
                if let Some(gid) = group_gid {
                    rustix::fs::fchown(file, Some(rustix::process::Uid::ROOT), Some(gid))?;
                }
                file.set_permissions(fs::Permissions::from_mode(mode))
            }
        };
        #[cfg(unix)]
        secure(&dir, 0o750)?;
        let tmp = parent.join(format!(".receipt-{suffix:032x}"));
        let mut options = fs::OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.write(true).create_new(true).open(&tmp)?;
        let result = (|| {
            file.write_all(data)?;
            #[cfg(unix)]
            secure(&file, 0o640)?;
            file.sync_all()?;
            fs::rename(&tmp, path)?;
            #[cfg(unix)]
            dir.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    };
    publish().map_err(|e| e.to_string())
}

const MAX_CERT_PEM_BYTES: u64 = 1024 * 1024;

pub fn read_public_cert_pem_digest(path: &Path) -> Result<Option<String>, String> {
    Ok(read_public_cert(path)?.map(|pem| format!("{:x}", Sha256::digest(pem))))
}
pub(crate) fn read_public_cert(path: &Path) -> Result<Option<Vec<u8>>, String> {
    #[cfg(unix)]
    let opened = {
        use rustix::fs::{Mode, OFlags, open};
        open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(fs::File::from)
        .map_err(io::Error::from)
    };
    #[cfg(not(unix))]
    let opened = fs::File::open(path);
    read_cert_file(path, opened)
}

pub(crate) fn read_public_cert_pem_digest_confined(
    base_dir: &Path,
    path: &Path,
) -> Result<Option<String>, String> {
    Ok(read_public_cert_confined(base_dir, path)?.map(|pem| format!("{:x}", Sha256::digest(pem))))
}

pub(crate) fn read_public_cert_confined(
    base_dir: &Path,
    path: &Path,
) -> Result<Option<Vec<u8>>, String> {
    use std::path::Component;
    let relative = path
        .strip_prefix(base_dir)
        .map_err(|_| "certificate outside state directory")?;
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err("invalid relative certificate path".into());
    }
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, open, openat};
        // Pin each directory before looking up the next name; never re-open by path.
        let opened = (|| -> io::Result<fs::File> {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mut dir = open(base_dir, flags, Mode::empty())?;
            let mut parts = relative.iter();
            let leaf = parts.next_back().expect("nonempty relative path");
            for part in parts {
                dir = openat(&dir, part, flags, Mode::empty())?;
            }
            let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW;
            Ok(openat(&dir, leaf, flags, Mode::empty())?.into())
        })();
        read_cert_file(path, opened)
    }
    #[cfg(not(unix))]
    read_public_cert(path)
}

fn read_cert_file(path: &Path, opened: io::Result<fs::File>) -> Result<Option<Vec<u8>>, String> {
    let error = |e| format!("read public certificate {}: {e}", path.display());
    let file = match opened {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(error(e)),
    };
    if !file.metadata().map_err(error)?.file_type().is_file() {
        return Err(format!(
            "public certificate {} is not a regular file",
            path.display()
        ));
    }
    let mut pem = Vec::new();
    file.take(MAX_CERT_PEM_BYTES + 1)
        .read_to_end(&mut pem)
        .map_err(error)?;
    if pem.len() as u64 > MAX_CERT_PEM_BYTES {
        return Err(format!(
            "public certificate exceeds {MAX_CERT_PEM_BYTES} bytes"
        ));
    }
    Ok(Some(pem))
}

pub fn execution_digest(rendered_json: &str, cert_pem_sha256: Option<&str>) -> String {
    let mut hash = Sha256::new();
    hash.update(b"sbm-exec-v1\0");
    hash.update((rendered_json.len() as u64).to_le_bytes());
    hash.update(rendered_json.as_bytes());
    hash.update(b"\0");
    if let Some(cert) = cert_pem_sha256 {
        hash.update(b"cert-sha256\0");
        hash.update(cert.as_bytes());
    }
    format!("{:x}", hash.finalize())
}

pub fn current_cycle_for(
    s: &ServerSettings,
    node_id: &str,
    now: DateTime<Utc>,
) -> Result<CycleIdentity, String> {
    let node = s
        .node(node_id)
        .ok_or_else(|| format!("unknown node {node_id}"))?;
    let stats = &s.traffic_stats;
    let billing_day = node.effective_billing_day();
    let cycle = billing_cycle_for_date(local_date(now, &stats.timezone)?, billing_day);
    Ok(CycleIdentity::new(
        node_id,
        &stats.timezone,
        billing_day,
        &cycle,
    ))
}

pub fn current_cycle(s: &ServerSettings, now: DateTime<Utc>) -> Result<CycleIdentity, String> {
    current_cycle_for(s, s.portal_node_id(), now)
}

// A missing heartbeat is tolerated only on the first empty snapshot of a cycle.
// Once observed, even an idle collector must heartbeat at least every 180 seconds.
pub(crate) fn sample(
    db: &TelemetryStore,
    s: &ServerSettings,
    now: DateTime<Utc>,
    initialized: bool,
) -> Result<(BilledUsage, bool), String> {
    let stats = &s.traffic_stats;
    let cycle = billing_cycle_for_date(
        local_date(now, &stats.timezone)?,
        s.portal_node().effective_billing_day(),
    );
    db.read_snapshot(|db| {
        let usage = db.portal_cycle_billed_usage(s, &cycle)?;
        let fresh =
            db.collector_health()?
                .map_or(!initialized && usage.node_billed_bytes == 0, |h| {
                    h.node_id == s.portal_node_id()
                        && h.connected
                        && (now - h.updated_at).abs() <= chrono::Duration::seconds(180)
                });
        Ok((usage, fresh))
    })
}
fn classify(
    prior: Option<BilledUsage>,
    sample: Result<Option<(BilledUsage, bool)>, String>,
) -> (ObservationState, Option<BilledUsage>) {
    use ObservationState::*;
    match sample {
        Err(_) => (Unreadable, prior),
        Ok(None) if prior.is_none() => (Uninitialized, None),
        Ok(None) => (MissingAfterInitialized, prior),
        Ok(Some((mut current, fresh))) => {
            let mut regressed = false;
            if let Some(old) = prior {
                regressed = current.node_billed_bytes < old.node_billed_bytes;
                current.node_billed_bytes = current.node_billed_bytes.max(old.node_billed_bytes);
                for (id, bytes) in old.account_billed_bytes {
                    let value = current.account_billed_bytes.entry(id).or_default();
                    regressed |= *value < bytes;
                    *value = (*value).max(bytes);
                }
            }
            (
                if regressed {
                    Regressed
                } else if !fresh {
                    CollectorUnhealthy
                } else {
                    Healthy
                },
                Some(current),
            )
        }
    }
}
pub(crate) fn observe(
    s: &ServerSettings,
    reading: Result<Option<(BilledUsage, bool)>, String>,
    id: &Identity,
    prior: Option<&ReconcileStatus>,
    accounts: &[AccountPolicyInput],
    now: DateTime<Utc>,
) -> (UsageObservation, Observation) {
    use ObservationState::*;
    let capped = |key: &i64| {
        accounts
            .binary_search_by_key(key, |a| a.account_id)
            .is_ok_and(|idx| accounts[idx].monthly_quota.is_some())
    };
    let old = prior.filter(|p| p.identity == *id).and_then(|p| {
        Some(BilledUsage {
            cycle: id.cycle_identity.clone(),
            node_billed_bytes: p.observation.last_known_node_billed_bytes?,
            account_billed_bytes: p
                .observation
                .last_known_account_billed_bytes
                .iter()
                .filter(|(k, _)| capped(k))
                .map(|(k, v)| (*k, *v))
                .collect(),
        })
    });
    let (state, mut usage) = if s.traffic_stats.enabled {
        classify(old, reading)
    } else {
        (Disabled, old)
    };
    if let Some(u) = &mut usage {
        u.account_billed_bytes.retain(|k, _| capped(k));
    }
    let reason = match state {
        Healthy | Disabled => None,
        Uninitialized => Some("no telemetry or matching measurement"),
        Unreadable => Some("telemetry unreadable"),
        MissingAfterInitialized => Some("telemetry disappeared"),
        Regressed => Some("billing counters regressed"),
        CollectorUnhealthy => Some("collector heartbeat missing, disconnected or stale"),
    };
    let observation = Observation {
        state,
        evaluated_at: now.to_rfc3339(),
        last_known_node_billed_bytes: usage.as_ref().map(|u| u.node_billed_bytes),
        last_known_account_billed_bytes: usage
            .as_ref()
            .map(|u| u.account_billed_bytes.clone())
            .unwrap_or_default(),
        degraded_reason: reason.map(String::from),
    };
    let input = match (state, usage) {
        (Disabled | Uninitialized, _) => UsageObservation::Uninitialized,
        (Healthy, Some(u)) => UsageObservation::Healthy(u),
        (_, last_known) => UsageObservation::Degraded { last_known },
    };
    (input, observation)
}

fn policy_accounts(rows: &[AccountWithCredentials]) -> Result<Vec<AccountPolicyInput>, String> {
    rows.iter()
        .map(|r| {
            Ok(AccountPolicyInput {
                account_id: r.account.id,
                privileged: r.account.privileged,
                monthly_quota: r
                    .account
                    .monthly_quota_bytes
                    .map(MonthlyQuota::new)
                    .transpose()?,
            })
        })
        .collect()
}

/// Capture node intent alongside credentials, before any separate telemetry read.
pub(crate) struct NodeAdmission {
    node_id: String,
    node_override: Option<NodeQuotaOverride>,
    provider: Option<ProviderObservation>,
}

impl NodeAdmission {
    pub(crate) fn in_snapshot(db: &Store, node_id: &str) -> Result<Self, String> {
        Ok(Self {
            node_id: node_id.into(),
            node_override: db.get_node_quota_override(node_id)?,
            provider: db.get_provider_observation(node_id)?,
        })
    }

    pub(crate) fn has_provider_observation(&self) -> bool {
        self.provider.is_some()
    }

    pub(crate) fn provider_observation(&self) -> Option<&ProviderObservation> {
        self.provider.as_ref()
    }

    pub(crate) fn has_override(&self) -> bool {
        self.node_override.is_some()
    }

    pub(crate) fn evaluate(
        &self,
        s: &ServerSettings,
        now: DateTime<Utc>,
        personal: Option<PersonalQuotaInput>,
        accounts: Vec<AccountPolicyInput>,
    ) -> Result<PolicyEvaluation, String> {
        let node = s
            .node(&self.node_id)
            .ok_or_else(|| format!("unknown node {}", self.node_id))?;
        let protection = if node.is_provider_managed() {
            NodeProtectionSourceInput::Provider {
                reserve: node.privileged_reserve,
                observation: self.provider.clone(),
                timezone: s.traffic_stats.timezone.clone(),
                now_unix: now.timestamp(),
                freshness_secs: s.provider_freshness_secs(),
            }
        } else if let Some(local) = &personal {
            NodeProtectionSourceInput::LocalMeter {
                cycle: local.cycle.clone(),
                plan_and_reserve: s.resolved_local_plan_reserve_for(&self.node_id)?,
                observation: local.observation.clone(),
            }
        } else {
            NodeProtectionSourceInput::LocalMeter {
                cycle: current_cycle_for(s, &self.node_id, now)?,
                plan_and_reserve: None,
                observation: UsageObservation::Uninitialized,
            }
        };
        Ok(evaluate_node_policy(&NodePolicyInput {
            protection,
            node_override: self.node_override.as_ref().map(|o| ActiveNodeOverride {
                mode: o.mode,
                cycle: o.cycle.clone(),
                expires_at_unix: o.expires_at_unix,
            }),
            personal,
            accounts,
        }))
    }
}

// The digest and zero-user warning must reflect enabled protocol grants, not
// just account flags. Keep the projection identical for both node roles.
fn project_policy(
    s: &ServerSettings,
    node: &str,
    mut rows: Vec<AccountWithCredentials>,
    policy: &PolicyEvaluation,
) -> Result<(Decision, sbm_config::ServerRoster), String> {
    let mut decision = Decision {
        decision_digest: String::new(),
        automatic_protection: policy.automatic_protection,
        node_protected: policy.node_protected,
        override_mode: policy.active_override,
        personal_exceeded_ids: vec![],
        suspended_account_ids: vec![],
        zero_privileged_warning: false,
    };
    for row in &mut rows {
        let a = &mut row.account;
        let d = &policy.accounts[&a.id];
        if d.personal_blocked {
            decision.personal_exceeded_ids.push(a.id)
        }
        if d.is_suspended() {
            decision.suspended_account_ids.push(a.id);
            a.enabled = false;
        }
    }
    let roster = Store::project_roster(
        rows,
        node,
        s.nodes[node].effective_access(),
        s.nodes[node].snell_port.is_some(),
    );
    let enabled = [
        &roster.trojan,
        &roster.hysteria2,
        &roster.naive,
        &roster.snell,
    ]
    .map(|users| {
        users
            .iter()
            .filter(|u| u.enabled)
            .map(|u| u.account_id)
            .collect::<Vec<_>>()
    });
    decision.zero_privileged_warning = decision.node_protected && enabled.iter().all(Vec::is_empty);
    decision.decision_digest = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(&decision, enabled)).map_err(|e| e.to_string())?)
    );
    Ok((decision, roster))
}

pub(crate) struct EdgeProjection {
    admission: NodeAdmission,
    policy: PolicyEvaluation,
    decision: Decision,
    pub(crate) roster: sbm_config::ServerRoster,
}

pub(crate) fn edge_projection(
    s: &ServerSettings,
    db: &Store,
    node_id: &str,
    now: DateTime<Utc>,
) -> Result<EdgeProjection, String> {
    let admission = NodeAdmission::in_snapshot(db, node_id)?;
    let mut rows = db.accounts_with_credentials()?;
    rows.retain(|r| s.account_allows_node(&r.account.node_policy, node_id));
    let policy = admission.evaluate(s, now, None, policy_accounts(&rows)?)?;
    let (decision, roster) = project_policy(s, node_id, rows, &policy)?;
    Ok(EdgeProjection {
        admission,
        policy,
        decision,
        roster,
    })
}

pub struct EdgeQuotaView {
    pub policy: PolicyEvaluation,
    pub decision: Decision,
    pub provider_observation: Option<ProviderObservation>,
    pub node_override: Option<NodeQuotaOverride>,
    pub receipt: Option<NodeEnforcementReceipt>,
    pub live_roster_digest: Option<String>,
    pub enforcement: &'static str,
}

/// Call inside Store::read_snapshot. No Edge connection or local telemetry needed.
pub fn load_edge_quota_view(
    s: &ServerSettings,
    db: &Store,
    node_id: &str,
    now: DateTime<Utc>,
) -> Result<EdgeQuotaView, String> {
    if node_id == s.portal_node_id() {
        return Err(format!(
            "node {node_id:?} is the portal node, not an edge node"
        ));
    }
    let EdgeProjection {
        admission,
        policy,
        decision,
        roster,
    } = edge_projection(s, db, node_id, now)?;
    // Finish the same export without loading accounts twice. Unprovisioned
    // secrets prevent verification, not policy evaluation, while DB errors propagate.
    let live_roster_digest =
        crate::edge::WireNodeRoster::from_projection_if_provisioned(s, db, node_id, roster)?
            .map(|w| w.roster_digest);
    let receipt = db.get_node_enforcement_receipt(node_id)?;
    let generation = db.authorization_generation()?;
    let now = now.timestamp();
    let freshness_secs = s.provider_freshness_secs();
    let valid = receipt.as_ref().filter(|r| {
        matches!(
            r.verification_level.as_str(),
            "verified_restarted" | "verified_unchanged"
        ) && (1..=generation).contains(&r.applied_generation)
            && now.saturating_sub(r.verified_at_unix) <= freshness_secs
            && r.verified_at_unix <= now.saturating_add(PROVIDER_MAX_FUTURE_SKEW_SECS)
    });
    // A Portal-only change can advance the global generation without changing grants.
    let enforcement = match (valid, live_roster_digest.as_ref()) {
        (Some(r), Some(live)) if &r.roster_digest == live => "verified",
        (Some(_), Some(_)) => "pending",
        _ => "unknown",
    };
    Ok(EdgeQuotaView {
        policy,
        decision,
        provider_observation: admission.provider,
        node_override: admission.node_override,
        receipt,
        live_roster_digest,
        enforcement,
    })
}

/// Policy and its exact projection onto the portal protocol credentials.
pub struct EffectiveRoster {
    pub policy: PolicyEvaluation,
    pub provider_observation: Option<ProviderObservation>,
    pub node_override: Option<NodeQuotaOverride>,
    pub quota_configured: bool,
    pub(crate) roster: sbm_config::ServerRoster,
    pub(crate) secrets: Option<NodeSecretSet>,
    pub identity: Identity,
    pub decision: Decision,
    pub observation: Observation,
    pub receipt: Option<ReconcileStatus>,
}
impl EffectiveRoster {
    /// `verified_at` is the original restart time. Freshness instead comes from
    /// the last root evaluation (including no-op instance/config checks).
    pub fn enforcement(&self) -> &'static str {
        let Ok(now) = DateTime::parse_from_rfc3339(&self.observation.evaluated_at) else {
            return "unknown";
        };
        let Some(p) = self
            .receipt
            .as_ref()
            .filter(|p| p.verified_for(&self.identity, now.to_utc()))
        else {
            return "unknown";
        };
        if p.identity != self.identity || p.decision != self.decision {
            "pending"
        } else {
            "verified"
        }
    }
    pub fn load(s: &ServerSettings, store: &Store) -> Result<Self, String> {
        store.read_snapshot(|db| Self::in_snapshot(s, db))
    }
    pub(crate) fn in_snapshot(s: &ServerSettings, db: &Store) -> Result<Self, String> {
        Self::in_snapshot_at(s, db, Utc::now())
    }
    pub fn in_snapshot_at(
        s: &ServerSettings,
        db: &Store,
        now: DateTime<Utc>,
    ) -> Result<Self, String> {
        let cycle = current_cycle(s, now)?;
        let node = s.portal_node_id();
        let identity = Identity {
            format_version: 1,
            node_id: node.into(),
            database_identity: db.database_identity()?,
            cycle_identity: cycle.clone(),
        };
        let receipt = ReconcileStatus::read(&s.reconcile_status_path);
        let mut rows = db.accounts_with_credentials()?;
        let capped = rows
            .iter()
            .any(|row| row.account.monthly_quota_bytes.is_some());
        rows.retain(|r| s.account_allows_node(&r.account.node_policy, node));
        // Store returns rows ordered by account ID; preserve that order for
        // the last-known lookup and the deterministic decision digest.
        let accounts = policy_accounts(&rows)?;
        let admission = NodeAdmission::in_snapshot(db, node)?;
        let reading = if s.traffic_stats.enabled {
            let initialized = identity.initialized(receipt.as_ref());
            TelemetryStore::open_read_only(&telemetry_db_path(&s.database_path)).and_then(|db| {
                db.as_ref()
                    .map(|db| sample(db, s, now, initialized))
                    .transpose()
            })
        } else {
            Ok(None)
        };
        let (input, observation) = observe(s, reading, &identity, receipt.as_ref(), &accounts, now);
        let policy = admission.evaluate(
            s,
            now,
            Some(PersonalQuotaInput {
                cycle,
                observation: input,
            }),
            accounts,
        )?;
        let (decision, roster) = project_policy(s, node, rows, &policy)?;
        Ok(Self {
            policy,
            provider_observation: admission.provider,
            node_override: admission.node_override,
            quota_configured: capped
                || s.any_node_has_privileged_reserve()
                || db.has_node_quota_state()?,
            roster,
            secrets: db.get_node_secrets(node)?,
            identity,
            decision,
            observation,
            receipt,
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn public_certificate_requires_bounded_regular_file() {
        let dir = std::env::temp_dir().join(format!(
            "sbm-cert-{}-{}",
            std::process::id(),
            Utc::now().timestamp_micros()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("cert.pem");
        assert_eq!(read_public_cert_pem_digest(&path).unwrap(), None);
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        // No writer: a blocking open would hang here.
        assert!(
            read_public_cert_pem_digest(&path)
                .unwrap_err()
                .contains("regular file")
        );
        fs::remove_file(&path).unwrap();
        fs::File::create(&path)
            .unwrap()
            .set_len(MAX_CERT_PEM_BYTES + 1)
            .unwrap();
        assert!(
            read_public_cert_pem_digest(&path)
                .unwrap_err()
                .contains("exceeds")
        );
        let pem = rcgen::generate_simple_self_signed(vec!["example.com".into()])
            .unwrap()
            .cert
            .pem();
        fs::write(&path, &pem).unwrap();
        use std::os::unix::fs::symlink;
        let base = dir.join("state");
        fs::create_dir(&base).unwrap();
        symlink(&dir, base.join("domain")).unwrap();
        symlink(&path, base.join("leaf.pem")).unwrap();
        symlink(&base, dir.join("alias")).unwrap();
        fs::write(base.join("cert.pem"), &pem).unwrap();
        for name in ["domain/cert.pem", "leaf.pem", "../cert.pem"] {
            assert!(read_public_cert_confined(&base, &base.join(name)).is_err());
        }
        let alias = dir.join("alias");
        assert!(read_public_cert_confined(&alias, &alias.join("cert.pem")).is_err());
        let link = dir.join("manual.pem");
        symlink(&path, &link).unwrap();
        assert_eq!(read_public_cert(&link).unwrap().unwrap(), pem.as_bytes());
        assert_eq!(
            read_public_cert_confined(&base, &base.join("cert.pem"))
                .unwrap()
                .unwrap(),
            pem.as_bytes()
        );
        let digest = read_public_cert_pem_digest(&path).unwrap().unwrap();
        assert_eq!(digest, format!("{:x}", Sha256::digest(pem)));
        assert_ne!(
            execution_digest("{}", Some(&digest)),
            execution_digest(&format!("{{}}{digest}"), None)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn exact_service_group() {
        let groups = "sbm-extra:x:11:a\nsbm:x:42:sbm\n";
        assert_eq!(group_id(groups, "sbm").unwrap(), 42);
        for bad in ["sbm:x:bad:", "sbm:x:4294967295:", "other:x:42:sbm"] {
            assert!(group_id(bad, "sbm").is_err());
        }
    }
    #[test]
    fn restrictive_umask_and_read_only_consumer() {
        use std::os::unix::{fs::MetadataExt, process::CommandExt};
        const CHILD: &str = "SBM_PERMISSION_TEST_DIR";
        const TEST: &str = "reconcile::tests::restrictive_umask_and_read_only_consumer";
        const GROUP: u32 = 65534;
        let exe = std::env::current_exe().unwrap();
        let Some(dir) = std::env::var_os(CHILD) else {
            let dir = std::env::temp_dir().join(format!(
                "sbm-permissions-{}-{}",
                std::process::id(),
                Utc::now().timestamp_micros()
            ));
            let status = std::process::Command::new("sh")
                .args(["-c", "umask 077; exec \"$@\"", "sh"])
                .arg(exe)
                .args(["--exact", TEST])
                .env(CHILD, &dir)
                .status()
                .unwrap();
            assert!(status.success());
            fs::remove_dir_all(dir).unwrap();
            return;
        };
        let dir = Path::new(&dir);
        let file = dir.join("status.json");
        let denied = io::ErrorKind::PermissionDenied;
        if std::env::var_os("SBM_PERMISSION_CONSUMER").is_some() {
            assert_eq!(rustix::process::geteuid().as_raw(), 65534);
            // CommandExt::uid clears supplementary groups when groups is unset.
            let primary = rustix::process::getegid();
            assert!(
                rustix::process::getgroups()
                    .unwrap()
                    .iter()
                    .all(|&gid| gid == primary)
            );
            if rustix::process::getegid().as_raw() != GROUP {
                assert_eq!(fs::read(file).unwrap_err().kind(), denied);
                return;
            }
            assert_eq!(fs::read(&file).unwrap(), b"receipt");
            for result in [
                fs::write(&file, b"forged"),
                fs::remove_file(&file),
                fs::write(dir.join("new"), b"new"),
            ] {
                assert_eq!(result.unwrap_err().kind(), denied);
            }
            return;
        }
        // Claim the fixture exclusively under the restrictive umask before chown.
        fs::create_dir(dir).unwrap();
        assert_eq!(
            fs::metadata(dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let root = rustix::process::geteuid().is_root();
        publish_file_with_group(&file, b"receipt", root.then(|| Gid::from_raw(GROUP))).unwrap();
        for (path, expected) in [(dir, 0o750), (file.as_path(), 0o640)] {
            let meta = fs::metadata(path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o7777, expected);
            if root {
                assert_eq!((meta.uid(), meta.gid()), (0, GROUP));
            }
        }
        if root {
            for gid in [GROUP, 65533] {
                assert!(
                    std::process::Command::new(&exe)
                        .args(["--exact", TEST])
                        .env("SBM_PERMISSION_CONSUMER", "1")
                        .uid(65534)
                        .gid(gid)
                        .status()
                        .unwrap()
                        .success()
                );
            }
        }
    }
}
