//! Pure update policy shared by interactive and scheduled callers. The caller
//! observes one consistent installation and supplies verified metadata, not
//! credentials, wire payloads, paths or a client capable of performing I/O.

mod candidate;
mod executor;
mod plan;
pub use candidate::verify_candidate;
pub use executor::{ActivationStatus, ScheduledOutcome, UpdateExecutor, UpdateReport};
pub use plan::plan;

#[cfg(test)]
mod tests;

use crate::storage::CaptureMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateIntent {
    Refresh,
    ScheduledRefresh,
    ChangeLink { new_link_id: String },
    Upgrade,
    ScheduledUpgradeCheck,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionState {
    Missing,
    Valid { runtime_hash: String },
    Corrupt,
    Incompatible,
}

/// Versions only: the executor supplies the check timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeNotice {
    pub sbc_version: Option<String>,
    pub sing_box_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalStateObservation {
    pub running_sbc_version: String,
    /// Missing versions mean no committed installation of that component.
    /// Legacy versions can be present without trusted digests. Never fill
    /// those gaps with hashes computed from unverified local files.
    pub sbc_version: Option<String>,
    pub sbc_sha256: Option<String>,
    pub sing_box_version: Option<String>,
    pub core_archive_sha256: Option<String>,
    /// Unpacked runtime identity used to observe the running revision, not
    /// comparable with a signed archive digest.
    pub core_content_id: Option<String>,
    pub sbc_intact: bool,
    pub core_intact: bool,
    pub rules_hash: String,
    /// All required roles are trusted and their local bytes verified.
    pub rules_intact: bool,
    /// Evaluated against the selected subscription and target core, not just
    /// the previously committed pair.
    pub rules_compatible: bool,
    pub link_id: String,
    pub subscription: SubscriptionState,
    pub pending_upgrade: Option<UpgradeNotice>,
    pub capture_mode: CaptureMode,
    pub service_active: bool,
    pub tun_active: bool,
    /// User-service observation only. A privileged TUN snapshot awaiting
    /// manual reapplication is not a failed user-service activation.
    pub running_revision_matches_committed: bool,
    /// A transition for a previously active service failed. A failed restart
    /// can leave it stopped; a merely inactive service must not set this.
    pub pending_activation_retry: bool,
}

pub use LocalStateObservation as LocalObservation;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionMeta {
    /// Effective runtime inputs after selection fallback. Excludes ETag,
    /// release metadata, usage and the separately compared rule/core hashes.
    pub runtime_hash: String,
    pub valid_for_running_sbc: bool,
    /// Checked against the running interpreter, not the installed version.
    pub minimum_sbc_version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionRejection {
    RejectedOrRevoked,
    /// The portal boundary refused the snapshot before runtime synthesis.
    MinimumSbcVersionNotMet,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionFetch {
    Skipped,
    NotModified,
    Updated(SubscriptionMeta),
    Rejected { reason: SubscriptionRejection },
    Unreachable,
}

/// Projection of a signature-verified catalog for this platform. Never take
/// software or rule identities from subscription release metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogMeta {
    pub sbc_version: String,
    pub sbc_sha256: String,
    pub sing_box_version: String,
    pub core_archive_sha256: String,
    pub minimum_sing_box_version: String,
    pub rules_complete: bool,
    pub rules_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestFetch {
    Skipped,
    Available(CatalogMeta),
    Unreachable,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageFetch {
    Skipped,
    Available,
    Disabled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteObservation {
    /// Identity of the request that produced subscription and usage results.
    pub link_id: String,
    pub subscription: SubscriptionFetch,
    pub manifest: ManifestFetch,
    pub usage: UsageFetch,
    pub quota: UsageFetch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanOutcome {
    Execute(UpdatePlan),
    NoOp {
        reason: NoOpReason,
        warnings: Vec<PlanWarning>,
    },
    Reject(PlanRejection),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoOpReason {
    NoChanges,
    NoNewerSoftware,
}

/// Actions are ordered requests, never evidence that the disk commit or a
/// runtime transition succeeded. Stop at the first failure. An absent verify
/// or activation action means no check or activation, respectively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePlan {
    pub actions: Vec<Action>,
    pub warnings: Vec<PlanWarning>,
    pub disk_changes: bool,
    pub activation_needed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Stage new, damaged or missing objects and verify signed digests.
    FetchArtifacts {
        sbc: bool,
        core: bool,
        rules: bool,
    },
    VerifyCandidate(VerifyCandidate),
    PublishObjects {
        core: bool,
        rules: bool,
    },
    ReplaceSbcBinary,
    /// One atomic rename selects prepared objects, verified software identities
    /// and credentials. Preserve pending TUN reapplication even on metadata writes.
    CommitState(CommitState),
    Activate(Activation),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyCandidate {
    LocalSingBoxCheck,
    /// Unprivileged, read-only `sbc _verify-candidate`: use the staged sbc
    /// if selected, otherwise the running executable, not a possibly older
    /// disk entry. False means software self-check only.
    CandidateSubprocessCheck {
        offline_snapshot: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitState {
    pub subscription: SubscriptionCommit,
    pub usage: UsageCommit,
    pub quota: UsageCommit,
    /// Desired notice after commit; `None` clears a stale notice.
    pub pending_upgrade: Option<UpgradeNotice>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionCommit {
    /// Keep the subscription, ETag and selection together.
    Preserve,
    /// Replace snapshot and ETag (including absent ETag); reconcile selection
    /// without undoing any previous fallback on reauthorization.
    ReconcileSelection,
    /// Stage both credentials until state selects `new_link_id`. Replace the
    /// snapshot and ETag from scratch; discard previous node authorization.
    SwitchLink { new_link_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageCommit {
    Preserve,
    Replace,
    Clear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activation {
    SupervisorReload,
    RestartUserServiceOnce,
    /// Persist pending reapplication with the atomic commit, before any
    /// fallible service request. Never switch the privileged snapshot.
    MarkTunUpdateAvailable,
    /// Retry the outstanding user-service transition, never apply TUN.
    RetryActivationOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanWarning {
    RulesNotUpdatedKeptLocalTrusted,
    UsageUnavailable,
    DowngradeSkipped,
    NoSubscriptionSoftwareOnlyCheck,
    TunReapplyRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanRejection {
    MinimumSbcVersionNotMet,
    UnsupportedSubscription,
    SubscriptionRejectedOrRevoked,
    SubscriptionUnavailable,
    LinkMismatch,
    InvalidNotModified,
    UnexpectedSubscriptionFetch,
    CorruptSnapshotCannotUpgrade,
    SameVersionDigestMismatch,
    IncompleteOrIncompatibleRulesWithoutFallback,
    MissingSignedArtifacts,
    InvalidVersion,
    DamagedLocalBinary,
}
