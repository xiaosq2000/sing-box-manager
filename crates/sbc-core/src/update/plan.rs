use std::cmp::Ordering;

use super::*;
use crate::model::{
    BinaryChangeDecision as BinaryChange, check_core_rule_compatibility, check_minimum_sbc_version,
    compare_semver,
};

/// Decide against one set of observations. If staging reveals unavailable
/// rules, re-plan with that observation before checking or committing anything.
pub fn plan(
    intent: &UpdateIntent,
    local: &LocalObservation,
    remote: &RemoteObservation,
) -> PlanOutcome {
    let mut candidate = Candidate {
        sbc: false,
        core: false,
        rules: false,
        config_changed: false,
        commit: CommitState {
            subscription: SubscriptionCommit::Preserve,
            usage: UsageCommit::Preserve,
            pending_upgrade: local.pending_upgrade.clone(),
        },
        warnings: Vec::new(),
    };
    let result = match intent {
        UpdateIntent::Refresh | UpdateIntent::ScheduledRefresh => {
            candidate.refresh(local, remote, None)
        }
        UpdateIntent::ChangeLink { new_link_id } => {
            candidate.refresh(local, remote, Some(new_link_id))
        }
        UpdateIntent::Upgrade | UpdateIntent::ScheduledUpgradeCheck => candidate.upgrade(
            local,
            remote,
            matches!(intent, UpdateIntent::ScheduledUpgradeCheck),
        ),
    };
    match result {
        Ok(()) => candidate.finish(intent, local),
        Err(reason) => PlanOutcome::Reject(reason),
    }
}

/// Separate selection from ordering so all intents share one verification,
/// publication, commit and activation sequence.
struct Candidate {
    sbc: bool,
    core: bool,
    rules: bool,
    config_changed: bool,
    commit: CommitState,
    warnings: Vec<PlanWarning>,
}

impl Candidate {
    fn refresh(
        &mut self,
        local: &LocalObservation,
        remote: &RemoteObservation,
        new_link: Option<&str>,
    ) -> Result<(), PlanRejection> {
        if remote.link_id.is_empty() || remote.link_id != new_link.unwrap_or(&local.link_id) {
            return Err(PlanRejection::LinkMismatch);
        }
        match &remote.subscription {
            SubscriptionFetch::Skipped | SubscriptionFetch::Unreachable => {
                return Err(PlanRejection::SubscriptionUnavailable);
            }
            SubscriptionFetch::Rejected { reason } => {
                return Err(match reason {
                    SubscriptionRejection::RejectedOrRevoked => {
                        PlanRejection::SubscriptionRejectedOrRevoked
                    }
                    SubscriptionRejection::MinimumSbcVersionNotMet => {
                        PlanRejection::MinimumSbcVersionNotMet
                    }
                    SubscriptionRejection::Unsupported => PlanRejection::UnsupportedSubscription,
                });
            }
            SubscriptionFetch::NotModified => {
                if new_link.is_some()
                    || !matches!(local.subscription, SubscriptionState::Valid { .. })
                {
                    return Err(PlanRejection::InvalidNotModified);
                }
            }
            SubscriptionFetch::Updated(meta) => {
                check_minimum_sbc_version(&local.running_sbc_version, &meta.minimum_sbc_version)
                    .map_err(|_| PlanRejection::MinimumSbcVersionNotMet)?;
                if !meta.valid_for_running_sbc {
                    return Err(PlanRejection::UnsupportedSubscription);
                }
                self.config_changed = !matches!(&local.subscription,
                    SubscriptionState::Valid { runtime_hash } if *runtime_hash == meta.runtime_hash);
                self.commit.subscription = match new_link {
                    Some(id) => {
                        self.commit.pending_upgrade = None;
                        SubscriptionCommit::SwitchLink {
                            new_link_id: id.to_owned(),
                        }
                    }
                    None => SubscriptionCommit::ReconcileSelection,
                };
            }
        }
        let core = local
            .sing_box_version
            .as_deref()
            .filter(|_| local.core_intact)
            .ok_or(PlanRejection::DamagedLocalBinary)?;
        semver::Version::parse(core).map_err(|_| PlanRejection::InvalidVersion)?;
        // A 304 says nothing about rule freshness or integrity. Never choose
        // the manifest's newer core to satisfy the floor during a refresh.
        match &remote.manifest {
            ManifestFetch::Available(catalog) if usable_rules(catalog, core) => {
                self.rules = !local.rules_intact
                    || !local.rules_hash.eq_ignore_ascii_case(&catalog.rules_hash);
                if !self.rules && !local.rules_compatible {
                    return Err(PlanRejection::IncompleteOrIncompatibleRulesWithoutFallback);
                }
            }
            _ if local.rules_intact && local.rules_compatible => {
                self.warnings
                    .push(PlanWarning::RulesNotUpdatedKeptLocalTrusted);
            }
            _ => return Err(PlanRejection::IncompleteOrIncompatibleRulesWithoutFallback),
        }
        if remote.usage == UsageFetch::Failed {
            self.warnings.push(PlanWarning::UsageUnavailable);
        }
        self.commit.usage = match remote.usage {
            UsageFetch::Available => UsageCommit::Replace,
            _ if new_link.is_some() => UsageCommit::Clear,
            _ => UsageCommit::Preserve,
        };
        Ok(())
    }

    fn upgrade(
        &mut self,
        local: &LocalObservation,
        remote: &RemoteObservation,
        check_only: bool,
    ) -> Result<(), PlanRejection> {
        if remote.subscription != SubscriptionFetch::Skipped {
            return Err(PlanRejection::UnexpectedSubscriptionFetch);
        }
        if !check_only
            && matches!(
                local.subscription,
                SubscriptionState::Corrupt | SubscriptionState::Incompatible
            )
        {
            return Err(PlanRejection::CorruptSnapshotCannotUpgrade);
        }
        let ManifestFetch::Available(catalog) = &remote.manifest else {
            return Err(PlanRejection::MissingSignedArtifacts);
        };
        let sbc = binary_change(
            &catalog.sbc_version,
            local.sbc_version.as_deref(),
            &catalog.sbc_sha256,
            local.sbc_sha256.as_deref(),
            local.sbc_intact,
        )?;
        let core = binary_change(
            &catalog.sing_box_version,
            local.sing_box_version.as_deref(),
            &catalog.core_archive_sha256,
            local.core_archive_sha256.as_deref(),
            local.core_intact,
        )?;
        if sbc == BinaryChange::SkipDowngrade || core == BinaryChange::SkipDowngrade {
            self.warnings.push(PlanWarning::DowngradeSkipped);
        }
        if check_only {
            let sbc_version = (sbc == BinaryChange::Upgrade).then(|| catalog.sbc_version.clone());
            let sing_box_version =
                (core == BinaryChange::Upgrade).then(|| catalog.sing_box_version.clone());
            self.commit.pending_upgrade = (sbc_version.is_some() || sing_box_version.is_some())
                .then_some(UpgradeNotice {
                    sbc_version,
                    sing_box_version,
                });
            return Ok(());
        }
        if (sbc == BinaryChange::SkipDowngrade && !local.sbc_intact)
            || (core == BinaryChange::SkipDowngrade && !local.core_intact)
        {
            return Err(PlanRejection::DamagedLocalBinary);
        }
        self.sbc = matches!(sbc, BinaryChange::Upgrade | BinaryChange::Repair);
        self.core = matches!(core, BinaryChange::Upgrade | BinaryChange::Repair);
        self.commit.pending_upgrade = None;
        // Upgrade carries forward compatible trusted rules; refresh is the
        // operation that tracks newer rules independently of software.
        if local.subscription != SubscriptionState::Missing
            && !(local.rules_intact && local.rules_compatible)
        {
            let target = if self.core {
                &catalog.sing_box_version
            } else {
                local
                    .sing_box_version
                    .as_deref()
                    .ok_or(PlanRejection::DamagedLocalBinary)?
            };
            if !usable_rules(catalog, target)
                || (local.rules_intact
                    && local.rules_hash.eq_ignore_ascii_case(&catalog.rules_hash))
            {
                return Err(PlanRejection::IncompleteOrIncompatibleRulesWithoutFallback);
            }
            self.rules = true;
        }
        Ok(())
    }

    fn finish(mut self, intent: &UpdateIntent, local: &LocalObservation) -> PlanOutcome {
        let mut actions = Vec::new();
        let artifacts = self.sbc || self.core || self.rules;
        let runtime_changed = artifacts || self.config_changed;
        if artifacts {
            actions.push(Action::FetchArtifacts {
                sbc: self.sbc,
                core: self.core,
                rules: self.rules,
            });
        }
        if runtime_changed {
            let check = if *intent == UpdateIntent::Upgrade {
                let offline_snapshot = local.subscription != SubscriptionState::Missing;
                if !offline_snapshot {
                    self.warnings
                        .push(PlanWarning::NoSubscriptionSoftwareOnlyCheck);
                }
                VerifyCandidate::CandidateSubprocessCheck { offline_snapshot }
            } else {
                VerifyCandidate::LocalSingBoxCheck
            };
            actions.push(Action::VerifyCandidate(check));
        }
        if self.core || self.rules {
            actions.push(Action::PublishObjects {
                core: self.core,
                rules: self.rules,
            });
        }
        if self.sbc {
            actions.push(Action::ReplaceSbcBinary);
        }
        let disk_changes = artifacts
            || self.commit.subscription != SubscriptionCommit::Preserve
            || self.commit.usage != UsageCommit::Preserve
            || self.commit.pending_upgrade != local.pending_upgrade;
        if disk_changes {
            actions.push(Action::CommitState(self.commit));
        }
        let before_activation = actions.len();
        if *intent != UpdateIntent::ScheduledUpgradeCheck {
            if (local.tun_active || local.capture_mode == CaptureMode::Tun) && runtime_changed {
                actions.push(Action::Activate(Activation::MarkTunUpdateAvailable));
                self.warnings.push(PlanWarning::TunReapplyRequired);
            }
            let failed = local.pending_activation_retry;
            if local.capture_mode != CaptureMode::Off && (local.service_active || failed) {
                let proxy = local.capture_mode == CaptureMode::Proxy;
                // Reloading a child cannot finish a failed supervisor restart.
                if self.sbc || (proxy && (self.core || (failed && runtime_changed))) {
                    actions.push(Action::Activate(Activation::RestartUserServiceOnce));
                } else if proxy && runtime_changed {
                    actions.push(Action::Activate(Activation::SupervisorReload));
                } else if failed || !local.running_revision_matches_committed {
                    actions.push(Action::Activate(Activation::RetryActivationOnly));
                }
            }
        }
        if actions.is_empty() {
            let reason = if *intent == UpdateIntent::ScheduledUpgradeCheck
                && local.pending_upgrade.is_none()
            {
                NoOpReason::NoNewerSoftware
            } else {
                NoOpReason::NoChanges
            };
            return PlanOutcome::NoOp {
                reason,
                warnings: self.warnings,
            };
        }
        PlanOutcome::Execute(UpdatePlan {
            activation_needed: actions.len() != before_activation,
            disk_changes,
            actions,
            warnings: self.warnings,
        })
    }
}

fn usable_rules(catalog: &CatalogMeta, core: &str) -> bool {
    catalog.rules_complete
        && catalog.rules_compatible_with_target_core
        && check_core_rule_compatibility(core, &catalog.minimum_sing_box_version).is_ok()
}

fn binary_change(
    candidate: &str,
    installed: Option<&str>,
    digest: &str,
    trusted: Option<&str>,
    intact: bool,
) -> Result<BinaryChange, PlanRejection> {
    if digest.is_empty() {
        return Err(PlanRejection::MissingSignedArtifacts);
    }
    let Some(installed) = installed else {
        semver::Version::parse(candidate).map_err(|_| PlanRejection::InvalidVersion)?;
        return Ok(BinaryChange::Upgrade);
    };
    // Legacy installations have no trusted identity. An equal version needs
    // a verified download, not promotion of local bytes or an upgrade notice.
    let Some(trusted) = trusted else {
        let order =
            compare_semver(candidate, installed).map_err(|_| PlanRejection::InvalidVersion)?;
        return Ok(match order {
            Ordering::Greater => BinaryChange::Upgrade,
            Ordering::Less => BinaryChange::SkipDowngrade,
            Ordering::Equal => BinaryChange::Repair,
        });
    };
    match BinaryChange::decide(installed, trusted, candidate, digest, intact)
        .map_err(|_| PlanRejection::InvalidVersion)?
    {
        BinaryChange::RejectSameVersionDigestMismatch => {
            Err(PlanRejection::SameVersionDigestMismatch)
        }
        change => Ok(change),
    }
}
