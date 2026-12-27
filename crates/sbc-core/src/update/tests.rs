use super::*;
use Action::{
    Activate, CommitState as Commit, FetchArtifacts, PublishObjects, ReplaceSbcBinary,
    VerifyCandidate as Verify,
};
use Activation::*;
use PlanOutcome::{Execute, NoOp, Reject};
use PlanRejection::*;
use PlanWarning::*;
use UpdateIntent::*;
use VerifyCandidate::{CandidateSubprocessCheck, LocalSingBoxCheck};

const REFRESH: [UpdateIntent; 2] = [Refresh, ScheduledRefresh];
const SOFTWARE: [UpdateIntent; 2] = [Upgrade, ScheduledUpgradeCheck];

fn local() -> LocalObservation {
    LocalObservation {
        running_sbc_version: "0.7.1".into(),
        sbc_version: Some("0.7.1".into()),
        sbc_sha256: Some("sbc".into()),
        sing_box_version: Some("1.9.0".into()),
        core_archive_sha256: Some("archive".into()),
        core_content_id: Some("unpacked".into()),
        sbc_intact: true,
        core_intact: true,
        rules_hash: "rules".into(),
        rules_intact: true,
        rules_compatible: true,
        link_id: "old".into(),
        subscription: SubscriptionState::Valid {
            runtime_hash: "config".into(),
        },
        pending_upgrade: None,
        capture_mode: CaptureMode::Proxy,
        service_active: true,
        tun_active: false,
        running_revision_matches_committed: true,
        pending_activation_retry: false,
    }
}

fn catalog() -> CatalogMeta {
    CatalogMeta {
        sbc_version: "0.7.1".into(),
        sbc_sha256: "sbc".into(),
        sing_box_version: "1.9.0".into(),
        core_archive_sha256: "archive".into(),
        minimum_sing_box_version: "1.8.0".into(),
        rules_complete: true,
        rules_hash: "rules".into(),
    }
}

fn newer() -> CatalogMeta {
    CatalogMeta {
        sbc_version: "0.8.0".into(),
        sbc_sha256: "sbc2".into(),
        sing_box_version: "1.10.0".into(),
        core_archive_sha256: "archive2".into(),
        rules_hash: "rules2".into(),
        ..catalog()
    }
}

fn remote(subscription: SubscriptionFetch, catalog: CatalogMeta) -> RemoteObservation {
    RemoteObservation {
        link_id: "old".into(),
        subscription,
        manifest: ManifestFetch::Available(catalog),
        usage: UsageFetch::Skipped,
        quota: UsageFetch::Skipped,
    }
}

fn updated(hash: &str) -> SubscriptionFetch {
    SubscriptionFetch::Updated(SubscriptionMeta {
        runtime_hash: hash.into(),
        valid_for_running_sbc: true,
        minimum_sbc_version: "0.7.1".into(),
    })
}

fn commit() -> CommitState {
    CommitState {
        subscription: SubscriptionCommit::Preserve,
        usage: UsageCommit::Preserve,
        quota: UsageCommit::Preserve,
        pending_upgrade: None,
    }
}

fn expect_plan(outcome: PlanOutcome, actions: &[Action], warnings: &[PlanWarning]) {
    let Execute(plan) = outcome else {
        panic!("expected {actions:?}, got {outcome:?}")
    };
    assert_eq!(plan.actions, actions);
    assert_eq!(plan.warnings, warnings);
    assert_eq!(
        plan.disk_changes,
        actions.iter().any(|a| matches!(a, Commit(_)))
    );
    assert_eq!(
        plan.activation_needed,
        actions.iter().any(|a| matches!(a, Activate(_)))
    );
}

#[test]
fn refresh_checks_rules_even_after_304_and_never_selects_binaries() {
    for intent in REFRESH {
        for (subscription, changed) in [
            (SubscriptionFetch::NotModified, false),
            (updated("new"), true),
        ] {
            for repair in [false, true] {
                let local = LocalObservation {
                    rules_intact: !repair,
                    ..local()
                };
                let mut catalog = newer();
                if repair {
                    catalog.rules_hash.clone_from(&local.rules_hash);
                }
                let remote = remote(subscription.clone(), catalog);
                let mut state = commit();
                if changed {
                    state.subscription = SubscriptionCommit::ReconcileSelection;
                }
                expect_plan(
                    plan(&intent, &local, &remote),
                    &[
                        FetchArtifacts {
                            sbc: false,
                            core: false,
                            rules: true,
                        },
                        Verify(LocalSingBoxCheck),
                        PublishObjects {
                            core: false,
                            rules: true,
                        },
                        Commit(state),
                        Activate(SupervisorReload),
                    ],
                    &[],
                );
            }
        }
        let damaged = LocalObservation {
            core_intact: false,
            ..local()
        };
        assert_eq!(
            plan(&intent, &damaged, &remote(updated("new"), newer())),
            Reject(DamagedLocalBinary)
        );
    }
}

#[test]
fn emergency_refresh_requires_a_complete_trusted_compatible_fallback() {
    for intent in REFRESH {
        for manifest in [
            ManifestFetch::Skipped,
            ManifestFetch::Unreachable,
            ManifestFetch::Invalid,
            ManifestFetch::Available(CatalogMeta {
                rules_complete: false,
                ..newer()
            }),
            ManifestFetch::Available(CatalogMeta {
                minimum_sing_box_version: "1.10.0".into(),
                ..newer()
            }),
        ] {
            let remote = RemoteObservation {
                manifest,
                ..remote(updated("emergency"), catalog())
            };
            for (intact, compatible) in [(false, false), (true, false), (false, true), (true, true)]
            {
                let local = LocalObservation {
                    rules_intact: intact,
                    rules_compatible: compatible,
                    ..local()
                };
                let outcome = plan(&intent, &local, &remote);
                if intact && compatible {
                    expect_plan(
                        outcome,
                        &[
                            Verify(LocalSingBoxCheck),
                            Commit(CommitState {
                                subscription: SubscriptionCommit::ReconcileSelection,
                                ..commit()
                            }),
                            Activate(SupervisorReload),
                        ],
                        &[RulesNotUpdatedKeptLocalTrusted],
                    );
                } else {
                    assert_eq!(
                        outcome,
                        Reject(IncompleteOrIncompatibleRulesWithoutFallback)
                    );
                }
            }
        }
    }
}

#[test]
fn subscription_failures_never_reuse_the_snapshot_or_update_usage() {
    let local = LocalObservation {
        sbc_version: Some("0.8.0".into()),
        ..local()
    };
    for intent in [
        Refresh,
        ScheduledRefresh,
        ChangeLink {
            new_link_id: "new".into(),
        },
    ] {
        let mut remote = remote(SubscriptionFetch::Skipped, newer());
        if let ChangeLink { new_link_id } = &intent {
            remote.link_id.clone_from(new_link_id);
        }
        remote.usage = UsageFetch::Available;
        for (subscription, rejection) in [
            (SubscriptionFetch::Skipped, SubscriptionUnavailable),
            (SubscriptionFetch::Unreachable, SubscriptionUnavailable),
            (
                SubscriptionFetch::Rejected {
                    reason: SubscriptionRejection::RejectedOrRevoked,
                },
                SubscriptionRejectedOrRevoked,
            ),
            (
                SubscriptionFetch::Rejected {
                    reason: SubscriptionRejection::Unsupported,
                },
                UnsupportedSubscription,
            ),
            (
                SubscriptionFetch::Updated(SubscriptionMeta {
                    runtime_hash: "config".into(),
                    valid_for_running_sbc: false,
                    minimum_sbc_version: "0.7.1".into(),
                }),
                UnsupportedSubscription,
            ),
            (
                SubscriptionFetch::Updated(SubscriptionMeta {
                    runtime_hash: "config".into(),
                    valid_for_running_sbc: true,
                    minimum_sbc_version: "0.8.0".into(),
                }),
                MinimumSbcVersionNotMet,
            ),
            (
                SubscriptionFetch::Rejected {
                    reason: SubscriptionRejection::MinimumSbcVersionNotMet,
                },
                MinimumSbcVersionNotMet,
            ),
            (
                SubscriptionFetch::Updated(SubscriptionMeta {
                    runtime_hash: "config".into(),
                    valid_for_running_sbc: true,
                    minimum_sbc_version: "invalid".into(),
                }),
                MinimumSbcVersionNotMet,
            ),
        ] {
            remote.subscription = subscription;
            assert_eq!(plan(&intent, &local, &remote), Reject(rejection));
        }
    }
}

#[test]
fn subscription_floor_uses_the_interpreter_even_if_the_disk_version_is_older_or_missing() {
    let remote = remote(updated("config"), catalog());
    for version in [None, Some("0.7.0".into())] {
        let local = LocalObservation {
            sbc_version: version,
            ..local()
        };
        expect_plan(
            plan(&Refresh, &local, &remote),
            &[Commit(CommitState {
                subscription: SubscriptionCommit::ReconcileSelection,
                ..commit()
            })],
            &[],
        );
    }
}

#[test]
fn invalid_core_versions_cannot_hide_behind_refresh_rule_fallback() {
    for intent in REFRESH {
        for manifest in [
            ManifestFetch::Available(newer()),
            ManifestFetch::Unreachable,
        ] {
            let remote = RemoteObservation {
                manifest,
                ..remote(updated("config"), catalog())
            };
            for (version, reason) in [
                (None, DamagedLocalBinary),
                (Some("bad".into()), InvalidVersion),
                (Some("v1.9.0".into()), InvalidVersion),
                (Some("1.09.0".into()), InvalidVersion),
                (Some(String::new()), InvalidVersion),
            ] {
                let local = LocalObservation {
                    sing_box_version: version,
                    ..local()
                };
                assert_eq!(plan(&intent, &local, &remote), Reject(reason));
            }
        }
    }
}

#[test]
fn digest_hex_casing_never_causes_a_mismatch_or_a_spurious_rule_refresh() {
    let local = LocalObservation {
        sbc_sha256: Some("ab".repeat(32)),
        core_archive_sha256: Some("cd".repeat(32)),
        rules_hash: "ef".repeat(32),
        ..local()
    };
    let target = CatalogMeta {
        sbc_sha256: "AB".repeat(32),
        core_archive_sha256: "CD".repeat(32),
        rules_hash: "EF".repeat(32),
        ..catalog()
    };
    for (intent, subscription, reason) in [
        (
            Refresh,
            SubscriptionFetch::NotModified,
            NoOpReason::NoChanges,
        ),
        (Upgrade, SubscriptionFetch::Skipped, NoOpReason::NoChanges),
        (
            ScheduledUpgradeCheck,
            SubscriptionFetch::Skipped,
            NoOpReason::NoNewerSoftware,
        ),
    ] {
        assert_eq!(
            plan(&intent, &local, &remote(subscription, target.clone())),
            NoOp {
                reason,
                warnings: vec![]
            }
        );
    }
    let incompatible = LocalObservation {
        rules_compatible: false,
        ..local
    };
    assert_eq!(
        plan(
            &Upgrade,
            &incompatible,
            &remote(SubscriptionFetch::Skipped, target)
        ),
        Reject(IncompleteOrIncompatibleRulesWithoutFallback)
    );
}

#[test]
fn not_modified_requires_the_same_link_and_a_valid_committed_subscription() {
    let mut remote = remote(SubscriptionFetch::NotModified, catalog());
    for intent in REFRESH {
        for subscription in [
            SubscriptionState::Missing,
            SubscriptionState::Corrupt,
            SubscriptionState::Incompatible,
        ] {
            let local = LocalObservation {
                subscription,
                ..local()
            };
            assert_eq!(plan(&intent, &local, &remote), Reject(InvalidNotModified));
        }
    }
    let switch = ChangeLink {
        new_link_id: "new".into(),
    };
    assert_eq!(plan(&switch, &local(), &remote), Reject(LinkMismatch));
    remote.link_id = "new".into();
    assert_eq!(plan(&Refresh, &local(), &remote), Reject(LinkMismatch));
    assert_eq!(plan(&switch, &local(), &remote), Reject(InvalidNotModified));
}

#[test]
fn switch_replaces_authorization_etag_and_usage_at_the_dual_credential_commit() {
    let intent = ChangeLink {
        new_link_id: "new".into(),
    };
    let local = LocalObservation {
        pending_upgrade: Some(notice()),
        ..local()
    };
    for (usage, expected, warnings) in [
        (UsageFetch::Available, UsageCommit::Replace, vec![]),
        (UsageFetch::Skipped, UsageCommit::Clear, vec![]),
        (
            UsageFetch::Failed,
            UsageCommit::Clear,
            vec![UsageUnavailable],
        ),
    ] {
        let remote = RemoteObservation {
            link_id: "new".into(),
            usage,
            ..remote(updated("new"), catalog())
        };
        expect_plan(
            plan(&intent, &local, &remote),
            &[
                Verify(LocalSingBoxCheck),
                Commit(CommitState {
                    subscription: SubscriptionCommit::SwitchLink {
                        new_link_id: "new".into(),
                    },
                    usage: expected,
                    quota: UsageCommit::Clear,
                    pending_upgrade: None,
                }),
                Activate(SupervisorReload),
            ],
            &warnings,
        );
    }
}

#[test]
fn quota_only_refresh_commits_on_304_without_usage_warnings() {
    for intent in REFRESH {
        for (quota, expected) in [
            (UsageFetch::Available, UsageCommit::Replace),
            (UsageFetch::Disabled, UsageCommit::Clear),
        ] {
            for (usage, warnings) in [
                (UsageFetch::Skipped, vec![]),
                (UsageFetch::Failed, vec![UsageUnavailable]),
            ] {
                let remote = RemoteObservation {
                    usage,
                    quota,
                    ..remote(SubscriptionFetch::NotModified, catalog())
                };
                expect_plan(
                    plan(&intent, &local(), &remote),
                    &[Commit(CommitState {
                        quota: expected,
                        ..commit()
                    })],
                    &warnings,
                );
            }
        }
        let remote = RemoteObservation {
            quota: UsageFetch::Failed,
            ..remote(SubscriptionFetch::NotModified, catalog())
        };
        assert_eq!(
            plan(&intent, &local(), &remote),
            NoOp {
                reason: NoOpReason::NoChanges,
                warnings: vec![]
            }
        );
    }
}

#[test]
fn metadata_only_changes_never_recheck_or_activate() {
    for intent in REFRESH {
        for (subscription, usage, expected, warnings) in [
            (
                SubscriptionFetch::NotModified,
                UsageFetch::Available,
                CommitState {
                    usage: UsageCommit::Replace,
                    ..commit()
                },
                vec![],
            ),
            (
                updated("config"),
                UsageFetch::Failed,
                CommitState {
                    subscription: SubscriptionCommit::ReconcileSelection,
                    ..commit()
                },
                vec![UsageUnavailable],
            ),
        ] {
            let remote = RemoteObservation {
                usage,
                ..remote(subscription, catalog())
            };
            expect_plan(
                plan(&intent, &local(), &remote),
                &[Commit(expected)],
                &warnings,
            );
        }
        for (usage, warnings) in [
            (UsageFetch::Skipped, vec![]),
            (UsageFetch::Failed, vec![UsageUnavailable]),
        ] {
            let remote = RemoteObservation {
                usage,
                ..remote(SubscriptionFetch::NotModified, catalog())
            };
            assert_eq!(
                plan(&intent, &local(), &remote),
                NoOp {
                    reason: NoOpReason::NoChanges,
                    warnings
                }
            );
        }
    }
}

#[test]
fn software_intents_require_a_signed_catalog_and_zero_envelope_requests() {
    for intent in SOFTWARE {
        for subscription in [
            updated("config"),
            SubscriptionFetch::NotModified,
            SubscriptionFetch::Unreachable,
            SubscriptionFetch::Rejected {
                reason: SubscriptionRejection::RejectedOrRevoked,
            },
        ] {
            assert_eq!(
                plan(&intent, &local(), &remote(subscription, newer())),
                Reject(UnexpectedSubscriptionFetch)
            );
        }
        for manifest in [
            ManifestFetch::Skipped,
            ManifestFetch::Unreachable,
            ManifestFetch::Invalid,
        ] {
            let remote = RemoteObservation {
                manifest,
                ..remote(SubscriptionFetch::Skipped, catalog())
            };
            assert_eq!(
                plan(&intent, &local(), &remote),
                Reject(MissingSignedArtifacts)
            );
        }
    }
}

#[test]
fn a_new_subscription_floor_cannot_block_an_offline_upgrade_or_trigger_a_second_install() {
    let mut remote = remote(
        SubscriptionFetch::Updated(SubscriptionMeta {
            runtime_hash: "future".into(),
            valid_for_running_sbc: false,
            minimum_sbc_version: "0.8.0".into(),
        }),
        newer(),
    );
    let mut local = local();
    for intent in REFRESH {
        assert_eq!(
            plan(&intent, &local, &remote),
            Reject(MinimumSbcVersionNotMet)
        );
    }
    remote.subscription = SubscriptionFetch::Skipped;
    let Execute(upgrade) = plan(&Upgrade, &local, &remote) else {
        panic!("expected upgrade")
    };
    assert!(upgrade.actions.contains(&Verify(CandidateSubprocessCheck {
        offline_snapshot: true
    })));
    // Reobserve the committed installation while the old interpreter still runs.
    local.sbc_version = Some(newer().sbc_version);
    local.sbc_sha256 = Some(newer().sbc_sha256);
    local.sing_box_version = Some(newer().sing_box_version);
    local.core_archive_sha256 = Some(newer().core_archive_sha256);
    local.core_content_id = Some("unpacked2".into());
    assert_eq!(
        plan(&Upgrade, &local, &remote),
        NoOp {
            reason: NoOpReason::NoChanges,
            warnings: vec![]
        }
    );
    local.running_revision_matches_committed = false;
    expect_plan(
        plan(&Upgrade, &local, &remote),
        &[Activate(RetryActivationOnly)],
        &[],
    );
}

#[test]
fn upgrade_verifies_offline_before_publication_replacement_and_commit() {
    let remote = remote(SubscriptionFetch::Skipped, newer());
    for subscription in [SubscriptionState::Corrupt, SubscriptionState::Incompatible] {
        let local = LocalObservation {
            subscription,
            ..local()
        };
        assert_eq!(
            plan(&Upgrade, &local, &remote),
            Reject(CorruptSnapshotCannotUpgrade)
        );
    }
    for offline_snapshot in [false, true] {
        let mut local = LocalObservation {
            rules_compatible: false,
            pending_upgrade: Some(notice()),
            ..local()
        };
        let mut warnings = vec![];
        if !offline_snapshot {
            local.subscription = SubscriptionState::Missing;
            warnings.push(NoSubscriptionSoftwareOnlyCheck);
        }
        expect_plan(
            plan(&Upgrade, &local, &remote),
            &[
                FetchArtifacts {
                    sbc: true,
                    core: true,
                    rules: offline_snapshot,
                },
                Verify(CandidateSubprocessCheck { offline_snapshot }),
                PublishObjects {
                    core: true,
                    rules: offline_snapshot,
                },
                ReplaceSbcBinary,
                Commit(commit()),
                Activate(RestartUserServiceOnce),
            ],
            &warnings,
        );
    }
}

#[test]
fn upgrade_selects_only_necessary_rules_against_the_target_core() {
    for (floor, complete, usable) in [
        ("1.10.0", true, true),
        ("1.10.0+metadata", true, true),
        ("1.10.0-rc.1", true, true),
        ("1.10.0-01", true, false),
        ("1.10.1", true, false),
        ("1.9.0", false, false),
    ] {
        let remote = remote(
            SubscriptionFetch::Skipped,
            CatalogMeta {
                minimum_sing_box_version: floor.into(),
                rules_complete: complete,
                ..newer()
            },
        );
        for keep_local in [false, true] {
            let local = LocalObservation {
                rules_compatible: keep_local,
                ..local()
            };
            let outcome = plan(&Upgrade, &local, &remote);
            if !keep_local && !usable {
                assert_eq!(
                    outcome,
                    Reject(IncompleteOrIncompatibleRulesWithoutFallback)
                );
            } else {
                let Execute(plan) = outcome else {
                    panic!("{outcome:?}")
                };
                assert_eq!(
                    plan.actions[0],
                    FetchArtifacts {
                        sbc: true,
                        core: true,
                        rules: !keep_local
                    }
                );
            }
        }
    }
}

#[test]
fn equal_versions_reject_conflicting_trusted_digests_even_for_repairs() {
    for intent in SOFTWARE {
        for intact in [true, false] {
            let local = LocalObservation {
                sbc_intact: intact,
                core_intact: intact,
                ..local()
            };
            for target in [
                CatalogMeta {
                    sbc_sha256: "other".into(),
                    ..catalog()
                },
                // An unpacked identity is not a trusted archive digest.
                CatalogMeta {
                    core_archive_sha256: "unpacked".into(),
                    ..catalog()
                },
            ] {
                assert_eq!(
                    plan(&intent, &local, &remote(SubscriptionFetch::Skipped, target)),
                    Reject(SameVersionDigestMismatch)
                );
            }
        }
    }
}

fn expect_binary_actions(outcome: PlanOutcome, sbc: bool, core: bool, offline_snapshot: bool) {
    let mut actions = vec![
        FetchArtifacts {
            sbc,
            core,
            rules: false,
        },
        Verify(CandidateSubprocessCheck { offline_snapshot }),
    ];
    if core {
        actions.push(PublishObjects { core, rules: false });
    }
    if sbc {
        actions.push(ReplaceSbcBinary);
    }
    actions.push(Commit(commit()));
    if offline_snapshot {
        actions.push(Activate(RestartUserServiceOnce));
        expect_plan(outcome, &actions, &[]);
    } else {
        expect_plan(outcome, &actions, &[NoSubscriptionSoftwareOnlyCheck]);
    }
}

#[test]
fn missing_pins_and_absent_versions_are_distinct_from_missing_signed_artifacts() {
    let target = catalog();
    let remote = remote(SubscriptionFetch::Skipped, target.clone());
    for (sbc, core) in [(true, false), (false, true), (true, true)] {
        let mut local = local();
        if sbc {
            local.sbc_sha256 = None;
        }
        if core {
            local.core_archive_sha256 = None;
            local.core_content_id = None;
        }
        for intact in [true, false] {
            local.sbc_intact = !sbc || intact;
            local.core_intact = !core || intact;
            assert_eq!(
                plan(&ScheduledUpgradeCheck, &local, &remote),
                NoOp {
                    reason: NoOpReason::NoNewerSoftware,
                    warnings: vec![],
                }
            );
            expect_binary_actions(plan(&Upgrade, &local, &remote), sbc, core, true);
        }

        // No committed version: newly available software, not a repair.
        if sbc {
            local.sbc_version = None;
        }
        if core {
            local.sing_box_version = None;
        }
        local.subscription = SubscriptionState::Missing;
        local.rules_intact = false;
        local.service_active = false;
        local.capture_mode = CaptureMode::Off;
        expect_plan(
            plan(&ScheduledUpgradeCheck, &local, &remote),
            &[Commit(CommitState {
                pending_upgrade: Some(UpgradeNotice {
                    sbc_version: sbc.then(|| target.sbc_version.clone()),
                    sing_box_version: core.then(|| target.sing_box_version.clone()),
                }),
                ..commit()
            })],
            &[],
        );
        expect_binary_actions(plan(&Upgrade, &local, &remote), sbc, core, false);
    }
}

#[test]
fn missing_snapshots_allow_repair_repeat_and_a_later_sbc_only_release() {
    for (installed, offered) in [("0.7.1", "0.8.0"), ("0.8.0", "0.8.0"), ("0.8.0", "0.8.1")] {
        // A damaged state can retain both version numbers but lose its snapshots.
        let mut local = LocalObservation {
            sbc_version: Some(installed.into()),
            sing_box_version: Some("1.14.3".into()),
            sbc_sha256: None,
            core_archive_sha256: None,
            core_content_id: None,
            ..local()
        };
        let target = CatalogMeta {
            sbc_version: offered.into(),
            sing_box_version: "1.14.3".into(),
            ..newer()
        };
        let remote = remote(SubscriptionFetch::Skipped, target.clone());
        let check = plan(&ScheduledUpgradeCheck, &local, &remote);
        if installed == offered {
            assert_eq!(
                check,
                NoOp {
                    reason: NoOpReason::NoNewerSoftware,
                    warnings: vec![]
                }
            );
        } else {
            expect_plan(
                check,
                &[Commit(CommitState {
                    pending_upgrade: Some(UpgradeNotice {
                        sbc_version: Some(offered.into()),
                        sing_box_version: None,
                    }),
                    ..commit()
                })],
                &[],
            );
        }
        expect_binary_actions(plan(&Upgrade, &local, &remote), true, true, true);
        local.sbc_version = Some(target.sbc_version);
        local.sbc_sha256 = Some(target.sbc_sha256);
        local.core_archive_sha256 = Some(target.core_archive_sha256);
        local.core_content_id = Some("verified-unpacked".into());
        assert_eq!(
            plan(&Upgrade, &local, &remote),
            NoOp {
                reason: NoOpReason::NoChanges,
                warnings: vec![]
            }
        );
    }
}

#[test]
fn missing_local_versions_never_excuse_missing_digests_or_malformed_candidates() {
    let local = LocalObservation {
        sbc_version: None,
        sbc_sha256: None,
        sing_box_version: None,
        core_archive_sha256: None,
        ..local()
    };
    for intent in SOFTWARE {
        for (target, reason) in [
            (
                CatalogMeta {
                    sbc_sha256: String::new(),
                    ..catalog()
                },
                MissingSignedArtifacts,
            ),
            (
                CatalogMeta {
                    core_archive_sha256: String::new(),
                    ..catalog()
                },
                MissingSignedArtifacts,
            ),
            (
                CatalogMeta {
                    sbc_version: "0.8.0-01".into(),
                    ..catalog()
                },
                InvalidVersion,
            ),
            (
                CatalogMeta {
                    sing_box_version: "v1.10.0".into(),
                    ..catalog()
                },
                InvalidVersion,
            ),
        ] {
            assert_eq!(
                plan(&intent, &local, &remote(SubscriptionFetch::Skipped, target)),
                Reject(reason)
            );
        }
    }
}

#[test]
fn repair_exactly_the_damaged_artifacts_and_check_the_combination_once() {
    let remote = remote(SubscriptionFetch::Skipped, catalog());
    for sbc in [false, true] {
        for core in [false, true] {
            for rules in [false, true] {
                let local = LocalObservation {
                    sbc_intact: !sbc,
                    core_intact: !core,
                    rules_intact: !rules,
                    ..local()
                };
                let outcome = plan(&Upgrade, &local, &remote);
                if !(sbc || core || rules) {
                    assert_eq!(
                        outcome,
                        NoOp {
                            reason: NoOpReason::NoChanges,
                            warnings: vec![]
                        }
                    );
                    continue;
                }
                let mut expected = vec![
                    FetchArtifacts { sbc, core, rules },
                    Verify(CandidateSubprocessCheck {
                        offline_snapshot: true,
                    }),
                ];
                if core || rules {
                    expected.push(PublishObjects { core, rules });
                }
                if sbc {
                    expected.push(ReplaceSbcBinary);
                }
                expected.push(Commit(commit()));
                expected.push(Activate(if sbc || core {
                    RestartUserServiceOnce
                } else {
                    SupervisorReload
                }));
                expect_plan(outcome, &expected, &[]);
            }
        }
    }
}

#[test]
fn rollback_is_per_binary_and_never_repairs_from_older_artifacts() {
    let old = CatalogMeta {
        sbc_version: "0.7.1-rc.2".into(),
        sing_box_version: "1.8.9".into(),
        ..newer()
    };
    for (sbc, core) in [(false, false), (true, false), (false, true)] {
        let mut target = old.clone();
        if sbc {
            target.sbc_version = newer().sbc_version;
        }
        if core {
            target.sing_box_version = newer().sing_box_version;
        }
        let remote = remote(SubscriptionFetch::Skipped, target);
        let outcome = plan(&Upgrade, &local(), &remote);
        let damaged = LocalObservation {
            sbc_sha256: None,
            core_archive_sha256: None,
            core_content_id: None,
            ..local()
        };
        assert_eq!(plan(&Upgrade, &damaged, &remote), outcome);
        if sbc || core {
            let Execute(plan) = outcome else {
                panic!("{outcome:?}")
            };
            assert_eq!(plan.warnings, [DowngradeSkipped]);
            assert_eq!(
                plan.actions[0],
                FetchArtifacts {
                    sbc,
                    core,
                    rules: false
                }
            );
            assert_eq!(plan.actions.contains(&ReplaceSbcBinary), sbc);
            assert_eq!(
                plan.actions.contains(&PublishObjects {
                    core: true,
                    rules: false
                }),
                core
            );
        } else {
            assert_eq!(
                outcome,
                NoOp {
                    reason: NoOpReason::NoChanges,
                    warnings: vec![DowngradeSkipped]
                }
            );
        }
        let damaged = LocalObservation {
            sbc_intact: sbc,
            core_intact: core,
            ..local()
        };
        assert_eq!(
            plan(&Upgrade, &damaged, &remote),
            Reject(DamagedLocalBinary)
        );
    }
}

#[test]
fn software_versions_use_semver_precedence_not_text_or_the_running_version() {
    let local = LocalObservation {
        running_sbc_version: "0.7.0".into(),
        sbc_version: Some("0.8.0-rc.2".into()),
        ..local()
    };
    for (version, result) in [
        (
            "0.8.0-rc.1",
            NoOp {
                reason: NoOpReason::NoNewerSoftware,
                warnings: vec![DowngradeSkipped],
            },
        ),
        (
            "0.8.0-rc.2+metadata",
            NoOp {
                reason: NoOpReason::NoNewerSoftware,
                warnings: vec![],
            },
        ),
        ("invalid", Reject(InvalidVersion)),
        ("0.8.0-rc.02", Reject(InvalidVersion)),
        ("v0.8.0", Reject(InvalidVersion)),
    ] {
        let target = CatalogMeta {
            sbc_version: version.into(),
            ..catalog()
        };
        let remote = remote(SubscriptionFetch::Skipped, target);
        let damaged = LocalObservation {
            sbc_sha256: None,
            ..local.clone()
        };
        for installation in [&local, &damaged] {
            assert_eq!(plan(&ScheduledUpgradeCheck, installation, &remote), result);
        }
    }
    for version in ["0.8.0-rc.10", "0.8.0"] {
        let target = CatalogMeta {
            sbc_version: version.into(),
            ..catalog()
        };
        let notice = UpgradeNotice {
            sbc_version: Some(version.into()),
            sing_box_version: None,
        };
        expect_plan(
            plan(
                &ScheduledUpgradeCheck,
                &local,
                &remote(SubscriptionFetch::Skipped, target),
            ),
            &[Commit(CommitState {
                pending_upgrade: Some(notice),
                ..commit()
            })],
            &[],
        );
    }
}

#[test]
fn activation_depends_on_the_binaries_in_use_not_just_the_disk_change() {
    use CaptureMode::*;
    let config = remote(updated("new"), catalog());
    let rules = remote(SubscriptionFetch::NotModified, newer());
    let sbc = remote(
        SubscriptionFetch::Skipped,
        CatalogMeta {
            sbc_version: newer().sbc_version,
            sbc_sha256: newer().sbc_sha256,
            ..catalog()
        },
    );
    let core = remote(
        SubscriptionFetch::Skipped,
        CatalogMeta {
            sing_box_version: newer().sing_box_version,
            core_archive_sha256: newer().core_archive_sha256,
            ..catalog()
        },
    );
    let both = remote(SubscriptionFetch::Skipped, newer());
    let reload = &[SupervisorReload][..];
    let restart = &[RestartUserServiceOnce][..];
    let mark = &[MarkTunUpdateAvailable][..];
    let mark_then_restart = &[MarkTunUpdateAvailable, RestartUserServiceOnce][..];
    let mark_then_retry = &[MarkTunUpdateAvailable, RetryActivationOnly][..];
    let switch = ChangeLink {
        new_link_id: "new".into(),
    };
    let link = RemoteObservation {
        link_id: "new".into(),
        ..config.clone()
    };
    let link_rules = RemoteObservation {
        link_id: "new".into(),
        ..remote(updated("config"), newer())
    };
    for (mode, service_active, failed, config_or_rules, core_only, user_binary) in [
        (Proxy, true, false, reload, restart, restart),
        (Proxy, true, true, restart, restart, restart),
        (Proxy, false, true, restart, restart, restart),
        (Tun, true, false, mark, mark, mark_then_restart),
        (Tun, false, false, mark, mark, mark),
        (
            Tun,
            true,
            true,
            mark_then_retry,
            mark_then_retry,
            mark_then_restart,
        ),
        (
            Tun,
            false,
            true,
            mark_then_retry,
            mark_then_retry,
            mark_then_restart,
        ),
        (Proxy, false, false, &[], &[], &[]),
        (Off, true, false, &[], &[], &[]),
        (Off, false, false, &[], &[], &[]),
        (Off, true, true, &[], &[], &[]),
        (Off, false, true, &[], &[], &[]),
    ] {
        let tun_active = mode == Tun;
        let local = LocalObservation {
            capture_mode: mode,
            service_active,
            tun_active,
            pending_activation_retry: failed,
            ..local()
        };
        for (intent, remote, expected) in [
            (Refresh, &config, config_or_rules),
            (Refresh, &rules, config_or_rules),
            (ScheduledRefresh, &config, config_or_rules),
            (ScheduledRefresh, &rules, config_or_rules),
            (switch.clone(), &link, config_or_rules),
            (switch.clone(), &link_rules, config_or_rules),
            (Upgrade, &core, core_only),
            (Upgrade, &sbc, user_binary),
            (Upgrade, &both, user_binary),
        ] {
            let Execute(plan) = plan(&intent, &local, remote) else {
                panic!("missing plan")
            };
            let actual: Vec<_> = plan
                .actions
                .iter()
                .filter_map(|a| match a {
                    Activate(mode) => Some(*mode),
                    _ => None,
                })
                .collect();
            assert_eq!(actual, expected, "{mode:?}, {intent:?}");
            assert!(plan.disk_changes);
            assert_eq!(plan.activation_needed, !expected.is_empty());
            assert_eq!(plan.warnings.contains(&TunReapplyRequired), tun_active);
        }
    }
}

#[test]
fn failed_or_unconfirmed_activation_retries_without_rechecking_or_recommitting() {
    for (intent, subscription) in [
        (Refresh, SubscriptionFetch::NotModified),
        (ScheduledRefresh, SubscriptionFetch::NotModified),
        (Upgrade, SubscriptionFetch::Skipped),
    ] {
        let remote = remote(subscription, catalog());
        for (failed, matches) in [(true, true), (false, false), (true, false)] {
            for (mode, active) in [
                (CaptureMode::Proxy, true),
                (CaptureMode::Tun, true),
                (CaptureMode::Off, true),
                (CaptureMode::Proxy, false),
                (CaptureMode::Tun, false),
                (CaptureMode::Off, false),
            ] {
                let local = LocalObservation {
                    pending_activation_retry: failed,
                    running_revision_matches_committed: matches,
                    capture_mode: mode,
                    service_active: active,
                    ..local()
                };
                let outcome = plan(&intent, &local, &remote);
                if (active || failed) && mode != CaptureMode::Off {
                    expect_plan(outcome, &[Activate(RetryActivationOnly)], &[]);
                } else {
                    assert_eq!(
                        outcome,
                        NoOp {
                            reason: NoOpReason::NoChanges,
                            warnings: vec![]
                        }
                    );
                }
            }
        }
    }
}

#[test]
fn tun_metadata_commit_does_not_change_reapply_status() {
    let local = LocalObservation {
        capture_mode: CaptureMode::Tun,
        tun_active: true,
        ..local()
    };
    let remote = RemoteObservation {
        usage: UsageFetch::Available,
        ..remote(SubscriptionFetch::NotModified, catalog())
    };
    expect_plan(
        plan(&Refresh, &local, &remote),
        &[Commit(CommitState {
            usage: UsageCommit::Replace,
            ..commit()
        })],
        &[],
    );
}

#[test]
fn core_only_upgrade_checks_offline_without_installing_an_older_sbc() {
    let local = LocalObservation {
        running_sbc_version: "0.8.0".into(),
        sbc_version: Some("0.7.1".into()),
        ..local()
    };
    for version in ["0.7.0", "0.7.1"] {
        let target = CatalogMeta {
            sbc_version: version.into(),
            sbc_sha256: catalog().sbc_sha256,
            ..newer()
        };
        let warnings = if version == "0.7.0" {
            vec![DowngradeSkipped]
        } else {
            vec![]
        };
        expect_plan(
            plan(
                &Upgrade,
                &local,
                &remote(SubscriptionFetch::Skipped, target),
            ),
            &[
                FetchArtifacts {
                    sbc: false,
                    core: true,
                    rules: false,
                },
                Verify(CandidateSubprocessCheck {
                    offline_snapshot: true,
                }),
                PublishObjects {
                    core: true,
                    rules: false,
                },
                Commit(commit()),
                Activate(RestartUserServiceOnce),
            ],
            &warnings,
        );
    }
}

fn notice() -> UpgradeNotice {
    UpgradeNotice {
        sbc_version: Some("0.8.0".into()),
        sing_box_version: Some("1.10.0".into()),
    }
}

#[test]
fn scheduled_check_only_records_newer_versions_even_with_damage_or_pending_activation() {
    let local = LocalObservation {
        sbc_intact: false,
        core_intact: false,
        pending_activation_retry: true,
        ..local()
    };
    for (sbc, core) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut target = catalog();
        if sbc {
            target.sbc_version = newer().sbc_version;
        }
        if core {
            target.sing_box_version = newer().sing_box_version;
        }
        let remote = remote(SubscriptionFetch::Skipped, target);
        let outcome = plan(&ScheduledUpgradeCheck, &local, &remote);
        let damaged = LocalObservation {
            sbc_sha256: None,
            core_archive_sha256: None,
            core_content_id: None,
            ..local.clone()
        };
        assert_eq!(plan(&ScheduledUpgradeCheck, &damaged, &remote), outcome);
        if sbc || core {
            let pending_upgrade = Some(UpgradeNotice {
                sbc_version: sbc.then(|| newer().sbc_version),
                sing_box_version: core.then(|| newer().sing_box_version),
            });
            expect_plan(
                outcome,
                &[Commit(CommitState {
                    pending_upgrade,
                    ..commit()
                })],
                &[],
            );
        } else {
            assert_eq!(
                outcome,
                NoOp {
                    reason: NoOpReason::NoNewerSoftware,
                    warnings: vec![]
                }
            );
            let stale = LocalObservation {
                pending_upgrade: Some(notice()),
                ..local.clone()
            };
            expect_plan(
                plan(&ScheduledUpgradeCheck, &stale, &remote),
                &[Commit(commit())],
                &[],
            );
        }
    }
}
