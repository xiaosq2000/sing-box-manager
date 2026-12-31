//! One writer and one ordered publication path for interactive and scheduled updates.
use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Serialize;

use super::*;
use crate::model::{ArtifactCatalog, SubscriptionSnapshot, build_version};
use crate::paths::{FileLock, Layout, current_platform_tag, now_utc_rfc3339};
use crate::portal::{
    PortalClient, ProgressObserver, QuotaFetchResult, TransferEvent, UsageFetchResult,
};
use crate::service::ServiceManager;
use crate::storage::{
    ClientConfig, ClientState, ClientStorage, CredentialsStore, PendingUpgrade, SelectionFallback,
    UpgradeMode,
};
use crate::store::{HostSwapGuard, StagedCore, StagedHost, StagedRules, probe_windows_host};
use crate::supervisor::{ProxySnapshot, proxy_pid, proxy_snapshot, wait_proxy_applied};
use crate::trust::{SubscriptionLink, trusted_public_keys};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationStatus {
    #[default]
    NotRequested,
    Pending,
    Failed,
    /// A live supervisor receipt confirmed the selected proxy revision.
    Applied,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduledOutcome {
    Busy,
    Skipped,
    Refreshed {
        rules_not_updated: bool,
    },
    Checked {
        link_id: String,
        notice: Option<UpgradeNotice>,
    },
}

impl From<&PendingUpgrade> for UpgradeNotice {
    fn from(pending: &PendingUpgrade) -> Self {
        Self {
            sbc_version: pending.sbc_version.clone(),
            sing_box_version: pending.sing_box_version.clone(),
        }
    }
}

/// A failed activation never turns a successful disk commit into a prepare error.
#[derive(Debug, Default, Serialize)]
pub struct UpdateReport {
    pub disk_committed: bool,
    /// Only populated for a fresh, accepted usage response from this refresh.
    #[serde(skip)]
    pub usage_fetched_at: Option<String>,
    #[serde(skip)]
    pub quota_fetched_at: Option<String>,
    pub activation: ActivationStatus,
    pub activation_error: Option<String>,
    pub pending_activation_retry: bool,
    pub proxy_snapshot: Option<ProxySnapshot>,
    pub tun_reapply_needed: bool,
    pub rules_not_updated: bool,
    pub warnings: Vec<PlanWarning>,
    pub subscription_verified: bool,
    pub software_only: bool,
    pub updated: bool,
    pub updated_rules: usize,
    pub last_refresh_at: Option<String>,
    pub upgraded: bool,
    pub sbc_updated: bool,
    pub sing_box_updated: bool,
    pub sbc_version: String,
    pub sing_box_version: String,
}

pub struct UpdateExecutor<'a> {
    pub storage: &'a ClientStorage,
    pub service: &'a dyn ServiceManager,
    pub keys: Vec<&'a str>,
    pub current_exe: PathBuf,
}

impl<'a> UpdateExecutor<'a> {
    pub fn new(
        storage: &'a ClientStorage,
        service: &'a dyn ServiceManager,
    ) -> Result<Self, String> {
        Ok(Self {
            storage,
            service,
            keys: trusted_public_keys(),
            current_exe: std::env::current_exe().map_err(|e| format!("locate running sbc: {e}"))?,
        })
    }

    pub async fn refresh(
        &self,
        replacement: Option<&SubscriptionLink>,
    ) -> Result<UpdateReport, String> {
        self.refresh_with_progress(replacement, None).await
    }

    pub async fn refresh_with_progress(
        &self,
        replacement: Option<&SubscriptionLink>,
        progress: Option<ProgressObserver>,
    ) -> Result<UpdateReport, String> {
        let intent = match replacement {
            Some(link) => UpdateIntent::ChangeLink {
                new_link_id: link.link_id(),
            },
            None => UpdateIntent::Refresh,
        };
        self.execute_manual(intent, replacement, progress).await
    }

    pub async fn upgrade(&self) -> Result<UpdateReport, String> {
        self.upgrade_with_progress(None).await
    }

    pub async fn upgrade_with_progress(
        &self,
        progress: Option<ProgressObserver>,
    ) -> Result<UpdateReport, String> {
        self.execute_manual(UpdateIntent::Upgrade, None, progress)
            .await
    }

    async fn execute_manual(
        &self,
        intent: UpdateIntent,
        replacement: Option<&SubscriptionLink>,
        progress: Option<ProgressObserver>,
    ) -> Result<UpdateReport, String> {
        let lock = FileLock::acquire(&self.storage.layout().lock_file())?;
        let (report, _, cleared_pending) =
            self.execute_locked(intent, replacement, progress).await?;
        drop(lock);
        if cleared_pending {
            crate::notify::clear_desktop_receipt_if_unpending(self.storage);
        }
        Ok(report)
    }

    pub async fn scheduled(&self, intent: UpdateIntent) -> Result<ScheduledOutcome, String> {
        let Some(_lock) = FileLock::try_acquire(&self.storage.layout().lock_file())? else {
            return Ok(ScheduledOutcome::Busy);
        };
        let cfg = self.storage.load_config()?;
        let enabled = match intent {
            UpdateIntent::ScheduledRefresh => cfg.schedules.refresh_enabled,
            UpdateIntent::ScheduledUpgradeCheck => cfg.schedules.upgrade_mode != UpgradeMode::Off,
            _ => return Err("not a scheduled update".into()),
        };
        if !enabled || cfg.capture_mode == CaptureMode::Off {
            return Ok(ScheduledOutcome::Skipped);
        }
        let (report, checked, _) = self.execute_locked(intent, None, None).await?;
        if let Some(outcome) = checked {
            return Ok(outcome);
        }
        if let Some(error) = report.activation_error {
            return Err(format!("saved; activation failed: {error}"));
        }
        if report.pending_activation_retry {
            let rules = if report.rules_not_updated {
                "; rules not updated"
            } else {
                ""
            };
            return Err(format!(
                "saved{rules}; activation unconfirmed; retry with sbc refresh or sbc upgrade"
            ));
        }
        Ok(ScheduledOutcome::Refreshed {
            rules_not_updated: report.rules_not_updated,
        })
    }

    async fn execute_locked(
        &self,
        intent: UpdateIntent,
        replacement: Option<&SubscriptionLink>,
        progress: Option<ProgressObserver>,
    ) -> Result<(UpdateReport, Option<ScheduledOutcome>, bool), String> {
        let storage = self.storage;
        let layout = storage.layout();
        let software = matches!(
            intent,
            UpdateIntent::Upgrade | UpdateIntent::ScheduledUpgradeCheck
        );
        let check_only = intent == UpdateIntent::ScheduledUpgradeCheck;
        let snapshot_error = |error| {
            if software {
                candidate::incompatible(error)
            } else {
                error
            }
        };
        let original = storage.load_state().map_err(snapshot_error)?;
        let cfg = storage.load_config().map_err(snapshot_error)?;
        let creds = storage
            .load_credentials()
            .map_err(snapshot_error)?
            .ok_or("sbc is not installed; run `sbc install` first")?;
        let link = match replacement {
            Some(link) => link.clone(),
            None => SubscriptionLink::parse(creds.subscription_link.expose_secret())?,
        };
        let link_id = link.link_id();
        let same_link = original.link_id.as_ref() == Some(&link_id);
        let portal = PortalClient {
            core_version: original.installed_sing_box_version.clone(),
            progress,
            ..Default::default()
        };
        let mut next = original.clone();
        let mut usage = None;
        let mut quota = None;
        // The software path must never touch subscription, usage, or quota endpoints.
        let subscription = if software {
            SubscriptionFetch::Skipped
        } else {
            let fetched = portal
                .fetch_subscription(
                    &link,
                    replacement.is_none().then_some(&original),
                    build_version(),
                )
                .await?;
            next.reconcile_selection(&cfg, &fetched.snapshot)?;
            if !same_link
                && (replacement.is_some() || original.link_id.is_some())
                && (cfg.active_node.is_some() || cfg.active_protocol.is_some())
                && next.fallback(&cfg).is_none()
            {
                next.invalidated_selection =
                    Some((cfg.selection_revision, SelectionFallback::PolicyChanged));
            }
            next.select_link(link_id.clone());
            next.envelope_schema_revision = crate::storage::ENVELOPE_CACHE_REVISION;
            next.envelope = Some(fetched.envelope);
            next.etag = fetched.etag;
            let (u, q) = tokio::join!(portal.fetch_usage(&link), portal.fetch_quota(&link));
            usage = Some(u);
            quota = Some(q);
            if fetched.not_modified {
                SubscriptionFetch::NotModified
            } else {
                SubscriptionFetch::Updated(SubscriptionMeta {
                    runtime_hash: runtime_hash(&fetched.snapshot, &cfg, &next)?,
                    valid_for_running_sbc: true,
                    minimum_sbc_version: fetched.snapshot.minimum_sbc_version,
                })
            }
        };
        let catalog = match portal.fetch_catalog(&link, &self.keys).await {
            Ok(catalog) => Some(catalog),
            Err(e) if software || replacement.is_some() => return Err(e),
            Err(_) => None,
        };
        let manifest = if let Some(catalog) = &catalog {
            let meta = catalog_meta(catalog)?;
            if replacement.is_some() && !meta.rules_complete {
                return Err("missing required rule for new subscription".into());
            }
            ManifestFetch::Available(meta)
        } else {
            ManifestFetch::Unreachable
        };
        let mut remote = RemoteObservation {
            link_id: link_id.clone(),
            subscription,
            manifest,
            usage: match usage.as_ref().map(|u| &u.result) {
                Some(Ok(UsageFetchResult::Available(..))) => UsageFetch::Available,
                Some(Ok(UsageFetchResult::Disabled)) => UsageFetch::Disabled,
                Some(Err(_)) => UsageFetch::Failed,
                None => UsageFetch::Skipped,
            },
            quota: match quota.as_ref().map(|u| &u.result) {
                Some(Ok(QuotaFetchResult::Available(..))) => UsageFetch::Available,
                Some(Ok(QuotaFetchResult::Unsupported)) => UsageFetch::Disabled,
                Some(Err(_)) => UsageFetch::Failed,
                None => UsageFetch::Skipped,
            },
        };

        let local_core = storage.resolve_active_core_binary(&original);
        let roles = original.effective_rule_role_digests().unwrap_or_default();
        let input = Inputs {
            cfg,
            creds,
            link,
            portal,
            catalog,
            local_core,
            roles,
        };
        let mut local = self.observe(&input, &original, &intent)?;
        let mut report = UpdateReport::default();
        // Re-planning may change the rule selection, never the signed binaries.
        let mut staged = Prepared::default();
        let (actions, mut next) = loop {
            let actions = match plan(&intent, &local, &remote) {
                PlanOutcome::Reject(reason) => return Err(rejection(reason)),
                PlanOutcome::NoOp { warnings, .. } => {
                    report.warnings = warnings;
                    Vec::new()
                }
                PlanOutcome::Execute(plan) => {
                    report.warnings = plan.warnings;
                    plan.actions
                }
            };
            if check_only {
                break (actions, next);
            }
            let mut proposed = next.clone();
            let fetching_rules = actions
                .iter()
                .any(|a| matches!(a, Action::FetchArtifacts { rules: true, .. }));
            let result = match self
                .stage(&input, &actions, &mut proposed, &mut staged)
                .await
            {
                Err(error) => Err(error),
                Ok(()) => {
                    let result = self.verify(&input, &actions, &proposed, &staged).await;
                    // Integrity is not compatibility. Only a failed offline
                    // check can justify replacing otherwise intact local rules.
                    if result.is_err()
                        && intent == UpdateIntent::Upgrade
                        && actions.contains(&Action::VerifyCandidate(
                            VerifyCandidate::CandidateSubprocessCheck {
                                offline_snapshot: true,
                            },
                        ))
                        && local.rules_intact
                        && local.rules_compatible
                        && !fetching_rules
                        && matches!(&remote.manifest, ManifestFetch::Available(meta)
                            if !local.rules_hash.eq_ignore_ascii_case(&meta.rules_hash))
                    {
                        local.rules_compatible = false;
                        continue;
                    }
                    result
                }
            };
            match result {
                Ok(()) => break (actions, proposed),
                // Only refresh may abandon new rules. Re-check the changed
                // subscription against retained trusted bytes.
                Err(_)
                    if !software
                        && replacement.is_none()
                        && local.rules_intact
                        && fetching_rules =>
                {
                    remote.manifest = ManifestFetch::Unreachable;
                }
                Err(error) => return Err(error),
            }
        };
        report.rules_not_updated = report
            .warnings
            .contains(&PlanWarning::RulesNotUpdatedKeptLocalTrusted);
        report.software_only = intent == UpdateIntent::Upgrade && next.envelope.is_none();
        let verified = actions
            .iter()
            .any(|a| matches!(a, Action::VerifyCandidate(_)));
        report.subscription_verified = verified && next.envelope.is_some();
        report.updated = !software && verified;
        report.upgraded = intent == UpdateIntent::Upgrade && verified;
        let commit_usage = actions.iter().any(|action| {
            matches!(action, Action::CommitState(change) if change.usage != UsageCommit::Preserve)
        });
        if commit_usage
            && let Some(outcome) = usage
            && next.apply_usage_commit(outcome)
        {
            report.usage_fetched_at = next.usage_fetched_at.clone();
        }
        let commit_quota = actions.iter().any(|action| {
            matches!(action, Action::CommitState(change) if change.quota != UsageCommit::Preserve)
        });
        if commit_quota
            && let Some(outcome) = quota
            && next.apply_quota_commit(outcome)
        {
            report.quota_fetched_at = next.quota_fetched_at.clone();
        }
        let (mut activation, host) = staged.publish(
            layout,
            actions,
            &mut next,
            &mut report,
            software || replacement.is_some(),
        )?;
        let now = now_utc_rfc3339();
        let Inputs {
            cfg, creds, portal, ..
        } = input;
        let stop_for_swap = host.is_some() && cfg!(windows);
        let mut pre_stopped = false;
        let was_active = local.service_active;
        // Queued tasks need not have been observed as Running. Proxy still
        // requires a live owner after the task is stopped for replacement.
        let resume = cfg.capture_mode != CaptureMode::Off
            && (was_active || cfg.capture_mode == CaptureMode::Proxy);
        if stop_for_swap && resume {
            activation = Some(Activation::RestartUserServiceOnce);
        }
        let restart = activation.is_some_and(|mode| mode != Activation::SupervisorReload);
        let prior_pid = if restart { proxy_pid(layout) } else { None };
        // Preserve timer progress even when no runtime inputs changed.
        if report.disk_committed
            || matches!(
                intent,
                UpdateIntent::ScheduledRefresh | UpdateIntent::ScheduledUpgradeCheck
            )
        {
            if software {
                next.last_upgrade_check_at = Some(now);
            } else {
                next.last_refresh_at = Some(now);
            }
            next.pending_activation_retry |= activation.is_some();
            report.disk_committed = true;
            if let Some(host) = host {
                if stop_for_swap {
                    self.service.stop()?;
                    pre_stopped = cfg.capture_mode != CaptureMode::Off;
                }
                if let Err(e) = HostSwapGuard::commit_after_promotion(layout, &host, || {
                    storage.save_state(&next)
                }) {
                    if pre_stopped && resume {
                        let _ = self.service.start();
                    }
                    return Err(e);
                }
            } else if let Some(link) = replacement {
                storage.change_link(creds, link.base_url(), &mut next)?;
            } else {
                storage.save_state(&next)?;
            }
        }
        if let Some(mode) = activation {
            // A revision mismatch can require a retry even without a disk
            // change. Record the intent before a restart can stop the service.
            if !next.pending_activation_retry {
                next.pending_activation_retry = true;
                storage.save_state(&next)?;
            }
            if intent == UpdateIntent::ScheduledRefresh && mode != Activation::SupervisorReload {
                // Maintenance lives inside the service. Restarting ourselves
                // would kill the writer before it can observe the new owner.
                report.activation = ActivationStatus::Pending;
            } else {
                portal.emit(TransferEvent::Activating);
                self.activate(mode, &cfg, &mut next, &mut report, pre_stopped, prior_pid)
                    .await;
            }
        } else if cfg.capture_mode == CaptureMode::Proxy && !check_only {
            report.proxy_snapshot = Some(proxy_snapshot(layout, &next));
        }
        report.tun_reapply_needed = next
            .active_tun
            .as_ref()
            .is_some_and(|t| t.tun_update_available);
        report.pending_activation_retry = next.pending_activation_retry;
        report.sbc_version = next
            .installed_sbc_version
            .unwrap_or_else(|| build_version().into());
        report.sing_box_version = next.installed_sing_box_version.unwrap_or_default();
        report.last_refresh_at = next.last_refresh_at;
        let checked = check_only.then(|| ScheduledOutcome::Checked {
            link_id,
            notice: next.pending_upgrade.as_ref().map(UpgradeNotice::from),
        });
        let cleared_pending = original.pending_upgrade.is_some() && next.pending_upgrade.is_none();
        Ok((report, checked, cleared_pending))
    }

    fn observe(
        &self,
        input: &Inputs,
        original: &ClientState,
        intent: &UpdateIntent,
    ) -> Result<LocalObservation, String> {
        let Inputs {
            cfg,
            link,
            local_core: core,
            roles,
            ..
        } = input;
        let storage = self.storage;
        let layout = storage.layout();
        let check_only = *intent == UpdateIntent::ScheduledUpgradeCheck;
        let active =
            !check_only && cfg.capture_mode != CaptureMode::Off && self.service.is_active();
        let snapshot = || proxy_snapshot(layout, original);
        Ok(LocalObservation {
            running_sbc_version: build_version().into(),
            sbc_version: original.installed_sbc_version.clone(),
            sbc_sha256: original
                .active_host
                .as_ref()
                .map(|h| h.archive_sha256.clone()),
            sing_box_version: original.installed_sing_box_version.clone(),
            core_content_id: original.active_core.as_ref().map(|c| c.content_id.clone()),
            core_archive_sha256: original
                .active_core
                .as_ref()
                .map(|c| c.archive_sha256.clone()),
            sbc_intact: *intent != UpdateIntent::Upgrade
                || storage.verify_active_host(original).is_ok(),
            core_intact: core.is_ok(),
            rules_hash: hash(roles)?,
            rules_intact: storage.snapshots_intact(original),
            // Retained rules were checked at commit. Any changed runtime must
            // still pass a check with the actual selected core before use.
            rules_compatible: true,
            link_id: link.link_id(),
            subscription: match original.envelope {
                None => SubscriptionState::Missing,
                Some(_) => match original.subscription(build_version()) {
                    Ok(sub) => SubscriptionState::Valid {
                        runtime_hash: runtime_hash(&sub, cfg, original)?,
                    },
                    Err(_) => SubscriptionState::Incompatible,
                },
            },
            pending_upgrade: original.pending_upgrade.as_ref().map(UpgradeNotice::from),
            capture_mode: cfg.capture_mode,
            service_active: active,
            tun_active: original.active_tun.is_some(),
            running_revision_matches_committed: !active
                || cfg.capture_mode != CaptureMode::Proxy
                || !matches!(snapshot(), ProxySnapshot::Pending | ProxySnapshot::Failed),
            pending_activation_retry: original.pending_activation_retry,
        })
    }

    async fn stage(
        &self,
        input: &Inputs,
        actions: &[Action],
        next: &mut ClientState,
        staged: &mut Prepared,
    ) -> Result<(), String> {
        let Inputs {
            link,
            portal,
            catalog,
            roles,
            ..
        } = input;
        let layout = self.storage.layout();
        let mut rules = StagedRules::default();
        if next.envelope.is_some() {
            rules.digests.clone_from(roles);
        }
        let (sbc, core, fetch_rules) = actions
            .iter()
            .find_map(|a| match a {
                Action::FetchArtifacts { sbc, core, rules } => Some((*sbc, *core, *rules)),
                _ => None,
            })
            .unwrap_or_default();
        if let Some(catalog) = catalog {
            if sbc {
                let artifact = catalog
                    .sbc_archive(current_platform_tag())
                    .ok_or("missing signed sbc")?;
                if staged.sbc.is_none() {
                    let bytes = portal
                        .download_verified_artifact(link, catalog, &artifact.path)
                        .await?;
                    staged.sbc = Some(StagedHost::from_archive(
                        layout,
                        Layout::current_os(),
                        artifact,
                        &bytes,
                    )?);
                }
                next.installed_sbc_version = Some(catalog.sbc_version.clone());
                next.active_host = staged.sbc.as_ref().map(|host| host.snapshot().clone());
            }
            if core {
                let artifact = catalog
                    .sing_box_archive(current_platform_tag())
                    .ok_or("missing signed sing-box")?;
                if staged.core.is_none() {
                    let bytes = portal
                        .download_verified_artifact(link, catalog, &artifact.path)
                        .await?;
                    portal.emit(TransferEvent::Verifying);
                    staged.core = Some(StagedCore::from_archive(layout, artifact, &bytes)?);
                }
                next.installed_sing_box_version = Some(catalog.sing_box_version.clone());
            }
            if fetch_rules {
                rules = StagedRules::fetch(
                    portal,
                    link,
                    catalog,
                    next.installed_sing_box_version
                        .as_deref()
                        .ok_or("missing core version")?,
                    &layout.rules_dir(),
                )
                .await?;
            }
        }
        if fetch_rules {
            next.rule_role_digests.clone_from(&rules.digests);
        }
        staged.rules = rules;
        Ok(())
    }

    async fn verify(
        &self,
        input: &Inputs,
        actions: &[Action],
        next: &ClientState,
        staged: &Prepared,
    ) -> Result<(), String> {
        let Inputs {
            cfg,
            creds,
            local_core,
            ..
        } = input;
        let storage = self.storage;
        let layout = storage.layout();
        let rules = &staged.rules;
        if let Some(host) = &staged.sbc {
            probe_windows_host(
                &host.member_path(Layout::current_os().host_service_entry()),
                next.installed_sbc_version
                    .as_deref()
                    .ok_or("missing staged host version")?,
            )?;
        }
        for action in actions {
            let Action::VerifyCandidate(check) = action else {
                continue;
            };
            input.portal.emit(TransferEvent::Verifying);
            let binary = match &staged.core {
                Some(core) => core.binary(),
                None => local_core.as_deref().map_err(Clone::clone)?,
            };
            match check {
                VerifyCandidate::LocalSingBoxCheck => {
                    let config = storage.synthesize_config(
                        Layout::current_os(),
                        cfg,
                        creds,
                        next,
                        false,
                        None,
                    )?;
                    rules.validate(
                        layout,
                        binary,
                        &config.to_json_pretty().map_err(|e| e.to_string())?,
                    )?;
                }
                VerifyCandidate::CandidateSubprocessCheck { offline_snapshot } => {
                    let exe = staged
                        .sbc
                        .as_ref()
                        .map_or(self.current_exe.as_path(), StagedHost::cli_binary);
                    candidate::run(layout, exe, binary, rules, *offline_snapshot).await?;
                }
            }
        }

        Ok(())
    }

    async fn activate(
        &self,
        mode: Activation,
        cfg: &ClientConfig,
        state: &mut ClientState,
        report: &mut UpdateReport,
        pre_stopped: bool,
        prior_pid: Option<u32>,
    ) {
        let layout = self.storage.layout();
        let restart = mode != Activation::SupervisorReload;
        let start = || {
            if pre_stopped {
                self.service.start()
            } else {
                self.service.restart()
            }
        };
        report.activation = ActivationStatus::Pending;
        if restart && let Err(e) = start() {
            report.activation = ActivationStatus::Failed;
            report.activation_error = Some(e);
        } else if cfg.capture_mode == CaptureMode::Proxy {
            let snapshot = wait_proxy_applied(layout, state, prior_pid).await;
            report.proxy_snapshot = Some(snapshot);
            match snapshot {
                ProxySnapshot::Applied => report.activation = ActivationStatus::Applied,
                ProxySnapshot::Failed => {
                    report.activation = ActivationStatus::Failed;
                    report.activation_error = Some("proxy failed its readiness check".into());
                }
                ProxySnapshot::Pending | ProxySnapshot::Unknown => {}
            }
        }
        // In TUN mode only the user maintenance service was restarted.
        // Its liveness cannot acknowledge a privileged snapshot change.
        let confirmed = report.activation == ActivationStatus::Applied
            || (report.activation == ActivationStatus::Pending
                && cfg.capture_mode == CaptureMode::Tun
                && self.service.is_active());
        if confirmed {
            state.pending_activation_retry = false;
            if let Err(error) = self.storage.save_state(state) {
                state.pending_activation_retry = true;
                report.activation_error =
                    Some(format!("could not save activation receipt: {error}"));
            }
        }
    }
}

/// Frozen local and remote inputs for both the initial plan and a possible
/// rules-only fallback. Never refetch an envelope while re-planning.
struct Inputs {
    cfg: ClientConfig,
    creds: CredentialsStore,
    link: SubscriptionLink,
    portal: PortalClient,
    catalog: Option<ArtifactCatalog>,
    local_core: Result<PathBuf, String>,
    roles: BTreeMap<String, String>,
}

impl Prepared {
    fn publish(
        mut self,
        layout: &Layout,
        actions: Vec<Action>,
        next: &mut ClientState,
        report: &mut UpdateReport,
        update_notice: bool,
    ) -> Result<(Option<Activation>, Option<StagedHost>), String> {
        let mut host = None;
        let mut activation = None;
        let now = now_utc_rfc3339();
        for action in actions {
            match action {
                Action::FetchArtifacts { .. } | Action::VerifyCandidate(_) => {}
                Action::PublishObjects { core, rules } => {
                    if core {
                        next.active_core = Some(
                            self.core
                                .take()
                                .ok_or("missing staged core")?
                                .publish(layout)?,
                        );
                        report.sing_box_updated = true;
                    }
                    if rules {
                        report.updated_rules = self.rules.publish(&layout.rules_dir())?;
                    }
                }
                Action::ReplaceSbcBinary => {
                    host = Some(self.sbc.take().ok_or("missing staged sbc")?);
                    report.sbc_updated = true;
                }
                Action::CommitState(change) => {
                    report.disk_committed = true;
                    if update_notice {
                        next.pending_upgrade = change.pending_upgrade.map(|p| PendingUpgrade {
                            sbc_version: p.sbc_version,
                            sing_box_version: p.sing_box_version,
                            checked_at: now.clone(),
                        });
                    }
                }
                Action::Activate(Activation::MarkTunUpdateAvailable) => {
                    if let Some(tun) = &mut next.active_tun {
                        tun.tun_update_available = true;
                    }
                }
                Action::Activate(mode) => activation = Some(mode),
            }
        }

        Ok((activation, host))
    }
}

#[derive(Default)]
struct Prepared {
    sbc: Option<StagedHost>,
    core: Option<StagedCore>,
    rules: StagedRules,
}

fn hash(value: &impl Serialize) -> Result<String, String> {
    serde_json::to_vec(value)
        .map(|bytes| sbm_crypto::sha256_hex(&bytes))
        .map_err(|e| e.to_string())
}

fn runtime_hash(
    sub: &SubscriptionSnapshot,
    cfg: &ClientConfig,
    state: &ClientState,
) -> Result<String, String> {
    hash(&(sub.runtime_fingerprint_fields(), state.selection(cfg)))
}

fn catalog_meta(catalog: &ArtifactCatalog) -> Result<CatalogMeta, String> {
    let platform = current_platform_tag();
    let rules = catalog.resolve_required_rules();
    let complete = rules.is_ok();
    let roles = rules
        .unwrap_or_default()
        .into_iter()
        .map(|(role, art)| (role, art.sha256.to_ascii_lowercase()))
        .collect::<BTreeMap<_, _>>();
    Ok(CatalogMeta {
        sbc_version: catalog.sbc_version.clone(),
        sbc_sha256: catalog
            .sbc_archive(platform)
            .map(|a| a.sha256.clone())
            .unwrap_or_default(),
        sing_box_version: catalog.sing_box_version.clone(),
        core_archive_sha256: catalog
            .sing_box_archive(platform)
            .map(|a| a.sha256.clone())
            .unwrap_or_default(),
        minimum_sing_box_version: catalog.minimum_sing_box_version.clone(),
        rules_complete: complete,
        rules_hash: hash(&roles)?,
    })
}

fn rejection(reason: PlanRejection) -> String {
    match reason {
        PlanRejection::CorruptSnapshotCannotUpgrade => {
            candidate::incompatible("unreadable or incompatible subscription")
        }
        PlanRejection::DamagedLocalBinary => {
            "missing or damaged local binary; refusing downgrade; run `sbc upgrade`".into()
        }
        PlanRejection::MissingSignedArtifacts => {
            "missing signed software artifacts for this platform".into()
        }
        PlanRejection::SameVersionDigestMismatch => {
            "same version but different digest (sbc or sing-box archive); refusing replacement"
                .into()
        }
        PlanRejection::IncompleteOrIncompatibleRulesWithoutFallback => {
            "rules unavailable or require sing-box upgrade; no trusted compatible local rules"
                .into()
        }
        _ => format!("update rejected: {reason:?}"),
    }
}
