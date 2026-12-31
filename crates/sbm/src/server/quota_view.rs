use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sbm_model::{PortalNodeSummary, PortalQuotaBanner};

use super::AppState;
use super::envelope::{SubscriptionDefaults, subscription_defaults};
use crate::config::ServerSettings;
use crate::store::{AccountRecord, AccountWithCredentials, Store};
use crate::telemetry::{TelemetryStore, intersect_domain_window};
use crate::time::{billing_cycle_for_date, local_date};

pub(super) struct PortalAccount {
    pub(super) row: AccountWithCredentials,
    pub(super) defaults: Option<SubscriptionDefaults>,
    database_identity: String,
    admission: crate::reconcile::NodeAdmission,
    edge_views: BTreeMap<String, crate::reconcile::EdgeQuotaView>,
    pub(super) now: DateTime<Utc>,
}

impl PortalAccount {
    pub(super) fn portal_nodes(&self, settings: &ServerSettings, ids: &HashSet<String>) -> bool {
        self.row.account.enabled && ids.contains(settings.portal_node_id())
    }
}

fn load_portal_account(
    store: &Store,
    settings: &ServerSettings,
    row: AccountWithCredentials,
    require_portal: bool,
) -> Result<PortalAccount, String> {
    use crate::reconcile::{NodeAdmission, load_edge_quota_view};
    let now = Utc::now();
    let defaults = subscription_defaults(settings, &row.account, &row.credentials);
    let mut edge_views = BTreeMap::new();
    if row.account.enabled
        && let Some(defaults) = &defaults
        && (!require_portal
            || defaults
                .effective_node_ids
                .contains(settings.portal_node_id()))
    {
        for (id, node) in &settings.nodes {
            if id == settings.portal_node_id() || !defaults.effective_node_ids.contains(id) {
                continue;
            }
            let admission = NodeAdmission::in_snapshot(store, id)?;
            if node.privileged_reserve.is_some()
                || admission.has_override()
                || admission.has_provider_observation()
            {
                edge_views.insert(id.clone(), load_edge_quota_view(settings, store, id, now)?);
            }
        }
    }
    Ok(PortalAccount {
        now,
        defaults,
        edge_views,
        row,
        database_identity: store.database_identity()?,
        admission: NodeAdmission::in_snapshot(store, settings.portal_node_id())?,
    })
}

pub(super) fn portal_account(
    store: &Store,
    settings: &ServerSettings,
    row: AccountWithCredentials,
) -> Result<PortalAccount, String> {
    load_portal_account(store, settings, row, false)
}

pub(super) fn usage_account(
    store: &Store,
    settings: &ServerSettings,
    row: AccountWithCredentials,
) -> Result<PortalAccount, String> {
    load_portal_account(store, settings, row, true)
}

#[derive(Default)]
pub(super) struct PortalTraffic {
    pub(super) nodes: Vec<PortalNodeSummary>,
    pub(super) usage: Option<sbm_model::Usage>,
    pub(super) daily: Vec<sbm_model::DailyTrafficPoint>,
    pub(super) domains: Vec<sbm_model::DomainTrafficRow>,
    pub(super) banners: Vec<PortalQuotaBanner>,
    pub(super) shared_usage: Vec<sbm_model::NodeSharedUsage>,
}

fn selectable_node_labels(
    settings: &ServerSettings,
    effective_node_ids: &HashSet<String>,
) -> BTreeMap<String, String> {
    // Count only selectable names; inaccessible nodes must not affect labels.
    let mut counts = HashMap::new();
    let selectable: Vec<_> = settings
        .nodes
        .iter()
        .filter(|(id, _)| effective_node_ids.contains(*id))
        .map(|(id, node)| {
            let name = match node.name.trim() {
                "" => id.as_str(),
                name => name,
            };
            *counts.entry(name).or_insert(0usize) += 1;
            (id, name)
        })
        .collect();

    selectable
        .into_iter()
        .map(|(id, name)| {
            let label = if counts[name] > 1 {
                format!("{name} ({id})")
            } else {
                name.to_owned()
            };
            (id.clone(), label)
        })
        .collect()
}

fn edge_banner(
    id: &str,
    node_name: String,
    node: &crate::config::NodeSettings,
    a: &AccountRecord,
    view: &crate::reconcile::EdgeQuotaView,
) -> Option<PortalQuotaBanner> {
    use crate::quota::OverrideMode;
    use sbm_model::{QuotaDecision, QuotaEnforcement, QuotaObservation, QuotaProtectedNode};
    let d = &view.policy;
    let access = d.accounts.get(&a.id)?;
    if !d.node_protected {
        return None;
    }
    let provider = node.is_provider_managed();
    let reserve = node.privileged_reserve.is_some();
    let subject_to_auto =
        reserve && !a.privileged && d.active_override != Some(OverrideMode::Allow) && provider;
    let degraded = provider
        && ((subject_to_auto && (d.node_degraded || !d.provider_measured))
            || (!subject_to_auto && reserve && d.node_degraded));
    let enforcement = match view.enforcement {
        "verified" => QuotaEnforcement::Verified,
        "pending" => QuotaEnforcement::Pending,
        _ => QuotaEnforcement::Unknown,
    };
    Some(PortalQuotaBanner {
        node_name,
        subject_to_auto,
        node: QuotaProtectedNode {
            node_id: id.into(),
            decision: if access.is_suspended() {
                QuotaDecision::Suspended
            } else {
                QuotaDecision::Allowed
            },
            enforcement,
            observation: if !provider {
                QuotaObservation::Disabled
            } else if degraded {
                QuotaObservation::Degraded
            } else {
                QuotaObservation::Healthy
            },
            resume_date: access
                .resume_date
                .or(d.node_resume_date)
                .map(|d| d.to_string()),
            reset_at_unix: if provider { d.node_reset_unix } else { None },
            node_protected: d.node_protected,
            node_blocked: access.node_blocked,
            personal_exceeded: false,
            privileged_exempt: d.node_protected && a.privileged,
            recovering: false,
        },
    })
}

pub(super) async fn portal_traffic(
    state: &AppState,
    account: &PortalAccount,
    ids: HashSet<String>,
    include_usage: bool,
    page_default: Option<&str>,
) -> Result<PortalTraffic, String> {
    let s = &state.settings;
    let mut traffic = PortalTraffic::default();
    // One ordered projection for both wire formats and the page, including labels.
    for (id, name) in selectable_node_labels(s, &ids) {
        let mut shared_usage = None;
        if account.row.account.enabled {
            if id == s.portal_node_id() {
                shared_usage = portal_meter(
                    state,
                    account,
                    &ids,
                    include_usage,
                    page_default.is_some(),
                    name.clone(),
                    &mut traffic,
                )
                .await?;
            } else if let Some(view) = account.edge_views.get(&id) {
                let node = &s.nodes[&id];
                if node.is_provider_managed()
                    && let Some(obs) = view.provider_observation.as_ref()
                {
                    shared_usage = crate::quota::project_provider_shared_usage(
                        obs,
                        node.privileged_reserve,
                        account.row.account.privileged,
                        &s.traffic_stats.timezone,
                        account.now.timestamp(),
                        s.provider_freshness_secs(),
                    );
                }
                if let Some(banner) =
                    edge_banner(&id, name.clone(), node, &account.row.account, view)
                {
                    traffic.banners.push(banner);
                }
            }
            if let Some(shared) = shared_usage.clone() {
                traffic.shared_usage.push(shared);
            }
        }
        if let Some(default) = page_default {
            traffic.nodes.push(PortalNodeSummary {
                name,
                is_default: id == default,
                note: s.nodes[&id].note.clone(),
                shared_usage,
            });
        }
    }
    Ok(traffic)
}

// The credentials transaction is released before reading root evidence or telemetry.
// Page-only charts share the same billing snapshot.
async fn portal_meter(
    state: &AppState,
    account: &PortalAccount,
    ids: &HashSet<String>,
    include_usage: bool,
    page: bool,
    node_name: String,
    traffic: &mut PortalTraffic,
) -> Result<Option<sbm_model::NodeSharedUsage>, String> {
    use crate::quota::{
        AccountPolicyInput, MonthlyQuota, OverrideMode, PersonalQuotaInput,
        project_provider_shared_usage, resolve_shared_allowance,
    };
    use crate::reconcile::{Identity, ReconcileStatus, current_cycle, observe, sample};
    use sbm_model::{
        AccountQuotaUsage, QuotaDecision, QuotaEnforcement, QuotaObservation, QuotaProtectedNode,
    };
    let s = &state.settings;
    let a = &account.row.account;
    let now = account.now;
    let identity = Identity {
        format_version: 1,
        node_id: s.portal_node_id().into(),
        database_identity: account.database_identity.clone(),
        cycle_identity: current_cycle(s, now)?,
    };
    let path = s.reconcile_status_path.clone();
    let receipt = tokio::task::spawn_blocking(move || ReconcileStatus::read(&path))
        .await
        .map_err(|e| e.to_string())?
        .filter(|p| {
            p.identity.node_id == identity.node_id
                && p.identity.database_identity == identity.database_identity
        });
    let provider = s.portal_node().is_provider_managed();
    let reserve = s.portal_node().privileged_reserve.is_some();
    let previously_suspended = receipt
        .as_ref()
        .is_some_and(|p| p.decision.suspended_account_ids.contains(&a.id));
    let needs_shared_local =
        !provider && s.traffic_stats.enabled && s.portal_node().plan_total_bytes.is_some();
    // Don't scan the shared pool on ordinary subscriptions without any quota policy or plan total.
    let needs_policy = previously_suspended
        || account.admission.has_override()
        || reserve
        || a.monthly_quota_bytes.is_some();
    let needs_telemetry = s.traffic_stats.enabled
        && (include_usage
            || needs_shared_local
            || (needs_policy && (!provider || a.monthly_quota_bytes.is_some())));
    let reading = if needs_telemetry {
        let ids = ids.clone();
        let settings = Arc::clone(s);
        let account_id = a.id;
        let initialized = identity.initialized(receipt.as_ref());
        let today = local_date(now, &s.traffic_stats.timezone)?;
        let need_sample = needs_policy || needs_shared_local;
        let result = state
            .telemetry
            .read_optional(move |t| {
                t.read_snapshot(|t| {
                    let stats = &settings.traffic_stats;
                    let usage = if include_usage {
                        Some(t.user_usage_for_nodes(account_id, &settings, now, Some(&ids))?)
                    } else {
                        None
                    };
                    let sample = if need_sample {
                        Some(sample(t, &settings, now, initialized)?)
                    } else {
                        None
                    };
                    let daily = if page {
                        t.user_daily_series_for_nodes(account_id, today, 30, Some(&ids))?
                    } else {
                        vec![]
                    };
                    let mut domains = vec![];
                    if page && stats.record_domains && stats.show_user_domains {
                        let cycle = billing_cycle_for_date(
                            today,
                            settings.portal_node().effective_billing_day(),
                        );
                        if let (Some((start, end)), _) =
                            intersect_domain_window(cycle.start, cycle.end, today)
                        {
                            domains = t.user_top_domains_for_nodes(
                                account_id,
                                start,
                                end,
                                stats.domain_top_n,
                                Some(&ids),
                            )?;
                        }
                    }
                    Ok((usage, sample, daily, domains))
                })
            })
            .await;
        match result {
            Ok(Some((usage, sample, daily, domains))) => {
                traffic.usage = usage;
                traffic.daily = daily;
                traffic.domains = domains;
                Ok(sample)
            }
            Ok(None) => {
                if include_usage {
                    traffic.usage = Some(TelemetryStore::empty_usage(s, now)?);
                }
                if page {
                    traffic.daily = TelemetryStore::empty_daily_series(today, 30);
                }
                Ok(None)
            }
            Err(err) => {
                eprintln!("sbm portal telemetry degraded: {err}");
                Err(err)
            }
        }
    } else {
        Ok(None)
    };
    let personal_resume_date = crate::time::resume_date_after(identity.cycle_identity.cycle_end);
    let mut shared_usage = if provider {
        account.admission.provider_observation().and_then(|obs| {
            project_provider_shared_usage(
                obs,
                s.portal_node().privileged_reserve,
                a.privileged,
                &s.traffic_stats.timezone,
                now.timestamp(),
                s.provider_freshness_secs(),
            )
        })
    } else {
        None
    };
    if !needs_policy && !needs_shared_local {
        return Ok(shared_usage);
    }
    let accounts = vec![AccountPolicyInput {
        account_id: a.id,
        privileged: a.privileged,
        monthly_quota: a.monthly_quota_bytes.map(MonthlyQuota::new).transpose()?,
    }];
    let (input, observation) = observe(s, reading, &identity, receipt.as_ref(), &accounts, now);
    if needs_shared_local
        && let Some(plan_total) = s.portal_node().plan_total_bytes
        && let Some(node_used) = observation.last_known_node_billed_bytes
        && let Some((used_bytes, limit_bytes)) = resolve_shared_allowance(
            node_used,
            plan_total,
            s.portal_node().privileged_reserve,
            a.privileged,
        )
    {
        shared_usage = Some(sbm_model::NodeSharedUsage {
            node_id: identity.node_id.clone(),
            used_bytes,
            limit_bytes,
            reset_date: Some(personal_resume_date.to_string()),
            reset_at_unix: None,
            stale: observation.health() == "degraded",
        });
    }
    if !needs_policy {
        return Ok(shared_usage);
    }
    if let (Some(usage), Some(limit_bytes)) = (&mut traffic.usage, a.monthly_quota_bytes) {
        usage.account_quota = Some(AccountQuotaUsage {
            node_id: identity.node_id.clone(),
            limit_bytes,
            billed_bytes: observation
                .last_known_account_billed_bytes
                .get(&a.id)
                .copied()
                .unwrap_or(0),
            resume_date: personal_resume_date.to_string(),
        });
    }
    let d = account.admission.evaluate(
        s,
        now,
        Some(PersonalQuotaInput {
            cycle: identity.cycle_identity.clone(),
            observation: input,
        }),
        accounts,
    )?;
    let subject_to_node_auto = reserve
        && !a.privileged
        && d.active_override != Some(OverrideMode::Allow)
        && (provider || s.traffic_stats.enabled);
    let subject_to_personal_auto = s.traffic_stats.enabled && a.monthly_quota_bytes.is_some();
    let subject_to_auto = subject_to_node_auto || subject_to_personal_auto;
    let access = &d.accounts[&a.id];
    let personal = access.personal_blocked;
    let suspended = access.is_suspended();
    let recovering = !suspended && previously_suspended;
    // Evaluate provider and local clocks orthogonally so missing/expired provider
    // measurements never leak onto exempt/personal-only accounts, and an uninitialized
    // provider reserve is honestly reported as degraded/unknown.
    let provider_degraded = provider
        && ((subject_to_node_auto && (d.node_degraded || !d.provider_measured))
            || (!subject_to_auto && reserve && d.node_degraded));
    let local_degraded = observation.health() == "degraded"
        && ((!provider && (subject_to_node_auto || !subject_to_auto)) || subject_to_personal_auto);
    let degraded = provider_degraded || local_degraded;
    // Global roster digests include other tenants. Only compare this user's causes.
    let enforcement = match receipt.as_ref().filter(|p| p.verified_for(&identity, now)) {
        None => QuotaEnforcement::Unknown,
        Some(p)
            if p.identity == identity
                && (a.privileged || p.decision.node_protected == d.node_protected)
                && p.decision.personal_exceeded_ids.contains(&a.id) == personal
                && p.decision.suspended_account_ids.contains(&a.id) == suspended =>
        {
            QuotaEnforcement::Verified
        }
        Some(_) => QuotaEnforcement::Pending,
    };
    let exempt = d.node_protected && a.privileged && !personal;
    if !(d.node_protected || personal || recovering) {
        return Ok(shared_usage);
    }
    let status = QuotaProtectedNode {
        node_id: identity.node_id,
        decision: if suspended {
            QuotaDecision::Suspended
        } else {
            QuotaDecision::Allowed
        },
        enforcement,
        observation: if !s.traffic_stats.enabled && !provider {
            QuotaObservation::Disabled
        } else if degraded {
            QuotaObservation::Degraded
        } else {
            QuotaObservation::Healthy
        },
        resume_date: access
            .resume_date
            .or(d.node_resume_date)
            .map(|d| d.to_string()),
        reset_at_unix: if provider
            && (!personal
                || (access.node_blocked && d.node_resume_date >= Some(personal_resume_date)))
        {
            d.node_reset_unix
        } else {
            None
        },
        node_protected: d.node_protected,
        node_blocked: access.node_blocked,
        personal_exceeded: personal,
        privileged_exempt: exempt,
        recovering,
    };
    traffic.banners.push(PortalQuotaBanner {
        node_name,
        node: status,
        subject_to_auto,
    });
    Ok(shared_usage)
}
