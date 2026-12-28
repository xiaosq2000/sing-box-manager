//! Link-scoped usage and protection caches. Server accounting time and client request time are independent.
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use chrono_tz::Tz;
use sbm_model::{NodeSharedUsage, QuotaProtectedNode, QuotaStatus, Usage};

use crate::portal::{QuotaFetchResult, QuotaOutcome, UsageFetchResult, UsageOutcome};
use crate::storage::ClientState;

fn timestamp(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw).ok().map(|t| t.to_utc())
}

impl ClientState {
    /// Select a subscription in the candidate state before committing its response.
    pub fn select_link(&mut self, id: String) {
        if self.link_id.as_ref() != Some(&id) {
            self.link_id = Some(id);
            self.etag = None;
            self.usage = None;
            self.usage_fetched_at = None;
            self.usage_fetch_started_at = None;
            self.quota_status = None;
            self.quota_fetched_at = None;
            self.quota_fetch_started_at = None;
        }
    }

    /// Apply to the latest state under the writer lock. Only an accepted 200 is fresh.
    pub fn apply_usage_commit(&mut self, outcome: UsageOutcome) -> bool {
        if self.link_id.as_ref() != Some(&outcome.link_id)
            || self
                .usage_fetch_started_at
                .as_deref()
                .and_then(timestamp)
                .is_some_and(|t| t >= outcome.started_at)
        {
            return false;
        }
        match outcome.result {
            Err(_) => return false,
            Ok(UsageFetchResult::Disabled) => {
                self.usage = None;
                self.usage_fetched_at = None;
            }
            Ok(UsageFetchResult::Available(usage, received)) => {
                // Restores and buffered rollups can move server accounting time backward.
                self.usage = Some(*usage);
                self.usage_fetched_at = Some(received.to_rfc3339_opts(SecondsFormat::Nanos, true));
            }
        }
        // A 404 is a tombstone for older requests, even though no usage remains.
        self.usage_fetch_started_at = Some(
            outcome
                .started_at
                .to_rfc3339_opts(SecondsFormat::Nanos, true),
        );
        self.usage.is_some()
    }

    /// Apply to the latest state under the writer lock. Only an accepted 200 is fresh.
    pub fn apply_quota_commit(&mut self, outcome: QuotaOutcome) -> bool {
        if self.link_id.as_ref() != Some(&outcome.link_id)
            || self
                .quota_fetch_started_at
                .as_deref()
                .and_then(timestamp)
                .is_some_and(|t| t >= outcome.started_at)
        {
            return false;
        }
        match outcome.result {
            Err(_) => return false,
            Ok(QuotaFetchResult::Unsupported) => {
                self.quota_status = None;
                self.quota_fetched_at = None;
            }
            Ok(QuotaFetchResult::Available(quota, received)) => {
                self.quota_status = Some(*quota);
                self.quota_fetched_at = Some(received.to_rfc3339_opts(SecondsFormat::Nanos, true));
            }
        }
        // A 404 is a tombstone for older requests, even though no quota remains.
        self.quota_fetch_started_at = Some(
            outcome
                .started_at
                .to_rfc3339_opts(SecondsFormat::Nanos, true),
        );
        self.quota_status.is_some()
    }

    pub fn display_quota(&self, fresh: bool) -> Option<Vec<QuotaProtectedNode>> {
        Some(project_quota_for_display(
            self.quota_status.as_ref()?,
            fresh,
            Utc::now(),
        ))
    }

    pub fn display_quota_status(&self, fresh: bool) -> Option<ProjectedQuota> {
        Some(project_quota_status_for_display(
            self.quota_status.as_ref()?,
            fresh,
            Utc::now(),
        ))
    }

    pub fn display_usage(&self, fresh: bool) -> Option<ProjectedUsage> {
        Some(project_usage_for_display(
            self.usage.as_ref()?,
            fresh,
            Utc::now(),
        ))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectedQuota {
    pub nodes: Vec<QuotaProtectedNode>,
    pub shared_usage: Vec<NodeSharedUsage>,
}

pub struct ProjectedUsage {
    pub usage: Usage,
    pub quota_stale: bool,
    pub cycle_stale: bool,
}

/// Calendar date in the server's billing timezone.
pub fn usage_today(usage: &Usage, now: DateTime<Utc>) -> Option<NaiveDate> {
    Some(
        now.with_timezone(&usage.timezone.parse::<Tz>().ok()?)
            .date_naive(),
    )
}

fn node_notice_current(
    n: &QuotaProtectedNode,
    today: Option<NaiveDate>,
    now: DateTime<Utc>,
) -> bool {
    if let Some(ts) = n.reset_at_unix {
        return now.timestamp() < ts;
    }
    n.resume_date
        .as_deref()
        .and_then(|date| date.parse::<NaiveDate>().ok())
        .zip(today)
        .is_some_and(|(reset, today)| reset > today)
}

fn shared_usage_current(u: &NodeSharedUsage, today: Option<NaiveDate>, now: DateTime<Utc>) -> bool {
    if u.limit_bytes == 0 {
        return false;
    }
    if let Some(ts) = u.reset_at_unix {
        return now.timestamp() < ts;
    }
    match u.reset_date.as_deref() {
        Some(date) => date
            .parse::<NaiveDate>()
            .ok()
            .zip(today)
            .is_some_and(|(reset, today)| reset > today),
        None => true,
    }
}

pub fn project_quota_status_for_display(
    quota: &QuotaStatus,
    fresh: bool,
    now: DateTime<Utc>,
) -> ProjectedQuota {
    let mut nodes = quota.nodes.clone();
    let mut shared_usage: Vec<NodeSharedUsage> = quota
        .shared_usage
        .iter()
        .filter(|u| u.limit_bytes > 0)
        .cloned()
        .collect();
    if !fresh {
        let today = quota
            .timezone
            .parse::<Tz>()
            .ok()
            .map(|tz| now.with_timezone(&tz).date_naive());
        nodes.retain(|n| node_notice_current(n, today, now));
        shared_usage.retain(|u| shared_usage_current(u, today, now));
    }
    ProjectedQuota {
        nodes,
        shared_usage,
    }
}

pub fn project_quota_for_display(
    quota: &QuotaStatus,
    fresh: bool,
    now: DateTime<Utc>,
) -> Vec<QuotaProtectedNode> {
    project_quota_status_for_display(quota, fresh, now).nodes
}

/// Never mutate the cache or use the client's local calendar to age a server decision.
pub fn project_usage_for_display(usage: &Usage, fresh: bool, now: DateTime<Utc>) -> ProjectedUsage {
    let mut usage = usage.clone();
    if fresh {
        return ProjectedUsage {
            usage,
            quota_stale: false,
            cycle_stale: false,
        };
    }
    let today = usage_today(&usage, now);
    let current =
        |date: &str| today.is_some_and(|d| date.parse::<NaiveDate>().is_ok_and(|reset| reset > d));
    usage
        .quota_protected_nodes
        .retain(|n| node_notice_current(n, today, now));
    let quota_stale = usage
        .account_quota
        .as_ref()
        .is_some_and(|q| !current(&q.resume_date));
    let cycle_stale = !today.is_some_and(|d| {
        usage
            .cycle_end
            .parse::<NaiveDate>()
            .is_ok_and(|end| end >= d)
    });
    ProjectedUsage {
        usage,
        quota_stale,
        cycle_stale,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Usage {
        serde_json::from_value(json!({
            "version":1,"cycle_start":"2026-01-01","cycle_end":"2026-01-31","timezone":"UTC",
            "upload_bytes":1,"download_bytes":2,"total_bytes":3,"updated_at":"2026-01-02T00:00:00Z",
            "account_quota":{"node_id":"main","limit_bytes":2,"billed_bytes":3,"resume_date":"2026-02-01"},
            "quota_protected_nodes":[{"node_id":"main","decision":"suspended","enforcement":"verified","observation":"degraded","resume_date":"2026-02-01"}]
        })).unwrap()
    }

    fn response(ns: u32, result: Result<Option<Usage>, String>) -> UsageOutcome {
        let started_at = DateTime::from_timestamp(1769900000, ns).unwrap();
        UsageOutcome {
            link_id: "a".into(),
            started_at,
            result: result.map(|u| match u {
                None => UsageFetchResult::Disabled,
                Some(u) => UsageFetchResult::Available(
                    Box::new(u),
                    started_at + chrono::Duration::seconds(2),
                ),
            }),
        }
    }

    #[test]
    fn commits_follow_request_order_even_when_accounting_time_regresses_or_usage_is_disabled() {
        let mut state = ClientState::default();
        state.select_link("a".into());
        assert!(state.apply_usage_commit(response(2, Ok(Some(sample())))));
        assert_ne!(
            state.usage_fetched_at.as_ref().unwrap(),
            &sample().updated_at
        );
        let mut newer = sample();
        newer.updated_at = "2026-01-03T00:00:00Z".into();
        assert!(!state.apply_usage_commit(response(1, Ok(Some(newer)))));
        let mut older = sample();
        older.updated_at = "2026-01-02T01:00:00+08:00".into();
        assert!(state.apply_usage_commit(response(3, Ok(Some(older.clone())))));
        assert_eq!(state.usage, Some(older));
        let saved = state.clone();
        assert!(!state.apply_usage_commit(response(2, Ok(Some(sample())))));
        assert!(!state.apply_usage_commit(response(4, Err("503".into()))));
        assert_eq!(state, saved);
        assert!(!state.apply_usage_commit(response(6, Ok(None))));
        assert!(!state.apply_usage_commit(response(5, Ok(Some(sample())))));
        assert!(
            state.usage.is_none()
                && state.usage_fetched_at.is_none()
                && state.usage_fetch_started_at.is_some()
        );
        assert!(state.apply_usage_commit(response(7, Ok(Some(sample())))));
        state.select_link("b".into());
        assert!(!state.apply_usage_commit(response(8, Ok(Some(sample())))));
        assert!(
            state.usage.is_none()
                && state.usage_fetched_at.is_none()
                && state.usage_fetch_started_at.is_none()
        );
    }

    #[test]
    fn quota_cache_is_independent_and_tombstones_late_responses() {
        let mut state = ClientState::default();
        state.select_link("a".into());
        assert!(state.apply_usage_commit(response(1, Ok(Some(sample())))));
        let result = |ns, supported| {
            let started_at = DateTime::from_timestamp(1769900000, ns).unwrap();
            QuotaOutcome {
                link_id: "a".into(),
                started_at,
                result: Ok(if supported {
                    QuotaFetchResult::Available(
                        Box::new(QuotaStatus {
                            version: 1,
                            observed_at: started_at.to_rfc3339(),
                            timezone: "UTC".into(),
                            nodes: vec![],
                            shared_usage: vec![],
                        }),
                        started_at,
                    )
                } else {
                    QuotaFetchResult::Unsupported
                }),
            }
        };
        assert!(state.apply_quota_commit(result(2, true)));
        assert_eq!(state.display_quota(false), Some(vec![]));
        assert!(!state.apply_quota_commit(result(1, false)));
        assert!(state.quota_status.is_some());
        assert!(!state.apply_quota_commit(result(4, false)));
        assert!(!state.apply_quota_commit(result(3, true)));
        assert!(state.quota_status.is_none() && state.quota_fetched_at.is_none());
        assert!(state.quota_fetch_started_at.is_some());
        assert_eq!(state.usage, Some(sample()));
        assert!(state.apply_quota_commit(result(5, true)));
        state.select_link("b".into());
        assert!(!state.apply_quota_commit(result(6, true)));
        assert!(
            state.quota_status.is_none()
                && state.quota_fetched_at.is_none()
                && state.quota_fetch_started_at.is_none()
        );
    }

    #[test]
    fn precise_provider_reset_overrides_calendar_midnight_in_both_caches() {
        let mut usage = sample();
        let reset = timestamp("2026-02-01T10:00:00Z").unwrap();
        for precise in [true, false] {
            usage.quota_protected_nodes[0].reset_at_unix = precise.then_some(reset.timestamp());
            let status = QuotaStatus {
                version: 1,
                observed_at: usage.updated_at.clone(),
                timezone: usage.timezone.clone(),
                nodes: usage.quota_protected_nodes.clone(),
                shared_usage: vec![NodeSharedUsage {
                    node_id: "main".into(),
                    used_bytes: 500,
                    limit_bytes: 1000,
                    reset_date: Some("2026-02-01".into()),
                    reset_at_unix: precise.then_some(reset.timestamp()),
                    stale: false,
                }],
            };
            for seconds in [-1, 0, 1] {
                let now = reset + chrono::Duration::seconds(seconds);
                let projected = project_quota_status_for_display(&status, false, now);
                let nodes = project_quota_for_display(&status, false, now);
                assert_eq!(nodes.len(), usize::from(precise && seconds < 0));
                assert_eq!(
                    projected.shared_usage.len(),
                    usize::from(precise && seconds < 0)
                );
                assert_eq!(
                    nodes,
                    project_usage_for_display(&usage, false, now)
                        .usage
                        .quota_protected_nodes
                );
                assert_eq!(project_quota_for_display(&status, true, now), status.nodes);
                assert_eq!(
                    project_quota_status_for_display(&status, true, now).shared_usage,
                    status.shared_usage
                );
            }
        }
        // Invalid timezone still honors an explicit positive reset_at_unix, while <= 0 expires.
        let mut status = QuotaStatus {
            version: 1,
            observed_at: usage.updated_at.clone(),
            timezone: "bad".into(),
            nodes: usage.quota_protected_nodes.clone(),
            shared_usage: vec![NodeSharedUsage {
                node_id: "main".into(),
                used_bytes: 500,
                limit_bytes: 1000,
                reset_date: Some("2026-02-01".into()),
                reset_at_unix: Some(reset.timestamp()),
                stale: false,
            }],
        };
        status.nodes[0].reset_at_unix = Some(reset.timestamp());
        assert_eq!(
            project_quota_for_display(&status, false, reset - chrono::Duration::seconds(1)).len(),
            1
        );
        assert_eq!(
            project_quota_status_for_display(&status, false, reset - chrono::Duration::seconds(1))
                .shared_usage
                .len(),
            1
        );
        for non_positive in [0, -1] {
            status.nodes[0].reset_at_unix = Some(non_positive);
            status.shared_usage[0].reset_at_unix = Some(non_positive);
            assert!(project_quota_for_display(&status, false, reset).is_empty());
            assert!(
                project_quota_status_for_display(&status, false, reset)
                    .shared_usage
                    .is_empty()
            );
        }
    }

    #[test]
    fn cached_claims_expire_at_server_midnight_or_when_unverifiable() {
        let mut u = sample();
        let shanghai = timestamp("2026-01-31T16:00:00Z").unwrap();
        let utc = timestamp("2026-02-01T00:00:00Z").unwrap();
        for (zone, now, stale) in [
            ("Asia/Shanghai", shanghai, true),
            ("UTC", shanghai, false),
            ("UTC", utc, true),
            ("America/Los_Angeles", utc, false),
            ("bad", shanghai, true),
        ] {
            u.timezone = zone.into();
            let projected = project_usage_for_display(&u, false, now);
            assert_eq!(projected.quota_stale, stale);
            assert_eq!(projected.cycle_stale, stale);
            assert_eq!(projected.usage.quota_protected_nodes.is_empty(), stale);
            let fresh_projected = project_usage_for_display(&u, true, now);
            assert_eq!(fresh_projected.usage, u);
            assert!(!fresh_projected.quota_stale);
            assert!(!fresh_projected.cycle_stale);
        }
        u.timezone = "UTC".into();
        u.cycle_end = "not-a-date".into();
        assert!(
            project_usage_for_display(&u, false, timestamp("2026-01-01T00:00:00Z").unwrap())
                .cycle_stale
        );
        assert!(
            !project_usage_for_display(&u, true, timestamp("2026-01-01T00:00:00Z").unwrap())
                .cycle_stale
        );
        u.cycle_end = "2026-01-31".into();
        for reset in [None, Some("bad".into())] {
            u.quota_protected_nodes[0].resume_date = reset;
            assert!(
                project_usage_for_display(&u, false, timestamp("2026-01-01T00:00:00Z").unwrap())
                    .usage
                    .quota_protected_nodes
                    .is_empty()
            );
        }
    }
}
