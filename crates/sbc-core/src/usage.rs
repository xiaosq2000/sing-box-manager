//! Link-scoped usage cache. Server accounting time and client request time are independent.
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use chrono_tz::Tz;
use sbm_model::Usage;

use crate::portal::{UsageFetchResult, UsageOutcome};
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

    pub fn display_usage(&self, fresh: bool) -> Option<ProjectedUsage> {
        Some(project_usage_for_display(
            self.usage.as_ref()?,
            fresh,
            Utc::now(),
        ))
    }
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
        .retain(|n| n.resume_date.as_deref().is_some_and(current));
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
