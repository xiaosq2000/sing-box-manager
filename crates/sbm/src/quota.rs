//! Pure, cycle-scoped policy calculations. No persistence or enforcement.

use std::collections::BTreeMap;
use std::str::FromStr;

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use crate::config::parse_byte_size;
use crate::time::{BillingCycle, resume_date_after};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycleIdentity {
    pub node_id: String,
    pub timezone: String,
    pub billing_day: u32,
    pub cycle_start: NaiveDate,
    pub cycle_end: NaiveDate,
}

impl CycleIdentity {
    pub fn new(node_id: &str, timezone: &str, billing_day: u32, cycle: &BillingCycle) -> Self {
        Self {
            node_id: node_id.into(),
            timezone: timezone.into(),
            billing_day,
            cycle_start: cycle.start,
            cycle_end: cycle.end,
        }
    }
}

/// YAML canonical form: integer bytes or a percentage string (never a float).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ReserveValue", into = "ReserveValue")]
pub struct PrivilegeReserve(ReserveAmount);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReserveAmount {
    Bytes(u64),
    BasisPoints(u16),
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum ReserveValue {
    Bytes(u64),
    Text(String),
}

impl TryFrom<ReserveValue> for PrivilegeReserve {
    type Error = String;
    fn try_from(value: ReserveValue) -> Result<Self, String> {
        match value {
            ReserveValue::Bytes(bytes) => Self::bytes(bytes),
            ReserveValue::Text(text) => text.parse(),
        }
    }
}

impl From<PrivilegeReserve> for ReserveValue {
    fn from(value: PrivilegeReserve) -> Self {
        match value.0 {
            ReserveAmount::Bytes(bytes) => Self::Bytes(bytes),
            ReserveAmount::BasisPoints(bp) => Self::Text(format!("{}.{:02}%", bp / 100, bp % 100)),
        }
    }
}

/// Fractional sizes need an explicit multi-byte unit, never implicit rounding to bytes.
pub fn parse_quota_bytes(text: &str) -> Result<u64, String> {
    let unit = text
        .trim()
        .trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '_'))
        .trim();
    if text.contains('.') && (unit.is_empty() || unit.eq_ignore_ascii_case("b")) {
        return Err("fractional size requires a multi-byte unit".into());
    }
    let bytes = parse_byte_size(text)?;
    // Decimal sizes use f64, where u64::MAX rounds up to 2^64.
    if bytes == u64::MAX && text.contains('.') {
        return Err("decimal size exceeds the representable byte range".into());
    }
    Ok(bytes)
}

impl FromStr for PrivilegeReserve {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let Some(percent) = text.trim().strip_suffix('%') else {
            return Self::bytes(parse_quota_bytes(text)?);
        };
        let (whole, fraction) = percent.split_once('.').unwrap_or((percent, "0"));
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if !digits(whole) || !digits(fraction) || fraction.len() > 2 {
            return Err("expected a percentage with at most two decimal places".into());
        }
        let invalid = || "reserve percentage must be strictly between 0 and 100".to_owned();
        let integer = whole.parse::<u16>().map_err(|_| invalid())?;
        if integer >= 100 {
            return Err(invalid());
        }
        let decimal = fraction.parse::<u16>().map_err(|_| invalid())?;
        let bp = integer * 100 + decimal * if fraction.len() == 1 { 10 } else { 1 };
        if bp == 0 {
            return Err(invalid());
        }
        Ok(Self(ReserveAmount::BasisPoints(bp)))
    }
}

impl PrivilegeReserve {
    fn bytes(bytes: u64) -> Result<Self, String> {
        if bytes == 0 {
            return Err("reserve must be positive".into());
        }
        Ok(Self(ReserveAmount::Bytes(bytes)))
    }

    /// Round percentages down to whole bytes; reject empty or plan-consuming reserves.
    pub fn resolve_bytes(self, plan_total: u64) -> Result<u64, String> {
        let bytes = match self.0 {
            ReserveAmount::Bytes(bytes) => bytes,
            ReserveAmount::BasisPoints(bp) => {
                (u128::from(plan_total) * u128::from(bp) / 10_000) as u64
            }
        };
        if bytes == 0 || bytes >= plan_total {
            return Err(
                "reserve must resolve to at least one byte and less than the plan total".into(),
            );
        }
        Ok(bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonthlyQuota(u64);

impl MonthlyQuota {
    pub fn new(bytes: u64) -> Result<Self, String> {
        if !(1..=i64::MAX as u64).contains(&bytes) {
            return Err(format!(
                "monthly quota must be between 1 and {} bytes",
                i64::MAX
            ));
        }
        Ok(Self(bytes))
    }

    pub fn bytes(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedPlanReserve {
    plan_total_bytes: u64,
    reserve_bytes: u64,
}

impl ResolvedPlanReserve {
    pub fn new(plan_total_bytes: u64, reserve: PrivilegeReserve) -> Result<Self, String> {
        Ok(Self {
            plan_total_bytes,
            reserve_bytes: reserve.resolve_bytes(plan_total_bytes)?,
        })
    }

    pub fn plan_total_bytes(self) -> u64 {
        self.plan_total_bytes
    }

    pub fn reserve_bytes(self) -> u64 {
        self.reserve_bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideMode {
    Protect,
    Allow,
}

#[derive(Debug, Clone)]
pub struct AccountPolicyInput {
    pub account_id: i64,
    pub privileged: bool,
    pub monthly_quota: Option<MonthlyQuota>,
}

#[derive(Debug, Clone)]
pub struct BilledUsage {
    pub cycle: CycleIdentity,
    pub node_billed_bytes: u64,
    pub account_billed_bytes: BTreeMap<i64, u64>,
}

#[derive(Debug, Clone)]
pub enum UsageObservation {
    Uninitialized,
    Healthy(BilledUsage),
    Degraded { last_known: Option<BilledUsage> },
}

#[derive(Debug, Clone)]
pub struct PolicyInput {
    pub cycle: CycleIdentity,
    /// None disables automatic protection.
    pub plan_and_reserve: Option<ResolvedPlanReserve>,
    pub node_override: Option<(CycleIdentity, OverrideMode)>,
    pub accounts: Vec<AccountPolicyInput>,
    pub observation: UsageObservation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountAccessDecision {
    pub node_blocked: bool,
    pub personal_blocked: bool,
    pub resume_date: Option<NaiveDate>,
}

impl AccountAccessDecision {
    pub fn is_suspended(&self) -> bool {
        self.node_blocked || self.personal_blocked
    }
}

/// Default freshness budget within an active provider cycle (3 × 15m poll).
pub const PROVIDER_FRESHNESS_SECS: i64 = 45 * 60;
/// Maximum positive clock skew of a provider observation.
pub const PROVIDER_MAX_FUTURE_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderObservation {
    pub node_id: String,
    pub used_bytes: u64,
    pub plan_total_bytes: u64,
    pub next_reset_unix: i64,
    pub provider_suspended: Option<bool>,
    pub observed_at_unix: i64,
    pub observation_generation: i64,
}

impl ProviderObservation {
    /// Whether this observation is stale relative to `now_unix` under `freshness_secs`,
    /// preserving the fixed `PROVIDER_MAX_FUTURE_SKEW_SECS` future-clock guard.
    pub fn is_stale_at(&self, now_unix: i64, freshness_secs: i64) -> bool {
        now_unix.saturating_sub(self.observed_at_unix) > freshness_secs
            || self.observed_at_unix > now_unix.saturating_add(PROVIDER_MAX_FUTURE_SKEW_SECS)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeEnforcementReceipt {
    pub node_id: String,
    pub applied_generation: i64,
    pub roster_digest: String,
    pub verification_level: String,
    pub verified_at_unix: i64,
}

#[derive(Debug, Clone)]
pub enum NodeProtectionSourceInput {
    Disabled,
    LocalMeter {
        cycle: CycleIdentity,
        plan_and_reserve: Option<ResolvedPlanReserve>,
        observation: UsageObservation,
    },
    Provider {
        reserve: Option<PrivilegeReserve>,
        observation: Option<ProviderObservation>,
        timezone: String,
        now_unix: i64,
        freshness_secs: i64,
    },
}

#[derive(Debug, Clone)]
pub struct PersonalQuotaInput {
    pub cycle: CycleIdentity,
    pub observation: UsageObservation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveNodeOverride {
    pub mode: OverrideMode,
    pub cycle: CycleIdentity,
    pub expires_at_unix: Option<i64>,
}

impl ActiveNodeOverride {
    pub fn is_active(&self, local_cycle: Option<&CycleIdentity>, now_unix: i64) -> bool {
        match self.expires_at_unix {
            Some(exp) => now_unix < exp,
            None => local_cycle == Some(&self.cycle),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodePolicyInput {
    pub protection: NodeProtectionSourceInput,
    pub node_override: Option<ActiveNodeOverride>,
    pub personal: Option<PersonalQuotaInput>,
    pub accounts: Vec<AccountPolicyInput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    pub degraded: bool,
    pub node_degraded: bool,
    pub personal_degraded: bool,
    pub provider_measured: bool,
    pub automatic_protection: bool,
    pub node_protected: bool,
    pub active_override: Option<OverrideMode>,
    pub node_reset_unix: Option<i64>,
    pub node_resume_date: Option<NaiveDate>,
    pub accounts: BTreeMap<i64, AccountAccessDecision>,
}

fn local_usage<'a>(
    cycle: &CycleIdentity,
    observation: &'a UsageObservation,
) -> (Option<&'a BilledUsage>, bool) {
    let (usage, degraded) = match observation {
        UsageObservation::Uninitialized => (None, false),
        UsageObservation::Healthy(current) => (Some(current), current.cycle != *cycle),
        UsageObservation::Degraded { last_known } => (last_known.as_ref(), true),
    };
    (usage.filter(|u| u.cycle == *cycle), degraded)
}

fn at_reserve(plan: ResolvedPlanReserve, billed: u64) -> bool {
    plan.plan_total_bytes().saturating_sub(billed) <= plan.reserve_bytes()
}

fn reset_date(timestamp: i64, timezone: &str) -> Option<NaiveDate> {
    crate::time::local_date(chrono::DateTime::from_timestamp(timestamp, 0)?, timezone).ok()
}

#[derive(Default)]
struct NodeState {
    automatic: bool,
    degraded: bool,
    provider_measured: bool,
    reset_unix: Option<i64>,
    resume_date: Option<NaiveDate>,
}

pub(crate) fn provider_observation_protects(
    obs: &ProviderObservation,
    reserve: Option<PrivilegeReserve>,
    now_unix: i64,
) -> bool {
    if now_unix >= obs.next_reset_unix {
        return false;
    }
    reserve
        .and_then(|r| ResolvedPlanReserve::new(obs.plan_total_bytes, r).ok())
        .is_some_and(|plan| at_reserve(plan, obs.used_bytes))
}

/// Compute `(used_bytes, limit_bytes)` for one node's shared allowance (Scheme A).
///
/// Ordinary accounts see `plan_total - privileged_reserve` clamped to that cap so
/// 100% aligns with protection without revealing privileged reserve usage.
pub fn resolve_shared_allowance(
    node_used_bytes: u64,
    plan_total_bytes: u64,
    reserve: Option<PrivilegeReserve>,
    privileged: bool,
) -> Option<(u64, u64)> {
    if plan_total_bytes == 0 {
        return None;
    }
    if privileged {
        return Some((node_used_bytes, plan_total_bytes));
    }
    let limit = match reserve {
        Some(r) => plan_total_bytes
            .checked_sub(r.resolve_bytes(plan_total_bytes).ok()?)
            .filter(|&v| v > 0)?,
        None => plan_total_bytes,
    };
    Some((node_used_bytes.min(limit), limit))
}

/// Project shared bandwidth allowance from an active-cycle provider observation.
pub fn project_provider_shared_usage(
    obs: &ProviderObservation,
    reserve: Option<PrivilegeReserve>,
    privileged: bool,
    timezone: &str,
    now_unix: i64,
    freshness_secs: i64,
) -> Option<sbm_model::NodeSharedUsage> {
    if now_unix >= obs.next_reset_unix {
        return None;
    }
    let (used_bytes, limit_bytes) =
        resolve_shared_allowance(obs.used_bytes, obs.plan_total_bytes, reserve, privileged)?;
    let stale = obs.is_stale_at(now_unix, freshness_secs);
    Some(sbm_model::NodeSharedUsage {
        node_id: obs.node_id.clone(),
        used_bytes,
        limit_bytes,
        reset_date: reset_date(obs.next_reset_unix, timezone).map(|d| d.to_string()),
        reset_at_unix: Some(obs.next_reset_unix),
        stale,
    })
}

fn provider_state(
    obs: &ProviderObservation,
    reserve: Option<PrivilegeReserve>,
    timezone: &str,
    now: i64,
    freshness_secs: i64,
) -> NodeState {
    if now >= obs.next_reset_unix {
        return NodeState {
            degraded: true,
            ..Default::default()
        };
    }
    let mut state = NodeState {
        automatic: false,
        degraded: obs.is_stale_at(now, freshness_secs),
        provider_measured: true,
        reset_unix: Some(obs.next_reset_unix),
        resume_date: reset_date(obs.next_reset_unix, timezone),
    };
    // Provider bytes are already billed. Vendor suspension is not a quota decision.
    if let Some(reserve) = reserve {
        match ResolvedPlanReserve::new(obs.plan_total_bytes, reserve) {
            Ok(plan) => state.automatic = at_reserve(plan, obs.used_bytes),
            Err(_) => state.degraded = true,
        }
    }
    state
}

pub fn evaluate_node_policy(input: &NodePolicyInput) -> PolicyEvaluation {
    let mut state = NodeState::default();
    let active = input.node_override.as_ref();
    let active = match &input.protection {
        NodeProtectionSourceInput::Disabled => None,
        NodeProtectionSourceInput::LocalMeter {
            cycle,
            plan_and_reserve,
            observation,
        } => {
            let (usage, degraded) = local_usage(cycle, observation);
            state.degraded = degraded;
            state.automatic = plan_and_reserve
                .is_some_and(|plan| at_reserve(plan, usage.map_or(0, |u| u.node_billed_bytes)));
            state.resume_date = Some(resume_date_after(cycle.cycle_end));
            // A provider override must not carry over to a local-meter configuration.
            active.filter(|o| o.expires_at_unix.is_none() && o.is_active(Some(cycle), 0))
        }
        NodeProtectionSourceInput::Provider {
            reserve,
            observation,
            timezone,
            now_unix,
            freshness_secs,
        } => {
            if let Some(obs) = observation {
                state = provider_state(obs, *reserve, timezone, *now_unix, *freshness_secs);
            }
            let active = active.filter(|o| o.is_active(None, *now_unix));
            if let Some(o) = active
                && o.mode == OverrideMode::Protect
                && let Some(exp) = o.expires_at_unix
            {
                let effective_reset = if state.automatic {
                    state.reset_unix.max(Some(exp))
                } else {
                    Some(exp)
                };
                state.reset_unix = effective_reset;
                if let Some(override_date) = effective_reset.and_then(|ts| reset_date(ts, timezone))
                {
                    state.resume_date = Some(override_date);
                }
            }
            active
        }
    };
    let active_override = active.map(|o| o.mode);
    let node_protected =
        active_override.map_or(state.automatic, |mode| mode == OverrideMode::Protect);
    let (usage, personal_degraded) = input
        .personal
        .as_ref()
        .map_or((None, false), |p| local_usage(&p.cycle, &p.observation));
    let accounts = input
        .accounts
        .iter()
        .map(|account| {
            let billed = usage
                .and_then(|u| u.account_billed_bytes.get(&account.account_id))
                .copied()
                .unwrap_or(0);
            let node_blocked = node_protected && !account.privileged;
            let personal_blocked = account
                .monthly_quota
                .is_some_and(|cap| billed >= cap.bytes());
            let personal_resume = input
                .personal
                .as_ref()
                .filter(|_| personal_blocked)
                .map(|p| resume_date_after(p.cycle.cycle_end));
            let node_resume = node_blocked.then_some(state.resume_date).flatten();
            (
                account.account_id,
                AccountAccessDecision {
                    node_blocked,
                    personal_blocked,
                    resume_date: node_resume.max(personal_resume),
                },
            )
        })
        .collect();
    PolicyEvaluation {
        degraded: state.degraded || personal_degraded,
        node_degraded: state.degraded,
        personal_degraded,
        provider_measured: state.provider_measured,
        automatic_protection: state.automatic,
        node_protected,
        active_override,
        node_reset_unix: state.reset_unix,
        node_resume_date: state.resume_date,
        accounts,
    }
}

pub fn evaluate_access_policy(input: &PolicyInput) -> PolicyEvaluation {
    evaluate_node_policy(&NodePolicyInput {
        protection: NodeProtectionSourceInput::LocalMeter {
            cycle: input.cycle.clone(),
            plan_and_reserve: input.plan_and_reserve,
            observation: input.observation.clone(),
        },
        node_override: input
            .node_override
            .as_ref()
            .map(|(cycle, mode)| ActiveNodeOverride {
                cycle: cycle.clone(),
                mode: *mode,
                expires_at_unix: None,
            }),
        personal: Some(PersonalQuotaInput {
            cycle: input.cycle.clone(),
            observation: input.observation.clone(),
        }),
        accounts: input.accounts.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::billed_bytes_for_raw;
    use crate::time::billing_cycle_for_month;

    #[test]
    fn reserve_fixed_point_rounds_down_and_round_trips() {
        for (text, expected) in [
            ("1.5KiB", 1536),
            ("12.5%", 1250),
            ("12.55%", 1255),
            ("0.01%", 1),
            ("99.99%", 9999),
            ("1.5KiB", 1536),
            ("123", 123),
        ] {
            let reserve = serde_yaml_ng::from_str::<PrivilegeReserve>(text).unwrap();
            assert_eq!(reserve.resolve_bytes(10_000).unwrap(), expected);
            let yaml = serde_yaml_ng::to_string(&reserve).unwrap();
            assert_eq!(
                serde_yaml_ng::from_str::<PrivilegeReserve>(&yaml).unwrap(),
                reserve
            );
        }
        let half = "50%".parse::<PrivilegeReserve>().unwrap();
        assert_eq!(half.resolve_bytes(u64::MAX).unwrap(), u64::MAX / 2);
        assert!(half.resolve_bytes(1).is_err());
        for total in [0, 1, 2] {
            assert!(
                "2B".parse::<PrivilegeReserve>()
                    .unwrap()
                    .resolve_bytes(total)
                    .is_err()
            );
        }
        for text in [
            "0",
            "0B",
            "0%",
            "0.00%",
            "100%",
            "100.01%",
            "1.000%",
            "-1%",
            "+1%",
            ".5%",
            "2.%",
            "1e1%",
            "1..2%",
            "65536%",
            "18446744073709551616B",
            "18446744073709551616.0B",
            "18446744073709551615TiB",
        ] {
            assert!(text.parse::<PrivilegeReserve>().is_err(), "{text}");
        }
    }

    #[test]
    fn monthly_quota_fits_positive_sqlite_integer() {
        let max = i64::MAX as u64;
        assert!(MonthlyQuota::new(0).is_err());
        assert!(MonthlyQuota::new(max + 1).is_err());
        for bytes in [1, max] {
            assert_eq!(MonthlyQuota::new(bytes).unwrap().bytes(), bytes);
        }
    }

    #[test]
    fn resolved_reserve_must_leave_room_in_plan() {
        for (total, reserve) in [(0, "1B"), (2, "2B"), (1, "2B"), (1, "50%")] {
            assert!(ResolvedPlanReserve::new(total, reserve.parse().unwrap()).is_err());
        }
    }

    #[test]
    fn reserve_yaml_rejects_invalid_numbers_and_internal_spaces() {
        for yaml in [
            "12.5",
            "-5",
            r#""12.5 %""#,
            "'12.5'",
            "'0.5'",
            "'12.5B'",
            "'12.5b'",
            "'12.5 B'",
        ] {
            assert!(
                serde_yaml_ng::from_str::<PrivilegeReserve>(yaml).is_err(),
                "{yaml}"
            );
        }
        let reserve = serde_yaml_ng::from_str::<PrivilegeReserve>(r#"" 12.5% ""#).unwrap();
        assert_eq!(reserve.resolve_bytes(1000).unwrap(), 125);
    }

    fn fixture() -> PolicyInput {
        let cycle = CycleIdentity::new(
            "main",
            "UTC",
            31,
            &billing_cycle_for_month("2028-01", 31).unwrap(),
        );
        PolicyInput {
            observation: UsageObservation::Healthy(BilledUsage {
                cycle: cycle.clone(),
                node_billed_bytes: 90,
                account_billed_bytes: BTreeMap::from([(1, 20), (2, 20)]),
            }),
            cycle,
            plan_and_reserve: Some(ResolvedPlanReserve::new(100, "10B".parse().unwrap()).unwrap()),
            node_override: None,
            accounts: vec![
                AccountPolicyInput {
                    account_id: 1,
                    privileged: false,
                    monthly_quota: Some(MonthlyQuota::new(20).unwrap()),
                },
                AccountPolicyInput {
                    account_id: 2,
                    privileged: true,
                    monthly_quota: Some(MonthlyQuota::new(20).unwrap()),
                },
            ],
        }
    }

    fn jan19() -> i64 {
        "2028-01-19T00:00:00Z"
            .parse::<chrono::DateTime<chrono::Utc>>()
            .unwrap()
            .timestamp()
    }

    fn provider_observation() -> ProviderObservation {
        ProviderObservation {
            node_id: "main".into(),
            used_bytes: 900_000,
            plan_total_bytes: 1_000_000,
            next_reset_unix: jan19(),
            provider_suspended: Some(true),
            observed_at_unix: jan19() - 3600,
            observation_generation: 1,
        }
    }

    fn provider_input(observation: Option<ProviderObservation>, now_unix: i64) -> NodePolicyInput {
        NodePolicyInput {
            protection: NodeProtectionSourceInput::Provider {
                reserve: Some("100000B".parse().unwrap()),
                observation,
                timezone: "UTC".into(),
                now_unix,
                freshness_secs: PROVIDER_FRESHNESS_SECS,
            },
            node_override: None,
            personal: None,
            accounts: fixture().accounts,
        }
    }

    #[test]
    fn provider_uses_billed_bytes_not_vendor_suspension_or_rounded_percentages() {
        let mut obs = provider_observation();
        let now = obs.observed_at_unix;
        let evaluate = |o| evaluate_node_policy(&provider_input(Some(o), now));
        let d = evaluate(obs.clone());
        assert!(d.automatic_protection && d.accounts[&1].node_blocked);
        assert!(!d.accounts[&2].is_suspended() && !d.degraded);
        assert_eq!(d.node_reset_unix, Some(jan19()));
        obs.used_bytes -= 1;
        assert!(!evaluate(obs.clone()).node_protected);
        obs.plan_total_bytes = 100_000;
        let shrunk = evaluate(obs);
        assert!(shrunk.node_degraded && !shrunk.node_protected);
    }

    #[test]
    fn provider_retains_stale_measurement_only_until_reset() {
        let obs = provider_observation();
        let now = obs.observed_at_unix;
        for (offset, stale) in [(-301, true), (-300, false), (2700, false), (2701, true)] {
            let d = evaluate_node_policy(&provider_input(Some(obs.clone()), now + offset));
            assert_eq!(d.node_degraded, stale);
            assert!(d.node_protected);
        }
        let expired = evaluate_node_policy(&provider_input(Some(obs), jan19()));
        assert!(expired.node_degraded && !expired.node_protected);
        assert_eq!(
            (expired.node_reset_unix, expired.node_resume_date),
            (None, None)
        );
    }

    #[test]
    fn provider_override_protect_keeps_reset_unix_in_lockstep_with_resume_date() {
        let now = jan19() - 10 * 86400;
        let earlier = jan19() - 5 * 86400; // 2028-01-14T18:00:00Z
        let later = jan19() + 17 * 86400; // 2028-02-05T18:00:00Z
        let mut healthy = provider_observation();
        healthy.observed_at_unix = now;
        healthy.used_bytes = 0; // !automatic
        let mut auto_obs = healthy.clone();
        auto_obs.used_bytes = 900_000; // automatic

        let eval = |obs, exp| {
            let mut input = provider_input(obs, now);
            input.node_override = Some(ActiveNodeOverride {
                mode: OverrideMode::Protect,
                cycle: fixture().cycle,
                expires_at_unix: Some(exp),
            });
            evaluate_node_policy(&input)
        };

        // Manual Protect outlasting provider reset (!automatic and automatic).
        for obs in [healthy.clone(), auto_obs.clone()] {
            let d = eval(Some(obs), later);
            assert!(d.provider_measured && d.node_protected);
            assert_eq!(d.node_reset_unix, Some(later));
            assert_eq!(d.node_resume_date.unwrap().to_string(), "2028-02-05");
        }
        // Manual Protect expiring earlier than provider reset: !automatic honors override,
        // while automatic keeps max(provider_reset, override_expiry).
        let d_manual = eval(Some(healthy), earlier);
        assert!(d_manual.provider_measured && d_manual.node_protected);
        assert_eq!(d_manual.node_reset_unix, Some(earlier));
        assert_eq!(d_manual.node_resume_date.unwrap().to_string(), "2028-01-14");
        let d_auto = eval(Some(auto_obs), earlier);
        assert!(d_auto.provider_measured && d_auto.node_protected);
        assert_eq!(d_auto.node_reset_unix, Some(jan19()));
        assert_eq!(d_auto.node_resume_date.unwrap().to_string(), "2028-01-19");

        // Manual Protect without an active provider observation (None or expired).
        let mut expired = provider_observation();
        expired.next_reset_unix = now - 1;
        for obs in [None, Some(expired)] {
            let d = eval(obs, later);
            assert!(!d.provider_measured && d.node_protected);
            assert_eq!(d.node_reset_unix, Some(later));
            assert_eq!(d.node_resume_date.unwrap().to_string(), "2028-02-05");
        }
    }

    #[test]
    fn provider_override_has_fixed_expiry_despite_reset_jitter() {
        for mode in [OverrideMode::Protect, OverrideMode::Allow] {
            for jitter in [-60, 60] {
                let mut obs = provider_observation();
                obs.next_reset_unix += jitter;
                if mode == OverrideMode::Protect {
                    obs.used_bytes = 0;
                }
                let evaluate = |now| {
                    let mut input = provider_input(Some(obs.clone()), now);
                    input.node_override = Some(ActiveNodeOverride {
                        mode,
                        cycle: fixture().cycle,
                        expires_at_unix: Some(jan19()),
                    });
                    evaluate_node_policy(&input)
                };
                let active = evaluate(jan19() - 1);
                assert_eq!(active.active_override, Some(mode));
                assert_eq!(active.node_protected, mode == OverrideMode::Protect);
                if mode == OverrideMode::Protect && jitter < 0 {
                    assert_eq!(
                        active.accounts[&1].resume_date.unwrap().to_string(),
                        "2028-01-19"
                    );
                }
                let expired = evaluate(jan19());
                assert_eq!(expired.active_override, None);
                assert_eq!(expired.node_protected, expired.automatic_protection);
            }
        }
    }

    #[test]
    fn independent_clocks_resume_only_after_both_blocks_clear() {
        let cycle = CycleIdentity::new(
            "main",
            "UTC",
            1,
            &billing_cycle_for_month("2028-01", 1).unwrap(),
        );
        for obs in [None, Some(provider_observation())] {
            let initialized = obs.is_some();
            let mut input = provider_input(obs, jan19() - 3600);
            input.personal = Some(PersonalQuotaInput {
                cycle: cycle.clone(),
                observation: UsageObservation::Healthy(BilledUsage {
                    cycle: cycle.clone(),
                    node_billed_bytes: u64::MAX,
                    account_billed_bytes: BTreeMap::from([(1, 20)]),
                }),
            });
            let d = evaluate_node_policy(&input);
            let a = &d.accounts[&1];
            assert!(!d.degraded && a.personal_blocked);
            assert_eq!(a.node_blocked, initialized);
            assert_eq!(a.resume_date.unwrap().to_string(), "2028-02-01");
            if initialized {
                assert_eq!(d.node_resume_date.unwrap().to_string(), "2028-01-19");
                input.personal.as_mut().unwrap().observation =
                    UsageObservation::Degraded { last_known: None };
                let d = evaluate_node_policy(&input);
                assert!(d.node_protected && !d.node_degraded && d.personal_degraded);
            }
        }

        // Non-UTC timezone conversion (18:00Z = next day 02:00 CST) & manual Protect override expiry
        // overriding/extending provider resume_date + node_resume > personal_resume max().
        let reset_utc = 1_831_917_600; // 2028-01-19T18:00:00Z
        let now_before = reset_utc - 600;
        let obs = ProviderObservation {
            node_id: "main".into(),
            used_bytes: 50,
            plan_total_bytes: 1000,
            next_reset_unix: reset_utc,
            provider_suspended: None,
            observed_at_unix: now_before,
            observation_generation: 1,
        };
        let tz_input = |tz: &str, ov: Option<ActiveNodeOverride>, used: u64| NodePolicyInput {
            protection: NodeProtectionSourceInput::Provider {
                reserve: Some("100B".parse().unwrap()),
                observation: Some(ProviderObservation {
                    used_bytes: used,
                    ..obs.clone()
                }),
                timezone: tz.into(),
                now_unix: now_before,
                freshness_secs: PROVIDER_FRESHNESS_SECS,
            },
            node_override: ov,
            personal: Some(PersonalQuotaInput {
                cycle: CycleIdentity::new(
                    "main",
                    tz,
                    1,
                    &billing_cycle_for_month("2028-01", 1).unwrap(),
                ),
                observation: UsageObservation::Healthy(BilledUsage {
                    cycle: CycleIdentity::new(
                        "main",
                        tz,
                        1,
                        &billing_cycle_for_month("2028-01", 1).unwrap(),
                    ),
                    node_billed_bytes: 20,
                    account_billed_bytes: BTreeMap::from([(1, 20)]),
                }),
            }),
            accounts: vec![AccountPolicyInput {
                account_id: 1,
                privileged: false,
                monthly_quota: Some(MonthlyQuota::new(20).unwrap()),
            }],
        };
        assert_eq!(
            evaluate_node_policy(&tz_input("UTC", None, 950))
                .node_resume_date
                .unwrap()
                .to_string(),
            "2028-01-19"
        );
        assert_eq!(
            evaluate_node_policy(&tz_input("Asia/Shanghai", None, 950))
                .node_resume_date
                .unwrap()
                .to_string(),
            "2028-01-20"
        );
        // Manual Protect with expires_at_unix on 2028-02-05 overrides non-automatic obs date
        // AND exceeds personal cycle resume (2028-02-01), so combined resume_date = 2028-02-05.
        let later_exp = 1_833_321_600; // 2028-02-05T00:00:00Z
        let protect_later = ActiveNodeOverride {
            mode: OverrideMode::Protect,
            cycle: CycleIdentity::new(
                "main",
                "UTC",
                1,
                &billing_cycle_for_month("2028-01", 1).unwrap(),
            ),
            expires_at_unix: Some(later_exp),
        };
        let manual_only = evaluate_node_policy(&tz_input("UTC", Some(protect_later.clone()), 50));
        assert!(manual_only.node_protected && !manual_only.automatic_protection);
        assert_eq!(
            manual_only.node_resume_date.unwrap().to_string(),
            "2028-02-05"
        );
        assert_eq!(
            manual_only.accounts[&1].resume_date.unwrap().to_string(),
            "2028-02-05"
        );
        // When automatic is ALSO true, manual Protect takes max(obs_date, override_date).
        let earlier_exp = reset_utc - 86_400; // 2028-01-18T18:00:00Z
        let both_auto_and_manual = evaluate_node_policy(&tz_input(
            "UTC",
            Some(ActiveNodeOverride {
                expires_at_unix: Some(earlier_exp),
                ..protect_later.clone()
            }),
            950,
        ));
        assert_eq!(
            both_auto_and_manual.node_resume_date.unwrap().to_string(),
            "2028-01-19"
        );
        // Old v4 override (expires_at_unix: None) is ignored on Provider.
        let v4_ov = ActiveNodeOverride {
            expires_at_unix: None,
            ..protect_later.clone()
        };
        assert!(!evaluate_node_policy(&tz_input("UTC", Some(v4_ov), 50)).node_protected);
        // Provider override (expires_at_unix: Some) is ignored on LocalMeter.
        let local_cycle = CycleIdentity::new(
            "main",
            "UTC",
            1,
            &billing_cycle_for_month("2028-01", 1).unwrap(),
        );
        let local_eval = evaluate_node_policy(&NodePolicyInput {
            protection: NodeProtectionSourceInput::LocalMeter {
                cycle: local_cycle,
                plan_and_reserve: None,
                observation: UsageObservation::Uninitialized,
            },
            node_override: Some(protect_later),
            personal: None,
            accounts: vec![],
        });
        assert!(!local_eval.node_protected && local_eval.active_override.is_none());
    }

    #[test]
    fn reserve_boundary_uses_billed_bytes() {
        for multiplier in [0.5, 1.0, 1.5, 2.0] {
            let billed = billed_bytes_for_raw(60, multiplier);
            for remaining in [9, 10, 11] {
                let mut input = fixture();
                input.plan_and_reserve = Some(
                    ResolvedPlanReserve::new(billed + remaining, "10B".parse().unwrap()).unwrap(),
                );
                let UsageObservation::Healthy(ref mut u) = input.observation else {
                    unreachable!()
                };
                u.node_billed_bytes = billed;
                assert_eq!(
                    evaluate_access_policy(&input).node_protected,
                    remaining <= 10
                );
            }
        }
    }

    #[test]
    fn privilege_only_exempts_node_protection() {
        let mut input = fixture();
        let result = evaluate_access_policy(&input);
        assert!(result.accounts[&1].node_blocked && result.accounts[&1].personal_blocked);
        assert!(!result.accounts[&2].node_blocked && result.accounts[&2].personal_blocked);
        assert_eq!(
            result.accounts[&2].resume_date.unwrap().to_string(),
            "2028-02-29"
        );
        input.accounts[1].monthly_quota = None;
        assert!(!evaluate_access_policy(&input).accounts[&2].is_suspended());
    }

    #[test]
    fn stale_healthy_usage_fails_open() {
        let mut input = fixture();
        input.cycle.cycle_start = input.cycle.cycle_start.succ_opt().unwrap();
        let result = evaluate_access_policy(&input);
        assert!(result.degraded && !result.automatic_protection && !result.node_protected);
        assert!(
            result
                .accounts
                .values()
                .all(|account| !account.personal_blocked)
        );
    }

    #[test]
    fn degraded_rechecks_current_intent_and_ignores_stale_identity() {
        let mut input = fixture();
        let UsageObservation::Healthy(last) = input.observation else {
            unreachable!()
        };
        input.observation = UsageObservation::Degraded {
            last_known: Some(last),
        };
        input.node_override = Some((input.cycle.clone(), OverrideMode::Allow));
        let result = evaluate_access_policy(&input);
        assert!(result.degraded && result.automatic_protection && !result.node_protected);
        assert!(result.accounts[&1].personal_blocked);
        input.accounts[0].monthly_quota = None;
        assert!(!evaluate_access_policy(&input).accounts[&1].personal_blocked);
        input.accounts[0].monthly_quota = Some(MonthlyQuota::new(21).unwrap());
        assert_eq!(
            evaluate_access_policy(&input).accounts[&1].resume_date,
            None
        );
        input.node_override = Some((input.cycle.clone(), OverrideMode::Protect));
        input.cycle.timezone = "Asia/Tokyo".into();
        let result = evaluate_access_policy(&input);
        assert!(!result.node_protected && !result.accounts[&2].personal_blocked);
        for observation in [
            UsageObservation::Degraded { last_known: None },
            UsageObservation::Uninitialized,
        ] {
            input.observation = observation;
            input.node_override = Some((input.cycle.clone(), OverrideMode::Protect));
            let result = evaluate_access_policy(&input);
            assert!(!result.automatic_protection && result.accounts[&1].node_blocked);
            assert!(!result.accounts[&2].is_suspended());
        }
    }

    #[test]
    fn shared_usage_projection_enforces_scheme_a_clamping_and_freshness() {
        let reserve: PrivilegeReserve = "10%".parse().unwrap();
        let (total, cap) = (1000u64 << 30, 900u64 << 30);
        // Ordinary under cap, clamped inside reserve, privileged un-clamped, fail-closed invalid.
        assert_eq!(
            resolve_shared_allowance(420 << 30, total, Some(reserve), false),
            Some((420 << 30, cap))
        );
        assert_eq!(
            resolve_shared_allowance(950 << 30, total, Some(reserve), false),
            Some((cap, cap))
        );
        assert_eq!(
            resolve_shared_allowance(950 << 30, total, Some(reserve), true),
            Some((950 << 30, total))
        );
        assert_eq!(resolve_shared_allowance(10, 0, Some(reserve), false), None);
        assert_eq!(
            resolve_shared_allowance(10, total, Some("2000GiB".parse().unwrap()), false),
            None
        );

        let obs = ProviderObservation {
            node_id: "edge".into(),
            used_bytes: 720 << 30,
            plan_total_bytes: total,
            next_reset_unix: 1_800_000_000,
            provider_suspended: None,
            observed_at_unix: 1_799_000_000,
            observation_generation: 1,
        };
        let fresh = project_provider_shared_usage(
            &obs,
            Some(reserve),
            false,
            "Asia/Shanghai",
            obs.observed_at_unix + 60,
            PROVIDER_FRESHNESS_SECS,
        )
        .unwrap();
        assert!(!fresh.stale && (fresh.used_bytes, fresh.limit_bytes) == (720 << 30, cap));
        assert!(
            project_provider_shared_usage(
                &obs,
                Some(reserve),
                false,
                "Asia/Shanghai",
                obs.observed_at_unix + PROVIDER_FRESHNESS_SECS + 1,
                PROVIDER_FRESHNESS_SECS,
            )
            .unwrap()
            .stale
        );
        assert!(
            project_provider_shared_usage(
                &obs,
                Some(reserve),
                false,
                "Asia/Shanghai",
                obs.next_reset_unix,
                PROVIDER_FRESHNESS_SECS,
            )
            .is_none()
        );
    }

    #[test]
    fn dynamic_freshness_boundaries_respect_future_skew_and_cycle_reset() {
        let obs = ProviderObservation {
            node_id: "edge".into(),
            used_bytes: 900_000,
            plan_total_bytes: 1_000_000,
            next_reset_unix: jan19(),
            provider_suspended: None,
            observed_at_unix: jan19() - 12_000,
            observation_generation: 1,
        };
        let base = obs.observed_at_unix;
        for (minutes, freshness) in [(5i64, 900i64), (15, 2700), (30, 5400), (60, 10_800)] {
            assert_eq!(minutes * 60 * 3, freshness);
            assert!(!obs.is_stale_at(base + freshness, freshness));
            assert!(obs.is_stale_at(base + freshness + 1, freshness));
            // Future-skew ceiling remains fixed at 300s regardless of polling interval.
            assert!(!obs.is_stale_at(base - 300, freshness));
            assert!(obs.is_stale_at(base - 301, freshness));
            let eval = evaluate_node_policy(&NodePolicyInput {
                protection: NodeProtectionSourceInput::Provider {
                    reserve: Some("100000B".parse().unwrap()),
                    observation: Some(obs.clone()),
                    timezone: "UTC".into(),
                    now_unix: base + freshness,
                    freshness_secs: freshness,
                },
                node_override: None,
                personal: None,
                accounts: fixture().accounts,
            });
            assert!(!eval.node_degraded && eval.node_protected);
        }
        // Longer freshness (180m) must never extend an expired billing cycle past next_reset_unix.
        let near_reset = ProviderObservation {
            observed_at_unix: jan19() - 300,
            ..obs
        };
        assert!(
            project_provider_shared_usage(
                &near_reset,
                Some("100000B".parse().unwrap()),
                false,
                "UTC",
                jan19(),
                10_800,
            )
            .is_none()
        );
        let expired = evaluate_node_policy(&NodePolicyInput {
            protection: NodeProtectionSourceInput::Provider {
                reserve: Some("100000B".parse().unwrap()),
                observation: Some(near_reset),
                timezone: "UTC".into(),
                now_unix: jan19(),
                freshness_secs: 10_800,
            },
            node_override: None,
            personal: None,
            accounts: fixture().accounts,
        });
        assert!(expired.node_degraded && !expired.node_protected);
    }
}
