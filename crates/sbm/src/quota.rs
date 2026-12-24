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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    pub degraded: bool,
    pub automatic_protection: bool,
    pub node_protected: bool,
    pub accounts: BTreeMap<i64, AccountAccessDecision>,
}

pub fn evaluate_access_policy(input: &PolicyInput) -> PolicyEvaluation {
    // Reuse observations, not decisions: a changed cap or override takes effect immediately.
    let (usage, degraded) = match &input.observation {
        UsageObservation::Uninitialized => (None, false),
        UsageObservation::Healthy(current) => (Some(current), current.cycle != input.cycle),
        UsageObservation::Degraded { last_known } => (last_known.as_ref(), true),
    };
    let usage = usage.filter(|u| u.cycle == input.cycle);
    let billed = usage.map_or(0, |u| u.node_billed_bytes);
    let automatic_protection = input
        .plan_and_reserve
        .is_some_and(|plan| plan.plan_total_bytes().saturating_sub(billed) <= plan.reserve_bytes());
    let node_protected = input
        .node_override
        .as_ref()
        .filter(|(cycle, _)| *cycle == input.cycle)
        .map_or(automatic_protection, |(_, mode)| {
            *mode == OverrideMode::Protect
        });
    let resume_date = resume_date_after(input.cycle.cycle_end);
    let accounts = input
        .accounts
        .iter()
        .map(|account| {
            let personal = usage
                .and_then(|u| u.account_billed_bytes.get(&account.account_id))
                .copied()
                .unwrap_or(0);
            let node_blocked = node_protected && !account.privileged;
            let personal_blocked = account
                .monthly_quota
                .is_some_and(|cap| personal >= cap.bytes());
            (
                account.account_id,
                AccountAccessDecision {
                    node_blocked,
                    personal_blocked,
                    resume_date: (node_blocked || personal_blocked).then_some(resume_date),
                },
            )
        })
        .collect();
    PolicyEvaluation {
        degraded,
        automatic_protection,
        node_protected,
        accounts,
    }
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
}
