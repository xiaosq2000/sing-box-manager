//! IANA timezone billing-cycle calculations matching `sing_box_manager/traffic_models.py`.

use chrono::{DateTime, Datelike, NaiveDate, Utc};
use chrono_tz::Tz;

/// Billing cycle boundaries in the configured local timezone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingCycle {
    /// Cycle key (`YYYY-MM`, named after the month containing `start`).
    pub cycle_month: String,
    pub start: NaiveDate,
    pub end: NaiveDate,
}

/// Convert a UTC timestamp to a local calendar date in `tz_name`.
pub fn local_date(now_utc: DateTime<Utc>, tz_name: &str) -> Result<NaiveDate, String> {
    let tz: Tz = tz_name
        .parse()
        .map_err(|_| format!("invalid timezone: {tz_name}"))?;
    Ok(now_utc.with_timezone(&tz).date_naive())
}

/// Return the last day of `(year, month)`.
pub fn days_in_month(year: i32, month: u32) -> u32 {
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let first_next = NaiveDate::from_ymd_opt(next_year, next_month, 1).expect("valid month");
    first_next.pred_opt().expect("valid pred").day()
}

fn clamp_day(year: i32, month: u32, billing_day: u32) -> NaiveDate {
    let day = billing_day.clamp(1, days_in_month(year, month));
    NaiveDate::from_ymd_opt(year, month, day).expect("clamped date")
}

fn shift_month(year: i32, month: u32, delta: i32) -> (i32, u32) {
    let total = year * 12 + (month as i32 - 1) + delta;
    let new_year = total.div_euclid(12);
    let new_month = (total.rem_euclid(12) + 1) as u32;
    (new_year, new_month)
}

/// Compute the inclusive `[start, end]` billing cycle containing `today`.
pub fn billing_cycle_for_date(today: NaiveDate, billing_day: u32) -> BillingCycle {
    let this_anchor = clamp_day(today.year(), today.month(), billing_day);
    let (start_year, start_month) = if today >= this_anchor {
        (today.year(), today.month())
    } else {
        shift_month(today.year(), today.month(), -1)
    };
    let start = clamp_day(start_year, start_month, billing_day);
    let (next_year, next_month) = shift_month(start_year, start_month, 1);
    let next_start = clamp_day(next_year, next_month, billing_day);
    let end = next_start.pred_opt().expect("valid end");
    BillingCycle {
        cycle_month: format!("{start_year:04}-{start_month:02}"),
        start,
        end,
    }
}

/// Compute the inclusive `[start, end]` billing cycle for an explicit `YYYY-MM` key.
pub fn billing_cycle_for_month(
    cycle_month: &str,
    billing_day: u32,
) -> Result<BillingCycle, String> {
    let (y, m) = cycle_month
        .split_once('-')
        .ok_or_else(|| format!("cycle must be YYYY-MM: {cycle_month}"))?;
    let year: i32 = y
        .parse()
        .map_err(|_| format!("invalid year in cycle: {cycle_month}"))?;
    let month: u32 = m
        .parse()
        .map_err(|_| format!("invalid month in cycle: {cycle_month}"))?;
    if !(1..=12).contains(&month) {
        return Err(format!("invalid month in cycle: {cycle_month}"));
    }
    let start = clamp_day(year, month, billing_day);
    let (next_year, next_month) = shift_month(year, month, 1);
    let next_start = clamp_day(next_year, next_month, billing_day);
    let end = next_start.pred_opt().expect("valid end");
    Ok(BillingCycle {
        cycle_month: format!("{year:04}-{month:02}"),
        start,
        end,
    })
}

/// Return the last `days` calendar dates ending on `today` (oldest first).
pub fn trailing_dates(today: NaiveDate, days: usize) -> Vec<NaiveDate> {
    if days == 0 {
        return Vec::new();
    }
    let mut dates = Vec::with_capacity(days);
    let mut current = today;
    for _ in 0..days {
        dates.push(current);
        let Some(prev) = current.pred_opt() else {
            break;
        };
        current = prev;
    }
    dates.reverse();
    dates
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn billing_cycle_handles_mid_month_anchor_and_leap_february() {
        let feb_10 = NaiveDate::from_ymd_opt(2026, 2, 10).unwrap();
        let cycle = billing_cycle_for_date(feb_10, 15);
        assert_eq!(cycle.cycle_month, "2026-01");
        assert_eq!(cycle.start.to_string(), "2026-01-15");
        assert_eq!(cycle.end.to_string(), "2026-02-14");

        let clamp = billing_cycle_for_month("2026-02", 31).unwrap();
        assert_eq!(clamp.start.to_string(), "2026-02-28");
        assert_eq!(clamp.end.to_string(), "2026-03-30");
    }
}
