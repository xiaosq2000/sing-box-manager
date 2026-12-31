//! IANA timezone billing-cycle calculations matching `sing_box_manager/traffic_models.py`.

use chrono::{DateTime, Datelike, NaiveDate, Utc};
use chrono_tz::Tz;

/// Fixed-width UTC seconds for lexicographically ordered telemetry timestamps.
pub fn format_utc_rfc3339(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Billing cycle boundaries in the configured local timezone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingCycle {
    /// Cycle key (`YYYY-MM`, named after the month containing `start`).
    pub cycle_month: String,
    pub start: NaiveDate,
    pub end: NaiveDate,
}

impl BillingCycle {
    /// First local calendar date of the next cycle, independent of UTC offset changes.
    pub fn resume_date(&self) -> NaiveDate {
        resume_date_after(self.end)
    }
}

pub(crate) fn resume_date_after(end: NaiveDate) -> NaiveDate {
    end.succ_opt().expect("valid resume date")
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
    days_in_month_checked(year, month).expect("valid calendar year/month")
}

fn days_in_month_checked(year: i32, month: u32) -> Option<u32> {
    if !(1..=12).contains(&month) {
        return None;
    }
    let (next_year, next_month) = if month == 12 {
        (year.checked_add(1)?, 1)
    } else {
        (year, month + 1)
    };
    let first_next = NaiveDate::from_ymd_opt(next_year, next_month, 1)?;
    Some(first_next.pred_opt()?.day())
}

fn clamp_day(year: i32, month: u32, billing_day: u32) -> NaiveDate {
    clamp_day_checked(year, month, billing_day).expect("valid calendar date")
}

fn clamp_day_checked(year: i32, month: u32, billing_day: u32) -> Option<NaiveDate> {
    let day = billing_day.clamp(1, days_in_month_checked(year, month)?);
    NaiveDate::from_ymd_opt(year, month, day)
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
    if y.len() != 4
        || m.len() != 2
        || !y.bytes().all(|b| b.is_ascii_digit())
        || !m.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("cycle must be YYYY-MM: {cycle_month}"));
    }
    let year: i32 = y
        .parse()
        .map_err(|_| format!("invalid year in cycle: {cycle_month}"))?;
    let month: u32 = m
        .parse()
        .map_err(|_| format!("invalid month in cycle: {cycle_month}"))?;
    if !(1970..=9999).contains(&year) {
        return Err(format!("year out of range (1970..=9999): {cycle_month}"));
    }
    if !(1..=12).contains(&month) {
        return Err(format!("invalid month in cycle: {cycle_month}"));
    }
    let start = clamp_day_checked(year, month, billing_day)
        .ok_or_else(|| format!("invalid billing cycle start: {cycle_month}"))?;
    let (next_year, next_month) = shift_month(year, month, 1);
    let next_start = clamp_day_checked(next_year, next_month, billing_day)
        .ok_or_else(|| format!("invalid billing cycle end: {cycle_month}"))?;
    let end = next_start
        .pred_opt()
        .ok_or_else(|| format!("invalid billing cycle end: {cycle_month}"))?;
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
    fn resume_is_next_local_anchor_even_after_clamping() {
        for day in [1, 28, 29, 30, 31] {
            for (month, next, max_day) in [
                ("2027-01", "2027-02", 28),
                ("2028-01", "2028-02", 29),
                ("2028-02", "2028-03", 31),
                ("2028-12", "2029-01", 31),
            ] {
                let resume = billing_cycle_for_month(month, day).unwrap().resume_date();
                assert_eq!(
                    resume.to_string(),
                    format!("{next}-{:02}", day.min(max_day))
                );
                assert_eq!(billing_cycle_for_date(resume, day).start, resume);
            }
        }
    }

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

        assert!(billing_cycle_for_month("999999-01", 1).is_err());
        assert!(billing_cycle_for_month("1969-12", 1).is_err());
        assert!(billing_cycle_for_month("2026-13", 1).is_err());
        assert!(billing_cycle_for_month("2026-1", 1).is_err());
    }
}
