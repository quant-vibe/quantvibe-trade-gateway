//! WASM-compatible pure-Rust US Equity & Options 23/5 & 24/5 Extended/Overnight Market Hours Engine.
//!
//! 1:1 deterministic implementation matching QuantVibe's `quant_calendar` (`XNYS` exchange calendar
//! holidays, ad-hoc closures, early-close half-days, and US 23/5 / 24/5 ATS / legacy 16h schedules).
//!
//! Compiles cleanly on both native targets (`default = ["native"]`) and `wasm32-unknown-unknown`
//! (`--no-default-features`) by taking explicit `now: DateTime<Utc>` inputs without calling
//! `Utc::now()` in non-native builds.

use crate::error::GatewayError;
use crate::oco::OcoMarketSession;
use crate::types::MarketClock;
use chrono::{
    DateTime, Datelike, Days, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, SecondsFormat,
    TimeZone, Utc, Weekday,
};
use chrono_tz::America::New_York;
use serde::{Deserialize, Serialize};

/// Market schedule classification mode matching QuantVibe execution schedules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleMode {
    /// Continuous 23/5: Sunday `21:00 ET` -> Friday `20:00 ET` with daily maintenance break
    /// `20:00–21:00 ET` (`17:00–21:00 ET` on half-days followed by a trading day).
    #[default]
    Mode23_5,
    /// Continuous 24/5 ATS: Sunday `20:00 ET` -> Friday `20:00 ET` (zero daily break).
    Mode24_5Ats,
    /// Legacy 16-hour session: Mon–Fri `04:00–20:00 ET` (`17:00 ET` on half-days).
    Legacy16h,
}

impl ScheduleMode {
    /// Canonical wire string matching `MarketClock.schedule_mode`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mode23_5 => "23_5",
            Self::Mode24_5Ats => "24_5_ats",
            Self::Legacy16h => "legacy_16h",
        }
    }

    /// Parse a schedule mode label (`23_5`, `24_5_ats`, `legacy_16h`, and common aliases).
    pub fn parse(raw: &str) -> Result<Self, GatewayError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "23_5" | "23/5" | "23h" | "mode23_5" => Ok(Self::Mode23_5),
            "24_5_ats" | "24/5" | "24_5" | "ats" | "mode24_5_ats" => Ok(Self::Mode24_5Ats),
            "legacy_16h" | "16h" | "legacy" => Ok(Self::Legacy16h),
            other => Err(GatewayError::Validation(format!(
                "unsupported schedule_mode {other:?}; expected \"23_5\", \"24_5_ats\", or \"legacy_16h\""
            ))),
        }
    }
}

/// Ad-hoc full-day NYSE closures (packed `YYYYMMDD`), matching `quant_calendar` (`XNYS`) 1:1.
const XNYS_ADHOC_HOLIDAYS: &[i32] = &[
    // November 1929 backlog relief
    19291101, 19291129,
    // March 1933 bank holiday
    19330306, 19330307, 19330308, 19330309, 19330310, 19330313, 19330314,
    // August 1945 VJ Day
    19450815, 19450816,
    // Ad-hoc Christmas Eves
    19451224, 19561224,
    // Day after Christmas 1958
    19581226,
    // Day before Memorial/Decoration Day 1961
    19610529,
    // National Day of Mourning: John F. Kennedy
    19631125,
    // Lincoln's Birthday ad-hoc 1968
    19680212,
    // National Day of Mourning: Martin Luther King Jr.
    19680409,
    // 1968 Paperwork Crisis
    19680612, 19680619, 19680626, 19680705, 19680710, 19680717, 19680724, 19680731,
    19680807, 19680814, 19680821, 19680828, 19680911, 19680918, 19680925, 19681002,
    19681009, 19681016, 19681023, 19681030, 19681111, 19681120, 19681204, 19681211,
    19681218, 19681225,
    // 1969 snow storm, Eisenhower mourning, Apollo 11 lunar landing
    19690210, 19690331, 19690721,
    // National Days of Mourning: Truman, LBJ
    19721228, 19730125,
    // 1977 NYC Blackout
    19770714,
    // 1985 Hurricane Gloria
    19850927,
    // National Day of Mourning: Richard Nixon
    19940427,
    // September 11 attacks
    20010911, 20010912, 20010913, 20010914,
    // National Day of Mourning: Ronald Reagan
    20040611,
    // National Day of Mourning: Gerald Ford
    20070102,
    // Hurricane Sandy
    20121029, 20121030,
    // National Day of Mourning: George H.W. Bush
    20181205,
    // National Day of Mourning: Jimmy Carter
    20250109,
];

/// Ad-hoc 13:00 ET early closes (packed `YYYYMMDD`), matching `quant_calendar` (`XNYS`) 1:1.
const XNYS_ADHOC_EARLY_CLOSES_1300: &[i32] = &[19971226, 19991231, 20031226];

#[inline]
fn date_to_ymd(date: NaiveDate) -> i32 {
    date.year() * 10_000 + (date.month() as i32) * 100 + (date.day() as i32)
}

#[inline]
fn t_hms(h: u32, m: u32) -> NaiveTime {
    NaiveTime::from_hms_opt(h, m, 0).expect("valid static time")
}

#[inline]
fn sunday_to_monday(date: NaiveDate) -> NaiveDate {
    if date.weekday() == Weekday::Sun {
        date.succ_opt().expect("valid next day")
    } else {
        date
    }
}

#[inline]
fn nearest_workday(date: NaiveDate) -> NaiveDate {
    match date.weekday() {
        Weekday::Sat => date.pred_opt().expect("valid prev day"),
        Weekday::Sun => date.succ_opt().expect("valid next day"),
        _ => date,
    }
}

fn nth_weekday_of_month(year: i32, month: u32, weekday: Weekday, n: u32) -> Option<NaiveDate> {
    if n == 0 {
        return None;
    }
    let first = NaiveDate::from_ymd_opt(year, month, 1)?;
    let offset = (weekday.num_days_from_monday() as i32
        - first.weekday().num_days_from_monday() as i32)
        .rem_euclid(7) as u32;
    let day = 1 + offset + (n - 1) * 7;
    NaiveDate::from_ymd_opt(year, month, day)
}

fn last_weekday_of_month(year: i32, month: u32, weekday: Weekday) -> Option<NaiveDate> {
    let next_month = if month == 12 {
        NaiveDate::from_ymd_opt(year + 1, 1, 1)?
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)?
    };
    let last = next_month.pred_opt()?;
    let back = (last.weekday().num_days_from_monday() as i32
        - weekday.num_days_from_monday() as i32)
        .rem_euclid(7) as u64;
    last.checked_sub_days(Days::new(back))
}

fn next_or_same_weekday(date: NaiveDate, weekday: Weekday) -> NaiveDate {
    let forward = (weekday.num_days_from_monday() as i32
        - date.weekday().num_days_from_monday() as i32)
        .rem_euclid(7) as u64;
    date.checked_add_days(Days::new(forward))
        .expect("date within valid range")
}

/// Anonymous Gregorian Easter Sunday (Meeus/Jones/Butcher algorithm, exact for all Gregorian years).
fn easter_sunday(year: i32) -> Option<NaiveDate> {
    let a = year % 19;
    let b = year / 100;
    let c = year % 100;
    let d = b / 4;
    let e = b % 4;
    let f = (b + 8) / 25;
    let g = (b - f + 1) / 3;
    let h = (19 * a + b - d - g + 15) % 30;
    let i = c / 4;
    let k = c % 4;
    let l = (32 + 2 * e + 2 * i - h - k) % 7;
    let m = (a + 11 * h + 22 * l) / 451;
    let month = ((h + l - 7 * m + 114) / 31) as u32;
    let day = (((h + l - 7 * m + 114) % 31) + 1) as u32;
    NaiveDate::from_ymd_opt(year, month, day)
}

/// Convert an `America/New_York` local `(date, time)` to UTC, resolving DST boundaries cleanly.
fn ny_local_to_utc(date: NaiveDate, time: NaiveTime) -> DateTime<Utc> {
    let naive = NaiveDateTime::new(date, time);
    match New_York.from_local_datetime(&naive) {
        LocalResult::Single(dt) => dt.with_timezone(&Utc),
        LocalResult::Ambiguous(earliest, _) => earliest.with_timezone(&Utc),
        LocalResult::None => {
            let shifted = naive + chrono::TimeDelta::hours(1);
            New_York
                .from_local_datetime(&shifted)
                .earliest()
                .expect("shifted local time resolves")
                .with_timezone(&Utc)
        }
    }
}

/// Returns `true` when `date` is a full-day NYSE (`XNYS`) market holiday (excluding weekends).
pub fn is_xnys_holiday(date: NaiveDate) -> bool {
    let code = date_to_ymd(date);
    if XNYS_ADHOC_HOLIDAYS.contains(&code) {
        return true;
    }

    let y = date.year();

    // 1. New Year's Day (Jan 1, sunday_to_monday; Saturday Jan 1 is NOT observed on Dec 31)
    if NaiveDate::from_ymd_opt(y, 1, 1).is_some_and(|d| sunday_to_monday(d) == date) {
        return true;
    }

    // 2. Martin Luther King Jr. Day (3rd Monday in Jan, 1998+)
    if y >= 1998 && nth_weekday_of_month(y, 1, Weekday::Mon, 3) == Some(date) {
        return true;
    }

    // 3. Lincoln's Birthday (Feb 12, 1874..=1953, sunday_to_monday)
    if (1874..=1953).contains(&y)
        && NaiveDate::from_ymd_opt(y, 2, 12).is_some_and(|d| sunday_to_monday(d) == date)
    {
        return true;
    }

    // 4. Washington's Birthday / Presidents' Day
    if (1880..=1963).contains(&y) {
        if NaiveDate::from_ymd_opt(y, 2, 22).is_some_and(|d| sunday_to_monday(d) == date) {
            return true;
        }
    } else if (1964..=1970).contains(&y) {
        if NaiveDate::from_ymd_opt(y, 2, 22).is_some_and(|d| nearest_workday(d) == date) {
            return true;
        }
    } else if y >= 1971 && nth_weekday_of_month(y, 2, Weekday::Mon, 3) == Some(date) {
        return true;
    }

    // 5. Good Friday (2 days before Easter Sunday)
    if easter_sunday(y).and_then(|e| e.checked_sub_days(Days::new(2))) == Some(date) {
        return true;
    }

    // 6. Memorial Day
    if y <= 1963 {
        if NaiveDate::from_ymd_opt(y, 5, 30).is_some_and(|d| sunday_to_monday(d) == date) {
            return true;
        }
    } else if (1964..=1969).contains(&y) {
        if NaiveDate::from_ymd_opt(y, 5, 30).is_some_and(|d| nearest_workday(d) == date) {
            return true;
        }
    } else if y >= 1971 && last_weekday_of_month(y, 5, Weekday::Mon) == Some(date) {
        return true;
    }

    // 7. Juneteenth (June 19, nearest_workday, 2022+)
    if y >= 2022 && NaiveDate::from_ymd_opt(y, 6, 19).is_some_and(|d| nearest_workday(d) == date) {
        return true;
    }

    // 8. Independence Day (July 4: sunday_to_monday <= 1953, nearest_workday >= 1954)
    if let Some(jul4) = NaiveDate::from_ymd_opt(y, 7, 4) {
        let obs = if y <= 1953 {
            sunday_to_monday(jul4)
        } else {
            nearest_workday(jul4)
        };
        if obs == date {
            return true;
        }
    }

    // 9. Labor Day (1st Monday in September)
    if nth_weekday_of_month(y, 9, Weekday::Mon, 1) == Some(date) {
        return true;
    }

    // 10. Columbus Day (Oct 12, <= 1953, sunday_to_monday)
    if y <= 1953 && NaiveDate::from_ymd_opt(y, 10, 12).is_some_and(|d| sunday_to_monday(d) == date)
    {
        return true;
    }

    // 11. Election Day
    if ((1848..=1967).contains(&y) || ((1968..=1980).contains(&y) && y % 4 == 0))
        && NaiveDate::from_ymd_opt(y, 11, 2)
            .is_some_and(|nov2| next_or_same_weekday(nov2, Weekday::Tue) == date)
    {
        return true;
    }

    // 12. Veterans Day (Nov 11, 1934..=1953, sunday_to_monday)
    if (1934..=1953).contains(&y)
        && NaiveDate::from_ymd_opt(y, 11, 11).is_some_and(|d| sunday_to_monday(d) == date)
    {
        return true;
    }

    // 13. Thanksgiving
    if (1864..=1938).contains(&y) {
        if last_weekday_of_month(y, 11, Weekday::Thu) == Some(date) {
            return true;
        }
    } else if (1939..=1941).contains(&y) {
        if last_weekday_of_month(y, 11, Weekday::Thu)
            .and_then(|d| d.checked_sub_days(Days::new(7)))
            == Some(date)
        {
            return true;
        }
    } else if y >= 1942 && nth_weekday_of_month(y, 11, Weekday::Thu, 4) == Some(date) {
        return true;
    }

    // 14. Christmas (Dec 25: sunday_to_monday <= 1953, nearest_workday >= 1954)
    if let Some(dec25) = NaiveDate::from_ymd_opt(y, 12, 25) {
        let obs = if y <= 1953 {
            sunday_to_monday(dec25)
        } else {
            nearest_workday(dec25)
        };
        if obs == date {
            return true;
        }
    }

    false
}

/// Returns `true` when `date` is an open canonical XNYS trading day (weekday and not a holiday).
pub fn is_xnys_session(date: NaiveDate) -> bool {
    !matches!(date.weekday(), Weekday::Sat | Weekday::Sun) && !is_xnys_holiday(date)
}

/// Local NY regular-session close time (`13:00` or `14:00` on early closes, `16:00` normal, `None` closed).
pub fn xnys_close_local_time(date: NaiveDate) -> Option<NaiveTime> {
    if !is_xnys_session(date) {
        return None;
    }

    let code = date_to_ymd(date);
    if XNYS_ADHOC_EARLY_CLOSES_1300.contains(&code) {
        return Some(t_hms(13, 0));
    }

    let y = date.year();
    let m = date.month();
    let d = date.day();

    // July 3 (Mon, Tue, Thu from 1995+; plus Wed from 2013+)
    if y >= 1995 && m == 7 && d == 3 {
        match date.weekday() {
            Weekday::Mon | Weekday::Tue | Weekday::Thu => return Some(t_hms(13, 0)),
            Weekday::Wed if y >= 2013 => return Some(t_hms(13, 0)),
            _ => {}
        }
    }

    // July 5 (Fri, 1995..=2012)
    if (1995..=2012).contains(&y) && m == 7 && d == 5 && date.weekday() == Weekday::Fri {
        return Some(t_hms(13, 0));
    }

    // Day after Thanksgiving (Black Friday): 14:00 in 1992, 13:00 in 1993+
    if y >= 1992 && m == 11 && date.weekday() == Weekday::Fri {
        if let Some(tg) = nth_weekday_of_month(y, 11, Weekday::Thu, 4) {
            if tg.succ_opt() == Some(date) {
                return Some(if y == 1992 { t_hms(14, 0) } else { t_hms(13, 0) });
            }
        }
    }

    // Christmas Eve (Mon..=Thu: 14:00 before 1993, 13:00 from 1993+)
    if m == 12
        && d == 24
        && matches!(
            date.weekday(),
            Weekday::Mon | Weekday::Tue | Weekday::Wed | Weekday::Thu
        )
    {
        return Some(if y < 1993 { t_hms(14, 0) } else { t_hms(13, 0) });
    }

    Some(t_hms(16, 0))
}

/// Find the next XNYS trading day strictly after `date`.
pub fn next_xnys_trading_day_after(date: NaiveDate) -> NaiveDate {
    let mut cur = date.succ_opt().expect("valid next date");
    while !is_xnys_session(cur) {
        cur = cur.succ_opt().expect("valid next date");
    }
    cur
}

fn fmt_utc_rfc3339(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Deterministically evaluate the complete US Equity & Options [`MarketClock`] for an arbitrary
/// UTC instant `now` and [`ScheduleMode`].
///
/// 100% pure & WASM-safe (takes `now: DateTime<Utc>` explicitly; never reads OS system clocks).
pub fn evaluate_us_market_clock(now: DateTime<Utc>, mode: ScheduleMode) -> MarketClock {
    let ny = now.with_timezone(&New_York);
    let ny_date = ny.date_naive();
    let ny_time = ny.time();

    let overnight_start_et = match mode {
        ScheduleMode::Mode23_5 => t_hms(21, 0),
        ScheduleMode::Mode24_5Ats | ScheduleMode::Legacy16h => t_hms(20, 0),
    };

    let tomorrow_is_td = ny_date.succ_opt().is_some_and(is_xnys_session);
    let next_td = next_xnys_trading_day_after(ny_date);
    let next_td_open_utc = ny_local_to_utc(next_td, t_hms(9, 30));
    let next_td_close_et = xnys_close_local_time(next_td).unwrap_or_else(|| t_hms(16, 0));
    let next_td_close_utc = ny_local_to_utc(next_td, next_td_close_et);

    let (session_phase, next_open_dt, next_close_dt) =
        if let Some(reg_close_et) = xnys_close_local_time(ny_date) {
            let is_early = reg_close_et < t_hms(16, 0);
            let pre_open_utc = ny_local_to_utc(ny_date, t_hms(4, 0));
            let reg_open_utc = ny_local_to_utc(ny_date, t_hms(9, 30));
            let reg_close_utc = ny_local_to_utc(ny_date, reg_close_et);
            let ah_close_et = if is_early { t_hms(17, 0) } else { t_hms(20, 0) };
            let ah_close_utc = ny_local_to_utc(ny_date, ah_close_et);

            let (next_open_dt, next_close_dt) = if now < reg_open_utc {
                (reg_open_utc, reg_close_utc)
            } else if now < reg_close_utc {
                (next_td_open_utc, reg_close_utc)
            } else {
                (next_td_open_utc, next_td_close_utc)
            };

            let phase = if now < pre_open_utc {
                match mode {
                    ScheduleMode::Mode23_5 | ScheduleMode::Mode24_5Ats => "overnight",
                    ScheduleMode::Legacy16h => "closed",
                }
            } else if now < reg_open_utc {
                "pre_market"
            } else if now < reg_close_utc {
                "regular"
            } else if now < ah_close_utc {
                "after_hours"
            } else if mode == ScheduleMode::Mode23_5 && tomorrow_is_td {
                let maint_end_utc = ny_local_to_utc(ny_date, t_hms(21, 0));
                if now < maint_end_utc {
                    "maintenance_break"
                } else {
                    "overnight"
                }
            } else if mode == ScheduleMode::Mode24_5Ats && tomorrow_is_td {
                let ov_open_utc = ny_local_to_utc(ny_date, t_hms(20, 0));
                if now >= ov_open_utc {
                    "overnight"
                } else {
                    "closed"
                }
            } else {
                "closed"
            };

            (phase, next_open_dt, next_close_dt)
        } else {
            // Weekend or NYSE holiday
            let phase = if matches!(mode, ScheduleMode::Mode23_5 | ScheduleMode::Mode24_5Ats)
                && tomorrow_is_td
                && ny_time >= overnight_start_et
            {
                "overnight"
            } else {
                "closed"
            };
            (phase, next_td_open_utc, next_td_close_utc)
        };

    let (is_open, can_trade_equities, can_trade_options, is_extended_hours) = match session_phase {
        "regular" => (true, true, true, false),
        "pre_market" | "after_hours" | "overnight" => (false, true, false, true),
        _ => (false, false, false, false),
    };

    MarketClock {
        timestamp_utc: fmt_utc_rfc3339(now),
        is_open,
        next_open_utc: fmt_utc_rfc3339(next_open_dt),
        next_close_utc: fmt_utc_rfc3339(next_close_dt),
        session_phase: session_phase.to_string(),
        can_trade_equities,
        can_trade_options,
        is_extended_hours,
        schedule_mode: mode.as_str().to_string(),
    }
}

/// Classify current US Equity/Options market session as [`OcoMarketSession`] honoring NYSE holidays.
pub fn infer_us_market_session(now_utc: DateTime<Utc>, mode: ScheduleMode) -> OcoMarketSession {
    let clock = evaluate_us_market_clock(now_utc, mode);
    match clock.session_phase.as_str() {
        "pre_market" => OcoMarketSession::PreMarket,
        "regular" => OcoMarketSession::Regular,
        "after_hours" => OcoMarketSession::AfterHours,
        "maintenance_break" => OcoMarketSession::MaintenanceBreak,
        "overnight" => OcoMarketSession::Overnight,
        _ => OcoMarketSession::Closed,
    }
}

/// Merge a broker-reported clock snapshot (`timestamp`, `is_open`, `next_open`, `next_close`)
/// with QuantVibe's deterministic 23/5 (or configured) US market hours engine.
pub fn merge_broker_clock_with_schedule(
    timestamp_rfc3339: &str,
    broker_is_open: bool,
    broker_next_open_rfc3339: Option<&str>,
    broker_next_close_rfc3339: Option<&str>,
    mode: ScheduleMode,
) -> Result<MarketClock, GatewayError> {
    let parsed_now = DateTime::parse_from_rfc3339(timestamp_rfc3339.trim())
        .map_err(|e| {
            GatewayError::Parse(format!(
                "invalid broker clock timestamp {timestamp_rfc3339:?}: {e}"
            ))
        })?
        .with_timezone(&Utc);

    let mut clock = evaluate_us_market_clock(parsed_now, mode);
    let mut broker_next_open_ny_date: Option<NaiveDate> = None;
    if let Some(raw_open) = broker_next_open_rfc3339.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(dt) = DateTime::parse_from_rfc3339(raw_open) {
            let utc = dt.with_timezone(&Utc);
            broker_next_open_ny_date = Some(utc.with_timezone(&New_York).date_naive());
            clock.next_open_utc = fmt_utc_rfc3339(utc);
        }
    }
    if let Some(raw_close) = broker_next_close_rfc3339
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(dt) = DateTime::parse_from_rfc3339(raw_close) {
            clock.next_close_utc = fmt_utc_rfc3339(dt.with_timezone(&Utc));
        }
    }

    clock.is_open = broker_is_open;
    if broker_is_open {
        clock.session_phase = "regular".to_string();
        clock.can_trade_equities = true;
        clock.can_trade_options = true;
        clock.is_extended_hours = false;
    } else if clock.session_phase == "regular" {
        // Broker reports regular session closed during normal RTH (e.g. unscheduled halt/holiday) -> fail closed.
        clock.session_phase = "closed".to_string();
        clock.can_trade_equities = false;
        clock.can_trade_options = false;
        clock.is_extended_hours = false;
    } else if let Some(next_open_d) = broker_next_open_ny_date {
        // Cross-check broker's next_open date against the local calendar to fail-closed on
        // unscheduled full-day exchange holidays (e.g. future National Days of Mourning).
        let ny_now = parsed_now.with_timezone(&New_York);
        let ny_date = ny_now.date_naive();
        let ny_time = ny_now.time();
        let unscheduled_today_closed =
            (clock.session_phase == "pre_market"
                || (clock.session_phase == "overnight" && ny_time < t_hms(4, 0)))
                && next_open_d > ny_date;
        let unscheduled_tomorrow_closed = (clock.session_phase == "maintenance_break"
            || (clock.session_phase == "overnight" && ny_time >= t_hms(20, 0)))
            && ny_date.succ_opt().is_some_and(|tom| next_open_d > tom);
        if unscheduled_today_closed || unscheduled_tomorrow_closed {
            clock.session_phase = "closed".to_string();
            clock.can_trade_equities = false;
            clock.can_trade_options = false;
            clock.is_extended_hours = false;
        }
    }

    Ok(clock)
}

/// Evaluate the live US market clock using the native system UTC clock.
#[cfg(feature = "native")]
pub fn current_us_market_clock(mode: ScheduleMode) -> MarketClock {
    evaluate_us_market_clock(Utc::now(), mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s)
            .expect("valid RFC3339 UTC test timestamp")
            .with_timezone(&Utc)
    }

    #[test]
    fn sunday_2141_et_evaluates_as_overnight_equities_only() {
        // Sunday 2026-12-06 21:41:50 EST == 2026-12-07T02:41:50Z
        let clock = evaluate_us_market_clock(
            parse_utc("2026-12-07T02:41:50Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(clock.timestamp_utc, "2026-12-07T02:41:50Z");
        assert_eq!(clock.session_phase, "overnight");
        assert!(!clock.is_open);
        assert!(clock.can_trade_equities);
        assert!(!clock.can_trade_options);
        assert!(clock.is_extended_hours);
        assert_eq!(clock.schedule_mode, "23_5");
        assert_eq!(clock.next_open_utc, "2026-12-07T14:30:00Z");
        assert_eq!(clock.next_close_utc, "2026-12-07T21:00:00Z");
    }

    #[test]
    fn regular_pre_market_after_hours_and_maintenance_break_23_5() {
        // Monday 2026-12-07 EST (UTC-5):
        // Pre-market: 07:30 ET == 12:30Z
        let pre = evaluate_us_market_clock(
            parse_utc("2026-12-07T12:30:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(pre.session_phase, "pre_market");
        assert!(!pre.is_open);
        assert!(pre.can_trade_equities);
        assert!(!pre.can_trade_options);
        assert!(pre.is_extended_hours);
        assert_eq!(pre.next_open_utc, "2026-12-07T14:30:00Z");
        assert_eq!(pre.next_close_utc, "2026-12-07T21:00:00Z");

        // Regular: 11:00 ET == 16:00Z
        let reg = evaluate_us_market_clock(
            parse_utc("2026-12-07T16:00:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(reg.session_phase, "regular");
        assert!(reg.is_open);
        assert!(reg.can_trade_equities);
        assert!(reg.can_trade_options);
        assert!(!reg.is_extended_hours);
        assert_eq!(reg.next_open_utc, "2026-12-08T14:30:00Z");
        assert_eq!(reg.next_close_utc, "2026-12-07T21:00:00Z");

        // After-hours: 18:00 ET == 23:00Z
        let ah = evaluate_us_market_clock(
            parse_utc("2026-12-07T23:00:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(ah.session_phase, "after_hours");
        assert!(!ah.is_open);
        assert!(ah.can_trade_equities);
        assert!(!ah.can_trade_options);
        assert!(ah.is_extended_hours);
        assert_eq!(ah.next_open_utc, "2026-12-08T14:30:00Z");
        assert_eq!(ah.next_close_utc, "2026-12-08T21:00:00Z");

        // Daily Maintenance Break: Monday 20:30 ET == Tuesday 01:30Z
        let mb = evaluate_us_market_clock(
            parse_utc("2026-12-08T01:30:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(mb.session_phase, "maintenance_break");
        assert!(!mb.is_open);
        assert!(!mb.can_trade_equities);
        assert!(!mb.can_trade_options);
        assert!(!mb.is_extended_hours);

        // Same instant (20:30 ET) under 24_5_ats has ZERO daily break -> overnight!
        let ats = evaluate_us_market_clock(
            parse_utc("2026-12-08T01:30:00Z"),
            ScheduleMode::Mode24_5Ats,
        );
        assert_eq!(ats.session_phase, "overnight");
        assert!(ats.can_trade_equities);
        assert!(!ats.can_trade_options);
        assert!(ats.is_extended_hours);
        assert_eq!(ats.schedule_mode, "24_5_ats");

        // Same instant under legacy_16h -> closed!
        let leg = evaluate_us_market_clock(
            parse_utc("2026-12-08T01:30:00Z"),
            ScheduleMode::Legacy16h,
        );
        assert_eq!(leg.session_phase, "closed");
        assert!(!leg.can_trade_equities);
        assert_eq!(leg.schedule_mode, "legacy_16h");
    }

    #[test]
    fn saturday_nyse_holidays_and_early_close_half_day() {
        // Saturday 2026-12-12 12:00 ET == 17:00Z -> closed
        let sat = evaluate_us_market_clock(
            parse_utc("2026-12-12T17:00:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(sat.session_phase, "closed");
        assert!(!sat.is_open);
        assert!(!sat.can_trade_equities);
        assert!(!sat.can_trade_options);

        // NYSE Independence Day observed 2026-07-03 (Friday, since July 4 2026 is Saturday)
        // 11:00 EDT == 15:00Z -> closed
        assert!(!is_xnys_session(NaiveDate::from_ymd_opt(2026, 7, 3).unwrap()));
        let jul3 = evaluate_us_market_clock(
            parse_utc("2026-07-03T15:00:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(jul3.session_phase, "closed");
        assert!(!jul3.can_trade_equities);
        assert_eq!(jul3.next_open_utc, "2026-07-06T13:30:00Z"); // Monday July 6 09:30 EDT

        // NYSE Christmas Day 2026-12-25 (Friday) 11:00 EST == 16:00Z -> closed
        assert!(!is_xnys_session(NaiveDate::from_ymd_opt(2026, 12, 25).unwrap()));
        let xmas = evaluate_us_market_clock(
            parse_utc("2026-12-25T16:00:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(xmas.session_phase, "closed");
        assert!(!xmas.can_trade_equities);
        assert_eq!(xmas.next_open_utc, "2026-12-28T14:30:00Z"); // Monday Dec 28 09:30 EST

        // Early-close half-day: Black Friday 2026-11-27 (closes 13:00 ET, after-hours 13:00-17:00 ET)
        assert_eq!(
            xnys_close_local_time(NaiveDate::from_ymd_opt(2026, 11, 27).unwrap()),
            Some(t_hms(13, 0))
        );
        // 12:30 EST == 17:30Z -> regular
        let bf_reg = evaluate_us_market_clock(
            parse_utc("2026-11-27T17:30:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(bf_reg.session_phase, "regular");
        assert!(bf_reg.is_open);
        assert!(bf_reg.can_trade_options);
        assert_eq!(bf_reg.next_close_utc, "2026-11-27T18:00:00Z");

        // 13:30 EST == 18:30Z -> after_hours (equities only, options closed!)
        let bf_ah = evaluate_us_market_clock(
            parse_utc("2026-11-27T18:30:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(bf_ah.session_phase, "after_hours");
        assert!(!bf_ah.is_open);
        assert!(bf_ah.can_trade_equities);
        assert!(!bf_ah.can_trade_options);
        assert!(bf_ah.is_extended_hours);

        // 17:30 EST == 22:30Z -> closed (half-day after-hours ended at 17:00 ET; tomorrow is Sat)
        let bf_closed = evaluate_us_market_clock(
            parse_utc("2026-11-27T22:30:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(bf_closed.session_phase, "closed");
        assert!(!bf_closed.can_trade_equities);

        // Early-close half-day: Christmas Eve 2026-12-24 (Thu) closes at 13:00 ET
        assert_eq!(
            xnys_close_local_time(NaiveDate::from_ymd_opt(2026, 12, 24).unwrap()),
            Some(t_hms(13, 0))
        );
    }

    #[test]
    fn holiday_sunday_does_not_open_overnight_until_monday_2100_et() {
        // Sunday 2026-09-06 21:30 EDT (2026-09-07T01:30:00Z) before Labor Day Monday 2026-09-07 -> closed!
        let sun_before_labor_day = evaluate_us_market_clock(
            parse_utc("2026-09-07T01:30:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(sun_before_labor_day.session_phase, "closed");
        assert!(!sun_before_labor_day.can_trade_equities);

        // Monday 2026-09-07 (Labor Day) 21:30 EDT (2026-09-08T01:30:00Z) -> tomorrow Tuesday is trading day -> overnight!
        let mon_evening_labor_day = evaluate_us_market_clock(
            parse_utc("2026-09-08T01:30:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(mon_evening_labor_day.session_phase, "overnight");
        assert!(mon_evening_labor_day.can_trade_equities);
        assert!(!mon_evening_labor_day.can_trade_options);
    }

    #[test]
    fn merge_broker_clock_preserves_23_5_overnight_and_fails_closed_on_unexpected_rth_halt() {
        // Sunday 21:41 ET with Alpaca reporting is_open=false -> overnight equities allowed
        let merged = merge_broker_clock_with_schedule(
            "2026-12-06T21:41:50-05:00",
            false,
            Some("2026-12-07T09:30:00-05:00"),
            Some("2026-12-07T16:00:00-05:00"),
            ScheduleMode::Mode23_5,
        )
        .unwrap();
        assert_eq!(merged.session_phase, "overnight");
        assert!(!merged.is_open);
        assert!(merged.can_trade_equities);
        assert!(!merged.can_trade_options);
        assert!(merged.is_extended_hours);
        assert_eq!(merged.next_open_utc, "2026-12-07T14:30:00Z");
        assert_eq!(merged.next_close_utc, "2026-12-07T21:00:00Z");

        // Unexpected broker closure during weekday 11:00 ET -> fails closed!
        let halted = merge_broker_clock_with_schedule(
            "2026-12-07T11:00:00-05:00",
            false,
            Some("2026-12-08T09:30:00-05:00"),
            Some("2026-12-08T16:00:00-05:00"),
            ScheduleMode::Mode23_5,
        )
        .unwrap();
        assert_eq!(halted.session_phase, "closed");
        assert!(!halted.is_open);
        assert!(!halted.can_trade_equities);
        assert!(!halted.can_trade_options);
    }

    #[test]
    fn dst_spring_forward_and_fall_back_sunday_overnight_transitions() {
        // 2026-03-08 is US DST spring-forward Sunday (EDT = UTC-4 after 02:00).
        // Sunday 20:59 EDT == 2026-03-09T00:59:00Z -> closed (23/5 opens at 21:00 EDT)
        let before_edt = evaluate_us_market_clock(
            parse_utc("2026-03-09T00:59:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(before_edt.session_phase, "closed");

        // Sunday 21:00 EDT == 2026-03-09T01:00:00Z -> overnight!
        let open_edt = evaluate_us_market_clock(
            parse_utc("2026-03-09T01:00:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(open_edt.session_phase, "overnight");
        assert_eq!(open_edt.next_open_utc, "2026-03-09T13:30:00Z"); // 09:30 EDT

        // 2026-11-01 is US DST fall-back Sunday (EST = UTC-5 after 02:00).
        // Sunday 21:00 EST == 2026-11-02T02:00:00Z -> overnight!
        let open_est = evaluate_us_market_clock(
            parse_utc("2026-11-02T02:00:00Z"),
            ScheduleMode::Mode23_5,
        );
        assert_eq!(open_est.session_phase, "overnight");
        assert_eq!(open_est.next_open_utc, "2026-11-02T14:30:00Z"); // 09:30 EST
    }

    #[test]
    fn merge_broker_clock_fails_closed_on_unscheduled_exchange_holiday() {
        // Suppose Thu 2027-03-11 is an unscheduled NYSE closure (broker next_open is Fri 2027-03-12).
        // 1. Pre-market 07:30 ET on 2027-03-11 -> MUST fail closed (NOT pre_market!).
        let pre_holiday = merge_broker_clock_with_schedule(
            "2027-03-11T07:30:00-05:00",
            false,
            Some("2027-03-12T09:30:00-05:00"),
            Some("2027-03-12T16:00:00-05:00"),
            ScheduleMode::Mode23_5,
        )
        .unwrap();
        assert_eq!(pre_holiday.session_phase, "closed");
        assert!(!pre_holiday.can_trade_equities);
        assert!(!pre_holiday.is_extended_hours);

        // 2. Early-morning 02:00 ET on 2027-03-11 -> MUST fail closed (NOT overnight!).
        let am_holiday = merge_broker_clock_with_schedule(
            "2027-03-11T02:00:00-05:00",
            false,
            Some("2027-03-12T09:30:00-05:00"),
            Some("2027-03-12T16:00:00-05:00"),
            ScheduleMode::Mode23_5,
        )
        .unwrap();
        assert_eq!(am_holiday.session_phase, "closed");
        assert!(!am_holiday.can_trade_equities);
        assert!(!am_holiday.is_extended_hours);

        // 3. Prior evening Wed 2027-03-10 21:30 ET (next_open skips Thu -> Fri 2027-03-12) -> closed!
        let eve_holiday = merge_broker_clock_with_schedule(
            "2027-03-10T21:30:00-05:00",
            false,
            Some("2027-03-12T09:30:00-05:00"),
            Some("2027-03-12T16:00:00-05:00"),
            ScheduleMode::Mode23_5,
        )
        .unwrap();
        assert_eq!(eve_holiday.session_phase, "closed");
        assert!(!eve_holiday.can_trade_equities);
        assert!(!eve_holiday.is_extended_hours);

        // Good Friday parity check (2025-04-18, 2026-04-03, 2027-03-26) + Jimmy Carter mourning (2025-01-09)
        for (y, m, d) in [(2025, 1, 9), (2025, 4, 18), (2026, 4, 3), (2027, 3, 26)] {
            assert!(
                !is_xnys_session(NaiveDate::from_ymd_opt(y, m, d).unwrap()),
                "{y}-{m:02}-{d:02} must be an NYSE holiday"
            );
        }
    }
}
