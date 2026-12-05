use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DAYS_FROM_THE_YEAR_ZERO_TO_THE_EPOCH: i64 = 719_468;
const DAYS_PER_ERA: i64 = 146_097;
const YEARS_PER_ERA: i64 = 400;
const DAYS_PER_YEAR: i64 = 365;
const MONTHS_PER_YEAR: i64 = 12;
const YEARS_PER_LEAP_DAY: i64 = 4;
const YEARS_PER_CENTURY: i64 = 100;
const MARCH: i64 = 3;
const DAYS_IN_FOUR_COMMON_YEARS: i64 = 4 * DAYS_PER_YEAR;
const DAYS_IN_A_COMMON_CENTURY: i64 = 36_524;
const LAST_DAY_OF_ERA: i64 = DAYS_PER_ERA - 1;
const MONTHS_PER_MARCH_GROUP: i64 = 5;
const MARCH_GROUP_OFFSET: i64 = 2;
const DAYS_PER_MARCH_GROUP: i64 = 153;
const NANOSECOND_DIGITS: usize = 9;
const DECIMAL_RADIX: u32 = 10;

pub(crate) const SECONDS_PER_MINUTE: i64 = 60;
pub(crate) const MINUTES_PER_HOUR: i64 = 60;
pub(crate) const SECONDS_PER_HOUR: i64 = SECONDS_PER_MINUTE * MINUTES_PER_HOUR;
pub(crate) const SECONDS_PER_DAY: i64 = 86_400;
const UNSIGNED_SECONDS_PER_MINUTE: u64 = SECONDS_PER_MINUTE.unsigned_abs();
const UNSIGNED_SECONDS_PER_HOUR: u64 = SECONDS_PER_HOUR.unsigned_abs();
const UNSIGNED_SECONDS_PER_DAY: u64 = SECONDS_PER_DAY.unsigned_abs();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Date {
    pub year: i64,
    pub month: u8,
    pub day: u8,
}

pub(crate) struct Utc {
    pub date: Date,
    pub hour: u64,
    pub minute: u64,
    pub second: u64,
    pub nanosecond: u32,
}

pub(crate) fn utc_of(time: SystemTime) -> Utc {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let seconds = since.as_secs();
    let rest = seconds % UNSIGNED_SECONDS_PER_DAY;
    Utc {
        date: date_of_days(i64::try_from(seconds / UNSIGNED_SECONDS_PER_DAY).unwrap_or(i64::MAX)),
        hour: rest / UNSIGNED_SECONDS_PER_HOUR,
        minute: rest % UNSIGNED_SECONDS_PER_HOUR / UNSIGNED_SECONDS_PER_MINUTE,
        second: rest % UNSIGNED_SECONDS_PER_MINUTE,
        nanosecond: since.subsec_nanos(),
    }
}

pub(crate) fn write_decimals(nanoseconds: u32, text: &mut String) {
    if nanoseconds == 0 {
        return;
    }
    let mut value = nanoseconds;
    let mut width = NANOSECOND_DIGITS;
    while value.is_multiple_of(DECIMAL_RADIX) {
        value /= DECIMAL_RADIX;
        width = width.saturating_sub(1);
    }
    write!(text, ".{value:0width$}").unwrap_or_default();
}

#[must_use]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the algorithm returns a month from 1 to 12 and a day from 1 to 31"
)]
pub(crate) fn date_of_days(days_since_epoch: i64) -> Date {
    let days = days_since_epoch.saturating_add(DAYS_FROM_THE_YEAR_ZERO_TO_THE_EPOCH);
    let era = days.div_euclid(DAYS_PER_ERA);
    let day_of_era = days.rem_euclid(DAYS_PER_ERA);
    let year_of_era = day_of_era
        .saturating_sub(day_of_era / DAYS_IN_FOUR_COMMON_YEARS)
        .saturating_add(day_of_era / DAYS_IN_A_COMMON_CENTURY)
        .saturating_sub(day_of_era / LAST_DAY_OF_ERA)
        / DAYS_PER_YEAR;
    let day_of_year = day_of_era.saturating_sub(
        DAYS_PER_YEAR
            .saturating_mul(year_of_era)
            .saturating_add(year_of_era / YEARS_PER_LEAP_DAY)
            .saturating_sub(year_of_era / YEARS_PER_CENTURY),
    );
    let month_from_march = MONTHS_PER_MARCH_GROUP
        .saturating_mul(day_of_year)
        .saturating_add(MARCH_GROUP_OFFSET)
        / DAYS_PER_MARCH_GROUP;
    let day = day_of_year
        .saturating_sub(
            DAYS_PER_MARCH_GROUP
                .saturating_mul(month_from_march)
                .saturating_add(MARCH_GROUP_OFFSET)
                / MONTHS_PER_MARCH_GROUP,
        )
        .saturating_add(1);
    let month = month_from_march
        .saturating_add(MARCH)
        .saturating_sub(1)
        .rem_euclid(MONTHS_PER_YEAR)
        .saturating_add(1);
    Date {
        year: year_of_era
            .saturating_add(era.saturating_mul(YEARS_PER_ERA))
            .saturating_add(i64::from(month <= 2)),
        month: month as u8,
        day: day as u8,
    }
}

#[must_use]
pub(crate) fn days_of_date(date: Date) -> i64 {
    let Date { year, month, day } = date;
    let month_number = i64::from(month);
    let day_number = i64::from(day);
    let shifted_year = year.saturating_sub(i64::from(month_number <= 2));
    let era = shifted_year.div_euclid(YEARS_PER_ERA);
    let year_of_era = shifted_year.saturating_sub(era.saturating_mul(YEARS_PER_ERA));
    let month_from_march = month_number
        .saturating_add(MONTHS_PER_YEAR)
        .saturating_sub(MARCH)
        .rem_euclid(MONTHS_PER_YEAR);
    let day_of_year = (DAYS_PER_MARCH_GROUP
        .saturating_mul(month_from_march)
        .saturating_add(MARCH_GROUP_OFFSET)
        / MONTHS_PER_MARCH_GROUP)
        .saturating_add(day_number)
        .saturating_sub(1);
    let day_of_era = year_of_era
        .saturating_mul(DAYS_PER_YEAR)
        .saturating_add(year_of_era / YEARS_PER_LEAP_DAY)
        .saturating_sub(year_of_era / YEARS_PER_CENTURY)
        .saturating_add(day_of_year);
    era.saturating_mul(DAYS_PER_ERA)
        .saturating_add(day_of_era)
        .saturating_sub(DAYS_FROM_THE_YEAR_ZERO_TO_THE_EPOCH)
}

pub(crate) fn seconds_since_epoch(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
}

pub(crate) fn microseconds_since_epoch(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |since| {
        u64::try_from(since.as_micros()).unwrap_or(u64::MAX)
    })
}

pub(crate) fn parse_seconds_since_epoch(text: &str) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_secs(text.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{
        Date, date_of_days, days_of_date, microseconds_since_epoch, parse_seconds_since_epoch,
        seconds_since_epoch,
    };

    fn date(year: i64, month: u8, day: u8) -> Date {
        Date { year, month, day }
    }

    fn days_in_month(year: i64, month: u8) -> u8 {
        let is_leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        match month {
            2 if is_leap_year => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        }
    }

    fn next_day(date: Date) -> Date {
        if date.day < days_in_month(date.year, date.month) {
            Date {
                day: date.day.saturating_add(1),
                ..date
            }
        } else if date.month < 12 {
            Date {
                month: date.month.saturating_add(1),
                day: 1,
                ..date
            }
        } else {
            Date {
                year: date.year.saturating_add(1),
                month: 1,
                day: 1,
            }
        }
    }

    #[test]
    fn each_day_matches_a_calendar_walked_one_day_at_a_time() {
        let mut walked = date(1900, 3, 1);
        for days in -25_508..80_000 {
            assert_eq!(date_of_days(days), walked, "{days}");
            assert_eq!(days_of_date(walked), days, "{walked:?}");
            walked = next_day(walked);
        }
    }

    #[test]
    fn names_the_epoch_a_leap_day_and_a_day_from_march() {
        assert_eq!(date_of_days(0), date(1970, 1, 1));
        assert_eq!(days_of_date(date(1970, 1, 1)), 0);
        assert_eq!(date_of_days(19_782), date(2024, 2, 29));
        assert_eq!(days_of_date(date(2024, 2, 29)), 19_782);
        assert_eq!(date_of_days(19_783), date(2024, 3, 1));
        assert_eq!(days_of_date(date(2024, 3, 1)), 19_783);
        assert_eq!(date_of_days(-1), date(1969, 12, 31));
    }

    #[test]
    fn names_the_century_and_four_hundred_year_boundaries() {
        assert_eq!(date_of_days(11_016), date(2000, 2, 29));
        assert_eq!(days_of_date(date(2000, 2, 29)), 11_016);
        assert_eq!(date_of_days(47_541), date(2100, 3, 1));
        assert_eq!(days_of_date(date(2100, 3, 1)), 47_541);
        assert_eq!(date_of_days(-25_508), date(1900, 3, 1));
        assert_eq!(days_of_date(date(1900, 3, 1)), -25_508);
    }

    #[test]
    fn writes_whole_seconds_since_the_epoch_and_reads_them_back() {
        let time = UNIX_EPOCH + Duration::from_millis(1_793_999_534_250);
        assert_eq!(seconds_since_epoch(time), Some(1_793_999_534));
        assert_eq!(
            parse_seconds_since_epoch("1793999534"),
            Some(UNIX_EPOCH + Duration::from_secs(1_793_999_534))
        );
        assert_eq!(
            seconds_since_epoch(UNIX_EPOCH - Duration::from_secs(1)),
            None
        );
        assert_eq!(parse_seconds_since_epoch("-1"), None);
        assert_eq!(parse_seconds_since_epoch("soon"), None);
    }

    #[test]
    fn counts_microseconds_since_the_epoch_and_none_before_it() {
        let time = UNIX_EPOCH + Duration::from_micros(1_793_999_534_000_007);
        assert_eq!(microseconds_since_epoch(time), 1_793_999_534_000_007);
        assert_eq!(
            microseconds_since_epoch(UNIX_EPOCH - Duration::from_secs(1)),
            0
        );
    }
}
