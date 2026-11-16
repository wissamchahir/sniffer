use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::time;

const FIRST_YEAR: i64 = 1900;
const LAST_YEAR: i64 = 9999;
const TWO_DIGIT_YEAR_REACH: i64 = 50;
const FEBRUARY: u8 = 1;
const MONTHS: [(&str, i64); 12] = [
    ("Jan", 31),
    ("Feb", 28),
    ("Mar", 31),
    ("Apr", 30),
    ("May", 31),
    ("Jun", 30),
    ("Jul", 31),
    ("Aug", 31),
    ("Sep", 30),
    ("Oct", 31),
    ("Nov", 30),
    ("Dec", 31),
];
const WEEK_FROM_THE_UNIX_EPOCH: [(&str, &str); 7] = [
    ("Thu", "Thursday"),
    ("Fri", "Friday"),
    ("Sat", "Saturday"),
    ("Sun", "Sunday"),
    ("Mon", "Monday"),
    ("Tue", "Tuesday"),
    ("Wed", "Wednesday"),
];

enum Year {
    Whole(i64),
    LastTwoDigits(i64),
}

struct DateFields {
    weekday: usize,
    day: u8,
    month: u8,
    year: Year,
    clock: i64,
}

fn date_fields(text: &str) -> Option<DateFields> {
    let fields: Vec<&str> = text.split(' ').collect();
    let (weekday, day, month, year, clock) = match fields.as_slice() {
        [weekday, day, month, year, clock, "GMT"] => (
            short_day(weekday.strip_suffix(',')?)?,
            digits(day, 2)?,
            month_number(month)?,
            Year::Whole(digits(year, 4)?),
            clock,
        ),
        [weekday, date, clock, "GMT"] => match date.split('-').collect::<Vec<_>>().as_slice() {
            [day, month, year] => (
                long_day(weekday.strip_suffix(',')?)?,
                digits(day, 2)?,
                month_number(month)?,
                Year::LastTwoDigits(digits(year, 2)?),
                clock,
            ),
            _ => return None,
        },
        [weekday, month, "", day, clock, year] => (
            short_day(weekday)?,
            digits(day, 1)?,
            month_number(month)?,
            Year::Whole(digits(year, 4)?),
            clock,
        ),
        [weekday, month, day, clock, year] => (
            short_day(weekday)?,
            digits(day, 2)?,
            month_number(month)?,
            Year::Whole(digits(year, 4)?),
            clock,
        ),
        _ => return None,
    };
    Some(DateFields {
        weekday,
        day,
        month,
        year,
        clock: seconds_of_day(clock)?,
    })
}

pub(super) fn http_date(text: &str, received: SystemTime) -> Option<SystemTime> {
    let fields = date_fields(text)?;
    let year = match fields.year {
        Year::Whole(year) => year,
        Year::LastTwoDigits(last_two_digits) => {
            let received_seconds = match received.duration_since(UNIX_EPOCH) {
                Ok(after) => i64::try_from(after.as_secs()).ok()?,
                Err(before) => i64::try_from(before.duration().as_secs())
                    .ok()?
                    .checked_neg()?,
            };
            (FIRST_YEAR..=LAST_YEAR)
                .rev()
                .filter(|year| year % 100 == last_two_digits)
                .find(|year| {
                    days_in_month(*year, fields.month)
                        .is_some_and(|days| i64::from(fields.day) <= days)
                        && seconds_since_epoch(
                            year.saturating_sub(TWO_DIGIT_YEAR_REACH),
                            fields.month,
                            fields.day,
                            fields.clock,
                        ) <= received_seconds
                })?
        }
    };
    if year < FIRST_YEAR
        || fields.day < 1
        || i64::from(fields.day) > days_in_month(year, fields.month)?
    {
        return None;
    }
    let midnight = seconds_since_epoch(year, fields.month, fields.day, 0);
    if usize::try_from(midnight.div_euclid(time::SECONDS_PER_DAY).rem_euclid(7)).ok()?
        != fields.weekday
    {
        return None;
    }
    let seconds = midnight.saturating_add(fields.clock);
    match u64::try_from(seconds) {
        Ok(after) => UNIX_EPOCH.checked_add(Duration::from_secs(after)),
        Err(_) => UNIX_EPOCH.checked_sub(Duration::from_secs(seconds.unsigned_abs())),
    }
}

fn short_day(text: &str) -> Option<usize> {
    WEEK_FROM_THE_UNIX_EPOCH
        .iter()
        .position(|(short, _)| *short == text)
}

fn long_day(text: &str) -> Option<usize> {
    WEEK_FROM_THE_UNIX_EPOCH
        .iter()
        .position(|(_, long)| *long == text)
}

fn month_number(text: &str) -> Option<u8> {
    MONTHS
        .iter()
        .zip(0..)
        .find_map(|((name, _), number)| (*name == text).then_some(number))
}

fn digits<Number>(text: &str, width: usize) -> Option<Number>
where
    Number: FromStr,
{
    if text.len() != width || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn seconds_of_day(clock: &str) -> Option<i64> {
    match clock.split(':').collect::<Vec<_>>().as_slice() {
        [hour, minute, second] => {
            let (hour_number, minute_number, second_number): (i64, i64, i64) =
                (digits(hour, 2)?, digits(minute, 2)?, digits(second, 2)?);
            (hour_number <= 23 && minute_number <= 59 && second_number <= 60).then_some(
                hour_number
                    .saturating_mul(time::SECONDS_PER_HOUR)
                    .saturating_add(minute_number.saturating_mul(time::SECONDS_PER_MINUTE))
                    .saturating_add(second_number),
            )
        }
        _ => None,
    }
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: u8) -> Option<i64> {
    MONTHS
        .get(usize::from(month))
        .map(|(_, days)| days.saturating_add(i64::from(month == FEBRUARY && is_leap(year))))
}

fn seconds_since_epoch(year: i64, month: u8, day: u8, clock: i64) -> i64 {
    let one_based_month = month.saturating_add(1);
    time::days_of_date(time::Date {
        year,
        month: one_based_month,
        day,
    })
    .saturating_mul(time::SECONDS_PER_DAY)
    .saturating_add(clock)
}
