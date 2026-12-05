use std::time::{SystemTime, UNIX_EPOCH};

use sniffer_bindings::{
    FILETIME, FileTimeToSystemTime, GetLocaleInfoEx, LOCALE_RETURN_GENITIVE_NAMES, LOCALE_S1159,
    LOCALE_S2359, LOCALE_SABBREVDAYNAME1, LOCALE_SABBREVMONTHNAME1, LOCALE_SDAYNAME1,
    LOCALE_SDECIMAL, LOCALE_SGROUPING, LOCALE_SLONGDATE, LOCALE_SMONTHNAME1, LOCALE_SSHORTDATE,
    LOCALE_SSHORTTIME, LOCALE_STHOUSAND, PCWSTR, PWSTR, SYSTEMTIME,
    SystemTimeToTzSpecificLocalTime,
};

use super::{Civil, Grouping, Locale, MONTHS, MonthNames, Pattern, Region, Separators, WEEKDAYS};
use crate::local_time::Weekday;

const TEXT_CAPACITY: usize = 128;
const INTERVALS_PER_SECOND: u64 = 10_000_000;
const NANOSECONDS_PER_INTERVAL: u32 = 100;
const SECONDS_FROM_1601_TO_1970: u64 = 11_644_473_600;
const BITS_PER_HALF: u32 = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WindowsLocale;

impl Locale for WindowsLocale {
    fn region(&self) -> Region {
        let english = Region::fallback();
        let month =
            |first: i32, flags: i32, fallback: &[String; MONTHS]| names(first, flags, fallback);
        let monday_first = |first: i32, fallback: &[String; WEEKDAYS]| {
            let mut read = names(first, 0, &rotated(fallback));
            read.rotate_right(1);
            read
        };
        Region {
            short_date: pattern(LOCALE_SSHORTDATE).unwrap_or(english.short_date),
            long_date: pattern(LOCALE_SLONGDATE).unwrap_or(english.long_date),
            short_time: pattern(LOCALE_SSHORTTIME).unwrap_or(english.short_time),
            months: MonthNames {
                full: month(LOCALE_SMONTHNAME1, 0, &english.months.full),
                full_genitive: month(
                    LOCALE_SMONTHNAME1,
                    LOCALE_RETURN_GENITIVE_NAMES,
                    &english.months.full_genitive,
                ),
                short: month(LOCALE_SABBREVMONTHNAME1, 0, &english.months.short),
                short_genitive: month(
                    LOCALE_SABBREVMONTHNAME1,
                    LOCALE_RETURN_GENITIVE_NAMES,
                    &english.months.short_genitive,
                ),
            },
            weekdays: super::WeekdayNames {
                full: monday_first(LOCALE_SDAYNAME1, &english.weekdays.full),
                short: monday_first(LOCALE_SABBREVDAYNAME1, &english.weekdays.short),
            },
            morning: text(LOCALE_S1159).unwrap_or(english.morning),
            evening: text(LOCALE_S2359).unwrap_or(english.evening),
            separators: Separators {
                decimal: text(LOCALE_SDECIMAL).unwrap_or(english.separators.decimal),
                thousands: text(LOCALE_STHOUSAND).unwrap_or(english.separators.thousands),
                grouping: text(LOCALE_SGROUPING)
                    .and_then(|grouping| Grouping::parse(&grouping))
                    .unwrap_or(english.separators.grouping),
            },
        }
    }

    fn civil(&self, at: SystemTime) -> Option<Civil> {
        let since = at.duration_since(UNIX_EPOCH).ok()?;
        let intervals = since
            .as_secs()
            .checked_add(SECONDS_FROM_1601_TO_1970)?
            .checked_mul(INTERVALS_PER_SECOND)?
            .checked_add(u64::from(since.subsec_nanos() / NANOSECONDS_PER_INTERVAL))?;
        let file_time = FILETIME {
            dwLowDateTime: u32::try_from(intervals & u64::from(u32::MAX)).ok()?,
            dwHighDateTime: u32::try_from(intervals >> BITS_PER_HALF).ok()?,
        };
        let mut universal = SYSTEMTIME::default();
        let mut local = SYSTEMTIME::default();
        unsafe { FileTimeToSystemTime(&raw const file_time, &raw mut universal) }
            .ok()
            .ok()?;
        unsafe { SystemTimeToTzSpecificLocalTime(None, &raw const universal, &raw mut local) }
            .ok()
            .ok()?;
        Some(Civil {
            year: i64::from(local.wYear),
            month: u8::try_from(local.wMonth).ok()?,
            day: u8::try_from(local.wDay).ok()?,
            weekday: Weekday::after_sunday(i64::from(local.wDayOfWeek))?,
            hour: u8::try_from(local.wHour).ok()?,
            minute: u8::try_from(local.wMinute).ok()?,
            second: u8::try_from(local.wSecond).ok()?,
        })
    }
}

fn rotated(sunday_first: &[String; WEEKDAYS]) -> [String; WEEKDAYS] {
    let mut monday_first = sunday_first.clone();
    monday_first.rotate_left(1);
    monday_first
}

fn names<const COUNT: usize>(
    first: i32,
    flags: i32,
    fallback: &[String; COUNT],
) -> [String; COUNT] {
    let mut read = fallback.clone();
    for (offset, name) in (0_i32..).zip(read.iter_mut()) {
        if let Some(found) = first
            .checked_add(offset)
            .and_then(|field| text(field | flags))
        {
            *name = found;
        }
    }
    read
}

fn pattern(field: i32) -> Option<Pattern> {
    text(field).map(|found| Pattern::read(&found))
}

fn text(field: i32) -> Option<String> {
    let mut buffer = [0_u16; TEXT_CAPACITY];
    let written = unsafe {
        GetLocaleInfoEx(
            PCWSTR::null(),
            field.cast_unsigned(),
            Some(PWSTR(buffer.as_mut_ptr())),
            i32::try_from(buffer.len()).ok()?,
        )
    };
    let length = usize::try_from(written).ok()?.checked_sub(1)?;
    String::from_utf16(buffer.get(..length)?)
        .ok()
        .filter(|found| !found.is_empty())
}
