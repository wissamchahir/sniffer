use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};
use std::{fmt, str};

use crate::block::Subnet;
use crate::formats;
use crate::local_time::LocalTime;
use crate::sizes::Average;
use crate::time::{
    MINUTES_PER_HOUR, SECONDS_PER_DAY, SECONDS_PER_HOUR, SECONDS_PER_MINUTE, utc_of, write_decimals,
};

pub(crate) const HEXADECIMAL_RADIX: u32 = 16;
pub(crate) const BITS_PER_HEXADECIMAL_DIGIT: u32 = HEXADECIMAL_RADIX.ilog2();
const HARDWARE_ADDRESS_OCTETS: usize = 6;
const DIGITS_PER_OCTET: usize = 2;
const HARDWARE_ADDRESS_DIGITS: usize = HARDWARE_ADDRESS_OCTETS * DIGITS_PER_OCTET;
const DOTTED_GROUPS: usize = 3;
const DIGITS_PER_DOTTED_GROUP: usize = HARDWARE_ADDRESS_DIGITS / DOTTED_GROUPS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareAddress(pub [u8; HARDWARE_ADDRESS_OCTETS]);

impl HardwareAddress {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let digits = digits_of(text)?;
        let mut address = [0; HARDWARE_ADDRESS_OCTETS];
        for (place, pair) in address
            .iter_mut()
            .zip(digits.as_chunks::<DIGITS_PER_OCTET>().0)
        {
            let piece = str::from_utf8(pair).ok()?;
            if !piece.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            *place = u8::from_str_radix(piece, HEXADECIMAL_RADIX).ok()?;
        }
        Some(Self(address))
    }
}

impl fmt::Display for HardwareAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [first, second, third, fourth, fifth, sixth] = self.0;
        write!(
            formatter,
            "{first:02X}:{second:02X}:{third:02X}:{fourth:02X}:{fifth:02X}:{sixth:02X}"
        )
    }
}

#[must_use]
pub fn size(bytes: u64) -> String {
    formats::with_current(|formats| formats.size(bytes))
}

#[must_use]
pub fn average_size(average: Average) -> String {
    formats::with_current(|formats| formats.average_size(average))
}

#[must_use]
pub fn grouped(number: u64) -> String {
    formats::with_current(|formats| formats.number(number))
}

#[must_use]
pub fn shown(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\'' | '"' => line.push(character),
            unquoted => line.extend(unquoted.escape_debug()),
        }
    }
    line
}

#[must_use]
pub fn date(day: SystemTime) -> String {
    formats::with_current(|formats| formats.calendar_date(day))
}

#[must_use]
pub fn local_date(time: SystemTime) -> String {
    formats::with_current(|formats| formats.date(time))
}

#[must_use]
pub fn date_time(time: SystemTime) -> String {
    formats::with_current(|formats| formats.date_time(time))
}

#[must_use]
pub fn address(address: IpAddr) -> String {
    formats::with_current(|formats| formats.choices().addresses.address(address))
}

#[must_use]
pub fn own_address(address: IpAddr) -> String {
    formats::with_current(|formats| formats.choices().own().address(address))
}

#[must_use]
pub fn block(block: Subnet) -> String {
    formats::with_current(|formats| formats.choices().addresses.block(block))
}

#[must_use]
pub fn hostname(name: &str) -> String {
    formats::with_current(|formats| formats.choices().addresses.hostname(name))
}

#[must_use]
pub fn local_time(time: LocalTime) -> String {
    formats::with_current(|formats| {
        format!(
            "{} {}, {}",
            formats.weekday(time.weekday),
            formats.time_of_day(time.hour, time.minute),
            utc_offset(time.utc_offset_minutes)
        )
    })
}

fn utc_offset(minutes: i32) -> String {
    let sign = if minutes < 0_i32 { '-' } else { '+' };
    let total = i64::from(minutes.unsigned_abs());
    let hours = total.checked_div(MINUTES_PER_HOUR).unwrap_or_default();
    let rest = total.checked_rem(MINUTES_PER_HOUR).unwrap_or_default();
    match (total, rest) {
        (0, _) => "UTC".to_owned(),
        (_, 0) => format!("UTC{sign}{hours}"),
        _ => format!("UTC{sign}{hours}:{rest:02}"),
    }
}

#[must_use]
pub fn age(since: Duration) -> String {
    let seconds = since.as_secs();
    if seconds == 0 {
        return "now".to_owned();
    }
    short_units(seconds).next().unwrap_or_default()
}

#[must_use]
pub fn stay(stayed: Duration) -> String {
    let parts: Vec<String> = short_units(stayed.as_secs()).take(2).collect();
    if parts.is_empty() {
        "0 s".to_owned()
    } else {
        parts.join(" ")
    }
}

fn short_units(seconds: u64) -> impl Iterator<Item = String> {
    let units = [
        (SECONDS_PER_DAY, "d"),
        (SECONDS_PER_HOUR, "h"),
        (SECONDS_PER_MINUTE, "min"),
        (1, "s"),
    ];
    let mut left = seconds;
    units
        .into_iter()
        .filter_map(move |(unit_seconds, symbol)| {
            let unit = u64::try_from(unit_seconds).ok()?;
            let count = left.checked_div(unit)?;
            left = left.checked_rem(unit)?;
            Some((count, symbol))
        })
        .skip_while(|&(count, _)| count == 0)
        .map(|(count, symbol)| format!("{} {symbol}", grouped(count)))
}

#[must_use]
pub fn rfc3339(time: SystemTime) -> String {
    let mut text = String::new();
    write_rfc3339(time, &mut text);
    text
}

pub(crate) fn write_rfc3339(time: SystemTime, text: &mut String) {
    let utc = utc_of(time);
    write!(
        text,
        "{}-{:02}-{:02}T{:02}:{:02}:{:02}",
        utc.date.year, utc.date.month, utc.date.day, utc.hour, utc.minute, utc.second
    )
    .unwrap_or_default();
    write_decimals(utc.nanosecond, text);
    text.push('Z');
}

fn digits_of(text: &str) -> Option<Vec<u8>> {
    if text.contains(':') || text.contains('-') {
        separated_digits(text)
    } else if text.contains('.') {
        dotted_digits(text)
    } else {
        plain_digits(text)
    }
}

fn separated_digits(text: &str) -> Option<Vec<u8>> {
    let pieces: Vec<&str> = text.split([':', '-']).collect();
    if pieces.len() != HARDWARE_ADDRESS_OCTETS {
        return None;
    }
    let mut digits = Vec::with_capacity(HARDWARE_ADDRESS_DIGITS);
    for piece in pieces {
        if piece.is_empty() || piece.len() > DIGITS_PER_OCTET {
            return None;
        }
        if piece.len() == 1 {
            digits.push(b'0');
        }
        digits.extend_from_slice(piece.as_bytes());
    }
    Some(digits)
}

fn dotted_digits(text: &str) -> Option<Vec<u8>> {
    let groups: Vec<&str> = text.split('.').collect();
    if groups.len() != DOTTED_GROUPS
        || groups
            .iter()
            .any(|group| group.len() != DIGITS_PER_DOTTED_GROUP)
    {
        return None;
    }
    let mut digits = Vec::with_capacity(HARDWARE_ADDRESS_DIGITS);
    for group in groups {
        for pair in group.as_bytes().as_chunks::<DIGITS_PER_OCTET>().0 {
            digits.extend_from_slice(pair);
        }
    }
    Some(digits)
}

fn plain_digits(text: &str) -> Option<Vec<u8>> {
    if text.len() != HARDWARE_ADDRESS_DIGITS {
        return None;
    }
    Some(text.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use std::panic;
    use std::sync::Arc;
    use std::thread;

    use super::{HardwareAddress, date, date_time, grouped, local_date, rfc3339, shown, size};
    use crate::formats::{self, DateZone, FormatChoices, Formats, Numbers, ScriptedLocale};

    #[test]
    fn reads_a_hardware_address_with_hexadecimal_digits_only() {
        let sony = Some(HardwareAddress([0xA4, 0xFC, 0x77, 0x01, 0x02, 0x03]));
        assert_eq!(HardwareAddress::parse("A4:FC:77:01:02:03"), sony);
        assert_eq!(HardwareAddress::parse("a4-fc-77-01-02-03"), sony);
        for refused in [
            "A4:FC:77:01:02",
            "A4:FC:77:01:02:03:04",
            "A4:FC:77:01:02:GG",
            "A4:FC:77:01:02:03:",
            "+A4:FC:77:01:02:03",
        ] {
            assert_eq!(HardwareAddress::parse(refused), None, "{refused}");
        }
    }

    #[test]
    fn reads_a_hardware_address_in_each_written_form() {
        let sony = Some(HardwareAddress([0xA4, 0xFC, 0x77, 0x01, 0x02, 0x03]));
        assert_eq!(HardwareAddress::parse("a4fc.7701.0203"), sony);
        assert_eq!(HardwareAddress::parse("A4FC77010203"), sony);
        assert_eq!(HardwareAddress::parse("A4:FC:77:1:2:3"), sony);
        assert_eq!(HardwareAddress::parse("A4:FC-77:01-02:03"), sony);
        for refused in [
            "a4fc.7701",
            "a4fc.7701.0203.0405",
            "a4f.c7701.0203",
            "A4FC7701020",
            "A4FC7701020304",
            "A4:FC:77::02:03",
            "A4:FC:77:001:02:03",
            "a4fc.7701.02G3",
            "A4FC7701020G",
            "",
        ] {
            assert_eq!(HardwareAddress::parse(refused), None, "{refused}");
        }
    }

    #[test]
    fn writes_a_size_in_whole_bytes_or_one_decimal_of_a_larger_unit() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(999), "999 B");
        assert_eq!(size(1_000), "1.0 kB");
        assert_eq!(size(11_437), "11.4 kB");
        assert_eq!(size(999_999), "999.9 kB");
        assert_eq!(size(1_000_000), "1.0 MB");
        assert_eq!(size(26_583_120), "26.5 MB");
        assert_eq!(size(1_000_000_000), "1.0 GB");
        assert_eq!(size(4_512_000_000), "4.5 GB");
    }

    #[test]
    fn writes_dates_without_a_time_for_a_values_age() {
        let at = |seconds| date(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(at(0), "1970-01-01");
        assert_eq!(at(951_782_400), "2000-02-29");
        assert_eq!(at(1_762_527_385), "2025-11-07");
        assert_eq!(
            date(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
            "1970-01-01"
        );
    }

    #[test]
    fn writes_times_on_the_gregorian_calendar_in_the_zone_the_formats_choose() {
        let in_utc = Formats::default().with(FormatChoices {
            zone: DateZone::Utc,
            ..FormatChoices::default()
        });
        let at = |seconds| date_time(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        formats::speaking(in_utc, || {
            assert_eq!(at(0), "1970-01-01 00:00 UTC");
            assert_eq!(at(951_782_400), "2000-02-29 00:00 UTC");
            assert_eq!(at(1_709_251_199), "2024-02-29 23:59 UTC");
            assert_eq!(at(1_762_527_385), "2025-11-07 14:56 UTC");
            assert_eq!(at(4_107_542_399), "2100-02-28 23:59 UTC");
            assert_eq!(at(4_107_542_400), "2100-03-01 00:00 UTC");
            assert_eq!(at(13_574_606_400), "2400-02-29 12:00 UTC");
            assert_eq!(at(13_606_185_600), "2401-03-01 00:00 UTC");
            assert_eq!(
                date_time(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
                "1970-01-01 00:00 UTC"
            );
        });
        let east = Formats::new(
            FormatChoices::default(),
            Arc::new(ScriptedLocale::default().offset(60)),
        );
        formats::speaking(east, || {
            assert_eq!(at(1_762_556_185), "2025-11-07 23:56");
            assert_eq!(at(1_762_556_400), "2025-11-08 00:00");
            assert_eq!(
                local_date(SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_556_400)),
                "2025-11-08"
            );
            assert_eq!(
                date(SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_556_400)),
                "2025-11-07"
            );
        });
        assert_eq!(at(1_762_556_400), "2025-11-07 23:00");
    }

    #[test]
    fn writes_with_the_formats_a_thread_adopts_until_it_adopts_others() {
        let points = Formats::default().with(FormatChoices {
            numbers: Numbers::PointComma,
            ..FormatChoices::default()
        });
        formats::adopt(points);
        assert_eq!(
            (grouped(1_234_567), size(1_540)),
            ("1.234.567".to_owned(), "1,5 kB".to_owned())
        );
        let other_thread = thread::spawn(|| grouped(1_234_567))
            .join()
            .expect("the thread ends");
        assert_eq!(other_thread, "1,234,567");
        let spoken = panic::catch_unwind(|| {
            formats::speaking(Formats::default(), || -> String {
                panic!("a work that fails")
            })
        });
        assert!(spoken.is_err());
        assert_eq!(grouped(1_234_567), "1.234.567");
        formats::adopt(Formats::default());
        assert_eq!(grouped(1_234_567), "1,234,567");
    }

    #[test]
    fn writes_times_in_rfc_3339_utc() {
        let at = |seconds| rfc3339(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(at(1_709_251_199), "2024-02-29T23:59:59Z");
        assert_eq!(at(1_762_527_385), "2025-11-07T14:56:25Z");
        assert_eq!(at(4_107_542_400), "2100-03-01T00:00:00Z");
        assert_eq!(at(13_574_606_400), "2400-02-29T12:00:00Z");
        assert_eq!(
            rfc3339(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            rfc3339(SystemTime::UNIX_EPOCH + Duration::from_millis(999)),
            "1970-01-01T00:00:00.999Z"
        );
        assert_eq!(
            rfc3339(SystemTime::UNIX_EPOCH + Duration::from_micros(123_456)),
            "1970-01-01T00:00:00.123456Z"
        );
        assert_eq!(
            rfc3339(SystemTime::UNIX_EPOCH + Duration::from_nanos(100)),
            "1970-01-01T00:00:00.0000001Z",
            "the finest step a Windows time keeps"
        );
        assert_eq!(
            rfc3339(SystemTime::UNIX_EPOCH + Duration::from_millis(1_500)),
            "1970-01-01T00:00:01.5Z",
            "trailing zeros are left out"
        );
    }

    #[test]
    fn keeps_quotes_and_puts_every_other_control_character_on_one_line() {
        assert_eq!(shown("Bob's \"x\""), "Bob's \"x\"");
        assert_eq!(shown("a\nb\tc\\d"), "a\\nb\\tc\\\\d");
        assert_eq!(shown("a\rb"), "a\\rb");
        assert_eq!(shown("\u{7}"), "\\u{7}");
    }

    #[test]
    fn escapes_a_format_character_that_could_reorder_a_line() {
        assert_eq!(shown("a\u{202e}b"), "a\\u{202e}b");
        assert_eq!(shown("a\u{200d}b"), "a\\u{200d}b");
    }

    #[test]
    fn groups_a_number_into_thousands() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1,000");
        assert_eq!(grouped(123_456), "123,456");
        assert_eq!(grouped(1_234_567), "1,234,567");
    }

    #[test]
    fn writes_an_age_in_its_largest_whole_unit_and_a_stay_in_its_two_largest() {
        let age_of = |seconds| super::age(Duration::from_secs(seconds));
        let stay_of = |seconds| super::stay(Duration::from_secs(seconds));
        assert_eq!(super::age(Duration::from_millis(900)), "now");
        assert_eq!(age_of(59), "59 s");
        assert_eq!(age_of(60), "1 min");
        assert_eq!(age_of(3_599), "59 min");
        assert_eq!(age_of(7_200), "2 h");
        assert_eq!(age_of(86_399), "23 h");
        assert_eq!(age_of(172_800), "2 d");
        assert_eq!(stay_of(0), "0 s");
        assert_eq!(stay_of(45), "45 s");
        assert_eq!(stay_of(236), "3 min 56 s");
        assert_eq!(stay_of(4_500), "1 h 15 min");
        assert_eq!(stay_of(3_600), "1 h 0 min");
        assert_eq!(stay_of(97_200), "1 d 3 h");
    }
}
