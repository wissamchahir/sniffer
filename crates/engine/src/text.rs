use std::fmt;
use std::time::{Duration, SystemTime};

use crate::sizes::Average;
use crate::time::{Date, SECONDS_PER_DAY, SECONDS_PER_HOUR, SECONDS_PER_MINUTE, date_of_days};

#[must_use]
pub fn size(bytes: u64) -> String {
    larger_than_bytes(bytes).unwrap_or_else(|| format!("{bytes} B"))
}

#[must_use]
pub fn average_size(average: Average) -> String {
    larger_than_bytes(average.whole)
        .unwrap_or_else(|| format!("{}.{} B", average.whole, average.tenths))
}

#[must_use]
pub fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::with_capacity(digits.len() + digits.len() / 3);
    for (position, digit) in digits.chars().enumerate() {
        if position > 0 && (digits.len() - position).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

fn larger_than_bytes(bytes: u64) -> Option<String> {
    match bytes {
        0..1_000 => None,
        1_000..1_000_000 => Some(tenths(bytes, 1_000, "kB")),
        1_000_000..1_000_000_000 => Some(tenths(bytes, 1_000_000, "MB")),
        _ => Some(tenths(bytes, 1_000_000_000, "GB")),
    }
}

fn tenths(bytes: u64, unit: u64, name: &str) -> String {
    let tenths = bytes / (unit / 10);
    format!("{}.{} {name}", tenths / 10, tenths % 10)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareAddress(pub [u8; 6]);

impl HardwareAddress {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut digits = Vec::with_capacity(12);
        if text.contains(':') || text.contains('-') {
            let pieces: Vec<&str> = text.split([':', '-']).collect();
            if pieces.len() != 6 {
                return None;
            }
            for piece in pieces {
                if piece.is_empty() || piece.len() > 2 {
                    return None;
                }
                if piece.len() == 1 {
                    digits.push(b'0');
                }
                digits.extend_from_slice(piece.as_bytes());
            }
        } else if text.contains('.') {
            let groups: Vec<&str> = text.split('.').collect();
            if groups.len() != 3 || groups.iter().any(|group| group.len() != 4) {
                return None;
            }
            for group in groups {
                for pair in group.as_bytes().as_chunks::<2>().0 {
                    digits.extend_from_slice(pair);
                }
            }
        } else {
            if text.len() != 12 {
                return None;
            }
            digits.extend_from_slice(text.as_bytes());
        }
        let mut address = [0; 6];
        for (place, pair) in address.iter_mut().zip(digits.as_chunks::<2>().0) {
            let piece = std::str::from_utf8(pair).ok()?;
            if !piece.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            *place = u8::from_str_radix(piece, 16).ok()?;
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
pub fn shown(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\'' | '"' => line.push(character),
            character => line.extend(character.escape_debug()),
        }
    }
    line
}

#[must_use]
pub fn date(time: SystemTime) -> String {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let days = seconds / SECONDS_PER_DAY.unsigned_abs();
    let date = date_of_days(i64::try_from(days).unwrap_or(i64::MAX));
    format!("{}-{:02}-{:02}", date.year, date.month, date.day)
}

#[must_use]
pub fn utc(time: SystemTime) -> String {
    let (date, hours, minutes, seconds) = date_time(time);
    format!(
        "{}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        date.year, date.month, date.day, hours, minutes, seconds
    )
}

#[must_use]
pub fn rfc3339(time: SystemTime) -> String {
    let (date, hours, minutes, seconds) = date_time(time);
    let nanos = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .subsec_nanos();
    let fraction = (nanos > 0).then(|| {
        let digits = format!("{nanos:09}");
        digits.trim_end_matches('0').to_owned()
    });
    match fraction {
        Some(fraction) => format!(
            "{}-{:02}-{:02}T{:02}:{:02}:{:02}.{fraction}Z",
            date.year, date.month, date.day, hours, minutes, seconds
        ),
        None => format!(
            "{}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            date.year, date.month, date.day, hours, minutes, seconds
        ),
    }
}

fn date_time(time: SystemTime) -> (Date, u64, u64, u64) {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let seconds_per_day = SECONDS_PER_DAY.unsigned_abs();
    let days = seconds / seconds_per_day;
    let rest = seconds % seconds_per_day;
    let date = date_of_days(i64::try_from(days).unwrap_or(i64::MAX));
    let (hour, minute) = (
        SECONDS_PER_HOUR.unsigned_abs(),
        SECONDS_PER_MINUTE.unsigned_abs(),
    );
    (date, rest / hour, rest % hour / minute, rest % minute)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{HardwareAddress, date, grouped, rfc3339, shown, size, utc};

    #[test]
    fn reads_a_hardware_address_with_hexadecimal_digits_only() {
        let sony = Some(HardwareAddress([0xa4, 0xfc, 0x77, 0x01, 0x02, 0x03]));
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
    fn writes_times_in_utc_on_the_gregorian_calendar() {
        let at = |seconds| utc(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(at(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(at(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(at(1_709_251_199), "2024-02-29 23:59:59 UTC");
        assert_eq!(at(1_762_527_385), "2025-11-07 14:56:25 UTC");
        assert_eq!(at(4_107_542_399), "2100-02-28 23:59:59 UTC");
        assert_eq!(at(4_107_542_400), "2100-03-01 00:00:00 UTC");
        assert_eq!(at(13_574_606_400), "2400-02-29 12:00:00 UTC");
        assert_eq!(at(13_606_185_600), "2401-03-01 00:00:00 UTC");
        assert_eq!(
            utc(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
            "1970-01-01 00:00:00 UTC"
        );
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
}
