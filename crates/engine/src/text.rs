use std::fmt::Write as _;
use std::time::SystemTime;
use std::{fmt, str};

use crate::sizes::Average;
use crate::time::{Date, Utc, utc_of, write_decimals};

pub(crate) const HEXADECIMAL_RADIX: u32 = 16;
pub(crate) const BITS_PER_HEXADECIMAL_DIGIT: u32 = HEXADECIMAL_RADIX.ilog2();
const BYTES_PER_KILOBYTE: u64 = 1_000;
const BYTES_PER_MEGABYTE: u64 = 1_000 * BYTES_PER_KILOBYTE;
const BYTES_PER_GIGABYTE: u64 = 1_000 * BYTES_PER_MEGABYTE;
const TENTHS_PER_WHOLE: u64 = 10;
const DIGITS_PER_GROUP: usize = 3;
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
    let mut text =
        String::with_capacity(digits.len().saturating_add(digits.len() / DIGITS_PER_GROUP));
    for (position, digit) in digits.chars().enumerate() {
        if position > 0
            && digits
                .len()
                .saturating_sub(position)
                .is_multiple_of(DIGITS_PER_GROUP)
        {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

fn larger_than_bytes(bytes: u64) -> Option<String> {
    match bytes {
        0..BYTES_PER_KILOBYTE => None,
        BYTES_PER_KILOBYTE..BYTES_PER_MEGABYTE => Some(tenths(bytes, BYTES_PER_KILOBYTE, "kB")),
        BYTES_PER_MEGABYTE..BYTES_PER_GIGABYTE => Some(tenths(bytes, BYTES_PER_MEGABYTE, "MB")),
        _ => Some(tenths(bytes, BYTES_PER_GIGABYTE, "GB")),
    }
}

fn tenths(bytes: u64, unit: u64, name: &str) -> String {
    let tenths = bytes.checked_div(unit / TENTHS_PER_WHOLE).unwrap_or(0);
    format!(
        "{}.{} {name}",
        tenths / TENTHS_PER_WHOLE,
        tenths % TENTHS_PER_WHOLE
    )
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
pub fn date(time: SystemTime) -> String {
    day(utc_of(time).date)
}

#[must_use]
pub fn utc(time: SystemTime) -> String {
    let utc = utc_of(time);
    format!("{} {} UTC", day(utc.date), clock(&utc))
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

fn clock(utc: &Utc) -> String {
    format!("{:02}:{:02}:{:02}", utc.hour, utc.minute, utc.second)
}

fn day(date: Date) -> String {
    format!("{}-{:02}-{:02}", date.year, date.month, date.day)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{HardwareAddress, date, grouped, rfc3339, shown, size, utc};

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
