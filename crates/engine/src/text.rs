use std::time::{Duration, SystemTime};

use crate::time::{Date, SECONDS_PER_DAY, date_of_days};

pub const UNKNOWN: &str = "Unknown";

const UNITS: [(u64, &str); 4] = [
    (SECONDS_PER_DAY.unsigned_abs(), "day"),
    (60 * 60, "hour"),
    (60, "minute"),
    (1, "second"),
];

pub trait Counted {
    fn number(self) -> u64;
}

impl Counted for u64 {
    fn number(self) -> u64 {
        self
    }
}

impl Counted for u32 {
    fn number(self) -> u64 {
        u64::from(self)
    }
}

impl Counted for usize {
    fn number(self) -> u64 {
        u64::try_from(self).unwrap_or(u64::MAX)
    }
}

#[must_use]
pub fn counted(count: impl Counted, singular: &str, plural: &str) -> String {
    let count = count.number();
    let unit = if count == 1 { singular } else { plural };
    format!("{count} {unit}")
}

#[must_use]
pub fn counted_grouped(count: impl Counted, singular: &str, plural: &str) -> String {
    let count = count.number();
    let unit = if count == 1 { singular } else { plural };
    format!("{} {unit}", grouped(count))
}

fn grouped(number: u64) -> String {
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

#[must_use]
pub fn size(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => tenths(bytes, 1_000, "kB"),
        1_000_000..1_000_000_000 => tenths(bytes, 1_000_000, "MB"),
        _ => tenths(bytes, 1_000_000_000, "GB"),
    }
}

fn tenths(bytes: u64, unit: u64, name: &str) -> String {
    let tenths = bytes / (unit / 10);
    format!("{}.{} {name}", tenths / 10, tenths % 10)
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
pub fn ago(now: SystemTime, then: SystemTime) -> String {
    format!("{} ago", span(now.duration_since(then).unwrap_or_default()))
}

#[must_use]
pub fn duration(duration: Duration) -> String {
    let mut seconds = duration.as_secs();
    let mut parts = Vec::new();
    for (size, unit) in UNITS {
        if parts.len() == 2 {
            break;
        }
        let count = seconds / size;
        if count > 0 || (size == 1 && parts.is_empty()) {
            parts.push(counted(count, unit, &format!("{unit}s")));
            seconds %= size;
        }
    }
    parts.join(" ")
}

fn span(duration: Duration) -> String {
    let seconds = duration.as_secs();
    let (size, unit) = UNITS
        .iter()
        .find(|(size, _)| seconds >= *size)
        .copied()
        .unwrap_or((1, "second"));
    counted(seconds / size, unit, &format!("{unit}s"))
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
    (date, rest / 3_600, rest % 3_600 / 60, rest % 60)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{ago, counted, counted_grouped, date, duration, rfc3339, shown, size, utc};

    const NOW: SystemTime = SystemTime::UNIX_EPOCH;

    #[test]
    fn writes_a_duration_in_its_two_largest_units() {
        let at = |seconds| duration(Duration::from_secs(seconds));
        assert_eq!(at(0), "0 seconds");
        assert_eq!(at(1), "1 second");
        assert_eq!(at(59), "59 seconds");
        assert_eq!(at(60), "1 minute");
        assert_eq!(at(61), "1 minute 1 second");
        assert_eq!(at(90), "1 minute 30 seconds");
        assert_eq!(at(3_600), "1 hour");
        assert_eq!(at(3_661), "1 hour 1 minute");
        assert_eq!(at(90_061), "1 day 1 hour");
    }

    #[test]
    fn words_a_count_in_its_singular_or_plural() {
        assert_eq!(counted(0_u64, "packet", "packets"), "0 packets");
        assert_eq!(counted(1_u64, "packet", "packets"), "1 packet");
        assert_eq!(counted(2_u64, "packet", "packets"), "2 packets");
        assert_eq!(counted(1_usize, "record", "records"), "1 record");
        assert_eq!(counted(4_usize, "record", "records"), "4 records");
    }

    #[test]
    fn groups_a_large_count_into_thousands() {
        assert_eq!(counted_grouped(0_u64, "packet", "packets"), "0 packets");
        assert_eq!(counted_grouped(1_u64, "packet", "packets"), "1 packet");
        assert_eq!(counted_grouped(999_u64, "packet", "packets"), "999 packets");
        assert_eq!(
            counted_grouped(1_000_u64, "packet", "packets"),
            "1,000 packets"
        );
        assert_eq!(
            counted_grouped(1_204_u64, "packet", "packets"),
            "1,204 packets"
        );
        assert_eq!(
            counted_grouped(1_234_567_u64, "packet", "packets"),
            "1,234,567 packets"
        );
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
    fn writes_an_age_in_whole_units() {
        let at = |seconds| ago(NOW + Duration::from_secs(seconds), NOW);
        assert_eq!(at(0), "0 seconds ago");
        assert_eq!(at(1), "1 second ago");
        assert_eq!(at(61), "1 minute ago");
        assert_eq!(at(3_600), "1 hour ago");
        assert_eq!(at(7_200), "2 hours ago");
        assert_eq!(at(259_200), "3 days ago");
        assert_eq!(
            ago(NOW, NOW + Duration::from_secs(2)),
            "0 seconds ago",
            "a packet stamped after the clock still has an age"
        );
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
}
