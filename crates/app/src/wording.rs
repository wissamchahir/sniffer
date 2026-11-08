use std::time::{Duration, SystemTime};

use sniffer_engine::lists::details::Place;
use sniffer_engine::peers::Traffic;

pub(crate) const UNKNOWN: &str = "Unknown";
pub(crate) const NO_ADAPTER: &str = "No console adapter and no internet connection.";

const UNITS: [(u64, &str); 4] = [
    (24 * 60 * 60, "day"),
    (60 * 60, "hour"),
    (60, "minute"),
    (1, "second"),
];

pub(crate) trait Counted {
    fn number(self) -> u64;
}

impl Counted for u64 {
    fn number(self) -> u64 {
        self
    }
}

impl Counted for usize {
    fn number(self) -> u64 {
        u64::try_from(self).unwrap_or(u64::MAX)
    }
}

pub(crate) fn counted(count: impl Counted, singular: &str, plural: &str) -> String {
    let count = count.number();
    let unit = if count == 1 { singular } else { plural };
    format!("{count} {unit}")
}

pub(crate) fn traffic(traffic: Traffic) -> String {
    let size = match traffic.bytes {
        0..1_000 => format!("{} B", traffic.bytes),
        1_000..1_000_000 => tenths(traffic.bytes, 1_000, "kB"),
        1_000_000..1_000_000_000 => tenths(traffic.bytes, 1_000_000, "MB"),
        _ => tenths(traffic.bytes, 1_000_000_000, "GB"),
    };
    format!("{size}, {}", counted(traffic.packets, "packet", "packets"))
}

fn tenths(bytes: u64, unit: u64, name: &str) -> String {
    let tenths = bytes / (unit / 10);
    format!("{}.{} {name}", tenths / 10, tenths % 10)
}

pub(crate) fn ago(now: SystemTime, then: SystemTime) -> String {
    format!("{} ago", span(now.duration_since(then).unwrap_or_default()))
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

pub(crate) fn utc(time: SystemTime) -> String {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    let (year, month, day) = civil(days);
    format!(
        "{year}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

fn civil(days: u64) -> (u64, u64, u64) {
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

pub(crate) fn as_number(number: u32) -> String {
    format!("AS{number}")
}

pub(crate) fn place_text(place: Option<Place>) -> String {
    match place {
        Some(Place { region, city }) => match (city, region) {
            (Some(city), Some(region)) => format!("{city}, {region}"),
            (Some(text), None) | (None, Some(text)) => text,
            (None, None) => UNKNOWN.to_owned(),
        },
        None => UNKNOWN.to_owned(),
    }
}

pub(crate) fn shown(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\n' => line.push_str("\\n"),
            '\r' => line.push_str("\\r"),
            '\t' => line.push_str("\\t"),
            '\\' => line.push_str("\\\\"),
            character if character.is_control() => line.extend(character.escape_unicode()),
            character => line.push(character),
        }
    }
    line
}

pub(crate) fn credits() -> String {
    sniffer_engine::lists::credits()
        .into_iter()
        .map(|(owner, credit)| format!("{owner}:\n{}", credit.trim_end()))
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use sniffer_engine::lists::details::Place;
    use sniffer_engine::peers::Traffic;

    use super::{ago, as_number, counted, place_text, shown, traffic, utc};

    const NOW: SystemTime = SystemTime::UNIX_EPOCH;

    #[test]
    fn words_a_count_in_its_singular_or_plural() {
        assert_eq!(counted(0_u64, "packet", "packets"), "0 packets");
        assert_eq!(counted(1_u64, "packet", "packets"), "1 packet");
        assert_eq!(counted(2_u64, "packet", "packets"), "2 packets");
        assert_eq!(counted(1_usize, "record", "records"), "1 record");
        assert_eq!(counted(4_usize, "record", "records"), "4 records");
    }

    #[test]
    fn writes_sizes_in_bytes_kilobytes_megabytes_and_gigabytes_with_packets() {
        let written = |bytes, packets| traffic(Traffic { packets, bytes });
        assert_eq!(written(0, 0), "0 B, 0 packets");
        assert_eq!(written(999, 1), "999 B, 1 packet");
        assert_eq!(written(1_000, 2), "1.0 kB, 2 packets");
        assert_eq!(written(11_437, 17), "11.4 kB, 17 packets");
        assert_eq!(written(999_999, 17), "999.9 kB, 17 packets");
        assert_eq!(written(1_000_000, 17), "1.0 MB, 17 packets");
        assert_eq!(written(26_583_120, 17), "26.5 MB, 17 packets");
        assert_eq!(written(1_000_000_000, 17), "1.0 GB, 17 packets");
        assert_eq!(written(4_512_000_000, 17), "4.5 GB, 17 packets");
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
    fn writes_an_as_number_with_its_prefix() {
        assert_eq!(as_number(64_512), "AS64512");
        assert_eq!(as_number(0), "AS0");
        assert_eq!(as_number(4_294_967_295), "AS4294967295");
    }

    #[test]
    fn names_a_place_by_its_city_and_region_or_unknown() {
        let place = |region: Option<&str>, city: Option<&str>| {
            place_text(Some(Place {
                region: region.map(str::to_owned),
                city: city.map(str::to_owned),
            }))
        };
        assert_eq!(
            [
                place(Some("Île-de-France"), Some("Paris")),
                place(None, Some("Singapore (Bishan)")),
                place(Some("Uusimaa"), None),
                place(None, None),
            ],
            [
                "Paris, Île-de-France",
                "Singapore (Bishan)",
                "Uusimaa",
                "Unknown"
            ]
        );
        assert_eq!(place_text(None), "Unknown");
    }

    #[test]
    fn keeps_quotes_and_puts_every_other_control_character_on_one_line() {
        assert_eq!(shown("Bob's \"x\""), "Bob's \"x\"");
        assert_eq!(shown("a\nb\tc\\d"), "a\\nb\\tc\\\\d");
        assert_eq!(shown("a\rb"), "a\\rb");
        assert_eq!(shown("\u{7}"), "\\u{7}");
    }

    #[test]
    fn names_each_credit_owner_once_before_its_text() {
        let text = super::credits();
        assert!(text.contains("DB-IP:\nIP Geolocation by DB-IP"));
        assert_eq!(text.matches("DB-IP:").count(), 1);
        assert!(!text.ends_with('\n'));
    }
}
