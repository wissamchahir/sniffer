use std::time::{Duration, SystemTime};

use sniffer_engine::adapter::{ListFailure, NetmaskProblem};
use sniffer_engine::capture::{CaptureFailure, Unopened};
use sniffer_engine::lists::AS_PREFIX;
use sniffer_engine::location::{AsNumber, Place};
use sniffer_engine::peers::Traffic;
use sniffer_engine::recorder::{RecordingError, RecordingFailure};
use sniffer_engine::service::{StartFailure, Step};
use sniffer_engine::time::{SECONDS_PER_DAY, date_of_days};

pub(crate) const UNKNOWN: &str = "Unknown";
pub(crate) const NO_ADAPTER: &str = "No console adapter and no internet connection.";

const UNITS: [(u64, &str); 4] = [
    (SECONDS_PER_DAY.unsigned_abs(), "day"),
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
    let seconds_per_day = SECONDS_PER_DAY.unsigned_abs();
    let days = seconds / seconds_per_day;
    let rest = seconds % seconds_per_day;
    let date = date_of_days(i64::try_from(days).unwrap_or(i64::MAX));
    format!(
        "{}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        date.year,
        date.month,
        date.day,
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

pub(crate) fn as_number(number: AsNumber) -> String {
    format!("{AS_PREFIX}{}", number.number())
}

pub(crate) fn place_text(place: Option<Place>) -> String {
    match place {
        Some(Place { region, city }) => match (city, region) {
            (Some(city), Some(region)) => {
                format!("{}, {}", shown(&city), shown(&region))
            }
            (Some(text), None) | (None, Some(text)) => shown(&text),
            (None, None) => UNKNOWN.to_owned(),
        },
        None => UNKNOWN.to_owned(),
    }
}

pub(crate) fn capture_failure(failure: &CaptureFailure) -> String {
    match failure {
        CaptureFailure::Npcap(message) | CaptureFailure::Panicked(message) => {
            message.text().to_owned()
        }
        CaptureFailure::UnreadableLink(link_type) => {
            format!("Sniffer can't read this adapter's packets, whose link type is {link_type}")
        }
        CaptureFailure::Unopened(Unopened::NotLoaded) => {
            "Sniffer hasn't loaded Npcap yet".to_owned()
        }
        CaptureFailure::Unopened(Unopened::Thread(message)) => {
            format!("Sniffer couldn't start the capture: {}", message.text())
        }
        CaptureFailure::Vanished => "The capture stopped without saying why".to_owned(),
        CaptureFailure::EndedOnItsOwn => "The capture ended on its own".to_owned(),
    }
}

pub(crate) fn listing_failure(failure: &ListFailure) -> String {
    match failure {
        ListFailure::NotLoaded => "Sniffer hasn't loaded Npcap yet".to_owned(),
        ListFailure::Npcap(message) => message.text().to_owned(),
        ListFailure::ConsoleNetmask {
            adapter,
            host,
            problem,
        } => {
            let problem = match problem {
                NetmaskProblem::Missing => "has no netmask".to_owned(),
                NetmaskProblem::Unreadable(netmask) => format!("has the netmask {netmask}"),
            };
            format!(
                "the console adapter {adapter} has the address {host}, which {problem}, \
                 so Sniffer can't tell the console's traffic from this PC's."
            )
        }
    }
}

pub(crate) fn start_failure(failure: &StartFailure) -> String {
    match failure {
        StartFailure::Thread(message) => message.text().to_owned(),
        StartFailure::StoppedBefore(step) => format!("it stopped before {}", step_text(*step)),
        StartFailure::FeedRefused => "the capture feed refused it".to_owned(),
    }
}

fn step_text(step: Step) -> String {
    match step {
        Step::SessionFeed => "the session feed joined it".to_owned(),
        Step::HistoryFeed => "the history feed joined it".to_owned(),
        Step::SavedAdapterChoice => "the saved adapter choice was sent".to_owned(),
        Step::LookupPeers => "the lookup peers joined it".to_owned(),
        Step::ListFeed => "the list feed joined it".to_owned(),
    }
}

pub(crate) fn recording_error(error: &RecordingError) -> String {
    match error {
        RecordingError::Create { path, reason } => {
            format!("Sniffer couldn't create {path}: {}", reason.text())
        }
        RecordingError::Start(error) => {
            format!(
                "Sniffer couldn't start its {} thread: {}",
                error.thread,
                start_failure(&error.failure)
            )
        }
        RecordingError::Stopped(stopped) => {
            format!(
                "Sniffer's {} service stopped: {}",
                stopped.thread, stopped.cause
            )
        }
        RecordingError::Failed(failure) => recording_failure(failure),
    }
}

pub(crate) fn recording_failure(failure: &RecordingFailure) -> String {
    match failure {
        RecordingFailure::Write(message) => {
            format!("Sniffer couldn't write the recording: {}", message.text())
        }
        RecordingFailure::Read(message) => {
            format!("Sniffer couldn't read a note: {}", message.text())
        }
    }
}

pub(crate) fn shown(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\'' | '"' => line.push(character),
            character => line.extend(character.escape_debug()),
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
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use sniffer_engine::adapter::{ListFailure, NetmaskProblem};
    use sniffer_engine::capture::{CaptureFailure, Unopened};
    use sniffer_engine::location::{AsNumber, Place};
    use sniffer_engine::message::Message;
    use sniffer_engine::peers::Traffic;
    use sniffer_engine::recorder::{RecordingError, RecordingFailure};
    use sniffer_engine::service::{StartError, StartFailure, Step};

    use super::{
        ago, as_number, capture_failure, counted, listing_failure, place_text, recording_error,
        recording_failure, shown, start_failure, traffic, utc,
    };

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
    fn words_why_a_recording_failed() {
        assert_eq!(
            recording_failure(&RecordingFailure::Write(Message::new("the disk is full"))),
            "Sniffer couldn't write the recording: the disk is full"
        );
        assert_eq!(
            recording_failure(&RecordingFailure::Read(Message::new("the console is gone"))),
            "Sniffer couldn't read a note: the console is gone"
        );
    }

    #[test]
    fn words_why_a_recording_could_not_start_or_be_kept() {
        assert_eq!(
            recording_error(&RecordingError::Create {
                path: "full.recording".to_owned(),
                reason: Message::new("the disk is full"),
            }),
            "Sniffer couldn't create full.recording: the disk is full"
        );
        assert_eq!(
            recording_error(&RecordingError::Start(StartError {
                thread: "recorder".to_owned(),
                failure: StartFailure::FeedRefused,
            })),
            "Sniffer couldn't start its recorder thread: the capture feed refused it"
        );
        assert_eq!(
            recording_error(&RecordingError::Failed(RecordingFailure::Read(
                Message::new("the console is gone")
            ))),
            "Sniffer couldn't read a note: the console is gone"
        );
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
    fn words_why_a_service_could_not_start() {
        assert_eq!(
            start_failure(&StartFailure::Thread(Message::new(
                "Resource temporarily unavailable (os error 35)"
            ))),
            "Resource temporarily unavailable (os error 35)"
        );
        for (step, sentence) in [
            (Step::SessionFeed, "the session feed joined it"),
            (Step::HistoryFeed, "the history feed joined it"),
            (
                Step::SavedAdapterChoice,
                "the saved adapter choice was sent",
            ),
            (Step::LookupPeers, "the lookup peers joined it"),
            (Step::ListFeed, "the list feed joined it"),
        ] {
            assert_eq!(
                start_failure(&StartFailure::StoppedBefore(step)),
                format!("it stopped before {sentence}")
            );
        }
        assert_eq!(
            start_failure(&StartFailure::FeedRefused),
            "the capture feed refused it"
        );
    }

    #[test]
    fn words_why_a_capture_failed() {
        let sentences = [
            CaptureFailure::Npcap(Message::new("libpcap error: read error")),
            CaptureFailure::UnreadableLink(113),
            CaptureFailure::Unopened(Unopened::NotLoaded),
            CaptureFailure::Unopened(Unopened::Thread(Message::new("no thread"))),
            CaptureFailure::Panicked(Message::new("the capture thread gave up")),
            CaptureFailure::Vanished,
            CaptureFailure::EndedOnItsOwn,
        ]
        .map(|failure| capture_failure(&failure));
        assert_eq!(
            sentences,
            [
                "libpcap error: read error",
                "Sniffer can't read this adapter's packets, whose link type is 113",
                "Sniffer hasn't loaded Npcap yet",
                "Sniffer couldn't start the capture: no thread",
                "the capture thread gave up",
                "The capture stopped without saying why",
                "The capture ended on its own",
            ]
        );
    }

    #[test]
    fn words_why_the_adapter_list_failed() {
        assert_eq!(
            listing_failure(&ListFailure::NotLoaded),
            "Sniffer hasn't loaded Npcap yet"
        );
        assert_eq!(
            listing_failure(&ListFailure::Npcap(Message::new(
                "PacketGetAdapterNames failed"
            ))),
            "PacketGetAdapterNames failed"
        );
        let console = |problem| ListFailure::ConsoleNetmask {
            adapter: "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}".to_owned(),
            host: Ipv4Addr::new(192, 168, 137, 1),
            problem,
        };
        assert_eq!(
            listing_failure(&console(NetmaskProblem::Missing)),
            "the console adapter \\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5} has the address 192.168.137.1, which has no netmask, so Sniffer can't tell the console's traffic from this PC's."
        );
        assert_eq!(
            listing_failure(&console(NetmaskProblem::Unreadable(IpAddr::V4(
                Ipv4Addr::new(255, 0, 255, 0)
            )))),
            "the console adapter \\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5} has the address 192.168.137.1, which has the netmask 255.0.255.0, so Sniffer can't tell the console's traffic from this PC's."
        );
    }

    #[test]
    fn writes_an_as_number_with_its_prefix() {
        assert_eq!(as_number(AsNumber(64_512)), "AS64512");
        assert_eq!(as_number(AsNumber(0)), "AS0");
        assert_eq!(as_number(AsNumber(4_294_967_295)), "AS4294967295");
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
    fn escapes_a_format_character_that_could_reorder_a_line() {
        assert_eq!(shown("a\u{202e}b"), "a\\u{202e}b");
        assert_eq!(shown("a\u{200d}b"), "a\\u{200d}b");
    }

    #[test]
    fn names_each_credit_owner_once_before_its_text() {
        let text = super::credits();
        assert!(text.contains("DB-IP:\nIP Geolocation by DB-IP"));
        assert_eq!(text.matches("DB-IP:").count(), 1);
        assert!(!text.ends_with('\n'));
    }
}
