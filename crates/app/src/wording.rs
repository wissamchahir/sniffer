use std::time::SystemTime;

use sniffer_engine::adapter::{ListFailure, NetmaskProblem};
use sniffer_engine::capture::{CaptureFailure, Unopened};
use sniffer_engine::location::{AsNumber, Place};
use sniffer_engine::peers::Traffic;
use sniffer_engine::recorder::{RecordingError, RecordingFailure};
use sniffer_engine::service::{StartFailure, Step};
use sniffer_engine::text::{self, Counted};

pub(crate) const UNKNOWN: &str = text::UNKNOWN;
pub(crate) const NO_ADAPTER: &str = "No console adapter and no internet connection.";

pub(crate) fn counted(count: impl Counted, singular: &str, plural: &str) -> String {
    text::counted(count, singular, plural)
}

pub(crate) fn traffic(traffic: Traffic) -> String {
    traffic.to_string()
}

pub(crate) fn ago(now: SystemTime, then: SystemTime) -> String {
    text::ago(now, then)
}

pub(crate) fn utc(time: SystemTime) -> String {
    text::utc(time)
}

pub(crate) fn as_number(number: AsNumber) -> String {
    number.to_string()
}

pub(crate) fn place_text(place: Option<Place>) -> String {
    place.map_or_else(|| UNKNOWN.to_owned(), |place| place.to_string())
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
    text::shown(text)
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

    use sniffer_engine::adapter::{ListFailure, NetmaskProblem};
    use sniffer_engine::capture::{CaptureFailure, Unopened};
    use sniffer_engine::location::{AsNumber, Place};
    use sniffer_engine::message::Message;
    use sniffer_engine::recorder::{RecordingError, RecordingFailure};
    use sniffer_engine::service::{StartError, StartFailure, Step};

    use super::{
        as_number, capture_failure, listing_failure, place_text, recording_error,
        recording_failure, start_failure,
    };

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
    fn names_each_credit_owner_once_before_its_text() {
        let text = super::credits();
        assert!(text.contains("DB-IP:\nIP Geolocation by DB-IP"));
        assert_eq!(text.matches("DB-IP:").count(), 1);
        assert!(!text.ends_with('\n'));
    }
}
