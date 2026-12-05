use std::io::ErrorKind;
use std::time::{Duration, SystemTime};

use sniffer_engine::http::{HttpsAddress, Unreached};
use sniffer_engine::message::Message;
use sniffer_engine::peers::Traffic;
use sniffer_engine::rates::Rate;
use sniffer_engine::service::{Cause, StartFailure, Step};
use sniffer_engine::sniffer::{Need, StopError, Why};
use sniffer_engine::source::{Origin, Source};
use sniffer_engine::storage::{DatabaseFailure, Problem, ProblemFailure};

use sniffer_engine::formats::{self, FormatChoices, Formats, Numbers};

use super::{
    ago, cause, counted, duration, late, rate, said, shown_path, source, start_failure, stop_error,
    traffic, unreached, why,
};

#[test]
fn words_a_system_code_in_the_systems_words_and_text_as_it_came() {
    #[cfg(windows)]
    assert_eq!(said(&Message::Code(5)), "Access is denied. (os error 5)");
    #[cfg(not(windows))]
    assert_eq!(said(&Message::Code(13)), "Permission denied (os error 13)");
    assert_eq!(
        said(&Message::Kind(ErrorKind::OutOfMemory)),
        "out of memory"
    );
    assert_eq!(
        said(&Message::new("database disk image is malformed")),
        "database disk image is malformed"
    );
}

#[test]
fn words_why_a_server_could_not_be_reached() {
    assert_eq!(
        [
            Unreached::Said(Message::new("0x80072EE7")),
            Unreached::NoStatusCode,
            Unreached::NoNetwork,
        ]
        .iter()
        .map(unreached)
        .collect::<Vec<_>>(),
        [
            "0x80072EE7",
            "WinHTTP gave no status code",
            "Sniffer looks nothing up without a network",
        ]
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
        (Step::SavedDeviceChoice, "the saved device choice was sent"),
        (Step::SavedMirroring, "the saved mirroring choice was sent"),
        (Step::LookupPeers, "the lookup peers joined it"),
        (Step::ListFeed, "the list feed joined it"),
        (Step::LineFeed, "the line feed joined it"),
        (Step::LinePeers, "the line peers joined it"),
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
fn words_why_stopping_fell_short() {
    assert_eq!(
        stop_error(&StopError::Save(Problem::Failed(ProblemFailure::Refused(
            DatabaseFailure::Said(Message::new("disk I/O error"))
        )))),
        "Sniffer couldn't use its storage: disk I/O error"
    );
    assert_eq!(
        stop_error(&StopError::StillRunning("capturing".to_owned())),
        "Sniffer's capturing service didn't stop in time"
    );
}

#[test]
fn words_what_a_command_was_still_waiting_for() {
    let capture = "Sniffer's capture service didn't finish starting within 30 seconds.";
    let lists = "Sniffer's lists service didn't answer in time.";
    let needs = [
        (Need::Started(None), capture),
        (Need::Settled(None), capture),
        (Need::Failed, capture),
        (
            Need::Notebook,
            "Sniffer's storage service didn't answer in time.",
        ),
        (Need::Lists, lists),
        (Need::Refreshed, lists),
        (
            Need::Tried {
                key: "cloudflare".to_owned(),
                from: HttpsAddress::parse("https://example.com/").expect("an HTTPS address"),
            },
            lists,
        ),
        (
            Need::Addresses(Vec::new()),
            "Sniffer's lookups service didn't answer in time.",
        ),
    ];
    for (need, sentence) in needs {
        assert_eq!(late(&need), sentence, "{need:?}");
    }
}

#[test]
fn words_a_notebook_it_cannot_read_as_the_storage_problem() {
    assert_eq!(
        why(&Why::Notebook(Problem::Failed(ProblemFailure::Refused(
            DatabaseFailure::Said(Message::new("disk I/O error"))
        )))),
        "Sniffer couldn't use its storage: disk I/O error"
    );
}

#[test]
fn words_why_a_service_stopped() {
    assert_eq!(
        cause(&Cause::Said(Message::new("the disk vanished"))),
        "the disk vanished"
    );
    assert_eq!(cause(&Cause::Unsaid), "it didn't say why");
}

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
    assert_eq!(counted(0_u64, "packet", "packets"), "0 packets");
    assert_eq!(counted(1_u64, "packet", "packets"), "1 packet");
    assert_eq!(counted(999_u64, "packet", "packets"), "999 packets");
    assert_eq!(counted(1_000_u64, "packet", "packets"), "1,000 packets");
    assert_eq!(counted(1_204_u64, "packet", "packets"), "1,204 packets");
    assert_eq!(
        counted(1_234_567_u64, "packet", "packets"),
        "1,234,567 packets"
    );
    let points = Formats::default().with(FormatChoices {
        numbers: Numbers::PointComma,
        ..FormatChoices::default()
    });
    formats::speaking(points, || {
        assert_eq!(
            counted(1_234_567_u64, "packet", "packets"),
            "1.234.567 packets"
        );
    });
}

#[test]
fn writes_an_age_in_whole_units() {
    let at = |seconds| {
        ago(
            SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
            SystemTime::UNIX_EPOCH,
        )
    };
    assert_eq!(at(0), "0 seconds ago");
    assert_eq!(at(1), "1 second ago");
    assert_eq!(at(61), "1 minute ago");
    assert_eq!(at(3_600), "1 hour ago");
    assert_eq!(at(7_200), "2 hours ago");
    assert_eq!(at(259_200), "3 days ago");
    assert_eq!(
        ago(
            SystemTime::UNIX_EPOCH,
            SystemTime::UNIX_EPOCH + Duration::from_secs(2)
        ),
        "0 seconds ago",
        "a packet stamped after the clock still has an age"
    );
}

#[test]
fn words_traffic_in_its_size_and_count() {
    let written = |bytes, packets| {
        traffic(Traffic {
            packets,
            bytes,
            sizes: None,
        })
    };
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
fn words_a_rate_in_packets_and_bytes_a_second() {
    let written = |packets, bytes| rate(Rate { packets, bytes });
    assert_eq!(written(0, 0), "0 packets/s, 0 B/s");
    assert_eq!(written(1, 999), "1 packet/s, 999 B/s");
    assert_eq!(written(12, 1_437), "12 packets/s, 1.4 kB/s");
    assert_eq!(written(3, 4_512_000), "3 packets/s, 4.5 MB/s");
}

#[test]
fn words_each_origin_and_the_date_a_value_is_from() {
    let as_of = SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_527_385);
    assert_eq!(
        source(Source {
            origin: Origin::Rdap,
            as_of,
        }),
        "from RDAP, 2025-11-07"
    );
    assert_eq!(
        source(Source {
            origin: Origin::ReverseDns,
            as_of,
        }),
        "from reverse DNS, 2025-11-07"
    );
}

#[test]
fn shows_a_path_with_its_backslashes_and_without_its_control_characters() {
    assert_eq!(
        shown_path("C:\\Users\\me\\\u{1b}[2Jlist.txt"),
        "C:\\Users\\me\\\\u{1b}[2Jlist.txt"
    );
}
