use std::time::Duration;

use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use super::{Contradiction, HEADING, Measurement, Message, Numbers, RecordingFacts, Refusal};
use crate::VariantArray;

pub(crate) const REPORT: &str = "\
# Analysis of synthetic-lobby.recording

Prose the model skips.

## Session numbers

- Recording: synthetic, lobby.recording, 600.5 s, 41000 packets
- Quiet after: 4.218 s, from 41327 gaps of 23 players, the longest gap between two packets from one player
- Left after: 31.5 s, from 12 silences of 3 players, the longest silence of a player still in the session
- Packets to show: 3 packets, from 48 addresses, one more than the most an address outside the session exchanged
- Stream gap: 0.412 s, from 6 relay streams, the longest gap inside a relay stream
- Stream lasts: 5 s, from 210 service bursts, longer than the longest steady burst of a service
- Together within: 1.85 s, from 19 players, the largest distance between a last packet and the relay stream's start
- Together count: 19 peers, from 1 relay switch, the fewest players seen moving behind one relay
- Voice smallest: 61 bytes, from 30000 packets, the smallest packet with party chat on
- Voice largest: 212 bytes, from 30000 packets, the largest packet with party chat on
- Relaying above: not measured, nothing at the console can prove a peer relay

## Gaps per peer

- Quiet after: 99 s, from 1 line outside the section
";

pub(crate) fn report_with(number: &str, line: Option<&str>) -> String {
    let prefix = format!("- {number}: ");
    let mut is_inside = false;
    REPORT
        .lines()
        .filter_map(|text| {
            is_inside &= !text.starts_with('#');
            is_inside |= text.trim_end() == HEADING;
            if is_inside && text.starts_with(&prefix) {
                line.map(|line| format!("{prefix}{line}"))
            } else {
                Some(text.to_owned())
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn refusal(report: &str) -> Option<Refusal> {
    Numbers::read(report).err()
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the tests compare it with the Option the reader returns"
)]
fn unreadable(line: impl Into<String>) -> Option<Refusal> {
    Some(Refusal::Unreadable(Message::new(line)))
}

#[test]
fn rewrites_only_the_lines_inside_the_section() {
    let report = report_with("Quiet after", Some("1 s, from 1 gap, why"));
    assert!(report.contains("- Quiet after: 1 s, from 1 gap, why"));
    assert!(
        report.contains("- Quiet after: 99 s, from 1 line outside the section"),
        "{report}"
    );
}

#[test]
fn reads_every_number_with_how_it_was_measured() {
    let numbers = Numbers::read(REPORT).expect("the report reads");
    assert_eq!(
        numbers.recording(),
        &RecordingFacts {
            name: "synthetic, lobby.recording".to_owned(),
            length: Duration::from_millis(600_500),
            packets: 41_000,
        }
    );
    assert_eq!(numbers.quiet_after().amount(), Duration::from_millis(4_218));
    assert_eq!(numbers.quiet_after().samples(), 41_327);
    assert_eq!(
        numbers.quiet_after().how(),
        "from 41327 gaps of 23 players, the longest gap between two packets from one player"
    );
    assert_eq!(numbers.left_after().amount(), Duration::from_millis(31_500));
    assert_eq!(numbers.packets_to_show().amount(), 3);
    assert_eq!(numbers.stream_gap().amount(), Duration::from_millis(412));
    assert_eq!(numbers.stream_lasts().amount(), Duration::from_secs(5));
    assert_eq!(
        numbers.together_within().amount(),
        Duration::from_millis(1_850)
    );
    assert_eq!(numbers.together_count().amount(), 19);
    let voice = numbers.voice().expect("voice sizes");
    assert_eq!((voice.smallest.amount(), voice.largest.amount()), (61, 212));
    assert_eq!(numbers.relaying_above(), None);
    let ratio = Numbers::read(&report_with(
        "Relaying above",
        Some("3.5 times, from 2 peers, notes"),
    ))
    .expect("the report reads");
    assert_eq!(
        ratio
            .relaying_above()
            .map(|ratio| ratio.amount().millionths()),
        Some(3_500_000)
    );
}

#[test]
fn refuses_a_report_without_the_section_or_the_recording() {
    assert_eq!(
        Numbers::read("# Analysis\n\nNo numbers.\n"),
        Err(Refusal::NoSection)
    );
    let without = REPORT.replace(
        "- Recording: synthetic, lobby.recording, 600.5 s, 41000 packets\n",
        "",
    );
    assert_eq!(refusal(&without), Some(Refusal::NoRecording));
    for recording in [
        "lobby, 600.5 s",
        "lobby, 600.5 s, many packets",
        "lobby, 600.5, 4 packets",
        " , 600.5 s, 4 packets",
    ] {
        let report = REPORT.replace(
            "synthetic, lobby.recording, 600.5 s, 41000 packets",
            recording,
        );
        assert_eq!(
            refusal(&report),
            unreadable(format!("- Recording: {recording}"))
        );
    }
    for (recording, length, packets) in [
        ("lobby, 0 s, 4 packets", Duration::ZERO, 4),
        (
            "lobby, 600.5 s, 0 packets",
            Duration::from_millis(600_500),
            0,
        ),
    ] {
        let report = REPORT.replace(
            "synthetic, lobby.recording, 600.5 s, 41000 packets",
            recording,
        );
        let numbers = Numbers::read(&report).expect("a zero recording reads");
        assert_eq!(
            (numbers.recording().length, numbers.recording().packets),
            (length, packets)
        );
    }
    assert_eq!(
        refusal(&REPORT.replace("## Session numbers", "## Other")),
        Some(Refusal::NoSection)
    );
}

#[test]
fn names_each_missing_number() {
    for &number in Measurement::VARIANTS {
        assert_eq!(
            Numbers::read(&report_with(&number.to_string(), None)),
            Err(Refusal::Missing(number)),
            "{number}"
        );
    }
    assert_eq!(
        refusal(&report_with("Left after", None)),
        Some(Refusal::Missing(Measurement::LeftAfter))
    );
}

#[test]
fn refuses_a_required_number_nobody_measured_or_measured_from_nothing() {
    let unmeasured = report_with(
        "Stream gap",
        Some("not measured, no relay in the recording"),
    );
    assert_eq!(
        refusal(&unmeasured),
        Some(Refusal::NotMeasured {
            number: Measurement::StreamGap,
            why: Message::new("no relay in the recording"),
        })
    );
    let sampleless = report_with("Quiet after", Some("4 s, from 0 gaps, nothing"));
    assert_eq!(
        refusal(&sampleless),
        Some(Refusal::NoSamples(Measurement::QuietAfter))
    );
}

#[test]
fn runs_without_the_optional_numbers() {
    let mut report = report_with("Voice smallest", Some("not measured, no party chat"));
    report = report.replace(
        "- Voice largest: 212 bytes, from 30000 packets, the largest packet with party chat on",
        "- Voice largest: not measured, no party chat",
    );
    let numbers = Numbers::read(&report).expect("the report reads");
    assert_eq!(numbers.voice(), None);
    assert_eq!(numbers.relaying_above(), None);
}

#[test]
fn refuses_lines_it_cannot_read() {
    for line in [
        "4.218 ms, from 3 gaps, how",
        "-4.218 s, from 3 gaps, how",
        "4,218 s, from 3 gaps, how",
        "4. s, from 3 gaps, how",
        "4.2181234 s, from 3 gaps, how",
        "+4 s, from 3 gaps, how",
        "4.218 s",
        "4.218 s, after 3 gaps",
        "4.218 s, from many gaps",
        "4.218 s, from 3 ",
        "4.218 s, from +3 gaps",
        "4.218 s, from 3 gaps",
        "4.218 s, from 3 gaps, ",
        "4.218 s, from 3 , how",
        "not measured, ",
    ] {
        assert_eq!(
            refusal(&report_with("Quiet after", Some(line))),
            unreadable(format!("- Quiet after: {line}")),
            "{line}"
        );
    }
    for (number, line) in [
        ("Packets to show", "3 peers, from 4 addresses, how"),
        ("Together count", "19peers, from 1 switch, how"),
        ("Voice smallest", "70000 bytes, from 3 packets, how"),
        ("Relaying above", "3 time, from 2 peers, how"),
        ("Voice largest", "not measured,  "),
    ] {
        assert_eq!(
            refusal(&report_with(number, Some(line))),
            unreadable(format!("- {number}: {line}")),
            "{line}"
        );
    }
    let stray = REPORT.replace(
        "Prose the model skips.\n\n## Session numbers\n",
        "## Session numbers\nstray words\n",
    );
    assert_eq!(refusal(&stray), unreadable("stray words"));
}

#[test]
fn reads_only_the_first_session_section_when_a_second_heading_appears() {
    let second = format!(
        "{REPORT}\n## Session numbers\n\n- Quiet after: 30 s, from 9 gaps, of one, again\n"
    );
    let numbers = Numbers::read(&second).expect("the first section reads");
    assert_eq!(numbers.quiet_after().amount(), Duration::from_millis(4_218));
}

#[test]
fn refuses_unknown_and_repeated_numbers() {
    let unknown = REPORT.replace("- Left after:", "- Leaving after:");
    assert_eq!(
        refusal(&unknown),
        Some(Refusal::Unknown(Message::new("Leaving after")))
    );
    let twice = REPORT.replace(
        "- Packets to show:",
        "- Left after: 31.5 s, from 1 silence, again\n- Packets to show:",
    );
    assert_eq!(
        refusal(&twice),
        Some(Refusal::Repeated(Message::new("Left after")))
    );
    let recordings = REPORT.replace(
        "- Left after:",
        "- Recording: other, 1 s, 2 packets\n- Left after:",
    );
    assert_eq!(
        refusal(&recordings),
        Some(Refusal::Repeated(Message::new("Recording")))
    );
}

#[test]
fn refuses_numbers_that_contradict_the_rules() {
    for (number, line, contradiction) in [
        (
            "Stream gap",
            "0 s, from 6 streams, how",
            Contradiction::Zero(Measurement::StreamGap),
        ),
        (
            "Packets to show",
            "0 packets, from 6 addresses, how",
            Contradiction::Zero(Measurement::PacketsToShow),
        ),
        (
            "Quiet after",
            "31.5 s, from 3 gaps, how",
            Contradiction::QuietNotBeforeLeft,
        ),
        (
            "Together count",
            "1 peers, from 1 switch, how",
            Contradiction::TogetherCountUnderTwo,
        ),
        (
            "Stream lasts",
            "29.65 s, from 2 bursts, how",
            Contradiction::SwitchAfterLeft,
        ),
        (
            "Voice smallest",
            "213 bytes, from 3 packets, how",
            Contradiction::VoiceReversed,
        ),
        (
            "Voice smallest",
            "not measured, no party chat",
            Contradiction::HalfTheVoice,
        ),
        (
            "Voice largest",
            "not measured, no party chat",
            Contradiction::HalfTheVoice,
        ),
        (
            "Relaying above",
            "1 times, from 2 peers, how",
            Contradiction::RelayingNotAboveOne,
        ),
    ] {
        let report = report_with(number, Some(line));
        assert_eq!(
            Numbers::read(&report),
            Err(Refusal::Contradicts(contradiction.clone())),
            "{line}"
        );
    }
    Numbers::read(&report_with(
        "Stream lasts",
        Some("29.22 s, from 2 bursts, how"),
    ))
    .expect("a stream that lasts reads");
    let one_size = Numbers::read(&report_with(
        "Voice smallest",
        Some("212 bytes, from 3 packets, all one size"),
    ))
    .expect("a voice stream of one packet size reads");
    assert_eq!(
        one_size
            .voice()
            .map(|voice| (voice.smallest.amount(), voice.largest.amount())),
        Some((212, 212))
    );
}

#[test]
fn refuses_a_relay_switch_that_would_be_seen_after_its_players_leave() {
    let report = report_with(
        "Together count",
        Some("3 peers, from 1 relay switch, the fewest seen"),
    )
    .replace("- Stream lasts: 5 s, ", "- Stream lasts: 29.4 s, ");
    assert!(report.contains("- Stream lasts: 29.4 s, "));
    assert_eq!(
        Numbers::read(&report),
        Err(Refusal::Contradicts(Contradiction::SwitchAfterLeft))
    );
}

#[test]
fn says_which_numbers_the_model_cannot_skip() {
    for (number, is_required) in [
        (Measurement::QuietAfter, true),
        (Measurement::LeftAfter, true),
        (Measurement::PacketsToShow, true),
        (Measurement::StreamGap, true),
        (Measurement::StreamLasts, true),
        (Measurement::TogetherWithin, true),
        (Measurement::TogetherCount, true),
        (Measurement::VoiceSmallest, false),
        (Measurement::VoiceLargest, false),
        (Measurement::RelayingAbove, false),
    ] {
        assert_eq!(number.is_required(), is_required, "{number}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        rng_seed: RngSeed::Fixed(0),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn reads_any_report_without_panicking(report in any::<String>()) {
        let _ = Numbers::read(&report);
    }
}
