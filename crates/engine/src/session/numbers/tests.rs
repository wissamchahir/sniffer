use std::time::Duration;

use crate::test_support::fixed;
use proptest::prelude::*;

use super::{
    Contradiction, HEADING, Measurement, Message, Numbers, RecordingFacts, Refusal, recording_of,
};
use crate::VariantArray as _;

pub(crate) const REPORT: &str = "\
# Analysis of synthetic-lobby.recording

Prose the model skips.

## Session numbers

- Recording: synthetic, lobby.recording, 600.5 s, 41000 packets
- Goodbye size: 67 bytes, from 141 players' last packets from the console, the size of the last packet the console sent to more than half of the players
- Sends before an answer: 3 packets, from 48 peers outside the companies that answered the console, the most packets the console sent one of them before its first answer
- Stream gap: 0.412 s, from 6 relay streams, the longest gap inside a relay stream
- Stream lasts: 5 s, from 210 service bursts, longer than the longest steady burst of a service
- Voice smallest: 61 bytes, from 30000 packets, the smallest packet with party chat on
- Voice largest: 212 bytes, from 30000 packets, the largest packet with party chat on
- Relaying above: not measured, nothing at the console can prove a peer relay

## Gaps per peer

- Stream gap: 99 s, from 1 line outside the section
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
                line.map(|present_line| format!("{prefix}{present_line}"))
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
    let report = report_with("Stream gap", Some("1 s, from 1 gap, why"));
    assert!(report.contains("- Stream gap: 1 s, from 1 gap, why"));
    assert!(
        report.contains("- Stream gap: 99 s, from 1 line outside the section"),
        "{report}"
    );
}

#[test]
fn reads_every_number_with_how_it_was_measured() {
    let numbers = Numbers::read(REPORT).expect("the report reads");
    assert_eq!(
        recording_of(REPORT),
        Ok(RecordingFacts {
            name: "synthetic, lobby.recording".to_owned(),
            length: Duration::from_millis(600_500),
            packets: 41_000,
        })
    );
    assert_eq!(
        numbers
            .sends_before_answer()
            .map(|sends| (sends.amount(), sends.samples())),
        Some((3, 48))
    );
    assert_eq!(numbers.goodbye_size().amount(), 67);
    assert_eq!(numbers.goodbye_size().samples(), 141);
    assert_eq!(
        numbers.goodbye_size().how(),
        "from 141 players' last packets from the console, the size of the last packet the console sent to more than half of the players"
    );
    let relay_stream = numbers.relay_stream().expect("the relay stream numbers");
    assert_eq!(
        (relay_stream.gap.amount(), relay_stream.lasts.amount()),
        (Duration::from_millis(412), Duration::from_secs(5))
    );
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
            .map(|present_ratio| present_ratio.amount().millionths()),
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
        Numbers::read(&report).expect("a zero recording reads");
        let recording_facts = recording_of(&report).expect("the recording line reads");
        assert_eq!(
            (recording_facts.length, recording_facts.packets),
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
        refusal(&report_with("Goodbye size", None)),
        Some(Refusal::Missing(Measurement::GoodbyeSize))
    );
}

#[test]
fn refuses_a_required_number_nobody_measured_or_measured_from_nothing() {
    let unmeasured = report_with("Goodbye size", Some("not measured, nobody left"));
    assert_eq!(
        refusal(&unmeasured),
        Some(Refusal::NotMeasured {
            number: Measurement::GoodbyeSize,
            why: Message::new("nobody left"),
        })
    );
    let sampleless = report_with("Stream gap", Some("4 s, from 0 gaps, nothing"));
    assert_eq!(
        refusal(&sampleless),
        Some(Refusal::NoSamples(Measurement::StreamGap))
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
    for (number, line) in [
        ("Stream gap", "not measured, no playing stretch"),
        ("Stream lasts", "not measured, no home stretch"),
    ] {
        let without = Numbers::read(&report_with(number, Some(line))).expect("the report reads");
        assert_eq!(without.relay_stream(), None, "{number}");
    }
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
            refusal(&report_with("Stream gap", Some(line))),
            unreadable(format!("- Stream gap: {line}")),
            "{line}"
        );
    }
    for (number, line) in [
        ("Sends before an answer", "3 peers, from 4 peers, how"),
        ("Goodbye size", "67 packets, from 4 players, how"),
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
    let second =
        format!("{REPORT}\n## Session numbers\n\n- Stream gap: 30 s, from 9 gaps, of one, again\n");
    let numbers = Numbers::read(&second).expect("the first section reads");
    assert_eq!(
        numbers.relay_stream().map(|stream| stream.gap.amount()),
        Some(Duration::from_millis(412))
    );
}

#[test]
fn refuses_unknown_and_repeated_numbers() {
    let unknown = REPORT.replace("- Goodbye size:", "- Goodbye length:");
    assert_eq!(
        refusal(&unknown),
        Some(Refusal::Unknown(Message::new("Goodbye length")))
    );
    let before_relays_needed_evidence = REPORT.replace(
        "- Voice smallest:",
        "- Together within: 1.85 s, from 19 players, how\n- Voice smallest:",
    );
    assert_eq!(
        refusal(&before_relays_needed_evidence),
        Some(Refusal::Unknown(Message::new("Together within")))
    );
    let twice = REPORT.replace(
        "- Sends before an answer:",
        "- Goodbye size: 67 bytes, from 1 player, again\n- Sends before an answer:",
    );
    assert_eq!(
        refusal(&twice),
        Some(Refusal::Repeated(Message::new("Goodbye size")))
    );
    let recordings = REPORT.replace(
        "- Goodbye size:",
        "- Recording: other, 1 s, 2 packets\n- Goodbye size:",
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
            "Sends before an answer",
            "0 packets, from 6 peers, how",
            Contradiction::Zero(Measurement::SendsBeforeAnswer),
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
            Err(Refusal::Contradicts(contradiction)),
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
fn says_which_numbers_the_model_cannot_skip() {
    for (number, is_required) in [
        (Measurement::GoodbyeSize, true),
        (Measurement::SendsBeforeAnswer, false),
        (Measurement::StreamGap, false),
        (Measurement::StreamLasts, false),
        (Measurement::VoiceSmallest, false),
        (Measurement::VoiceLargest, false),
        (Measurement::RelayingAbove, false),
    ] {
        assert_eq!(number.is_required(), is_required, "{number}");
    }
}

proptest! {
    #![proptest_config(fixed(256))]

    #[test]
    fn reads_any_report_without_panicking(report in any::<String>()) {
        drop(Numbers::read(&report));
    }
}
