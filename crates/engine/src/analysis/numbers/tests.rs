use std::net::Ipv4Addr;
use std::time::Duration;

use super::report::{MeasuredValue, Outcome, Unmeasured};
use super::{Evidence, Sample, Source};
use crate::analysis::RecordingName;
use crate::analysis::tests::{facts, prose};
use crate::microseconds::Microseconds;
use crate::session::Measurement;
use crate::session::Numbers;
use crate::session::numbers::recording_of;
use crate::test_support::recording_text::{
    PLAYER, RELAY, STARTED, VOICE, line, packet, packet_between, recording,
};

const STRAY: Ipv4Addr = Ipv4Addr::new(5, 5, 5, 5);
const LONE: Ipv4Addr = Ipv4Addr::new(6, 6, 6, 6);
const SILENT: Ipv4Addr = Ipv4Addr::new(7, 7, 7, 7);
const FIRST: Ipv4Addr = Ipv4Addr::new(81, 2, 0, 1);
const SECOND: Ipv4Addr = Ipv4Addr::new(81, 2, 0, 2);

fn evening() -> String {
    recording(&[
        line(0, STARTED),
        line(1000, "note home"),
        packet(1100, "received", STRAY, 60),
        packet(1250, "sent", STRAY, 60),
        packet(1200, "received", STRAY, 60),
        packet(1300, "received", STRAY, 60),
        packet(1400, "received", LONE, 60),
        packet(2000, "sent", RELAY, 80),
        packet(2100, "received", RELAY, 80),
        packet(2200, "sent", RELAY, 80),
        packet(2900, "received", RELAY, 80),
        line(3000, "note party on"),
        packet(3100, "sent", VOICE, 120),
        packet(3120, "received", VOICE, 160),
        packet(3140, "sent", VOICE, 140),
        line(3500, "note party off"),
        line(4000, "note joining"),
        packet(4100, "sent", FIRST, 90),
        packet(4100, "sent", PLAYER, 90),
        packet(4150, "sent", SECOND, 90),
        packet(4200, "received", FIRST, 90),
        packet(4240, "sent", SECOND, 67),
        packet(4240, "received", SECOND, 90),
        packet(4250, "received", SECOND, 90),
        packet(4290, "sent", FIRST, 67),
        packet(4300, "received", FIRST, 90),
        packet(4400, "received", PLAYER, 90),
        packet(4900, "received", RELAY, 200),
        line(5000, "note playing"),
        packet(5100, "sent", RELAY, 200),
        packet(5200, "received", PLAYER, 90),
        packet(5300, "received", RELAY, 200),
        packet(5600, "sent", RELAY, 200),
        packet(5700, "received", PLAYER, 90),
        packet(6000, "received", PLAYER, 90),
        line(6500, "note idle"),
        packet(7500, "received", PLAYER, 90),
        line(8000, "note playing"),
        packet(8100, "received", PLAYER, 90),
        line(8500, "note friend left"),
        line(9000, "note home"),
        line(10_000, "closed 1"),
        line(10_000, "ended"),
    ])
}

fn outcome(name: Measurement) -> Outcome {
    found(&evening(), name)
}

fn of(sample: Sample, source: Source) -> Evidence {
    Evidence::Of {
        sample,
        sources: 1,
        source,
    }
}

fn value(name: Measurement) -> Option<(MeasuredValue, usize, Evidence)> {
    match outcome(name) {
        Outcome::Measured {
            quantity,
            count,
            evidence,
        } => Some((quantity, count, evidence)),
        Outcome::NotMeasured(_) => None,
    }
}

#[test]
fn measures_each_number_inside_the_runes_the_notes_mark() {
    let expected = [
        (
            Measurement::GoodbyeSize,
            MeasuredValue::Bytes(67),
            3,
            Evidence::AfterSilence,
        ),
        (
            Measurement::SendsBeforeAnswer,
            MeasuredValue::Packets(2),
            3,
            Evidence::Answers,
        ),
        (
            Measurement::StreamGap,
            MeasuredValue::Microseconds(Microseconds::of(300_000)),
            2,
            of(Sample::Gaps, Source::RelayStreams),
        ),
        (
            Measurement::StreamLasts,
            MeasuredValue::Microseconds(Microseconds::of(200_000)),
            2,
            of(Sample::BurstLengths, Source::CompanyAddresses),
        ),
        (
            Measurement::VoiceSmallest,
            MeasuredValue::Bytes(120),
            3,
            Evidence::PartyChat,
        ),
        (
            Measurement::VoiceLargest,
            MeasuredValue::Bytes(160),
            3,
            Evidence::PartyChat,
        ),
    ];
    for (name, measured, count, counted) in expected {
        assert_eq!(value(name), Some((measured, count, counted)), "{name}");
    }
    assert_eq!(value(Measurement::RelayingAbove), None);
}

#[test]
fn writes_one_line_for_each_number_and_no_address() {
    let section = facts(&evening()).section(prose);
    assert!(section.starts_with(
        "## Session numbers\n\n- Recording: test.recording, 10.000000 s, 31 packets\n- Goodbye size: 67 bytes, from 3 Evidence(AfterSilence), How(GoodbyeSize)\n- Sends before an answer: 2 packets, from 3 Evidence(Answers), How(SendsBeforeAnswer)\n"
    ), "{section}");
    assert!(
        section.contains(
            "\n- Voice smallest: 120 bytes, from 3 Evidence(PartyChat), How(VoiceSmallest)\n"
        ),
        "{section}"
    );
    assert!(
        section.ends_with("\n- Relaying above: not measured, Unmeasured(NoRelaySign)\n"),
        "{section}"
    );
    assert_eq!(
        section.lines().count(),
        10,
        "the heading, a blank line, the recording line and seven numbers: {section}"
    );
    for address in [PLAYER, RELAY, VOICE, STRAY, LONE, FIRST, SECOND] {
        assert!(!section.contains(&address.to_string()), "{address}");
    }
}

#[test]
fn reads_back_every_number_the_section_wrote() {
    let section = facts(&evening()).section(prose);
    let numbers = Numbers::read(&section).expect("the session model reads the section");
    let recording_facts = recording_of(&section).expect("the recording line reads");
    assert_eq!(recording_facts.length, Duration::from_secs(10));
    assert_eq!(recording_facts.packets, 31);
    let relay_stream = numbers.relay_stream().expect("the relay stream numbers");
    for (number, measured, microseconds, samples) in [
        (Measurement::StreamGap, &relay_stream.gap, 300_000, 2),
        (Measurement::StreamLasts, &relay_stream.lasts, 200_000, 2),
    ] {
        assert_eq!(
            (measured.amount(), measured.samples()),
            (Duration::from_micros(microseconds), samples),
            "{number}"
        );
    }
    assert_eq!(
        numbers
            .sends_before_answer()
            .map(|sends| (sends.amount(), sends.samples())),
        Some((2, 3))
    );
    assert_eq!(
        (
            numbers.goodbye_size().amount(),
            numbers.goodbye_size().samples()
        ),
        (67, 3)
    );
    let voice = numbers.voice().expect("the recording measured party chat");
    assert_eq!(
        (
            (voice.smallest.amount(), voice.smallest.samples()),
            (voice.largest.amount(), voice.largest.samples())
        ),
        ((120, 3), (160, 3))
    );
    assert_eq!(numbers.relaying_above(), None);
}

#[test]
fn reads_back_a_section_for_a_recording_with_no_time_or_packet() {
    let mut empty = facts(&evening());
    empty.observed = 0;
    empty.packets = 0;
    let section = empty.section(prose);
    assert!(
        section.starts_with(
            "## Session numbers\n\n- Recording: test.recording, 0.000000 s, 0 packets\n"
        ),
        "{section}"
    );
    Numbers::read(&section).expect("a zero recording reads back");
    let recording_facts = recording_of(&section).expect("the recording line reads");
    assert_eq!(recording_facts.length, Duration::ZERO);
    assert_eq!(recording_facts.packets, 0);
}

#[test]
fn says_why_a_recording_without_markers_measures_nothing() {
    let text = recording(&[
        line(0, "started 1 this-pc 192.168.1.0/24 {D2C4A6E8}"),
        packet(100, "sent", PLAYER, 48),
        packet(200, "received", PLAYER, 48),
        packet(300, "received", RELAY, 48),
        packet(400, "received", VOICE, 48),
        line(1000, "closed 1"),
    ]);
    let section = facts(&text).section(prose);
    for expected in [
        "- Stream lasts: not measured, Unmeasured(NoStreamGap)\n",
        "- Voice largest: not measured, Unmeasured(NoPartyChat)\n",
    ] {
        assert!(section.contains(expected), "{expected}\n{section}");
    }
}

#[test]
fn names_the_recording_only_when_its_name_holds_no_address() {
    let mut named = facts(&evening());
    for (name, kept) in [
        ("81.2.0.1.recording", None),
        ("lobby-81.2.0.1", None),
        ("2001:db8::1.recording", None),
        ("lobby-2001:4860:4860::8888", None),
        ("lobby\n- Goodbye size: 67 bytes", None),
        ("", None),
        ("   ", None),
        ("ps5-evening-1.recording", Some("ps5-evening-1.recording")),
    ] {
        named.name = RecordingName::parse(name);
        assert_eq!(named.name.text(), kept, "{name}");
        let shown = kept.unwrap_or("UnnamedRecording");
        assert!(
            named
                .section(prose)
                .starts_with(&format!("## Session numbers\n\n- Recording: {shown}, ")),
            "{name}"
        );
    }
}

fn found(text: &str, name: Measurement) -> Outcome {
    facts(text)
        .measure()
        .into_iter()
        .find(|(measured, _)| *measured == name)
        .map(|(_, outcome)| outcome)
        .expect("every name is measured")
}

fn inserted(before: u64, rest: &str, added: &str) -> String {
    let at = line(before, rest);
    let evening = evening();
    assert!(evening.contains(&at), "{at}");
    evening.replace(&at, &format!("{added}{at}"))
}

#[test]
fn keeps_a_playing_run_whole_when_party_chat_starts_inside_it() {
    let evening = inserted(6500, "note idle", &line(5400, "note party on"));
    assert_eq!(
        found(&evening, Measurement::StreamGap),
        Outcome::Measured {
            quantity: MeasuredValue::Microseconds(Microseconds::of(300_000)),
            count: 2,
            evidence: of(Sample::Gaps, Source::RelayStreams)
        }
    );
}

#[test]
fn measures_the_goodbye_from_neither_a_company_nor_a_one_way_address_nor_a_peer_that_spoke_last() {
    let text = recording(&[
        line(0, STARTED),
        line(1000, "note playing"),
        packet(1100, "sent", FIRST, 90),
        packet(1110, "received", FIRST, 90),
        packet(2120, "sent", FIRST, 67),
        packet(2130, "received", FIRST, 67),
        packet(1200, "sent", SECOND, 90),
        packet(1210, "received", SECOND, 90),
        packet(2220, "sent", SECOND, 67),
        packet(1300, "sent", PLAYER, 90),
        packet(2310, "received", PLAYER, 67),
        packet(1400, "sent", RELAY, 67),
        packet(1410, "received", RELAY, 67),
        packet(1500, "sent", LONE, 67),
        line(3000, "closed 1"),
    ]);
    assert_eq!(
        found(&text, Measurement::GoodbyeSize),
        Outcome::Measured {
            quantity: MeasuredValue::Bytes(67),
            count: 2,
            evidence: Evidence::AfterSilence
        }
    );
}

fn both_ways(remote: Ipv4Addr, times: impl Iterator<Item = u64>, bytes: u16) -> Vec<String> {
    times
        .flat_map(|time| {
            [
                packet(time, "sent", remote, bytes),
                packet(time.saturating_add(20), "received", remote, bytes),
            ]
        })
        .collect()
}

#[test]
fn measures_the_goodbye_only_from_players_whose_packets_stopped_before_it() {
    let mut lines = vec![line(0, STARTED), line(1000, "note playing")];
    for leaver in [FIRST, SECOND] {
        lines.extend(both_ways(leaver, (1100..=5000).step_by(100), 90));
        lines.extend(both_ways(leaver, [19_100].into_iter(), 67));
    }
    for (staying, offset) in [(PLAYER, 0), (STRAY, 10), (LONE, 30)] {
        lines.extend(both_ways(
            staying,
            (1100..=19_900)
                .step_by(100)
                .filter(|time| !(8100..10_000).contains(time))
                .map(|time| time + offset),
            90,
        ));
        lines.push(packet(19_950, "sent", staying, 70));
    }
    lines.push(line(20_000, "closed 1"));
    assert_eq!(
        found(&recording(&lines), Measurement::GoodbyeSize),
        Outcome::Measured {
            quantity: MeasuredValue::Bytes(67),
            count: 2,
            evidence: Evidence::AfterSilence
        }
    );
}

#[test]
fn counts_a_sony_address_that_plays_on_the_game_port_and_not_one_that_does_not() {
    let sony_goodbye = |probe: Option<String>| {
        let mut lines = vec![line(0, STARTED), line(1000, "note playing")];
        lines.extend(probe);
        lines.extend([
            packet_between(1100, "sent", (6672, 60_505), VOICE, 90),
            packet_between(1200, "received", (6672, 60_505), VOICE, 90),
            packet_between(1400, "sent", (6672, 60_505), VOICE, 67),
            line(3000, "closed 1"),
        ]);
        found(&recording(&lines), Measurement::GoodbyeSize)
    };
    assert_eq!(
        sony_goodbye(Some(packet_between(1050, "sent", (6672, 6672), VOICE, 90))),
        Outcome::Measured {
            quantity: MeasuredValue::Bytes(67),
            count: 1,
            evidence: Evidence::AfterSilence
        }
    );
    assert_eq!(
        sony_goodbye(None),
        Outcome::NotMeasured(Unmeasured::NoGoodbye)
    );
}

#[test]
fn counts_a_sony_address_that_answers_on_the_port_the_console_plays_its_players_on() {
    let text = recording(&[
        line(0, STARTED),
        line(1000, "note playing"),
        packet(1100, "sent", PLAYER, 90),
        packet(1200, "received", PLAYER, 90),
        packet(1400, "sent", PLAYER, 67),
        packet_between(1100, "sent", (6672, 3454), VOICE, 90),
        packet_between(1200, "received", (6672, 3454), VOICE, 90),
        packet_between(1400, "sent", (6672, 3454), VOICE, 67),
        line(3000, "closed 1"),
    ]);
    assert_eq!(
        found(&text, Measurement::GoodbyeSize),
        Outcome::Measured {
            quantity: MeasuredValue::Bytes(67),
            count: 2,
            evidence: Evidence::AfterSilence
        }
    );
}

fn goodbyes_beside_a_player(beside: &[String]) -> Outcome {
    let mut lines = vec![
        line(0, STARTED),
        line(1000, "note playing"),
        packet(1100, "sent", PLAYER, 90),
        packet(1200, "received", PLAYER, 90),
        packet(1400, "sent", PLAYER, 67),
    ];
    lines.extend_from_slice(beside);
    lines.push(line(3000, "closed 1"));
    found(&recording(&lines), Measurement::GoodbyeSize)
}

fn playing(ports: (u16, u16), remote: Ipv4Addr) -> [String; 3] {
    [
        packet_between(1100, "sent", ports, remote, 90),
        packet_between(1200, "received", ports, remote, 90),
        packet_between(1400, "sent", ports, remote, 67),
    ]
}

fn goodbyes(count: usize) -> Outcome {
    Outcome::Measured {
        quantity: MeasuredValue::Bytes(67),
        count,
        evidence: Evidence::AfterSilence,
    }
}

#[test]
fn counts_no_company_address_that_answers_on_the_console_game_port() {
    assert_eq!(
        goodbyes_beside_a_player(&playing((6672, 3454), RELAY)),
        goodbyes(1)
    );
    assert_eq!(
        goodbyes_beside_a_player(&playing((6672, 3454), VOICE)),
        goodbyes(2)
    );
}

#[test]
fn counts_no_party_host_on_a_port_only_a_one_way_peer_used() {
    let mut beside = vec![packet_between(1050, "sent", (7000, 5000), STRAY, 90)];
    beside.extend(playing((7000, 3454), VOICE));
    assert_eq!(goodbyes_beside_a_player(&beside), goodbyes(1));
}

#[test]
fn counts_a_company_address_on_one_port_at_both_ends() {
    assert_eq!(
        goodbyes_beside_a_player(&playing((50_000, 50_000), RELAY)),
        goodbyes(2)
    );
}

#[test]
fn measures_no_goodbye_when_no_size_ends_most_players() {
    let text = recording(&[
        line(0, STARTED),
        line(1000, "note playing"),
        packet(1100, "sent", FIRST, 90),
        packet(1110, "received", FIRST, 90),
        packet(2110, "sent", FIRST, 67),
        packet(1200, "sent", SECOND, 90),
        packet(1210, "received", SECOND, 90),
        packet(2210, "sent", SECOND, 70),
        line(3000, "closed 1"),
    ]);
    assert_eq!(
        found(&text, Measurement::GoodbyeSize),
        Outcome::NotMeasured(Unmeasured::NoGoodbye)
    );
    assert!(
        facts(&text)
            .section(prose)
            .contains("\n- Goodbye size: not measured, Unmeasured(NoGoodbye)\n")
    );
}

#[test]
fn measures_sends_before_an_answer_as_the_most_the_console_sent_a_peer_before_its_first_answer() {
    let mut lines = vec![line(0, STARTED)];
    lines.extend(
        (1100..=1300)
            .step_by(100)
            .map(|time| packet(time, "sent", FIRST, 90)),
    );
    lines.push(packet(1400, "received", FIRST, 90));
    lines.push(packet(1500, "sent", FIRST, 90));
    lines.push(packet(1100, "sent", SECOND, 90));
    lines.push(packet(1200, "received", SECOND, 90));
    lines.push(packet(1100, "received", STRAY, 90));
    lines.push(packet(1200, "sent", STRAY, 90));
    lines.extend(
        (1100..=1900)
            .step_by(100)
            .map(|time| packet(time, "sent", SILENT, 90)),
    );
    lines.extend(
        (1100..=1900)
            .step_by(100)
            .map(|time| packet(time, "sent", RELAY, 90)),
    );
    lines.push(packet(2000, "received", RELAY, 90));
    lines.push(line(3000, "closed 1"));
    let text = recording(&lines);
    assert_eq!(
        found(&text, Measurement::SendsBeforeAnswer),
        Outcome::Measured {
            quantity: MeasuredValue::Packets(3),
            count: 2,
            evidence: Evidence::Answers
        }
    );
}

#[test]
fn measures_no_sends_before_an_answer_when_no_peer_answered_the_console() {
    let mut lines = vec![line(0, STARTED)];
    lines.extend(
        (1100..=1900)
            .step_by(100)
            .map(|time| packet(time, "sent", SILENT, 90)),
    );
    lines.push(packet(1100, "received", STRAY, 90));
    lines.push(packet(1200, "sent", STRAY, 90));
    lines.push(line(3000, "closed 1"));
    let text = recording(&lines);
    assert_eq!(
        found(&text, Measurement::SendsBeforeAnswer),
        Outcome::NotMeasured(Unmeasured::NoAnswer)
    );
    assert!(
        facts(&text)
            .section(prose)
            .contains("\n- Sends before an answer: not measured, Unmeasured(NoAnswer)\n")
    );
}

#[test]
fn ends_party_chat_at_party_off() {
    let evening = inserted(4000, "note joining", &packet(3600, "received", VOICE, 40));
    assert_eq!(
        found(&evening, Measurement::VoiceSmallest),
        Outcome::Measured {
            quantity: MeasuredValue::Bytes(120),
            count: 3,
            evidence: Evidence::PartyChat
        }
    );
}
