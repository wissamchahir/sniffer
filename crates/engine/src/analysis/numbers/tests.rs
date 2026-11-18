use std::net::Ipv4Addr;
use std::time::Duration;

use super::report::{MeasuredValue, Outcome, Unmeasured};
use super::{Evidence, Sample, Source};
use crate::analysis::RecordingName;
use crate::analysis::tests::{facts, prose};
use crate::session::Measurement;
use crate::session::Numbers;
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
            value,
            count,
            evidence,
        } => Some((value, count, evidence)),
        Outcome::NotMeasured(_) => None,
    }
}

#[test]
fn measures_each_number_inside_the_runes_the_notes_mark() {
    let expected = [
        (
            Measurement::PacketsToShow,
            MeasuredValue::Packets(2),
            2,
            Evidence::UnlistedAtHome,
        ),
        (
            Measurement::GoodbyeSize,
            MeasuredValue::Bytes(67),
            2,
            Evidence::LastPackets,
        ),
        (
            Measurement::StreamGap,
            MeasuredValue::Microseconds(300_000),
            2,
            of(Sample::Gaps, Source::RelayStreams),
        ),
        (
            Measurement::StreamLasts,
            MeasuredValue::Microseconds(200_000),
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
fn writes_the_section_the_session_model_reads() {
    let section = facts(&evening()).section(prose);
    assert!(section.starts_with(
        "## Session numbers\n\n- Recording: test.recording, 10.000000 s, 31 packets\n- Packets to show: 2 packets, from 2 Evidence(UnlistedAtHome), How(PacketsToShow)\n- Goodbye size: 67 bytes, from 2 Evidence(LastPackets), How(GoodbyeSize)\n"
    ), "{section}");
    assert!(section.contains(
        "\n- Voice smallest: 120 bytes, from 3 Evidence(PartyChat), How(VoiceSmallest)\n"
    ));
    assert!(section.ends_with("\n- Relaying above: not measured, Unmeasured(NoRelaySign)\n"));
    assert_eq!(section.lines().count(), 10);
    for address in [PLAYER, RELAY, VOICE, STRAY, LONE, FIRST, SECOND] {
        assert!(!section.contains(&address.to_string()), "{address}");
    }
    let numbers = Numbers::read(&section).expect("the session model reads the section");
    assert_eq!(numbers.recording().length, Duration::from_secs(10));
    assert_eq!(numbers.recording().packets, 31);
    for (number, measured, microseconds, samples) in [
        (Measurement::StreamGap, numbers.stream_gap(), 300_000, 2),
        (Measurement::StreamLasts, numbers.stream_lasts(), 200_000, 2),
    ] {
        assert_eq!(
            (measured.amount(), measured.samples()),
            (Duration::from_micros(microseconds), samples),
            "{number}"
        );
    }
    assert_eq!(
        (
            numbers.packets_to_show().amount(),
            numbers.packets_to_show().samples()
        ),
        (2, 2)
    );
    assert_eq!(
        (
            numbers.goodbye_size().amount(),
            numbers.goodbye_size().samples()
        ),
        (67, 2)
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
    let numbers = Numbers::read(&section).expect("a zero recording reads back");
    assert_eq!(numbers.recording().length, Duration::ZERO);
    assert_eq!(numbers.recording().packets, 0);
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
        "- Packets to show: not measured, Unmeasured(NoUnlistedAtHome)\n",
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
            value: MeasuredValue::Microseconds(300_000),
            count: 2,
            evidence: of(Sample::Gaps, Source::RelayStreams)
        }
    );
}

#[test]
fn measures_the_goodbye_as_the_size_most_players_last_got_from_the_console() {
    let text = recording(&[
        line(0, STARTED),
        line(1000, "note playing"),
        packet(1100, "sent", FIRST, 90),
        packet(1110, "received", FIRST, 90),
        packet(1120, "sent", FIRST, 67),
        packet(1130, "received", FIRST, 67),
        packet(1200, "sent", SECOND, 90),
        packet(1210, "received", SECOND, 90),
        packet(1220, "sent", SECOND, 67),
        packet(1300, "sent", PLAYER, 90),
        packet(1310, "received", PLAYER, 67),
        packet(1400, "sent", RELAY, 67),
        packet(1410, "received", RELAY, 67),
        packet(1500, "sent", LONE, 67),
        line(3000, "closed 1"),
    ]);
    assert_eq!(
        found(&text, Measurement::GoodbyeSize),
        Outcome::Measured {
            value: MeasuredValue::Bytes(67),
            count: 3,
            evidence: Evidence::LastPackets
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
            value: MeasuredValue::Bytes(67),
            count: 1,
            evidence: Evidence::LastPackets
        }
    );
    assert_eq!(
        sony_goodbye(None),
        Outcome::NotMeasured(Unmeasured::NoGoodbye)
    );
}

#[test]
fn measures_no_goodbye_when_no_size_ends_most_players() {
    let text = recording(&[
        line(0, STARTED),
        line(1000, "note playing"),
        packet(1100, "sent", FIRST, 67),
        packet(1110, "received", FIRST, 90),
        packet(1200, "sent", SECOND, 90),
        packet(1210, "received", SECOND, 67),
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
fn measures_packets_to_show_only_from_the_home_stretch() {
    let text = recording(&[
        line(0, STARTED),
        line(1000, "note home"),
        packet(1100, "sent", FIRST, 60),
        packet(1200, "received", FIRST, 60),
        line(2000, "note joining"),
        packet(2100, "sent", FIRST, 60),
        packet(2110, "sent", SECOND, 60),
        packet(2120, "sent", SILENT, 60),
        packet(2200, "received", FIRST, 60),
        packet(2210, "received", SECOND, 60),
        packet(2220, "received", SILENT, 60),
        packet(2300, "sent", FIRST, 60),
        packet(2310, "sent", SECOND, 60),
        packet(2400, "received", FIRST, 60),
        packet(2410, "received", SECOND, 60),
        line(3000, "note playing"),
        packet(3100, "sent", RELAY, 200),
        packet(3200, "received", RELAY, 200),
        line(4000, "closed 1"),
    ]);
    assert_eq!(
        found(&text, Measurement::PacketsToShow),
        Outcome::Measured {
            value: MeasuredValue::Packets(2),
            count: 1,
            evidence: Evidence::UnlistedAtHome
        }
    );
}

#[test]
fn ends_party_chat_at_party_off() {
    let evening = inserted(4000, "note joining", &packet(3600, "received", VOICE, 40));
    assert_eq!(
        found(&evening, Measurement::VoiceSmallest),
        Outcome::Measured {
            value: MeasuredValue::Bytes(120),
            count: 3,
            evidence: Evidence::PartyChat
        }
    );
}
