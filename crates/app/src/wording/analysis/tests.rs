use std::net::Ipv4Addr;

use sniffer_engine::analysis::numbers::{Evidence, Prose, Sample, Source, Unmeasured};
use sniffer_engine::analysis::{Facts, Packet, Series, gather};
use sniffer_engine::datagram::{Direction, Fragmentation, Header, Ports};
use sniffer_engine::location::Location;
use sniffer_engine::session::{Measurement, Owner};
use sniffer_engine::test_support::recording_text::{
    PLAYER, RELAY, STARTED, VOICE, line, locate, packet, packet_between, packet_with_header,
    recording,
};

use super::{numbers, peer, prose, report};

fn facts_named(name: &str, lines: &[String]) -> Facts {
    gather(recording(lines).as_bytes(), name, &locate).expect("a recording")
}

fn facts(lines: &[String]) -> Facts {
    facts_named("test.recording", lines)
}

#[test]
fn names_each_pause_in_the_report_after_the_time_note() {
    let written = report(&facts(&[
        line(0, STARTED),
        packet(1000, "sent", PLAYER, 100),
        line(350_000, "paused 1"),
        line(
            370_300,
            "resumed 2 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}",
        ),
        line(380_000, "closed 2"),
        line(380_000, "ended"),
    ]));
    assert!(
        written.contains(
            "- Observed for 359.700000 s, in 2 runs, 1 packets, ended\n- Every time below is in seconds since the first entry\n- Paused from 350.000000 s for 20.300000 s\n"
        ),
        "{written}"
    );
    let unpaused = report(&facts(&[line(0, STARTED), line(1000, "closed 1")]));
    assert!(!unpaused.contains("Paused"), "{unpaused}");
}

#[test]
fn words_the_recording_its_notes_and_each_peer() {
    let written = report(&facts(&[
        line(0, STARTED),
        packet(1000, "sent", PLAYER, 100),
        packet(1500, "received", PLAYER, 120),
        packet(2000, "received", PLAYER, 140),
        line(3000, "note playing"),
        line(3500, "statistics 1 500 0"),
        line(4000, "statistics 1 530 2"),
        line(5000, "closed 1"),
        line(5000, "ended"),
    ]));
    assert!(
            written.starts_with(
                "# Recording test.recording\n\n## Recording\n\n- Observed for 5.000000 s, in 1 runs, 3 packets, ended\n- Every time below is in seconds since the first entry\n"
            ),
            "{written}"
        );
    for expected in [
        "- Kernel, run 1: 530 packets received, 2 dropped\n",
        "\n## Notes\n\n- 3.000000 s playing\n",
        "\n## Peers\n\n### Peer 1: 81.12.40.7, unknown country, unknown network, Unlisted\n",
        "- First packet 1.000000 s, last 2.000000 s\n",
        "- Sent: 1 packets, 100 bytes; sizes 100, 100, 100, 100, 100 bytes; gaps none\n",
        "- Received: 2 packets, 260 bytes; sizes 120, 120, 120, 140, 140 bytes; gaps 0.500000, 0.500000, 0.500000, 0.500000, 0.500000 s\n",
        "- Sent lengths in bytes: 100 x 1; largest 100\n",
        "- Sent source ports: 6672 x 1\n",
        "- Sent destination ports: 6672 x 1\n",
        "- Received lengths in bytes: 120 x 1, 140 x 1; largest 140\n",
        "- Received source ports: 6672 x 2\n",
        "- Received destination ports: 6672 x 2\n",
        "- Sent IP header fields: not recorded for 1 packets\n",
        "- Received IP header fields: not recorded for 2 packets\n",
        "- TCP SYN to the console: none\n",
    ] {
        assert!(written.contains(expected), "{expected}\n{written}");
    }
    assert!(!written.contains("500 packets received"), "{written}");
    assert!(!written.contains("hop limits"), "{written}");
}

#[test]
fn words_none_for_a_direction_without_sizes_or_gaps() {
    let written = report(&facts(&[
        packet(0, "received", PLAYER, 48),
        line(10_000, STARTED),
        packet(11_000, "received", PLAYER, 48),
        line(12_000, "ended"),
    ]));
    assert!(
        written.contains(
            "- Received: 2 packets, 96 bytes; sizes 48, 48, 48, 48, 48 bytes; gaps none\n"
        ),
        "{written}"
    );
    assert!(
        written.contains("- Sent: 0 packets, 0 bytes; sizes none; gaps none\n"),
        "{written}"
    );
    for expected in [
        "- Sent lengths in bytes: none\n",
        "- Sent source ports: none\n",
        "- Sent destination ports: none\n",
        "- Sent hop limits: none\n",
        "- Sent DSCP: none\n",
        "- Sent ECN: none\n",
        "- Sent Don't Fragment: none\n",
        "- Sent identification: none\n",
    ] {
        assert!(written.contains(expected), "{expected}\n{written}");
    }
    assert!(
        !written.contains("- Sent IP header fields: not recorded"),
        "{written}"
    );
}

#[test]
fn words_whether_each_peer_sent_a_syn() {
    let written = report(&facts(&[
        line(0, STARTED),
        packet(1000, "sent", PLAYER, 48),
        packet(1500, "sent", RELAY, 48),
        line(3000, &format!("syn 192.168.137.23:6672 {PLAYER}:50001 -")),
        line(2500, &format!("syn 192.168.137.23:6672 {PLAYER}:50000 -")),
    ]));
    let (player, relay) = written
        .split_once("### Peer 2: ")
        .expect("two peers in the report");
    assert!(
        player.contains("- TCP SYN to the console: 2, first at 2.500000 s\n"),
        "{player}"
    );
    assert!(
        relay.contains("- TCP SYN to the console: none\n"),
        "{relay}"
    );
}

#[test]
fn words_a_syn_as_not_recorded_in_a_recording_that_cannot_hold_one() {
    let text = format!(
        "sniffer-recording 3\n{}",
        line(
            1000,
            &format!("sent 192.168.137.23:6672 {PLAYER}:6672 48 -")
        )
    );
    let facts = gather(text.as_bytes(), "old.recording", &locate).expect("a recording");
    assert!(
        report(&facts).contains("- TCP SYN to the console: not recorded\n"),
        "{}",
        report(&facts)
    );
}

#[test]
fn words_how_often_each_header_field_occurs_in_each_direction() {
    let written = report(&facts(&[
        line(0, STARTED),
        packet_with_header(1000, "sent", PLAYER, 48, "128 0 0 -"),
        packet_with_header(1100, "sent", PLAYER, 48, "128 0 0 -"),
        packet_with_header(1500, "received", PLAYER, 60, "58 0 0 D"),
        packet_with_header(2000, "received", PLAYER, 60, "51 0 0 Z"),
        packet_with_header(2500, "received", PLAYER, 60, "52 0 0 Z"),
        packet_with_header(3000, "received", PLAYER, 60, "52 46 2 DZ"),
    ]));
    for expected in [
        "- Sent hop limits: 128 x 2\n",
        "- Sent DSCP: 0 x 2\n",
        "- Sent ECN: 0 x 2\n",
        "- Sent Don't Fragment: clear x 2\n",
        "- Sent identification: not zero x 2\n",
        "- Received hop limits: 51 x 1, 52 x 2, 58 x 1\n",
        "- Received DSCP: 0 x 3, 46 x 1\n",
        "- Received ECN: 0 x 3, 2 x 1\n",
        "- Received Don't Fragment: set x 2, clear x 2\n",
        "- Received identification: zero x 3, not zero x 1\n",
    ] {
        assert!(written.contains(expected), "{expected}\n{written}");
    }
    assert!(!written.contains("not recorded"), "{written}");
}

#[test]
fn words_the_packets_without_a_header_beside_those_with_one() {
    let written = report(&facts(&[
        line(0, STARTED),
        packet_with_header(1000, "received", PLAYER, 60, "58 0 0 D"),
        packet(1500, "received", PLAYER, 60),
    ]));
    for expected in [
        "- Received hop limits: 58 x 1\n",
        "- Received Don't Fragment: set x 1\n",
        "- Received IP header fields: not recorded for 1 packets\n",
    ] {
        assert!(written.contains(expected), "{expected}\n{written}");
    }
}

#[test]
fn words_how_often_each_length_and_port_occurs_in_each_direction() {
    let written = report(&facts(&[
        line(0, STARTED),
        packet_between(1000, "sent", (50_000, 6672), PLAYER, 100),
        packet_between(1100, "sent", (50_000, 6673), PLAYER, 100),
        packet_between(1500, "received", (50_000, 6672), PLAYER, 120),
        packet_between(2000, "received", (50_000, 0xF00F), PLAYER, 140),
        packet_between(2500, "received", (50_000, 6672), PLAYER, 120),
    ]));
    for expected in [
        "- Sent lengths in bytes: 100 x 2; largest 100\n",
        "- Sent source ports: 50000 x 2\n",
        "- Sent destination ports: 6672 x 1, 6673 x 1\n",
        "- Received lengths in bytes: 120 x 2, 140 x 1; largest 140\n",
        "- Received source ports: 6672 x 2, 61455 x 1\n",
        "- Received destination ports: 50000 x 3\n",
    ] {
        assert!(written.contains(expected), "{expected}\n{written}");
    }
}

fn a_relay_and_a_party_host() -> [String; 3] {
    [
        line(0, STARTED),
        packet(1000, "sent", RELAY, 48),
        packet(1500, "sent", VOICE, 48),
    ]
}

#[test]
fn words_how_the_recording_ended() {
    let peers = a_relay_and_a_party_host();
    let written = report(&facts(&peers));
    assert!(
        written.contains(", 2 packets, stopped without its end line\n"),
        "{written}"
    );
    let mut cut = peers.to_vec();
    cut.push("1793999002.000000 sent".to_owned());
    let cut_report = report(&facts(&cut));
    assert!(
        cut_report.contains(", 2 packets, cut short, its last line left out\n"),
        "{cut_report}"
    );
}

#[test]
fn words_each_peers_country_network_and_owner() {
    let written = report(&facts(&a_relay_and_a_party_host()));
    assert!(
        written.contains(
            "### Peer 1: 162.254.193.1, unknown country, Valve Corporation (AS32590), Company\n"
        ),
        "{written}"
    );
    assert!(
        written.contains("### Peer 2: 100.42.96.9, unknown country, Sony Interactive Entertainment (AS33353), Party host\n"),
        "{written}"
    );
}

#[test]
fn words_a_peer_with_its_own_packets() {
    let series = Series {
        address: Ipv4Addr::new(81, 12, 40, 7).into(),
        location: Location::default(),
        owner: Owner::Unlisted,
        syns: Vec::new(),
        is_on_game_port: false,
        packets: vec![
            Packet {
                run: 0,
                time: 1_000_000,
                direction: Direction::Sent,
                bytes: 100,
                ports: Ports {
                    local: 50_000,
                    remote: 6672,
                },
                header: Some(Header {
                    hop_limit: 128,
                    differentiated_services: 0,
                    congestion: 0,
                    fragmentation: Some(Fragmentation {
                        is_forbidden: false,
                        has_zero_identification: false,
                    }),
                }),
            },
            Packet {
                run: 0,
                time: 2_000_000,
                direction: Direction::Received,
                bytes: 120,
                ports: Ports {
                    local: 50_000,
                    remote: 6672,
                },
                header: Some(Header {
                    hop_limit: 58,
                    differentiated_services: 0,
                    congestion: 0,
                    fragmentation: Some(Fragmentation {
                        is_forbidden: true,
                        has_zero_identification: false,
                    }),
                }),
            },
        ],
    };
    let written = peer(&series, 1, 1_000_000, true);
    for expected in [
        "### Peer 1: 81.12.40.7, unknown country, unknown network, Unlisted",
        "- First packet 0.000000 s, last 1.000000 s",
        "- Sent: 1 packets, 100 bytes;",
        "- Received: 1 packets, 120 bytes;",
        "- Sent source ports: 50000 x 1\n",
        "- Sent destination ports: 6672 x 1\n",
        "- Received source ports: 6672 x 1\n",
        "- Received destination ports: 50000 x 1\n",
        "- TCP SYN to the console: none\n",
        "- Sent hop limits: 128 x 1\n",
        "- Received hop limits: 58 x 1\n",
        "- Received Don't Fragment: set x 1\n",
        "- Received identification: not zero x 1\n",
    ] {
        assert!(written.contains(expected), "{expected}\n{written}");
    }
}

#[test]
fn calls_a_recording_whose_name_holds_an_address_the_recording() {
    let lines = [line(0, STARTED), line(1000, "closed 1")];
    for (name, shown) in [
        ("81.2.0.1.recording", "the recording"),
        ("ps5-evening-1.recording", "ps5-evening-1.recording"),
    ] {
        let facts = facts_named(name, &lines);
        assert!(
            report(&facts).starts_with(&format!("# Recording {shown}\n\n## Recording\n")),
            "{name}"
        );
        assert!(
            numbers(&facts).starts_with(&format!("## Session numbers\n\n- Recording: {shown}, ")),
            "{name}"
        );
    }
}

#[test]
fn words_why_a_recording_without_markers_measures_nothing() {
    let section = numbers(&facts(&[
        line(0, STARTED),
        packet(100, "sent", PLAYER, 48),
        packet(200, "received", PLAYER, 48),
        line(1000, "closed 1"),
    ]));
    for expected in [
        "- Sends before an answer: 1 packets, from 1 peers outside the companies that answered the console, the most packets the console sent one of them before its first answer\n",
        "- Stream lasts: not measured, Stream gap was not measured\n",
        "- Voice largest: not measured, the recording has no party chat at home\n",
        "- Relaying above: not measured, nothing at the console tells which player relays others\n",
    ] {
        assert!(section.contains(expected), "{expected}\n{section}");
    }
}

#[test]
fn words_the_evidence_and_how_of_each_number() {
    let of = |sample, sources, source| {
        prose(Prose::Evidence(Evidence::Of {
            sample,
            sources,
            source,
        }))
    };
    assert_eq!(
        [
            of(Sample::Gaps, 2, Source::RelayStreams),
            of(Sample::BurstLengths, 3, Source::CompanyAddresses),
            prose(Prose::Evidence(Evidence::Answers)),
            prose(Prose::Evidence(Evidence::AfterSilence)),
            prose(Prose::Evidence(Evidence::PartyChat)),
            prose(Prose::Unmeasured(Unmeasured::Nothing(Sample::BurstLengths))),
            prose(Prose::Unmeasured(Unmeasured::NoGoodbye)),
            prose(Prose::Unmeasured(Unmeasured::NoAnswer)),
        ],
        [
            "gaps of 2 relay streams",
            "burst lengths of 3 company addresses",
            "peers outside the companies that answered the console",
            "players who got one packet from the console after their longest silence",
            "packets of party chat",
            "the recording has no burst lengths to measure",
            "no one size is the packet the console sent most players after their longest silence",
            "no peer outside the companies answered a packet from the console",
        ]
    );
    assert_eq!(
        [
            Measurement::GoodbyeSize,
            Measurement::SendsBeforeAnswer,
            Measurement::StreamGap,
            Measurement::StreamLasts,
            Measurement::VoiceSmallest,
            Measurement::VoiceLargest,
            Measurement::RelayingAbove,
        ]
        .map(|measurement| prose(Prose::How(measurement))),
        [
            "the size of that packet for more than half of them, the game's goodbye",
            "the most packets the console sent one of them before its first answer",
            "the longest gap both ways in the stream of the company address with the most packets in each playing stretch",
            "the longest burst of a company address at home with party chat off, its packets never further apart than Stream gap",
            "the smallest packet of the Sony or Microsoft address with the most packets at home with party chat on",
            "the largest packet of the Sony or Microsoft address with the most packets at home with party chat on",
            "nothing at the console tells which player relays others",
        ]
    );
}
