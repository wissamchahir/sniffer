use std::fmt::Write as _;

use sniffer_engine::analysis::numbers::{Evidence, Prose, Sample, Source, Unmeasured};
use sniffer_engine::analysis::{Ending, Facts, Series, Spread};
use sniffer_engine::datagram::Direction;
use sniffer_engine::microseconds::Microseconds;
use sniffer_engine::session::{Measurement, Owner};

const UNNAMED_RECORDING: &str = "the recording";

pub(crate) fn report(facts: &Facts) -> String {
    let start = facts.first.unwrap_or_default();
    let since = |time: u64| Microseconds::of(time.saturating_sub(start));
    let mut text = String::new();
    let _ = writeln!(
        text,
        "# Recording {}\n\n## Recording\n",
        facts.name.text().unwrap_or(UNNAMED_RECORDING)
    );
    let _ = writeln!(
        text,
        "- Observed for {} s, in {} runs, {} packets, {}",
        Microseconds::of(facts.observed),
        facts.runs.len(),
        facts.packets,
        match facts.ending {
            Ending::Ended => "ended",
            Ending::Cut => "cut short, its last line left out",
            Ending::Unended => "stopped without its end line",
        }
    );
    let _ = writeln!(
        text,
        "- Every time below is in seconds since the first entry"
    );
    for statistics in facts.kernel_statistics() {
        let _ = writeln!(
            text,
            "- Kernel, run {}: {} packets received, {} dropped",
            statistics.run, statistics.statistics.received, statistics.statistics.dropped
        );
    }
    let _ = writeln!(text, "\n## Notes\n");
    for (time, note) in &facts.notes {
        let _ = writeln!(text, "- {} s {note}", since(*time));
    }
    let _ = writeln!(text, "\n## Peers");
    for (number, series) in facts.series.iter().enumerate() {
        text.push_str(&peer(series, number + 1, start));
    }
    text
}

fn peer(series: &Series, number: usize, start: u64) -> String {
    let since = |time: u64| Microseconds::of(time.saturating_sub(start));
    let network = series.location.network.as_ref().map_or_else(
        || "unknown network".to_owned(),
        |network| format!("{} ({})", network.name, network.number),
    );
    let country = series
        .location
        .country
        .as_ref()
        .map_or("unknown country", |country| country.code.as_str());
    let mut text = format!(
        "\n### Peer {}: {}, {country}, {network}, {}\n",
        number,
        series.address,
        owner(series.owner)
    );
    if let (Some(first), Some(last)) = (series.packets.first(), series.packets.last()) {
        let _ = writeln!(
            text,
            "- First packet {} s, last {} s",
            since(first.time),
            since(last.time)
        );
    }
    for direction in [Direction::Sent, Direction::Received] {
        let flow = series.flow(direction);
        let _ = writeln!(
            text,
            "- {}: {} packets, {} bytes; sizes {}; gaps {}",
            match direction {
                Direction::Sent => "Sent",
                Direction::Received => "Received",
            },
            flow.packets,
            flow.bytes,
            flow.sizes.map_or_else(|| "none".to_owned(), bytes),
            flow.gaps.map_or_else(|| "none".to_owned(), seconds),
        );
    }
    text
}

fn owner(owner: Owner) -> &'static str {
    match owner {
        Owner::Unlisted => "Unlisted",
        Owner::Company => "Company",
        Owner::PartyHost => "PartyHost",
    }
}

fn bytes(spread: Spread) -> String {
    format!(
        "{}, {}, {}, {}, {} bytes",
        spread.minimum, spread.lower_quartile, spread.median, spread.upper_quartile, spread.maximum
    )
}

fn seconds(spread: Spread) -> String {
    let written = [
        spread.minimum,
        spread.lower_quartile,
        spread.median,
        spread.upper_quartile,
        spread.maximum,
    ]
    .map(|gap| Microseconds::of(gap).to_string())
    .join(", ");
    format!("{written} s")
}

pub(crate) fn numbers(facts: &Facts) -> String {
    facts.section(prose)
}

fn prose(prose: Prose) -> String {
    match prose {
        Prose::UnnamedRecording => UNNAMED_RECORDING.to_owned(),
        Prose::Evidence(evidence) => self::evidence(evidence),
        Prose::How(measurement) => how(measurement).to_owned(),
        Prose::Unmeasured(why) => unmeasured(why),
    }
}

fn sample(sample: Sample) -> &'static str {
    match sample {
        Sample::Gaps => "gaps",
        Sample::SilentPeers => "silent peers",
        Sample::BurstLengths => "burst lengths",
    }
}

fn evidence(evidence: Evidence) -> String {
    match evidence {
        Evidence::Of {
            sample: counted,
            sources,
            source,
        } => format!(
            "{} of {sources} {}",
            sample(counted),
            match source {
                Source::Players => "players",
                Source::RelayStreams => "relay streams",
                Source::Joins => "joins",
                Source::CompanyAddresses => "company addresses",
            }
        ),
        Evidence::UnlistedAtHome => "unlisted addresses at home".to_owned(),
        Evidence::Joins => "joins".to_owned(),
        Evidence::PartyChat => "packets of party chat".to_owned(),
    }
}

fn unmeasured(why: Unmeasured) -> String {
    match why {
        Unmeasured::Nothing(counted) => {
            format!("the recording has no {} to measure", sample(counted))
        }
        Unmeasured::NoUnlistedAtHome => "the recording has no unlisted address at home".to_owned(),
        Unmeasured::NoStreamGap => "Stream gap was not measured".to_owned(),
        Unmeasured::NoRelayedJoin => {
            "the recording has no join whose playing stretch had a relay".to_owned()
        }
        Unmeasured::NoPartyChat => "the recording has no party chat at home".to_owned(),
        Unmeasured::NoRelaySign => how(Measurement::RelayingAbove).to_owned(),
    }
}

fn how(measurement: Measurement) -> &'static str {
    match measurement {
        Measurement::QuietAfter => {
            "the longest gap between two packets received from one unlisted address that went both ways, both inside one playing stretch"
        }
        Measurement::LeftAfter => {
            "the longest gap between two packets received from one unlisted address that went both ways, both inside one run of playing and idle stretches"
        }
        Measurement::PacketsToShow => {
            "one more than the most packets, in its scarcer direction, that an unlisted address exchanged with the console while at home"
        }
        Measurement::StreamGap => {
            "the longest gap both ways in the stream of the company address with the most packets in each playing stretch"
        }
        Measurement::StreamLasts => {
            "the longest burst of a company address at home with party chat off, its packets never further apart than Stream gap"
        }
        Measurement::TogetherWithin => {
            "the largest distance between the last packet either way in a joining stretch from a player that then went silent and the first packet of the next playing stretch's relay"
        }
        Measurement::TogetherCount => {
            "the fewest players that went silent after one joining stretch whose playing stretch had a relay"
        }
        Measurement::VoiceSmallest => {
            "the smallest packet of the Sony or Microsoft address with the most packets at home with party chat on"
        }
        Measurement::VoiceLargest => {
            "the largest packet of the Sony or Microsoft address with the most packets at home with party chat on"
        }
        Measurement::RelayingAbove => "nothing at the console tells which player relays others",
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use sniffer_engine::analysis::numbers::{Evidence, Prose, Sample, Source, Unmeasured};
    use sniffer_engine::analysis::{Facts, Packet, Series, gather};
    use sniffer_engine::datagram::Direction;
    use sniffer_engine::location::{AsNumber, Location, NetworkName};
    use sniffer_engine::recording::first_line;
    use sniffer_engine::session::{Measurement, Owner};

    use super::{numbers, peer, prose, report};

    const STARTED: &str = "started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}";
    const PLAYER: &str = "81.12.40.7";
    const RELAY: &str = "185.56.65.1";
    const VOICE: &str = "100.42.96.9";

    fn line(milliseconds: u64, rest: &str) -> String {
        format!(
            "{}.{:06} {rest}\n",
            1_793_999_000 + milliseconds / 1000,
            milliseconds % 1000 * 1000
        )
    }

    fn packet(milliseconds: u64, direction: &str, remote: &str, bytes: u16) -> String {
        line(
            milliseconds,
            &format!("{direction} 192.168.137.23:6672 {remote}:6672 {bytes} -"),
        )
    }

    fn locate(address: IpAddr) -> Location {
        let named = |number, name: &str| {
            Some(NetworkName {
                number: AsNumber(number),
                name: name.to_owned(),
            })
        };
        Location {
            country: None,
            network: match address.to_string().as_str() {
                RELAY => named(46_555, "Rockstar Games"),
                VOICE => named(33_353, "Sony Interactive Entertainment"),
                _ => None,
            },
        }
    }

    fn facts_named(name: &str, lines: &[String]) -> Facts {
        let text = format!("{}\n{}", first_line(), lines.concat());
        gather(text.as_bytes(), name, &locate).expect("a recording")
    }

    fn facts(lines: &[String]) -> Facts {
        facts_named("test.recording", lines)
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
        ] {
            assert!(written.contains(expected), "{expected}\n{written}");
        }
        assert!(!written.contains("500 packets received"), "{written}");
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
        assert!(written.contains("- Sent: 0 packets, 0 bytes; sizes none; gaps none\n"));
    }

    #[test]
    fn words_how_the_recording_ended_and_each_peers_network() {
        let peers = [
            line(0, STARTED),
            packet(1000, "sent", RELAY, 48),
            packet(1500, "sent", VOICE, 48),
        ];
        let written = report(&facts(&peers));
        assert!(
            written.contains(", 2 packets, stopped without its end line\n"),
            "{written}"
        );
        assert!(written.contains(
            "### Peer 1: 185.56.65.1, unknown country, Rockstar Games (AS46555), Company\n"
        ));
        assert!(written.contains("### Peer 2: 100.42.96.9, unknown country, Sony Interactive Entertainment (AS33353), PartyHost\n"));
        let mut cut = peers.to_vec();
        cut.push("1793999002.000000 sent".to_owned());
        assert!(report(&facts(&cut)).contains(", 2 packets, cut short, its last line left out\n"));
    }

    #[test]
    fn words_a_peer_with_its_own_packets() {
        let series = Series {
            address: Ipv4Addr::new(81, 12, 40, 7).into(),
            location: Location::default(),
            owner: Owner::Unlisted,
            packets: vec![
                Packet {
                    run: 0,
                    time: 1_000_000,
                    direction: Direction::Sent,
                    bytes: 100,
                },
                Packet {
                    run: 0,
                    time: 2_000_000,
                    direction: Direction::Received,
                    bytes: 120,
                },
            ],
        };
        let written = peer(&series, 1, 1_000_000);
        for expected in [
            "### Peer 1: 81.12.40.7, unknown country, unknown network, Unlisted",
            "- First packet 0.000000 s, last 1.000000 s",
            "- Sent: 1 packets, 100 bytes;",
            "- Received: 1 packets, 120 bytes;",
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
                numbers(&facts)
                    .starts_with(&format!("## Session numbers\n\n- Recording: {shown}, ")),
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
            "- Quiet after: not measured, the recording has no gaps to measure\n",
            "- Packets to show: not measured, the recording has no unlisted address at home\n",
            "- Stream lasts: not measured, Stream gap was not measured\n",
            "- Together count: not measured, the recording has no join whose playing stretch had a relay\n",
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
                of(Sample::Gaps, 1, Source::Players),
                of(Sample::Gaps, 2, Source::RelayStreams),
                of(Sample::SilentPeers, 1, Source::Joins),
                of(Sample::BurstLengths, 3, Source::CompanyAddresses),
                prose(Prose::Evidence(Evidence::UnlistedAtHome)),
                prose(Prose::Evidence(Evidence::Joins)),
                prose(Prose::Evidence(Evidence::PartyChat)),
                prose(Prose::Unmeasured(Unmeasured::Nothing(Sample::SilentPeers))),
                prose(Prose::Unmeasured(Unmeasured::Nothing(Sample::BurstLengths))),
            ],
            [
                "gaps of 1 players",
                "gaps of 2 relay streams",
                "silent peers of 1 joins",
                "burst lengths of 3 company addresses",
                "unlisted addresses at home",
                "joins",
                "packets of party chat",
                "the recording has no silent peers to measure",
                "the recording has no burst lengths to measure",
            ]
        );
        assert_eq!(
            [
                Measurement::QuietAfter,
                Measurement::LeftAfter,
                Measurement::PacketsToShow,
                Measurement::StreamGap,
                Measurement::StreamLasts,
                Measurement::TogetherWithin,
                Measurement::TogetherCount,
                Measurement::VoiceSmallest,
                Measurement::VoiceLargest,
                Measurement::RelayingAbove,
            ]
            .map(|measurement| prose(Prose::How(measurement))),
            [
                "the longest gap between two packets received from one unlisted address that went both ways, both inside one playing stretch",
                "the longest gap between two packets received from one unlisted address that went both ways, both inside one run of playing and idle stretches",
                "one more than the most packets, in its scarcer direction, that an unlisted address exchanged with the console while at home",
                "the longest gap both ways in the stream of the company address with the most packets in each playing stretch",
                "the longest burst of a company address at home with party chat off, its packets never further apart than Stream gap",
                "the largest distance between the last packet either way in a joining stretch from a player that then went silent and the first packet of the next playing stretch's relay",
                "the fewest players that went silent after one joining stretch whose playing stretch had a relay",
                "the smallest packet of the Sony or Microsoft address with the most packets at home with party chat on",
                "the largest packet of the Sony or Microsoft address with the most packets at home with party chat on",
                "nothing at the console tells which player relays others",
            ]
        );
    }
}
