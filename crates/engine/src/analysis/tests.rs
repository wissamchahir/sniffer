use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::ops::Range;
use std::slice;

use super::numbers::Prose;
use super::{
    Counts, Ending, Facts, FragmentationCounts, NetworkOwners, OneWay, Owner, Packet, Pause,
    RunCounter, Spread, gaps, gather, owner,
};
use crate::capture::Statistics;
use crate::capturing::RunNumber;
use crate::datagram::{Direction, Ports};
use crate::location::{AsNumber, Location, Locations, NetworkName};
use crate::recording::{ReadError, RunStatistics, first_line};
use crate::session::Owners as _;
use crate::test_support::recording_text::{
    PLAYER, RELAY, STARTED, VOICE, ipv6_packet, line, locate, packet, packet_between,
    packet_with_header, recording,
};
use crate::test_support::{CONSOLE, INTERNET_PEER};

pub(crate) fn prose(prose: Prose) -> String {
    format!("{prose:?}").replace(", ", " ")
}

pub(crate) fn facts(text: &str) -> Facts {
    gather(text.as_bytes(), "test.recording", &locate).expect("a recording")
}

#[test]
fn numbers_each_run_once_and_closes_it_once() {
    let mut run_counter = RunCounter::Before;
    assert_eq!(run_counter.number(), 0);
    assert_eq!(run_counter.close(10), None);
    assert_eq!(run_counter.number(), 0);
    assert_eq!(run_counter.open(10), None);
    assert_eq!(run_counter.number(), 1);
    assert_eq!(run_counter.open(20), Some(10));
    assert_eq!(run_counter.number(), 3);
    assert_eq!(run_counter.close(25), Some(5));
    assert_eq!(run_counter.number(), 4);
    assert_eq!(run_counter.close(30), None);
}

#[test]
fn keeps_an_ipv6_peer_with_an_unknown_location() {
    let text = recording(&[line(0, STARTED), ipv6_packet(1_000, "sent")]);
    let facts = facts(&text);
    assert_eq!(facts.packets, 1);
    let series = facts.series.first().expect("the IPv6 peer");
    assert_eq!(
        series.address,
        IpAddr::V6("2606:4700:4700::1111".parse().expect("an address"))
    );
    assert_eq!(series.location, Location::default());
}

#[test]
fn gathers_each_peers_packets_in_time_order_within_each_run() {
    let text = recording(&[
        line(0, STARTED),
        packet(1500, "received", PLAYER, 120),
        packet(1000, "sent", PLAYER, 100),
        packet(2000, "sent", RELAY, 60),
        line(3000, "note playing"),
        line(4000, "statistics 1 530 2"),
        line(5000, "paused 1"),
        line(9000, "resumed 2 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}"),
        packet(9500, "received", PLAYER, 130),
        line(10000, "closed 2"),
        line(10000, "ended"),
    ]);
    let facts = facts(&text);
    assert_eq!(facts.observed, 6_000_000);
    assert_eq!(facts.runs, [RunNumber::of(1), RunNumber::of(2)]);
    assert_eq!(facts.packets, 4);
    assert_eq!(facts.ending, Ending::Ended);
    assert_eq!(facts.notes, [(1_793_999_003_000_000, "playing".to_owned())]);
    assert_eq!(
        facts.statistics,
        [RunStatistics {
            run: RunNumber::of(1),
            statistics: Statistics {
                received: 530,
                dropped: 2
            },
        }]
    );
    let addresses: Vec<_> = facts
        .series
        .iter()
        .map(|series| (series.address, series.owner))
        .collect();
    assert_eq!(
        addresses,
        [
            (IpAddr::V4(PLAYER), Owner::Unlisted),
            (IpAddr::V4(RELAY), Owner::Company)
        ]
    );
    let player: Vec<_> = facts
        .series
        .first()
        .expect("the player")
        .packets
        .iter()
        .map(|packet| {
            (
                packet.run,
                packet.time - 1_793_999_000_000_000,
                packet.bytes,
            )
        })
        .collect();
    assert_eq!(
        player,
        [
            (1, 1_000_000, 100),
            (1, 1_500_000, 120),
            (3, 9_500_000, 130)
        ]
    );
}

#[test]
fn refuses_a_recording_whose_run_line_names_another_run() {
    let text = recording(&[line(0, STARTED), line(1000, "closed 2")]);
    assert_eq!(
        gather(text.as_bytes(), "test.recording", &locate),
        Err(ReadError::Run {
            named: RunNumber::of(2),
            open: Some(RunNumber::of(1))
        })
    );
}

#[test]
fn says_how_a_recording_ended() {
    let started = line(0, STARTED);
    let cut = format!(
        "{}1793999001.000000 sent",
        recording(slice::from_ref(&started))
    );
    assert_eq!(facts(&cut).ending, Ending::Cut);
    assert_eq!(facts(&cut).observed, 0);
    let unended = recording(&[started, packet(2000, "sent", PLAYER, 48)]);
    assert_eq!(facts(&unended).ending, Ending::Unended);
    assert_eq!(facts(&unended).observed, 2_000_000);
    assert_eq!(facts(&recording(&[])).first, None);
    assert_eq!(
        gather("sniffer-recording 5\n".as_bytes(), "x", &locate),
        Err(ReadError::Newer { found: 5, known: 4 })
    );
}

#[test]
fn summarizes_by_the_nearest_rank_five_numbers() {
    assert_eq!(
        Spread::of(vec![8, 1, 7, 2, 6, 3, 5, 4]),
        Some(Spread {
            count: 8,
            minimum: 1,
            lower_quartile: 2,
            median: 4,
            upper_quartile: 6,
            maximum: 8
        })
    );
    assert_eq!(
        Spread::of(vec![5]).map(|spread| (spread.lower_quartile, spread.upper_quartile)),
        Some((5, 5))
    );
    assert_eq!(Spread::of(Vec::new()), None);
}

#[test]
fn sorts_rockstar_sony_and_microsoft_networks() {
    let owned = |number: u32| {
        owner(&Location {
            country: None,
            network: Some(NetworkName {
                number: AsNumber(number),
                name: String::new(),
            }),
        })
    };
    assert_eq!(
        [46_555, 202_021, 33_353, 25_562, 8075, 8068, 5089].map(owned),
        [
            Owner::Company,
            Owner::Company,
            Owner::PartyHost,
            Owner::PartyHost,
            Owner::PartyHost,
            Owner::Unlisted,
            Owner::Unlisted
        ]
    );
    assert_eq!(owner(&Location::default()), Owner::Unlisted);
}

#[test]
fn names_the_owner_of_a_built_in_address_as_the_analyser_does() {
    let locations = Locations::built_in();
    let owners = NetworkOwners::built_in();
    for (address, expected) in [
        (Ipv4Addr::new(104, 255, 104, 10), Owner::Company),
        (Ipv4Addr::new(185, 56, 64, 1), Owner::Company),
        (Ipv4Addr::new(155, 133, 226, 1), Owner::Company),
        (Ipv4Addr::new(51, 137, 137, 111), Owner::PartyHost),
        (INTERNET_PEER, Owner::Unlisted),
    ] {
        assert_eq!(owners.owner(IpAddr::V4(address)), expected, "{address}");
        assert_eq!(owner(&locations.locate(address)), expected, "{address}");
    }
    let unlocated = IpAddr::V6("2606:4700:4700::1111".parse().expect("an address"));
    assert_eq!(owners.owner(unlocated), Owner::Unlisted);
}

#[test]
fn names_each_pause_with_its_start_and_length() {
    let text = recording(&[
        line(0, STARTED),
        packet(1000, "sent", PLAYER, 100),
        line(5000, "paused 1"),
        line(
            25_300,
            "resumed 2 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}",
        ),
        packet(26_000, "received", PLAYER, 130),
        line(30_000, "paused 2"),
        line(
            31_000,
            "resumed 3 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}",
        ),
        line(40_000, "paused 3"),
        line(41_000, "closed 3"),
        line(41_000, "ended"),
    ]);
    let gathered = facts(&text);
    assert_eq!(
        gathered.pauses,
        [
            Pause {
                start: 1_793_999_005_000_000,
                length: 20_300_000
            },
            Pause {
                start: 1_793_999_030_000_000,
                length: 1_000_000
            },
        ]
    );
    assert_eq!(
        facts(&recording(&[line(0, STARTED), line(5000, "closed 1")])).pauses,
        []
    );
}

#[test]
fn measures_no_gap_across_a_pause() {
    let at = |run, time| Packet {
        run,
        time,
        direction: Direction::Received,
        bytes: 48,
        ports: Ports {
            local: 6672,
            remote: 6672,
        },
        header: None,
    };
    assert_eq!(
        gaps(&[at(0, 1), at(0, 4), at(1, 90), at(1, 95)], |_| true),
        [(1, 4), (90, 95)]
    );
    assert_eq!(gaps(&[], |_| true), []);
}

#[test]
fn gathers_the_recording_its_notes_and_each_peers_flow() {
    let text = recording(&[
        line(0, STARTED),
        packet(1000, "sent", PLAYER, 100),
        packet(1500, "received", PLAYER, 120),
        packet(2000, "received", PLAYER, 140),
        line(3000, "note playing"),
        line(3500, "statistics 1 500 0"),
        line(4000, "statistics 1 530 2"),
        line(5000, "closed 1"),
        line(5000, "ended"),
    ]);
    let gathered = facts(&text);
    assert_eq!(
        (
            gathered.observed,
            gathered.runs.len(),
            gathered.packets,
            gathered.ending
        ),
        (5_000_000, 1, 3, Ending::Ended)
    );
    assert_eq!(
        gathered.kernel_statistics(),
        [RunStatistics {
            run: RunNumber::of(1),
            statistics: Statistics {
                received: 530,
                dropped: 2,
            },
        }]
    );
    let start = gathered.first.expect("a first entry");
    assert_eq!(
        gathered
            .notes
            .iter()
            .map(|(time, note)| (time - start, note.as_str()))
            .collect::<Vec<_>>(),
        [(3_000_000, "playing")]
    );
    let series = gathered.series.first().expect("one peer");
    assert_eq!(
        (series.address, series.owner),
        (IpAddr::V4(PLAYER), Owner::Unlisted)
    );
    let same = |value| Spread {
        count: 1,
        minimum: value,
        lower_quartile: value,
        median: value,
        upper_quartile: value,
        maximum: value,
    };
    assert_eq!(
        series.one_way(Direction::Sent),
        OneWay {
            packets: 1,
            bytes: 100,
            sizes: Some(same(100)),
            gaps: None,
        }
    );
    assert_eq!(
        series.one_way(Direction::Received),
        OneWay {
            packets: 2,
            bytes: 260,
            sizes: Some(Spread {
                count: 2,
                minimum: 120,
                lower_quartile: 120,
                median: 120,
                upper_quartile: 140,
                maximum: 140,
            }),
            gaps: Some(same(500_000)),
        }
    );
}

#[test]
fn counts_each_directions_lengths_and_ports() {
    let text = recording(&[
        line(0, STARTED),
        packet_between(1000, "sent", (50_000, 6672), PLAYER, 100),
        packet_between(1100, "sent", (50_000, 6673), PLAYER, 100),
        packet_between(1500, "received", (50_000, 6672), PLAYER, 120),
        packet_between(2000, "received", (50_000, 0xF00F), PLAYER, 140),
        packet_between(2500, "received", (50_000, 6672), PLAYER, 120),
    ]);
    let gathered = facts(&text);
    let series = gathered.series.first().expect("one peer");
    assert_eq!(
        series.counts(Direction::Sent),
        Counts {
            lengths: BTreeMap::from([(100, 2)]),
            source_ports: BTreeMap::from([(50_000, 2)]),
            destination_ports: BTreeMap::from([(6672, 1), (6673, 1)]),
            without_header: 2,
            ..Counts::default()
        }
    );
    assert_eq!(
        series.counts(Direction::Received),
        Counts {
            lengths: BTreeMap::from([(120, 2), (140, 1)]),
            source_ports: BTreeMap::from([(6672, 2), (0xF00F, 1)]),
            destination_ports: BTreeMap::from([(50_000, 3)]),
            without_header: 3,
            ..Counts::default()
        }
    );
}

#[test]
fn counts_each_directions_hop_limits_service_bits_and_fragmentation() {
    let text = recording(&[
        line(0, STARTED),
        packet_with_header(1000, "sent", PLAYER, 48, "128 0 0 -"),
        packet_with_header(1100, "sent", PLAYER, 48, "128 0 0 -"),
        packet_with_header(1500, "received", PLAYER, 60, "58 0 0 D"),
        packet_with_header(2000, "received", PLAYER, 60, "51 0 0 Z"),
        packet_with_header(2500, "received", PLAYER, 60, "52 0 0 Z"),
        packet_with_header(3000, "received", PLAYER, 60, "52 46 2 DZ"),
    ]);
    let gathered = facts(&text);
    let series = gathered.series.first().expect("one peer");
    let sent = series.counts(Direction::Sent);
    assert_eq!(sent.hop_limits, BTreeMap::from([(128, 2)]));
    assert_eq!(sent.differentiated_services, BTreeMap::from([(0, 2)]));
    assert_eq!(sent.congestion, BTreeMap::from([(0, 2)]));
    assert_eq!(
        sent.fragmentation,
        FragmentationCounts {
            forbidden: 0,
            allowed: 2,
            zero_identification: 0,
            nonzero_identification: 2,
        }
    );
    assert_eq!((sent.with_header, sent.without_header), (2, 0));
    let received = series.counts(Direction::Received);
    assert_eq!(
        received.hop_limits,
        BTreeMap::from([(51, 1), (52, 2), (58, 1)])
    );
    assert_eq!(
        received.differentiated_services,
        BTreeMap::from([(0, 3), (46, 1)])
    );
    assert_eq!(received.congestion, BTreeMap::from([(0, 3), (2, 1)]));
    assert_eq!(
        received.fragmentation,
        FragmentationCounts {
            forbidden: 2,
            allowed: 2,
            zero_identification: 3,
            nonzero_identification: 1,
        }
    );
    assert_eq!((received.with_header, received.without_header), (4, 0));
}

#[test]
fn counts_an_ipv6_packet_with_no_fragmentation_and_a_packet_without_a_header_apart() {
    let text = recording(&[
        line(0, STARTED),
        line(
            1000,
            "received 192.168.137.23:6672 [2606:4700:4700::1111]:6672 100 - 56 0 0 -",
        ),
        ipv6_packet(1500, "received"),
    ]);
    let gathered = facts(&text);
    let series = gathered.series.first().expect("one peer");
    let received = series.counts(Direction::Received);
    assert_eq!(received.hop_limits, BTreeMap::from([(56, 1)]));
    assert_eq!(received.fragmentation, FragmentationCounts::default());
    assert_eq!((received.with_header, received.without_header), (1, 1));
}

#[test]
fn gathers_each_peers_tcp_syns_in_time_order_and_counts_no_packet_for_them() {
    let syn = |milliseconds: u64, remote: Ipv4Addr| {
        line(
            milliseconds,
            &format!("syn {CONSOLE}:6672 {remote}:50000 -"),
        )
    };
    let text = recording(&[
        line(0, STARTED),
        packet(1000, "sent", PLAYER, 100),
        syn(3000, PLAYER),
        syn(2000, PLAYER),
        packet(4000, "sent", RELAY, 100),
        syn(5000, VOICE),
    ]);
    let gathered = facts(&text);
    assert!(gathered.can_hold_syns);
    assert_eq!(gathered.packets, 2);
    assert_eq!(
        gathered
            .series
            .iter()
            .map(|series| (series.address, series.syns.clone(), series.packets.len()))
            .collect::<Vec<_>>(),
        [
            (
                IpAddr::V4(PLAYER),
                vec![1_793_999_002_000_000, 1_793_999_003_000_000],
                1
            ),
            (IpAddr::V4(RELAY), Vec::new(), 1),
            (IpAddr::V4(VOICE), vec![1_793_999_005_000_000], 0),
        ]
    );
}

#[test]
fn says_a_recording_before_version_four_cannot_hold_a_syn() {
    for (text, can_hold) in [
        ("sniffer-recording 3\n", false),
        ("sniffer-recording 4\n", true),
    ] {
        let gathered = gather(text.as_bytes(), "x", &locate).expect("a recording");
        assert_eq!(gathered.can_hold_syns, can_hold, "{text}");
    }
}

#[test]
fn counts_nothing_for_a_direction_without_packets() {
    let text = recording(&[line(0, STARTED), packet(1000, "sent", PLAYER, 100)]);
    let gathered = facts(&text);
    let series = gathered.series.first().expect("one peer");
    assert_eq!(series.counts(Direction::Received), Counts::default());
}

#[test]
fn survives_times_at_the_end_of_the_clock() {
    use std::fmt::Write as _;

    let mut text = format!("{}\n", first_line());
    for run in 1_i32..=40_i32 {
        write!(
            text,
            "0.000000 resumed {run} this-pc 192.168.1.0/24 {{D2C4A6E8}}\n500000000000.000000 paused {run}\n"
        ).unwrap_or_default();
    }
    assert_eq!(facts(&text).observed, u64::MAX);
}

#[test]
fn calls_a_recording_ended_only_when_its_last_entry_is_the_end() {
    let text = recording(&[
        line(0, STARTED),
        line(1000, "ended"),
        line(2000, "resumed 2 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}"),
        packet(3000, "received", PLAYER, 48),
    ]);
    assert_eq!(facts(&text).ending, Ending::Unended);
}

#[test]
fn measures_no_gap_from_a_packet_before_the_capture_started() {
    let text = recording(&[
        packet(0, "received", PLAYER, 48),
        line(10_000, STARTED),
        packet(11_000, "received", PLAYER, 48),
        line(12_000, "ended"),
    ]);
    let gathered = facts(&text);
    let series = gathered.series.first().expect("one peer");
    let received = series.one_way(Direction::Received);
    assert_eq!((received.packets, received.bytes), (2, 96));
    assert_eq!(received.sizes.map(|sizes| sizes.count), Some(2));
    assert_eq!(received.gaps, None);
    assert_eq!(
        series.one_way(Direction::Sent),
        OneWay {
            packets: 0,
            bytes: 0,
            sizes: None,
            gaps: None,
        }
    );
}

#[test]
fn sorts_each_peer_by_the_network_that_owns_it() {
    let unended = recording(&[
        line(0, STARTED),
        packet(1000, "sent", RELAY, 48),
        packet(1500, "sent", VOICE, 48),
    ]);
    let gathered = facts(&unended);
    assert_eq!(gathered.ending, Ending::Unended);
    assert_eq!(
        gathered
            .series
            .iter()
            .map(|series| (
                series.address,
                series.owner,
                series
                    .location
                    .network
                    .as_ref()
                    .map(|network| network.number)
            ))
            .collect::<Vec<_>>(),
        [
            (IpAddr::V4(RELAY), Owner::Company, Some(AsNumber(46_555))),
            (IpAddr::V4(VOICE), Owner::PartyHost, Some(AsNumber(33_353))),
        ]
    );
    let cut = format!("{unended}1793999002.000000 sent");
    assert_eq!(facts(&cut).ending, Ending::Cut);
}

fn played(remote: Ipv4Addr, milliseconds: Range<u64>) -> Vec<String> {
    milliseconds
        .step_by(500)
        .flat_map(|moment| {
            [
                packet(moment, "sent", remote, 120),
                packet(moment, "received", remote, 120),
            ]
        })
        .collect()
}

#[test]
fn counts_each_lobby_by_the_players_it_held_longest_while_live_and_beside_each_typed_count() {
    use crate::analysis::{LobbyStretch, TypedCount};
    use crate::session::Numbers;
    use crate::session::numbers::tests::REPORT;
    let [first, second, third, fourth] = [1, 2, 3, 4].map(|last| Ipv4Addr::new(81, 2, 0, last));
    let mut lines = vec![line(0, STARTED)];
    let mut traffic: Vec<String> = [first, second]
        .into_iter()
        .flat_map(|player| played(player, 1_000..10_001))
        .chain(
            [third, fourth]
                .into_iter()
                .flat_map(|player| played(player, 13_000..40_001)),
        )
        .chain([first, second].into_iter().flat_map(|player| {
            [
                packet(25_000, "received", player, 67),
                packet(25_010, "sent", player, 67),
            ]
        }))
        .collect();
    traffic.push(line(26_000, "paused 1"));
    traffic.push(line(30_000, "note count 3"));
    traffic.push(line(
        37_000,
        "resumed 2 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}",
    ));
    traffic.push(line(38_000, "note count 2"));
    traffic.push(line(39_000, "note countdown 5"));
    traffic.push(line(39_000, "note count five"));
    traffic.sort();
    lines.extend(traffic);
    lines.push(line(40_000, "closed 2"));
    lines.push(line(40_000, "ended"));
    let text = recording(&lines);
    let numbers = Numbers::read(REPORT).expect("the report reads");
    let microseconds = |milliseconds: u64| (1_793_999_000_000 + milliseconds) * 1_000;
    assert_eq!(
        super::lobbies(&facts(&text), numbers, text.as_bytes()),
        Ok(vec![
            LobbyStretch {
                since: microseconds(1_000),
                players: 2,
                typed: Vec::new(),
            },
            LobbyStretch {
                since: microseconds(13_000),
                players: 4,
                typed: vec![
                    TypedCount {
                        at: microseconds(30_000),
                        typed: 3,
                        players: None,
                        no_direct_link: 0,
                    },
                    TypedCount {
                        at: microseconds(38_000),
                        typed: 2,
                        players: Some(2),
                        no_direct_link: 0,
                    },
                ],
            },
        ])
    );
}
