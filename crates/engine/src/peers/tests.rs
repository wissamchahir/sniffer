use crate::ports::tests::trail_parts;
use crate::testing::after_epoch;
use std::hash::BuildHasher as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::{Admission, CHUNK, Flow, PEER_LIMIT, Peers, Roster, Traffic};
use crate::analysis::Spread;
use crate::datagram::{Datagram, Direction, Header, Ports};
use crate::rates::Rate;
use crate::sizes::Sizes;
use crate::testing::{GOOGLE, INTERNET_PEER};
use crate::text;

#[test]
fn each_peer_table_hashes_addresses_with_its_own_random_seed() {
    let first = Peers::default();
    let second = Peers::default();
    assert_ne!(
        first.positions.hasher().hash_one(GOOGLE),
        second.positions.hasher().hash_one(GOOGLE)
    );
}

fn at(seconds: u64) -> SystemTime {
    after_epoch(Duration::from_secs(seconds))
}

fn datagram(remote: [u8; 4], direction: Direction, bytes: u16, seconds: u64) -> Datagram {
    Datagram {
        local: Ipv4Addr::new(192, 168, 137, 23).into(),
        ports: Ports {
            local: 6672,
            remote: 6672,
        },
        direction,
        bytes,
        time: at(seconds),
        ..Datagram::sample(Ipv4Addr::from(remote).into())
    }
}

fn from_device(hardware: [u8; 6], seconds: u64) -> Datagram {
    Datagram {
        sender_hardware: Some(hardware),
        ..datagram([74, 125, 250, 129], Direction::Sent, 48, seconds)
    }
}

fn with_ports(direction: Direction, ports: Ports) -> Datagram {
    Datagram {
        ports,
        ..datagram([74, 125, 250, 129], direction, 48, 1)
    }
}

fn ipv6_datagram(address: &str) -> Datagram {
    Datagram {
        remote: address.parse::<Ipv6Addr>().expect("an address").into(),
        ..datagram([0, 0, 0, 0], Direction::Sent, 48, 1)
    }
}

#[test]
fn keys_a_peer_by_an_address_of_either_family() {
    let mut roster = Roster::default();
    let player = "2606:4700:4700::1111";
    assert_eq!(
        roster.record(ipv6_datagram(player)),
        Admission::Kept { is_new: true }
    );
    assert_eq!(
        roster.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 2)),
        Admission::Kept { is_new: true }
    );
    let addresses: Vec<IpAddr> = roster.peers().iter().map(|peer| peer.address).collect();
    assert_eq!(
        addresses,
        [
            player.parse::<Ipv6Addr>().expect("an address").into(),
            IpAddr::V4(Ipv4Addr::new(74, 125, 250, 129))
        ]
    );
    let player_address: IpAddr = player.parse::<Ipv6Addr>().expect("an address").into();
    assert_eq!(
        roster.peers().get(player_address).map(|peer| peer.address),
        Some(player_address)
    );
}

#[test]
fn counts_packets_and_bytes_each_way_per_address() {
    let mut roster = Roster::default();
    assert_eq!(
        roster.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 10)),
        Admission::Kept { is_new: true }
    );
    assert_eq!(
        roster.record(datagram([74, 125, 250, 129], Direction::Received, 60, 11)),
        Admission::Kept { is_new: false }
    );
    assert_eq!(
        roster.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 12)),
        Admission::Kept { is_new: false }
    );
    assert_eq!(
        roster
            .peers()
            .iter()
            .map(|peer| (
                peer.address,
                peer.flow.sent,
                peer.flow.received,
                peer.last_packet
            ))
            .collect::<Vec<_>>(),
        [(
            INTERNET_PEER.into(),
            Traffic {
                packets: 2,
                bytes: 96,
                sizes: Some(Sizes {
                    smallest: 48,
                    largest: 48
                })
            },
            Traffic {
                packets: 1,
                bytes: 60,
                sizes: Some(Sizes {
                    smallest: 60,
                    largest: 60
                })
            },
            at(12),
        )]
    );
    let peer = roster.peers().iter().next().cloned().expect("a peer");
    assert_eq!(
        peer.flow.sent_rates.at(at(13)),
        Rate {
            packets: 1,
            bytes: 48
        }
    );
    assert_eq!(
        peer.flow.received_rates.at(at(12)),
        Rate {
            packets: 1,
            bytes: 60
        }
    );
}

#[test]
fn keeps_each_sides_ports_apart_in_either_direction() {
    let mut roster = Roster::default();
    for (direction, ports) in [
        (
            Direction::Sent,
            Ports {
                local: 50_000,
                remote: 30_740,
            },
        ),
        (
            Direction::Sent,
            Ports {
                local: 50_001,
                remote: 30_741,
            },
        ),
        (
            Direction::Received,
            Ports {
                local: 50_002,
                remote: 30_742,
            },
        ),
    ] {
        roster.record(with_ports(direction, ports));
    }
    let peer = roster.peers().iter().next().cloned().expect("a peer");
    assert_eq!(
        trail_parts(&peer.flow.remote_ports),
        (30740, 30742, vec![30741], false, 2)
    );
    assert_eq!(
        trail_parts(&peer.flow.local_ports),
        (50000, 50002, vec![50001], false, 2)
    );
}

#[test]
fn counts_an_older_packet_in_the_totals_without_moving_its_rate_back() {
    let mut roster = Roster::default();
    roster.record(datagram([1, 1, 1, 1], Direction::Sent, 32, 20));
    roster.record(datagram([1, 1, 1, 1], Direction::Sent, 64, 19));
    let peer = roster.peers().iter().next().cloned().expect("a peer");
    assert_eq!(
        peer.flow.sent,
        Traffic {
            packets: 2,
            bytes: 96,
            sizes: Some(Sizes {
                smallest: 32,
                largest: 64
            })
        }
    );
    assert_eq!(
        peer.flow.sent_rates.at(at(21)),
        Rate {
            packets: 1,
            bytes: 32
        }
    );
}

#[test]
fn keeps_each_directions_smallest_and_largest_packets() {
    let mut roster = Roster::default();
    for (direction, bytes) in [
        (Direction::Sent, 48),
        (Direction::Sent, 120),
        (Direction::Received, 60),
    ] {
        roster.record(datagram([74, 125, 250, 129], direction, bytes, 1));
    }
    let peer = roster.peers().get(INTERNET_PEER.into()).expect("the peer");
    assert_eq!(
        peer.flow.sent.sizes,
        Some(Sizes {
            smallest: 48,
            largest: 120
        })
    );
    assert_eq!(
        peer.flow.received.sizes,
        Some(Sizes {
            smallest: 60,
            largest: 60
        })
    );
    assert_eq!(
        peer.flow.sent.average_size().map(text::average_size),
        Some("84.0 B".to_owned())
    );
}

#[test]
fn leaves_a_direction_without_a_packet_without_sizes() {
    let mut roster = Roster::default();
    roster.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 1));
    let peer = roster.peers().get(INTERNET_PEER.into()).expect("the peer");
    assert_eq!(peer.flow.received.sizes, None);
    assert_eq!(peer.flow.received.average_size(), None);
}

#[test]
fn measures_the_gaps_between_the_packets_the_peer_sent() {
    let mut roster = Roster::default();
    let received_at = |millis: u64| Datagram {
        direction: Direction::Received,
        time: at(0) + Duration::from_millis(millis),
        ..datagram([1, 1, 1, 1], Direction::Received, 48, 0)
    };
    roster.record(datagram([1, 1, 1, 1], Direction::Sent, 48, 0));
    for millis in [1_000, 1_010, 1_020, 1_015, 1_025] {
        roster.record(received_at(millis));
    }
    roster.record(Datagram {
        direction: Direction::Sent,
        time: at(0) + Duration::from_millis(1_030),
        ..datagram([1, 1, 1, 1], Direction::Sent, 48, 0)
    });
    let peer = roster.peers().iter().next().cloned().expect("a peer");
    assert_eq!(
        peer.flow.received_gaps.spread(),
        Some(Spread {
            count: 4,
            minimum: 0,
            lower_quartile: 0,
            median: 10_000,
            upper_quartile: 10_000,
            maximum: 10_000,
        })
    );
}

#[test]
fn stops_a_traffic_count_at_the_largest_number() {
    let mut traffic = Traffic {
        packets: u64::MAX,
        bytes: u64::MAX,
        sizes: None,
    };
    traffic.add(1);
    assert_eq!(
        traffic,
        Traffic {
            packets: u64::MAX,
            bytes: u64::MAX,
            sizes: Some(Sizes {
                smallest: 1,
                largest: 1
            })
        }
    );
}

#[test]
fn lists_peers_in_the_order_they_first_appeared() {
    let mut roster = Roster::default();
    assert!(roster.peers().is_empty());
    for remote in [
        [162, 159, 207, 0],
        [74, 125, 250, 129],
        [162, 159, 207, 0],
        [1, 1, 1, 1],
    ] {
        roster.record(datagram(remote, Direction::Sent, 48, 1));
    }
    let addresses: Vec<String> = roster
        .peers()
        .iter()
        .map(|peer| peer.address.to_string())
        .collect();
    assert_eq!(addresses, ["162.159.207.0", "74.125.250.129", "1.1.1.1"]);
    assert_eq!(roster.peers().count(), 3);
    assert!(!roster.peers().is_empty());
    assert_eq!(
        roster
            .peers()
            .get(INTERNET_PEER.into())
            .map(|peer| peer.flow.sent.packets),
        Some(1)
    );
    assert_eq!(roster.peers().get(GOOGLE.into()), None);
}

#[test]
fn keeps_the_earliest_and_latest_packet_times_when_packets_arrive_out_of_order() {
    let mut roster = Roster::default();
    roster.record(datagram([1, 1, 1, 1], Direction::Sent, 32, 20));
    roster.record(datagram([1, 1, 1, 1], Direction::Received, 32, 19));
    roster.record(datagram([1, 1, 1, 1], Direction::Sent, 32, 21));
    assert_eq!(
        roster
            .peers()
            .iter()
            .next()
            .map(|peer| (peer.first_packet, peer.last_packet)),
        Some((at(19), at(21)))
    );
}

#[test]
fn counts_a_packet_from_an_address_the_console_never_answered() {
    let mut roster = Roster::default();
    assert_eq!(
        roster.record(datagram([203, 0, 113, 9], Direction::Received, 48, 1)),
        Admission::Unanswered
    );
    assert!(roster.peers().is_empty());
    let before = roster.packets_before_console_sent();
    assert_eq!((before.packets(), before.addresses()), (1, 1));
    assert_eq!(roster.left_out(), 0);
}

#[test]
fn leaves_out_a_new_peer_past_the_limit_and_keeps_a_known_one() {
    let mut roster = Roster::holding(2);
    assert_eq!(
        roster.record(datagram([1, 1, 1, 1], Direction::Sent, 48, 1)),
        Admission::Kept { is_new: true }
    );
    assert_eq!(
        roster.record(datagram([8, 8, 8, 8], Direction::Sent, 48, 1)),
        Admission::Kept { is_new: true }
    );
    assert_eq!(
        roster.record(datagram([9, 9, 9, 9], Direction::Sent, 48, 1)),
        Admission::LeftOut
    );
    assert_eq!(roster.peers().count(), 2);
    assert_eq!(roster.left_out(), 1);
    assert_eq!(
        roster.record(datagram([1, 1, 1, 1], Direction::Received, 48, 2)),
        Admission::Kept { is_new: false }
    );
    assert_eq!(
        roster
            .peers()
            .get(Ipv4Addr::new(1, 1, 1, 1).into())
            .map(|peer| peer.flow.received.packets),
        Some(1)
    );
}

#[test]
fn keeps_a_peers_new_hardware_address() {
    let mut roster = Roster::holding(1);
    let sony = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
    let random = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    assert_eq!(
        roster.record(from_device(sony, 1)),
        Admission::Kept { is_new: true }
    );
    assert_eq!(
        roster.record(from_device(random, 2)),
        Admission::Kept { is_new: false }
    );
    assert_eq!(roster.devices().count(), 2);
}

fn host(number: usize) -> [u8; 4] {
    0x5100_0000_u32
        .saturating_add(u32::try_from(number).expect("the number fits"))
        .to_be_bytes()
}

fn holding(count: usize) -> Peers {
    let mut peers = Peers::default();
    for number in 0..count {
        assert_eq!(
            peers.record(datagram(host(number), Direction::Sent, 48, 1), PEER_LIMIT),
            Admission::Kept { is_new: true }
        );
    }
    peers
}

fn packets_sent_to(peers: &Peers, number: usize) -> Option<u64> {
    peers
        .get(Ipv4Addr::from(host(number)).into())
        .map(|peer| peer.flow.sent.packets)
}

#[test]
fn a_packet_after_a_snapshot_copies_only_the_chunk_of_its_peer() {
    let mut peers = holding(2 * CHUNK + 3);
    let snapshot = peers.clone();
    for number in [0, 2 * CHUNK] {
        assert_eq!(
            peers.record(datagram(host(number), Direction::Sent, 48, 2), PEER_LIMIT),
            Admission::Kept { is_new: false }
        );
    }
    for number in 0..2 * CHUNK + 3 {
        let is_touched = number == 0 || number == 2 * CHUNK;
        assert_eq!(packets_sent_to(&snapshot, number), Some(1), "{number}");
        assert_eq!(
            packets_sent_to(&peers, number),
            Some(1 + u64::from(is_touched)),
            "{number}"
        );
    }
    let is_shared: Vec<bool> = peers
        .chunks
        .iter()
        .zip(&snapshot.chunks)
        .map(|(ours, theirs)| Arc::ptr_eq(ours, theirs))
        .collect();
    assert_eq!(is_shared, [false, true]);
    assert!(Arc::ptr_eq(&peers.positions, &snapshot.positions));
}

#[test]
fn a_later_packet_reaches_the_peer_it_came_from_in_every_chunk() {
    let mut peers = holding(2 * CHUNK + 3);
    let touched = [CHUNK + 5, 2 * CHUNK + 1];
    for number in touched {
        assert_eq!(
            peers.record(datagram(host(number), Direction::Sent, 48, 2), PEER_LIMIT),
            Admission::Kept { is_new: false }
        );
    }
    for number in 0..2 * CHUNK + 3 {
        assert_eq!(
            packets_sent_to(&peers, number),
            Some(1 + u64::from(touched.contains(&number))),
            "{number}"
        );
    }
}

#[test]
fn a_new_peer_after_a_snapshot_stays_out_of_the_snapshot() {
    for count in [0, CHUNK - 1, CHUNK, 2 * CHUNK + 3] {
        let mut peers = holding(count);
        let snapshot = peers.clone();
        assert_eq!(
            peers.record(datagram(host(count), Direction::Sent, 48, 2), PEER_LIMIT),
            Admission::Kept { is_new: true }
        );
        assert_eq!(
            (snapshot.count(), peers.count()),
            (count, count + 1),
            "{count} peers held"
        );
        assert_eq!(snapshot.is_empty(), count == 0, "{count} peers held");
        assert_eq!(
            packets_sent_to(&snapshot, count),
            None,
            "{count} peers held"
        );
        assert_eq!(
            packets_sent_to(&peers, count),
            Some(1),
            "{count} peers held"
        );
        assert_eq!(snapshot, holding(count), "{count} peers held");
    }
}

#[test]
fn says_how_many_peers_are_left_to_list_across_every_chunk() {
    for count in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5] {
        let peers = holding(count);
        let mut listing = peers.iter();
        for seen in 0..count {
            assert_eq!(
                listing.len(),
                count - seen,
                "{seen} of {count} peers listed"
            );
            assert_eq!(
                listing.next().map(|peer| peer.address),
                Some(IpAddr::from(host(seen))),
                "{seen} of {count} peers listed"
            );
        }
        assert_eq!(listing.len(), 0, "{count} peers listed");
        assert_eq!(listing.next(), None, "{count} peers listed");
        assert_eq!((&peers).into_iter().count(), count, "{count} peers listed");
    }
}

#[test]
fn a_stranger_after_a_snapshot_copies_the_addresses_only_when_it_is_new() {
    let mut roster = Roster::default();
    roster.record(datagram([203, 0, 113, 9], Direction::Received, 80, 1));
    let snapshot = roster.clone();
    roster.record(datagram([203, 0, 113, 9], Direction::Received, 80, 2));
    assert!(Arc::ptr_eq(
        &roster.packets_before_console_sent().addresses,
        &snapshot.packets_before_console_sent().addresses
    ));
    roster.record(datagram([203, 0, 113, 10], Direction::Received, 80, 3));
    let (ours, theirs) = (
        roster.packets_before_console_sent(),
        snapshot.packets_before_console_sent(),
    );
    assert_eq!((ours.packets(), ours.addresses()), (3, 2));
    assert_eq!((theirs.packets(), theirs.addresses()), (1, 1));
}

fn with_hop_limit(direction: Direction, hop_limit: u8) -> Datagram {
    Datagram {
        header: Some(Header {
            hop_limit,
            differentiated_services: 0,
            congestion: 0,
            fragmentation: None,
        }),
        ..datagram([74, 125, 250, 129], direction, 48, 1)
    }
}

#[test]
fn keeps_the_last_received_hop_limit_and_counts_each_change_of_it() {
    let mut roster = Roster::default();
    let address = IpAddr::V4(Ipv4Addr::new(74, 125, 250, 129));
    roster.record(with_hop_limit(Direction::Sent, 128));
    let hops = |held: &Roster| held.peers().get(address).and_then(|peer| peer.flow.hops);
    assert_eq!(
        hops(&roster),
        None,
        "a sent packet carries this side's limit"
    );
    for limit in [50, 50, 52, 52, 50] {
        roster.record(with_hop_limit(Direction::Received, limit));
    }
    roster.record(with_hop_limit(Direction::Sent, 128));
    let trail = hops(&roster).expect("a received packet gave a hop limit");
    assert_eq!((trail.last, trail.changes, trail.hops()), (50, 2, 14));
}

#[test]
fn has_no_hops_for_a_peer_whose_received_packets_carry_no_header() {
    let mut roster = Roster::default();
    roster.record(datagram([74, 125, 250, 129], Direction::Sent, 48, 1));
    roster.record(datagram([74, 125, 250, 129], Direction::Received, 48, 2));
    let address = IpAddr::V4(Ipv4Addr::new(74, 125, 250, 129));
    assert_eq!(
        roster.peers().get(address).and_then(|peer| peer.flow.hops),
        None
    );
}

fn players_after(packets: &[(Direction, u16)]) -> usize {
    let mut roster = Roster::default();
    for (direction, remote) in packets.iter().copied() {
        roster.record(with_ports(
            direction,
            Ports {
                local: 6672,
                remote,
            },
        ));
    }
    roster
        .peers()
        .iter()
        .next()
        .map(|peer| peer.flow.remote_players.count())
        .expect("a peer")
}

#[test]
fn counts_two_players_from_the_ports_a_peer_received_from_in_turn() {
    let mut packets = vec![(Direction::Sent, 6672)];
    packets.extend((0_i32..40_i32).map(|index| {
        (
            Direction::Received,
            if index % 2_i32 == 0_i32 { 1043 } else { 6672 },
        )
    }));
    assert_eq!(players_after(&packets), 2);
}

#[test]
fn ignores_the_ports_the_console_sent_to_when_counting_players() {
    let mut packets = vec![(Direction::Sent, 6672), (Direction::Received, 6672)];
    for _ in 0_i32..40_i32 {
        packets.extend([
            (Direction::Sent, 6672),
            (Direction::Sent, 1043),
            (Direction::Sent, 1044),
        ]);
    }
    assert_eq!(players_after(&packets), 1);
}

#[test]
fn closes_the_open_second_of_both_directions_and_says_whether_any_closed() {
    let flow_with = |directions: &[Direction]| {
        let first = datagram([74, 125, 250, 129], directions[0], 48, 10);
        let mut flow = Flow::starting(&first);
        for direction in directions {
            flow.add(&datagram([74, 125, 250, 129], *direction, 48, 10));
        }
        flow
    };
    let mut both = flow_with(&[Direction::Sent, Direction::Received]);
    assert!(!both.finish_rates(at(10)));
    assert!(both.finish_rates(at(12)));
    assert!(!both.finish_rates(at(12)));
    let mut sent_only = flow_with(&[Direction::Sent]);
    assert!(sent_only.finish_rates(at(12)));
    assert!(!sent_only.finish_rates(at(12)));
    let mut received_only = flow_with(&[Direction::Received]);
    assert!(received_only.finish_rates(at(12)));
    assert!(!received_only.finish_rates(at(12)));
}
