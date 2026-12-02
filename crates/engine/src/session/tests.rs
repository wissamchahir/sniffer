mod direct_link;
mod lobby;
mod players;

use std::iter;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::time::{Duration, Instant};

use super::numbers::tests::REPORT;
use super::{Kind, Measured, Member, Numbers, Owner, Phase, Session, State, Stay};
use crate::VariantArray as _;
use crate::datagram::{Datagram, Direction, Ports};
use crate::recording::RunLifecycle;
use crate::testing::at;

const PLAYERS: [[u8; 4]; 3] = [[81, 12, 40, 7], [86, 4, 11, 200], [92, 170, 3, 9]];
const RELAY: [u8; 4] = [185, 56, 65, 10];
const COMPANY_PORT: u16 = 61_456;
const SONY_PLAYERS: [[u8; 4]; 2] = [[104, 142, 181, 192], [104, 142, 189, 192]];
const MAPPED_PORTS: [u16; 2] = [60_505, 17_309];
const GOODBYE: u16 = 67;
const PARTY_CHAT_PORT: u16 = 49_152;

fn session() -> Session {
    let mut session = Session::new(Numbers::read(REPORT).expect("the report reads"));
    session.start();
    session
}

fn packet(
    session: &mut Session,
    remote: [u8; 4],
    direction: Direction,
    milliseconds: u64,
    owner: Owner,
) -> Stay {
    sized(session, remote, direction, milliseconds, owner, 120)
}

fn sized(
    session: &mut Session,
    remote: [u8; 4],
    direction: Direction,
    milliseconds: u64,
    owner: Owner,
    bytes: u16,
) -> Stay {
    session.hear(
        Datagram {
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            ports: Ports {
                local: if owner == Owner::PartyHost {
                    PARTY_CHAT_PORT
                } else {
                    6672
                },
                remote: if owner == Owner::Unlisted && remote != RELAY {
                    6672
                } else {
                    COMPANY_PORT
                },
            },
            direction,
            bytes,
            time: at(milliseconds),
            ..Datagram::sample(Ipv4Addr::from(remote).into())
        },
        owner,
        Instant::now(),
    )
}

fn goodbye(
    session: &mut Session,
    remote: [u8; 4],
    direction: Direction,
    milliseconds: u64,
) -> Stay {
    sized(
        session,
        remote,
        direction,
        milliseconds,
        Owner::Unlisted,
        GOODBYE,
    )
}

fn leave(session: &mut Session, remote: [u8; 4], milliseconds: u64) {
    goodbye(session, remote, Direction::Received, milliseconds);
    goodbye(
        session,
        remote,
        Direction::Sent,
        milliseconds.saturating_add(10),
    );
}

fn ipv6_packet(session: &mut Session, address: &str, milliseconds: u64) {
    session.hear(
        Datagram {
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            bytes: 120,
            time: at(milliseconds),
            ..Datagram::sample(address.parse::<Ipv6Addr>().expect("an address").into())
        },
        Owner::Unlisted,
        Instant::now(),
    );
}

#[test]
fn keeps_a_peer_by_an_address_of_either_family() {
    let mut session = session();
    let address = "2606:4700:4700::1111";
    ipv6_packet(&mut session, address, 1_000);
    let peer = session
        .peer(address.parse::<Ipv6Addr>().expect("an address").into())
        .expect("a peer");
    assert_eq!(
        (peer.address, peer.latest.sent.packets),
        (
            IpAddr::V6(address.parse::<Ipv6Addr>().expect("an address")),
            1
        )
    );
}

fn sony_packet(
    session: &mut Session,
    index: usize,
    direction: Direction,
    milliseconds: u64,
    port: u16,
) {
    session.hear(
        Datagram {
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            ports: Ports {
                local: 6672,
                remote: port,
            },
            direction,
            bytes: 120,
            time: at(milliseconds),
            ..Datagram::sample(Ipv4Addr::from(SONY_PLAYERS[index]).into())
        },
        Owner::PartyHost,
        Instant::now(),
    );
}

#[test]
fn a_sony_address_that_joined_on_the_game_port_counts_as_a_player() {
    let mut session = session();
    for (index, port) in MAPPED_PORTS.into_iter().enumerate() {
        sony_packet(&mut session, index, Direction::Sent, 0, 6672);
        sony_packet(&mut session, index, Direction::Sent, 50, 6672);
        for moment in (100..10_000).step_by(100) {
            sony_packet(&mut session, index, Direction::Sent, moment, port);
            sony_packet(&mut session, index, Direction::Received, moment, port);
        }
    }
    for address in SONY_PLAYERS {
        assert_eq!(
            state(&session, address).map(|peer| peer.0),
            Some(Kind::Player),
            "{address:?}"
        );
        sized(
            &mut session,
            address,
            Direction::Received,
            24_000,
            Owner::PartyHost,
            GOODBYE,
        );
        assert_eq!(
            state(&session, address),
            Some((Kind::Player, State::Left, 0, 1)),
            "{address:?}"
        );
    }
}

#[test]
fn a_sony_address_that_never_used_the_game_port_stays_a_party_host() {
    let mut session = session();
    for moment in (0..10_000).step_by(100) {
        sony_packet(&mut session, 0, Direction::Sent, moment, COMPANY_PORT);
        sony_packet(&mut session, 0, Direction::Received, moment, COMPANY_PORT);
    }
    assert_eq!(
        state(&session, SONY_PLAYERS[0]).map(|peer| peer.0),
        Some(Kind::Relay)
    );
}

fn listed_packet(
    session: &mut Session,
    remote: [u8; 4],
    direction: Direction,
    milliseconds: u64,
    ports: Ports,
) {
    owned_packet(
        session,
        remote,
        direction,
        milliseconds,
        (ports, Owner::PartyHost),
    );
}

fn owned_packet(
    session: &mut Session,
    remote: [u8; 4],
    direction: Direction,
    milliseconds: u64,
    (ports, owner): (Ports, Owner),
) {
    session.hear(
        Datagram {
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            ports,
            direction,
            bytes: 120,
            time: at(milliseconds),
            ..Datagram::sample(Ipv4Addr::from(remote).into())
        },
        owner,
        Instant::now(),
    );
}

fn kind_beside_a_player(
    remote: [u8; 4],
    owner: Owner,
    ports: Ports,
    player_ports: Ports,
) -> Option<Kind> {
    let mut session = session();
    for moment in (0..10_000).step_by(100) {
        owned_packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            moment,
            (player_ports, Owner::Unlisted),
        );
        owned_packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            moment,
            (player_ports, Owner::Unlisted),
        );
        for direction in Direction::VARIANTS {
            owned_packet(&mut session, remote, *direction, moment, (ports, owner));
        }
    }
    state(&session, remote).map(|peer| peer.0)
}

#[test]
fn a_company_address_that_answers_on_the_console_game_port_stays_a_relay() {
    let console_game_port = Ports {
        local: 6672,
        remote: 3454,
    };
    let player = Ports {
        local: 6672,
        remote: 6672,
    };
    assert_eq!(
        kind_beside_a_player(RELAY, Owner::Company, console_game_port, player),
        Some(Kind::Relay)
    );
    assert_eq!(
        kind_beside_a_player(RELAY, Owner::PartyHost, console_game_port, player),
        Some(Kind::Player)
    );
}

#[test]
fn a_party_host_on_a_port_only_a_one_way_peer_used_stays_a_relay() {
    let mut session = session();
    let console_side = Ports {
        local: 7000,
        remote: 3454,
    };
    for moment in (0..10_000).step_by(100) {
        owned_packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            moment,
            (
                Ports {
                    local: 7000,
                    remote: 5000,
                },
                Owner::Unlisted,
            ),
        );
        for direction in Direction::VARIANTS {
            owned_packet(
                &mut session,
                SONY_PLAYERS[0],
                *direction,
                moment,
                (console_side, Owner::PartyHost),
            );
        }
    }
    assert_eq!(
        state(&session, PLAYERS[0]).map(|peer| peer.0),
        Some(Kind::Unconfirmed)
    );
    assert_eq!(
        state(&session, SONY_PLAYERS[0]).map(|peer| peer.0),
        Some(Kind::Relay)
    );
}

#[test]
fn a_company_address_on_one_port_at_both_ends_counts_as_a_player() {
    let same_port = Ports {
        local: 50_000,
        remote: 50_000,
    };
    let player = Ports {
        local: 6672,
        remote: 6672,
    };
    assert_eq!(
        kind_beside_a_player(RELAY, Owner::Company, same_port, player),
        Some(Kind::Player)
    );
}

#[test]
fn a_sony_address_first_heard_mid_lobby_on_the_console_game_port_counts_as_a_player() {
    let mut session = session();
    let sony_cloud_console = Ports {
        local: 6672,
        remote: 3454,
    };
    for moment in (0..10_000).step_by(100) {
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            moment,
            Owner::Unlisted,
        );
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            moment,
            Owner::Unlisted,
        );
        listed_packet(
            &mut session,
            SONY_PLAYERS[0],
            Direction::Sent,
            moment,
            sony_cloud_console,
        );
        listed_packet(
            &mut session,
            SONY_PLAYERS[0],
            Direction::Received,
            moment,
            sony_cloud_console,
        );
    }
    assert_eq!(
        state(&session, SONY_PLAYERS[0]).map(|peer| peer.0),
        Some(Kind::Player)
    );
    assert_eq!(session.lobby().map(|lobby| lobby.players), Some(2));
}

#[test]
fn a_listed_address_the_console_only_sends_to_on_its_game_port_stays_a_service() {
    let mut session = session();
    let company_service = Ports {
        local: 6672,
        remote: COMPANY_PORT,
    };
    for moment in (0..10_000).step_by(100) {
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            moment,
            Owner::Unlisted,
        );
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            moment,
            Owner::Unlisted,
        );
    }
    for moment in (0..7_000).step_by(1_000) {
        listed_packet(
            &mut session,
            SONY_PLAYERS[1],
            Direction::Sent,
            moment,
            company_service,
        );
    }
    assert_eq!(
        state(&session, SONY_PLAYERS[1]).map(|peer| peer.0),
        Some(Kind::Service)
    );
}

fn play(session: &mut Session, remote: [u8; 4], milliseconds: Range<u64>, owner: Owner) -> bool {
    milliseconds
        .step_by(100)
        .fold(false, |has_rejoined, moment| {
            let sent = packet(session, remote, Direction::Sent, moment, owner);
            let received = packet(session, remote, Direction::Received, moment, owner);
            has_rejoined || sent == Stay::Started || received == Stay::Started
        })
}

fn member(session: &Session, remote: [u8; 4]) -> Member<'_> {
    session.peer(Ipv4Addr::from(remote).into()).expect("a peer")
}

fn joined_or_left(session: &Session, remote: [u8; 4]) -> Option<State> {
    state(session, remote).map(|peer| peer.1)
}

fn state(session: &Session, remote: [u8; 4]) -> Option<(Kind, State, u64, usize)> {
    session.peer(Ipv4Addr::from(remote).into()).map(|peer| {
        (
            peer.kind,
            peer.state,
            peer.times.rejoins,
            peer.earlier.len().saturating_add(1),
        )
    })
}

#[test]
fn a_clean_leaver_leaves_on_the_first_goodbye_and_the_other_makes_no_rejoin() {
    for (first, second) in [
        (Direction::Received, Direction::Sent),
        (Direction::Sent, Direction::Received),
    ] {
        let case = format!("{first:?} goodbye first, then {second:?}");
        let mut session = session();
        play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Sent,
            23_900,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Joined, 0, 1)),
            "{case}"
        );
        assert_eq!(
            goodbye(&mut session, PLAYERS[0], first, 23_970),
            Stay::Outside,
            "{case}"
        );
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Left, 0, 1)),
            "{case}"
        );
        assert_eq!(
            goodbye(&mut session, PLAYERS[0], second, 25_200),
            Stay::Outside,
            "{case}"
        );
        let peer = member(&session, PLAYERS[0]);
        assert_eq!(
            (
                peer.state,
                peer.times.rejoins,
                peer.earlier.len(),
                peer.latest.last_packet,
                peer.latest.sent.packets,
                peer.latest.received.packets
            ),
            (State::Left, 0, 0, at(9_900), 100, 100),
            "{case}"
        );
    }
}

#[test]
fn an_abrupt_leaver_leaves_on_the_goodbye_the_console_sends_after_its_last_packets() {
    let mut session = session();
    play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
    for moment in (10_000..26_000).step_by(250) {
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            moment,
            Owner::Unlisted,
        );
    }
    assert_eq!(joined_or_left(&session, PLAYERS[0]), Some(State::Joined));
    assert_eq!(
        goodbye(&mut session, PLAYERS[0], Direction::Sent, 41_010),
        Stay::Outside
    );
    let peer = member(&session, PLAYERS[0]);
    assert_eq!((peer.state, peer.times.rejoins), (State::Left, 0));
    assert_eq!(peer.latest.last_packet, at(25_750));
}

#[test]
fn a_new_stay_starts_only_once_packets_go_both_ways_after_the_goodbye() {
    let mut session = session();
    play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
    leave(&mut session, PLAYERS[0], 24_000);
    for moment in [35_000, 35_000, 35_050] {
        assert_eq!(
            packet(
                &mut session,
                PLAYERS[0],
                Direction::Received,
                moment,
                Owner::Unlisted,
            ),
            Stay::Outside
        );
    }
    assert_eq!(
        goodbye(&mut session, PLAYERS[0], Direction::Sent, 36_000),
        Stay::Outside
    );
    assert_eq!(
        state(&session, PLAYERS[0]),
        Some((Kind::Player, State::Left, 0, 1))
    );
    assert_eq!(
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            60_000,
            Owner::Unlisted,
        ),
        Stay::Started
    );
    let peer = member(&session, PLAYERS[0]);
    assert_eq!(
        (peer.state, peer.times.rejoins, peer.earlier.len() + 1),
        (State::Joined, 1, 2)
    );
    assert_eq!(
        (peer.earlier[0].first_packet, peer.earlier[0].last_packet),
        (at(0), at(9_900))
    );
    assert_eq!(
        (
            peer.latest.first_packet,
            peer.latest.last_packet,
            peer.latest.sent.packets,
            peer.latest.received.packets
        ),
        (at(60_000), at(60_000), 1, 0)
    );
    assert_eq!(
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            60_100,
            Owner::Unlisted,
        ),
        Stay::Kept
    );
    let answered = member(&session, PLAYERS[0]);
    assert_eq!(
        (
            answered.state,
            answered.times.rejoins,
            answered.latest.last_packet,
            answered.latest.received.packets
        ),
        (State::Joined, 1, at(60_100), 1)
    );
}

#[test]
fn no_silence_however_long_makes_a_peer_leave() {
    let mut session = session();
    play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
    for moment in (0..10_000).step_by(1_000) {
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Sent,
            moment,
            Owner::Unlisted,
        );
    }
    play(&mut session, RELAY, 0..1_000, Owner::Company);
    packet(
        &mut session,
        PLAYERS[2],
        Direction::Sent,
        86_400_000,
        Owner::Unlisted,
    );
    assert_eq!(
        state(&session, PLAYERS[0]),
        Some((Kind::Player, State::Joined, 0, 1))
    );
    assert_eq!(
        state(&session, PLAYERS[1]),
        Some((Kind::Unconfirmed, State::Joined, 0, 1))
    );
    assert_eq!(
        state(&session, RELAY),
        Some((Kind::Service, State::Joined, 0, 1))
    );
}

#[test]
fn a_goodbye_size_from_a_peer_that_is_not_a_player_is_an_ordinary_packet() {
    let mut session = session();
    goodbye(&mut session, PLAYERS[0], Direction::Sent, 0);
    goodbye(&mut session, PLAYERS[0], Direction::Sent, 10);
    sized(
        &mut session,
        RELAY,
        Direction::Received,
        20,
        Owner::Company,
        GOODBYE,
    );
    play(&mut session, RELAY, 100..1_000, Owner::Company);
    sized(
        &mut session,
        RELAY,
        Direction::Received,
        1_000,
        Owner::Company,
        GOODBYE,
    );
    assert_eq!(
        state(&session, PLAYERS[0]),
        Some((Kind::Unconfirmed, State::Joined, 0, 1))
    );
    let relay = member(&session, RELAY);
    assert_eq!(
        (relay.kind, relay.state, relay.latest.last_packet),
        (Kind::Service, State::Joined, at(1_000))
    );
}

#[test]
fn a_datagram_before_the_run_starts_opens_the_run() {
    let mut session = Session::new(Numbers::read(REPORT).expect("the report reads"));
    assert_eq!(session.phase(), Phase::Idle);
    packet(
        &mut session,
        PLAYERS[0],
        Direction::Sent,
        1_000,
        Owner::Unlisted,
    );
    assert_eq!(session.phase(), Phase::Live);
    assert_eq!(
        state(&session, PLAYERS[0]),
        Some((Kind::Unconfirmed, State::Joined, 0, 1))
    );
}

#[test]
fn a_resume_before_a_start_opens_the_run() {
    let mut session = Session::new(Numbers::read(REPORT).expect("the report reads"));
    assert_eq!(session.phase(), Phase::Idle);
    session.apply(RunLifecycle::Resumed, at(1_000), Instant::now());
    assert_eq!((session.phase(), session.peers().count()), (Phase::Live, 0));
}

#[test]
fn a_resume_of_a_live_run_keeps_its_peers() {
    let mut session = session();
    play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
    session.apply(RunLifecycle::Resumed, at(500_000), Instant::now());
    assert_eq!((session.phase(), session.peers().count()), (Phase::Live, 1));
    assert_eq!(
        state(&session, PLAYERS[0]),
        Some((Kind::Player, State::Joined, 0, 1))
    );
}

#[test]
fn a_close_before_a_start_leaves_the_run_idle() {
    let mut session = Session::new(Numbers::read(REPORT).expect("the report reads"));
    assert_eq!(session.phase(), Phase::Idle);
    session.apply(RunLifecycle::Closed, at(1_000), Instant::now());
    assert_eq!(session.phase(), Phase::Idle);
}

#[test]
fn a_pause_shows_joined_peers_as_paused_and_keeps_left_ones_left() {
    let mut session = session();
    play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
    leave(&mut session, PLAYERS[0], 15_000);
    play(&mut session, PLAYERS[1], 0..1_000, Owner::Unlisted);
    session.apply(RunLifecycle::Paused, at(46_000), Instant::now());
    session.pause(at(46_000));
    assert_eq!(session.phase(), Phase::Paused);
    assert_eq!(joined_or_left(&session, PLAYERS[0]), Some(State::Left));
    assert_eq!(joined_or_left(&session, PLAYERS[1]), Some(State::Paused));
    packet(
        &mut session,
        PLAYERS[2],
        Direction::Received,
        500_000,
        Owner::Unlisted,
    );
    assert_eq!(state(&session, PLAYERS[2]), None);
    session.resume(at(900_000), Instant::now());
    session.resume(at(900_000), Instant::now());
    assert_eq!(joined_or_left(&session, PLAYERS[0]), Some(State::Left));
    assert_eq!(joined_or_left(&session, PLAYERS[1]), Some(State::Joined));
    packet(
        &mut session,
        PLAYERS[2],
        Direction::Received,
        900_000,
        Owner::Unlisted,
    );
    assert_eq!(joined_or_left(&session, PLAYERS[2]), Some(State::Joined));
}

#[test]
fn a_close_ignores_later_packets_and_a_resume_starts_a_fresh_run() {
    let mut session = session();
    play(&mut session, PLAYERS[1], 0..1_000, Owner::Unlisted);
    leave(&mut session, PLAYERS[1], 15_000);
    session.close();
    assert_eq!(session.phase(), Phase::Closed);
    assert_eq!(
        session
            .numbers()
            .sends_before_answer()
            .map(Measured::amount),
        Some(3)
    );
    assert_eq!(joined_or_left(&session, PLAYERS[1]), Some(State::Left));
    play(&mut session, PLAYERS[1], 47_000..48_000, Owner::Unlisted);
    assert_eq!(
        state(&session, PLAYERS[1]),
        Some((Kind::Player, State::Left, 0, 1))
    );
    session.resume(at(1_000_000), Instant::now());
    assert_eq!((session.phase(), session.peers().count()), (Phase::Live, 0));
}

#[test]
fn a_player_talks_both_ways_and_a_relay_streams() {
    let mut session = session();
    for moment in [0, 10, 20] {
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            moment,
            Owner::Unlisted,
        );
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            moment,
            Owner::Unlisted,
        );
    }
    assert_eq!(
        state(&session, PLAYERS[0]).map(|peer| peer.0),
        Some(Kind::Player)
    );
    for moment in 0..100 {
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Sent,
            moment * 10,
            Owner::Unlisted,
        );
    }
    assert_eq!(
        state(&session, PLAYERS[1]).map(|peer| peer.0),
        Some(Kind::Unconfirmed)
    );
    packet(
        &mut session,
        PLAYERS[1],
        Direction::Received,
        1_000,
        Owner::Unlisted,
    );
    assert_eq!(
        state(&session, PLAYERS[1]).map(|peer| peer.0),
        Some(Kind::Player)
    );
    for moment in (0..20_000).step_by(1_000) {
        packet(
            &mut session,
            RELAY,
            Direction::Received,
            moment,
            Owner::Company,
        );
    }
    assert_eq!(
        state(&session, RELAY).map(|peer| peer.0),
        Some(Kind::Service)
    );
    play(&mut session, RELAY, 20_000..25_000, Owner::PartyHost);
    assert_eq!(
        state(&session, RELAY).map(|peer| peer.0),
        Some(Kind::Service)
    );
    play(&mut session, RELAY, 25_000..25_200, Owner::PartyHost);
    assert_eq!(state(&session, RELAY).map(|peer| peer.0), Some(Kind::Relay));
    packet(
        &mut session,
        RELAY,
        Direction::Received,
        60_000,
        Owner::Company,
    );
    assert_eq!(state(&session, RELAY).map(|peer| peer.0), Some(Kind::Relay));
    packet(
        &mut session,
        PLAYERS[0],
        Direction::Received,
        60_000,
        Owner::Company,
    );
    assert_eq!(
        state(&session, PLAYERS[0]).map(|peer| peer.0),
        Some(Kind::Player)
    );
    let order: Vec<IpAddr> = session.peers().map(|peer| peer.address).collect();
    assert_eq!(
        order,
        [PLAYERS[0], PLAYERS[1], RELAY].map(|address| IpAddr::V4(Ipv4Addr::from(address)))
    );
}

#[test]
fn one_packet_each_way_makes_a_player() {
    let mut session = session();
    packet(
        &mut session,
        PLAYERS[0],
        Direction::Sent,
        0,
        Owner::Unlisted,
    );
    assert_eq!(
        state(&session, PLAYERS[0]),
        Some((Kind::Unconfirmed, State::Joined, 0, 1))
    );
    packet(
        &mut session,
        PLAYERS[0],
        Direction::Received,
        30,
        Owner::Unlisted,
    );
    assert_eq!(
        state(&session, PLAYERS[0]),
        Some((Kind::Player, State::Joined, 0, 1))
    );
    assert_eq!(session.lobby().map(|lobby| lobby.players), Some(1));
}

#[test]
fn the_measured_one_way_shape_never_makes_a_player() {
    let mut session = session();
    play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
    for (packet, bytes) in (0..22_u64).zip([18, 297].into_iter().cycle()) {
        sized(
            &mut session,
            PLAYERS[1],
            Direction::Sent,
            packet.saturating_mul(200),
            Owner::Unlisted,
            bytes,
        );
    }
    assert_eq!(
        state(&session, PLAYERS[1]).map(|peer| peer.0),
        Some(Kind::Unconfirmed)
    );
    assert_eq!(session.lobby().map(|lobby| lobby.players), Some(1));
}

#[test]
fn a_report_without_the_stream_numbers_runs_and_names_no_relay() {
    let report = REPORT
        .replace(
            "- Stream gap: 0.412 s, from 6 relay streams, the longest gap inside a relay stream",
            "- Stream gap: not measured, the recording has no gaps to measure",
        )
        .replace(
            "- Stream lasts: 5 s, from 210 service bursts, longer than the longest steady burst of a service",
            "- Stream lasts: not measured, Stream gap was not measured",
        );
    let mut session = Session::new(Numbers::read(&report).expect("the report reads"));
    session.start();
    play(&mut session, RELAY, 0..60_000, Owner::Company);
    play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
    assert_eq!(
        [RELAY, PLAYERS[0]].map(|remote| state(&session, remote)),
        [
            Some((Kind::Service, State::Joined, 0, 1)),
            Some((Kind::Player, State::Joined, 0, 1))
        ]
    );
}

#[test]
fn a_one_way_stream_never_makes_a_relay() {
    for &direction in Direction::VARIANTS {
        let mut session = session();
        for moment in (0..6_000).step_by(100) {
            packet(&mut session, RELAY, direction, moment, Owner::Company);
        }
        assert_eq!(
            state(&session, RELAY).map(|peer| peer.0),
            Some(Kind::Service),
            "{direction:?}"
        );
    }
}

#[test]
fn a_threshold_reached_exactly_is_not_yet_passed() {
    let mut session = session();
    for moment in (0..5_000).step_by(412).chain(iter::once(5_000)) {
        packet(&mut session, RELAY, Direction::Sent, moment, Owner::Company);
        packet(
            &mut session,
            RELAY,
            Direction::Received,
            moment,
            Owner::Company,
        );
    }
    assert_eq!(
        state(&session, RELAY).map(|peer| peer.0),
        Some(Kind::Service)
    );
    packet(&mut session, RELAY, Direction::Sent, 5_120, Owner::Company);
    assert_eq!(state(&session, RELAY).map(|peer| peer.0), Some(Kind::Relay));
}

#[test]
fn a_peer_that_leaves_and_returns_twice_shows_its_stays_without_the_time_away() {
    let mut session = session();
    play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
    leave(&mut session, PLAYERS[0], 15_000);
    assert_eq!(joined_or_left(&session, PLAYERS[0]), Some(State::Left));
    assert!(play(
        &mut session,
        PLAYERS[0],
        40_000..41_000,
        Owner::Unlisted
    ));
    leave(&mut session, PLAYERS[0], 55_000);
    assert_eq!(joined_or_left(&session, PLAYERS[0]), Some(State::Left));
    assert!(play(
        &mut session,
        PLAYERS[0],
        80_000..80_500,
        Owner::Unlisted
    ));
    let peer = member(&session, PLAYERS[0]);
    assert_eq!(
        (
            peer.times.rejoins,
            peer.times.first_seen,
            peer.times.last_seen,
            peer.times.last_rejoin,
            peer.times.stayed
        ),
        (
            2,
            at(0),
            at(80_400),
            Some(at(80_000)),
            Duration::from_millis(2_200)
        ),
        "the times of a peer that left and returned twice"
    );
}

#[test]
fn a_peer_that_never_rejoined_has_no_last_rejoin_time() {
    let mut session = session();
    play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
    let peer = member(&session, PLAYERS[0]);
    assert_eq!((peer.times.rejoins, peer.times.last_rejoin), (0, None));
    assert_eq!(peer.times.stayed, Duration::from_millis(900));
}

#[test]
fn a_first_answer_after_a_long_wait_is_a_join_not_a_rejoin() {
    let mut session = session();
    for moment in (0..40_000).step_by(100) {
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Sent,
            moment,
            Owner::Unlisted,
        );
    }
    for moment in [40_000, 40_100, 40_200] {
        packet(
            &mut session,
            PLAYERS[0],
            Direction::Received,
            moment,
            Owner::Unlisted,
        );
    }
    assert_eq!(
        state(&session, PLAYERS[0]),
        Some((Kind::Player, State::Joined, 0, 1))
    );
}

#[test]
fn a_lobby_switch_leaves_the_old_lobby_joined_until_its_goodbyes_while_the_relay_bursts() {
    let new_lobby = [[95, 42, 18, 3], [95, 42, 18, 4], [95, 42, 18, 5]];
    for burst_after in [1_200, 2_400] {
        let mut session = session();
        for player in PLAYERS {
            play(&mut session, player, 0..52_200, Owner::Unlisted);
        }
        let burst = 52_200 + burst_after..52_200 + burst_after + 6_000;
        let advance = |driven: &mut Session, moments: Range<u64>| {
            for moment in moments.step_by(100) {
                for player in new_lobby {
                    play(driven, player, moment..moment + 1, Owner::Unlisted);
                }
                if burst.contains(&moment) {
                    play(driven, RELAY, moment..moment + 1, Owner::Company);
                }
            }
        };
        advance(&mut session, 52_800..burst.end + 100);
        assert_eq!(
            state(&session, RELAY).map(|peer| peer.0),
            Some(Kind::Relay),
            "{burst_after}"
        );
        for player in PLAYERS.into_iter().chain(new_lobby) {
            assert_eq!(
                state(&session, player),
                Some((Kind::Player, State::Joined, 0, 1)),
                "{burst_after}"
            );
        }
        advance(&mut session, burst.end + 100..66_300);
        for player in PLAYERS {
            leave(&mut session, player, 66_200);
        }
        advance(&mut session, 66_300..80_000);
        for player in PLAYERS {
            assert_eq!(
                state(&session, player),
                Some((Kind::Player, State::Left, 0, 1)),
                "{burst_after}"
            );
        }
        for player in new_lobby {
            assert_eq!(
                joined_or_left(&session, player),
                Some(State::Joined),
                "{burst_after}"
            );
        }
    }
}
