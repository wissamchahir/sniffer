use std::iter;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::time::{Duration, Instant};

use super::numbers::tests::report_with;
use super::{Kind, Numbers, Owner, Phase, Session, State, Stay};
use crate::VariantArray as _;
use crate::datagram::{Datagram, Direction, Ports};
use crate::recording::RunLifecycle;
use crate::test_support::at;

const PLAYERS: [[u8; 4]; 3] = [[81, 12, 40, 7], [86, 4, 11, 200], [92, 170, 3, 9]];
const RELAY: [u8; 4] = [185, 56, 65, 10];
const COMPANY_PORT: u16 = 61_456;
const SONY_PLAYERS: [[u8; 4]; 2] = [[104, 142, 181, 192], [104, 142, 189, 192]];
const MAPPED_PORTS: [u16; 2] = [60_505, 17_309];
const GOODBYE: u16 = 67;

fn session() -> Session {
    let report = report_with(
        "Together count",
        Some("3 peers, from 1 relay switch, the fewest seen"),
    );
    let mut session = Session::new(Numbers::read(&report).expect("the report reads"));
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
                local: 6672,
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

fn play(session: &mut Session, remote: [u8; 4], milliseconds: Range<u64>, owner: Owner) -> bool {
    milliseconds
        .step_by(100)
        .fold(false, |has_rejoined, moment| {
            let sent = packet(session, remote, Direction::Sent, moment, owner);
            let received = packet(session, remote, Direction::Received, moment, owner);
            has_rejoined || sent == Stay::Started || received == Stay::Started
        })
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
            Some((Kind::Player, State::Joined, 0, 1))
        );
        assert_eq!(
            goodbye(&mut session, PLAYERS[0], first, 23_970),
            Stay::Outside
        );
        assert_eq!(
            state(&session, PLAYERS[0]),
            Some((Kind::Player, State::Left, 0, 1))
        );
        assert_eq!(
            goodbye(&mut session, PLAYERS[0], second, 25_200),
            Stay::Outside
        );
        let peer = session
            .peer(Ipv4Addr::from(PLAYERS[0]).into())
            .expect("a peer");
        assert_eq!(
            (peer.state, peer.times.rejoins, peer.earlier.len()),
            (State::Left, 0, 0)
        );
        assert_eq!(peer.latest.last_packet, at(9_900));
        assert_eq!(
            (peer.latest.sent.packets, peer.latest.received.packets),
            (100, 100)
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
    let peer = session
        .peer(Ipv4Addr::from(PLAYERS[0]).into())
        .expect("a peer");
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
    let peer = session
        .peer(Ipv4Addr::from(PLAYERS[0]).into())
        .expect("a peer");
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
    let answered = session
        .peer(Ipv4Addr::from(PLAYERS[0]).into())
        .expect("a peer");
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
    goodbye(&mut session, PLAYERS[0], Direction::Received, 10);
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
    let relay = session.peer(Ipv4Addr::from(RELAY).into()).expect("a peer");
    assert_eq!(
        (relay.kind, relay.state, relay.latest.last_packet),
        (Kind::Service, State::Joined, at(1_000))
    );
}

#[test]
fn a_datagram_before_the_run_starts_opens_the_run() {
    let report = report_with(
        "Together count",
        Some("3 peers, from 1 relay switch, the fewest seen"),
    );
    let mut session = Session::new(Numbers::read(&report).expect("the report reads"));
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
    let report = report_with(
        "Together count",
        Some("3 peers, from 1 relay switch, the fewest seen"),
    );
    let mut session = Session::new(Numbers::read(&report).expect("the report reads"));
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
    let report = report_with(
        "Together count",
        Some("3 peers, from 1 relay switch, the fewest seen"),
    );
    let mut session = Session::new(Numbers::read(&report).expect("the report reads"));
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
    assert_eq!(session.numbers().together_count().amount(), 3);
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
    packet(
        &mut session,
        PLAYERS[1],
        Direction::Received,
        1_000,
        Owner::Unlisted,
    );
    packet(
        &mut session,
        PLAYERS[1],
        Direction::Received,
        1_010,
        Owner::Unlisted,
    );
    assert_eq!(
        state(&session, PLAYERS[1]).map(|peer| peer.0),
        Some(Kind::Unconfirmed)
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
fn a_one_way_stream_never_makes_a_relay() {
    for &direction in Direction::VARIANTS {
        let mut session = session();
        for moment in (0..6_000).step_by(100) {
            packet(&mut session, RELAY, direction, moment, Owner::Company);
        }
        assert_eq!(
            state(&session, RELAY).map(|peer| peer.0),
            Some(Kind::Service)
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
    let peer = session
        .peer(Ipv4Addr::from(PLAYERS[0]).into())
        .expect("a peer");
    assert_eq!(peer.times.rejoins, 2);
    assert_eq!(peer.times.first_seen, at(0));
    assert_eq!(peer.times.last_seen, at(80_400));
    assert_eq!(peer.times.last_rejoin, Some(at(80_000)));
    assert_eq!(peer.times.stayed, Duration::from_millis(2_200));
}

#[test]
fn a_peer_that_never_rejoined_has_no_last_rejoin_time() {
    let mut session = session();
    play(&mut session, PLAYERS[0], 0..1_000, Owner::Unlisted);
    let peer = session
        .peer(Ipv4Addr::from(PLAYERS[0]).into())
        .expect("a peer");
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

fn wave(players: &[[u8; 4]], relay_from: u64) -> Session {
    let mut session = session();
    for player in players {
        play(&mut session, *player, 0..10_000, Owner::Unlisted);
    }
    play(&mut session, RELAY, relay_from..120_000, Owner::Company);
    session
}

#[test]
fn players_heard_last_as_a_relay_starts_are_behind_it_until_their_goodbye() {
    for relay_from in [8_500, 9_500, 11_700] {
        let mut session = wave(&PLAYERS, relay_from);
        for player in PLAYERS {
            assert_eq!(
                joined_or_left(&session, player),
                Some(State::BehindRelay(Ipv4Addr::from(RELAY).into())),
                "{relay_from}"
            );
        }
        leave(&mut session, PLAYERS[0], 124_000);
        assert_eq!(joined_or_left(&session, PLAYERS[0]), Some(State::Left));
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Received,
            124_100,
            Owner::Unlisted,
        );
        assert_eq!(
            state(&session, PLAYERS[1]),
            Some((Kind::Player, State::Joined, 0, 1))
        );
        assert_eq!(
            joined_or_left(&session, PLAYERS[2]),
            Some(State::BehindRelay(Ipv4Addr::from(RELAY).into()))
        );
        assert_eq!(joined_or_left(&session, RELAY), Some(State::Joined));
    }
}

#[test]
fn recognises_a_relay_stream_once_however_long_it_runs() {
    let mut session = session();
    play(&mut session, RELAY, 0..20_000, Owner::Company);
    assert_eq!(state(&session, RELAY).map(|peer| peer.0), Some(Kind::Relay));
    let stream = session
        .tracks
        .get_mut(&Ipv4Addr::from(RELAY).into())
        .map(|track| track.stream.recognise());
    assert_eq!(stream, Some(None));
}

#[test]
fn players_back_after_leaving_still_go_behind_a_relay_together() {
    let mut session = session();
    for player in PLAYERS {
        play(&mut session, player, 0..1_000, Owner::Unlisted);
        leave(&mut session, player, 15_000);
    }
    for player in PLAYERS {
        play(&mut session, player, 40_000..50_000, Owner::Unlisted);
    }
    play(&mut session, RELAY, 49_500..60_000, Owner::Company);
    for player in PLAYERS {
        assert_eq!(
            state(&session, player),
            Some((
                Kind::Player,
                State::BehindRelay(Ipv4Addr::from(RELAY).into()),
                1,
                2
            ))
        );
    }
}

#[test]
fn a_player_heard_within_together_within_of_the_relay_start_joins_its_wave() {
    let near = [95, 42, 18, 3];
    let far = [95, 42, 18, 4];
    let mut session = session();
    for player in PLAYERS {
        play(&mut session, player, 0..10_000, Owner::Unlisted);
    }
    play(&mut session, near, 0..11_400, Owner::Unlisted);
    play(&mut session, far, 0..11_500, Owner::Unlisted);
    play(&mut session, RELAY, 9_500..15_000, Owner::Company);
    let behind = Some(State::BehindRelay(Ipv4Addr::from(RELAY).into()));
    assert_eq!(joined_or_left(&session, PLAYERS[0]), behind);
    assert_eq!(joined_or_left(&session, near), behind);
    assert_eq!(joined_or_left(&session, far), Some(State::Joined));
}

#[test]
fn a_relay_recognised_after_its_stream_turned_steady_groups_its_players() {
    let mut session = session();
    for player in PLAYERS {
        play(&mut session, player, 0..10_000, Owner::Unlisted);
    }
    play(&mut session, RELAY, 9_500..16_000, Owner::Unlisted);
    assert_eq!(
        state(&session, RELAY).map(|peer| peer.0),
        Some(Kind::Player)
    );
    play(&mut session, RELAY, 16_000..20_000, Owner::Company);
    assert_eq!(state(&session, RELAY).map(|peer| peer.0), Some(Kind::Relay));
    for player in PLAYERS {
        assert_eq!(
            state(&session, player).map(|peer| peer.1),
            Some(State::BehindRelay(Ipv4Addr::from(RELAY).into()))
        );
    }
}

#[test]
fn players_behind_one_relay_never_count_toward_another() {
    let lone = [95, 42, 18, 4];
    let other_relay = [185, 56, 66, 20];
    let mut session = session();
    for player in PLAYERS {
        play(&mut session, player, 0..10_000, Owner::Unlisted);
    }
    play(&mut session, lone, 0..11_600, Owner::Unlisted);
    play(&mut session, RELAY, 9_500..30_000, Owner::Company);
    play(&mut session, other_relay, 11_700..30_000, Owner::Company);
    assert_eq!(
        state(&session, other_relay).map(|peer| peer.0),
        Some(Kind::Relay)
    );
    assert_eq!(joined_or_left(&session, lone), Some(State::Joined));
    assert_eq!(
        state(&session, PLAYERS[0]).map(|peer| peer.1),
        Some(State::BehindRelay(Ipv4Addr::from(RELAY).into()))
    );
}

#[test]
fn too_few_players_or_a_relay_far_from_them_mean_nobody_is_behind_a_relay() {
    for (players, relay_from) in [
        (&PLAYERS[..2], 9_500),
        (&PLAYERS[..], 4_000),
        (&PLAYERS[..], 12_500),
    ] {
        let mut session = wave(players, relay_from);
        assert_eq!(
            joined_or_left(&session, PLAYERS[0]),
            Some(State::Joined),
            "{relay_from}"
        );
        packet(
            &mut session,
            PLAYERS[1],
            Direction::Sent,
            119_000,
            Owner::Unlisted,
        );
        assert_eq!(joined_or_left(&session, PLAYERS[1]), Some(State::Joined));
    }
    let unconfirmed = [95, 42, 18, 5];
    let mut session = session();
    play(&mut session, PLAYERS[0], 0..10_000, Owner::Unlisted);
    play(&mut session, PLAYERS[1], 0..10_000, Owner::Unlisted);
    packet(
        &mut session,
        unconfirmed,
        Direction::Received,
        9_900,
        Owner::Unlisted,
    );
    play(&mut session, RELAY, 9_500..30_000, Owner::Company);
    assert_eq!(
        state(&session, unconfirmed),
        Some((Kind::Unconfirmed, State::Joined, 0, 1))
    );
    assert_eq!(joined_or_left(&session, PLAYERS[0]), Some(State::Joined));
}
