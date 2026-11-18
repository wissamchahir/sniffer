use std::net::Ipv4Addr;
use std::time::Instant;

use super::super::numbers::tests::REPORT;
use super::super::{Kind, Numbers, Owner, Session, State};
use crate::datagram::{Datagram, Direction, Ports};
use crate::test_support::at;

const GAME_PORT: u16 = 6672;
const ONE_WAY_PACKETS: u64 = 18;
const ONE_WAY_LASTS: u64 = 4_200;
const CADENCE: u64 = 500;
const PLAYERS: [[u8; 4]; 3] = [[81, 12, 40, 7], [86, 4, 11, 200], [92, 170, 3, 9]];
const STRANGER: [u8; 4] = [5, 90, 92, 225];

fn session() -> Session {
    let mut session = Session::new(Numbers::read(REPORT).expect("the report reads"));
    session.start();
    session
}

fn hear(session: &mut Session, remote: [u8; 4], direction: Direction, milliseconds: u64) {
    session.hear(
        Datagram {
            local: Ipv4Addr::new(192, 168, 137, 151).into(),
            ports: Ports {
                local: GAME_PORT,
                remote: GAME_PORT,
            },
            direction,
            bytes: 297,
            time: at(milliseconds),
            ..Datagram::sample(Ipv4Addr::from(remote).into())
        },
        Owner::Unlisted,
        Instant::now(),
    );
}

fn play(session: &mut Session, remote: [u8; 4], from: u64, to: u64) {
    for moment in (from..=to).step_by(usize::try_from(CADENCE).unwrap_or(1)) {
        hear(session, remote, Direction::Sent, moment);
        hear(session, remote, Direction::Received, moment);
    }
}

fn state(session: &Session, remote: [u8; 4]) -> Option<(Kind, State)> {
    session
        .peer(Ipv4Addr::from(remote).into())
        .map(|peer| (peer.kind, peer.state))
}

fn probe_moment(packet: u64) -> u64 {
    packet
        .saturating_mul(ONE_WAY_LASTS)
        .checked_div(ONE_WAY_PACKETS.saturating_sub(1))
        .unwrap_or(0)
}

fn send_to_every_player(session: &mut Session, moment: u64) {
    for player in PLAYERS {
        hear(session, player, Direction::Sent, moment);
    }
}

#[test]
fn a_one_way_peer_has_no_direct_link_once_the_console_sends_on_to_every_joined_player() {
    let mut session = session();
    for player in PLAYERS {
        play(&mut session, player, 0, 1_000);
    }
    for packet in 0..ONE_WAY_PACKETS {
        let moment = 1_000_u64.saturating_add(probe_moment(packet));
        hear(&mut session, STRANGER, Direction::Sent, moment);
        assert_eq!(
            state(&session, STRANGER),
            Some((Kind::Unconfirmed, State::Joined)),
            "after packet {packet}"
        );
        if packet < ONE_WAY_PACKETS.saturating_sub(1) {
            send_to_every_player(&mut session, moment);
        }
    }
    let end = 1_000_u64.saturating_add(ONE_WAY_LASTS);
    for round in 1..=2 {
        send_to_every_player(&mut session, end.saturating_add(round));
    }
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::NoDirectLink))
    );
    for player in PLAYERS {
        assert_eq!(state(&session, player), Some((Kind::Player, State::Joined)));
    }
    assert_eq!(
        session
            .lobby()
            .map(|lobby| (lobby.players, lobby.no_direct_link)),
        Some((PLAYERS.len(), 1))
    );
}

fn probe_among_players(session: &mut Session) -> u64 {
    for player in PLAYERS {
        play(session, player, 0, 1_000);
    }
    for packet in 0..ONE_WAY_PACKETS {
        let moment = 1_000_u64.saturating_add(probe_moment(packet));
        send_to_every_player(session, moment);
        hear(session, STRANGER, Direction::Sent, moment);
    }
    1_000_u64.saturating_add(ONE_WAY_LASTS)
}

#[test]
fn a_peer_keeps_its_link_while_the_console_sends_on_to_only_some_joined_players() {
    let mut session = session();
    let end = probe_among_players(&mut session);
    for round in 1..=10 {
        for player in &PLAYERS[..2] {
            hear(
                &mut session,
                *player,
                Direction::Sent,
                end.saturating_add(round),
            );
        }
    }
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::Joined))
    );
    hear(
        &mut session,
        PLAYERS[2],
        Direction::Sent,
        end.saturating_add(11),
    );
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::NoDirectLink))
    );
}

#[test]
fn the_console_going_on_for_no_longer_than_between_two_of_a_peers_packets_is_no_stop() {
    let mut session = session();
    let end = probe_among_players(&mut session);
    send_to_every_player(&mut session, end.saturating_add(1));
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::Joined))
    );
    send_to_every_player(&mut session, end.saturating_add(2));
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::NoDirectLink))
    );
}

#[test]
fn an_answer_from_a_peer_with_no_direct_link_ends_the_state() {
    let mut session = session();
    for player in PLAYERS {
        play(&mut session, player, 0, 1_000);
    }
    for packet in 0..ONE_WAY_PACKETS {
        hear(
            &mut session,
            STRANGER,
            Direction::Sent,
            1_000_u64.saturating_add(probe_moment(packet)),
        );
    }
    send_to_every_player(&mut session, 6_000);
    send_to_every_player(&mut session, 6_001);
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::NoDirectLink))
    );
    hear(&mut session, STRANGER, Direction::Received, 6_100);
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Player, State::Joined))
    );
}

#[test]
fn a_peer_with_too_few_packets_or_no_joined_player_beside_it_keeps_its_state() {
    let mut session = session();
    hear(&mut session, STRANGER, Direction::Sent, 0);
    hear(&mut session, STRANGER, Direction::Sent, 100);
    for player in PLAYERS {
        play(&mut session, player, 200, 1_200);
    }
    send_to_every_player(&mut session, 5_000);
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::Joined))
    );
    let mut alone = self::session();
    for packet in 0..ONE_WAY_PACKETS {
        hear(&mut alone, STRANGER, Direction::Sent, probe_moment(packet));
    }
    assert_eq!(
        state(&alone, STRANGER),
        Some((Kind::Unconfirmed, State::Joined))
    );
}

#[test]
fn players_of_an_old_lobby_waiting_for_their_goodbye_do_not_hide_the_missing_link() {
    let mut session = session();
    for player in PLAYERS {
        play(&mut session, player, 0, 1_000);
    }
    let fresh = [[93, 1, 1, 1], [93, 1, 1, 2]];
    for player in fresh {
        play(&mut session, player, 10_000, 11_000);
    }
    for packet in 0..ONE_WAY_PACKETS {
        hear(
            &mut session,
            STRANGER,
            Direction::Sent,
            11_000_u64.saturating_add(probe_moment(packet)),
        );
    }
    for player in fresh {
        hear(&mut session, player, Direction::Sent, 16_000);
    }
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::NoDirectLink))
    );
    for player in PLAYERS {
        assert_eq!(state(&session, player), Some((Kind::Player, State::Joined)));
    }
}

#[test]
fn a_peer_with_no_direct_link_is_not_in_the_lobby_count() {
    let mut session = session();
    for player in PLAYERS {
        play(&mut session, player, 0, 1_000);
    }
    for packet in 0..ONE_WAY_PACKETS {
        hear(
            &mut session,
            STRANGER,
            Direction::Sent,
            1_000_u64.saturating_add(probe_moment(packet)),
        );
    }
    send_to_every_player(&mut session, 6_000);
    send_to_every_player(&mut session, 6_001);
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::NoDirectLink))
    );
    assert_eq!(
        session.lobby().map(|lobby| lobby.players),
        Some(PLAYERS.len())
    );
}

fn probe_rounds(session: &mut Session, sends: u64) {
    for send in 0..sends {
        let moment = 1_000_u64.saturating_add(send.saturating_mul(CADENCE));
        hear(session, STRANGER, Direction::Sent, moment);
        for round in 1..=2 {
            send_to_every_player(session, moment.saturating_add(round));
        }
    }
}

fn rounds(session: &mut Session, from: u64, count: u64) {
    for round in 0..count {
        send_to_every_player(session, from.saturating_add(round));
    }
}

#[test]
fn a_peer_sent_no_more_than_the_measured_sends_before_an_answer_keeps_its_link() {
    let mut session = session();
    for player in PLAYERS {
        play(&mut session, player, 0, 1_000);
    }
    probe_rounds(&mut session, 3);
    rounds(&mut session, 9_000, 5);
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::Joined))
    );
    hear(&mut session, STRANGER, Direction::Sent, 10_000);
    rounds(&mut session, 10_001, 10);
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::NoDirectLink))
    );
}

#[test]
fn a_report_without_sends_before_an_answer_never_shows_no_direct_link() {
    let report = REPORT.replace(
        "- Sends before an answer: 3 packets, from 48 peers outside the companies that answered the console, the most packets the console sent one of them before its first answer",
        "- Sends before an answer: not measured, no peer outside the companies answered a packet from the console",
    );
    let numbers = Numbers::read(&report).expect("the report reads");
    assert_eq!(numbers.sends_before_answer(), None);
    let mut session = Session::new(numbers);
    session.start();
    for player in PLAYERS {
        play(&mut session, player, 0, 1_000);
    }
    probe_rounds(&mut session, ONE_WAY_PACKETS);
    rounds(&mut session, 20_000, 5);
    assert_eq!(
        state(&session, STRANGER),
        Some((Kind::Unconfirmed, State::Joined))
    );
}
