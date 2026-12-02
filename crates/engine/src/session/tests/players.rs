use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::super::numbers::tests::REPORT;
use super::super::{Numbers, Owner, Session};
use crate::charts::{Second, Timeline};
use crate::datagram::{Datagram, Direction, Ports};
use crate::recording::RunLifecycle;
use crate::testing::at;

const PLAYERS: [[u8; 4]; 2] = [[81, 12, 40, 7], [86, 4, 11, 200]];
const GOODBYE: u16 = 67;

struct Lobby {
    session: Session,
    start: Instant,
}

impl Lobby {
    fn new() -> Self {
        let mut session = Session::new(Numbers::read(REPORT).expect("the report reads"));
        session.start();
        Self {
            session,
            start: Instant::now(),
        }
    }

    fn instant(&self, milliseconds: u64) -> Instant {
        self.start
            .checked_add(Duration::from_millis(milliseconds))
            .unwrap_or(self.start)
    }

    fn hear(&mut self, remote: [u8; 4], direction: Direction, milliseconds: u64, bytes: u16) {
        let instant = self.instant(milliseconds);
        self.session.hear(
            Datagram {
                local: Ipv4Addr::new(192, 168, 137, 23).into(),
                ports: Ports {
                    local: 6672,
                    remote: 6672,
                },
                direction,
                bytes,
                time: at(milliseconds),
                ..Datagram::sample(Ipv4Addr::from(remote).into())
            },
            Owner::Unlisted,
            instant,
        );
    }

    fn play(&mut self, remote: [u8; 4], from: u64, until: u64) {
        for moment in (from..until).step_by(100) {
            self.hear(remote, Direction::Sent, moment, 120);
            self.hear(remote, Direction::Received, moment, 120);
        }
    }

    fn leave(&mut self, remote: [u8; 4], milliseconds: u64) {
        self.hear(remote, Direction::Received, milliseconds, GOODBYE);
        self.hear(
            remote,
            Direction::Sent,
            milliseconds.saturating_add(10),
            GOODBYE,
        );
    }

    fn seconds_at(&self, milliseconds: u64) -> Timeline<usize> {
        self.session.player_seconds(self.instant(milliseconds))
    }
}

#[test]
fn counts_the_joined_players_at_the_end_of_each_second_through_a_leave_and_a_rejoin() {
    let mut lobby = Lobby::new();
    for moment in (0..3_000).step_by(100) {
        lobby.play(PLAYERS[0], moment, moment + 100);
        lobby.play(PLAYERS[1], moment, moment + 100);
    }
    lobby.play(PLAYERS[1], 3_000, 5_000);
    lobby.leave(PLAYERS[0], 5_000);
    lobby.play(PLAYERS[1], 5_100, 9_000);
    lobby.play(PLAYERS[0], 10_000, 10_100);
    let seconds = lobby.seconds_at(10_500);
    assert_eq!(
        seconds,
        Timeline {
            last: Second(10),
            values: vec![2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 2],
        }
    );
    assert_eq!(
        lobby.session.lobby().map(|known| known.players),
        seconds.values.last().copied()
    );
}

#[test]
fn a_pause_stops_the_players_clock_and_a_resume_goes_on_from_where_it_stopped() {
    let mut lobby = Lobby::new();
    lobby.play(PLAYERS[0], 0, 1_000);
    let pause = lobby.instant(2_500);
    lobby.session.apply(RunLifecycle::Paused, at(2_500), pause);
    let paused = Timeline {
        last: Second(2),
        values: vec![1, 1, 1],
    };
    assert_eq!(lobby.seconds_at(2_500), paused);
    assert_eq!(lobby.seconds_at(500_000), paused);
    lobby.play(PLAYERS[1], 600_000, 600_100);
    assert_eq!(lobby.seconds_at(600_500), paused);
    let resume = lobby.instant(900_000);
    lobby
        .session
        .apply(RunLifecycle::Resumed, at(900_000), resume);
    lobby.play(PLAYERS[1], 900_000, 900_100);
    lobby.play(PLAYERS[1], 902_000, 902_100);
    assert_eq!(
        lobby.seconds_at(902_100),
        Timeline {
            last: Second(4),
            values: vec![1, 1, 2, 2, 2],
        }
    );
}

#[test]
fn a_new_session_counts_its_players_from_nothing() {
    let mut lobby = Lobby::new();
    lobby.play(PLAYERS[0], 0, 2_000);
    lobby
        .session
        .apply(RunLifecycle::Started, at(2_000), lobby.instant(2_000));
    assert_eq!(lobby.seconds_at(3_000).values, Vec::<usize>::new());
}
