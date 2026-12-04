use std::net::Ipv4Addr;
use std::time::{Duration, Instant, SystemTime};

use crate::capture::Observation;
use crate::capturing::Capturing;
use crate::capturing::fixture::{HOME, IDLE, PLAYER, SHARED, computer_adapters, listing, ready};
use crate::capturing::run::RunNumber;
use crate::charts::{PEER_SECONDS, Packets, SESSION_SECONDS, Second, Timeline};
use crate::datagram::{Datagram, Direction};
use crate::service::Moment;
use crate::testing::after_epoch;

const OTHER: [u8; 4] = [81, 2, 69, 142];

struct Run {
    capturing: Capturing,
    start: Instant,
}

impl Run {
    fn new() -> Self {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        Self {
            capturing,
            start: Instant::now(),
        }
    }

    fn instant(&self, millis: u64) -> Instant {
        self.start
            .checked_add(Duration::from_millis(millis))
            .unwrap_or(self.start)
    }

    fn hear(&mut self, run: u64, remote: [u8; 4], direction: Direction, millis: u64) {
        let datagram = Datagram {
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            direction,
            bytes: 48,
            time: time(millis),
            ..Datagram::sample(Ipv4Addr::from(remote).into())
        };
        let instant = self.instant(millis);
        self.capturing.captured_from(
            RunNumber(run),
            &Observation::Datagram(datagram),
            None,
            instant,
        );
    }

    fn pause_at(&mut self, millis: u64) {
        self.capturing.pause();
        self.capturing.keep_time(Moment {
            instant: self.instant(millis),
            wall: time(millis),
        });
    }

    fn resume(&mut self) {
        self.capturing.resume(Some(Ok(listing(
            computer_adapters(HOME, SHARED, IDLE),
            HOME,
        ))));
    }

    fn resume_at(&mut self, millis: u64) {
        self.resume();
        self.capturing.keep_time(Moment {
            instant: self.instant(millis),
            wall: time(millis),
        });
    }

    fn seconds_at(&self, millis: u64) -> Timeline<Packets> {
        self.capturing.packet_seconds(self.instant(millis))
    }

    fn peer(&self, remote: [u8; 4]) -> Timeline<Packets> {
        self.capturing
            .peers()
            .get(Ipv4Addr::from(remote).into())
            .map_or_else(Timeline::default, |peer| peer.seconds.kept())
    }
}

fn time(millis: u64) -> SystemTime {
    after_epoch(Duration::from_secs(1_000))
        .checked_add(Duration::from_millis(millis))
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

fn packets(received: u32, sent: u32) -> Packets {
    Packets { received, sent }
}

#[test]
fn counts_the_packets_of_each_second_for_the_capture_and_for_each_peer() {
    let mut run = Run::new();
    run.hear(1, PLAYER, Direction::Sent, 0);
    run.hear(1, PLAYER, Direction::Received, 500);
    run.hear(1, PLAYER, Direction::Received, 900);
    run.hear(1, OTHER, Direction::Received, 1_200);
    run.hear(1, PLAYER, Direction::Received, 2_100);
    assert_eq!(
        run.seconds_at(3_000),
        Timeline {
            last: Second(3),
            values: vec![packets(2, 1), packets(0, 0), packets(1, 0), packets(0, 0)],
        }
    );
    assert_eq!(
        run.peer(PLAYER),
        Timeline {
            last: Second(2),
            values: vec![packets(2, 1), packets(0, 0), packets(1, 0)],
        }
    );
    assert_eq!(run.peer(OTHER), Timeline::default());
}

#[test]
fn a_pause_stops_the_clock_and_a_resume_goes_on_from_where_it_stopped() {
    let mut run = Run::new();
    run.hear(1, PLAYER, Direction::Sent, 0);
    run.hear(1, PLAYER, Direction::Received, 1_500);
    run.pause_at(2_000);
    let paused = Timeline {
        last: Second(2),
        values: vec![packets(0, 1), packets(1, 0), packets(0, 0)],
    };
    assert_eq!(run.seconds_at(2_000), paused);
    assert_eq!(run.seconds_at(500_000), paused);
    run.hear(1, PLAYER, Direction::Received, 300_000);
    assert_eq!(run.seconds_at(600_000), paused);
    run.resume();
    run.hear(2, PLAYER, Direction::Sent, 600_000);
    run.hear(2, PLAYER, Direction::Received, 601_200);
    let resumed = Timeline {
        last: Second(3),
        values: vec![packets(0, 1), packets(1, 0), packets(0, 1), packets(1, 0)],
    };
    assert_eq!(run.seconds_at(601_500), resumed);
    assert_eq!(run.peer(PLAYER), resumed);
}

#[test]
fn a_resume_starts_the_clock_at_once_as_the_session_does() {
    let mut run = Run::new();
    run.hear(1, PLAYER, Direction::Sent, 0);
    run.pause_at(2_000);
    run.resume_at(600_000);
    assert_eq!(run.seconds_at(601_000).last, Second(3));
    run.hear(2, PLAYER, Direction::Received, 603_000);
    assert_eq!(
        run.seconds_at(603_500),
        Timeline {
            last: Second(5),
            values: vec![
                packets(0, 1),
                packets(0, 0),
                packets(0, 0),
                packets(0, 0),
                packets(0, 0),
                packets(1, 0),
            ],
        }
    );
}

#[test]
fn a_quiet_peer_keeps_its_seconds_and_a_return_adds_the_quiet_ones() {
    let mut run = Run::new();
    run.hear(1, PLAYER, Direction::Sent, 0);
    run.hear(1, PLAYER, Direction::Received, 1_000);
    run.hear(1, OTHER, Direction::Sent, 1_000);
    for second in 2..=200 {
        run.hear(1, OTHER, Direction::Sent, second * 1_000);
    }
    assert_eq!(
        run.peer(PLAYER),
        Timeline {
            last: Second(1),
            values: vec![packets(0, 1), packets(1, 0)],
        }
    );
    assert_eq!(run.seconds_at(200_000).last, Second(200));
    run.hear(1, PLAYER, Direction::Received, 50_000);
    run.hear(1, PLAYER, Direction::Sent, 60_000);
    let returned = run.peer(PLAYER);
    assert_eq!(returned.first(), Some(Second(0)));
    assert_eq!(returned.last, Second(60));
    assert_eq!(returned.at(Second(1)), Some(packets(1, 0)));
    assert_eq!(returned.at(Second(30)), Some(packets(0, 0)));
    assert_eq!(returned.at(Second(50)), Some(packets(1, 0)));
    assert_eq!(returned.at(Second(60)), Some(packets(0, 1)));
    run.hear(1, PLAYER, Direction::Sent, 400_000);
    assert_eq!(
        run.peer(PLAYER),
        Timeline {
            last: Second(400),
            values: vec![packets(0, 1)],
        }
    );
}

#[test]
fn holds_ten_minutes_for_the_capture_and_two_for_each_peer() {
    let mut run = Run::new();
    for second in 0..700 {
        run.hear(1, PLAYER, Direction::Sent, second * 1_000);
    }
    let capture = run.seconds_at(699_000);
    assert_eq!(capture.values.len(), SESSION_SECONDS);
    assert_eq!(capture.first(), Some(Second(100)));
    let peer = run.peer(PLAYER);
    assert_eq!(peer.values.len(), PEER_SECONDS);
    assert_eq!(peer.first(), Some(Second(580)));
    assert!(peer.values.iter().all(|second| *second == packets(0, 1)));
}

#[test]
fn a_new_capture_starts_its_seconds_over() {
    let mut run = Run::new();
    run.hear(1, PLAYER, Direction::Sent, 0);
    run.hear(1, PLAYER, Direction::Sent, 5_000);
    run.capturing.stop();
    run.capturing.start();
    assert_eq!(run.seconds_at(9_000).values, Vec::new());
    assert_eq!(run.peer(PLAYER), Timeline::default());
}
