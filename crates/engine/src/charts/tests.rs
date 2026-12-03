use super::{PEER_SECONDS, Packets, SESSION_SECONDS, Second, Series, Shown, Timeline, Until};
use crate::datagram::Direction;
use crate::testing;

type Short = Series<Packets, 4>;

fn packets(received: u32, sent: u32) -> Packets {
    Packets { received, sent }
}

fn every_second(until: Until) -> Shown {
    Shown {
        since: Second::default(),
        until,
    }
}

fn count(series: &mut Short, second: u64, direction: Direction) {
    series.change(Second(second), Packets::default(), |packets| {
        packets.count(direction);
    });
}

#[test]
fn counts_each_direction_in_its_second_and_fills_a_gap_with_quiet_seconds() {
    let mut series = Short::default();
    count(&mut series, 10, Direction::Received);
    count(&mut series, 10, Direction::Received);
    count(&mut series, 10, Direction::Sent);
    count(&mut series, 12, Direction::Sent);
    assert_eq!(
        series.kept(),
        Timeline {
            last: Second(12),
            values: vec![packets(2, 1), packets(0, 0), packets(0, 1)],
        }
    );
}

#[test]
fn keeps_only_the_newest_seconds_up_to_its_limit() {
    let mut series = Short::default();
    for second in 0..7 {
        count(&mut series, second, Direction::Received);
    }
    count(&mut series, 2, Direction::Sent);
    count(&mut series, 3, Direction::Sent);
    let kept = series.kept();
    assert_eq!(kept.first(), Some(Second(3)));
    assert_eq!(
        kept.values,
        vec![packets(1, 1), packets(1, 0), packets(1, 0), packets(1, 0)]
    );
}

#[test]
fn starts_over_after_a_gap_as_long_as_its_limit() {
    let mut series = Short::default();
    count(&mut series, 5, Direction::Received);
    count(&mut series, 6, Direction::Received);
    count(&mut series, 10, Direction::Sent);
    assert_eq!(
        series.kept(),
        Timeline {
            last: Second(10),
            values: vec![packets(0, 0), packets(0, 0), packets(0, 0), packets(0, 1)],
        }
    );
    count(&mut series, 1_000_000, Direction::Sent);
    assert_eq!(
        series.kept(),
        Timeline {
            last: Second(1_000_000),
            values: vec![packets(0, 1)],
        }
    );
}

#[test]
fn reads_up_to_now_with_quiet_seconds_and_stays_within_its_limit() {
    let mut series = Short::default();
    assert_eq!(
        series.until(Second(3), Packets::default()),
        Timeline {
            last: Second(3),
            values: Vec::new(),
        }
    );
    count(&mut series, 1, Direction::Received);
    count(&mut series, 2, Direction::Sent);
    assert_eq!(
        series.until(Second(3), Packets::default()),
        Timeline {
            last: Second(3),
            values: vec![packets(1, 0), packets(0, 1), packets(0, 0)],
        }
    );
    assert_eq!(
        series.until(Second(5), Packets::default()).values,
        vec![packets(0, 1), packets(0, 0), packets(0, 0), packets(0, 0)]
    );
    assert_eq!(
        series.until(Second(900), Packets::default()).values,
        vec![packets(0, 0); 4]
    );
    assert_eq!(series.until(Second(0), Packets::default()).last, Second(2));
}

#[test]
fn finds_the_value_of_a_second_only_inside_the_timeline() {
    let timeline = Timeline {
        last: Second(12),
        values: vec![7_u32, 8, 9],
    };
    assert_eq!(timeline.first(), Some(Second(10)));
    assert_eq!(timeline.at(Second(9)), None);
    assert_eq!(timeline.at(Second(10)), Some(7));
    assert_eq!(timeline.at(Second(12)), Some(9));
    assert_eq!(timeline.at(Second(13)), None);
    assert_eq!(Timeline::<u32>::default().first(), None);
}

#[test]
fn measurements_names_the_seconds_each_chart_keeps() {
    assert_eq!(
        testing::measurement("Seconds the capture's charts keep"),
        u64::try_from(SESSION_SECONDS).ok()
    );
    assert_eq!(
        testing::measurement("Seconds a peer's chart keeps"),
        u64::try_from(PEER_SECONDS).ok()
    );
}

#[test]
fn finds_the_busiest_received_second_in_the_span_a_chart_shows() {
    let mut series = Short::default();
    for (second, received) in [(10_u64, 5_u32), (11, 2), (13, 3)] {
        for _ in 0_u32..received {
            count(&mut series, second, Direction::Received);
        }
    }
    for _ in 0_u32..9 {
        count(&mut series, 12, Direction::Sent);
    }
    assert_eq!(
        series.busiest_received(every_second(Until::LastPacket), 4),
        5
    );
    assert_eq!(
        series.busiest_received(every_second(Until::LastPacket), 3),
        3
    );
    assert_eq!(
        series.busiest_received(every_second(Until::Now(Second(14))), 4),
        3
    );
    assert_eq!(
        series.busiest_received(every_second(Until::Now(Second(40))), 4),
        0
    );
    assert_eq!(
        series.busiest_received(every_second(Until::Now(Second(12))), 4),
        5
    );
    assert_eq!(
        Short::default().busiest_received(every_second(Until::LastPacket), 4),
        0
    );
}

#[test]
fn leaves_the_seconds_before_a_stay_out_of_the_busiest_second() {
    let mut series = Short::default();
    for (second, received) in [(10_u64, 5_u32), (11, 2), (13, 3)] {
        for _ in 0_u32..received {
            count(&mut series, second, Direction::Received);
        }
    }
    let since = |start| Shown {
        since: Second(start),
        until: Until::LastPacket,
    };
    assert_eq!(series.busiest_received(since(11), 4), 3);
    assert_eq!(series.busiest_received(since(13), 4), 3);
    assert_eq!(series.busiest_received(since(14), 4), 0);
}

#[test]
fn keeps_only_the_seconds_of_a_stay() {
    let timeline = Timeline {
        last: Second(13),
        values: vec![packets(5, 1), packets(2, 0), packets(0, 0), packets(3, 4)],
    };
    assert_eq!(timeline.clone().since(Second(0)), timeline);
    assert_eq!(
        timeline.clone().since(Second(12)),
        Timeline {
            last: Second(13),
            values: vec![packets(0, 0), packets(3, 4)],
        }
    );
    let later = timeline.since(Second(20));
    assert_eq!(later.values, Vec::new());
    assert_eq!(later.first(), None);
}
