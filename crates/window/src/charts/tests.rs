use super::{Ink, Metric, Sources};
use crate::engine::Engine;
use crate::tests::{SESSION_NUMBERS, capturing, click, engine, hearing, is_drawn, refresh};
use crate::wording;
use gpui::{Modifiers, TestAppContext, VisualTestContext, point, px};
use sniffer_engine::capture::Observation;
use sniffer_engine::capturing::CaptureState;
use sniffer_engine::charts::{Charts, Packets, Second, Timeline};
use sniffer_engine::datagram::{Datagram, Direction, Ports};
use sniffer_engine::line::{Delay, Echo, Quality};
use sniffer_engine::session::{EveryAddressUnlisted, Numbers};
use sniffer_engine::testing::{ManualClock, Opening, TestCapture, TestEngine, after_epoch, wi_fi};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

const WIDE: f32 = 1_200.0;
const NARROW: f32 = 120.0;
const NEWEST: f32 = 0.999;
const PLAYER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const GAME_PORT: u16 = 6672;
const SECONDS_BEFORE_THE_PAUSE: u64 = 8;
const PAUSED_FOR: Duration = Duration::from_secs(600);
const FIRST_PACKET_AFTER_THE_RESUME: Duration = Duration::from_secs(2);
const SECOND_PACKET_AFTER_THE_RESUME: Duration = Duration::from_millis(2_500);
const MOMENTS: [&str; 11] = [
    "0:00", "0:01", "0:02", "0:03", "0:04", "0:05", "0:06", "0:07", "0:08", "0:09", "0:10",
];

fn packets(received: u32, sent: u32) -> Packets {
    Packets { received, sent }
}

fn charts() -> Charts {
    Charts {
        packets: Timeline {
            last: Second(9),
            values: vec![
                packets(10, 4),
                packets(20, 6),
                packets(0, 0),
                packets(0, 0),
                packets(0, 0),
                packets(0, 0),
                packets(0, 0),
                packets(0, 0),
                packets(30, 8),
                packets(3, 1),
            ],
        },
        players: Some(Timeline {
            last: Second(9),
            values: vec![1, 2, 3, 3, 3, 3, 3, 3, 1, 1],
        }),
    }
}

fn at(seconds: u64) -> SystemTime {
    after_epoch(Duration::from_secs(seconds))
}

fn line() -> Quality {
    let mut line = Quality::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    line.sent = 4;
    line.lost = 1;
    line.log = [Some(12), Some(15), None, Some(14)]
        .into_iter()
        .zip(6_u64..)
        .map(|(delay, second)| Echo {
            at: at(second),
            second: Second(second),
            delay: delay.map(Duration::from_millis),
        })
        .collect();
    line.delay = Some(Delay {
        last: Duration::from_millis(14),
        smallest: Duration::from_millis(12),
        largest: Duration::from_millis(15),
    });
    line.jitter = Some(Duration::from_micros(1_450));
    line
}

#[test]
fn reads_the_last_whole_second_the_most_players_and_the_line() {
    let (charts, line) = (charts(), line());
    let sources = Sources {
        charts: &charts,
        line: &line,
    };
    assert_eq!(
        sources.reading(Metric::Packets),
        Some(("30 in".to_owned(), "8 out".to_owned()))
    );
    assert_eq!(
        sources.reading(Metric::Players),
        Some(("1".to_owned(), "Most 3".to_owned()))
    );
    assert_eq!(
        sources.reading(Metric::Ping),
        Some(("14 ms".to_owned(), "Jitter 1.5 ms, 1 lost".to_owned()))
    );
}

#[test]
fn captions_each_second_of_a_wide_chart_and_the_mean_of_a_narrow_one() {
    let (charts, line) = (charts(), line());
    let sources = Sources {
        charts: &charts,
        line: &line,
    };
    let wide = sources.plot(Metric::Packets, WIDE).expect("packets plot");
    assert_eq!(
        wide.caption(NEWEST),
        Some(("0:09".to_owned(), "3 in, 1 out".to_owned()))
    );
    assert_eq!(wide.caption(0.0), None);
    let narrow = sources.plot(Metric::Packets, NARROW).expect("packets plot");
    assert_eq!(
        narrow.caption(NEWEST),
        Some(("0:00".to_owned(), "6 in, 2 out".to_owned()))
    );
    let players = sources.plot(Metric::Players, WIDE).expect("players plot");
    assert_eq!(
        players.caption(NEWEST),
        Some(("0:09".to_owned(), "1 player".to_owned()))
    );
    let ping = sources.plot(Metric::Ping, NARROW).expect("ping plot");
    assert_eq!(
        ping.caption(NEWEST),
        Some(("0:00".to_owned(), "12\u{2013}15 ms, 1 lost".to_owned()))
    );
}

#[test]
fn draws_in_above_out_a_trail_after_a_drop_and_a_lost_ping_at_the_bottom() {
    let (charts, line) = (charts(), line());
    let sources = Sources {
        charts: &charts,
        line: &line,
    };
    let tall = 0.02;
    let packets = sources.plot(Metric::Packets, WIDE).expect("packets plot");
    let newest = packets.spans.len() - 1;
    assert_eq!(
        packets.tone(newest - 1, 0.51, tall).map(|tone| tone.1),
        Some(Ink::Received)
    );
    assert_eq!(
        packets.tone(newest - 1, 0.49, tall).map(|tone| tone.1),
        Some(Ink::Sent)
    );
    assert_eq!(packets.tone(newest - 1, 0.99, tall), None);
    assert_eq!(packets.tone(newest - 3, 0.51, tall), None);
    assert_eq!(packets.tone(0, 0.51, tall), None);
    let players = sources.plot(Metric::Players, WIDE).expect("players plot");
    assert_eq!(
        players.tone(newest - 2, 0.1, tall).map(|tone| tone.1),
        Some(Ink::Players)
    );
    assert_eq!(
        players.tone(newest - 1, 0.6, tall).map(|tone| tone.1),
        Some(Ink::Trail)
    );
    assert_eq!(players.tone(newest - 1, 0.95, tall), None);
    let ping = sources.plot(Metric::Ping, WIDE).expect("ping plot");
    let lost = ping.spans.len() - 2;
    assert_eq!(ping.tone(lost, 0.01, tall), Some((1.0, Ink::Lost)));
    assert_eq!(ping.tone(lost, 0.5, tall), Some((0.4, Ink::Lost)));
    assert_eq!(
        ping.tone(lost + 1, 14.0 / (15.0 * 1.08), tall)
            .map(|tone| tone.1),
        Some(Ink::Answered)
    );
}

#[test]
fn shows_no_players_without_session_numbers_and_no_ping_before_an_echo() {
    let charts = Charts {
        players: None,
        ..charts()
    };
    let line = Quality::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    let sources = Sources {
        charts: &charts,
        line: &line,
    };
    assert_eq!(sources.plot(Metric::Players, WIDE), None);
    assert_eq!(sources.reading(Metric::Players), None);
    assert_eq!(
        sources.missing(Metric::Players),
        Some(wording::NO_PLAYER_COUNT)
    );
    assert_eq!(sources.plot(Metric::Ping, WIDE), None);
    assert_eq!(sources.missing(Metric::Ping), Some(wording::NO_PINGS));
    assert_eq!(sources.missing(Metric::Packets), None);
}

#[gpui::test]
fn the_charts_show_the_capture_above_the_table_with_a_value_on_hover(app: &mut TestAppContext) {
    let address = IpAddr::V4(Ipv4Addr::new(81, 2, 69, 142));
    let (_, window) = capturing(app, engine(hearing(&[address])), 1);
    assert!(
        window.debug_bounds("1 in").is_some(),
        "the packets read 1 in"
    );
    assert!(
        window.debug_bounds("1 out").is_some(),
        "the packets read 1 out"
    );
    let sentence = window
        .debug_bounds(wording::NO_PLAYER_COUNT)
        .expect("the players need session numbers");
    let players = window
        .debug_bounds(wording::metric(Metric::Players))
        .expect("the players chart is drawn");
    assert!(
        sentence.bottom() <= players.bottom(),
        "the sentence sits inside the players chart"
    );
    assert!(
        window.debug_bounds(wording::NO_PINGS).is_none(),
        "the line pinged"
    );
    let chart = window
        .debug_bounds("Packets/s")
        .expect("the packets chart is drawn");
    assert!(
        window.debug_bounds("1 in, 1 out").is_none(),
        "no caption before a hover"
    );
    window.simulate_mouse_move(
        point(px(f32::from(chart.right()) - 1.0), chart.center().y),
        None,
        Modifiers::none(),
    );
    window.run_until_parked();
    assert!(
        window.debug_bounds("1 in, 1 out").is_some(),
        "the hover shows the second"
    );
}

fn both_ways(start: SystemTime, after: Duration) -> [Observation; 2] {
    [Direction::Sent, Direction::Received].map(|direction| {
        Observation::Datagram(Datagram {
            direction,
            ports: Ports {
                local: GAME_PORT,
                remote: GAME_PORT,
            },
            time: start.checked_add(after).expect("the time fits"),
            ..Datagram::sample(PLAYER.into())
        })
    })
}

fn paused_and_resumed(start: SystemTime) -> TestCapture {
    TestCapture::with(
        vec![wi_fi()],
        Opening::Replays {
            first: (0..=SECONDS_BEFORE_THE_PAUSE)
                .flat_map(|second| both_ways(start, Duration::from_secs(second)))
                .collect(),
            later: [
                FIRST_PACKET_AFTER_THE_RESUME,
                SECOND_PACKET_AFTER_THE_RESUME,
            ]
            .into_iter()
            .flat_map(|after| {
                both_ways(
                    start,
                    Duration::from_secs(SECONDS_BEFORE_THE_PAUSE)
                        .saturating_add(PAUSED_FOR)
                        .saturating_add(after),
                )
            })
            .collect(),
        },
    )
}

fn hovered_moment(window: &mut VisualTestContext, metric: Metric) -> Option<&'static str> {
    let chart = window.debug_bounds(wording::metric(metric))?;
    window.simulate_mouse_move(
        point(px(f32::from(chart.right()) - 1.0), chart.center().y),
        None,
        Modifiers::none(),
    );
    window.run_until_parked();
    MOMENTS.into_iter().find(|moment| {
        window
            .debug_bounds(moment)
            .is_some_and(|tip| chart.contains(&tip.origin))
    })
}

#[gpui::test]
fn the_three_charts_show_one_moment_after_a_pause_and_a_resume(app: &mut TestAppContext) {
    let clock = ManualClock::default();
    let sniffer = TestEngine::default()
        .on(&clock)
        .capturing(paused_and_resumed(clock.start()))
        .with_session(
            Numbers::read(SESSION_NUMBERS).expect("the numbers read"),
            EveryAddressUnlisted,
        )
        .build()
        .expect("the engine starts");
    let (shell, window) = capturing(app, Engine::running(sniffer), 1);
    click(window, "Pause");
    let has_paused = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| matches!(capture.state, CaptureState::Paused { .. }))
    });
    assert!(has_paused, "the capture paused");
    clock.advance(PAUSED_FOR);
    click(window, "Resume");
    let has_resumed = shell.update(window, |view, _| {
        view.engine_mut().wait_for_charts(|charts, line| {
            let heard = charts
                .packets
                .values
                .iter()
                .map(|second| second.received.saturating_add(second.sent))
                .sum::<u32>();
            line.capture_echoes().len() == 2 && heard == 22
        })
    });
    assert!(has_resumed, "the resumed run pinged and heard its packets");
    refresh(&shell, window);
    for (metric, caption) in [
        (Metric::Packets, "1 in, 1 out"),
        (Metric::Players, "1 player"),
        (Metric::Ping, "14 ms"),
    ] {
        assert_eq!(hovered_moment(window, metric), Some("0:08"), "{metric:?}");
        assert!(is_drawn(window, caption), "{metric:?} reads {caption}");
    }
}
