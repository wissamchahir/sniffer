use super::{Look, PeerChart, Point, ROW_SECONDS, Sparkline, shading};
use crate::charts::exact;
use crate::engine::{Control, Engine};
use crate::peers::Column;
use crate::shell::Shell;
use crate::tests::{
    SESSION_NUMBERS, capturing, click, engine, hearing, is_drawn, open_on, refresh,
};
use crate::tokens;
use gpui::{Entity, Modifiers, TestAppContext, VisualTestContext, point, px, size};
use sniffer_engine::capture::Observation;
use sniffer_engine::charts::{PEER_SECONDS, Packets, Second, Timeline};
use sniffer_engine::datagram::{Datagram, Direction};
use sniffer_engine::recording::{self, Entry};
use sniffer_engine::session::{EveryAddressUnlisted, Numbers};
use sniffer_engine::testing::{Opening, TestCapture, TestEngine, wi_fi};
use std::io::Cursor;
use std::iter;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

const LEFT: Look = Look::Left {
    since: Duration::from_secs(30),
};
const CHART_WIDTH: f32 = 312.0;
const FRAMES: usize = 200;
const RECONNECT: &str = include_str!("../../../engine/tests/recordings/reconnect.recording");
const RECONNECTER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 22);
const MOMENTS: [&str; 16] = [
    "0:00", "0:01", "0:02", "0:03", "0:58", "0:59", "1:00", "1:01", "1:02", "1:03", "1:04", "1:05",
    "1:06", "1:07", "1:08", "1:09",
];

fn packets(received: u32, sent: u32) -> Packets {
    Packets { received, sent }
}

fn timeline() -> Timeline<Packets> {
    Timeline {
        last: Second(100),
        values: vec![packets(6, 1), packets(3, 0), packets(0, 2), packets(9, 4)],
    }
}

fn point_at(place: usize, value: f32) -> Point {
    Point { place, value }
}

#[test]
fn a_moving_row_runs_to_now_with_quiet_seconds_each_averaged_over_up_to_three() {
    let line = Sparkline::of(Look::Moving, &timeline(), Second(102), 9);
    assert_eq!(
        line.points,
        vec![
            point_at(42, 6.0),
            point_at(43, 4.5),
            point_at(44, 3.0),
            point_at(45, 4.0),
            point_at(46, 3.0),
            point_at(47, 3.0),
        ]
    );
    assert_eq!(line.strength(47), Some(3.0 / 9.0));
    assert_eq!(line.strength(41), None);
}

#[test]
fn a_left_row_stops_at_its_last_packet_and_stays_there() {
    let line = Sparkline::of(LEFT, &timeline(), Second(130), 9);
    assert_eq!(
        line.points,
        vec![
            point_at(44, 6.0),
            point_at(45, 4.5),
            point_at(46, 3.0),
            point_at(47, 4.0),
        ]
    );
    assert_eq!(Sparkline::of(LEFT, &timeline(), Second(900), 9), line);
}

#[test]
fn every_row_shares_the_busiest_second_while_no_reply_shows_its_sent_packets() {
    let quiet = Sparkline::of(Look::Quiet, &timeline(), Second(100), 18);
    assert_eq!(quiet.strength(44), Some(6.0 / 18.0));
    let busy = Sparkline::of(Look::Moving, &timeline(), Second(100), 3);
    assert_eq!(busy.strength(44), Some(1.0));
    let no_reply = Sparkline::of(Look::NoReply, &timeline(), Second(300), 18);
    assert_eq!(
        no_reply.points,
        vec![
            point_at(44, 1.0),
            point_at(45, 0.5),
            point_at(46, 1.0),
            point_at(47, 2.0),
        ]
    );
}

#[test]
fn a_row_draws_only_the_present_stay_and_a_left_row_keeps_its_last_stay_frozen() {
    let stay = timeline().since(Second(99));
    let returned = Sparkline::of(Look::Moving, &stay, Second(102), 9);
    assert_eq!(
        returned.points,
        vec![
            point_at(44, 0.0),
            point_at(45, 4.5),
            point_at(46, 3.0),
            point_at(47, 3.0),
        ]
    );
    let left = Sparkline::of(LEFT, &stay, Second(130), 9);
    assert_eq!(left.points, vec![point_at(46, 0.0), point_at(47, 4.5)]);
    assert_eq!(Sparkline::of(LEFT, &stay, Second(900), 9), left);
}

#[test]
fn a_row_shows_only_its_latest_48_seconds() {
    let long = Timeline {
        last: Second(99),
        values: (0..100).map(|second| packets(second, 0)).collect(),
    };
    let line = Sparkline::of(Look::Moving, &long, Second(99), 99);
    assert_eq!(line.points.len(), ROW_SECONDS);
    assert_eq!(line.points.first(), Some(&point_at(0, 51.0)));
    assert_eq!(line.points.last(), Some(&point_at(47, 98.0)));
}

#[test]
fn the_details_chart_names_one_exact_second_and_freezes_when_the_peer_left() {
    let newest = 0.999;
    let moving = PeerChart::of(Look::Moving, &timeline(), Second(102)).expect("a chart");
    assert_eq!(
        moving.caption(newest, CHART_WIDTH),
        Some(("1:42".to_owned(), "0 in, 0 out".to_owned()))
    );
    assert_eq!(moving.caption(0.0, CHART_WIDTH), None);
    let left = PeerChart::of(LEFT, &timeline(), Second(102)).expect("a chart");
    assert_eq!(
        left.caption(newest, CHART_WIDTH),
        Some(("1:40".to_owned(), "9 in, 4 out".to_owned()))
    );
    assert_eq!(
        PeerChart::of(LEFT, &timeline(), Second(700)),
        Some(left.clone())
    );
    assert_eq!(
        left.received,
        vec![
            point_at(116, 6.0),
            point_at(117, 4.5),
            point_at(118, 3.0),
            point_at(119, 4.0),
        ]
    );
    assert_eq!(
        left.sent,
        vec![
            point_at(116, 1.0),
            point_at(117, 0.5),
            point_at(118, 1.0),
            point_at(119, 2.0),
        ]
    );
    assert_eq!(left.peak, 9.0);
    assert_eq!(PeerChart::of(LEFT, &Timeline::default(), Second(10)), None);
}

#[gpui::test]
fn a_row_draws_its_traffic_and_the_details_chart_shows_a_second_on_hover(app: &mut TestAppContext) {
    let address = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (shell, window) = capturing(app, engine(hearing(&[address])), 1);
    let busiest = shell.read_with(window, |view, _| view.engine().scale().map(|scale| scale.1));
    assert_eq!(
        busiest,
        Some(1),
        "the row's one received packet sets the scale"
    );
    assert!(window.debug_bounds("heading Traffic").is_some());
    assert!(window.debug_bounds("Traffic of 8.8.8.8").is_some());
    click(window, "heading Traffic");
    assert!(
        window.debug_bounds("heading Traffic").is_some(),
        "Traffic doesn't sort"
    );
    click(window, "Address of 8.8.8.8: 8.8.8.8");
    let chart = window
        .debug_bounds("peer chart")
        .expect("the details chart is drawn");
    window.simulate_mouse_move(
        point(px(f32::from(chart.right()) - 1.0), chart.center().y),
        None,
        Modifiers::none(),
    );
    window.run_until_parked();
    assert!(
        window.debug_bounds("1 in, 1 out").is_some(),
        "the hover shows the newest second"
    );
}

#[gpui::test]
fn a_narrow_table_moves_the_traffic_under_the_address_and_the_chooser_hides_it(
    app: &mut TestAppContext,
) {
    let address = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (_, window) = capturing(app, engine(hearing(&[address])), 1);
    window.simulate_resize(size(px(720.0), px(680.0)));
    window.run_until_parked();
    assert!(window.debug_bounds("heading Traffic").is_none());
    let strip = window
        .debug_bounds("Traffic of 8.8.8.8")
        .expect("the strip is drawn");
    let cell = window
        .debug_bounds("Address of 8.8.8.8: 8.8.8.8")
        .expect("the address is drawn");
    assert!(strip.bottom() <= cell.bottom() && strip.top() >= cell.top());
    window.simulate_resize(size(px(1440.0), px(900.0)));
    window.run_until_parked();
    assert!(window.debug_bounds("heading Traffic").is_some());
    click(window, "Columns");
    click(window, "Column Traffic On");
    assert!(window.debug_bounds("heading Traffic").is_none());
    assert!(window.debug_bounds("Traffic of 8.8.8.8").is_none());
}

#[test]
fn the_shading_fills_between_the_line_and_its_base_thinning_toward_the_base() {
    let runs = shading(&[(0.0, 10.0), (16.0, 10.0)], 18.0, 2);
    assert!(!runs.is_empty());
    assert!(
        runs.iter()
            .all(|run| (5..9).contains(&run.row) && run.column + run.length <= 8 && run.length > 0)
    );
    let dots = |row: usize| -> usize {
        runs.iter()
            .filter(|run| run.row == row)
            .map(|run| run.length)
            .sum()
    };
    assert!(dots(5) > dots(8), "the dither thins toward the base");
    assert!(
        runs.iter()
            .zip(runs.iter().skip(1))
            .all(|(before, after)| before.row != after.row
                || before.column + before.length < after.column),
        "neighbouring dots in a row make one run"
    );
}

fn reconnecting() -> (TestCapture, usize) {
    let packets: Vec<Observation> = recording::entries(Cursor::new(RECONNECT))
        .filter_map(|entry| {
            let Entry::Datagram(datagram) = entry.expect("the recording reads") else {
                return None;
            };
            Some(Observation::Datagram(Datagram {
                remote: datagram.remote,
                ports: datagram.ports,
                direction: datagram.direction,
                bytes: datagram.bytes,
                time: datagram.time,
                ..Datagram::sample(datagram.remote)
            }))
        })
        .collect();
    let count = packets.len();
    (
        TestCapture::with(vec![wi_fi()], Opening::Delivers(packets)),
        count,
    )
}

fn captioned_moments(window: &mut VisualTestContext) -> Vec<&'static str> {
    let chart = window
        .debug_bounds("peer chart")
        .expect("the details chart is drawn");
    let plotted = f32::from(chart.size.width) - tokens::SPARKLINE_END;
    let last = exact(PEER_SECONDS.saturating_sub(1));
    let mut moments = Vec::new();
    for place in 0..PEER_SECONDS {
        let across = exact(place) / last * plotted;
        window.simulate_mouse_move(
            point(px(f32::from(chart.origin.x) + across), chart.center().y),
            None,
            Modifiers::none(),
        );
        window.run_until_parked();
        for moment in MOMENTS {
            if is_drawn(window, moment) && !moments.contains(&moment) {
                moments.push(moment);
            }
        }
    }
    moments
}

#[gpui::test]
fn a_returning_peer_starts_a_new_chart_on_its_row_and_in_the_details(app: &mut TestAppContext) {
    let (capture, count) = reconnecting();
    let sniffer = TestEngine::default()
        .capturing(capture)
        .with_session(
            Numbers::read(SESSION_NUMBERS).expect("the numbers read"),
            EveryAddressUnlisted,
        )
        .build()
        .expect("the engine starts");
    let (shell, window) = capturing(app, Engine::running(sniffer), 1);
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut().wait_for_charts(|charts, _| {
            let heard: u32 = charts
                .packets
                .values
                .iter()
                .map(|second| second.received.saturating_add(second.sent))
                .sum();
            usize::try_from(heard).is_ok_and(|total| total == count)
        })
    });
    assert!(
        has_heard,
        "the capture counted every packet of the recording"
    );
    refresh(&shell, window);
    let (scale, stay, whole) = shell.read_with(window, |view, _| {
        let busiest =
            |seconds: &Timeline<Packets>| seconds.values.iter().map(|second| second.received).max();
        let seconds = view
            .engine()
            .sniffer()
            .and_then(|running| running.peer_seconds(RECONNECTER.into()))
            .expect("the peer has seconds");
        (
            view.engine().scale().map(|scale| scale.1),
            busiest(&seconds.clone().since(Second(66))),
            busiest(&seconds),
        )
    });
    assert!(stay < whole, "the earlier stay had a busier second");
    assert_eq!(scale, stay, "only the present stay sets the rows' scale");
    assert!(is_drawn(window, "Traffic of 203.0.113.22"));
    click(window, "Address of 203.0.113.22: 203.0.113.22");
    assert_eq!(captioned_moments(window), vec!["1:06", "1:07"]);
}

fn busy(addresses: &[IpAddr]) -> TestCapture {
    let packets = addresses
        .iter()
        .zip(0_u64..)
        .flat_map(|(&address, order)| {
            let sample = Datagram::sample(address);
            (0..48_u64).flat_map(move |second| {
                let time = sample
                    .time
                    .checked_add(Duration::from_secs(second))
                    .expect("a later time");
                let extra = second.wrapping_mul(7).wrapping_add(order) % 9;
                iter::once(Datagram { time, ..sample })
                    .chain((0..=extra).map(move |_| Datagram {
                        time,
                        direction: Direction::Received,
                        ..sample
                    }))
                    .map(Observation::Datagram)
            })
        })
        .collect();
    TestCapture::with(vec![wi_fi()], Opening::Delivers(packets))
}

fn median_frame(shell: &Entity<Shell>, window: &mut VisualTestContext) -> Duration {
    let mut times: Vec<Duration> = (0..FRAMES)
        .map(|_| {
            shell.update(window, |_, shell_context| shell_context.notify());
            window.update(|drawn, app| {
                let started = Instant::now();
                drawn.draw(app).clear(app);
                started.elapsed()
            })
        })
        .collect();
    times.sort();
    times[FRAMES / 2]
}

#[gpui::test]
#[expect(clippy::print_stdout, reason = "the test reports by printing")]
#[ignore = "measures frame times, run with --release --ignored --nocapture"]
fn measures_a_frame_of_100_rows_with_and_without_sparklines(app: &mut TestAppContext) {
    let addresses: Vec<IpAddr> = (1..=100_u8)
        .map(|last| IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)))
        .collect();
    let (shell, window) = open_on(app, engine(busy(&addresses)));
    window.simulate_resize(size(px(1_440.0), px(4_000.0)));
    shell.update(window, |view, shell_context| {
        view.act(Control::Start, shell_context);
        assert!(
            view.engine_mut()
                .wait_for(|capture| capture.peer_count == 100)
        );
    });
    refresh(&shell, window);
    let busiest = shell.read_with(window, |view, _| view.engine().scale().map(|scale| scale.1));
    assert_eq!(busiest, Some(9), "every row carries 48 busy seconds");
    let with = median_frame(&shell, window);
    shell.update_in(window, |view, drawn, shell_context| {
        view.toggle_column(Column::Traffic, drawn, shell_context);
    });
    window.run_until_parked();
    let without = median_frame(&shell, window);
    println!(
        "100 rows, median of {FRAMES} frames: {} microseconds with sparklines, {} without",
        with.as_micros(),
        without.as_micros()
    );
}
