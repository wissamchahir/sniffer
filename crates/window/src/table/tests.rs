use crate::choices::Choices;
use crate::engine::Engine;
use crate::peers::Column;
use crate::shell::Shell;
use crate::tests::past_first_run;
use crate::tests::{
    SESSION_NUMBERS, capturing, engine, engine_keeping, hearing, is_painted, label, refresh,
    right_click, save, search,
};
use crate::tokens::{Accent, Appearance, Tokens};
use gpui::{
    Entity, Modifiers, MouseButton, ScrollDelta, ScrollEvent, TestAppContext, VisualTestContext,
    point, px,
};
use gpui_component::Root;
use sniffer_engine::capture::{Observation, STATISTICS_INTERVAL};
use sniffer_engine::datagram::{Datagram, Direction, Ports};
use sniffer_engine::session::{Numbers, Owner};
use sniffer_engine::testing::{
    NOW, Opening, Scratch, ScriptedOwners, TestCapture, TestEngine, wi_fi,
};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};
use strum::VariantArray as _;

const TO_THE_LAST_ROW: &str = if cfg!(target_os = "macos") {
    "cmd-end"
} else {
    "ctrl-end"
};

const PLAYER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const EARLY_LEAVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);
const LATE_LEAVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 21);
const UNANSWERED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 30);
const SERVICE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 40);
const GOODBYE: u16 = 67;
const UNANSWERED_ROW: &str = "Address of 203.0.113.30: 203.0.113.30";
const NO_DIRECT_LINK_CARD: &str = "Card 203.0.113.30: No direct link. Your console sent packets to this address, but it never replied.";
const HEADINGS: [&str; 4] = [
    "heading Address",
    "heading Traffic",
    "heading Label",
    "heading Country",
];

fn owner(address: IpAddr) -> Owner {
    if address == IpAddr::V4(SERVICE) {
        Owner::Company
    } else {
        Owner::Unlisted
    }
}

fn packet(remote: Ipv4Addr, direction: Direction, milliseconds: u64, bytes: u16) -> Observation {
    let started = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(NOW.saturating_sub(120)))
        .expect("a time");
    Observation::Datagram(Datagram {
        ports: Ports {
            local: 6672,
            remote: if remote == SERVICE { 27_015 } else { 6672 },
        },
        direction,
        bytes,
        time: started
            .checked_add(Duration::from_millis(milliseconds))
            .expect("a time"),
        ..Datagram::sample(remote.into())
    })
}

fn both_ways(remote: Ipv4Addr, milliseconds: u64) -> [Observation; 2] {
    [
        packet(remote, Direction::Sent, milliseconds, 120),
        packet(
            remote,
            Direction::Received,
            milliseconds.saturating_add(10),
            120,
        ),
    ]
}

fn lobby() -> Vec<Observation> {
    let mut events = Vec::new();
    events.extend(both_ways(PLAYER, 0));
    events.extend(both_ways(EARLY_LEAVER, 100));
    events.extend(both_ways(LATE_LEAVER, 200));
    events.extend(both_ways(PLAYER, 1_000));
    events.push(packet(EARLY_LEAVER, Direction::Received, 5_000, GOODBYE));
    events.push(packet(LATE_LEAVER, Direction::Received, 8_000, GOODBYE));
    events.extend(both_ways(PLAYER, 9_000));
    for milliseconds in (10_000..10_090).step_by(10) {
        events.push(packet(UNANSWERED, Direction::Sent, milliseconds, 120));
    }
    events.extend(both_ways(PLAYER, 11_000));
    events.extend(both_ways(SERVICE, 12_000));
    events
}

fn open(app: &mut TestAppContext) -> (Entity<Shell>, &mut VisualTestContext) {
    open_from(app, TestEngine::default())
}

fn open_keeping<'window>(
    app: &'window mut TestAppContext,
    scratch: &Scratch,
) -> (Entity<Shell>, &'window mut VisualTestContext) {
    open_from(app, TestEngine::default().keeping(scratch))
}

fn open_from(
    app: &mut TestAppContext,
    engine: TestEngine,
) -> (Entity<Shell>, &mut VisualTestContext) {
    let sniffer = engine
        .capturing(TestCapture::with(vec![wi_fi()], Opening::Delivers(lobby())))
        .with_session(
            Numbers::read(SESSION_NUMBERS).expect("the numbers read"),
            ScriptedOwners::answering(owner),
        )
        .build()
        .expect("the engine starts");
    let (shell, window) = open_on(app, Engine::running(sniffer));
    click(window, "Start");
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| capture.peer_count == 5)
    });
    assert!(has_heard, "the capture kept every peer");
    shell.update(window, |view, view_context| {
        view.engine_mut().settle();
        view.show_all_columns(view_context);
    });
    window.executor().advance_clock(STATISTICS_INTERVAL);
    window.run_until_parked();
    (shell, window)
}

fn open_on(app: &mut TestAppContext, engine: Engine) -> (Entity<Shell>, &mut VisualTestContext) {
    let root = app
        .update(|opened| crate::open(opened, engine))
        .expect("the window opens");
    let shell = root
        .update(app, |opened: &mut Root, _, _| {
            opened.view().clone().downcast::<Shell>()
        })
        .expect("the window is there")
        .expect("the window shows the shell");
    let window = VisualTestContext::from_window(root.into(), app).into_mut();
    past_first_run(&shell, window);
    shell.update(window, |view, view_context| {
        view.engine_mut().settle();
        view_context.notify();
    });
    window.run_until_parked();
    (shell, window)
}

fn click(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_click(middle, Modifiers::none());
    window.run_until_parked();
}

fn top(window: &mut VisualTestContext, text: &'static str) -> f32 {
    f32::from(
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .top(),
    )
}

fn is_drawn(window: &mut VisualTestContext, text: &'static str) -> bool {
    window.debug_bounds(text).is_some()
}

#[gpui::test]
fn everyone_lists_joined_then_left_latest_first_then_no_direct_link(app: &mut TestAppContext) {
    let (_, window) = open(app);
    let rows = [
        "Address of 203.0.113.10: 203.0.113.10",
        "Address of 203.0.113.21: 203.0.113.21",
        "Address of 203.0.113.20: 203.0.113.20",
        "Address of 203.0.113.30: 203.0.113.30",
    ];
    let tops: Vec<f32> = rows.iter().map(|row| top(window, row)).collect();
    assert!(tops.is_sorted(), "the rows go down in order: {tops:?}");
    assert!(!is_drawn(window, "Address of 198.51.100.40: 198.51.100.40"));
}

#[gpui::test]
fn a_row_names_its_country_in_full(app: &mut TestAppContext) {
    let resolver = both_ways(Ipv4Addr::new(8, 8, 8, 8), 0).to_vec();
    let sniffer = TestEngine::default()
        .capturing(TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(resolver),
        ))
        .build()
        .expect("the engine starts");
    let (shell, window) = open_on(app, Engine::running(sniffer));
    click(window, "Start");
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| capture.peer_count == 1)
    });
    assert!(has_heard, "the capture kept the resolver");
    shell.update(window, |view, view_context| {
        view.engine_mut().settle();
        view_context.notify();
    });
    window.run_until_parked();
    assert!(is_drawn(window, "Country of 8.8.8.8: United States"));
    assert!(!is_drawn(window, "Country of 8.8.8.8: US"));
}

#[gpui::test]
fn the_sidebar_counts_only_what_the_panel_does_not_already_say(app: &mut TestAppContext) {
    let (_, window) = open(app);
    assert!(is_drawn(window, "Count 4"));
    assert!(!is_drawn(window, "Everyone 4"), "the panel already says 4");
    for count in [
        "Joined 1",
        "Left 2",
        "No direct link 1",
        "Services and relays 1",
    ] {
        assert!(is_drawn(window, count), "{count} is drawn");
    }
    assert!(is_drawn(window, "Hidden"));
    assert!(!is_drawn(window, "Hidden 0"), "a zero says nothing new");
    click(window, "Left");
    assert!(is_drawn(window, "Count 2"));
    assert!(!is_drawn(window, "Left 2"));
    assert!(is_drawn(window, "Everyone 4"));
}

#[gpui::test]
fn each_session_view_lists_only_its_own_peers(app: &mut TestAppContext) {
    let (_, window) = open(app);
    click(window, "Services and relays");
    assert!(is_drawn(window, "Address of 198.51.100.40: 198.51.100.40"));
    assert!(!is_drawn(window, "Address of 203.0.113.10: 203.0.113.10"));
    click(window, "Left");
    assert!(
        top(window, "Address of 203.0.113.21: 203.0.113.21")
            < top(window, "Address of 203.0.113.20: 203.0.113.20")
    );
    assert!(!is_drawn(window, "Address of 203.0.113.30: 203.0.113.30"));
    click(window, "Hidden");
    assert!(is_drawn(window, "Nothing in this session is hidden."));
}

#[gpui::test]
fn a_row_shows_the_peers_traffic_and_stay(app: &mut TestAppContext) {
    let (_, window) = open(app);
    for cell in [
        "Received of 203.0.113.10: 480 B",
        "Sent of 203.0.113.10: 480 B",
        "Address of 203.0.113.10: 203.0.113.10",
        "Seen before of 203.0.113.10: Unknown",
        "Received/s of 203.0.113.21: ",
        "Stayed of 203.0.113.30: ",
    ] {
        assert!(is_drawn(window, cell), "{cell} is drawn");
    }
}

#[gpui::test]
fn clicking_a_row_selects_its_peer(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    assert_eq!(shell.read_with(window, |view, _| view.selected()), None);
    click(window, "Network of 203.0.113.21: Unknown");
    assert_eq!(
        shell.read_with(window, |view, _| view.selected()),
        Some(IpAddr::V4(LATE_LEAVER))
    );
}

fn in_order(window: &mut VisualTestContext, rows: [&'static str; 4]) -> bool {
    let tops: Vec<f32> = rows.iter().map(|row| top(window, row)).collect();
    tops.is_sorted()
}

#[gpui::test]
fn clicking_a_number_heading_sorts_down_then_up_then_back(app: &mut TestAppContext) {
    let (_, window) = open(app);
    let player = "Address of 203.0.113.10: 203.0.113.10";
    let late = "Address of 203.0.113.21: 203.0.113.21";
    let early = "Address of 203.0.113.20: 203.0.113.20";
    let unanswered = "Address of 203.0.113.30: 203.0.113.30";
    click(window, "heading Sent");
    assert!(is_drawn(window, "heading Sent \u{2193}"));
    assert!(
        is_drawn(window, "Sorted Sent \u{2193}"),
        "a chevron marks the sorted column"
    );
    assert!(in_order(window, [unanswered, player, late, early]));
    click(window, "heading Sent \u{2193}");
    assert!(is_drawn(window, "heading Sent \u{2191}"));
    assert!(in_order(window, [late, early, player, unanswered]));
    click(window, "heading Sent \u{2191}");
    assert!(is_drawn(window, "heading Sent"));
    assert!(!is_drawn(window, "Sorted Sent \u{2191}"));
    assert!(in_order(window, [player, late, early, unanswered]));
}

#[gpui::test]
fn clicking_a_text_heading_sorts_up_first(app: &mut TestAppContext) {
    let (_, window) = open(app);
    click(window, "heading Address");
    assert!(is_drawn(window, "heading Address \u{2191}"));
    assert!(in_order(
        window,
        [
            "Address of 203.0.113.10: 203.0.113.10",
            "Address of 203.0.113.20: 203.0.113.20",
            "Address of 203.0.113.21: 203.0.113.21",
            "Address of 203.0.113.30: 203.0.113.30",
        ]
    ));
}

fn left(window: &mut VisualTestContext, text: &'static str) -> f32 {
    f32::from(
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .left(),
    )
}

fn scroll_sideways(window: &mut VisualTestContext, by: f32) {
    let middle = window
        .debug_bounds("Address of 203.0.113.10: 203.0.113.10")
        .expect("a row is drawn")
        .center();
    window.simulate_event(ScrollEvent {
        position: middle,
        delta: ScrollDelta::Pixels(point(px(-by), px(0.0))),
        ..ScrollEvent::default()
    });
    window.run_until_parked();
}

fn drag_divider(window: &mut VisualTestContext, to_x: f32) {
    let start = window
        .debug_bounds("divider")
        .expect("the divider is drawn")
        .center();
    window.simulate_mouse_down(start, MouseButton::Left, Modifiers::none());
    let end = point(px(to_x), start.y);
    window.simulate_mouse_move(end, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_up(end, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(end, None, Modifiers::none());
    window.run_until_parked();
}

fn moved_by_scrolling(window: &mut VisualTestContext, headings: [&'static str; 4]) -> [bool; 4] {
    let before = headings.map(|heading| left(window, heading));
    scroll_sideways(window, 100.0);
    let after = headings.map(|heading| left(window, heading));
    [0, 1, 2, 3].map(|place| before.get(place) != after.get(place))
}

#[gpui::test]
fn the_address_stays_pinned_while_the_other_columns_scroll(app: &mut TestAppContext) {
    let (_, window) = open(app);
    assert_eq!(
        moved_by_scrolling(window, HEADINGS),
        [false, true, true, true]
    );
}

#[gpui::test]
fn the_divider_pins_at_most_three_columns(app: &mut TestAppContext) {
    let (_, window) = open(app);
    drag_divider(window, 1_400.0);
    assert_eq!(
        moved_by_scrolling(window, HEADINGS),
        [false, false, false, true]
    );
}

#[gpui::test]
fn dragging_the_divider_to_the_start_pins_nothing(app: &mut TestAppContext) {
    let (_, window) = open(app);
    drag_divider(window, 0.0);
    assert_eq!(
        moved_by_scrolling(window, HEADINGS),
        [true, true, true, true]
    );
}

#[gpui::test]
fn the_details_beside_the_table_hide_seen_before_and_last_packet_when_they_crowd_it(
    app: &mut TestAppContext,
) {
    let (_, window) = open(app);
    assert!(is_drawn(window, "heading Seen before"));
    assert!(is_drawn(window, "heading Last packet"));
    click(window, "Network of 203.0.113.21: Unknown");
    assert!(!is_drawn(window, "heading Seen before"));
    assert!(!is_drawn(window, "heading Last packet"));
    assert!(is_drawn(window, "heading Address"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(is_drawn(window, "heading Seen before"));
}

fn drag_by(window: &mut VisualTestContext, handle: &'static str, by: f32) {
    let start = window
        .debug_bounds(handle)
        .unwrap_or_else(|| panic!("{handle} is drawn"))
        .center();
    let end = point(px(f32::from(start.x) + by), start.y);
    window.simulate_mouse_down(start, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(end, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_up(end, MouseButton::Left, Modifiers::none());
    window.run_until_parked();
}

fn wide(window: &mut VisualTestContext, text: &'static str) -> f32 {
    f32::from(
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .size
            .width,
    )
}

#[gpui::test]
fn dragging_a_heading_edge_resizes_its_column_between_48_and_600_pixels_and_keeps_the_width(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[IpAddr::V4(PLAYER)])),
        1,
    );
    assert!((wide(window, "heading Label") - 156.0).abs() < 0.5);
    drag_by(window, "edge Label", 100.0);
    assert!((wide(window, "heading Label") - 256.0).abs() < 0.5);
    assert!(is_drawn(window, "heading Label"), "a resize doesn't sort");
    refresh(&shell, window);
    let saved = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices()
    });
    assert!(
        (Choices::read(&saved)
            .widths
            .of(Column::Label, 1_200.0, Choices::read(&saved).text)
            - 256.0)
            .abs()
            < 0.5
    );
    drag_by(window, "edge Label", -250.0);
    assert!((wide(window, "heading Label") - 48.0).abs() < 0.5);
    drag_by(window, "edge Label", 700.0);
    assert!((wide(window, "heading Label") - 600.0).abs() < 0.5);
}

#[gpui::test]
fn dragging_the_scroll_thumb_moves_the_columns_with_the_pointer(app: &mut TestAppContext) {
    let (_, window) = open(app);
    let before = left(window, "heading Network");
    drag_by(window, "across", 4.0);
    let moved = before - left(window, "heading Network");
    assert!(moved > 0.0, "the columns scroll");
    assert!(
        moved < 40.0,
        "the columns scroll only as far as the pointer moved"
    );
}

#[gpui::test]
fn wider_scrollbars_doubles_the_thumb_and_its_track(app: &mut TestAppContext) {
    let (_, window) = open(app);
    let thickness = |shown: &mut VisualTestContext| {
        f32::from(
            shown
                .debug_bounds("across")
                .expect("the thumb is drawn")
                .size
                .height,
        )
    };
    assert!((thickness(window) - 5.0).abs() < 0.5);
    click(window, "Settings");
    click(window, "Interface");
    click(window, "Wider scrollbars Off");
    assert!(is_drawn(window, "Wider scrollbars On"));
    click(window, "Back");
    assert!((thickness(window) - 10.0).abs() < 0.5);
}

#[gpui::test]
fn dragging_a_heading_onto_another_moves_its_column_there_and_keeps_the_order(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[IpAddr::V4(PLAYER)])),
        1,
    );
    assert!(left(window, "heading Label") < left(window, "heading Network"));
    let start = window
        .debug_bounds("heading Network")
        .expect("Network is drawn")
        .center();
    let end = window
        .debug_bounds("heading Label")
        .expect("Label is drawn")
        .center();
    window.simulate_mouse_down(start, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(end, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(end, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_up(end, MouseButton::Left, Modifiers::none());
    window.run_until_parked();
    assert!(left(window, "heading Network") < left(window, "heading Label"));
    assert!(left(window, "heading Label") < left(window, "heading Country"));
    assert!(is_drawn(window, "heading Network"), "a move doesn't sort");
    refresh(&shell, window);
    let saved = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices()
    });
    assert_eq!(
        Choices::read(&saved).order.columns().get(..5),
        Some(
            &[
                Column::Address,
                Column::Traffic,
                Column::Network,
                Column::Label,
                Column::Country
            ][..]
        )
    );
}

fn press(window: &mut VisualTestContext, keys: &str) {
    window.simulate_keystrokes(keys);
    window.run_until_parked();
}

fn is_row_drawn(window: &mut VisualTestContext, address: IpAddr) -> bool {
    let selector: &'static str = format!("Address of {address}: {address}").leak();
    window.debug_bounds(selector).is_some()
}

#[gpui::test]
fn the_end_home_and_page_keys_move_through_the_table_and_keep_the_row_in_view(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let peers: Vec<IpAddr> = (1..=80)
        .map(|third| IpAddr::V4(Ipv4Addr::new(8, 8, third, 8)))
        .collect();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&peers)), 80);
    let selected = |drawn: &mut VisualTestContext| {
        shell
            .read_with(drawn, |view, _| view.selected())
            .expect("a row is selected")
    };
    press(window, TO_THE_LAST_ROW);
    let last = selected(window);
    assert!(is_row_drawn(window, last), "{last} scrolled into view");
    press(window, "home");
    let first = selected(window);
    assert_ne!(first, last);
    assert!(is_row_drawn(window, first), "{first} scrolled into view");
    assert!(!is_row_drawn(window, last), "{last} scrolled away");
    press(window, "down");
    let second = selected(window);
    press(window, "home");
    press(window, "pagedown");
    let paged = selected(window);
    assert!(
        ![first, second, last].contains(&paged),
        "{paged} is a page down"
    );
    assert!(is_row_drawn(window, paged), "{paged} scrolled into view");
    press(window, "pageup");
    assert_eq!(selected(window), first);
}

#[test]
fn addresses_and_numbers_read_in_figures_and_side_facts_read_muted() {
    let figures: Vec<Column> = Column::VARIANTS
        .iter()
        .copied()
        .filter(|column| column.is_figures())
        .collect();
    assert_eq!(
        figures,
        [
            Column::Address,
            Column::ReceivedRate,
            Column::SentRate,
            Column::Received,
            Column::Sent,
            Column::Stayed,
            Column::LastPacket,
            Column::SeenBefore,
        ]
    );
    let muted: Vec<Column> = Column::VARIANTS
        .iter()
        .copied()
        .filter(|column| column.is_muted())
        .collect();
    assert_eq!(
        muted,
        [
            Column::City,
            Column::Network,
            Column::Type,
            Column::LastPacket,
            Column::SeenBefore,
            Column::Note,
        ]
    );
}

#[gpui::test]
fn the_table_heading_counts_its_rows_and_the_rows_a_search_keeps(app: &mut TestAppContext) {
    let (_, window) = open(app);
    assert!(is_drawn(window, "Count 4"), "Everyone counts 4");
    assert!(
        is_drawn(window, "Mark Search"),
        "the search shows a magnifier"
    );
    search(window, "203.0.113.10");
    assert!(is_drawn(window, "Count 1 of 4"), "the search keeps 1 of 4");
}

fn hover(window: &mut VisualTestContext, text: &'static str, wait: Duration) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_mouse_move(middle, None, Modifiers::none());
    window.executor().advance_clock(wait);
    window.run_until_parked();
}

#[gpui::test]
fn hovering_a_row_for_the_delay_shows_its_card_without_raising_the_window(
    app: &mut TestAppContext,
) {
    let (_, window) = open(app);
    window.deactivate_window();
    hover(window, UNANSWERED_ROW, Duration::from_millis(100));
    assert!(!is_drawn(window, NO_DIRECT_LINK_CARD));
    window.executor().advance_clock(Duration::from_secs(1));
    window.run_until_parked();
    assert!(is_drawn(window, "Card 203.0.113.30: 203.0.113.30"));
    assert!(is_drawn(window, NO_DIRECT_LINK_CARD));
    assert!(!window.update(|shown, _| shown.is_window_active()));
}

#[gpui::test]
fn the_card_reads_each_status_as_the_prototype_does(app: &mut TestAppContext) {
    let (_, window) = open(app);
    for (row, card) in [
        (
            "Address of 203.0.113.21: 203.0.113.21",
            "Card 203.0.113.21: Left 1 min ago",
        ),
        (
            "Address of 203.0.113.10: 203.0.113.10",
            "Card 203.0.113.10: Joined, last packet 1 min ago",
        ),
    ] {
        hover(window, row, Duration::from_secs(1));
        assert!(is_drawn(window, card), "{card}");
        window.simulate_mouse_move(point(px(700.0), px(880.0)), None, Modifiers::none());
        window.executor().advance_clock(Duration::from_secs(1));
        window.run_until_parked();
    }
}

#[gpui::test]
fn moving_to_the_next_row_waits_the_delay_again(app: &mut TestAppContext) {
    let (_, window) = open(app);
    hover(window, UNANSWERED_ROW, Duration::from_secs(1));
    assert!(is_drawn(window, NO_DIRECT_LINK_CARD));
    hover(
        window,
        "Address of 203.0.113.10: 203.0.113.10",
        Duration::from_millis(100),
    );
    assert!(!is_drawn(window, "Card 203.0.113.10: 203.0.113.10"));
    window.executor().advance_clock(Duration::from_secs(1));
    window.run_until_parked();
    assert!(is_drawn(window, "Card 203.0.113.10: 203.0.113.10"));
    assert!(!is_drawn(window, NO_DIRECT_LINK_CARD));
}

#[gpui::test]
fn clicking_the_card_opens_the_details(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    hover(window, UNANSWERED_ROW, Duration::from_secs(1));
    click(window, NO_DIRECT_LINK_CARD);
    assert_eq!(
        shell.read_with(window, |view, _| view.selected()),
        Some(IpAddr::V4(UNANSWERED))
    );
    assert!(is_drawn(window, "Close details"));
    assert!(!is_drawn(window, NO_DIRECT_LINK_CARD));
}

#[gpui::test]
fn the_card_names_the_label_and_covers_the_address_while_hide_addresses_is_on(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_keeping(app, &scratch);
    save(&shell, window, vec![label(IpAddr::V4(UNANSWERED), "Ana")]);
    click(window, "Settings");
    click(window, "Hide addresses Off");
    click(window, "Back");
    hover(
        window,
        "Address of 203.0.113.30: \u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}",
        Duration::from_secs(1),
    );
    assert!(is_drawn(
        window,
        "Card 203.0.113.30: \u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}"
    ));
    assert!(is_drawn(window, "Card 203.0.113.30: Ana"));
    assert!(!is_drawn(window, "Card 203.0.113.30: 203.0.113.30"));
}

#[gpui::test]
fn a_cut_off_label_shows_in_full_in_a_tooltip(app: &mut TestAppContext) {
    const LONG: &str = "The player who always joins the heist lobby late";
    let scratch = Scratch::new();
    let (shell, window) = open_keeping(app, &scratch);
    save(
        &shell,
        window,
        vec![
            label(IpAddr::V4(UNANSWERED), LONG),
            label(IpAddr::V4(PLAYER), "Ana"),
        ],
    );
    hover(window, "Label of 203.0.113.10: Ana", Duration::from_secs(1));
    assert!(!is_drawn(window, "Tooltip Ana"));
    hover(
        window,
        "Label of 203.0.113.30: The player who always joins the heist lobby late",
        Duration::from_secs(1),
    );
    assert!(is_drawn(
        window,
        "Tooltip The player who always joins the heist lobby late"
    ));
}

#[gpui::test]
fn a_cut_off_address_shows_in_full_in_a_tooltip_until_hide_addresses_covers_it(
    app: &mut TestAppContext,
) {
    const LONG: &str =
        "Address of 2001:db8:1234:5678:9abc:def0:1234:5678: 2001:db8:1234:5678:9abc:def0:1234:5678";
    const FULL: &str = "Tooltip 2001:db8:1234:5678:9abc:def0:1234:5678";
    let peer = IpAddr::V6(
        "2001:db8:1234:5678:9abc:def0:1234:5678"
            .parse()
            .expect("an IPv6 address"),
    );
    let (_, window) = capturing(app, engine(hearing(&[peer])), 1);
    hover(window, LONG, Duration::from_secs(1));
    assert!(is_drawn(window, FULL));
    window.simulate_mouse_move(point(px(700.0), px(880.0)), None, Modifiers::none());
    window.executor().advance_clock(Duration::from_secs(1));
    window.run_until_parked();
    click(window, "Settings");
    click(window, "Hide addresses Off");
    click(window, "Back");
    hover(
        window,
        "Address of 2001:db8:1234:5678:9abc:def0:1234:5678: \u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}",
        Duration::from_secs(1),
    );
    assert!(!is_drawn(window, FULL));
    assert!(is_drawn(
        window,
        "Card 2001:db8:1234:5678:9abc:def0:1234:5678: \u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}"
    ));
}

#[gpui::test]
fn a_shown_card_follows_a_change_to_dark(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    hover(window, UNANSWERED_ROW, Duration::from_millis(100));
    window.executor().advance_clock(Duration::from_secs(1));
    window.run_until_parked();
    let [light, dark] = [Appearance::Light, Appearance::Dark]
        .map(|appearance| Tokens::of(appearance, Accent::default()).background);
    assert!(is_painted(window, "Card 203.0.113.30", light));
    shell.update(window, |view, view_context| {
        view.follow(Appearance::Dark, view_context);
    });
    window.run_until_parked();
    assert!(is_drawn(window, NO_DIRECT_LINK_CARD), "the card stays");
    assert!(is_painted(window, "Card 203.0.113.30", dark));
}

#[gpui::test]
fn right_clicking_a_row_puts_the_menu_in_place_of_its_card(app: &mut TestAppContext) {
    let (_, window) = open(app);
    hover(window, UNANSWERED_ROW, Duration::from_secs(1));
    assert!(is_drawn(window, NO_DIRECT_LINK_CARD));
    right_click(window, UNANSWERED_ROW);
    assert!(is_drawn(window, "Menu Copy address"));
    assert!(!is_drawn(window, NO_DIRECT_LINK_CARD));
    window.executor().advance_clock(Duration::from_secs(1));
    window.run_until_parked();
    assert!(!is_drawn(window, NO_DIRECT_LINK_CARD));
}

#[gpui::test]
fn a_selected_row_holds_the_order_until_the_selection_ends(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_keeping(app, &scratch);
    let player = "Address of 203.0.113.10: 203.0.113.10";
    let unanswered = "Address of 203.0.113.30: 203.0.113.30";
    save(&shell, window, vec![label(IpAddr::V4(UNANSWERED), "Zed")]);
    click(window, "heading Label");
    click(window, "Network of 203.0.113.30: Unknown");
    assert!(top(window, unanswered) < top(window, player));
    save(&shell, window, vec![label(IpAddr::V4(PLAYER), "Ana")]);
    assert!(
        top(window, unanswered) < top(window, player),
        "the rows stay where they were while one is selected"
    );
    shell.update_in(window, |view, view_window, view_context| {
        view.close_details(view_window, view_context);
    });
    window.run_until_parked();
    assert!(
        top(window, player) < top(window, unanswered),
        "the table sorts again once nothing is selected"
    );
}
