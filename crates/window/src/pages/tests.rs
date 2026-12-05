use crate::engine::Engine;
use crate::keymap::Keys;
use crate::palette::System;
use crate::shell::Shell;
use crate::tests::{
    activate, capturing, click, engine_keeping, is_drawn, is_ringed, label, open_on, refresh,
    ring_of, save, search, tab_to,
};
use crate::tokens::Appearance;
use gpui::{Entity, TestAppContext, VisualTestContext};
use sniffer_engine::capture::Observation;
use sniffer_engine::capturing::CaptureState;
use sniffer_engine::datagram::{Datagram, Direction};
use sniffer_engine::devices::{DeviceChoice, NeighbourRow, NeighbourState};
use sniffer_engine::testing::{
    CONSOLE, ManualClock, Opening, Scratch, ScriptedNeighbours, TestCapture, TestEngine, hotspot,
    wi_fi,
};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const QUAD: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const NOVEMBER_NINTH_AT_NOON: Duration = Duration::from_secs(1_794_225_600);
const TWO_DAYS: Duration = Duration::from_secs(2 * 24 * 60 * 60);
const CONSOLE_HARDWARE: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];

fn hearing_on_two_days(addresses: &[IpAddr], start: SystemTime) -> TestCapture {
    let heard = |after: Duration| -> Vec<Observation> {
        addresses
            .iter()
            .flat_map(|&address| {
                [Direction::Sent, Direction::Received].map(|direction| {
                    Observation::Datagram(Datagram {
                        direction,
                        time: start.checked_add(after).expect("the time fits"),
                        ..Datagram::sample(address)
                    })
                })
            })
            .collect()
    };
    TestCapture::with(
        vec![wi_fi()],
        Opening::Replays {
            first: heard(Duration::ZERO),
            later: heard(TWO_DAYS),
        },
    )
}

fn met_twice<'app>(
    app: &'app mut TestAppContext,
    scratch: &Scratch,
) -> (Entity<Shell>, &'app mut VisualTestContext) {
    let clock = ManualClock::starting_at(
        SystemTime::UNIX_EPOCH
            .checked_add(NOVEMBER_NINTH_AT_NOON)
            .expect("the time fits"),
    );
    let engine = Engine::running(
        TestEngine::default()
            .on(&clock)
            .keeping(scratch)
            .capturing(hearing_on_two_days(&[GOOGLE, QUAD], clock.start()))
            .build()
            .expect("the engine starts"),
    );
    let (shell, window) = capturing(app, engine, 2);
    click(window, "History");
    assert!(is_drawn(
        window,
        "A peer appears here once you meet them in a second sniff."
    ));
    click(window, "Everyone");
    click(window, "Stop");
    let has_stopped = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| capture.state == CaptureState::Stopped)
    });
    assert!(has_stopped, "the capture stopped");
    clock.advance(TWO_DAYS);
    refresh(&shell, window);
    click(window, "Start");
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| capture.peer_count == 2)
    });
    assert!(has_heard, "the second capture heard both peers");
    save(&shell, window, vec![label(QUAD, "Resolver")]);
    (shell, window)
}

#[gpui::test]
fn history_lists_the_peers_met_in_two_sniffs_or_says_no_one_is_yet(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = met_twice(app, &scratch);
    click(window, "History");
    assert!(is_drawn(
        window,
        "History 8.8.8.8: Google LLC (AS15169), 2 sniffs"
    ));
    assert!(is_drawn(window, "History 9.9.9.9: Resolver, 2 sniffs"));
    assert!(!is_drawn(
        window,
        "A peer appears here once you meet them in a second sniff."
    ));
}

#[gpui::test]
fn history_searches_its_peers_and_opens_one_after_the_capture_moved_on(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = met_twice(app, &scratch);
    shell.update(window, |view, _| {
        view.engine_mut().stop();
        *view.engine_mut() = engine_keeping(&scratch, TestCapture::opened());
    });
    refresh(&shell, window);
    click(window, "History");
    window.simulate_keystrokes(Keys::Find.binding(System::CURRENT));
    window.simulate_input("resolver");
    window.run_until_parked();
    assert!(is_drawn(window, "History 9.9.9.9: Resolver, 2 sniffs"));
    assert!(!is_drawn(
        window,
        "History 8.8.8.8: Google LLC (AS15169), 2 sniffs"
    ));
    search(window, "nobody");
    assert!(is_drawn(window, "No one matches \u{201C}nobody\u{201D}."));
    assert!(!is_drawn(
        window,
        "A peer appears here once you meet them in a second sniff."
    ));
    search(window, "");
    click(window, "History 8.8.8.8: Google LLC (AS15169), 2 sniffs");
    assert!(is_drawn(window, "Header 8.8.8.8"));
    assert!(is_drawn(window, "Details Network: Google LLC (AS15169)"));
    assert!(is_drawn(window, "Details Country: United States"));
}

#[gpui::test]
fn a_peer_opened_from_history_shows_its_sniffs_over_time(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = met_twice(app, &scratch);
    click(window, "History");
    click(window, "History 9.9.9.9: Resolver, 2 sniffs");
    assert!(is_drawn(window, "Header 9.9.9.9"));
    for fact in [
        "Section History",
        "Details Sniffs: 2 sniffs",
        "Details Past day: 1 sniff",
        "Details Past week: 2 sniffs",
        "Details Past month: 2 sniffs",
        "Details Past year: 2 sniffs",
        "Details First seen: 2026-11-09 12:00",
        "Details Last seen: 2026-11-11 12:00",
    ] {
        assert!(is_drawn(window, fact), "{fact} is drawn");
    }
}

#[gpui::test]
fn devices_lists_each_device_and_watching_one_counts_only_it(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let engine = Engine::running(
        TestEngine::default()
            .keeping(&scratch)
            .capturing(TestCapture::with(vec![hotspot()], Opening::Holds))
            .naming(ScriptedNeighbours::showing(vec![NeighbourRow {
                hardware: CONSOLE_HARDWARE,
                addresses: vec![CONSOLE.into()],
                state: NeighbourState::Usable,
            }]))
            .build()
            .expect("the engine starts"),
    );
    let (shell, window) = open_on(app, engine);
    click(window, "Devices");
    assert!(is_drawn(window, "Watching All devices"));
    click(window, "Watch 00:00:5E:00:53:01");
    refresh(&shell, window);
    assert!(is_drawn(window, "Watching 00:00:5E:00:53:01"));
    assert!(is_drawn(window, "Watch All devices"));
    let device = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .device_choice()
    });
    assert_eq!(device, DeviceChoice::Device(CONSOLE_HARDWARE));
}

#[gpui::test]
fn devices_covers_each_device_address_while_hide_my_own_addresses_too_is_on(
    app: &mut TestAppContext,
) {
    const COVERED: &str = "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}";
    let scratch = Scratch::new();
    let engine = Engine::running(
        TestEngine::default()
            .keeping(&scratch)
            .capturing(TestCapture::with(vec![hotspot()], Opening::Holds))
            .naming(ScriptedNeighbours::showing(vec![NeighbourRow {
                hardware: CONSOLE_HARDWARE,
                addresses: vec![CONSOLE.into()],
                state: NeighbourState::Usable,
            }]))
            .build()
            .expect("the engine starts"),
    );
    let (_, window) = open_on(app, engine);
    click(window, "Settings");
    click(window, "Hide addresses Off");
    click(window, "Back");
    click(window, "Devices");
    assert!(is_drawn(window, "192.168.137.23"));
    click(window, "Settings");
    click(window, "Hide my own addresses too Off");
    click(window, "Back");
    click(window, "Devices");
    assert!(is_drawn(window, COVERED));
    assert!(!is_drawn(window, "192.168.137.23"));
}

#[gpui::test]
fn devices_keeps_all_devices_above_its_empty_state(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Devices");
    assert!(is_drawn(window, "Watching All devices"));
    assert!(is_drawn(window, "Action Start capture"));
}

#[gpui::test]
fn history_with_no_one_met_twice_says_so_where_every_empty_view_does(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "All saved");
    let unsaved = window
        .debug_bounds(
            "No one is saved until you give them a label or a note, or add them to a list.",
        )
        .expect("All saved has no one");
    click(window, "History");
    let none = window
        .debug_bounds("A peer appears here once you meet them in a second sniff.")
        .expect("History says no one is met twice");
    assert_eq!(none.center().y, unsaved.center().y);
}

#[gpui::test]
fn the_keyboard_alone_opens_devices_and_watches_a_device(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let engine = Engine::running(
        TestEngine::default()
            .keeping(&scratch)
            .capturing(TestCapture::with(vec![hotspot()], Opening::Holds))
            .naming(ScriptedNeighbours::showing(vec![NeighbourRow {
                hardware: CONSOLE_HARDWARE,
                addresses: vec![CONSOLE.into()],
                state: NeighbourState::Usable,
            }]))
            .build()
            .expect("the engine starts"),
    );
    let (shell, window) = open_on(app, engine);
    let ring = ring_of(Appearance::Light);
    tab_to(window, "Devices", ring);
    activate(window, "enter");
    assert!(is_drawn(window, "Watching All devices"));
    tab_to(window, "Watching All devices", ring);
    window.simulate_keystrokes("down down");
    window.run_until_parked();
    assert!(is_ringed(window, "Watch 00:00:5E:00:53:01", ring));
    window.simulate_keystrokes("up");
    window.run_until_parked();
    assert!(is_ringed(window, "Watching All devices", ring));
    window.simulate_keystrokes("down");
    window.run_until_parked();
    activate(window, "space");
    refresh(&shell, window);
    assert!(is_drawn(window, "Watching 00:00:5E:00:53:01"));
    assert!(is_drawn(window, "Watch All devices"));
    let device = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .device_choice()
    });
    assert_eq!(device, DeviceChoice::Device(CONSOLE_HARDWARE));
}
