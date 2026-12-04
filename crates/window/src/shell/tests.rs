use super::Shell;
use crate::engine::{Engine, Unstarted};
use crate::keymap::Keys;
use crate::palette::System;
use crate::sidebar::Place;
use crate::tests::past_first_run;
use crate::tests::{capturing, engine as engine_on, engine_keeping, hearing, listed, save, search};
use crate::tokens::Appearance;
use crate::wording;
use gpui::{
    Entity, Modifiers, ScrollDelta, ScrollEvent, TestAppContext, VisualTestContext, point, px, size,
};
use gpui_component::{Root, Theme, ThemeMode};
use sniffer_engine::capture::{Observation, STATISTICS_INTERVAL, Statistics};
use sniffer_engine::capturing::CaptureState;
use sniffer_engine::datagram::Datagram;
use sniffer_engine::storage::{Edit, ListName};
use sniffer_engine::testing::{self, FRIEND, Opening, Scratch, TestCapture, wi_fi};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

const FORWARD_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Navigate forward \u{2325}\u{2318}]"
} else {
    "Keys Navigate forward Alt+Right"
};

const PALETTE_FIELD: &str = "Field Search commands, settings, pages, lists and peers";

fn open(app: &mut TestAppContext) -> (Entity<Shell>, &mut VisualTestContext) {
    open_on(app, engine_on(TestCapture::opened()))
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
    window.run_until_parked();
    (shell, window)
}

fn mode(window: &mut VisualTestContext) -> ThemeMode {
    window.update(|_, app| Theme::global(app).mode)
}

#[gpui::test]
fn the_theme_follows_the_system_from_light_to_dark_and_back(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    assert_eq!(mode(window), ThemeMode::Light);
    shell.update(window, |view, view_context| {
        view.follow(Appearance::Dark, view_context);
    });
    assert_eq!(mode(window), ThemeMode::Dark);
    shell.update(window, |view, view_context| {
        view.follow(Appearance::Light, view_context);
    });
    assert_eq!(mode(window), ThemeMode::Light);
}

#[gpui::test]
fn the_window_writes_in_inter_and_jetbrains_mono(app: &mut TestAppContext) {
    let (_, window) = open(app);
    let families = window.update(|_, opened| {
        let theme = Theme::global(opened);
        (
            theme.font_family.to_string(),
            theme.mono_font_family.to_string(),
        )
    });
    assert_eq!(families, ("Inter".to_owned(), "JetBrains Mono".to_owned()));
}

#[gpui::test]
fn the_sidebar_shows_session_saved_with_each_list_browse_and_settings_last(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &shell,
        window,
        vec![
            listed(FRIEND.into(), "Friends"),
            listed(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)), "Avoid"),
        ],
    );
    let entries = [
        "Session",
        "Everyone",
        "Joined",
        "Left",
        "No direct link",
        "Services and relays",
        "Hidden",
        "Saved",
        "All saved",
        "Friends",
        "Avoid",
        "Browse",
        "History",
        "Devices",
        "Settings",
    ];
    let tops: Vec<_> = entries
        .iter()
        .map(|entry| {
            window
                .debug_bounds(entry)
                .unwrap_or_else(|| panic!("{entry} is drawn"))
                .top()
        })
        .collect();
    assert!(tops.is_sorted(), "the entries go down in order: {tops:?}");
}

#[gpui::test]
fn clicking_an_entry_chooses_it(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    assert_eq!(
        shell.read_with(window, |view, _| view.place.clone()),
        Place::Everyone
    );
    for (entry, place) in [
        ("No direct link", Place::NoDirectLink),
        ("All saved", Place::AllSaved),
        ("Settings", Place::Settings),
    ] {
        let middle = window
            .debug_bounds(entry)
            .expect("the entry is drawn")
            .center();
        window.simulate_click(middle, Modifiers::none());
        assert_eq!(shell.read_with(window, |view, _| view.place.clone()), place);
    }
}

fn is_drawn(window: &mut VisualTestContext, text: &'static str) -> bool {
    window.debug_bounds(text).is_some()
}

fn choose(window: &mut VisualTestContext, entry: &'static str) {
    let middle = window
        .debug_bounds(entry)
        .expect("the entry is drawn")
        .center();
    window.simulate_click(middle, Modifiers::none());
    window.run_until_parked();
}

#[gpui::test]
fn the_window_opens_on_everyone_without_a_capture(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    settle(&shell, window);
    assert!(is_drawn(window, "No capture is running."));
    assert!(is_drawn(window, "Action Start capture"));
}

#[gpui::test]
fn each_view_shows_its_own_empty_state(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    choose(window, "All saved");
    assert!(is_drawn(
        window,
        "No one is saved until you give them a label or a note, or add them to a list."
    ));
    assert!(!is_drawn(window, "No capture is running."));
    save(&shell, window, vec![listed(FRIEND.into(), "Friends")]);
    choose(window, "Friends");
    save(
        &shell,
        window,
        vec![Edit::RemoveFromList {
            list: ListName::parse("Friends").expect("a list name"),
            peers: BTreeSet::from([FRIEND.into()]),
        }],
    );
    assert!(is_drawn(
        window,
        "Friends is empty until you drag someone onto it, or right-click them and select Add to list."
    ));
    choose(window, "Left");
    assert!(is_drawn(window, "No capture is running."));
    assert!(!is_drawn(
        window,
        "Friends is empty until you drag someone onto it, or right-click them and select Add to list."
    ));
    choose(window, "History");
    assert!(!is_drawn(window, "No capture is running."));
}

fn settle(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    shell.update(window, |view, view_context| {
        view.engine.settle();
        view_context.notify();
    });
    window.run_until_parked();
}

fn click(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_click(middle, Modifiers::none());
    window.run_until_parked();
}

#[gpui::test]
fn the_title_bar_starts_pauses_resumes_and_stops_the_capture(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    settle(&shell, window);
    assert!(is_drawn(window, "Stopped"));
    assert!(!is_drawn(window, "Pause"));
    click(window, "Start");
    assert!(is_drawn(window, "Pause"));
    assert!(!is_drawn(window, "Stopped"));
    assert!(!is_drawn(window, "Start"));
    click(window, "Pause");
    assert!(is_drawn(window, "Paused on Intel(R) Wi-Fi 6 AX201 160MHz"));
    assert!(is_drawn(window, "Stop"));
    click(window, "Resume");
    assert!(is_drawn(window, "Pause"));
    assert!(!is_drawn(window, "Paused on Intel(R) Wi-Fi 6 AX201 160MHz"));
    click(window, "Stop");
    let has_stopped = shell.update(window, |view, _| {
        view.engine
            .wait_for(|capture| capture.state == CaptureState::Stopped)
    });
    assert!(has_stopped, "the capture stopped");
    window.executor().advance_clock(STATISTICS_INTERVAL);
    window.run_until_parked();
    assert!(is_drawn(window, "Stopped"));
    assert!(is_drawn(window, "Start"));
    assert!(!is_drawn(window, "Resume"));
}

#[gpui::test]
fn the_title_bar_times_the_capture_and_marks_only_a_pause(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    settle(&shell, window);
    assert!(!is_drawn(window, "Capture time 0:00"));
    click(window, "Start");
    assert!(is_drawn(window, "Capture time 0:00"));
    assert!(!is_drawn(window, "Mark Paused"));
    click(window, "Pause");
    assert!(is_drawn(window, "Mark Paused"));
    assert!(is_drawn(window, "Paused on Intel(R) Wi-Fi 6 AX201 160MHz"));
    assert!(is_drawn(window, "Capture time 0:00"));
    click(window, "Stop");
    let has_stopped = shell.update(window, |view, _| {
        view.engine
            .wait_for(|capture| capture.state == CaptureState::Stopped)
    });
    assert!(has_stopped, "the capture stopped");
    window.executor().advance_clock(STATISTICS_INTERVAL);
    window.run_until_parked();
    assert!(is_drawn(window, "Stopped"));
    assert!(!is_drawn(window, "Mark Paused"));
    assert!(!is_drawn(window, "Capture time 0:00"));
}

#[gpui::test]
fn the_title_bar_names_dropped_and_left_behind_packets_when_there_are_any(
    app: &mut TestAppContext,
) {
    let statistics = Observation::Statistics(Statistics {
        received: 530,
        dropped: 12,
    });
    let capture = TestCapture::with(vec![wi_fi()], Opening::Delivers(vec![statistics]));
    let (shell, window) = open_on(app, engine_on(capture));
    settle(&shell, window);
    click(window, "Start");
    settle(&shell, window);
    assert!(is_drawn(window, "12 packets dropped"));
    shell.read_with(window, |view, _| {
        let snapshot = &view.engine.view().expect("the engine runs").capture;
        assert_eq!(
            wording::capture(snapshot, 1).as_deref(),
            Some("12 packets dropped, 1 packet left behind")
        );
        assert_eq!(view.engine.left_behind(), 0);
    });
}

#[gpui::test]
fn the_title_bar_follows_the_engine_on_its_own(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    settle(&shell, window);
    shell.read_with(window, |view, _| {
        let sniffer = view.engine.sniffer().expect("the engine runs");
        assert!(
            testing::has_started(sniffer),
            "the engine started a capture"
        );
    });
    assert!(is_drawn(window, "Stopped"));
    window.executor().advance_clock(STATISTICS_INTERVAL);
    window.run_until_parked();
    assert!(is_drawn(window, "Pause"));
    assert!(!is_drawn(window, "Stopped"));
}

#[gpui::test]
fn the_title_bar_says_nothing_about_a_capture_that_runs_normally(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    settle(&shell, window);
    click(window, "Start");
    assert!(is_drawn(window, "Pause"));
    assert!(is_drawn(
        window,
        "Source All devices, Intel(R) Wi-Fi 6 AX201 160MHz"
    ));
    assert!(!is_drawn(
        window,
        "Capturing on Intel(R) Wi-Fi 6 AX201 160MHz"
    ));
    shell.read_with(window, |view, _| {
        let snapshot = &view.engine.view().expect("the engine runs").capture;
        assert_eq!(wording::capture(snapshot, 0), None);
    });
}

#[gpui::test]
fn quitting_stops_the_engine(app: &mut TestAppContext) {
    let capture = TestCapture::opened();
    let (shell, window) = open_on(app, engine_on(capture.clone()));
    settle(&shell, window);
    click(window, "Start");
    let packet = || Observation::Datagram(Datagram::sample(FRIEND.into()));
    assert!(
        capture.has_delivered_to_latest(packet()),
        "the capture takes packets"
    );
    app.quit();
    assert!(
        !capture.has_delivered_to_latest(packet()),
        "the capture still takes packets"
    );
}

#[gpui::test]
fn a_window_without_an_engine_says_why(app: &mut TestAppContext) {
    let (_, window) = open_on(app, Engine::Unstarted(Unstarted::OnlyOnWindows));
    assert!(is_drawn(window, "Action Quit Sniffer"));
    assert!(is_drawn(
        window,
        "Sniffer captures on Windows 11 only. To see a recording, open the window with --replay FILE."
    ));
    assert!(!is_drawn(window, "Start"));
}

#[gpui::test]
fn a_title_bar_button_names_its_shortcut_in_its_tooltip(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    settle(&shell, window);
    let (start, sidebar) = if cfg!(target_os = "macos") {
        ("Tooltip Start \u{2318}E", "Tooltip Hide sidebar \u{2318}/")
    } else {
        ("Tooltip Start Ctrl+E", "Tooltip Hide sidebar Ctrl+/")
    };
    for (button, tooltip) in [("Start", start), ("Hide sidebar", sidebar)] {
        assert!(!is_drawn(window, tooltip));
        let middle = window
            .debug_bounds(button)
            .unwrap_or_else(|| panic!("{button} is drawn"))
            .center();
        window.simulate_mouse_move(middle, None, Modifiers::none());
        window.executor().advance_clock(Duration::from_secs(1));
        window.run_until_parked();
        assert!(is_drawn(window, tooltip), "{tooltip}");
        window.simulate_mouse_move(point(px(700.0), px(600.0)), None, Modifiers::none());
        window.executor().advance_clock(Duration::from_secs(1));
        window.run_until_parked();
    }
}

#[gpui::test]
fn the_palette_button_names_its_shortcut_and_opens_the_palette(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    settle(&shell, window);
    let tooltip = if cfg!(target_os = "macos") {
        "Tooltip Command palette \u{21E7}\u{2318}P"
    } else {
        "Tooltip Command palette Ctrl+Shift+P"
    };
    let palette = window
        .debug_bounds("Command palette")
        .expect("the palette button is drawn");
    let start = window.debug_bounds("Start").expect("Start is drawn");
    assert!(
        start.origin.x < palette.origin.x,
        "the palette button comes last"
    );
    assert_eq!(palette.size.width, palette.size.height, "it holds no words");
    window.simulate_mouse_move(palette.center(), None, Modifiers::none());
    window.executor().advance_clock(Duration::from_secs(1));
    window.run_until_parked();
    assert!(is_drawn(window, tooltip), "{tooltip}");
    assert!(!is_drawn(window, "Command Find a peer"));
    click(window, "Command palette");
    assert!(is_drawn(window, "Command Find a peer"));
}

#[gpui::test]
fn the_attention_button_shows_only_while_the_capture_setup_needs_the_user(
    app: &mut TestAppContext,
) {
    let capture = TestCapture::with(Vec::new(), Opening::Delivers(Vec::new()));
    let (shell, window) = open_on(app, engine_on(capture));
    settle(&shell, window);
    assert!(is_drawn(window, "Capture setup needs attention"));
    let bell = window
        .debug_bounds("Capture setup needs attention")
        .expect("the attention button is drawn");
    let palette = window
        .debug_bounds("Command palette")
        .expect("the palette button is drawn");
    assert!(
        bell.origin.x < palette.origin.x,
        "it sits before the palette"
    );
    window.simulate_mouse_move(bell.center(), None, Modifiers::none());
    window.executor().advance_clock(Duration::from_secs(1));
    window.run_until_parked();
    assert!(is_drawn(window, "Tooltip Capture setup needs attention"));
    click(window, "Capture setup needs attention");
    assert!(is_drawn(window, "Title Capture"));
    assert!(is_drawn(
        window,
        "Adapter found: Sniffer found no adapter with an internet connection. Connect this PC to the internet."
    ));
}

#[gpui::test]
fn the_attention_button_stays_away_from_a_capture_of_this_pcs_own_traffic(
    app: &mut TestAppContext,
) {
    let (shell, window) = open(app);
    settle(&shell, window);
    assert!(is_drawn(window, "Command palette"));
    assert!(!is_drawn(window, "Capture setup needs attention"));
}

#[gpui::test]
fn the_attention_button_shows_for_an_npcap_too_old_to_capture(app: &mut TestAppContext) {
    let capture = TestCapture::opened();
    capture.change_detection(testing::outdated_npcap());
    let (shell, window) = open_on(app, engine_on(capture));
    settle(&shell, window);
    assert!(is_drawn(window, "Capture setup needs attention"));
}

#[gpui::test]
fn a_window_without_an_engine_still_offers_the_palette(app: &mut TestAppContext) {
    let (_, window) = open_on(app, Engine::Unstarted(Unstarted::OnlyOnWindows));
    click(window, "Command palette");
    assert!(is_drawn(window, "Command Find a peer"));
}

#[gpui::test]
fn the_table_offers_filter_and_columns_as_icons_named_in_their_tooltips(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    settle(&shell, window);
    let filter = window.debug_bounds("Filter").expect("Filter is drawn");
    let columns = window.debug_bounds("Columns").expect("Columns is drawn");
    for bounds in [filter, columns] {
        assert_eq!(
            bounds.size.width, bounds.size.height,
            "an icon button holds no words"
        );
    }
    assert!(filter.origin.x < columns.origin.x, "Filter comes first");
    let filter_tooltip = if cfg!(target_os = "macos") {
        "Tooltip Filter \u{21E7}\u{2318}F"
    } else {
        "Tooltip Filter Ctrl+Shift+F"
    };
    for (bounds, tooltip) in [(filter, filter_tooltip), (columns, "Tooltip Columns")] {
        assert!(!is_drawn(window, tooltip));
        window.simulate_mouse_move(bounds.center(), None, Modifiers::none());
        window.executor().advance_clock(Duration::from_secs(1));
        window.run_until_parked();
        assert!(is_drawn(window, tooltip), "{tooltip}");
        window.simulate_mouse_move(point(px(700.0), px(600.0)), None, Modifiers::none());
        window.executor().advance_clock(Duration::from_secs(1));
        window.run_until_parked();
    }
    click(window, "Columns");
    assert!(is_drawn(window, "Column Address On"));
}

#[gpui::test]
fn the_zoom_key_hides_the_charts_and_details_until_it_is_pressed_again(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (_, window) = capturing(app, engine_on(hearing(&[peer])), 1);
    click(window, "Address of 8.8.8.8: 8.8.8.8");
    let parts = ["Packets/s", "Close details", "Address of 8.8.8.8: 8.8.8.8"];
    let drawn = |shown: &mut VisualTestContext| parts.map(|part| is_drawn(shown, part));
    assert_eq!(drawn(window), [true, true, true]);
    window.simulate_keystrokes(Keys::Zoom.binding(System::CURRENT));
    window.run_until_parked();
    assert_eq!(drawn(window), [false, false, true]);
    window.simulate_keystrokes(Keys::Zoom.binding(System::CURRENT));
    window.run_until_parked();
    assert_eq!(drawn(window), [true, true, true]);
}

#[gpui::test]
fn moving_the_details_while_zoomed_brings_the_charts_and_details_back(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (_, window) = capturing(app, engine_on(hearing(&[peer])), 1);
    window.simulate_resize(size(px(1440.0), px(1000.0)));
    click(window, "Address of 8.8.8.8: 8.8.8.8");
    window.simulate_keystrokes(Keys::Zoom.binding(System::CURRENT));
    window.run_until_parked();
    assert!(!is_drawn(window, "Close details"));
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.simulate_input("move details");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Close details"));
    assert!(is_drawn(window, "Packets/s"));
}

fn row_height(window: &mut VisualTestContext) -> f32 {
    let row = window
        .debug_bounds("Address of 8.8.8.8: 8.8.8.8")
        .expect("the row is drawn");
    f32::from(row.size.height)
}

fn saved_text_size(shell: &Entity<Shell>, window: &VisualTestContext) -> Option<String> {
    shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices()
            .iter()
            .find(|(name, _)| name.text() == "text-size")
            .map(|(_, value)| value.text().to_owned())
    })
}

#[gpui::test]
fn the_text_size_keys_grow_shrink_and_reset_the_table_and_it_is_remembered(
    app: &mut TestAppContext,
) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[peer])), 1);
    let first = row_height(window);
    let press = |pressed: &mut VisualTestContext, keys: Keys| {
        pressed.simulate_keystrokes(keys.binding(System::CURRENT));
        pressed.run_until_parked();
    };
    press(window, Keys::Larger);
    press(window, Keys::Larger);
    let larger = row_height(window);
    assert!(larger > first, "{larger} is taller than {first}");
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("15"));
    press(window, Keys::Smaller);
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("14"));
    shell.update(window, |view, _| view.engine_mut().stop());
    let (again, reopened) = capturing(app, engine_keeping(&scratch, hearing(&[peer])), 1);
    let kept = row_height(reopened);
    assert!(kept > first && kept < larger, "{kept} is the 14 px row");
    press(reopened, Keys::ResetText);
    assert!((row_height(reopened) - first).abs() < 0.5);
    assert_eq!(saved_text_size(&again, reopened).as_deref(), Some("13"));
}

fn turn_wheel(window: &mut VisualTestContext, modifiers: Modifiers, lines: f32) {
    move_wheel(window, modifiers, ScrollDelta::Lines(point(0.0, lines)));
}

fn move_wheel(window: &mut VisualTestContext, modifiers: Modifiers, delta: ScrollDelta) {
    let middle = window
        .debug_bounds("Address of 8.8.8.8: 8.8.8.8")
        .expect("the row is drawn")
        .center();
    window.simulate_event(ScrollEvent {
        position: middle,
        delta,
        modifiers,
        ..ScrollEvent::default()
    });
    window.run_until_parked();
}

#[gpui::test]
fn the_wheel_with_the_shortcut_key_changes_the_text_size_until_settings_turn_it_off(
    app: &mut TestAppContext,
) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[peer])), 1);
    let held = if cfg!(target_os = "macos") {
        Modifiers::command()
    } else {
        Modifiers::control()
    };
    turn_wheel(window, Modifiers::none(), 1.0);
    assert_eq!(saved_text_size(&shell, window), None);
    turn_wheel(window, held, 1.0);
    turn_wheel(window, held, 1.0);
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("15"));
    turn_wheel(window, held, -1.0);
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("14"));
    let line = window.update(|opened, _| f32::from(opened.line_height()));
    let glide = ScrollDelta::Pixels(point(px(0.0), px(line * 0.6)));
    move_wheel(window, held, glide);
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("14"));
    move_wheel(window, held, glide);
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("15"));
    let back = ScrollDelta::Pixels(point(px(0.0), px(line * -0.6)));
    move_wheel(window, held, back);
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("15"));
    move_wheel(window, held, back);
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("14"));
    click(window, "Settings");
    click(window, "Table");
    click(window, "Text size by wheel On");
    assert!(is_drawn(window, "Text size by wheel Off"));
    click(window, "Back");
    turn_wheel(window, held, 1.0);
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("14"));
}

#[gpui::test]
fn back_and_forward_step_through_the_peers_and_pages_looked_at(app: &mut TestAppContext) {
    let google = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let quad = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    let (shell, window) = capturing(app, engine_on(hearing(&[google, quad])), 2);
    let at = |shown: &mut VisualTestContext| {
        shell.read_with(shown, |view, _| (view.place.clone(), view.selected()))
    };
    let press = |pressed: &mut VisualTestContext, keys: Keys| {
        pressed.simulate_keystrokes(keys.binding(System::CURRENT));
        pressed.run_until_parked();
    };
    click(window, "Address of 8.8.8.8: 8.8.8.8");
    click(window, "Address of 9.9.9.9: 9.9.9.9");
    click(window, "No direct link");
    assert_eq!(at(window), (Place::NoDirectLink, Some(quad)));
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.simulate_input("navigate");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Navigate back"));
    assert!(!is_drawn(window, "Command Navigate forward"));
    window.simulate_keystrokes("escape");
    press(window, Keys::Back);
    assert_eq!(at(window), (Place::Everyone, Some(quad)));
    assert!(is_drawn(window, "Close details"));
    press(window, Keys::Back);
    assert_eq!(at(window), (Place::Everyone, Some(google)));
    press(window, Keys::Back);
    assert_eq!(at(window), (Place::Everyone, None));
    assert!(!is_drawn(window, "Close details"));
    press(window, Keys::Back);
    assert_eq!(at(window), (Place::Everyone, None));
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.simulate_input("navigate");
    window.run_until_parked();
    assert!(is_drawn(window, FORWARD_KEYS));
    window.simulate_keystrokes("escape");
    press(window, Keys::Forward);
    press(window, Keys::Forward);
    assert_eq!(at(window), (Place::Everyone, Some(quad)));
    click(window, "Address of 8.8.8.8: 8.8.8.8");
    press(window, Keys::Forward);
    assert_eq!(at(window), (Place::Everyone, Some(google)));
}

#[gpui::test]
fn the_palette_switches_to_comfortable_rows_and_back(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[peer])), 1);
    let run = |shown: &mut VisualTestContext, name: &str| {
        shown.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
        shown.simulate_input(name);
        shown.simulate_keystrokes("enter");
        shown.run_until_parked();
    };
    let compact = row_height(window);
    run(window, "Set Rows to Comfortable");
    assert!(row_height(window) > compact);
    let saved = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices()
    });
    assert!(
        saved
            .iter()
            .any(|(name, value)| name.text() == "rows" && value.text() == "comfortable")
    );
    run(window, "Set Rows to Compact");
    assert!((row_height(window) - compact).abs() < 0.5);
}

fn palette_opens(window: &mut VisualTestContext) -> bool {
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.run_until_parked();
    let is_open = is_drawn(window, PALETTE_FIELD);
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    is_open
}

#[gpui::test]
fn the_palette_opens_after_the_columns_chooser_closes_each_way(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (_, window) = capturing(app, engine_on(hearing(&[peer])), 1);
    for close in ["escape", "Columns", "Address of 8.8.8.8: 8.8.8.8"] {
        click(window, "Columns");
        click(window, "Move Label left");
        assert!(is_drawn(window, "Column Address On"), "{close}");
        if close == "escape" {
            window.simulate_keystrokes(close);
            window.run_until_parked();
        } else {
            click(window, close);
        }
        assert!(!is_drawn(window, "Column Address On"), "{close} closes it");
        assert!(palette_opens(window), "after {close}");
    }
}

#[gpui::test]
fn the_palette_opens_after_the_filter_popover_closes_each_way(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (_, window) = capturing(app, engine_on(hearing(&[peer])), 1);
    for close in ["escape", "Filter", "Address of 8.8.8.8: 8.8.8.8"] {
        click(window, "Filter");
        click(window, "Filter IP version");
        assert!(is_drawn(window, "IP version IPv4 1 Off"), "{close}");
        if close == "escape" {
            window.simulate_keystrokes(close);
            window.run_until_parked();
        } else {
            click(window, close);
        }
        assert!(
            !is_drawn(window, "IP version IPv4 1 Off"),
            "{close} closes it"
        );
        assert!(palette_opens(window), "after {close}");
    }
}

fn searched(shell: &Entity<Shell>, window: &VisualTestContext) -> String {
    shell.read_with(window, |view, read| {
        view.search.read(read).value().to_string()
    })
}

#[gpui::test]
fn the_columns_chooser_gives_the_keyboard_back_to_the_search_field(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (shell, window) = capturing(app, engine_on(hearing(&[peer])), 1);
    search(window, "8.8");
    for close in ["escape", "down escape", "Columns"] {
        shell.update_in(window, Shell::open_columns);
        window.run_until_parked();
        assert!(is_drawn(window, "Column Address On"), "{close}");
        if close == "Columns" {
            click(window, close);
        } else {
            window.simulate_keystrokes(close);
            window.run_until_parked();
        }
        assert!(!is_drawn(window, "Column Address On"), "{close} closes it");
        window.simulate_input("x");
        window.run_until_parked();
        assert_eq!(searched(&shell, &*window), "8.8x", "after {close}");
        window.simulate_keystrokes("backspace");
        window.run_until_parked();
    }
}

#[gpui::test]
fn the_filter_popover_gives_the_keyboard_back_to_the_search_field(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (shell, window) = capturing(app, engine_on(hearing(&[peer])), 1);
    search(window, "8.8");
    window.simulate_keystrokes(Keys::Filter.binding(System::CURRENT));
    window.run_until_parked();
    assert!(is_drawn(window, "Filter IP version"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Filter IP version"));
    window.simulate_input("x");
    window.run_until_parked();
    assert_eq!(searched(&shell, &*window), "8.8x");
}

#[gpui::test]
fn a_menu_opened_from_the_table_gives_the_keyboard_back_to_the_table(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let (shell, window) = capturing(app, engine_on(hearing(&[peer])), 1);
    click(window, "Address of 8.8.8.8: 8.8.8.8");
    click(window, "Columns");
    window.simulate_keystrokes("down escape");
    window.run_until_parked();
    window.simulate_input("x");
    window.run_until_parked();
    assert_eq!(searched(&shell, &*window), "");
    assert!(palette_opens(window));
}
