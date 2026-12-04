use crate::engine::Engine;
use crate::keymap::Keys;
use crate::palette::System;
use crate::shell::Shell;
use crate::tests::{
    activate, click, engine_keeping, is_drawn, is_ringed, open_first, open_on, past_first_run,
    ring_of, tab_to,
};
use crate::tokens::Appearance;
use gpui::{Entity, TestAppContext, VisualTestContext};
use gpui_component::{Theme, ThemeMode};
use sniffer_engine::devices::{DeviceChoice, NeighbourRow, NeighbourState};
use sniffer_engine::npcap::Defect;
use sniffer_engine::setting::WindowWord;
use sniffer_engine::testing::{
    CONSOLE, Opening, Scratch, ScriptedNeighbours, TestCapture, TestEngine, hotspot, wi_fi,
};
use std::fs;

const CONSOLE_HARDWARE: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];
const PALETTE_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Command palette \u{21E7}\u{2318}P"
} else {
    "Keys Command palette Ctrl+Shift+P"
};
const START_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Start or stop capture \u{2318}E"
} else {
    "Keys Start or stop capture Ctrl+E"
};
const CONTINUE_HINT: &str = if cfg!(target_os = "macos") {
    "Hint Continue \u{21A9}"
} else {
    "Hint Continue Enter"
};

fn key(window: &mut VisualTestContext, name: &str) {
    window.simulate_keystrokes(name);
    window.run_until_parked();
}

fn saved_first_run(shell: &Entity<Shell>, window: &VisualTestContext) -> Option<String> {
    shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices()
            .get(&WindowWord::parse("first-run").expect("a word"))
            .map(|value| value.text().to_owned())
    })
}

#[gpui::test]
fn first_run_shows_at_the_first_launch_and_return_or_space_walks_its_pages_once(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_first(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(is_drawn(window, "Current step Welcome"));
    assert!(is_drawn(window, "Title Welcome"));
    assert!(is_drawn(
        window,
        "Sniffer asks for no account, and first run sends nothing over the network."
    ));
    assert!(is_drawn(window, CONTINUE_HINT));
    assert!(!is_drawn(window, "Back"), "the first page has nowhere back");
    key(window, "enter");
    assert!(is_drawn(window, "Title Capture"));
    key(window, "space");
    assert!(is_drawn(window, "Title Console"));
    key(window, "enter");
    assert!(is_drawn(window, "Title Appearance"));
    key(window, "enter");
    assert!(is_drawn(window, "Title Import"));
    assert!(is_drawn(window, "Import saved people\u{2026}"));
    key(window, "enter");
    assert!(is_drawn(window, "Title Finish"));
    assert!(is_drawn(window, "Done"));
    assert_eq!(saved_first_run(&shell, window), None);
    key(window, "enter");
    assert!(!is_drawn(window, "Title Finish"));
    assert!(!is_drawn(window, "Current step Finish"));
    assert_eq!(saved_first_run(&shell, window).as_deref(), Some("seen"));
    shell.update(window, |view, _| view.engine_mut().stop());
    let (_, again) = open_first(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(!is_drawn(again, "Title Welcome"), "first run shows once");
}

#[gpui::test]
fn every_page_can_be_skipped_and_its_steps_go_back_and_forth(app: &mut TestAppContext) {
    let scratch_0 = Scratch::new();
    let scratch_1 = Scratch::new();
    let (shell, window) = open_first(app, engine_keeping(&scratch_0, TestCapture::opened()));
    click(window, "Step Appearance");
    assert!(is_drawn(window, "Current step Appearance"));
    click(window, "Back");
    assert!(is_drawn(window, "Current step Console"));
    click(window, "Continue");
    assert!(is_drawn(window, "Current step Appearance"));
    click(window, "Skip setup");
    assert!(!is_drawn(window, "Current step Appearance"));
    assert_eq!(saved_first_run(&shell, window).as_deref(), Some("seen"));
    let (other, again) = open_first(app, engine_keeping(&scratch_1, TestCapture::opened()));
    key(again, "enter");
    assert!(is_drawn(again, "Current step Capture"));
    key(again, "escape");
    assert!(!is_drawn(again, "Current step Capture"));
    assert_eq!(saved_first_run(&other, again).as_deref(), Some("seen"));
}

#[gpui::test]
fn tab_moves_through_first_run_alone_and_return_or_space_acts_on_the_focused_control(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_first(app, engine_keeping(&scratch, TestCapture::opened()));
    key(window, "tab tab tab");
    activate(window, "enter");
    assert!(is_drawn(window, "Current step Console"));
    key(window, "shift-tab shift-tab shift-tab shift-tab shift-tab");
    activate(window, "space");
    assert!(!is_drawn(window, "Current step Console"));
    assert!(!is_drawn(window, "Current step Appearance"));
    assert_eq!(saved_first_run(&shell, window).as_deref(), Some("seen"));
}

#[gpui::test]
fn the_capture_step_ticks_npcap_and_the_adapter_and_explains_sharing(app: &mut TestAppContext) {
    let scratch_0 = Scratch::new();
    let (_, window) = open_first(app, engine_keeping(&scratch_0, TestCapture::opened()));
    click(window, "Step Capture");
    assert!(is_drawn(window, "Mark Npcap installed Met"));
    assert!(is_drawn(
        window,
        "Npcap installed: Npcap 1.86 is installed."
    ));
    assert!(is_drawn(window, "Mark Adapter found Met"));
    assert!(is_drawn(
        window,
        "Adapter found: Sniffer captures on Intel(R) Wi-Fi 6 AX201 160MHz."
    ));
    assert!(is_drawn(
        window,
        "Mark Console traffic passes through this PC Not met"
    ));
    assert!(is_drawn(
        window,
        "Console traffic passes through this PC: No console shares this PC\u{2019}s connection, so Sniffer sees only this PC\u{2019}s own traffic."
    ));
    assert!(is_drawn(
        window,
        "For a console on a cable, turn on Internet Connection Sharing in the Properties of the adapter that has internet, under Sharing."
    ));
    assert!(is_drawn(window, "Sniffer never changes either setting."));
}

#[gpui::test]
fn the_capture_step_says_how_to_fix_a_missing_npcap(app: &mut TestAppContext) {
    let scratch_0 = Scratch::new();
    let missing = TestCapture::opened().refusing(Defect::Missing);
    let (_, window) = open_first(app, engine_keeping(&scratch_0, missing));
    click(window, "Step Capture");
    assert!(is_drawn(window, "Mark Npcap installed Not met"));
    assert!(is_drawn(
        window,
        "Npcap installed: Npcap is missing. Its license doesn\u{2019}t let Sniffer install it for you, so install it from https://npcap.com/#download and then open Sniffer again."
    ));
}

#[gpui::test]
fn the_capture_step_ticks_sharing_for_a_mobile_hotspot(app: &mut TestAppContext) {
    let scratch_0 = Scratch::new();
    let shared = TestCapture::with(vec![wi_fi(), hotspot()], Opening::Holds);
    let (_, window) = open_first(app, engine_keeping(&scratch_0, shared));
    click(window, "Step Capture");
    assert!(is_drawn(
        window,
        "Mark Console traffic passes through this PC Met"
    ));
    assert!(is_drawn(
        window,
        "Console traffic passes through this PC: Microsoft Wi-Fi Direct Virtual Adapter #2 gets the console\u{2019}s traffic through Mobile hotspot."
    ));
}

#[gpui::test]
fn the_console_step_watches_the_device_chosen(app: &mut TestAppContext) {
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
    let (shell, window) = open_first(app, engine);
    click(window, "Step Console");
    assert!(is_drawn(window, "Watching All devices"));
    click(window, "Watch 00:00:5E:00:53:01");
    assert!(is_drawn(window, "Watching 00:00:5E:00:53:01"));
    assert!(is_drawn(window, "Current step Console"));
    let device = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .device_choice()
    });
    assert_eq!(device, DeviceChoice::Device(CONSOLE_HARDWARE));
}

#[gpui::test]
fn the_appearance_step_previews_each_theme_and_applies_it_at_once(app: &mut TestAppContext) {
    let scratch_0 = Scratch::new();
    let (_, window) = open_first(app, engine_keeping(&scratch_0, TestCapture::opened()));
    click(window, "Step Appearance");
    assert!(is_drawn(window, "Label Theme Dark"));
    assert!(is_drawn(window, "Dark Dark accent"));
    click(window, "Theme Dark");
    assert_eq!(
        window.update(|_, opened| Theme::global(opened).mode),
        ThemeMode::Dark
    );
    assert!(is_drawn(window, "Current step Appearance"));
}

#[gpui::test]
fn the_finish_step_lists_keys_from_the_keymap_starting_with_the_palette(app: &mut TestAppContext) {
    let scratch_0 = Scratch::new();
    let (_, window) = open_first(app, engine_keeping(&scratch_0, TestCapture::opened()));
    click(window, "Step Finish");
    let palette = window
        .debug_bounds(PALETTE_KEYS)
        .expect("the palette key shows");
    let start = window
        .debug_bounds(START_KEYS)
        .expect("the capture key shows");
    assert!(palette.origin.y < start.origin.y, "the palette comes first");
    assert_eq!(
        Keys::Palette.written(System::CURRENT).unwrap_or_default(),
        if cfg!(target_os = "macos") {
            "\u{21E7}\u{2318}P"
        } else {
            "Ctrl+Shift+P"
        }
    );
}

#[gpui::test]
fn the_window_opens_without_first_run_once_it_was_seen(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(!is_drawn(window, "Title Welcome"));
    past_first_run(&shell, window);
    assert_eq!(saved_first_run(&shell, window).as_deref(), Some("seen"));
}

#[gpui::test]
fn the_palette_opens_first_run_again_or_its_capture_checks(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    for (typed, title, step) in [
        (
            "first run",
            "Command Open first run\u{2026}",
            "Current step Welcome",
        ),
        (
            "check capture",
            "Command Check capture setup\u{2026}",
            "Current step Capture",
        ),
    ] {
        window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
        window.simulate_input(typed);
        window.run_until_parked();
        assert!(is_drawn(window, title), "{title} is drawn");
        key(window, "enter");
        assert!(is_drawn(window, step), "{step} is drawn");
        key(window, "escape");
        assert!(!is_drawn(window, step), "first run closed");
    }
}

#[gpui::test]
fn a_failed_import_says_why_on_the_import_step(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_first(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Step Import");
    assert!(is_drawn(window, "Title Import"));
    let path = scratch.path().join("peers.csv");
    fs::write(&path, "address,label").expect("the test file saves");
    click(window, "Import saved people\u{2026}");
    window.simulate_path_prompt_response(move |_| Some(vec![path]));
    window.run_until_parked();
    assert!(is_drawn(window, "Title Import"), "first run stays open");
    assert!(is_drawn(
        window,
        "Imported: Sniffer couldn't import peers.csv, because it isn't JSON."
    ));
    click(window, "Skip setup");
    assert!(!is_drawn(
        window,
        "Imported: Sniffer couldn't import peers.csv, because it isn't JSON."
    ));
    assert!(is_drawn(
        window,
        "Sniffer couldn't import peers.csv, because it isn't JSON."
    ));
}

#[gpui::test]
fn the_keyboard_alone_watches_a_device_picks_a_theme_and_finishes_first_run(
    app: &mut TestAppContext,
) {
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
    let (shell, window) = open_first(app, engine);
    let light = ring_of(Appearance::Light);
    tab_to(window, "Current step Welcome", light);
    key(window, "right right");
    assert!(is_ringed(window, "Step Console", light));
    activate(window, "enter");
    assert!(is_drawn(window, "Current step Console"));
    tab_to(window, "Watching All devices", light);
    key(window, "down");
    activate(window, "space");
    assert!(is_drawn(window, "Watching 00:00:5E:00:53:01"));
    tab_to(window, "Continue", light);
    activate(window, "enter");
    assert!(is_drawn(window, "Current step Appearance"));
    tab_to(window, "Theme System", light);
    key(window, "right right");
    assert!(is_ringed(window, "Theme Dark", light));
    activate(window, "space");
    assert_eq!(
        window.update(|_, opened| Theme::global(opened).mode),
        ThemeMode::Dark
    );
    let dark = ring_of(Appearance::Dark);
    tab_to(window, "Continue", dark);
    activate(window, "enter");
    assert!(is_drawn(window, "Current step Import"));
    activate(window, "enter");
    assert!(is_drawn(window, "Current step Finish"));
    tab_to(window, "Done", dark);
    activate(window, "space");
    assert!(!is_drawn(window, "Current step Finish"));
    assert_eq!(saved_first_run(&shell, window).as_deref(), Some("seen"));
    let device = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .device_choice()
    });
    assert_eq!(device, DeviceChoice::Device(CONSOLE_HARDWARE));
}
