use crate::engine::{Engine, Launch};
use crate::tests::{click, is_drawn, open_on, refresh};
use gpui::{TestAppContext, VisualTestContext, px, size};
use sniffer_engine::adapter::{Adapter, AdapterId, Choice, Medium};
use sniffer_engine::devices::{DeviceChoice, NeighbourRow, NeighbourState};
use sniffer_engine::testing::{
    CONSOLE, HOTSPOT_ID, Opening, Scratch, ScriptedNeighbours, THIS_COMPUTER, TestCapture,
    TestEngine, WI_FI_ID, adapter, hotspot, wi_fi,
};
use std::ffi::OsString;
use std::path::Path;
use std::time::Instant;

const CONSOLE_HARDWARE: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];
const SOURCE: &str = "Source All devices, Microsoft Wi-Fi Direct Virtual Adapter #2";

fn engine(scratch: &Scratch) -> Engine {
    engine_with(scratch, vec![wi_fi(), hotspot()])
}

fn engine_with(scratch: &Scratch, adapters: Vec<Adapter>) -> Engine {
    Engine::running(
        TestEngine::default()
            .keeping(scratch)
            .capturing(TestCapture::with(adapters, Opening::Holds))
            .naming(ScriptedNeighbours::showing(vec![NeighbourRow {
                hardware: CONSOLE_HARDWARE,
                addresses: vec![CONSOLE.into()],
                state: NeighbourState::Usable,
            }]))
            .build()
            .expect("the engine starts"),
    )
}

#[gpui::test]
fn the_picker_lists_the_devices_and_the_adapters_with_the_automatic_one_chosen(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine(&scratch));
    assert!(is_drawn(
        window,
        "Source All devices, Microsoft Wi-Fi Direct Virtual Adapter #2"
    ));
    click(
        window,
        "Source All devices, Microsoft Wi-Fi Direct Virtual Adapter #2",
    );
    for shown in [
        "Heading Device",
        "All devices Chosen",
        "00:00:5E:00:53:01 Not chosen",
        "Heading Adapter",
        "Automatic Chosen",
        "Microsoft Wi-Fi Direct Virtual Adapter #2 Not chosen",
        "Intel(R) Wi-Fi 6 AX201 160MHz Not chosen",
        "Port mirroring Not chosen",
    ] {
        assert!(is_drawn(window, shown), "{shown} is drawn");
    }
    assert!(is_drawn(
        window,
        "detail of 00:00:5E:00:53:01: 192.168.137.23"
    ));
    let tops: Vec<_> = [
        "Heading Device",
        "Pick All devices",
        "Heading Adapter",
        "Pick Automatic",
    ]
    .iter()
    .map(|shown| window.debug_bounds(shown).expect("drawn").top())
    .collect();
    assert!(tops.is_sorted(), "the sections go down in order");
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Heading Device"));
}

#[gpui::test]
fn change_adapter_in_the_palette_opens_the_picker(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine(&scratch));
    window.simulate_keystrokes(if cfg!(target_os = "macos") {
        "cmd-shift-p"
    } else {
        "ctrl-shift-p"
    });
    window.simulate_input("change adapter");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Change adapter\u{2026}"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Heading Adapter"));
    assert!(is_drawn(window, "Automatic Chosen"));
}

#[gpui::test]
fn choosing_an_adapter_and_a_device_tells_the_capture_and_saves_both(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine(&scratch));
    click(
        window,
        "Source All devices, Microsoft Wi-Fi Direct Virtual Adapter #2",
    );
    click(window, "Pick Intel(R) Wi-Fi 6 AX201 160MHz");
    refresh(&shell, window);
    assert!(is_drawn(
        window,
        "Source All devices, Intel(R) Wi-Fi 6 AX201 160MHz"
    ));
    click(window, "Source All devices, Intel(R) Wi-Fi 6 AX201 160MHz");
    assert!(is_drawn(window, "Intel(R) Wi-Fi 6 AX201 160MHz Chosen"));
    click(window, "Pick 00:00:5E:00:53:01");
    refresh(&shell, window);
    assert!(is_drawn(
        window,
        "Source 00:00:5E:00:53:01, Intel(R) Wi-Fi 6 AX201 160MHz"
    ));
    shell.read_with(window, |view, _| {
        let sniffer = view.engine().sniffer().expect("the engine runs");
        let wi_fi_choice = Choice::Chosen(AdapterId::of(WI_FI_ID));
        assert_eq!(sniffer.choice(), wi_fi_choice);
        assert_eq!(sniffer.capture().choice, wi_fi_choice);
        assert_eq!(
            sniffer.device_choice(),
            DeviceChoice::Device(CONSOLE_HARDWARE)
        );
        assert_eq!(
            sniffer.capture().device_choice,
            DeviceChoice::Device(CONSOLE_HARDWARE)
        );
        assert_ne!(sniffer.choice(), Choice::Chosen(AdapterId::of(HOTSPOT_ID)));
    });
}

#[gpui::test]
fn the_capture_names_the_adapter_it_opens_next_while_another_one_runs(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine(&scratch));
    click(window, "Start");
    click(
        window,
        "Source All devices, Microsoft Wi-Fi Direct Virtual Adapter #2",
    );
    click(window, "Pick Intel(R) Wi-Fi 6 AX201 160MHz");
    refresh(&shell, window);
    click(
        window,
        "Source All devices, Microsoft Wi-Fi Direct Virtual Adapter #2",
    );
    assert!(is_drawn(
        window,
        "Sniffer opens Intel(R) Wi-Fi 6 AX201 160MHz when the next capture starts."
    ));
}

#[gpui::test]
fn a_replay_offers_its_one_adapter(app: &mut TestAppContext) {
    let recording = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../engine/tests/recordings/reconnect.recording");
    let launch = Launch::read([OsString::from("--replay"), recording.into_os_string()]);
    let (_, window) = open_on(app, Engine::start(launch));
    click(window, "Source All devices, reconnect.recording");
    assert!(is_drawn(window, "Pick reconnect.recording"));
    assert!(
        is_drawn(window, "Computer mark of reconnect.recording"),
        "a replay reports no medium"
    );
    assert!(is_drawn(window, "Pick Automatic"));
    assert!(is_drawn(window, "Pick All devices"));
    assert!(!is_drawn(window, "Pick Intel(R) Wi-Fi 6 AX201 160MHz"));
}

#[gpui::test]
fn hide_my_own_addresses_too_covers_the_devices_and_adapters_in_the_picker(
    app: &mut TestAppContext,
) {
    const COVERED: &str = "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}";
    const SOURCE: &str = "Source All devices, Microsoft Wi-Fi Direct Virtual Adapter #2";
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine(&scratch));
    click(window, "Settings");
    click(window, "Hide addresses Off");
    click(window, "Back");
    click(window, SOURCE);
    assert!(is_drawn(
        window,
        "detail of 00:00:5E:00:53:01: 192.168.137.23"
    ));
    assert!(is_drawn(
        window,
        "detail of Intel(R) Wi-Fi 6 AX201 160MHz: 192.168.1.17/24"
    ));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    click(window, "Settings");
    click(window, "Hide my own addresses too Off");
    click(window, "Back");
    click(window, SOURCE);
    let device: &'static str = format!("detail of 00:00:5E:00:53:01: {COVERED}").leak();
    let adapter: &'static str =
        format!("detail of Intel(R) Wi-Fi 6 AX201 160MHz: {COVERED}/24").leak();
    assert!(is_drawn(window, device));
    assert!(is_drawn(window, adapter));
}

fn top(window: &mut VisualTestContext, shown: &'static str) -> f32 {
    f32::from(window.debug_bounds(shown).expect("drawn").top())
}

#[gpui::test]
fn the_picker_opens_with_its_field_on_top_and_the_first_row_highlighted(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine(&scratch));
    click(window, SOURCE);
    assert!(is_drawn(window, "Field Search devices and adapters"));
    assert!(top(window, "Field Search devices and adapters") < top(window, "Heading Device"));
    assert!(is_drawn(window, "Highlighted All devices"));
    assert!(!is_drawn(window, "Highlighted Automatic"));
}

#[gpui::test]
fn typing_filters_the_rows_by_their_title_and_second_line_and_return_picks(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine(&scratch));
    click(window, SOURCE);
    window.simulate_input("192.168.137");
    window.run_until_parked();
    assert!(is_drawn(window, "Pick 00:00:5E:00:53:01"));
    assert!(is_drawn(
        window,
        "Pick Microsoft Wi-Fi Direct Virtual Adapter #2"
    ));
    assert!(!is_drawn(window, "Pick All devices"));
    assert!(!is_drawn(window, "Pick Intel(R) Wi-Fi 6 AX201 160MHz"));
    assert!(is_drawn(window, "Highlighted 00:00:5E:00:53:01"));
    window.simulate_keystrokes("backspace backspace backspace backspace backspace backspace backspace backspace backspace backspace backspace");
    window.simulate_input("ax201");
    window.run_until_parked();
    assert!(!is_drawn(window, "Heading Device"));
    assert!(is_drawn(window, "Heading Adapter"));
    assert!(is_drawn(
        window,
        "Highlighted Intel(R) Wi-Fi 6 AX201 160MHz"
    ));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert!(!is_drawn(window, "Heading Adapter"));
    assert!(is_drawn(
        window,
        "Source All devices, Intel(R) Wi-Fi 6 AX201 160MHz"
    ));
    shell.read_with(window, |view, _| {
        let sniffer = view.engine().sniffer().expect("the engine runs");
        assert_eq!(sniffer.choice(), Choice::Chosen(AdapterId::of(WI_FI_ID)));
    });
}

#[gpui::test]
fn tab_and_the_arrows_move_the_highlight_and_escape_changes_nothing(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine(&scratch));
    click(window, SOURCE);
    window.simulate_keystrokes("tab");
    window.run_until_parked();
    assert!(is_drawn(window, "Highlighted 00:00:5E:00:53:01"));
    window.simulate_keystrokes("down");
    window.run_until_parked();
    assert!(is_drawn(window, "Highlighted Automatic"));
    window.simulate_keystrokes("shift-tab up");
    window.run_until_parked();
    assert!(is_drawn(window, "Highlighted All devices"));
    window.simulate_keystrokes("down down down escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Heading Adapter"));
    assert!(is_drawn(window, SOURCE));
    shell.read_with(window, |view, _| {
        let sniffer = view.engine().sniffer().expect("the engine runs");
        assert_eq!(sniffer.choice(), Choice::Automatic);
        assert_eq!(sniffer.device_choice(), DeviceChoice::AllDevices);
    });
}

#[gpui::test]
fn typing_what_no_row_holds_says_nothing_matches(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine(&scratch));
    click(window, SOURCE);
    window.simulate_input("zzz");
    window.run_until_parked();
    assert!(is_drawn(window, "Nothing matches."));
    assert!(!is_drawn(window, "Heading Device"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(
        is_drawn(window, "Nothing matches."),
        "Return with no row keeps the picker open"
    );
}

#[gpui::test]
fn an_adapter_that_cant_be_used_stays_listed_with_its_reason_and_takes_no_highlight(
    app: &mut TestAppContext,
) {
    let unaddressed = Adapter {
        addresses: Vec::new(),
        ..adapter(
            "\\Device\\NPF_{0B1C2D3E-4F50-4617-8293-A4B5C6D7E8F9}",
            "Realtek USB GbE Family Controller",
            THIS_COMPUTER,
        )
    };
    let scratch = Scratch::new();
    let (_, window) = open_on(
        app,
        engine_with(&scratch, vec![wi_fi(), hotspot(), unaddressed]),
    );
    click(window, SOURCE);
    window.simulate_input("realtek");
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "detail of Realtek USB GbE Family Controller: No IPv4 address"
    ));
    assert!(!is_drawn(
        window,
        "Highlighted Realtek USB GbE Family Controller"
    ));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Pick Realtek USB GbE Family Controller"));
    assert!(is_drawn(
        window,
        "Realtek USB GbE Family Controller Not chosen"
    ));
}

#[gpui::test]
fn each_row_carries_the_mark_of_its_device_or_its_adapters_medium(app: &mut TestAppContext) {
    let wired = Adapter {
        medium: Medium::Ethernet,
        ..adapter(
            "\\Device\\NPF_{6A7B8C9D-0E1F-4A2B-8C3D-4E5F6A7B8C9D}",
            "Intel(R) Ethernet Connection I219-LM",
            THIS_COMPUTER,
        )
    };
    let tunnel = Adapter {
        medium: Medium::Other,
        ..adapter(
            "\\Device\\NPF_{1A2B3C4D-5E6F-4071-8293-A4B5C6D7E8F9}",
            "Tailscale Tunnel",
            THIS_COMPUTER,
        )
    };
    let scratch = Scratch::new();
    let (_, window) = open_on(
        app,
        engine_with(&scratch, vec![wi_fi(), hotspot(), wired, tunnel]),
    );
    click(window, SOURCE);
    for shown in [
        "Devices mark of All devices",
        "Devices mark of 00:00:5E:00:53:01",
        "Radar mark of Automatic",
        "WiFi mark of Intel(R) Wi-Fi 6 AX201 160MHz",
        "WiFi mark of Microsoft Wi-Fi Direct Virtual Adapter #2",
        "Ethernet mark of Intel(R) Ethernet Connection I219-LM",
        "Computer mark of Tailscale Tunnel",
        "Data mark of Port mirroring",
    ] {
        assert!(is_drawn(window, shown), "{shown} is drawn");
    }
}

#[gpui::test]
fn a_picker_taller_than_the_window_scrolls_to_the_highlighted_row(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine(&scratch));
    window.simulate_resize(size(px(900.0), px(220.0)));
    click(window, SOURCE);
    let field = "Field Search devices and adapters";
    assert!(is_drawn(window, "Highlighted All devices"));
    let top_of_field = top(window, field);
    window.simulate_keystrokes(&["down"; 4].join(" "));
    window.run_until_parked();
    let popup = window.debug_bounds("Popup").expect("the picker is open");
    let highlighted = window
        .debug_bounds("Highlighted Microsoft Wi-Fi Direct Virtual Adapter #2")
        .expect("the row is drawn");
    assert!(popup.bottom() <= px(220.0));
    assert!(highlighted.bottom() <= popup.bottom());
    assert!(
        (top(window, field) - top_of_field).abs() < 0.5,
        "the field stays"
    );
}

#[gpui::test]
fn an_adapter_row_draws_its_traffic_once_two_samples_are_counted(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine(&scratch));
    let start = Instant::now();
    let (busy, quiet) = (AdapterId::of(WI_FI_ID), AdapterId::of(HOTSPOT_ID));
    click(window, SOURCE);
    assert!(!is_drawn(
        window,
        "Traffic of Intel(R) Wi-Fi 6 AX201 160MHz: No traffic"
    ));
    shell.update(window, |view, view_context| {
        view.activity
            .record(start, vec![(busy.clone(), 10), (quiet.clone(), 7)]);
        view.activity.record(start, vec![(busy, 250), (quiet, 7)]);
        view_context.notify();
    });
    refresh(&shell, window);
    assert!(is_drawn(
        window,
        "Traffic of Intel(R) Wi-Fi 6 AX201 160MHz: Traffic now"
    ));
    assert!(is_drawn(
        window,
        "Traffic of Microsoft Wi-Fi Direct Virtual Adapter #2: No traffic"
    ));
}
