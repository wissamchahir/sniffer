use crate::engine::{Engine, Launch};
use crate::tests::{click, is_drawn, open_on, refresh};
use gpui::TestAppContext;
use sniffer_engine::adapter::{AdapterId, Choice};
use sniffer_engine::devices::{DeviceChoice, NeighbourRow, NeighbourState};
use sniffer_engine::testing::{
    CONSOLE, HOTSPOT_ID, Opening, Scratch, ScriptedNeighbours, TestCapture, TestEngine, WI_FI_ID,
    hotspot, wi_fi,
};
use std::ffi::OsString;
use std::path::Path;

const CONSOLE_HARDWARE: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];

fn engine(scratch: &Scratch) -> Engine {
    Engine::running(
        TestEngine::default()
            .keeping(scratch)
            .capturing(TestCapture::with(vec![wi_fi(), hotspot()], Opening::Holds))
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
