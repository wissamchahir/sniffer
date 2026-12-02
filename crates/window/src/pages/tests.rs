use crate::engine::Engine;
use crate::tests::{
    capturing, click, engine_keeping, hearing, is_drawn, label, open_on, refresh, save,
};
use gpui::TestAppContext;
use sniffer_engine::capturing::CaptureState;
use sniffer_engine::devices::{DeviceChoice, NeighbourRow, NeighbourState};
use sniffer_engine::testing::{
    CONSOLE, Opening, Scratch, ScriptedNeighbours, TestCapture, TestEngine, hotspot,
};
use std::net::{IpAddr, Ipv4Addr};

const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const QUAD: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const CONSOLE_HARDWARE: [u8; 6] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];

#[gpui::test]
fn history_lists_the_peers_met_in_two_sniffs_or_says_no_one_is_yet(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE, QUAD])), 2);
    click(window, "History");
    assert!(is_drawn(window, "No one met twice"));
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
    refresh(&shell, window);
    click(window, "Start");
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| capture.peer_count == 2)
    });
    assert!(has_heard, "the second capture heard both peers");
    save(&shell, window, vec![label(QUAD, "Resolver")]);
    click(window, "History");
    assert!(is_drawn(
        window,
        "History 8.8.8.8: Google LLC (AS15169), 2 sniffs"
    ));
    assert!(is_drawn(window, "History 9.9.9.9: Resolver, 2 sniffs"));
    assert!(!is_drawn(window, "No one met twice"));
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
fn devices_says_when_it_finds_none(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Devices");
    assert!(is_drawn(window, "No devices found"));
}
