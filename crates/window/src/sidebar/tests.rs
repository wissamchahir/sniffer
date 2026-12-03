use crate::sidebar::Place;
use crate::tests::{click, engine_keeping, is_drawn, open_on, right_click};
use gpui::TestAppContext;
use sniffer_engine::testing::{Scratch, TestCapture};

#[gpui::test]
fn every_row_opens_a_menu_with_the_palette_commands_for_it(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    right_click(window, "Devices");
    for entry in [
        "Menu Open Devices",
        "Menu Change adapter\u{2026}",
        "Menu Check capture setup\u{2026}",
        "Menu Hide sidebar",
    ] {
        assert!(is_drawn(window, entry), "{entry} is drawn");
    }
    click(window, "Menu Open Devices");
    assert!(!is_drawn(window, "Menu Open Devices"));
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::Devices
    );
    right_click(window, "All saved");
    assert!(is_drawn(window, "Menu Import saved people"));
    assert!(is_drawn(window, "Menu Export saved people"));
    click(window, "Menu New list");
    assert!(is_drawn(window, "Field List name"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    right_click(window, "Joined");
    assert!(is_drawn(window, "Menu Show Joined"));
    click(window, "Menu Hide sidebar");
    assert!(!is_drawn(window, "Joined"));
}
