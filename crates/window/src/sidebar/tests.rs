use crate::sidebar::Place;
use crate::tests::{click, engine_keeping, is_drawn, open_on, right_click};
use gpui::{Modifiers, TestAppContext, VisualTestContext};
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

fn point_at(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_mouse_move(middle, None, Modifiers::none());
    window.run_until_parked();
}

#[gpui::test]
fn a_heading_shows_its_buttons_on_hover_and_its_fold_stays_after_a_restart(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(!is_drawn(window, "Collapse Session"));
    point_at(window, "Session");
    assert!(is_drawn(window, "Collapse Session"));
    assert!(!is_drawn(window, "New list"), "only Saved offers New list");
    click(window, "Collapse Session");
    assert!(!is_drawn(window, "Joined"));
    assert!(is_drawn(window, "Expand Session"));
    point_at(window, "Browse");
    assert!(!is_drawn(window, "Expand Session"));
    click(window, "Browse");
    assert!(!is_drawn(window, "History"));
    assert!(is_drawn(window, "Settings"), "Settings stays pinned below");
    point_at(window, "Saved");
    click(window, "New list");
    assert!(is_drawn(window, "Field List name"));
    assert!(is_drawn(window, "All saved"), "New list leaves Saved open");
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    shell.update(window, |view, _| view.engine_mut().stop());
    let (_, reopened) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(!is_drawn(reopened, "Joined"));
    assert!(!is_drawn(reopened, "History"));
    assert!(is_drawn(reopened, "All saved"));
    click(reopened, "Session");
    assert!(is_drawn(reopened, "Joined"));
}
