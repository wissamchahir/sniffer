use crate::keymap::Keys;
use crate::palette::System;
use crate::tests::{capturing, click, engine, engine_keeping, hearing, is_drawn, refresh};
use gpui::{Modifiers, MouseButton, TestAppContext, VisualTestContext};
use sniffer_engine::setting::{PlaceColumn, WindowWord};
use sniffer_engine::testing::Scratch;
use std::net::{IpAddr, Ipv4Addr};

const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

const FIRST_ORDER: [&str; 4] = [
    "heading Address",
    "heading Traffic",
    "heading Label",
    "heading Country",
];

const ZOOM_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Zoom table \u{21E7}\u{2318}\u{21A9}"
} else {
    "Keys Zoom table Ctrl+Shift+Enter"
};
const LARGER_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Increase text size \u{2318}="
} else {
    "Keys Increase text size Ctrl+="
};

fn right_click(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_mouse_down(middle, MouseButton::Right, Modifiers::none());
    window.simulate_mouse_up(middle, MouseButton::Right, Modifiers::none());
    window.run_until_parked();
}

#[gpui::test]
fn the_chooser_hides_a_column_keeps_it_hidden_shows_all_and_resets(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    assert!(is_drawn(window, "heading Label"));
    assert!(!is_drawn(window, "heading Note"));
    click(window, "Columns");
    assert!(is_drawn(window, "Column Address On"));
    assert!(is_drawn(window, "Column Note Off"));
    click(window, "Column Label On");
    assert!(is_drawn(window, "Column Label Off"));
    assert!(!is_drawn(window, "heading Label"));
    click(window, "Column Address On");
    assert!(is_drawn(window, "heading Address"));
    let saved = |opened: &mut VisualTestContext| {
        shell.read_with(opened, |view, _| {
            view.engine()
                .sniffer()
                .expect("the engine runs")
                .window_choices()
        })
    };
    let word = |text| WindowWord::parse(text).expect("a word");
    assert_eq!(
        saved(window).get(&word("column-label")),
        Some(&word("hidden"))
    );
    click(window, "Show all");
    assert!(is_drawn(window, "Column Note On"));
    assert!(is_drawn(window, "heading Note"));
    assert!(is_drawn(window, "Mark Reset"), "Reset shows its mark");
    click(window, "Reset");
    assert!(is_drawn(window, "Column Note Off"));
    assert!(is_drawn(window, "Column Label On"));
    assert!(!is_drawn(window, "heading Note"));
    assert!(is_drawn(window, "heading Label"));
    let after = saved(window);
    assert_eq!(after.get(&word("column-label")), Some(&word("shown")));
    assert_eq!(after.get(&word("column-note")), Some(&word("hidden")));
}

#[gpui::test]
fn the_city_column_turns_the_city_setting_on(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    click(window, "Columns");
    click(window, "Column City Off");
    let is_city_shown = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .columns()
            .is_shown(PlaceColumn::City)
    });
    assert!(is_city_shown);
}

#[gpui::test]
fn a_heading_menu_pins_up_to_its_column_unpins_all_and_opens_the_chooser(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    right_click(window, "heading Label");
    click(window, "Menu Pin up to Label");
    assert_eq!(shell.read_with(window, |view, _| view.pinned()), 3);
    right_click(window, "heading Country");
    assert!(is_drawn(window, "You can pin up to 3 columns."));
    assert!(!is_drawn(window, "Menu Pin up to Country"));
    click(window, "Menu Unpin all");
    assert_eq!(shell.read_with(window, |view, _| view.pinned()), 0);
    right_click(window, "heading Label");
    assert!(!is_drawn(window, "Menu Unpin all"));
    click(window, "Menu Choose columns");
    assert!(is_drawn(window, "Column Label On"));
}

fn open_palette(window: &mut VisualTestContext, typed: &str) {
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.run_until_parked();
    window.simulate_input(typed);
    window.run_until_parked();
}

#[gpui::test]
fn the_palette_pins_up_to_a_column_and_unpins_all(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    open_palette(window, "Pin up to Label");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert_eq!(shell.read_with(window, |view, _| view.pinned()), 3);
    open_palette(window, "Pin up to");
    assert!(is_drawn(window, "Command Pin up to Address"));
    assert!(!is_drawn(window, "Command Pin up to Label"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    open_palette(window, "Unpin all");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert_eq!(shell.read_with(window, |view, _| view.pinned()), 0);
    open_palette(window, "Unpin all");
    assert!(!is_drawn(window, "Command Unpin all"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    click(window, "History");
    open_palette(window, "Pin up to");
    assert!(!is_drawn(window, "Command Pin up to Address"));
}

#[gpui::test]
fn the_chooser_arrows_move_a_column_left_or_right_and_it_is_remembered(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    let left = |opened: &mut VisualTestContext, text: &'static str| {
        opened
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .left()
    };
    let top = |opened: &mut VisualTestContext, text: &'static str| {
        opened
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .top()
    };
    assert!(left(window, "heading Traffic") < left(window, "heading Label"));
    click(window, "Columns");
    assert!(is_drawn(window, "Move Address left"));
    click(window, "Move Address left");
    assert!(top(window, "Column Address On") < top(window, "Column Traffic On"));
    click(window, "Move Label left");
    assert!(top(window, "Column Label On") < top(window, "Column Traffic On"));
    assert!(left(window, "heading Label") < left(window, "heading Traffic"));
    let saved = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices()
    });
    let word = |text| WindowWord::parse(text).expect("a word");
    assert_eq!(saved.get(&word("column-place-label")), Some(&word("1")));
    assert_eq!(saved.get(&word("column-place-traffic")), Some(&word("2")));
    click(window, "Move Label right");
    click(window, "Move Label right");
    assert!(left(window, "heading Country") < left(window, "heading Label"));
}

#[gpui::test]
fn reset_puts_a_moved_column_back_in_the_first_order_also_after_a_restart(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    click(window, "Columns");
    click(window, "Move Label left");
    assert_eq!(
        drawn_order(window),
        [
            "heading Address",
            "heading Label",
            "heading Traffic",
            "heading Country"
        ]
    );
    click(window, "Reset");
    assert_eq!(drawn_order(window), FIRST_ORDER);
    refresh(&shell, window);
    shell.update(window, |view, _| view.engine_mut().stop());
    let (_, reopened) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    assert_eq!(drawn_order(reopened), FIRST_ORDER);
}

fn drawn_order(window: &mut VisualTestContext) -> [&'static str; 4] {
    let mut headings = FIRST_ORDER.map(|heading| {
        let bounds = window
            .debug_bounds(heading)
            .unwrap_or_else(|| panic!("{heading} is drawn"));
        (f32::from(bounds.left()), heading)
    });
    headings.sort_by(|(one, _), (other, _)| one.total_cmp(other));
    headings.map(|(_, heading)| heading)
}

#[gpui::test]
fn the_heading_menu_shows_each_shortcut_and_its_key_picks_the_entry(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[GOOGLE])), 1);
    let row = |opened: &mut VisualTestContext| {
        f32::from(
            opened
                .debug_bounds("Address of 8.8.8.8: 8.8.8.8")
                .expect("the row is drawn")
                .size
                .height,
        )
    };
    let first = row(window);
    right_click(window, "heading Label");
    assert!(is_drawn(window, ZOOM_KEYS));
    assert!(is_drawn(window, LARGER_KEYS));
    window.simulate_keystrokes(Keys::Larger.binding(System::CURRENT));
    window.run_until_parked();
    assert!(!is_drawn(window, "Menu Choose columns"));
    assert!(row(window) > first);
    right_click(window, "heading Label");
    assert!(is_drawn(window, "Packets/s"));
    click(window, "Menu Zoom table");
    assert!(!is_drawn(window, "Menu Choose columns"));
    assert!(!is_drawn(window, "Packets/s"));
}
