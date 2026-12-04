use super::{Number, Pull};
use crate::keymap::Keys;
use crate::palette::System;
use crate::shell::Shell;
use crate::tests::{capturing, click, engine_keeping, hearing, is_drawn};
use gpui::{Entity, Modifiers, MouseButton, TestAppContext, VisualTestContext, point, px};
use sniffer_engine::testing::Scratch;
use std::net::{IpAddr, Ipv4Addr};

const ROW: &str = "Address of 8.8.8.8: 8.8.8.8";
const FIELD: &str = "Text size 13";

#[test]
fn a_pull_steps_once_per_line_up_or_down_and_keeps_the_remainder() {
    let mut pull = Pull::from(Number::TextSize, 300.0);
    assert_eq!(pull.steps_to(290.0, 20.0), 0);
    assert_eq!(pull.steps_to(270.0, 20.0), 1);
    assert_eq!(pull.steps_to(210.0, 20.0), 3);
    assert_eq!(pull.steps_to(260.0, 20.0), -2);
    assert_eq!(pull.steps_to(261.0, 20.0), 0);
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

fn row_height(window: &mut VisualTestContext) -> f32 {
    let row = window.debug_bounds(ROW).expect("the row is drawn");
    f32::from(row.size.height)
}

fn press(window: &mut VisualTestContext, keys: &str) {
    window.simulate_keystrokes(keys);
    window.run_until_parked();
}

fn type_size(window: &mut VisualTestContext, shown: &'static str, text: &str) {
    click(window, shown);
    press(window, "end backspace backspace backspace backspace");
    window.simulate_input(text);
    press(window, "enter");
}

fn open_table_settings(window: &mut VisualTestContext) {
    press(window, Keys::Settings.binding(System::CURRENT));
    click(window, "Table");
}

#[gpui::test]
fn the_text_size_field_takes_typing_up_and_down_its_arrows_and_clamps_what_is_typed(
    app: &mut TestAppContext,
) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[peer])), 1);
    let first = row_height(window);
    open_table_settings(window);
    assert!(is_drawn(window, "Setting Text size"));
    assert!(is_drawn(window, "Sets the size of the text in the tables."));
    type_size(window, FIELD, "17");
    assert!(is_drawn(window, "Text size 17"));
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("17"));
    press(window, "up");
    assert!(is_drawn(window, "Text size 18"));
    press(window, "down down");
    assert!(is_drawn(window, "Text size 16"));
    click(window, "Increase Text size");
    assert!(is_drawn(window, "Text size 17"));
    click(window, "Decrease Text size");
    click(window, "Decrease Text size");
    assert!(is_drawn(window, "Text size 15"));
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("15"));
    type_size(window, "Text size 15", "99");
    assert!(is_drawn(window, "Text size 29"));
    press(window, "up");
    click(window, "Increase Text size");
    assert!(is_drawn(window, "Text size 29"));
    type_size(window, "Text size 29", "4");
    assert!(is_drawn(window, "Text size 10"));
    type_size(window, "Text size 10", "big");
    assert!(is_drawn(window, "Text size 10"));
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("10"));
    type_size(window, "Text size 10", "16");
    press(window, Keys::Settings.binding(System::CURRENT));
    let larger = row_height(window);
    assert!(larger > first, "{larger} is taller than {first}");
}

#[gpui::test]
fn up_or_down_steps_from_the_size_typed_before_return(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[peer])), 1);
    open_table_settings(window);
    click(window, FIELD);
    press(window, "end backspace backspace");
    window.simulate_input("20");
    press(window, "up");
    assert!(is_drawn(window, "Text size 21"));
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("21"));
    press(window, "end backspace backspace");
    window.simulate_input("big");
    press(window, "down");
    assert!(is_drawn(window, "Text size 20"));
    press(window, "end backspace backspace");
    window.simulate_input("10");
    press(window, "down");
    assert!(is_drawn(window, "Text size 10"));
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("10"));
}

#[gpui::test]
fn dragging_the_text_size_field_up_or_down_steps_it_a_line_at_a_time(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[peer])), 1);
    open_table_settings(window);
    let line = window.update(|drawn, _| f32::from(drawn.line_height()));
    let middle = window
        .debug_bounds(FIELD)
        .expect("the field is drawn")
        .center();
    let at = |lines: f32| point(middle.x, px(f32::from(middle.y) - line * lines));
    window.simulate_mouse_down(middle, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(at(1.5), Some(MouseButton::Left), Modifiers::none());
    window.run_until_parked();
    assert!(is_drawn(window, "Text size 14"));
    window.simulate_mouse_move(at(3.0), Some(MouseButton::Left), Modifiers::none());
    window.run_until_parked();
    assert!(is_drawn(window, "Text size 16"));
    window.simulate_mouse_move(at(-1.0), Some(MouseButton::Left), Modifiers::none());
    window.run_until_parked();
    assert!(is_drawn(window, "Text size 12"));
    window.simulate_mouse_up(at(-1.0), MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(at(4.0), None, Modifiers::none());
    window.run_until_parked();
    assert!(is_drawn(window, "Text size 12"));
    assert_eq!(saved_text_size(&shell, window).as_deref(), Some("12"));
}

#[gpui::test]
fn the_text_size_keys_and_its_reset_move_the_field_too(app: &mut TestAppContext) {
    let peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let scratch = Scratch::new();
    let (_, window) = capturing(app, engine_keeping(&scratch, hearing(&[peer])), 1);
    press(window, Keys::Larger.binding(System::CURRENT));
    press(window, Keys::Larger.binding(System::CURRENT));
    open_table_settings(window);
    assert!(is_drawn(window, "Text size 15"));
    let middle = window
        .debug_bounds("Setting Text size")
        .expect("the row is drawn")
        .center();
    window.simulate_mouse_move(middle, None, Modifiers::none());
    window.run_until_parked();
    click(window, "Reset Text size");
    assert!(is_drawn(window, FIELD));
    press(window, Keys::Smaller.binding(System::CURRENT));
    assert!(is_drawn(window, "Text size 12"));
}
