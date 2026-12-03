use super::{Click, Selection};
use crate::shell::Shell;
use crate::tests::{capturing, click, engine_keeping, hearing, is_drawn, refresh, save};
use gpui::{Entity, Modifiers, MouseButton, TestAppContext, VisualTestContext};
use sniffer_engine::storage::{Edit, ListName};
use sniffer_engine::testing::Scratch;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

const ORDER: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)),
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3)),
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4)),
];

const RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const QUAD: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const CLOUD: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
const ROWS: [&str; 3] = [
    "Address of 8.8.8.8: 8.8.8.8",
    "Address of 9.9.9.9: 9.9.9.9",
    "Address of 1.1.1.1: 1.1.1.1",
];

fn after(current: Option<Selection>, place: usize, click: Click) -> Option<Selection> {
    Selection::after_click(current, ORDER[place], click, &ORDER)
}

fn peers(selection: Option<&Selection>) -> Vec<IpAddr> {
    selection.map_or_else(Vec::new, |chosen| chosen.peers().into_iter().collect())
}

#[test]
fn a_plain_click_selects_only_the_row() {
    let first = after(None, 1, Click::Only);
    let second = after(first, 3, Click::Only);
    assert_eq!(peers(second.as_ref()), [ORDER[3]]);
}

#[test]
fn a_secondary_click_adds_a_row_and_a_second_one_takes_it_off() {
    let first = after(None, 0, Click::Only);
    let both = after(first, 2, Click::Toggle);
    assert_eq!(peers(both.as_ref()), [ORDER[0], ORDER[2]]);
    assert_eq!(both.as_ref().map(Selection::focus), Some(ORDER[2]));
    let back = after(both, 0, Click::Toggle);
    assert_eq!(peers(back.as_ref()), [ORDER[2]]);
    assert_eq!(after(back, 2, Click::Toggle), None);
}

#[test]
fn taking_off_the_focus_moves_it_to_another_selected_row() {
    let first = after(None, 1, Click::Only);
    let both = after(first, 3, Click::Toggle);
    let left = after(both, 3, Click::Toggle);
    assert_eq!(left.as_ref().map(Selection::focus), Some(ORDER[1]));
    assert!(
        left.as_ref()
            .is_some_and(|chosen| !chosen.contains(ORDER[3]))
    );
}

#[test]
fn a_shift_click_moves_the_focus_to_the_click_and_keeps_the_anchor() {
    let first = after(None, 2, Click::Only);
    let range = after(first, 0, Click::Extend);
    assert_eq!(peers(range.as_ref()), [ORDER[0], ORDER[1], ORDER[2]]);
    assert_eq!(range.as_ref().map(Selection::focus), Some(ORDER[0]));
    let shorter = after(range, 3, Click::Extend);
    assert_eq!(peers(shorter.as_ref()), [ORDER[2], ORDER[3]]);
    assert_eq!(shorter.as_ref().map(Selection::focus), Some(ORDER[3]));
}

#[test]
fn a_shift_click_after_a_secondary_click_runs_from_the_row_it_added() {
    let first = after(None, 0, Click::Only);
    let both = after(first, 2, Click::Toggle);
    let range = after(both, 3, Click::Extend);
    assert_eq!(peers(range.as_ref()), [ORDER[2], ORDER[3]]);
}

#[test]
fn a_shift_click_on_a_row_outside_the_order_selects_only_that_row() {
    let first = Some(Selection::one(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    let range = after(first, 1, Click::Extend);
    assert_eq!(
        range.map(|chosen| chosen.peers()),
        Some(BTreeSet::from([ORDER[1]]))
    );
}

fn click_with(window: &mut VisualTestContext, text: &'static str, modifiers: Modifiers) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_click(middle, modifiers);
    window.run_until_parked();
}

fn right_click(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_mouse_down(middle, MouseButton::Right, Modifiers::none());
    window.simulate_mouse_up(middle, MouseButton::Right, Modifiers::none());
    window.run_until_parked();
}

fn friends(shell: &Entity<Shell>, window: &VisualTestContext) -> BTreeSet<IpAddr> {
    shell.read_with(window, |view, _| {
        view.engine()
            .notebook()
            .expect("the notebook reads")
            .lists
            .iter()
            .filter(|(_, names)| names.contains("Friends"))
            .map(|(peer, _)| *peer)
            .collect()
    })
}

fn opened<'app>(
    app: &'app mut TestAppContext,
    scratch: &Scratch,
) -> (Entity<Shell>, &'app mut VisualTestContext) {
    let (shell, window) = capturing(
        app,
        engine_keeping(scratch, hearing(&[RESOLVER, QUAD, CLOUD])),
        3,
    );
    save(
        &shell,
        window,
        vec![Edit::MakeList(
            ListName::parse("Friends").expect("a list name"),
        )],
    );
    (shell, window)
}

#[gpui::test]
fn a_secondary_click_selects_two_rows_that_one_menu_choice_adds_and_removes(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = opened(app, &scratch);
    let secondary = window.update(|_, application| Modifiers::secondary_key(application));
    click_with(window, ROWS[0], Modifiers::none());
    click_with(window, ROWS[1], secondary);
    right_click(window, ROWS[1]);
    click(window, "Menu Add to list\u{2026}");
    assert!(is_drawn(window, "Unticked Friends"));
    window.simulate_keystrokes("enter secondary-enter");
    refresh(&shell, window);
    assert_eq!(friends(&shell, window), BTreeSet::from([RESOLVER, QUAD]));
    right_click(window, ROWS[0]);
    click(window, "Menu Add to list\u{2026}");
    assert!(is_drawn(window, "Ticked Friends"));
    window.simulate_keystrokes("enter secondary-enter");
    refresh(&shell, window);
    assert_eq!(friends(&shell, window), BTreeSet::new());
    click_with(window, ROWS[0], Modifiers::none());
    click(window, "List Friends");
    refresh(&shell, window);
    assert_eq!(friends(&shell, window), BTreeSet::from([RESOLVER]));
}

#[gpui::test]
fn a_shift_click_selects_the_rows_between_for_the_details_list_toggle(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = opened(app, &scratch);
    let mut rows = ROWS.map(|row| {
        let top = window
            .debug_bounds(row)
            .unwrap_or_else(|| panic!("{row} is drawn"))
            .top();
        (top, row)
    });
    rows.sort_by(|first, second| f32::from(first.0).total_cmp(&f32::from(second.0)));
    click_with(window, rows[0].1, Modifiers::none());
    click_with(window, rows[2].1, Modifiers::shift());
    click(window, "List Friends");
    refresh(&shell, window);
    assert_eq!(
        friends(&shell, window),
        BTreeSet::from([RESOLVER, QUAD, CLOUD])
    );
    click(window, "List Friends");
    refresh(&shell, window);
    assert_eq!(friends(&shell, window), BTreeSet::new());
}

fn selected(shell: &Entity<Shell>, window: &VisualTestContext) -> Option<IpAddr> {
    shell.read_with(window, |view, _| view.selected())
}

fn press(window: &mut VisualTestContext, keys: &str) {
    window.simulate_keystrokes(keys);
    window.run_until_parked();
}

fn rows_from_the_top(window: &mut VisualTestContext) -> [(&'static str, IpAddr); 3] {
    let mut rows = [(ROWS[0], RESOLVER), (ROWS[1], QUAD), (ROWS[2], CLOUD)].map(|(row, peer)| {
        let top = window
            .debug_bounds(row)
            .unwrap_or_else(|| panic!("{row} is drawn"))
            .top();
        (top, row, peer)
    });
    rows.sort_by(|first, second| f32::from(first.0).total_cmp(&f32::from(second.0)));
    rows.map(|(_, row, peer)| (row, peer))
}

fn header(peer: IpAddr) -> &'static str {
    format!("Header {peer}").leak()
}

#[gpui::test]
fn a_shift_click_moves_the_details_to_the_clicked_row_and_keeps_the_anchor(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = opened(app, &scratch);
    let [top, middle, bottom] = rows_from_the_top(window);
    click_with(window, top.0, Modifiers::none());
    click_with(window, bottom.0, Modifiers::shift());
    assert!(is_drawn(window, header(bottom.1)));
    assert!(!is_drawn(window, header(top.1)));
    assert_eq!(selected(&shell, window), Some(bottom.1));
    click_with(window, middle.0, Modifiers::shift());
    assert!(is_drawn(window, header(middle.1)));
    right_click(window, middle.0);
    click(window, "Menu Add to list\u{2026}");
    window.simulate_keystrokes("enter secondary-enter");
    refresh(&shell, window);
    assert_eq!(friends(&shell, window), BTreeSet::from([top.1, middle.1]));
}

#[gpui::test]
fn escape_hides_the_details_and_keeps_the_row_then_a_second_escape_clears_it(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = opened(app, &scratch);
    click_with(window, ROWS[0], Modifiers::none());
    assert!(is_drawn(window, "Header 8.8.8.8"));
    press(window, "escape");
    assert!(!is_drawn(window, "Header 8.8.8.8"));
    assert!(!is_drawn(window, "Close details"));
    assert_eq!(selected(&shell, window), Some(RESOLVER));
    press(window, "escape");
    assert_eq!(selected(&shell, window), None);
    assert!(!is_drawn(window, "Header 8.8.8.8"));
}

#[gpui::test]
fn return_or_a_click_on_the_selected_row_opens_the_hidden_details(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = opened(app, &scratch);
    click_with(window, ROWS[0], Modifiers::none());
    press(window, "escape");
    assert!(!is_drawn(window, "Header 8.8.8.8"));
    press(window, "enter");
    assert!(is_drawn(window, "Header 8.8.8.8"));
    press(window, "escape");
    click_with(window, ROWS[0], Modifiers::none());
    assert!(is_drawn(window, "Header 8.8.8.8"));
    assert_eq!(selected(&shell, window), Some(RESOLVER));
}

#[gpui::test]
fn return_with_nothing_selected_opens_no_details(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = opened(app, &scratch);
    press(window, "enter");
    assert_eq!(selected(&shell, window), None);
    assert!(!is_drawn(window, "Close details"));
}

#[gpui::test]
fn a_label_typed_before_escape_is_kept_and_shown_when_the_details_open_again(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = opened(app, &scratch);
    click_with(window, ROWS[0], Modifiers::none());
    click(window, "Field Label");
    window.simulate_input("Resolver");
    window.run_until_parked();
    press(window, "escape");
    press(window, "escape");
    refresh(&shell, window);
    let label = |drawn: &VisualTestContext| {
        shell.read_with(drawn, |view, _| {
            view.engine()
                .notebook()
                .expect("the notebook reads")
                .labels
                .get(&RESOLVER)
                .cloned()
        })
    };
    assert_eq!(label(window).as_deref(), Some("Resolver"));
    press(window, "enter");
    assert!(is_drawn(window, "Header 8.8.8.8"));
    assert_eq!(label(window).as_deref(), Some("Resolver"));
}

#[gpui::test]
fn the_row_menu_acts_on_every_selected_row_with_the_details_hidden(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = opened(app, &scratch);
    let secondary = window.update(|_, application| Modifiers::secondary_key(application));
    click_with(window, ROWS[0], Modifiers::none());
    click_with(window, ROWS[1], secondary);
    press(window, "escape");
    assert!(!is_drawn(window, "Close details"));
    right_click(window, ROWS[0]);
    click(window, "Menu Add to list\u{2026}");
    window.simulate_keystrokes("enter secondary-enter");
    refresh(&shell, window);
    assert_eq!(friends(&shell, window), BTreeSet::from([RESOLVER, QUAD]));
    assert!(!is_drawn(window, "Close details"));
}
