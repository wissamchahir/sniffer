use super::{Click, Selection};
use crate::shell::Shell;
use crate::tests::{capturing, click, engine_keeping, hearing, refresh, save};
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
fn a_shift_click_selects_every_row_between_the_focus_and_the_click() {
    let first = after(None, 2, Click::Only);
    let range = after(first, 0, Click::Extend);
    assert_eq!(peers(range.as_ref()), [ORDER[0], ORDER[1], ORDER[2]]);
    assert_eq!(range.as_ref().map(Selection::focus), Some(ORDER[2]));
    let shorter = after(range, 3, Click::Extend);
    assert_eq!(peers(shorter.as_ref()), [ORDER[2], ORDER[3]]);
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
    click(window, "Menu Add to Friends");
    refresh(&shell, window);
    assert_eq!(friends(&shell, window), BTreeSet::from([RESOLVER, QUAD]));
    right_click(window, ROWS[0]);
    click(window, "Menu Remove from Friends");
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
