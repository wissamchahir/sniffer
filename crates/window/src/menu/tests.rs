use crate::tests::{
    capturing, click, engine, engine_keeping, hearing, is_drawn, label, listed, refresh, save,
};
use gpui::{Entity, Modifiers, MouseButton, TestAppContext, VisualTestContext};
use sniffer_engine::storage::{Edit, ListColor, ListName};
use sniffer_engine::testing::Scratch;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use crate::shell::Shell;

const RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const AWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const ROW: &str = "Address of 8.8.8.8: 8.8.8.8";

fn right_click(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_mouse_down(middle, MouseButton::Right, Modifiers::none());
    window.simulate_mouse_up(middle, MouseButton::Right, Modifiers::none());
    window.run_until_parked();
}

fn lists_of(shell: &Entity<Shell>, window: &VisualTestContext, peer: IpAddr) -> BTreeSet<String> {
    shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .notes(peer)
            .expect("the notebook reads")
            .lists
    })
}

#[gpui::test]
fn a_session_row_menu_offers_each_action(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(&shell, window, vec![listed(AWAY, "Friends")]);
    right_click(window, ROW);
    for entry in [
        "Menu Copy address",
        "Menu Label",
        "Menu Add to Friends",
        "Menu Add to a new list",
        "Menu Hide",
    ] {
        assert!(is_drawn(window, entry), "{entry} is drawn");
    }
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Menu Hide"), "escape closes the menu");
    assert!(is_drawn(window, "Close details"), "the row stays selected");
}

#[gpui::test]
fn copy_address_in_the_menu_copies_it(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    click(window, "Menu Copy address");
    assert_eq!(
        window.read_from_clipboard().and_then(|item| item.text()),
        Some("8.8.8.8".to_owned())
    );
    assert!(!is_drawn(window, "Menu Copy address"));
}

#[gpui::test]
fn a_list_in_the_menu_adds_the_peer_then_removes_it(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(&shell, window, vec![listed(AWAY, "Friends")]);
    right_click(window, ROW);
    click(window, "Menu Add to Friends");
    refresh(&shell, window);
    assert_eq!(
        lists_of(&shell, window, RESOLVER),
        BTreeSet::from(["Friends".to_owned()])
    );
    right_click(window, ROW);
    click(window, "Menu Remove from Friends");
    refresh(&shell, window);
    assert_eq!(lists_of(&shell, window, RESOLVER), BTreeSet::new());
}

#[gpui::test]
fn a_list_in_the_menu_shows_the_color_of_the_list(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(
        &shell,
        window,
        vec![
            listed(AWAY, "Friends"),
            Edit::ColorList {
                list: ListName::parse("Friends").expect("a list name"),
                color: ListColor::Pink,
            },
        ],
    );
    right_click(window, ROW);
    assert!(is_drawn(window, "Mark Friends pink"));
}

#[gpui::test]
fn label_in_the_menu_types_into_the_label_field(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    click(window, "Menu Label");
    window.simulate_input("Rival");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert!(is_drawn(window, "Label of 8.8.8.8: Rival"));
}

#[gpui::test]
fn hide_in_the_menu_moves_the_peer_to_hidden(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    assert!(is_drawn(window, "Everyone 1"));
    right_click(window, ROW);
    click(window, "Menu Hide");
    assert!(is_drawn(window, "Everyone 0"));
    assert!(is_drawn(window, "Hidden 1"));
    click(window, "Hidden 1");
    right_click(window, ROW);
    assert!(!is_drawn(window, "Menu Hide"), "a hidden peer has no Hide");
}

#[gpui::test]
fn hide_without_a_notebook_says_why(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    click(window, "Menu Hide");
    assert!(is_drawn(
        window,
        "Sniffer didn't hide 8.8.8.8. Sniffer can't find its folders, so it can't open your notebook."
    ));
    assert!(is_drawn(window, "Everyone 1"));
}

#[gpui::test]
fn a_saved_person_has_the_same_menu(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(&shell, window, vec![label(AWAY, "Quad")]);
    click(window, "All saved");
    right_click(window, "Label of 9.9.9.9: Quad");
    click(window, "Menu Add to a new list");
    window.simulate_input("Crew");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(
        lists_of(&shell, window, AWAY),
        BTreeSet::from(["Crew".to_owned()])
    );
}
