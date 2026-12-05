use crate::tests::{
    activate, capturing, click, engine, engine_keeping, hearing, is_drawn, is_painted, label,
    listed, refresh, save,
};
use gpui::{
    Entity, Modifiers, MouseButton, ScrollDelta, ScrollEvent, TestAppContext, VisualTestContext,
    point, px, size,
};
use sniffer_engine::hiding::Target;
use sniffer_engine::location::AsNumber;
use sniffer_engine::testing::Scratch;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use crate::keymap::{Choice, Combination, Keys};
use crate::palette::{PageNumber, System};
use crate::settings::Change;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tokens::{Accent, Appearance, Tokens};

const RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const AWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const ROW: &str = "Address of 8.8.8.8: 8.8.8.8";
const QUAD: &str = "Address of 9.9.9.9: 9.9.9.9";
const CLOUDFLARE: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
const ONES: &str = "Address of 1.1.1.1: 1.1.1.1";
const COPY_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Copy address \u{2318}C"
} else {
    "Keys Copy address Ctrl+C"
};
const LABEL_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Label \u{21E7}\u{2318}L"
} else {
    "Keys Label Ctrl+Shift+L"
};
const JOINED_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Show Joined \u{2318}2"
} else {
    "Keys Show Joined Ctrl+2"
};
const SIDEBAR_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Hide sidebar \u{2318}/"
} else {
    "Keys Hide sidebar Ctrl+/"
};
const VALUE_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Copy port \u{2318}C"
} else {
    "Keys Copy port Ctrl+C"
};
const DOCUMENTATION: &str = "Address of 203.0.113.9: 203.0.113.9";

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
        "Menu Copy row",
        "Menu Label",
        "Menu Add to list\u{2026}",
        "Menu Show only this country",
        "Menu Show only this network",
        "Menu Hide this address",
        "Menu Hide this network",
    ] {
        assert!(is_drawn(window, entry), "{entry} is drawn");
    }
    assert!(is_drawn(window, COPY_KEYS), "an entry shows its key");
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(
        !is_drawn(window, "Menu Hide this address"),
        "escape closes the menu"
    );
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
fn add_to_list_in_the_menu_ticks_the_peers_lists_and_saves_the_ticks(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(
        &shell,
        window,
        vec![listed(RESOLVER, "Friends"), listed(AWAY, "Avoid")],
    );
    right_click(window, ROW);
    click(window, "Menu Add to list\u{2026}");
    assert!(is_drawn(window, "Title Add to list"));
    assert!(is_drawn(window, "Field Filter lists"));
    assert!(is_drawn(window, "Ticked Friends"));
    assert!(is_drawn(window, "Unticked Avoid"));
    assert!(is_drawn(window, "Confirm Save lists"));
    assert!(is_drawn(window, "Save lists 1 ticked"));
    window.simulate_keystrokes("enter down enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Unticked Friends"));
    assert!(is_drawn(window, "Ticked Avoid"));
    assert!(is_drawn(window, "Save lists 1 ticked"));
    assert_eq!(
        lists_of(&shell, window, RESOLVER),
        BTreeSet::from(["Friends".to_owned()]),
        "nothing changes before the confirm"
    );
    window.simulate_keystrokes("secondary-enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert!(!is_drawn(window, "Title Add to list"));
    assert_eq!(
        lists_of(&shell, window, RESOLVER),
        BTreeSet::from(["Avoid".to_owned()])
    );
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
    assert!(is_drawn(window, "Count 1"));
    right_click(window, ROW);
    click(window, "Menu Hide this address");
    assert!(!is_drawn(window, "Count 1"));
    assert!(is_drawn(window, "Hidden 1"));
    click(window, "Hidden 1");
    right_click(window, ROW);
    assert!(
        !is_drawn(window, "Menu Hide this address"),
        "a hidden peer has no Hide"
    );
}

fn select_too(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    let secondary = window.update(|_, application| Modifiers::secondary_key(application));
    window.simulate_click(middle, secondary);
    window.run_until_parked();
}

#[gpui::test]
fn hide_in_the_menu_hides_every_selected_row(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[RESOLVER, AWAY, CLOUDFLARE])),
        3,
    );
    assert!(is_drawn(window, "Count 3"));
    click(window, ROW);
    select_too(window, QUAD);
    select_too(window, ONES);
    right_click(window, QUAD);
    click(window, "Menu Hide this address");
    assert!(!is_drawn(window, ROW));
    assert!(!is_drawn(window, QUAD));
    assert!(!is_drawn(window, ONES));
    assert!(is_drawn(window, "Hidden 3"));
    click(window, "Hidden 3");
    assert!(is_drawn(window, ROW));
    assert!(is_drawn(window, QUAD));
    assert!(is_drawn(window, ONES));
}

#[gpui::test]
fn hiding_selected_rows_names_how_many_are_game_servers_and_hides_all_when_confirmed(
    app: &mut TestAppContext,
) {
    let relay = IpAddr::V4(Ipv4Addr::new(155, 133, 224, 10));
    let relay_row = "Address of 155.133.224.10: 155.133.224.10";
    let question = "1 of the 3 selected addresses is in Valve (AS32590), a Game server network. Game relays live there, and a player behind a relay shows only as that relay.";
    let scratch = Scratch::new();
    let (_, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[RESOLVER, AWAY, relay])),
        3,
    );
    click(window, ROW);
    select_too(window, QUAD);
    select_too(window, relay_row);
    right_click(window, ROW);
    click(window, "Menu Hide this address");
    assert!(is_drawn(window, question));
    assert!(
        is_drawn(window, "Count 3"),
        "nothing hides before the answer"
    );
    click(window, "Hide anyway");
    assert!(!is_drawn(window, question));
    assert!(is_drawn(window, "Hidden 3"));
}

#[gpui::test]
fn shift_f10_opens_no_menu_while_the_selected_row_is_not_listed(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER, AWAY])), 2);
    click(window, QUAD);
    for place in ["Devices", "All saved"] {
        click(window, place);
        window.simulate_keystrokes("shift-f10");
        window.run_until_parked();
        assert!(!is_drawn(window, "Menu Copy address"), "{place}");
    }
    click(window, "Everyone");
    window.simulate_keystrokes("shift-f10");
    window.run_until_parked();
    assert!(is_drawn(window, "Menu Copy address"));
}

#[gpui::test]
fn shift_f10_opens_the_selected_row_menu_under_the_row(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER, AWAY])), 2);
    window.simulate_keystrokes("shift-f10");
    window.run_until_parked();
    assert!(!is_drawn(window, "Menu Copy address"), "no row is selected");
    click(window, QUAD);
    window.simulate_keystrokes("shift-f10");
    window.run_until_parked();
    for entry in [
        "Menu Copy address",
        "Menu Copy row",
        "Menu Label",
        "Menu Add to list\u{2026}",
        "Menu Show only this country",
        "Menu Show only this network",
        "Menu Hide this address",
        "Menu Hide this network",
    ] {
        assert!(is_drawn(window, entry), "{entry}");
    }
    let row = window.debug_bounds(QUAD).expect("the row is drawn");
    let first = window
        .debug_bounds("Menu Copy address")
        .expect("the menu is drawn");
    assert!(first.top() >= row.top(), "the menu opens at the row");
    click(window, "Menu Copy address");
    assert_eq!(
        window.read_from_clipboard().and_then(|item| item.text()),
        Some("9.9.9.9".to_owned())
    );
}

#[gpui::test]
fn hide_without_a_notebook_says_why(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    click(window, "Menu Hide this address");
    assert!(is_drawn(
        window,
        "Sniffer didn't hide 8.8.8.8. Sniffer can't find its folders, so it can't open your notebook."
    ));
    assert!(is_drawn(window, "Count 1"));
}

#[gpui::test]
fn a_saved_person_has_the_same_menu(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(&shell, window, vec![label(AWAY, "Quad")]);
    click(window, "All saved");
    right_click(window, "Label of 9.9.9.9: Quad");
    click(window, "Menu Add to list\u{2026}");
    window.simulate_input("Crew");
    window.run_until_parked();
    assert!(is_drawn(window, "Row New list \u{201C}Crew\u{201D}"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Ticked Crew"));
    window.simulate_keystrokes("secondary-enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(
        lists_of(&shell, window, AWAY),
        BTreeSet::from(["Crew".to_owned()])
    );
}

#[gpui::test]
fn show_only_this_country_filters_the_table_to_the_country_of_the_row(app: &mut TestAppContext) {
    let documentation = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER, documentation])), 2);
    right_click(window, ROW);
    click(window, "Menu Show only this country");
    assert!(is_drawn(window, ROW));
    assert!(!is_drawn(window, DOCUMENTATION));
}

#[gpui::test]
fn show_only_this_network_filters_the_table_to_the_network_of_the_row(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER, AWAY])), 2);
    assert!(is_drawn(window, QUAD));
    right_click(window, QUAD);
    click(window, "Menu Show only this network");
    assert!(is_drawn(window, QUAD));
    assert!(!is_drawn(window, ROW));
}

#[gpui::test]
fn hide_this_network_adds_a_network_rule_and_moves_the_peer_to_hidden(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    click(window, "Menu Hide this network");
    assert!(is_drawn(window, "Hidden 1"));
    let rules = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .rules()
            .expect("the rules read")
    });
    assert_eq!(
        rules
            .into_iter()
            .map(|rule| rule.target)
            .collect::<Vec<_>>(),
        vec![Target::Network(AsNumber(15_169))]
    );
    click(window, "Hidden 1");
    right_click(window, ROW);
    assert!(!is_drawn(window, "Menu Hide this network"));
    assert!(!is_drawn(window, "Menu Hide this address"));
}

#[gpui::test]
fn copy_row_copies_the_cells_of_each_selected_row_in_table_order(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER, AWAY])), 2);
    right_click(window, ROW);
    click(window, "Menu Copy row");
    let copied = window
        .read_from_clipboard()
        .and_then(|item| item.text())
        .expect("a row is copied");
    assert_eq!(
        copied,
        "8.8.8.8\t\tUnited States\tGoogle LLC\t0\t0\tUnknown"
    );
    let middle = window
        .debug_bounds(QUAD)
        .expect("the row is drawn")
        .center();
    let secondary = window.update(|_, application| Modifiers::secondary_key(application));
    window.simulate_click(middle, secondary);
    window.run_until_parked();
    right_click(window, QUAD);
    click(window, "Menu Copy row");
    let both = window
        .read_from_clipboard()
        .and_then(|item| item.text())
        .expect("rows are copied");
    let lines: Vec<&str> = both.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().any(|line| line.starts_with("8.8.8.8\t")));
    assert!(lines.iter().any(|line| line.starts_with("9.9.9.9\t")));
}

#[gpui::test]
fn copy_address_in_the_menu_copies_the_real_address_while_hide_addresses_is_on(
    app: &mut TestAppContext,
) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    click(window, "Settings");
    click(window, "Hide addresses Off");
    click(window, "Back");
    let covered = "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}";
    let row: &'static str = format!("Address of 8.8.8.8: {covered}").leak();
    right_click(window, row);
    click(window, "Menu Copy address");
    assert_eq!(
        window.read_from_clipboard().and_then(|item| item.text()),
        Some("8.8.8.8".to_owned())
    );
    assert!(is_drawn(window, row));
}

#[gpui::test]
fn copy_row_covers_the_address_while_hide_addresses_is_on(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    click(window, "Settings");
    click(window, "Hide addresses Off");
    click(window, "Back");
    let covered = "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}";
    let row: &'static str = format!("Address of 8.8.8.8: {covered}").leak();
    right_click(window, row);
    click(window, "Menu Copy row");
    let copied = window
        .read_from_clipboard()
        .and_then(|item| item.text())
        .expect("a row is copied");
    assert!(copied.starts_with(&format!("{covered}\t")));
    assert!(!copied.contains("8.8.8.8"));
}

#[gpui::test]
fn hiding_a_game_server_address_asks_first_and_hides_it_only_when_confirmed(
    app: &mut TestAppContext,
) {
    let relay = IpAddr::V4(Ipv4Addr::new(155, 133, 224, 10));
    let relay_row = "Address of 155.133.224.10: 155.133.224.10";
    let question = "155.133.224.10 is in Valve (AS32590), a Game server network. Game relays live there, and a player behind a relay shows only as that relay.";
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[relay])), 1);
    right_click(window, relay_row);
    click(window, "Menu Hide this address");
    assert!(is_drawn(window, question));
    assert!(
        is_drawn(window, "Count 1"),
        "nothing hides before the answer"
    );
    click(window, "Cancel");
    assert!(!is_drawn(window, question));
    assert!(is_drawn(window, "Count 1"));
    right_click(window, relay_row);
    click(window, "Menu Hide this address");
    click(window, "Hide anyway");
    assert!(!is_drawn(window, question));
    assert!(is_drawn(window, "Hidden 1"));
    let rules = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .rules()
            .expect("the rules read")
    });
    assert_eq!(
        rules
            .into_iter()
            .map(|rule| rule.target)
            .collect::<Vec<_>>(),
        vec![Target::Address(relay)]
    );
}

#[gpui::test]
fn hiding_a_game_server_network_asks_first(app: &mut TestAppContext) {
    let relay = IpAddr::V4(Ipv4Addr::new(155, 133, 224, 10));
    let scratch = Scratch::new();
    let (_, window) = capturing(app, engine_keeping(&scratch, hearing(&[relay])), 1);
    right_click(window, "Address of 155.133.224.10: 155.133.224.10");
    click(window, "Menu Hide this network");
    assert!(is_drawn(
        window,
        "Network AS32590 covers Valve (AS32590), a Game server network. Game relays live there, and a player behind a relay shows only as that relay."
    ));
    click(window, "Hide anyway");
    assert!(is_drawn(window, "Hidden 1"));
}

#[gpui::test]
fn the_hide_question_covers_the_address_while_hide_addresses_is_on(app: &mut TestAppContext) {
    let relay = IpAddr::V4(Ipv4Addr::new(155, 133, 224, 10));
    let covered = "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}";
    let scratch = Scratch::new();
    let (_, window) = capturing(app, engine_keeping(&scratch, hearing(&[relay])), 1);
    click(window, "Settings");
    click(window, "Hide addresses Off");
    click(window, "Back");
    let row: &'static str = format!("Address of 155.133.224.10: {covered}").leak();
    right_click(window, row);
    click(window, "Menu Hide this address");
    let question: &'static str = format!("{covered} is in Valve (AS32590), a Game server network. Game relays live there, and a player behind a relay shows only as that relay.").leak();
    assert!(is_drawn(window, question));
}

#[gpui::test]
fn the_shortcuts_work_after_a_menu_choice(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    click(window, "Menu Copy address");
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.run_until_parked();
    assert!(is_drawn(window, "Command Copy address"));
}

#[gpui::test]
fn the_row_menu_shows_a_key_set_for_an_entry(app: &mut TestAppContext) {
    let (shell, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    assert!(is_drawn(window, "Menu Label"));
    assert!(!is_drawn(window, LABEL_KEYS), "Label has no key at first");
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    let label_keys = if cfg!(target_os = "macos") {
        "cmd-shift-l"
    } else {
        "ctrl-shift-l"
    };
    let chosen = Combination::parse(label_keys).expect("a key GPUI reads");
    shell.update_in(window, |view, drawn, view_context| {
        let change = Change::Shortcut(Keys::Label, Some(Choice::Changed(chosen)));
        view.change_setting(change, drawn, view_context);
    });
    right_click(window, ROW);
    assert!(is_drawn(window, LABEL_KEYS));
}

#[gpui::test]
fn a_menu_closes_when_the_window_loses_focus(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    window.update(|focused, _| focused.activate_window());
    window.run_until_parked();
    right_click(window, ROW);
    assert!(is_drawn(window, "Menu Copy address"));
    window.deactivate_window();
    assert!(!is_drawn(window, "Menu Copy address"));
    assert!(is_drawn(window, "Close details"), "the row stays selected");
}

#[gpui::test]
fn a_question_stays_when_the_window_loses_focus(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(&shell, window, vec![listed(AWAY, "Friends")]);
    window.update(|focused, _| focused.activate_window());
    window.run_until_parked();
    right_click(window, "Friends");
    click(window, "Menu Delete list");
    assert!(is_drawn(
        window,
        "Delete Friends? The 1 person on it keeps their label, note and other lists."
    ));
    window.deactivate_window();
    assert!(is_drawn(
        window,
        "Delete Friends? The 1 person on it keeps their label, note and other lists."
    ));
}

#[gpui::test]
fn an_open_menu_follows_a_change_to_dark(app: &mut TestAppContext) {
    let (shell, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    let [light, dark] = [Appearance::Light, Appearance::Dark]
        .map(|appearance| Tokens::of(appearance, Accent::default()).background);
    assert!(is_painted(window, "Popup", light));
    shell.update(window, |view, view_context| {
        view.follow(Appearance::Dark, view_context);
    });
    window.run_until_parked();
    assert!(is_drawn(window, "Menu Copy address"), "the menu stays open");
    assert!(is_painted(window, "Popup", dark));
}

#[gpui::test]
fn a_row_menu_entrys_shortcut_picks_the_entry(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    window.simulate_keystrokes(Keys::Copy.binding(System::CURRENT));
    window.run_until_parked();
    assert!(!is_drawn(window, "Menu Copy address"), "the menu closes");
    assert_eq!(
        window.read_from_clipboard().and_then(|item| item.text()),
        Some("8.8.8.8".to_owned())
    );
}

#[gpui::test]
fn a_shortcut_set_for_an_entry_picks_it_while_the_menu_is_open(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    let chosen = Combination::parse("alt-h").expect("a key GPUI reads");
    shell.update_in(window, |view, drawn, view_context| {
        let change = Change::Shortcut(Keys::Hide, Some(Choice::Changed(chosen)));
        view.change_setting(change, drawn, view_context);
    });
    assert!(is_drawn(window, "Count 1"));
    right_click(window, ROW);
    window.simulate_keystrokes("alt-h");
    window.run_until_parked();
    refresh(&shell, window);
    assert!(!is_drawn(window, "Menu Hide this address"));
    assert!(!is_drawn(window, "Count 1"));
}

#[gpui::test]
fn a_sidebar_rows_menu_shows_its_page_key_and_the_key_picks_it(app: &mut TestAppContext) {
    let (shell, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    right_click(window, "Joined");
    assert!(is_drawn(window, JOINED_KEYS));
    assert!(is_drawn(window, SIDEBAR_KEYS));
    let page = Keys::Page(PageNumber::Two).binding(System::CURRENT);
    window.simulate_keystrokes(page);
    window.run_until_parked();
    assert!(!is_drawn(window, "Menu Show Joined"));
    assert!(shell.read_with(window, |view, _| *view.place() == Place::Joined));
}

#[gpui::test]
fn a_values_menu_shows_the_copy_key_and_the_key_copies_the_value(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    click(window, ROW);
    right_click(window, "Details Port: UDP 3074");
    assert!(is_drawn(window, VALUE_KEYS));
    window.simulate_keystrokes(Keys::Copy.binding(System::CURRENT));
    window.run_until_parked();
    assert!(!is_drawn(window, "Menu Copy port"));
    assert_eq!(
        window.read_from_clipboard().and_then(|item| item.text()),
        Some("UDP 3074".to_owned())
    );
}

fn is_inside_popup(window: &mut VisualTestContext, text: &'static str) -> bool {
    let list = window.debug_bounds("Popup").expect("a popup is open");
    let row = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"));
    row.top() >= list.top() && row.bottom() <= list.bottom()
}

fn scroll_popup(window: &mut VisualTestContext, lines: f32) {
    let middle = window
        .debug_bounds("Popup")
        .expect("a popup is open")
        .center();
    window.simulate_event(ScrollEvent {
        position: middle,
        delta: ScrollDelta::Lines(point(0.0, lines)),
        ..ScrollEvent::default()
    });
    window.run_until_parked();
}

#[gpui::test]
fn a_menu_taller_than_the_window_scrolls(app: &mut TestAppContext) {
    let (shell, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    window.simulate_resize(size(px(900.0), px(160.0)));
    shell.update_in(window, |view, drawn, view_context| {
        view.open_menu(RESOLVER, point(px(300.0), px(60.0)), drawn, view_context);
    });
    window.run_until_parked();
    let popup = window.debug_bounds("Popup").expect("the menu is open");
    assert!(popup.top() >= px(0.0) && popup.bottom() <= px(160.0));
    assert!(is_inside_popup(window, "Menu Copy address"));
    assert!(!is_inside_popup(window, "Menu Hide this network"));
    scroll_popup(window, -40.0);
    assert!(is_inside_popup(window, "Menu Hide this network"));
    assert!(!is_inside_popup(window, "Menu Copy address"));
}

#[gpui::test]
fn a_long_filter_list_scrolls_the_highlighted_field_into_view(app: &mut TestAppContext) {
    let (shell, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    window.simulate_resize(size(px(900.0), px(160.0)));
    shell.update_in(window, |view, drawn, view_context| {
        view.open_filter(None, drawn, view_context);
    });
    window.run_until_parked();
    assert!(!is_inside_popup(window, "Filter Seen before"));
    window.simulate_keystrokes(&["down"; 6].join(" "));
    window.run_until_parked();
    assert!(is_inside_popup(window, "Highlighted Seen before"));
    assert!(
        is_inside_popup(window, "Field Search filters"),
        "the field stays"
    );
}

#[gpui::test]
fn the_column_chooser_scrolls_under_its_buttons(app: &mut TestAppContext) {
    let (shell, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    window.simulate_resize(size(px(900.0), px(300.0)));
    shell.update_in(window, Shell::open_columns);
    window.run_until_parked();
    assert!(!is_inside_popup(window, "Column Note Off"));
    scroll_popup(window, -80.0);
    assert!(is_inside_popup(window, "Column Note Off"));
}

fn press(window: &mut VisualTestContext, keys: &str) {
    window.simulate_keystrokes(keys);
    window.run_until_parked();
}

#[gpui::test]
fn typed_letters_jump_through_the_entries_that_start_with_them(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    press(window, "h");
    assert!(is_drawn(window, "Highlighted Hide this address"));
    press(window, "h");
    assert!(is_drawn(window, "Highlighted Hide this network"));
    press(window, "x");
    assert!(is_drawn(window, "Highlighted Hide this network"));
    press(window, "shift-h");
    assert!(is_drawn(window, "Highlighted Hide this address"));
    activate(window, "enter");
    refresh(&shell, window);
    assert!(!is_drawn(window, "Menu Hide this address"));
    assert!(!is_drawn(window, "Count 1"));
}

#[gpui::test]
fn the_arrows_tab_and_the_list_keys_move_through_a_menu(app: &mut TestAppContext) {
    let (_, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    right_click(window, ROW);
    for (keys, highlighted) in [
        ("down", "Highlighted Copy address"),
        ("down", "Highlighted Copy row"),
        ("ctrl-n", "Highlighted Label"),
        ("ctrl-p", "Highlighted Copy row"),
        ("tab", "Highlighted Label"),
        ("shift-tab", "Highlighted Copy row"),
        ("up", "Highlighted Copy address"),
        ("end", "Highlighted Hide this network"),
        ("home", "Highlighted Copy address"),
    ] {
        press(window, keys);
        assert!(is_drawn(window, highlighted), "{keys}: {highlighted}");
    }
    press(window, "escape");
    assert!(!is_drawn(window, "Menu Copy address"));
    press(window, Keys::Copy.binding(System::CURRENT));
    assert_eq!(
        window.read_from_clipboard().and_then(|item| item.text()),
        Some("8.8.8.8".to_owned()),
        "the keys work after the highlighted menu closes"
    );
    right_click(window, ROW);
    press(window, "up");
    assert!(is_drawn(window, "Highlighted Hide this network"));
}

#[gpui::test]
fn a_letter_goes_to_a_menu_opened_while_typing_in_the_search_field(app: &mut TestAppContext) {
    let (shell, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    click(window, "Field Search");
    shell.update_in(window, Shell::open_columns);
    window.run_until_parked();
    press(window, "n");
    assert!(is_drawn(window, "Highlighted Network"));
    activate(window, "space");
    assert!(is_drawn(window, "Column Network Off"), "the chooser stays");
    assert!(
        is_drawn(window, "Address of 8.8.8.8: 8.8.8.8"),
        "nothing is searched"
    );
}

#[gpui::test]
fn the_keyboard_scrolls_a_long_menu_to_the_highlighted_entry(app: &mut TestAppContext) {
    let (shell, window) = capturing(app, engine(hearing(&[RESOLVER])), 1);
    window.simulate_resize(size(px(900.0), px(160.0)));
    shell.update_in(window, |view, drawn, view_context| {
        view.open_menu(RESOLVER, point(px(300.0), px(60.0)), drawn, view_context);
    });
    window.run_until_parked();
    press(window, "end");
    assert!(is_inside_popup(window, "Highlighted Hide this network"));
    press(window, "c");
    assert!(is_inside_popup(window, "Highlighted Copy address"));
}
