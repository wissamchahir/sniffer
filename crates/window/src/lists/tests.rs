use crate::keymap::Keys;
use crate::palette::System;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tests::{
    capturing, click, engine_keeping, hearing, is_drawn, label, listed, open_on, refresh, save,
};
use crate::wording;
use gpui::{Entity, Modifiers, MouseButton, TestAppContext, VisualTestContext};
use sniffer_engine::storage::{Edit, EditError, ListColor, ListName, Problem};
use sniffer_engine::testing::{FRIEND, Scratch, TestCapture};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

const CREW: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
const RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const QUAD: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const RESOLVER_ROW: &str = "Address of 8.8.8.8: 8.8.8.8";
const QUAD_ROW: &str = "Address of 9.9.9.9: 9.9.9.9";

fn right_click(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    window.simulate_mouse_down(middle, MouseButton::Right, Modifiers::none());
    window.simulate_mouse_up(middle, MouseButton::Right, Modifiers::none());
    window.run_until_parked();
}

fn reveal_new_list(window: &mut VisualTestContext) {
    let heading = window
        .debug_bounds("Saved")
        .expect("the Saved heading is drawn")
        .center();
    window.simulate_mouse_move(heading, None, Modifiers::none());
    window.run_until_parked();
}

fn name_list(shell: &Entity<Shell>, window: &mut VisualTestContext, name: &str) {
    window.simulate_input(name);
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(shell, window);
}

fn top(window: &mut VisualTestContext, text: &'static str) -> f32 {
    f32::from(
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .top(),
    )
}

fn list_names(shell: &Entity<Shell>, window: &VisualTestContext) -> Vec<String> {
    shell.read_with(window, |view, _| {
        view.engine()
            .lists()
            .iter()
            .map(|list| list.name.text().to_owned())
            .collect()
    })
}

fn stop(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    shell.update(window, |view, _| view.engine_mut().stop());
}

#[gpui::test]
fn the_plus_beside_saved_makes_an_empty_list_that_stays_after_a_restart(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    reveal_new_list(window);
    click(window, "New list");
    assert!(is_drawn(window, "Field List name"));
    name_list(&shell, window, "Crew");
    assert!(!is_drawn(window, "Field List name"));
    click(window, "Crew");
    assert!(is_drawn(
        window,
        "Crew is empty until you drag someone onto it, or right-click them and select Add to list."
    ));
    stop(&shell, window);
    let (again, reopened) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert_eq!(list_names(&again, reopened), ["Crew"]);
    assert!(is_drawn(reopened, "Sidebar Crew blue"));
}

#[gpui::test]
fn the_palette_makes_a_new_list(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.simulate_input("new list");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Field List name"));
    name_list(&shell, window, "Avoid");
    assert_eq!(list_names(&shell, window), ["Avoid"]);
}

#[gpui::test]
fn the_name_question_refuses_a_taken_or_empty_name_under_the_field(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(&shell, window, vec![listed(FRIEND.into(), "Friends")]);
    reveal_new_list(window);
    click(window, "New list");
    assert!(is_drawn(window, "Title New list"));
    name_list(&shell, window, "Friends");
    assert!(is_drawn(
        window,
        "Refused A list with that name already exists."
    ));
    window.simulate_keystrokes("secondary-a backspace");
    assert!(!is_drawn(
        window,
        "Refused A list with that name already exists."
    ));
    name_list(&shell, window, "  ");
    assert!(is_drawn(
        window,
        "Refused A list name needs at least one letter or number."
    ));
    assert_eq!(list_names(&shell, window), ["Friends"]);
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Field List name"));
    assert_eq!(list_names(&shell, window), ["Friends"]);
}

#[gpui::test]
fn renaming_a_list_keeps_its_people_and_its_open_view(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(&shell, window, vec![listed(FRIEND.into(), "Friends")]);
    click(window, "Friends");
    right_click(window, "Friends");
    click(window, "Menu Rename list");
    assert!(is_drawn(window, "Title Rename list"));
    assert!(is_drawn(window, "Confirm Rename list"));
    name_list(&shell, window, " 2");
    assert!(!is_drawn(window, "Field List name"));
    assert_eq!(list_names(&shell, window), ["Friends 2"]);
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::List("Friends 2".into())
    );
    assert!(is_drawn(window, "Address of 203.0.113.7: 203.0.113.7"));
}

#[gpui::test]
fn the_rename_question_refuses_a_taken_or_empty_name_and_escape_keeps_the_name(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &shell,
        window,
        vec![listed(FRIEND.into(), "Friends"), listed(CREW, "Crew")],
    );
    right_click(window, "Friends");
    click(window, "Menu Rename list");
    window.simulate_keystrokes("secondary-a backspace");
    name_list(&shell, window, "Crew");
    assert!(is_drawn(
        window,
        "Refused A list with that name already exists."
    ));
    window.simulate_keystrokes("secondary-a backspace");
    name_list(&shell, window, "  ");
    assert!(is_drawn(
        window,
        "Refused A list name needs at least one letter or number."
    ));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Field List name"));
    assert_eq!(list_names(&shell, window), ["Friends", "Crew"]);
    right_click(window, "Friends");
    click(window, "Menu Rename list");
    name_list(&shell, window, "");
    assert!(!is_drawn(window, "Field List name"));
    assert_eq!(list_names(&shell, window), ["Friends", "Crew"]);
}

#[gpui::test]
fn a_list_menu_colors_and_moves_the_list(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &shell,
        window,
        vec![listed(FRIEND.into(), "Friends"), listed(CREW, "Crew")],
    );
    right_click(window, "Crew");
    assert!(!is_drawn(window, "Menu Move list down"));
    click(window, "Color Green");
    refresh(&shell, window);
    assert!(is_drawn(window, "Sidebar Crew green"));
    right_click(window, "Crew");
    click(window, "Menu Move list up");
    refresh(&shell, window);
    assert_eq!(list_names(&shell, window), ["Crew", "Friends"]);
    assert!(top(window, "Crew") < top(window, "Friends"));
    right_click(window, "Crew");
    assert!(!is_drawn(window, "Menu Move list up"));
    click(window, "Menu Move list down");
    refresh(&shell, window);
    assert_eq!(list_names(&shell, window), ["Friends", "Crew"]);
}

#[gpui::test]
fn deleting_a_list_says_who_it_holds_and_keeps_their_labels(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &shell,
        window,
        vec![
            label(FRIEND.into(), "Friend"),
            listed(FRIEND.into(), "Friends"),
        ],
    );
    click(window, "Friends");
    right_click(window, "Friends");
    click(window, "Menu Delete list");
    let question = "Delete Friends? The 1 person on it keeps their label, note and other lists.";
    assert!(is_drawn(window, question));
    click(window, "Cancel");
    assert!(!is_drawn(window, question));
    assert_eq!(list_names(&shell, window), ["Friends"]);
    right_click(window, "Friends");
    click(window, "Menu Delete list");
    click(window, "Delete list");
    refresh(&shell, window);
    assert_eq!(list_names(&shell, window), Vec::<String>::new());
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::AllSaved
    );
    assert!(is_drawn(window, "Label of 203.0.113.7: Friend"));
}

#[test]
fn the_delete_question_counts_the_people_on_the_list() {
    assert_eq!(
        wording::delete_list("Crew", 0),
        "Delete Crew? No one is on it."
    );
    assert_eq!(
        wording::delete_list("Crew", 2),
        "Delete Crew? The 2 people on it keep their labels, notes and other lists."
    );
    assert_eq!(
        wording::unsaved(&Problem::Edit(EditError::NoSuchList)),
        "Sniffer didn't save your change. That list no longer exists."
    );
}

#[gpui::test]
fn an_empty_list_goes_at_once_and_return_confirms_a_full_one(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(&shell, window, vec![listed(FRIEND.into(), "Friends")]);
    reveal_new_list(window);
    click(window, "New list");
    assert!(is_drawn(window, "Confirm Create list"));
    name_list(&shell, window, "Crew");
    assert_eq!(list_names(&shell, window), ["Friends", "Crew"]);
    right_click(window, "Crew");
    click(window, "Menu Delete list");
    refresh(&shell, window);
    assert!(!is_drawn(window, "Delete Crew? No one is on it."));
    assert_eq!(list_names(&shell, window), ["Friends"]);
    right_click(window, "Friends");
    click(window, "Menu Delete list");
    assert!(is_drawn(
        window,
        "Delete Friends? The 1 person on it keeps their label, note and other lists."
    ));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(list_names(&shell, window), Vec::<String>::new());
}

#[gpui::test]
fn new_list_shows_only_while_the_pointer_is_on_the_saved_heading(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(!is_drawn(window, "New list"));
    reveal_new_list(window);
    assert!(is_drawn(window, "New list"));
    let away = window
        .debug_bounds("Settings")
        .expect("Settings is drawn")
        .center();
    window.simulate_mouse_move(away, None, Modifiers::none());
    window.run_until_parked();
    assert!(!is_drawn(window, "New list"));
}

fn on_list(shell: &Entity<Shell>, window: &VisualTestContext, name: &str) -> BTreeSet<IpAddr> {
    shell.read_with(window, |view, _| {
        view.engine()
            .notebook()
            .expect("the notebook reads")
            .lists
            .iter()
            .filter(|(_, names)| names.contains(name))
            .map(|(peer, _)| *peer)
            .collect()
    })
}

fn add_to_list_from_the_palette(window: &mut VisualTestContext) {
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.simulate_input("add to list");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
}

#[gpui::test]
fn add_to_list_in_the_palette_leaves_a_list_only_some_chosen_peers_are_on(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER, QUAD])), 2);
    save(&shell, window, vec![listed(RESOLVER, "Friends")]);
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.simulate_input("add to list");
    window.run_until_parked();
    assert!(
        !is_drawn(window, "Command Add to list\u{2026}"),
        "Add to list needs a chosen peer"
    );
    window.simulate_keystrokes("escape");
    click(window, RESOLVER_ROW);
    let secondary = window.update(|_, application| Modifiers::secondary_key(application));
    let middle = window
        .debug_bounds(QUAD_ROW)
        .expect("the second row is drawn")
        .center();
    window.simulate_click(middle, secondary);
    window.run_until_parked();
    add_to_list_from_the_palette(window);
    assert!(is_drawn(window, "Unticked Friends"));
    assert!(is_drawn(window, "Save lists 0 ticked"));
    window.simulate_keystrokes("secondary-enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(
        on_list(&shell, window, "Friends"),
        BTreeSet::from([RESOLVER])
    );
    add_to_list_from_the_palette(window);
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Save lists 1 ticked"));
    window.simulate_keystrokes("secondary-enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(
        on_list(&shell, window, "Friends"),
        BTreeSet::from([RESOLVER, QUAD])
    );
}

#[gpui::test]
fn add_to_list_makes_a_typed_list_and_refuses_a_name_too_long(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    click(window, RESOLVER_ROW);
    add_to_list_from_the_palette(window);
    window.simulate_input(&"x".repeat(257));
    window.simulate_keystrokes("enter secondary-enter");
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "Refused The list name is longer than 256 bytes."
    ));
    assert!(list_names(&shell, window).is_empty());
    window.simulate_keystrokes("escape escape");
    window.run_until_parked();
    add_to_list_from_the_palette(window);
    window.simulate_input("Crew");
    window.run_until_parked();
    assert!(is_drawn(window, "Row New list \u{201C}Crew\u{201D}"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Ticked Crew"));
    assert!(is_drawn(window, "Save lists 1 ticked"));
    window.simulate_keystrokes("secondary-enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(list_names(&shell, window), ["Crew"]);
    assert_eq!(on_list(&shell, window, "Crew"), BTreeSet::from([RESOLVER]));
}

fn centre(window: &mut VisualTestContext, text: &'static str) -> gpui::Point<gpui::Pixels> {
    window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center()
}

fn lift(window: &mut VisualTestContext, row: &'static str, list: &'static str) {
    let start = centre(window, row);
    let end = centre(window, list);
    window.simulate_mouse_down(start, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(end, MouseButton::Left, Modifiers::none());
    window.run_until_parked();
}

fn drop_on(window: &mut VisualTestContext, list: &'static str) {
    let end = centre(window, list);
    window.simulate_mouse_up(end, MouseButton::Left, Modifiers::none());
    window.run_until_parked();
}

#[gpui::test]
fn dragging_the_selected_rows_onto_a_list_adds_every_one(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER, QUAD])), 2);
    save(&shell, window, vec![listed(CREW, "Friends")]);
    click(window, RESOLVER_ROW);
    let secondary = window.update(|_, application| Modifiers::secondary_key(application));
    let middle = centre(window, QUAD_ROW);
    window.simulate_click(middle, secondary);
    window.run_until_parked();
    lift(window, QUAD_ROW, "Friends");
    assert!(is_drawn(window, "Dragging 2 people"));
    drop_on(window, "Friends");
    refresh(&shell, window);
    assert!(!is_drawn(window, "Dragging 2 people"));
    assert_eq!(
        on_list(&shell, window, "Friends"),
        BTreeSet::from([CREW, RESOLVER, QUAD])
    );
}

#[gpui::test]
fn dragging_a_row_outside_the_selection_adds_only_that_row(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER, QUAD])), 2);
    save(&shell, window, vec![listed(CREW, "Friends")]);
    click(window, RESOLVER_ROW);
    lift(window, QUAD_ROW, "Friends");
    assert!(is_drawn(window, "Dragging 1 person"));
    drop_on(window, "Friends");
    refresh(&shell, window);
    assert_eq!(
        on_list(&shell, window, "Friends"),
        BTreeSet::from([CREW, QUAD])
    );
}

#[gpui::test]
fn escape_cancels_a_drag_so_the_drop_adds_nobody(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(&shell, window, vec![listed(CREW, "Friends")]);
    lift(window, RESOLVER_ROW, "Friends");
    assert!(is_drawn(window, "Dragging 1 person"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Dragging 1 person"));
    drop_on(window, "Friends");
    refresh(&shell, window);
    assert_eq!(on_list(&shell, window, "Friends"), BTreeSet::from([CREW]));
}

#[gpui::test]
fn dragging_a_saved_person_onto_another_list_adds_them(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &shell,
        window,
        vec![listed(CREW, "Friends"), listed(FRIEND.into(), "Avoid")],
    );
    click(window, "Friends");
    let row = "Address of 203.0.113.8: 203.0.113.8";
    lift(window, row, "Avoid");
    drop_on(window, "Avoid");
    refresh(&shell, window);
    assert_eq!(
        on_list(&shell, window, "Avoid"),
        BTreeSet::from([FRIEND.into(), CREW])
    );
}

#[gpui::test]
fn an_empty_list_says_how_to_add_people_and_adds_them_from_the_session(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER, QUAD])), 2);
    save(
        &shell,
        window,
        vec![
            Edit::MakeList(ListName::parse("Crew").expect("a list name")),
            label(QUAD, "Quad"),
        ],
    );
    click(window, "Crew");
    assert!(is_drawn(
        window,
        "Crew is empty until you drag someone onto it, or right-click them and select Add to list."
    ));
    click(window, "Action Add from session");
    assert!(is_drawn(window, "Title Add to Crew"));
    assert!(is_drawn(window, "Unticked 8.8.8.8"));
    assert!(is_drawn(window, "Unticked Quad"));
    assert!(is_drawn(window, "Add people 0 ticked"));
    window.simulate_input("Quad");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Ticked Quad"));
    window.simulate_keystrokes("secondary-enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(on_list(&shell, window, "Crew"), BTreeSet::from([QUAD]));
    assert!(!is_drawn(
        window,
        "Crew is empty until you drag someone onto it, or right-click them and select Add to list."
    ));
    assert!(!is_drawn(window, "Add from session"));
}

#[gpui::test]
fn an_empty_list_without_a_session_offers_start_capture(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &shell,
        window,
        vec![Edit::MakeList(
            ListName::parse("Crew").expect("a list name"),
        )],
    );
    click(window, "Crew");
    assert!(is_drawn(
        window,
        "Crew is empty until you drag someone onto it, or right-click them and select Add to list."
    ));
    assert!(!is_drawn(window, "Add from session"));
    assert!(is_drawn(window, "Action Start capture"));
}

fn run_command(shell: &Entity<Shell>, window: &mut VisualTestContext, typed: &str) {
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.run_until_parked();
    window.simulate_input(typed);
    window.run_until_parked();
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(shell, window);
}

#[gpui::test]
fn the_palette_moves_colors_and_renames_the_list_on_screen(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &shell,
        window,
        vec![listed(FRIEND.into(), "Crew"), listed(CREW, "Pals")],
    );
    click(window, "Crew");
    run_command(&shell, window, "Move list down");
    assert_eq!(list_names(&shell, window), ["Pals", "Crew"]);
    run_command(&shell, window, "Move list up");
    assert_eq!(list_names(&shell, window), ["Crew", "Pals"]);
    run_command(&shell, window, "Set list color to Red");
    assert!(is_drawn(window, "Sidebar Crew red"));
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.run_until_parked();
    window.simulate_input("list up");
    window.run_until_parked();
    assert!(!is_drawn(window, "Command Move list up"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    run_command(&shell, window, "Rename list");
    assert!(is_drawn(window, "Title Rename list"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Rename list\u{2026}"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    name_list(&shell, window, " 2");
    assert_eq!(list_names(&shell, window), ["Crew 2", "Pals"]);
}

fn undo(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    window.simulate_keystrokes(Keys::Undo.binding(System::CURRENT));
    window.run_until_parked();
    refresh(shell, window);
}

#[gpui::test]
fn undo_reverses_add_to_list_for_every_ticked_list_at_once(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(&shell, window, vec![listed(CREW, "Friends")]);
    click(window, RESOLVER_ROW);
    add_to_list_from_the_palette(window);
    window.simulate_keystrokes("enter");
    window.simulate_input("Crew");
    window.run_until_parked();
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Save lists 2 ticked"));
    window.simulate_keystrokes("secondary-enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert_eq!(list_names(&shell, window), ["Friends", "Crew"]);
    assert_eq!(
        on_list(&shell, window, "Friends"),
        BTreeSet::from([CREW, RESOLVER])
    );
    undo(&shell, window);
    assert_eq!(list_names(&shell, window), ["Friends"]);
    assert!(!is_drawn(window, "Sidebar Crew amber"));
    assert_eq!(on_list(&shell, window, "Friends"), BTreeSet::from([CREW]));
}

#[gpui::test]
fn undo_takes_dropped_rows_back_off_the_list(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER])), 1);
    save(&shell, window, vec![listed(CREW, "Friends")]);
    lift(window, RESOLVER_ROW, "Friends");
    drop_on(window, "Friends");
    refresh(&shell, window);
    assert_eq!(
        on_list(&shell, window, "Friends"),
        BTreeSet::from([CREW, RESOLVER])
    );
    undo(&shell, window);
    assert_eq!(on_list(&shell, window, "Friends"), BTreeSet::from([CREW]));
}

#[gpui::test]
fn undo_takes_people_added_from_the_session_back_off_the_list(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[RESOLVER, QUAD])), 2);
    save(
        &shell,
        window,
        vec![Edit::MakeList(
            ListName::parse("Crew").expect("a list name"),
        )],
    );
    click(window, "Crew");
    click(window, "Action Add from session");
    window.simulate_input("9.9.9.9");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    window.simulate_keystrokes("secondary-enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert!(!is_drawn(
        window,
        "Crew is empty until you drag someone onto it, or right-click them and select Add to list."
    ));
    undo(&shell, window);
    assert!(is_drawn(
        window,
        "Crew is empty until you drag someone onto it, or right-click them and select Add to list."
    ));
    assert_eq!(on_list(&shell, window, "Crew"), BTreeSet::new());
    assert_eq!(list_names(&shell, window), ["Crew"]);
}

#[gpui::test]
fn undo_brings_back_a_deleted_list_with_its_people_color_and_place(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &shell,
        window,
        vec![
            listed(CREW, "Friends"),
            listed(FRIEND.into(), "Crew"),
            Edit::MakeList(ListName::parse("Pals").expect("a list name")),
            Edit::ColorList {
                list: ListName::parse("Crew").expect("a list name"),
                color: ListColor::Red,
            },
        ],
    );
    right_click(window, "Crew");
    click(window, "Menu Delete list");
    click(window, "Delete list");
    refresh(&shell, window);
    assert_eq!(list_names(&shell, window), ["Friends", "Pals"]);
    undo(&shell, window);
    assert_eq!(list_names(&shell, window), ["Friends", "Crew", "Pals"]);
    assert!(is_drawn(window, "Sidebar Crew red"));
    assert_eq!(
        on_list(&shell, window, "Crew"),
        BTreeSet::from([FRIEND.into()])
    );
}

#[gpui::test]
fn undo_renames_a_list_back_then_does_nothing_once_no_step_is_left(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    reveal_new_list(window);
    click(window, "New list");
    name_list(&shell, window, "Crew");
    right_click(window, "Crew");
    click(window, "Menu Rename list");
    window.simulate_keystrokes("secondary-a backspace");
    name_list(&shell, window, "Mates");
    assert_eq!(list_names(&shell, window), ["Mates"]);
    undo(&shell, window);
    assert_eq!(list_names(&shell, window), ["Crew"]);
    undo(&shell, window);
    assert_eq!(list_names(&shell, window), Vec::<String>::new());
    undo(&shell, window);
    assert_eq!(list_names(&shell, window), Vec::<String>::new());
    assert!(!is_drawn(window, "Sidebar Crew blue"));
}
