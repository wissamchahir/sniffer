use crate::palette::{Keys, System};
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tests::{click, engine_keeping, is_drawn, label, listed, open_on, refresh, save};
use crate::wording;
use gpui::{Entity, Modifiers, MouseButton, TestAppContext, VisualTestContext};
use sniffer_engine::storage::{EditError, Problem};
use sniffer_engine::testing::{FRIEND, Scratch, TestCapture};
use std::net::{IpAddr, Ipv4Addr};

const CREW: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));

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
    assert!(is_drawn(window, "Crew is empty"));
    assert!(is_drawn(
        window,
        "To add someone, right-click them in another view and select this list."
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
    click(window, "Menu Rename");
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
    click(window, "Menu Rename");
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
    click(window, "Menu Rename");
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
    assert!(!is_drawn(window, "Menu Move down"));
    click(window, "Color Green");
    refresh(&shell, window);
    assert!(is_drawn(window, "Sidebar Crew green"));
    right_click(window, "Crew");
    click(window, "Menu Move up");
    refresh(&shell, window);
    assert_eq!(list_names(&shell, window), ["Crew", "Friends"]);
    assert!(top(window, "Crew") < top(window, "Friends"));
    right_click(window, "Crew");
    assert!(!is_drawn(window, "Menu Move up"));
    click(window, "Menu Move down");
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
    click(window, "Menu Delete");
    let question = "Delete Friends? The 1 person on it keeps their label, note and other lists.";
    assert!(is_drawn(window, question));
    click(window, "Cancel");
    assert!(!is_drawn(window, question));
    assert_eq!(list_names(&shell, window), ["Friends"]);
    right_click(window, "Friends");
    click(window, "Menu Delete");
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
    click(window, "Menu Delete");
    refresh(&shell, window);
    assert!(!is_drawn(window, "Delete Crew? No one is on it."));
    assert_eq!(list_names(&shell, window), ["Friends"]);
    right_click(window, "Friends");
    click(window, "Menu Delete");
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
