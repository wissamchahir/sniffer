use crate::engine::LOOK_INTERVAL;
use crate::keymap::Keys;
use crate::palette::System;
use crate::shell::Shell;
use crate::tests::{
    capturing, click, engine_keeping, hearing, is_drawn, listed, open_on, refresh, right_click,
    save,
};
use gpui::{Entity, TestAppContext, VisualTestContext};
use sniffer_engine::storage::{Edit, ListName, Mark};
use sniffer_engine::testing::{FRIEND, Scratch, TestCapture};

fn tick(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    window.executor().advance_clock(LOOK_INTERVAL);
    window.run_until_parked();
    refresh(shell, window);
}

fn stop(shell: &Entity<Shell>, window: &mut VisualTestContext) {
    shell.update(window, |view, _| view.engine_mut().stop());
}

fn prepare(app: &mut TestAppContext, scratch: &Scratch, edits: Vec<Edit>) {
    let (shell, window) = open_on(app, engine_keeping(scratch, TestCapture::opened()));
    save(&shell, window, edits);
    stop(&shell, window);
}

fn crew() -> Edit {
    Edit::MakeList(ListName::parse("Crew").expect("a list name"))
}

fn run(shell: &Entity<Shell>, window: &mut VisualTestContext, command: &str) {
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.simulate_input(command);
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(shell, window);
}

#[gpui::test]
fn a_saved_person_arriving_marks_their_list_unseen_until_it_is_opened(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    prepare(
        app,
        &scratch,
        vec![listed(FRIEND.into(), "Friends"), crew()],
    );
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[FRIEND.into()])), 1);
    tick(&shell, window);
    assert!(is_drawn(window, "Unseen Friends"));
    assert!(!is_drawn(window, "Unseen Crew"));
    click(window, "Friends");
    tick(&shell, window);
    assert!(!is_drawn(window, "Unseen Friends"));
    stop(&shell, window);
    let (again, reopened) = capturing(app, engine_keeping(&scratch, hearing(&[FRIEND.into()])), 1);
    tick(&again, reopened);
    assert!(is_drawn(reopened, "Friends"));
    assert!(!is_drawn(reopened, "Unseen Friends"));
}

#[gpui::test]
fn an_arrival_in_the_open_list_leaves_it_seen(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    prepare(app, &scratch, vec![listed(FRIEND.into(), "Friends")]);
    let (shell, window) = open_on(app, engine_keeping(&scratch, hearing(&[FRIEND.into()])));
    click(window, "Friends");
    click(window, "Start");
    let has_heard = shell.update(window, |view, _| {
        view.engine_mut()
            .wait_for(|capture| capture.peer_count == 1)
    });
    assert!(has_heard, "the capture kept the peer");
    refresh(&shell, window);
    tick(&shell, window);
    assert!(!is_drawn(window, "Unseen Friends"));
    click(window, "Everyone");
    tick(&shell, window);
    assert!(!is_drawn(window, "Unseen Friends"));
}

#[gpui::test]
fn the_list_menu_marks_a_list_seen_or_unseen_and_mutes_it_and_both_stay_after_a_restart(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(&shell, window, vec![crew()]);
    right_click(window, "Crew");
    assert!(is_drawn(window, "Menu Mark as unseen"));
    assert!(!is_drawn(window, "Menu Mark as seen"));
    assert!(is_drawn(window, "Menu Mute list"));
    click(window, "Menu Mark as unseen");
    refresh(&shell, window);
    assert!(is_drawn(window, "Unseen Crew"));
    right_click(window, "Crew");
    click(window, "Menu Mute list");
    refresh(&shell, window);
    assert!(is_drawn(window, "Muted Crew"));
    stop(&shell, window);
    let (again, reopened) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(is_drawn(reopened, "Unseen Crew"));
    assert!(is_drawn(reopened, "Muted Crew"));
    right_click(reopened, "Crew");
    assert!(is_drawn(reopened, "Menu Unmute list"));
    click(reopened, "Menu Mark as seen");
    refresh(&again, reopened);
    assert!(!is_drawn(reopened, "Unseen Crew"));
    assert!(is_drawn(reopened, "Muted Crew"));
    right_click(reopened, "Crew");
    click(reopened, "Menu Unmute list");
    refresh(&again, reopened);
    assert!(!is_drawn(reopened, "Muted Crew"));
}

#[gpui::test]
fn the_palette_mutes_the_open_list_and_marks_it_unseen_without_an_undo_step(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(&shell, window, vec![crew()]);
    right_click(window, "Crew");
    click(window, "Color Red");
    refresh(&shell, window);
    assert!(is_drawn(window, "Sidebar Crew red"));
    click(window, "Crew");
    run(&shell, window, "mute list");
    assert!(is_drawn(window, "Muted Crew"));
    run(&shell, window, "mark as unseen");
    assert!(is_drawn(window, "Unseen Crew"));
    run(&shell, window, "undo");
    assert!(is_drawn(window, "Sidebar Crew blue"));
    assert!(is_drawn(window, "Muted Crew"));
    assert!(is_drawn(window, "Unseen Crew"));
    run(&shell, window, "unmute list");
    assert!(!is_drawn(window, "Muted Crew"));
    run(&shell, window, "mark as seen");
    assert!(!is_drawn(window, "Unseen Crew"));
}

#[gpui::test]
fn a_hidden_sidebar_marks_its_toggle_while_a_list_is_unseen(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let unseen = Edit::MarkList {
        list: ListName::parse("Crew").expect("a list name"),
        mark: Mark::Unseen,
    };
    save(&shell, window, vec![crew(), unseen]);
    assert!(!is_drawn(window, "Unseen in the sidebar"));
    click(window, "Hide sidebar");
    refresh(&shell, window);
    let toggle = window
        .debug_bounds("Show sidebar")
        .expect("the toggle is drawn");
    let mark = window
        .debug_bounds("Unseen in the sidebar")
        .expect("the toggle's mark is drawn");
    assert_eq!(mark.top_right(), toggle.top_right());
    let seen = Edit::MarkList {
        list: ListName::parse("Crew").expect("a list name"),
        mark: Mark::Seen { through: None },
    };
    save(&shell, window, vec![seen]);
    assert!(is_drawn(window, "Show sidebar"));
    assert!(!is_drawn(window, "Unseen in the sidebar"));
}
