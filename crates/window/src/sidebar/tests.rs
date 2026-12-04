use crate::hover::Measure;
use crate::keymap::Keys;
use crate::palette::System;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tests::{
    click, drag_edge, engine_keeping, hover, is_drawn, listed, open_on, refresh, right_click, save,
};
use crate::tokens::{Accent, Appearance, Tokens};
use gpui::{
    Entity, FontWeight, Modifiers, MouseButton, MouseDownEvent, MouseUpEvent, TestAppContext,
    VisualTestContext, point, px,
};
use sniffer_engine::effects::TextScale;
use sniffer_engine::storage::{Edit, ListName, Mark};
use sniffer_engine::testing::{FRIEND, Scratch, TestCapture};
use std::time::Duration;

const LONG_LIST: &str = "Friends from the regional tournament weekend";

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
    settle_slide(window);
    assert!(!is_drawn(window, "Joined"));
    assert!(is_drawn(window, "Expand Session"));
    point_at(window, "Browse");
    assert!(!is_drawn(window, "Expand Session"));
    click(window, "Browse");
    settle_slide(window);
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

fn settle_slide(window: &VisualTestContext) {
    window.executor().advance_clock(Duration::from_secs(1));
    window.run_until_parked();
}

fn width_of(window: &mut VisualTestContext, text: &'static str) -> f32 {
    f32::from(
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .size
            .width,
    )
}

fn middle_of(window: &mut VisualTestContext, text: &'static str) -> f32 {
    f32::from(
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .center()
            .x,
    )
}

#[gpui::test]
fn dragging_the_edge_resizes_the_sidebar_down_to_icons_and_the_width_stays_after_a_restart(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let note = middle_of(window, "No capture is running.");
    drag_edge(window, 40.0);
    assert_eq!(width_of(window, "Joined"), 248.0);
    assert_eq!(middle_of(window, "No capture is running."), note + 20.0);
    drag_edge(window, -140.0);
    assert_eq!(
        width_of(window, "Joined"),
        144.0,
        "160 is the narrowest with names"
    );
    drag_edge(window, -100.0);
    assert!(
        !is_drawn(window, "Session"),
        "a narrow sidebar has no headings"
    );
    for row in [
        "Everyone",
        "Joined",
        "All saved",
        "History",
        "Devices",
        "Settings",
    ] {
        assert_eq!(width_of(window, row), 28.0, "{row} shows as an icon");
    }
    click(window, "Joined");
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::Joined
    );
    shell.update(window, |view, _| view.engine_mut().stop());
    let (_, reopened) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert_eq!(width_of(reopened, "Joined"), 28.0);
    drag_edge(reopened, 200.0);
    assert_eq!(width_of(reopened, "Joined"), 228.0);
}

#[gpui::test]
fn hiding_the_sidebar_keeps_the_window_width_and_gives_the_room_to_the_table(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let viewport = window.update(|drawn, _| drawn.viewport_size());
    let note = middle_of(window, "No capture is running.");
    window.simulate_keystrokes(Keys::Sidebar.binding(System::CURRENT));
    window.run_until_parked();
    assert!(!is_drawn(window, "Joined"));
    assert_eq!(window.update(|drawn, _| drawn.viewport_size()), viewport);
    assert_eq!(middle_of(window, "No capture is running."), note - 108.0);
}

fn rest_on(window: &mut VisualTestContext, text: &'static str) {
    point_at(window, text);
    window.executor().advance_clock(Duration::from_secs(1));
    window.run_until_parked();
}

#[gpui::test]
fn a_cut_off_row_name_shows_in_full_in_a_tooltip(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(&shell, window, vec![listed(FRIEND.into(), LONG_LIST)]);
    rest_on(window, LONG_LIST);
    assert!(is_drawn(
        window,
        "Tooltip Friends from the regional tournament weekend"
    ));
    rest_on(window, "Joined");
    assert!(!is_drawn(window, "Tooltip Joined"), "Joined fits");
    drag_edge(window, -200.0);
    rest_on(window, "Joined");
    assert!(is_drawn(window, "Tooltip Joined"), "an icon names its row");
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

fn lift_list(window: &mut VisualTestContext, list: &'static str, onto: &'static str) {
    let start = window
        .debug_bounds(list)
        .unwrap_or_else(|| panic!("{list} is drawn"))
        .center();
    let end = window
        .debug_bounds(onto)
        .unwrap_or_else(|| panic!("{onto} is drawn"))
        .center();
    window.simulate_mouse_down(start, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(end, MouseButton::Left, Modifiers::none());
    window.run_until_parked();
}

fn let_go_on(window: &mut VisualTestContext, onto: &'static str) {
    let end = window
        .debug_bounds(onto)
        .unwrap_or_else(|| panic!("{onto} is drawn"))
        .center();
    window.simulate_mouse_up(end, MouseButton::Left, Modifiers::none());
    window.run_until_parked();
}

#[gpui::test]
fn dragging_a_list_onto_another_moves_it_there_and_escape_cancels(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &shell,
        window,
        vec![
            listed(FRIEND.into(), "Crew"),
            listed(FRIEND.into(), "Friends"),
            listed(FRIEND.into(), "Avoid"),
        ],
    );
    lift_list(window, "Avoid", "Crew");
    assert!(is_drawn(window, "Moving Avoid"));
    let_go_on(window, "Crew");
    refresh(&shell, window);
    assert_eq!(list_names(&shell, window), ["Avoid", "Crew", "Friends"]);
    lift_list(window, "Avoid", "Friends");
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert!(!is_drawn(window, "Moving Avoid"));
    let_go_on(window, "Friends");
    refresh(&shell, window);
    assert_eq!(list_names(&shell, window), ["Avoid", "Crew", "Friends"]);
    right_click(window, "Crew");
    assert!(is_drawn(window, "Menu Move list up"));
    assert!(is_drawn(window, "Menu Move list down"));
}

fn double_click(window: &mut VisualTestContext, text: &'static str) {
    let middle = window
        .debug_bounds(text)
        .unwrap_or_else(|| panic!("{text} is drawn"))
        .center();
    for click_count in [1, 2] {
        window.simulate_event(MouseDownEvent {
            position: middle,
            modifiers: Modifiers::none(),
            button: MouseButton::Left,
            click_count,
            first_mouse: false,
        });
        window.simulate_event(MouseUpEvent {
            position: middle,
            modifiers: Modifiers::none(),
            button: MouseButton::Left,
            click_count,
        });
    }
    window.run_until_parked();
}

#[gpui::test]
fn a_name_cut_by_a_pixel_at_the_largest_sidebar_text_shows_in_full_in_a_tooltip(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Interface");
    click(window, "Sidebar text size 15");
    leave_settings(window);
    let room = width_of(window, "Name Joined");
    let tokens = Tokens::of(Appearance::Light, Accent::default());
    let measure = Measure::of(tokens.sans, FontWeight::NORMAL, 15.0, 0.0);
    let mut shorter = "Friends from the".to_owned();
    let mut longer = shorter.clone();
    while window.update(|drawn, _| measure.width(&longer, drawn)) <= room {
        shorter.clone_from(&longer);
        longer.push('i');
    }
    let fitting: &'static str = shorter.leak();
    let name: &'static str = longer.leak();
    save(
        &shell,
        window,
        [fitting, name]
            .map(|list| Edit::MakeList(ListName::parse(list).expect("a list name")))
            .to_vec(),
    );
    rest_on(window, fitting);
    assert!(
        !is_drawn(window, format!("Tooltip {fitting}").leak()),
        "{fitting} fits"
    );
    rest_on(window, name);
    assert!(
        is_drawn(window, format!("Tooltip {name}").leak()),
        "{name} is cut"
    );
}

#[gpui::test]
fn double_clicking_a_list_renames_it_in_place(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &shell,
        window,
        vec![
            listed(FRIEND.into(), "Friends"),
            listed(FRIEND.into(), "Crew"),
        ],
    );
    double_click(window, "Friends");
    assert!(is_drawn(window, "Field List name"));
    window.simulate_input("Mates");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    refresh(&shell, window);
    assert!(!is_drawn(window, "Field List name"));
    assert_eq!(list_names(&shell, window), ["Mates", "Crew"]);
    double_click(window, "Mates");
    window.simulate_input("Crew");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "Refused A list with that name already exists."
    ));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    refresh(&shell, window);
    assert!(!is_drawn(window, "Field List name"));
    assert_eq!(list_names(&shell, window), ["Mates", "Crew"]);
    double_click(window, "Crew");
    click(window, "Field List name");
    assert!(
        is_drawn(window, "Field List name"),
        "a click in the field keeps it"
    );
    window.simulate_keystrokes("secondary-a");
    window.simulate_input("Rivals");
    click(window, "Joined");
    refresh(&shell, window);
    assert!(!is_drawn(window, "Field List name"));
    assert_eq!(list_names(&shell, window), ["Mates", "Rivals"]);
}

fn height_of(window: &mut VisualTestContext, text: &'static str) -> f32 {
    f32::from(
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .size
            .height,
    )
}

fn follow_text_size(shell: &Entity<Shell>, window: &mut VisualTestContext, percent: u16) {
    shell.update(window, |view, view_context| {
        view.follow_system_text(TextScale::of_percent(percent), view_context);
    });
    window.run_until_parked();
}

fn leave_settings(window: &mut VisualTestContext) {
    click(window, "Back");
}

#[gpui::test]
fn interface_settings_put_the_sidebar_on_the_right_and_stay_after_a_restart(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let note = middle_of(window, "No capture is running.");
    click(window, "Settings");
    click(window, "Interface");
    assert!(is_drawn(
        window,
        "Sets the side of the window that shows the sidebar."
    ));
    click(window, "Sidebar position Right");
    leave_settings(window);
    assert!(middle_of(window, "Joined") > middle_of(window, "No capture is running."));
    assert_eq!(middle_of(window, "No capture is running."), note - 216.0);
    let edge = middle_of(window, "Resize sidebar");
    assert!(
        edge < middle_of(window, "Joined"),
        "the edge faces the table"
    );
    drag_edge(window, -40.0);
    assert_eq!(width_of(window, "Joined"), 248.0);
    shell.update(window, |view, _| view.engine_mut().stop());
    let (_, reopened) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(middle_of(reopened, "Joined") > middle_of(reopened, "No capture is running."));
    assert_eq!(width_of(reopened, "Joined"), 248.0);
}

#[gpui::test]
fn the_sidebar_text_size_runs_from_13_to_15_and_scales_the_rows(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert_eq!(height_of(window, "Joined"), 28.0);
    click(window, "Settings");
    click(window, "Interface");
    for size in [
        "Sidebar text size System",
        "Sidebar text size 13",
        "Sidebar text size 14",
    ] {
        assert!(is_drawn(window, size), "{size} is offered");
    }
    click(window, "Sidebar text size 15");
    leave_settings(window);
    assert_eq!(height_of(window, "Joined"), 32.0);
    window.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    window.simulate_input("sidebar text size");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Set Sidebar text size to System"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert_eq!(height_of(window, "Joined"), 28.0);
}

#[gpui::test]
fn system_sidebar_text_follows_a_changed_windows_text_size(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert_eq!(height_of(window, "Joined"), 28.0);
    follow_text_size(&shell, window, 108);
    assert_eq!(height_of(window, "Joined"), 30.0);
    follow_text_size(&shell, window, 150);
    assert_eq!(height_of(window, "Joined"), 32.0);
    follow_text_size(&shell, window, 103);
    assert_eq!(height_of(window, "Joined"), 28.0);
}

#[gpui::test]
fn a_picked_sidebar_text_size_stays_when_windows_text_size_changes(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Interface");
    click(window, "Sidebar text size 14");
    leave_settings(window);
    assert_eq!(height_of(window, "Joined"), 30.0);
    follow_text_size(&shell, window, 225);
    assert_eq!(height_of(window, "Joined"), 30.0);
    shell.update(window, |view, _| view.engine_mut().stop());
    let (reopened_shell, reopened) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    follow_text_size(&reopened_shell, reopened, 100);
    assert_eq!(height_of(reopened, "Joined"), 30.0);
}

#[gpui::test]
fn reset_puts_the_sidebar_text_size_back_to_following_windows(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    follow_text_size(&shell, window, 150);
    click(window, "Settings");
    click(window, "Interface");
    hover(window, "Setting Sidebar text size");
    assert!(
        !is_drawn(window, "Reset Sidebar text size"),
        "System is the first choice"
    );
    click(window, "Sidebar text size 13");
    leave_settings(window);
    assert_eq!(height_of(window, "Joined"), 28.0);
    click(window, "Settings");
    hover(window, "Setting Sidebar text size");
    click(window, "Reset Sidebar text size");
    leave_settings(window);
    assert_eq!(height_of(window, "Joined"), 32.0);
    follow_text_size(&shell, window, 100);
    assert_eq!(height_of(window, "Joined"), 28.0);
}

#[gpui::test]
fn double_clicking_an_icon_only_list_opens_it_without_a_hidden_rename(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(&shell, window, vec![listed(FRIEND.into(), "Friends")]);
    drag_edge(window, -150.0);
    assert!(!is_drawn(window, "Session"));
    double_click(window, "Friends");
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::List("Friends".into())
    );
    drag_edge(window, 150.0);
    assert!(is_drawn(window, "Session"));
    assert!(!is_drawn(window, "Field List name"));
    double_click(window, "Friends");
    assert!(is_drawn(window, "Field List name"));
}

#[gpui::test]
fn an_icon_only_list_keeps_its_unseen_mark_at_its_corner_without_the_bell(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let crew = ListName::parse("Crew").expect("a list name");
    save(
        &shell,
        window,
        vec![
            Edit::MakeList(crew.clone()),
            Edit::MuteList {
                list: crew.clone(),
                is_muted: true,
            },
            Edit::MarkList {
                list: crew,
                mark: Mark::Unseen,
            },
        ],
    );
    assert!(is_drawn(window, "Muted Crew"));
    assert!(is_drawn(window, "Unseen Crew"));
    drag_edge(window, -150.0);
    assert!(!is_drawn(window, "Session"));
    assert!(!is_drawn(window, "Muted Crew"));
    let row = window
        .debug_bounds("Crew")
        .expect("the list's row is drawn");
    let mark = window
        .debug_bounds("Unseen Crew")
        .expect("the unseen mark is drawn");
    assert_eq!(mark.top_right(), row.top_right());
}

fn make_lists(shell: &Entity<Shell>, window: &mut VisualTestContext, count: usize) {
    save(
        shell,
        window,
        (1..=count)
            .map(|number| {
                Edit::MakeList(ListName::parse(&format!("List {number}")).expect("a list name"))
            })
            .collect(),
    );
    refresh(shell, window);
}

fn next_frame(window: &mut VisualTestContext) {
    window.update(gpui::Window::simulate_next_frame);
    window.run_until_parked();
}

fn drag_thumb(window: &mut VisualTestContext, by: f32) {
    let thumb = window
        .debug_bounds("Scroll the sidebar")
        .expect("the thumb is drawn")
        .center();
    let lower = point(thumb.x, px(f32::from(thumb.y) + by));
    window.simulate_mouse_down(thumb, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(lower, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_up(lower, MouseButton::Left, Modifiers::none());
    window.run_until_parked();
}

fn top_of(window: &mut VisualTestContext, text: &'static str) -> f32 {
    f32::from(
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .top(),
    )
}

#[gpui::test]
fn the_sidebar_shows_a_scrollbar_only_when_its_rows_overflow(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(!is_drawn(window, "Scroll the sidebar"), "every row fits");
    make_lists(&shell, window, 40);
    assert!(is_drawn(window, "Scroll the sidebar"));
    let joined = top_of(window, "Joined");
    drag_thumb(window, 100.0);
    assert!(
        top_of(window, "Joined") < joined,
        "dragging the thumb scrolls the rows"
    );
    save(
        &shell,
        window,
        (2_usize..=40)
            .map(|number| {
                Edit::DeleteList(ListName::parse(&format!("List {number}")).expect("a list name"))
            })
            .collect(),
    );
    next_frame(window);
    assert!(
        !is_drawn(window, "Scroll the sidebar"),
        "the rows fit again"
    );
}

fn bottom_of(window: &mut VisualTestContext, text: &'static str) -> f32 {
    f32::from(
        window
            .debug_bounds(text)
            .unwrap_or_else(|| panic!("{text} is drawn"))
            .bottom(),
    )
}

fn choose(shell: &Entity<Shell>, window: &mut VisualTestContext, list: &str) {
    shell.update(window, |view, view_context| {
        view.choose(Place::List(list.to_owned().into()), view_context);
    });
    window.run_until_parked();
    next_frame(window);
}

#[gpui::test]
fn a_row_the_sidebar_scrolls_to_stops_a_row_clear_of_the_faded_edge(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(!is_drawn(window, "sidebar-fade-below"), "every row fits");
    make_lists(&shell, window, 40);
    let area_top = top_of(window, "Scroll the sidebar");
    let area_bottom = top_of(window, "Settings");
    let row = height_of(window, "Joined");
    assert!(!is_drawn(window, "sidebar-fade-above"));
    assert_eq!(height_of(window, "sidebar-fade-below"), row);
    assert_eq!(bottom_of(window, "sidebar-fade-below"), area_bottom);
    choose(&shell, window, "List 40");
    assert_eq!(bottom_of(window, "List 40"), area_bottom - row);
    assert!(is_drawn(window, "sidebar-fade-above"));
    choose(&shell, window, "List 2");
    assert_eq!(top_of(window, "List 2"), area_top + row);
    let before = top_of(window, "List 3");
    choose(&shell, window, "List 3");
    assert_eq!(
        top_of(window, "List 3"),
        before,
        "a row already clear stays put"
    );
}

fn choose_animation(window: &mut VisualTestContext, choice: &'static str) {
    click(window, "Settings");
    click(window, "Interface");
    click(window, choice);
    leave_settings(window);
}

#[gpui::test]
fn folding_a_group_near_the_bottom_slides_its_rows_away_unless_animation_is_off(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    make_lists(&shell, window, 40);
    for (choice, is_sliding) in [
        ("Animation Snappy", true),
        ("Animation Natural", true),
        ("Animation Off", false),
    ] {
        choose_animation(window, choice);
        choose(&shell, window, "List 40");
        drag_thumb(window, 40.0);
        let area_bottom = top_of(window, "Settings");
        assert_eq!(
            bottom_of(window, "Devices"),
            area_bottom,
            "scrolled to the end"
        );
        let last_list = top_of(window, "List 40");
        click(window, "Browse");
        assert_eq!(is_drawn(window, "sliding browse"), is_sliding, "{choice}");
        assert_eq!(is_drawn(window, "History"), is_sliding, "{choice}");
        settle_slide(window);
        next_frame(window);
        assert!(!is_drawn(window, "sliding browse"), "{choice}");
        assert!(!is_drawn(window, "History"), "{choice}");
        assert_eq!(
            bottom_of(window, "Browse") + 4.0,
            area_bottom,
            "{choice} keeps the rows at the bottom"
        );
        assert_eq!(top_of(window, "List 40"), last_list + 56.0, "{choice}");
        click(window, "Browse");
        assert_eq!(is_drawn(window, "sliding browse"), is_sliding, "{choice}");
        settle_slide(window);
        assert!(!is_drawn(window, "sliding browse"), "{choice}");
        assert!(is_drawn(window, "History"), "{choice}");
    }
}
