use super::Shell;
use crate::sidebar::Place;
use crate::tokens::Appearance;
use gpui::{Entity, Modifiers, TestAppContext, VisualTestContext};
use gpui_component::{Root, Theme, ThemeMode};

fn open(app: &mut TestAppContext) -> (Entity<Shell>, &mut VisualTestContext) {
    let root = app.update(crate::open).expect("the window opens");
    let shell = root
        .update(app, |opened: &mut Root, _, _| {
            opened.view().clone().downcast::<Shell>()
        })
        .expect("the window is there")
        .expect("the window shows the shell");
    let window = VisualTestContext::from_window(root.into(), app).into_mut();
    window.run_until_parked();
    (shell, window)
}

fn mode(window: &mut VisualTestContext) -> ThemeMode {
    window.update(|_, app| Theme::global(app).mode)
}

#[gpui::test]
fn the_theme_follows_the_system_from_light_to_dark_and_back(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    assert_eq!(mode(window), ThemeMode::Light);
    shell.update(window, |view, view_context| {
        view.follow(Appearance::Dark, view_context);
    });
    assert_eq!(mode(window), ThemeMode::Dark);
    shell.update(window, |view, view_context| {
        view.follow(Appearance::Light, view_context);
    });
    assert_eq!(mode(window), ThemeMode::Light);
}

#[gpui::test]
fn the_window_writes_in_inter_and_jetbrains_mono(app: &mut TestAppContext) {
    let (_, window) = open(app);
    let families = window.update(|_, opened| {
        let theme = Theme::global(opened);
        (
            theme.font_family.to_string(),
            theme.mono_font_family.to_string(),
        )
    });
    assert_eq!(families, ("Inter".to_owned(), "JetBrains Mono".to_owned()));
}

#[gpui::test]
fn the_sidebar_shows_session_saved_with_each_list_browse_and_settings_last(
    app: &mut TestAppContext,
) {
    let (shell, window) = open(app);
    shell.update(window, |view, view_context| {
        view.lists = vec!["Friends".into(), "Avoid".into()];
        view_context.notify();
    });
    window.run_until_parked();
    let entries = [
        "Session",
        "Everyone",
        "Joined",
        "Left",
        "No reply",
        "Services and relays",
        "Hidden",
        "Saved",
        "All saved",
        "Friends",
        "Avoid",
        "Browse",
        "History",
        "Devices",
        "Settings",
    ];
    let tops: Vec<_> = entries
        .iter()
        .map(|entry| {
            window
                .debug_bounds(entry)
                .unwrap_or_else(|| panic!("{entry} is drawn"))
                .top()
        })
        .collect();
    assert!(tops.is_sorted(), "the entries go down in order: {tops:?}");
}

#[gpui::test]
fn clicking_an_entry_chooses_it(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    assert_eq!(
        shell.read_with(window, |view, _| view.place.clone()),
        Place::Everyone
    );
    for (entry, place) in [
        ("No reply", Place::NoReply),
        ("All saved", Place::AllSaved),
        ("Settings", Place::Settings),
    ] {
        let middle = window
            .debug_bounds(entry)
            .expect("the entry is drawn")
            .center();
        window.simulate_click(middle, Modifiers::none());
        assert_eq!(shell.read_with(window, |view, _| view.place.clone()), place);
    }
}

fn is_drawn(window: &mut VisualTestContext, text: &'static str) -> bool {
    window.debug_bounds(text).is_some()
}

fn choose(window: &mut VisualTestContext, entry: &'static str) {
    let middle = window
        .debug_bounds(entry)
        .expect("the entry is drawn")
        .center();
    window.simulate_click(middle, Modifiers::none());
    window.run_until_parked();
}

#[gpui::test]
fn the_window_opens_on_everyone_ready_to_capture(app: &mut TestAppContext) {
    let (_, window) = open(app);
    assert!(is_drawn(window, "Ready to capture"));
    assert!(is_drawn(
        window,
        "Start a capture, and then join a game on your console."
    ));
}

#[gpui::test]
fn each_view_shows_its_own_empty_state(app: &mut TestAppContext) {
    let (shell, window) = open(app);
    shell.update(window, |view, view_context| {
        view.lists = vec!["Friends".into()];
        view_context.notify();
    });
    window.run_until_parked();
    choose(window, "All saved");
    assert!(is_drawn(window, "No one is saved"));
    assert!(is_drawn(
        window,
        "To save someone, give them a label or a note, or add them to a list."
    ));
    assert!(!is_drawn(window, "Ready to capture"));
    choose(window, "Friends");
    assert!(is_drawn(window, "Friends is empty"));
    assert!(is_drawn(
        window,
        "To add someone, right-click them in another view and select this list."
    ));
    choose(window, "Left");
    assert!(is_drawn(window, "Ready to capture"));
    assert!(!is_drawn(window, "Friends is empty"));
    choose(window, "History");
    assert!(!is_drawn(window, "Ready to capture"));
    assert!(!is_drawn(window, "No one is saved"));
}
