use super::{Command, Keys, Offered, PageNumber, Scope, Step, System, commands, rows_height};
use crate::choices::{
    Addresses, Bar, Charts, Details, OwnAddresses, Sidebar, SidebarSide, SidebarSize, SidebarText,
};
use crate::clearing::Clear;
use crate::engine::Control;
use crate::settings::{self, Category, Facts};
use crate::sidebar::Place;
use crate::tests::{
    capturing, click, engine, engine_keeping, hearing, is_drawn, label, listed, note, open_on,
    refresh, save,
};
use crate::tokens::{Accent, Appearance};
use crate::wording;
use gpui::{TestAppContext, VisualTestContext};
use gpui_component::{Theme, ThemeMode};
use sniffer_engine::alerts::AlertKind;
use sniffer_engine::hiding::Target;
use sniffer_engine::storage::{Edit, ListName};
use sniffer_engine::testing::{FRIEND, Scratch, TestCapture};
use std::env::consts;
use std::net::{IpAddr, Ipv4Addr};

const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const QUAD: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const GOOGLE_ROW: &str = "Address of 8.8.8.8: 8.8.8.8";
const CLOUDFLARE: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
const START_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Start capture \u{2318}E"
} else {
    "Keys Start capture Ctrl+E"
};
const PALETTE_KEYS: &str = if cfg!(target_os = "macos") {
    "Command palette \u{21E7}\u{2318}P"
} else {
    "Command palette Ctrl+Shift+P"
};
const PAUSE_KEYS: &str = if cfg!(target_os = "macos") {
    "Pause or resume capture \u{21E7}\u{2318}E"
} else {
    "Pause or resume capture Ctrl+Shift+E"
};

const GO_TO_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Go to\u{2026} \u{2318}K"
} else {
    "Keys Go to\u{2026} Ctrl+K"
};

const PAGE_ONE_KEYS: &str = if cfg!(target_os = "macos") {
    "Keys Go to page 1 \u{2318}1"
} else {
    "Keys Go to page 1 Ctrl+1"
};

const TO_THE_END: &str = if cfg!(target_os = "macos") {
    "cmd-down"
} else {
    "ctrl-down"
};
const TO_THE_START: &str = if cfg!(target_os = "macos") {
    "cmd-up"
} else {
    "ctrl-up"
};

fn press(window: &mut VisualTestContext, keys: Keys) {
    window.simulate_keystrokes(keys.binding(System::CURRENT));
    window.run_until_parked();
}

fn key(window: &mut VisualTestContext, name: &str) {
    window.simulate_keystrokes(name);
    window.run_until_parked();
}

#[test]
fn each_system_writes_a_shortcut_its_own_way() {
    let shown = |keys: Keys| {
        (
            keys.written(System::Mac).unwrap_or_default(),
            keys.written(System::Windows).unwrap_or_default(),
        )
    };
    assert_eq!(
        shown(Keys::Palette),
        ("\u{21E7}\u{2318}P".to_owned(), "Ctrl+Shift+P".to_owned())
    );
    assert_eq!(
        shown(Keys::Find),
        ("\u{2318}F".to_owned(), "Ctrl+F".to_owned())
    );
    assert_eq!(
        shown(Keys::Settings),
        ("\u{2318},".to_owned(), "Ctrl+,".to_owned())
    );
    assert_eq!(
        shown(Keys::Zoom),
        (
            "\u{21E7}\u{2318}\u{21A9}".to_owned(),
            "Ctrl+Shift+Enter".to_owned()
        )
    );
    assert_eq!(
        [Keys::Larger, Keys::Smaller, Keys::ResetText].map(shown),
        [
            ("\u{2318}=".to_owned(), "Ctrl+=".to_owned()),
            ("\u{2318}-".to_owned(), "Ctrl+-".to_owned()),
            ("\u{2318}0".to_owned(), "Ctrl+0".to_owned()),
        ]
    );
    assert_eq!(
        [Keys::Back, Keys::Forward].map(shown),
        [
            ("\u{2325}\u{2318}[".to_owned(), "Alt+Left".to_owned()),
            ("\u{2325}\u{2318}]".to_owned(), "Alt+Right".to_owned()),
        ]
    );
    assert_eq!(
        shown(Keys::Undo),
        ("\u{2318}Z".to_owned(), "Ctrl+Z".to_owned())
    );
    assert_eq!(
        (
            Keys::Pause.binding(System::Mac),
            Keys::Pause.binding(System::Windows)
        ),
        ("cmd-shift-e", "ctrl-shift-e")
    );
}

#[test]
fn the_palette_offers_only_what_applies_and_every_word_must_match() {
    let offered = |has_selection| Offered {
        controls: &[Control::Pause, Control::Stop],
        has_selection,
        has_filters: false,
        clears: &[],
        sidebar: Sidebar::Shown,
        bar: Bar::Always,
        details: Details::Right,
        charts: Charts::Shown,
        addresses: Addresses::Shown,
        lists: vec![Place::List("Friends".into())],
        settings: settings::commands(&Facts::default()),
        ways: Vec::new(),
        people: Vec::new(),
        row: Vec::new(),
        arranging: Vec::new(),
        pins: Vec::new(),
        facts: Vec::new(),
    };
    assert_eq!(
        commands(&offered(false), Scope::Everything, "capture"),
        [
            Command::Category(Category::Capture),
            Command::Capture(Control::Pause),
            Command::Capture(Control::Stop),
            Command::CheckCaptureSetup
        ]
    );
    assert_eq!(
        commands(&offered(false), Scope::Everything, "copy"),
        [Command::CopyVersion, Command::CopyDebug]
    );
    assert_eq!(
        commands(&offered(true), Scope::Everything, "COPY"),
        [Command::Copy, Command::CopyVersion, Command::CopyDebug]
    );
    assert_eq!(
        commands(&offered(false), Scope::Everything, "clear left"),
        []
    );
    assert_eq!(
        commands(
            &Offered {
                clears: &[Clear::Left, Clear::Table],
                ..offered(false)
            },
            Scope::Everything,
            "clear"
        ),
        [Command::Clear(Clear::Left), Command::Clear(Clear::Table)]
    );
    assert_eq!(
        commands(&offered(false), Scope::Everything, "show friends"),
        [Command::Show(Place::List("Friends".into()))]
    );
    assert_eq!(
        commands(&offered(false), Scope::Everything, "sidebar"),
        [
            Command::Sidebar(Sidebar::Hidden),
            Command::Setting(settings::Next {
                key: settings::Key::SidebarSide,
                name: "Set Sidebar position to Right".to_owned(),
                change: settings::Change::SidebarSide(SidebarSide::Right),
            }),
            Command::Setting(settings::Next {
                key: settings::Key::SidebarText,
                name: "Set Sidebar text size to 13".to_owned(),
                change: settings::Change::SidebarText(SidebarText::Picked(SidebarSize::Small)),
            })
        ]
    );
    assert_eq!(
        commands(&offered(false), Scope::Everything, "details"),
        [Command::Details(Details::Below)]
    );
    assert_eq!(
        commands(&offered(false), Scope::Everything, "charts"),
        [Command::Charts(Charts::Hidden)]
    );
    assert_eq!(
        commands(&offered(false), Scope::Everything, "addresses"),
        [Command::Addresses(Addresses::Hidden)]
    );
    let named = |query: &str| -> Vec<String> {
        commands(&offered(false), Scope::Everything, query)
            .iter()
            .map(wording::command)
            .collect()
    };
    assert_eq!(named("night"), ["Set Theme to Light"]);
    assert_eq!(
        named("ember"),
        ["Set Light colorway to Ember", "Set Dark colorway to Ember"]
    );
    assert_eq!(named("switch appearance"), ["Switch appearance"]);
    assert_eq!(
        named("colorway"),
        [
            "Change colorway",
            "Set Light colorway to Ember",
            "Set Dark colorway to Ember"
        ]
    );
    assert_eq!(named("city"), ["Turn on City"]);
    assert_eq!(
        named("typeface"),
        ["Choose Interface font", "Choose Figures font"]
    );
    assert_eq!(
        named("developer"),
        ["Developer settings", "Turn on Developer mode"]
    );
    assert_eq!(named("reset layout"), ["Reset layout"]);
    assert_eq!(named("change adapter"), ["Change adapter\u{2026}"]);
    assert_eq!(named("adapter and device"), ["Change adapter\u{2026}"]);
    assert_eq!(named("title bar"), ["Set Title bar to Show on hover"]);
    assert_eq!(named("toolbar"), ["Set Title bar to Show on hover"]);
    let hidden = Offered {
        bar: Bar::Hidden,
        ..offered(false)
    };
    assert_eq!(
        commands(&hidden, Scope::Everything, "title bar")
            .iter()
            .map(wording::command)
            .collect::<Vec<_>>(),
        ["Set Title bar to Show on hover", "Reveal title bar"]
    );
    assert_eq!(commands(&offered(false), Scope::Everything, "zzz"), []);
}

#[test]
fn the_best_match_comes_first_and_groups_follow_their_best_result() {
    let offered = Offered {
        controls: &[Control::Pause, Control::Stop],
        has_selection: false,
        has_filters: false,
        clears: &[],
        sidebar: Sidebar::Shown,
        bar: Bar::Always,
        details: Details::Right,
        charts: Charts::Shown,
        addresses: Addresses::Shown,
        lists: vec![Place::List("Friends".into())],
        settings: settings::commands(&Facts::default()),
        ways: Vec::new(),
        people: Vec::new(),
        row: Vec::new(),
        arranging: Vec::new(),
        pins: Vec::new(),
        facts: Vec::new(),
    };
    let named = |query: &str| -> Vec<String> {
        commands(&offered, Scope::Everything, query)
            .iter()
            .map(wording::command)
            .collect()
    };
    assert_eq!(
        named("capture"),
        [
            "Capture settings",
            "Pause capture",
            "Stop capture",
            "Check capture setup\u{2026}"
        ],
        "a name that starts with the words beats names that only hold them"
    );
    assert_eq!(
        named("hid"),
        [
            "Hide sidebar",
            "Hide charts",
            "Hide addresses",
            "Set Title bar to Show on hover",
            "Hide rules settings",
            "Show Hidden"
        ],
        "the commands come first, because their best result starts with the words"
    );
    assert_eq!(named("open devices"), ["Open Devices"]);
    assert_eq!(
        named("reset text size"),
        ["Reset text size"],
        "an exact name leads"
    );
    assert_eq!(
        named("size"),
        [
            "Increase text size",
            "Decrease text size",
            "Reset text size",
            "Set Sidebar text size to 13",
            "Turn off Text size by wheel"
        ],
        "groups with an equal best result keep the order they're listed in"
    );
}

#[gpui::test]
fn enter_runs_the_best_match_the_palette_highlights_first(app: &mut TestAppContext) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Palette);
    window.simulate_input("capture");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Capture settings"));
    assert!(is_drawn(window, "Command Start capture"));
    key(window, "enter");
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::Settings
    );
}

#[gpui::test]
fn every_setting_is_a_command_where_a_switch_flips_and_a_choice_steps(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    press(window, Keys::Palette);
    window.simulate_input("set rows");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Set Rows to Comfortable"));
    key(window, "enter");
    press(window, Keys::Palette);
    window.simulate_input("set rows");
    window.run_until_parked();
    assert!(
        is_drawn(window, "Command Set Rows to Compact"),
        "the last choice steps back to the first"
    );
    key(window, "enter");
    press(window, Keys::Palette);
    window.simulate_input("line loss");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Turn on Line loss"));
    key(window, "enter");
    press(window, Keys::Palette);
    window.simulate_input("whois");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Turn off Look up peers"));
    key(window, "enter");
    shell.read_with(window, |view, _| {
        let sniffer = view.engine().sniffer().expect("the engine runs");
        assert!(sniffer.alert_settings().is_enabled(AlertKind::LineLoss));
        assert!(!sniffer.is_lookups_enabled());
    });
}

#[gpui::test]
fn each_hide_rule_is_a_command_that_turns_it_off_and_on_again(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    shell.update(window, |view, _| {
        assert!(
            view.engine_mut()
                .hide(vec![Target::Address(FRIEND.into())], &[])
                .is_ok()
        );
    });
    refresh(&shell, window);
    let is_on = |drawn: &mut VisualTestContext| {
        shell.read_with(drawn, |view, _| {
            let sniffer = view.engine().sniffer().expect("the engine runs");
            sniffer
                .rules()
                .expect("the rules read")
                .iter()
                .map(|rule| rule.is_on)
                .collect::<Vec<_>>()
        })
    };
    press(window, Keys::Palette);
    window.simulate_input("hide rule");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Turn off Address 203.0.113.7"));
    key(window, "enter");
    assert_eq!(is_on(window), [false]);
    press(window, Keys::Palette);
    window.simulate_input("hide rule");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Turn on Address 203.0.113.7"));
    key(window, "enter");
    assert_eq!(is_on(window), [true]);
}

#[gpui::test]
fn hide_my_own_addresses_too_is_a_command_only_while_hide_addresses_is_on(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    press(window, Keys::Palette);
    window.simulate_input("my own");
    window.run_until_parked();
    assert!(!is_drawn(
        window,
        "Command Turn on Hide my own addresses too"
    ));
    key(window, "escape");
    press(window, Keys::Palette);
    window.simulate_input("hide addresses");
    window.run_until_parked();
    key(window, "enter");
    press(window, Keys::Palette);
    window.simulate_input("my own");
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "Command Turn on Hide my own addresses too"
    ));
    key(window, "enter");
    assert_eq!(
        shell.read_with(window, |view, _| view.window_choices().own_addresses),
        OwnAddresses::Hidden
    );
}

#[gpui::test]
fn the_palette_switches_appearance_and_opens_the_colorway_of_the_mode_on_screen(
    app: &mut TestAppContext,
) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    let mode = |shown: &mut VisualTestContext| shown.update(|_, opened| Theme::global(opened).mode);
    assert_eq!(mode(window), ThemeMode::Light);
    press(window, Keys::Palette);
    window.simulate_input("switch appearance");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Switch appearance"));
    key(window, "enter");
    assert_eq!(mode(window), ThemeMode::Dark);
    press(window, Keys::Palette);
    window.simulate_input("change colorway");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Change colorway\u{2026}"));
    key(window, "enter");
    assert!(
        is_drawn(window, "Ultramarine Current"),
        "the colorway of the dark theme is marked"
    );
    window.simulate_input("ember");
    window.run_until_parked();
    key(window, "enter");
    let colorways = shell.read_with(window, |view, _| view.window_choices().colorways);
    assert_eq!(colorways.of(Appearance::Dark), Accent::Ember);
    assert_eq!(colorways.of(Appearance::Light), Accent::Ultramarine);
    press(window, Keys::Palette);
    window.simulate_input("switch appearance");
    window.run_until_parked();
    key(window, "enter");
    assert_eq!(mode(window), ThemeMode::Light);
}

#[gpui::test]
fn the_shortcut_opens_the_palette_where_arrows_and_enter_run_a_command(app: &mut TestAppContext) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Palette);
    assert!(is_drawn(window, "Command Start capture"));
    assert!(is_drawn(window, START_KEYS));
    window.simulate_input("open");
    window.run_until_parked();
    assert!(!is_drawn(window, "Command Start capture"));
    assert!(is_drawn(window, "Command Open History"));
    key(window, "down");
    key(window, "enter");
    assert!(!is_drawn(window, "Command Open History"));
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::Devices
    );
    press(window, Keys::Palette);
    window.simulate_input("zzz");
    window.run_until_parked();
    assert!(is_drawn(window, "No commands match."));
    key(window, "escape");
    assert!(!is_drawn(window, "No commands match."));
}

#[gpui::test]
fn the_capture_shortcuts_start_pause_resume_and_stop(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Capture);
    assert!(is_drawn(window, "Pause"));
    press(window, Keys::Pause);
    assert!(is_drawn(window, "Paused on Intel(R) Wi-Fi 6 AX201 160MHz"));
    assert!(!is_drawn(window, "Pause"));
    press(window, Keys::Pause);
    assert!(is_drawn(window, "Pause"));
    assert!(!is_drawn(window, "Paused on Intel(R) Wi-Fi 6 AX201 160MHz"));
}

#[gpui::test]
fn arrows_move_the_selection_and_escape_closes_the_details_then_clears_it(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE, QUAD])), 2);
    let selected =
        |drawn: &mut VisualTestContext| shell.read_with(drawn, |view, _| view.selected());
    key(window, "down");
    let first = selected(window).expect("a row is selected");
    key(window, "down");
    let second = selected(window).expect("a row is selected");
    assert_ne!(first, second);
    assert!([GOOGLE, QUAD].contains(&first) && [GOOGLE, QUAD].contains(&second));
    key(window, "down");
    assert_eq!(
        selected(window),
        Some(second),
        "the last row stays selected"
    );
    key(window, "up");
    assert_eq!(selected(window), Some(first));
    key(window, "escape");
    assert_eq!(selected(window), Some(first), "the row stays selected");
    key(window, "escape");
    assert_eq!(selected(window), None);
}

#[gpui::test]
fn the_find_shortcut_types_into_the_search_box(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE, QUAD])), 2);
    click(window, "Devices");
    press(window, Keys::Find);
    window.simulate_input("9.9.9");
    window.run_until_parked();
    assert!(is_drawn(window, "Address of 9.9.9.9: 9.9.9.9"));
    assert!(!is_drawn(window, "Address of 8.8.8.8: 8.8.8.8"));
}

#[gpui::test]
fn settings_list_each_shortcut_as_this_system_writes_it(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Settings);
    click(window, "Shortcuts");
    assert!(is_drawn(window, PALETTE_KEYS));
    assert!(is_drawn(window, PAUSE_KEYS));
    assert!(is_drawn(
        window,
        if cfg!(target_os = "macos") {
            "Zoom table \u{21E7}\u{2318}\u{21A9}"
        } else {
            "Zoom table Ctrl+Shift+Enter"
        }
    ));
}

#[cfg(target_os = "macos")]
#[gpui::test]
fn the_mac_menu_bar_names_each_menu_and_its_items(app: &mut TestAppContext) {
    let _opened = open_on(app, engine(TestCapture::opened()));
    let menus = app
        .update(|opened| opened.get_menus())
        .expect("the menus are set");
    let named: Vec<(String, Vec<String>)> = menus
        .iter()
        .map(|menu| {
            let items = menu
                .items
                .iter()
                .map(|item| match item {
                    gpui::OwnedMenuItem::Action { name, .. } => name.clone(),
                    gpui::OwnedMenuItem::Separator => "-".to_owned(),
                    gpui::OwnedMenuItem::Submenu(_) | gpui::OwnedMenuItem::SystemMenu(_) => {
                        "other".to_owned()
                    }
                })
                .collect();
            (menu.name.to_string(), items)
        })
        .collect();
    let expected = [
        ("Sniffer", vec!["Settings\u{2026}", "-", "Quit Sniffer"]),
        (
            "File",
            vec![
                "Import Saved People\u{2026}",
                "Export Saved People\u{2026}",
                "-",
                "Export Table as CSV\u{2026}",
                "Export Table as JSON\u{2026}",
            ],
        ),
        (
            "Capture",
            vec!["Start or Stop Capture", "Pause or Resume Capture"],
        ),
        (
            "Edit",
            vec!["Undo", "-", "Copy Address", "Find Peer", "Filter Peers"],
        ),
        (
            "View",
            vec![
                "Command Palette\u{2026}",
                "Go To\u{2026}",
                "Show or Hide Sidebar",
                "Reveal Title Bar",
                "Move Details",
                "Show or Hide Charts",
                "Show or Hide Addresses",
                "Zoom Table",
                "-",
                "Increase Text Size",
                "Decrease Text Size",
                "Reset Text Size",
                "-",
                "Navigate Back",
                "Navigate Forward",
            ],
        ),
    ]
    .map(|(name, items)| {
        (
            name.to_owned(),
            items.into_iter().map(str::to_owned).collect::<Vec<_>>(),
        )
    });
    assert_eq!(named, expected);
}

#[test]
fn a_page_moves_twelve_rows_and_no_step_leaves_the_list() {
    assert_eq!(Step::PageDown.moved(0, 30, 12), 12);
    assert_eq!(Step::PageDown.moved(20, 30, 12), 29);
    assert_eq!(Step::PageUp.moved(20, 30, 12), 8);
    assert_eq!(Step::PageUp.moved(5, 30, 12), 0);
    assert_eq!(Step::Next.moved(29, 30, 12), 29);
    assert_eq!(Step::Previous.moved(0, 30, 12), 0);
    assert_eq!(Step::Last.moved(3, 30, 12), 29);
    assert_eq!(Step::First.moved(3, 30, 12), 0);
    assert_eq!(Step::Next.moved(0, 0, 12), 0);
}

#[gpui::test]
fn the_palette_key_closes_the_palette_again(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Palette);
    assert!(is_drawn(window, "Command Start capture"));
    assert!(is_drawn(
        window,
        "Field Search commands, settings, pages, lists and peers"
    ));
    press(window, Keys::Palette);
    assert!(!is_drawn(window, "Command Start capture"));
}

#[gpui::test]
fn every_list_key_picks_the_row_it_names(app: &mut TestAppContext) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    for (keys, expected) in [
        (vec![TO_THE_END], None),
        (vec![TO_THE_END, "ctrl-p"], Some(Place::Settings)),
        (vec!["tab"], Some(Place::Devices)),
        (
            vec![TO_THE_END, "shift-tab", "ctrl-k"],
            Some(Place::Devices),
        ),
        (vec!["ctrl-j", "ctrl-n"], Some(Place::Settings)),
        (vec!["alt-down"], None),
        (vec![TO_THE_END, "alt-up"], Some(Place::History)),
        (vec![TO_THE_END, TO_THE_START], Some(Place::History)),
    ] {
        press(window, Keys::Palette);
        window.simulate_input("open");
        window.run_until_parked();
        for typed in &keys {
            key(window, typed);
        }
        key(window, "enter");
        if let Some(place) = expected {
            assert_eq!(
                shell.read_with(window, |view, _| view.place().clone()),
                place,
                "{keys:?}"
            );
        } else {
            assert!(is_drawn(window, "Current step Welcome"), "{keys:?}");
            key(window, "escape");
        }
    }
}

#[gpui::test]
fn the_highlighted_row_scrolls_into_view(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Palette);
    key(window, TO_THE_END);
    let field = window
        .debug_bounds("Field Search commands, settings, pages, lists and peers")
        .expect("the field is drawn");
    let last = window
        .debug_bounds("Command Shortcuts settings")
        .expect("the last row is drawn");
    assert!(last.top() >= field.bottom(), "{last:?} under {field:?}");
    assert!(
        f32::from(last.bottom()) <= f32::from(field.bottom()) + rows_height() + 1.0,
        "{last:?} above the end of the list"
    );
}

#[gpui::test]
fn the_view_menu_actions_change_the_layout(app: &mut TestAppContext) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    let layout = |drawn: &mut VisualTestContext| {
        shell.read_with(drawn, |view, _| {
            let choices = view.window_choices();
            (choices.details, choices.charts, choices.addresses)
        })
    };
    assert_eq!(
        layout(window),
        (Details::Right, Charts::Shown, Addresses::Shown)
    );
    window.dispatch_action(super::Press(Keys::Details));
    window.dispatch_action(super::Press(Keys::Charts));
    window.dispatch_action(super::Press(Keys::Addresses));
    window.run_until_parked();
    assert_eq!(
        layout(window),
        (Details::Below, Charts::Hidden, Addresses::Hidden)
    );
}

#[gpui::test]
fn the_palette_finds_peers_by_address_label_and_note_with_their_status(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE, QUAD])), 2);
    save(
        &shell,
        window,
        vec![
            label(GOOGLE, "Alice"),
            note(QUAD, "Met in the lobby"),
            label(CLOUDFLARE, "Bob"),
        ],
    );
    press(window, Keys::Palette);
    assert!(
        !is_drawn(window, "Peer Alice"),
        "peers wait for something typed"
    );
    window.simulate_input("alice");
    window.run_until_parked();
    assert!(is_drawn(window, "Peer Alice"));
    assert!(is_drawn(window, "Alice 8.8.8.8"));
    assert!(is_drawn(window, "Presence Alice Here now"));
    key(window, "escape");
    press(window, Keys::Palette);
    window.simulate_input("lobby");
    window.run_until_parked();
    assert!(is_drawn(window, "Peer 9.9.9.9"));
    key(window, "escape");
    press(window, Keys::Palette);
    window.simulate_input("bob");
    window.run_until_parked();
    assert!(is_drawn(window, "Presence Bob Not here"));
    key(window, "enter");
    assert_eq!(
        shell.read_with(window, |view, _| (view.place().clone(), view.selected())),
        (Place::AllSaved, Some(CLOUDFLARE))
    );
    press(window, Keys::Palette);
    window.simulate_input("8.8.8");
    window.run_until_parked();
    key(window, "enter");
    assert_eq!(
        shell.read_with(window, |view, _| (view.place().clone(), view.selected())),
        (Place::Everyone, Some(GOOGLE))
    );
}

#[gpui::test]
fn a_peer_row_shows_its_country_flag_here_or_not(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    save(
        &shell,
        window,
        vec![label(GOOGLE, "Alice"), label(QUAD, "Bob")],
    );
    press(window, Keys::Palette);
    window.simulate_input("alice");
    window.run_until_parked();
    assert!(is_drawn(window, "Presence Alice Here now"));
    assert!(is_drawn(window, "Flag Alice US"));
    key(window, "escape");
    press(window, Keys::Palette);
    window.simulate_input("bob");
    window.run_until_parked();
    assert!(is_drawn(window, "Presence Bob Not here"));
    assert!(is_drawn(window, "Flag Bob US"));
}

#[gpui::test]
fn a_peer_row_covers_its_address_while_addresses_are_hidden(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    save(&shell, window, vec![label(GOOGLE, "Alice")]);
    press(window, Keys::Palette);
    window.simulate_input("hide addresses");
    window.run_until_parked();
    key(window, "enter");
    press(window, Keys::Palette);
    window.simulate_input("alice");
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "Alice \u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}"
    ));
    assert!(!is_drawn(window, "Alice 8.8.8.8"));
}

#[gpui::test]
fn go_to_opens_on_peers_lists_and_pages_and_closes_again(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE, QUAD])), 2);
    save(&shell, window, vec![label(QUAD, "Alice")]);
    press(window, Keys::GoTo);
    assert!(is_drawn(window, "Field Search peers, lists and pages"));
    assert!(is_drawn(window, "Command Show Everyone"));
    assert!(is_drawn(window, "Command Show All saved"));
    assert!(is_drawn(window, "Command Open History"));
    assert!(is_drawn(window, "Peer 8.8.8.8"));
    assert!(is_drawn(window, "Peer Alice"));
    assert!(!is_drawn(window, "Command Stop capture"));
    window.simulate_input("alice");
    window.run_until_parked();
    assert!(!is_drawn(window, "Peer 8.8.8.8"));
    key(window, "enter");
    assert_eq!(
        shell.read_with(window, |view, _| view.selected()),
        Some(QUAD)
    );
    press(window, Keys::GoTo);
    window.simulate_input("zzz");
    window.run_until_parked();
    assert!(is_drawn(window, "Nothing matches."));
    press(window, Keys::GoTo);
    if cfg!(target_os = "windows") {
        assert!(
            is_drawn(window, "Field Search peers, lists and pages"),
            "Ctrl+K in the field moves up a row, so Escape closes Go to on Windows"
        );
        key(window, "escape");
    }
    assert!(!is_drawn(window, "Field Search peers, lists and pages"));
}

#[gpui::test]
fn go_to_in_the_palette_is_a_step_that_escape_leaves(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Palette);
    window.simulate_input("go to");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Go to\u{2026}"));
    assert!(is_drawn(window, GO_TO_KEYS));
    key(window, "enter");
    assert!(is_drawn(window, "Field Search peers, lists and pages"));
    key(window, "escape");
    assert!(is_drawn(
        window,
        "Field Search commands, settings, pages, lists and peers"
    ));
}

#[gpui::test]
fn the_number_keys_go_to_the_pages_in_sidebar_order(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let place =
        |shown: &mut VisualTestContext| shell.read_with(shown, |view, _| view.place().clone());
    press(window, Keys::Page(PageNumber::Three));
    assert_eq!(place(window), Place::Left);
    press(window, Keys::Page(PageNumber::Eight));
    assert_eq!(place(window), Place::History);
    save(
        &shell,
        window,
        vec![Edit::MakeList(
            ListName::parse("Friends").expect("a list name"),
        )],
    );
    press(window, Keys::Page(PageNumber::Eight));
    assert_eq!(place(window), Place::List("Friends".into()));
    press(window, Keys::Page(PageNumber::Nine));
    assert_eq!(place(window), Place::History);
    press(window, Keys::Palette);
    window.simulate_input("page 1");
    window.run_until_parked();
    assert!(is_drawn(window, PAGE_ONE_KEYS));
    key(window, "enter");
    assert_eq!(place(window), Place::Everyone);
}

#[test]
fn each_system_writes_the_page_keys_its_own_way() {
    let shown = |page| {
        let keys = Keys::Page(page);
        (
            keys.written(System::Mac).unwrap_or_default(),
            keys.written(System::Windows).unwrap_or_default(),
        )
    };
    assert_eq!(
        [PageNumber::One, PageNumber::Nine].map(shown),
        [
            ("\u{2318}1".to_owned(), "Ctrl+1".to_owned()),
            ("\u{2318}9".to_owned(), "Ctrl+9".to_owned()),
        ]
    );
}

fn copied(window: &VisualTestContext) -> String {
    window
        .read_from_clipboard()
        .and_then(|item| item.text())
        .unwrap_or_default()
}

#[gpui::test]
fn copy_version_info_copies_the_version_and_the_system(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Palette);
    window.simulate_input("copy version info");
    window.run_until_parked();
    key(window, "enter");
    let system = if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Windows"
    };
    assert_eq!(
        copied(window),
        format!(
            "Sniffer {} on {system} {}",
            env!("CARGO_PKG_VERSION"),
            consts::ARCH
        )
    );
}

#[gpui::test]
fn copy_debug_info_counts_peers_but_never_holds_an_address(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE, QUAD])), 2);
    save(
        &shell,
        window,
        vec![label(GOOGLE, "Alice"), label(CLOUDFLARE, "Bob")],
    );
    press(window, Keys::Palette);
    window.simulate_input("copy debug info");
    window.run_until_parked();
    key(window, "enter");
    let info = copied(window);
    let lines: Vec<&str> = info.lines().skip(1).collect();
    assert_eq!(
        lines,
        [
            "Npcap: 1.86",
            "Capture: Capturing",
            "Peers: 2",
            "Lists: 0",
            "Saved people: 2",
            "Hide addresses: Off"
        ]
    );
    for address in [GOOGLE, QUAD, CLOUDFLARE] {
        assert!(!info.contains(&address.to_string()));
    }
}

#[gpui::test]
fn every_row_menu_entry_is_a_palette_command_with_the_same_name(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    click(window, GOOGLE_ROW);
    press(window, Keys::Palette);
    for command in [
        "Command Copy address",
        "Command Copy row",
        "Command Label",
        "Command Add to list\u{2026}",
        "Command Show only this country",
        "Command Show only this network",
        "Command Hide this address",
        "Command Hide this network",
    ] {
        assert!(is_drawn(window, command), "{command} is drawn");
    }
    window.simulate_input("copy row");
    window.run_until_parked();
    key(window, "enter");
    assert!(copied(window).contains("8.8.8.8"));
    press(window, Keys::Palette);
    window.simulate_input("hide this address");
    window.run_until_parked();
    key(window, "enter");
    let is_hidden = shell.read_with(window, |view, _| {
        view.engine().view().is_some_and(|known| {
            known
                .sightings
                .rows
                .iter()
                .any(|sighting| sighting.address == GOOGLE && sighting.is_hidden())
        })
    });
    assert!(is_hidden);
    press(window, Keys::Palette);
    window.simulate_input("hide this address");
    window.run_until_parked();
    assert!(!is_drawn(window, "Command Hide this address"));
}

#[gpui::test]
fn delete_list_in_the_palette_deletes_the_list_on_screen(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let named = |name: &str| ListName::parse(name).expect("a list name");
    save(
        &shell,
        window,
        vec![Edit::MakeList(named("Empty")), listed(QUAD, "Friends")],
    );
    let lists = |shown: &mut VisualTestContext| {
        shell.read_with(shown, |view, _| {
            view.engine()
                .lists()
                .iter()
                .map(|list| list.name.text().to_owned())
                .collect::<Vec<_>>()
        })
    };
    press(window, Keys::Palette);
    window.simulate_input("delete list");
    window.run_until_parked();
    assert!(
        !is_drawn(window, "Command Delete list"),
        "only a list on screen can be deleted"
    );
    key(window, "escape");
    press(window, Keys::Palette);
    window.simulate_input("show empty");
    window.run_until_parked();
    key(window, "enter");
    press(window, Keys::Palette);
    window.simulate_input("delete list");
    window.run_until_parked();
    key(window, "enter");
    refresh(&shell, window);
    assert_eq!(lists(window), ["Friends"]);
    press(window, Keys::Palette);
    window.simulate_input("show friends");
    window.run_until_parked();
    key(window, "enter");
    press(window, Keys::Palette);
    window.simulate_input("delete list");
    window.run_until_parked();
    key(window, "enter");
    assert!(is_drawn(
        window,
        "Delete Friends? The 1 person on it keeps their label, note and other lists."
    ));
    click(window, "Delete list");
    refresh(&shell, window);
    assert_eq!(lists(window), Vec::<String>::new());
}
