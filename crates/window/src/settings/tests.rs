use super::{Category, Control, Facts, Key, entries, found};
use crate::choices::{Choices, FirstRun};
use crate::keymap::Keys;
use crate::palette::System;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tests::{
    activate, capturing, click, engine, engine_keeping, hearing, hover, is_drawn, is_painted,
    is_ringed, listed, open_on, refresh, ring_of, save, tab_to,
};
use crate::tokens::{Accent, Appearance, Tokens};
use crate::wording::{capture_access, npcap_version};
use gpui::{Anchor, Entity, Modifiers, MouseButton, TestAppContext, VisualTestContext, point, px};
use gpui_component::{Theme, ThemeMode};
use sniffer_engine::alerts::{AlertKind, Delivery};
use sniffer_engine::effects::Motion;
use sniffer_engine::formats::{
    Addresses, Clock, DateStyle, DateZone, Dates, FormatChoices, Formats, Numbers,
};
use sniffer_engine::hiding::Target;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::npcap::{CaptureAccess, Defect, Npcap, Version};
use sniffer_engine::setting::{PlaceColumn, WindowWord};
use sniffer_engine::storage::{Edit, SettingValue};
use sniffer_engine::testing::{FRIEND, Scratch, TestCapture, outdated_npcap};
use sniffer_engine::text;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const ROW: &str = "Address of 8.8.8.8: 8.8.8.8";

fn type_into(window: &mut VisualTestContext, field: &'static str, text: &str) {
    click(window, field);
    window.simulate_keystrokes(&["backspace"; 24].join(" "));
    window.simulate_input(text);
    window.run_until_parked();
}

fn press(window: &mut VisualTestContext, keys: Keys) {
    window.simulate_keystrokes(keys.binding(System::CURRENT));
    window.run_until_parked();
}

fn mode(window: &mut VisualTestContext) -> ThemeMode {
    window.update(|_, app| Theme::global(app).mode)
}

#[test]
fn a_category_lists_its_own_settings_and_a_search_looks_through_every_category() {
    let all = entries(&Facts::default());
    let names = |found: Vec<super::Entry>| -> Vec<String> {
        found
            .into_iter()
            .map(|entry| entry.name.to_string())
            .collect()
    };
    assert_eq!(
        names(found(all.clone(), Category::Appearance, "")),
        [
            "Theme",
            "Light colorway",
            "Dark colorway",
            "Interface font",
            "Figures font",
            "Clock",
            "Dates",
            "Numbers",
            "Use UTC"
        ]
    );
    assert_eq!(
        names(found(all.clone(), Category::Interface, "")),
        [
            "Animation",
            "Title bar",
            "Stronger rules",
            "Wider scrollbars",
            "Sidebar position",
            "Sidebar text size"
        ]
    );
    assert_eq!(
        names(found(all.clone(), Category::General, "")),
        ["Adapter and device", "Look up peers", "Hide addresses"]
    );
    assert_eq!(
        names(found(all.clone(), Category::Capture, "  ")),
        ["Npcap version", "Capture access", "Line target"]
    );
    assert_eq!(
        names(found(all.clone(), Category::Appearance, "downloads city")),
        ["City", "Region", "Time zone"]
    );
    assert_eq!(
        names(found(
            all.clone(),
            Category::Appearance,
            "NOTIFICATIONS listed"
        )),
        ["Listed peer", "Listed peer returns"]
    );
    assert!(found(all, Category::Data, "zzz").is_empty());
}

#[test]
fn a_search_finds_a_setting_by_its_synonyms() {
    let all = entries(&Facts::default());
    let names = |query: &str| -> Vec<String> {
        found(all.clone(), Category::Data, query)
            .into_iter()
            .map(|entry| entry.name.to_string())
            .collect()
    };
    assert_eq!(names("night"), ["Theme"]);
    assert_eq!(names("accent"), ["Light colorway", "Dark colorway"]);
    assert_eq!(names("whois"), ["Look up peers", "RDAP"]);
    assert_eq!(names("STREAMING"), ["Hide addresses"]);
    assert_eq!(names("packet loss"), ["Line loss"]);
    assert_eq!(names("density"), ["Rows"]);
}

#[gpui::test]
fn settings_open_on_general_and_go_back_to_the_peers(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    assert!(is_drawn(window, "Title General"));
    assert!(is_drawn(window, "Setting Adapter and device"));
    assert!(is_drawn(window, "Setting Look up peers"));
    assert!(is_drawn(window, "Setting Hide addresses"));
    click(window, "Appearance");
    assert!(is_drawn(window, "Title Appearance"));
    assert!(is_drawn(
        window,
        "Sets a light or dark theme, or follows the system\u{2019}s theme with System."
    ));
    assert!(is_drawn(window, "Light colorway Ultramarine"));
    assert!(is_drawn(window, "Dark colorway Ultramarine"));
    assert!(
        is_drawn(window, "Light colorway Ultramarine solid")
            && is_drawn(window, "Light colorway Ultramarine accent"),
        "a colorway is a preview drawn with its solid and accent colors"
    );
    assert!(is_drawn(window, "Label Dark colorway Ember"));
    assert!(
        is_drawn(window, "System Light accent") && is_drawn(window, "System Dark accent"),
        "System previews the light and the dark theme side by side"
    );
    assert!(is_drawn(window, "Light Light solid") && !is_drawn(window, "Light Dark solid"));
    assert!(is_drawn(window, "Label Theme Dark"));
    assert!(!is_drawn(window, "Everyone"));
    click(window, "Capture");
    assert!(is_drawn(window, "Title Capture"));
    assert!(is_drawn(window, "Setting Npcap version"));
    assert!(!is_drawn(window, "Setting Theme"));
    click(window, "Back");
    assert!(is_drawn(window, "Everyone"));
    assert!(is_drawn(window, "No capture is running."));
}

#[gpui::test]
fn a_theme_chosen_in_settings_wins_over_the_system_and_stays_after_a_restart(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert_eq!(mode(window), ThemeMode::Light);
    click(window, "Settings");
    click(window, "Appearance");
    click(window, "Theme Dark");
    click(window, "Dark colorway Ember");
    assert_eq!(mode(window), ThemeMode::Dark);
    shell.update(window, |view, view_context| {
        view.follow(Appearance::Light, view_context);
    });
    assert_eq!(mode(window), ThemeMode::Dark);
    let saved = shell.update(window, |view, _| {
        let choices = view
            .engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices();
        view.engine_mut().stop();
        choices
    });
    let word = |text| WindowWord::parse(text).expect("a word");
    assert_eq!(
        saved,
        BTreeMap::from([
            (word("colorway-dark"), word("ember")),
            (word("first-run"), word("seen")),
            (word("settings-page"), word("appearance")),
            (word("theme"), word("dark"))
        ])
    );
    let (reopened, again) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert_eq!(mode(again), ThemeMode::Dark);
    let colorways = reopened.read_with(again, |view, _| view.window_choices().colorways);
    assert_eq!(colorways.of(Appearance::Dark), Accent::Ember);
    assert_eq!(colorways.of(Appearance::Light), Accent::Ultramarine);
}

fn saved_formats(shell: &Entity<Shell>, window: &mut VisualTestContext) -> FormatChoices {
    shell.update(window, |view, _| {
        let chosen = view
            .engine()
            .sniffer()
            .expect("the engine runs")
            .formats()
            .choices()
            .clone();
        view.engine_mut().stop();
        chosen
    })
}

fn window_words(
    shell: &Entity<Shell>,
    window: &mut VisualTestContext,
) -> BTreeMap<WindowWord, WindowWord> {
    shell.update(window, |view, _| {
        let choices = view
            .engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices();
        view.engine_mut().stop();
        choices
    })
}

fn word(text: &str) -> WindowWord {
    WindowWord::parse(text).expect("a word")
}

#[gpui::test]
fn the_sidebar_hides_from_layout_the_title_bar_or_its_shortcut_and_stays_hidden(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(is_drawn(window, "Everyone"));
    click(window, "Settings");
    assert!(!is_drawn(window, "Hide sidebar"));
    click(window, "Layout");
    assert!(is_drawn(window, "Title Layout"));
    click(window, "Sidebar Hidden");
    assert!(is_drawn(window, "Back"));
    click(window, "Back");
    assert!(!is_drawn(window, "Everyone"));
    assert!(is_drawn(window, "No capture is running."));
    click(window, "Show sidebar");
    assert!(is_drawn(window, "Everyone"));
    window.simulate_keystrokes(Keys::Sidebar.binding(System::CURRENT));
    window.run_until_parked();
    assert!(!is_drawn(window, "Everyone"));
    assert_eq!(
        window_words(&shell, window).get(&word("sidebar")),
        Some(&word("hidden"))
    );
    let (_, again) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(!is_drawn(again, "Everyone"));
    assert!(is_drawn(again, "Show sidebar"));
}

#[gpui::test]
fn the_details_move_below_the_table_and_stay_there(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    click(window, ROW);
    let place = |opened: &mut VisualTestContext| {
        let section = opened
            .debug_bounds("Section Location")
            .expect("the details are drawn");
        let row = opened.debug_bounds(ROW).expect("the row is drawn");
        (section.left() > row.right(), section.top() > row.bottom())
    };
    assert_eq!(place(window), (true, false));
    click(window, "Settings");
    click(window, "Layout");
    click(window, "Details Below");
    click(window, "Back");
    assert_eq!(place(window), (false, true));
    assert_eq!(
        window_words(&shell, window).get(&word("details")),
        Some(&word("below"))
    );
    let (_, again) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    click(again, ROW);
    assert_eq!(place(again), (false, true));
}

#[gpui::test]
fn the_charts_hide_from_layout_and_stay_hidden(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    assert!(is_drawn(window, "Packets/s"));
    click(window, "Settings");
    click(window, "Layout");
    click(window, "Charts Hidden");
    click(window, "Back");
    assert!(!is_drawn(window, "Packets/s"));
    assert!(is_drawn(window, ROW));
    assert_eq!(
        window_words(&shell, window).get(&word("charts")),
        Some(&word("hidden"))
    );
    let (_, again) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    assert!(!is_drawn(again, "Packets/s"));
}

#[gpui::test]
fn reset_layout_returns_the_sidebar_details_and_charts_to_their_defaults(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Layout");
    click(window, "Sidebar Hidden");
    click(window, "Details Below");
    click(window, "Charts Hidden");
    assert_ne!(
        shell.read_with(window, |view, _| view.window_choices()),
        Choices::default()
    );
    click(window, "Reset layout");
    assert_eq!(
        shell.read_with(window, |view, _| view.window_choices()),
        Choices {
            first_run: FirstRun::Seen,
            ..Choices::default()
        }
    );
    let saved = window_words(&shell, window);
    for (name, value) in [
        ("sidebar", "shown"),
        ("details", "right"),
        ("charts", "shown"),
    ] {
        assert_eq!(saved.get(&word(name)), Some(&word(value)), "{name}");
    }
}

#[gpui::test]
fn hide_addresses_covers_the_table_the_details_and_saved_people_but_copies_the_real_address(
    app: &mut TestAppContext,
) {
    const COVERED: &str = "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}";
    let scratch = Scratch::new();
    let (shell, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    save(&shell, window, vec![listed(GOOGLE, "Friends")]);
    click(window, ROW);
    assert!(is_drawn(window, "Header 8.8.8.8"));
    click(window, "Settings");
    click(window, "Hide addresses Off");
    click(window, "Back");
    let covered_row: &'static str = format!("Address of 8.8.8.8: {COVERED}").leak();
    let covered_details: &'static str = format!("Header {COVERED}").leak();
    assert!(is_drawn(window, covered_row));
    assert!(!is_drawn(window, ROW));
    assert!(is_drawn(window, covered_details));
    click(window, "Copy address");
    assert_eq!(
        window.read_from_clipboard().and_then(|item| item.text()),
        Some("8.8.8.8".to_owned())
    );
    click(window, "All saved");
    assert!(is_drawn(window, covered_row));
    assert_eq!(saved_formats(&shell, window).addresses, Addresses::Hidden);
    let (_, again) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    assert!(is_drawn(again, covered_row));
}

#[gpui::test]
fn hide_my_own_addresses_too_shows_only_while_hide_addresses_is_on_and_is_kept(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    assert!(!is_drawn(window, "Hide my own addresses too Off"));
    click(window, "Hide addresses Off");
    click(window, "Hide my own addresses too Off");
    assert!(is_drawn(window, "Hide my own addresses too On"));
    assert_eq!(
        saved_formats(&shell, window).own_addresses,
        Addresses::Hidden
    );
    click(window, "Hide addresses On");
    assert!(!is_drawn(window, "Hide my own addresses too On"));
    click(window, "Hide addresses Off");
    assert!(is_drawn(window, "Hide my own addresses too On"));
    let (_, again) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(again, "Settings");
    assert!(is_drawn(again, "Hide my own addresses too On"));
}

#[gpui::test]
fn searching_settings_shows_matches_from_every_category_or_says_none_match(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    assert!(
        is_drawn(window, "Mark Search settings"),
        "the field shows a magnifier"
    );
    type_into(window, "Field Search settings", "city");
    assert!(is_drawn(window, "Title Search results"));
    assert!(is_drawn(window, "Setting City"));
    assert!(is_drawn(window, "Setting Region"));
    assert!(!is_drawn(window, "Setting Theme"));
    type_into(window, "Field Search settings", "night");
    assert!(is_drawn(window, "Setting Theme"));
    assert!(
        !is_drawn(window, "night"),
        "a synonym matches but never shows"
    );
    type_into(window, "Field Search settings", "zzz");
    assert!(is_drawn(window, "No settings match."));
    click(window, "Notifications");
    assert!(is_drawn(window, "Title Notifications"));
    assert!(is_drawn(window, "Setting New peer"));
}

#[gpui::test]
fn a_search_result_names_its_page_and_opens_it_with_the_setting_highlighted(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    type_into(window, "Field Search settings", "whois");
    assert!(is_drawn(window, "Place Look up peers General"));
    click(window, "Setting Look up peers");
    assert!(is_drawn(window, "Title General"));
    assert!(is_drawn(window, "Highlighted Look up peers"));
    assert!(!is_drawn(window, "Place Look up peers General"));
    assert!(!is_drawn(window, "Highlighted Hide addresses"));
    type_into(window, "Field Search settings", "night");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(window, "Title Appearance"));
    assert!(is_drawn(window, "Highlighted Theme"));
    click(window, "Layout");
    click(window, "Appearance");
    assert!(!is_drawn(window, "Highlighted Theme"));
}

#[gpui::test]
fn a_changed_setting_shows_a_reset_under_the_pointer_that_returns_its_default(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Appearance");
    hover(window, "Setting Theme");
    assert!(
        !is_drawn(window, "Reset Theme"),
        "an unchanged setting has no reset"
    );
    click(window, "Theme Dark");
    hover(window, "Setting Light colorway");
    assert!(
        !is_drawn(window, "Reset Theme"),
        "the reset shows only under the pointer"
    );
    hover(window, "Setting Theme");
    assert_eq!(mode(window), ThemeMode::Dark);
    click(window, "Reset Theme");
    assert_eq!(mode(window), ThemeMode::Light);
    assert!(!is_drawn(window, "Reset Theme"));
    click(window, "General");
    click(window, "Look up peers On");
    hover(window, "Setting Look up peers");
    click(window, "Reset Look up peers");
    assert!(is_drawn(window, "Look up peers On"));
    click(window, "Capture");
    click(window, "Advanced settings");
    type_into(window, "Field Line target", "9.9.9.9");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    hover(window, "Setting Line target");
    click(window, "Reset Line target");
    shell.read_with(window, |view, _| {
        let sniffer = view.engine().sniffer().expect("the engine runs");
        assert!(sniffer.is_lookups_enabled());
        assert_eq!(sniffer.line_target(), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    });
}

#[gpui::test]
fn about_shows_the_version_and_each_license_that_ships_with_sniffer(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    click(window, "Settings");
    click(window, "About");
    assert!(is_drawn(window, "Title About"));
    assert!(is_drawn(window, "Version 0.1.0"));
    assert!(is_drawn(window, "Setting flag-icons"));
    assert!(is_drawn(
        window,
        "The country flags are made from flag-icons by Panayiotis Lipiridis, under the MIT License."
    ));
    assert!(is_drawn(window, "License flag-icons"));
    assert!(is_drawn(
        window,
        "The interface font is Inter by the Inter Project Authors, under the SIL Open Font License 1.1."
    ));
    assert!(is_drawn(window, "License Inter"));
    assert!(is_drawn(
        window,
        "The figures font is JetBrains Mono by the JetBrains Mono Project Authors, under the SIL Open Font License 1.1."
    ));
    assert!(is_drawn(window, "License JetBrains Mono"));
    let all = entries(&Facts::default());
    let names: Vec<String> = found(all, Category::General, "ofl")
        .into_iter()
        .map(|entry| entry.name.to_string())
        .collect();
    assert_eq!(names, ["Inter", "JetBrains Mono"]);
}

#[gpui::test]
fn stronger_rules_draws_every_rule_in_the_strong_color_and_stays(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let border =
        |shown: &mut VisualTestContext| shown.update(|_, opened| Theme::global(opened).border);
    let thin = Tokens::of(Appearance::Light, Accent::default());
    assert_eq!(border(window), thin.rule);
    click(window, "Settings");
    click(window, "Interface");
    assert!(is_drawn(window, "Title Interface"));
    assert!(is_drawn(
        window,
        "Draws the lines between panels, rows and fields darker in the light theme and brighter in the dark theme."
    ));
    click(window, "Stronger rules Off");
    assert!(is_drawn(window, "Stronger rules On"));
    assert_eq!(border(window), thin.strong());
    assert_eq!(
        window_words(&shell, window),
        BTreeMap::from([
            (word("first-run"), word("seen")),
            (word("rules"), word("stronger")),
            (word("settings-page"), word("interface"))
        ])
    );
}

#[gpui::test]
fn animation_slides_the_sidebar_open_unless_off_or_the_system_reduces_motion(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let is_reduced =
        |shown: &mut VisualTestContext| shown.update(|_, opened| opened.reduce_motion());
    let reopen_sidebar = |shown: &mut VisualTestContext| {
        shown.simulate_keystrokes(Keys::Sidebar.binding(System::CURRENT));
        shown.simulate_keystrokes(Keys::Sidebar.binding(System::CURRENT));
        shown.run_until_parked();
    };
    assert!(!is_reduced(window));
    reopen_sidebar(window);
    assert!(
        is_drawn(window, "sidebar-opening"),
        "Natural slides the sidebar open"
    );
    press(window, Keys::Settings);
    click(window, "Interface");
    assert!(is_drawn(
        window,
        "Sets how the sidebar slides open and its groups fold, and Off also stops notices from sliding in."
    ));
    click(window, "Animation Off");
    assert!(is_reduced(window));
    click(window, "Back");
    reopen_sidebar(window);
    assert!(
        !is_drawn(window, "sidebar-opening"),
        "Off opens the sidebar at once"
    );
    press(window, Keys::Settings);
    click(window, "Animation Snappy");
    assert!(!is_reduced(window));
    shell.update(window, |view, view_context| {
        view.follow_system_motion(Motion::Reduced, view_context);
    });
    assert!(is_reduced(window));
    assert!(is_drawn(
        window,
        "Stays off while Animation effects is off in Windows Settings > Accessibility > Visual effects."
    ));
    assert!(is_drawn(window, "Animation Off"));
    assert!(!is_drawn(window, "Animation Snappy"));
    assert_eq!(
        window_words(&shell, window),
        BTreeMap::from([
            (word("animation"), word("snappy")),
            (word("first-run"), word("seen")),
            (word("settings-page"), word("interface")),
            (word("sidebar"), word("shown"))
        ]),
        "the choice stays for when the system animates again"
    );
}

#[gpui::test]
fn a_font_comes_from_the_installed_fonts_and_a_missing_one_falls_back_with_a_notice(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let families = |shown: &mut VisualTestContext| {
        shown.update(|_, opened| {
            let theme = Theme::global(opened);
            (
                theme.font_family.to_string(),
                theme.mono_font_family.to_string(),
            )
        })
    };
    assert_eq!(
        families(window),
        ("Inter".to_owned(), "JetBrains Mono".to_owned())
    );
    click(window, "Settings");
    click(window, "Appearance");
    assert!(is_drawn(
        window,
        "Sets the font of the window\u{2019}s text."
    ));
    click(window, "Interface font");
    assert!(is_drawn(window, "Row Inter"));
    assert!(is_drawn(window, "Inter Ships with Sniffer"));
    window.simulate_input("jetbrains");
    window.run_until_parked();
    assert!(is_drawn(window, "Row JetBrains Mono"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert_eq!(
        families(window),
        ("JetBrains Mono".to_owned(), "JetBrains Mono".to_owned())
    );
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    press(window, Keys::Palette);
    window.simulate_input("figures font");
    window.run_until_parked();
    assert!(is_drawn(window, "Command Choose Figures font\u{2026}"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(
        is_drawn(window, "JetBrains Mono Ships with Sniffer"),
        "the shipped font comes first"
    );
    assert!(!is_drawn(window, "Row Inter Ships with Sniffer"));
    window.simulate_keystrokes("escape");
    window.run_until_parked();
    assert_eq!(
        window_words(&shell, window),
        BTreeMap::from([
            (word("first-run"), word("seen")),
            (word("font-interface"), word("4a6574427261696e73204d6f6e6f")),
            (word("settings-page"), word("appearance"))
        ])
    );
    let (reopened, again) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    save(
        &reopened,
        again,
        vec![Edit::Set(vec![SettingValue::Window {
            name: word("font-figures"),
            value: word("4e6f205375636820466f6e74"),
        }])],
    );
    reopened.update(again, |view, _| view.engine_mut().stop());
    let (last_shell, last) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(is_drawn(
        last,
        "Uses JetBrains Mono until No Such Font is installed."
    ));
    assert_eq!(
        families(last),
        ("JetBrains Mono".to_owned(), "JetBrains Mono".to_owned())
    );
    click(last, "Settings");
    click(last, "Appearance");
    assert!(is_drawn(last, "Setting Figures font"));
    assert_eq!(
        window_words(&last_shell, last),
        BTreeMap::from([
            (word("first-run"), word("seen")),
            (word("font-figures"), word("4e6f205375636820466f6e74")),
            (word("font-interface"), word("4a6574427261696e73204d6f6e6f")),
            (word("settings-page"), word("appearance"))
        ]),
        "a missing font stays chosen for when it's installed again"
    );
}

fn is_bar_drawn(window: &mut VisualTestContext) -> bool {
    is_drawn(window, "Command palette")
}

fn leave_top(window: &mut VisualTestContext) {
    window.simulate_mouse_move(point(px(600.0), px(400.0)), None, Modifiers::none());
    window.run_until_parked();
}

#[gpui::test]
fn the_title_bar_shows_always_on_hover_or_only_when_revealed_and_stays(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert!(is_bar_drawn(window));
    assert!(!is_drawn(window, "Title bar strip"));
    press(window, Keys::Settings);
    click(window, "Interface");
    assert!(is_drawn(
        window,
        "Sets when the title bar shows, and Hidden shows it only for Reveal title bar."
    ));
    click(window, "Title bar Show on hover");
    leave_top(window);
    assert!(!is_bar_drawn(window));
    assert!(is_drawn(window, "Title bar strip"));
    hover(window, "Title bar strip");
    assert!(is_bar_drawn(window), "the pointer at the top floats it in");
    hover(window, "Start");
    assert!(is_bar_drawn(window), "it stays while the pointer is on it");
    leave_top(window);
    assert!(!is_bar_drawn(window), "it goes when the pointer leaves");
    click(window, "Title bar Hidden");
    hover(window, "Title bar strip");
    assert!(!is_bar_drawn(window), "Hidden ignores the pointer");
    leave_top(window);
    press(window, Keys::Reveal);
    assert!(is_bar_drawn(window), "Reveal title bar shows it");
    press(window, Keys::Reveal);
    assert!(!is_bar_drawn(window), "a second Reveal title bar hides it");
    press(window, Keys::Reveal);
    hover(window, "Start");
    leave_top(window);
    assert!(
        !is_bar_drawn(window),
        "a revealed bar goes when the pointer leaves it"
    );
    assert_eq!(
        window_words(&shell, window),
        BTreeMap::from([
            (word("first-run"), word("seen")),
            (word("settings-page"), word("interface")),
            (word("title-bar"), word("hidden"))
        ])
    );
}

#[gpui::test]
fn a_floating_title_bar_stays_while_its_adapter_picker_is_open(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Settings);
    click(window, "Interface");
    click(window, "Title bar Show on hover");
    press(window, Keys::Settings);
    hover(window, "Title bar strip");
    click(window, "Source All devices, Intel(R) Wi-Fi 6 AX201 160MHz");
    leave_top(window);
    assert!(is_bar_drawn(window), "the picker keeps its button");
}

#[gpui::test]
fn reveal_title_bar_does_nothing_while_the_bar_always_shows(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Reveal);
    assert!(is_bar_drawn(window));
    assert!(!is_drawn(window, "Title bar strip"));
}

#[gpui::test]
#[should_panic(expected = "not implemented")]
fn the_strip_of_a_hidden_title_bar_drags_the_window(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Settings);
    click(window, "Interface");
    click(window, "Title bar Hidden");
    let top = window
        .debug_bounds("Title bar strip")
        .expect("the strip is drawn")
        .center();
    window.simulate_mouse_down(top, MouseButton::Left, Modifiers::none());
    window.simulate_mouse_move(
        point(px(600.0), top.y),
        Some(MouseButton::Left),
        Modifiers::none(),
    );
}

#[gpui::test]
fn privacy_lists_each_lookup_that_sends_a_peer_address_with_when_it_runs(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Privacy");
    assert!(is_drawn(window, "Title Privacy"));
    assert!(is_drawn(window, "RDAP On"));
    assert!(is_drawn(
        window,
        "Sends each new public peer\u{2019}s address once over HTTPS to the registry that IANA lists for it, while Look up peers is on."
    ));
    assert!(is_drawn(window, "Reverse DNS On"));
    assert!(is_drawn(
        window,
        "Sends each new public peer\u{2019}s address once to the DNS server that Windows uses, while Look up peers is on."
    ));
    assert!(is_drawn(window, "Ping When asked"));
    assert!(is_drawn(
        window,
        "Sends ICMP echoes to the address you give, only when you run sniffer ping or sniffer traceroute."
    ));
    click(window, "General");
    click(window, "Look up peers On");
    click(window, "Privacy");
    assert!(is_drawn(window, "RDAP Off"));
    assert!(is_drawn(window, "Reverse DNS Off"));
    assert!(is_drawn(window, "Ping When asked"));
}

#[gpui::test]
fn rarely_used_settings_open_from_the_advanced_link_at_the_bottom_of_their_page(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Appearance");
    assert!(!is_drawn(window, "Advanced settings"));
    click(window, "Table");
    assert!(is_drawn(window, "Setting Rows"));
    assert!(!is_drawn(window, "Setting Show sources"));
    click(window, "Advanced settings");
    assert!(is_drawn(window, "Heading Advanced"));
    assert!(is_drawn(window, "Setting Show sources"));
    assert!(!is_drawn(window, "Advanced settings"));
    click(window, "Layout");
    click(window, "Table");
    assert!(!is_drawn(window, "Setting Show sources"));
    type_into(window, "Field Search settings", "provenance");
    assert!(is_drawn(window, "Place Show sources Table > Advanced"));
    click(window, "Setting Show sources");
    assert!(is_drawn(window, "Title Table"));
    assert!(is_drawn(window, "Highlighted Show sources"));
}

#[gpui::test]
fn risky_settings_show_only_while_developer_mode_is_on(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    type_into(window, "Field Search settings", "mirroring");
    assert!(is_drawn(window, "Setting Developer mode"));
    assert!(!is_drawn(window, "Setting Port mirroring"));
    click(window, "Developer");
    assert!(is_drawn(window, "Title Developer"));
    assert!(is_drawn(
        window,
        "Shows the settings that can break a capture, such as Port mirroring."
    ));
    assert!(!is_drawn(window, "Setting Port mirroring"));
    click(window, "Developer mode Off");
    assert!(is_drawn(window, "Setting Port mirroring"));
    assert!(is_drawn(
        window,
        "Captures the devices that a network switch mirrors to the adapter once the next capture starts, and shows only while Developer mode is on."
    ));
    click(window, "Port mirroring Off");
    assert!(is_drawn(window, "Port mirroring On"));
    type_into(window, "Field Search settings", "mirroring");
    assert!(is_drawn(window, "Place Port mirroring Developer"));
    let saved = shell.read_with(window, |view, _| {
        let sniffer = view.engine().sniffer().expect("the engine runs");
        assert_eq!(sniffer.mirroring(), Mirroring::On);
        sniffer.window_choices()
    });
    assert_eq!(saved.get(&word("developer")), Some(&word("on")));
}

#[gpui::test]
fn switches_save_the_lookups_place_columns_and_alerts(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Look up peers On");
    assert!(is_drawn(window, "Look up peers Off"));
    click(window, "Table");
    click(window, "City Off");
    assert!(is_drawn(window, "City On"));
    click(window, "Notifications");
    click(window, "Line loss Off");
    assert!(is_drawn(window, "Line loss On"));
    assert!(is_drawn(
        window,
        "Notifies you when your line starts losing packets."
    ));
    shell.read_with(window, |view, _| {
        let sniffer = view.engine().sniffer().expect("the engine runs");
        assert!(!sniffer.is_lookups_enabled());
        assert!(sniffer.columns().is_shown(PlaceColumn::City));
        assert!(sniffer.alert_settings().is_enabled(AlertKind::LineLoss));
        assert!(!sniffer.alert_settings().is_enabled(AlertKind::NewPeer));
    });
}

#[gpui::test]
fn the_line_target_saves_an_address_and_refuses_anything_else(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Capture");
    click(window, "Advanced settings");
    type_into(window, "Field Line target", "quad9");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "Sniffer didn\u{2019}t save the line target, because \u{201C}quad9\u{201D} isn\u{2019}t an IPv4 or IPv6 address. Type an address such as 1.1.1.1."
    ));
    type_into(window, "Field Line target", "9.9.9.9");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    let target = shell.read_with(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .line_target()
    });
    assert_eq!(target, IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)));
}

#[gpui::test]
fn the_dismiss_key_closes_a_message_and_its_button_names_the_key(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let refused = "Sniffer didn\u{2019}t save the line target, because \u{201C}quad9\u{201D} isn\u{2019}t an IPv4 or IPv6 address. Type an address such as 1.1.1.1.";
    click(window, "Settings");
    click(window, "Capture");
    click(window, "Advanced settings");
    type_into(window, "Field Line target", "quad9");
    window.simulate_keystrokes("enter escape");
    window.run_until_parked();
    assert!(is_drawn(window, refused));
    hover(window, "Close message");
    window.executor().advance_clock(Duration::from_secs(1));
    window.run_until_parked();
    assert!(is_drawn(
        window,
        if cfg!(target_os = "macos") {
            "Tooltip Close message \u{21E7}\u{2318}."
        } else {
            "Tooltip Close message Ctrl+Shift+."
        }
    ));
    press(window, Keys::Dismiss);
    assert!(!is_drawn(window, refused));
    assert!(is_drawn(window, "Title Capture"));
}

#[gpui::test]
fn hide_rules_turn_off_on_again_and_delete(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Hide rules");
    assert!(is_drawn(
        window,
        "There are no hide rules until you right-click a peer and select Hide this address."
    ));
    shell.update(window, |view, _| {
        assert!(
            view.engine_mut()
                .hide(vec![Target::Address(FRIEND.into())], &[])
                .is_ok()
        );
    });
    refresh(&shell, window);
    assert!(is_drawn(window, "Setting Address 203.0.113.7"));
    assert!(is_drawn(window, "Rule 1"));
    click(window, "Address 203.0.113.7 On");
    assert!(is_drawn(window, "Address 203.0.113.7 Off"));
    click(window, "Address 203.0.113.7 Off");
    assert!(is_drawn(window, "Address 203.0.113.7 On"));
    click(window, "Delete Address 203.0.113.7");
    assert!(is_drawn(
        window,
        "There are no hide rules until you right-click a peer and select Hide this address."
    ));
}

#[gpui::test]
fn capture_shows_the_npcap_version_and_who_can_capture(app: &mut TestAppContext) {
    let administrators = TestCapture {
        npcap: Some(Ok(Npcap {
            version: Version::MINIMUM,
            access: CaptureAccess::Administrators,
        })),
        ..TestCapture::opened()
    };
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, administrators));
    click(window, "Settings");
    click(window, "Capture");
    assert!(is_drawn(window, "Npcap version 1.86"));
    assert!(is_drawn(
        window,
        "Sniffer captures with this Npcap, and it needs Npcap 1.86 or newer."
    ));
    assert!(is_drawn(window, "Capture access Administrators only"));
    assert!(is_drawn(
        window,
        "Npcap was installed for administrators only, so each capture start asks for administrator approval."
    ));
}

#[gpui::test]
fn capture_says_how_to_fix_a_missing_npcap(app: &mut TestAppContext) {
    let missing = TestCapture::opened().refusing(Defect::Missing);
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, missing));
    click(window, "Settings");
    click(window, "Capture");
    assert!(is_drawn(window, "Npcap version Missing"));
    assert!(is_drawn(
        window,
        "Npcap is missing. Its license doesn\u{2019}t let Sniffer install it for you, so install it from https://npcap.com/#download and then open Sniffer again."
    ));
    assert!(is_drawn(window, "Capture access Unknown"));
}

#[test]
fn names_who_can_capture_once_npcap_loads() {
    let standard = Npcap {
        version: Version::MINIMUM,
        access: CaptureAccess::StandardUser,
    };
    assert_eq!(
        capture_access(Some(Ok(standard))),
        ("Standard user", "Sniffer captures as a standard user.")
    );
    assert_eq!(
        capture_access(None),
        (
            "Unknown",
            "Sniffer knows who can capture once it loads Npcap."
        )
    );
    assert_eq!(
        npcap_version(None),
        (
            "Checking".to_owned(),
            "Sniffer is checking Npcap.".to_owned()
        )
    );
    assert_eq!(
        npcap_version(Some(outdated_npcap())),
        (
            "1.85".to_owned(),
            "Npcap 1.85 is too old. Sniffer needs Npcap 1.86 or newer, so install the newest Npcap from https://npcap.com/#download over this one.".to_owned()
        )
    );
    assert_eq!(
        npcap_version(Some(Err(Defect::Broken))),
        (
            "Can\u{2019}t load".to_owned(),
            "Npcap is installed, but Sniffer can\u{2019}t load it. Repair it with FixInstall.bat in Npcap\u{2019}s folder, or reinstall it from https://npcap.com/#download.".to_owned()
        )
    );
}

#[gpui::test]
fn the_settings_key_closes_settings_back_where_the_user_was(app: &mut TestAppContext) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    let place =
        |drawn: &mut VisualTestContext| shell.read_with(drawn, |view, _| view.place().clone());
    click(window, "No direct link");
    press(window, Keys::Settings);
    assert_eq!(place(window), Place::Settings);
    click(window, "Shortcuts");
    press(window, Keys::Settings);
    assert_eq!(place(window), Place::NoDirectLink);
    press(window, Keys::Settings);
    click(window, "Back");
    assert_eq!(place(window), Place::NoDirectLink);
}

#[gpui::test]
fn find_in_settings_searches_the_settings(app: &mut TestAppContext) {
    let (shell, window) = open_on(app, engine(TestCapture::opened()));
    press(window, Keys::Settings);
    press(window, Keys::Find);
    window.simulate_input("city");
    window.run_until_parked();
    assert!(is_drawn(window, "Title Search results"));
    assert_eq!(
        shell.read_with(window, |view, _| view.place().clone()),
        Place::Settings
    );
}

#[gpui::test]
fn a_switch_ticks_its_box_when_it_turns_on(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Table");
    click(window, "Advanced settings");
    assert!(is_drawn(window, "Mark Show sources Off"));
    assert!(!is_drawn(window, "Mark Show sources On"));
    click(window, "Show sources Off");
    assert!(is_drawn(window, "Mark Show sources On"));
    assert!(!is_drawn(window, "Mark Show sources Off"));
}

#[gpui::test]
fn notifications_place_notices_and_switch_each_way_an_alert_reaches_you(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Notifications");
    assert!(is_drawn(window, "Title Notifications"));
    assert!(is_drawn(
        window,
        "Places notices at the top or bottom of the window, on the left, in the center or on the right."
    ));
    assert!(!is_drawn(window, "Line loss sound On"));
    click(window, "Notice position Top left");
    let placement = window.update(|_, opened| Theme::global(opened).notification.placement);
    assert_eq!(placement, Anchor::TopLeft);
    click(window, "Line loss Off");
    assert!(is_drawn(window, "Line loss sidebar mark On"));
    assert!(is_drawn(window, "Line loss notification On"));
    assert!(is_drawn(window, "Line loss taskbar badge On"));
    assert!(is_drawn(
        window,
        "Plays your Windows notification sound at the sound volume."
    ));
    click(window, "Line loss sound On");
    assert!(is_drawn(window, "Line loss sound Off"));
    click(window, "Sound volume 50%");
    shell.read_with(window, |view, _| {
        let alerts = view
            .engine()
            .sniffer()
            .expect("the engine runs")
            .alert_settings();
        assert!(!alerts.delivers(AlertKind::LineLoss, Delivery::Sound));
        assert!(alerts.delivers(AlertKind::LineLoss, Delivery::Badge));
        assert_eq!(alerts.volume().percent(), 50);
    });
    let words = window_words(&shell, window);
    assert_eq!(words.get(&word("notices")), Some(&word("top-left")));
}

#[gpui::test]
fn the_keyboard_draws_its_focus_ring_on_a_chosen_segment(app: &mut TestAppContext) {
    let (_, window) = open_on(app, engine(TestCapture::opened()));
    let ring = ring_of(Appearance::Light);
    click(window, "Settings");
    click(window, "Layout");
    click(window, "Details Below");
    assert!(!is_ringed(window, "Details Below", ring));
    window.simulate_keystrokes("shift-tab tab");
    window.run_until_parked();
    assert!(is_ringed(window, "Details Below", ring));
    assert!(!is_ringed(window, "Details Right", ring));
}

#[gpui::test]
fn the_keyboard_alone_reaches_and_changes_a_setting(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let ring = ring_of(Appearance::Light);
    press(window, Keys::Settings);
    tab_to(window, "General", ring);
    window.simulate_keystrokes("down down down");
    window.run_until_parked();
    assert!(is_ringed(window, "Layout", ring));
    activate(window, "enter");
    assert!(is_drawn(window, "Title Layout"));
    tab_to(window, "Details Right", ring);
    window.simulate_keystrokes("right right");
    window.run_until_parked();
    assert!(is_ringed(window, "Details Below", ring));
    assert!(!is_ringed(window, "Details Right", ring));
    activate(window, "space");
    let chosen = Tokens::of(Appearance::Light, Accent::default()).selected;
    assert!(is_painted(window, "Details Below", chosen));
    assert!(!is_painted(window, "Details Right", chosen));
    assert_eq!(
        window_words(&shell, window).get(&word("details")),
        Some(&word("below"))
    );
}

#[gpui::test]
fn picks_each_format_in_appearance_and_the_engine_keeps_them(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Appearance");
    click(window, "Dates");
    assert!(is_drawn(window, "Row 28/11/2026"));
    assert!(is_drawn(window, "Row November 28, 2026"));
    click(window, "Row November 28, 2026");
    click(window, "Numbers");
    window.simulate_input("1.234.567");
    window.run_until_parked();
    assert!(is_drawn(window, "Row 1.234.567,8"));
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    click(window, "Clock 12-hour");
    click(window, "Use UTC Off");
    let chosen = shell.update(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .formats()
            .choices()
            .clone()
    });
    assert_eq!(
        chosen,
        FormatChoices {
            clock: Clock::TwelveHour,
            dates: Dates::Style(DateStyle::MonthNameDay),
            numbers: Numbers::PointComma,
            zone: DateZone::Utc,
            ..FormatChoices::default()
        }
    );
    assert!(is_drawn(window, "Use UTC On"));
    assert_eq!(text::grouped(1_234_567), "1.234.567");
    assert_eq!(text::date(SystemTime::UNIX_EPOCH), "January 1, 1970");
}

#[gpui::test]
fn takes_a_custom_date_pattern_and_refuses_one_without_a_date(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    click(window, "Settings");
    click(window, "Appearance");
    click(window, "Dates");
    window.simulate_input("custom");
    window.run_until_parked();
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    window.simulate_input("HH:mm");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    assert!(is_drawn(
        window,
        "Refused A date pattern needs a day, a month or a year, holds no time and has at most 79 characters."
    ));
    window.simulate_keystrokes(&["backspace"; 5].join(" "));
    window.simulate_input("ddd d MMM yy");
    window.simulate_keystrokes("enter");
    window.run_until_parked();
    let dates = shell.update(window, |view, _| {
        view.engine()
            .sniffer()
            .expect("the engine runs")
            .formats()
            .choices()
            .dates
            .clone()
    });
    assert_eq!(dates, Dates::parse("ddd d MMM yy").expect("a pattern"));
    assert_eq!(text::date(SystemTime::UNIX_EPOCH), "Thu 1 Jan 70");
}

#[test]
fn shows_a_sample_of_the_chosen_dates_and_numbers_on_their_buttons() {
    let formats = Formats::default().with(FormatChoices {
        dates: Dates::Style(DateStyle::Weekday),
        numbers: Numbers::ApostrophePoint,
        ..FormatChoices::default()
    });
    let all = entries(&Facts {
        formats,
        ..Facts::default()
    });
    let chosen: Vec<String> = all
        .iter()
        .filter(|entry| matches!(entry.key, Key::Dates | Key::Numbers))
        .filter_map(|entry| {
            if let Control::Choose(text, _) = &entry.control {
                Some(text.clone())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(chosen, ["Saturday, 28 November 2026", "1'234'567.8"]);
}
