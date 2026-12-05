use super::{Opening, Placement, Resume};
use crate::columns::Pin;
use crate::filters::{Field, Filters};
use crate::keymap::Keys;
use crate::notices::Unseen;
use crate::palette::System;
use crate::peers::{Column, Sort};
use crate::settings::Category;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tests::{capturing, click, engine_keeping, hearing, is_drawn, listed, open_on, save};
use gpui::{
    Entity, SharedString, Size, TestAppContext, VisualTestContext, WindowBounds, point, px, size,
};
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::{Edit, ListColor, ListName, SavedList, SettingValue};
use sniffer_engine::testing::{Scratch, TestCapture};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const GOOGLE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));
const GOOGLE_ROW: &str = "Address of 8.8.8.8: 8.8.8.8";
const GOOGLE_V6_ROW: &str = "Address of 2001:4860:4860::8888: 2001:4860:4860::8888";

fn saved(pairs: &[(&str, &str)]) -> BTreeMap<WindowWord, WindowWord> {
    pairs
        .iter()
        .map(|(name, value)| {
            (
                WindowWord::parse(name).expect("a word"),
                WindowWord::parse(value).expect("a word"),
            )
        })
        .collect()
}

fn friends() -> Vec<SavedList> {
    vec![SavedList {
        name: ListName::parse("Friends").expect("a name"),
        color: ListColor::Blue,
    }]
}

fn written(values: Vec<SettingValue>) -> Vec<(String, String)> {
    values
        .into_iter()
        .filter_map(|setting| match setting {
            SettingValue::Window { name, value } => {
                Some((name.text().to_owned(), value.text().to_owned()))
            }
            SettingValue::Adapter(_)
            | SettingValue::Device(_)
            | SettingValue::Mirroring(_)
            | SettingValue::LineTarget(_)
            | SettingValue::Lookups(_)
            | SettingValue::Alert { .. }
            | SettingValue::Delivery { .. }
            | SettingValue::Volume(_)
            | SettingValue::Column { .. }
            | SettingValue::Clock(_)
            | SettingValue::Dates(_)
            | SettingValue::Numbers(_)
            | SettingValue::DateZone(_)
            | SettingValue::Addresses(_)
            | SettingValue::OwnAddresses(_) => None,
        })
        .collect()
}

#[test]
fn reads_each_remembered_word_and_falls_back_on_one_it_cannot_show() {
    let mut filters = Filters::default();
    filters.toggle(Field::Country, "Canada".to_owned());
    filters.toggle(Field::Country, "United States".to_owned());
    let words = saved(&[
        ("page", "list-467269656e6473"),
        ("sort", "sent-ascending"),
        ("pinned", "3"),
        ("settings-page", "appearance"),
        ("filter-country", "43616e616461-556e6974656420537461746573"),
        ("filter-port", "all"),
    ]);
    assert_eq!(
        Resume::read(&words, &friends(), &BTreeSet::new()),
        Resume {
            place: Place::List(SharedString::from("Friends")),
            sort: Some(Sort {
                column: Column::Sent,
                is_descending: false
            }),
            pinned: 3,
            filters,
            category: Category::Appearance,
            unseen: Unseen::default(),
        }
    );
    let unknown = saved(&[
        ("page", "list-4f6c64"),
        ("sort", "sent-ascending"),
        ("pinned", "99"),
        ("settings-page", "colors"),
        ("filter-country", "zz"),
    ]);
    assert_eq!(
        Resume::read(&unknown, &friends(), &BTreeSet::from([Column::Sent])),
        Resume::default()
    );
    assert_eq!(
        Resume::read(&saved(&[("page", "devices")]), &[], &BTreeSet::new()).place,
        Place::Devices
    );
    assert_eq!(
        Resume::read(&saved(&[("page", "settings")]), &[], &BTreeSet::new()).place,
        Place::Everyone
    );
}

#[test]
fn writes_only_what_changed_and_keeps_the_page_settings_returns_to() {
    let first = Resume::default();
    let mut filters = Filters::default();
    filters.toggle(Field::Version, "IPv6".to_owned());
    let later = Resume {
        place: Place::Settings,
        sort: Some(Sort {
            column: Column::Address,
            is_descending: true,
        }),
        filters,
        ..Resume::default()
    };
    assert_eq!(first.changed_since(&first), []);
    assert_eq!(
        written(later.changed_since(&first)),
        [
            ("filter-version".to_owned(), "49507636".to_owned()),
            ("sort".to_owned(), "address-descending".to_owned()),
        ]
    );
    assert_eq!(
        written(first.changed_since(&later)),
        [
            ("filter-version".to_owned(), "all".to_owned()),
            ("sort".to_owned(), "none".to_owned()),
        ]
    );
}

#[gpui::test]
fn the_page_list_sort_pins_filters_and_settings_page_come_back_after_a_restart(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[GOOGLE, GOOGLE_V6])),
        2,
    );
    save(&shell, window, vec![listed(GOOGLE, "Friends")]);
    click(window, "Filter");
    click(window, "Filter IP version");
    click(window, "IP version IPv6 1 Off");
    window.simulate_keystrokes("escape");
    click(window, "heading Address");
    shell.update(window, |view, view_context| {
        view.pin(Pin::UpTo(3, Column::Label), view_context);
    });
    click(window, "Settings");
    click(window, "Appearance");
    click(window, "Back");
    click(window, "Friends");
    window.run_until_parked();
    shell.update(window, |view, _| view.engine_mut().stop());

    let (reopened, again) = capturing(
        app,
        engine_keeping(&scratch, hearing(&[GOOGLE, GOOGLE_V6])),
        2,
    );
    assert_eq!(
        reopened.read_with(again, |view, _| view.place().clone()),
        Place::List(SharedString::from("Friends"))
    );
    assert_eq!(reopened.read_with(again, |view, _| view.pinned()), 3);
    click(again, "Everyone");
    assert!(is_drawn(again, "Chip IP version IPv6"));
    assert!(is_drawn(again, "heading Address \u{2191}"));
    assert!(is_drawn(again, GOOGLE_V6_ROW));
    assert!(!is_drawn(again, GOOGLE_ROW));
    click(again, "Settings");
    assert!(is_drawn(again, "Title Appearance"));
}

#[gpui::test]
fn settings_opens_on_general_the_first_time(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (_, window) = capturing(app, engine_keeping(&scratch, hearing(&[GOOGLE])), 1);
    click(window, "Settings");
    assert!(is_drawn(window, "Title General"));
}

fn words_of(shell: &Entity<Shell>, window: &mut VisualTestContext) -> BTreeMap<String, String> {
    shell.update(window, |view, _| {
        let choices = view
            .engine()
            .sniffer()
            .expect("the engine runs")
            .window_choices();
        view.engine_mut().stop();
        choices
            .into_iter()
            .filter(|(name, _)| name.text().starts_with("window") || name.text() == "reopen")
            .map(|(name, value)| (name.text().to_owned(), value.text().to_owned()))
            .collect()
    })
}

fn display_word(window: &mut VisualTestContext) -> String {
    window.update(|_, app| {
        app.displays()
            .first()
            .and_then(|display| display.uuid().ok())
            .map(|uuid| uuid.to_string())
            .expect("the test display")
    })
}

fn opened_size(window: &mut VisualTestContext) -> Size<f32> {
    window.update(|drawn, _| {
        let bounds = drawn.window_bounds().get_bounds();
        size(f32::from(bounds.size.width), f32::from(bounds.size.height))
    })
}

#[test]
fn reads_a_placement_only_with_its_opening_its_origin_and_a_size() {
    let first = Placement {
        opening: Opening::Maximized,
        display: WindowWord::parse("6f1a2b"),
        origin: point(-120_i32, 40_i32),
        size: size(1300, 800),
    };
    let words: BTreeMap<WindowWord, WindowWord> = first
        .saved()
        .into_iter()
        .filter_map(|setting| match setting {
            SettingValue::Window { name, value } => Some((name, value)),
            SettingValue::Adapter(_)
            | SettingValue::Device(_)
            | SettingValue::Mirroring(_)
            | SettingValue::LineTarget(_)
            | SettingValue::Lookups(_)
            | SettingValue::Alert { .. }
            | SettingValue::Delivery { .. }
            | SettingValue::Volume(_)
            | SettingValue::Column { .. }
            | SettingValue::Clock(_)
            | SettingValue::Dates(_)
            | SettingValue::Numbers(_)
            | SettingValue::DateZone(_)
            | SettingValue::Addresses(_)
            | SettingValue::OwnAddresses(_) => None,
        })
        .collect();
    assert_eq!(
        written(first.saved()),
        [
            ("window".to_owned(), "maximized".to_owned()),
            ("window-left".to_owned(), "-120".to_owned()),
            ("window-top".to_owned(), "40".to_owned()),
            ("window-width".to_owned(), "1300".to_owned()),
            ("window-height".to_owned(), "800".to_owned()),
            ("window-display".to_owned(), "6f1a2b".to_owned()),
        ]
    );
    assert_eq!(Placement::read(&words), Some(first));
    let full = saved(&[
        ("window", "full-screen"),
        ("window-left", "0"),
        ("window-top", "0"),
        ("window-width", "1300"),
        ("window-height", "800"),
    ]);
    assert_eq!(
        Placement::read(&full),
        Some(Placement {
            opening: Opening::FullScreen,
            display: None,
            origin: point(0_i32, 0_i32),
            size: size(1300, 800),
        })
    );
    for broken in [
        &[("window", "minimized")][..],
        &[("window-height", "0")][..],
        &[("window-left", "far")][..],
        &[("window-width", "-1300")][..],
    ] {
        let mut damaged = full.clone();
        damaged.extend(saved(broken));
        assert_eq!(Placement::read(&damaged), None);
    }
}

#[gpui::test]
fn the_window_reopens_at_its_size_until_settings_turns_that_off(app: &mut TestAppContext) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    window.simulate_resize(size(px(1300.0), px(800.0)));
    window.run_until_parked();
    assert!(window.simulate_close());
    window.run_until_parked();
    let display = display_word(window);
    let words = words_of(&shell, window);
    assert_eq!(words.get("window").map(String::as_str), Some("windowed"));
    assert_eq!(words.get("window-width").map(String::as_str), Some("1300"));
    assert_eq!(words.get("window-height").map(String::as_str), Some("800"));
    assert_eq!(words.get("window-display"), Some(&display));

    let (reopened, again) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert_eq!(opened_size(again), size(1300.0, 800.0));
    click(again, "Settings");
    click(again, "Layout");
    assert!(is_drawn(
        again,
        "Opens the window at the position and size it had when it closed, and maximized or full screen if it was."
    ));
    click(again, "Restore window position On");
    assert!(is_drawn(again, "Restore window position Off"));
    again.simulate_keystrokes(Keys::Palette.binding(System::CURRENT));
    again.simulate_input("window position");
    again.run_until_parked();
    assert!(is_drawn(again, "Command Turn on Restore window position"));
    again.simulate_keystrokes("escape");
    again.run_until_parked();
    again.simulate_resize(size(px(1200.0), px(700.0)));
    again.run_until_parked();
    assert!(again.simulate_close());
    again.run_until_parked();
    let later = words_of(&reopened, again);
    assert_eq!(later.get("reopen").map(String::as_str), Some("centered"));
    assert_eq!(later.get("window-width").map(String::as_str), Some("1300"));

    let (_, last) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    assert_eq!(opened_size(last), size(1440.0, 900.0));
}

#[gpui::test]
fn a_full_screen_window_on_a_display_that_is_gone_opens_full_screen_centered(
    app: &mut TestAppContext,
) {
    let scratch = Scratch::new();
    let (shell, window) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let gone = Placement {
        opening: Opening::FullScreen,
        display: WindowWord::parse("0000"),
        origin: point(4_000_i32, 4_000_i32),
        size: size(1280, 720),
    };
    save(&shell, window, vec![Edit::Set(gone.saved())]);
    shell.update(window, |view, _| view.engine_mut().stop());
    let (_, again) = open_on(app, engine_keeping(&scratch, TestCapture::opened()));
    let (is_full_screen, bounds) =
        again.update(|drawn, _| (drawn.is_fullscreen(), drawn.window_bounds()));
    assert!(is_full_screen);
    let WindowBounds::Windowed(shown) = bounds else {
        panic!("the test window reports its bounds as windowed");
    };
    assert_eq!(
        (f32::from(shown.size.width), f32::from(shown.size.height)),
        (1280.0, 720.0)
    );
    assert_eq!(
        (f32::from(shown.origin.x), f32::from(shown.origin.y)),
        (320.0, 180.0)
    );
}
