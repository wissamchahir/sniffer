use super::Resume;
use crate::columns::Pin;
use crate::filters::{Field, Filters};
use crate::peers::{Column, Sort};
use crate::settings::Category;
use crate::sidebar::Place;
use crate::tests::{capturing, click, engine_keeping, hearing, is_drawn, listed, save};
use gpui::{SharedString, TestAppContext};
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::{ListColor, ListName, SavedList, SettingValue};
use sniffer_engine::testing::Scratch;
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
            | SettingValue::Column { .. } => None,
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
        view.pin(Pin::UpTo(3), view_context);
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
