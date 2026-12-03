use super::{
    Addresses, Charts, Choice as _, Choices, Details, Rows, Sidebar, SourceLines, Theme, Widths,
    column_saved, hidden_at_first,
};
use crate::peers::Column;
use crate::tokens::{Accent, Appearance};
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::SettingValue;
use std::collections::{BTreeMap, BTreeSet};

const ROOM: f32 = 1_200.0;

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

#[test]
fn reads_each_saved_choice_and_the_default_for_a_missing_or_unknown_one() {
    let first = Choices {
        theme: Theme::System,
        accent: Accent::Ultramarine,
        rows: Rows::Compact,
        sidebar: Sidebar::Shown,
        details: Details::Right,
        charts: Charts::Shown,
        sources: SourceLines::Hidden,
        addresses: Addresses::Shown,
        hidden: hidden_at_first(),
        widths: Widths::default(),
    };
    assert_eq!(Choices::read(&BTreeMap::new()), first);
    assert_eq!(Choices::default(), first);
    assert_eq!(
        Choices::read(&saved(&[
            ("theme", "dark"),
            ("accent", "ember"),
            ("rows", "comfortable"),
            ("sidebar", "hidden"),
            ("details", "below"),
            ("charts", "hidden"),
            ("sources", "shown"),
            ("addresses", "hidden")
        ])),
        Choices {
            theme: Theme::Dark,
            accent: Accent::Ember,
            rows: Rows::Comfortable,
            sidebar: Sidebar::Hidden,
            details: Details::Below,
            charts: Charts::Hidden,
            sources: SourceLines::Shown,
            addresses: Addresses::Hidden,
            ..first.clone()
        }
    );
    assert_eq!(
        Choices::read(&saved(&[
            ("theme", "sepia"),
            ("accent", "acid"),
            ("sidebar", "folded")
        ])),
        Choices {
            accent: Accent::Acid,
            ..first
        }
    );
}

#[test]
fn saves_a_choice_under_its_name_as_the_word_it_reads_back() {
    let value = Theme::Light.saved().expect("the words parse");
    let SettingValue::Window { name, value: word } = value else {
        panic!("a window choice");
    };
    assert_eq!((name.text(), word.text()), ("theme", "light"));
    assert_eq!(Theme::read(&BTreeMap::from([(name, word)])), Theme::Light);
}

#[test]
fn a_theme_other_than_system_wins_over_the_system_appearance() {
    assert_eq!(Theme::System.appearance(Appearance::Dark), Appearance::Dark);
    assert_eq!(Theme::Light.appearance(Appearance::Dark), Appearance::Light);
    assert_eq!(Theme::Dark.appearance(Appearance::Light), Appearance::Dark);
}

#[test]
fn reads_each_hidden_column_with_the_first_defaults_and_saves_a_column_as_hidden_or_shown() {
    assert_eq!(
        Choices::read(&saved(&[
            ("column-note", "hidden"),
            ("column-sent", "shown"),
            ("column-type", "hidden")
        ]))
        .hidden,
        BTreeSet::from([Column::Type, Column::Received, Column::Note])
    );
    assert_eq!(
        hidden_at_first(),
        BTreeSet::from([Column::Type, Column::Received, Column::Sent, Column::Note])
    );
    let Some(SettingValue::Window { name, value }) = column_saved(Column::ReceivedRate, true)
    else {
        panic!("a window choice");
    };
    assert_eq!(
        (name.text(), value.text()),
        ("column-received-rate", "hidden")
    );
}

#[test]
fn reads_each_saved_width_within_48_and_600_pixels_and_the_default_for_the_rest() {
    let widths = Choices::read(&saved(&[
        ("column-width-label", "200"),
        ("column-width-note", "9999"),
        ("column-width-city", "wide"),
    ]))
    .widths;
    assert!((widths.of(Column::Label, ROOM) - 200.0).abs() < 0.5);
    assert!((widths.of(Column::Note, ROOM) - 600.0).abs() < 0.5);
    assert!((widths.of(Column::City, ROOM) - 100.0).abs() < 0.5);
    let mut changed = widths;
    changed.set(Column::Sent, 12.4);
    let Some(SettingValue::Window { name, value }) = changed.saved(Column::Sent) else {
        panic!("a window choice");
    };
    assert_eq!((name.text(), value.text()), ("column-width-sent", "48"));
    assert_eq!(changed.saved(Column::Received), None);
}
