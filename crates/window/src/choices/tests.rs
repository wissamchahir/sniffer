use super::{Choice as _, Choices, Rows, Theme};
use crate::tokens::{Accent, Appearance};
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::SettingValue;
use std::collections::BTreeMap;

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
    assert_eq!(Choices::read(&BTreeMap::new()), Choices::default());
    assert_eq!(
        Choices::read(&saved(&[
            ("theme", "dark"),
            ("accent", "ember"),
            ("rows", "comfortable")
        ])),
        Choices {
            theme: Theme::Dark,
            accent: Accent::Ember,
            rows: Rows::Comfortable,
        }
    );
    assert_eq!(
        Choices::read(&saved(&[("theme", "sepia"), ("accent", "acid")])),
        Choices {
            theme: Theme::System,
            accent: Accent::Acid,
            rows: Rows::Compact,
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
