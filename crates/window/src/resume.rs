use crate::choices::{hex, unhex};
use crate::filters::{Field, Filters};
use crate::peers::{Column, Sort};
use crate::settings::Category;
use crate::sidebar::Place;
use gpui::SharedString;
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::{SavedList, SettingValue};
use std::collections::{BTreeMap, BTreeSet};
use strum::VariantArray as _;

#[cfg(test)]
mod tests;

const PAGE: &str = "page";
const SORT: &str = "sort";
const PINNED: &str = "pinned";
const SETTINGS_PAGE: &str = "settings-page";
const LIST: &str = "list-";
const FILTER: &str = "filter-";
const ALL: &str = "all";
const UNSORTED: &str = "none";
const ASCENDING: &str = "-ascending";
const DESCENDING: &str = "-descending";
const BETWEEN: &str = "-";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resume {
    pub(crate) place: Place,
    pub(crate) sort: Option<Sort>,
    pub(crate) pinned: usize,
    pub(crate) filters: Filters,
    pub(crate) category: Category,
}

impl Default for Resume {
    fn default() -> Self {
        Self {
            place: Place::Everyone,
            sort: None,
            pinned: 1,
            filters: Filters::default(),
            category: Category::default(),
        }
    }
}

impl Resume {
    pub(crate) fn read(
        saved: &BTreeMap<WindowWord, WindowWord>,
        lists: &[SavedList],
        hidden: &BTreeSet<Column>,
    ) -> Self {
        let value = |wanted: &str| {
            saved
                .iter()
                .find(|(name, _)| name.text() == wanted)
                .map(|(_, found)| found.text())
        };
        let first = Self::default();
        Self {
            place: value(PAGE)
                .and_then(|word| place_named(word, lists))
                .unwrap_or(first.place),
            sort: value(SORT)
                .and_then(sort_named)
                .filter(|sorted| !hidden.contains(&sorted.column)),
            pinned: value(PINNED)
                .and_then(|word| word.parse::<usize>().ok())
                .filter(|&pinned| pinned <= Column::VARIANTS.len())
                .unwrap_or(first.pinned),
            filters: Field::VARIANTS
                .iter()
                .fold(Filters::default(), |mut filters, &field| {
                    let values = value(&filter_name(field)).and_then(filter_values);
                    for chosen in values.into_iter().flatten() {
                        filters.toggle(field, chosen);
                    }
                    filters
                }),
            category: value(SETTINGS_PAGE)
                .and_then(|word| {
                    Category::VARIANTS
                        .iter()
                        .copied()
                        .find(|category| category.word() == word)
                })
                .unwrap_or(first.category),
        }
    }

    pub(crate) fn changed_since(&self, before: &Self) -> Vec<SettingValue> {
        let earlier = before.words();
        self.words()
            .into_iter()
            .filter(|(name, value)| earlier.get(name) != Some(value))
            .filter_map(|(name, value)| {
                Some(SettingValue::Window {
                    name: WindowWord::parse(&name)?,
                    value: WindowWord::parse(&value)?,
                })
            })
            .collect()
    }

    fn words(&self) -> BTreeMap<String, String> {
        let mut words = BTreeMap::from([
            (PAGE.to_owned(), place_word(&self.place)),
            (
                SORT.to_owned(),
                self.sort.map_or_else(|| UNSORTED.to_owned(), sort_word),
            ),
            (PINNED.to_owned(), self.pinned.to_string()),
            (SETTINGS_PAGE.to_owned(), self.category.word().to_owned()),
        ]);
        for &field in Field::VARIANTS {
            let chosen: Vec<String> = self
                .filters
                .chosen(field)
                .map(String::as_str)
                .map(hex)
                .collect();
            let value = if chosen.is_empty() {
                ALL.to_owned()
            } else {
                chosen.join(BETWEEN)
            };
            words.insert(filter_name(field), value);
        }
        words
    }
}

fn place_word(place: &Place) -> String {
    let word = match place {
        Place::Everyone | Place::Settings => "everyone",
        Place::Joined => "joined",
        Place::Left => "left",
        Place::NoDirectLink => "no-direct-link",
        Place::Services => "services",
        Place::Hidden => "hidden",
        Place::AllSaved => "all-saved",
        Place::History => "history",
        Place::Devices => "devices",
        Place::List(name) => return format!("{LIST}{}", hex(name)),
    };
    word.to_owned()
}

fn place_named(word: &str, lists: &[SavedList]) -> Option<Place> {
    if let Some(hexed) = word.strip_prefix(LIST) {
        let name = unhex(hexed)?;
        return lists
            .iter()
            .any(|list| list.name.text() == name)
            .then(|| Place::List(SharedString::from(name)));
    }
    Place::in_order([])
        .filter(|place| *place != Place::Settings)
        .find(|place| place_word(place) == word)
}

fn sort_word(sort: Sort) -> String {
    let order = if sort.is_descending {
        DESCENDING
    } else {
        ASCENDING
    };
    format!("{}{order}", sort.column.word())
}

fn sort_named(word: &str) -> Option<Sort> {
    let (named, is_descending) = word
        .strip_suffix(DESCENDING)
        .map(|named| (named, true))
        .or_else(|| word.strip_suffix(ASCENDING).map(|named| (named, false)))?;
    Column::VARIANTS
        .iter()
        .copied()
        .find(|found| found.word() == named)
        .map(|column| Sort {
            column,
            is_descending,
        })
}

fn filter_name(field: Field) -> String {
    format!("{FILTER}{}", field.word())
}

fn filter_values(word: &str) -> Option<Vec<String>> {
    if word == ALL {
        return None;
    }
    word.split(BETWEEN).map(unhex).collect()
}
