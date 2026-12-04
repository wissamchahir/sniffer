use crate::choices::{hex, unhex};
use crate::filters::{Field, Filters};
use crate::notices::Unseen;
use crate::peers::{Column, Sort};
use crate::settings::Category;
use crate::sidebar::Place;
use gpui::{
    App, Bounds, DisplayId, Pixels, Point, SharedString, Size, Window, WindowBounds, point, px,
    size,
};
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::{SavedList, SettingValue};
use std::collections::{BTreeMap, BTreeSet};
use strum::VariantArray;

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
const WINDOW: &str = "window";
const WINDOW_DISPLAY: &str = "window-display";
const WINDOW_LEFT: &str = "window-left";
const WINDOW_TOP: &str = "window-top";
const WINDOW_WIDTH: &str = "window-width";
const WINDOW_HEIGHT: &str = "window-height";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resume {
    pub(crate) place: Place,
    pub(crate) sort: Option<Sort>,
    pub(crate) pinned: usize,
    pub(crate) filters: Filters,
    pub(crate) category: Category,
    pub(crate) unseen: Unseen,
}

impl Default for Resume {
    fn default() -> Self {
        Self {
            place: Place::Everyone,
            sort: None,
            pinned: 1,
            filters: Filters::default(),
            category: Category::default(),
            unseen: Unseen::default(),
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
            unseen: Unseen::read(saved, lists),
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
        words.extend(self.unseen.words());
        words
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Opening {
    Windowed,
    Maximized,
    FullScreen,
}

impl Opening {
    fn word(self) -> &'static str {
        match self {
            Self::Windowed => "windowed",
            Self::Maximized => "maximized",
            Self::FullScreen => "full-screen",
        }
    }

    fn bounds(self, bounds: Bounds<Pixels>) -> WindowBounds {
        match self {
            Self::Windowed => WindowBounds::Windowed(bounds),
            Self::Maximized => WindowBounds::Maximized(bounds),
            Self::FullScreen => WindowBounds::Fullscreen(bounds),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Placement {
    pub(crate) opening: Opening,
    pub(crate) display: Option<WindowWord>,
    pub(crate) origin: Point<i32>,
    pub(crate) size: Size<u32>,
}

impl Placement {
    pub(crate) fn of(window: &Window, app: &App) -> Self {
        let bounds = window.window_bounds();
        let opening = match bounds {
            WindowBounds::Fullscreen(_) => Opening::FullScreen,
            WindowBounds::Maximized(_) => Opening::Maximized,
            WindowBounds::Windowed(_) if window.is_maximized() => Opening::Maximized,
            WindowBounds::Windowed(_) => Opening::Windowed,
        };
        let restored = bounds.get_bounds();
        Self {
            opening,
            display: window
                .display(app)
                .and_then(|display| display.uuid().ok())
                .and_then(|uuid| WindowWord::parse(&uuid.to_string())),
            origin: point(whole(restored.origin.x), whole(restored.origin.y)),
            size: size(
                whole(restored.size.width).unsigned_abs(),
                whole(restored.size.height).unsigned_abs(),
            ),
        }
    }

    pub(crate) fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Option<Self> {
        let value = |wanted: &str| {
            saved
                .iter()
                .find(|(name, _)| name.text() == wanted)
                .map(|(_, found)| found)
        };
        let number = |wanted: &str| value(wanted)?.text().parse::<i32>().ok();
        let length = |wanted: &str| {
            value(wanted)?
                .text()
                .parse::<u32>()
                .ok()
                .filter(|&length| length > 0)
        };
        let opening = value(WINDOW).and_then(|word| {
            Opening::VARIANTS
                .iter()
                .copied()
                .find(|opening| opening.word() == word.text())
        })?;
        Some(Self {
            opening,
            display: value(WINDOW_DISPLAY).cloned(),
            origin: point(number(WINDOW_LEFT)?, number(WINDOW_TOP)?),
            size: size(length(WINDOW_WIDTH)?, length(WINDOW_HEIGHT)?),
        })
    }

    pub(crate) fn saved(&self) -> Vec<SettingValue> {
        let display = self
            .display
            .as_ref()
            .map(|word| (WINDOW_DISPLAY, word.text().to_owned()));
        [
            (WINDOW, self.opening.word().to_owned()),
            (WINDOW_LEFT, self.origin.x.to_string()),
            (WINDOW_TOP, self.origin.y.to_string()),
            (WINDOW_WIDTH, self.size.width.to_string()),
            (WINDOW_HEIGHT, self.size.height.to_string()),
        ]
        .into_iter()
        .chain(display)
        .filter_map(|(name, value)| {
            Some(SettingValue::Window {
                name: WindowWord::parse(name)?,
                value: WindowWord::parse(&value)?,
            })
        })
        .collect()
    }

    pub(crate) fn opened(&self, app: &App) -> (Option<DisplayId>, WindowBounds) {
        let size = size(pixels(self.size.width), pixels(self.size.height));
        let screen = app.displays().into_iter().find(|display| {
            let bounds = display.bounds();
            self.display.as_ref().is_some_and(|word| {
                display
                    .uuid()
                    .is_ok_and(|uuid| uuid.to_string() == word.text())
            }) && size.width <= bounds.size.width
                && size.height <= bounds.size.height
        });
        match screen {
            Some(display) => (
                Some(display.id()),
                self.opening.bounds(Bounds::new(
                    point(pixels(self.origin.x), pixels(self.origin.y)),
                    size,
                )),
            ),
            None => (None, self.opening.bounds(Bounds::centered(None, size, app))),
        }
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

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "a window's edge in whole pixels sits far inside an i32, and a float past it saturates"
)]
fn whole(length: Pixels) -> i32 {
    f32::from(length).round() as i32
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "a window's edge in whole pixels is far below the 2 to the 24 that an f32 holds exactly"
)]
fn pixels(length: impl Into<i64>) -> Pixels {
    px(length.into() as f32)
}
