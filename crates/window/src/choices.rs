use crate::peers::Column;
use crate::tokens::{Accent, Appearance};
use sniffer_engine::setting::WindowWord;
use sniffer_engine::storage::SettingValue;
use std::collections::{BTreeMap, BTreeSet};
use strum::VariantArray;

#[cfg(test)]
mod tests;

const HIDDEN: &str = "hidden";
const SHOWN: &str = "shown";

pub(crate) trait Choice: Copy + PartialEq + Default + VariantArray + 'static {
    const NAME: &'static str;

    fn word(self) -> &'static str;

    fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        saved
            .iter()
            .find(|(name, _)| name.text() == Self::NAME)
            .and_then(|(_, value)| {
                Self::VARIANTS
                    .iter()
                    .copied()
                    .find(|choice| choice.word() == value.text())
            })
            .unwrap_or_default()
    }

    fn saved(self) -> Option<SettingValue> {
        Some(SettingValue::Window {
            name: WindowWord::parse(Self::NAME)?,
            value: WindowWord::parse(self.word())?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    pub(crate) fn appearance(self, system: Appearance) -> Appearance {
        match self {
            Self::System => system,
            Self::Light => Appearance::Light,
            Self::Dark => Appearance::Dark,
        }
    }
}

impl Choice for Theme {
    const NAME: &'static str = "theme";

    fn word(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

impl Choice for Accent {
    const NAME: &'static str = "accent";

    fn word(self) -> &'static str {
        match self {
            Self::Ultramarine => "ultramarine",
            Self::Ember => "ember",
            Self::Acid => "acid",
            Self::Marble => "marble",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Rows {
    #[default]
    Compact,
    Comfortable,
}

impl Rows {
    pub(crate) fn height(self) -> f32 {
        match self {
            Self::Compact => 28.0,
            Self::Comfortable => 34.0,
        }
    }
}

impl Choice for Rows {
    const NAME: &'static str = "rows";

    fn word(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Comfortable => "comfortable",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Sidebar {
    #[default]
    Shown,
    Hidden,
}

impl Sidebar {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Shown => Self::Hidden,
            Self::Hidden => Self::Shown,
        }
    }
}

impl Choice for Sidebar {
    const NAME: &'static str = "sidebar";

    fn word(self) -> &'static str {
        match self {
            Self::Shown => SHOWN,
            Self::Hidden => HIDDEN,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Details {
    #[default]
    Right,
    Below,
}

impl Details {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Right => Self::Below,
            Self::Below => Self::Right,
        }
    }
}

impl Choice for Details {
    const NAME: &'static str = "details";

    fn word(self) -> &'static str {
        match self {
            Self::Right => "right",
            Self::Below => "below",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Charts {
    #[default]
    Shown,
    Hidden,
}

impl Charts {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Shown => Self::Hidden,
            Self::Hidden => Self::Shown,
        }
    }
}

impl Choice for Charts {
    const NAME: &'static str = "charts";

    fn word(self) -> &'static str {
        match self {
            Self::Shown => SHOWN,
            Self::Hidden => HIDDEN,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum SourceLines {
    #[default]
    Hidden,
    Shown,
}

impl SourceLines {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Hidden => Self::Shown,
            Self::Shown => Self::Hidden,
        }
    }
}

impl Choice for SourceLines {
    const NAME: &'static str = "sources";

    fn word(self) -> &'static str {
        match self {
            Self::Hidden => HIDDEN,
            Self::Shown => SHOWN,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Addresses {
    #[default]
    Shown,
    Hidden,
}

impl Addresses {
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Shown => Self::Hidden,
            Self::Hidden => Self::Shown,
        }
    }
}

impl Choice for Addresses {
    const NAME: &'static str = "addresses";

    fn word(self) -> &'static str {
        match self {
            Self::Shown => SHOWN,
            Self::Hidden => HIDDEN,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Choices {
    pub(crate) theme: Theme,
    pub(crate) accent: Accent,
    pub(crate) rows: Rows,
    pub(crate) sidebar: Sidebar,
    pub(crate) details: Details,
    pub(crate) charts: Charts,
    pub(crate) sources: SourceLines,
    pub(crate) addresses: Addresses,
    pub(crate) hidden: BTreeSet<Column>,
}

impl Choices {
    pub(crate) fn read(saved: &BTreeMap<WindowWord, WindowWord>) -> Self {
        let hidden = Column::VARIANTS
            .iter()
            .copied()
            .filter(|column| {
                saved
                    .iter()
                    .find(|(name, _)| name.text() == column_name(*column))
                    .map_or_else(
                        || column.is_hidden_at_first(),
                        |(_, value)| value.text() == HIDDEN,
                    )
            })
            .collect();
        Self {
            theme: Theme::read(saved),
            accent: Accent::read(saved),
            rows: Rows::read(saved),
            sidebar: Sidebar::read(saved),
            details: Details::read(saved),
            charts: Charts::read(saved),
            sources: SourceLines::read(saved),
            addresses: Addresses::read(saved),
            hidden,
        }
    }
}

impl Default for Choices {
    fn default() -> Self {
        Self::read(&BTreeMap::new())
    }
}

pub(crate) fn hidden_at_first() -> BTreeSet<Column> {
    Column::VARIANTS
        .iter()
        .copied()
        .filter(|column| column.is_hidden_at_first())
        .collect()
}

pub(crate) fn column_saved(column: Column, is_hidden: bool) -> Option<SettingValue> {
    Some(SettingValue::Window {
        name: WindowWord::parse(&column_name(column))?,
        value: WindowWord::parse(if is_hidden { HIDDEN } else { SHOWN })?,
    })
}

fn column_name(column: Column) -> String {
    format!("column-{}", column.word())
}
