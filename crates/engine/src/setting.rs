use crate::VariantArray;
use crate::adapter::Choice;
use crate::alerts::switch_of;
use crate::devices::DeviceChoice;
use crate::formats::{Addresses, Clock, DateZone, Dates, Numbers};
use crate::storage::{Edit, SettingValue, Stored, has_words};

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum Setting {
    CaptureAdapter,
    CaptureDevice,
    LineTarget,
    LookupsEnabled,
    CityColumn,
    RegionColumn,
    ZoneColumn,
    Clock,
    Dates,
    Numbers,
    DateZone,
    Addresses,
    OwnAddresses,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum PlaceColumn {
    City,
    Region,
    Zone,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlaceColumns {
    is_city_shown: bool,
    is_region_shown: bool,
    is_zone_shown: bool,
}

impl PlaceColumns {
    #[must_use]
    pub const fn with(self, column: PlaceColumn, is_shown: bool) -> Self {
        match column {
            PlaceColumn::City => Self {
                is_city_shown: is_shown,
                ..self
            },
            PlaceColumn::Region => Self {
                is_region_shown: is_shown,
                ..self
            },
            PlaceColumn::Zone => Self {
                is_zone_shown: is_shown,
                ..self
            },
        }
    }

    #[must_use]
    pub const fn is_shown(self, column: PlaceColumn) -> bool {
        match column {
            PlaceColumn::City => self.is_city_shown,
            PlaceColumn::Region => self.is_region_shown,
            PlaceColumn::Zone => self.is_zone_shown,
        }
    }

    #[must_use]
    pub const fn needs_cities(self) -> bool {
        self.is_city_shown || self.is_region_shown || self.is_zone_shown
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowWord(String);

impl WindowWord {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let is_word = !text.is_empty()
            && text.chars().all(|letter| {
                letter.is_ascii_lowercase() || letter.is_ascii_digit() || letter == '-'
            });
        is_word.then(|| Self(text.to_owned()))
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Adapter,
    Device,
    Address,
    Switch,
    Clock,
    Dates,
    Numbers,
    DateZone,
    Addresses,
}

impl Setting {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CaptureAdapter => "capture.adapter",
            Self::CaptureDevice => "capture.device",
            Self::LineTarget => "line.target",
            Self::LookupsEnabled => "lookups.enabled",
            Self::CityColumn => "columns.city",
            Self::RegionColumn => "columns.region",
            Self::ZoneColumn => "columns.zone",
            Self::Clock => "formats.clock",
            Self::Dates => "formats.dates",
            Self::Numbers => "formats.numbers",
            Self::DateZone => "formats.zone",
            Self::Addresses => "privacy.addresses",
            Self::OwnAddresses => "privacy.own-addresses",
        }
    }

    #[must_use]
    pub const fn kind(self) -> Kind {
        match self {
            Self::CaptureAdapter => Kind::Adapter,
            Self::CaptureDevice => Kind::Device,
            Self::LineTarget => Kind::Address,
            Self::LookupsEnabled | Self::CityColumn | Self::RegionColumn | Self::ZoneColumn => {
                Kind::Switch
            }
            Self::Clock => Kind::Clock,
            Self::Dates => Kind::Dates,
            Self::Numbers => Kind::Numbers,
            Self::DateZone => Kind::DateZone,
            Self::Addresses | Self::OwnAddresses => Kind::Addresses,
        }
    }

    #[must_use]
    pub const fn column(self) -> Option<PlaceColumn> {
        match self {
            Self::CityColumn => Some(PlaceColumn::City),
            Self::RegionColumn => Some(PlaceColumn::Region),
            Self::ZoneColumn => Some(PlaceColumn::Zone),
            Self::CaptureAdapter
            | Self::CaptureDevice
            | Self::LineTarget
            | Self::LookupsEnabled
            | Self::Clock
            | Self::Dates
            | Self::Numbers
            | Self::DateZone
            | Self::Addresses
            | Self::OwnAddresses => None,
        }
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|setting| setting.name() == name)
    }

    #[must_use]
    pub fn default_text(self) -> String {
        Stored::default().setting(self)
    }

    #[must_use]
    pub fn edit(self, text: &str) -> Option<Edit> {
        if !has_words(text) {
            return None;
        }
        match self {
            Self::CaptureAdapter => Some(SettingValue::Adapter(Choice::parse(text))),
            Self::CaptureDevice => DeviceChoice::parse(text).map(SettingValue::Device),
            Self::LineTarget => text.trim().parse().ok().map(SettingValue::LineTarget),
            Self::LookupsEnabled => switch_of(text).map(SettingValue::Lookups),
            Self::CityColumn | Self::RegionColumn | Self::ZoneColumn => {
                let column = self.column()?;
                switch_of(text).map(|is_shown| SettingValue::Column { column, is_shown })
            }
            Self::Clock => Clock::parse(text).map(SettingValue::Clock),
            Self::Dates => Dates::parse(text).map(SettingValue::Dates),
            Self::Numbers => Numbers::parse(text).map(SettingValue::Numbers),
            Self::DateZone => DateZone::parse(text).map(SettingValue::DateZone),
            Self::Addresses => Addresses::parse(text).map(SettingValue::Addresses),
            Self::OwnAddresses => Addresses::parse(text).map(SettingValue::OwnAddresses),
        }
        .map(Edit::from)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{Kind, PlaceColumn, PlaceColumns, Setting, WindowWord};
    use crate::VariantArray as _;
    use crate::adapter::{AdapterId, Choice};
    use crate::devices::DeviceChoice;
    use crate::storage::{Edit, SettingValue};

    #[test]
    fn names_each_setting_once_and_finds_it_by_its_exact_name() {
        let names: Vec<&str> = Setting::VARIANTS
            .iter()
            .map(|setting| setting.name())
            .collect();
        assert_eq!(
            names,
            [
                "capture.adapter",
                "capture.device",
                "line.target",
                "lookups.enabled",
                "columns.city",
                "columns.region",
                "columns.zone",
                "formats.clock",
                "formats.dates",
                "formats.numbers",
                "formats.zone",
                "privacy.addresses",
                "privacy.own-addresses"
            ]
        );
        for &setting in Setting::VARIANTS {
            assert_eq!(Setting::named(setting.name()), Some(setting));
        }
        assert_eq!(Setting::named("Line.target"), None);
        assert_eq!(Setting::named("line"), None);
    }

    #[test]
    fn gives_each_setting_its_kind_and_its_default() {
        let defaults: Vec<(Kind, String)> = Setting::VARIANTS
            .iter()
            .map(|setting| (setting.kind(), setting.default_text()))
            .collect();
        assert_eq!(
            defaults,
            [
                (Kind::Adapter, "automatic".to_owned()),
                (Kind::Device, "all".to_owned()),
                (Kind::Address, "1.1.1.1".to_owned()),
                (Kind::Switch, "on".to_owned()),
                (Kind::Switch, "off".to_owned()),
                (Kind::Switch, "off".to_owned()),
                (Kind::Switch, "off".to_owned()),
                (Kind::Clock, "windows".to_owned()),
                (Kind::Dates, "windows-short".to_owned()),
                (Kind::Numbers, "windows".to_owned()),
                (Kind::DateZone, "local".to_owned()),
                (Kind::Addresses, "shown".to_owned()),
                (Kind::Addresses, "shown".to_owned()),
            ]
        );
    }

    #[test]
    fn turns_a_value_of_the_right_kind_into_its_edit_and_refuses_any_other() {
        assert_eq!(
            Setting::CaptureAdapter.edit("Automatic"),
            Some(Edit::from(SettingValue::Adapter(Choice::Automatic)))
        );
        assert_eq!(
            Setting::CaptureAdapter.edit("{ABC}"),
            Some(Edit::from(SettingValue::Adapter(Choice::Chosen(
                AdapterId::of("{ABC}")
            ))))
        );
        assert_eq!(
            Setting::CaptureAdapter.edit(" automatic\n"),
            Some(Edit::from(SettingValue::Adapter(Choice::Automatic)))
        );
        assert_eq!(
            Setting::CaptureAdapter.edit(" {abc} "),
            Some(Edit::from(SettingValue::Adapter(Choice::Chosen(
                AdapterId::of("{ABC}")
            ))))
        );
        assert_eq!(Setting::CaptureAdapter.edit("  "), None);
        assert_eq!(
            Setting::CaptureDevice.edit("a4-fc-77-01-02-03"),
            Some(Edit::from(SettingValue::Device(DeviceChoice::Device([
                0xA4, 0xFC, 0x77, 0x01, 0x02, 0x03
            ]))))
        );
        assert_eq!(Setting::CaptureDevice.edit("laptop"), None);
        assert_eq!(
            Setting::LineTarget.edit(" 9.9.9.9 "),
            Some(Edit::from(SettingValue::LineTarget(IpAddr::V4(
                Ipv4Addr::new(9, 9, 9, 9)
            ))))
        );
        assert_eq!(Setting::LineTarget.edit("quad9"), None);
        assert_eq!(
            Setting::LookupsEnabled.edit("OFF"),
            Some(Edit::from(SettingValue::Lookups(false)))
        );
        assert_eq!(Setting::LookupsEnabled.edit("yes"), None);
        assert_eq!(
            Setting::RegionColumn.edit("On"),
            Some(Edit::from(SettingValue::Column {
                column: PlaceColumn::Region,
                is_shown: true
            }))
        );
        assert_eq!(Setting::ZoneColumn.edit("shown"), None);
    }

    #[test]
    fn takes_a_window_word_of_small_letters_digits_and_hyphens_only() {
        for word in ["dark", "column-note", "rows2"] {
            assert_eq!(
                WindowWord::parse(word).map(|parsed| parsed.text().to_owned()),
                Some(word.to_owned())
            );
        }
        for text in ["", "Dark", "two words", "dark\n", "caf\u{e9}"] {
            assert_eq!(WindowWord::parse(text), None);
        }
    }

    #[test]
    fn needs_the_city_file_while_any_place_column_is_shown() {
        let hidden = PlaceColumns::default();
        assert!(!hidden.needs_cities());
        for &column in PlaceColumn::VARIANTS {
            let shown = hidden.with(column, true);
            assert!(shown.needs_cities());
            assert!(shown.is_shown(column));
            let others = PlaceColumn::VARIANTS
                .iter()
                .filter(|&&other| other != column)
                .filter(|&&other| shown.is_shown(other))
                .count();
            assert_eq!(others, 0);
            assert_eq!(shown.with(column, false), hidden);
        }
    }
}
