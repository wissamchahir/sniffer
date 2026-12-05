use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::VariantArray as _;
use crate::adapter::Choice;
use crate::alerts::{AlertKind, AlertSettings, Delivery, Volume, switch_of, switch_word};
use crate::devices::DeviceChoice;
use crate::formats::{Addresses, Clock, DateZone, Dates, FormatChoices, Numbers};
use crate::line::DEFAULT_TARGET;
use crate::mirroring::Mirroring;
use crate::setting::{PlaceColumn, PlaceColumns, WindowWord};
use crate::storage::database::{Database, DatabaseError, Value};

use super::{EditError, read};

const ADAPTER: &str = "adapter";
const DEVICE: &str = "device";
const LINE_TARGET: &str = "line-target";
const MIRRORING: &str = "mirroring";
const LOOKUPS: &str = "lookups-enabled";
const ALERT_PREFIX: &str = "alert-";
const VOLUME: &str = "alert-volume";
const COLUMN_PREFIX: &str = "column-";
const WINDOW_PREFIX: &str = "window-";
const CLOCK: &str = "format-clock";
const DATES: &str = "format-dates";
const NUMBERS: &str = "format-numbers";
const DATE_ZONE: &str = "format-zone";
const ADDRESSES: &str = "privacy-addresses";
const OWN_ADDRESSES: &str = "privacy-own-addresses";
const WINDOW_ADDRESSES: &str = "addresses";
const WINDOW_OWN_ADDRESSES: &str = "own-addresses";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    choice: Choice,
    device: DeviceChoice,
    mirroring: Mirroring,
    line_target: IpAddr,
    is_lookups_enabled: bool,
    alerts: AlertSettings,
    columns: PlaceColumns,
    formats: FormatChoices,
    window: BTreeMap<WindowWord, WindowWord>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            choice: Choice::default(),
            device: DeviceChoice::default(),
            mirroring: Mirroring::default(),
            line_target: DEFAULT_TARGET,
            is_lookups_enabled: true,
            alerts: AlertSettings::default(),
            columns: PlaceColumns::default(),
            formats: FormatChoices::default(),
            window: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingValue {
    Adapter(Choice),
    Device(DeviceChoice),
    Mirroring(Mirroring),
    LineTarget(IpAddr),
    Lookups(bool),
    Alert {
        kind: AlertKind,
        is_enabled: bool,
    },
    Delivery {
        kind: AlertKind,
        delivery: Delivery,
        is_on: bool,
    },
    Volume(Volume),
    Column {
        column: PlaceColumn,
        is_shown: bool,
    },
    Window {
        name: WindowWord,
        value: WindowWord,
    },
    Clock(Clock),
    Dates(Dates),
    Numbers(Numbers),
    DateZone(DateZone),
    Addresses(Addresses),
    OwnAddresses(Addresses),
}

impl SettingValue {
    fn name(&self) -> String {
        match self {
            Self::Adapter(_) => ADAPTER.to_owned(),
            Self::Device(_) => DEVICE.to_owned(),
            Self::Mirroring(_) => MIRRORING.to_owned(),
            Self::LineTarget(_) => LINE_TARGET.to_owned(),
            Self::Lookups(_) => LOOKUPS.to_owned(),
            Self::Alert { kind, .. } => format!("{ALERT_PREFIX}{}", kind.word()),
            Self::Delivery { kind, delivery, .. } => {
                format!("{ALERT_PREFIX}{}-{}", kind.word(), delivery.word())
            }
            Self::Volume(_) => VOLUME.to_owned(),
            Self::Column { column, .. } => format!("{COLUMN_PREFIX}{}", column_word(*column)),
            Self::Window { name, .. } => format!("{WINDOW_PREFIX}{}", name.text()),
            Self::Clock(_) => CLOCK.to_owned(),
            Self::Dates(_) => DATES.to_owned(),
            Self::Numbers(_) => NUMBERS.to_owned(),
            Self::DateZone(_) => DATE_ZONE.to_owned(),
            Self::Addresses(_) => ADDRESSES.to_owned(),
            Self::OwnAddresses(_) => OWN_ADDRESSES.to_owned(),
        }
    }

    fn text(&self) -> String {
        match self {
            Self::Adapter(choice) => choice.to_string(),
            Self::Device(choice) => choice.to_string(),
            Self::Mirroring(mirroring) => mirroring.to_string(),
            Self::LineTarget(target) => target.to_string(),
            Self::Lookups(is_enabled)
            | Self::Alert { is_enabled, .. }
            | Self::Delivery {
                is_on: is_enabled, ..
            }
            | Self::Column {
                is_shown: is_enabled,
                ..
            } => switch_word(*is_enabled).to_owned(),
            Self::Window { value, .. } => value.text().to_owned(),
            Self::Volume(volume) => volume.percent().to_string(),
            Self::Clock(clock) => clock.word().to_owned(),
            Self::Dates(dates) => dates.word().to_owned(),
            Self::Numbers(numbers) => numbers.word().to_owned(),
            Self::DateZone(zone) => zone.word().to_owned(),
            Self::Addresses(addresses) | Self::OwnAddresses(addresses) => {
                addresses.word().to_owned()
            }
        }
    }

    fn stored(name: &str, text: &str) -> Option<Self> {
        match name {
            ADAPTER => Some(Self::Adapter(Choice::parse(text))),
            DEVICE => DeviceChoice::parse(text).map(Self::Device),
            MIRRORING => Mirroring::parse(text).map(Self::Mirroring),
            LINE_TARGET => text.parse().ok().map(Self::LineTarget),
            LOOKUPS => switch_of(text).map(Self::Lookups),
            VOLUME => Volume::parse(text).map(Self::Volume),
            CLOCK => Clock::parse(text).map(Self::Clock),
            DATES => Dates::parse(text).map(Self::Dates),
            NUMBERS => Numbers::parse(text).map(Self::Numbers),
            DATE_ZONE => DateZone::parse(text).map(Self::DateZone),
            ADDRESSES => Addresses::parse(text).map(Self::Addresses),
            OWN_ADDRESSES => Addresses::parse(text).map(Self::OwnAddresses),
            _ if name.starts_with(COLUMN_PREFIX) => {
                let word = name.strip_prefix(COLUMN_PREFIX)?;
                let column = PlaceColumn::VARIANTS
                    .iter()
                    .copied()
                    .find(|&column| column_word(column) == word)?;
                switch_of(text).map(|is_shown| Self::Column { column, is_shown })
            }
            _ if name.starts_with(WINDOW_PREFIX) => Some(Self::Window {
                name: WindowWord::parse(name.strip_prefix(WINDOW_PREFIX)?)?,
                value: WindowWord::parse(text)?,
            }),
            _ => {
                let word = name.strip_prefix(ALERT_PREFIX)?;
                let is_on = switch_of(text)?;
                if let Some(kind) = AlertKind::parse(word) {
                    return Some(Self::Alert {
                        kind,
                        is_enabled: is_on,
                    });
                }
                let (kind_word, delivery_word) = word.rsplit_once('-')?;
                Some(Self::Delivery {
                    kind: AlertKind::parse(kind_word)?,
                    delivery: Delivery::parse(delivery_word)?,
                    is_on,
                })
            }
        }
    }
}

impl Settings {
    pub(crate) fn load(database: &Database) -> Result<(Self, usize), DatabaseError> {
        let alerts = format!("{ALERT_PREFIX}%");
        let columns = format!("{COLUMN_PREFIX}%");
        let window = format!("{WINDOW_PREFIX}%");
        let found = read(
            database,
            "SELECT name, value FROM settings WHERE name IN (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) OR name LIKE ? OR name LIKE ? OR name LIKE ?",
            &[
                Value::Text(ADAPTER),
                Value::Text(DEVICE),
                Value::Text(MIRRORING),
                Value::Text(LINE_TARGET),
                Value::Text(LOOKUPS),
                Value::Text(CLOCK),
                Value::Text(DATES),
                Value::Text(NUMBERS),
                Value::Text(DATE_ZONE),
                Value::Text(ADDRESSES),
                Value::Text(OWN_ADDRESSES),
                Value::Text(&alerts),
                Value::Text(&columns),
                Value::Text(&window),
            ],
            |row| Ok((row.required_text(0)?, row.required_text(1)?)),
        )?;
        let mut settings = Self::default();
        for (name, text) in &found.rows {
            if let Some(value) = SettingValue::stored(name, text) {
                settings.apply(value);
            }
        }
        let is_saved = |wanted: &str| found.rows.iter().any(|(name, _)| name == wanted);
        if !is_saved(ADDRESSES) {
            settings.formats.addresses = settings.window_addresses(WINDOW_ADDRESSES);
        }
        if !is_saved(OWN_ADDRESSES) {
            settings.formats.own_addresses = settings.window_addresses(WINDOW_OWN_ADDRESSES);
        }
        Ok((settings, found.skipped))
    }

    pub(crate) fn apply(&mut self, value: SettingValue) {
        match value {
            SettingValue::Adapter(choice) => self.choice = choice,
            SettingValue::Device(device) => self.device = device,
            SettingValue::Mirroring(mirroring) => self.mirroring = mirroring,
            SettingValue::LineTarget(target) => self.line_target = target,
            SettingValue::Lookups(is_enabled) => self.is_lookups_enabled = is_enabled,
            SettingValue::Alert { kind, is_enabled } => {
                self.alerts = self.alerts.with(kind, is_enabled);
            }
            SettingValue::Delivery {
                kind,
                delivery,
                is_on,
            } => {
                self.alerts = self.alerts.with_delivery(kind, delivery, is_on);
            }
            SettingValue::Volume(volume) => self.alerts = self.alerts.with_volume(volume),
            SettingValue::Column { column, is_shown } => {
                self.columns = self.columns.with(column, is_shown);
            }
            SettingValue::Window { name, value: word } => {
                self.window.insert(name, word);
            }
            SettingValue::Clock(clock) => self.formats.clock = clock,
            SettingValue::Dates(dates) => self.formats.dates = dates,
            SettingValue::Numbers(numbers) => self.formats.numbers = numbers,
            SettingValue::DateZone(zone) => self.formats.zone = zone,
            SettingValue::Addresses(addresses) => self.formats.addresses = addresses,
            SettingValue::OwnAddresses(addresses) => self.formats.own_addresses = addresses,
        }
    }

    fn window_addresses(&self, wanted: &str) -> Addresses {
        self.window
            .iter()
            .find(|(name, _)| name.text() == wanted)
            .and_then(|(_, value)| Addresses::parse(value.text()))
            .unwrap_or_default()
    }

    pub(crate) fn choice(&self) -> &Choice {
        &self.choice
    }

    pub(crate) fn device(&self) -> DeviceChoice {
        self.device
    }

    pub(crate) fn mirroring(&self) -> Mirroring {
        self.mirroring
    }

    pub(crate) fn line_target(&self) -> IpAddr {
        self.line_target
    }

    pub(crate) fn is_lookups_enabled(&self) -> bool {
        self.is_lookups_enabled
    }

    pub(crate) fn alerts(&self) -> AlertSettings {
        self.alerts
    }

    pub(crate) fn columns(&self) -> PlaceColumns {
        self.columns
    }

    pub(crate) fn formats(&self) -> &FormatChoices {
        &self.formats
    }

    pub(crate) fn window(&self) -> &BTreeMap<WindowWord, WindowWord> {
        &self.window
    }
}

const fn column_word(column: PlaceColumn) -> &'static str {
    match column {
        PlaceColumn::City => "city",
        PlaceColumn::Region => "region",
        PlaceColumn::Zone => "zone",
    }
}

pub(crate) fn write(
    database: &Database,
    values: &[SettingValue],
) -> Result<Vec<SettingValue>, EditError> {
    let mut statement = database.prepare(
        "INSERT INTO settings(name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value",
    )?;
    for value in values {
        statement.run(&[Value::Text(&value.name()), Value::Text(&value.text())])?;
    }
    Ok(values.to_vec())
}
