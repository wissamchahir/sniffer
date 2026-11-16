use std::net::IpAddr;

use crate::VariantArray;
use crate::adapter::Choice;
use crate::alerts::{AlertKind, AlertSettings, switch_of, switch_word};
use crate::database::{Database, DatabaseError, Value};
use crate::line::DEFAULT_TARGET;
use crate::mirroring::Mirroring;
use crate::watching::DeviceChoice;

use super::{EditError, read};

const ADAPTER: &str = "adapter";
const DEVICE: &str = "device";
const LINE_TARGET: &str = "line-target";
const MIRRORING: &str = "mirroring";
const LOOKUPS: &str = "lookups-enabled";
const ALERT_PREFIX: &str = "alert-";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    choice: Choice,
    device: DeviceChoice,
    mirroring: Mirroring,
    line_target: IpAddr,
    is_lookups_enabled: bool,
    alerts: AlertSettings,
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
        }
    }
}

fn alert_name(kind: AlertKind) -> String {
    format!("{ALERT_PREFIX}{}", kind.word())
}

impl Settings {
    pub(crate) fn load(database: &Database) -> Result<(Self, usize), DatabaseError> {
        let found = read(
            database,
            "SELECT name, value FROM settings WHERE name = ? OR name = ? OR name = ? OR name = ? OR name = ?",
            &[
                Value::Text(ADAPTER),
                Value::Text(LINE_TARGET),
                Value::Text(DEVICE),
                Value::Text(MIRRORING),
                Value::Text(LOOKUPS),
            ],
            |row| Ok((row.required_text(0)?, row.required_text(1)?)),
        )?;
        let choice = found
            .rows
            .iter()
            .rev()
            .find(|(name, _)| name.as_str() == ADAPTER)
            .map_or_else(Choice::default, |(_, id)| Choice::parse(id));
        let device = found
            .rows
            .iter()
            .rev()
            .find(|(name, _)| name.as_str() == DEVICE)
            .and_then(|(_, text)| DeviceChoice::parse(text))
            .unwrap_or_default();
        let mirroring = found
            .rows
            .iter()
            .rev()
            .find(|(name, _)| name.as_str() == MIRRORING)
            .and_then(|(_, text)| Mirroring::parse(text))
            .unwrap_or_default();
        let line_target = found
            .rows
            .iter()
            .rev()
            .find(|(name, _)| name.as_str() == LINE_TARGET)
            .and_then(|(_, text)| text.parse().ok())
            .unwrap_or(DEFAULT_TARGET);
        let is_lookups_enabled = found
            .rows
            .iter()
            .rev()
            .find(|(name, _)| name.as_str() == LOOKUPS)
            .and_then(|(_, text)| switch_of(text))
            .unwrap_or(true);
        let alert_rows = read(
            database,
            "SELECT name, value FROM settings WHERE name LIKE 'alert-%'",
            &[],
            |row| Ok((row.required_text(0)?, row.required_text(1)?)),
        )?;
        let alerts =
            AlertKind::VARIANTS
                .iter()
                .copied()
                .fold(AlertSettings::default(), |alerts, kind| {
                    let name = alert_name(kind);
                    let is_enabled = alert_rows
                        .rows
                        .iter()
                        .rev()
                        .find(|(found, _)| *found == name)
                        .and_then(|(_, text)| switch_of(text))
                        .unwrap_or(false);
                    alerts.with(kind, is_enabled)
                });
        Ok((
            Self {
                choice,
                device,
                mirroring,
                line_target,
                is_lookups_enabled,
                alerts,
            },
            found.skipped + alert_rows.skipped,
        ))
    }

    pub(crate) fn apply_choice(&mut self, choice: Choice) {
        self.choice = choice;
    }

    pub(crate) fn apply_device(&mut self, device: DeviceChoice) {
        self.device = device;
    }

    pub(crate) fn apply_mirroring(&mut self, mirroring: Mirroring) {
        self.mirroring = mirroring;
    }

    pub(crate) fn apply_line_target(&mut self, target: IpAddr) {
        self.line_target = target;
    }

    pub(crate) fn apply_lookups_enabled(&mut self, is_enabled: bool) {
        self.is_lookups_enabled = is_enabled;
    }

    pub(crate) fn apply_alert(&mut self, kind: AlertKind, is_enabled: bool) {
        self.alerts = self.alerts.with(kind, is_enabled);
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
}

pub(crate) fn choose(database: &Database, choice: &Choice) -> Result<Choice, EditError> {
    write(database, ADAPTER, &choice.to_string())?;
    Ok(choice.clone())
}

pub(crate) fn choose_device(
    database: &Database,
    choice: DeviceChoice,
) -> Result<DeviceChoice, EditError> {
    write(database, DEVICE, &choice.to_string())?;
    Ok(choice)
}

pub(crate) fn choose_mirroring(
    database: &Database,
    mirroring: Mirroring,
) -> Result<Mirroring, EditError> {
    write(database, MIRRORING, &mirroring.to_string())?;
    Ok(mirroring)
}

pub(crate) fn set_line_target(database: &Database, target: IpAddr) -> Result<IpAddr, EditError> {
    write(database, LINE_TARGET, &target.to_string())?;
    Ok(target)
}

pub(crate) fn set_lookups_enabled(
    database: &Database,
    is_enabled: bool,
) -> Result<bool, EditError> {
    write(database, LOOKUPS, switch_word(is_enabled))?;
    Ok(is_enabled)
}

pub(crate) fn set_alert(
    database: &Database,
    kind: AlertKind,
    is_enabled: bool,
) -> Result<(AlertKind, bool), EditError> {
    write(database, &alert_name(kind), switch_word(is_enabled))?;
    Ok((kind, is_enabled))
}

fn write(database: &Database, name: &str, text: &str) -> Result<(), EditError> {
    database
        .prepare("INSERT INTO settings(name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value")?
        .run(&[Value::Text(name), Value::Text(text)])?;
    Ok(())
}
