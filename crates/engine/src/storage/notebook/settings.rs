use std::net::IpAddr;

use crate::adapter::Choice;
use crate::database::{Database, DatabaseError, Value};
use crate::line::DEFAULT_TARGET;
use crate::mirroring::Mirroring;
use crate::watching::DeviceChoice;

use super::{EditError, read};

const ADAPTER: &str = "adapter";
const DEVICE: &str = "device";
const LINE_TARGET: &str = "line-target";
const MIRRORING: &str = "mirroring";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    choice: Choice,
    device: DeviceChoice,
    mirroring: Mirroring,
    line_target: IpAddr,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            choice: Choice::default(),
            device: DeviceChoice::default(),
            mirroring: Mirroring::default(),
            line_target: DEFAULT_TARGET,
        }
    }
}

impl Settings {
    pub(crate) fn load(database: &Database) -> Result<(Self, usize), DatabaseError> {
        let found = read(
            database,
            "SELECT name, value FROM settings WHERE name = ? OR name = ? OR name = ? OR name = ?",
            &[
                Value::Text(ADAPTER),
                Value::Text(LINE_TARGET),
                Value::Text(DEVICE),
                Value::Text(MIRRORING),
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
        Ok((
            Self {
                choice,
                device,
                mirroring,
                line_target,
            },
            found.skipped,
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

fn write(database: &Database, name: &str, text: &str) -> Result<(), EditError> {
    database
        .prepare("INSERT INTO settings(name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value")?
        .run(&[Value::Text(name), Value::Text(text)])?;
    Ok(())
}
