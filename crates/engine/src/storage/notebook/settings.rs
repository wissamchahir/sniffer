use crate::adapter::Choice;
use crate::database::{Database, DatabaseError, Value};

use super::{EditError, read};

const ADAPTER: &str = "adapter";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    choice: Choice,
}

impl Settings {
    pub(crate) fn load(database: &Database) -> Result<(Self, usize), DatabaseError> {
        let settings = read(
            database,
            "SELECT value FROM settings WHERE name = ?",
            &[Value::Text(ADAPTER)],
            |row| row.required_text(0),
        )?;
        let choice = settings
            .rows
            .last()
            .map_or_else(Choice::default, |id| Choice::parse(id));
        Ok((Self { choice }, settings.skipped))
    }

    pub(crate) fn apply(&mut self, choice: Choice) {
        self.choice = choice;
    }

    pub(crate) fn choice(&self) -> &Choice {
        &self.choice
    }
}

pub(crate) fn choose(database: &Database, choice: &Choice) -> Result<Choice, EditError> {
    database
        .prepare("INSERT INTO settings(name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value")?
        .run(&[Value::Text(ADAPTER), Value::Text(&choice.to_string())])?;
    Ok(choice.clone())
}
