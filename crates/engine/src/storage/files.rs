use std::fs;
use std::io;
use std::path::Path;

use crate::StaticText;
use crate::database::{Database, DatabaseError};
use crate::message::Message;
use crate::storage::{history, notebook};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum File {
    Notebook,
    History,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unopened {
    Newer { found: i64, known: i64 },
    Database(DatabaseError),
    File(FileFailure),
    Foreign(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileFailure {
    kind: io::ErrorKind,
    reason: Message,
}

impl FileFailure {
    #[must_use]
    pub fn kind(&self) -> io::ErrorKind {
        self.kind
    }

    #[must_use]
    pub fn reason(&self) -> &Message {
        &self.reason
    }
}

impl From<io::Error> for FileFailure {
    fn from(error: io::Error) -> Self {
        Self {
            kind: error.kind(),
            reason: Message::new(error.to_string()),
        }
    }
}

impl From<DatabaseError> for Unopened {
    fn from(error: DatabaseError) -> Self {
        Self::Database(error)
    }
}

#[derive(Clone, Copy)]
enum Sidecar {
    Database,
    WriteAheadLog,
    SharedMemory,
}

impl Sidecar {
    const BESIDE_THE_DATABASE: [Self; 2] = [Self::WriteAheadLog, Self::SharedMemory];

    const fn suffix(self) -> &'static str {
        match self {
            Self::Database => "",
            Self::WriteAheadLog => "-wal",
            Self::SharedMemory => "-shm",
        }
    }
}

const TABLE_NAMES: &str = "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name";
const NOTEBOOK_APPLICATION: i64 = 0x534E_464E;
const HISTORY_APPLICATION: i64 = 0x534E_4648;

type Repair = fn(&Database) -> Result<(), DatabaseError>;

struct Filing<'text> {
    name: &'text str,
    application: i64,
    settings: &'text str,
    tables: &'text [&'text str],
    layouts: &'text [&'text str],
    repair: Option<Repair>,
}

const NOTEBOOK: Filing<'static> = Filing {
    name: "Sniffer.sqlite",
    application: NOTEBOOK_APPLICATION,
    settings: "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;",
    tables: notebook::TABLES,
    layouts: notebook::LAYOUTS,
    repair: None,
};

const HISTORY: Filing<'static> = Filing {
    name: "History.sqlite",
    application: HISTORY_APPLICATION,
    settings: "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
    tables: history::TABLES,
    layouts: history::LAYOUTS,
    repair: Some(history::add_missing_gap_columns),
};

impl File {
    fn filing<'filing>(self) -> &'filing Filing<'static> {
        match self {
            Self::Notebook => &NOTEBOOK,
            Self::History => &HISTORY,
        }
    }

    pub(crate) fn name(self) -> StaticText<'static> {
        self.filing().name
    }

    pub(crate) fn application(self) -> i64 {
        self.filing().application
    }

    fn settings<'settings>(self) -> &'settings str {
        self.filing().settings
    }

    fn layouts<'layouts>(self) -> &'layouts [&'layouts str] {
        self.filing().layouts
    }

    fn tables<'tables>(self) -> &'tables [&'tables str] {
        self.filing().tables
    }

    pub(crate) fn open(self, folder: &Path) -> Result<Database, Unopened> {
        fs::create_dir_all(folder).map_err(|error| Unopened::File(error.into()))?;
        if !folder.join(self.name()).exists() {
            self.set_sidecars_aside(folder)?;
        }
        let database = Database::open(&folder.join(self.name()))?;
        database.execute("PRAGMA locking_mode = EXCLUSIVE;")?;
        let found = read_integer(&database, "PRAGMA user_version")?;
        let layouts = self.layouts();
        let known = i64::try_from(layouts.len()).unwrap_or(i64::MAX);
        if found > known {
            return Err(Unopened::Newer { found, known });
        }
        let application_to_stamp = self.application_to_stamp(&database, found)?;
        database.execute(self.settings())?;
        migrate(&database, layouts, found, application_to_stamp)?;
        if let Some(repair) = self.filing().repair {
            repair(&database)?;
        }
        check_integrity(&database)?;
        Ok(database)
    }

    fn application_to_stamp(
        self,
        database: &Database,
        version: i64,
    ) -> Result<Option<i64>, Unopened> {
        let application = read_integer(database, "PRAGMA application_id")?;
        if application == self.application() {
            return Ok(None);
        }
        if application != 0 || !self.has_own_tables(database, version)? {
            return Err(self.other_programs_file());
        }
        Ok(Some(self.application()))
    }

    fn has_own_tables(self, database: &Database, version: i64) -> Result<bool, DatabaseError> {
        let mut statement = database.prepare(TABLE_NAMES)?;
        let mut found = Vec::new();
        statement.rows(&[], |row| {
            found.push(row.required_text(0)?);
            Ok(())
        })?;
        if found.is_empty() {
            return Ok(version == 0);
        }
        Ok(version != 0
            && found
                .iter()
                .map(String::as_str)
                .eq(self.tables().iter().copied()))
    }

    fn other_programs_file(self) -> Unopened {
        Unopened::Foreign(self.name().to_owned())
    }

    pub(crate) fn set_aside(self, folder: &Path) -> Result<String, Unopened> {
        let name = self.name();
        let kept = self.first_free_corrupt_name(folder);
        fs::rename(folder.join(name), folder.join(&kept))
            .map_err(|error| Unopened::File(error.into()))?;
        self.move_sidecars(folder, &kept)?;
        Ok(kept)
    }

    fn set_sidecars_aside(self, folder: &Path) -> Result<(), Unopened> {
        let kept = self
            .newest_corrupt_name_without_sidecars(folder)
            .unwrap_or_else(|| self.first_free_corrupt_name(folder));
        self.move_sidecars(folder, &kept)
    }

    fn move_sidecars(self, folder: &Path, kept: &str) -> Result<(), Unopened> {
        let name = self.name();
        for sidecar in Sidecar::BESIDE_THE_DATABASE {
            let suffix = sidecar.suffix();
            let source = folder.join(format!("{name}{suffix}"));
            if source.exists() {
                fs::rename(&source, folder.join(format!("{kept}{suffix}")))
                    .map_err(|error| Unopened::File(error.into()))?;
            }
        }
        Ok(())
    }

    fn first_free_corrupt_name(self, folder: &Path) -> String {
        let name = self.name();
        let mut number = 1_i32;
        let mut kept = format!("{name}.corrupt");
        while folder.join(&kept).is_file() || Self::has_corrupt_sidecar(folder, &kept) {
            number = number.saturating_add(1_i32);
            kept = format!("{name}.corrupt{number}");
        }
        kept
    }

    fn newest_corrupt_name_without_sidecars(self, folder: &Path) -> Option<String> {
        let name = self.name();
        let prefix = format!("{name}.corrupt");
        let mut newest: Option<(u64, String)> = None;
        for entry in fs::read_dir(folder).ok()?.flatten() {
            let file_name = entry.file_name();
            let Some(text) = file_name.to_str() else {
                continue;
            };
            let Some(rest) = text.strip_prefix(&prefix) else {
                continue;
            };
            let number = match rest {
                "" => 1,
                digits => match digits.parse::<u64>() {
                    Ok(number) if number > 1 => number,
                    _ => continue,
                },
            };
            if !folder.join(text).is_file() || Self::has_corrupt_sidecar(folder, text) {
                continue;
            }
            if newest.as_ref().is_none_or(|(known, _)| *known < number) {
                newest = Some((number, text.to_owned()));
            }
        }
        newest.map(|(_, text)| text)
    }

    fn has_corrupt_sidecar(folder: &Path, kept: &str) -> bool {
        Sidecar::BESIDE_THE_DATABASE
            .iter()
            .any(|sidecar| folder.join(format!("{kept}{}", sidecar.suffix())).is_file())
    }

    pub(crate) fn move_from(self, folder: &Path, into: &Path) -> Result<(), Unopened> {
        fs::create_dir_all(into).map_err(|error| Unopened::File(error.into()))?;
        let source = folder.join(self.name());
        let target = into.join(self.name());
        let is_arrived = target.exists();
        if source.exists() && is_arrived {
            return Ok(());
        }
        if !source.exists() && !is_arrived {
            return Ok(());
        }
        if is_arrived
            && into
                .join(format!(
                    "{}{}",
                    self.name(),
                    Sidecar::WriteAheadLog.suffix()
                ))
                .exists()
        {
            return Ok(());
        }
        if source.exists() {
            refuse_a_held_notebook(&source)?;
        }
        for sidecar in Sidecar::BESIDE_THE_DATABASE {
            self.move_one(folder, into, sidecar)?;
        }
        if !is_arrived {
            self.move_one(folder, into, Sidecar::Database)?;
        }
        Ok(())
    }

    fn move_one(self, folder: &Path, into: &Path, sidecar: Sidecar) -> Result<(), Unopened> {
        let suffix = sidecar.suffix();
        let source = folder.join(format!("{}{suffix}", self.name()));
        let target = into.join(format!("{}{suffix}", self.name()));
        if !source.exists() {
            return Ok(());
        }
        if target.exists() {
            fs::remove_file(&target).map_err(|error| Unopened::File(error.into()))?;
        }
        if fs::rename(&source, &target).is_ok() {
            return Ok(());
        }
        let part = into.join(format!("{}{suffix}.part", self.name()));
        fs::copy(&source, &part).map_err(|error| Unopened::File(error.into()))?;
        fs::rename(&part, &target).map_err(|error| Unopened::File(error.into()))?;
        drop(fs::remove_file(&source));
        Ok(())
    }
}

fn refuse_a_held_notebook(source: &Path) -> Result<(), Unopened> {
    let read = Database::open_read_only(source).and_then(|database| {
        let () = database.execute("PRAGMA locking_mode = EXCLUSIVE;")?;
        read_integer(&database, "PRAGMA user_version")
    });
    match read {
        Err(error) if error.is_busy() => Err(error.into()),
        _ => Ok(()),
    }
}

pub(crate) fn migrate(
    database: &Database,
    layouts: &[&str],
    from: i64,
    application: Option<i64>,
) -> Result<(), DatabaseError> {
    database.transaction(|transaction_database| {
        if let Some(present_application) = application {
            transaction_database
                .execute(&format!("PRAGMA application_id = {present_application}"))?;
        }
        for (version, layout) in (1..)
            .zip(layouts)
            .skip_while(|(version, _)| *version <= from)
        {
            transaction_database.execute(layout)?;
            transaction_database.execute(&format!("PRAGMA user_version = {version}"))?;
        }
        Ok(())
    })
}

fn check_integrity(database: &Database) -> Result<(), DatabaseError> {
    let mut statement = database.prepare("PRAGMA quick_check")?;
    statement.rows(&[], |row| {
        let found = row.required_text(0)?;
        if found == "ok" {
            Ok(())
        } else {
            Err(DatabaseError::corrupt(&found))
        }
    })
}

pub(crate) fn read_integer(database: &Database, sql: &str) -> Result<i64, DatabaseError> {
    let mut found = 0;
    database.prepare(sql)?.rows(&[], |row| {
        found = row.required_integer(0)?;
        Ok(())
    })?;
    Ok(found)
}

#[cfg(test)]
mod tests;
