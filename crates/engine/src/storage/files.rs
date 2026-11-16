use std::fs;
use std::io;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::StaticText;
use crate::database::{Database, DatabaseError};
use crate::message::Message;
use crate::replacing::replace;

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

const WRITE_AHEAD_LOG: &str = "-wal";
const SHARED_MEMORY: &str = "-shm";
const TABLE_NAMES: &str = "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name";
const NOTEBOOK_APPLICATION: i64 = 0x534E_464E;
const HISTORY_APPLICATION: i64 = 0x534E_4648;

struct Filing<'text> {
    name: &'text str,
    application: i64,
    settings: &'text str,
    tables: &'text [&'text str],
    layouts: &'text [&'text str],
}

const NOTEBOOK: Filing<'static> = Filing {
    name: "Sniffer.sqlite",
    application: NOTEBOOK_APPLICATION,
    settings: "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;",
    tables: crate::storage::notebook::TABLES,
    layouts: crate::storage::notebook::LAYOUTS,
};

const HISTORY: Filing<'static> = Filing {
    name: "History.sqlite",
    application: HISTORY_APPLICATION,
    settings: "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
    tables: crate::storage::history::TABLES,
    layouts: crate::storage::history::LAYOUTS,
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
        let is_marked = self.check(&database, found)?;
        database.execute(self.settings())?;
        migrate(
            &database,
            layouts,
            found,
            (!is_marked).then_some(self.application()),
        )?;
        if self == Self::History {
            crate::storage::history::add_missing_gap_columns(&database)?;
        }
        check_integrity(&database)?;
        Ok(database)
    }

    fn check(self, database: &Database, version: i64) -> Result<bool, Unopened> {
        let application = read_integer(database, "PRAGMA application_id")?;
        if application == self.application() {
            return Ok(true);
        }
        if application != 0 || !self.has_own_tables(database, version)? {
            return Err(self.other_programs_file());
        }
        Ok(false)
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
        for suffix in [WRITE_AHEAD_LOG, SHARED_MEMORY] {
            let source = folder.join(format!("{name}{suffix}"));
            if source.exists() {
                fs::rename(&source, folder.join(format!("{kept}{suffix}")))
                    .map_err(|error| Unopened::File(error.into()))?;
            }
        }
        Ok(kept)
    }

    fn set_sidecars_aside(self, folder: &Path) -> Result<(), Unopened> {
        let name = self.name();
        let kept = self
            .newest_corrupt_name_without_sidecars(folder)
            .unwrap_or_else(|| self.first_free_corrupt_name(folder));
        for suffix in [WRITE_AHEAD_LOG, SHARED_MEMORY] {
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
        let mut number = 1;
        let mut kept = format!("{name}.corrupt");
        while folder.join(&kept).is_file() || Self::has_corrupt_sidecar(folder, &kept) {
            number += 1;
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
        folder.join(format!("{kept}{WRITE_AHEAD_LOG}")).is_file()
            || folder.join(format!("{kept}{SHARED_MEMORY}")).is_file()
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
                .join(format!("{}{WRITE_AHEAD_LOG}", self.name()))
                .exists()
        {
            return Ok(());
        }
        if source.exists() {
            refuse_a_held_notebook(&source)?;
        }
        for suffix in [WRITE_AHEAD_LOG, SHARED_MEMORY] {
            self.move_one(folder, into, suffix)?;
        }
        if !is_arrived {
            self.move_one(folder, into, "")?;
        }
        Ok(())
    }

    fn move_one(self, folder: &Path, into: &Path, suffix: &str) -> Result<(), Unopened> {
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
        let _ = fs::remove_file(&source);
        Ok(())
    }
}

fn refuse_a_held_notebook(source: &Path) -> Result<(), Unopened> {
    let read = Database::open_read_only(source).and_then(|database| {
        database
            .execute("PRAGMA locking_mode = EXCLUSIVE;")
            .and_then(|()| read_integer(&database, "PRAGMA user_version"))
    });
    match read {
        Err(error) if error.is_busy() => Err(error.into()),
        _ => Ok(()),
    }
}

static PARTS: AtomicU64 = AtomicU64::new(0);

pub fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_through(path, |file| file.write_all(bytes))
}

fn write_through(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let path = &std::path::absolute(path)?;
    let folder = folder_of(path);
    let part = Part {
        path: folder.join(format!(
            "{}.part.{}-{}",
            name.to_string_lossy(),
            process::id(),
            PARTS.fetch_add(1, Ordering::Relaxed)
        )),
    };
    let mut file = fs::File::options()
        .write(true)
        .create_new(true)
        .open(&part.path)?;
    let _ = file.try_lock();
    write(&mut file)?;
    file.flush()?;
    file.sync_all()?;
    let replaced = replace(&part.path, path);
    drop(file);
    replaced
}

pub fn sweep_parts(path: &Path) {
    let name = path.file_name().unwrap_or(path.as_os_str());
    let prefix = format!("{}.part.", name.to_string_lossy());
    for entry in fs::read_dir(folder_of(path))
        .into_iter()
        .flatten()
        .flatten()
    {
        let candidate = entry.file_name().to_string_lossy().into_owned();
        if is_a_part(&candidate, &prefix)
            && let Ok(part) = fs::File::open(entry.path())
            && part.try_lock().is_ok()
        {
            let _ = fs::remove_file(entry.path());
            drop(part);
        }
    }
}

fn is_a_part(candidate: &str, prefix: &str) -> bool {
    let Some(tail) = candidate.strip_prefix(prefix) else {
        return false;
    };
    let Some((process, stage)) = tail.split_once('-') else {
        return false;
    };
    !process.is_empty()
        && !stage.is_empty()
        && process.bytes().all(|byte| byte.is_ascii_digit())
        && stage.bytes().all(|byte| byte.is_ascii_digit())
}

fn folder_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

struct Part {
    path: PathBuf,
}

impl Drop for Part {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(crate) fn migrate(
    database: &Database,
    layouts: &[&str],
    from: i64,
    application: Option<i64>,
) -> Result<(), DatabaseError> {
    database.transaction(|database| {
        if let Some(application) = application {
            database.execute(&format!("PRAGMA application_id = {application}"))?;
        }
        for (version, layout) in (1..)
            .zip(layouts)
            .skip_while(|(version, _)| *version <= from)
        {
            database.execute(layout)?;
            database.execute(&format!("PRAGMA user_version = {version}"))?;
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
