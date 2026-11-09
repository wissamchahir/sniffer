use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use crate::StaticText;
use crate::database::{Database, DatabaseError};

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
    reason: String,
}

impl FileFailure {
    #[must_use]
    pub fn kind(&self) -> io::ErrorKind {
        self.kind
    }
}

impl From<io::Error> for FileFailure {
    fn from(error: io::Error) -> Self {
        Self {
            kind: error.kind(),
            reason: error.to_string(),
        }
    }
}

impl fmt::Display for FileFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.reason)
    }
}

impl From<DatabaseError> for Unopened {
    fn from(error: DatabaseError) -> Self {
        Self::Database(error)
    }
}

const WRITE_AHEAD_LOG: &str = "-wal";
const SHARED_MEMORY: &str = "-shm";
const NOTEBOOK_APPLICATION: i64 = 0x534E_464E;
const HISTORY_APPLICATION: i64 = 0x534E_4648;

struct Filing<'text> {
    name: &'text str,
    application: i64,
    settings: &'text str,
    layouts: &'text [&'text str],
}

const NOTEBOOK: Filing<'static> = Filing {
    name: "Sniffer.sqlite",
    application: NOTEBOOK_APPLICATION,
    settings: "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;",
    layouts: crate::storage::notebook::LAYOUTS,
};

const HISTORY: Filing<'static> = Filing {
    name: "History.sqlite",
    application: HISTORY_APPLICATION,
    settings: "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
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

    pub(crate) fn open(self, folder: &Path) -> Result<Database, Unopened> {
        fs::create_dir_all(folder).map_err(|error| Unopened::File(error.into()))?;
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
        if !is_marked {
            self.mark(&database)?;
        }
        migrate(&database, layouts, found)?;
        Ok(database)
    }

    fn check(self, database: &Database, version: i64) -> Result<bool, Unopened> {
        let application = read_integer(database, "PRAGMA application_id")?;
        if application == self.application() {
            return Ok(true);
        }
        if application != 0 {
            return Err(self.other_programs_file());
        }
        let tables = read_integer(database, "SELECT count(*) FROM sqlite_schema")?;
        if tables != 0 && version == 0 {
            return Err(self.other_programs_file());
        }
        Ok(false)
    }

    fn other_programs_file(self) -> Unopened {
        Unopened::Foreign(self.name().to_owned())
    }

    fn mark(self, database: &Database) -> Result<(), DatabaseError> {
        database.execute(&format!("PRAGMA application_id = {}", self.application()))
    }

    pub(crate) fn set_aside(self, folder: &Path) -> Result<String, Unopened> {
        let name = self.name();
        let mut number = 1;
        let mut kept = format!("{name}.corrupt");
        while folder.join(&kept).exists() {
            number += 1;
            kept = format!("{name}.corrupt{number}");
        }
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
        fs::copy(&source, &target).map_err(|error| Unopened::File(error.into()))?;
        let _ = fs::remove_file(&source);
        Ok(())
    }
}

pub(crate) fn migrate(
    database: &Database,
    layouts: &[&str],
    from: i64,
) -> Result<(), DatabaseError> {
    database.transaction(|database| {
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

pub(crate) fn read_integer(database: &Database, sql: &str) -> Result<i64, DatabaseError> {
    let mut found = 0;
    database.prepare(sql)?.rows(&[], |row| {
        found = row.required_integer(0)?;
        Ok(())
    })?;
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::{File, FileFailure, Unopened, migrate, read_integer};
    use crate::database::Database;
    use crate::storage::{Problem, ProblemFailure};
    use crate::test_support::Scratch;

    fn text(database: &Database, sql: &str) -> Option<String> {
        let mut found = None;
        database
            .prepare(sql)
            .expect("a pragma")
            .rows(&[], |row| {
                found = row.text(0)?;
                Ok(())
            })
            .expect("its answer");
        found
    }

    #[test]
    fn opens_each_file_in_wal_with_its_own_sync_mode() {
        let scratch = Scratch::new();
        let folder = scratch.path().join("Sniffer");
        let notebook = File::Notebook.open(&folder).expect("Sniffer.sqlite opens");
        assert!(folder.join("Sniffer.sqlite").is_file());
        assert_eq!(
            text(&notebook, "PRAGMA journal_mode"),
            Some("wal".to_owned())
        );
        assert_eq!(read_integer(&notebook, "PRAGMA synchronous"), Ok(2));
        assert_eq!(read_integer(&notebook, "PRAGMA user_version"), Ok(5));
        assert_eq!(read_integer(&notebook, "PRAGMA foreign_keys"), Ok(1));
        let history = File::History.open(&folder).expect("History.sqlite opens");
        assert!(folder.join("History.sqlite").is_file());
        assert_eq!(
            text(&history, "PRAGMA journal_mode"),
            Some("wal".to_owned())
        );
        assert_eq!(read_integer(&history, "PRAGMA synchronous"), Ok(1));
        assert_eq!(read_integer(&history, "PRAGMA user_version"), Ok(4));
        assert_eq!(read_integer(&history, "PRAGMA auto_vacuum"), Ok(0));
    }

    #[test]
    fn marks_each_file_as_its_own_and_refuses_another_program() {
        let scratch = Scratch::new();
        let notebook = File::Notebook
            .open(scratch.path())
            .expect("the notebook opens");
        assert_eq!(
            read_integer(&notebook, "PRAGMA application_id"),
            Ok(File::Notebook.application())
        );
        assert_ne!(File::Notebook.application(), File::History.application());
        drop(notebook);
        let history = File::History
            .open(scratch.path())
            .expect("the history opens");
        assert_eq!(
            read_integer(&history, "PRAGMA application_id"),
            Ok(File::History.application())
        );
        drop(history);

        for (name, statement) in [
            (
                "Marked",
                "PRAGMA application_id = 0x1234; CREATE TABLE theirs(number INTEGER);",
            ),
            ("Unmarked", "CREATE TABLE theirs(number INTEGER);"),
        ] {
            let folder = scratch.path().join(name);
            std::fs::create_dir_all(&folder).expect("a folder");
            let foreign = Database::open(&folder.join("Sniffer.sqlite")).expect("a file");
            foreign.execute(statement).expect("another program's file");
            drop(foreign);
            let before = std::fs::read(folder.join("Sniffer.sqlite")).expect("its bytes");
            assert_eq!(
                File::Notebook.open(&folder).err(),
                Some(Unopened::Foreign("Sniffer.sqlite".to_owned()))
            );
            assert_eq!(
                std::fs::read(folder.join("Sniffer.sqlite")).ok(),
                Some(before)
            );
        }
    }

    #[test]
    fn only_one_opener_holds_a_file_at_a_time() {
        let scratch = Scratch::new();
        let first = File::Notebook
            .open(scratch.path())
            .expect("the first opener");
        assert_eq!(
            File::Notebook.open(scratch.path()).err().map(Problem::from),
            Some(Problem::Held)
        );
        drop(first);
        let again = File::Notebook
            .open(scratch.path())
            .expect("it opens once the first lets go");
        assert_eq!(read_integer(&again, "SELECT count(*) FROM peers"), Ok(0));
    }

    #[test]
    fn keeps_each_database_failure_reason_in_one_variant() {
        let scratch = Scratch::new();
        let held = File::Notebook
            .open(scratch.path())
            .expect("the first opener");
        let busy = File::Notebook.open(scratch.path()).err();
        drop(held);
        assert!(matches!(
            busy.as_ref(),
            Some(Unopened::Database(error)) if error.is_busy()
        ));
        assert_eq!(busy.map(Problem::from), Some(Problem::Held));

        let corrupt = scratch.path().join("corrupt");
        std::fs::create_dir_all(&corrupt).expect("a folder");
        std::fs::write(corrupt.join("Sniffer.sqlite"), "not a database").expect("a broken file");
        let broken = File::Notebook.open(&corrupt).err();
        assert!(matches!(
            broken.as_ref(),
            Some(Unopened::Database(error)) if error.is_corrupt()
        ));
        assert_eq!(
            broken.map(Problem::from),
            Some(Problem::Failed(ProblemFailure::Database(
                "a storage file is unreadable".to_owned()
            )))
        );
    }

    #[test]
    fn moves_an_older_notebook_with_its_write_ahead_log_and_shared_memory() {
        let scratch = Scratch::new();
        let old = scratch.path().join("Roaming");
        let new = scratch.path().join("Local");
        std::fs::create_dir_all(&old).expect("the old folder");
        let names = ["Sniffer.sqlite", "Sniffer.sqlite-wal", "Sniffer.sqlite-shm"];
        for name in names {
            std::fs::write(old.join(name), name).expect("an old file");
        }
        File::Notebook
            .move_from(&old, &new)
            .expect("the notebook moves");
        for name in names {
            assert_eq!(
                std::fs::read(new.join(name)).ok(),
                Some(name.as_bytes().to_vec())
            );
            assert!(!old.join(name).exists());
        }
    }

    #[test]
    fn replaces_a_local_log_with_the_roaming_one_after_the_main_file_arrived() {
        let scratch = Scratch::new();
        let old = scratch.path().join("Roaming");
        let new = scratch.path().join("Local");
        std::fs::create_dir_all(&old).expect("the old folder");
        std::fs::create_dir_all(&new).expect("the new folder");
        std::fs::write(old.join("Sniffer.sqlite-wal"), "the roaming log").expect("the real log");
        std::fs::write(new.join("Sniffer.sqlite"), "notebook").expect("the arrived notebook");
        std::fs::write(new.join("Sniffer.sqlite-wal"), "a stray log").expect("a stray log");
        File::Notebook.move_from(&old, &new).expect("the log moves");
        assert_eq!(
            std::fs::read(new.join("Sniffer.sqlite-wal")).ok(),
            Some(b"the roaming log".to_vec())
        );
        assert!(!old.join("Sniffer.sqlite-wal").exists());
    }

    #[cfg(unix)]
    #[test]
    fn moves_a_notebook_from_a_folder_it_cannot_write_to() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new();
        let old = scratch.path().join("Roaming");
        let new = scratch.path().join("Local");
        std::fs::create_dir_all(&old).expect("the old folder");
        std::fs::write(old.join("Sniffer.sqlite"), "notebook").expect("an old notebook");
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o555))
            .expect("a folder without writes");
        let moved = File::Notebook.move_from(&old, &new);
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o755))
            .expect("writes again");
        moved.expect("the notebook moves without renaming");
        assert_eq!(
            std::fs::read(new.join("Sniffer.sqlite")).ok(),
            Some(b"notebook".to_vec())
        );
    }

    #[cfg(unix)]
    #[test]
    fn says_why_it_cannot_move_a_notebook_into_a_folder_it_cannot_write_to() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new();
        let old = scratch.path().join("Roaming");
        let new = scratch.path().join("Local");
        std::fs::create_dir_all(&old).expect("the old folder");
        std::fs::create_dir_all(&new).expect("the new folder");
        std::fs::write(old.join("Sniffer.sqlite"), "notebook").expect("an old notebook");
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o555))
            .expect("a folder without writes");
        let moved = File::Notebook.move_from(&old, &new);
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))
            .expect("writes again");
        assert!(matches!(
            moved,
            Err(Unopened::File(reason)) if !reason.to_string().is_empty()
        ));
    }

    #[test]
    fn migrates_one_layout_at_a_time_and_keeps_the_last_good_one_when_the_next_fails() {
        let scratch = Scratch::new();
        let first = "CREATE TABLE words(number INTEGER PRIMARY KEY, word TEXT) STRICT;";
        let second = "INSERT INTO words(number, word) VALUES (1, 'one'); \
             ALTER TABLE words ADD COLUMN kept INTEGER NOT NULL DEFAULT 0;";
        let database = Database::open(&scratch.path().join("words.sqlite")).expect("a file");
        migrate(&database, &[first, second], 0).expect("it migrates");
        assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(2));
        assert_eq!(read_integer(&database, "SELECT count(*) FROM words"), Ok(1));
        migrate(&database, &[first, second], 2).expect("nothing to do");
        assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(2));

        let broken = Database::open(&scratch.path().join("broken.sqlite")).expect("a file");
        migrate(&broken, &[first], 0).expect("the first layout");
        broken
            .execute("INSERT INTO words(number, word) VALUES (7, 'seven');")
            .expect("an old row");
        let failing = "CREATE TABLE later(number INTEGER); \
             INSERT INTO later VALUES (1); \
             LOOK AT nothing;";
        assert!(migrate(&broken, &[first, failing], 1).is_err());
        assert_eq!(read_integer(&broken, "PRAGMA user_version"), Ok(1));
        assert_eq!(read_integer(&broken, "SELECT count(*) FROM words"), Ok(1));
        assert!(broken.prepare("SELECT count(*) FROM later").is_err());
        migrate(&broken, &[first, second], 1).expect("it migrates once the layout works");
        assert_eq!(read_integer(&broken, "PRAGMA user_version"), Ok(2));
        assert_eq!(read_integer(&broken, "SELECT count(*) FROM words"), Ok(2));
    }

    #[test]
    fn refuses_a_layout_newer_than_it_knows() {
        let scratch = Scratch::new();
        let future = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        future
            .execute("PRAGMA user_version = 9; CREATE TABLE later(number INTEGER);")
            .expect("a newer layout");
        drop(future);
        let before = std::fs::read(scratch.path().join("History.sqlite")).expect("its bytes");
        assert_eq!(
            File::History.open(scratch.path()).err(),
            Some(Unopened::Newer { found: 9, known: 4 })
        );
        assert_eq!(
            std::fs::read(scratch.path().join("History.sqlite")).ok(),
            Some(before)
        );
        assert!(!scratch.path().join("History.sqlite-wal").exists());
    }

    #[test]
    fn says_why_a_folder_cannot_be_made() {
        let scratch = Scratch::new();
        let blocker = scratch.path().join("Sniffer");
        std::fs::write(&blocker, "a file where the folder goes").expect("a file");
        assert!(matches!(
            File::Notebook.open(&blocker).err(),
            Some(Unopened::File(reason)) if !reason.to_string().is_empty()
        ));
        let corrupt = scratch.path().join("corrupt");
        std::fs::create_dir_all(&corrupt).expect("a folder");
        std::fs::write(corrupt.join("Sniffer.sqlite"), "not a database").expect("a broken file");
        assert!(matches!(
            File::Notebook.open(&corrupt).err(),
            Some(Unopened::Database(error)) if error.is_corrupt()
        ));
    }

    #[test]
    fn sets_a_corrupt_file_aside_with_its_logs_and_a_plain_name() {
        let scratch = Scratch::new();
        let folder = scratch.path().join("Sniffer");
        std::fs::create_dir_all(&folder).expect("a folder");
        for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal", "Sniffer.sqlite-shm"] {
            std::fs::write(folder.join(name), "not a database").expect("a broken file");
        }
        assert!(matches!(
            File::Notebook.open(&folder).err(),
            Some(Unopened::Database(error)) if error.is_corrupt()
        ));
        for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal", "Sniffer.sqlite-shm"] {
            std::fs::remove_file(folder.join(name)).ok();
            std::fs::write(folder.join(name), "not a database").expect("a broken file");
        }
        assert_eq!(
            File::Notebook.set_aside(&folder),
            Ok("Sniffer.sqlite.corrupt".to_owned())
        );
        for name in [
            "Sniffer.sqlite.corrupt",
            "Sniffer.sqlite.corrupt-wal",
            "Sniffer.sqlite.corrupt-shm",
        ] {
            assert_eq!(
                std::fs::read(folder.join(name)).ok(),
                Some(b"not a database".to_vec())
            );
        }
        assert!(!folder.join("Sniffer.sqlite").exists());
        std::fs::write(folder.join("Sniffer.sqlite"), "not a database either")
            .expect("a broken file");
        assert!(matches!(
            File::Notebook.open(&folder).err(),
            Some(Unopened::Database(error)) if error.is_corrupt()
        ));
        assert_eq!(
            File::Notebook.set_aside(&folder),
            Ok("Sniffer.sqlite.corrupt2".to_owned())
        );
        let database = File::Notebook.open(&folder).expect("a fresh notebook");
        assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(5));
    }

    #[test]
    fn keeps_the_kind_of_a_file_error() {
        let failure = FileFailure::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(failure.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(failure.to_string(), "permission denied");
    }
}
