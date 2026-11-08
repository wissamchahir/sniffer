use std::fs;
use std::path::Path;

use crate::database::{Database, DatabaseError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum File {
    Notebook,
    History,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unopened {
    Held,
    Newer { found: i64, known: i64 },
    Failed(String),
}

impl From<DatabaseError> for Unopened {
    fn from(error: DatabaseError) -> Self {
        if error.is_busy() {
            Self::Held
        } else {
            Self::Failed(error.to_string())
        }
    }
}

const NOTEBOOK_LAYOUT_1: &str = "
    CREATE TABLE peers(
        address INTEGER PRIMARY KEY,
        label TEXT,
        label_changed INTEGER,
        note TEXT,
        note_changed INTEGER
    ) STRICT;
    CREATE TABLE lists(name TEXT PRIMARY KEY) STRICT;
    CREATE TABLE members(
        list TEXT NOT NULL REFERENCES lists(name) ON DELETE CASCADE,
        address INTEGER NOT NULL,
        PRIMARY KEY(list, address)
    ) STRICT;
    CREATE TABLE rules(
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        note TEXT,
        is_on INTEGER NOT NULL,
        changed INTEGER NOT NULL,
        PRIMARY KEY(kind, value)
    ) STRICT;
    CREATE TABLE settings(name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
";

const NOTEBOOK_LAYOUT_2: &str = "
    CREATE TABLE rules_with_id(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        note TEXT,
        is_on INTEGER NOT NULL,
        changed INTEGER NOT NULL,
        UNIQUE(kind, value)
    ) STRICT;
    INSERT INTO rules_with_id(kind, value, note, is_on, changed)
        SELECT kind, value, note, is_on, changed FROM rules ORDER BY rowid;
    UPDATE rules_with_id SET value = CASE value
        WHEN 'Local' THEN 'local'
        WHEN 'Game server' THEN 'game-server'
        WHEN 'VPN' THEN 'vpn'
        WHEN 'Satellite' THEN 'satellite'
        WHEN 'Hosting' THEN 'hosting'
        WHEN 'Mobile' THEN 'mobile'
        WHEN 'ISP' THEN 'isp'
        WHEN 'Unknown' THEN 'unknown'
        ELSE value
    END WHERE kind = 'type';
    DROP TABLE rules;
    ALTER TABLE rules_with_id RENAME TO rules;
";

const NOTEBOOK_LAYOUTS: &[&str] = &[NOTEBOOK_LAYOUT_1, NOTEBOOK_LAYOUT_2];

const WRITE_AHEAD_LOG: &str = "-wal";
const SHARED_MEMORY: &str = "-shm";

const HISTORY_LAYOUT_1: &str = "
    CREATE TABLE sniffs(number INTEGER PRIMARY KEY, started INTEGER NOT NULL) STRICT;
    CREATE TABLE joins(
        sniff INTEGER NOT NULL REFERENCES sniffs(number),
        address INTEGER NOT NULL,
        first INTEGER NOT NULL,
        last INTEGER NOT NULL,
        packets_sent INTEGER NOT NULL,
        bytes_sent INTEGER NOT NULL,
        packets_received INTEGER NOT NULL,
        bytes_received INTEGER NOT NULL,
        PRIMARY KEY(sniff, address, first)
    ) STRICT;
    CREATE INDEX joins_by_address ON joins(address, first);
    CREATE TABLE peers(
        address INTEGER PRIMARY KEY,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        sniffs INTEGER NOT NULL,
        joins INTEGER NOT NULL
    ) STRICT;
";

const HISTORY_LAYOUT_2: &str = "
    CREATE TABLE joins_by_number(
        number INTEGER PRIMARY KEY,
        sniff INTEGER NOT NULL REFERENCES sniffs(number),
        address INTEGER NOT NULL,
        first INTEGER NOT NULL,
        last INTEGER NOT NULL,
        packets_sent INTEGER NOT NULL,
        bytes_sent INTEGER NOT NULL,
        packets_received INTEGER NOT NULL,
        bytes_received INTEGER NOT NULL
    ) STRICT;
    INSERT INTO joins_by_number(number, sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received)
        SELECT rowid, sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received FROM joins;
    DROP TABLE joins;
    ALTER TABLE joins_by_number RENAME TO joins;
    CREATE INDEX joins_by_address ON joins(address, first);
";

const HISTORY_LAYOUTS: &[&str] = &[HISTORY_LAYOUT_1, HISTORY_LAYOUT_2];

impl File {
    fn name<'name>(self) -> &'name str {
        match self {
            Self::Notebook => "Sniffer.sqlite",
            Self::History => "History.sqlite",
        }
    }

    fn settings<'sql>(self) -> &'sql str {
        match self {
            Self::Notebook => {
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;"
            }
            Self::History => {
                "PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;"
            }
        }
    }

    fn layouts<'sql>(self) -> &'sql [&'sql str] {
        match self {
            Self::Notebook => NOTEBOOK_LAYOUTS,
            Self::History => HISTORY_LAYOUTS,
        }
    }

    pub(crate) fn open(self, folder: &Path) -> Result<Database, Unopened> {
        fs::create_dir_all(folder).map_err(|error| Unopened::Failed(error.to_string()))?;
        let database = Database::open(&folder.join(self.name()))?;
        database.execute("PRAGMA locking_mode = EXCLUSIVE;")?;
        let found = number(&database, "PRAGMA user_version")?;
        let layouts = self.layouts();
        let known = i64::try_from(layouts.len()).unwrap_or(i64::MAX);
        if found > known {
            return Err(Unopened::Newer { found, known });
        }
        database.execute(self.settings())?;
        database.transaction(|database| {
            for (version, layout) in (1..)
                .zip(layouts)
                .skip_while(|(version, _)| *version <= found)
            {
                database.execute(layout)?;
                database.execute(&format!("PRAGMA user_version = {version}"))?;
            }
            Ok::<(), DatabaseError>(())
        })?;
        Ok(database)
    }

    pub(crate) fn move_from(self, folder: &Path, into: &Path) -> Result<(), Unopened> {
        fs::create_dir_all(into).map_err(|error| Unopened::Failed(error.to_string()))?;
        if into.join(self.name()).exists() || !folder.join(self.name()).exists() {
            return Ok(());
        }
        self.move_one(folder, into, "")?;
        for suffix in [WRITE_AHEAD_LOG, SHARED_MEMORY] {
            self.move_one(folder, into, suffix)?;
        }
        Ok(())
    }

    fn move_one(self, folder: &Path, into: &Path, suffix: &str) -> Result<(), Unopened> {
        let source = folder.join(format!("{}{suffix}", self.name()));
        let target = into.join(format!("{}{suffix}", self.name()));
        if target.exists() || !source.exists() {
            return Ok(());
        }
        if fs::rename(&source, &target).is_ok() {
            return Ok(());
        }
        fs::copy(&source, &target).map_err(|error| Unopened::Failed(error.to_string()))?;
        let _ = fs::remove_file(&source);
        Ok(())
    }
}

pub(crate) fn number(database: &Database, sql: &str) -> Result<i64, DatabaseError> {
    let mut found = 0;
    database.prepare(sql)?.rows(&[], |row| {
        found = row.required_integer(0)?;
        Ok(())
    })?;
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::{File, Unopened, number};
    use crate::database::Database;
    use crate::database::tests::Scratch;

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
        let scratch = Scratch::new("files-modes");
        let folder = scratch.path().join("Sniffer");
        let notebook = File::Notebook.open(&folder).expect("Sniffer.sqlite opens");
        assert!(folder.join("Sniffer.sqlite").is_file());
        assert_eq!(
            text(&notebook, "PRAGMA journal_mode"),
            Some("wal".to_owned())
        );
        assert_eq!(number(&notebook, "PRAGMA synchronous"), Ok(2));
        assert_eq!(number(&notebook, "PRAGMA user_version"), Ok(2));
        assert_eq!(number(&notebook, "PRAGMA foreign_keys"), Ok(1));
        let history = File::History.open(&folder).expect("History.sqlite opens");
        assert!(folder.join("History.sqlite").is_file());
        assert_eq!(
            text(&history, "PRAGMA journal_mode"),
            Some("wal".to_owned())
        );
        assert_eq!(number(&history, "PRAGMA synchronous"), Ok(1));
        assert_eq!(number(&history, "PRAGMA auto_vacuum"), Ok(2));
        assert_eq!(number(&history, "PRAGMA user_version"), Ok(2));
    }

    #[test]
    fn only_one_opener_holds_a_file_at_a_time() {
        let scratch = Scratch::new("files-held");
        let first = File::Notebook
            .open(scratch.path())
            .expect("the first opener");
        assert_eq!(
            File::Notebook.open(scratch.path()).err(),
            Some(Unopened::Held)
        );
        drop(first);
        let again = File::Notebook
            .open(scratch.path())
            .expect("it opens once the first lets go");
        assert_eq!(number(&again, "SELECT count(*) FROM peers"), Ok(0));
    }

    #[test]
    fn moves_an_older_notebook_with_its_write_ahead_log_and_shared_memory() {
        let scratch = Scratch::new("files-move");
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

    #[cfg(unix)]
    #[test]
    fn moves_a_notebook_from_a_folder_it_cannot_write_to() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("files-move-unwritable");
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

        let scratch = Scratch::new("files-move-blocked");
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
            Err(Unopened::Failed(reason)) if !reason.is_empty()
        ));
    }

    #[test]
    fn gives_each_saved_join_a_number_and_keeps_the_old_rows() {
        let scratch = Scratch::new("files-history-number");
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        history
            .execute(super::HISTORY_LAYOUT_1)
            .expect("the first layout");
        history
            .execute("PRAGMA user_version = 1;")
            .expect("an older version");
        history
            .execute(
                "INSERT INTO sniffs(number, started) VALUES (1, 1000); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, 3405803783, 2000, 3000, 4, 400, 5, 500);",
            )
            .expect("an old join");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(number(&history, "PRAGMA user_version"), Ok(2));
        let mut rows = Vec::new();
        history
            .prepare("SELECT number, sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received FROM joins")
            .expect("a query")
            .rows(&[], |row| {
                rows.push((
                    row.required_integer(0)?,
                    row.required_integer(1)?,
                    row.required_integer(2)?,
                    row.required_integer(3)?,
                    row.required_integer(4)?,
                    row.required_integer(5)?,
                    row.required_integer(6)?,
                    row.required_integer(7)?,
                    row.required_integer(8)?,
                ));
                Ok(())
            })
            .expect("the old join");
        assert_eq!(rows, [(1, 1, 3_405_803_783, 2000, 3000, 4, 400, 5, 500)]);
        history
            .execute(
                "INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, 3405803783, 2000, 4000, 1, 10, 1, 10);",
            )
            .expect("a second join at the same first");
        assert_eq!(number(&history, "SELECT count(*) FROM joins"), Ok(2));
    }

    #[test]
    fn gives_each_saved_rule_a_number_and_keeps_the_old_rows() {
        let scratch = Scratch::new("files-rule-number");
        let notebook = Database::open(&scratch.path().join("Sniffer.sqlite")).expect("a file");
        notebook
            .execute(super::NOTEBOOK_LAYOUT_1)
            .expect("the first layout");
        notebook
            .execute("PRAGMA user_version = 1;")
            .expect("an older version");
        notebook
            .execute(
                "INSERT INTO rules(kind, value, note, is_on, changed) \
                 VALUES ('type', 'Game server', 'Kept', 0, 5); \
                 INSERT INTO rules(kind, value, note, is_on, changed) \
                 VALUES ('network', 'AS46555', NULL, 1, 6);",
            )
            .expect("old rules");
        drop(notebook);
        let notebook = File::Notebook.open(scratch.path()).expect("it upgrades");
        assert_eq!(number(&notebook, "PRAGMA user_version"), Ok(2));
        let mut rows = Vec::new();
        notebook
            .prepare("SELECT id, kind, value, note, is_on FROM rules ORDER BY id")
            .expect("a query")
            .rows(&[], |row| {
                rows.push((
                    row.required_integer(0)?,
                    row.required_text(1)?,
                    row.required_text(2)?,
                    row.text(3)?,
                    row.required_integer(4)?,
                ));
                Ok(())
            })
            .expect("the old rules");
        assert_eq!(
            rows,
            [
                (
                    1,
                    "type".to_owned(),
                    "game-server".to_owned(),
                    Some("Kept".to_owned()),
                    0
                ),
                (2, "network".to_owned(), "AS46555".to_owned(), None, 1),
            ]
        );
        notebook
            .execute(
                "INSERT INTO rules(kind, value, note, is_on, changed) \
                 VALUES ('address', '203.0.113.7', NULL, 1, 7);",
            )
            .expect("a new rule");
        assert_eq!(number(&notebook, "SELECT max(id) FROM rules"), Ok(3));
    }

    #[test]
    fn refuses_a_layout_newer_than_it_knows() {
        let scratch = Scratch::new("files-newer");
        let future = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        future
            .execute("PRAGMA user_version = 9; CREATE TABLE later(number INTEGER);")
            .expect("a newer layout");
        drop(future);
        let before = std::fs::read(scratch.path().join("History.sqlite")).expect("its bytes");
        assert_eq!(
            File::History.open(scratch.path()).err(),
            Some(Unopened::Newer { found: 9, known: 2 })
        );
        assert_eq!(
            std::fs::read(scratch.path().join("History.sqlite")).ok(),
            Some(before)
        );
        assert!(!scratch.path().join("History.sqlite-wal").exists());
    }

    #[test]
    fn says_why_a_folder_cannot_be_made() {
        let scratch = Scratch::new("files-folder");
        let blocker = scratch.path().join("Sniffer");
        std::fs::write(&blocker, "a file where the folder goes").expect("a file");
        assert!(matches!(
            File::Notebook.open(&blocker).err(),
            Some(Unopened::Failed(reason)) if !reason.is_empty()
        ));
        let corrupt = scratch.path().join("corrupt");
        std::fs::create_dir_all(&corrupt).expect("a folder");
        std::fs::write(corrupt.join("Sniffer.sqlite"), "not a database").expect("a broken file");
        assert_eq!(
            File::Notebook.open(&corrupt).err(),
            Some(Unopened::Failed("file is not a database".to_owned()))
        );
    }
}
