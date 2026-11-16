use std::io::ErrorKind;
use std::path::Path;

use super::{
    File, FileFailure, Unopened, folder_of, migrate, read_integer, sweep_parts, write_atomically,
    write_through,
};

#[test]
fn review_writes_a_file_named_without_a_folder() {
    let name = format!("sniffer-review-{}.csv", std::process::id());
    let written = write_atomically(Path::new(&name), b"new");
    let read = std::fs::read(&name).ok();
    let _ = std::fs::remove_file(&name);
    assert_eq!(written.map_err(|error| error.to_string()), Ok(()));
    assert_eq!(read, Some(b"new".to_vec()));
}

#[test]
fn review_writes_a_file_named_with_forward_slashes() {
    let scratch = Scratch::new();
    let path = format!(
        "{}/review.csv",
        scratch.path().display().to_string().replace('\\', "/")
    );
    let written = write_atomically(Path::new(&path), b"new");
    let read = std::fs::read(&path).ok();
    assert_eq!(written.map_err(|error| error.to_string()), Ok(()));
    assert_eq!(read, Some(b"new".to_vec()));
}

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
    assert_eq!(read_integer(&history, "PRAGMA user_version"), Ok(7));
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
fn refuses_a_foreign_file_at_an_older_layout_and_keeps_its_bytes() {
    let scratch = Scratch::new();
    let folder = scratch.path().join("Theirs");
    std::fs::create_dir_all(&folder).expect("a folder");
    let foreign = Database::open(&folder.join("Sniffer.sqlite")).expect("a file");
    foreign
        .execute("PRAGMA user_version = 1; CREATE TABLE theirs(number INTEGER);")
        .expect("another program's file");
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

#[test]
fn adopts_an_unmarked_notebook_with_sniffer_tables_and_migrates_it() {
    let scratch = Scratch::new();
    let folder = scratch.path().join("Sniffer");
    std::fs::create_dir_all(&folder).expect("a folder");
    let old = Database::open(&folder.join("Sniffer.sqlite")).expect("a file");
    old.execute(crate::storage::notebook::LAYOUTS[0])
        .expect("layout one");
    old.execute("PRAGMA user_version = 1;")
        .expect("an old layout");
    drop(old);
    let database = File::Notebook
        .open(&folder)
        .expect("the old notebook opens");
    assert_eq!(
        read_integer(&database, "PRAGMA application_id"),
        Ok(File::Notebook.application())
    );
    assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(5));
}

#[test]
fn leaves_a_notebook_unmarked_when_its_migration_fails() {
    let scratch = Scratch::new();
    let folder = scratch.path().join("Sniffer");
    std::fs::create_dir_all(&folder).expect("a folder");
    let old = Database::open(&folder.join("Sniffer.sqlite")).expect("a file");
    old.execute(crate::storage::notebook::LAYOUTS[0])
        .expect("layout one");
    old.execute("PRAGMA user_version = 1; CREATE INDEX rules_with_id ON peers(address);")
        .expect("an obstacle to the next layout");
    drop(old);
    assert!(matches!(
        File::Notebook.open(&folder).err(),
        Some(Unopened::Database(_))
    ));
    let database = Database::open(&folder.join("Sniffer.sqlite")).expect("it reopens");
    assert_eq!(read_integer(&database, "PRAGMA application_id"), Ok(0));
    assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(1));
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
        Some(Problem::Failed(ProblemFailure::Unreadable))
    );
}

#[test]
fn moves_an_older_notebook_with_its_write_ahead_log_and_shared_memory() {
    let scratch = Scratch::new();
    let live = scratch.path().join("Live");
    let old = scratch.path().join("Roaming");
    let new = scratch.path().join("Local");
    let notebook = File::Notebook.open(&live).expect("the old notebook");
    notebook
        .execute("INSERT INTO peers(address, label) VALUES ('203.0.113.7', 'Friend');")
        .expect("a stored label");
    std::fs::create_dir_all(&old).expect("the old folder");
    for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal"] {
        std::fs::copy(live.join(name), old.join(name)).expect("a killed run's files");
    }
    std::fs::write(old.join("Sniffer.sqlite-shm"), "shared memory").expect("a shared memory file");
    drop(notebook);
    File::Notebook
        .move_from(&old, &new)
        .expect("the notebook moves");
    for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal", "Sniffer.sqlite-shm"] {
        assert!(!old.join(name).exists(), "{name} stays roaming");
        assert!(new.join(name).is_file(), "{name} arrives");
    }
    let moved = File::Notebook.open(&new).expect("the moved notebook opens");
    assert_eq!(
        text(
            &moved,
            "SELECT label FROM peers WHERE address = '203.0.113.7'"
        ),
        Some("Friend".to_owned())
    );
}

#[test]
fn keeps_the_local_log_after_the_main_file_arrived() {
    let scratch = Scratch::new();
    let old = scratch.path().join("Roaming");
    let new = scratch.path().join("Local");
    std::fs::create_dir_all(&old).expect("the old folder");
    std::fs::create_dir_all(&new).expect("the new folder");
    std::fs::write(old.join("Sniffer.sqlite-wal"), "the roaming log").expect("the real log");
    std::fs::write(new.join("Sniffer.sqlite"), "notebook").expect("the arrived notebook");
    std::fs::write(new.join("Sniffer.sqlite-wal"), "a local log").expect("a local log");
    File::Notebook.move_from(&old, &new).expect("the log stays");
    assert_eq!(
        std::fs::read(new.join("Sniffer.sqlite-wal")).ok(),
        Some(b"a local log".to_vec())
    );
    assert!(old.join("Sniffer.sqlite-wal").is_file());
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
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o755)).expect("writes again");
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
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).expect("writes again");
    assert!(matches!(
        moved,
        Err(Unopened::File(reason)) if !reason.reason().text().is_empty()
    ));
}

#[cfg(unix)]
#[test]
fn keeps_a_stopped_copy_from_looking_like_an_arrived_notebook() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = Scratch::new();
    let old = scratch.path().join("Roaming");
    let new = scratch.path().join("Local");
    std::fs::create_dir_all(&old).expect("the old folder");
    std::fs::create_dir_all(&new).expect("the new folder");
    std::fs::write(old.join("Sniffer.sqlite"), "notebook").expect("an old notebook");
    std::fs::create_dir(new.join("Sniffer.sqlite.part")).expect("a stopped copy");
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o555))
        .expect("a folder without writes");
    let stopped = File::Notebook.move_from(&old, &new);
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o755)).expect("writes again");
    stopped.expect_err("a stopped copy refuses the move");
    assert!(!new.join("Sniffer.sqlite").exists());
    assert!(old.join("Sniffer.sqlite").is_file());
    std::fs::remove_dir(new.join("Sniffer.sqlite.part")).expect("the part again");
    File::Notebook
        .move_from(&old, &new)
        .expect("the next start moves it");
    assert_eq!(
        std::fs::read(new.join("Sniffer.sqlite")).ok(),
        Some(b"notebook".to_vec())
    );
    assert!(!old.join("Sniffer.sqlite").exists());
}

#[test]
fn migrates_all_pending_layouts_or_none_when_one_fails() {
    let scratch = Scratch::new();
    let first = "CREATE TABLE words(number INTEGER PRIMARY KEY, word TEXT) STRICT;";
    let second = "INSERT INTO words(number, word) VALUES (1, 'one'); \
         ALTER TABLE words ADD COLUMN kept INTEGER NOT NULL DEFAULT 0;";
    let failing = "CREATE TABLE later(number INTEGER); \
         INSERT INTO later VALUES (1); \
         LOOK AT nothing;";
    let database = Database::open(&scratch.path().join("words.sqlite")).expect("a file");
    migrate(&database, &[first, second], 0, None).expect("it migrates");
    assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(2));
    assert_eq!(read_integer(&database, "SELECT count(*) FROM words"), Ok(1));
    migrate(&database, &[first, second], 2, None).expect("nothing to do");
    assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(2));

    let uncommitted = Database::open(&scratch.path().join("uncommitted.sqlite")).expect("a file");
    migrate(&uncommitted, &[first, failing], 0, None)
        .expect_err("the failing layout stops the migration");
    assert_eq!(read_integer(&uncommitted, "PRAGMA user_version"), Ok(0));
    uncommitted
        .prepare("SELECT count(*) FROM words")
        .map(|_| ())
        .expect_err("the failed layout leaves no table");

    let broken = Database::open(&scratch.path().join("broken.sqlite")).expect("a file");
    migrate(&broken, &[first], 0, None).expect("the first layout");
    broken
        .execute("INSERT INTO words(number, word) VALUES (7, 'seven');")
        .expect("an old row");
    migrate(&broken, &[first, failing], 1, None)
        .expect_err("the failing layout stops the migration");
    assert_eq!(read_integer(&broken, "PRAGMA user_version"), Ok(1));
    assert_eq!(read_integer(&broken, "SELECT count(*) FROM words"), Ok(1));
    broken
        .prepare("SELECT count(*) FROM later")
        .map(|_| ())
        .expect_err("the failed layout leaves no table");
    migrate(&broken, &[first, second], 1, None).expect("it migrates once the layout works");
    assert_eq!(read_integer(&broken, "PRAGMA user_version"), Ok(2));
    assert_eq!(read_integer(&broken, "SELECT count(*) FROM words"), Ok(2));
}

#[test]
fn adds_the_gap_columns_an_earlier_layout_six_left_out() {
    let scratch = Scratch::new();
    let earlier_six = "
        ALTER TABLE joins ADD COLUMN smallest_bytes_sent INTEGER;
        ALTER TABLE joins ADD COLUMN largest_bytes_sent INTEGER;
        ALTER TABLE joins ADD COLUMN smallest_bytes_received INTEGER;
        ALTER TABLE joins ADD COLUMN largest_bytes_received INTEGER;
    ";
    let history = crate::storage::history::LAYOUTS;
    let at_six = [&history[..5], &[earlier_six]].concat();
    let at_seven = [&at_six[..], &history[6..]].concat();
    for (name, layouts) in [("six", at_six), ("seven", at_seven)] {
        let folder = scratch.path().join(name);
        std::fs::create_dir_all(&folder).expect("a folder");
        let earlier = Database::open(&folder.join("History.sqlite")).expect("a file");
        migrate(&earlier, &layouts, 0, Some(File::History.application()))
            .expect("the earlier build's layouts");
        drop(earlier);
        let opened = File::History.open(&folder).expect("it opens");
        assert_eq!(read_integer(&opened, "PRAGMA user_version"), Ok(7));
        let gaps = opened.prepare("SELECT gap_count, gap_largest, remote_first FROM joins");
        assert_eq!(
            gaps.err(),
            None,
            "a history left at layout {name} has no gap columns"
        );
        drop(opened);
        let reopened = File::History.open(&folder).expect("it opens again");
        assert_eq!(reopened.prepare("SELECT gap_count FROM joins").err(), None);
    }
}

#[test]
fn refuses_a_layout_one_newer_than_it_knows_in_each_database_and_leaves_its_bytes() {
    for file in [File::Notebook, File::History] {
        let scratch = Scratch::new();
        let known = i64::try_from(file.layouts().len()).expect("a count");
        let path = scratch.path().join(file.name());
        let future = Database::open(&path).expect("a file");
        future
            .execute(&format!(
                "PRAGMA user_version = {}; CREATE TABLE later(number INTEGER);",
                known + 1
            ))
            .expect("a newer layout");
        drop(future);
        let before = std::fs::read(&path).expect("its bytes");
        assert_eq!(
            file.open(scratch.path()).err(),
            Some(Unopened::Newer {
                found: known + 1,
                known
            }),
            "{}",
            file.name()
        );
        assert_eq!(std::fs::read(&path).ok(), Some(before), "{}", file.name());
        assert!(!scratch.path().join(format!("{}-wal", file.name())).exists());
    }
}

#[test]
fn says_why_a_folder_cannot_be_made() {
    let scratch = Scratch::new();
    let blocker = scratch.path().join("Sniffer");
    std::fs::write(&blocker, "a file where the folder goes").expect("a file");
    assert!(matches!(
        File::Notebook.open(&blocker).err(),
        Some(Unopened::File(reason)) if !reason.reason().text().is_empty()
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
    std::fs::write(folder.join("Sniffer.sqlite"), "not a database either").expect("a broken file");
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
fn does_not_apply_the_old_log_and_keeps_it_beside_the_corrupt_file_when_its_move_stopped() {
    use crate::storage::service::open_file;

    let scratch = Scratch::new();
    let live = scratch.path().join("Live");
    let folder = scratch.path().join("Sniffer");
    let old = File::Notebook.open(&live).expect("the old notebook");
    old.execute("INSERT INTO peers(address, label) VALUES ('203.0.113.7', 'Friend');")
        .expect("a stored label");
    std::fs::create_dir_all(&folder).expect("a folder");
    for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal"] {
        std::fs::copy(live.join(name), folder.join(name)).expect("a killed run's files");
    }
    drop(old);
    std::fs::write(folder.join("Sniffer.sqlite"), "not a database").expect("a corrupt file");
    std::fs::create_dir(folder.join("Sniffer.sqlite.corrupt-wal")).expect("a blocked log move");
    File::Notebook
        .set_aside(&folder)
        .expect_err("the blocked log move stops the set-aside");
    std::fs::remove_dir(folder.join("Sniffer.sqlite.corrupt-wal")).expect("the log again");
    let (database, _) = open_file(File::Notebook, &folder);
    let database = database.expect("a fresh notebook");
    assert_eq!(
        text(
            &database,
            "SELECT label FROM peers WHERE address = '203.0.113.7'"
        ),
        None
    );
    assert_eq!(
        std::fs::read(folder.join("Sniffer.sqlite.corrupt")).ok(),
        Some(b"not a database".to_vec())
    );
    assert!(folder.join("Sniffer.sqlite.corrupt-wal").is_file());
}

#[cfg(windows)]
#[test]
fn refuses_to_move_a_notebook_an_older_sniffer_still_holds() {
    let scratch = Scratch::new();
    let old = scratch.path().join("Roaming");
    let new = scratch.path().join("Local");
    let held = File::Notebook
        .open(&old)
        .expect("the older Sniffer's notebook");
    held.execute("INSERT INTO peers(address, label) VALUES ('203.0.113.7', 'Friend');")
        .expect("a stored label");
    let moved = File::Notebook.move_from(&old, &new);
    let copied = new.join("Sniffer.sqlite").exists();
    let stayed = old.join("Sniffer.sqlite").exists();
    drop(held);
    assert_eq!(
        (matches!(moved, Err(Unopened::Database(_))), copied, stayed),
        (true, false, true)
    );
}

#[test]
fn keeps_a_leftover_log_beside_the_corrupt_file_it_belongs_to() {
    use crate::storage::service::open_file;

    let scratch = Scratch::new();
    let folder = scratch.path().join("Sniffer");
    std::fs::create_dir_all(&folder).expect("a folder");
    std::fs::write(
        folder.join("Sniffer.sqlite.corrupt"),
        "an older corrupt file",
    )
    .expect("an older corrupt file");
    std::fs::write(folder.join("Sniffer.sqlite"), "not a database").expect("a corrupt file");
    std::fs::write(folder.join("Sniffer.sqlite-wal"), "its log").expect("its log");
    std::fs::create_dir(folder.join("Sniffer.sqlite.corrupt2-wal")).expect("a blocked log");
    File::Notebook
        .set_aside(&folder)
        .expect_err("the blocked log move stops the set-aside");
    std::fs::remove_dir(folder.join("Sniffer.sqlite.corrupt2-wal")).expect("the log again");
    let (database, _) = open_file(File::Notebook, &folder);
    database.expect("the notebook opens after its corrupt log is set aside");
    assert_eq!(
        std::fs::read(folder.join("Sniffer.sqlite.corrupt2")).ok(),
        Some(b"not a database".to_vec())
    );
    assert_eq!(
        std::fs::read(folder.join("Sniffer.sqlite.corrupt2-wal")).ok(),
        Some(b"its log".to_vec())
    );
    assert!(!folder.join("Sniffer.sqlite.corrupt-wal").exists());
}

#[test]
fn keeps_a_log_set_aside_alone_when_a_later_corrupt_file_arrives() {
    let scratch = Scratch::new();
    let folder = scratch.path().join("Sniffer");
    std::fs::create_dir_all(&folder).expect("a folder");
    std::fs::write(folder.join("Sniffer.sqlite.corrupt-wal"), "a kept log").expect("a kept log");
    std::fs::write(folder.join("Sniffer.sqlite"), "not a database").expect("a corrupt file");
    std::fs::write(folder.join("Sniffer.sqlite-wal"), "its log").expect("its log");
    assert_eq!(
        File::Notebook.set_aside(&folder),
        Ok("Sniffer.sqlite.corrupt2".to_owned())
    );
    assert_eq!(
        std::fs::read(folder.join("Sniffer.sqlite.corrupt-wal")).ok(),
        Some(b"a kept log".to_vec())
    );
    assert_eq!(
        std::fs::read(folder.join("Sniffer.sqlite.corrupt2-wal")).ok(),
        Some(b"its log".to_vec())
    );
}

#[test]
fn keeps_a_leftover_log_beside_an_earlier_corrupt_log() {
    let scratch = Scratch::new();
    let folder = scratch.path().join("Sniffer");
    std::fs::create_dir_all(&folder).expect("a folder");
    std::fs::write(
        folder.join("Sniffer.sqlite.corrupt"),
        "an older corrupt file",
    )
    .expect("an older corrupt file");
    std::fs::write(folder.join("Sniffer.sqlite.corrupt-wal"), "an older log")
        .expect("an older log");
    std::fs::write(folder.join("Sniffer.sqlite-wal"), "a leftover log").expect("a leftover log");
    let database = File::Notebook.open(&folder).expect("a fresh notebook");
    assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(5));
    assert_eq!(
        std::fs::read(folder.join("Sniffer.sqlite.corrupt-wal")).ok(),
        Some(b"an older log".to_vec())
    );
    assert_eq!(
        std::fs::read(folder.join("Sniffer.sqlite.corrupt2-wal")).ok(),
        Some(b"a leftover log".to_vec())
    );
}

#[test]
fn keeps_the_kind_of_a_file_error() {
    let failure = FileFailure::from(std::io::Error::from(ErrorKind::PermissionDenied));
    assert_eq!(failure.kind(), ErrorKind::PermissionDenied);
    assert_eq!(failure.reason().text(), "permission denied");
}

fn part_names(folder: &Path) -> Vec<String> {
    std::fs::read_dir(folder)
        .expect("the folder reads")
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().to_string_lossy().into_owned();
            name.contains(".part.").then_some(name)
        })
        .collect()
}

#[test]
fn writes_a_whole_file_over_the_old_one() {
    let scratch = Scratch::new();
    let path = scratch.path().join("table.csv");
    std::fs::write(&path, "old").expect("an old file");
    write_atomically(&path, b"new").expect("the new file");
    assert_eq!(std::fs::read(&path).ok(), Some(b"new".to_vec()));
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn writes_a_file_that_did_not_exist() {
    let scratch = Scratch::new();
    let path = scratch.path().join("table.json");
    write_atomically(&path, b"[]").expect("the new file");
    assert_eq!(std::fs::read(&path).ok(), Some(b"[]".to_vec()));
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn replaces_the_same_file_each_time() {
    let scratch = Scratch::new();
    let path = scratch.path().join("table.csv");
    write_atomically(&path, b"one").expect("the first write");
    write_atomically(&path, b"two").expect("the second write");
    assert_eq!(std::fs::read(&path).ok(), Some(b"two".to_vec()));
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn keeps_a_part_its_writer_holds_open_from_a_sweep() {
    let scratch = Scratch::new();
    let path = scratch.path().join("table.csv");
    let mut in_flight = Vec::new();
    let written = write_through(&path, |file| {
        sweep_parts(&path);
        in_flight = part_names(scratch.path());
        std::io::Write::write_all(file, b"whole")
    });
    assert_eq!(in_flight.len(), 1, "the sweep deleted the part in flight");
    assert_eq!(written.map_err(|error| error.kind()), Ok(()));
    assert_eq!(std::fs::read(&path).ok(), Some(b"whole".to_vec()));
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}

#[test]
fn names_the_folder_of_a_bare_name_as_the_current_one() {
    assert_eq!(folder_of(Path::new("table.csv")), Path::new("."));
    assert_eq!(
        folder_of(Path::new("folder/table.csv")),
        Path::new("folder")
    );
}

#[test]
fn refuses_a_path_with_no_file_name() {
    assert_eq!(
        write_atomically(Path::new(".."), b"new").map_err(|error| error.kind()),
        Err(ErrorKind::InvalidInput)
    );
}

#[test]
fn keeps_the_old_file_when_the_replace_fails() {
    let scratch = Scratch::new();
    let path = scratch.path().join("table.csv");
    std::fs::create_dir(&path).expect("a folder where the file goes");
    #[cfg(windows)]
    let expected = ErrorKind::PermissionDenied;
    #[cfg(not(windows))]
    let expected = ErrorKind::IsADirectory;
    assert_eq!(
        write_atomically(&path, b"new").map_err(|error| error.kind()),
        Err(expected)
    );
    assert!(path.is_dir());
    assert_eq!(part_names(scratch.path()), Vec::<String>::new());
}
