use crate::database::{DatabaseFailure, DatabaseRefusal};
use crate::message::Message;
#[cfg(windows)]
use std::ffi::CStr;
#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::ffi::OsString;
use std::ffi::c_int;
use std::fs;
use std::path::PathBuf;
#[cfg(windows)]
use std::ptr::NonNull;

use super::{Database, DatabaseError, Value};
use crate::test_support::Scratch;

fn words(database: &Database) -> Vec<(i64, Option<String>)> {
    let mut statement = database
        .prepare("SELECT number, word FROM words ORDER BY number")
        .expect("a query");
    let mut found = Vec::new();
    statement
        .rows(&[], |row| {
            found.push((row.integer(0)?.expect("a number"), row.text(1)?));
            Ok(())
        })
        .expect("the rows");
    found
}

fn with_words(scratch: &Scratch) -> Database {
    let database = Database::open(&scratch.path().join("words.sqlite")).expect("it opens");
    database
        .execute("CREATE TABLE words(number INTEGER PRIMARY KEY, word TEXT) STRICT;")
        .expect("a table");
    database
}

#[test]
fn keeps_numbers_text_and_nothing_across_a_reopen() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    let mut insert = database
        .prepare("INSERT INTO words(number, word) VALUES (?, ?)")
        .expect("an insert");
    assert_eq!(
        insert.run(&[
            Value::Integer(-7),
            Value::Text("Gr\u{fc}\u{df}e, \u{4e16}\u{754c}")
        ]),
        Ok(1)
    );
    assert_eq!(insert.run(&[Value::Integer(i64::MAX), Value::Null]), Ok(1));
    drop(insert);
    drop(database);
    let reopened = Database::open(&scratch.path().join("words.sqlite")).expect("it reopens");
    assert_eq!(
        words(&reopened),
        [
            (-7, Some("Gr\u{fc}\u{df}e, \u{4e16}\u{754c}".to_owned())),
            (i64::MAX, None)
        ]
    );
}

#[test]
fn says_what_sqlite_refused_in_its_own_words() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    let duplicate = database
        .execute("INSERT INTO words VALUES (1, 'one'); INSERT INTO words VALUES (1, 'uno');")
        .expect_err("a duplicate number is refused");
    assert!(duplicate.is_constraint());
    assert!(!duplicate.is_busy());
    assert!(
        !database
            .execute("LOOK AT words")
            .expect_err("not SQL")
            .is_constraint()
    );
    assert_eq!(
        duplicate.failure(),
        &DatabaseFailure::Said(Message::new("UNIQUE constraint failed: words.number"))
    );
    assert_eq!(
        database
            .execute("LOOK AT words")
            .err()
            .map(|error| error.failure().clone()),
        Some(DatabaseFailure::Said(Message::new(
            "near \"LOOK\": syntax error"
        )))
    );
    assert_eq!(words(&database), [(1, Some("one".to_owned()))]);
}

fn refusal<T>(result: Result<T, DatabaseError>) -> Option<DatabaseFailure> {
    result.err().map(|error| error.failure().clone())
}

#[test]
fn refuses_what_it_cannot_hand_to_sqlite() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    assert_eq!(
        refusal(database.execute("SELECT 1\0")),
        Some(DatabaseFailure::Refused(DatabaseRefusal::NulInSql))
    );
    assert_eq!(
        refusal(database.prepare("SELECT 1\0").map(|_| ())),
        Some(DatabaseFailure::Refused(DatabaseRefusal::NulInSql))
    );
    assert_eq!(
        refusal(database.prepare(" ").map(|_| ())),
        Some(DatabaseFailure::Refused(DatabaseRefusal::NoStatement))
    );
    assert_eq!(
        refusal(database.prepare("SELECT 1; SELECT 2").map(|_| ())),
        Some(DatabaseFailure::Refused(DatabaseRefusal::ManyStatements))
    );
    drop(
        database
            .prepare("SELECT 1; -- a note")
            .expect("a trailing comment leaves one statement"),
    );
    drop(
        database
            .prepare("SELECT 1;;")
            .expect("an empty statement is not counted"),
    );
    let mut insert = database
        .prepare("INSERT INTO words VALUES (?, ?)")
        .expect("an insert");
    assert_eq!(
        refusal(insert.run(&[Value::Integer(1)])),
        Some(DatabaseFailure::Refused(DatabaseRefusal::ValueCount))
    );
    let mut select = database.prepare("SELECT 'text', 2").expect("a query");
    let mut columns = Vec::new();
    select
        .rows(&[], |row| {
            columns.push(refusal(row.integer(0)));
            columns.push(refusal(row.text(1)));
            columns.push(refusal(row.text(2)));
            Ok(())
        })
        .expect("one row");
    assert_eq!(
        columns,
        [
            Some(DatabaseFailure::Refused(DatabaseRefusal::OtherType)),
            Some(DatabaseFailure::Refused(DatabaseRefusal::OtherType)),
            Some(DatabaseFailure::Refused(DatabaseRefusal::NoSuchColumn)),
        ]
    );
}

#[test]
fn refuses_a_missing_value_in_a_column_that_needs_one() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    let mut select = database.prepare("SELECT NULL").expect("a query");
    let mut answers = Vec::new();
    select
        .rows(&[], |row| {
            answers.push(refusal(row.required_integer(0)));
            answers.push(refusal(row.required_text(0)));
            Ok(())
        })
        .expect("one row");
    assert_eq!(
        answers,
        [
            Some(DatabaseFailure::Refused(DatabaseRefusal::EmptyColumn)),
            Some(DatabaseFailure::Refused(DatabaseRefusal::EmptyColumn)),
        ]
    );
}

#[test]
fn refuses_a_text_pointer_sqlite_did_not_return() {
    assert_eq!(
        refusal(super::text_from(None)),
        Some(DatabaseFailure::Refused(DatabaseRefusal::NoText))
    );
    assert_eq!(super::text_from(Some(b"")), Ok(String::new()));
}

#[test]
fn says_why_sqlite_refused_a_value() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    unsafe { super::sqlite3_limit(database.connection.as_ptr(), 0, 30) };
    let mut insert = database
        .prepare("INSERT INTO words VALUES (?, ?)")
        .expect("an insert");
    assert_eq!(
        refusal(insert.run(&[Value::Integer(1), Value::Text(&"x".repeat(40))])),
        Some(DatabaseFailure::Said(Message::new(
            "string or blob too big"
        )))
    );
}

#[test]
fn refuses_text_that_is_not_utf_8() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    database
        .execute("INSERT INTO words VALUES (1, CAST(x'ff' AS TEXT));")
        .expect("SQLite stores the bytes as they are");
    let mut select = database.prepare("SELECT word FROM words").expect("a query");
    let read = select.rows(&[], |row| row.text(0).map(|_| ()));
    assert_eq!(
        read.err().map(|error| error.failure().clone()),
        Some(DatabaseFailure::Refused(DatabaseRefusal::NotUtf8))
    );
}

#[test]
fn stops_reading_rows_at_the_first_error_the_reader_returns() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    database
        .execute("INSERT INTO words VALUES (1, 'one'), (2, 'two');")
        .expect("two words");
    let mut select = database
        .prepare("SELECT number FROM words")
        .expect("a query");
    let mut seen = 0_i32;
    let read = select.rows(&[], |_| {
        seen += 1_i32;
        Err(DatabaseError::refused(DatabaseRefusal::NoStatement))
    });
    assert_eq!(
        read,
        Err(DatabaseError::refused(DatabaseRefusal::NoStatement))
    );
    assert_eq!(seen, 1_i32);
    assert_eq!(select.run(&[]), Ok(0));
    let mut rename = database
        .prepare("UPDATE words SET word = 'same'")
        .expect("an update");
    assert_eq!(rename.run(&[]), Ok(2));
}

#[test]
fn a_transaction_keeps_all_or_nothing() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    database
        .execute("PRAGMA foreign_keys = ON; CREATE TABLE uses(word INTEGER REFERENCES words(number) DEFERRABLE INITIALLY DEFERRED);")
        .expect("a table with a deferred reference");
    let kept: Result<&str, DatabaseError> = database.transaction(|transacted_database| {
        transacted_database.execute("INSERT INTO words VALUES (1, 'one');")?;
        Ok("kept")
    });
    assert_eq!(kept, Ok("kept"));
    let failed = database.transaction(|transacted_database| {
        transacted_database.execute("INSERT INTO words VALUES (2, 'two');")?;
        Err::<(), _>(DatabaseError::refused(DatabaseRefusal::NoStatement))
    });
    assert_eq!(
        failed,
        Err(DatabaseError::refused(DatabaseRefusal::NoStatement))
    );
    let unfinished = database.transaction(|transacted_database| {
        transacted_database
            .execute("INSERT INTO words VALUES (3, 'three'); INSERT INTO uses VALUES (9);")
    });
    assert!(unfinished.is_err_and(|error| error.is_constraint()));
    assert_eq!(words(&database), [(1, Some("one".to_owned()))]);
    assert_eq!(
        database.transaction(|_| Ok::<(), DatabaseError>(())),
        Ok(())
    );
}

#[test]
fn counts_only_the_rows_a_statement_changed_itself() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    database
        .execute("CREATE TABLE log(word TEXT); CREATE TRIGGER logged AFTER INSERT ON words BEGIN INSERT INTO log VALUES (new.word); INSERT INTO log VALUES (new.word); END;")
        .expect("a trigger");
    let mut insert = database
        .prepare("INSERT INTO words VALUES (?, 'one')")
        .expect("an insert");
    assert_eq!(insert.run(&[Value::Integer(1)]), Ok(1));
    let mut select = database.prepare("SELECT word FROM words").expect("a query");
    assert_eq!(select.run(&[]), Ok(0));
}

#[test]
fn binds_values_by_name_whatever_their_order() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    let mut insert = database
        .prepare("INSERT INTO words(number, word) VALUES (:number, :word)")
        .expect("an insert");
    assert_eq!(
        insert.run_named(&[("word", Value::Text("one")), ("number", Value::Integer(1)),]),
        Ok(1)
    );
    let mut select = database
        .prepare("SELECT word FROM words WHERE number = :number")
        .expect("a query");
    let mut found = None;
    select
        .rows_named(&[("number", Value::Integer(1))], |row| {
            found = row.text(0)?;
            Ok(())
        })
        .expect("one row");
    assert_eq!(found, Some("one".to_owned()));
    let mut rename = database
        .prepare("UPDATE words SET word = :word WHERE number = :number")
        .expect("an update");
    assert_eq!(
        rename.run_named(&[("number", Value::Integer(1)), ("word", Value::Text("uno")),]),
        Ok(1)
    );
    assert_eq!(
        rename.run_named(&[("number", Value::Integer(2)), ("word", Value::Text("dos")),]),
        Ok(0)
    );
    assert_eq!(words(&database), [(1, Some("uno".to_owned()))]);
}

#[test]
fn refuses_named_values_that_do_not_fit_the_sql() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    let mut insert = database
        .prepare("INSERT INTO words(number, word) VALUES (:number, :word)")
        .expect("an insert");
    assert_eq!(
        refusal(insert.run_named(&[("number", Value::Integer(1))])),
        Some(DatabaseFailure::Refused(DatabaseRefusal::ValueCount))
    );
    assert_eq!(
        refusal(insert.run_named(&[("number", Value::Integer(1)), ("other", Value::Text("one")),])),
        Some(DatabaseFailure::Refused(DatabaseRefusal::UnknownValueName))
    );
    assert_eq!(
        refusal(insert.run_named(&[
            ("number", Value::Integer(1)),
            ("number", Value::Text("one")),
        ])),
        Some(DatabaseFailure::Refused(DatabaseRefusal::ValueNamedTwice))
    );
    assert_eq!(
        refusal(insert.run_named(&[
            ("number\0", Value::Integer(1)),
            ("word", Value::Text("one")),
        ])),
        Some(DatabaseFailure::Refused(DatabaseRefusal::NulInSql))
    );
    unsafe { super::sqlite3_limit(database.connection.as_ptr(), 0, 30) };
    assert_eq!(
        refusal(insert.run_named(&[
            ("number", Value::Integer(1)),
            ("word", Value::Text(&"x".repeat(40))),
        ])),
        Some(DatabaseFailure::Said(Message::new(
            "string or blob too big"
        )))
    );
    assert_eq!(words(&database), []);
}

#[test]
fn writes_nothing_after_sqlite_ends_a_transaction_on_its_own() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    database
        .execute("PRAGMA max_page_count = 3;")
        .expect("a small ceiling");
    let outcome = database.transaction(|transacted_database| {
        transacted_database.execute("INSERT INTO words VALUES (1, 'first');")?;
        let mut insert = transacted_database.prepare("INSERT INTO words VALUES (?, ?)")?;
        let full = insert.run(&[Value::Integer(2), Value::Text(&"x".repeat(20_000))]);
        assert_eq!(
            refusal(full),
            Some(DatabaseFailure::Said(Message::new(
                "database or disk is full"
            )))
        );
        insert.run(&[Value::Integer(3), Value::Text("after")])
    });
    assert_eq!(
        refusal(outcome),
        Some(DatabaseFailure::Refused(DatabaseRefusal::EndedTransaction))
    );
    drop(database);
    let reopened = Database::open(&scratch.path().join("words.sqlite")).expect("it reopens");
    assert_eq!(words(&reopened), []);
    assert_eq!(
        reopened.transaction(|transacted_reopened| transacted_reopened
            .execute("INSERT INTO words VALUES (4, 'four');")),
        Ok(())
    );
    assert_eq!(words(&reopened), [(4, Some("four".to_owned()))]);
}

const SQL_LENGTH_LIMIT: c_int = 1;
const SHORTER_THAN_ROLLBACK: c_int = 7;

fn limit_sql_length(database: &Database, bytes: c_int) -> c_int {
    unsafe { super::sqlite3_limit(database.connection.as_ptr(), SQL_LENGTH_LIMIT, bytes) }
}

#[test]
fn refuses_later_writes_after_a_rollback_fails() {
    let scratch = Scratch::new();
    let database = with_words(&scratch);
    let original = limit_sql_length(&database, -1);
    let outcome = database.transaction(|transacted_database| {
        transacted_database.execute("INSERT INTO words VALUES (1, 'one');")?;
        limit_sql_length(transacted_database, SHORTER_THAN_ROLLBACK);
        Err::<(), _>(DatabaseError::refused(DatabaseRefusal::NoStatement))
    });
    assert_eq!(
        outcome,
        Err(DatabaseError::refused(DatabaseRefusal::NoStatement))
    );
    limit_sql_length(&database, original);
    assert_eq!(
        refusal(database.execute("INSERT INTO words VALUES (2, 'two');")),
        Some(DatabaseFailure::Refused(DatabaseRefusal::FailedRollback))
    );
}

#[test]
fn tells_a_file_that_is_not_a_database_from_other_refusals() {
    let scratch = Scratch::new();
    let path = scratch.path().join("broken.sqlite");
    fs::write(&path, "not a database").expect("a broken file");
    let database = Database::open(&path).expect("SQLite opens the file");
    let broken = database
        .execute("SELECT 1")
        .expect_err("it refuses the file");
    assert!(broken.is_corrupt());
    assert!(!broken.is_busy());
    assert!(!broken.is_constraint());
    let good = with_words(&scratch);
    let refused = good.execute("LOOK AT words").expect_err("not SQL");
    assert!(!refused.is_corrupt());
}

#[test]
fn says_why_a_database_does_not_open() {
    let scratch = Scratch::new();
    let missing = Database::open(&scratch.path().join("missing").join("words.sqlite"));
    assert_eq!(
        missing.err().map(|error| error.failure().clone()),
        Some(DatabaseFailure::Said(Message::new(
            "unable to open database file"
        )))
    );
    assert_eq!(
        Database::open(&not_unicode())
            .err()
            .map(|error| error.failure().clone()),
        Some(DatabaseFailure::Refused(DatabaseRefusal::NotUnicodePath))
    );
}

#[cfg(windows)]
#[test]
fn pins_the_thread_safety_and_version_of_windows_sqlite() {
    assert_ne!(unsafe { super::sqlite3_threadsafe() }, 0_i32);
    let version = unsafe { super::sqlite3_libversion() };
    let version_pointer = NonNull::new(version.cast_mut())
        .map(|present_version| unsafe { CStr::from_ptr(present_version.as_ptr()) })
        .map_or_default(CStr::to_string_lossy);
    let mut numbers = version_pointer
        .split('.')
        .filter_map(|part| part.parse::<u64>().ok());
    let major = numbers.next().unwrap_or_default();
    let minor = numbers.next().unwrap_or_default();
    assert!(
        (major, minor) >= (3, 37),
        "winsqlite3 is {version_pointer}, older than the 3.37 its storage layout needs"
    );
}

#[cfg(unix)]
fn not_unicode() -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    PathBuf::from(OsStr::from_bytes(b"\xff.sqlite"))
}

#[cfg(windows)]
fn not_unicode() -> PathBuf {
    use std::os::windows::ffi::OsStringExt as _;
    PathBuf::from(OsString::from_wide(&[0xD800]))
}
