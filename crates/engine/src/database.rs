use std::cell::Cell;
use std::ffi::{CStr, CString, c_char, c_int};
use std::marker::PhantomData;
use std::path::Path;
use std::ptr::{self, NonNull};

use crate::message::Message;

#[repr(C)]
struct Connection([u8; 0]);

#[repr(C)]
struct Prepared([u8; 0]);

const OK: c_int = 0;
const GENERIC_ERROR: c_int = 1;
const BUSY: c_int = 5;
const CORRUPT: c_int = 11;
const CONSTRAINT: c_int = 19;
const NOT_A_DATABASE: c_int = 26;
const PRIMARY_RESULT_CODE_MASK: c_int = 0xff;
const ROW: c_int = 100;
const DONE: c_int = 101;
const INTEGER_TYPE: c_int = 1;
const TEXT_TYPE: c_int = 3;
const NULL_TYPE: c_int = 5;
const UTF8: u8 = 1;
const TRANSIENT: isize = -1;
const READ_ONLY: c_int = 0x1;
const READ_WRITE: c_int = 0x2;
const CREATE: c_int = 0x4;
const OPEN_FLAGS: c_int = READ_WRITE | CREATE;

#[cfg_attr(windows, link(name = "winsqlite3", kind = "raw-dylib"))]
#[cfg_attr(not(windows), link(name = "sqlite3"))]
unsafe extern "system" {
    fn sqlite3_open_v2(
        file: *const c_char,
        connection: *mut *mut Connection,
        flags: c_int,
        file_system: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(connection: *mut Connection) -> c_int;
    #[cfg(test)]
    fn sqlite3_limit(connection: *mut Connection, limit: c_int, ceiling: c_int) -> c_int;
    fn sqlite3_extended_errcode(connection: *mut Connection) -> c_int;
    fn sqlite3_errmsg(connection: *mut Connection) -> *const c_char;
    fn sqlite3_changes64(connection: *mut Connection) -> i64;
    fn sqlite3_total_changes64(connection: *mut Connection) -> i64;
    fn sqlite3_get_autocommit(connection: *mut Connection) -> c_int;
    fn sqlite3_prepare_v2(
        connection: *mut Connection,
        sql: *const c_char,
        bytes: c_int,
        prepared: *mut *mut Prepared,
        rest: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(prepared: *mut Prepared) -> c_int;
    fn sqlite3_reset(prepared: *mut Prepared) -> c_int;
    fn sqlite3_clear_bindings(prepared: *mut Prepared) -> c_int;
    fn sqlite3_bind_parameter_count(prepared: *mut Prepared) -> c_int;
    fn sqlite3_bind_parameter_index(prepared: *mut Prepared, name: *const c_char) -> c_int;
    fn sqlite3_bind_null(prepared: *mut Prepared, position: c_int) -> c_int;
    fn sqlite3_bind_int64(prepared: *mut Prepared, position: c_int, number: i64) -> c_int;
    fn sqlite3_bind_text64(
        prepared: *mut Prepared,
        position: c_int,
        text: *const c_char,
        bytes: u64,
        destructor: isize,
        encoding: u8,
    ) -> c_int;
    fn sqlite3_step(prepared: *mut Prepared) -> c_int;
    fn sqlite3_column_count(prepared: *mut Prepared) -> c_int;
    fn sqlite3_column_type(prepared: *mut Prepared, column: c_int) -> c_int;
    fn sqlite3_column_int64(prepared: *mut Prepared, column: c_int) -> i64;
    fn sqlite3_column_text(prepared: *mut Prepared, column: c_int) -> *const u8;
    fn sqlite3_column_bytes(prepared: *mut Prepared, column: c_int) -> c_int;
    #[cfg(all(test, windows))]
    fn sqlite3_threadsafe() -> c_int;
    #[cfg(all(test, windows))]
    fn sqlite3_libversion() -> *const c_char;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseRefusal {
    NotUnicodePath,
    NoConnection,
    NulInSql,
    NoStatement,
    ManyStatements,
    FailedRollback,
    EndedTransaction,
    ValueCount,
    UnknownValueName,
    ValueNamedTwice,
    EmptyColumn,
    NoSuchColumn,
    OtherType,
    NoText,
    NotUtf8,
    HalfPeak,
    RateAboveCount,
    SizesWithoutPacket,
    SmallestAboveLargest,
    OneSizeEnd,
    NotAPort,
    PortsOffTrail,
    HalfPortTrail,
    TooManyGaps,
    GapCountOutsideRing,
    GapsOutOfOrder,
    HalfGapSpread,
    NotAPacketSize,
    GapNotACount,
    PortAboveRange,
    CountAboveRange,
    UnsavedTime,
    NotAnAddress,
    CountBelowZero,
    RuleWithoutNumber,
    UnknownRuleKind,
    UnreadableRule,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DatabaseFailure {
    Said(Message),
    Refused(DatabaseRefusal),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DatabaseError {
    code: c_int,
    failure: DatabaseFailure,
}

impl DatabaseError {
    pub(crate) fn refused(refusal: DatabaseRefusal) -> Self {
        Self {
            code: GENERIC_ERROR,
            failure: DatabaseFailure::Refused(refusal),
        }
    }

    pub(crate) fn corrupt(found: &str) -> Self {
        Self {
            code: CORRUPT,
            failure: DatabaseFailure::Said(Message::new(found)),
        }
    }

    pub(crate) fn failure(&self) -> &DatabaseFailure {
        &self.failure
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.code & PRIMARY_RESULT_CODE_MASK == BUSY
    }

    pub(crate) fn is_constraint(&self) -> bool {
        self.code & PRIMARY_RESULT_CODE_MASK == CONSTRAINT
    }

    pub(crate) fn is_corrupt(&self) -> bool {
        matches!(
            self.code & PRIMARY_RESULT_CODE_MASK,
            CORRUPT | NOT_A_DATABASE
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Value<'text> {
    Null,
    Integer(i64),
    Text(&'text str),
}

pub(crate) struct Database {
    connection: NonNull<Connection>,
    is_in_transaction: Cell<bool>,
    is_broken: Cell<bool>,
}

unsafe impl Send for Database {}

impl Database {
    pub(crate) fn open(path: &Path) -> Result<Self, DatabaseError> {
        Self::open_with(path, OPEN_FLAGS)
    }

    pub(crate) fn open_read_only(path: &Path) -> Result<Self, DatabaseError> {
        Self::open_with(path, READ_ONLY)
    }

    fn open_with(path: &Path, flags: c_int) -> Result<Self, DatabaseError> {
        let file = path
            .to_str()
            .and_then(|file| CString::new(file).ok())
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NotUnicodePath))?;
        let mut connection = ptr::null_mut();
        let code =
            unsafe { sqlite3_open_v2(file.as_ptr(), &raw mut connection, flags, ptr::null()) };
        let database = NonNull::new(connection)
            .map(|connection| Self {
                connection,
                is_in_transaction: Cell::new(false),
                is_broken: Cell::new(false),
            })
            .ok_or(DatabaseError::refused(DatabaseRefusal::NoConnection))?;
        if code == OK {
            Ok(database)
        } else {
            Err(database.error())
        }
    }

    pub(crate) fn execute(&self, sql: &str) -> Result<(), DatabaseError> {
        let text =
            CString::new(sql).map_err(|_| DatabaseError::refused(DatabaseRefusal::NulInSql))?;
        let mut rest = text.as_ptr();
        while let Some(mut statement) = self.compile(&mut rest)? {
            statement.run(&[])?;
        }
        Ok(())
    }

    pub(crate) fn prepare(&self, sql: &str) -> Result<Statement<'_>, DatabaseError> {
        let text =
            CString::new(sql).map_err(|_| DatabaseError::refused(DatabaseRefusal::NulInSql))?;
        let mut rest = text.as_ptr();
        let statement = self
            .compile(&mut rest)?
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NoStatement))?;
        match self.compile(&mut rest)? {
            None => Ok(statement),
            Some(_) => Err(DatabaseError::refused(DatabaseRefusal::ManyStatements)),
        }
    }

    pub(crate) fn transaction<T, E: From<DatabaseError>>(
        &self,
        work: impl FnOnce(&Self) -> Result<T, E>,
    ) -> Result<T, E> {
        self.execute("BEGIN IMMEDIATE").map_err(E::from)?;
        self.is_in_transaction.set(true);
        let outcome =
            work(self).and_then(|done| self.execute("COMMIT").map(|()| done).map_err(E::from));
        if outcome.is_err() && self.execute("ROLLBACK").is_err() && !self.is_autocommit() {
            self.is_broken.set(true);
        }
        self.is_in_transaction.set(false);
        outcome
    }

    fn compile(&self, rest: &mut *const c_char) -> Result<Option<Statement<'_>>, DatabaseError> {
        let mut prepared = ptr::null_mut();
        let code = unsafe {
            sqlite3_prepare_v2(self.connection.as_ptr(), *rest, -1, &raw mut prepared, rest)
        };
        if code == OK {
            Ok(NonNull::new(prepared).map(|prepared| Statement {
                prepared,
                database: self,
            }))
        } else {
            Err(self.error())
        }
    }

    fn total_changes(&self) -> i64 {
        unsafe { sqlite3_total_changes64(self.connection.as_ptr()) }
    }

    fn changes(&self) -> u64 {
        u64::try_from(unsafe { sqlite3_changes64(self.connection.as_ptr()) }).unwrap_or_default()
    }

    fn is_autocommit(&self) -> bool {
        (unsafe { sqlite3_get_autocommit(self.connection.as_ptr()) }) != 0
    }

    fn has_lost_its_transaction(&self) -> bool {
        self.is_in_transaction.get() && self.is_autocommit()
    }

    fn error(&self) -> DatabaseError {
        let connection = self.connection.as_ptr();
        DatabaseError {
            code: unsafe { sqlite3_extended_errcode(connection) },
            failure: DatabaseFailure::Said(Message::new(
                unsafe { CStr::from_ptr(sqlite3_errmsg(connection)) }.to_string_lossy(),
            )),
        }
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        unsafe { sqlite3_close_v2(self.connection.as_ptr()) };
    }
}

pub(crate) struct Statement<'database> {
    prepared: NonNull<Prepared>,
    database: &'database Database,
}

impl Statement<'_> {
    pub(crate) fn run(&mut self, values: &[Value<'_>]) -> Result<u64, DatabaseError> {
        let before = self.database.total_changes();
        self.rows(values, |_| Ok(()))?;
        Ok(self.changed_since(before))
    }

    pub(crate) fn run_named(&mut self, values: &[(&str, Value<'_>)]) -> Result<u64, DatabaseError> {
        let before = self.database.total_changes();
        self.rows_named(values, |_| Ok(()))?;
        Ok(self.changed_since(before))
    }

    fn changed_since(&self, before: i64) -> u64 {
        if self.database.total_changes() == before {
            0
        } else {
            self.database.changes()
        }
    }

    pub(crate) fn rows(
        &mut self,
        values: &[Value<'_>],
        each: impl FnMut(&Row<'_>) -> Result<(), DatabaseError>,
    ) -> Result<(), DatabaseError> {
        self.read(|statement| statement.bind(values), each)
    }

    pub(crate) fn rows_named(
        &mut self,
        values: &[(&str, Value<'_>)],
        each: impl FnMut(&Row<'_>) -> Result<(), DatabaseError>,
    ) -> Result<(), DatabaseError> {
        self.read(|statement| statement.bind_named(values), each)
    }

    fn read(
        &mut self,
        bind: impl FnOnce(&mut Self) -> Result<(), DatabaseError>,
        mut each: impl FnMut(&Row<'_>) -> Result<(), DatabaseError>,
    ) -> Result<(), DatabaseError> {
        if self.database.is_broken.get() {
            return Err(DatabaseError::refused(DatabaseRefusal::FailedRollback));
        }
        if self.database.has_lost_its_transaction() {
            return Err(DatabaseError::refused(DatabaseRefusal::EndedTransaction));
        }
        let prepared = self.prepared.as_ptr();
        let outcome = bind(&mut *self).and_then(|()| {
            loop {
                match unsafe { sqlite3_step(prepared) } {
                    ROW => each(&Row {
                        prepared: self.prepared,
                        statement: PhantomData,
                    })?,
                    DONE => break Ok(()),
                    _ => break Err(self.database.error()),
                }
            }
        });
        unsafe {
            sqlite3_reset(prepared);
            sqlite3_clear_bindings(prepared);
        }
        outcome
    }

    fn bind(&mut self, values: &[Value<'_>]) -> Result<(), DatabaseError> {
        let prepared = self.prepared.as_ptr();
        let count = unsafe { sqlite3_bind_parameter_count(prepared) };
        if c_int::try_from(values.len()).ok() != Some(count) {
            return Err(DatabaseError::refused(DatabaseRefusal::ValueCount));
        }
        for (position, bound) in (1..).zip(values) {
            if bind_value(prepared, position, *bound) != OK {
                return Err(self.database.error());
            }
        }
        Ok(())
    }

    fn bind_named(&mut self, values: &[(&str, Value<'_>)]) -> Result<(), DatabaseError> {
        let prepared = self.prepared.as_ptr();
        let count = unsafe { sqlite3_bind_parameter_count(prepared) };
        if c_int::try_from(values.len()).ok() != Some(count) {
            return Err(DatabaseError::refused(DatabaseRefusal::ValueCount));
        }
        let mut positions = Vec::with_capacity(values.len());
        for (name, bound) in values {
            let name = CString::new(*name)
                .map_err(|_| DatabaseError::refused(DatabaseRefusal::NulInSql))?;
            let position = unsafe { sqlite3_bind_parameter_index(prepared, name.as_ptr()) };
            if position == 0 {
                return Err(DatabaseError::refused(DatabaseRefusal::UnknownValueName));
            }
            if positions.contains(&position) {
                return Err(DatabaseError::refused(DatabaseRefusal::ValueNamedTwice));
            }
            positions.push(position);
            if bind_value(prepared, position, *bound) != OK {
                return Err(self.database.error());
            }
        }
        Ok(())
    }
}

fn bind_value(prepared: *mut Prepared, position: c_int, bound: Value<'_>) -> c_int {
    match bound {
        Value::Null => unsafe { sqlite3_bind_null(prepared, position) },
        Value::Integer(number) => unsafe { sqlite3_bind_int64(prepared, position, number) },
        Value::Text(text) => unsafe {
            sqlite3_bind_text64(
                prepared,
                position,
                text.as_ptr().cast(),
                text.len() as u64,
                TRANSIENT,
                UTF8,
            )
        },
    }
}

impl Drop for Statement<'_> {
    fn drop(&mut self) {
        unsafe { sqlite3_finalize(self.prepared.as_ptr()) };
    }
}

pub(crate) struct Row<'statement> {
    prepared: NonNull<Prepared>,
    statement: PhantomData<&'statement mut Prepared>,
}

impl Row<'_> {
    pub(crate) fn integer(&self, column: usize) -> Result<Option<i64>, DatabaseError> {
        let (prepared, index) = self.column(column, INTEGER_TYPE)?;
        Ok(index.map(|index| unsafe { sqlite3_column_int64(prepared, index) }))
    }

    pub(crate) fn text(&self, column: usize) -> Result<Option<String>, DatabaseError> {
        let (prepared, index) = self.column(column, TEXT_TYPE)?;
        index
            .map(|index| {
                let pointer = unsafe { sqlite3_column_text(prepared, index) };
                let bytes = usize::try_from(unsafe { sqlite3_column_bytes(prepared, index) })
                    .unwrap_or_default();
                let text = (!pointer.is_null())
                    .then(|| unsafe { std::slice::from_raw_parts(pointer, bytes) });
                text_from(text)
            })
            .transpose()
    }

    pub(crate) fn required_integer(&self, column: usize) -> Result<i64, DatabaseError> {
        self.integer(column)?
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::EmptyColumn))
    }

    pub(crate) fn required_text(&self, column: usize) -> Result<String, DatabaseError> {
        self.text(column)?
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::EmptyColumn))
    }

    fn column(
        &self,
        column: usize,
        wanted: c_int,
    ) -> Result<(*mut Prepared, Option<c_int>), DatabaseError> {
        let prepared = self.prepared.as_ptr();
        let count = unsafe { sqlite3_column_count(prepared) };
        let index = c_int::try_from(column)
            .ok()
            .filter(|&index| index < count)
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NoSuchColumn))?;
        match unsafe { sqlite3_column_type(prepared, index) } {
            NULL_TYPE => Ok((prepared, None)),
            found if found == wanted => Ok((prepared, Some(index))),
            _ => Err(DatabaseError::refused(DatabaseRefusal::OtherType)),
        }
    }
}

fn text_from(text: Option<&[u8]>) -> Result<String, DatabaseError> {
    let text = text.ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NoText))?;
    String::from_utf8(text.to_vec()).map_err(|_| DatabaseError::refused(DatabaseRefusal::NotUtf8))
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::database::{DatabaseFailure, DatabaseRefusal};
    use crate::message::Message;
    #[cfg(windows)]
    use std::ffi::CStr;
    use std::ffi::c_int;
    use std::fs;
    use std::path::PathBuf;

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
            insert.run(&[Value::Integer(-7), Value::Text("Grüße, 世界")]),
            Ok(1)
        );
        assert_eq!(insert.run(&[Value::Integer(i64::MAX), Value::Null]), Ok(1));
        drop(insert);
        drop(database);
        let database = Database::open(&scratch.path().join("words.sqlite")).expect("it reopens");
        assert_eq!(
            words(&database),
            [(-7, Some("Grüße, 世界".to_owned())), (i64::MAX, None)]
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
        let _ = database
            .prepare("SELECT 1; -- a note")
            .expect("a trailing comment leaves one statement");
        let _ = database
            .prepare("SELECT 1;;")
            .expect("an empty statement is not counted");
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
        let mut seen = 0;
        let read = select.rows(&[], |_| {
            seen += 1;
            Err(DatabaseError::refused(DatabaseRefusal::NoStatement))
        });
        assert_eq!(
            read,
            Err(DatabaseError::refused(DatabaseRefusal::NoStatement))
        );
        assert_eq!(seen, 1);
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
        let kept: Result<&str, DatabaseError> = database.transaction(|database| {
            database.execute("INSERT INTO words VALUES (1, 'one');")?;
            Ok("kept")
        });
        assert_eq!(kept, Ok("kept"));
        let failed = database.transaction(|database| {
            database.execute("INSERT INTO words VALUES (2, 'two');")?;
            Err::<(), _>(DatabaseError::refused(DatabaseRefusal::NoStatement))
        });
        assert_eq!(
            failed,
            Err(DatabaseError::refused(DatabaseRefusal::NoStatement))
        );
        let unfinished = database.transaction(|database| {
            database.execute("INSERT INTO words VALUES (3, 'three'); INSERT INTO uses VALUES (9);")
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
            insert.run_named(&[
                (":word", Value::Text("one")),
                (":number", Value::Integer(1)),
            ]),
            Ok(1)
        );
        let mut select = database
            .prepare("SELECT word FROM words WHERE number = :number")
            .expect("a query");
        let mut found = None;
        select
            .rows_named(&[(":number", Value::Integer(1))], |row| {
                found = row.text(0)?;
                Ok(())
            })
            .expect("one row");
        assert_eq!(found, Some("one".to_owned()));
        let mut rename = database
            .prepare("UPDATE words SET word = :word WHERE number = :number")
            .expect("an update");
        assert_eq!(
            rename.run_named(&[
                (":number", Value::Integer(1)),
                (":word", Value::Text("uno")),
            ]),
            Ok(1)
        );
        assert_eq!(
            rename.run_named(&[
                (":number", Value::Integer(2)),
                (":word", Value::Text("dos")),
            ]),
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
            refusal(insert.run_named(&[(":number", Value::Integer(1))])),
            Some(DatabaseFailure::Refused(DatabaseRefusal::ValueCount))
        );
        assert_eq!(
            refusal(insert.run_named(&[
                (":number", Value::Integer(1)),
                (":other", Value::Text("one")),
            ])),
            Some(DatabaseFailure::Refused(DatabaseRefusal::UnknownValueName))
        );
        assert_eq!(
            refusal(insert.run_named(&[
                (":number", Value::Integer(1)),
                (":number", Value::Text("one")),
            ])),
            Some(DatabaseFailure::Refused(DatabaseRefusal::ValueNamedTwice))
        );
        assert_eq!(
            refusal(insert.run_named(&[
                (":number\0", Value::Integer(1)),
                (":word", Value::Text("one")),
            ])),
            Some(DatabaseFailure::Refused(DatabaseRefusal::NulInSql))
        );
        unsafe { super::sqlite3_limit(database.connection.as_ptr(), 0, 30) };
        assert_eq!(
            refusal(insert.run_named(&[
                (":number", Value::Integer(1)),
                (":word", Value::Text(&"x".repeat(40))),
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
        let outcome = database.transaction(|database| {
            database.execute("INSERT INTO words VALUES (1, 'first');")?;
            let mut insert = database.prepare("INSERT INTO words VALUES (?, ?)")?;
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
        let database = Database::open(&scratch.path().join("words.sqlite")).expect("it reopens");
        assert_eq!(words(&database), []);
        assert_eq!(
            database
                .transaction(|database| database.execute("INSERT INTO words VALUES (4, 'four');")),
            Ok(())
        );
        assert_eq!(words(&database), [(4, Some("four".to_owned()))]);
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
        let outcome = database.transaction(|database| {
            database.execute("INSERT INTO words VALUES (1, 'one');")?;
            limit_sql_length(database, SHORTER_THAN_ROLLBACK);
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
        assert_ne!(unsafe { super::sqlite3_threadsafe() }, 0);
        let version = unsafe { super::sqlite3_libversion() };
        let version = std::ptr::NonNull::new(version.cast_mut())
            .map(|version| unsafe { CStr::from_ptr(version.as_ptr()) })
            .map(CStr::to_string_lossy)
            .unwrap_or_default();
        let mut numbers = version
            .split('.')
            .filter_map(|part| part.parse::<u64>().ok());
        let major = numbers.next().unwrap_or_default();
        let minor = numbers.next().unwrap_or_default();
        assert!(
            (major, minor) >= (3, 37),
            "winsqlite3 is {version}, older than the 3.37 its storage layout needs"
        );
    }

    #[cfg(unix)]
    fn not_unicode() -> PathBuf {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(b"\xff.sqlite"))
    }

    #[cfg(windows)]
    fn not_unicode() -> PathBuf {
        use std::os::windows::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_wide(&[0xD800]))
    }
}
