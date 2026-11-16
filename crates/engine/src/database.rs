use std::cell::Cell;
use std::ffi::{CStr, CString, c_char, c_int};
use std::marker::PhantomData;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::slice;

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
const READ_TO_NUL_TERMINATOR: c_int = -1;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransactionState {
    Idle,
    InTransaction,
    Broken,
}

#[derive(Debug)]
pub(crate) struct Database {
    connection: NonNull<Connection>,
    state: Cell<TransactionState>,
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
            .map(|non_null_connection| Self {
                connection: non_null_connection,
                state: Cell::new(TransactionState::Idle),
            })
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NoConnection))?;
        if code == OK {
            Ok(database)
        } else {
            Err(database.error())
        }
    }

    pub(crate) fn execute(&self, sql: &str) -> Result<(), DatabaseError> {
        let text = CString::new(sql)
            .ok()
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NulInSql))?;
        let mut rest = text.as_ptr();
        while let Some(mut statement) = self.compile(&mut rest)? {
            statement.run(&[])?;
        }
        Ok(())
    }

    pub(crate) fn prepare(&self, sql: &str) -> Result<Statement<'_>, DatabaseError> {
        let text = CString::new(sql)
            .ok()
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NulInSql))?;
        let mut rest = text.as_ptr();
        let statement = self
            .compile(&mut rest)?
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NoStatement))?;
        match self.compile(&mut rest)? {
            None => Ok(statement),
            Some(_) => Err(DatabaseError::refused(DatabaseRefusal::ManyStatements)),
        }
    }

    pub(crate) fn transaction<T, E>(&self, work: impl FnOnce(&Self) -> Result<T, E>) -> Result<T, E>
    where
        E: From<DatabaseError>,
    {
        self.execute("BEGIN IMMEDIATE").map_err(E::from)?;
        self.state.set(TransactionState::InTransaction);
        let outcome =
            work(self).and_then(|done| self.execute("COMMIT").map(|()| done).map_err(E::from));
        let has_failed_rollback =
            outcome.is_err() && self.execute("ROLLBACK").is_err() && !self.is_autocommit();
        self.state.set(if has_failed_rollback {
            TransactionState::Broken
        } else {
            TransactionState::Idle
        });
        outcome
    }

    fn compile(&self, rest: &mut *const c_char) -> Result<Option<Statement<'_>>, DatabaseError> {
        let mut prepared = ptr::null_mut();
        let code = unsafe {
            sqlite3_prepare_v2(
                self.connection.as_ptr(),
                *rest,
                READ_TO_NUL_TERMINATOR,
                &raw mut prepared,
                rest,
            )
        };
        if code == OK {
            Ok(NonNull::new(prepared).map(|non_null_prepared| Statement {
                prepared: non_null_prepared,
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
        self.state.get() == TransactionState::InTransaction && self.is_autocommit()
    }

    fn error(&self) -> DatabaseError {
        let connection = self.connection.as_ptr();
        let code = unsafe { sqlite3_extended_errcode(connection) };
        let message = unsafe { sqlite3_errmsg(connection) };
        DatabaseError {
            code,
            failure: DatabaseFailure::Said(Message::new(
                unsafe { CStr::from_ptr(message) }.to_string_lossy(),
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
        if self.database.state.get() == TransactionState::Broken {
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
        unsafe { sqlite3_reset(prepared) };
        unsafe { sqlite3_clear_bindings(prepared) };
        outcome
    }

    fn bind(&self, values: &[Value<'_>]) -> Result<(), DatabaseError> {
        let prepared = self.prepared.as_ptr();
        let count = unsafe { sqlite3_bind_parameter_count(prepared) };
        if c_int::try_from(values.len()).ok() != Some(count) {
            return Err(DatabaseError::refused(DatabaseRefusal::ValueCount));
        }
        for (position, bound) in (1_i32..).zip(values) {
            if bind_value(prepared, position, *bound) != OK {
                return Err(self.database.error());
            }
        }
        Ok(())
    }

    fn bind_named(&self, values: &[(&str, Value<'_>)]) -> Result<(), DatabaseError> {
        let prepared = self.prepared.as_ptr();
        let count = unsafe { sqlite3_bind_parameter_count(prepared) };
        if c_int::try_from(values.len()).ok() != Some(count) {
            return Err(DatabaseError::refused(DatabaseRefusal::ValueCount));
        }
        let mut positions = Vec::with_capacity(values.len());
        for (name, bound) in values {
            let parameter_name = CString::new(format!(":{name}"))
                .ok()
                .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NulInSql))?;
            let position =
                unsafe { sqlite3_bind_parameter_index(prepared, parameter_name.as_ptr()) };
            if position == 0_i32 {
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
                u64::try_from(text.len()).unwrap_or(u64::MAX),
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
        Ok(index.map(|column_index| unsafe { sqlite3_column_int64(prepared, column_index) }))
    }

    pub(crate) fn text(&self, column: usize) -> Result<Option<String>, DatabaseError> {
        let (prepared, index) = self.column(column, TEXT_TYPE)?;
        index
            .map(|column_index| {
                let pointer = unsafe { sqlite3_column_text(prepared, column_index) };
                let bytes =
                    usize::try_from(unsafe { sqlite3_column_bytes(prepared, column_index) })
                        .unwrap_or_default();
                let text =
                    (!pointer.is_null()).then(|| unsafe { slice::from_raw_parts(pointer, bytes) });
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
    let present_text = text.ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NoText))?;
    String::from_utf8(present_text.to_vec())
        .ok()
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NotUtf8))
}

#[cfg(test)]
pub(crate) mod tests;
