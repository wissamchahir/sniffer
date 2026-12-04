use std::sync::mpsc::{self, Receiver};

use crate::folders::FolderError;
use crate::service::{Handle, Reply, Sink};
use crate::storage::database::{DatabaseError, DatabaseFailure};

use super::files::{FileFailure, Unopened};
use super::notebook::EditError;
use super::service::{Command, StorageService};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    NoFolders(FolderError),
    Held,
    Newer { found: i64, known: i64 },
    Edit(EditError),
    Corrupt { file: String, kept_as: String },
    Failed(ProblemFailure),
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProblemFailure {
    Database(DatabaseFailure),
    Unreadable,
    File(FileFailure),
    Foreign(String),
    Refused(DatabaseFailure),
}

impl From<Unopened> for Problem {
    fn from(unopened: Unopened) -> Self {
        match unopened {
            Unopened::Newer { found, known } => Self::Newer { found, known },
            Unopened::Database(error) if error.is_busy() => Self::Held,
            Unopened::Database(error) if error.is_corrupt() => {
                Self::Failed(ProblemFailure::Unreadable)
            }
            Unopened::Database(error) => {
                Self::Failed(ProblemFailure::Database(error.into_failure()))
            }
            Unopened::File(error) => Self::Failed(ProblemFailure::File(error)),
            Unopened::Foreign(name) => Self::Failed(ProblemFailure::Foreign(name)),
        }
    }
}

impl From<DatabaseError> for Problem {
    fn from(error: DatabaseError) -> Self {
        Unopened::from(error).into()
    }
}

impl From<EditError> for Problem {
    fn from(error: EditError) -> Self {
        match error {
            EditError::Failed(reason) => Self::Failed(ProblemFailure::Refused(reason)),
            refusal @ (EditError::EmptyListName
            | EditError::NotOnList
            | EditError::NoSuchList
            | EditError::ListExists
            | EditError::DuplicateRule
            | EditError::NoSuchRule
            | EditError::TooLong { .. }
            | EditError::RuleNotReturned) => Self::Edit(refusal),
        }
    }
}

#[derive(Debug)]
pub struct StorageReply<T: Send + 'static>(Reply<Result<T, Problem>>);

impl<T: Send + 'static> StorageReply<T> {
    #[must_use]
    pub fn to(sink: Sink<Result<T, Problem>>) -> Self {
        Self(Reply::new(sink, Err(Problem::Stopped)))
    }

    #[must_use]
    pub fn channel() -> (Self, Receiver<Result<T, Problem>>) {
        let (sender, receiver) = mpsc::channel();
        (
            Self::to(Sink::new(move |answer| sender.send(answer).is_ok())),
            receiver,
        )
    }

    pub(super) fn send(self, answer: Result<T, Problem>) {
        self.0.send(answer);
    }
}

#[derive(Debug)]
#[must_use]
pub struct Pending<T>(Receiver<Result<T, Problem>>);

impl<T> Pending<T> {
    pub fn wait(self) -> Result<T, Problem> {
        self.0.recv().unwrap_or(Err(Problem::Stopped))
    }
}

pub fn ask<T>(
    storage: &Handle<StorageService>,
    command: impl FnOnce(StorageReply<T>) -> Command,
) -> Result<T, Problem>
where
    T: Send + 'static,
{
    send(storage, command).wait()
}

pub(crate) fn send<T>(
    storage: &Handle<StorageService>,
    command: impl FnOnce(StorageReply<T>) -> Command,
) -> Pending<T>
where
    T: Send + 'static,
{
    let (reply, answer) = StorageReply::channel();
    storage.has_sent(command(reply));
    Pending(answer)
}
