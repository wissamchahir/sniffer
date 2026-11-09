use std::fmt;
use std::sync::mpsc::{self, Receiver};

use crate::database::DatabaseError;
use crate::service::{Handle, Sink};

use super::files::{FileFailure, Unopened};
use super::notebook::EditError;
use super::service::{Command, StorageService};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    NoFolders(String),
    Held,
    Newer { found: i64, known: i64 },
    Edit(EditError),
    Corrupt { file: String, kept_as: String },
    Failed(ProblemFailure),
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProblemFailure {
    Database(String),
    File(FileFailure),
    Foreign(String),
    Refused(String),
}

impl fmt::Display for ProblemFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(reason) | Self::Refused(reason) => formatter.write_str(reason),
            Self::File(error) => write!(formatter, "{error}"),
            Self::Foreign(name) => write!(formatter, "{name} holds another program's data"),
        }
    }
}

impl From<Unopened> for Problem {
    fn from(unopened: Unopened) -> Self {
        match unopened {
            Unopened::Newer { found, known } => Self::Newer { found, known },
            Unopened::Database(error) if error.is_busy() => Self::Held,
            Unopened::Database(error) if error.is_corrupt() => Self::Failed(
                ProblemFailure::Database("a storage file is unreadable".to_owned()),
            ),
            Unopened::Database(error) => Self::Failed(ProblemFailure::Database(error.to_string())),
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
            refusal => Self::Edit(refusal),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoFolders(reason) => write!(
                formatter,
                "Sniffer couldn't find your AppData folders: {reason}"
            ),
            Self::Held => formatter
                .write_str("Another Sniffer is using your storage. Close it and try again."),
            Self::Newer { found, known } => write!(
                formatter,
                "A newer Sniffer saved this storage, in layout {found}; this one knows up to layout {known}, so it leaves the file as it is."
            ),
            Self::Edit(error) => write!(formatter, "{error}"),
            Self::Corrupt { file, kept_as } => write!(
                formatter,
                "Sniffer couldn't read {file}, so it kept it as {kept_as} and started a new one."
            ),
            Self::Failed(reason) => write!(formatter, "Sniffer couldn't use its storage: {reason}"),
            Self::Stopped => formatter.write_str("Sniffer's storage service stopped."),
        }
    }
}

pub struct StorageReply<T: Send + 'static>(crate::service::Reply<Result<T, Problem>>);

impl<T: Send + 'static> StorageReply<T> {
    #[must_use]
    pub fn to(sink: Sink<Result<T, Problem>>) -> Self {
        Self(crate::service::Reply::new(sink, Err(Problem::Stopped)))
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

pub fn ask<T: Send + 'static>(
    storage: &Handle<StorageService>,
    command: impl FnOnce(StorageReply<T>) -> Command,
) -> Result<T, Problem> {
    let (reply, answer) = StorageReply::channel();
    storage.has_sent(command(reply));
    answer.recv().unwrap_or(Err(Problem::Stopped))
}
