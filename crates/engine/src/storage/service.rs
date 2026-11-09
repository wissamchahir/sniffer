use std::net::IpAddr;
use std::path::Path;
use std::time::Instant;

use crate::capturing::Feed;
use crate::database::Database;
use crate::datagram::Datagram;
use crate::folders::{FolderError, Folders};
use crate::service::{Moment, Publisher, Service};
use crate::storage::history::{Health, HistoryRecorder, PeerHistory};
use crate::storage::notebook::{Change, Edit, Loaded, Notebook};

use super::{history, notebook};

use super::Stored;
use super::files::{File, Unopened};
use super::reply::{Problem, ProblemFailure, StorageReply};

pub enum Query {
    Everyone,
    Peer(IpAddr),
}

pub enum Command {
    Edit(Edit, StorageReply<()>),
    History(Query, StorageReply<Vec<PeerHistory>>),
}

pub enum Event {
    Feed(Feed),
    Datagram {
        datagram: Datagram,
        is_join_start: bool,
    },
}

pub(super) struct Storage {
    pub(super) notebook: Result<Database, Problem>,
    pub(super) history: Result<Database, Problem>,
    pub(super) recorder: HistoryRecorder,
    pub(super) warnings: Vec<Problem>,
}

impl Storage {
    pub(super) fn open(folders: Result<Folders, FolderError>) -> Self {
        let (notebook, history, warnings) = match folders {
            Ok(folders) => {
                let moved = File::Notebook.move_from(folders.roaming(), folders.local());
                let (notebook, notebook_warning) = match moved {
                    Ok(()) => open_file(File::Notebook, folders.local()),
                    Err(problem) => (Err(problem.into()), None),
                };
                let (history, history_warning) = open_file(File::History, folders.local());
                (
                    notebook,
                    history,
                    notebook_warning
                        .into_iter()
                        .chain(history_warning)
                        .collect(),
                )
            }
            Err(FolderError::Windows(reason)) => (
                Err(Problem::NoFolders(reason.clone())),
                Err(Problem::NoFolders(reason)),
                Vec::new(),
            ),
            Err(FolderError::Unnamed) => {
                let reason = FolderError::Unnamed.to_string();
                (
                    Err(Problem::Failed(ProblemFailure::Refused(reason.clone()))),
                    Err(Problem::Failed(ProblemFailure::Refused(reason))),
                    Vec::new(),
                )
            }
        };
        Self {
            notebook,
            history,
            recorder: HistoryRecorder::default(),
            warnings,
        }
    }

    pub(super) fn health(&self) -> Health {
        self.recorder.health().clone()
    }

    pub(super) fn history_problem(&self) -> Option<Problem> {
        self.history.as_ref().err().cloned()
    }

    pub(super) fn due(&self) -> Option<Instant> {
        self.recorder.due()
    }

    fn load(&self) -> Result<Loaded, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(Notebook::load(database)?)
    }

    fn edit(&self, edit: &Edit) -> Result<Change, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(notebook::apply(database, edit)?)
    }

    fn history(&mut self, query: &Query, now: Moment) -> Result<Vec<PeerHistory>, Problem> {
        let database = self.history.as_ref().map_err(Clone::clone)?;
        self.recorder.save(database, now)?;
        Ok(match query {
            Query::Everyone => history::everyone(database)?,
            Query::Peer(address) => history::peer(database, *address)?.into_iter().collect(),
        })
    }

    pub(super) fn hear(&mut self, feed: &Feed, now: Moment) -> Option<Health> {
        if let Ok(database) = &self.history {
            self.recorder.feed(feed, database, now);
        }
        (!matches!(feed, Feed::Datagram(_))).then(|| self.health())
    }

    fn heard(&mut self, datagram: Datagram, is_join_start: bool, now: Moment) {
        self.recorder.heard(datagram, is_join_start, now);
    }

    pub(super) fn save(&mut self, now: Moment) -> Result<(), Problem> {
        let database = self.history.as_ref().map_err(Clone::clone)?;
        Ok(self.recorder.save(database, now)?)
    }
}

pub(super) fn open_file(file: File, folder: &Path) -> (Result<Database, Problem>, Option<Problem>) {
    match file.open(folder) {
        Ok(database) => (Ok(database), None),
        Err(Unopened::Corrupt) => match file.set_aside(folder) {
            Ok(kept_as) => {
                let warning = Problem::Corrupt {
                    file: file.name().to_owned(),
                    kept_as,
                };
                (file.open(folder).map_err(Problem::from), Some(warning))
            }
            Err(problem) => (Err(problem.into()), None),
        },
        Err(problem) => (Err(problem.into()), None),
    }
}

pub struct StorageService {
    stored: Publisher<Stored>,
    storage: Storage,
}

impl StorageService {
    #[must_use]
    pub fn new(mut stored: Publisher<Stored>, folders: Result<Folders, FolderError>) -> Self {
        let storage = Storage::open(folders);
        let loaded = storage.load();
        let history = storage.history_problem();
        let warnings = storage.warnings.clone();
        stored.update(|stored| {
            stored.history_problem = history;
            stored.warnings = warnings;
            match loaded {
                Ok(loaded) => {
                    stored.notebook = loaded.notebook;
                    stored.skipped = loaded.skipped;
                }
                Err(problem) => {
                    stored.notebook_problem = Some(problem);
                    stored.notebook = Notebook::default();
                }
            }
        });
        Self { stored, storage }
    }

    fn report(&mut self, health: &Health) {
        let problem = self
            .storage
            .history_problem()
            .or_else(|| health.error().cloned().map(Problem::from));
        self.stored
            .update(|stored| stored.history_problem = problem);
    }

    pub(super) fn save(&mut self, now: Moment) -> Result<(), Problem> {
        let saved = self.storage.save(now);
        self.stored.update(|stored| {
            stored.saved = saved.is_ok().then_some(now.wall).or(stored.saved);
        });
        self.report(&self.storage.health());
        saved
    }

    fn finish(&mut self, now: Moment) {
        if self.storage.history_problem().is_some() {
            return;
        }
        let saved = self.storage.save(now);
        self.stored.update(|stored| {
            stored.saved = saved.is_ok().then_some(now.wall).or(stored.saved);
            stored.final_save_problem = saved.err();
        });
        self.report(&self.storage.health());
    }
}

impl Service for StorageService {
    type Command = Command;
    type Event = Event;
    type State = Stored;

    const THREAD: &str = "storage";

    fn command(&mut self, command: Command, now: Moment) {
        match command {
            Command::Edit(edit, reply) => match self.storage.edit(&edit) {
                Ok(change) => {
                    self.stored.update(|stored| stored.notebook.apply(change));
                    reply.send(Ok(()));
                }
                Err(problem) => reply.send(Err(problem)),
            },
            Command::History(query, reply) => {
                let found = self.storage.history(&query, now);
                self.report(&self.storage.health());
                reply.send(found);
            }
        }
    }

    fn event(&mut self, event: Event, now: Moment) {
        match event {
            Event::Feed(feed) => {
                if let Some(health) = self.storage.hear(&feed, now) {
                    self.report(&health);
                }
            }
            Event::Datagram {
                datagram,
                is_join_start,
            } => self.storage.heard(datagram, is_join_start, now),
        }
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        self.storage.due()
    }

    fn wake(&mut self, now: Moment) {
        let _ = self.save(now);
    }

    fn end(&mut self, now: Moment) {
        self.finish(now);
    }
}
