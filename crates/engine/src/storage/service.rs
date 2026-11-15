use std::net::IpAddr;
use std::path::Path;
use std::time::Instant;

use crate::capturing::Feed;
use crate::database::Database;
use crate::datagram::Datagram;
use crate::folders::{FolderError, Folders};
use crate::hiding::RuleBook;
use crate::hiding::{Approved, Outcome, Rule, RuleId, Step};
use crate::service::{Moment, Publisher, Service};
use crate::storage::history::{Health, HistoryRecorder, PeerHistory};
use crate::storage::notebook::{Change, Edit, ListName, Loaded, Notes, PeerLists, Settings};
use crate::storage::notebook_file::{AddressList, Counts, ImportReport, NotebookFile};

use super::{history, notebook};

use super::Stored;
use super::files::{File, Unopened};
use super::reply::{Problem, StorageReply};

pub enum Query {
    Everyone,
    Peer(IpAddr),
}

pub enum Command {
    Edit(Edit, StorageReply<()>),
    Import {
        file: NotebookFile,
        is_replace: bool,
        reply: StorageReply<ImportReport>,
    },
    AddToList {
        list: ListName,
        addresses: AddressList,
        reply: StorageReply<Counts>,
    },
    Hide(Vec<Approved>, StorageReply<Vec<Outcome>>),
    TurnRuleOff(RuleId, StorageReply<()>),
    RemoveRule(RuleId, StorageReply<()>),
    History(Query, StorageReply<Vec<PeerHistory>>),
    SessionsBefore(IpAddr, StorageReply<u64>),
}

pub enum Event {
    Feed(Feed),
    Feeds(Vec<Feed>),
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
            Err(error) => (
                Err(Problem::NoFolders(error.clone())),
                Err(Problem::NoFolders(error)),
                Vec::new(),
            ),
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
        Ok(notebook::load(database)?)
    }

    fn edit(&self, edit: &Edit) -> Result<Change, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(notebook::apply(database, edit)?)
    }

    fn import(&self, file: &NotebookFile, is_replace: bool) -> Result<notebook::Imported, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(notebook::import(database, file, is_replace)?)
    }

    fn add_to_list(
        &self,
        list: &ListName,
        addresses: &AddressList,
    ) -> Result<notebook::Joined, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(notebook::add_to_list(database, list, addresses)?)
    }

    fn hide(&self, steps: Vec<Step>) -> Result<notebook::Hidden, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(notebook::hide(database, steps)?)
    }

    fn change_rule(&self, id: RuleId, is_on: bool) -> Result<Rule, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(notebook::change_rule(database, id, is_on)?)
    }

    fn remove_rule(&self, id: RuleId) -> Result<RuleId, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(notebook::remove_rule(database, id)?)
    }

    fn history(&mut self, query: &Query, now: Moment) -> Result<Vec<PeerHistory>, Problem> {
        let database = self.history.as_ref().map_err(Clone::clone)?;
        self.recorder.save(database, now)?;
        Ok(match query {
            Query::Everyone => history::everyone(database, now.wall)?,
            Query::Peer(address) => history::peer(database, *address, now.wall)?
                .into_iter()
                .collect(),
        })
    }

    fn sessions_before(&self, peer: IpAddr) -> Result<u64, Problem> {
        let database = self.history.as_ref().map_err(Clone::clone)?;
        Ok(history::sessions_before(
            database,
            peer,
            self.recorder.current_number(),
        )?)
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
        Err(Unopened::Database(error)) if error.is_corrupt() => match file.set_aside(folder) {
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
                    stored.notes = loaded.notes;
                    stored.lists = loaded.lists;
                    stored.rules = loaded.rules;
                    stored.settings = loaded.settings;
                    stored.skipped = loaded.skipped;
                }
                Err(problem) => {
                    stored.notebook_problem = Some(problem);
                    stored.notes = Notes::default();
                    stored.lists = PeerLists::default();
                    stored.rules = RuleBook::default();
                    stored.settings = Settings::default();
                }
            }
        });
        Self { stored, storage }
    }

    fn apply(&mut self, change: Change) {
        self.stored.update(|stored| stored.apply(change));
    }

    fn hide(&mut self, approved: Vec<Approved>) -> Result<Vec<Outcome>, Problem> {
        let steps = self.stored.read(|stored| stored.rules.plan(approved));
        if let Some(kept) = steps
            .iter()
            .map(|step| match step {
                Step::Keep(id) => Some(Outcome::AlreadyOn(*id)),
                Step::TurnOn(_) | Step::Add(_) => None,
            })
            .collect::<Option<Vec<Outcome>>>()
        {
            return Ok(kept);
        }
        let hidden = self.storage.hide(steps)?;
        self.stored.update(|stored| {
            for change in hidden.changes {
                stored.apply(change);
            }
        });
        Ok(hidden.outcomes)
    }

    fn switch(&mut self, id: RuleId, is_on: bool, reply: StorageReply<()>) {
        match self.storage.change_rule(id, is_on) {
            Ok(rule) => {
                self.apply(Change::ChangedRule(rule));
                reply.send(Ok(()));
            }
            Err(problem) => reply.send(Err(problem)),
        }
    }

    fn hear(&mut self, feed: &Feed, now: Moment) {
        if let Some(health) = self.storage.hear(feed, now) {
            self.report(&health);
        }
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
            stored.saved = stored.saved.after(saved.is_ok(), now.wall);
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
            stored.saved = stored.saved.after(saved.is_ok(), now.wall);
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
                    self.apply(change);
                    reply.send(Ok(()));
                }
                Err(problem) => reply.send(Err(problem)),
            },
            Command::Import {
                file,
                is_replace,
                reply,
            } => match self.storage.import(&file, is_replace) {
                Ok(imported) => {
                    for change in imported.changes {
                        self.apply(change);
                    }
                    reply.send(Ok(imported.report));
                }
                Err(problem) => reply.send(Err(problem)),
            },
            Command::AddToList {
                list,
                addresses,
                reply,
            } => match self.storage.add_to_list(&list, &addresses) {
                Ok(joined) => {
                    for change in joined.changes {
                        self.apply(change);
                    }
                    reply.send(Ok(joined.counts));
                }
                Err(problem) => reply.send(Err(problem)),
            },
            Command::Hide(approved, reply) => reply.send(self.hide(approved)),
            Command::TurnRuleOff(id, reply) => self.switch(id, false, reply),
            Command::RemoveRule(id, reply) => match self.storage.remove_rule(id) {
                Ok(id) => {
                    self.apply(Change::RemovedRule(id));
                    reply.send(Ok(()));
                }
                Err(problem) => reply.send(Err(problem)),
            },
            Command::History(query, reply) => {
                let found = self.storage.history(&query, now);
                self.report(&self.storage.health());
                reply.send(found);
            }
            Command::SessionsBefore(peer, reply) => reply.send(self.storage.sessions_before(peer)),
        }
    }

    fn event(&mut self, event: Event, now: Moment) {
        match event {
            Event::Feed(feed) => self.hear(&feed, now),
            Event::Feeds(feeds) => {
                for feed in &feeds {
                    self.hear(feed, now);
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
