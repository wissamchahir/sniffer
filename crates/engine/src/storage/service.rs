use std::mem;
use std::net::IpAddr;
use std::path::Path;
use std::slice;
use std::time::Instant;

use crate::capturing::Feed;
use crate::datagram::Datagram;
use crate::folders::{FolderError, Folders};
use crate::hiding::{Approved, Outcome, RuleId, Step};
use crate::service::{Moment, Publisher, Service};
use crate::session::Stay;
use crate::storage::address_list::AddressList;
use crate::storage::database::Database;
use crate::storage::history::{Health, HistoryRecorder, PeerHistory, PeerSummary};
use crate::storage::notebook::{Change, Changed, Edit, EditError, ListName, Loaded, Undo};
use crate::storage::notebook_file::{Counts, ImportMode, ImportReport, NotebookFile};

use super::{history, notebook};

use super::Stored;
use super::files::{File, Unopened};
use super::reply::{Problem, StorageReply};

#[derive(Debug)]
pub enum Command {
    Edit(Edit, StorageReply<()>),
    EditTogether(Vec<Edit>, StorageReply<()>),
    Undo(StorageReply<()>),
    Import {
        file: NotebookFile,
        mode: ImportMode,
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
    Everyone(StorageReply<Vec<PeerSummary>>),
    History(IpAddr, StorageReply<Option<PeerHistory>>),
    SessionsBefore(IpAddr, StorageReply<u64>),
}

#[derive(Debug)]
pub enum Event {
    Feed(Feed),
    Feeds(Vec<Feed>),
    Datagram { datagram: Datagram, stay: Stay },
}

#[derive(Debug)]
pub(super) struct Storage {
    pub(super) notebook: Result<Database, Problem>,
    pub(super) history: Result<Database, Problem>,
    pub(super) recorder: HistoryRecorder,
    pub(super) warnings: Vec<Problem>,
}

impl Storage {
    pub(super) fn open(folders: Result<Folders, FolderError>) -> Self {
        let (notebook, history, warnings) = match folders {
            Ok(ready_folders) => {
                let moved =
                    File::Notebook.move_from(ready_folders.roaming(), ready_folders.local());
                let (notebook, notebook_warning) = match moved {
                    Ok(()) => open_file(File::Notebook, ready_folders.local()),
                    Err(problem) => (Err(problem.into()), None),
                };
                let (history, history_warning) = open_file(File::History, ready_folders.local());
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
        Ok(notebook::load(opened(&self.notebook)?)?)
    }

    fn everyone(&self, now: Moment) -> Result<Vec<PeerSummary>, Problem> {
        Ok(history::everyone(opened(&self.history)?, now.wall)?)
    }

    fn history(&self, address: IpAddr, now: Moment) -> Result<Option<PeerHistory>, Problem> {
        Ok(history::peer(opened(&self.history)?, address, now.wall)?)
    }

    fn sessions_before(&self, peer: IpAddr) -> Result<u64, Problem> {
        Ok(history::sessions_before(
            opened(&self.history)?,
            peer,
            self.recorder.current_number(),
        )?)
    }

    pub(super) fn hear(&mut self, feed: &Feed, now: Moment) {
        if let Ok(database) = &self.history {
            self.recorder.feed(feed, database, now);
        }
    }

    fn heard(&mut self, datagram: Datagram, stay: Stay, now: Moment) {
        self.recorder.heard(datagram, stay, now);
    }

    pub(super) fn save(&mut self, now: Moment) -> Result<(), Problem> {
        Ok(self.recorder.save(opened(&self.history)?, now)?)
    }
}

#[derive(Debug)]
pub struct StorageService {
    stored: Publisher<Stored>,
    storage: Storage,
    undoable: Vec<Undo>,
}

impl StorageService {
    #[must_use]
    pub fn new(mut stored: Publisher<Stored>, folders: Result<Folders, FolderError>) -> Self {
        let mut storage = Storage::open(folders);
        let loaded = storage.load();
        let history = storage.history_problem();
        let warnings = mem::take(&mut storage.warnings);
        stored.update(|current_stored| {
            current_stored.history_problem = history;
            current_stored.warnings = warnings;
            match loaded {
                Ok(Loaded {
                    notes,
                    lists,
                    rules,
                    settings,
                    skipped,
                }) => {
                    current_stored.notes = notes;
                    current_stored.lists = lists;
                    current_stored.rules = rules;
                    current_stored.settings = settings;
                    current_stored.skipped = skipped;
                }
                Err(problem) => current_stored.notebook_problem = Some(problem),
            }
        });
        Self {
            stored,
            storage,
            undoable: Vec::new(),
        }
    }

    fn write<T>(
        &mut self,
        work: impl FnOnce(&Database) -> Result<Changed<T>, EditError>,
    ) -> Result<T, Problem> {
        let changed = work(opened(&self.storage.notebook)?)?;
        self.stored.update(|stored| {
            for change in changed.changes {
                stored.apply(change);
            }
        });
        Ok(changed.value)
    }

    fn edit(&mut self, edits: &[Edit]) -> Result<(), Problem> {
        let undo = self.write(|database| notebook::edit(database, edits))?;
        if !undo.is_empty() {
            self.undoable.push(undo);
        }
        Ok(())
    }

    fn undo(&mut self) -> Result<(), Problem> {
        match self.undoable.pop() {
            Some(undo) => self.write(|database| notebook::undo(database, &undo)),
            None => Ok(()),
        }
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
        self.write(|database| notebook::hide(database, steps))
    }

    fn hear(&mut self, feed: &Feed, now: Moment) {
        self.storage.hear(feed, now);
        if !matches!(feed, Feed::Datagram(_)) {
            self.report_health();
        }
    }

    fn report_health(&mut self) {
        let problem = self
            .storage
            .history_problem()
            .or_else(|| self.storage.health().error().cloned().map(Problem::from));
        self.stored
            .update(|stored| stored.history_problem = problem);
    }

    fn reported<T>(&mut self, found: Result<T, Problem>) -> Result<T, Problem> {
        self.report_health();
        found
    }

    pub(super) fn save(&mut self, now: Moment) -> Result<(), Problem> {
        let saved = self.storage.save(now);
        self.stored.update(|stored| {
            stored.saved = stored.saved.after(saved.is_ok(), now.wall);
        });
        self.report_health();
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
        self.report_health();
    }
}

impl Service for StorageService {
    type Command = Command;
    type Event = Event;
    type State = Stored;

    const THREAD: &str = "storage";

    fn command(&mut self, command: Command, now: Moment) {
        match command {
            Command::Edit(edit, reply) => reply.send(self.edit(slice::from_ref(&edit))),
            Command::EditTogether(edits, reply) => reply.send(self.edit(&edits)),
            Command::Undo(reply) => reply.send(self.undo()),
            Command::Import { file, mode, reply } => {
                reply.send(self.write(|database| notebook::import(database, &file, mode)));
            }
            Command::AddToList {
                list,
                addresses,
                reply,
            } => reply
                .send(self.write(|database| notebook::add_to_list(database, &list, &addresses))),
            Command::Hide(approved, reply) => reply.send(self.hide(approved)),
            Command::TurnRuleOff(id, reply) => reply.send(self.write(|database| {
                notebook::change_rule(database, id, false)
                    .map(|rule| Changed::one(Change::ChangedRule(rule)))
            })),
            Command::RemoveRule(id, reply) => reply.send(self.write(|database| {
                notebook::remove_rule(database, id)
                    .map(|removed_id| Changed::one(Change::RemovedRule(removed_id)))
            })),
            Command::Everyone(reply) => {
                let found = self
                    .storage
                    .save(now)
                    .and_then(|()| self.storage.everyone(now));
                reply.send(self.reported(found));
            }
            Command::History(address, reply) => {
                let found = self
                    .storage
                    .save(now)
                    .and_then(|()| self.storage.history(address, now));
                reply.send(self.reported(found));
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
            Event::Datagram { datagram, stay } => self.storage.heard(datagram, stay, now),
        }
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        self.storage.due()
    }

    fn wake(&mut self, now: Moment) {
        drop(self.save(now));
    }

    fn end(&mut self, now: Moment) {
        self.finish(now);
    }
}

fn opened(file: &Result<Database, Problem>) -> Result<&Database, Problem> {
    file.as_ref().map_err(Clone::clone)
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
