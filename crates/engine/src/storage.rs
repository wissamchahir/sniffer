mod columns;
mod files;
mod history;
mod notebook;

use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::time::{Instant, SystemTime};

use crate::capturing::Feed;
use crate::database::{Database, DatabaseError};
use crate::datagram::Datagram;
use crate::folders::{FolderError, Folders};
use crate::lists::hiding::{Rule, RuleId, RuleStore, Target};
use crate::service::{Commands, Handle, Moment, Publisher, Service, Sink, View};
use files::{File, Unopened};
use history::{Health, HistoryRecorder};

pub use history::{PeerHistory, StoredJoin};
use notebook::{Change, Loaded};
pub use notebook::{
    Edit, EditError, HideRule, Notebook, PeerNotes, RuleKey, RuleKind, Stamped, has_words,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    NoFolders(String),
    Held,
    Newer { found: i64, known: i64 },
    Edit(EditError),
    Corrupt { file: String, kept_as: String },
    Failed(String),
    Stopped,
}

impl From<Unopened> for Problem {
    fn from(unopened: Unopened) -> Self {
        match unopened {
            Unopened::Held => Self::Held,
            Unopened::Newer { found, known } => Self::Newer { found, known },
            Unopened::Corrupt => Self::Failed("a storage file is unreadable".to_owned()),
            Unopened::Failed(reason) => Self::Failed(reason),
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
            EditError::Failed(reason) => Self::Failed(reason),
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub notebook: Notebook,
    pub skipped: usize,
    pub unavailable: Option<Problem>,
    pub history: Option<Problem>,
    pub final_save: Option<Problem>,
    pub saved: Option<SystemTime>,
    pub warnings: Vec<Problem>,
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

    fn send(self, answer: Result<T, Problem>) {
        self.0.send(answer);
    }
}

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

pub struct StoredRules {
    commands: Commands<StorageService>,
    view: View<Stored>,
}

impl StoredRules {
    pub fn open(storage: &Handle<StorageService>) -> Result<Self, Problem> {
        let unavailable = storage.read(|stored| stored.unavailable.clone());
        if let Some(problem) = unavailable {
            return Err(problem);
        }
        Ok(Self {
            commands: storage.commands(),
            view: storage.view(),
        })
    }

    fn save(&self, edit: Edit) -> Result<(), String> {
        let (reply, answer) = StorageReply::channel();
        self.commands.send(Command::Edit(edit, reply));
        answer
            .recv()
            .unwrap_or(Err(Problem::Stopped))
            .map_err(|problem| problem.to_string())
    }

    fn rules(&self) -> Vec<Rule> {
        self.view.read(|stored| stored.notebook.rules().to_vec())
    }

    fn found(&self, id: RuleId) -> Result<Rule, String> {
        self.rules()
            .into_iter()
            .find(|rule| rule.id == id)
            .ok_or_else(|| format!("no rule has the ID {}", id.0))
    }
}

impl RuleStore for StoredRules {
    fn rules(&self) -> Result<Vec<Rule>, String> {
        Ok(self.rules())
    }

    fn add(&mut self, target: Target, note: Option<String>) -> Result<Rule, String> {
        let key = RuleKey::of(&target);
        self.save(Edit::AddRule(HideRule {
            key: key.clone(),
            note,
            is_on: true,
        }))?;
        self.rules()
            .into_iter()
            .find(|rule| rule.target == target)
            .ok_or_else(|| format!("the saved rule for {key} isn't published"))
    }

    fn switch(&mut self, id: RuleId, is_on: bool) -> Result<(), String> {
        let rule = self.found(id)?;
        self.save(Edit::ChangeRule(HideRule {
            key: RuleKey::of(&rule.target),
            note: rule.note,
            is_on,
        }))
    }

    fn remove(&mut self, id: RuleId) -> Result<(), String> {
        let key = RuleKey::of(&self.found(id)?.target);
        self.save(Edit::DeleteRule { key })
    }
}

pub fn ask<T: Send + 'static>(
    storage: &Handle<StorageService>,
    command: impl FnOnce(StorageReply<T>) -> Command,
) -> Result<T, Problem> {
    let (reply, answer) = StorageReply::channel();
    storage.send(command(reply));
    answer.recv().unwrap_or(Err(Problem::Stopped))
}

struct Storage {
    notebook: Result<Database, Problem>,
    history: Result<Database, Problem>,
    recorder: HistoryRecorder,
    warnings: Vec<Problem>,
}

impl Storage {
    fn open(folders: Result<Folders, FolderError>) -> Self {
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
            Err(FolderError(reason)) => (
                Err(Problem::NoFolders(reason.clone())),
                Err(Problem::NoFolders(reason)),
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

    fn health(&self) -> Health {
        self.recorder.health().clone()
    }

    fn load(&self) -> Result<Loaded, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(Notebook::load(database)?)
    }

    fn edit(&self, edit: &Edit, now: Moment) -> Result<Change, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(notebook::apply(database, edit, now.wall)?)
    }

    fn history(&mut self, query: &Query, now: Moment) -> Result<Vec<PeerHistory>, Problem> {
        let database = self.history.as_ref().map_err(Clone::clone)?;
        self.recorder.save(database, now)?;
        Ok(match query {
            Query::Everyone => history::everyone(database)?,
            Query::Peer(address) => history::peer(database, *address)?.into_iter().collect(),
        })
    }

    fn hear(&mut self, feed: &Feed, now: Moment) -> Option<Health> {
        if let Ok(database) = &self.history {
            self.recorder.feed(feed, database, now);
        }
        (!matches!(feed, Feed::Datagram(_))).then(|| self.health())
    }

    fn heard(&mut self, datagram: Datagram, is_join_start: bool, now: Moment) {
        self.recorder.heard(datagram, is_join_start, now);
    }

    fn save(&mut self, now: Moment) -> Result<(), Problem> {
        let database = self.history.as_ref().map_err(Clone::clone)?;
        Ok(self.recorder.save(database, now)?)
    }
}

fn open_file(file: File, folder: &Path) -> (Result<Database, Problem>, Option<Problem>) {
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
        let history = storage.history.as_ref().err().cloned();
        let warnings = storage.warnings.clone();
        stored.update(|stored| {
            stored.history = history;
            stored.warnings = warnings;
            match loaded {
                Ok(loaded) => {
                    stored.notebook = loaded.notebook;
                    stored.skipped = loaded.skipped;
                }
                Err(problem) => {
                    stored.unavailable = Some(problem);
                    stored.notebook = Notebook::default();
                }
            }
        });
        Self { stored, storage }
    }

    fn report(&mut self, health: &Health) {
        let problem = match &self.storage.history {
            Err(problem) => Some(problem.clone()),
            Ok(_) => health.error().cloned().map(Problem::from),
        };
        self.stored.update(|stored| stored.history = problem);
    }

    fn save(&mut self, now: Moment) -> Result<(), Problem> {
        let saved = self.storage.save(now);
        self.stored.update(|stored| {
            stored.saved = saved.is_ok().then_some(now.wall).or(stored.saved);
        });
        self.report(&self.storage.health());
        saved
    }

    fn finish(&mut self, now: Moment) {
        if self.storage.history.is_err() {
            return;
        }
        let saved = self.storage.save(now);
        self.stored.update(|stored| {
            stored.saved = saved.is_ok().then_some(now.wall).or(stored.saved);
            stored.final_save = saved.err();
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
            Command::Edit(edit, reply) => match self.storage.edit(&edit, now) {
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
        self.storage.recorder.due()
    }

    fn wake(&mut self, now: Moment) {
        let _ = self.save(now);
    }

    fn end(&mut self, now: Moment) {
        self.finish(now);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{
        Command, Edit, EditError, Event, File, Problem, Query, StorageReply, StorageService,
        Stored, StoredRules, ask,
    };
    use crate::block::AddressBlock;
    use crate::capturing::{CaptureState, Closing, Command as CaptureCommand, Feed, Subscription};
    use crate::database::tests::Scratch;
    use crate::datagram::Direction;
    use crate::folders::{FolderError, Folders};
    use crate::lists::hiding::{Observed, Proposal, RuleBook, RuleId, Target};
    use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
    use crate::location::AsNumber;
    use crate::service::tests::{settle_within, until};
    use crate::service::{Changes, Sink, start};
    use crate::sniffer::{Parts, Sniffer, StopError};
    use crate::storage::history::tests::{OnePc, datagram_at};
    use crate::test_support::FRIEND;

    fn folders(scratch: &Scratch) -> Folders {
        Folders::under(
            &scratch.path().join("Roaming"),
            &scratch.path().join("Local"),
        )
    }

    fn sniffer(
        folders: Result<Folders, FolderError>,
        pc: crate::test_support::TestCapture,
    ) -> Sniffer {
        Sniffer::assemble(
            Parts {
                network: std::sync::Arc::new(crate::network::UnpluggedNetwork),
                lists: std::sync::Arc::new(crate::lists::tests::Pc::offline("storage")),
                lookups: Box::new(crate::lookups::UnpluggedLookups),
                capture: Box::new(pc),
                folders,
            },
            None,
        )
        .expect("the services start")
    }

    fn settle(sniffer: &Sniffer, within: Duration, is_done: impl Fn(&Stored) -> bool) -> bool {
        settle_within(&sniffer.changes, &sniffer.storage, within, is_done)
    }

    fn approve(target: Target) -> crate::lists::hiding::Approved {
        match RuleBook::propose(
            target,
            Some("Kept".to_owned()),
            &crate::location::Locations::built_in(),
        ) {
            Proposal::Clear(approved) => approved,
            Proposal::Warn(warned) => warned.confirm(),
        }
    }

    fn label(text: &str) -> Edit {
        Edit::Label {
            peer: FRIEND.into(),
            text: Some(text.to_owned()),
        }
    }

    #[test]
    fn hide_rules_saved_in_the_notebook_hide_the_same_peers_after_a_restart() {
        let scratch = Scratch::new("service-rules");
        let first = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&first.storage).expect("a notebook"),
        ))
        .expect("a book");
        let targets = [
            Target::Address(FRIEND.into()),
            Target::Block(AddressBlock::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")),
            Target::Network(AsNumber(13_335)),
            Target::Organization("Example Mobile".to_owned()),
            Target::Type(IpType::GameServer),
        ];
        let ids = targets
            .clone()
            .map(|target| book.add(approve(target)).expect("a saved rule"));
        assert_eq!(
            book.add(approve(Target::Network(AsNumber(13_335)))),
            Err("That hide rule already exists.".to_owned())
        );
        assert_eq!(
            book.switch(RuleId(99), false),
            Err("no rule has the ID 99".to_owned())
        );
        std::thread::sleep(Duration::from_millis(20));
        book.switch(ids[1], false).expect("a switched rule");
        book.remove(ids[0]).expect("a removed rule");
        let kept = |book: &RuleBook| {
            book.rules()
                .iter()
                .map(|rule| (rule.id, rule.target.clone(), rule.note.clone(), rule.is_on))
                .collect::<Vec<_>>()
        };
        let before = kept(&book);
        assert!(first.stop().is_ok());
        let second = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&second.storage).expect("a notebook"),
        ))
        .expect("a book");
        let note = Some("Kept".to_owned());
        assert_eq!(kept(&book), before);
        assert_eq!(
            before,
            [
                (ids[1], targets[1].clone(), note.clone(), false),
                (ids[2], targets[2].clone(), note.clone(), true),
                (ids[3], targets[3].clone(), note.clone(), true),
                (ids[4], targets[4].clone(), note, true),
            ]
        );
        let added = book
            .add(approve(Target::Address(
                Ipv4Addr::new(203, 0, 113, 8).into(),
            )))
            .expect("a saved rule");
        assert_eq!(added, RuleId(6));
        book.remove(added).expect("a removed rule");
        let reused = book
            .add(approve(Target::Address(
                Ipv4Addr::new(203, 0, 113, 9).into(),
            )))
            .expect("a saved rule");
        assert_eq!(reused, RuleId(7));
        let peer = |address: Ipv4Addr, organization: Option<&str>| Observed {
            address: address.into(),
            network: None,
            organization: organization.map(str::to_owned),
            classification: Classification::Known(Typing {
                ip_type: IpType::Mobile,
                matched: Matched::HostName,
                is_stale: false,
            }),
        };
        let sorted = book.sort([
            peer(FRIEND, None),
            peer(Ipv4Addr::new(81, 2, 69, 160), Some("Example Mobile")),
        ]);
        assert_eq!(
            sorted
                .shown
                .iter()
                .map(|peer| peer.address)
                .collect::<Vec<_>>(),
            [IpAddr::from(FRIEND)]
        );
        assert_eq!(
            sorted
                .hidden
                .iter()
                .map(|(peer, rule)| (peer.address, rule.target.clone()))
                .collect::<Vec<_>>(),
            [(Ipv4Addr::new(81, 2, 69, 160).into(), targets[3].clone())]
        );
        assert!(second.stop().is_ok());
    }

    #[test]
    fn a_saved_label_is_published_before_the_reply_and_kept_after_a_restart() {
        let scratch = Scratch::new("service-label");
        let first = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        let (published, heard) = mpsc::channel();
        let view = first.storage.view();
        let reply = StorageReply::to(Sink::new(move |_answer| {
            published
                .send(view.read(|stored| {
                    stored
                        .notebook
                        .peer(FRIEND.into())
                        .and_then(|notes| notes.label.clone())
                }))
                .is_ok()
        }));
        assert!(first.storage.send(Command::Edit(label("Friend"), reply)));
        let at_reply = heard
            .recv_timeout(crate::test_support::PATIENCE)
            .expect("the reply arrives");
        assert_eq!(at_reply.map(|label| label.text), Some("Friend".to_owned()));
        let refused = ask(&first.storage, |reply| {
            Command::Edit(
                Edit::AddToList {
                    list: String::new(),
                    peer: FRIEND.into(),
                },
                reply,
            )
        });
        assert_eq!(refused, Err(Problem::Edit(EditError::EmptyListName)));
        assert!(first.stop().is_ok());
        let second = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        let kept = second.storage.read(|stored| {
            stored
                .notebook
                .peer(FRIEND.into())
                .and_then(|notes| notes.label.clone())
        });
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
    }

    #[test]
    fn an_ipv6_label_and_an_ipv6_block_rule_survive_a_restart_and_hide_the_peer() {
        const FRIEND6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
        let scratch = Scratch::new("service-ipv6");
        let first = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        assert_eq!(
            ask(&first.storage, |reply| Command::Edit(
                Edit::Label {
                    peer: IpAddr::V6(FRIEND6),
                    text: Some("Friend".to_owned()),
                },
                reply
            )),
            Ok(())
        );
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&first.storage).expect("a notebook"),
        ))
        .expect("a book");
        let block = AddressBlock::try_from("2001:4860::/32").expect("an IPv6 block");
        let id = book
            .add(approve(Target::Block(block)))
            .expect("a saved rule");
        assert_eq!(id, RuleId(1));
        assert!(first.stop().is_ok());
        let second = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        let kept = second.storage.read(|stored| {
            stored
                .notebook
                .peer(IpAddr::V6(FRIEND6))
                .and_then(|notes| notes.label.clone())
        });
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
        let book = RuleBook::open(Box::new(
            StoredRules::open(&second.storage).expect("a notebook"),
        ))
        .expect("a book");
        assert_eq!(
            book.rules()
                .iter()
                .map(|rule| (rule.id, rule.target.clone()))
                .collect::<Vec<_>>(),
            [(RuleId(1), Target::Block(block))]
        );
        let sorted = book.sort([Observed {
            address: IpAddr::V6(FRIEND6),
            network: None,
            organization: None,
            classification: Classification::Known(Typing {
                ip_type: IpType::Isp,
                matched: Matched::HostName,
                is_stale: false,
            }),
        }]);
        assert_eq!(sorted.shown.len(), 0);
        assert_eq!(
            sorted
                .hidden
                .iter()
                .map(|(peer, rule)| (peer.address, rule.id))
                .collect::<Vec<_>>(),
            [(IpAddr::V6(FRIEND6), RuleId(1))]
        );
        assert!(second.stop().is_ok());
    }

    #[test]
    fn an_edit_answers_from_its_commit_and_a_bad_row_leaves_the_rest_readable() {
        let scratch = Scratch::new("service-edit-bad-row");
        let folders = folders(&scratch);
        let database = File::Notebook.open(folders.local()).expect("a notebook");
        database
            .execute("INSERT INTO peers(address, label, label_changed) VALUES ('203.0.113.7', 'Friend', 0); INSERT INTO lists(name) VALUES (CAST(x'ff' AS TEXT));")
            .expect("a saved label and a bad list row");
        drop(database);
        let opened = sniffer(Ok(folders.clone()), OnePc::quiet());
        assert_eq!(opened.storage.read(|stored| stored.skipped), 1);
        assert_eq!(
            opened.storage.read(|stored| stored.unavailable.clone()),
            None
        );
        let published = |sniffer: &Sniffer| {
            sniffer.storage.read(|stored| {
                stored
                    .notebook
                    .peer(FRIEND.into())
                    .and_then(|notes| notes.label.clone())
                    .map(|label| label.text)
            })
        };
        assert_eq!(published(&opened), Some("Friend".to_owned()));
        assert_eq!(
            ask(&opened.storage, |reply| Command::Edit(
                label("Best friend"),
                reply
            )),
            Ok(())
        );
        assert_eq!(published(&opened), Some("Best friend".to_owned()));
        assert!(opened.stop().is_ok());
        let again = sniffer(Ok(folders), OnePc::quiet());
        assert_eq!(published(&again), Some("Best friend".to_owned()));
    }

    #[test]
    fn keeps_a_new_notebook_in_the_local_folder() {
        let scratch = Scratch::new("service-notebook-local");
        let folders = folders(&scratch);
        let opened = sniffer(Ok(folders.clone()), OnePc::quiet());
        assert_eq!(
            opened.storage.read(|stored| stored.unavailable.clone()),
            None
        );
        assert!(folders.local().join("Sniffer.sqlite").is_file());
        assert!(!folders.roaming().join("Sniffer.sqlite").exists());
    }

    #[test]
    fn moves_a_notebook_left_in_the_roaming_folder_to_the_local_one() {
        let scratch = Scratch::new("service-notebook-move");
        let folders = folders(&scratch);
        let old = File::Notebook
            .open(folders.roaming())
            .expect("the old notebook");
        super::notebook::apply(&old, &label("Friend"), crate::service::Moment::now().wall)
            .expect("a stored label");
        drop(old);
        let opened = sniffer(Ok(folders.clone()), OnePc::quiet());
        let kept = opened.storage.read(|stored| {
            stored
                .notebook
                .peer(FRIEND.into())
                .and_then(|notes| notes.label.clone())
        });
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
        assert!(folders.local().join("Sniffer.sqlite").is_file());
        assert!(!folders.roaming().join("Sniffer.sqlite").exists());
    }

    #[test]
    fn keeps_the_local_notebook_when_the_roaming_folder_also_holds_one() {
        let scratch = Scratch::new("service-notebook-both");
        let folders = folders(&scratch);
        for (folder, text) in [(&folders.local(), "Local"), (&folders.roaming(), "Roaming")] {
            let database = File::Notebook.open(folder).expect("a notebook");
            super::notebook::apply(&database, &label(text), crate::service::Moment::now().wall)
                .expect("a stored label");
        }
        let opened = sniffer(Ok(folders.clone()), OnePc::quiet());
        let kept = opened.storage.read(|stored| {
            stored
                .notebook
                .peer(FRIEND.into())
                .and_then(|notes| notes.label.clone())
        });
        assert_eq!(kept.map(|label| label.text), Some("Local".to_owned()));
        assert!(folders.roaming().join("Sniffer.sqlite").is_file());
    }

    #[test]
    fn a_held_storage_is_a_problem_and_the_capture_still_runs() {
        let scratch = Scratch::new("service-held");
        let first = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        let second = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        assert_eq!(
            second.storage.read(|stored| stored.unavailable.clone()),
            Some(Problem::Held)
        );
        assert_eq!(
            second.storage.read(|stored| stored.history.clone()),
            Some(Problem::Held)
        );
        assert_eq!(
            ask(&second.storage, |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Err(Problem::Held)
        );
        assert_eq!(
            ask(&second.storage, |reply| Command::History(
                Query::Everyone,
                reply
            )),
            Err(Problem::Held)
        );
        assert!(second.capture.send(CaptureCommand::start()));
        assert!(until(&second.changes, Duration::from_secs(1), || second
            .capture
            .read(|capturing| matches!(
                capturing.state(),
                CaptureState::Capturing { .. }
            ))));
        assert_eq!(
            ask(&first.storage, |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Ok(())
        );
    }

    #[test]
    fn leaves_a_newer_sniffers_file_alone_and_says_so() {
        let scratch = Scratch::new("service-newer");
        let local = folders(&scratch).local().to_owned();
        std::fs::create_dir_all(&local).expect("a folder");
        crate::database::Database::open(&local.join("Sniffer.sqlite"))
            .and_then(|future| future.execute("PRAGMA user_version = 9;"))
            .expect("a newer file");
        let opened = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        assert_eq!(
            opened.storage.read(|stored| stored.unavailable.clone()),
            Some(Problem::Newer { found: 9, known: 4 })
        );
        assert_eq!(opened.storage.read(|stored| stored.history.clone()), None);
    }

    #[test]
    fn sets_a_corrupt_notebook_aside_and_starts_a_fresh_one() {
        let scratch = Scratch::new("service-corrupt");
        let folders = folders(&scratch);
        std::fs::create_dir_all(folders.local()).expect("a folder");
        std::fs::write(folders.local().join("Sniffer.sqlite"), "not a database")
            .expect("a corrupt file");
        let opened = sniffer(Ok(folders.clone()), OnePc::quiet());
        let (unavailable, warnings) = opened
            .storage
            .read(|stored| (stored.unavailable.clone(), stored.warnings.clone()));
        assert_eq!(unavailable, None);
        assert_eq!(
            warnings,
            [Problem::Corrupt {
                file: "Sniffer.sqlite".to_owned(),
                kept_as: "Sniffer.sqlite.corrupt".to_owned()
            }]
        );
        assert_eq!(
            std::fs::read(folders.local().join("Sniffer.sqlite.corrupt")).ok(),
            Some(b"not a database".to_vec())
        );
        assert_eq!(
            ask(&opened.storage, |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Ok(())
        );
        assert!(opened.stop().is_ok());
        let again = sniffer(Ok(folders), OnePc::quiet());
        assert_eq!(again.storage.read(|stored| stored.warnings.clone()), []);
        let kept = again.storage.read(|stored| {
            stored
                .notebook
                .peer(FRIEND.into())
                .and_then(|notes| notes.label.clone())
        });
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_corrupt_file_it_cannot_set_aside() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("service-corrupt-read-only");
        let folder = scratch.path().join("Sniffer");
        std::fs::create_dir_all(&folder).expect("a folder");
        std::fs::write(folder.join("Sniffer.sqlite"), "not a database").expect("a corrupt file");
        let mut permissions = std::fs::metadata(&folder)
            .expect("the folder")
            .permissions();
        permissions.set_mode(0o555);
        std::fs::set_permissions(&folder, permissions.clone()).expect("a read-only folder");
        let (database, warning) = super::open_file(File::Notebook, &folder);
        assert!(matches!(
            database.err(),
            Some(Problem::Failed(reason)) if !reason.is_empty()
        ));
        assert_eq!(warning, None);
        permissions.set_mode(0o755);
        std::fs::set_permissions(&folder, permissions).expect("the folder again");
    }

    #[test]
    fn refuses_the_notebook_when_its_new_folder_cannot_be_made() {
        let scratch = Scratch::new("service-notebook-blocked");
        let folders = folders(&scratch);
        let old = File::Notebook
            .open(folders.roaming())
            .expect("the old notebook");
        drop(old);
        std::fs::create_dir_all(folders.local().parent().expect("a parent"))
            .expect("the local folder");
        std::fs::write(folders.local(), "a file where the folder goes").expect("a file");
        let opened = sniffer(Ok(folders), OnePc::quiet());
        assert!(matches!(
            opened.storage.read(|stored| stored.unavailable.clone()),
            Some(Problem::Failed(reason)) if !reason.is_empty()
        ));
    }

    #[test]
    fn without_folders_storage_says_why() {
        let lost = sniffer(
            Err(FolderError("Element not found.".to_owned())),
            OnePc::quiet(),
        );
        let problem = Problem::NoFolders("Element not found.".to_owned());
        assert_eq!(
            lost.storage.read(|stored| stored.unavailable.clone()),
            Some(problem.clone())
        );
        assert_eq!(
            ask(&lost.storage, |reply| Command::Edit(label("Friend"), reply)),
            Err(problem)
        );
    }

    #[test]
    fn stopping_ends_the_capture_service() {
        let scratch = Scratch::new("service-stop-capture");
        let sniffer = sniffer(Ok(folders(&scratch)), OnePc::delivering(Vec::new()));
        let (feeds, receiver) = mpsc::channel();
        assert!(
            sniffer
                .capture
                .subscribe(Subscription::Feed(Sink::new(move |feed| feeds
                    .send(feed)
                    .is_ok())))
        );
        assert!(sniffer.capture.send(CaptureCommand::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || sniffer
            .capture
            .read(|capturing| matches!(
                capturing.state(),
                CaptureState::Capturing { .. }
            ))));
        let capture = sniffer.capture.view();
        assert!(sniffer.stop().is_ok());
        assert!(capture.read(|capturing| matches!(capturing.state(), CaptureState::Stopped)));
        assert!(
            receiver
                .try_iter()
                .any(|feed| matches!(feed, Feed::Closed(_)))
        );
    }

    #[test]
    fn a_missing_folder_does_not_fail_a_command_that_never_saved() {
        let lost = sniffer(
            Err(FolderError("Element not found.".to_owned())),
            OnePc::quiet(),
        );
        assert!(lost.stop().is_ok());
    }

    #[test]
    fn records_the_capture_feed_saves_it_after_five_seconds_and_again_at_the_end() {
        let scratch = Scratch::new("service-history");
        let watching = sniffer(
            Ok(folders(&scratch)),
            OnePc::delivering(vec![
                datagram_at(FRIEND, Direction::Sent, 100),
                datagram_at(FRIEND, Direction::Received, 60),
            ]),
        );
        assert!(watching.capture.send(CaptureCommand::start()));
        assert!(settle(&watching, Duration::from_secs(7), |stored| stored
            .saved
            .is_some()));
        let found = ask(&watching.storage, |reply| {
            Command::History(Query::Peer(FRIEND.into()), reply)
        })
        .expect("history answers");
        assert_eq!(
            found
                .iter()
                .map(|found| (found.address, found.sniffs))
                .collect::<Vec<_>>(),
            [(IpAddr::from(FRIEND), 1)]
        );
        assert!(watching.capture.send(CaptureCommand::Stop));
        assert!(watching.stop().is_ok());
        let again = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        let everyone = ask(&again.storage, |reply| {
            Command::History(Query::Everyone, reply)
        })
        .expect("history answers");
        assert_eq!(
            everyone
                .iter()
                .map(|found| (found.join_count, found.sniffs))
                .collect::<Vec<_>>(),
            [(1, 1)]
        );
    }

    #[test]
    fn a_reply_never_sent_answers_that_the_service_stopped() {
        let (reply, answer) = StorageReply::<()>::channel();
        drop(reply);
        assert_eq!(answer.recv(), Ok(Err(Problem::Stopped)));
        let (sender, heard) = mpsc::channel();
        let reply = StorageReply::to(Sink::new(move |answer| sender.send(answer).is_ok()));
        reply.send(Ok(7));
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), [Ok(7)]);
    }

    #[test]
    fn says_each_problem_in_words() {
        assert_eq!(
            Problem::from(super::Unopened::Corrupt),
            Problem::Failed("a storage file is unreadable".to_owned())
        );
        let words: Vec<String> = [
            Problem::NoFolders("Element not found.".to_owned()),
            Problem::Held,
            Problem::Newer { found: 2, known: 1 },
            Problem::Edit(EditError::EmptyListName),
            Problem::Edit(EditError::NotOnList),
            Problem::Edit(EditError::DuplicateRule),
            Problem::Edit(EditError::NoSuchRule),
            Problem::Corrupt {
                file: "Sniffer.sqlite".to_owned(),
                kept_as: "Sniffer.sqlite.corrupt".to_owned(),
            },
            Problem::Failed("disk I/O error".to_owned()),
            Problem::Stopped,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            words,
            [
                "Sniffer couldn't find your AppData folders: Element not found.",
                "Another Sniffer is using your storage. Close it and try again.",
                "A newer Sniffer saved this storage, in layout 2; this one knows up to layout 1, so it leaves the file as it is.",
                "A list needs a name.",
                "That peer isn't on that list.",
                "That hide rule already exists.",
                "There is no such hide rule.",
                "Sniffer couldn't read Sniffer.sqlite, so it kept it as Sniffer.sqlite.corrupt and started a new one.",
                "Sniffer couldn't use its storage: disk I/O error",
                "Sniffer's storage service stopped.",
            ]
        );
    }

    #[test]
    fn an_edit_failure_reads_like_a_storage_failure() {
        assert_eq!(
            Problem::from(EditError::Failed("disk I/O error".to_owned())),
            Problem::Failed("disk I/O error".to_owned())
        );
        assert_eq!(
            Problem::Edit(EditError::Failed("disk I/O error".to_owned())).to_string(),
            "Sniffer couldn't use its storage: disk I/O error"
        );
    }

    #[test]
    fn a_packet_after_a_failed_save_leaves_the_problem_standing() {
        let scratch = Scratch::new("service-failed-save");
        let mut storage = super::Storage::open(Ok(folders(&scratch)));
        let clock = crate::storage::history::tests::Clock::new();
        let run = crate::storage::history::tests::real_run();
        let packet = crate::storage::history::tests::datagram(FRIEND, Direction::Sent, 10, 1);
        assert_eq!(
            storage.hear(&Feed::Started(run.clone()), clock.at(0)),
            Some(super::history::Health::Clean)
        );
        assert_eq!(storage.hear(&packet, clock.at(1)), None);
        storage
            .history
            .as_ref()
            .map(|history| history.execute("DROP TABLE joins;"))
            .expect("history is open")
            .expect("a broken file");
        assert!(storage.save(clock.at(6)).is_err());
        assert_eq!(storage.hear(&packet, clock.at(7)), None);
        assert!(matches!(
            storage.health(),
            super::history::Health::Failing { .. }
        ));
        assert!(matches!(
            storage.hear(
                &Feed::Paused(Closing {
                    run: run.number,
                    statistics: None
                }),
                clock.at(8)
            ),
            Some(super::history::Health::Failing { .. })
        ));
    }

    #[test]
    fn a_resumed_capture_keeps_a_failed_history_save_visible() {
        let scratch = Scratch::new("service-resumed-history");
        let folders = folders(&scratch);
        let database = File::History.open(folders.local()).expect("history opens");
        database
            .execute(
                "CREATE TRIGGER refuse BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;",
            )
            .expect("a trigger that refuses");
        drop(database);
        let changes = Changes::default();
        let (sender, receiver) = mpsc::channel::<Sink<Event>>();
        let watching = start(
            Stored::default(),
            &changes.doorbell(),
            move |publisher, mailbox| {
                sender
                    .send(mailbox.sink(|event| event))
                    .expect("the test takes the sink");
                StorageService::new(publisher, Ok(folders))
            },
        )
        .expect("the storage service starts");
        let events = receiver.recv().expect("a sink");
        let run = crate::storage::history::tests::real_run();
        assert!(events.deliver(Event::Feed(Feed::Started(run.clone()))));
        assert!(events.deliver(Event::Datagram {
            datagram: datagram_at(FRIEND, Direction::Sent, 100),
            is_join_start: false,
        }));
        assert!(events.deliver(Event::Feed(Feed::Paused(Closing {
            run: run.number,
            statistics: None,
        }))));
        assert!(until(&changes, Duration::from_secs(1), || matches!(
            watching.read(|stored| stored.history.clone()),
            Some(Problem::Failed(_))
        )));
        assert!(events.deliver(Event::Feed(Feed::Resumed(run))));
        assert!(changes.wait_for_wake(Duration::from_secs(1)));
        assert!(matches!(
            watching.read(|stored| stored.history.clone()),
            Some(Problem::Failed(_))
        ));
        assert!(watching.stop().is_ok());
    }

    #[test]
    fn stop_saves_every_packet_the_capture_already_fed() {
        let scratch = Scratch::new("service-stop");
        let count = u32::try_from(crate::peers::PEER_LIMIT).expect("the limit fits");
        let datagrams = (0..count)
            .map(|index| crate::datagram::Datagram {
                ports: crate::datagram::Ports {
                    local: 3074,
                    remote: 3074,
                },
                remote: Ipv4Addr::from(0x0A00_0000 + index).into(),
                reading: crate::datagram::AddressReading::Ipv4Header,
                local: Ipv4Addr::new(192, 168, 18, 17).into(),
                hardware: None,
                direction: Direction::Sent,
                bytes: 60,
                time: std::time::SystemTime::now(),
            })
            .collect();
        let watching = sniffer(Ok(folders(&scratch)), OnePc::delivering(datagrams));
        let (release, gate) = mpsc::channel::<()>();
        let gate = std::sync::Mutex::new(gate);
        let busy = StorageReply::to(Sink::new(move |_| {
            gate.lock().is_ok_and(|gate| gate.recv().is_ok())
        }));
        assert!(
            watching
                .storage
                .send(Command::History(Query::Everyone, busy))
        );
        assert!(watching.capture.send(CaptureCommand::start()));
        assert!(until(
            &watching.changes,
            Duration::from_secs(60),
            || watching.capture.read(|capturing| capturing.peers().count())
                == crate::peers::PEER_LIMIT
        ));
        let releasing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            release.send(())
        });
        assert!(watching.stop().is_ok());
        assert!(releasing.join().is_ok_and(|released| released.is_ok()));
        let again = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        let everyone = ask(&again.storage, |reply| {
            Command::History(Query::Everyone, reply)
        })
        .expect("history answers");
        assert_eq!(everyone.len(), crate::peers::PEER_LIMIT);
    }

    #[test]
    fn stop_says_when_the_last_save_failed() {
        let scratch = Scratch::new("service-final-save");
        let folders = folders(&scratch);
        let database = File::History.open(folders.local()).expect("history opens");
        database
            .execute(
                "CREATE TRIGGER refuse BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;",
            )
            .expect("a trigger that refuses");
        drop(database);
        let watching = sniffer(
            Ok(folders),
            OnePc::delivering(vec![datagram_at(FRIEND, Direction::Sent, 100)]),
        );
        assert!(watching.capture.send(CaptureCommand::start()));
        assert!(until(&watching.changes, Duration::from_secs(1), || {
            watching
                .capture
                .read(|capturing| capturing.peers().count() == 1)
        }));
        assert!(matches!(
            watching.stop(),
            Err(StopError::Save(Problem::Failed(_)))
        ));
    }

    #[test]
    fn stop_says_when_the_capture_had_panicked() {
        let scratch = Scratch::new("service-panicked");
        let broken = sniffer(Ok(folders(&scratch)), OnePc::panicking());
        assert!(broken.capture.send(CaptureCommand::start()));
        assert!(until(&broken.changes, Duration::from_secs(1), || !broken
            .capture
            .is_running()));
        assert!(broken.stop().is_err());
    }
}
