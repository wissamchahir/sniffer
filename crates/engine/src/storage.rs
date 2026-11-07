mod files;
mod history;
mod notebook;

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::mpsc::{self, Receiver};
use std::time::{Instant, SystemTime};

use crate::capturing::Feed;
use crate::database::{Database, DatabaseError};
use crate::folders::{FolderError, Folders};
use crate::service::{Handle, Moment, Publisher, Service, Sink};
use files::{File, Unopened};
use history::Recorder;

pub use history::{Join, PeerHistory};
pub use notebook::{Edit, HideRule, Notebook, PeerNotes, Refusal, RuleKind, Stamped};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    NoFolders(String),
    Held,
    Newer { found: i64, known: i64 },
    Refused(Refusal),
    Failed(String),
    Stopped,
}

impl From<Unopened> for Problem {
    fn from(unopened: Unopened) -> Self {
        match unopened {
            Unopened::Held => Self::Held,
            Unopened::Newer { found, known } => Self::Newer { found, known },
            Unopened::Failed(reason) => Self::Failed(reason),
        }
    }
}

impl From<DatabaseError> for Problem {
    fn from(error: DatabaseError) -> Self {
        Unopened::from(error).into()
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
            Self::Refused(Refusal::EmptyListName) => formatter.write_str("A list needs a name."),
            Self::Refused(Refusal::NotOnList) => {
                formatter.write_str("That peer isn't on that list.")
            }
            Self::Refused(Refusal::DuplicateRule) => {
                formatter.write_str("That hide rule already exists.")
            }
            Self::Refused(Refusal::NoSuchRule) => {
                formatter.write_str("There is no such hide rule.")
            }
            Self::Failed(reason) => write!(formatter, "Sniffer couldn't use its storage: {reason}"),
            Self::Stopped => formatter.write_str("Sniffer's storage service stopped."),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub notebook: Notebook,
    pub unavailable: Option<Problem>,
    pub history: Option<Problem>,
    pub saved: Option<SystemTime>,
}

pub struct Reply<T: Send + 'static>(Option<Sink<Result<T, Problem>>>);

impl<T: Send + 'static> Reply<T> {
    #[must_use]
    pub fn to(sink: Sink<Result<T, Problem>>) -> Self {
        Self(Some(sink))
    }

    #[must_use]
    pub fn channel() -> (Self, Receiver<Result<T, Problem>>) {
        let (sender, receiver) = mpsc::channel();
        (
            Self::to(Sink::new(move |answer| sender.send(answer).is_ok())),
            receiver,
        )
    }

    fn send(mut self, answer: Result<T, Problem>) {
        if let Some(sink) = self.0.take() {
            sink.deliver(answer);
        }
    }
}

impl<T: Send + 'static> Drop for Reply<T> {
    fn drop(&mut self) {
        if let Some(sink) = self.0.take() {
            sink.deliver(Err(Problem::Stopped));
        }
    }
}

pub enum Query {
    Everyone,
    Peer(Ipv4Addr),
}

pub enum Command {
    Edit(Edit, Reply<()>),
    History(Query, Reply<Vec<PeerHistory>>),
}

pub enum Event {
    Feed(Feed),
    Flush(Reply<()>),
}

pub fn ask<T: Send + 'static>(
    storage: &Handle<StorageService>,
    command: impl FnOnce(Reply<T>) -> Command,
) -> Result<T, Problem> {
    let (reply, answer) = Reply::channel();
    storage.send(command(reply));
    answer.recv().unwrap_or(Err(Problem::Stopped))
}

struct Storage {
    notebook: Result<Database, Problem>,
    history: Result<Database, Problem>,
    recorder: Recorder,
}

impl Storage {
    fn open(folders: Result<Folders, FolderError>) -> Self {
        let (notebook, history) = match folders {
            Ok(folders) => (
                File::Notebook
                    .open(folders.roaming())
                    .map_err(Problem::from),
                File::History.open(folders.local()).map_err(Problem::from),
            ),
            Err(FolderError(reason)) => (
                Err(Problem::NoFolders(reason.clone())),
                Err(Problem::NoFolders(reason)),
            ),
        };
        Self {
            notebook,
            history,
            recorder: Recorder::default(),
        }
    }

    fn notebook(&self) -> Result<Notebook, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        Ok(Notebook::load(database)?)
    }

    fn edit(&self, edit: &Edit, now: Moment) -> Result<Notebook, Problem> {
        let database = self.notebook.as_ref().map_err(Clone::clone)?;
        notebook::apply(database, edit, now.wall)?.map_err(Problem::Refused)?;
        self.notebook()
    }

    fn history(&mut self, query: &Query, now: Moment) -> Result<Vec<PeerHistory>, Problem> {
        let database = self.history.as_ref().map_err(Clone::clone)?;
        self.recorder.save(database, now)?;
        Ok(match query {
            Query::Everyone => history::everyone(database)?,
            Query::Peer(address) => history::peer(database, *address)?.into_iter().collect(),
        })
    }

    fn hear(&mut self, feed: &Feed, now: Moment) -> Option<Result<(), Problem>> {
        let heard = match &self.history {
            Ok(database) => self
                .recorder
                .feed(feed, database, now)
                .map_err(Problem::from),
            Err(problem) => Err(problem.clone()),
        };
        (!matches!(feed, Feed::Datagram(_))).then_some(heard)
    }

    fn save(&mut self, now: Moment) -> Result<(), Problem> {
        let database = self.history.as_ref().map_err(Clone::clone)?;
        Ok(self.recorder.save(database, now)?)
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
        let notebook = storage.notebook();
        let history = storage.history.as_ref().err().cloned();
        stored.update(|stored| {
            stored.unavailable = notebook.as_ref().err().cloned();
            stored.notebook = notebook.unwrap_or_default();
            stored.history = history;
        });
        Self { stored, storage }
    }

    fn report(&mut self, outcome: Result<(), Problem>) {
        self.stored.update(|stored| stored.history = outcome.err());
    }
}

impl Service for StorageService {
    type Command = Command;
    type Event = Event;
    type State = Stored;

    const THREAD: &str = "storage";

    fn command(&mut self, command: Command, now: Moment) {
        match command {
            Command::Edit(edit, reply) => {
                let edited = self.storage.edit(&edit, now);
                if let Ok(notebook) = &edited {
                    let notebook = notebook.clone();
                    self.stored.update(|stored| stored.notebook = notebook);
                }
                reply.send(edited.map(|_| ()));
            }
            Command::History(query, reply) => {
                let found = self.storage.history(&query, now);
                self.report(found.as_ref().map(|_| ()).map_err(Clone::clone));
                reply.send(found);
            }
        }
    }

    fn event(&mut self, event: Event, now: Moment) {
        match event {
            Event::Feed(feed) => {
                if let Some(heard) = self.storage.hear(&feed, now) {
                    self.report(heard);
                }
            }
            Event::Flush(reply) => {
                let saved = self.storage.save(now);
                self.report(saved.clone());
                reply.send(saved);
            }
        }
    }

    fn due(&self) -> Option<Instant> {
        self.storage.recorder.due()
    }

    fn wake(&mut self, now: Moment) {
        let saved = self.storage.save(now);
        self.stored.update(|stored| {
            stored.saved = saved.is_ok().then_some(now.wall).or(stored.saved);
            stored.history = saved.err();
        });
    }

    fn end(&mut self, now: Moment) {
        let _ = self.storage.save(now);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{Command, Edit, Problem, Query, Refusal, Reply, Stored, ask};
    use crate::capturing::{CaptureState, Command as CaptureCommand};
    use crate::database::tests::Scratch;
    use crate::datagram::Direction;
    use crate::folders::{FolderError, Folders};
    use crate::service::tests::until;
    use crate::sniffer::{Parts, Sniffer};
    use crate::storage::history::tests::{OnePc, datagram_at};

    const FRIEND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

    fn folders(scratch: &Scratch) -> Folders {
        Folders::under(
            &scratch.path().join("Roaming"),
            &scratch.path().join("Local"),
        )
    }

    fn sniffer(folders: Result<Folders, FolderError>, pc: OnePc) -> Sniffer {
        Sniffer::assemble(Parts {
            lists: std::sync::Arc::new(crate::lists::tests::Pc::offline("storage")),
            lookups: Box::new(crate::lookups::Unplugged),
            capture: Box::new(pc),
            folders,
        })
        .expect("the services start")
    }

    fn settle(sniffer: &Sniffer, within: Duration, is_done: impl Fn(&Stored) -> bool) -> bool {
        until(&sniffer.changes, within, || sniffer.storage.read(&is_done))
    }

    fn label(text: &str) -> Edit {
        Edit::Label {
            peer: FRIEND,
            text: Some(text.to_owned()),
        }
    }

    #[test]
    fn a_saved_label_is_published_before_the_reply_and_kept_after_a_restart() {
        let scratch = Scratch::new("service-label");
        let first = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        assert_eq!(
            ask(&first.storage, |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Ok(())
        );
        let published = first.storage.read(|stored| {
            stored
                .notebook
                .peer(FRIEND)
                .and_then(|notes| notes.label.clone())
        });
        assert_eq!(published.map(|label| label.text), Some("Friend".to_owned()));
        let refused = ask(&first.storage, |reply| {
            Command::Edit(
                Edit::AddToList {
                    list: String::new(),
                    peer: FRIEND,
                },
                reply,
            )
        });
        assert_eq!(refused, Err(Problem::Refused(Refusal::EmptyListName)));
        assert!(first.stop());
        let second = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        let kept = second.storage.read(|stored| {
            stored
                .notebook
                .peer(FRIEND)
                .and_then(|notes| notes.label.clone())
        });
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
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
        assert!(second.capture.send(CaptureCommand::Start));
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
        let roaming = folders(&scratch).roaming().to_owned();
        std::fs::create_dir_all(&roaming).expect("a folder");
        crate::database::Database::open(&roaming.join("Sniffer.sqlite"))
            .and_then(|future| future.execute("PRAGMA user_version = 9;"))
            .expect("a newer file");
        let opened = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        assert_eq!(
            opened.storage.read(|stored| stored.unavailable.clone()),
            Some(Problem::Newer { found: 9, known: 1 })
        );
        assert_eq!(opened.storage.read(|stored| stored.history.clone()), None);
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
    fn records_the_capture_feed_saves_it_after_five_seconds_and_again_at_the_end() {
        let scratch = Scratch::new("service-history");
        let watching = sniffer(
            Ok(folders(&scratch)),
            OnePc::delivering(vec![
                datagram_at(FRIEND, Direction::Sent, 100),
                datagram_at(FRIEND, Direction::Received, 60),
            ]),
        );
        assert!(watching.capture.send(CaptureCommand::Start));
        assert!(settle(&watching, Duration::from_secs(7), |stored| stored
            .saved
            .is_some()));
        let found = ask(&watching.storage, |reply| {
            Command::History(Query::Peer(FRIEND), reply)
        })
        .expect("history answers");
        assert_eq!(
            found
                .iter()
                .map(|found| (found.address, found.sniffs))
                .collect::<Vec<_>>(),
            [(FRIEND, 1)]
        );
        assert!(watching.capture.send(CaptureCommand::Stop));
        assert!(watching.stop());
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
        let (reply, answer) = Reply::<()>::channel();
        drop(reply);
        assert_eq!(answer.recv(), Ok(Err(Problem::Stopped)));
        let (sender, heard) = mpsc::channel();
        let reply = Reply::to(crate::service::Sink::new(move |answer| {
            sender.send(answer).is_ok()
        }));
        reply.send(Ok(7));
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), [Ok(7)]);
    }

    #[test]
    fn says_each_problem_in_words() {
        let words: Vec<String> = [
            Problem::NoFolders("Element not found.".to_owned()),
            Problem::Held,
            Problem::Newer { found: 2, known: 1 },
            Problem::Refused(Refusal::EmptyListName),
            Problem::Refused(Refusal::NotOnList),
            Problem::Refused(Refusal::DuplicateRule),
            Problem::Refused(Refusal::NoSuchRule),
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
                "Sniffer couldn't use its storage: disk I/O error",
                "Sniffer's storage service stopped.",
            ]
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
            storage.hear(&crate::capturing::Feed::Started(run.clone()), clock.at(0)),
            Some(Ok(()))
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
            storage.hear(&crate::capturing::Feed::Paused(run.number), clock.at(8)),
            Some(Err(Problem::Failed(_)))
        ));
    }

    #[test]
    fn stop_saves_every_packet_the_capture_already_fed() {
        let scratch = Scratch::new("service-stop");
        let count = u32::try_from(crate::capturing::PEER_LIMIT).expect("the limit fits");
        let datagrams = (0..count)
            .map(|index| crate::datagram::Datagram {
                ports: crate::datagram::Ports {
                    local: 3074,
                    remote: 3074,
                },
                remote: Ipv4Addr::from(0x0A00_0000 + index),
                local: Ipv4Addr::new(192, 168, 18, 17),
                direction: Direction::Sent,
                bytes: 60,
                time: std::time::SystemTime::now(),
            })
            .collect();
        let watching = sniffer(Ok(folders(&scratch)), OnePc::delivering(datagrams));
        let (release, gate) = mpsc::channel::<()>();
        let gate = std::sync::Mutex::new(gate);
        let busy = Reply::to(crate::service::Sink::new(move |_| {
            gate.lock().is_ok_and(|gate| gate.recv().is_ok())
        }));
        assert!(
            watching
                .storage
                .send(Command::History(Query::Everyone, busy))
        );
        assert!(watching.capture.send(CaptureCommand::Start));
        assert!(until(
            &watching.changes,
            Duration::from_secs(60),
            || watching.capture.read(|capturing| capturing.peers().count())
                == crate::capturing::PEER_LIMIT
        ));
        let releasing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            release.send(())
        });
        assert!(watching.stop());
        assert!(releasing.join().is_ok_and(|released| released.is_ok()));
        let again = sniffer(Ok(folders(&scratch)), OnePc::quiet());
        let everyone = ask(&again.storage, |reply| {
            Command::History(Query::Everyone, reply)
        })
        .expect("history answers");
        assert_eq!(everyone.len(), crate::capturing::PEER_LIMIT);
    }

    #[test]
    fn stop_says_when_the_capture_had_panicked() {
        let scratch = Scratch::new("service-panicked");
        let broken = sniffer(Ok(folders(&scratch)), OnePc::panicking());
        assert!(broken.capture.send(CaptureCommand::Start));
        assert!(until(&broken.changes, Duration::from_secs(1), || !broken
            .capture
            .is_running()));
        assert!(!broken.stop());
    }
}
