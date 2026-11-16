use std::collections::HashMap;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{fmt, io};

use super::Hasher;
use super::catalogue::{CATALOGUE, CatalogueEntry};
use super::failure::Failure;
use super::ledger::LedgerProblem;
use super::refresh::{self, Order, Refresh, Refreshed};
use super::state::{
    ListCache, Lists, ListsProblem, Shelved, install_special, load_ledger, problem, record,
    retiring, shelve, sweep,
};
use super::upkeep::{DownloadState, Memory, next_to_start, next_wake};
use super::worker::{ListRun, Task};
use crate::StaticText;
use crate::cache::Shelf;
use crate::capturing::Feed;
use crate::connectivity::Link;
use crate::folders::{FolderError, Folders};
use crate::http::{FetchError, Http, HttpsAddress};
use crate::message::Message;
use crate::network::Network;
use crate::service::{Mailbox, Moment, Publisher, Reply, Service, Sink, Worker};
use crate::special::Registry;

const CHECK_EVERY: Duration = Duration::from_hours(1);

#[derive(Debug)]
pub enum Command {
    Try {
        key: String,
        from: HttpsAddress,
        reply: Reply<TrialAnswer>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trial {
    pub key: String,
    pub from: HttpsAddress,
    pub outcome: Result<usize, Failure>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrialAnswer {
    Tried(Trial),
    Stopped,
}

#[derive(Debug)]
pub struct Event(pub(super) Happening);

#[derive(Debug)]
pub(super) enum Happening {
    Finished {
        key: StaticText<'static>,
        result: Result<Refreshed, Failure>,
    },
    Link(Link),
    CaptureStarted,
    CaptureStopped,
    Tried(u64, Trial),
}

pub(super) enum Watching {
    NotStarted,
    Reach(#[expect(dead_code, reason = "held until the service drops it")] Box<dyn Send>),
    Unwatched,
}

impl Debug for Watching {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Watching").finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct ListsService {
    pub(super) lists: Publisher<Lists>,
    pub(super) system: Arc<dyn Hasher>,
    pub(super) network: Arc<dyn Network>,
    pub(super) folders: Result<Folders, FolderError>,
    pub(super) mailbox: Mailbox<Self>,
    pub(super) special: Arc<Registry>,
    pub(super) place: Option<ListCache>,
    pub(super) watching: Watching,
    pub(super) running: Option<ListRun>,
    pub(super) link: Link,
    pub(super) is_capturing: bool,
    pub(super) next_check: Instant,
    pub(super) check_every: Duration,
    pub(super) stack: Option<usize>,
    pub(super) trial_replies: HashMap<u64, Reply<TrialAnswer>>,
    pub(super) trials: HashMap<u64, Worker>,
    pub(super) next_trial: u64,
}

#[derive(Debug)]
pub struct Sources {
    pub system: Arc<dyn Hasher>,
    pub network: Arc<dyn Network>,
    pub folders: Result<Folders, FolderError>,
}

pub(crate) struct Settings {
    pub(crate) special: Arc<Registry>,
    pub(crate) check_every: Duration,
    pub(crate) stack: Option<usize>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            special: Arc::new(Registry::built_in()),
            check_every: CHECK_EVERY,
            stack: None,
        }
    }
}

impl ListsService {
    #[must_use]
    pub fn new(
        lists: Publisher<Lists>,
        sources: Sources,
        mailbox: Mailbox<Self>,
        subscribe: Box<dyn FnOnce(Sink<Feed>) + Send>,
        special: Arc<Registry>,
    ) -> Self {
        Self::with(
            lists,
            sources,
            mailbox,
            subscribe,
            Settings {
                special,
                ..Settings::default()
            },
        )
    }

    pub(super) fn with(
        lists: Publisher<Lists>,
        sources: Sources,
        mailbox: Mailbox<Self>,
        subscribe: Box<dyn FnOnce(Sink<Feed>) + Send>,
        settings: Settings,
    ) -> Self {
        let Sources {
            system,
            network,
            folders,
        } = sources;
        let capture = mailbox.sink(Event);
        subscribe(Sink::new(move |feed| match feed {
            Feed::Started(_) | Feed::Resumed(_) => capture.has_delivered(Happening::CaptureStarted),
            Feed::Closed(_) => capture.has_delivered(Happening::CaptureStopped),
            Feed::Paused(_) | Feed::Datagram(_) => true,
        }));
        Self {
            lists,
            system,
            network,
            folders,
            mailbox,
            special: settings.special,
            place: None,
            watching: Watching::NotStarted,
            running: None,
            link: Link::Unsure,
            is_capturing: false,
            next_check: Instant::now(),
            check_every: settings.check_every,
            stack: settings.stack,
            trial_replies: HashMap::new(),
            trials: HashMap::new(),
            next_trial: 0,
        }
    }

    fn can_download(&self) -> bool {
        self.link.can_download()
    }

    fn download_state(&self) -> DownloadState {
        if self.running.is_some() || !self.can_download() {
            DownloadState::Unavailable
        } else if self.is_capturing {
            DownloadState::Capturing
        } else {
            DownloadState::Ready
        }
    }

    pub(super) fn pump(&mut self, now: Moment) {
        if self
            .place
            .as_ref()
            .is_some_and(|place| place.ledger.is_held_elsewhere())
        {
            let Some(mut place) = self.place.take() else {
                return;
            };
            if place.ledger.claim(&place.shelf).is_ok() {
                self.publish_problem(None);
                self.load(&mut place, now);
                self.place = Some(place);
            } else {
                self.place = Some(place);
                self.publish_problem(Some(ListsProblem::Ledger(LedgerProblem::Held)));
                self.rest();
                return;
            }
        }
        if self.running.is_some() || self.link == Link::Unsure {
            return;
        }
        let Some(cache) = self
            .place
            .as_ref()
            .filter(|_| self.can_download())
            .map(|place| place.shelf.clone())
        else {
            self.rest();
            return;
        };
        let state = self.download_state();
        let due = self.lists.read(|lists| {
            next_to_start(
                lists
                    .shelved
                    .iter()
                    .map(|shelved| (shelved.entry(), shelved.memory())),
                state,
                now.wall,
            )
        });
        match due {
            Some(entry) => self.start(entry, cache, now),
            None => self.rest(),
        }
    }

    fn rest(&mut self) {
        let _ignored = self
            .lists
            .update_if(|lists| !lists.is_idle, |lists| lists.is_idle = true);
    }

    fn restale(&mut self, now: Moment) {
        self.lists.update(|lists| {
            for shelved in &mut lists.shelved {
                let every = shelved.entry().every;
                let is_stale = every.is_stale(shelved.memory(), now.wall);
                shelved.upkeep_mut().is_stale = is_stale;
            }
        });
    }

    fn clear_retries(&mut self) {
        self.lists.update(|lists| {
            for shelved in &mut lists.shelved {
                shelved.memory_mut().network_returned();
            }
        });
    }

    fn task(
        &self,
        entry: &'static CatalogueEntry,
        cache: Shelf,
        now: Moment,
    ) -> Result<Task, Failure> {
        let exchange = self
            .network
            .exchange()
            .map_err(|reason| Failure::Fetch(FetchError::Stack(Message::new(reason))))?;
        Ok(Task {
            entry,
            cache,
            now,
            held: self
                .lists
                .read(|lists| lists.row(entry.key).cloned())
                .unwrap_or_else(|| Shelved::new(entry)),
            exchange,
        })
    }

    fn mark_running(&mut self, key: StaticText<'static>, worker: Worker) {
        self.running = Some(ListRun { key, worker });
        self.lists.update(|lists| {
            lists.is_idle = false;
            if let Some(shelved) = lists.row_mut(key) {
                shelved.upkeep_mut().is_fetching = true;
            }
        });
    }

    pub(super) fn start(&mut self, entry: &'static CatalogueEntry, cache: Shelf, now: Moment) {
        let task = match self.task(entry, cache, now) {
            Ok(task) => task,
            Err(failure) => return self.accept(entry.key, Err(failure), now),
        };
        match self.spawn(task) {
            Ok(worker) => self.mark_running(entry.key, worker),
            Err(error) => self.accept(
                entry.key,
                Err(Failure::Unstarted(Message::new(error.to_string()))),
                now,
            ),
        }
    }

    fn spawn(&self, task: Task) -> io::Result<Worker> {
        let Task {
            entry,
            cache,
            now,
            held,
            exchange,
        } = task;
        let system = Arc::clone(&self.system);
        self.mailbox.spawn(
            "lists-download",
            self.stack,
            move |result| {
                Event(Happening::Finished {
                    key: entry.key,
                    result,
                })
            },
            Err(Failure::Fetch(FetchError::Lost)),
            move |stop| {
                let mut http = Http::new(exchange);
                let digest = |bytes: &[u8]| system.sha256(bytes);
                let order = Order {
                    entry,
                    held: held.existing(),
                    stop: stop.flag(),
                    now: now.wall,
                    digest: &digest,
                };
                Refresh::new(&order, &mut http, &cache).run()
            },
        )
    }

    pub(super) fn accept(&mut self, key: &str, result: Result<Refreshed, Failure>, now: Moment) {
        self.running = self.running.take().filter(|running| running.key != key);
        let held = self
            .lists
            .read(|lists| lists.row(key)?.memory().stamp().cloned());
        let entry = self.lists.read(|lists| lists.row(key).map(Shelved::entry));
        let retiring =
            entry.and_then(|present_entry| retiring(present_entry, held.as_ref(), &result));
        let special = &self.special;
        self.lists.update(|lists| {
            lists.is_idle = false;
            if let Some(shelved) = lists.row_mut(key) {
                record(shelved, result, special, now.wall);
            }
        });
        if self.has_remembered()
            && let Some(place) = &self.place
            && let Some(old) = retiring
        {
            drop(place.shelf.remove(&old));
        }
        self.pump(now);
    }

    fn has_remembered(&mut self) -> bool {
        let memories: Vec<(&str, Memory)> = self.lists.read(|lists| {
            lists
                .shelved
                .iter()
                .map(|shelved| (shelved.entry().key, shelved.memory().clone()))
                .collect()
        });
        let problem = self
            .place
            .as_mut()
            .and_then(|place| place.ledger.save(&place.shelf, &memories).err())
            .map(ListsProblem::Ledger);
        let is_saved = self.place.is_some() && problem.is_none();
        self.publish_problem(problem);
        is_saved
    }

    pub(super) fn try_list(&mut self, Command::Try { key, from, reply }: Command) {
        let held = self.lists.read(|lists| {
            lists
                .row(&key)
                .map(|shelved| (shelved.entry(), shelved.clone()))
        });
        let exchange = self.network.exchange();
        self.next_trial = self.next_trial.saturating_add(1);
        let number = self.next_trial;
        self.trial_replies.insert(number, reply);
        let lost = Trial {
            key: key.clone(),
            from: from.clone(),
            outcome: Err(Failure::ThreadStopped),
        };
        let spawned = self.mailbox.spawn(
            "lists-trial",
            self.stack,
            |(trial_number, trial): (u64, Trial)| Event(Happening::Tried(trial_number, trial)),
            (number, lost.clone()),
            move |stop| {
                let outcome = match (held, exchange) {
                    (None, _) => Err(Failure::UnknownList(key.clone())),
                    (Some(_), Err(reason)) => {
                        Err(Failure::Fetch(FetchError::Stack(Message::new(reason))))
                    }
                    (Some((entry, shelved)), Ok(received_exchange)) => {
                        let existing = shelved.existing();
                        refresh::trial(
                            entry,
                            &from,
                            &existing,
                            stop.flag(),
                            &mut Http::new(received_exchange),
                        )
                    }
                };
                (number, Trial { key, from, outcome })
            },
        );
        match spawned {
            Ok(worker) => {
                self.trials.insert(number, worker);
            }
            Err(error) => {
                let trial = Trial {
                    outcome: Err(Failure::Unstarted(Message::new(error.to_string()))),
                    ..lost
                };
                self.tried(number, trial);
            }
        }
    }

    pub(super) fn tried(&mut self, number: u64, trial: Trial) {
        self.trials.remove(&number);
        self.lists.update(|lists| lists.trial = Some(trial.clone()));
        if let Some(reply) = self.trial_replies.remove(&number) {
            reply.send(TrialAnswer::Tried(trial));
        }
    }

    pub(super) fn load(&mut self, place: &mut ListCache, now: Moment) {
        let mut problems = Vec::new();
        let mut memories = match load_ledger(place, &mut problems) {
            Some(memories) => {
                sweep(place, &memories);
                memories
            }
            None => Vec::new(),
        };
        let lists = shelve(place, &mut memories, &mut problems);
        self.publish(lists, now, &problems);
    }

    fn publish(&mut self, shelved: Vec<Shelved>, now: Moment, problems: &[ListsProblem]) {
        let special = &self.special;
        self.lists.update(|published| {
            published.shelved = shelved
                .into_iter()
                .map(|mut shelved_entry| {
                    if let Some(index) = shelved_entry.index() {
                        install_special(special, index);
                    }
                    let is_stale = shelved_entry
                        .entry()
                        .every
                        .is_stale(shelved_entry.memory(), now.wall);
                    shelved_entry.upkeep_mut().is_stale = is_stale;
                    shelved_entry
                })
                .collect();
        });
        if let Some(problem) = problem(problems) {
            self.publish_problem(Some(problem));
        }
    }

    pub(super) fn publish_problem(&mut self, problem: Option<ListsProblem>) {
        let watch = matches!(self.watching, Watching::Unwatched).then_some(ListsProblem::Unwatched);
        let merged_problem = match (watch, problem) {
            (Some(present_watch), Some(present_problem)) => {
                Some(ListsProblem::Many(vec![present_watch, present_problem]))
            }
            (Some(present_watch), None) => Some(present_watch),
            (None, remaining_problem) => remaining_problem,
        };
        let _ignored = self.lists.update_if(
            |lists| lists.problem != merged_problem,
            |lists| lists.problem.clone_from(&merged_problem),
        );
    }
}

impl Service for ListsService {
    type Command = Command;
    type Event = Event;
    type State = Lists;

    const THREAD: &str = "lists";

    fn begin(&mut self, now: Moment) {
        self.next_check = now
            .instant
            .checked_add(self.check_every)
            .unwrap_or(now.instant);
        let watch = self.network.watch_reach(
            self.mailbox
                .sink(|reach| Event(Happening::Link(Link::from_reach(reach)))),
        );
        self.watching = if let Some(reach_watch) = watch {
            Watching::Reach(reach_watch)
        } else {
            self.link = Link::Up;
            Watching::Unwatched
        };
        let place = match &self.folders {
            Ok(folders) => ListCache::open(folders),
            Err(error) => Err(error.clone()),
        };
        match place {
            Ok(mut opened_place) => {
                self.load(&mut opened_place, now);
                self.place = Some(opened_place);
                self.pump(now);
            }
            Err(reason) => {
                self.lists.update(|lists| {
                    lists.shelved = CATALOGUE.iter().map(Shelved::new).collect();
                    lists.is_idle = true;
                });
                self.publish_problem(Some(ListsProblem::Folder(reason)));
            }
        }
    }

    fn command(&mut self, command: Command, _now: Moment) {
        self.try_list(command);
    }

    fn event(&mut self, Event(happening): Event, now: Moment) {
        match happening {
            Happening::Finished { key, result } => self.accept(key, result, now),
            Happening::Link(link) => {
                let settled_link = if link == Link::Unsure {
                    Link::Down
                } else {
                    link
                };
                let was_down = self.link == Link::Down;
                self.link = settled_link;
                if settled_link == Link::Up && was_down {
                    self.clear_retries();
                }
                self.pump(now);
            }
            Happening::Tried(number, trial) => self.tried(number, trial),
            Happening::CaptureStarted => {
                self.is_capturing = true;
                if let Some(running) = &self.running
                    && self.lists.read(|lists| {
                        lists
                            .row(running.key)
                            .is_some_and(|shelved| shelved.entry().is_large())
                    })
                {
                    running.worker.stop();
                }
                self.pump(now);
            }
            Happening::CaptureStopped => {
                self.is_capturing = false;
                self.pump(now);
            }
        }
    }

    fn due(&self, now: Moment) -> Option<Instant> {
        let state = self.download_state();
        let wake = self.lists.read(|lists| {
            next_wake(
                lists
                    .shelved
                    .iter()
                    .map(|shelved| (shelved.entry(), shelved.memory())),
                state,
                now.wall,
            )
        });
        Some(wake.map_or(self.next_check, |next_wake| {
            let wait = next_wake.duration_since(now.wall).unwrap_or_default();
            now.instant
                .checked_add(wait)
                .map_or(self.next_check, |at| at.min(self.next_check))
        }))
    }

    fn wake(&mut self, now: Moment) {
        if now.instant >= self.next_check {
            self.next_check = now
                .instant
                .checked_add(self.check_every)
                .unwrap_or(now.instant);
            self.restale(now);
        }
        self.pump(now);
    }

    fn end(&mut self, _now: Moment) {
        self.trials.values().for_each(Worker::stop);
        if let Some(running) = &self.running {
            running.worker.stop();
        }
        self.trials.clear();
        self.running = None;
    }
}
