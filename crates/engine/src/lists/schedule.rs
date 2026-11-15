use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::ListsSystem;
use super::catalogue::CATALOGUE;
use super::failure::Failure;
use super::ledger::LedgerProblem;
use super::refresh::Refreshed;
use super::state::{ListCache, Lists, ListsProblem, Shelved};
use super::upkeep::{DownloadState, next_to_start, next_wake};
use super::worker::ListRun;
use crate::StaticText;
use crate::capturing::Feed;
use crate::connectivity::Link;
use crate::folders::{FolderError, Folders};
use crate::http::HttpsAddress;
use crate::network::Network;
use crate::service::{Mailbox, Moment, Publisher, Reply, Service, Sink, Worker};
use crate::special::Registry;

const CHECK_EVERY: Duration = Duration::from_hours(1);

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

pub struct Event(pub(super) Happening);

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

pub struct ListsService {
    pub(super) lists: Publisher<Lists>,
    pub(super) system: Arc<dyn ListsSystem>,
    pub(super) network: Arc<dyn Network>,
    pub(super) folders: Result<Folders, FolderError>,
    pub(super) mailbox: Mailbox<Self>,
    pub(super) special: Arc<Registry>,
    pub(super) place: Option<ListCache>,
    pub(super) watch: Option<Box<dyn Send>>,
    pub(super) watch_problem: Option<ListsProblem>,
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

pub struct Sources {
    pub system: Arc<dyn ListsSystem>,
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
            watch: None,
            watch_problem: None,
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
                let _ = self
                    .lists
                    .update_if(|lists| !lists.is_idle, |lists| lists.is_idle = true);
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
            let _ = self
                .lists
                .update_if(|lists| !lists.is_idle, |lists| lists.is_idle = true);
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
            Some((entry, download)) => self.start(entry, download, cache, now),
            None => {
                let _ = self
                    .lists
                    .update_if(|lists| !lists.is_idle, |lists| lists.is_idle = true);
            }
        }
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
}

impl Service for ListsService {
    type Command = Command;
    type Event = Event;
    type State = Lists;

    const THREAD: &str = "lists";

    fn begin(&mut self, now: Moment) {
        self.next_check = now.instant + self.check_every;
        self.watch = self.network.watch_reach(
            self.mailbox
                .sink(|reach| Event(Happening::Link(Link::from_reach(reach)))),
        );
        let is_unwatched = self.watch.is_none();
        if is_unwatched {
            self.link = Link::Up;
            self.watch_problem = Some(ListsProblem::Unwatched);
        }
        let place = match &self.folders {
            Ok(folders) => ListCache::open(folders),
            Err(error) => Err(error.clone()),
        };
        match place {
            Ok(mut place) => {
                self.load(&mut place, now);
                self.place = Some(place);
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
                let link = if link == Link::Unsure {
                    Link::Down
                } else {
                    link
                };
                let was_down = self.link == Link::Down;
                self.link = link;
                if link == Link::Up && was_down {
                    self.clear_retries();
                }
                self.pump(now);
            }
            Happening::Tried(number, trial) => {
                self.trials.remove(&number);
                self.lists.update(|lists| lists.trial = Some(trial.clone()));
                if let Some(reply) = self.trial_replies.remove(&number) {
                    reply.send(TrialAnswer::Tried(trial));
                }
            }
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
        Some(wake.map_or(self.next_check, |wake| {
            let wait = wake.duration_since(now.wall).unwrap_or_default();
            (now.instant + wait).min(self.next_check)
        }))
    }

    fn wake(&mut self, now: Moment) {
        if now.instant >= self.next_check {
            self.next_check = now.instant + self.check_every;
            self.restale(now);
        }
        self.pump(now);
    }

    fn end(&mut self, _now: Moment) {
        for trial in self.trials.values() {
            trial.stop();
        }
        if let Some(running) = &self.running {
            running.worker.stop();
        }
        self.trials.clear();
        self.running = None;
    }
}
