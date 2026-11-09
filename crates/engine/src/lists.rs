mod catalogue;
pub(crate) mod csv;
pub mod details;
mod failure;
mod formats;
pub mod hiding;
mod index;
pub mod ip_types;
mod ledger;
mod month;
mod names;
mod refresh;
mod upkeep;
#[cfg(windows)]
mod windows;

pub const AS_PREFIX: &str = "AS";
pub const AS_PREFIX_LOWERCASE: &str = "as";

#[cfg(windows)]
pub use windows::WindowsLists;

use std::collections::HashMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use self::catalogue::{CATALOGUE, CatalogueEntry, Downloadable};
pub use self::failure::Failure;
pub use self::formats::ParseError;
use self::ledger::Ledger;
pub use self::ledger::LedgerProblem;
use self::refresh::{Existing, Index, Order, Refresh, Refreshed};
use self::upkeep::{DownloadState, Memory, Stamp, file_name, next_to_start, next_wake};
use crate::StaticText;
use crate::cache::{FileName, LISTS_SHELF, Shelf};
use crate::capturing::Feed;
use crate::connectivity::Link;
use crate::folders::{FolderError, Folders};
use crate::http::{Exchange, FetchError, Http, HttpsAddress};
use crate::location::Locations;
use crate::message::Message;
use crate::network::Network;
use crate::service::{Mailbox, Moment, Publisher, Reply, Service, Sink};
use crate::special::Registry;

const CHECK_EVERY: Duration = Duration::from_hours(1);
pub const SHA_256_BYTES: usize = 32;

pub trait ListsSystem: Send + Sync + 'static {
    fn sha256(&self, bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]>;
}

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

pub struct Event(Happening);

enum Happening {
    Finished {
        key: StaticText<'static>,
        result: Result<Refreshed, Failure>,
    },
    Link(Link),
    CaptureStarted,
    CaptureStopped,
    Tried(u64, Trial),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Age {
    NotDownloadedYet,
    BuiltIn,
    Updated(SystemTime),
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListsProblem {
    Unwatched,
    Folder(FolderError),
    Ledger(LedgerProblem),
    Unreadable(Failure),
    Many(Vec<ListsProblem>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListStatus<'list> {
    pub key: &'list str,
    pub owner: &'list str,
    pub records: Option<usize>,
    pub age: Age,
    pub is_stale: bool,
    pub is_fetching: bool,
    pub error: Option<Failure>,
    pub credit: Option<&'list str>,
}

#[derive(Clone, Default)]
struct Upkeep {
    memory: Memory,
    is_stale: bool,
    is_fetching: bool,
}

#[derive(Clone)]
struct Shelved {
    entry: &'static CatalogueEntry<'static>,
    state: ShelvedState,
}

#[derive(Clone)]
enum ShelvedState {
    Empty(Upkeep),
    Held {
        index: Arc<Index>,
        records: usize,
        built: Option<SystemTime>,
        upkeep: Upkeep,
    },
}

impl Default for ShelvedState {
    fn default() -> Self {
        Self::Empty(Upkeep::default())
    }
}

impl Shelved {
    fn new(entry: &'static CatalogueEntry<'static>) -> Self {
        Self {
            entry,
            state: ShelvedState::default(),
        }
    }

    fn entry(&self) -> &'static CatalogueEntry<'static> {
        self.entry
    }

    fn upkeep(&self) -> &Upkeep {
        match &self.state {
            ShelvedState::Empty(upkeep) | ShelvedState::Held { upkeep, .. } => upkeep,
        }
    }

    fn upkeep_mut(&mut self) -> &mut Upkeep {
        match &mut self.state {
            ShelvedState::Empty(upkeep) | ShelvedState::Held { upkeep, .. } => upkeep,
        }
    }

    fn memory(&self) -> &Memory {
        &self.upkeep().memory
    }

    fn memory_mut(&mut self) -> &mut Memory {
        &mut self.upkeep_mut().memory
    }

    fn index(&self) -> Option<&Index> {
        match &self.state {
            ShelvedState::Empty(_) => None,
            ShelvedState::Held { index, .. } => Some(index),
        }
    }

    fn records(&self) -> Option<usize> {
        match &self.state {
            ShelvedState::Empty(_) => None,
            ShelvedState::Held { records, .. } => Some(*records),
        }
    }

    fn built(&self) -> Option<SystemTime> {
        match &self.state {
            ShelvedState::Empty(_) => None,
            ShelvedState::Held { built, .. } => *built,
        }
    }

    fn is_stale(&self) -> bool {
        self.upkeep().is_stale
    }

    #[cfg(test)]
    fn holding(
        entry: &'static CatalogueEntry<'static>,
        index: Option<Index>,
        is_stale: bool,
    ) -> Self {
        let mut shelved = Self::new(entry);
        if let Some(index) = index {
            shelved.hold(Arc::new(index));
        }
        shelved.upkeep_mut().is_stale = is_stale;
        shelved
    }

    fn hold(&mut self, index: Arc<Index>) {
        let records = index.records();
        let built = index.built();
        let upkeep = std::mem::take(self.upkeep_mut());
        self.state = ShelvedState::Held {
            index,
            records,
            built,
            upkeep,
        };
    }
}

#[derive(Clone)]
pub struct Lists {
    shelved: Vec<Shelved>,
    built_in: Locations,
    is_idle: bool,
    problem: Option<ListsProblem>,
    trial: Option<Trial>,
    #[cfg(test)]
    snapshots: Arc<AtomicUsize>,
}

impl Default for Lists {
    fn default() -> Self {
        Self {
            shelved: Vec::new(),
            built_in: Locations::built_in(),
            is_idle: false,
            problem: None,
            trial: None,
            #[cfg(test)]
            snapshots: Arc::default(),
        }
    }
}

#[cfg(test)]
impl Lists {
    fn holding(shelved: Vec<Shelved>) -> Self {
        Self {
            shelved,
            ..Self::default()
        }
    }

    pub(crate) fn snapshot_count(&self) -> usize {
        self.snapshots.load(Ordering::Acquire)
    }
}

impl Lists {
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.is_idle
    }

    #[must_use]
    pub fn locations(&self) -> Locations {
        #[cfg(test)]
        self.snapshots.fetch_add(1, Ordering::AcqRel);
        let mut locations = self.built_in.clone();
        for shelved in &self.shelved {
            if let Some(index) = shelved.index() {
                index.install(&mut locations);
            }
        }
        locations
    }

    fn found<'lists, T>(
        &'lists self,
        pick: impl Fn(&'lists Index) -> Option<T>,
    ) -> Option<(T, &'lists CatalogueEntry<'static>, &'lists Shelved)> {
        self.shelved.iter().find_map(|shelved| {
            shelved.index().and_then(&pick).map(|found| {
                let entry = shelved.entry();
                (found, entry, shelved)
            })
        })
    }

    fn row(&self, key: &str) -> Option<&Shelved> {
        self.shelved
            .iter()
            .find(|shelved| shelved.entry().key == key)
    }

    fn row_mut(&mut self, key: &str) -> Option<&mut Shelved> {
        self.shelved
            .iter_mut()
            .find(|shelved| shelved.entry().key == key)
    }

    #[must_use]
    pub fn is_loaded(&self) -> bool {
        !self.shelved.is_empty()
    }

    #[must_use]
    pub fn trial(&self) -> Option<&Trial> {
        self.trial.as_ref()
    }

    #[must_use]
    pub fn problem(&self) -> Option<&ListsProblem> {
        self.problem.as_ref()
    }

    #[must_use]
    pub fn statuses(&self) -> Vec<ListStatus<'static>> {
        self.shelved
            .iter()
            .map(|shelved| {
                let entry = shelved.entry();
                let upkeep = shelved.upkeep();
                ListStatus {
                    key: entry.key,
                    owner: entry.owner,
                    records: shelved.records(),
                    age: age(shelved),
                    is_stale: upkeep.is_stale,
                    is_fetching: upkeep.is_fetching,
                    error: upkeep.memory.error().cloned(),
                    credit: entry.credit,
                }
            })
            .collect()
    }
}

#[must_use]
pub fn credits() -> Vec<(StaticText<'static>, StaticText<'static>)> {
    CATALOGUE
        .iter()
        .filter_map(|entry| entry.credit.map(|credit| (entry.owner, credit)))
        .collect()
}

fn age(shelved: &Shelved) -> Age {
    if let ShelvedState::Held { upkeep, .. } = &shelved.state
        && let Some(confirmed) = upkeep.memory.confirmed()
    {
        return Age::Updated(confirmed);
    }
    if shelved.entry.is_built_in {
        return Age::BuiltIn;
    }
    if matches!(shelved.state, ShelvedState::Held { .. }) {
        return Age::Unknown;
    }
    Age::NotDownloadedYet
}

struct ListCache {
    shelf: Shelf,
    ledger: Ledger,
}

impl ListCache {
    fn open(folders: &Folders) -> Result<Self, FolderError> {
        let shelf = folders.cache(LISTS_SHELF)?;
        let ledger = Ledger::new();
        shelf.sweep();
        Ok(Self { shelf, ledger })
    }
}

struct ListRun {
    key: StaticText<'static>,
    stop: Arc<AtomicBool>,
}

struct Task {
    entry: &'static CatalogueEntry<'static>,
    download: Downloadable<'static>,
    cache: Shelf,
    now: Moment,
    held: Shelved,
    stop: Arc<AtomicBool>,
    exchange: Box<dyn Exchange>,
}

pub struct ListsService {
    lists: Publisher<Lists>,
    system: Arc<dyn ListsSystem>,
    network: Arc<dyn Network>,
    folders: Result<Folders, FolderError>,
    mailbox: Mailbox<Self>,
    special: Arc<Registry>,
    place: Option<ListCache>,
    watch: Option<Box<dyn Send>>,
    watch_problem: Option<ListsProblem>,
    running: Option<ListRun>,
    link: Link,
    is_capturing: bool,
    next_check: Instant,
    check_every: Duration,
    stack: Option<usize>,
    trial_replies: HashMap<u64, Reply<TrialAnswer>>,
    next_trial: u64,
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

    fn with(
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
            Feed::Paused(_) | Feed::Closed(_) => capture.has_delivered(Happening::CaptureStopped),
            Feed::Datagram(_) => true,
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
            next_trial: 0,
        }
    }

    fn load(&mut self, place: &mut ListCache, now: Moment) {
        let mut problems = Vec::new();
        let (mut memories, is_read) = load_ledger(place, &mut problems);
        if is_read {
            sweep(place, &memories);
        }
        let lists = shelve(place, &mut memories, &mut problems);
        self.publish(lists, now, &problems);
    }

    fn publish(&mut self, shelved: Vec<Shelved>, now: Moment, problems: &[ListsProblem]) {
        let special = Arc::clone(&self.special);
        self.lists.update(|published| {
            published.shelved = shelved
                .into_iter()
                .map(|mut shelved| {
                    if let Some(index) = shelved.index() {
                        install_special(&special, index);
                    }
                    let is_stale = shelved.entry().every.is_stale(shelved.memory(), now.wall);
                    shelved.upkeep_mut().is_stale = is_stale;
                    shelved
                })
                .collect();
        });
        if let Some(problem) = problem(problems) {
            self.publish_problem(Some(problem));
        }
    }

    fn builder(&self, name: &str) -> thread::Builder {
        let builder = thread::Builder::new().name(name.to_owned());
        match self.stack {
            Some(size) => builder.stack_size(size),
            None => builder,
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

    fn pump(&mut self, now: Moment) {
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

    fn task(
        &mut self,
        entry: &'static CatalogueEntry<'static>,
        download: Downloadable<'static>,
        cache: Shelf,
        now: Moment,
    ) -> Result<Task, Failure> {
        let exchange = self
            .network
            .exchange()
            .map_err(|reason| Failure::Fetch(FetchError::Stack(reason)))?;
        Ok(Task {
            entry,
            download,
            cache,
            now,
            held: self
                .lists
                .read(|lists| lists.row(entry.key).cloned())
                .unwrap_or_else(|| Shelved::new(entry)),
            stop: Arc::new(AtomicBool::new(false)),
            exchange,
        })
    }

    fn mark_running(&mut self, key: StaticText<'static>, stop: Arc<AtomicBool>) {
        self.running = Some(ListRun { key, stop });
        self.lists.update(|lists| {
            lists.is_idle = false;
            if let Some(shelved) = lists.row_mut(key) {
                shelved.upkeep_mut().is_fetching = true;
            }
        });
    }

    fn start(
        &mut self,
        entry: &'static CatalogueEntry<'static>,
        download: Downloadable<'static>,
        cache: Shelf,
        now: Moment,
    ) {
        let task = match self.task(entry, download, cache, now) {
            Ok(task) => task,
            Err(failure) => return self.accept(entry.key, Err(failure), now),
        };
        let stop = Arc::clone(&task.stop);
        match self.spawn(task) {
            Ok(()) => self.mark_running(entry.key, stop),
            Err(error) => self.accept(
                entry.key,
                Err(Failure::Unstarted(Message::new(error.to_string()))),
                now,
            ),
        }
    }

    fn spawn(&self, task: Task) -> std::io::Result<()> {
        let Task {
            entry,
            download,
            cache,
            now,
            held,
            stop,
            exchange,
        } = task;
        let finished = self.mailbox.sink(move |result| {
            Event(Happening::Finished {
                key: entry.key,
                result,
            })
        });
        let system = Arc::clone(&self.system);
        self.builder("lists-download")
            .spawn(move || {
                let reply = Reply::new(finished, Err(Failure::Fetch(FetchError::Lost)));
                let mut http = Http::new(exchange);
                let digest = |bytes: &[u8]| system.sha256(bytes);
                let order = Order {
                    entry,
                    download,
                    held: Existing {
                        validators: held.memory().validators(),
                        records: held.records().unwrap_or(0),
                        built: held.built(),
                        stamp: held.memory().stamp(),
                    },
                    stop: &stop,
                    now: now.wall,
                    digest: &digest,
                };
                reply.send(Refresh::new(&order, &mut http, &cache).run());
            })
            .map(|_| ())
    }

    fn accept(&mut self, key: &str, result: Result<Refreshed, Failure>, now: Moment) {
        self.running = self.running.take().filter(|running| running.key != key);
        let held = self
            .lists
            .read(|lists| lists.row(key)?.memory().stamp().cloned());
        let entry = self.lists.read(|lists| lists.row(key).map(Shelved::entry));
        let retiring = entry.and_then(|entry| retiring(entry, held.as_ref(), &result));
        let special = Arc::clone(&self.special);
        self.lists.update(|lists| {
            lists.is_idle = false;
            if let Some(shelved) = lists.row_mut(key) {
                record(shelved, result, &special, now.wall);
            }
        });
        if self.has_remembered()
            && let Some(place) = &self.place
            && let Some(old) = retiring
        {
            let _ = place.shelf.remove(&old);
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

    fn publish_problem(&mut self, problem: Option<ListsProblem>) {
        let problem = match (&self.watch_problem, problem) {
            (Some(watch), Some(problem)) => Some(ListsProblem::Many(vec![watch.clone(), problem])),
            (Some(watch), None) => Some(watch.clone()),
            (None, problem) => problem,
        };
        let _ = self.lists.update_if(
            |lists| lists.problem != problem,
            |lists| lists.problem.clone_from(&problem),
        );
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
                if is_unwatched {
                    self.clear_retries();
                }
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

    fn command(&mut self, Command::Try { key, from, reply }: Command, _now: Moment) {
        let tried = self
            .mailbox
            .sink(|(number, trial): (u64, Trial)| Event(Happening::Tried(number, trial)));
        let held = self.lists.read(|lists| {
            lists
                .row(&key)
                .map(|shelved| (shelved.entry(), shelved.clone()))
        });
        let exchange = self.network.exchange();
        let spawn_failure_key = key.clone();
        let spawn_failure_from = from.clone();
        self.next_trial = self.next_trial.saturating_add(1);
        let number = self.next_trial;
        self.trial_replies.insert(number, reply);
        let spawned = self.builder("lists-trial").spawn(move || {
            let outcome = panic::catch_unwind(AssertUnwindSafe(|| match (held, exchange) {
                (None, _) => Err(Failure::UnknownList(key.clone())),
                (Some(_), Err(reason)) => Err(Failure::Fetch(FetchError::Stack(reason))),
                (Some((entry, shelved)), Ok(exchange)) => {
                    let held = Existing {
                        validators: shelved.memory().validators(),
                        records: shelved.records().unwrap_or(0),
                        built: shelved.built(),
                        stamp: shelved.memory().stamp(),
                    };
                    refresh::trial(entry, &from, &held, &mut Http::new(exchange))
                }
            }))
            .unwrap_or(Err(Failure::ThreadStopped));
            tried.has_delivered((number, Trial { key, from, outcome }));
        });
        if let Some(error) = spawned.err() {
            let trial = Trial {
                key: spawn_failure_key,
                from: spawn_failure_from,
                outcome: Err(Failure::Unstarted(Message::new(error.to_string()))),
            };
            self.lists.update(|lists| lists.trial = Some(trial.clone()));
            if let Some(reply) = self.trial_replies.remove(&number) {
                reply.send(TrialAnswer::Tried(trial));
            }
        }
    }

    fn event(&mut self, Event(happening): Event, now: Moment) {
        match happening {
            Happening::Finished { key, result } => self.accept(key, result, now),
            Happening::Link(link) => {
                let is_up_before = self.link == Link::Up;
                self.link = link;
                if link == Link::Up && !is_up_before {
                    self.clear_retries();
                }
                self.pump(now);
            }
            Happening::Tried(number, trial) => {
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
                    running.stop.store(true, Ordering::Release);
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
        if let Some(running) = &self.running {
            running.stop.store(true, Ordering::Release);
        }
    }
}

fn retiring(
    entry: &CatalogueEntry<'_>,
    held: Option<&Stamp>,
    result: &Result<Refreshed, Failure>,
) -> Option<FileName> {
    let Ok(Refreshed::Changed {
        stamp: Some(stamp), ..
    }) = result
    else {
        return None;
    };
    let held = held?;
    if held == stamp {
        return None;
    }
    file_name(entry, Some(held))
}

fn record(
    shelved: &mut Shelved,
    result: Result<Refreshed, Failure>,
    special: &Registry,
    now: SystemTime,
) {
    shelved.upkeep_mut().is_fetching = false;
    match result {
        Ok(Refreshed::Unchanged) => shelved.memory_mut().succeeded(now),
        Ok(Refreshed::Changed {
            index,
            validators,
            stamp,
        }) => {
            install_special(special, &index);
            shelved.hold(Arc::new(index));
            let memory = shelved.memory_mut();
            memory.refreshed(validators, stamp, now);
        }
        Err(Failure::Stopped) => shelved.memory_mut().stopped(),
        Err(failure) => {
            let every = shelved.entry().every;
            shelved.memory_mut().failed(&failure, every, now);
        }
    }
    let every = shelved.entry().every;
    let is_stale = every.is_stale(shelved.memory(), now);
    shelved.upkeep_mut().is_stale = is_stale;
}

fn problem(problems: &[ListsProblem]) -> Option<ListsProblem> {
    match problems {
        [] => None,
        [problem] => Some(problem.clone()),
        many => Some(ListsProblem::Many(many.to_vec())),
    }
}

fn load_ledger(
    place: &mut ListCache,
    problems: &mut Vec<ListsProblem>,
) -> (Vec<(String, Memory)>, bool) {
    let cache = &place.shelf;
    match place.ledger.load(cache) {
        Ok(memories) => (memories, true),
        Err(problem) => {
            problems.push(ListsProblem::Ledger(problem));
            (Vec::new(), false)
        }
    }
}

fn sweep(place: &mut ListCache, memories: &[(String, Memory)]) {
    let named: Vec<FileName> = CATALOGUE
        .iter()
        .filter_map(|entry| {
            let stamp = memories
                .iter()
                .find(|(key, _)| key == entry.key)
                .and_then(|(_, memory)| memory.stamp());
            file_name(entry, stamp)
        })
        .collect();
    if place.ledger.is_holding()
        && let Ok(files) = place.shelf.names()
    {
        for file in files {
            if !place.ledger.has_file(&file) && !named.contains(&file) {
                let _ = place.shelf.remove(&file);
            }
        }
    }
}

fn shelve(
    place: &ListCache,
    memories: &mut Vec<(String, Memory)>,
    problems: &mut Vec<ListsProblem>,
) -> Vec<Shelved> {
    let cache = &place.shelf;
    CATALOGUE
        .iter()
        .map(|entry| {
            let memory = memories
                .iter()
                .position(|(key, _)| key == entry.key)
                .map(|position| memories.swap_remove(position).1)
                .unwrap_or_default();
            let (index, memory) = match refresh::load(entry, cache, memory.stamp()) {
                Ok(Some(index)) => (Some(index), memory),
                Ok(None) => (None, memory.without_index()),
                Err(problem) => {
                    problems.push(ListsProblem::Unreadable(problem.clone()));
                    (None, memory.without_index().with_error(problem))
                }
            };
            let mut shelved = Shelved::new(entry);
            *shelved.memory_mut() = memory;
            if let Some(index) = index {
                shelved.hold(Arc::new(index));
            }
            shelved
        })
        .collect()
}

fn install_special(special: &Registry, index: &Index) {
    if let Some(blocks) = index.special() {
        special.install(blocks);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fmt::Write;
    use std::io::{self, Read};
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use std::{env, fs};

    use super::{
        Age, CATALOGUE, CatalogueEntry, Command as ListsCommand, Failure, LedgerProblem,
        ListStatus, Lists, ListsProblem, ListsService, ListsSystem, ParseError, SHA_256_BYTES,
        Settings, Shelved, Sources, Trial, TrialAnswer, age, credits, ledger, record, retiring,
    };
    use crate::cache::{FileName, LISTS_SHELF};
    use crate::capture::CaptureEvent;
    use crate::capturing::{CaptureService, Capturing, Command, Feed, Subscription};
    use crate::connectivity::Reach;
    use crate::datagram::{Datagram, Direction};
    use crate::folders::{FolderError, Folders};
    use crate::http::{
        EntityTag, Exchange, FetchError, Header, Headers, HttpsAddress, Incoming, Outgoing,
        RetryAfter, Validators,
    };
    use crate::lists::index::Blocks;
    use crate::lists::refresh::{Index, Refreshed};
    use crate::lists::upkeep::{Memory, Stamp};
    use crate::network::Network;
    use crate::service::tests::{has_settled_within, is_done_within};
    use crate::service::{Changes, Handle, Reply, Sink, start};
    use crate::special::Registry;
    use crate::test_support::fixtures::{CLOUDFLARE, CLOUDFLARE_V6, COUNTRIES, NETWORKS};
    use crate::test_support::{Opening, THIS_COMPUTER};

    #[test]
    fn names_each_row_by_the_catalogue_entry_it_holds() {
        let lists = Lists::holding(vec![
            Shelved::holding(
                entry("cloudflare"),
                Some(Index::Blocks(Blocks::default())),
                false,
            ),
            Shelved::holding(entry("iana"), None, false),
        ]);
        let keys: Vec<&str> = lists.statuses().iter().map(|status| status.key).collect();
        assert_eq!(keys, ["cloudflare", "iana"]);
    }

    #[test]
    fn updates_the_row_a_finished_job_names_by_key() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let mut lists = Lists::holding(vec![
            Shelved::holding(entry("iana"), None, false),
            Shelved::holding(entry("cloudflare"), None, false),
        ]);
        let result = Ok(Refreshed::Changed {
            index: Index::Blocks(Blocks::default()),
            validators: Validators::default(),
            stamp: None,
        });
        let shelved = lists.row_mut("cloudflare").expect("the named list");
        record(shelved, result, &Registry::built_in(), now);
        assert_eq!(lists.row("cloudflare").and_then(Shelved::records), Some(0));
        assert_eq!(lists.row("iana").and_then(Shelved::records), None);
    }

    #[test]
    fn shows_a_built_in_age_only_for_the_four_lists_that_ship_inside_the_program() {
        let built_in: Vec<&str> = CATALOGUE
            .iter()
            .filter(|entry| entry.is_built_in)
            .map(|entry| entry.key)
            .collect();
        assert_eq!(
            built_in,
            ["iana", "cloudflare-warp", "user-country", "origin-asn"]
        );
        for entry in CATALOGUE {
            let expected = if built_in.contains(&entry.key) {
                Age::BuiltIn
            } else {
                Age::NotDownloadedYet
            };
            assert_eq!(age(&Shelved::new(entry)), expected, "{}", entry.key);
        }
    }

    #[test]
    fn credits_exactly_the_lists_whose_license_asks_for_it() {
        let credits = credits();
        assert!(credits.iter().any(|&(owner, credit)| owner == "DB-IP"
            && credit.starts_with("IP Geolocation by DB-IP, https://db-ip.com, under CC BY 4.0")));
        assert!(credits.iter().any(|&(owner, credit)| owner == "APNIC"
            && credit.ends_with("Re-use with attribution permitted.")));
        assert!(
            credits
                .iter()
                .any(|&(owner, credit)| owner == "brianhama" && credit.starts_with("MIT License"))
        );
        assert_eq!(credits.len(), 3);
    }

    const PATIENCE: Duration = crate::test_support::PATIENCE;

    fn entry(key: &str) -> &'static CatalogueEntry<'static> {
        CATALOGUE
            .iter()
            .find(|entry| entry.key == key)
            .expect("a catalogue entry")
    }

    const IANA: &[u8] = b"Address Block,Globally Reachable\n10.0.0.0/8,False\n";
    const MULLVAD: &[u8] = br#"[{"ipv4_addr_in":"45.142.26.2"}]"#;
    const TAG: &str = "\"seven\"";

    #[test]
    fn gives_each_cache_file_a_name_the_shelf_accepts() {
        for name in [LISTS_SHELF, ledger::NAME, ledger::LOCK] {
            assert!(FileName::new(name).is_some(), "{name}");
        }
    }

    type Asked = Arc<Mutex<Vec<(String, Vec<Header>)>>>;

    #[derive(Clone, Copy)]
    enum Hashing {
        Hashes,
        Refuses,
    }

    impl Hashing {
        fn of(self, bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
            match self {
                Self::Hashes => digest(bytes),
                Self::Refuses => None,
            }
        }
    }

    #[derive(Clone)]
    pub(crate) struct Computer {
        root: PathBuf,
        trickles: String,
        panics_on: Option<String>,
        asked: Asked,
        reach: Arc<Mutex<Option<Sink<Reach>>>>,
        reports: Option<Reach>,
        has_no_watch: bool,
        hashing: Hashing,
        can_exchange: bool,
        has_folders: bool,
        folders_problem: Option<String>,
        retry_after: Option<(String, String)>,
    }

    impl Computer {
        pub(crate) fn offline(test: &str) -> Self {
            Self {
                can_exchange: false,
                ..Self::new(test)
            }
        }

        pub(crate) fn new(test: &str) -> Self {
            let root = env::temp_dir().join(format!(
                "sniffer-lists-service-{test}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            Self {
                root,
                trickles: "nothing trickles".to_owned(),
                panics_on: None,
                asked: Arc::default(),
                reach: Arc::default(),
                reports: Some(Reach::Internet),
                has_no_watch: false,
                hashing: Hashing::Hashes,
                can_exchange: true,
                has_folders: true,
                folders_problem: None,
                retry_after: None,
            }
        }

        fn asked(&self) -> Vec<(String, Vec<Header>)> {
            self.asked.lock().expect("the log is readable").clone()
        }

        fn has_rung(&self, reach: Reach) -> bool {
            self.reach
                .lock()
                .expect("the watch is readable")
                .as_ref()
                .is_some_and(|sink| sink.has_delivered(reach))
        }

        fn shelf(&self) -> PathBuf {
            self.root
                .join("Local")
                .join("Sniffer")
                .join("Cache")
                .join("lists")
        }

        fn folders(&self) -> Result<Folders, FolderError> {
            if let Some(problem) = &self.folders_problem {
                return Err(FolderError::Windows(problem.clone()));
            }
            if self.has_folders {
                Ok(Folders::under(
                    &self.root.join("Roaming"),
                    &self.root.join("Local"),
                ))
            } else {
                Err(FolderError::Windows(
                    "Windows knows no local application data folder".to_owned(),
                ))
            }
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "an order takes the system's digest, which can fail"
    )]
    pub(crate) fn digest(bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
        let mut digest = [0; SHA_256_BYTES];
        for (index, byte) in bytes.iter().enumerate() {
            digest[index % SHA_256_BYTES] ^=
                byte.wrapping_add(u8::try_from(index % 251).expect("a small index"));
        }
        Some(digest)
    }

    pub(crate) fn published(bytes: &[u8]) -> Vec<u8> {
        let hex = digest(bytes)
            .expect("a digest")
            .iter()
            .fold(String::new(), |mut hex, byte| {
                let _ = write!(hex, "{byte:02x}");
                hex
            });
        format!("{hex}  file.mmdb\n").into_bytes()
    }

    impl ListsSystem for Computer {
        fn sha256(&self, bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
            self.hashing.of(bytes)
        }
    }

    impl Network for Computer {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            if self.can_exchange {
                Ok(Box::new(Server(self.clone())))
            } else {
                Err("WinHTTP didn't open".to_owned())
            }
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            if self.has_no_watch {
                return None;
            }
            *self.reach.lock().expect("the watch is writable") = Some(changes.clone());
            if let Some(reach) = self.reports {
                changes.has_delivered(reach);
            }
            Some(Box::new(()))
        }
    }

    struct Server(Computer);

    struct Trickle;

    impl Read for Trickle {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_millis(1));
            Ok(bytes.get_mut(..1).map_or(0, |first| {
                first.fill(b'[');
                1
            }))
        }
    }

    impl Exchange for Server {
        fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
            let address = outgoing.address().text().to_owned();
            self.0
                .asked
                .lock()
                .expect("the log is writable")
                .push((address.clone(), outgoing.headers().to_vec()));
            let is_asking = outgoing
                .headers()
                .contains(&Header::IfNoneMatch(EntityTag::of(TAG.to_owned())));
            assert!(
                !self
                    .0
                    .panics_on
                    .as_ref()
                    .is_some_and(|panics| address.contains(panics)),
                "the fetch gave up"
            );
            let (status, body, headers): (u16, Box<dyn Read>, Headers) = if let Some((key, wait)) =
                &self.0.retry_after
                && address.contains(key)
            {
                let headers = Headers {
                    retry_after: Some(RetryAfter::of(wait.clone())),
                    ..Headers::default()
                };
                (429, Box::new(io::empty()), headers)
            } else {
                let (status, body): (u16, Box<dyn Read>) = match address.as_str() {
                    trickling if trickling.contains(self.0.trickles.as_str()) => {
                        (200, Box::new(Trickle))
                    }
                    _ if address.contains("ips-v4") => (200, Box::new(CLOUDFLARE)),
                    _ if address.contains("ips-v6") => (200, Box::new(CLOUDFLARE_V6)),
                    _ if address.contains("example.com/one") => {
                        (200, Box::new(b"10.0.0.0/8\n".as_slice()))
                    }
                    _ if address.contains("example.com/hostile") => (
                        200,
                        Box::new(br#"[{"station":"1.2.3.4\nfake\u001b[31m"}]"#.as_slice()),
                    ),
                    _ if address.contains("example.com/panic") => panic!("the fetch gave up"),
                    _ if address.contains("example.com/none") => {
                        (200, Box::new(b"# nothing\n".as_slice()))
                    }
                    _ if address.contains("iana-ipv4-special") => (200, Box::new(IANA)),
                    _ if address.contains("mullvad") && is_asking => (304, Box::new(io::empty())),
                    _ if address.contains("checksum/user-country.mmdb.sha256") => {
                        (200, Box::new(io::Cursor::new(published(COUNTRIES))))
                    }
                    _ if address.contains("latest/user-country") => (200, Box::new(COUNTRIES)),
                    _ if address.contains("checksum/origin-asn.mmdb.sha256") => {
                        (200, Box::new(io::Cursor::new(published(NETWORKS))))
                    }
                    _ if address.contains("latest/origin-asn") => (200, Box::new(NETWORKS)),
                    _ => (404, Box::new(io::empty())),
                };
                (status, body, Headers::default())
            };
            Ok(Incoming::new(
                status,
                address,
                SystemTime::now(),
                headers,
                body,
            ))
        }
    }

    struct Refresher {
        changes: Changes,
        handle: Handle<ListsService>,
    }

    impl Refresher {
        fn start(
            computer: &Computer,
            subscribe: Box<dyn FnOnce(Sink<Feed>) + Send>,
            stack: Option<usize>,
        ) -> Self {
            Self::start_with(computer, subscribe, stack, Duration::from_millis(20))
        }

        fn start_with(
            computer: &Computer,
            subscribe: Box<dyn FnOnce(Sink<Feed>) + Send>,
            stack: Option<usize>,
            check_every: Duration,
        ) -> Self {
            let changes = Changes::default();
            let special = Arc::new(Registry::built_in());
            let system: Arc<dyn ListsSystem> = Arc::new(computer.clone());
            let network: Arc<dyn Network> = Arc::new(computer.clone());
            let folders = computer.folders();
            let handle = start(
                Lists::default(),
                &changes.doorbell(),
                move |publisher, mailbox| {
                    ListsService::with(
                        publisher,
                        Sources {
                            system,
                            network,
                            folders,
                        },
                        mailbox,
                        subscribe,
                        Settings {
                            special,
                            check_every,
                            stack,
                        },
                    )
                },
            )
            .expect("the refresher starts");
            Self { changes, handle }
        }

        fn has_settled(&self, is_done: impl Fn(&Lists) -> bool) -> bool {
            has_settled_within(&self.changes, &self.handle, PATIENCE, is_done)
        }

        fn status(&self, key: &str) -> ListStatus<'static> {
            self.handle.read(|lists| {
                lists
                    .statuses()
                    .into_iter()
                    .find(|status| status.key == key)
                    .expect("a list")
            })
        }
    }

    fn unsubscribed() -> Box<dyn FnOnce(Sink<Feed>) + Send> {
        Box::new(|_| {})
    }

    #[test]
    fn fetches_what_is_due_at_each_launch() {
        let computer = Computer::new("launch");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        let cloudflare = refresher.status("cloudflare");
        assert_eq!((cloudflare.records, cloudflare.error), (Some(4), None));
        assert!(matches!(cloudflare.age, Age::Updated(_)));
        let nordvpn = refresher.status("nordvpn");
        assert_eq!(nordvpn.age, Age::NotDownloadedYet);
        assert!(matches!(
            nordvpn.error,
            Some(Failure::Fetch(FetchError::Status { code: 404, .. }))
        ));
        let warp = refresher.status("cloudflare-warp");
        assert_eq!(
            (warp.age, warp.records, warp.error),
            (Age::BuiltIn, Some(1), None)
        );
        assert_eq!(refresher.status("iana").records, Some(1));
        assert_eq!(refresher.status("origin-asn").records, Some(1));
        assert_eq!(refresher.status("user-country").records, Some(1));
        let asked = computer.asked();
        assert!(refresher.handle.stop().is_ok());
        let again = Refresher::start(&computer, unsubscribed(), None);
        assert!(again.has_settled(Lists::is_idle));
        assert_eq!(again.status("cloudflare").records, Some(4));
        assert!(again.has_settled(|lists| lists.problem().is_none()));
        let newest = computer.asked()[asked.len()..].to_vec();
        assert!(
            newest.iter().all(|(address, _)| [
                "ips-v4",
                "iana-ipv4-special",
                "user-country",
                "origin-asn"
            ]
            .iter()
            .all(|kept| !address.contains(kept))),
            "{newest:?}"
        );
        assert!(
            newest
                .iter()
                .any(|(address, _)| address.contains("nordvpn")),
            "{newest:?}"
        );
        assert!(computer.has_rung(Reach::Internet));
        assert!(again.handle.has_flushed());
        assert_eq!(computer.asked().len(), asked.len() + newest.len());
        assert!(
            again
                .handle
                .read(|lists| lists.statuses().iter().all(|status| !status.is_fetching))
        );
        assert!(again.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn reads_a_list_whose_file_survives_a_lost_ledger_as_downloaded() {
        let computer = Computer::new("held-without-ledger");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        assert_eq!(refresher.status("cloudflare").records, Some(4));
        assert!(refresher.handle.stop().is_ok());
        fs::remove_file(computer.shelf().join("ledger.tsv")).expect("the ledger is taken");
        let mut offline = computer.clone();
        offline.can_exchange = false;
        let again = Refresher::start(&offline, unsubscribed(), None);
        assert!(again.has_settled(Lists::is_idle));
        let cloudflare = again.status("cloudflare");
        assert_eq!(cloudflare.records, Some(4));
        assert_ne!(cloudflare.age, Age::NotDownloadedYet);
        assert!(again.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn waits_for_windows_to_report_the_network_before_downloading() {
        let computer = Computer {
            reports: None,
            ..Computer::new("waiting-for-network")
        };
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_loaded));
        assert!(!refresher.handle.read(Lists::is_idle));
        assert_eq!(computer.asked(), Vec::new());
        assert!(computer.has_rung(Reach::Internet));
        assert!(refresher.has_settled(Lists::is_idle));
        assert!(
            computer
                .asked()
                .iter()
                .any(|(address, _)| address.contains("ips-v4"))
        );
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn a_wake_with_nothing_to_do_does_not_ring() {
        let computer = Computer {
            has_folders: false,
            ..Computer::new("quiet-pump")
        };
        let refresher =
            Refresher::start_with(&computer, unsubscribed(), None, Duration::from_hours(1));
        assert!(refresher.has_settled(Lists::is_idle));
        assert!(refresher.handle.has_flushed());
        while refresher.changes.has_woken_within(Duration::ZERO) {}
        assert!(computer.has_rung(Reach::Internet));
        assert!(refresher.handle.has_flushed());
        assert!(!refresher.changes.has_woken_within(Duration::ZERO));
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn downloads_without_a_connectivity_watch() {
        let computer = Computer {
            reports: None,
            has_no_watch: true,
            ..Computer::new("no-watch")
        };
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        assert!(
            computer
                .asked()
                .iter()
                .any(|(address, _)| address.contains("ips-v4"))
        );
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn a_failed_list_retries_at_a_launch_without_a_connectivity_watch() {
        let computer = Computer {
            reports: None,
            has_no_watch: true,
            ..Computer::new("no-watch-retry")
        };
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        assert!(matches!(
            refresher.status("nordvpn").error,
            Some(Failure::Fetch(FetchError::Status { code: 404, .. }))
        ));
        let asked = computer.asked().len();
        assert!(refresher.handle.stop().is_ok());
        let again = Refresher::start(&computer, unsubscribed(), None);
        assert!(again.has_settled(Lists::is_idle));
        let newest = computer.asked()[asked..].to_vec();
        assert!(
            newest
                .iter()
                .any(|(address, _)| address.contains("nordvpn")),
            "{newest:?}"
        );
        assert!(again.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn carries_on_when_a_download_thread_stops() {
        let mut computer = Computer::new("download-panic");
        computer.panics_on = Some("cloudflare".to_owned());
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(|lists| {
            let status = |key: &str| {
                lists
                    .statuses()
                    .into_iter()
                    .find(|status| status.key == key)
                    .expect("a list")
            };
            let cloudflare = status("cloudflare");
            lists.is_idle()
                && !cloudflare.is_fetching
                && cloudflare.error == Some(Failure::Fetch(FetchError::Lost))
                && status("user-country").records == Some(1)
        }));
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn retries_what_failed_once_the_network_comes_back() {
        let computer = Computer::new("network");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        let asked = computer.asked().len();
        assert!(computer.has_rung(Reach::Offline));
        assert!(computer.has_rung(Reach::Internet));
        assert!(
            refresher.has_settled(Lists::is_idle)
                && is_done_within(&refresher.changes, PATIENCE, || computer.asked().len()
                    > asked)
        );
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn says_when_sniffers_own_http_stack_will_not_open() {
        let mut computer = Computer::new("stack-will-not-open");
        computer.can_exchange = false;
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(|lists| {
            lists.is_idle()
                && lists.statuses().iter().any(|status| {
                    matches!(status.error, Some(Failure::Fetch(FetchError::Stack(_))))
                })
        }));
        assert_eq!(
            tried(&refresher, "cloudflare", "https://example.com/one"),
            Err(Failure::Fetch(FetchError::Stack(
                "WinHTTP didn't open".to_owned()
            )))
        );
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn says_what_keeps_it_from_refreshing() {
        let mut computer = Computer::new("problems");
        computer.has_folders = false;
        let homeless = Refresher::start(&computer, unsubscribed(), None);
        assert!(homeless.has_settled(|lists| {
            matches!(lists.problem(), Some(ListsProblem::Folder(_)))
                && lists.statuses().len() == CATALOGUE.len()
        }));
        assert!(homeless.handle.stop().is_ok());
        computer.has_folders = true;
        computer.can_exchange = false;
        let offline = Refresher::start(&computer, unsubscribed(), None);
        assert!(offline.has_settled(|lists| {
            lists.is_idle()
                && lists.statuses().iter().any(|status| {
                    matches!(status.error, Some(Failure::Fetch(FetchError::Stack(_))))
                })
        }));
        assert!(offline.handle.stop().is_ok());
        computer.can_exchange = true;
        let _ = fs::remove_dir_all(&computer.root);
        let stackless = Refresher::start(
            &Computer {
                root: computer.root.join("stackless"),
                ..computer.clone()
            },
            unsubscribed(),
            Some(1 << 50),
        );
        assert!(stackless.has_settled(|lists| {
            lists.is_idle()
                && lists
                    .statuses()
                    .iter()
                    .any(|status| matches!(status.error, Some(Failure::Unstarted(_))))
        }));
        assert!(stackless.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn says_when_a_download_thread_will_not_start() {
        let computer = Computer::new("download-will-not-start");
        let refresher = Refresher::start(&computer, unsubscribed(), Some(1 << 50));
        assert!(refresher.has_settled(|lists| {
            lists.is_idle()
                && lists
                    .shelved
                    .iter()
                    .any(|shelved| matches!(shelved.memory().error(), Some(Failure::Unstarted(_))))
        }));
        let error = refresher
            .status("cloudflare")
            .error
            .expect("the failed download says why");
        assert!(matches!(error, Failure::Unstarted(_)), "{error:?}");
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn says_when_the_pc_cannot_hash_a_download() {
        let computer = Computer {
            hashing: Hashing::Refuses,
            ..Computer::new("unhashed-download")
        };
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        for key in ["user-country", "origin-asn"] {
            assert_eq!(
                refresher.status(key).error,
                Some(Failure::Unhashed),
                "{key}"
            );
        }
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn says_when_it_cannot_watch_whether_the_pc_is_online() {
        let computer = Computer {
            has_no_watch: true,
            ..Computer::new("no-watch")
        };
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(|lists| {
            lists.is_idle() && matches!(lists.problem(), Some(ListsProblem::Unwatched))
        }));
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn replaces_a_saved_list_it_cannot_read() {
        let computer = Computer::new("broken-cache");
        fs::create_dir_all(computer.shelf()).expect("the shelf is made");
        let broken = "origin-asn-20200101.mmdb";
        fs::write(computer.shelf().join(broken), b"not a database")
            .expect("the broken file is kept");
        fs::write(
            computer.shelf().join("ledger.tsv"),
            "ledger 1\norigin-asn\t1700000000\t\t\t\t\t\t20200101\n",
        )
        .expect("the ledger is kept");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(|lists| {
            lists.is_idle()
                && lists.statuses().iter().any(|status| {
                    status.key == "origin-asn" && status.records.is_some() && status.error.is_none()
                })
        }));
        let names = shelf_files(&computer);
        assert!(
            names.iter().any(|name| {
                name.starts_with("origin-asn-")
                    && std::path::Path::new(name)
                        .extension()
                        .is_some_and(|extension| extension.eq_ignore_ascii_case("mmdb"))
            }),
            "{names:?}"
        );
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn keeps_a_cache_folder_failure_whole_for_the_screen() {
        let computer = Computer {
            folders_problem: Some("a folder said \u{1b}[31mred".to_owned()),
            ..Computer::new("escaped-problem")
        };
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(|lists| lists.problem().is_some()));
        let problem = refresher.handle.read(|lists| lists.problem().cloned());
        assert!(matches!(
            problem,
            Some(ListsProblem::Folder(FolderError::Windows(reason)))
                if reason == "a folder said \u{1b}[31mred"
        ));
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn says_when_the_lists_ledger_cannot_be_read_and_leaves_it_alone() {
        let computer = Computer::new("unreadable-ledger");
        fs::create_dir_all(computer.shelf().join("ledger.tsv"))
            .expect("a folder where the ledger belongs");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        let problem = refresher.handle.read(|lists| lists.problem().cloned());
        let is_ledger = matches!(
            problem,
            Some(ListsProblem::Ledger(
                LedgerProblem::Read(_) | LedgerProblem::Unreadable(_)
            ))
        );
        assert!(is_ledger, "{problem:?}");
        assert!(computer.shelf().join("ledger.tsv").is_dir());
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn says_when_the_lists_ledger_cannot_be_saved() {
        let computer = Computer::new("unsaveable-ledger");
        fs::create_dir_all(computer.shelf().join(ledger::LOCK))
            .expect("a folder where the ledger lock belongs");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(|lists| lists.problem().is_some() && lists.is_idle()));
        let problem = refresher.handle.read(|lists| lists.problem().cloned());
        assert!(matches!(problem, Some(ListsProblem::Ledger(_))));
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn waits_for_the_retry_after_a_list_server_sends() {
        let mut computer = Computer::new("retry-after");
        computer.retry_after = Some(("cloudflare".to_owned(), "120".to_owned()));
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(
            refresher.has_settled(|lists| lists.statuses().iter().any(|status| {
                status.key == "cloudflare" && !status.is_fetching && status.error.is_some()
            }))
        );
        let retry = refresher
            .handle
            .read(|lists| {
                lists
                    .row("cloudflare")
                    .and_then(|shelved| shelved.memory().retry())
            })
            .expect("the list waits to retry");
        let now = SystemTime::now();
        let not_before = retry.not_before();
        assert!(
            not_before >= now + Duration::from_secs(100),
            "{not_before:?}"
        );
        assert!(
            not_before <= now + Duration::from_secs(130),
            "{not_before:?}"
        );
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn joins_every_problem_it_is_given() {
        let one = ListsProblem::Unwatched;
        assert_eq!(super::problem(&[]), None);
        assert_eq!(
            super::problem(std::slice::from_ref(&one)),
            Some(one.clone())
        );
        let many = super::problem(&[one.clone(), ListsProblem::Folder(FolderError::Unnamed)]);
        assert_eq!(
            many,
            Some(ListsProblem::Many(vec![
                one,
                ListsProblem::Folder(FolderError::Unnamed)
            ]))
        );
    }

    #[test]
    fn keeps_a_lists_ledger_from_a_newer_sniffer() {
        let computer = Computer::new("newer-ledger");
        fs::create_dir_all(computer.shelf()).expect("the shelf is made");
        let ledger = b"ledger 2\nmullvad\t1700000000\t\n";
        fs::write(computer.shelf().join("ledger.tsv"), ledger).expect("the ledger is kept");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        let problem = refresher.handle.read(|lists| lists.problem().cloned());
        let is_ledger = matches!(
            problem,
            Some(ListsProblem::Ledger(
                LedgerProblem::Read(_) | LedgerProblem::Unreadable(_)
            ))
        );
        assert!(is_ledger, "{problem:?}");
        assert_eq!(
            fs::read(computer.shelf().join("ledger.tsv")).expect("the ledger is kept"),
            ledger
        );
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn waits_for_a_capture_to_stop_before_a_large_download_and_stops_one_when_it_starts() {
        let changes = Changes::default();
        let computer = crate::test_support::TestCapture::with(
            vec![crate::test_support::wi_fi()],
            Opening::Delivers(vec![CaptureEvent::Datagram(Datagram {
                ports: crate::datagram::Ports {
                    local: 3074,
                    remote: 3074,
                },
                remote: Ipv4Addr::new(185, 56, 65, 22).into(),
                reading: crate::datagram::AddressReading::Ipv4Header,
                local: THIS_COMPUTER.into(),
                hardware: None,
                direction: Direction::Received,
                bytes: 120,
                time: SystemTime::now(),
            })]),
        );
        let capture = start(
            Capturing::default(),
            &changes.doorbell(),
            move |publisher, mailbox| {
                CaptureService::new(
                    publisher,
                    Box::new(computer),
                    mailbox,
                    Arc::new(Registry::built_in()),
                )
            },
        )
        .expect("the capture starts");
        assert!(capture.has_sent(Command::start()));
        assert!(is_done_within(&changes, PATIENCE, || capture.read(
            |capturing| matches!(
                capturing.state(),
                crate::capturing::CaptureState::Capturing { .. }
            )
        )));
        let mut computer = Computer::new("capture");
        computer.trickles = "ipverse".to_owned();
        let commands = capture.commands();
        let refresher = Refresher::start(
            &computer,
            Box::new(move |sink| {
                assert!(commands.has_subscribed(Subscription::Feed(sink)));
            }),
            None,
        );
        assert!(refresher.has_settled(Lists::is_idle));
        let waiting = refresher.status("ipverse");
        assert_eq!((waiting.is_fetching, waiting.error), (false, None));
        assert!(capture.has_sent(Command::Stop));
        assert!(is_done_within(&refresher.changes, PATIENCE, || computer
            .asked()
            .iter()
            .any(|(address, _)| address.contains("ipverse"))));
        assert!(capture.has_sent(Command::start()));
        assert!(refresher.has_settled(|lists| lists.is_idle()
            && lists.statuses().iter().any(|status| status.key == "ipverse"
                && !status.is_fetching
                && status.error == Some(Failure::Stopped))));
        assert!(capture.has_sent(Command::Stop));
        assert!(refresher.has_settled(|lists| {
            lists
                .statuses()
                .iter()
                .any(|status| status.key == "ipverse" && status.is_fetching)
        }));
        assert!(refresher.handle.stop().is_ok());
        assert!(capture.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn asks_whether_a_list_due_again_changed_and_keeps_it_when_it_did_not() {
        let computer = Computer::new("unchanged");
        fs::create_dir_all(computer.shelf()).expect("the shelf is made");
        fs::write(computer.shelf().join("mullvad"), MULLVAD).expect("the list is kept");
        fs::write(
            computer.shelf().join("ledger.tsv"),
            ledger::encode([(
                "mullvad",
                &Memory::new(
                    Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
                    Validators::parse(Some(TAG.to_owned()), None),
                    None,
                    None,
                    None,
                ),
            )]),
        )
        .expect("the ledger is kept");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        let mullvad = refresher.status("mullvad");
        assert_eq!((mullvad.records, mullvad.error), (Some(1), None));
        assert!(
            matches!(mullvad.age, Age::Updated(updated) if updated > UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        );
        assert!(computer.asked().iter().any(|(address, headers)| {
            address.contains("mullvad")
                && headers.contains(&Header::IfNoneMatch(EntityTag::of(TAG.to_owned())))
        }));
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    fn shelf_files(computer: &Computer) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(computer.shelf())
            .expect("the shelf reads")
            .map(|entry| entry.expect("an entry"))
            .filter(|entry| entry.file_type().expect("a file type").is_file())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.ends_with(".partial"))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn retires_only_the_file_the_new_stamp_replaces() {
        let origin = CATALOGUE
            .iter()
            .find(|entry| entry.key == "origin-asn")
            .expect("a list");
        let index = origin
            .kind
            .parse(NETWORKS.to_vec())
            .expect("the list parses");
        let changed = Ok(Refreshed::Changed {
            index,
            validators: Validators::default(),
            stamp: Some(Stamp::Day("20261108".to_owned())),
        });
        assert_eq!(
            retiring(origin, Some(&Stamp::Day("20261107".to_owned())), &changed),
            FileName::new("origin-asn-20261107.mmdb")
        );
        assert_eq!(
            retiring(origin, Some(&Stamp::Day("20261108".to_owned())), &changed),
            None
        );
        assert_eq!(retiring(origin, None, &changed), None);
        assert_eq!(
            retiring(
                origin,
                Some(&Stamp::Day("20261107".to_owned())),
                &Ok(Refreshed::Unchanged)
            ),
            None
        );
        let failed: Result<Refreshed, Failure> = Err(Failure::Stopped);
        assert_eq!(
            retiring(origin, Some(&Stamp::Day("20261107".to_owned())), &failed),
            None
        );
    }

    #[test]
    fn keeps_the_list_files_when_it_cannot_read_the_ledger() {
        let computer = Computer::new("unreadable-ledger");
        fs::create_dir_all(computer.shelf()).expect("the shelf is made");
        let dated = "origin-asn-20200101.mmdb";
        fs::write(computer.shelf().join(dated), NETWORKS).expect("the dated list is kept");
        fs::create_dir(computer.shelf().join("ledger.tsv")).expect("the ledger cannot be read");
        let mut offline = computer.clone();
        offline.can_exchange = false;
        let refresher = Refresher::start(&offline, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        assert!(shelf_files(&computer).contains(&dated.to_owned()));
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn a_start_sweeps_the_partial_files_a_killed_run_left() {
        let computer = Computer::new("start-sweep");
        fs::create_dir_all(computer.shelf()).expect("the shelf is made");
        let leftover = computer
            .shelf()
            .join("origin-asn-20200101.mmdb.4242-7.partial");
        fs::write(&leftover, b"half").expect("a leftover");
        let mut offline = computer.clone();
        offline.can_exchange = false;
        let refresher = Refresher::start(&offline, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        assert!(
            !leftover.exists(),
            "the partial file is swept at the service start"
        );
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn sweeps_only_the_files_the_ledger_does_not_name() {
        let computer = Computer::new("sweep");
        fs::create_dir_all(computer.shelf()).expect("the shelf is made");
        let kept = "origin-asn-20200101.mmdb";
        let stray = "origin-asn-20190101.mmdb";
        fs::write(computer.shelf().join(kept), NETWORKS).expect("the named list is kept");
        fs::write(computer.shelf().join(stray), NETWORKS).expect("the stray list is kept");
        fs::write(
            computer.shelf().join("ledger.tsv"),
            "origin-asn\t1700000000\t\t\t\t\t\t20200101\n",
        )
        .expect("the ledger is kept");
        let mut offline = computer.clone();
        offline.can_exchange = false;
        let refresher = Refresher::start(&offline, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        let names = shelf_files(&computer);
        assert!(names.contains(&kept.to_owned()), "{names:?}");
        assert!(!names.contains(&stray.to_owned()), "{names:?}");
        assert!(names.contains(&"ledger.tsv".to_owned()), "{names:?}");
        assert!(names.contains(&"ledger.lock".to_owned()), "{names:?}");
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn a_second_sniffer_leaves_the_files_the_ledger_does_not_name() {
        let computer = Computer::new("second-sniffer-sweep");
        fs::create_dir_all(computer.shelf()).expect("the shelf is made");
        fs::write(
            computer.shelf().join("ledger.tsv"),
            "origin-asn\t1700000000\t\t\t\t\t\t20200101\n",
        )
        .expect("the ledger is kept");
        let mut offline = computer.clone();
        offline.can_exchange = false;
        let first = Refresher::start(&offline, unsubscribed(), None);
        assert!(first.has_settled(Lists::is_idle));
        let stray = "origin-asn-20190101.mmdb";
        fs::write(computer.shelf().join(stray), NETWORKS).expect("the stray list is kept");
        let second = Refresher::start(&offline, unsubscribed(), None);
        assert!(second.has_settled(Lists::is_idle));
        assert!(shelf_files(&computer).contains(&stray.to_owned()));
        assert!(second.handle.stop().is_ok());
        assert!(first.handle.stop().is_ok());
        let third = Refresher::start(&offline, unsubscribed(), None);
        assert!(third.has_settled(Lists::is_idle));
        assert!(!shelf_files(&computer).contains(&stray.to_owned()));
        assert!(third.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn retires_the_old_list_once_the_ledger_names_the_new_one() {
        let computer = Computer::new("retire");
        fs::create_dir_all(computer.shelf()).expect("the shelf is made");
        let old = "origin-asn-20200101.mmdb";
        fs::write(computer.shelf().join(old), NETWORKS).expect("the old list is kept");
        fs::write(
            computer.shelf().join("ledger.tsv"),
            "origin-asn\t1700000000\t\t\t\t\t\t20200101\n",
        )
        .expect("the ledger is kept");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(|lists| {
            lists.is_idle()
                && lists.statuses().iter().any(|status| {
                    status.key == "origin-asn"
                        && matches!(status.age, Age::Updated(confirmed)
                            if confirmed > UNIX_EPOCH + Duration::from_secs(1_700_000_000))
                })
        }));
        let names = shelf_files(&computer);
        assert!(!names.contains(&old.to_owned()), "{names:?}");
        let new = names
            .iter()
            .find(|name| name.starts_with("origin-asn-"))
            .expect("the new file is kept");
        let stamp = new
            .trim_start_matches("origin-asn-")
            .trim_end_matches(".mmdb");
        let ledger =
            fs::read_to_string(computer.shelf().join("ledger.tsv")).expect("the ledger is saved");
        let line = ledger
            .lines()
            .find(|line| line.starts_with("origin-asn\t"))
            .expect("the ledger names the list");
        assert!(line.ends_with(stamp), "{line}");
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn keeps_the_old_list_until_the_ledger_names_the_new_one() {
        let computer = Computer {
            reports: Some(Reach::Offline),
            ..Computer::new("swap")
        };
        fs::create_dir_all(computer.shelf()).expect("the shelf is made");
        let old = "origin-asn-20200101.mmdb";
        fs::write(computer.shelf().join(old), NETWORKS).expect("the old list is kept");
        let not_before = (SystemTime::now() + Duration::from_hours(1))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        fs::write(
            computer.shelf().join("ledger.tsv"),
            format!("origin-asn\t1700000000\t\t\t1\t{not_before}\t\t20200101\n"),
        )
        .expect("the ledger is kept");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        let ledger = computer.shelf().join("ledger.tsv");
        fs::remove_file(&ledger).expect("the ledger is taken");
        fs::create_dir(&ledger).expect("the ledger cannot be written");
        assert!(computer.has_rung(Reach::Offline));
        assert!(computer.has_rung(Reach::Internet));
        assert!(refresher.has_settled(|lists| {
            lists
                .problem()
                .is_some_and(|problem| matches!(problem, ListsProblem::Ledger(_)))
                && lists.statuses().iter().any(|status| {
                    status.key == "origin-asn"
                        && matches!(status.age, Age::Updated(confirmed)
                            if confirmed > UNIX_EPOCH + Duration::from_secs(1_700_000_000))
                })
        }));
        let names = shelf_files(&computer);
        assert!(
            names.iter().any(|name| name == old),
            "the old list is gone when the ledger still names it: {names:?}"
        );
        let new = names
            .iter()
            .find(|name| name.starts_with("origin-asn-") && *name != old)
            .expect("the new file is kept")
            .clone();
        assert!(refresher.handle.stop().is_ok());
        fs::remove_dir(&ledger).expect("the ledger folder is taken");
        fs::write(&ledger, "origin-asn\t1700000000\t\t\t\t\t\t20200101\n")
            .expect("the ledger is back");
        let mut offline = computer.clone();
        offline.can_exchange = false;
        let again = Refresher::start(&offline, unsubscribed(), None);
        assert!(again.has_settled(Lists::is_idle));
        assert_eq!(again.status("origin-asn").records, Some(1));
        let names = shelf_files(&computer);
        assert!(names.contains(&old.to_owned()), "{names:?}");
        assert!(!names.contains(&new), "{names:?}");
        assert!(again.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    fn tried(refresher: &Refresher, key: &str, from: &str) -> Result<usize, Failure> {
        let (reply, _) = Reply::channel(TrialAnswer::Stopped);
        assert!(refresher.handle.has_sent(ListsCommand::Try {
            key: key.to_owned(),
            from: HttpsAddress::parse(from).expect("an HTTPS address"),
            reply,
        }));
        assert!(refresher.has_settled(|lists| {
            lists
                .trial()
                .is_some_and(|trial| trial.key == key && trial.from.text() == from)
        }));
        refresher
            .handle
            .read(|lists| lists.trial().map(|trial| trial.outcome.clone()))
            .expect("a trial")
    }

    #[test]
    fn tries_a_list_from_another_address_without_keeping_it() {
        let computer = Computer::new("trial");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        assert_eq!(
            tried(
                &refresher,
                "cloudflare",
                "https://www.cloudflare.com/ips-v4"
            ),
            Ok(4)
        );
        assert_eq!(
            tried(&refresher, "cloudflare", "https://example.com/none"),
            Err(Failure::Empty)
        );
        assert_eq!(
            tried(&refresher, "cloudflare", "https://example.com/one"),
            Err(Failure::TooFew {
                records: 1,
                held: 4,
            })
        );
        assert!(
            tried(&refresher, "origin-asn", "https://example.com/one")
                .is_err_and(|reason| matches!(reason, Failure::NoTrial(_)))
        );
        assert!(
            tried(&refresher, "azure", "https://example.com/none")
                .is_err_and(|reason| matches!(reason, Failure::Unparsed(_)))
        );
        assert_eq!(
            tried(&refresher, "nordvpn", "https://example.com/hostile"),
            Err(Failure::Unparsed(ParseError::NotAnAddress(
                "1.2.3.4\nfake\u{1b}[31m".to_owned()
            )))
        );
        assert_eq!(
            tried(&refresher, "nothing", "https://example.com/one"),
            Err(Failure::UnknownList("nothing".to_owned()))
        );
        assert_eq!(
            tried(&refresher, "cloudflare", "https://example.com/panic"),
            Err(Failure::ThreadStopped)
        );
        assert_eq!(refresher.status("cloudflare").records, Some(4));
        assert!(refresher.handle.stop().is_ok());
        let mut offline = computer.clone();
        offline.can_exchange = false;
        let unreachable = Refresher::start(&offline, unsubscribed(), None);
        assert!(unreachable.has_settled(Lists::is_idle));
        assert_eq!(
            tried(&unreachable, "cloudflare", "https://example.com/one"),
            Err(Failure::Fetch(FetchError::Stack(
                "WinHTTP didn't open".to_owned()
            )))
        );
        assert!(unreachable.handle.stop().is_ok());
        let stackless = Refresher::start(&offline, unsubscribed(), Some(1 << 50));
        assert!(stackless.has_settled(Lists::is_idle));
        assert!(
            tried(&stackless, "cloudflare", "https://example.com/one")
                .is_err_and(|reason| matches!(reason, Failure::Unstarted(_)))
        );
        assert!(stackless.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }

    #[test]
    fn answers_each_trial_with_its_own_result() {
        let computer = Computer::new("trial-answers");
        let refresher = Refresher::start(&computer, unsubscribed(), None);
        assert!(refresher.has_settled(Lists::is_idle));
        let (first_reply, first_answer) = Reply::channel(TrialAnswer::Stopped);
        let (second_reply, second_answer) = Reply::channel(TrialAnswer::Stopped);
        assert!(refresher.handle.has_sent(ListsCommand::Try {
            key: "cloudflare".to_owned(),
            from: HttpsAddress::parse("https://example.com/one").expect("an HTTPS address"),
            reply: first_reply,
        }));
        assert!(refresher.handle.has_sent(ListsCommand::Try {
            key: "cloudflare".to_owned(),
            from:
                HttpsAddress::parse("https://www.cloudflare.com/ips-v4").expect("an HTTPS address"),
            reply: second_reply,
        }));
        assert_eq!(
            first_answer.recv_timeout(PATIENCE),
            Ok(TrialAnswer::Tried(Trial {
                key: "cloudflare".to_owned(),
                from: HttpsAddress::parse("https://example.com/one").expect("an HTTPS address"),
                outcome: Err(Failure::TooFew {
                    records: 1,
                    held: 4,
                }),
            }))
        );
        assert_eq!(
            second_answer.recv_timeout(PATIENCE),
            Ok(TrialAnswer::Tried(Trial {
                key: "cloudflare".to_owned(),
                from: HttpsAddress::parse("https://www.cloudflare.com/ips-v4")
                    .expect("an HTTPS address"),
                outcome: Ok(4),
            }))
        );
        assert!(refresher.handle.stop().is_ok());
        let _ = fs::remove_dir_all(&computer.root);
    }
}
