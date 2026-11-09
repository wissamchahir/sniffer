#[cfg(windows)]
mod windows;

use std::fmt;
use std::net::IpAddr;
use std::num::ParseIntError;
use std::str::FromStr;
use std::sync::Arc;

use crate::adapter::{
    Absence, Adapter, AdapterId, CaptureAdapter, Choice, ListFailure, Origin, choose, chosen,
    console, find,
};
use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, Statistics, Unopened};
use crate::datagram::{Datagram, Unread};
use crate::devices::Devices;
use crate::npcap::{Npcap, NpcapProblem};
use crate::peers::{Admission, PacketsBeforeConsoleSent, Peers, Roster};
use crate::recording::{Opening, RunLifecycle, RunStatistics};
use crate::service::{Cancel, Commands, Handle, Mailbox, Moment, Publisher, Reply, Service, Sink};
use crate::special::Registry;

#[cfg(windows)]
pub use windows::WindowsCapture;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Generation(u64);

impl Generation {
    fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    fn run(self) -> RunNumber {
        RunNumber(self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunNumber(u64);

impl RunNumber {
    #[must_use]
    pub const fn of(number: u64) -> Self {
        Self(number)
    }
}

impl fmt::Display for RunNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for RunNumber {
    type Err = ParseIntError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse::<u64>().map(Self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub number: RunNumber,
    pub adapter: CaptureAdapter,
}

impl Run {
    #[must_use]
    pub fn opening(&self) -> Opening {
        Opening {
            run: self.number,
            origin: self.adapter.origin,
            network: self.adapter.network,
            adapter: self.adapter.id(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureState {
    Stopped,
    Capturing {
        run: Run,
        statistics: Option<Statistics>,
    },
    Paused {
        run: Run,
    },
    Failed {
        run: Run,
        reason: CaptureFailure,
    },
}

impl CaptureState {
    #[must_use]
    pub fn run(&self) -> Option<&Run> {
        match self {
            Self::Stopped => None,
            Self::Capturing { run, .. } | Self::Paused { run } | Self::Failed { run, .. } => {
                Some(run)
            }
        }
    }

    #[must_use]
    pub fn live_run(&self) -> Option<&Run> {
        match self {
            Self::Capturing { run, .. } => Some(run),
            Self::Stopped | Self::Paused { .. } | Self::Failed { .. } => None,
        }
    }

    #[must_use]
    pub fn statistics(&self) -> Option<Statistics> {
        match self {
            Self::Capturing { statistics, .. } => *statistics,
            Self::Stopped | Self::Paused { .. } | Self::Failed { .. } => None,
        }
    }

    #[must_use]
    pub fn failure(&self) -> Option<&CaptureFailure> {
        match self {
            Self::Failed { reason, .. } => Some(reason),
            Self::Stopped | Self::Capturing { .. } | Self::Paused { .. } => None,
        }
    }

    #[must_use]
    pub fn is_over(&self) -> bool {
        matches!(self, Self::Stopped | Self::Failed { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Unchecked,
    Found(CaptureAdapter),
    Absent(Absence),
    Unlisted(ListFailure),
}

impl Source {
    #[must_use]
    pub fn is_listed(&self) -> bool {
        matches!(self, Self::Found(_) | Self::Absent(_))
    }

    #[must_use]
    pub fn is_found(&self) -> bool {
        matches!(self, Self::Found(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closing {
    pub run: RunNumber,
    pub statistics: Option<Statistics>,
}

impl Closing {
    pub(crate) fn run_statistics(&self) -> Option<RunStatistics> {
        Some(RunStatistics {
            run: self.run,
            statistics: self.statistics?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Feed {
    Started(Run),
    Resumed(Run),
    Datagram(Datagram),
    Paused(Closing),
    Closed(Closing),
}

impl Feed {
    #[must_use]
    pub fn run_lifecycle(&self) -> Option<RunLifecycle> {
        match self {
            Self::Started(_) => Some(RunLifecycle::Started),
            Self::Resumed(_) => Some(RunLifecycle::Resumed),
            Self::Paused(_) => Some(RunLifecycle::Paused),
            Self::Closed(_) => Some(RunLifecycle::Closed),
            Self::Datagram(_) => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Transition {
    Opened { run: Run, is_new_list: bool },
    Paused(Closing),
    Closed(Closing),
}

impl Transition {
    fn feed(&self) -> Feed {
        match self {
            Self::Opened {
                run,
                is_new_list: true,
            } => Feed::Started(run.clone()),
            Self::Opened {
                run,
                is_new_list: false,
            } => Feed::Resumed(run.clone()),
            Self::Paused(closing) => Feed::Paused(closing.clone()),
            Self::Closed(closing) => Feed::Closed(closing.clone()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartRefusal {
    Stopped,
    Unchecked,
    Npcap(NpcapProblem),
    NoAutomaticAdapter,
    UnknownAdapter(AdapterId),
    AdapterWithoutAddress(AdapterId),
    Unlisted(ListFailure),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartAnswer {
    Started(Run),
    Refused(StartRefusal),
}

pub enum Subscription {
    Feed(Sink<Feed>),
    History(Sink<Feed>),
    Peers(Sink<IpAddr>),
}

pub enum Command {
    Choose(Choice),
    Start(Reply<StartAnswer>),
    Stop,
    Settle(Sink<()>),
    CheckNpcap,
    Subscribe(Subscription),
}

#[cfg(test)]
impl Command {
    pub(crate) fn start() -> Self {
        let (reply, _) = Reply::channel(StartAnswer::Refused(StartRefusal::Stopped));
        Self::Start(reply)
    }
}

pub enum Event {
    AddressesChanged,
    Captured { run: RunNumber, event: CaptureEvent },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listing {
    adapters: Vec<Adapter>,
    internet_address: Option<IpAddr>,
}

impl Listing {
    fn is_holding(&self, adapter: &CaptureAdapter) -> bool {
        match adapter.origin {
            Origin::ThisComputer | Origin::Chosen => {
                find(&self.adapters, adapter, self.internet_address).is_some_and(|found| {
                    found.name == adapter.name && found.network == adapter.network
                })
            }
            Origin::Console(_) => adapter.is_listed(&self.adapters),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Environment {
    Unchecked,
    Broken(NpcapProblem),
    Detected(Npcap),
    Listed { npcap: Npcap, listing: Listing },
    Unlisted { npcap: Npcap, reason: ListFailure },
}

impl Environment {
    fn npcap(&self) -> Option<Result<Npcap, NpcapProblem>> {
        match self {
            Self::Unchecked => None,
            Self::Broken(problem) => Some(Err(*problem)),
            Self::Detected(npcap) | Self::Listed { npcap, .. } | Self::Unlisted { npcap, .. } => {
                Some(Ok(*npcap))
            }
        }
    }

    fn listing(&self) -> Option<&Listing> {
        match self {
            Self::Listed { listing, .. } => Some(listing),
            Self::Unchecked | Self::Broken(_) | Self::Detected(_) | Self::Unlisted { .. } => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capturing {
    environment: Environment,
    is_following_adapters: bool,
    choice: Choice,
    state: CaptureState,
    roster: Roster,
    unread_ipv6: u64,
    unread_teredo: u64,
    last_run: Generation,
    feeds_sent: u64,
}

impl Default for Capturing {
    fn default() -> Self {
        Self {
            environment: Environment::Unchecked,
            is_following_adapters: false,
            choice: Choice::Automatic,
            state: CaptureState::Stopped,
            roster: Roster::default(),
            unread_ipv6: 0,
            unread_teredo: 0,
            last_run: Generation::default(),
            feeds_sent: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub npcap: Option<Result<Npcap, NpcapProblem>>,
    pub source: Source,
    pub is_following_adapters: bool,
    pub offer: Option<CaptureAdapter>,
    pub state: CaptureState,
    pub peer_count: usize,
    pub packets_before_console_sent: u64,
    pub addresses_before_console_sent: usize,
    pub left_out: u64,
    pub unread_ipv6: u64,
    pub unread_teredo: u64,
}

impl Capturing {
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            npcap: self.npcap(),
            source: self.source(),
            is_following_adapters: self.is_following_adapters(),
            offer: self.offer(),
            state: self.state().clone(),
            peer_count: self.peers().count(),
            packets_before_console_sent: self.packets_before_console_sent().packets(),
            addresses_before_console_sent: self.packets_before_console_sent().addresses(),
            left_out: self.left_out(),
            unread_ipv6: self.unread_ipv6(),
            unread_teredo: self.unread_teredo(),
        }
    }

    #[must_use]
    pub fn npcap(&self) -> Option<Result<Npcap, NpcapProblem>> {
        self.environment.npcap()
    }

    #[must_use]
    pub fn state(&self) -> &CaptureState {
        &self.state
    }

    #[must_use]
    pub fn peers(&self) -> &Peers {
        self.roster.peers()
    }

    #[must_use]
    pub fn devices(&self) -> &Devices {
        self.roster.devices()
    }

    #[must_use]
    pub fn packets_before_console_sent(&self) -> &PacketsBeforeConsoleSent {
        self.roster.packets_before_console_sent()
    }

    #[must_use]
    pub fn left_out(&self) -> u64 {
        self.roster.left_out()
    }

    #[must_use]
    pub fn unread_ipv6(&self) -> u64 {
        self.unread_ipv6
    }

    #[must_use]
    pub fn unread_teredo(&self) -> u64 {
        self.unread_teredo
    }

    #[must_use]
    pub fn feeds_sent(&self) -> u64 {
        self.feeds_sent
    }

    fn sent_feed(&mut self) {
        self.feeds_sent = self.feeds_sent.saturating_add(1);
    }

    fn sent_feeds(&mut self, count: usize) {
        self.feeds_sent = self.feeds_sent.saturating_add(count as u64);
    }

    #[must_use]
    pub fn is_following_adapters(&self) -> bool {
        self.is_following_adapters
    }

    #[must_use]
    pub fn choice(&self) -> &Choice {
        &self.choice
    }

    #[must_use]
    pub fn adapters(&self) -> &[Adapter] {
        match self.environment.listing() {
            Some(listing) => &listing.adapters,
            None => &[],
        }
    }

    #[must_use]
    pub fn automatic(&self) -> Option<CaptureAdapter> {
        self.environment
            .listing()
            .and_then(|listing| choose(&listing.adapters, listing.internet_address))
    }

    #[must_use]
    pub fn source(&self) -> Source {
        match &self.environment {
            Environment::Listed { listing, .. } => match &self.choice {
                Choice::Automatic => choose(&listing.adapters, listing.internet_address)
                    .map_or(Source::Absent(Absence::NoAdapter), Source::Found),
                Choice::Chosen(id) => match chosen(&listing.adapters, id) {
                    Ok(adapter) => Source::Found(adapter),
                    Err(absence) => Source::Absent(absence),
                },
            },
            Environment::Unlisted { reason, .. } => Source::Unlisted(reason.clone()),
            Environment::Unchecked | Environment::Broken(_) | Environment::Detected(_) => {
                Source::Unchecked
            }
        }
    }

    #[must_use]
    pub fn can_start(&self) -> bool {
        self.startable().is_ok()
    }

    #[must_use]
    pub fn is_settled(&self) -> bool {
        !matches!(
            &self.environment,
            Environment::Unchecked | Environment::Detected(_)
        )
    }

    #[must_use]
    pub fn start_refusal(&self) -> Option<StartRefusal> {
        self.startable().err()
    }

    fn startable(&self) -> Result<CaptureAdapter, StartRefusal> {
        match self.source() {
            Source::Found(adapter) => Ok(adapter),
            Source::Absent(absence) => Err(match absence {
                Absence::NoAdapter => StartRefusal::NoAutomaticAdapter,
                Absence::UnknownAdapter(id) => StartRefusal::UnknownAdapter(id),
                Absence::NoAddress(id) => StartRefusal::AdapterWithoutAddress(id),
            }),
            Source::Unlisted(reason) => Err(StartRefusal::Unlisted(reason)),
            Source::Unchecked => Err(match self.environment.npcap() {
                Some(Err(problem)) => StartRefusal::Npcap(problem),
                _ => StartRefusal::Unchecked,
            }),
        }
    }

    #[must_use]
    pub fn offer(&self) -> Option<CaptureAdapter> {
        let (CaptureState::Capturing { run, .. } | CaptureState::Paused { run }) = &self.state
        else {
            return None;
        };
        let listing = self.environment.listing()?;
        (run.adapter.origin == Origin::ThisComputer)
            .then(|| console(&listing.adapters))
            .flatten()
    }

    pub(crate) fn choose(&mut self, choice: Choice) {
        self.choice = choice;
    }

    pub(crate) fn follow_adapters(&mut self, is_following: bool) {
        self.is_following_adapters = is_following;
    }

    #[cfg(test)]
    pub(crate) fn hold_peers(&mut self, limit: usize) {
        self.roster = Roster::holding(limit);
    }

    pub(crate) fn detected(&mut self, detection: Result<Npcap, NpcapProblem>) {
        self.environment = match detection {
            Ok(npcap) => Environment::Detected(npcap),
            Err(problem) => Environment::Broken(problem),
        };
    }

    fn closing(&self) -> Option<Closing> {
        match &self.state {
            CaptureState::Stopped
            | CaptureState::Failed {
                reason: CaptureFailure::Unopened(_),
                ..
            } => None,
            CaptureState::Capturing { run, statistics } => Some(Closing {
                run: run.number,
                statistics: *statistics,
            }),
            CaptureState::Paused { run } | CaptureState::Failed { run, .. } => Some(Closing {
                run: run.number,
                statistics: None,
            }),
        }
    }

    fn close(&mut self) -> Vec<Transition> {
        let closing = self.closing();
        self.state = CaptureState::Stopped;
        closing.into_iter().map(Transition::Closed).collect()
    }

    #[cfg(test)]
    pub(crate) fn start(&mut self) -> Vec<Transition> {
        self.start_run().1
    }

    pub(crate) fn start_run(&mut self) -> (StartAnswer, Vec<Transition>) {
        let adapter = match self.startable() {
            Ok(adapter) => adapter,
            Err(refusal) => return (StartAnswer::Refused(refusal), Vec::new()),
        };
        let mut transitions = self.close();
        self.roster = Roster::default();
        self.unread_ipv6 = 0;
        self.unread_teredo = 0;
        let run = self.next_run(adapter);
        self.state = CaptureState::Capturing {
            run: run.clone(),
            statistics: None,
        };
        transitions.push(Transition::Opened {
            run: run.clone(),
            is_new_list: true,
        });
        (StartAnswer::Started(run), transitions)
    }

    pub(crate) fn stop(&mut self) -> Vec<Transition> {
        self.close()
    }

    pub(crate) fn listed(&mut self, listing: Result<Listing, ListFailure>) -> Vec<Transition> {
        let Some(Ok(npcap)) = self.environment.npcap() else {
            return Vec::new();
        };
        let listing = match listing {
            Ok(listing) => listing,
            Err(reason) => {
                self.environment = Environment::Unlisted { npcap, reason };
                return Vec::new();
            }
        };
        let mut transitions = Vec::new();
        match &self.state {
            CaptureState::Capturing { run, statistics } if !listing.is_holding(&run.adapter) => {
                let closing = Closing {
                    run: run.number,
                    statistics: *statistics,
                };
                let held = run.clone();
                if let Some(adapter) =
                    find(&listing.adapters, &held.adapter, listing.internet_address)
                {
                    let next = self.next_run(adapter);
                    self.state = CaptureState::Capturing {
                        run: next.clone(),
                        statistics: None,
                    };
                    transitions.push(Transition::Paused(closing));
                    transitions.push(Transition::Opened {
                        run: next,
                        is_new_list: false,
                    });
                } else {
                    self.state = CaptureState::Paused { run: held };
                    transitions.push(Transition::Paused(closing));
                }
            }
            CaptureState::Failed { run, reason } if !listing.is_holding(&run.adapter) => {
                let held = run.clone();
                let is_new_list = matches!(reason, CaptureFailure::Unopened(_));
                match find(&listing.adapters, &held.adapter, listing.internet_address) {
                    Some(adapter) => {
                        let next = self.next_run(adapter);
                        self.state = CaptureState::Capturing {
                            run: next.clone(),
                            statistics: None,
                        };
                        transitions.push(Transition::Opened {
                            run: next,
                            is_new_list,
                        });
                    }
                    None if is_new_list => {}
                    None => self.state = CaptureState::Paused { run: held },
                }
            }
            CaptureState::Paused { run } => {
                let held = run.clone();
                if let Some(adapter) =
                    find(&listing.adapters, &held.adapter, listing.internet_address)
                {
                    let next = self.next_run(adapter);
                    self.state = CaptureState::Capturing {
                        run: next.clone(),
                        statistics: None,
                    };
                    transitions.push(Transition::Opened {
                        run: next,
                        is_new_list: false,
                    });
                }
            }
            CaptureState::Capturing { .. }
            | CaptureState::Failed { .. }
            | CaptureState::Stopped => {}
        }
        self.environment = Environment::Listed { npcap, listing };
        transitions
    }

    pub(crate) fn captured(
        &mut self,
        number: RunNumber,
        event: &CaptureEvent,
    ) -> Option<Admission> {
        let CaptureState::Capturing { run, statistics } = &mut self.state else {
            return None;
        };
        if run.number != number {
            return None;
        }
        match event {
            CaptureEvent::Datagram(datagram) => Some(self.roster.record(*datagram)),
            CaptureEvent::Unread(unread) => {
                match unread {
                    Unread::Ipv6 => self.unread_ipv6 = self.unread_ipv6.saturating_add(1),
                    Unread::Teredo => self.unread_teredo = self.unread_teredo.saturating_add(1),
                }
                None
            }
            CaptureEvent::Statistics(latest) => {
                *statistics = Some(*latest);
                None
            }
            CaptureEvent::Idle | CaptureEvent::Ended(_) => None,
        }
    }

    pub(crate) fn end(
        &mut self,
        number: RunNumber,
        end: CaptureEnd,
        listing: Option<Result<Listing, ListFailure>>,
    ) -> Vec<Transition> {
        let CaptureState::Capturing { run, statistics } = &self.state else {
            return Vec::new();
        };
        if run.number != number {
            return Vec::new();
        }
        let (reason, is_closed) = match end {
            CaptureEnd::Failed(CaptureFailure::Unopened(reason)) => {
                (CaptureFailure::Unopened(reason), true)
            }
            CaptureEnd::Failed(failure) => (failure, false),
            CaptureEnd::Finished | CaptureEnd::Stopped => (CaptureFailure::EndedOnItsOwn, false),
        };
        let closing = Closing {
            run: number,
            statistics: *statistics,
        };
        self.state = CaptureState::Failed {
            run: run.clone(),
            reason,
        };
        let mut transitions = vec![if is_closed {
            Transition::Closed(closing)
        } else {
            Transition::Paused(closing)
        }];
        if let Some(listing) = listing {
            transitions.extend(self.listed(listing));
        }
        transitions
    }

    fn next_run(&mut self, adapter: CaptureAdapter) -> Run {
        self.last_run = self.last_run.next();
        Run {
            number: self.last_run.run(),
            adapter,
        }
    }
}

pub trait CaptureSystem: Send + 'static {
    fn detect_npcap(&self) -> Result<Npcap, NpcapProblem>;

    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure>;

    fn internet_address(&self) -> Option<IpAddr>;

    fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>>;

    fn open(
        &self,
        adapter: &CaptureAdapter,
        events: Sink<CaptureEvent>,
        special: Arc<Registry>,
    ) -> Result<(), Unopened>;
}

pub struct CaptureService {
    capturing: Publisher<Capturing>,
    system: Box<dyn CaptureSystem>,
    mailbox: Mailbox<Self>,
    special: Arc<Registry>,
    watch: Option<Box<dyn Send>>,
    open_run: Option<OpenRun>,
    subscribers: Vec<Sink<Feed>>,
    peer_subscribers: Vec<Sink<IpAddr>>,
    history: Option<Sink<Feed>>,
}

struct OpenRun {
    number: RunNumber,
    _cancel: Cancel,
}

enum OpeningRun {
    Opened,
    Refused(Vec<Transition>),
}

impl CaptureService {
    #[must_use]
    pub fn new(
        capturing: Publisher<Capturing>,
        system: Box<dyn CaptureSystem>,
        mailbox: Mailbox<Self>,
        special: Arc<Registry>,
    ) -> Self {
        Self {
            capturing,
            system,
            mailbox,
            special,
            watch: None,
            open_run: None,
            subscribers: Vec::new(),
            peer_subscribers: Vec::new(),
            history: None,
        }
    }

    fn check_npcap(&mut self) {
        let detection = self.system.detect_npcap();
        self.capturing
            .update(|capturing| capturing.detected(detection));
        if detection.is_ok() && self.watch.is_none() {
            self.watch = self
                .system
                .watch_addresses(self.mailbox.sink(|()| Event::AddressesChanged));
            let is_following = self.watch.is_some();
            self.capturing
                .update(|capturing| capturing.follow_adapters(is_following));
        }
        self.list_again();
    }

    fn listing(&self) -> Option<Result<Listing, ListFailure>> {
        if !matches!(self.capturing.read(Capturing::npcap), Some(Ok(_))) {
            return None;
        }
        Some(self.system.list_adapters().map(|adapters| Listing {
            adapters,
            internet_address: self.system.internet_address(),
        }))
    }

    fn list_again(&mut self) {
        if let Some(listing) = self.listing() {
            self.apply(|capturing| capturing.listed(listing));
        }
    }

    fn apply(&mut self, change: impl FnOnce(&mut Capturing) -> Vec<Transition>) {
        self.apply_with(|capturing| ((), change(capturing)));
    }

    fn apply_with<R>(&mut self, change: impl FnOnce(&mut Capturing) -> (R, Vec<Transition>)) -> R {
        let (result, mut transitions) = self.capturing.update(|capturing| {
            let (result, transitions) = change(capturing);
            capturing.sent_feeds(transitions.len());
            (result, transitions)
        });
        while let Some(opening) = self.settle_once() {
            if let OpeningRun::Refused(mut more) = opening {
                transitions.append(&mut more);
            }
        }
        let live = self
            .capturing
            .read(|capturing| capturing.state().live_run().map(|run| run.number));
        if self.open_run.as_ref().map(|open| open.number) != live {
            self.open_run = None;
        }
        for transition in &transitions {
            self.feed(&transition.feed());
        }
        result
    }

    fn captured(&mut self, run: RunNumber, event: &CaptureEvent) {
        let datagram = if let CaptureEvent::Datagram(datagram) = event {
            Some(*datagram)
        } else {
            None
        };
        let (admission, is_sent) = self.capturing.update(|capturing| {
            let admission = capturing.captured(run, event);
            let is_sent = matches!(admission, Some(Admission::Kept { .. }));
            if is_sent {
                capturing.sent_feed();
            }
            (admission, is_sent)
        });
        if is_sent && let (Some(datagram), Some(Admission::Kept { is_new })) = (datagram, admission)
        {
            if is_new {
                self.announce(datagram.remote);
            }
            self.feed(&Feed::Datagram(datagram));
        }
    }

    fn announce(&mut self, address: IpAddr) {
        self.peer_subscribers
            .retain(|subscriber| subscriber.has_delivered(address));
    }

    fn settle_once(&mut self) -> Option<OpeningRun> {
        let open = self.open_run.as_ref().map(|open| open.number);
        let unopened = self.capturing.read(|capturing| {
            capturing
                .state()
                .live_run()
                .filter(|run| Some(run.number) != open)
                .cloned()
        });
        unopened.map(|run| self.open(&run))
    }

    fn open(&mut self, run: &Run) -> OpeningRun {
        let number = run.number;
        let (events, cancel) = self
            .mailbox
            .sink(move |event| Event::Captured { run: number, event })
            .cancellable();
        self.open_run = Some(OpenRun {
            number,
            _cancel: cancel,
        });
        let Some(reason) = self
            .system
            .open(&run.adapter, events, Arc::clone(&self.special))
            .err()
        else {
            return OpeningRun::Opened;
        };
        let listing = self.listing();
        OpeningRun::Refused(self.capturing.update(|capturing| {
            let transitions = capturing.end(
                number,
                CaptureEnd::Failed(CaptureFailure::Unopened(reason)),
                listing,
            );
            capturing.sent_feeds(transitions.len());
            transitions
        }))
    }

    fn feed(&mut self, item: &Feed) {
        if self
            .history
            .as_ref()
            .is_some_and(|history| !history.has_delivered(item.clone()))
        {
            self.history = None;
        }
        self.subscribers
            .retain(|subscriber| subscriber.has_delivered(item.clone()));
    }

    fn join(&mut self, subscription: Subscription) {
        match subscription {
            Subscription::Feed(subscriber) => self.subscribe_feed(subscriber),
            Subscription::History(history) => self.route_history(history),
            Subscription::Peers(subscriber) => self.subscribe_peers(subscriber),
        }
    }

    fn subscribe_feed(&mut self, subscriber: Sink<Feed>) {
        let live = self
            .capturing
            .read(|capturing| capturing.state().live_run().cloned());
        if live.is_none_or(|run| subscriber.has_delivered(Feed::Resumed(run))) {
            self.subscribers.push(subscriber);
        }
    }

    fn subscribe_peers(&mut self, subscriber: Sink<IpAddr>) {
        self.peer_subscribers.push(subscriber);
    }

    fn route_history(&mut self, history: Sink<Feed>) {
        let live = self
            .capturing
            .read(|capturing| capturing.state().live_run().cloned());
        if live.is_none_or(|run| history.has_delivered(Feed::Resumed(run))) {
            self.history = Some(history);
        }
    }
}

impl Commands<CaptureService> {
    #[must_use]
    pub fn has_subscribed(&self, subscription: Subscription) -> bool {
        self.has_sent(Command::Subscribe(subscription))
    }
}

impl Handle<CaptureService> {
    #[must_use]
    pub fn has_subscribed(&self, subscription: Subscription) -> bool {
        self.commands().has_subscribed(subscription)
    }
}

impl Service for CaptureService {
    type Command = Command;
    type Event = Event;
    type State = Capturing;

    const THREAD: &str = "capturing";

    fn begin(&mut self, _now: Moment) {
        self.check_npcap();
    }

    fn command(&mut self, command: Command, _now: Moment) {
        match command {
            Command::Choose(choice) => self.apply(|capturing| {
                capturing.choose(choice);
                Vec::new()
            }),
            Command::Start(reply) => {
                let answer = self.apply_with(Capturing::start_run);
                reply.send(answer);
            }
            Command::Stop => self.apply(Capturing::stop),
            Command::Settle(settled) => {
                let _ = settled.has_delivered(());
            }
            Command::CheckNpcap => self.check_npcap(),
            Command::Subscribe(subscription) => self.join(subscription),
        }
    }

    fn event(&mut self, event: Event, _now: Moment) {
        match event {
            Event::AddressesChanged => self.list_again(),
            Event::Captured {
                run,
                event: CaptureEvent::Ended(end),
            } => {
                let listing = self.listing();
                self.apply(|capturing| capturing.end(run, end, listing));
            }
            Event::Captured { run, event } => self.captured(run, &event),
        }
    }

    fn end(&mut self, _now: Moment) {
        self.apply(Capturing::stop);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, SystemTime};

    use super::{
        CaptureService, CaptureState, CaptureSystem, Capturing, Closing, Command, Feed, Listing,
        Run, RunNumber, Source, StartAnswer, StartRefusal, Subscription, Transition,
    };
    use crate::adapter::{
        Absence, Adapter, AdapterId, CaptureAdapter, Choice, InterfaceAddress, ListFailure, Origin,
    };
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, Statistics, Unopened};
    use crate::datagram::{AddressReading, Datagram, Direction, Ports, Unread};
    use crate::message::Message;
    use crate::npcap::{Npcap, NpcapProblem};
    use crate::peers::{Admission, PEER_LIMIT};
    use crate::service::tests::{has_settled, is_done_within};
    use crate::service::{Changes, Doorbell, Sink, View, start};
    use crate::special::Registry;

    const WIFI: &str = "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}";
    const HOTSPOT: &str = "\\Device\\NPF_{773F8938-E387-4C49-8973-E7E249562D55}";
    const OTHER_HOTSPOT: &str = "\\Device\\NPF_{5F6D7EB5-C054-4B7F-BDE6-06AD4C77DA12}";
    const PLAYER: [u8; 4] = [74, 125, 250, 129];
    const BLUETOOTH: &str = "\\Device\\NPF_{1F2E3D4C-5B6A-4798-8A9B-0C1D2E3F4A5B}";
    const PATIENCE: Duration = crate::test_support::PATIENCE;

    fn npcap() -> Npcap {
        crate::test_support::standard()
    }

    fn adapter(name: &str, description: &str, address: [u8; 4]) -> Adapter {
        let address = Ipv4Addr::from(address);
        Adapter {
            name: name.to_owned(),
            description: description.to_owned(),
            addresses: vec![InterfaceAddress {
                address,
                network: AddressBlock::new(address, 24).expect("a block"),
            }],
        }
    }

    fn computer_adapters(wifi: [u8; 4], hotspot: [u8; 4], other_hotspot: [u8; 4]) -> Vec<Adapter> {
        vec![
            adapter(WIFI, "Intel(R) Wi-Fi 6 AX201 160MHz", wifi),
            adapter(
                HOTSPOT,
                "Microsoft Wi-Fi Direct Virtual Adapter #2",
                hotspot,
            ),
            adapter(
                OTHER_HOTSPOT,
                "Microsoft Wi-Fi Direct Virtual Adapter",
                other_hotspot,
            ),
        ]
    }

    const HOME: [u8; 4] = [192, 168, 18, 17];
    const IDLE: [u8; 4] = [169, 254, 105, 10];
    const SHARED: [u8; 4] = [192, 168, 137, 1];

    fn listing(adapters: Vec<Adapter>, internet: [u8; 4]) -> Listing {
        Listing {
            adapters,
            internet_address: Some(IpAddr::V4(Ipv4Addr::from(internet))),
        }
    }

    fn ready(adapters: Vec<Adapter>) -> Capturing {
        let mut capturing = Capturing::default();
        capturing.detected(Ok(npcap()));
        capturing.listed(Ok(listing(adapters, HOME)));
        capturing
    }

    fn ipv6_datagram(direction: Direction) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            remote: "2606:4700:4700::1111"
                .parse::<std::net::Ipv6Addr>()
                .expect("an address")
                .into(),
            reading: AddressReading::Ipv6Header,
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            hardware: None,
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction,
            bytes: 48,
            time: SystemTime::UNIX_EPOCH,
        })
    }

    fn datagram(direction: Direction) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            remote: Ipv4Addr::from(PLAYER).into(),
            reading: AddressReading::Ipv4Header,
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            hardware: None,
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction,
            bytes: 48,
            time: SystemTime::UNIX_EPOCH,
        })
    }

    fn running(capturing: &Capturing) -> Option<(RunNumber, String)> {
        capturing
            .state()
            .live_run()
            .map(|run| (run.number, run.adapter.name.clone()))
    }

    fn run_of(capturing: &Capturing) -> RunNumber {
        running(capturing).expect("a capture runs").0
    }

    #[test]
    fn starts_on_the_console_adapter_before_this_computer() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        assert_eq!(
            running(&capturing),
            Some((RunNumber(1), HOTSPOT.to_owned()))
        );
        let mut without_console = ready(computer_adapters(HOME, IDLE, IDLE));
        without_console.start();
        assert_eq!(
            running(&without_console),
            Some((RunNumber(1), WIFI.to_owned()))
        );
    }

    #[test]
    fn answers_whether_it_can_start_and_why_not() {
        let mut missing = ready(computer_adapters(HOME, SHARED, IDLE));
        missing.detected(Err(NpcapProblem::Missing));
        cannot_start(&mut missing, &Source::Unchecked);

        let mut unchecked = Capturing::default();
        cannot_start(&mut unchecked, &Source::Unchecked);

        let mut nothing = ready(Vec::new());
        cannot_start(&mut nothing, &Source::Absent(Absence::NoAdapter));

        let mut unknown = ready(computer_adapters(HOME, SHARED, IDLE));
        unknown.choose(named("{NOT-THERE}"));
        cannot_start(
            &mut unknown,
            &Source::Absent(Absence::UnknownAdapter(AdapterId::of("{NOT-THERE}"))),
        );

        let bluetooth = Adapter {
            name: BLUETOOTH.to_owned(),
            description: "Bluetooth Device (Personal Area Network)".to_owned(),
            addresses: Vec::new(),
        };
        let mut without_address = ready(vec![bluetooth]);
        without_address.choose(named(BLUETOOTH));
        cannot_start(
            &mut without_address,
            &Source::Absent(Absence::NoAddress(AdapterId::of(BLUETOOTH))),
        );

        let mut able = ready(computer_adapters(HOME, SHARED, IDLE));
        assert!(able.can_start());
        assert!(matches!(
            able.start().as_slice(),
            [Transition::Opened {
                run: Run {
                    number: RunNumber(1),
                    ..
                },
                is_new_list: true
            }]
        ));
        assert!(matches!(able.state(), CaptureState::Capturing { .. }));
    }

    #[test]
    fn opens_a_run_with_the_adapter_that_captured_it() {
        let network = AddressBlock::new(Ipv4Addr::new(192, 168, 18, 0), 24).expect("a block");
        let run = Run {
            number: RunNumber::of(4),
            adapter: CaptureAdapter {
                name: WIFI.to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                network,
                origin: Origin::Chosen,
            },
        };
        let opening = run.opening();
        assert_eq!(opening.run, RunNumber::of(4));
        assert_eq!(opening.origin, Origin::Chosen);
        assert_eq!(opening.network, network);
        assert_eq!(
            opening.adapter.to_string(),
            "{8EAF1B11-C398-4664-A300-6F4B82485CE5}"
        );
    }

    fn cannot_start(capturing: &mut Capturing, source: &Source) {
        assert_eq!(capturing.source(), *source);
        assert!(!capturing.can_start());
        assert_eq!(capturing.start(), Vec::new());
        assert_eq!(capturing.state(), &CaptureState::Stopped);
    }

    #[test]
    fn settles_once_npcap_and_the_adapters_are_known() {
        assert!(!Capturing::default().is_settled());
        let mut detected = Capturing::default();
        detected.detected(Ok(npcap()));
        assert!(!detected.is_settled());
        let mut broken = Capturing::default();
        broken.detected(Err(NpcapProblem::Missing));
        assert!(broken.is_settled());
        let mut unlisted = ready(Vec::new());
        unlisted.listed(Err(ListFailure::Npcap(Message::new("access denied"))));
        assert!(unlisted.is_settled());
        assert!(ready(Vec::new()).is_settled());
    }

    #[test]
    fn answers_why_a_start_was_refused_and_which_run_it_started() {
        let mut missing = ready(computer_adapters(HOME, SHARED, IDLE));
        missing.detected(Err(NpcapProblem::Missing));
        assert_eq!(
            missing.start_refusal(),
            Some(StartRefusal::Npcap(NpcapProblem::Missing))
        );
        assert_eq!(
            missing.start_run().0,
            StartAnswer::Refused(StartRefusal::Npcap(NpcapProblem::Missing))
        );

        let mut unchecked = Capturing::default();
        assert_eq!(
            unchecked.start_run().0,
            StartAnswer::Refused(StartRefusal::Unchecked)
        );

        let mut nothing = ready(Vec::new());
        assert_eq!(
            nothing.start_run().0,
            StartAnswer::Refused(StartRefusal::NoAutomaticAdapter)
        );

        let absent_id = AdapterId::of("{00000000-0000-0000-0000-000000000000}");
        let mut unknown = ready(computer_adapters(HOME, SHARED, IDLE));
        unknown.choose(Choice::Chosen(absent_id.clone()));
        assert_eq!(
            unknown.start_run().0,
            StartAnswer::Refused(StartRefusal::UnknownAdapter(absent_id))
        );

        let wifi_id = AdapterId::of(WIFI);
        let mut addressless = ready(vec![Adapter {
            name: WIFI.to_owned(),
            description: "Bluetooth Device (Personal Area Network)".to_owned(),
            addresses: Vec::new(),
        }]);
        addressless.choose(Choice::Chosen(wifi_id.clone()));
        assert_eq!(
            addressless.start_run().0,
            StartAnswer::Refused(StartRefusal::AdapterWithoutAddress(wifi_id))
        );

        let mut unlisted = ready(Vec::new());
        unlisted.listed(Err(ListFailure::Npcap(Message::new(
            "PacketGetAdapterNames failed",
        ))));
        assert_eq!(
            unlisted.start_run().0,
            StartAnswer::Refused(StartRefusal::Unlisted(ListFailure::Npcap(Message::new(
                "PacketGetAdapterNames failed"
            ))))
        );

        let mut started = ready(computer_adapters(HOME, SHARED, IDLE));
        assert_eq!(started.start_refusal(), None);
        assert!(matches!(
            started.start_run().0,
            StartAnswer::Started(Run { number, adapter })
                if number == RunNumber(1) && adapter.name == HOTSPOT
        ));
    }

    #[test]
    fn answers_which_run_an_open_and_a_finished_capture_hold() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        assert!(capturing.state().is_over());
        assert!(capturing.state().run().is_none());

        capturing.start();
        let statistics = Statistics {
            received: 10,
            dropped: 3,
        };
        let number = run_of(&capturing);
        capturing.captured(number, &CaptureEvent::Statistics(statistics));
        let state = capturing.state();
        assert_eq!(state.live_run(), state.run());
        assert_eq!(state.statistics(), Some(statistics));
        assert!(state.failure().is_none());
        assert!(!state.is_over());

        let run = state.run().expect("a run").clone();
        let paused = CaptureState::Paused { run: run.clone() };
        assert_eq!(paused.run(), Some(&run));
        assert!(paused.live_run().is_none());
        assert!(paused.statistics().is_none());
        assert!(!paused.is_over());

        let failed = CaptureState::Failed {
            run: run.clone(),
            reason: CaptureFailure::Vanished,
        };
        assert_eq!(failed.run(), Some(&run));
        assert!(failed.live_run().is_none());
        assert!(failed.statistics().is_none());
        assert_eq!(failed.failure(), Some(&CaptureFailure::Vanished));
        assert!(failed.is_over());
    }

    #[test]
    fn says_when_it_is_settled_and_can_start() {
        let mut checking = Capturing::default();
        assert!(!checking.is_settled());
        assert!(!checking.can_start());
        checking.detected(Err(NpcapProblem::Missing));
        assert!(checking.is_settled());
        assert!(!checking.can_start());
        let listed = ready(computer_adapters(HOME, SHARED, IDLE));
        assert!(listed.is_settled());
        assert!(listed.can_start());
        let absent = ready(Vec::new());
        assert!(absent.is_settled());
        assert!(!absent.can_start());
    }

    #[test]
    fn stays_on_this_computer_and_offers_a_console_adapter_that_appears() {
        let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
        capturing.start();
        assert_eq!(capturing.offer(), None);
        capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
        assert_eq!(running(&capturing), Some((RunNumber(1), WIFI.to_owned())));
        assert_eq!(
            capturing.offer().map(|offered| offered.name),
            Some(HOTSPOT.to_owned())
        );
        capturing.start();
        assert_eq!(
            running(&capturing),
            Some((RunNumber(2), HOTSPOT.to_owned()))
        );
        assert_eq!(capturing.offer(), None);
    }

    #[test]
    fn answers_one_snapshot_of_everything_a_frame_shows() {
        let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
        capturing.follow_adapters(true);
        capturing.start();
        capturing.hold_peers(1);
        let run = run_of(&capturing);
        capturing.captured(run, &CaptureEvent::Unread(Unread::Ipv6));
        capturing.captured(run, &CaptureEvent::Unread(Unread::Teredo));
        capturing.captured(run, &datagram(Direction::Received));
        capturing.captured(run, &datagram(Direction::Sent));
        capturing.captured(
            run,
            &from(Ipv4Addr::new(74, 125, 250, 130), Direction::Sent),
        );
        capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
        let snapshot = capturing.snapshot();
        assert_eq!(snapshot.npcap, Some(Ok(npcap())));
        assert!(matches!(
            &snapshot.source,
            Source::Found(adapter) if adapter.name == HOTSPOT
        ));
        assert!(snapshot.is_following_adapters);
        assert_eq!(
            snapshot.offer.map(|offered| offered.name),
            Some(HOTSPOT.to_owned())
        );
        assert!(matches!(
            &snapshot.state,
            CaptureState::Capturing { run: live, .. } if live.number == run
        ));
        assert_eq!(snapshot.peer_count, 1);
        assert_eq!(snapshot.packets_before_console_sent, 1);
        assert_eq!(snapshot.addresses_before_console_sent, 1);
        assert_eq!(snapshot.left_out, 1);
        assert_eq!(snapshot.unread_ipv6, 1);
        assert_eq!(snapshot.unread_teredo, 1);
    }

    fn from(remote: Ipv4Addr, direction: Direction) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            ports: Ports {
                local: 3074,
                remote: 3074,
            },
            remote: IpAddr::V4(remote),
            reading: AddressReading::Ipv4Header,
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            hardware: None,
            direction,
            bytes: 48,
            time: SystemTime::UNIX_EPOCH,
        })
    }

    #[test]
    fn counts_the_packets_and_addresses_from_before_the_console_sends() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        for _ in 0..3 {
            assert_eq!(
                capturing.captured(RunNumber(1), &datagram(Direction::Received)),
                Some(Admission::Unanswered)
            );
        }
        for host in 0..1000_u32 {
            let stranger = Ipv4Addr::from(0x5100_0000 + host);
            assert_eq!(
                capturing.captured(RunNumber(1), &from(stranger, Direction::Received)),
                Some(Admission::Unanswered)
            );
        }
        assert_eq!(capturing.peers().count(), 0);
        let before = capturing.packets_before_console_sent();
        assert_eq!((before.packets(), before.addresses()), (1003, 1001));
        assert_eq!(
            capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
            Some(Admission::Kept { is_new: true })
        );
        assert_eq!(
            capturing.captured(RunNumber(1), &datagram(Direction::Received)),
            Some(Admission::Kept { is_new: false })
        );
        assert_eq!(
            capturing
                .peers()
                .get(Ipv4Addr::from(PLAYER).into())
                .map(|peer| (peer.sent.packets, peer.received.packets)),
            Some((1, 1))
        );
        let after = capturing.packets_before_console_sent();
        assert_eq!((after.packets(), after.addresses()), (1003, 1001));
        capturing.start();
        let restarted = capturing.packets_before_console_sent();
        assert_eq!((restarted.packets(), restarted.addresses()), (0, 0));
    }

    #[test]
    fn bounds_the_addresses_it_counts_before_the_console_sends() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        let first = 0x5100_0000_u32;
        let limit = u32::try_from(PEER_LIMIT).expect("the limit fits an address count");
        for host in 0..=limit {
            assert_eq!(
                capturing.captured(
                    RunNumber(1),
                    &from(Ipv4Addr::from(first + host), Direction::Received)
                ),
                Some(Admission::Unanswered)
            );
        }
        let counted = capturing.packets_before_console_sent();
        assert_eq!(
            (counted.packets(), counted.addresses()),
            (u64::from(limit) + 1, PEER_LIMIT)
        );
    }

    #[test]
    fn counts_what_it_cannot_read_and_starts_again_with_a_new_run() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        assert_eq!(
            capturing.captured(RunNumber(1), &CaptureEvent::Unread(Unread::Ipv6)),
            None
        );
        assert_eq!(
            capturing.captured(RunNumber(1), &CaptureEvent::Unread(Unread::Teredo)),
            None
        );
        assert_eq!(
            capturing.captured(RunNumber(1), &CaptureEvent::Unread(Unread::Teredo)),
            None
        );
        assert_eq!((capturing.unread_ipv6(), capturing.unread_teredo()), (1, 2));
        assert_eq!(capturing.peers().count(), 0);
        capturing.start();
        assert_eq!((capturing.unread_ipv6(), capturing.unread_teredo()), (0, 0));
    }

    #[test]
    fn keeps_no_more_peers_than_its_limit() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        let first = 0x5100_0000_u32;
        let limit = u32::try_from(PEER_LIMIT).expect("the limit fits an address count");
        for host in 0..limit {
            assert_eq!(
                capturing.captured(
                    RunNumber(1),
                    &from(Ipv4Addr::from(first + host), Direction::Sent)
                ),
                Some(Admission::Kept { is_new: true })
            );
        }
        assert_eq!(
            capturing.captured(
                RunNumber(1),
                &from(Ipv4Addr::from(first + limit), Direction::Sent)
            ),
            Some(Admission::LeftOut)
        );
        assert_eq!(capturing.peers().count(), PEER_LIMIT);
        let empty = capturing.packets_before_console_sent();
        assert_eq!(
            (empty.packets(), empty.addresses(), capturing.left_out()),
            (0, 0, 1)
        );
        assert_eq!(
            capturing.captured(
                RunNumber(1),
                &from(Ipv4Addr::from(first + limit + 1), Direction::Received)
            ),
            Some(Admission::Unanswered)
        );
        let counted = capturing.packets_before_console_sent();
        assert_eq!(
            (counted.packets(), counted.addresses(), capturing.left_out()),
            (1, 1, 1)
        );
        assert_eq!(
            capturing.captured(
                RunNumber(1),
                &from(Ipv4Addr::from(first), Direction::Received)
            ),
            Some(Admission::Kept { is_new: false })
        );
        capturing.start();
        assert_eq!(capturing.left_out(), 0);
    }

    #[test]
    fn keeps_each_device_on_this_side_that_sends() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        let console = Ipv4Addr::new(192, 168, 137, 23);
        let phone = Ipv4Addr::new(192, 168, 137, 50);
        let sony = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];
        let random = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        for (local, hardware, direction) in [
            (console, sony, Direction::Sent),
            (phone, random, Direction::Sent),
            (console, sony, Direction::Sent),
            (console, sony, Direction::Received),
        ] {
            assert!(
                capturing
                    .captured(RunNumber(1), &from_device(local, hardware, direction))
                    .is_some()
            );
        }
        assert_eq!(
            capturing
                .devices()
                .iter()
                .map(|device| (device.address, device.hardware))
                .collect::<Vec<_>>(),
            [(IpAddr::V4(console), sony), (IpAddr::V4(phone), random)]
        );
        assert_eq!(capturing.devices().count(), 2);
        capturing.start();
        assert!(capturing.devices().is_empty());
    }

    fn from_device(local: Ipv4Addr, hardware: [u8; 6], direction: Direction) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            ports: Ports {
                local: 3074,
                remote: 3074,
            },
            remote: Ipv4Addr::from(PLAYER).into(),
            reading: AddressReading::Ipv4Header,
            local: IpAddr::V4(local),
            hardware: Some(hardware),
            direction,
            bytes: 48,
            time: SystemTime::UNIX_EPOCH,
        })
    }

    #[test]
    fn pauses_when_the_hotspot_stops_and_keeps_the_peers() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        assert!(
            capturing
                .captured(RunNumber(1), &datagram(Direction::Sent))
                .is_some()
        );
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
        assert!(matches!(
            capturing.state(),
            CaptureState::Paused { run } if run.number == RunNumber(1)
        ));
        assert_eq!(capturing.peers().count(), 1);
        assert_eq!(capturing.offer(), None);
    }

    #[test]
    fn resumes_when_the_hotspot_comes_back_on_another_adapter() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        assert!(
            capturing
                .captured(RunNumber(1), &datagram(Direction::Sent))
                .is_some()
        );
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
        assert!(matches!(capturing.state(), CaptureState::Paused { .. }));
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, SHARED), HOME)));
        assert_eq!(
            running(&capturing),
            Some((RunNumber(2), OTHER_HOTSPOT.to_owned()))
        );
        assert_eq!(capturing.peers().count(), 1);
    }

    #[test]
    fn follows_this_computer_onto_a_new_network() {
        let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
        capturing.start();
        let moved = [10, 0, 0, 5];
        capturing.listed(Ok(listing(computer_adapters(moved, IDLE, IDLE), moved)));
        assert!(matches!(
            capturing.state(),
            CaptureState::Capturing { run, .. }
                if run.number == RunNumber(2)
                    && run.adapter.network == AddressBlock::try_from("10.0.0.0/24").expect("a block")
        ));
    }

    #[test]
    fn follows_this_computer_when_windows_routes_the_internet_through_another_adapter() {
        let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
        capturing.start();
        let cable = [192, 168, 1, 20];
        let mut adapters = computer_adapters(HOME, IDLE, IDLE);
        adapters.push(adapter(
            "\\Device\\NPF_{2767E945-4140-4467-88D0-E01EE0481F21}",
            "Intel(R) Ethernet Connection (10) I219-LM",
            cable,
        ));
        let transitions = capturing.listed(Ok(listing(adapters, cable)));
        assert_eq!(
            running(&capturing),
            Some((
                RunNumber(2),
                "\\Device\\NPF_{2767E945-4140-4467-88D0-E01EE0481F21}".to_owned()
            ))
        );
        assert!(matches!(
            transitions.as_slice(),
            [
                Transition::Paused(Closing {
                    run: RunNumber(1),
                    statistics: None
                }),
                Transition::Opened {
                    run: Run {
                        number: RunNumber(2),
                        ..
                    },
                    is_new_list: false
                }
            ]
        ));
    }

    fn named(name: &str) -> Choice {
        Choice::Chosen(AdapterId::of(name))
    }

    #[test]
    fn lists_every_adapter_and_what_automatic_would_pick() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        assert_eq!(capturing.adapters().len(), 3);
        assert_eq!(
            capturing.automatic().map(|picked| picked.name),
            Some(HOTSPOT.to_owned())
        );
        capturing.choose(named(WIFI));
        assert_eq!(capturing.choice(), &named(WIFI));
        assert!(matches!(capturing.source(), Source::Found(found) if found.name == WIFI));
        assert_eq!(
            capturing.automatic().map(|picked| picked.name),
            Some(HOTSPOT.to_owned())
        );
        assert_eq!(Capturing::default().adapters(), []);
        assert_eq!(Capturing::default().automatic(), None);
        let mut unlisted = Capturing::default();
        unlisted.listed(Err(ListFailure::Npcap(Message::new("access denied"))));
        assert_eq!(unlisted.adapters(), []);
    }

    #[test]
    fn pauses_when_the_chosen_adapter_goes_away_and_never_falls_back() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.choose(named(WIFI));
        capturing.start();
        assert_eq!(running(&capturing), Some((RunNumber(1), WIFI.to_owned())));
        let mut without_wifi = computer_adapters(HOME, SHARED, IDLE);
        without_wifi.remove(0);
        capturing.listed(Ok(listing(without_wifi, SHARED)));
        assert!(matches!(capturing.state(), CaptureState::Paused { .. }));
        assert_eq!(capturing.offer(), None);
        let transitions =
            capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
        assert_eq!(running(&capturing), Some((RunNumber(2), WIFI.to_owned())));
        assert!(matches!(
            transitions.as_slice(),
            [Transition::Opened {
                run: Run {
                    number: RunNumber(2),
                    ..
                },
                is_new_list: false
            }]
        ));
    }

    #[test]
    fn follows_the_chosen_adapter_onto_a_new_network() {
        let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
        capturing.choose(named(WIFI));
        capturing.start();
        let moved = [10, 0, 0, 5];
        capturing.listed(Ok(listing(computer_adapters(moved, IDLE, IDLE), HOME)));
        assert!(matches!(
            capturing.state(),
            CaptureState::Capturing { run, .. }
                if run.number == RunNumber(2)
                    && run.adapter.name == WIFI
                    && run.adapter.network == AddressBlock::try_from("10.0.0.0/24").expect("a block")
        ));
    }

    #[test]
    fn a_named_adapter_that_is_not_there_starts_nothing() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.choose(named("{NOT-THERE}"));
        assert_eq!(
            capturing.source(),
            Source::Absent(Absence::UnknownAdapter(AdapterId::of("{NOT-THERE}")))
        );
        capturing.start();
        assert_eq!(capturing.state(), &CaptureState::Stopped);
    }

    #[test]
    fn a_new_choice_takes_effect_at_the_next_start() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        capturing.choose(named(WIFI));
        assert_eq!(
            running(&capturing),
            Some((RunNumber(1), HOTSPOT.to_owned()))
        );
        capturing.start();
        assert_eq!(running(&capturing), Some((RunNumber(2), WIFI.to_owned())));
    }

    #[test]
    fn a_failure_on_a_listed_adapter_waits_for_start() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        capturing.end(
            RunNumber(1),
            CaptureEnd::Failed(CaptureFailure::Npcap(Message::new("read error"))),
            None,
        );
        capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
        assert!(matches!(
            capturing.state(),
            CaptureState::Failed { reason, .. } if *reason == CaptureFailure::Npcap(Message::new("read error"))
        ));
        capturing.start();
        assert_eq!(
            running(&capturing),
            Some((RunNumber(2), HOTSPOT.to_owned()))
        );
    }

    #[test]
    fn a_failure_whose_adapter_then_vanishes_is_a_pause() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        capturing.end(
            RunNumber(1),
            CaptureEnd::Failed(CaptureFailure::Npcap(Message::new("read error"))),
            None,
        );
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
        assert!(matches!(capturing.state(), CaptureState::Paused { .. }));
        capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
        assert_eq!(
            running(&capturing),
            Some((RunNumber(2), HOTSPOT.to_owned()))
        );
    }

    #[test]
    fn nothing_from_an_old_run_or_after_stop_changes_anything() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
        assert_eq!(
            capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
            None
        );
        capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
        assert_eq!(
            capturing.captured(RunNumber(1), &datagram(Direction::Sent)),
            None
        );
        assert_eq!(
            capturing.end(
                RunNumber(1),
                CaptureEnd::Failed(CaptureFailure::Npcap(Message::new("late"))),
                None,
            ),
            []
        );
        assert_eq!(run_of(&capturing), RunNumber(2));
        capturing.stop();
        assert_eq!(
            capturing.captured(RunNumber(2), &datagram(Direction::Sent)),
            None
        );
        assert_eq!(
            capturing.end(
                RunNumber(2),
                CaptureEnd::Failed(CaptureFailure::Npcap(Message::new("later"))),
                None,
            ),
            []
        );
        assert_eq!(capturing.peers().count(), 0);
        assert_eq!(capturing.state(), &CaptureState::Stopped);
    }

    #[test]
    fn a_capture_that_ends_without_failing_is_a_failure() {
        for end in [CaptureEnd::Finished, CaptureEnd::Stopped] {
            let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
            capturing.start();
            capturing.end(RunNumber(1), end, None);
            assert!(matches!(
                capturing.state(),
                CaptureState::Failed { reason, .. } if *reason == CaptureFailure::EndedOnItsOwn
            ));
        }
    }

    #[test]
    fn each_run_starts_its_statistics_again() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        let statistics = Statistics {
            received: 9,
            dropped: 7,
        };
        assert_eq!(
            capturing.captured(RunNumber(1), &CaptureEvent::Statistics(statistics)),
            None
        );
        assert_eq!(capturing.captured(RunNumber(1), &CaptureEvent::Idle), None);
        assert!(matches!(
            capturing.state(),
            CaptureState::Capturing { statistics: Some(latest), .. } if *latest == statistics
        ));
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
        capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)));
        assert!(matches!(
            capturing.state(),
            CaptureState::Capturing {
                statistics: None,
                ..
            }
        ));
    }

    #[test]
    fn start_begins_a_new_list_and_stop_keeps_it() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        assert!(
            capturing
                .captured(RunNumber(1), &datagram(Direction::Sent))
                .is_some()
        );
        capturing.stop();
        assert_eq!(capturing.peers().count(), 1);
        capturing.start();
        assert_eq!(capturing.peers().count(), 0);
    }

    #[test]
    fn a_failed_listing_changes_nothing_but_the_source() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        assert_eq!(Capturing::default().source(), Source::Unchecked);
        assert_eq!(Capturing::default().offer(), None);
        capturing.start();
        capturing.listed(Err(ListFailure::Npcap(Message::new("access denied"))));
        assert_eq!(
            running(&capturing),
            Some((RunNumber(1), HOTSPOT.to_owned()))
        );
        assert_eq!(
            capturing.source(),
            Source::Unlisted(ListFailure::Npcap(Message::new("access denied")))
        );
        assert_eq!(capturing.offer(), None);
    }

    #[test]
    fn announces_a_new_list_apart_from_a_carried_on_one() {
        let mut capturing = ready(computer_adapters(HOME, IDLE, IDLE));
        assert!(matches!(
            capturing.start().as_slice(),
            [Transition::Opened {
                run: Run {
                    number: RunNumber(1),
                    ..
                },
                is_new_list: true
            }]
        ));
        let moved = [10, 0, 0, 5];
        assert!(matches!(
            capturing
                .listed(Ok(listing(computer_adapters(moved, IDLE, IDLE), moved)))
                .as_slice(),
            [
                Transition::Paused(Closing {
                    run: RunNumber(1),
                    statistics: None
                }),
                Transition::Opened {
                    run: Run {
                        number: RunNumber(2),
                        ..
                    },
                    is_new_list: false
                }
            ]
        ));
        assert!(matches!(
            capturing.start().as_slice(),
            [
                Transition::Closed(Closing {
                    run: RunNumber(2),
                    statistics: None
                }),
                Transition::Opened {
                    run: Run {
                        number: RunNumber(3),
                        ..
                    },
                    is_new_list: true
                }
            ]
        ));
        assert!(
            capturing
                .captured(RunNumber(3), &datagram(Direction::Sent))
                .is_some()
        );
    }

    #[test]
    fn a_failed_open_that_loses_its_adapter_starts_a_new_list_when_it_returns() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        assert!(matches!(
            capturing
                .end(
                    RunNumber(1),
                    CaptureEnd::Failed(CaptureFailure::Unopened(Unopened::Thread(Message::new(
                        "no thread"
                    ),))),
                    Some(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))),
                )
                .as_slice(),
            [Transition::Closed(Closing {
                run: RunNumber(1),
                statistics: None
            })]
        ));
        assert_eq!(
            capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME))),
            []
        );
        assert!(matches!(capturing.state(), CaptureState::Failed { .. }));
        assert!(matches!(
            capturing
                .listed(Ok(listing(computer_adapters(HOME, IDLE, SHARED), HOME)))
                .as_slice(),
            [Transition::Opened {
                run: Run {
                    number: RunNumber(2),
                    ..
                },
                is_new_list: true
            }]
        ));
    }

    #[test]
    fn a_capture_end_is_not_a_datagram_and_changes_nothing() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        assert_eq!(
            capturing.captured(
                RunNumber(1),
                &CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(Message::new(
                    "read error"
                ))))
            ),
            None
        );
        assert!(matches!(capturing.state(), CaptureState::Capturing { .. }));
    }

    #[test]
    fn announces_a_run_that_fails_to_open_as_started_and_closed() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        let mut transitions = capturing.start();
        transitions.extend(capturing.end(
            RunNumber(1),
            CaptureEnd::Failed(CaptureFailure::Unopened(Unopened::Thread(Message::new(
                "no thread",
            )))),
            Some(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))),
        ));
        assert!(
            matches!(
                transitions.as_slice(),
                [
                    Transition::Opened {
                        run: Run {
                            number: RunNumber(1),
                            ..
                        },
                        is_new_list: true
                    },
                    Transition::Closed(Closing {
                        run: RunNumber(1),
                        statistics: None
                    })
                ]
            ),
            "{transitions:?}"
        );
    }

    #[test]
    fn closes_a_paused_run_when_stopped_or_started_again() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        assert!(matches!(
            capturing
                .listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)))
                .as_slice(),
            [Transition::Paused(Closing {
                run: RunNumber(1),
                statistics: None
            })]
        ));
        let mut stopped = capturing.clone();
        assert!(matches!(
            stopped.stop().as_slice(),
            [Transition::Closed(Closing {
                run: RunNumber(1),
                statistics: None
            })]
        ));
        assert_eq!(
            capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME))),
            []
        );
        assert!(matches!(
            capturing.start().as_slice(),
            [
                Transition::Closed(Closing {
                    run: RunNumber(1),
                    statistics: None
                }),
                Transition::Opened {
                    run: Run {
                        number: RunNumber(2),
                        ..
                    },
                    is_new_list: true
                }
            ]
        ));
    }

    #[test]
    fn a_resume_after_a_pause_carries_the_list_on() {
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
        assert!(matches!(
            capturing
                .listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME)))
                .as_slice(),
            [Transition::Opened {
                run: Run {
                    number: RunNumber(2),
                    ..
                },
                is_new_list: false
            }]
        ));
        let transitions = capturing.end(
            RunNumber(2),
            CaptureEnd::Failed(CaptureFailure::Npcap(Message::new("read error"))),
            None,
        );
        assert!(matches!(
            transitions.as_slice(),
            [Transition::Paused(Closing {
                run: RunNumber(2),
                statistics: None
            })]
        ));
        let mut transitions =
            capturing.listed(Ok(listing(computer_adapters(HOME, IDLE, IDLE), HOME)));
        transitions
            .extend(capturing.listed(Ok(listing(computer_adapters(HOME, SHARED, IDLE), HOME))));
        assert!(matches!(
            transitions.as_slice(),
            [Transition::Opened {
                run: Run {
                    number: RunNumber(3),
                    ..
                },
                is_new_list: false
            }]
        ));
    }

    #[derive(Default)]
    struct Machine {
        detection: Option<Result<Npcap, NpcapProblem>>,
        adapters: Option<Result<Vec<Adapter>, ListFailure>>,
        listings: u32,
        is_watchable: bool,
        watches: Vec<Sink<()>>,
        captures: Vec<(CaptureAdapter, Sink<CaptureEvent>)>,
        refusal: Option<Unopened>,
        reader: Option<View<Capturing>>,
        read_while_listing: Vec<CaptureState>,
    }

    struct Fake {
        machine: Arc<Mutex<Machine>>,
        doorbell: Doorbell,
    }

    impl Fake {
        fn machine(&self) -> std::sync::MutexGuard<'_, Machine> {
            self.machine.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    impl CaptureSystem for Fake {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            self.machine()
                .detection
                .unwrap_or(Err(NpcapProblem::Missing))
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
            let mut machine = self.machine();
            machine.listings += 1;
            if let Some(state) = machine
                .reader
                .as_ref()
                .map(|reader| reader.read(|capturing| capturing.state().clone()))
            {
                machine.read_while_listing.push(state);
            }
            machine.adapters.clone().unwrap_or_else(|| Ok(Vec::new()))
        }

        fn internet_address(&self) -> Option<IpAddr> {
            Some(IpAddr::V4(Ipv4Addr::from(HOME)))
        }

        fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>> {
            let mut machine = self.machine();
            machine.watches.push(changes);
            machine.is_watchable.then(|| Box::new(()) as Box<dyn Send>)
        }

        fn open(
            &self,
            adapter: &CaptureAdapter,
            events: Sink<CaptureEvent>,
            _special: Arc<Registry>,
        ) -> Result<(), Unopened> {
            let mut machine = self.machine();
            machine.captures.push((adapter.clone(), events));
            self.doorbell.ring();
            machine.refusal.clone().map_or(Ok(()), Err)
        }
    }

    struct Bench {
        machine: Arc<Mutex<Machine>>,
        changes: Changes,
        handle: crate::service::Handle<CaptureService>,
    }

    impl Bench {
        fn start(machine: Machine) -> Self {
            let machine = Arc::new(Mutex::new(machine));
            let changes = Changes::default();
            let system = Fake {
                machine: Arc::clone(&machine),
                doorbell: changes.doorbell(),
            };
            let handle = start(
                Capturing::default(),
                &changes.doorbell(),
                move |publisher, mailbox| {
                    CaptureService::new(
                        publisher,
                        Box::new(system),
                        mailbox,
                        Arc::new(Registry::built_in()),
                    )
                },
            )
            .expect("the capture service starts");
            Self {
                machine,
                changes,
                handle,
            }
        }

        fn with<R>(&self, change: impl FnOnce(&mut Machine) -> R) -> R {
            change(&mut self.machine.lock().unwrap_or_else(PoisonError::into_inner))
        }

        fn has_settled(&self, is_done: impl Fn(&Capturing) -> bool) -> bool {
            has_settled(&self.changes, &self.handle, is_done)
        }

        fn is_done_within(&self, is_done: impl Fn(&Machine) -> bool) -> bool {
            is_done_within(&self.changes, PATIENCE, || {
                self.with(|machine| is_done(machine))
            })
        }

        fn has_opened(&self, count: usize) -> bool {
            self.is_done_within(|machine| machine.captures.len() >= count)
        }

        fn has_captured(&self, index: usize, event: CaptureEvent) -> bool {
            self.with(|machine| {
                machine
                    .captures
                    .get(index)
                    .is_some_and(|(_, events)| events.has_delivered(event))
            })
        }

        fn change_addresses(&self, adapters: Vec<Adapter>) {
            self.with(|machine| {
                machine.adapters = Some(Ok(adapters));
                machine
                    .watches
                    .first()
                    .is_some_and(|changes| changes.has_delivered(()))
            });
        }
    }

    fn working(adapters: Vec<Adapter>) -> Machine {
        Machine {
            detection: Some(Ok(npcap())),
            adapters: Some(Ok(adapters)),
            is_watchable: true,
            ..Machine::default()
        }
    }

    #[test]
    fn checks_npcap_follows_the_adapters_and_lists_them_at_once() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        assert!(bench.has_settled(|capturing| matches!(capturing.source(), Source::Found(_))));
        assert!(bench.handle.read(Capturing::is_following_adapters));
        assert_eq!(bench.handle.read(Capturing::npcap), Some(Ok(npcap())));
        assert!(bench.handle.has_sent(Command::CheckNpcap));
        assert!(bench.is_done_within(|machine| machine.listings >= 2));
        assert_eq!(
            bench.with(|machine| (machine.listings, machine.watches.len())),
            (2, 1)
        );
    }

    #[test]
    fn lists_no_adapter_while_npcap_is_missing() {
        let bench = Bench::start(Machine {
            detection: Some(Err(NpcapProblem::Missing)),
            ..Machine::default()
        });
        assert!(bench.has_settled(|capturing| capturing.npcap().is_some()));
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.handle.has_sent(Command::CheckNpcap));
        assert!(bench.handle.has_flushed());
        assert_eq!(
            bench.with(|machine| (machine.listings, machine.watches.len())),
            (0, 0)
        );
        assert_eq!(bench.handle.read(Capturing::source), Source::Unchecked);
        bench.with(|machine| machine.detection = Some(Ok(npcap())));
        assert!(bench.handle.has_sent(Command::CheckNpcap));
        assert!(
            bench.has_settled(|capturing| {
                capturing.source() == Source::Absent(Absence::NoAdapter)
            })
        );
    }

    #[test]
    fn says_when_windows_refuses_to_report_address_changes() {
        let bench = Bench::start(Machine {
            is_watchable: false,
            ..working(computer_adapters(HOME, SHARED, IDLE))
        });
        assert!(bench.has_settled(|capturing| matches!(capturing.source(), Source::Found(_))));
        assert!(!bench.handle.read(Capturing::is_following_adapters));
    }

    #[test]
    fn opens_a_capture_once_however_much_it_delivers() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        assert!(bench.has_captured(0, datagram(Direction::Sent)));
        assert!(bench.has_captured(
            0,
            CaptureEvent::Statistics(Statistics {
                received: 1,
                dropped: 0,
            })
        ));
        assert!(bench.has_settled(|capturing| matches!(
            capturing.state(),
            CaptureState::Capturing {
                statistics: Some(_),
                ..
            }
        ) && capturing.peers().count() == 1));
        assert_eq!(bench.with(|machine| machine.captures.len()), 1);
    }

    #[test]
    fn records_what_the_open_capture_sends_and_feeds_its_subscribers() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        let heard = subscribed(&bench);
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        assert!(bench.has_captured(0, datagram(Direction::Sent)));
        assert!(bench.has_captured(0, CaptureEvent::Idle));
        assert!(bench.has_settled(|capturing| capturing.peers().count() == 1));
        let opened = heard.recv_timeout(PATIENCE).expect("a run opens");
        assert!(matches!(
            opened,
            Feed::Started(Run {
                number: RunNumber(1),
                ..
            })
        ));
        assert!(matches!(
            heard.recv_timeout(PATIENCE),
            Ok(Feed::Datagram(Datagram { bytes: 48, .. }))
        ));
        assert_eq!(
            bench.with(|machine| machine
                .captures
                .first()
                .map(|(adapter, _)| adapter.name.clone())),
            Some(HOTSPOT.to_owned())
        );
    }

    #[test]
    fn feeds_no_datagram_from_an_address_the_console_never_answered() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        let heard = subscribed(&bench);
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        assert!(bench.has_captured(0, datagram(Direction::Received)));
        assert!(bench.has_captured(0, datagram(Direction::Sent)));
        assert!(bench.has_settled(|capturing| capturing.peers().count() == 1));
        assert!(matches!(heard.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
        assert!(matches!(
            heard.recv_timeout(PATIENCE),
            Ok(Feed::Datagram(Datagram {
                direction: Direction::Sent,
                ..
            }))
        ));
        assert_eq!(
            bench
                .handle
                .read(|capturing| capturing.packets_before_console_sent().packets()),
            1
        );
    }

    #[test]
    fn announces_each_new_peer_once_however_many_packets_it_sends() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        let (peers, announced) = std::sync::mpsc::channel();
        assert!(
            bench
                .handle
                .has_subscribed(Subscription::Peers(Sink::new(move |address| {
                    peers.send(address).is_ok()
                })))
        );
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        for _ in 0..3 {
            assert!(bench.has_captured(0, datagram(Direction::Sent)));
        }
        let other = Ipv4Addr::new(203, 0, 113, 9);
        assert!(bench.has_captured(0, from(other, Direction::Sent)));
        let player = "2606:4700:4700::1111"
            .parse::<std::net::Ipv6Addr>()
            .expect("an address");
        assert!(bench.has_captured(0, ipv6_datagram(Direction::Sent)));
        assert!(bench.has_settled(|capturing| capturing.peers().count() == 3));
        assert_eq!(
            announced.recv_timeout(PATIENCE),
            Ok(IpAddr::V4(Ipv4Addr::from(PLAYER)))
        );
        assert_eq!(announced.recv_timeout(PATIENCE), Ok(IpAddr::V4(other)));
        assert_eq!(announced.recv_timeout(PATIENCE), Ok(IpAddr::V6(player)));
        assert!(announced.try_recv().is_err());
    }

    #[test]
    fn a_pause_cancels_the_old_capture_and_a_resume_opens_a_new_one() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        let heard = subscribed(&bench);
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        bench.change_addresses(computer_adapters(HOME, IDLE, IDLE));
        assert!(
            bench.has_settled(|capturing| matches!(capturing.state(), CaptureState::Paused { .. }))
        );
        assert!(matches!(heard.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
        assert_eq!(
            heard.recv_timeout(PATIENCE),
            Ok(Feed::Paused(Closing {
                run: RunNumber(1),
                statistics: None
            }))
        );
        assert!(!bench.has_captured(0, datagram(Direction::Sent)));
        bench.change_addresses(computer_adapters(HOME, IDLE, SHARED));
        assert!(bench.has_opened(2));
        assert!(bench.has_captured(1, datagram(Direction::Sent)));
        assert!(bench.has_settled(|capturing| capturing.peers().count() == 1));
        let delivered: Vec<Feed> = heard.try_iter().collect();
        assert!(
            delivered.iter().any(|item| matches!(item, Feed::Resumed(Run { number: RunNumber(2), adapter }) if adapter.name == OTHER_HOTSPOT)),
            "{delivered:?}"
        );
    }

    #[test]
    fn a_capture_that_can_not_open_fails_with_the_reason_and_stop_closes_it() {
        let bench = Bench::start(Machine {
            refusal: Some(Unopened::Thread(Message::new("no thread"))),
            ..working(computer_adapters(HOME, SHARED, IDLE))
        });
        let heard = subscribed(&bench);
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_settled(|capturing| matches!(
            capturing.state(),
            CaptureState::Failed { reason, .. } if *reason == CaptureFailure::Unopened(Unopened::Thread(Message::new("no thread")))
        )));
        bench.with(|machine| machine.refusal = None);
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_settled(|capturing| running(capturing).is_some()));
        assert!(bench.handle.has_sent(Command::Stop));
        assert!(bench.has_settled(|capturing| capturing.state() == &CaptureState::Stopped));
        let delivered: Vec<Feed> = (0..4)
            .filter_map(|_| heard.recv_timeout(PATIENCE).ok())
            .collect();
        assert!(
            matches!(
                delivered.as_slice(),
                [
                    Feed::Started(Run {
                        number: RunNumber(1),
                        ..
                    }),
                    Feed::Closed(Closing {
                        run: RunNumber(1),
                        statistics: None
                    }),
                    Feed::Started(Run {
                        number: RunNumber(2),
                        ..
                    }),
                    Feed::Closed(Closing {
                        run: RunNumber(2),
                        statistics: None
                    })
                ]
            ),
            "{delivered:?}"
        );
    }

    #[test]
    fn a_failed_capture_lists_again_and_pauses_if_its_adapter_is_gone() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        let listings = bench.with(|machine| {
            machine.adapters = Some(Ok(computer_adapters(HOME, IDLE, IDLE)));
            machine.listings
        });
        assert!(bench.has_captured(
            0,
            CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(Message::new(
                "read error"
            ))))
        ));
        assert!(
            bench.has_settled(|capturing| matches!(capturing.state(), CaptureState::Paused { .. }))
        );
        assert_eq!(bench.with(|machine| machine.listings), listings + 1);
    }

    #[test]
    fn a_reader_never_sees_a_failure_that_listing_again_turns_into_a_pause() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        let reader = bench.handle.view();
        bench.with(|machine| {
            machine.adapters = Some(Ok(computer_adapters(HOME, IDLE, IDLE)));
            machine.reader = Some(reader);
        });
        assert!(bench.has_captured(
            0,
            CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(Message::new(
                "read error"
            ))))
        ));
        assert!(
            bench.has_settled(|capturing| matches!(capturing.state(), CaptureState::Paused { .. }))
        );
        let read = bench.with(|machine| machine.read_while_listing.clone());
        assert!(
            matches!(read.as_slice(), [CaptureState::Capturing { .. }]),
            "{read:?}"
        );
    }

    fn subscribed(bench: &Bench) -> std::sync::mpsc::Receiver<Feed> {
        let (feed, heard) = std::sync::mpsc::channel();
        assert!(
            bench
                .handle
                .has_subscribed(Subscription::Feed(Sink::new(move |item| {
                    feed.send(item).is_ok()
                })))
        );
        heard
    }

    #[test]
    fn the_same_hotspot_loss_announces_the_same_in_either_order() {
        let mut feeds = Vec::new();
        for is_failure_first in [false, true] {
            let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
            let heard = subscribed(&bench);
            assert!(bench.handle.has_sent(Command::start()));
            assert!(bench.has_opened(1));
            if is_failure_first {
                assert!(bench.has_captured(
                    0,
                    CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(Message::new(
                        "read error"
                    ))))
                ));
                assert!(bench.has_settled(|capturing| matches!(
                    capturing.state(),
                    CaptureState::Failed { .. }
                )));
                bench.change_addresses(computer_adapters(HOME, IDLE, IDLE));
            } else {
                bench.change_addresses(computer_adapters(HOME, IDLE, IDLE));
            }
            assert!(
                bench.has_settled(|capturing| matches!(
                    capturing.state(),
                    CaptureState::Paused { .. }
                ))
            );
            feeds.push(
                (0..2)
                    .filter_map(|_| heard.recv_timeout(PATIENCE).ok())
                    .collect::<Vec<_>>(),
            );
        }
        assert_eq!(feeds.first(), feeds.last());
        assert!(
            matches!(
                feeds.first().map(Vec::as_slice),
                Some([
                    Feed::Started(_),
                    Feed::Paused(Closing {
                        run: RunNumber(1),
                        statistics: None
                    })
                ])
            ),
            "{feeds:?}"
        );
    }

    #[test]
    fn a_failure_that_moves_to_another_adapter_announces_paused_then_resumed_in_either_order() {
        let statistics = Statistics {
            received: 5,
            dropped: 1,
        };
        let mut feeds = Vec::new();
        for is_failure_first in [false, true] {
            let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
            let heard = subscribed(&bench);
            assert!(bench.handle.has_sent(Command::start()));
            assert!(bench.has_opened(1));
            assert!(bench.has_captured(0, CaptureEvent::Statistics(statistics)));
            assert!(bench.has_settled(|capturing| matches!(
                capturing.state(),
                CaptureState::Capturing {
                    statistics: Some(latest),
                    ..
                } if *latest == statistics
            )));
            if is_failure_first {
                assert!(bench.has_captured(
                    0,
                    CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(Message::new(
                        "read error"
                    ))))
                ));
                assert!(bench.has_settled(|capturing| matches!(
                    capturing.state(),
                    CaptureState::Failed { .. }
                )));
                bench.change_addresses(computer_adapters(HOME, IDLE, SHARED));
            } else {
                bench.with(|machine| {
                    machine.adapters = Some(Ok(computer_adapters(HOME, IDLE, SHARED)));
                });
                assert!(bench.has_captured(
                    0,
                    CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(Message::new(
                        "read error"
                    ))))
                ));
            }
            assert!(bench.has_opened(2));
            assert!(bench.has_settled(|capturing| running(capturing).is_some()));
            feeds.push(
                (0..3)
                    .filter_map(|_| heard.recv_timeout(PATIENCE).ok())
                    .collect::<Vec<_>>(),
            );
        }
        assert_eq!(feeds.first(), feeds.last());
        assert!(
            matches!(
                feeds.first().map(Vec::as_slice),
                Some([
                    Feed::Started(Run {
                        number: RunNumber(1),
                        ..
                    }),
                    Feed::Paused(Closing {
                        run: RunNumber(1),
                        statistics: Some(latest)
                    }),
                    Feed::Resumed(Run {
                        number: RunNumber(2),
                        ..
                    })
                ]) if *latest == statistics
            ),
            "{feeds:?}"
        );
    }

    #[test]
    fn a_broken_npcap_hides_the_adapters_found_before() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        assert!(bench.has_settled(|capturing| matches!(capturing.source(), Source::Found(_))));
        bench.with(|machine| machine.detection = Some(Err(NpcapProblem::Broken)));
        assert!(bench.handle.has_sent(Command::CheckNpcap));
        assert!(
            bench.has_settled(|capturing| capturing.npcap() == Some(Err(NpcapProblem::Broken)))
        );
        assert_eq!(bench.handle.read(Capturing::source), Source::Unchecked);
        assert!(
            bench
                .handle
                .read(|capturing| capturing.adapters().is_empty())
        );
    }

    #[test]
    fn a_subscriber_that_joins_mid_run_hears_which_run_it_joined() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        let heard = subscribed(&bench);
        assert!(matches!(
            heard.recv_timeout(PATIENCE),
            Ok(Feed::Resumed(Run {
                number: RunNumber(1),
                ..
            }))
        ));
    }

    #[test]
    fn stops_listing_adapters_once_npcap_breaks() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        bench.with(|machine| machine.detection = Some(Err(NpcapProblem::Broken)));
        assert!(bench.handle.has_sent(Command::CheckNpcap));
        assert!(
            bench.has_settled(|capturing| capturing.npcap() == Some(Err(NpcapProblem::Broken)))
        );
        let listings = bench.with(|machine| machine.listings);
        bench.change_addresses(computer_adapters(HOME, IDLE, IDLE));
        assert!(bench.has_captured(
            0,
            CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(Message::new(
                "read error"
            ))))
        ));
        assert!(
            bench.has_settled(|capturing| matches!(capturing.state(), CaptureState::Failed { .. }))
        );
        assert_eq!(bench.with(|machine| machine.listings), listings);
    }

    #[test]
    fn opens_the_adapter_you_choose() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        assert!(bench.handle.has_sent(Command::Choose(named(WIFI))));
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        assert_eq!(
            bench.with(|machine| machine
                .captures
                .first()
                .map(|(adapter, _)| adapter.name.clone())),
            Some(WIFI.to_owned())
        );
    }

    #[test]
    fn a_later_history_sink_takes_the_feed_from_the_one_before() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        let (first_feed, first) = std::sync::mpsc::channel();
        assert!(
            bench
                .handle
                .has_subscribed(Subscription::History(Sink::new(move |item| {
                    first_feed.send(item).is_ok()
                })))
        );
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        assert!(bench.has_captured(0, datagram(Direction::Sent)));
        assert!(bench.has_settled(|capturing| capturing.peers().count() == 1));
        assert!(matches!(first.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
        assert!(matches!(
            first.recv_timeout(PATIENCE),
            Ok(Feed::Datagram(Datagram { .. }))
        ));
        let (second_feed, second) = std::sync::mpsc::channel();
        assert!(
            bench
                .handle
                .has_subscribed(Subscription::History(Sink::new(move |item| {
                    second_feed.send(item).is_ok()
                })))
        );
        assert!(matches!(
            second.recv_timeout(PATIENCE),
            Ok(Feed::Resumed(Run {
                number: RunNumber(1),
                ..
            }))
        ));
        assert!(bench.has_captured(0, datagram(Direction::Received)));
        assert!(matches!(
            second.recv_timeout(PATIENCE),
            Ok(Feed::Datagram(Datagram { .. }))
        ));
        assert!(first.try_recv().is_err());
    }

    #[test]
    fn a_dead_feed_sink_stops_hearing_the_feed() {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        let live = subscribed(&bench);
        let visits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&visits);
        assert!(
            bench
                .handle
                .has_subscribed(Subscription::Feed(Sink::new(move |_| {
                    counter.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    false
                })))
        );
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        assert!(is_done_within(&bench.changes, PATIENCE, || visits
            .load(std::sync::atomic::Ordering::Acquire)
            > 0));
        assert!(matches!(
            live.recv_timeout(PATIENCE),
            Ok(Feed::Started(Run {
                number: RunNumber(1),
                ..
            }))
        ));
        assert!(bench.has_captured(0, datagram(Direction::Sent)));
        assert!(matches!(
            live.recv_timeout(PATIENCE),
            Ok(Feed::Datagram(Datagram { .. }))
        ));
        assert_eq!(visits.load(std::sync::atomic::Ordering::Acquire), 1);
    }
    #[cfg(windows)]
    mod snapshot_benchmark {
        use std::hint::black_box;
        use std::marker::PhantomData;
        use std::net::Ipv4Addr;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::thread;
        use std::time::Instant;

        use super::{
            Capturing, Direction, HOME, IDLE, PATIENCE, PEER_LIMIT, RunNumber, SHARED,
            computer_adapters, from, ready,
        };
        use crate::service::{Changes, Moment, Publisher, Service, View, start};

        struct Quiet<T>(PhantomData<T>);

        impl<T: Clone + Send + Sync + 'static> Service for Quiet<T> {
            type Command = ();
            type Event = ();
            type State = T;

            const THREAD: &str = "quiet";

            fn command(&mut self, (): (), _: Moment) {}

            fn event(&mut self, (): (), _: Moment) {}
        }

        fn publishing(initial: Capturing) -> (Publisher<Capturing>, View<Capturing>) {
            let changes = Changes::default();
            let (sender, receiver) = mpsc::channel();
            let handle = start(initial, &changes.doorbell(), move |publisher, _mailbox| {
                let _ = sender.send(publisher);
                Quiet(PhantomData)
            })
            .expect("the quiet service starts");
            let publisher = receiver
                .recv_timeout(PATIENCE)
                .expect("the publisher arrives");
            let view = handle.view();
            handle.stop().expect("the quiet service stops");
            (publisher, view)
        }

        #[test]
        #[ignore = "a measurement of a snapshot read over a full peer table, run by hand on the PC with --ignored --nocapture"]
        fn measures_a_snapshot_read_while_packets_arrive() {
            const UPDATES: usize = 200_000;
            let player = Ipv4Addr::from(0x5100_0000_u32);
            let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
            capturing.start();
            for host in 0..PEER_LIMIT {
                let address = Ipv4Addr::from(
                    0x5100_0000_u32 + u32::try_from(host).expect("the limit fits an address"),
                );
                assert!(
                    capturing
                        .captured(RunNumber(1), &from(address, Direction::Sent))
                        .is_some()
                );
            }
            assert_eq!(capturing.peers().count(), PEER_LIMIT);

            let copy_started = Instant::now();
            let copy = capturing.clone();
            let copy_time = copy_started.elapsed();
            black_box(&copy);
            drop(copy);

            let (mut publisher, view) = publishing(capturing);
            let read_started = Instant::now();
            let read_peers = view.read(|capturing| {
                let peers: Vec<_> = capturing.peers().iter().copied().collect();
                peers.len()
            });
            let read_time = read_started.elapsed();
            black_box(read_peers);
            let alone_started = Instant::now();
            for _ in 0..UPDATES {
                publisher.update(|capturing| {
                    let _ = capturing.captured(RunNumber(1), &from(player, Direction::Sent));
                });
            }
            let alone = alone_started.elapsed();

            let is_done = Arc::new(AtomicBool::new(false));
            let finished = Arc::clone(&is_done);
            let (begins, is_beginning) = mpsc::channel();
            let reader = thread::spawn(move || {
                let mut reads = 0usize;
                let mut copied = 0usize;
                let mut announced = false;
                while !finished.load(Ordering::Acquire) {
                    copied += view.read(|capturing| {
                        if !announced {
                            announced = true;
                            let _ = begins.send(());
                        }
                        let peers: Vec<_> = capturing.peers().iter().copied().collect();
                        peers.len()
                    });
                    reads += 1;
                }
                (reads, copied)
            });
            is_beginning
                .recv_timeout(PATIENCE)
                .expect("the reader holds the table");
            let shared_started = Instant::now();
            for _ in 0..UPDATES {
                publisher.update(|capturing| {
                    let _ = capturing.captured(RunNumber(1), &from(player, Direction::Sent));
                });
            }
            let shared = shared_started.elapsed();
            is_done.store(true, Ordering::Release);
            let (reads, copied) = reader.join().expect("the reader ends");

            let updates = u32::try_from(UPDATES).expect("the count fits");
            println!(
                "snapshot benchmark: {PEER_LIMIT} peers, one copy {copy_time:?}, one snapshot read {read_time:?}, {UPDATES} updates alone {alone:?} ({:?} each), {UPDATES} updates with a reader taking {reads} snapshots {shared:?} ({:?} each), {copied} peers copied",
                alone / updates,
                shared / updates
            );
            assert_eq!(reads * PEER_LIMIT, copied);
            assert_eq!(
                publisher.read(|capturing| capturing
                    .peers()
                    .get(player.into())
                    .map(|peer| peer.sent.packets)),
                Some(1 + 2 * u64::try_from(UPDATES).expect("the count fits"))
            );
            assert_eq!(
                publisher.read(|capturing| capturing.peers().count()),
                PEER_LIMIT
            );
        }
    }
}
