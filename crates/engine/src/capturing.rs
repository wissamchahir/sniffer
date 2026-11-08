#[cfg(windows)]
mod windows;

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use crate::adapter::{Adapter, CaptureAdapter, Choice, Origin, choose, chosen, console, find};
use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, Statistics};
use crate::datagram::{Datagram, Direction, Unread};
use crate::devices::Devices;
use crate::npcap::{Npcap, NpcapProblem};
use crate::peers::Peers;
use crate::service::{Cancel, Mailbox, Moment, Publisher, Service, Sink};

#[cfg(windows)]
pub use windows::WindowsCapture;

pub const PEER_LIMIT: usize = 20_000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketsBeforeConsoleSent {
    packets: u64,
    addresses: HashSet<Ipv4Addr>,
}

impl PacketsBeforeConsoleSent {
    fn record(&mut self, address: Ipv4Addr) {
        self.packets = self.packets.saturating_add(1);
        if self.addresses.len() < PEER_LIMIT {
            self.addresses.insert(address);
        }
    }

    #[must_use]
    pub fn packets(&self) -> u64 {
        self.packets
    }

    #[must_use]
    pub fn addresses(&self) -> usize {
        self.addresses.len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunNumber(u64);

impl fmt::Display for RunNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl From<RunNumber> for u64 {
    fn from(number: RunNumber) -> Self {
        number.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub number: RunNumber,
    pub adapter: CaptureAdapter,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Unchecked,
    Found(CaptureAdapter),
    Absent,
    Unlisted(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closing {
    pub run: RunNumber,
    pub statistics: Option<Statistics>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Feed {
    Started(Run),
    Resumed(Run),
    Datagram(Datagram),
    Paused(Closing),
    Closed(Closing),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Live(RunNumber),
    Paused(RunNumber),
    Failed(RunNumber),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark {
    phase: Phase,
    list: u64,
    statistics: Option<(RunNumber, Statistics)>,
}

pub enum Command {
    Choose(Choice),
    Start,
    Stop,
    Settle(Sink<()>),
    CheckNpcap,
    Subscribe(Sink<Feed>),
    RouteHistory(Sink<Feed>),
}

pub enum Event {
    AddressesChanged,
    Captured { run: RunNumber, event: CaptureEvent },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Listing {
    adapters: Vec<Adapter>,
    internet_address: Option<IpAddr>,
}

impl Listing {
    fn holds(&self, adapter: &CaptureAdapter) -> bool {
        match adapter.origin {
            Origin::ThisPc | Origin::Chosen => find(&self.adapters, adapter, self.internet_address)
                .is_some_and(|found| {
                    found.name == adapter.name && found.network == adapter.network
                }),
            Origin::Console(_) => adapter.is_listed(&self.adapters),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capturing {
    npcap: Option<Result<Npcap, NpcapProblem>>,
    listing: Option<Result<Listing, String>>,
    is_following_adapters: bool,
    choice: Choice,
    state: CaptureState,
    peers: Peers,
    devices: Devices,
    packets_before_console_sent: PacketsBeforeConsoleSent,
    left_out: u64,
    unread_ipv6: u64,
    unread_teredo: u64,
    last_run: u64,
    list: u64,
}

impl Default for Capturing {
    fn default() -> Self {
        Self {
            npcap: None,
            listing: None,
            is_following_adapters: false,
            choice: Choice::Automatic,
            state: CaptureState::Stopped,
            peers: Peers::default(),
            devices: Devices::default(),
            packets_before_console_sent: PacketsBeforeConsoleSent::default(),
            left_out: 0,
            unread_ipv6: 0,
            unread_teredo: 0,
            last_run: 0,
            list: 0,
        }
    }
}

impl Capturing {
    #[must_use]
    pub fn npcap(&self) -> Option<Result<Npcap, NpcapProblem>> {
        self.npcap
    }

    #[must_use]
    pub fn state(&self) -> &CaptureState {
        &self.state
    }

    #[must_use]
    pub fn peers(&self) -> &Peers {
        &self.peers
    }

    #[must_use]
    pub fn devices(&self) -> &Devices {
        &self.devices
    }

    #[must_use]
    pub fn packets_before_console_sent(&self) -> &PacketsBeforeConsoleSent {
        &self.packets_before_console_sent
    }

    #[must_use]
    pub fn left_out(&self) -> u64 {
        self.left_out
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
    pub fn is_following_adapters(&self) -> bool {
        self.is_following_adapters
    }

    #[must_use]
    pub fn choice(&self) -> &Choice {
        &self.choice
    }

    #[must_use]
    pub fn adapters(&self) -> &[Adapter] {
        match &self.listing {
            Some(Ok(listing)) => &listing.adapters,
            Some(Err(_)) | None => &[],
        }
    }

    #[must_use]
    pub fn automatic(&self) -> Option<CaptureAdapter> {
        let Some(Ok(listing)) = &self.listing else {
            return None;
        };
        choose(&listing.adapters, listing.internet_address)
    }

    #[must_use]
    pub fn source(&self) -> Source {
        match (&self.listing, &self.choice) {
            (None, _) => Source::Unchecked,
            (Some(Err(reason)), _) => Source::Unlisted(reason.clone()),
            (Some(Ok(_)), Choice::Automatic) => {
                self.automatic().map_or(Source::Absent, Source::Found)
            }
            (Some(Ok(listing)), Choice::Named(id)) => {
                chosen(&listing.adapters, id).map_or(Source::Absent, Source::Found)
            }
        }
    }

    #[must_use]
    pub fn offer(&self) -> Option<CaptureAdapter> {
        let (CaptureState::Capturing { run, .. } | CaptureState::Paused { run }) = &self.state
        else {
            return None;
        };
        let Some(Ok(listing)) = &self.listing else {
            return None;
        };
        (run.adapter.origin == Origin::ThisPc)
            .then(|| console(&listing.adapters))
            .flatten()
    }

    fn live_run(&self) -> Option<&Run> {
        match &self.state {
            CaptureState::Capturing { run, .. } => Some(run),
            CaptureState::Stopped | CaptureState::Paused { .. } | CaptureState::Failed { .. } => {
                None
            }
        }
    }

    fn mark(&self) -> Mark {
        Mark {
            phase: match &self.state {
                CaptureState::Stopped => Phase::Idle,
                CaptureState::Capturing { run, .. } => Phase::Live(run.number),
                CaptureState::Paused { run } => Phase::Paused(run.number),
                CaptureState::Failed { run, .. } => Phase::Failed(run.number),
            },
            list: self.list,
            statistics: match &self.state {
                CaptureState::Capturing {
                    run,
                    statistics: Some(statistics),
                } => Some((run.number, *statistics)),
                CaptureState::Stopped
                | CaptureState::Capturing {
                    statistics: None, ..
                }
                | CaptureState::Paused { .. }
                | CaptureState::Failed { .. } => None,
            },
        }
    }

    fn announcements(&self, before: Mark) -> Vec<Feed> {
        let after = self.mark();
        let is_new_list = after.list != before.list;
        let ended = match (before.phase, after.phase) {
            (Phase::Live(old), Phase::Paused(_) | Phase::Live(_))
                if !is_new_list && after.phase != before.phase =>
            {
                Some(Feed::Paused(Closing {
                    run: old,
                    statistics: before
                        .statistics
                        .filter(|(run, _)| *run == old)
                        .map(|(_, statistics)| statistics),
                }))
            }
            (Phase::Live(old) | Phase::Paused(old), Phase::Live(_)) if is_new_list => {
                Some(Feed::Closed(Closing {
                    run: old,
                    statistics: before
                        .statistics
                        .filter(|(run, _)| *run == old)
                        .map(|(_, statistics)| statistics),
                }))
            }
            (Phase::Live(old) | Phase::Paused(old), Phase::Idle | Phase::Failed(_)) => {
                Some(Feed::Closed(Closing {
                    run: old,
                    statistics: before
                        .statistics
                        .filter(|(run, _)| *run == old)
                        .map(|(_, statistics)| statistics),
                }))
            }
            _ => None,
        };
        let is_new = |run: &Run| match before.phase {
            Phase::Live(number) | Phase::Paused(number) | Phase::Failed(number) => {
                number != run.number
            }
            Phase::Idle => true,
        };
        let opened = match &self.state {
            CaptureState::Capturing { run, .. } | CaptureState::Failed { run, .. }
                if is_new(run) =>
            {
                Some(run)
            }
            CaptureState::Stopped
            | CaptureState::Capturing { .. }
            | CaptureState::Paused { .. }
            | CaptureState::Failed { .. } => None,
        }
        .map(|run| {
            if is_new_list {
                Feed::Started(run.clone())
            } else {
                Feed::Resumed(run.clone())
            }
        });
        let failed = match &self.state {
            CaptureState::Failed { run, .. } if is_new(run) => Some(Feed::Closed(Closing {
                run: run.number,
                statistics: None,
            })),
            CaptureState::Stopped
            | CaptureState::Capturing { .. }
            | CaptureState::Paused { .. }
            | CaptureState::Failed { .. } => None,
        };
        ended.into_iter().chain(opened).chain(failed).collect()
    }

    fn start(&mut self) {
        if !matches!(self.npcap, Some(Ok(_))) {
            return;
        }
        let Source::Found(adapter) = self.source() else {
            return;
        };
        self.peers = Peers::default();
        self.devices = Devices::default();
        self.packets_before_console_sent = PacketsBeforeConsoleSent::default();
        self.left_out = 0;
        self.unread_ipv6 = 0;
        self.unread_teredo = 0;
        self.list = self.list.saturating_add(1);
        self.state = CaptureState::Capturing {
            run: self.next_run(adapter),
            statistics: None,
        };
    }

    fn stop(&mut self) {
        self.state = CaptureState::Stopped;
    }

    fn listed(&mut self, listing: Result<Listing, String>) {
        if let Ok(listing) = &listing {
            let following = match &self.state {
                CaptureState::Capturing { run, .. } | CaptureState::Failed { run, .. }
                    if !listing.holds(&run.adapter) =>
                {
                    Some(run.clone())
                }
                CaptureState::Paused { run } => Some(run.clone()),
                CaptureState::Stopped
                | CaptureState::Capturing { .. }
                | CaptureState::Failed { .. } => None,
            };
            if let Some(run) = following {
                self.state = match find(&listing.adapters, &run.adapter, listing.internet_address) {
                    Some(adapter) => CaptureState::Capturing {
                        run: self.next_run(adapter),
                        statistics: None,
                    },
                    None => CaptureState::Paused { run },
                };
            }
        }
        self.listing = Some(listing);
    }

    fn captured(&mut self, number: RunNumber, event: CaptureEvent) -> bool {
        let CaptureState::Capturing { run, statistics } = &mut self.state else {
            return false;
        };
        if run.number != number {
            return false;
        }
        match event {
            CaptureEvent::Datagram(datagram) => {
                if self.peers.get(datagram.remote).is_none() {
                    if datagram.direction == Direction::Received {
                        self.packets_before_console_sent.record(datagram.remote);
                        return false;
                    }
                    if self.peers.count() >= PEER_LIMIT {
                        self.left_out = self.left_out.saturating_add(1);
                        return false;
                    }
                }
                self.peers.record(datagram);
                self.devices.record(datagram);
            }
            CaptureEvent::Unread(unread) => match unread {
                Unread::Ipv6 => self.unread_ipv6 = self.unread_ipv6.saturating_add(1),
                Unread::Teredo => self.unread_teredo = self.unread_teredo.saturating_add(1),
            },
            CaptureEvent::Statistics(latest) => *statistics = Some(latest),
            CaptureEvent::Idle => {}
            CaptureEvent::Ended(end) => {
                let reason = match end {
                    CaptureEnd::Failed(failure) => failure,
                    CaptureEnd::Finished | CaptureEnd::Stopped => CaptureFailure::EndedOnItsOwn,
                };
                self.state = CaptureState::Failed {
                    run: run.clone(),
                    reason,
                };
            }
        }
        true
    }

    fn end(
        &mut self,
        number: RunNumber,
        end: CaptureEnd,
        listing: Option<Result<Listing, String>>,
    ) {
        if self.captured(number, CaptureEvent::Ended(end))
            && let Some(listing) = listing
        {
            self.listed(listing);
        }
    }

    fn next_run(&mut self, adapter: CaptureAdapter) -> Run {
        self.last_run = self.last_run.saturating_add(1);
        Run {
            number: RunNumber(self.last_run),
            adapter,
        }
    }
}

pub trait CaptureSystem: Send + 'static {
    fn detect_npcap(&self) -> Result<Npcap, NpcapProblem>;

    fn list_adapters(&self) -> Result<Vec<Adapter>, String>;

    fn internet_address(&self) -> Option<IpAddr>;

    fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>>;

    fn open(&self, adapter: &CaptureAdapter, events: Sink<CaptureEvent>) -> Result<(), String>;
}

pub struct CaptureService {
    capturing: Publisher<Capturing>,
    system: Box<dyn CaptureSystem>,
    mailbox: Mailbox<Self>,
    watch: Option<Box<dyn Send>>,
    open_run: Option<(RunNumber, Cancel)>,
    subscribers: Vec<Sink<Feed>>,
    history: Option<Sink<Feed>>,
}

impl CaptureService {
    #[must_use]
    pub fn new(
        capturing: Publisher<Capturing>,
        system: Box<dyn CaptureSystem>,
        mailbox: Mailbox<Self>,
    ) -> Self {
        Self {
            capturing,
            system,
            mailbox,
            watch: None,
            open_run: None,
            subscribers: Vec::new(),
            history: None,
        }
    }

    fn check_npcap(&mut self) {
        let detection = self.system.detect_npcap();
        self.capturing
            .update(|capturing| capturing.npcap = Some(detection));
        if detection.is_ok() && self.watch.is_none() {
            self.watch = self
                .system
                .watch_addresses(self.mailbox.sink(|()| Event::AddressesChanged));
            let is_following = self.watch.is_some();
            self.capturing
                .update(|capturing| capturing.is_following_adapters = is_following);
        }
        self.list_again();
    }

    fn listing(&self) -> Option<Result<Listing, String>> {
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

    fn apply(&mut self, change: impl FnOnce(&mut Capturing)) {
        let before = self.capturing.read(Capturing::mark);
        self.capturing.update(change);
        while self.settle_once() {}
        let live = self
            .capturing
            .read(|capturing| capturing.live_run().map(|run| run.number));
        if self.open_run.as_ref().map(|(number, _)| *number) != live {
            self.open_run = None;
        }
        let announcements = self
            .capturing
            .read(|capturing| capturing.announcements(before));
        for item in &announcements {
            self.feed(item);
        }
    }

    fn settle_once(&mut self) -> bool {
        let open = self.open_run.as_ref().map(|(number, _)| *number);
        let unopened = self.capturing.read(|capturing| {
            capturing
                .live_run()
                .filter(|run| Some(run.number) != open)
                .cloned()
        });
        unopened.is_some_and(|run| self.open(&run))
    }

    fn open(&mut self, run: &Run) -> bool {
        let number = run.number;
        let (events, cancel) = self
            .mailbox
            .sink(move |event| Event::Captured { run: number, event })
            .cancellable();
        self.open_run = Some((number, cancel));
        let Some(reason) = self.system.open(&run.adapter, events).err() else {
            return false;
        };
        let listing = self.listing();
        self.capturing.update(|capturing| {
            capturing.end(
                number,
                CaptureEnd::Failed(CaptureFailure::Unopened(reason)),
                listing,
            );
        });
        true
    }

    fn feed(&mut self, item: &Feed) {
        if self
            .history
            .as_ref()
            .is_some_and(|history| !history.deliver(item.clone()))
        {
            self.history = None;
        }
        self.subscribers
            .retain(|subscriber| subscriber.deliver(item.clone()));
    }

    fn subscribe(&mut self, subscriber: Sink<Feed>) {
        let live = self
            .capturing
            .read(|capturing| capturing.live_run().cloned());
        if live.is_none_or(|run| subscriber.deliver(Feed::Resumed(run))) {
            self.subscribers.push(subscriber);
        }
    }

    fn route_history(&mut self, history: Sink<Feed>) {
        let live = self
            .capturing
            .read(|capturing| capturing.live_run().cloned());
        if live.is_none_or(|run| history.deliver(Feed::Resumed(run))) {
            self.history = Some(history);
        }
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
            Command::Choose(choice) => self.apply(|capturing| capturing.choice = choice),
            Command::Start => self.apply(Capturing::start),
            Command::Stop => self.apply(Capturing::stop),
            Command::Settle(settled) => {
                let _ = settled.deliver(());
            }
            Command::CheckNpcap => self.check_npcap(),
            Command::Subscribe(subscriber) => self.subscribe(subscriber),
            Command::RouteHistory(history) => self.route_history(history),
        }
    }

    fn event(&mut self, event: Event, _now: Moment) {
        match event {
            Event::AddressesChanged => self.list_again(),
            Event::Captured {
                event: CaptureEvent::Idle,
                ..
            } => {}
            Event::Captured {
                run,
                event: CaptureEvent::Ended(end),
            } => {
                let listing = self.listing();
                self.apply(|capturing| capturing.end(run, end, listing));
            }
            Event::Captured { run, event } => {
                let datagram = match &event {
                    CaptureEvent::Datagram(datagram) => Some(*datagram),
                    CaptureEvent::Unread(_)
                    | CaptureEvent::Statistics(_)
                    | CaptureEvent::Idle
                    | CaptureEvent::Ended(_) => None,
                };
                let mut is_accepted = false;
                self.apply(|capturing| is_accepted = capturing.captured(run, event));
                if let Some(datagram) = datagram.filter(|_| is_accepted) {
                    self.feed(&Feed::Datagram(datagram));
                }
            }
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
        PEER_LIMIT, Run, RunNumber, Source,
    };
    use crate::adapter::{
        Adapter, AdapterId, CaptureAdapter, Choice, InterfaceAddress, Origin, Sharing,
    };
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, Statistics};
    use crate::datagram::{Datagram, Direction, Ports, Unread};
    use crate::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use crate::service::tests::until;
    use crate::service::{Changes, Doorbell, Sink, View, start};

    const WIFI: &str = "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}";
    const HOTSPOT: &str = "\\Device\\NPF_{773F8938-E387-4C49-8973-E7E249562D55}";
    const OTHER_HOTSPOT: &str = "\\Device\\NPF_{5F6D7EB5-C054-4B7F-BDE6-06AD4C77DA12}";
    const PLAYER: [u8; 4] = [74, 125, 250, 129];
    const PATIENCE: Duration = Duration::from_secs(1);

    fn npcap() -> Npcap {
        Npcap {
            version: NpcapVersion::MINIMUM,
            access: CaptureAccess::StandardUser,
        }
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

    fn pc(wifi: [u8; 4], hotspot: [u8; 4], other_hotspot: [u8; 4]) -> Vec<Adapter> {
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
        let mut capturing = Capturing {
            npcap: Some(Ok(npcap())),
            ..Capturing::default()
        };
        capturing.listed(Ok(listing(adapters, HOME)));
        capturing
    }

    fn datagram(direction: Direction) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            remote: Ipv4Addr::from(PLAYER),
            local: Ipv4Addr::new(192, 168, 137, 23),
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
            .live_run()
            .map(|run| (run.number, run.adapter.name.clone()))
    }

    fn run_of(capturing: &Capturing) -> RunNumber {
        running(capturing).expect("a capture runs").0
    }

    #[test]
    fn starts_on_the_console_adapter_before_this_pc() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        assert_eq!(
            running(&capturing),
            Some((RunNumber(1), HOTSPOT.to_owned()))
        );
        let mut without_console = ready(pc(HOME, IDLE, IDLE));
        without_console.start();
        assert_eq!(
            running(&without_console),
            Some((RunNumber(1), WIFI.to_owned()))
        );
    }

    #[test]
    fn starts_nothing_without_npcap_or_an_adapter() {
        let mut missing = ready(pc(HOME, SHARED, IDLE));
        missing.npcap = Some(Err(NpcapProblem::Missing));
        missing.start();
        assert_eq!(missing.state(), &CaptureState::Stopped);
        let mut unchecked = Capturing::default();
        unchecked.start();
        assert_eq!(unchecked.state(), &CaptureState::Stopped);
        let mut nothing = ready(Vec::new());
        nothing.start();
        assert_eq!(nothing.state(), &CaptureState::Stopped);
        assert_eq!(nothing.source(), Source::Absent);
    }

    #[test]
    fn stays_on_this_pc_and_offers_a_console_adapter_that_appears() {
        let mut capturing = ready(pc(HOME, IDLE, IDLE));
        capturing.start();
        assert_eq!(capturing.offer(), None);
        capturing.listed(Ok(listing(pc(HOME, SHARED, IDLE), HOME)));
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

    fn from(remote: Ipv4Addr, direction: Direction) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            ports: Ports {
                local: 3074,
                remote: 3074,
            },
            remote,
            local: Ipv4Addr::new(192, 168, 137, 23),
            hardware: None,
            direction,
            bytes: 48,
            time: SystemTime::UNIX_EPOCH,
        })
    }

    #[test]
    fn counts_the_packets_and_addresses_from_before_the_console_sends() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        for _ in 0..3 {
            assert!(!capturing.captured(RunNumber(1), datagram(Direction::Received)));
        }
        for host in 0..1000_u32 {
            let stranger = Ipv4Addr::from(0x5100_0000 + host);
            assert!(!capturing.captured(RunNumber(1), from(stranger, Direction::Received)));
        }
        assert_eq!(capturing.peers().count(), 0);
        let before = capturing.packets_before_console_sent();
        assert_eq!((before.packets(), before.addresses()), (1003, 1001));
        assert!(capturing.captured(RunNumber(1), datagram(Direction::Sent)));
        assert!(capturing.captured(RunNumber(1), datagram(Direction::Received)));
        assert_eq!(
            capturing
                .peers()
                .get(Ipv4Addr::from(PLAYER))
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
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        let first = 0x5100_0000_u32;
        let limit = u32::try_from(PEER_LIMIT).expect("the limit fits an address count");
        for host in 0..=limit {
            assert!(!capturing.captured(
                RunNumber(1),
                from(Ipv4Addr::from(first + host), Direction::Received)
            ));
        }
        let counted = capturing.packets_before_console_sent();
        assert_eq!(
            (counted.packets(), counted.addresses()),
            (u64::from(limit) + 1, PEER_LIMIT)
        );
    }

    #[test]
    fn counts_what_it_cannot_read_and_starts_again_with_a_new_run() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        assert!(capturing.captured(RunNumber(1), CaptureEvent::Unread(Unread::Ipv6)));
        assert!(capturing.captured(RunNumber(1), CaptureEvent::Unread(Unread::Teredo)));
        assert!(capturing.captured(RunNumber(1), CaptureEvent::Unread(Unread::Teredo)));
        assert_eq!((capturing.unread_ipv6(), capturing.unread_teredo()), (1, 2));
        assert_eq!(capturing.peers().count(), 0);
        capturing.start();
        assert_eq!((capturing.unread_ipv6(), capturing.unread_teredo()), (0, 0));
    }

    #[test]
    fn keeps_no_more_peers_than_its_limit() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        let first = 0x5100_0000_u32;
        let limit = u32::try_from(PEER_LIMIT).expect("the limit fits an address count");
        for host in 0..=limit {
            capturing.captured(
                RunNumber(1),
                from(Ipv4Addr::from(first + host), Direction::Sent),
            );
        }
        assert_eq!(capturing.peers().count(), PEER_LIMIT);
        let empty = capturing.packets_before_console_sent();
        assert_eq!(
            (empty.packets(), empty.addresses(), capturing.left_out()),
            (0, 0, 1)
        );
        assert!(!capturing.captured(
            RunNumber(1),
            from(Ipv4Addr::from(first + limit + 1), Direction::Received)
        ));
        let counted = capturing.packets_before_console_sent();
        assert_eq!(
            (counted.packets(), counted.addresses(), capturing.left_out()),
            (1, 1, 1)
        );
        assert!(capturing.captured(
            RunNumber(1),
            from(Ipv4Addr::from(first), Direction::Received)
        ));
        capturing.start();
        assert_eq!(capturing.left_out(), 0);
    }

    #[test]
    fn keeps_each_device_on_this_side_that_sends() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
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
            assert!(capturing.captured(RunNumber(1), from_device(local, hardware, direction)));
        }
        assert_eq!(
            capturing
                .devices()
                .iter()
                .map(|device| (device.address, device.hardware))
                .collect::<Vec<_>>(),
            [(console, sony), (phone, random)]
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
            remote: Ipv4Addr::from(PLAYER),
            local,
            hardware: Some(hardware),
            direction,
            bytes: 48,
            time: SystemTime::UNIX_EPOCH,
        })
    }

    #[test]
    fn pauses_when_the_hotspot_stops_and_keeps_the_peers() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        assert!(capturing.captured(RunNumber(1), datagram(Direction::Sent)));
        capturing.listed(Ok(listing(pc(HOME, IDLE, IDLE), HOME)));
        assert!(matches!(
            capturing.state(),
            CaptureState::Paused { run } if run.number == RunNumber(1)
        ));
        assert_eq!(capturing.peers().count(), 1);
        assert_eq!(capturing.offer(), None);
    }

    #[test]
    fn resumes_when_the_hotspot_comes_back_on_another_adapter() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        assert!(capturing.captured(RunNumber(1), datagram(Direction::Sent)));
        capturing.listed(Ok(listing(pc(HOME, IDLE, IDLE), HOME)));
        capturing.listed(Ok(listing(pc(HOME, IDLE, IDLE), HOME)));
        assert!(matches!(capturing.state(), CaptureState::Paused { .. }));
        capturing.listed(Ok(listing(pc(HOME, IDLE, SHARED), HOME)));
        assert_eq!(
            running(&capturing),
            Some((RunNumber(2), OTHER_HOTSPOT.to_owned()))
        );
        assert_eq!(capturing.peers().count(), 1);
    }

    #[test]
    fn follows_this_pc_onto_a_new_network() {
        let mut capturing = ready(pc(HOME, IDLE, IDLE));
        capturing.start();
        let moved = [10, 0, 0, 5];
        capturing.listed(Ok(listing(pc(moved, IDLE, IDLE), moved)));
        assert!(matches!(
            capturing.state(),
            CaptureState::Capturing { run, .. }
                if run.number == RunNumber(2)
                    && run.adapter.network == AddressBlock::try_from("10.0.0.0/24").expect("a block")
        ));
    }

    #[test]
    fn follows_this_pc_when_windows_routes_the_internet_through_another_adapter() {
        let mut capturing = ready(pc(HOME, IDLE, IDLE));
        capturing.start();
        let cable = [192, 168, 1, 20];
        let mut adapters = pc(HOME, IDLE, IDLE);
        adapters.push(adapter(
            "\\Device\\NPF_{2767E945-4140-4467-88D0-E01EE0481F21}",
            "Intel(R) Ethernet Connection (10) I219-LM",
            cable,
        ));
        let before = capturing.mark();
        capturing.listed(Ok(listing(adapters, cable)));
        assert_eq!(
            running(&capturing),
            Some((
                RunNumber(2),
                "\\Device\\NPF_{2767E945-4140-4467-88D0-E01EE0481F21}".to_owned()
            ))
        );
        assert!(matches!(
            capturing.announcements(before).as_slice(),
            [
                Feed::Paused(Closing {
                    run: RunNumber(1),
                    statistics: None
                }),
                Feed::Resumed(_)
            ]
        ));
    }

    #[test]
    fn names_a_run_by_its_number() {
        assert_eq!(RunNumber(3).to_string(), "3");
        assert_eq!(u64::from(RunNumber(3)), 3);
    }

    fn named(name: &str) -> Choice {
        Choice::Named(AdapterId::of(name))
    }

    #[test]
    fn lists_every_adapter_and_what_automatic_would_pick() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        assert_eq!(capturing.adapters().len(), 3);
        assert_eq!(
            capturing.automatic().map(|picked| picked.name),
            Some(HOTSPOT.to_owned())
        );
        capturing.choice = named(WIFI);
        assert_eq!(capturing.choice(), &named(WIFI));
        assert!(matches!(capturing.source(), Source::Found(found) if found.name == WIFI));
        assert_eq!(
            capturing.automatic().map(|picked| picked.name),
            Some(HOTSPOT.to_owned())
        );
        assert_eq!(Capturing::default().adapters(), []);
        assert_eq!(Capturing::default().automatic(), None);
        let mut unlisted = Capturing::default();
        unlisted.listed(Err("access denied".to_owned()));
        assert_eq!(unlisted.adapters(), []);
    }

    #[test]
    fn pauses_when_the_chosen_adapter_goes_away_and_never_falls_back() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.choice = named(WIFI);
        capturing.start();
        assert_eq!(running(&capturing), Some((RunNumber(1), WIFI.to_owned())));
        let mut without_wifi = pc(HOME, SHARED, IDLE);
        without_wifi.remove(0);
        capturing.listed(Ok(listing(without_wifi, SHARED)));
        assert!(matches!(capturing.state(), CaptureState::Paused { .. }));
        assert_eq!(capturing.offer(), None);
        let before = capturing.mark();
        capturing.listed(Ok(listing(pc(HOME, SHARED, IDLE), HOME)));
        assert_eq!(running(&capturing), Some((RunNumber(2), WIFI.to_owned())));
        assert!(matches!(
            capturing.announcements(before).as_slice(),
            [Feed::Resumed(Run {
                number: RunNumber(2),
                ..
            })]
        ));
    }

    #[test]
    fn follows_the_chosen_adapter_onto_a_new_network() {
        let mut capturing = ready(pc(HOME, IDLE, IDLE));
        capturing.choice = named(WIFI);
        capturing.start();
        let moved = [10, 0, 0, 5];
        capturing.listed(Ok(listing(pc(moved, IDLE, IDLE), HOME)));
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
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.choice = named("{NOT-THERE}");
        assert_eq!(capturing.source(), Source::Absent);
        capturing.start();
        assert_eq!(capturing.state(), &CaptureState::Stopped);
    }

    #[test]
    fn a_new_choice_takes_effect_at_the_next_start() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        capturing.choice = named(WIFI);
        assert_eq!(
            running(&capturing),
            Some((RunNumber(1), HOTSPOT.to_owned()))
        );
        capturing.start();
        assert_eq!(running(&capturing), Some((RunNumber(2), WIFI.to_owned())));
    }

    #[test]
    fn a_failure_on_a_listed_adapter_waits_for_start() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        assert!(capturing.captured(
            RunNumber(1),
            CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(
                "read error".to_owned()
            )))
        ));
        capturing.listed(Ok(listing(pc(HOME, SHARED, IDLE), HOME)));
        assert!(matches!(
            capturing.state(),
            CaptureState::Failed { reason, .. } if *reason == CaptureFailure::Npcap("read error".to_owned())
        ));
        capturing.start();
        assert_eq!(
            running(&capturing),
            Some((RunNumber(2), HOTSPOT.to_owned()))
        );
    }

    #[test]
    fn a_failure_whose_adapter_then_vanishes_is_a_pause() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        assert!(capturing.captured(
            RunNumber(1),
            CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(
                "read error".to_owned()
            )))
        ));
        capturing.listed(Ok(listing(pc(HOME, IDLE, IDLE), HOME)));
        assert!(matches!(capturing.state(), CaptureState::Paused { .. }));
        capturing.listed(Ok(listing(pc(HOME, SHARED, IDLE), HOME)));
        assert_eq!(
            running(&capturing),
            Some((RunNumber(2), HOTSPOT.to_owned()))
        );
    }

    #[test]
    fn nothing_from_an_old_run_or_after_stop_changes_anything() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        capturing.listed(Ok(listing(pc(HOME, IDLE, IDLE), HOME)));
        assert!(!capturing.captured(RunNumber(1), datagram(Direction::Sent)));
        capturing.listed(Ok(listing(pc(HOME, SHARED, IDLE), HOME)));
        assert!(!capturing.captured(RunNumber(1), datagram(Direction::Sent)));
        assert!(!capturing.captured(
            RunNumber(1),
            CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap("late".to_owned())))
        ));
        assert_eq!(run_of(&capturing), RunNumber(2));
        capturing.stop();
        assert!(!capturing.captured(RunNumber(2), datagram(Direction::Sent)));
        assert_eq!(capturing.peers().count(), 0);
        assert_eq!(capturing.state(), &CaptureState::Stopped);
    }

    #[test]
    fn a_capture_that_ends_without_failing_is_a_failure() {
        for end in [CaptureEnd::Finished, CaptureEnd::Stopped] {
            let mut capturing = ready(pc(HOME, SHARED, IDLE));
            capturing.start();
            assert!(capturing.captured(RunNumber(1), CaptureEvent::Ended(end)));
            assert!(matches!(
                capturing.state(),
                CaptureState::Failed { reason, .. } if *reason == CaptureFailure::EndedOnItsOwn
            ));
        }
    }

    #[test]
    fn each_run_starts_its_statistics_again() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        let statistics = Statistics {
            received: 9,
            dropped: 7,
        };
        assert!(capturing.captured(RunNumber(1), CaptureEvent::Statistics(statistics)));
        assert!(capturing.captured(RunNumber(1), CaptureEvent::Idle));
        assert!(matches!(
            capturing.state(),
            CaptureState::Capturing { statistics: Some(latest), .. } if *latest == statistics
        ));
        capturing.listed(Ok(listing(pc(HOME, IDLE, IDLE), HOME)));
        capturing.listed(Ok(listing(pc(HOME, SHARED, IDLE), HOME)));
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
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        assert!(capturing.captured(RunNumber(1), datagram(Direction::Sent)));
        capturing.stop();
        assert_eq!(capturing.peers().count(), 1);
        capturing.start();
        assert_eq!(capturing.peers().count(), 0);
    }

    #[test]
    fn a_failed_listing_changes_nothing_but_the_source() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        assert_eq!(Capturing::default().source(), Source::Unchecked);
        assert_eq!(Capturing::default().offer(), None);
        capturing.start();
        capturing.listed(Err("access denied".to_owned()));
        assert_eq!(
            running(&capturing),
            Some((RunNumber(1), HOTSPOT.to_owned()))
        );
        assert_eq!(
            capturing.source(),
            Source::Unlisted("access denied".to_owned())
        );
        assert_eq!(capturing.offer(), None);
    }

    #[test]
    fn announces_a_new_list_apart_from_a_carried_on_one() {
        let mut capturing = ready(pc(HOME, IDLE, IDLE));
        let before = capturing.mark();
        capturing.start();
        assert!(matches!(
            capturing.announcements(before).as_slice(),
            [Feed::Started(Run {
                number: RunNumber(1),
                ..
            })]
        ));
        let before = capturing.mark();
        let moved = [10, 0, 0, 5];
        capturing.listed(Ok(listing(pc(moved, IDLE, IDLE), moved)));
        assert!(matches!(
            capturing.announcements(before).as_slice(),
            [
                Feed::Paused(Closing {
                    run: RunNumber(1),
                    statistics: None
                }),
                Feed::Resumed(Run {
                    number: RunNumber(2),
                    ..
                })
            ]
        ));
        let before = capturing.mark();
        capturing.start();
        assert!(matches!(
            capturing.announcements(before).as_slice(),
            [
                Feed::Closed(Closing {
                    run: RunNumber(2),
                    statistics: None
                }),
                Feed::Started(Run {
                    number: RunNumber(3),
                    ..
                })
            ]
        ));
        let before = capturing.mark();
        assert!(capturing.captured(RunNumber(3), datagram(Direction::Sent)));
        assert_eq!(capturing.announcements(before), []);
    }

    #[test]
    fn announces_a_run_that_fails_to_open_as_started_and_closed() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        let before = capturing.mark();
        capturing.start();
        capturing.end(
            RunNumber(1),
            CaptureEnd::Failed(CaptureFailure::Unopened("no thread".to_owned())),
            Some(Ok(listing(pc(HOME, SHARED, IDLE), HOME))),
        );
        let announced = capturing.announcements(before);
        assert!(
            matches!(
                announced.as_slice(),
                [
                    Feed::Started(Run {
                        number: RunNumber(1),
                        ..
                    }),
                    Feed::Closed(Closing {
                        run: RunNumber(1),
                        statistics: None
                    })
                ]
            ),
            "{announced:?}"
        );
    }

    #[test]
    fn closes_a_paused_run_when_stopped_or_started_again() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        let before = capturing.mark();
        capturing.listed(Ok(listing(pc(HOME, IDLE, IDLE), HOME)));
        assert_eq!(
            capturing.announcements(before),
            [Feed::Paused(Closing {
                run: RunNumber(1),
                statistics: None
            })]
        );
        let mut stopped = capturing.clone();
        let before = stopped.mark();
        stopped.stop();
        assert_eq!(
            stopped.announcements(before),
            [Feed::Closed(Closing {
                run: RunNumber(1),
                statistics: None
            })]
        );
        let before = capturing.mark();
        capturing.listed(Ok(listing(pc(HOME, IDLE, IDLE), HOME)));
        assert_eq!(capturing.announcements(before), []);
        capturing.start();
        assert!(matches!(
            capturing.announcements(before).as_slice(),
            [
                Feed::Closed(Closing {
                    run: RunNumber(1),
                    statistics: None
                }),
                Feed::Started(Run {
                    number: RunNumber(2),
                    ..
                })
            ]
        ));
    }

    #[test]
    fn a_resume_after_a_pause_carries_the_list_on() {
        let mut capturing = ready(pc(HOME, SHARED, IDLE));
        capturing.start();
        capturing.listed(Ok(listing(pc(HOME, IDLE, IDLE), HOME)));
        let before = capturing.mark();
        capturing.listed(Ok(listing(pc(HOME, SHARED, IDLE), HOME)));
        assert!(matches!(
            capturing.announcements(before).as_slice(),
            [Feed::Resumed(Run {
                number: RunNumber(2),
                ..
            })]
        ));
        let before = capturing.mark();
        assert!(capturing.captured(
            RunNumber(2),
            CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(
                "read error".to_owned()
            )))
        ));
        assert_eq!(
            capturing.announcements(before),
            [Feed::Closed(Closing {
                run: RunNumber(2),
                statistics: None
            })]
        );
        let before = capturing.mark();
        capturing.listed(Ok(listing(pc(HOME, IDLE, IDLE), HOME)));
        capturing.listed(Ok(listing(pc(HOME, SHARED, IDLE), HOME)));
        assert!(matches!(
            capturing.announcements(before).as_slice(),
            [Feed::Resumed(Run {
                number: RunNumber(3),
                ..
            })]
        ));
    }

    #[derive(Default)]
    struct Machine {
        detection: Option<Result<Npcap, NpcapProblem>>,
        adapters: Option<Result<Vec<Adapter>, String>>,
        listings: u32,
        is_watchable: bool,
        watches: Vec<Sink<()>>,
        captures: Vec<(CaptureAdapter, Sink<CaptureEvent>)>,
        refusal: Option<String>,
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

        fn list_adapters(&self) -> Result<Vec<Adapter>, String> {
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

        fn open(&self, adapter: &CaptureAdapter, events: Sink<CaptureEvent>) -> Result<(), String> {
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
                move |publisher, mailbox| CaptureService::new(publisher, Box::new(system), mailbox),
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

        fn settle(&self, is_done: impl Fn(&Capturing) -> bool) -> bool {
            settle(&self.changes, &self.handle.view(), is_done)
        }

        fn until(&self, is_done: impl Fn(&Machine) -> bool) -> bool {
            until(&self.changes, PATIENCE, || {
                self.with(|machine| is_done(machine))
            })
        }

        fn opened(&self, count: usize) -> bool {
            self.until(|machine| machine.captures.len() >= count)
        }

        fn capture(&self, index: usize, event: CaptureEvent) -> bool {
            self.with(|machine| {
                machine
                    .captures
                    .get(index)
                    .is_some_and(|(_, events)| events.deliver(event))
            })
        }

        fn change_addresses(&self, adapters: Vec<Adapter>) {
            self.with(|machine| {
                machine.adapters = Some(Ok(adapters));
                machine
                    .watches
                    .first()
                    .is_some_and(|changes| changes.deliver(()))
            });
        }
    }

    fn settle<T>(changes: &Changes, view: &View<T>, is_done: impl Fn(&T) -> bool) -> bool {
        until(changes, PATIENCE, || view.read(&is_done))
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
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        assert!(bench.settle(|capturing| matches!(capturing.source(), Source::Found(_))));
        assert!(bench.handle.read(Capturing::is_following_adapters));
        assert_eq!(bench.handle.read(Capturing::npcap), Some(Ok(npcap())));
        assert!(bench.handle.send(Command::CheckNpcap));
        assert!(bench.until(|machine| machine.listings >= 2));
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
        assert!(bench.settle(|capturing| capturing.npcap().is_some()));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.handle.send(Command::CheckNpcap));
        assert!(bench.settle(|_| true));
        assert_eq!(
            bench.with(|machine| (machine.listings, machine.watches.len())),
            (0, 0)
        );
        assert_eq!(bench.handle.read(Capturing::source), Source::Unchecked);
        bench.with(|machine| machine.detection = Some(Ok(npcap())));
        assert!(bench.handle.send(Command::CheckNpcap));
        assert!(bench.settle(|capturing| capturing.source() == Source::Absent));
    }

    #[test]
    fn says_when_windows_refuses_to_report_address_changes() {
        let bench = Bench::start(Machine {
            is_watchable: false,
            ..working(pc(HOME, SHARED, IDLE))
        });
        assert!(bench.settle(|capturing| matches!(capturing.source(), Source::Found(_))));
        assert!(!bench.handle.read(Capturing::is_following_adapters));
    }

    #[test]
    fn opens_a_capture_once_however_much_it_delivers() {
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
        assert!(bench.capture(0, datagram(Direction::Sent)));
        assert!(bench.capture(
            0,
            CaptureEvent::Statistics(Statistics {
                received: 1,
                dropped: 0,
            })
        ));
        assert!(bench.settle(|capturing| matches!(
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
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        let (feed, heard) = std::sync::mpsc::channel();
        assert!(bench.handle.send(Command::Subscribe(Sink::new(move |item| {
            feed.send(item).is_ok()
        }))));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
        assert!(bench.capture(0, datagram(Direction::Sent)));
        assert!(bench.capture(0, CaptureEvent::Idle));
        assert!(bench.settle(|capturing| capturing.peers().count() == 1));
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
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        let (feed, heard) = std::sync::mpsc::channel();
        assert!(bench.handle.send(Command::Subscribe(Sink::new(move |item| {
            feed.send(item).is_ok()
        }))));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
        assert!(bench.capture(0, datagram(Direction::Received)));
        assert!(bench.capture(0, datagram(Direction::Sent)));
        assert!(bench.settle(|capturing| capturing.peers().count() == 1));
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
    fn a_pause_cancels_the_old_capture_and_a_resume_opens_a_new_one() {
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        let (feed, heard) = std::sync::mpsc::channel();
        assert!(bench.handle.send(Command::Subscribe(Sink::new(move |item| {
            feed.send(item).is_ok()
        }))));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
        bench.change_addresses(pc(HOME, IDLE, IDLE));
        assert!(bench.settle(|capturing| matches!(capturing.state(), CaptureState::Paused { .. })));
        assert!(matches!(heard.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
        assert_eq!(
            heard.recv_timeout(PATIENCE),
            Ok(Feed::Paused(Closing {
                run: RunNumber(1),
                statistics: None
            }))
        );
        assert!(!bench.capture(0, datagram(Direction::Sent)));
        bench.change_addresses(pc(HOME, IDLE, SHARED));
        assert!(bench.opened(2));
        assert!(bench.capture(1, datagram(Direction::Sent)));
        assert!(bench.settle(|capturing| capturing.peers().count() == 1));
        let delivered: Vec<Feed> = heard.try_iter().collect();
        assert!(
            delivered.iter().any(|item| matches!(item, Feed::Resumed(Run { number: RunNumber(2), adapter }) if adapter.name == OTHER_HOTSPOT)),
            "{delivered:?}"
        );
    }

    #[test]
    fn a_capture_that_can_not_open_fails_with_the_reason_and_stop_closes_it() {
        let bench = Bench::start(Machine {
            refusal: Some("Sniffer couldn't start the capture: no thread".to_owned()),
            ..working(pc(HOME, SHARED, IDLE))
        });
        let heard = subscribed(&bench);
        assert!(bench.handle.send(Command::Start));
        assert!(bench.settle(|capturing| matches!(
            capturing.state(),
            CaptureState::Failed { reason, .. } if *reason == CaptureFailure::Unopened("Sniffer couldn't start the capture: no thread".to_owned())
        )));
        bench.with(|machine| machine.refusal = None);
        assert!(bench.handle.send(Command::Start));
        assert!(bench.settle(|capturing| running(capturing).is_some()));
        assert!(bench.handle.send(Command::Stop));
        assert!(bench.settle(|capturing| capturing.state() == &CaptureState::Stopped));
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
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
        let listings = bench.with(|machine| {
            machine.adapters = Some(Ok(pc(HOME, IDLE, IDLE)));
            machine.listings
        });
        assert!(bench.capture(
            0,
            CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(
                "read error".to_owned()
            )))
        ));
        assert!(bench.settle(|capturing| matches!(capturing.state(), CaptureState::Paused { .. })));
        assert_eq!(bench.with(|machine| machine.listings), listings + 1);
    }

    #[test]
    fn a_reader_never_sees_a_failure_that_listing_again_turns_into_a_pause() {
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
        let reader = bench.handle.view();
        bench.with(|machine| {
            machine.adapters = Some(Ok(pc(HOME, IDLE, IDLE)));
            machine.reader = Some(reader);
        });
        assert!(bench.capture(
            0,
            CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(
                "read error".to_owned()
            )))
        ));
        assert!(bench.settle(|capturing| matches!(capturing.state(), CaptureState::Paused { .. })));
        let read = bench.with(|machine| machine.read_while_listing.clone());
        assert!(
            matches!(read.as_slice(), [CaptureState::Capturing { .. }]),
            "{read:?}"
        );
    }

    fn subscribed(bench: &Bench) -> std::sync::mpsc::Receiver<Feed> {
        let (feed, heard) = std::sync::mpsc::channel();
        assert!(bench.handle.send(Command::Subscribe(Sink::new(move |item| {
            feed.send(item).is_ok()
        }))));
        heard
    }

    #[test]
    fn the_same_hotspot_loss_announces_the_same_in_either_order() {
        let mut feeds = Vec::new();
        for is_failure_first in [false, true] {
            let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
            let heard = subscribed(&bench);
            assert!(bench.handle.send(Command::Start));
            assert!(bench.opened(1));
            if is_failure_first {
                bench.with(|machine| machine.adapters = Some(Ok(pc(HOME, IDLE, IDLE))));
                assert!(bench.capture(
                    0,
                    CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(
                        "read error".to_owned()
                    )))
                ));
            } else {
                bench.change_addresses(pc(HOME, IDLE, IDLE));
            }
            assert!(
                bench.settle(|capturing| matches!(capturing.state(), CaptureState::Paused { .. }))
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
    fn a_subscriber_that_joins_mid_run_hears_which_run_it_joined() {
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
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
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
        bench.with(|machine| machine.detection = Some(Err(NpcapProblem::Broken)));
        assert!(bench.handle.send(Command::CheckNpcap));
        assert!(bench.settle(|capturing| capturing.npcap() == Some(Err(NpcapProblem::Broken))));
        let listings = bench.with(|machine| machine.listings);
        bench.change_addresses(pc(HOME, IDLE, IDLE));
        assert!(bench.capture(
            0,
            CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(
                "read error".to_owned()
            )))
        ));
        assert!(bench.settle(|capturing| matches!(capturing.state(), CaptureState::Failed { .. })));
        assert_eq!(bench.with(|machine| machine.listings), listings);
    }

    #[test]
    fn opens_the_adapter_you_choose() {
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        assert!(bench.handle.send(Command::Choose(named(WIFI))));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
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
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        let (first_feed, first) = std::sync::mpsc::channel();
        assert!(
            bench
                .handle
                .send(Command::RouteHistory(Sink::new(move |item| {
                    first_feed.send(item).is_ok()
                })))
        );
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
        assert!(bench.capture(0, datagram(Direction::Sent)));
        assert!(bench.settle(|capturing| capturing.peers().count() == 1));
        assert!(matches!(first.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
        assert!(matches!(
            first.recv_timeout(PATIENCE),
            Ok(Feed::Datagram(Datagram { .. }))
        ));
        let (second_feed, second) = std::sync::mpsc::channel();
        assert!(
            bench
                .handle
                .send(Command::RouteHistory(Sink::new(move |item| {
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
        assert!(bench.capture(0, datagram(Direction::Received)));
        assert!(matches!(
            second.recv_timeout(PATIENCE),
            Ok(Feed::Datagram(Datagram { .. }))
        ));
        assert!(first.try_recv().is_err());
    }

    #[test]
    fn a_dead_history_sink_stops_hearing_the_feed() {
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        let visits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&visits);
        assert!(bench.handle.send(Command::RouteHistory(Sink::new(move |_| {
            counter.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            false
        }))));
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
        assert!(until(&bench.changes, PATIENCE, || visits
            .load(std::sync::atomic::Ordering::Acquire)
            > 0));
        let (live_feed, live) = std::sync::mpsc::channel();
        assert!(
            bench
                .handle
                .send(Command::RouteHistory(Sink::new(move |item| {
                    live_feed.send(item).is_ok()
                })))
        );
        assert!(matches!(
            live.recv_timeout(PATIENCE),
            Ok(Feed::Resumed(Run {
                number: RunNumber(1),
                ..
            }))
        ));
    }

    #[test]
    fn stops_feeding_a_subscriber_that_left() {
        let bench = Bench::start(working(pc(HOME, SHARED, IDLE)));
        let (feed, heard) = std::sync::mpsc::channel();
        assert!(bench.handle.send(Command::Subscribe(Sink::new(move |item| {
            feed.send(item).is_ok()
        }))));
        drop(heard);
        assert!(bench.handle.send(Command::Start));
        assert!(bench.opened(1));
        assert!(bench.capture(0, datagram(Direction::Sent)));
        assert!(bench.settle(|capturing| capturing.peers().count() == 1));
    }

    #[test]
    fn names_each_way_of_capturing_it_can_follow() {
        let hotspot = Origin::Console(Sharing::MobileHotspot);
        assert_eq!(hotspot.to_string(), "Mobile Hotspot");
    }
}
