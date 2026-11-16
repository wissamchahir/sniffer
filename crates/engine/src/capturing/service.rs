use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::adapter::{Adapter, CaptureAdapter, Choice, ListFailure};
use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, STATISTICS_INTERVAL, Unopened};
use crate::datagram::{Datagram, Direction, Syn};
use crate::log::Log;
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::npcap::{Npcap, NpcapProblem};
use crate::peers::Admission;
use crate::processes::{PortOwners, ProcessName, Reading};
use crate::service::Cause;
use crate::service::{Cancel, Commands, Handle, Mailbox, Moment, Publisher, Reply, Service, Sink};
use crate::special::Registry;
use crate::watching::DeviceChoice;

use super::discovery::Listing;
use super::state::{
    Capturing, Feed, PauseAnswer, ResumeAnswer, Run, RunNumber, StartAnswer, Transition,
};

#[cfg(test)]
use super::discovery::StartRefusal;

pub enum Subscription {
    Feed(Sink<Feed>),
    Runs(Sink<Feed>),
    History(Sink<Vec<Feed>>),
    Peers(Sink<IpAddr>),
    Syns(Sink<Syn>),
}

pub enum Command {
    Choose(Choice),
    ChooseDevice(DeviceChoice),
    ChooseMirroring(Mirroring),
    ChooseProcess(Option<ProcessName>),
    Start(Reply<StartAnswer>),
    Pause(Reply<PauseAnswer>),
    Resume(Reply<ResumeAnswer>),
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

    pub(crate) fn pause() -> Self {
        let (reply, _) = Reply::channel(PauseAnswer::Stopped);
        Self::Pause(reply)
    }

    pub(crate) fn resume() -> Self {
        let (reply, _) = Reply::channel(ResumeAnswer::Stopped);
        Self::Resume(reply)
    }
}

pub enum Event {
    AddressesChanged,
    AddressWatchFailed(Cause),
    Captured { run: RunNumber, event: CaptureEvent },
}

pub trait CaptureSystem: Send + 'static {
    fn detect_npcap(&self) -> Result<Npcap, NpcapProblem>;

    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure>;

    fn internet_address(&self) -> Option<IpAddr>;

    fn watch_addresses(&self, changes: Sink<()>, failures: Sink<Cause>) -> Option<Box<dyn Send>>;

    fn open(
        &self,
        adapter: &CaptureAdapter,
        mirroring: Mirroring,
        events: Sink<CaptureEvent>,
        special: Arc<Registry>,
    ) -> Result<(), Unopened>;

    fn read_processes(&self) -> Result<Reading, Message>;
}

pub struct CaptureService {
    capturing: Publisher<Capturing>,
    system: Box<dyn CaptureSystem>,
    mailbox: Mailbox<Self>,
    special: Arc<Registry>,
    watch: Option<Box<dyn Send>>,
    open_run: Option<OpenRun>,
    subscribers: Vec<Sink<Feed>>,
    run_subscribers: Vec<Sink<Feed>>,
    peer_subscribers: Vec<Sink<IpAddr>>,
    syn_subscribers: Vec<Sink<Syn>>,
    history: Option<Sink<Vec<Feed>>>,
    heard: Vec<Feed>,
    owners: PortOwners,
    missed: HashSet<u16>,
    next_reading: Option<Instant>,
    is_on_this_computer: bool,
    log: Log,
}

pub(crate) const HISTORY_BATCH: usize = 64;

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
            run_subscribers: Vec::new(),
            peer_subscribers: Vec::new(),
            syn_subscribers: Vec::new(),
            history: None,
            heard: Vec::new(),
            owners: PortOwners::default(),
            missed: HashSet::new(),
            next_reading: None,
            is_on_this_computer: false,
            log: Log::default(),
        }
    }

    pub(crate) fn logging(mut self, log: Log) -> Self {
        self.log = log;
        self
    }

    fn check_npcap(&mut self) {
        let detection = self.system.detect_npcap();
        self.capturing
            .update(|capturing| capturing.detected(detection));
        if detection.is_ok() && self.watch.is_none() {
            self.watch = self.system.watch_addresses(
                self.mailbox.sink(|()| Event::AddressesChanged),
                self.mailbox.sink(Event::AddressWatchFailed),
            );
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
        Some(
            self.system
                .list_adapters()
                .map(|adapters| Listing::new(adapters, self.system.internet_address())),
        )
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
            capturing.sent_runs(transitions.len());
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
        self.is_on_this_computer = self.capturing.read(Capturing::is_on_this_computer);
        for transition in &transitions {
            self.log.write(transition.entry());
            self.feed(&transition.feed());
        }
        result
    }

    fn read_processes(&mut self, now: Instant) {
        self.next_reading = now.checked_add(STATISTICS_INTERVAL);
        self.missed.clear();
        let (failure, is_running) = match self.system.read_processes() {
            Ok(reading) => {
                self.owners = PortOwners::of(reading);
                let is_running = self
                    .capturing
                    .read(|capturing| capturing.process_choice().cloned())
                    .map(|chosen| self.owners.is_running(&chosen));
                (None, is_running)
            }
            Err(failure) => (Some(failure), None),
        };
        self.apply(|capturing| {
            capturing.read_processes(failure);
            is_running.map_or_else(Vec::new, |is_running| capturing.follow_process(is_running))
        });
    }

    fn is_reading_processes(&self) -> bool {
        self.capturing
            .read(|capturing| capturing.is_on_this_computer() && !capturing.state().is_over())
    }

    fn owner(&mut self, datagram: &Datagram, now: Instant) -> Option<ProcessName> {
        if !self.is_on_this_computer {
            return None;
        }
        let port = datagram.ports.local;
        if let Some(owner) = self.owners.owner(datagram.local, port) {
            return Some(owner.clone());
        }
        if datagram.direction != Direction::Sent || self.missed.contains(&port) {
            return None;
        }
        self.read_processes(now);
        self.missed.insert(port);
        self.owners.owner(datagram.local, port).cloned()
    }

    fn captured(&mut self, run: RunNumber, event: &CaptureEvent, now: Instant) {
        if let CaptureEvent::Syn(syn) = event {
            let syn = *syn;
            if self
                .capturing
                .read(|capturing| capturing.admits_syn(run, &syn))
            {
                self.syn_subscribers
                    .retain(|subscriber| subscriber.has_delivered(syn));
            }
            return;
        }
        let datagram = if let CaptureEvent::Datagram(datagram) = event {
            Some(*datagram)
        } else {
            None
        };
        let owner = datagram.and_then(|datagram| self.owner(&datagram, now));
        let (admission, is_sent) = self.capturing.update(|capturing| {
            let admission = capturing.captured_from(run, event, owner.as_ref());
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
            .sink_reserving_room(
                move |event| Event::Captured { run: number, event },
                |event: &CaptureEvent| matches!(event, CaptureEvent::Ended(_)),
            )
            .cancellable();
        self.open_run = Some(OpenRun {
            number,
            _cancel: cancel,
        });
        let mirroring = self.capturing.read(Capturing::mirroring);
        let Some(reason) = self
            .system
            .open(&run.adapter, mirroring, events, Arc::clone(&self.special))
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
            capturing.sent_runs(transitions.len());
            transitions
        }))
    }

    fn feed(&mut self, item: &Feed) {
        if self.history.is_some() {
            self.heard.push(item.clone());
            if item.is_run_letter() || self.heard.len() >= HISTORY_BATCH {
                self.send_heard();
            }
        }
        self.subscribers
            .retain(|subscriber| subscriber.has_delivered(item.clone()));
        if !matches!(item, Feed::Datagram(_)) {
            self.run_subscribers
                .retain(|subscriber| subscriber.has_delivered(item.clone()));
        }
    }

    fn send_heard(&mut self) {
        if self.heard.is_empty() {
            return;
        }
        let capacity = self.heard.len();
        let heard = std::mem::replace(&mut self.heard, Vec::with_capacity(capacity));
        if self
            .history
            .as_ref()
            .is_some_and(|history| !history.has_delivered(heard))
        {
            self.history = None;
        }
    }

    fn join(&mut self, subscription: Subscription) {
        match subscription {
            Subscription::Feed(subscriber) => self.subscribe_feed(subscriber),
            Subscription::Runs(subscriber) => self.subscribe_runs(subscriber),
            Subscription::History(history) => self.route_history(history),
            Subscription::Peers(subscriber) => self.subscribe_peers(subscriber),
            Subscription::Syns(subscriber) => self.syn_subscribers.push(subscriber),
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

    fn subscribe_runs(&mut self, subscriber: Sink<Feed>) {
        let live = self
            .capturing
            .read(|capturing| capturing.state().live_run().cloned());
        if live.is_none_or(|run| subscriber.has_delivered(Feed::Resumed(run))) {
            self.run_subscribers.push(subscriber);
        }
    }

    fn subscribe_peers(&mut self, subscriber: Sink<IpAddr>) {
        self.peer_subscribers.push(subscriber);
    }

    fn route_history(&mut self, history: Sink<Vec<Feed>>) {
        self.send_heard();
        let live = self
            .capturing
            .read(|capturing| capturing.state().live_run().cloned());
        if live.is_none_or(|run| history.has_delivered(vec![Feed::Resumed(run)])) {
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
            Command::ChooseDevice(choice) => self.apply(|capturing| {
                capturing.choose_device(choice);
                Vec::new()
            }),
            Command::ChooseMirroring(mirroring) => self.apply(|capturing| {
                capturing.choose_mirroring(mirroring);
                Vec::new()
            }),
            Command::ChooseProcess(choice) => self.apply(|capturing| {
                capturing.choose_process(choice);
                Vec::new()
            }),
            Command::Start(reply) => {
                let answer = self.apply_with(Capturing::start_run);
                reply.send(answer);
            }
            Command::Pause(reply) => {
                let answer = self.apply_with(Capturing::pause);
                reply.send(answer);
            }
            Command::Resume(reply) => {
                let listing = self.listing();
                let answer = self.apply_with(|capturing| capturing.resume(listing));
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

    fn event(&mut self, event: Event, now: Moment) {
        match event {
            Event::AddressesChanged => self.list_again(),
            Event::AddressWatchFailed(cause) => {
                self.capturing
                    .update(|capturing| capturing.address_watch_failed(cause));
            }
            Event::Captured {
                run,
                event: CaptureEvent::Ended(end),
            } => {
                let listing = self.listing();
                self.apply(|capturing| capturing.end(run, end, listing));
            }
            Event::Captured { run, event } => self.captured(run, &event, now.instant),
        }
    }

    fn due(&self, now: Moment) -> Option<Instant> {
        let reading = self
            .is_reading_processes()
            .then(|| self.next_reading.unwrap_or(now.instant));
        let heard = (!self.heard.is_empty()).then_some(now.instant);
        reading.into_iter().chain(heard).min()
    }

    fn wake(&mut self, now: Moment) {
        self.send_heard();
        if self.is_reading_processes()
            && self
                .next_reading
                .is_none_or(|next_reading| next_reading <= now.instant)
        {
            self.read_processes(now.instant);
        }
    }

    fn end(&mut self, _now: Moment) {
        self.apply(Capturing::stop);
        self.send_heard();
    }
}

#[cfg(test)]
mod tests;
