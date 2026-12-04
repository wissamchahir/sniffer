#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::fmt::{self, Debug, Formatter};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use crate::adapter::{Adapter, CaptureAdapter, Choice, ListFailure};
use crate::capture::{Conclusion, Fault, Observation, STATISTICS_INTERVAL, Unopened};
use crate::datagram::{Datagram, Direction, Syn};
use crate::devices::DeviceChoice;
use crate::log::Log;
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::npcap::{Defect, Npcap};
use crate::peers::Admission;
use crate::processes::{PortOwners, ProcessName, Reading};
use crate::service::Cause;
use crate::service::{Cancel, Commands, Handle, Mailbox, Moment, Publisher, Reply, Service, Sink};
use crate::special::Registry;

use super::discovery::Listing;
use super::run::{Feed, PauseAnswer, ResumeAnswer, Run, RunNumber, StartAnswer, Transition};
use super::state::Capturing;
use super::subscribers::Subscribers;

#[cfg(test)]
use super::discovery::StartRefusal;

#[derive(Debug)]
pub enum Subscription {
    Feed(Sink<Feed>),
    Runs(Sink<Feed>),
    History(Sink<Vec<Feed>>),
    Peers(Sink<IpAddr>),
    Syns(Sink<Syn>),
}

#[derive(Debug)]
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

#[derive(Debug)]
pub enum Event {
    AddressesChanged,
    AddressWatchFailed(Cause),
    Captured {
        run: RunNumber,
        observations: Vec<Observation>,
    },
}

pub trait CaptureSystem: Debug + Send + 'static {
    fn detect_npcap(&self) -> Result<(Npcap, Box<dyn LoadedCapture>), Defect>;

    fn internet_address(&self) -> Option<IpAddr>;

    fn watch_addresses(&self, changes: Sink<()>, failures: Sink<Cause>) -> Option<Box<dyn Send>>;

    fn read_processes(&self) -> Result<Reading, Message>;
}

pub trait LoadedCapture: Debug + Send + 'static {
    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure>;

    fn open(
        &self,
        adapter: &CaptureAdapter,
        mirroring: Mirroring,
        events: Sink<Vec<Observation>>,
        special: Arc<Registry>,
    ) -> Result<(), Unopened>;
}

pub struct CaptureService {
    capturing: Publisher<Capturing>,
    system: Box<dyn CaptureSystem>,
    loaded: Option<Box<dyn LoadedCapture>>,
    mailbox: Mailbox<Self>,
    special: Arc<Registry>,
    watch: Option<Box<dyn Send>>,
    open_run: Option<OpenRun>,
    subscribers: Subscribers,
    owners: PortOwners,
    missed: HashSet<u16>,
    next_reading: Option<Instant>,
    is_on_this_computer: bool,
    now: Moment,
    log: Log,
}

impl Debug for CaptureService {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CaptureService")
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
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
            loaded: None,
            mailbox,
            special,
            watch: None,
            open_run: None,
            subscribers: Subscribers::default(),
            owners: PortOwners::default(),
            missed: HashSet::new(),
            next_reading: None,
            is_on_this_computer: false,
            now: Moment {
                instant: Instant::now(),
                wall: SystemTime::UNIX_EPOCH,
            },
            log: Log::default(),
        }
    }

    pub(crate) fn logging(mut self, log: Log) -> Self {
        self.log = log;
        self
    }

    fn check_npcap(&mut self) {
        let detection = self.system.detect_npcap().map(|(npcap, loaded)| {
            self.loaded = Some(loaded);
            npcap
        });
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
        let loaded = self.loaded.as_ref()?;
        Some(
            loaded
                .list_adapters()
                .map(|adapters| Listing::new(adapters, self.system.internet_address())),
        )
    }

    fn list_again(&mut self) {
        if let Some(listing) = self.listing() {
            self.apply(|capturing| capturing.listed(listing));
        }
    }

    fn choose(&mut self, change: impl FnOnce(&mut Capturing)) {
        self.apply(|capturing| {
            change(capturing);
            Vec::new()
        });
    }

    fn answer<Answer>(
        &mut self,
        reply: Reply<Answer>,
        change: impl FnOnce(&mut Capturing) -> (Answer, Vec<Transition>),
    ) where
        Answer: Send + 'static,
    {
        let answer = self.apply_with(change);
        reply.send(answer);
    }

    fn apply(&mut self, change: impl FnOnce(&mut Capturing) -> Vec<Transition>) {
        self.apply_with(|capturing| ((), change(capturing)));
    }

    fn apply_with<R>(&mut self, change: impl FnOnce(&mut Capturing) -> (R, Vec<Transition>)) -> R {
        let now = self.now;
        let (result, mut transitions) = self.capturing.update(|capturing| {
            let (result, transitions) = change(capturing);
            capturing.sent_runs(transitions.len());
            capturing.keep_time(now);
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
            self.subscribers.feed(&transition.feed());
        }
        result
    }

    fn read_processes(&mut self, now: Instant) {
        self.next_reading = now.checked_add(STATISTICS_INTERVAL);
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
            is_running.map_or_else(Vec::new, |is_process_running| {
                capturing.follow_process(is_process_running)
            })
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

    fn captured(&mut self, run: RunNumber, event: &Observation, now: Instant) {
        if let Observation::Syn(syn_reference) = event {
            let syn = *syn_reference;
            if self
                .capturing
                .read(|capturing| capturing.admits_syn(run, &syn))
            {
                self.subscribers.retain_syns(syn);
            }
            return;
        }
        let datagram = if let Observation::Datagram(datagram) = event {
            Some(*datagram)
        } else {
            None
        };
        let owner = datagram.and_then(|observed_datagram| self.owner(&observed_datagram, now));
        let admission = self
            .capturing
            .update_if(
                |capturing| capturing.is_changed_by(run, event),
                |capturing| {
                    let admission = capturing.captured_from(run, event, owner.as_ref(), now);
                    if matches!(admission, Some(Admission::Kept { .. })) {
                        capturing.sent_feed();
                    }
                    admission
                },
            )
            .flatten();
        if let (Some(kept_datagram), Some(Admission::Kept { is_new })) = (datagram, admission) {
            if is_new {
                self.subscribers.announce(kept_datagram.remote);
            }
            self.subscribers.feed(&Feed::Datagram(kept_datagram));
        }
    }

    fn observed(&mut self, run: RunNumber, observation: Observation, now: Instant) {
        if let Observation::Ended(end) = observation {
            let listing = self.listing();
            self.apply(|capturing| capturing.end(run, end, listing));
        } else {
            self.captured(run, &observation, now);
        }
    }

    fn settle_once(&mut self) -> Option<OpeningRun> {
        let open = self.open_run.as_ref().map(|open| open.number);
        let unopened = self.capturing.read(|capturing| {
            capturing
                .state()
                .live_run()
                .filter(|run| Some(run.number) != open)
                .cloned()
        })?;
        self.open(&unopened)
    }

    fn open(&mut self, run: &Run) -> Option<OpeningRun> {
        let loaded = self.loaded.as_ref()?;
        let number = run.number;
        let (events, cancel) = self
            .mailbox
            .sink_weighing(
                move |observations| Event::Captured {
                    run: number,
                    observations,
                },
                |observations: &Vec<Observation>| {
                    observations
                        .iter()
                        .any(|observation| matches!(observation, Observation::Ended(_)))
                },
                |observations| u64::try_from(observations.len()).unwrap_or(u64::MAX),
            )
            .cancellable();
        self.open_run = Some(OpenRun {
            number,
            _cancel: cancel,
        });
        let mirroring = self.capturing.read(Capturing::mirroring);
        let Some(reason) = loaded
            .open(&run.adapter, mirroring, events, Arc::clone(&self.special))
            .err()
        else {
            return Some(OpeningRun::Opened);
        };
        let listing = self.listing();
        Some(OpeningRun::Refused(self.capturing.update(|capturing| {
            let transitions =
                capturing.end(number, Conclusion::Failed(Fault::Unopened(reason)), listing);
            capturing.sent_runs(transitions.len());
            transitions
        })))
    }

    fn join(&mut self, subscription: Subscription) {
        let live_run = self
            .capturing
            .read(|capturing| capturing.state().live_run().cloned());
        self.subscribers.join(subscription, live_run);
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

    const IS_FLOODED: bool = true;

    fn begin(&mut self, now: Moment) {
        self.now = now;
        self.check_npcap();
    }

    fn command(&mut self, command: Command, now: Moment) {
        self.now = now;
        match command {
            Command::Choose(choice) => self.choose(|capturing| capturing.choose(choice)),
            Command::ChooseDevice(choice) => {
                self.choose(|capturing| capturing.choose_device(choice));
            }
            Command::ChooseMirroring(mirroring) => {
                self.choose(|capturing| capturing.choose_mirroring(mirroring));
            }
            Command::ChooseProcess(choice) => {
                self.choose(|capturing| capturing.choose_process(choice));
            }
            Command::Start(reply) => self.answer(reply, Capturing::start_run),
            Command::Pause(reply) => self.answer(reply, Capturing::pause),
            Command::Resume(reply) => {
                let listing = self.listing();
                self.answer(reply, |capturing| capturing.resume(listing));
            }
            Command::Stop => self.apply(Capturing::stop),
            Command::Settle(settled) => {
                let _ignored = settled.has_delivered(());
            }
            Command::CheckNpcap => self.check_npcap(),
            Command::Subscribe(subscription) => self.join(subscription),
        }
    }

    fn event(&mut self, event: Event, now: Moment) {
        self.now = now;
        match event {
            Event::AddressesChanged => self.list_again(),
            Event::AddressWatchFailed(cause) => {
                self.capturing
                    .update(|capturing| capturing.address_watch_failed(cause));
            }
            Event::Captured { run, observations } => {
                for observation in observations {
                    self.observed(run, observation, now.instant);
                }
            }
        }
    }

    fn due(&self, now: Moment) -> Option<Instant> {
        let reading = self
            .is_reading_processes()
            .then(|| self.next_reading.unwrap_or(now.instant));
        let heard = self.subscribers.has_heard().then_some(now.instant);
        reading.into_iter().chain(heard).min()
    }

    fn wake(&mut self, now: Moment) {
        self.now = now;
        self.subscribers.send_heard();
        if self.is_reading_processes()
            && self
                .next_reading
                .is_none_or(|next_reading| next_reading <= now.instant)
        {
            self.missed.clear();
            self.read_processes(now.instant);
        }
    }

    fn end(&mut self, now: Moment) {
        self.now = now;
        self.apply(Capturing::stop);
        self.subscribers.send_heard();
    }
}
