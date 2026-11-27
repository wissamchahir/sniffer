mod clock;
mod lifecycle;
mod mailbox;
#[cfg(any(test, feature = "testing"))]
mod probe;
#[cfg(not(any(test, feature = "testing")))]
#[path = "service/unprobed.rs"]
mod probe;
mod publisher;
#[cfg(any(test, feature = "testing"))]
mod stepping;
mod worker;

#[cfg(test)]
pub(crate) mod tests;

use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::AtomicU64;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::capture::STATISTICS_INTERVAL;
use crate::log::{Log, LogEntry};
use crate::message::Message;

pub use clock::{Clock, Moment};
#[cfg(test)]
use lifecycle::ServicePhase;
pub use lifecycle::{Cause, FinishError, Handle, Stopped};
pub(crate) use lifecycle::{FINISH_PATIENCE, cause_of};
use lifecycle::{Lifecycle, Running};
pub use mailbox::DATAGRAM_CEILING;
pub use mailbox::{Cancel, Commands, Mailbox};
use mailbox::{Inbox, Letter, Letters};
#[cfg(test)]
pub(crate) use mailbox::{MAILBOX_CEILING, RUN_LETTER_RESERVE};
pub use mailbox::{Reply, Sink};
use publisher::Unannounced;
#[cfg(test)]
pub(crate) use publisher::publishing;
pub use publisher::{Changes, Doorbell};
pub use publisher::{Publisher, View};
pub use worker::{Stop, Worker};

#[cfg(any(test, feature = "testing"))]
pub(crate) use stepping::Stepping;
#[cfg(any(test, feature = "testing"))]
pub use stepping::waiting_outside;

pub(crate) use probe::Errand;
use probe::{Askers, Probe};

const DRAIN_POLL: Duration = Duration::from_millis(1);

pub trait Service: Send + Sized + 'static {
    type Command: Send + 'static;
    type Event: Send + 'static;
    type State: Clone + Send + Sync + 'static;

    const THREAD: &str;

    const IS_FLOODED: bool = false;

    fn begin(&mut self, _now: Moment) {}

    fn command(&mut self, command: Self::Command, now: Moment);

    fn event(&mut self, event: Self::Event, now: Moment);

    fn due(&self, _now: Moment) -> Option<Instant> {
        None
    }

    fn wake(&mut self, _now: Moment) {}

    fn end(&mut self, _now: Moment) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    SessionFeed,
    HistoryFeed,
    SavedAdapterChoice,
    SavedDeviceChoice,
    SavedMirroring,
    LookupPeers,
    ListFeed,
    LineFeed,
    LinePeers,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartFailure {
    Thread(Message),
    StoppedBefore(Step),
    FeedRefused,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StartError {
    pub thread: String,
    pub failure: StartFailure,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Waited<T> {
    Ready(T),
    Stopped(Option<Stopped>),
    Late,
    Interrupted,
}

#[derive(Debug, PartialEq, Eq)]
enum Wait {
    Forever,
    For(Duration),
    Due,
}

impl Wait {
    const fn limit(&self) -> Option<Duration> {
        match *self {
            Self::Forever => Some(Duration::MAX),
            Self::For(wait) => Some(wait),
            Self::Due => None,
        }
    }
}

struct Turn<S>
where
    S: Service,
{
    letter: Option<Letter<S>>,
    due: Option<Instant>,
    now: Moment,
}

struct Wires<S>
where
    S: Service,
{
    inbox: Inbox<S>,
    commands: mpsc::Sender<S::Command>,
    ended: mpsc::SyncSender<()>,
    ending: mpsc::Receiver<()>,
    backlog: Arc<AtomicU64>,
    left_behind: Arc<AtomicU64>,
    pending: Arc<AtomicU64>,
}

struct Driving<S>
where
    S: Service,
{
    service: S,
    inbox: Inbox<S>,
    running: Running,
    clock: Clock,
    unannounced: Unannounced,
    log: Log,
}

struct Driver<'run, S>
where
    S: Service,
{
    service: S,
    inbox: &'run Inbox<S>,
    lifecycle: &'run Lifecycle,
    clock: &'run Clock,
    askers: Askers,
    unannounced: Unannounced,
}

impl<S> Driver<'_, S>
where
    S: Service,
{
    fn run(&mut self) {
        self.service.begin(self.clock.now());
        self.unannounced.announce();
        while !self.lifecycle.is_ended() {
            if self.lifecycle.is_stopping() {
                if self.lifecycle.is_draining() {
                    drain(&mut self.service, self.inbox, self.clock);
                    self.unannounced.announce();
                }
                break;
            }
            if let Some(command) = next_command(self.inbox, self.lifecycle) {
                self.service.command(command, self.clock.now());
                self.unannounced.announce();
                continue;
            }
            let turn = self.next_letter();
            self.handle_batch(turn.letter, turn.due, turn.now);
            self.unannounced.announce();
        }
    }

    fn next_letter(&mut self) -> Turn<S> {
        let now = self.clock.now();
        let due = self.service.due(now);
        let letter = wait_for(due, now).limit().and_then(|limit| {
            let is_quiet = self.inbox.probe.has_no_errands();
            self.inbox.try_receive().or_else(|| {
                if is_quiet {
                    self.askers.answer_idle();
                }
                self.inbox.receive(limit)
            })
        });
        if letter.is_none() {
            let woken_at = self.clock.now();
            if due.is_some_and(|present_due| woken_at.instant >= present_due) {
                self.service.wake(woken_at);
            }
        }
        Turn {
            letter: letter.or_else(|| self.inbox.try_receive()),
            due,
            now,
        }
    }

    fn handle_batch(&mut self, mut letter: Option<Letter<S>>, due: Option<Instant>, now: Moment) {
        let mut batch_started = None;
        while let Some(next) = letter {
            let arrived = self.clock.now();
            let started = *batch_started.get_or_insert(arrived.instant);
            if let Letter::Event(event, _) = next {
                self.service.event(event, arrived);
            } else {
                self.unannounced.announce();
                if self.askers.has_answered_flush(next) {
                    break;
                }
            }
            while let Some(command) = next_command(self.inbox, self.lifecycle) {
                self.service.command(command, self.clock.now());
            }
            if self.should_end_batch(due, now, started, arrived.instant) {
                break;
            }
            letter = self.inbox.try_receive();
        }
    }

    fn should_end_batch(
        &self,
        due: Option<Instant>,
        now: Moment,
        batch_started: Instant,
        at: Instant,
    ) -> bool {
        let has_due_passed =
            due.is_some_and(|present_due| present_due > now.instant && at >= present_due);
        let has_batch_ticked = due.is_none_or(|present_due| present_due <= now.instant)
            && at.saturating_duration_since(batch_started) >= STATISTICS_INTERVAL;
        self.lifecycle.is_stopping()
            || self.lifecycle.is_ended()
            || has_due_passed
            || has_batch_ticked
    }
}

pub fn start<S>(
    initial: S::State,
    changes: &Changes,
    build: impl FnOnce(Publisher<S::State>, Mailbox<S>) -> S,
) -> Result<Handle<S>, StartError>
where
    S: Service,
{
    start_on(
        thread::Builder::new().name(S::THREAD.to_owned()),
        initial,
        changes,
        build,
    )
}

pub(crate) fn start_on<S>(
    thread: thread::Builder,
    initial: S::State,
    changes: &Changes,
    build: impl FnOnce(Publisher<S::State>, Mailbox<S>) -> S,
) -> Result<Handle<S>, StartError>
where
    S: Service,
{
    let doorbell = changes.doorbell();
    let lifecycle = Arc::new(Lifecycle::new(doorbell.deaths()));
    let Wires {
        inbox,
        commands,
        ended,
        ending,
        backlog,
        left_behind,
        pending,
    } = open_wires::<S>(&doorbell);
    let unannounced = Unannounced::new(doorbell.clone());
    let publisher = Publisher::new(
        View::new(initial, Arc::clone(&lifecycle)),
        unannounced.clone(),
    );
    let view = publisher.view();
    let service = build(
        publisher,
        Mailbox {
            letters: inbox.sender.clone(),
            lifecycle: Arc::clone(&lifecycle),
            backlog: Arc::clone(&backlog),
            left_behind: Arc::clone(&left_behind),
            probe: inbox.probe.clone(),
        },
    );
    let command_handle = Commands {
        letters: inbox.sender.clone(),
        outbox: commands,
        lifecycle: Arc::clone(&lifecycle),
        pending: Arc::clone(&pending),
    };
    let running = Running {
        lifecycle: Arc::clone(&lifecycle),
        doorbell,
        ended,
    };
    let clock = changes.clock();
    let log = changes.log();
    inbox.probe.follow(&clock, &inbox.sender);
    #[cfg(test)]
    let drain_waits = inbox.probe.drain_waits();
    let spawned_thread = spawn_driver(
        thread,
        Driving {
            service,
            inbox,
            running,
            clock,
            unannounced,
            log,
        },
    )?;
    Ok(Handle {
        commands: command_handle,
        view,
        thread: Some(spawned_thread),
        ending: Mutex::new(ending),
        backlog,
        left_behind,
        #[cfg(test)]
        drain_waits,
    })
}

fn open_wires<S>(doorbell: &Doorbell) -> Wires<S>
where
    S: Service,
{
    let (letters, letters_inbox) = Letters::<S>::open();
    let (commands, commands_inbox) = mpsc::channel();
    let (ended, ending) = mpsc::sync_channel(1);
    let backlog = Arc::new(AtomicU64::new(0));
    let left_behind = Arc::new(AtomicU64::new(0));
    let pending = Arc::new(AtomicU64::new(0));
    let inbox = Inbox {
        letters: letters_inbox,
        commands: commands_inbox,
        sender: letters,
        backlog: Arc::clone(&backlog),
        pending: Arc::clone(&pending),
        probe: Probe::new(doorbell),
    };
    Wires {
        inbox,
        commands,
        ended,
        ending,
        backlog,
        left_behind,
        pending,
    }
}

fn spawn_driver<S>(
    thread: thread::Builder,
    driving: Driving<S>,
) -> Result<thread::JoinHandle<()>, StartError>
where
    S: Service,
{
    thread
        .spawn(move || {
            let Driving {
                service,
                inbox,
                running,
                clock,
                unannounced,
                log,
            } = driving;
            log.write(LogEntry::Started(S::THREAD));
            drive(
                Driver {
                    service,
                    inbox: &inbox,
                    lifecycle: &running.lifecycle,
                    clock: &clock,
                    askers: Askers::new(),
                    unannounced,
                },
                &log,
            );
        })
        .map_err(|error| StartError {
            thread: S::THREAD.to_owned(),
            failure: StartFailure::Thread(Message::of_io(&error)),
        })
}

fn drive<S>(mut driver: Driver<'_, S>, log: &Log)
where
    S: Service,
{
    let visit = driver.inbox.probe.enter();
    let ran = panic::catch_unwind(AssertUnwindSafe(|| driver.run()));
    if let Err(payload) = &ran {
        driver.lifecycle.die(cause_of(payload.as_ref()));
    }
    let ended = panic::catch_unwind(AssertUnwindSafe(|| {
        driver.service.end(driver.clock.now());
    }));
    driver.unannounced.announce();
    visit.leave();
    finish::<S>(ran, ended, driver.lifecycle, log);
}

fn finish<S>(ran: thread::Result<()>, ended: thread::Result<()>, lifecycle: &Lifecycle, log: &Log)
where
    S: Service,
{
    let cause = ran
        .err()
        .or_else(|| ended.err())
        .map(|payload| cause_of(payload.as_ref()));
    let entry = match cause {
        Some(present_cause) => {
            lifecycle.die(present_cause);
            LogEntry::Failed(S::THREAD)
        }
        None => LogEntry::Stopped(S::THREAD),
    };
    log.write(entry);
}

fn next_command<S>(inbox: &Inbox<S>, lifecycle: &Lifecycle) -> Option<S::Command>
where
    S: Service,
{
    if lifecycle.is_stopping() {
        return None;
    }
    inbox.commands.try_recv().ok()
}

fn drain<S>(service: &mut S, inbox: &Inbox<S>, clock: &Clock)
where
    S: Service,
{
    loop {
        if let Ok(command) = inbox.commands.try_recv() {
            service.command(command, clock.now());
            continue;
        }
        match inbox.try_receive() {
            Some(Letter::Event(event, _)) => {
                service.event(event, clock.now());
                continue;
            }
            Some(_) => continue,
            None => {}
        }
        if inbox.is_quiet() {
            return;
        }
        inbox.probe.waited_to_drain();
        thread::sleep(DRAIN_POLL);
    }
}

fn wait_for(due: Option<Instant>, now: Moment) -> Wait {
    let Some(present_due) = due else {
        return Wait::Forever;
    };
    match present_due
        .checked_duration_since(now.instant)
        .filter(|wait| !wait.is_zero())
    {
        Some(wait) => Wait::For(wait),
        None => Wait::Due,
    }
}
