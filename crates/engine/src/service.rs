use std::any::Any;
use std::io;
use std::ops::Deref;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use crate::capture::STATISTICS_INTERVAL;
use crate::folders::{FolderError, Folders};
use crate::lock::Recovered;
use crate::log::{Log, LogEntry};
use crate::message::Message;

#[cfg(any(test, feature = "test-support"))]
mod stepping;

#[cfg(any(test, feature = "test-support"))]
pub(crate) use stepping::Stepping;
#[cfg(any(test, feature = "test-support"))]
pub use stepping::waiting_outside;

#[cfg(any(test, feature = "test-support"))]
pub(crate) type OnThisThread = stepping::Entered;

#[cfg(not(any(test, feature = "test-support")))]
pub(crate) struct OnThisThread;

pub(crate) const MAILBOX_CEILING: usize = 32_768;
const RUN_LETTER_RESERVE: usize = 8;
const DATAGRAM_CEILING: u64 = (MAILBOX_CEILING - RUN_LETTER_RESERVE) as u64;
pub(crate) const FINISH_PATIENCE: Duration = Duration::from_secs(30);
const DRAIN_POLL: Duration = Duration::from_millis(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moment {
    pub instant: Instant,
    pub wall: SystemTime,
}

#[derive(Clone)]
pub struct Clock {
    read: Arc<dyn Fn() -> Moment + Send + Sync>,
    #[cfg(any(test, feature = "test-support"))]
    stepping: Option<Arc<Stepping>>,
}

impl Clock {
    #[must_use]
    pub fn system() -> Self {
        Self {
            read: Arc::new(|| Moment {
                instant: Instant::now(),
                wall: SystemTime::now(),
            }),
            #[cfg(any(test, feature = "test-support"))]
            stepping: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn from(source: impl Fn() -> Moment + Send + Sync + 'static) -> Self {
        Self {
            read: Arc::new(source),
            stepping: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn stepped(
        source: impl Fn() -> Moment + Send + Sync + 'static,
        stepping: Arc<Stepping>,
    ) -> Self {
        Self {
            read: Arc::new(source),
            stepping: Some(stepping),
        }
    }

    pub(crate) fn now(&self) -> Moment {
        (self.read)()
    }

    pub(crate) fn receive<T>(
        &self,
        from: &Receiver<T>,
        longest: Duration,
    ) -> Result<T, RecvTimeoutError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(stepping) = &self.stepping {
            return stepping.receive(from, longest);
        }
        from.recv_timeout(longest)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn follow<S: Service>(
        &self,
        letters: SyncSender<Letter<S>>,
        presence: Arc<stepping::Presence>,
    ) {
        if let Some(stepping) = &self.stepping {
            stepping.follow(letters, presence);
        }
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::system()
    }
}

pub trait Service: Send + Sized + 'static {
    type Command: Send + 'static;
    type Event: Send + 'static;
    type State: Clone + Send + Sync + 'static;

    const THREAD: &str;

    fn begin(&mut self, _now: Moment) {}

    fn command(&mut self, command: Self::Command, now: Moment);

    fn event(&mut self, event: Self::Event, now: Moment);

    fn due(&self, _now: Moment) -> Option<Instant> {
        None
    }

    fn wake(&mut self, _now: Moment) {}

    fn end(&mut self, _now: Moment) {}
}

enum Letter<S: Service> {
    Event(S::Event, u64),
    Ring,
    #[cfg(test)]
    Barrier(Sender<()>),
    #[cfg(any(test, feature = "test-support"))]
    Idle(Sender<()>),
}

struct Inbox<S: Service> {
    letters: Receiver<Letter<S>>,
    commands: Receiver<S::Command>,
    sender: SyncSender<Letter<S>>,
    backlog: Arc<AtomicU64>,
    pending: Arc<AtomicU64>,
    #[cfg(any(test, feature = "test-support"))]
    errands: Arc<AtomicU64>,
    #[cfg(test)]
    drain_waits: Arc<AtomicU64>,
    #[cfg(test)]
    doorbell: Doorbell,
    #[cfg(any(test, feature = "test-support"))]
    presence: Arc<stepping::Presence>,
}

impl<S: Service> Inbox<S> {
    fn take(&self, letter: Option<Letter<S>>) -> Option<Letter<S>> {
        if let Some(Letter::Event(_, weight)) = letter.as_ref() {
            self.backlog.fetch_sub(*weight, Ordering::Relaxed);
        }
        letter
    }

    fn receive(&self, wait: Duration) -> Option<Letter<S>> {
        self.take(self.letters.recv_timeout(wait).ok())
    }

    fn try_receive(&self) -> Option<Letter<S>> {
        self.take(self.letters.try_recv().ok())
    }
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cause {
    Said(Message),
    Unsaid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stopped {
    pub thread: String,
    pub cause: Cause,
    pub(crate) order: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FinishError {
    Stopped(Stopped),
    StillRunning(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Waited<T> {
    Ready(T),
    Stopped(Option<Stopped>),
    Late,
    Interrupted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum ServicePhase {
    Running,
    Stopping,
    Draining,
    Ended,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Death {
    order: u64,
    cause: Cause,
}

struct Lifecycle {
    phase: AtomicU8,
    deaths: Arc<AtomicU64>,
    death: RwLock<Option<Death>>,
}

impl Lifecycle {
    fn die(&self, cause: Cause) {
        let mut death = self.death.write().recovered();
        if death.is_none() {
            let order = self.deaths.fetch_add(1, Ordering::Relaxed);
            *death = Some(Death { order, cause });
        }
    }

    fn death(&self) -> Option<Death> {
        self.death.read().recovered().clone()
    }

    fn phase(&self) -> ServicePhase {
        match self.phase.load(Ordering::Acquire) {
            current if current == ServicePhase::Running as u8 => ServicePhase::Running,
            current if current == ServicePhase::Stopping as u8 => ServicePhase::Stopping,
            current if current == ServicePhase::Draining as u8 => ServicePhase::Draining,
            _ => ServicePhase::Ended,
        }
    }

    fn is_accepting_letters(&self) -> bool {
        self.phase() == ServicePhase::Running
    }

    fn is_ended(&self) -> bool {
        self.phase() == ServicePhase::Ended
    }

    fn is_stopping(&self) -> bool {
        matches!(
            self.phase(),
            ServicePhase::Stopping | ServicePhase::Draining
        )
    }

    fn is_draining(&self) -> bool {
        self.phase() == ServicePhase::Draining
    }
}

pub struct Commands<S: Service> {
    letters: SyncSender<Letter<S>>,
    outbox: Sender<S::Command>,
    lifecycle: Arc<Lifecycle>,
    pending: Arc<AtomicU64>,
}

impl<S: Service> Commands<S> {
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn is_accepting(&self) -> bool {
        self.lifecycle.is_accepting_letters()
    }

    pub fn has_sent(&self, command: S::Command) -> bool {
        self.pending.fetch_add(1, Ordering::SeqCst);
        let is_sent = self.lifecycle.is_accepting_letters()
            && self.outbox.send(command).is_ok()
            && !matches!(
                self.letters.try_send(Letter::Ring),
                Err(TrySendError::Disconnected(_))
            );
        self.pending.fetch_sub(1, Ordering::Relaxed);
        is_sent
    }

    fn stop(&self) {
        let _ = self.lifecycle.phase.compare_exchange(
            ServicePhase::Running as u8,
            ServicePhase::Stopping as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let _ = self.letters.try_send(Letter::Ring);
    }

    fn finish(&self) {
        let _ = self.lifecycle.phase.compare_exchange(
            ServicePhase::Running as u8,
            ServicePhase::Draining as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let _ = self.lifecycle.phase.compare_exchange(
            ServicePhase::Stopping as u8,
            ServicePhase::Draining as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let _ = self.letters.try_send(Letter::Ring);
    }
}

impl<S: Service> Clone for Commands<S> {
    fn clone(&self) -> Self {
        Self {
            letters: self.letters.clone(),
            outbox: self.outbox.clone(),
            lifecycle: Arc::clone(&self.lifecycle),
            pending: Arc::clone(&self.pending),
        }
    }
}

struct Running {
    lifecycle: Arc<Lifecycle>,
    doorbell: Doorbell,
    ended: SyncSender<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.lifecycle
            .phase
            .store(ServicePhase::Ended as u8, Ordering::Release);
        self.doorbell.ring();
        let _ = self.ended.try_send(());
    }
}

pub fn start<S: Service>(
    initial: S::State,
    changes: &Changes,
    build: impl FnOnce(Publisher<S::State>, Mailbox<S>) -> S,
) -> Result<Handle<S>, StartError> {
    start_on(
        thread::Builder::new().name(S::THREAD.to_owned()),
        initial,
        changes,
        build,
    )
}

pub(crate) fn start_on<S: Service>(
    thread: thread::Builder,
    initial: S::State,
    changes: &Changes,
    build: impl FnOnce(Publisher<S::State>, Mailbox<S>) -> S,
) -> Result<Handle<S>, StartError> {
    let doorbell = changes.doorbell();
    let lifecycle = Arc::new(Lifecycle {
        phase: AtomicU8::new(ServicePhase::Running as u8),
        deaths: Arc::clone(&doorbell.deaths),
        death: RwLock::new(None),
    });
    let (letters, letters_inbox) = mpsc::sync_channel(MAILBOX_CEILING);
    let (commands, commands_inbox) = mpsc::channel();
    let (ended, ending) = mpsc::sync_channel(1);
    let backlog = Arc::new(AtomicU64::new(0));
    let left_behind = Arc::new(AtomicU64::new(0));
    let pending = Arc::new(AtomicU64::new(0));
    #[cfg(any(test, feature = "test-support"))]
    let errands = Arc::new(AtomicU64::new(0));
    #[cfg(test)]
    let drain_waits = Arc::new(AtomicU64::new(0));
    let inbox = Inbox {
        letters: letters_inbox,
        commands: commands_inbox,
        sender: letters,
        backlog: Arc::clone(&backlog),
        pending: Arc::clone(&pending),
        #[cfg(any(test, feature = "test-support"))]
        errands: Arc::clone(&errands),
        #[cfg(test)]
        drain_waits: Arc::clone(&drain_waits),
        #[cfg(test)]
        doorbell: doorbell.clone(),
        #[cfg(any(test, feature = "test-support"))]
        presence: Arc::default(),
    };
    let shared = Arc::new(RwLock::new(Arc::new(initial)));
    let publisher = Publisher::new(
        View {
            shared,
            lifecycle: Arc::clone(&lifecycle),
        },
        doorbell.clone(),
    );
    let view = publisher.view();
    let service = build(
        publisher,
        Mailbox {
            letters: inbox.sender.clone(),
            lifecycle: Arc::clone(&lifecycle),
            backlog: Arc::clone(&backlog),
            left_behind: Arc::clone(&left_behind),
            #[cfg(any(test, feature = "test-support"))]
            errands,
        },
    );
    let commands = Commands {
        letters: inbox.sender.clone(),
        outbox: commands,
        lifecycle: Arc::clone(&lifecycle),
        pending: Arc::clone(&pending),
    };
    let running = Running {
        lifecycle: Arc::clone(&lifecycle),
        doorbell: doorbell.clone(),
        ended,
    };
    let clock = changes.clock();
    let log = changes.log();
    #[cfg(any(test, feature = "test-support"))]
    clock.follow(inbox.sender.clone(), Arc::clone(&inbox.presence));
    thread
        .spawn(move || {
            log.write(LogEntry::Started(S::THREAD));
            drive(service, &inbox, &running.lifecycle, &clock, &log);
        })
        .map(|thread| Handle {
            commands,
            view,
            thread: Some(thread),
            ending: Mutex::new(ending),
            backlog,
            left_behind,
            #[cfg(test)]
            drain_waits,
        })
        .map_err(|error| StartError {
            thread: S::THREAD.to_owned(),
            failure: StartFailure::Thread(Message::new(error.to_string())),
        })
}

fn drive<S: Service>(
    mut service: S,
    inbox: &Inbox<S>,
    lifecycle: &Lifecycle,
    clock: &Clock,
    log: &Log,
) {
    #[cfg(any(test, feature = "test-support"))]
    let here = stepping::enter_service(&inbox.presence);
    let ran = panic::catch_unwind(AssertUnwindSafe(|| {
        service.begin(clock.now());
        #[cfg(any(test, feature = "test-support"))]
        let mut idle_askers: Vec<Sender<()>> = Vec::new();
        while !lifecycle.is_ended() {
            if lifecycle.is_stopping() {
                if lifecycle.is_draining() {
                    drain(&mut service, inbox, clock);
                }
                break;
            }
            if let Some(command) = next_command(inbox, lifecycle) {
                service.command(command, clock.now());
                continue;
            }
            let now = clock.now();
            let due = service.due(now);
            let wait = due.map_or(Some(Duration::MAX), |due| {
                due.checked_duration_since(now.instant)
                    .filter(|wait| !wait.is_zero())
            });
            let letter = wait.and_then(|wait| {
                #[cfg(any(test, feature = "test-support"))]
                let is_quiet = inbox.errands.load(Ordering::SeqCst) == 0;
                inbox.try_receive().or_else(|| {
                    #[cfg(any(test, feature = "test-support"))]
                    if is_quiet {
                        for asker in idle_askers.drain(..) {
                            let _ = asker.send(());
                        }
                    }
                    inbox.receive(wait)
                })
            });
            if letter.is_none() {
                let now = clock.now();
                if due.is_some_and(|due| now.instant >= due) {
                    service.wake(now);
                }
            }
            let mut letter = letter.or_else(|| inbox.try_receive());
            let batch_started = Instant::now();
            while let Some(next) = letter {
                match next {
                    Letter::Event(event, _) => service.event(event, clock.now()),
                    #[cfg(test)]
                    Letter::Barrier(answered) => {
                        let _ = answered.send(());
                        break;
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    Letter::Idle(asker) => idle_askers.push(asker),
                    Letter::Ring => {}
                }
                while let Some(command) = next_command(inbox, lifecycle) {
                    service.command(command, clock.now());
                }
                let at = Instant::now();
                let has_due_passed = due.is_some_and(|due| due > now.instant && at >= due);
                let has_batch_ticked = due.is_none_or(|due| due <= now.instant)
                    && at.saturating_duration_since(batch_started) >= STATISTICS_INTERVAL;
                if lifecycle.is_stopping()
                    || lifecycle.is_ended()
                    || has_due_passed
                    || has_batch_ticked
                {
                    break;
                }
                letter = inbox.try_receive();
            }
        }
    }));
    let ended = panic::catch_unwind(AssertUnwindSafe(|| service.end(clock.now())));
    #[cfg(any(test, feature = "test-support"))]
    {
        inbox.presence.leave();
        drop(here);
    }
    let cause = ran
        .err()
        .map(|payload| cause_of(payload.as_ref()))
        .or_else(|| ended.err().map(|payload| cause_of(payload.as_ref())));
    let entry = match cause {
        Some(cause) => {
            lifecycle.die(cause);
            LogEntry::Failed(S::THREAD)
        }
        None => LogEntry::Stopped(S::THREAD),
    };
    log.write(entry);
}

fn next_command<S: Service>(inbox: &Inbox<S>, lifecycle: &Lifecycle) -> Option<S::Command> {
    if lifecycle.is_stopping() {
        return None;
    }
    inbox.commands.try_recv().ok()
}

pub(crate) fn cause_of(payload: &(dyn Any + Send)) -> Cause {
    payload
        .downcast_ref::<&str>()
        .map(|cause| (*cause).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .filter(|cause| !cause.is_empty())
        .map_or(Cause::Unsaid, |text| Cause::Said(Message::new(text)))
}

fn drain<S: Service>(service: &mut S, inbox: &Inbox<S>, clock: &Clock) {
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
        let is_quiet =
            inbox.pending.load(Ordering::SeqCst) == 0 && inbox.backlog.load(Ordering::SeqCst) == 0;
        if is_quiet {
            return;
        }
        #[cfg(test)]
        {
            inbox.drain_waits.fetch_add(1, Ordering::SeqCst);
            inbox.doorbell.ring();
        }
        thread::sleep(DRAIN_POLL);
    }
}

pub struct Handle<S: Service> {
    commands: Commands<S>,
    view: View<S::State>,
    thread: Option<JoinHandle<()>>,
    ending: Mutex<Receiver<()>>,
    backlog: Arc<AtomicU64>,
    left_behind: Arc<AtomicU64>,
    #[cfg(test)]
    drain_waits: Arc<AtomicU64>,
}

impl<S: Service> Deref for Handle<S> {
    type Target = View<S::State>;

    fn deref(&self) -> &Self::Target {
        &self.view
    }
}

impl<S: Service> Handle<S> {
    pub fn has_sent(&self, command: S::Command) -> bool {
        self.commands.has_sent(command)
    }

    #[cfg(test)]
    #[must_use]
    pub fn has_flushed(&self) -> bool {
        let (answered, reply) = mpsc::channel();
        self.commands
            .letters
            .try_send(Letter::Barrier(answered))
            .is_ok()
            && reply.recv_timeout(crate::test_support::PATIENCE).is_ok()
    }

    #[cfg(test)]
    pub(crate) fn drain_waits(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.drain_waits)
    }

    #[cfg(test)]
    #[must_use]
    pub fn has_gone_idle(&self) -> bool {
        let (answered, reply) = mpsc::channel();
        self.commands
            .letters
            .try_send(Letter::Idle(answered))
            .is_ok()
            && reply.recv_timeout(crate::test_support::PATIENCE).is_ok()
    }

    #[must_use]
    pub fn backlog(&self) -> u64 {
        self.backlog.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn left_behind(&self) -> u64 {
        self.left_behind.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn commands(&self) -> Commands<S> {
        self.commands.clone()
    }

    #[must_use]
    pub fn view(&self) -> View<S::State> {
        self.view.clone()
    }

    #[must_use]
    pub fn died(&self) -> Option<Stopped> {
        self.death().map(|(_, stopped)| stopped)
    }

    pub(crate) fn death(&self) -> Option<(u64, Stopped)> {
        self.view.death().map(|death| {
            (
                death.order,
                Stopped {
                    thread: S::THREAD.to_owned(),
                    cause: death.cause,
                    order: death.order,
                },
            )
        })
    }

    pub fn stop(mut self) -> Result<(), Stopped> {
        self.commands.stop();
        self.joined()
    }

    pub fn finish(self) -> Result<(), FinishError> {
        self.finish_within(FINISH_PATIENCE)
    }

    pub fn finish_within(mut self, longest: Duration) -> Result<(), FinishError> {
        self.commands.finish();
        let ending = self.ending.get_mut().recovered();
        match ending.recv_timeout(longest) {
            Err(RecvTimeoutError::Timeout) => Err(FinishError::StillRunning(S::THREAD.to_owned())),
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                self.joined().map_err(FinishError::Stopped)
            }
        }
    }

    fn joined(&mut self) -> Result<(), Stopped> {
        if let Some(Err(payload)) = self.thread.take().map(JoinHandle::join) {
            self.view.lifecycle.die(cause_of(payload.as_ref()));
        }
        self.died().map_or(Ok(()), Err)
    }
}

impl<S: Service> Drop for Handle<S> {
    fn drop(&mut self) {
        self.commands.stop();
    }
}

pub struct Mailbox<S: Service> {
    letters: SyncSender<Letter<S>>,
    lifecycle: Arc<Lifecycle>,
    backlog: Arc<AtomicU64>,
    left_behind: Arc<AtomicU64>,
    #[cfg(any(test, feature = "test-support"))]
    errands: Arc<AtomicU64>,
}

impl<S: Service> Mailbox<S> {
    #[must_use]
    pub(crate) fn errand(&self) -> Errand {
        #[cfg(any(test, feature = "test-support"))]
        self.errands.fetch_add(1, Ordering::SeqCst);
        #[cfg(any(test, feature = "test-support"))]
        let letters = self.letters.clone();
        Errand {
            #[cfg(any(test, feature = "test-support"))]
            errands: Arc::clone(&self.errands),
            #[cfg(any(test, feature = "test-support"))]
            ring: Arc::new(move || {
                let _ = letters.try_send(Letter::Ring);
            }),
        }
    }

    #[must_use]
    pub fn sink<T: 'static>(
        &self,
        wrap: impl Fn(T) -> S::Event + Send + Sync + 'static,
    ) -> Sink<T> {
        self.sink_reserving_room(wrap, |_| true)
    }

    #[must_use]
    pub fn sink_reserving_room<T: 'static>(
        &self,
        wrap: impl Fn(T) -> S::Event + Send + Sync + 'static,
        is_run_letter: impl Fn(&T) -> bool + Send + Sync + 'static,
    ) -> Sink<T> {
        self.sink_weighing(wrap, is_run_letter, |_| 1)
    }

    #[must_use]
    pub fn sink_weighing<T: 'static>(
        &self,
        wrap: impl Fn(T) -> S::Event + Send + Sync + 'static,
        is_run_letter: impl Fn(&T) -> bool + Send + Sync + 'static,
        weight: impl Fn(&T) -> u64 + Send + Sync + 'static,
    ) -> Sink<T> {
        let letters = self.letters.clone();
        let lifecycle = Arc::clone(&self.lifecycle);
        let backlog = Arc::clone(&self.backlog);
        let left_behind = Arc::clone(&self.left_behind);
        Sink::new(move |item| {
            let count = weight(&item);
            backlog.fetch_add(count, Ordering::SeqCst);
            if !lifecycle.is_accepting_letters() {
                backlog.fetch_sub(count, Ordering::SeqCst);
                return false;
            }
            if !is_run_letter(&item) && backlog.load(Ordering::SeqCst) > DATAGRAM_CEILING {
                left_behind.fetch_add(count, Ordering::Relaxed);
                backlog.fetch_sub(count, Ordering::SeqCst);
                return true;
            }
            match letters.try_send(Letter::Event(wrap(item), count)) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    left_behind.fetch_add(count, Ordering::Relaxed);
                    backlog.fetch_sub(count, Ordering::SeqCst);
                    true
                }
                Err(TrySendError::Disconnected(_)) => {
                    backlog.fetch_sub(count, Ordering::SeqCst);
                    false
                }
            }
        })
    }

    pub fn spawn<T: Send + 'static>(
        &self,
        name: &str,
        stack: Option<usize>,
        wrap: impl Fn(T) -> S::Event + Send + Sync + 'static,
        lost: T,
        work: impl FnOnce(&Stop) -> T + Send + 'static,
    ) -> io::Result<Worker> {
        let sink = self.sink(wrap);
        let errand = self.errand();
        Worker::spawn(name, stack, move |stop| {
            let held = errand;
            let _here = held.on_this_thread();
            let reply = Reply::new(sink, lost);
            reply.send(work(stop));
        })
    }
}

pub(crate) struct Errand {
    #[cfg(any(test, feature = "test-support"))]
    errands: Arc<AtomicU64>,
    #[cfg(any(test, feature = "test-support"))]
    ring: Arc<dyn Fn() + Send + Sync>,
}

impl Errand {
    #[must_use]
    pub(crate) fn on_this_thread(&self) -> OnThisThread {
        #[cfg(any(test, feature = "test-support"))]
        return stepping::enter_errand(&self.errands, &self.ring);
        #[cfg(not(any(test, feature = "test-support")))]
        OnThisThread
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for Errand {
    fn drop(&mut self) {
        self.errands.fetch_sub(1, Ordering::SeqCst);
        (self.ring)();
    }
}

pub struct Sink<T>(Arc<dyn Fn(T) -> bool + Send + Sync>);

impl<T> Clone for Sink<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T: 'static> Sink<T> {
    pub fn new(deliver: impl Fn(T) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(deliver))
    }

    pub fn has_delivered(&self, item: T) -> bool {
        (self.0)(item)
    }

    #[must_use]
    pub fn cancellable(self) -> (Self, Cancel) {
        let is_cancelled = Arc::new(AtomicBool::new(false));
        let cancel = Cancel(Arc::clone(&is_cancelled));
        let sink = Self::new(move |item| {
            !is_cancelled.load(Ordering::Acquire) && self.has_delivered(item)
        });
        (sink, cancel)
    }
}

pub struct Cancel(Arc<AtomicBool>);

impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub struct Reply<T: Send + 'static> {
    answer: Option<(Sink<T>, T)>,
}

impl<T: Send + 'static> Reply<T> {
    #[must_use]
    pub fn new(sink: Sink<T>, lost: T) -> Self {
        Self {
            answer: Some((sink, lost)),
        }
    }

    #[must_use]
    pub fn channel(lost: T) -> (Self, Receiver<T>) {
        let (sender, answers) = mpsc::channel();
        (
            Self::new(Sink::new(move |answer| sender.send(answer).is_ok()), lost),
            answers,
        )
    }

    pub fn send(mut self, answer: T) {
        if let Some((sink, _)) = self.answer.take() {
            sink.has_delivered(answer);
        }
    }
}

impl<T: Send + 'static> Drop for Reply<T> {
    fn drop(&mut self) {
        if let Some((sink, lost)) = self.answer.take() {
            sink.has_delivered(lost);
        }
    }
}

pub struct Stop(Arc<AtomicBool>);

impl Stop {
    pub(crate) fn flag(&self) -> &AtomicBool {
        &self.0
    }
}

pub struct Worker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub(crate) fn spawn(
        name: &str,
        stack: Option<usize>,
        work: impl FnOnce(&Stop) + Send + 'static,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let given = Stop(Arc::clone(&stop));
        let thread = thread::Builder::new().name(name.to_owned());
        let thread = match stack {
            Some(size) => thread.stack_size(size),
            None => thread,
        };
        thread.spawn(move || work(&given)).map(|thread| Self {
            stop,
            thread: Some(thread),
        })
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub struct Changes {
    wakes: Receiver<()>,
    doorbell: SyncSender<()>,
    deaths: Arc<AtomicU64>,
    clock: Clock,
    log: Log,
}

impl Default for Changes {
    fn default() -> Self {
        Self::with_clock(Clock::system())
    }
}

impl Changes {
    pub(crate) fn with_clock(clock: Clock) -> Self {
        let (doorbell, wakes) = mpsc::sync_channel(1);
        Self {
            wakes,
            doorbell,
            deaths: Arc::new(AtomicU64::new(0)),
            clock,
            log: Log::default(),
        }
    }

    pub(crate) fn logging(mut self, folders: &Result<Folders, FolderError>) -> Self {
        self.log = Log::beside(folders, self.clock());
        self
    }

    pub(crate) fn clock(&self) -> Clock {
        self.clock.clone()
    }

    pub(crate) fn log(&self) -> Log {
        self.log.clone()
    }

    #[must_use]
    pub fn doorbell(&self) -> Doorbell {
        Doorbell {
            rings: self.doorbell.clone(),
            deaths: Arc::clone(&self.deaths),
        }
    }

    pub fn wait(&self, longest: Duration) {
        let _ = self.clock.receive(&self.wakes, longest);
    }

    pub(crate) fn has_woken_within(&self, longest: Duration) -> bool {
        self.wakes.recv_timeout(longest).is_ok()
    }
}

#[derive(Clone)]
pub struct Doorbell {
    rings: SyncSender<()>,
    deaths: Arc<AtomicU64>,
}

impl Doorbell {
    pub fn ring(&self) {
        let _ = self.rings.try_send(());
    }
}

pub struct Publisher<T> {
    view: View<T>,
    doorbell: Doorbell,
}

#[cfg(test)]
pub(crate) fn publishing<T>(initial: T, changes: &Changes) -> Publisher<T> {
    let lifecycle = Arc::new(Lifecycle {
        phase: AtomicU8::new(ServicePhase::Running as u8),
        deaths: Arc::new(AtomicU64::new(0)),
        death: RwLock::new(None),
    });
    Publisher::new(
        View {
            shared: Arc::new(RwLock::new(Arc::new(initial))),
            lifecycle,
        },
        changes.doorbell(),
    )
}

impl<T> Publisher<T> {
    fn new(view: View<T>, doorbell: Doorbell) -> Self {
        Self { view, doorbell }
    }

    #[must_use]
    pub fn view(&self) -> View<T> {
        self.view.clone()
    }
}

impl<T: Clone> Publisher<T> {
    pub fn update<R>(&mut self, change: impl FnOnce(&mut T) -> R) -> R {
        let result = change(Arc::make_mut(&mut self.view.shared.write().recovered()));
        self.doorbell.ring();
        result
    }

    pub fn update_if<R>(
        &mut self,
        is_changed: impl FnOnce(&T) -> bool,
        change: impl FnOnce(&mut T) -> R,
    ) -> Option<R> {
        if !self.read(is_changed) {
            return None;
        }
        Some(self.update(change))
    }

    pub fn read<R>(&self, reader: impl FnOnce(&T) -> R) -> R {
        self.view.read(reader)
    }
}

pub struct View<T> {
    shared: Arc<RwLock<Arc<T>>>,
    lifecycle: Arc<Lifecycle>,
}

impl<T> Clone for View<T> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            lifecycle: Arc::clone(&self.lifecycle),
        }
    }
}

impl<T> View<T> {
    pub fn read<R>(&self, reader: impl FnOnce(&T) -> R) -> R {
        reader(&latest(&self.shared))
    }

    #[must_use]
    pub fn is_running(&self) -> bool {
        !self.lifecycle.is_ended()
    }

    #[must_use]
    pub fn died(&self) -> Option<Cause> {
        self.lifecycle.death().map(|death| death.cause)
    }

    #[cfg(test)]
    #[must_use]
    pub fn is_accepting_letters(&self) -> bool {
        self.lifecycle.is_accepting_letters()
    }

    fn death(&self) -> Option<Death> {
        self.lifecycle.death()
    }
}

fn latest<T>(shared: &RwLock<Arc<T>>) -> Arc<T> {
    Arc::clone(&shared.read().recovered())
}

#[cfg(test)]
pub(crate) mod tests;
