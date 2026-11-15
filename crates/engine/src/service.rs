use std::any::Any;
use std::io;
use std::ops::Deref;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use crate::capture::STATISTICS_INTERVAL;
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
        let mut death = self.death.write().unwrap_or_else(PoisonError::into_inner);
        if death.is_none() {
            let order = self.deaths.fetch_add(1, Ordering::Relaxed);
            *death = Some(Death { order, cause });
        }
    }

    fn death(&self) -> Option<Death> {
        self.death
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
    #[cfg(any(test, feature = "test-support"))]
    clock.follow(inbox.sender.clone(), Arc::clone(&inbox.presence));
    thread
        .spawn(move || drive(service, &inbox, &running.lifecycle, &clock))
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

fn drive<S: Service>(mut service: S, inbox: &Inbox<S>, lifecycle: &Lifecycle, clock: &Clock) {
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
    if let Some(cause) = cause {
        lifecycle.die(cause);
    }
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
        let ending = self
            .ending
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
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
        }
    }

    pub(crate) fn clock(&self) -> Clock {
        self.clock.clone()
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
        let result = change(Arc::make_mut(
            &mut self
                .view
                .shared
                .write()
                .unwrap_or_else(PoisonError::into_inner),
        ));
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
    Arc::clone(&shared.read().unwrap_or_else(PoisonError::into_inner))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::Cell;
    use std::iter;
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
    use std::sync::{Arc, Mutex, PoisonError, RwLock};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{
        Cause, Changes, DATAGRAM_CEILING, Doorbell, FinishError, Handle, Lifecycle,
        MAILBOX_CEILING, Mailbox, Moment, Publisher, Reply, Service, ServicePhase, Sink,
        StartError, StartFailure, Stopped, View, Worker, cause_of, start, start_on,
    };
    use crate::message::Message;
    use crate::test_support::{ManualClock, settle, until};

    pub(crate) const PATIENCE: Duration = crate::test_support::PATIENCE;

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    struct Tally {
        added: u64,
        heard: Vec<String>,
        wakes: u32,
        handled: Vec<String>,
    }

    enum Order {
        Add(u64),
        Relay(String),
        WakeIn(Duration),
        Fail,
    }

    struct Counter {
        tally: Publisher<Tally>,
        mailbox: Mailbox<Self>,
        alarm: Option<Instant>,
    }

    impl Service for Counter {
        type Command = Order;
        type Event = String;
        type State = Tally;

        const THREAD: &str = "counter";

        fn command(&mut self, order: Order, now: Moment) {
            match order {
                Order::Add(amount) => {
                    let total = self.tally.read(|tally| tally.added) + amount;
                    self.tally.update(|tally| {
                        tally.added = total;
                        tally.handled.push("add".to_owned());
                    });
                }
                Order::Relay(word) => {
                    let sink = self.mailbox.sink(|word| word);
                    thread::spawn(move || sink.has_delivered(word));
                }
                Order::WakeIn(delay) => self.alarm = Some(now.instant + delay),
                Order::Fail => panic!("the counter gives up"),
            }
        }

        fn event(&mut self, word: String, _now: Moment) {
            self.tally.update(|tally| tally.heard.push(word));
        }

        fn due(&self, _now: Moment) -> Option<Instant> {
            self.alarm
        }

        fn wake(&mut self, _now: Moment) {
            self.alarm = None;
            self.tally.update(|tally| {
                tally.wakes += 1;
                tally.handled.push("wake".to_owned());
            });
        }
    }

    fn counter(tally: Publisher<Tally>, mailbox: Mailbox<Counter>) -> Counter {
        Counter {
            tally,
            mailbox,
            alarm: None,
        }
    }

    fn has_ended<T>(changes: &Changes, view: &View<T>) -> bool {
        crate::test_support::until(changes, || !view.is_running())
    }

    struct Plain {
        log: Publisher<Vec<String>>,
        mailbox: Mailbox<Self>,
    }

    impl Service for Plain {
        type Command = String;
        type Event = String;
        type State = Vec<String>;

        const THREAD: &str = "plain";

        fn command(&mut self, word: String, _now: Moment) {
            let _ = self
                .mailbox
                .sink(|word: String| word + " again")
                .has_delivered(word);
        }

        fn event(&mut self, word: String, _now: Moment) {
            self.log.update(|log| log.push(word));
        }
    }

    struct Once {
        log: Publisher<Vec<String>>,
        mailbox: Mailbox<Self>,
        is_due: Cell<bool>,
    }

    impl Service for Once {
        type Command = String;
        type Event = String;
        type State = Vec<String>;

        const THREAD: &str = "once";

        fn command(&mut self, word: String, _now: Moment) {
            let _ = self
                .mailbox
                .sink(|word: String| word + " again")
                .has_delivered(word);
        }

        fn event(&mut self, word: String, _now: Moment) {
            self.log.update(|log| log.push(word));
        }

        fn due(&self, now: Moment) -> Option<Instant> {
            self.is_due
                .replace(false)
                .then(|| now.instant.checked_sub(Duration::from_millis(1)))
                .flatten()
        }
    }

    struct Slow {
        handled: Sender<u32>,
    }

    impl Service for Slow {
        type Command = ();
        type Event = u32;
        type State = ();

        const THREAD: &str = "slow";

        fn command(&mut self, (): (), _now: Moment) {
            let _ = self.handled.send(0);
        }

        fn event(&mut self, number: u32, _now: Moment) {
            thread::sleep(Duration::from_millis(2));
            let _ = self.handled.send(number);
        }

        fn end(&mut self, _now: Moment) {
            let _ = self.handled.send(u32::MAX);
        }
    }

    #[test]
    fn runs_each_command_on_its_own_thread_and_publishes_the_result() {
        let changes = Changes::default();
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        assert!(handle.has_sent(Order::Add(2)));
        assert!(handle.commands().has_sent(Order::Add(3)));
        assert!(settle(&changes, &handle.view(), |tally| tally.added == 5));
        assert_eq!(handle.read(|tally| tally.added), 5);
        assert!(handle.is_running());
    }

    #[test]
    fn hears_what_another_thread_delivers_to_its_sink() {
        let changes = Changes::default();
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        assert!(handle.has_sent(Order::Relay("ping".to_owned())));
        assert!(settle(&changes, &handle.view(), |tally| tally.heard == ["ping"]));
    }

    #[test]
    fn wakes_when_its_own_time_comes() {
        let changes = Changes::default();
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        assert!(handle.has_sent(Order::WakeIn(Duration::from_millis(20))));
        assert!(settle(&changes, &handle.view(), |tally| tally.wakes == 1));
        assert!(handle.has_sent(Order::WakeIn(Duration::ZERO)));
        assert!(settle(&changes, &handle.view(), |tally| tally.wakes == 2));
    }

    #[test]
    fn wakes_only_once_its_clock_reaches_its_time() {
        let clock = ManualClock::default();
        let changes = Changes::with_clock(clock.clock());
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        let delay = Duration::from_millis(1);
        assert!(handle.has_sent(Order::WakeIn(delay)));
        assert!(handle.has_flushed());
        let reads = clock.reads();
        let deadline = Instant::now() + PATIENCE;
        while clock.reads() < reads + 3 && Instant::now() < deadline {
            thread::yield_now();
        }
        assert!(handle.has_flushed());
        assert_eq!(handle.read(|tally| tally.wakes), 0);
        clock.advance(delay);
        assert!(handle.has_flushed() && handle.has_flushed());
        assert_eq!(handle.read(|tally| tally.wakes), 1);
        assert_eq!(handle.stop(), Ok(()));
    }

    struct Alarmed {
        log: Publisher<Vec<String>>,
        should_wake_now: bool,
        units: u32,
    }

    impl Service for Alarmed {
        type Command = String;
        type Event = String;
        type State = Vec<String>;

        const THREAD: &str = "alarmed";

        fn command(&mut self, word: String, _now: Moment) {
            self.log.update(|log| log.push(word));
        }

        fn event(&mut self, word: String, _now: Moment) {
            self.should_wake_now = true;
            self.log.update(|log| log.push(word));
        }

        fn due(&self, now: Moment) -> Option<Instant> {
            (self.should_wake_now || self.units > 0).then_some(now.instant)
        }

        fn wake(&mut self, _now: Moment) {
            if self.units > 0 {
                thread::sleep(Duration::from_millis(10));
                self.units -= 1;
                self.log.update(|log| log.push("unit".to_owned()));
            } else {
                self.should_wake_now = false;
                self.log.update(|log| log.push("wake".to_owned()));
            }
        }
    }

    fn alarmed(events: u32, units: u32) -> (Changes, super::Handle<Alarmed>) {
        let changes = Changes::default();
        let handle = start(
            Vec::new(),
            &changes,
            move |log, mailbox: Mailbox<Alarmed>| {
                let sink = mailbox.sink(|word: String| word);
                for _ in 0..events {
                    let _ = sink.has_delivered("event".to_owned());
                }
                Alarmed {
                    log,
                    should_wake_now: events > 0,
                    units,
                }
            },
        )
        .expect("it starts");
        (changes, handle)
    }

    #[test]
    fn a_batch_of_waiting_events_is_heard_before_its_timer_rings_again() {
        let (changes, handle) = alarmed(3, 0);
        assert!(settle(&changes, &handle.view(), |log| log.len() >= 5));
        assert_eq!(
            handle.read(Clone::clone),
            ["wake", "event", "event", "event", "wake"]
        );
    }

    struct Counting {
        log: Publisher<Vec<String>>,
        dues: Arc<AtomicUsize>,
        doorbell: Doorbell,
    }

    impl Service for Counting {
        type Command = String;
        type Event = String;
        type State = Vec<String>;

        const THREAD: &str = "counting";

        fn command(&mut self, word: String, _now: Moment) {
            self.log.update(|log| log.push(word));
        }

        fn event(&mut self, word: String, _now: Moment) {
            self.log.update(|log| log.push(word));
        }

        fn due(&self, _now: Moment) -> Option<Instant> {
            self.dues.fetch_add(1, Ordering::Relaxed);
            self.doorbell.ring();
            None
        }
    }

    #[test]
    fn asks_for_the_time_once_for_each_batch_of_letters() {
        let changes = Changes::default();
        let dues = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&dues);
        let doorbell = changes.doorbell();
        let handle = start(
            Vec::new(),
            &changes,
            move |log, mailbox: Mailbox<Counting>| {
                let sink = mailbox.sink(|word: String| word);
                for _ in 0..3 {
                    assert!(sink.has_delivered("event".to_owned()));
                }
                Counting {
                    log,
                    dues: counted,
                    doorbell,
                }
            },
        )
        .expect("it starts");
        assert!(settle(&changes, &handle.view(), |log| log.len() == 3));
        assert!(until(&changes, || { dues.load(Ordering::Relaxed) >= 2 }));
        assert_eq!(dues.load(Ordering::Relaxed), 2);
        assert!(handle.has_sent("command".to_owned()));
        assert!(settle(&changes, &handle.view(), |log| {
            log.iter().any(|word| word == "command")
        }));
    }

    #[test]
    fn a_command_is_heard_while_due_work_remains() {
        let (changes, handle) = alarmed(0, 200);
        assert!(settle(&changes, &handle.view(), |log| !log.is_empty()));
        assert!(handle.has_sent("label".to_owned()));
        assert!(settle(&changes, &handle.view(), |log| {
            log.iter().any(|word| word == "label")
        }));
        assert!(settle(&changes, &handle.view(), |log| {
            log.iter().filter(|word| *word == "unit").count() == 200
        }));
        let log = handle.read(Clone::clone);
        let label = log
            .iter()
            .position(|word| word == "label")
            .expect("the label is heard");
        let last_unit = log
            .iter()
            .enumerate()
            .filter(|(_, word)| *word == "unit")
            .nth(199)
            .map(|(index, _)| index)
            .expect("two hundred units");
        assert!(
            label < last_unit,
            "the label at {label}, the 200th unit at {last_unit}"
        );
    }

    #[test]
    fn a_command_goes_before_a_backlog_of_events() {
        let changes = Changes::default();
        let (handled, numbers) = mpsc::channel();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<Slow>| {
            let _ = sinks.send(mailbox.sink(|number: u32| number));
            Slow { handled }
        })
        .expect("it starts");
        let sink = sink.recv().expect("a sink");
        for number in 1..=2_000 {
            assert!(sink.has_delivered(number));
        }
        assert!(handle.has_sent(()));
        let position = (0..50)
            .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
            .position(|number| number == 0);
        assert!(
            position.is_some_and(|position| position < 50),
            "{position:?}"
        );
    }

    #[test]
    fn hears_each_waiting_event_while_due_work_remains() {
        let (changes, handle) = alarmed(3, 200);
        assert!(settle(&changes, &handle.view(), |log| {
            log.iter().filter(|word| *word == "event").count() == 3
        }));
    }

    struct Flood {
        log: Publisher<Vec<String>>,
        first_event: Option<Instant>,
    }

    impl Service for Flood {
        type Command = ();
        type Event = ();
        type State = Vec<String>;

        const THREAD: &str = "flood";

        fn command(&mut self, (): (), _now: Moment) {}

        fn event(&mut self, (): (), now: Moment) {
            if self.first_event.is_none() {
                self.first_event = Some(now.instant);
            }
            thread::sleep(Duration::from_millis(2));
            self.log.update(|log| log.push("event".to_owned()));
        }

        fn due(&self, _now: Moment) -> Option<Instant> {
            self.first_event
                .and_then(|first| first.checked_add(Duration::from_millis(20)))
        }

        fn wake(&mut self, _now: Moment) {
            self.log.update(|log| log.push("wake".to_owned()));
        }
    }

    #[test]
    fn a_flood_wakes_each_interval_before_its_last_event() {
        let changes = Changes::default();
        let handle = start(Vec::new(), &changes, move |log, mailbox: Mailbox<Flood>| {
            let sink = mailbox.sink(|_event: ()| ());
            for _ in 0..2_000 {
                assert!(sink.has_delivered(()));
            }
            Flood {
                log,
                first_event: None,
            }
        })
        .expect("it starts");
        assert!(settle(&changes, &handle.view(), |log| {
            log.iter().filter(|word| *word == "event").count() == 2_000
                && log.iter().any(|word| *word == "wake")
        }));
        let log = handle.read(Clone::clone);
        let last_event = log.iter().rposition(|word| *word == "event");
        let wakes_before = last_event.map_or(0, |last| {
            log.iter().take(last).filter(|word| *word == "wake").count()
        });
        assert!(
            wakes_before >= 2,
            "{wakes_before} wakes before the last event at {last_event:?}"
        );
    }

    struct Timed {
        log: Publisher<Vec<String>>,
        alarm: Option<Instant>,
    }

    impl Service for Timed {
        type Command = ();
        type Event = ();
        type State = Vec<String>;

        const THREAD: &str = "timed";

        fn begin(&mut self, now: Moment) {
            self.alarm = now.instant.checked_add(Duration::from_millis(50));
        }

        fn command(&mut self, (): (), _now: Moment) {}

        fn event(&mut self, (): (), _now: Moment) {
            thread::sleep(Duration::from_millis(1));
            self.log.update(|log| log.push("event".to_owned()));
        }

        fn due(&self, _now: Moment) -> Option<Instant> {
            self.alarm
        }

        fn wake(&mut self, _now: Moment) {
            self.alarm = None;
            self.log.update(|log| log.push("wake".to_owned()));
        }
    }

    #[test]
    fn a_time_that_comes_during_a_flood_wakes_before_its_last_event() {
        let changes = Changes::default();
        let handle = start(Vec::new(), &changes, move |log, mailbox: Mailbox<Timed>| {
            let sink = mailbox.sink(|_event: ()| ());
            for _ in 0..1_000 {
                assert!(sink.has_delivered(()));
            }
            Timed { log, alarm: None }
        })
        .expect("it starts");
        assert!(settle(&changes, &handle.view(), |log| {
            log.iter().filter(|word| *word == "event").count() == 1_000
                && log.iter().any(|word| *word == "wake")
        }));
        let log = handle.read(Clone::clone);
        let wake = log.iter().position(|word| *word == "wake");
        let last_event = log.iter().rposition(|word| *word == "event");
        assert!(
            wake.zip(last_event)
                .is_some_and(|(wake, event)| wake < event),
            "wake at {wake:?}, last event at {last_event:?}"
        );
    }

    struct Gated {
        started: Sender<u32>,
        gate: Receiver<()>,
        heard: Sender<u32>,
    }

    impl Gated {
        fn pass(&mut self, number: u32) {
            let _ = self.started.send(number);
            let _ = self.gate.recv_timeout(PATIENCE);
            let _ = self.heard.send(number);
        }
    }

    impl Service for Gated {
        type Command = u32;
        type Event = u32;
        type State = ();

        const THREAD: &str = "gated";

        fn command(&mut self, number: u32, _now: Moment) {
            self.pass(number);
        }

        fn event(&mut self, number: u32, _now: Moment) {
            self.pass(number);
        }
    }

    #[test]
    fn takes_every_waiting_command_before_the_next_event() {
        let changes = Changes::default();
        let (started, starts) = mpsc::channel();
        let (opener, gate) = mpsc::channel();
        let (heard, numbers) = mpsc::channel();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
            let _ = sinks.send(mailbox.sink(|number: u32| number));
            Gated {
                started,
                gate,
                heard,
            }
        })
        .expect("it starts");
        let sink = sink.recv().expect("a sink");
        for number in 1..=3 {
            assert!(sink.has_delivered(number));
        }
        assert_eq!(starts.recv_timeout(PATIENCE), Ok(1));
        assert!(handle.has_sent(100));
        assert!(handle.has_sent(101));
        for _ in 1..=5 {
            assert_eq!(opener.send(()), Ok(()));
        }
        let order: Vec<u32> = (0..5)
            .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
            .collect();
        assert_eq!(order, [1, 100, 101, 2, 3]);
    }

    #[test]
    fn a_flush_answers_after_every_letter_before_it() {
        let changes = Changes::default();
        let (started, starts) = mpsc::channel();
        let (opener, gate) = mpsc::channel();
        let (heard, numbers) = mpsc::channel();
        let handle = Arc::new(
            start((), &changes, move |_, _| Gated {
                started,
                gate,
                heard,
            })
            .expect("it starts"),
        );
        assert!(handle.has_sent(1));
        assert_eq!(starts.recv_timeout(PATIENCE), Ok(1));
        let flushing = Arc::clone(&handle);
        let (flushed, flush) = mpsc::channel();
        thread::spawn(move || {
            let _ = flushed.send(flushing.has_flushed());
        });
        assert_eq!(flush.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(opener.send(()), Ok(()));
        assert_eq!(flush.recv_timeout(PATIENCE), Ok(true));
        assert_eq!(numbers.try_recv(), Ok(1));
    }

    fn heard_after_a_stop(
        first: impl FnOnce(&Handle<Gated>, &Sink<u32>) -> bool,
    ) -> (Vec<u32>, Option<Cause>) {
        let changes = Changes::default();
        let (started, starts) = mpsc::channel();
        let (opener, gate) = mpsc::channel();
        let (heard, numbers) = mpsc::channel();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
            let _ = sinks.send(mailbox.sink(|number: u32| number));
            Gated {
                started,
                gate,
                heard,
            }
        })
        .expect("it starts");
        let sink = sink.recv().expect("a sink");
        assert!(first(&handle, &sink));
        assert_eq!(starts.recv_timeout(PATIENCE), Ok(1));
        for number in 2..=50 {
            assert!(handle.has_sent(number));
        }
        let view = handle.view();
        drop(handle);
        assert_eq!(opener.send(()), Ok(()));
        drop(opener);
        let heard = iter::from_fn(|| numbers.recv_timeout(PATIENCE).ok()).collect();
        (heard, view.died())
    }

    #[test]
    fn stops_at_once_however_many_commands_wait() {
        assert_eq!(
            heard_after_a_stop(|handle, _| handle.has_sent(1)),
            (vec![1], None)
        );
    }

    #[test]
    fn stops_at_once_however_many_commands_wait_behind_a_letter() {
        assert_eq!(
            heard_after_a_stop(|_, sink| sink.has_delivered(1)),
            (vec![1], None)
        );
    }

    #[test]
    fn stop_waits_for_the_service_to_end() {
        let changes = Changes::default();
        let (handled, numbers) = mpsc::channel();
        let handle = start((), &changes, move |_, _| Slow { handled }).expect("it starts");
        let view = handle.view();
        let (stopped, stopping) = mpsc::channel();
        thread::spawn(move || stopped.send(handle.stop().is_ok()));
        assert_eq!(stopping.recv_timeout(PATIENCE), Ok(true));
        assert!(!view.is_running());
        assert_eq!(numbers.try_iter().last(), Some(u32::MAX));
    }

    #[test]
    fn stop_says_when_the_service_had_panicked() {
        let changes = Changes::default();
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        assert!(handle.has_sent(Order::Fail));
        assert!(has_ended(&changes, &handle.view()));
        let stopped = handle.stop().expect_err("the counter panicked");
        assert_eq!(stopped.thread, "counter");
        assert_eq!(
            stopped.cause,
            Cause::Said(Message::new("the counter gives up"))
        );
    }

    #[test]
    fn a_service_whose_time_comes_with_nothing_to_do_keeps_serving() {
        let changes = Changes::default();
        let handle = start(Vec::new(), &changes, |log, mailbox| Once {
            log,
            mailbox,
            is_due: Cell::new(true),
        })
        .expect("it starts");
        assert!(handle.has_sent("hello".to_owned()));
        assert!(settle(&changes, &handle.view(), |log| *log == ["hello again"]));
    }

    #[test]
    fn a_service_without_a_timer_waits_for_its_next_letter() {
        let changes = Changes::default();
        let handle =
            start(Vec::new(), &changes, |log, mailbox| Plain { log, mailbox }).expect("it starts");
        let commands = handle.commands().clone();
        assert!(commands.has_sent("hello".to_owned()));
        assert!(settle(&changes, &handle.view(), |log| *log == ["hello again"]));
    }

    #[test]
    fn stops_when_its_handle_is_dropped_and_refuses_letters_from_then_on() {
        let changes = Changes::default();
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        let view = handle.view();
        let commands = handle.commands();
        drop(handle);
        assert!(!commands.has_sent(Order::Add(1)));
        assert!(has_ended(&changes, &view));
    }

    struct Keeping {
        heard: Sender<u32>,
    }

    impl Service for Keeping {
        type Command = u32;
        type Event = u32;
        type State = ();

        const THREAD: &str = "keeping";

        fn command(&mut self, number: u32, _now: Moment) {
            let _ = self.heard.send(number);
        }

        fn event(&mut self, number: u32, _now: Moment) {
            let _ = self.heard.send(number);
        }

        fn end(&mut self, _now: Moment) {
            let _ = self.heard.send(u32::MAX);
        }
    }

    struct Dying {
        heard: Sender<u32>,
    }

    impl Service for Dying {
        type Command = ();
        type Event = ();
        type State = ();

        const THREAD: &str = "dying";

        fn command(&mut self, (): (), now: Moment) {
            self.event((), now);
        }

        fn event(&mut self, (): (), _now: Moment) {
            panic!("the service gives up");
        }

        fn end(&mut self, _now: Moment) {
            let _ = self.heard.send(u32::MAX);
        }
    }

    struct DyingEnd;

    impl Service for DyingEnd {
        type Command = ();
        type Event = ();
        type State = ();

        const THREAD: &str = "dying-end";

        fn command(&mut self, (): (), _now: Moment) {}

        fn event(&mut self, (): (), _now: Moment) {}

        fn end(&mut self, _now: Moment) {
            panic!("the end gives up");
        }
    }

    struct DyingDrop;

    impl Service for DyingDrop {
        type Command = ();
        type Event = ();
        type State = ();

        const THREAD: &str = "dying-drop";

        fn command(&mut self, (): (), _now: Moment) {}

        fn event(&mut self, (): (), _now: Moment) {}
    }

    impl Drop for DyingDrop {
        fn drop(&mut self) {
            panic!("the service gives up as it drops");
        }
    }

    #[test]
    fn finish_handles_every_waiting_command_and_letter_before_it_ends() {
        let changes = Changes::default();
        let (heard, numbers) = mpsc::channel();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<Keeping>| {
            let _ = sinks.send(mailbox.sink(|number: u32| number));
            Keeping { heard }
        })
        .expect("it starts");
        let sink = sink.recv().expect("a sink");
        let commands = handle.commands();
        for number in 1..=3 {
            assert!(sink.has_delivered(number));
        }
        assert!(commands.has_sent(10));
        assert!(commands.has_sent(11));
        assert_eq!(handle.finish(), Ok(()));
        let mut heard = Vec::new();
        while let Ok(number) = numbers.recv_timeout(PATIENCE) {
            heard.push(number);
            if number == u32::MAX {
                break;
            }
        }
        assert_eq!(heard.pop(), Some(u32::MAX));
        heard.sort_unstable();
        assert_eq!(heard, [1, 2, 3, 10, 11]);
    }

    #[test]
    fn finish_ends_a_service_that_panics_and_says_its_thread_stopped() {
        let changes = Changes::default();
        let (heard, numbers) = mpsc::channel();
        let handle = start((), &changes, move |_, _| Dying { heard }).expect("it starts");
        assert!(handle.has_sent(()));
        assert_eq!(
            handle.finish(),
            Err(FinishError::Stopped(Stopped {
                thread: "dying".to_owned(),
                cause: Cause::Said(Message::new("the service gives up")),
                order: 0,
            }))
        );
        assert_eq!(numbers.recv_timeout(PATIENCE), Ok(u32::MAX));
    }

    #[test]
    fn finish_says_when_end_panics() {
        let changes = Changes::default();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<DyingEnd>| {
            let _ = sinks.send(mailbox.sink(|()| ()));
            DyingEnd
        })
        .expect("it starts");
        let sink = sink.recv().expect("a sink");
        assert!(sink.has_delivered(()));
        assert!(handle.has_sent(()));
        assert_eq!(
            handle.finish(),
            Err(FinishError::Stopped(Stopped {
                thread: "dying-end".to_owned(),
                cause: Cause::Said(Message::new("the end gives up")),
                order: 0,
            }))
        );
    }

    #[test]
    fn finish_says_when_a_service_panics_in_its_drop() {
        let changes = Changes::default();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<DyingDrop>| {
            let _ = sinks.send(mailbox.sink(|()| ()));
            DyingDrop
        })
        .expect("it starts");
        let sink = sink.recv().expect("a sink");
        assert!(sink.has_delivered(()));
        assert!(handle.has_sent(()));
        let view = handle.view();
        assert_eq!(
            handle.finish(),
            Err(FinishError::Stopped(Stopped {
                thread: "dying-drop".to_owned(),
                cause: Cause::Said(Message::new("the service gives up as it drops")),
                order: 0,
            }))
        );
        assert_eq!(
            view.died(),
            Some(Cause::Said(Message::new(
                "the service gives up as it drops"
            )))
        );
    }

    #[test]
    fn stops_at_once_however_many_letters_wait() {
        let changes = Changes::default();
        let (handled, numbers) = mpsc::channel();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<Slow>| {
            let _ = sinks.send(mailbox.sink(|number: u32| number));
            Slow { handled }
        })
        .expect("it starts");
        let sink = sink.recv().expect("a sink");
        for number in 1..=2_000 {
            assert!(sink.has_delivered(number));
        }
        assert_eq!(numbers.recv_timeout(PATIENCE), Ok(1));
        let view = handle.view();
        drop(handle);
        assert!(has_ended(&changes, &view));
        assert!(!sink.has_delivered(0));
    }

    #[test]
    fn runs_until_it_stops_even_with_nothing_to_publish() {
        let changes = Changes::default();
        let (handled, numbers) = mpsc::channel();
        let handle = start((), &changes, move |publisher, _| {
            drop(publisher);
            Slow { handled }
        })
        .expect("it starts");
        assert!(handle.has_sent(()));
        assert_eq!(numbers.recv_timeout(PATIENCE), Ok(0));
        assert!(handle.is_running());
        let view = handle.view();
        drop(handle);
        assert!(has_ended(&changes, &view));
    }

    #[test]
    fn a_service_that_panics_is_no_longer_live_and_refuses_letters() {
        let changes = Changes::default();
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        assert!(handle.has_sent(Order::Fail));
        assert!(has_ended(&changes, &handle.view()));
        assert!(!handle.is_running());
        assert!(!handle.has_sent(Order::Add(1)));
    }

    #[test]
    fn a_slow_reader_never_holds_up_the_service() {
        let changes = Changes::default();
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        let view = handle.view();
        let (entered, reading) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let reader = thread::spawn(move || {
            view.read(|tally| {
                let _ = entered.send(());
                let _ = released.recv_timeout(PATIENCE);
                tally.added
            })
        });
        assert_eq!(reading.recv_timeout(PATIENCE), Ok(()));
        assert!(handle.has_sent(Order::Add(1)));
        assert!(settle(&changes, &handle.view(), |tally| tally.added == 1));
        assert!(!reader.is_finished());
        assert_eq!(release.send(()), Ok(()));
        assert_eq!(reader.join().ok(), Some(0));
    }

    enum Work {
        Answer,
        Panic,
        Linger(Arc<AtomicBool>),
        Unstartable,
    }

    struct Spawner {
        log: Publisher<Vec<String>>,
        mailbox: Mailbox<Self>,
        workers: Vec<Worker>,
    }

    impl Service for Spawner {
        type Command = Work;
        type Event = String;
        type State = Vec<String>;

        const THREAD: &str = "spawner";

        fn command(&mut self, work: Work, _now: Moment) {
            let stack = matches!(work, Work::Unstartable).then_some(1 << 50);
            let spawned = self.mailbox.spawn(
                "spawner-worker",
                stack,
                |answer| answer,
                "lost".to_owned(),
                move |stop| match work {
                    Work::Answer | Work::Unstartable => {
                        thread::current().name().unwrap_or("unnamed").to_owned()
                    }
                    Work::Panic => panic!("the worker gives up"),
                    Work::Linger(is_over) => {
                        while !stop.flag().load(Ordering::Acquire) {
                            thread::sleep(Duration::from_millis(1));
                        }
                        thread::sleep(Duration::from_millis(200));
                        is_over.store(true, Ordering::Release);
                        "stopped".to_owned()
                    }
                },
            );
            match spawned {
                Ok(worker) => self.workers.push(worker),
                Err(_) => self.log.update(|log| log.push("unstarted".to_owned())),
            }
        }

        fn event(&mut self, answer: String, _now: Moment) {
            self.log.update(|log| log.push(answer));
        }
    }

    fn spawner() -> (Changes, super::Handle<Spawner>) {
        let changes = Changes::default();
        let handle = start(Vec::new(), &changes, |log, mailbox| Spawner {
            log,
            mailbox,
            workers: Vec::new(),
        })
        .expect("it starts");
        (changes, handle)
    }

    #[test]
    fn a_spawned_worker_delivers_its_one_answer_from_its_named_thread() {
        let (changes, handle) = spawner();
        assert!(handle.has_sent(Work::Answer));
        assert!(settle(&changes, &handle, |log| !log.is_empty()));
        assert!(handle.has_flushed());
        assert_eq!(handle.read(Clone::clone), vec!["spawner-worker".to_owned()]);
    }

    #[test]
    fn goes_idle_only_once_a_spawned_worker_has_delivered_its_answer() {
        let (_changes, handle) = spawner();
        assert!(handle.has_sent(Work::Answer));
        assert!(handle.has_gone_idle());
        assert_eq!(handle.read(Clone::clone), vec!["spawner-worker".to_owned()]);
    }

    #[test]
    fn goes_idle_only_once_a_timer_already_due_has_woken_it() {
        let clock = crate::test_support::ManualClock::default();
        let changes = Changes::with_clock(clock.clock());
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        assert!(handle.has_sent(Order::WakeIn(Duration::from_secs(10))));
        assert!(handle.has_gone_idle());
        assert_eq!(handle.read(|tally| tally.wakes), 0);
        clock.advance(Duration::from_secs(10));
        assert!(handle.has_gone_idle());
        assert_eq!(handle.read(|tally| tally.wakes), 1);
    }

    #[test]
    fn a_stepped_wait_lets_every_service_go_idle_then_moves_the_clock_and_wakes_the_due() {
        let clock = ManualClock::stepped_by_waits();
        let started = clock.now();
        let changes = Changes::with_clock(clock.clock());
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        assert!(handle.has_sent(Order::WakeIn(Duration::from_secs(10))));
        assert!(handle.has_sent(Order::Add(2)));
        changes.wait(Duration::from_secs(10));
        assert_eq!(clock.now().instant, started.instant);
        assert_eq!(handle.read(|tally| (tally.added, tally.wakes)), (2, 0));
        changes.wait(Duration::from_secs(10));
        assert_eq!(
            clock.now().instant.duration_since(started.instant),
            Duration::from_secs(10)
        );
        assert_eq!(handle.read(|tally| tally.wakes), 1);
        assert_eq!(handle.stop(), Ok(()));
    }

    #[test]
    fn a_stepped_wait_keeps_the_clock_still_when_something_rang() {
        let clock = ManualClock::stepped_by_waits();
        let started = clock.now();
        let changes = Changes::with_clock(clock.clock());
        changes.doorbell().ring();
        changes.wait(Duration::from_secs(10));
        assert_eq!(clock.now().instant, started.instant);
        changes.wait(Duration::from_secs(10));
        assert_eq!(
            clock.now().instant.duration_since(started.instant),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn a_stepped_wait_lets_a_service_that_ended_go() {
        let clock = ManualClock::stepped_by_waits();
        let started = clock.now();
        let changes = Changes::with_clock(clock.clock());
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        assert!(handle.has_sent(Order::Fail));
        assert!(has_ended(&changes, &handle.view()));
        changes.wait(Duration::from_secs(1));
        assert_eq!(
            clock.now().instant.duration_since(started.instant),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn a_service_that_ended_never_says_it_went_idle() {
        let changes = Changes::default();
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        assert!(handle.has_sent(Order::Fail));
        assert!(has_ended(&changes, &handle.view()));
        assert!(!handle.has_gone_idle());
    }

    #[test]
    fn a_spawned_worker_that_panics_delivers_lost_once() {
        let (changes, handle) = spawner();
        assert!(handle.has_sent(Work::Panic));
        assert!(settle(&changes, &handle, |log| !log.is_empty()));
        assert!(handle.has_flushed());
        assert_eq!(handle.read(Clone::clone), vec!["lost".to_owned()]);
    }

    #[test]
    fn a_worker_that_cannot_start_delivers_nothing() {
        let (changes, handle) = spawner();
        assert!(handle.has_sent(Work::Unstartable));
        assert!(settle(&changes, &handle, |log| !log.is_empty()));
        assert!(handle.has_flushed());
        assert_eq!(handle.read(Clone::clone), vec!["unstarted".to_owned()]);
    }

    #[test]
    fn finishing_a_service_stops_its_workers_and_joins_them() {
        let (_changes, handle) = spawner();
        let is_over = Arc::new(AtomicBool::new(false));
        assert!(handle.has_sent(Work::Linger(Arc::clone(&is_over))));
        assert!(handle.has_flushed());
        assert_eq!(handle.finish(), Ok(()));
        assert!(is_over.load(Ordering::Acquire));
    }

    #[test]
    fn says_which_service_could_not_start() {
        let changes = Changes::default();
        let refused = start_on(
            thread::Builder::new().stack_size(1 << 50),
            Tally::default(),
            &changes,
            counter,
        );
        let error = refused.err();
        assert!(
            matches!(
                &error,
                Some(StartError {
                    thread,
                    failure: StartFailure::Thread(message),
                }) if thread == "counter" && !message.text().is_empty()
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_cancelled_sink_refuses_what_it_used_to_deliver() {
        let (sender, receiver) = mpsc::channel();
        let (sink, cancel) =
            Sink::new(move |word: &str| sender.send(word.to_owned()).is_ok()).cancellable();
        assert!(sink.has_delivered("before"));
        drop(cancel);
        assert!(!sink.has_delivered("after"));
        assert_eq!(receiver.try_iter().collect::<Vec<_>>(), ["before"]);
    }

    #[test]
    fn an_unanswered_reply_says_what_was_lost_and_an_answered_one_does_not() {
        let (reply, answers) = Reply::channel("lost");
        drop(reply);
        assert_eq!(answers.recv_timeout(PATIENCE), Ok("lost"));

        let (reply, answers) = Reply::channel("lost");
        reply.send("found");
        assert_eq!(answers.recv_timeout(PATIENCE), Ok("found"));
        assert_eq!(answers.try_recv(), Err(TryRecvError::Disconnected));
    }

    #[test]
    fn counts_the_letters_waiting_before_a_service_hears_them() {
        let changes = Changes::default();
        let (started, starts) = mpsc::channel();
        let (opener, gate) = mpsc::channel();
        let (heard, numbers) = mpsc::channel();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
            let _ = sinks.send(mailbox.sink(|number: u32| number));
            Gated {
                started,
                gate,
                heard,
            }
        })
        .expect("it starts");
        let sink = sink.recv().expect("a sink");
        for number in 1..=3 {
            assert!(sink.has_delivered(number));
        }
        assert_eq!(starts.recv_timeout(PATIENCE), Ok(1));
        assert_eq!(handle.backlog(), 2);
        for _ in 1..=4 {
            assert_eq!(opener.send(()), Ok(()));
        }
        let heard: Vec<u32> = (0..3)
            .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
            .collect();
        assert_eq!(heard, [1, 2, 3]);
        assert_eq!(handle.backlog(), 0);
    }

    #[test]
    fn a_command_does_not_count_as_a_waiting_event() {
        let changes = Changes::default();
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        assert!(handle.has_sent(Order::Add(2)));
        assert!(settle(&changes, &handle.view(), |tally| tally.added == 2));
        assert_eq!(handle.backlog(), 0);
    }

    #[test]
    fn a_letter_the_mailbox_refuses_does_not_stay_in_the_backlog() {
        let (letters, inbox) = mpsc::sync_channel(1);
        drop(inbox);
        let lifecycle = Arc::new(Lifecycle {
            phase: AtomicU8::new(ServicePhase::Running as u8),
            deaths: Arc::new(AtomicU64::new(0)),
            death: RwLock::new(None),
        });
        let backlog = Arc::new(AtomicU64::new(0));
        let left_behind = Arc::new(AtomicU64::new(0));
        let mailbox: Mailbox<Counter> = Mailbox {
            letters,
            lifecycle,
            backlog: Arc::clone(&backlog),
            left_behind: Arc::clone(&left_behind),
            errands: Arc::new(AtomicU64::new(0)),
        };
        assert!(
            !mailbox
                .sink(|word: String| word)
                .has_delivered("lost".to_owned())
        );
        assert_eq!(backlog.load(Ordering::Relaxed), 0);
        assert_eq!(left_behind.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_letter_the_sink_accepts_is_seen_by_a_drain_check() {
        let (letters, inbox) = mpsc::sync_channel(1);
        let lifecycle = Arc::new(Lifecycle {
            phase: AtomicU8::new(ServicePhase::Running as u8),
            deaths: Arc::new(AtomicU64::new(0)),
            death: RwLock::new(None),
        });
        let backlog = Arc::new(AtomicU64::new(0));
        let pending = Arc::new(AtomicU64::new(0));
        let left_behind = Arc::new(AtomicU64::new(0));
        let mailbox: Mailbox<Counter> = Mailbox {
            letters,
            lifecycle: Arc::clone(&lifecycle),
            backlog: Arc::clone(&backlog),
            left_behind: Arc::clone(&left_behind),
            errands: Arc::new(AtomicU64::new(0)),
        };
        let has_seen = Arc::new(AtomicBool::new(false));
        let sink = mailbox.sink_reserving_room(|word: String| word, {
            let has_seen = Arc::clone(&has_seen);
            move |_| {
                lifecycle
                    .phase
                    .store(ServicePhase::Draining as u8, Ordering::Release);
                has_seen.store(
                    pending.load(Ordering::SeqCst) != 0 || backlog.load(Ordering::SeqCst) != 0,
                    Ordering::SeqCst,
                );
                true
            }
        });
        let is_accepted = sink.has_delivered("word".to_owned());
        assert!(
            !is_accepted || has_seen.load(Ordering::SeqCst),
            "the sink accepted a letter a drain could not see"
        );
        assert_eq!(left_behind.load(Ordering::SeqCst), 0);
        drop(inbox);
    }

    #[test]
    fn a_full_mailbox_leaves_the_newest_letter_behind_and_counts_it() {
        let changes = Changes::default();
        let (started, starts) = mpsc::channel();
        let (opener, gate) = mpsc::channel();
        let (heard, numbers) = mpsc::channel();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
            let _ = sinks.send(mailbox.sink(|number: u32| number));
            Gated {
                started,
                gate,
                heard,
            }
        })
        .expect("it starts");
        let sink = sink.recv().expect("a sink");
        assert!(sink.has_delivered(0));
        assert_eq!(starts.recv_timeout(PATIENCE), Ok(0));
        let ceiling = u32::try_from(MAILBOX_CEILING).expect("the ceiling fits a u32");
        for number in 1..=ceiling {
            assert!(sink.has_delivered(number));
        }
        assert!(sink.has_delivered(u32::MAX));
        assert_eq!(handle.backlog(), u64::from(ceiling));
        assert_eq!(handle.left_behind(), 1);
        for _ in 0..=ceiling {
            assert_eq!(opener.send(()), Ok(()));
        }
        let heard: Vec<u32> = (0..=ceiling)
            .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
            .collect();
        assert_eq!(heard.len(), MAILBOX_CEILING + 1);
        assert!(!heard.contains(&u32::MAX));
        assert_eq!(handle.backlog(), 0);
        assert_eq!(handle.left_behind(), 1);
    }

    #[test]
    fn a_letter_left_behind_counts_as_much_as_it_weighs() {
        let changes = Changes::default();
        let (started, starts) = mpsc::channel();
        let (opener, gate) = mpsc::channel();
        let (heard, numbers) = mpsc::channel();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
            let _ = sinks.send((
                mailbox.sink(|number: u32| number),
                mailbox.sink_weighing(|number: u32| number, |_| true, |number| u64::from(*number)),
            ));
            Gated {
                started,
                gate,
                heard,
            }
        })
        .expect("it starts");
        let (sink, weighed) = sink.recv().expect("two sinks");
        assert!(sink.has_delivered(0));
        assert_eq!(starts.recv_timeout(PATIENCE), Ok(0));
        let ceiling = u32::try_from(MAILBOX_CEILING).expect("the ceiling fits a u32");
        for number in 1..=ceiling {
            assert!(sink.has_delivered(number));
        }
        assert!(weighed.has_delivered(7));
        assert_eq!(handle.left_behind(), 7);
        for _ in 0..=ceiling {
            assert_eq!(opener.send(()), Ok(()));
        }
        let heard: Vec<u32> = (0..=ceiling)
            .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
            .collect();
        assert_eq!(heard.len(), MAILBOX_CEILING + 1);
        assert_eq!(handle.left_behind(), 7);
    }

    #[test]
    fn a_letter_that_weighs_past_the_ceiling_is_left_behind_in_an_empty_queue() {
        let changes = Changes::default();
        let (started, starts) = mpsc::channel();
        let (opener, gate) = mpsc::channel();
        let (heard, numbers) = mpsc::channel();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
            let _ = sinks.send(mailbox.sink_weighing(
                |number: u32| number,
                |_| false,
                |number| u64::from(*number),
            ));
            Gated {
                started,
                gate,
                heard,
            }
        })
        .expect("it starts");
        let weighed = sink.recv().expect("a sink");
        let past = u32::try_from(DATAGRAM_CEILING + 1).expect("the ceiling fits a u32");
        assert!(weighed.has_delivered(1));
        assert_eq!(starts.recv_timeout(PATIENCE), Ok(1));
        assert!(weighed.has_delivered(past));
        assert_eq!(handle.backlog(), 0);
        assert_eq!(handle.left_behind(), u64::from(past));
        assert!(weighed.has_delivered(3));
        assert_eq!(handle.backlog(), 3);
        assert_eq!(opener.send(()), Ok(()));
        assert_eq!(opener.send(()), Ok(()));
        assert_eq!(numbers.recv_timeout(PATIENCE), Ok(1));
        assert_eq!(numbers.recv_timeout(PATIENCE), Ok(3));
        assert!(until(&changes, || handle.backlog() == 0));
    }

    #[test]
    fn a_letter_that_weighs_the_whole_ceiling_is_delivered_to_an_empty_queue() {
        let changes = Changes::default();
        let (sinks, sink) = mpsc::channel();
        let handle = start(Vec::new(), &changes, move |log, mailbox: Mailbox<Plain>| {
            let _ = sinks.send(mailbox.sink_weighing(
                |word: String| word,
                |_| false,
                |_| DATAGRAM_CEILING,
            ));
            Plain { log, mailbox }
        })
        .expect("it starts");
        let weighed = sink.recv().expect("a sink");
        assert!(weighed.has_delivered("heavy".to_owned()));
        assert!(settle(&changes, &handle.view(), |log| log == &["heavy"]));
        assert_eq!(handle.left_behind(), 0);
    }

    #[test]
    fn finish_hears_a_letter_a_sink_was_still_delivering() {
        let changes = Changes::default();
        let (sinks, sink) = mpsc::channel();
        let (entered, inside) = mpsc::channel();
        let (opener, gate) = mpsc::channel::<()>();
        let gate = Mutex::new(gate);
        let handle = start(Vec::new(), &changes, move |log, mailbox: Mailbox<Plain>| {
            let _ = sinks.send(mailbox.sink_weighing(
                |word: String| word,
                move |_| {
                    let _ = entered.send(());
                    let _ = gate
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .recv_timeout(PATIENCE);
                    true
                },
                |_| 1,
            ));
            Plain { log, mailbox }
        })
        .expect("it starts");
        let sink = sink.recv().expect("a sink");
        let delivery = thread::spawn(move || sink.has_delivered("late".to_owned()));
        assert_eq!(inside.recv_timeout(PATIENCE), Ok(()));
        let view = handle.view();
        let drain_waits = handle.drain_waits();
        let finisher = thread::spawn(move || handle.finish());
        assert!(until(&changes, || drain_waits.load(Ordering::SeqCst) > 0));
        assert!(
            view.is_running(),
            "the service ended with a letter still on its way"
        );
        assert_eq!(opener.send(()), Ok(()));
        assert_eq!(finisher.join().ok(), Some(Ok(())));
        assert_eq!(delivery.join().ok(), Some(true));
        assert_eq!(view.read(Clone::clone), ["late"]);
    }

    #[test]
    fn a_full_queue_keeps_room_for_a_run_letter() {
        let changes = Changes::default();
        let (started, starts) = mpsc::channel();
        let (opener, gate) = mpsc::channel();
        let (heard, numbers) = mpsc::channel();
        let (sinks, sink) = mpsc::channel();
        let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
            let _ = sinks.send((
                mailbox.sink_reserving_room(|number: u32| number, |_| false),
                mailbox.sink(|number: u32| number),
            ));
            Gated {
                started,
                gate,
                heard,
            }
        })
        .expect("it starts");
        let (datagram_sink, run_sink) = sink.recv().expect("two sinks");
        assert!(datagram_sink.has_delivered(0));
        assert_eq!(starts.recv_timeout(PATIENCE), Ok(0));
        let ceiling = u32::try_from(MAILBOX_CEILING).expect("the ceiling fits a u32");
        for number in 1..=ceiling.saturating_add(1) {
            assert!(datagram_sink.has_delivered(number));
        }
        assert!(handle.left_behind() > 0, "the datagrams fill the queue");
        let left_behind = handle.left_behind();
        assert!(run_sink.has_delivered(u32::MAX));
        for _ in 0..=ceiling.saturating_add(1) {
            assert_eq!(opener.send(()), Ok(()));
        }
        let mut heard = Vec::new();
        while let Ok(number) = numbers.recv_timeout(PATIENCE) {
            heard.push(number);
            if number == u32::MAX {
                break;
            }
        }
        assert_eq!(heard.last(), Some(&u32::MAX), "the run letter arrives");
        assert_eq!(handle.left_behind(), left_behind);
    }

    #[test]
    fn names_the_cause_of_a_panic_in_every_payload_shape() {
        assert_eq!(
            cause_of(&"the thread gave up"),
            Cause::Said(Message::new("the thread gave up"))
        );
        assert_eq!(
            cause_of(&"the thread gave up".to_owned()),
            Cause::Said(Message::new("the thread gave up"))
        );
        assert_eq!(cause_of(&7_u8), Cause::Unsaid);
        assert_eq!(cause_of(&""), Cause::Unsaid);
    }

    #[test]
    fn a_view_names_the_cause_of_a_panicked_service() {
        let changes = Changes::default();
        let handle = start(Tally::default(), &changes, counter).expect("it starts");
        let view = handle.view();
        assert!(handle.has_sent(Order::Fail));
        assert!(has_ended(&changes, &view));
        assert_eq!(
            view.died(),
            Some(Cause::Said(Message::new("the counter gives up")))
        );
    }

    #[test]
    fn the_service_that_dies_first_has_the_earliest_order() {
        let changes = Changes::default();
        let (first_heard, first_numbers) = mpsc::channel();
        let (second_heard, second_numbers) = mpsc::channel();
        let first =
            start((), &changes, move |_, _| Dying { heard: first_heard }).expect("it starts");
        let second = start((), &changes, move |_, _| Dying {
            heard: second_heard,
        })
        .expect("it starts");
        assert!(second.has_sent(()));
        assert!(has_ended(&changes, &second.view()));
        assert!(first.has_sent(()));
        assert!(has_ended(&changes, &first.view()));
        let (first_order, first_stopped) = first.death().expect("the first died");
        let (second_order, second_stopped) = second.death().expect("the second died");
        assert_eq!(
            first_stopped.cause,
            Cause::Said(Message::new("the service gives up"))
        );
        assert_eq!(
            second_stopped.cause,
            Cause::Said(Message::new("the service gives up"))
        );
        assert!(second_order < first_order);
        drop((first_numbers, second_numbers));
    }

    #[test]
    fn a_write_that_changes_nothing_does_not_ring() {
        let changes = Changes::default();
        let shared = Arc::new(RwLock::new(Arc::new(0u32)));
        let lifecycle = Arc::new(Lifecycle {
            phase: AtomicU8::new(ServicePhase::Running as u8),
            deaths: Arc::new(AtomicU64::new(0)),
            death: RwLock::new(None),
        });
        let mut publisher = Publisher::new(View { shared, lifecycle }, changes.doorbell());
        assert_eq!(
            publisher.update_if(|value| *value == 0, |value| *value = 1),
            Some(())
        );
        assert!(crate::test_support::has_rung_already(&changes));
        assert_eq!(
            publisher.update_if(|value| *value != 1, |value| *value = 1),
            None
        );
        assert!(!crate::test_support::has_rung_already(&changes));
        assert_eq!(publisher.read(|value| *value), 1);
    }

    #[test]
    fn the_doorbell_wakes_a_waiting_front_end_once_for_many_rings() {
        let changes = Changes::default();
        let doorbell = changes.doorbell();
        assert!(!crate::test_support::has_rung_already(&changes));
        doorbell.ring();
        doorbell.ring();
        assert!(crate::test_support::has_rung_already(&changes));
        assert!(!crate::test_support::has_rung_already(&changes));
    }

    struct Held {
        started: Sender<()>,
        gate: Receiver<()>,
    }

    impl Service for Held {
        type Command = ();
        type Event = ();
        type State = ();

        const THREAD: &str = "held";

        fn command(&mut self, (): (), _now: Moment) {
            let _ = self.started.send(());
            let _ = self.gate.recv();
        }

        fn event(&mut self, (): (), _now: Moment) {}
    }

    #[test]
    fn finish_names_a_thread_that_is_still_running_at_its_deadline() {
        let changes = Changes::default();
        let (started, is_started) = mpsc::channel();
        let (gate, is_open) = mpsc::channel();
        let handle = start((), &changes, move |_, _| Held {
            started,
            gate: is_open,
        })
        .expect("it starts");
        let view = handle.view();
        assert!(handle.has_sent(()));
        is_started
            .recv_timeout(PATIENCE)
            .expect("the command starts");
        let began = Instant::now();
        assert_eq!(
            handle.finish_within(Duration::from_millis(50)),
            Err(FinishError::StillRunning("held".to_owned()))
        );
        assert!(
            began.elapsed() < PATIENCE,
            "finish waited past its deadline"
        );
        drop(gate);
        assert!(has_ended(&changes, &view));
    }

    #[test]
    fn measurements_names_the_drain_poll() {
        assert_eq!(
            crate::test_support::measurement("How often a draining service checks its queue"),
            Some(u64::try_from(super::DRAIN_POLL.as_millis()).expect("the drain poll fits a u64"))
        );
    }
}
