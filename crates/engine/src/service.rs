use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
#[cfg(any(test, feature = "test-support"))]
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::capture::STATISTICS_INTERVAL;
use crate::log::{Log, LogEntry};
use crate::message::Message;

mod clock;
mod lifecycle;
mod mailbox;
mod publisher;
#[cfg(any(test, feature = "test-support"))]
mod stepping;
mod worker;

pub use clock::{Clock, Moment};
#[cfg(test)]
use lifecycle::ServicePhase;
pub use lifecycle::{Cause, FinishError, Handle, Stopped};
pub(crate) use lifecycle::{FINISH_PATIENCE, cause_of};
use lifecycle::{Lifecycle, Running};
#[cfg(test)]
use mailbox::DATAGRAM_CEILING;
pub use mailbox::{Cancel, Commands, Mailbox, Reply, Sink};
pub(crate) use mailbox::{Errand, MAILBOX_CEILING};
use mailbox::{Inbox, Letter};
#[cfg(test)]
pub(crate) use publisher::publishing;
pub use publisher::{Changes, Doorbell, Publisher, View};
pub use worker::{Stop, Worker};

#[cfg(any(test, feature = "test-support"))]
pub(crate) use stepping::Stepping;
#[cfg(any(test, feature = "test-support"))]
pub use stepping::waiting_outside;

#[cfg(any(test, feature = "test-support"))]
pub(crate) type OnThisThread = stepping::Entered;

#[cfg(not(any(test, feature = "test-support")))]
pub(crate) struct OnThisThread;

const DRAIN_POLL: Duration = Duration::from_millis(1);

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

#[derive(Debug, PartialEq, Eq)]
pub enum Waited<T> {
    Ready(T),
    Stopped(Option<Stopped>),
    Late,
    Interrupted,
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
    let lifecycle = Arc::new(Lifecycle::new(doorbell.deaths()));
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
    let publisher = Publisher::new(View::new(initial, Arc::clone(&lifecycle)), doorbell.clone());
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

#[cfg(test)]
pub(crate) mod tests;
