use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::capture::STATISTICS_INTERVAL;
use crate::log::{Log, LogEntry};
use crate::message::Message;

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

pub use clock::{Clock, Moment};
#[cfg(test)]
use lifecycle::ServicePhase;
pub use lifecycle::{Cause, FinishError, Handle, Stopped};
pub(crate) use lifecycle::{FINISH_PATIENCE, cause_of};
use lifecycle::{Lifecycle, Running};
#[cfg(test)]
use mailbox::DATAGRAM_CEILING;
pub(crate) use mailbox::MAILBOX_CEILING;
pub use mailbox::{Cancel, Commands, Mailbox};
use mailbox::{Inbox, Letter};
pub use mailbox::{Reply, Sink};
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
    let (letters, letters_inbox) = mpsc::sync_channel(MAILBOX_CEILING);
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
        probe: Probe::new(&doorbell),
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
    thread
        .spawn(move || {
            log.write(LogEntry::Started(S::THREAD));
            drive(service, &inbox, &running.lifecycle, &clock, &log);
        })
        .map(|spawned_thread| Handle {
            commands: command_handle,
            view,
            thread: Some(spawned_thread),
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

fn drive<S>(mut service: S, inbox: &Inbox<S>, lifecycle: &Lifecycle, clock: &Clock, log: &Log)
where
    S: Service,
{
    let visit = inbox.probe.enter();
    let ran = panic::catch_unwind(AssertUnwindSafe(|| {
        service.begin(clock.now());
        let mut askers = Askers::new();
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
            let wait = due.map_or(Some(Duration::MAX), |present_due| {
                present_due
                    .checked_duration_since(now.instant)
                    .filter(|wait| !wait.is_zero())
            });
            let letter = wait.and_then(|present_wait| {
                let is_quiet = inbox.probe.has_no_errands();
                inbox.try_receive().or_else(|| {
                    if is_quiet {
                        askers.answer_idle();
                    }
                    inbox.receive(present_wait)
                })
            });
            if letter.is_none() {
                let woken_at = clock.now();
                if due.is_some_and(|present_due| woken_at.instant >= present_due) {
                    service.wake(woken_at);
                }
            }
            let mut awaited_letter = letter.or_else(|| inbox.try_receive());
            let batch_started = Instant::now();
            while let Some(next) = awaited_letter {
                if let Letter::Event(event, _) = next {
                    service.event(event, clock.now());
                } else if askers.has_answered_flush(next) {
                    break;
                }
                while let Some(command) = next_command(inbox, lifecycle) {
                    service.command(command, clock.now());
                }
                let at = Instant::now();
                let has_due_passed =
                    due.is_some_and(|present_due| present_due > now.instant && at >= present_due);
                let has_batch_ticked = due.is_none_or(|present_due| present_due <= now.instant)
                    && at.saturating_duration_since(batch_started) >= STATISTICS_INTERVAL;
                if lifecycle.is_stopping()
                    || lifecycle.is_ended()
                    || has_due_passed
                    || has_batch_ticked
                {
                    break;
                }
                awaited_letter = inbox.try_receive();
            }
        }
    }));
    let ended = panic::catch_unwind(AssertUnwindSafe(|| service.end(clock.now())));
    visit.leave();
    let cause = ran
        .err()
        .map(|payload| cause_of(payload.as_ref()))
        .or_else(|| ended.err().map(|payload| cause_of(payload.as_ref())));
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
        let is_quiet =
            inbox.pending.load(Ordering::SeqCst) == 0 && inbox.backlog.load(Ordering::SeqCst) == 0;
        if is_quiet {
            return;
        }
        inbox.probe.waited_to_drain();
        thread::sleep(DRAIN_POLL);
    }
}

#[cfg(test)]
pub(crate) mod tests;
