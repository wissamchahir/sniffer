use std::any::Any;
use std::fmt::{self, Debug, Formatter};
use std::ops::Deref;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
#[cfg(test)]
use std::sync::mpsc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use super::Service;
use super::mailbox::Commands;
#[cfg(test)]
use super::mailbox::Letter;
use super::publisher::{Doorbell, View};
use crate::lock::Recovered as _;
use crate::message::Message;
#[cfg(test)]
use crate::test_support::PATIENCE;

pub(crate) const FINISH_PATIENCE: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cause {
    Said(Message),
    Unsaid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stopped {
    pub thread: String,
    pub cause: Cause,
    pub order: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FinishError {
    Stopped(Stopped),
    StillRunning(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ServicePhase {
    Running,
    Stopping,
    Draining,
    Ended,
}

impl From<ServicePhase> for u8 {
    #[expect(
        clippy::as_conversions,
        reason = "a fieldless repr(u8) enum casts to its number only with as"
    )]
    fn from(value: ServicePhase) -> Self {
        value as Self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Death {
    pub(super) order: u64,
    pub(super) cause: Cause,
}

#[derive(Debug)]
pub(super) struct Lifecycle {
    pub(super) phase: AtomicU8,
    deaths: Arc<AtomicU64>,
    death: RwLock<Option<Death>>,
}

impl Lifecycle {
    pub(super) fn new(deaths: Arc<AtomicU64>) -> Self {
        Self {
            phase: AtomicU8::new(u8::from(ServicePhase::Running)),
            deaths,
            death: RwLock::new(None),
        }
    }

    pub(super) fn die(&self, cause: Cause) {
        let mut death = self.death.write().recovered();
        if death.is_none() {
            let order = self.deaths.fetch_add(1, Ordering::Relaxed);
            *death = Some(Death { order, cause });
        }
    }

    pub(super) fn death(&self) -> Option<Death> {
        self.death.read().recovered().clone()
    }

    fn phase(&self) -> ServicePhase {
        match self.phase.load(Ordering::Acquire) {
            current if current == u8::from(ServicePhase::Running) => ServicePhase::Running,
            current if current == u8::from(ServicePhase::Stopping) => ServicePhase::Stopping,
            current if current == u8::from(ServicePhase::Draining) => ServicePhase::Draining,
            _ => ServicePhase::Ended,
        }
    }

    fn moves(&self, from: ServicePhase, to: ServicePhase) {
        let _ignored = self.phase.compare_exchange(
            u8::from(from),
            u8::from(to),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    pub(super) fn ask_to_stop(&self) {
        self.moves(ServicePhase::Running, ServicePhase::Stopping);
    }

    pub(super) fn ask_to_finish(&self) {
        self.moves(ServicePhase::Running, ServicePhase::Draining);
        self.moves(ServicePhase::Stopping, ServicePhase::Draining);
    }

    fn end(&self) {
        self.phase
            .store(u8::from(ServicePhase::Ended), Ordering::Release);
    }

    pub(super) fn is_accepting_letters(&self) -> bool {
        self.phase() == ServicePhase::Running
    }

    pub(super) fn is_ended(&self) -> bool {
        self.phase() == ServicePhase::Ended
    }

    pub(super) fn is_stopping(&self) -> bool {
        matches!(
            self.phase(),
            ServicePhase::Stopping | ServicePhase::Draining
        )
    }

    pub(super) fn is_draining(&self) -> bool {
        self.phase() == ServicePhase::Draining
    }
}

pub(super) struct Running {
    pub(super) lifecycle: Arc<Lifecycle>,
    pub(super) doorbell: Doorbell,
    pub(super) ended: SyncSender<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.lifecycle.end();
        self.doorbell.ring();
        self.ended.try_send(()).unwrap_or_default();
    }
}

pub struct Handle<S: Service> {
    pub(super) commands: Commands<S>,
    pub(super) view: View<S::State>,
    pub(super) thread: Option<JoinHandle<()>>,
    pub(super) ending: Mutex<Receiver<()>>,
    pub(super) backlog: Arc<AtomicU64>,
    pub(super) left_behind: Arc<AtomicU64>,
    #[cfg(test)]
    pub(super) drain_waits: Arc<AtomicU64>,
}

impl<S: Service> Debug for Handle<S> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Handle").finish_non_exhaustive()
    }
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
        self.has_answered(Letter::Barrier)
    }

    #[cfg(test)]
    pub(crate) fn drain_waits(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.drain_waits)
    }

    #[cfg(test)]
    #[must_use]
    pub fn has_gone_idle(&self) -> bool {
        self.has_answered(Letter::Idle)
    }

    #[cfg(test)]
    fn has_answered(&self, letter: impl FnOnce(mpsc::Sender<()>) -> Letter<S>) -> bool {
        let (answered, reply) = mpsc::channel();
        self.commands.has_posted(letter(answered)) && reply.recv_timeout(PATIENCE).is_ok()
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
        self.view.lifecycle().death().map(|death| {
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
            self.view.lifecycle().die(cause_of(payload.as_ref()));
        }
        self.died().map_or(Ok(()), Err)
    }
}

impl<S: Service> Drop for Handle<S> {
    fn drop(&mut self) {
        self.commands.stop();
    }
}

pub(crate) fn cause_of(payload: &(dyn Any + Send)) -> Cause {
    payload
        .downcast_ref::<&str>()
        .map(|cause| (*cause).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .filter(|cause| !cause.is_empty())
        .map_or(Cause::Unsaid, |text| Cause::Said(Message::new(text)))
}
