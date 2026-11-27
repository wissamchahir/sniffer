use std::fmt::{Debug, Formatter};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::time::Duration;
use std::{fmt, io};

use super::Service;
use super::lifecycle::Lifecycle;
use super::probe::{Errand, Probe};
use super::worker::{Stop, Worker};

pub(crate) const MAILBOX_CEILING: usize = 0x8000;
pub(crate) const RUN_LETTER_RESERVE: usize = 3;
#[expect(
    clippy::as_conversions,
    reason = "a const cannot call From, and this widening never truncates"
)]
pub const DATAGRAM_CEILING: u64 = (MAILBOX_CEILING - RUN_LETTER_RESERVE) as u64;

pub(super) enum Letter<S: Service> {
    Event(S::Event, u64),
    Ring,
    #[cfg(test)]
    Barrier(Sender<()>),
    #[cfg(any(test, feature = "testing"))]
    Idle(Sender<()>),
}

#[derive(Debug)]
pub(super) enum Letters<S: Service> {
    Flooded(SyncSender<Letter<S>>),
    Growing(Sender<Letter<S>>),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Posted {
    Sent,
    Full,
    Closed,
}

impl<S: Service> Letters<S> {
    pub(super) fn open() -> (Self, Receiver<Letter<S>>) {
        if S::IS_FLOODED {
            let (sender, receiver) = mpsc::sync_channel(MAILBOX_CEILING);
            (Self::Flooded(sender), receiver)
        } else {
            let (sender, receiver) = mpsc::channel();
            (Self::Growing(sender), receiver)
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub(super) fn has_waited_to_post(&self, letter: Letter<S>) -> bool {
        match self {
            Self::Flooded(sender) => sender.send(letter).is_ok(),
            Self::Growing(sender) => sender.send(letter).is_ok(),
        }
    }

    pub(super) fn ring(&self) {
        self.post(Letter::Ring);
    }

    pub(super) fn post(&self, letter: Letter<S>) -> Posted {
        match self {
            Self::Flooded(sender) => match sender.try_send(letter) {
                Ok(()) => Posted::Sent,
                Err(TrySendError::Full(_)) => Posted::Full,
                Err(TrySendError::Disconnected(_)) => Posted::Closed,
            },
            Self::Growing(sender) => {
                if sender.send(letter).is_ok() {
                    Posted::Sent
                } else {
                    Posted::Closed
                }
            }
        }
    }
}

impl<S: Service> Clone for Letters<S> {
    fn clone(&self) -> Self {
        match self {
            Self::Flooded(sender) => Self::Flooded(sender.clone()),
            Self::Growing(sender) => Self::Growing(sender.clone()),
        }
    }
}

pub(super) struct Inbox<S: Service> {
    pub(super) letters: Receiver<Letter<S>>,
    pub(super) commands: Receiver<S::Command>,
    pub(super) sender: Letters<S>,
    pub(super) backlog: Arc<AtomicU64>,
    pub(super) pending: Arc<AtomicU64>,
    pub(super) probe: Probe,
}

impl<S: Service> Inbox<S> {
    fn take(&self, letter: Option<Letter<S>>) -> Option<Letter<S>> {
        if let Some(Letter::Event(_, weight)) = letter.as_ref() {
            self.backlog.fetch_sub(*weight, Ordering::Relaxed);
        }
        letter
    }

    pub(super) fn receive(&self, wait: Duration) -> Option<Letter<S>> {
        self.take(self.letters.recv_timeout(wait).ok())
    }

    pub(super) fn try_receive(&self) -> Option<Letter<S>> {
        self.take(self.letters.try_recv().ok())
    }

    pub(super) fn is_quiet(&self) -> bool {
        self.pending.load(Ordering::SeqCst) == 0 && self.backlog.load(Ordering::SeqCst) == 0
    }
}

#[derive(Debug)]
pub struct Commands<S: Service> {
    pub(super) letters: Letters<S>,
    pub(super) outbox: Sender<S::Command>,
    pub(super) lifecycle: Arc<Lifecycle>,
    pub(super) pending: Arc<AtomicU64>,
}

impl<S: Service> Commands<S> {
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn is_accepting(&self) -> bool {
        self.lifecycle.is_accepting_letters()
    }

    pub fn has_sent(&self, command: S::Command) -> bool {
        self.pending.fetch_add(1, Ordering::SeqCst);
        let is_sent = self.lifecycle.is_accepting_letters()
            && self.outbox.send(command).is_ok()
            && self.letters.post(Letter::Ring) != Posted::Closed;
        self.pending.fetch_sub(1, Ordering::Relaxed);
        is_sent
    }

    #[cfg(test)]
    pub(super) fn has_posted(&self, letter: Letter<S>) -> bool {
        self.letters.post(letter) == Posted::Sent
    }

    pub(super) fn stop(&self) {
        self.lifecycle.ask_to_stop();
        self.letters.ring();
    }

    pub(super) fn finish(&self) {
        self.lifecycle.ask_to_finish();
        self.letters.ring();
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

#[derive(Debug)]
pub struct Mailbox<S: Service> {
    pub(super) letters: Letters<S>,
    pub(super) lifecycle: Arc<Lifecycle>,
    pub(super) backlog: Arc<AtomicU64>,
    pub(super) left_behind: Arc<AtomicU64>,
    pub(super) probe: Probe,
}

impl<S: Service> Mailbox<S> {
    #[must_use]
    pub(crate) fn errand(&self) -> Errand {
        self.probe.errand(&self.letters)
    }

    #[must_use]
    pub fn sink<T>(&self, wrap: impl Fn(T) -> S::Event + Send + Sync + 'static) -> Sink<T>
    where
        T: 'static,
    {
        self.sink_reserving_room(wrap, |_| true)
    }

    #[must_use]
    pub fn sink_reserving_room<T>(
        &self,
        wrap: impl Fn(T) -> S::Event + Send + Sync + 'static,
        is_run_letter: impl Fn(&T) -> bool + Send + Sync + 'static,
    ) -> Sink<T>
    where
        T: 'static,
    {
        self.sink_weighing(wrap, is_run_letter, |_| 1)
    }

    #[must_use]
    pub fn sink_weighing<T>(
        &self,
        wrap: impl Fn(T) -> S::Event + Send + Sync + 'static,
        is_run_letter: impl Fn(&T) -> bool + Send + Sync + 'static,
        weight: impl Fn(&T) -> u64 + Send + Sync + 'static,
    ) -> Sink<T>
    where
        T: 'static,
    {
        let letters = self.letters.clone();
        let lifecycle = Arc::clone(&self.lifecycle);
        let backlog = Arc::clone(&self.backlog);
        let left_behind = Arc::clone(&self.left_behind);
        let leave_behind = {
            let shared_backlog = Arc::clone(&backlog);
            move |count: u64| {
                left_behind.fetch_add(count, Ordering::Relaxed);
                shared_backlog.fetch_sub(count, Ordering::SeqCst);
                true
            }
        };
        Sink::new(move |submission| {
            let count = weight(&submission);
            backlog.fetch_add(count, Ordering::SeqCst);
            if !lifecycle.is_accepting_letters() {
                backlog.fetch_sub(count, Ordering::SeqCst);
                return false;
            }
            if !is_run_letter(&submission) && backlog.load(Ordering::SeqCst) > DATAGRAM_CEILING {
                return leave_behind(count);
            }
            match letters.post(Letter::Event(wrap(submission), count)) {
                Posted::Sent => true,
                Posted::Full => leave_behind(count),
                Posted::Closed => {
                    backlog.fetch_sub(count, Ordering::SeqCst);
                    false
                }
            }
        })
    }

    pub fn spawn<T>(
        &self,
        name: &str,
        stack: Option<usize>,
        wrap: impl Fn(T) -> S::Event + Send + Sync + 'static,
        lost: T,
        work: impl FnOnce(&Stop) -> T + Send + 'static,
    ) -> io::Result<Worker>
    where
        T: Send + 'static,
    {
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

pub struct Sink<T>(Arc<dyn Fn(T) -> bool + Send + Sync>);

impl<T> Debug for Sink<T> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Sink").finish_non_exhaustive()
    }
}

impl<T> Clone for Sink<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T: 'static> Sink<T> {
    pub fn new(deliver: impl Fn(T) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(deliver))
    }

    pub fn has_delivered(&self, submission: T) -> bool {
        (self.0)(submission)
    }

    #[must_use]
    pub fn cancellable(self) -> (Self, Cancel) {
        let is_cancelled = Arc::new(AtomicBool::new(false));
        let cancel = Cancel(Arc::clone(&is_cancelled));
        let sink = Self::new(move |submission| {
            !is_cancelled.load(Ordering::Acquire) && self.has_delivered(submission)
        });
        (sink, cancel)
    }
}

impl<T: 'static> Sink<Vec<T>> {
    #[must_use]
    pub fn one_at_a_time(self) -> Sink<T> {
        Sink::new(move |submission| self.has_delivered(vec![submission]))
    }
}

#[derive(Debug)]
pub struct Cancel(Arc<AtomicBool>);

impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[derive(Debug)]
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
