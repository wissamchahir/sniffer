use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(any(test, feature = "test-support"))]
use std::sync::mpsc::Sender;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::Duration;

use super::OnThisThread;
use super::Service;
use super::lifecycle::Lifecycle;
#[cfg(test)]
use super::publisher::Doorbell;
#[cfg(any(test, feature = "test-support"))]
use super::stepping;
use super::worker::{Stop, Worker};

pub(crate) const MAILBOX_CEILING: usize = 32_768;
const RUN_LETTER_RESERVE: usize = 8;
pub(super) const DATAGRAM_CEILING: u64 = (MAILBOX_CEILING - RUN_LETTER_RESERVE) as u64;

pub(super) enum Letter<S: Service> {
    Event(S::Event, u64),
    Ring,
    #[cfg(test)]
    Barrier(Sender<()>),
    #[cfg(any(test, feature = "test-support"))]
    Idle(Sender<()>),
}

pub(super) struct Inbox<S: Service> {
    pub(super) letters: Receiver<Letter<S>>,
    pub(super) commands: Receiver<S::Command>,
    pub(super) sender: SyncSender<Letter<S>>,
    pub(super) backlog: Arc<AtomicU64>,
    pub(super) pending: Arc<AtomicU64>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) errands: Arc<AtomicU64>,
    #[cfg(test)]
    pub(super) drain_waits: Arc<AtomicU64>,
    #[cfg(test)]
    pub(super) doorbell: Doorbell,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) presence: Arc<stepping::Presence>,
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
}

pub struct Commands<S: Service> {
    pub(super) letters: SyncSender<Letter<S>>,
    pub(super) outbox: mpsc::Sender<S::Command>,
    pub(super) lifecycle: Arc<Lifecycle>,
    pub(super) pending: Arc<AtomicU64>,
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

    #[cfg(test)]
    pub(super) fn has_posted(&self, letter: Letter<S>) -> bool {
        self.letters.try_send(letter).is_ok()
    }

    pub(super) fn stop(&self) {
        self.lifecycle.ask_to_stop();
        let _ = self.letters.try_send(Letter::Ring);
    }

    pub(super) fn finish(&self) {
        self.lifecycle.ask_to_finish();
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

pub struct Mailbox<S: Service> {
    pub(super) letters: SyncSender<Letter<S>>,
    pub(super) lifecycle: Arc<Lifecycle>,
    pub(super) backlog: Arc<AtomicU64>,
    pub(super) left_behind: Arc<AtomicU64>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) errands: Arc<AtomicU64>,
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
