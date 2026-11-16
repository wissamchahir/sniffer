use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Sender, SyncSender};

use super::Service;
use super::clock::Clock;
use super::mailbox::Letter;
use super::publisher::Doorbell;
use super::stepping::{self, Entered, Presence};

pub(crate) type OnThisThread = Entered;

#[derive(Clone, Debug)]
pub(super) struct Probe {
    errands: Arc<AtomicU64>,
    drain_waits: Arc<AtomicU64>,
    doorbell: Doorbell,
    presence: Arc<Presence>,
}

impl Probe {
    pub(super) fn new(doorbell: &Doorbell) -> Self {
        Self {
            errands: Arc::default(),
            drain_waits: Arc::default(),
            doorbell: doorbell.clone(),
            presence: Arc::default(),
        }
    }

    pub(super) fn follow<S>(&self, clock: &Clock, letters: &SyncSender<Letter<S>>)
    where
        S: Service,
    {
        clock.follow(letters.clone(), Arc::clone(&self.presence));
    }

    pub(super) fn enter(&self) -> Visit {
        Visit {
            presence: Arc::clone(&self.presence),
            here: stepping::enter_service(&self.presence),
        }
    }

    pub(super) fn has_no_errands(&self) -> bool {
        self.errands.load(Ordering::SeqCst) == 0
    }

    pub(super) fn waited_to_drain(&self) {
        self.drain_waits.fetch_add(1, Ordering::SeqCst);
        self.doorbell.ring();
    }

    pub(super) fn errand<S>(&self, letters: &SyncSender<Letter<S>>) -> Errand
    where
        S: Service,
    {
        self.errands.fetch_add(1, Ordering::SeqCst);
        let cloned_letters = letters.clone();
        Errand {
            errands: Arc::clone(&self.errands),
            ring: Arc::new(move || {
                drop(cloned_letters.try_send(Letter::Ring));
            }),
        }
    }

    #[cfg(test)]
    pub(super) fn drain_waits(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.drain_waits)
    }
}

pub(super) struct Visit {
    presence: Arc<Presence>,
    here: Entered,
}

impl Visit {
    pub(super) fn leave(self) {
        self.presence.leave();
        drop(self.here);
    }
}

pub(super) struct Askers(Vec<Sender<()>>);

impl Askers {
    pub(super) fn new() -> Self {
        Self(Vec::new())
    }

    pub(super) fn answer_idle(&mut self) {
        for asker in self.0.drain(..) {
            asker.send(()).unwrap_or_default();
        }
    }

    pub(super) fn has_answered_flush<S>(&mut self, letter: Letter<S>) -> bool
    where
        S: Service,
    {
        match letter {
            #[cfg(test)]
            Letter::Barrier(answered) => {
                answered.send(()).unwrap_or_default();
                true
            }
            Letter::Idle(asker) => {
                self.0.push(asker);
                false
            }
            Letter::Event(..) | Letter::Ring => false,
        }
    }
}

pub(crate) struct Errand {
    errands: Arc<AtomicU64>,
    ring: Arc<dyn Fn() + Send + Sync>,
}

impl Errand {
    #[must_use]
    pub(crate) fn on_this_thread(&self) -> OnThisThread {
        stepping::enter_errand(&self.errands, &self.ring)
    }
}

impl Drop for Errand {
    fn drop(&mut self) {
        self.errands.fetch_sub(1, Ordering::SeqCst);
        (self.ring)();
    }
}
