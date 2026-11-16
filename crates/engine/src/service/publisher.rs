use std::sync::atomic::AtomicU64;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use super::clock::Clock;
use super::lifecycle::{Cause, Death, Lifecycle};
use crate::folders::{FolderError, Folders};
use crate::lock::Recovered as _;
use crate::log::Log;

#[derive(Debug)]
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
        self.clock.receive(&self.wakes, longest).unwrap_or_default();
    }

    pub(crate) fn has_woken_within(&self, longest: Duration) -> bool {
        self.wakes.recv_timeout(longest).is_ok()
    }
}

#[derive(Clone, Debug)]
pub struct Doorbell {
    rings: SyncSender<()>,
    deaths: Arc<AtomicU64>,
}

impl Doorbell {
    pub fn ring(&self) {
        self.rings.try_send(()).unwrap_or_default();
    }

    pub(super) fn deaths(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.deaths)
    }
}

#[derive(Debug)]
pub struct Publisher<T> {
    view: View<T>,
    doorbell: Doorbell,
}

#[cfg(test)]
pub(crate) fn publishing<T>(initial: T, changes: &Changes) -> Publisher<T> {
    let lifecycle = Arc::new(Lifecycle::new(Arc::new(AtomicU64::new(0))));
    Publisher::new(View::new(initial, lifecycle), changes.doorbell())
}

impl<T> Publisher<T> {
    pub(super) fn new(view: View<T>, doorbell: Doorbell) -> Self {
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

#[derive(Debug)]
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
    pub(super) fn new(initial: T, lifecycle: Arc<Lifecycle>) -> Self {
        Self {
            shared: Arc::new(RwLock::new(Arc::new(initial))),
            lifecycle,
        }
    }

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

    pub(super) fn lifecycle(&self) -> &Lifecycle {
        &self.lifecycle
    }

    pub(super) fn death(&self) -> Option<Death> {
        self.lifecycle.death()
    }
}

fn latest<T>(shared: &RwLock<Arc<T>>) -> Arc<T> {
    Arc::clone(&shared.read().recovered())
}
