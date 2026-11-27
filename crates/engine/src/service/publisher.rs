use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use super::clock::{Clock, Moment};
use super::lifecycle::{Cause, Lifecycle};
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

    #[must_use = "logging returns the changes with the log attached"]
    pub(crate) fn logging(mut self, folders: &Result<Folders, FolderError>) -> Self {
        self.log = Log::beside(folders, self.clock());
        self
    }

    pub(crate) fn clock(&self) -> Clock {
        self.clock.clone()
    }

    pub(crate) fn now(&self) -> Moment {
        self.clock.now()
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

    #[must_use]
    pub fn has_changed_within(&self, longest: Duration) -> bool {
        self.clock.receive(&self.wakes, longest).is_ok()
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

#[derive(Clone, Debug)]
pub(super) struct Unannounced {
    has_changes: Arc<AtomicBool>,
    doorbell: Doorbell,
}

impl Unannounced {
    pub(super) fn new(doorbell: Doorbell) -> Self {
        Self {
            has_changes: Arc::default(),
            doorbell,
        }
    }

    fn mark(&self) {
        self.has_changes.store(true, Ordering::Release);
    }

    pub(super) fn announce(&self) {
        if self.has_changes.swap(false, Ordering::AcqRel) {
            self.doorbell.ring();
        }
    }
}

#[derive(Debug)]
pub struct Publisher<T> {
    view: View<T>,
    unannounced: Unannounced,
}

#[cfg(test)]
pub(crate) fn publishing<T>(initial: T, changes: &Changes) -> Publisher<T> {
    let lifecycle = Arc::new(Lifecycle::new(Arc::new(AtomicU64::new(0))));
    Publisher::new(
        View::new(initial, lifecycle),
        Unannounced::new(changes.doorbell()),
    )
}

impl<T> Publisher<T> {
    pub(super) fn new(view: View<T>, unannounced: Unannounced) -> Self {
        Self { view, unannounced }
    }

    #[must_use]
    pub fn view(&self) -> View<T> {
        self.view.clone()
    }
}

impl<T: Clone> Publisher<T> {
    pub fn update<R>(&mut self, change: impl FnOnce(&mut T) -> R) -> R {
        let mut published = self.view.shared.write().recovered();
        published.revision = published.revision.wrapping_add(1);
        let result = change(Arc::make_mut(&mut published.value));
        drop(published);
        self.unannounced.mark();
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
    shared: Arc<RwLock<Published<T>>>,
    lifecycle: Arc<Lifecycle>,
}

#[derive(Debug)]
struct Published<T> {
    value: Arc<T>,
    revision: u64,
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
            shared: Arc::new(RwLock::new(Published {
                value: Arc::new(initial),
                revision: 0,
            })),
            lifecycle,
        }
    }

    pub fn read<R>(&self, reader: impl FnOnce(&T) -> R) -> R {
        reader(&latest(&self.shared).0)
    }

    pub fn read_revised<R>(&self, reader: impl FnOnce(&T, u64) -> R) -> R {
        let (value, revision) = latest(&self.shared);
        reader(&value, revision)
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
}

fn latest<T>(shared: &RwLock<Published<T>>) -> (Arc<T>, u64) {
    let published = shared.read().recovered();
    (Arc::clone(&published.value), published.revision)
}
