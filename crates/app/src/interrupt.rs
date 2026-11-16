#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

use sniffer_engine::lock::Recovered as _;
use sniffer_engine::service::Doorbell;

use crate::command::Listener;

static IS_REQUESTED: AtomicBool = AtomicBool::new(false);
static DOORBELL: Mutex<Option<Doorbell>> = Mutex::new(None);

pub(crate) struct ConsoleListener;

impl Listener for ConsoleListener {
    fn listen(&self, doorbell: &Doorbell) {
        *self::doorbell() = Some(doorbell.clone());
    }

    fn stop_listening(&self) {
        *doorbell() = None;
    }
}

fn doorbell() -> MutexGuard<'static, Option<Doorbell>> {
    DOORBELL.lock().recovered()
}

#[cfg(any(windows, test))]
pub(crate) fn is_requested() -> bool {
    IS_REQUESTED.load(Ordering::Acquire)
}

#[cfg(any(windows, test))]
pub(crate) fn request() {
    IS_REQUESTED.store(true, Ordering::Release);
    if let Some(doorbell) = doorbell().as_ref() {
        doorbell.ring();
    }
}

pub(crate) fn reset() {
    IS_REQUESTED.store(false, Ordering::Release);
}

#[cfg(test)]
pub(crate) fn serialize_interrupt_tests() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().recovered()
}
