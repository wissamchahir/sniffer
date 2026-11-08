use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use sniffer_engine::service::Doorbell;

static IS_REQUESTED: AtomicBool = AtomicBool::new(false);
static DOORBELL: Mutex<Option<Doorbell>> = Mutex::new(None);

fn doorbell() -> std::sync::MutexGuard<'static, Option<Doorbell>> {
    DOORBELL.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(windows)]
pub(crate) fn is_requested() -> bool {
    IS_REQUESTED.load(Ordering::Acquire)
}

#[cfg(windows)]
pub(crate) fn request() {
    IS_REQUESTED.store(true, Ordering::Release);
    if let Some(doorbell) = doorbell().as_ref() {
        doorbell.ring();
    }
}

pub(crate) fn listen(doorbell: &Doorbell) {
    IS_REQUESTED.store(false, Ordering::Release);
    *self::doorbell() = Some(doorbell.clone());
}

pub(crate) fn stop_listening() {
    *doorbell() = None;
}
