use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use sniffer_engine::service::Doorbell;

static IS_REQUESTED: AtomicBool = AtomicBool::new(false);
static DOORBELL: Mutex<Option<Doorbell>> = Mutex::new(None);

fn doorbell() -> std::sync::MutexGuard<'static, Option<Doorbell>> {
    DOORBELL.lock().unwrap_or_else(PoisonError::into_inner)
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

pub(crate) fn listen(doorbell: &Doorbell) {
    *self::doorbell() = Some(doorbell.clone());
}

pub(crate) fn stop_listening() {
    *doorbell() = None;
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sniffer_engine::service::{Changes, Wake};

    use super::{is_requested, listen, request, reset, stop_listening};

    #[test]
    fn keeps_an_interrupt_that_arrived_before_a_command_listens() {
        reset();
        assert!(!is_requested());
        request();
        let changes = Changes::default();
        listen(&changes.doorbell());
        assert!(is_requested());
        request();
        assert_eq!(changes.wait(Duration::ZERO), Wake::Changed);
        reset();
        assert!(!is_requested());
        stop_listening();
        request();
        assert_eq!(changes.wait(Duration::ZERO), Wake::Quiet);
        reset();
    }
}
