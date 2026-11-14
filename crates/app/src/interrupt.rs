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
pub(crate) fn serialize_interrupt_tests() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sniffer_engine::service::Changes;
    use sniffer_engine::test_support::has_woken_within;

    use super::{is_requested, listen, request, reset, serialize_interrupt_tests, stop_listening};

    #[test]
    fn keeps_an_interrupt_that_arrived_before_a_command_listens() {
        let _keep_apart = serialize_interrupt_tests();
        reset();
        assert!(!is_requested());
        request();
        let changes = Changes::default();
        listen(&changes.doorbell());
        assert!(is_requested());
        request();
        assert!(has_woken_within(&changes, Duration::ZERO));
        reset();
        assert!(!is_requested());
        stop_listening();
        request();
        assert!(!has_woken_within(&changes, Duration::ZERO));
        assert!(is_requested());
        reset();
    }
}
