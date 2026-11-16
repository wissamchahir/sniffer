use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

use sniffer_engine::lock::Recovered as _;
use sniffer_engine::service::Doorbell;

use crate::command::Listener;

static IS_REQUESTED: AtomicBool = AtomicBool::new(false);
static DOORBELL: Mutex<Option<Doorbell>> = Mutex::new(None);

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

pub(crate) struct ConsoleListener;

impl Listener for ConsoleListener {
    fn listen(&self, doorbell: &Doorbell) {
        *self::doorbell() = Some(doorbell.clone());
    }

    fn stop_listening(&self) {
        *doorbell() = None;
    }
}

#[cfg(test)]
pub(crate) fn serialize_interrupt_tests() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().recovered()
}

#[cfg(test)]
mod tests {
    use sniffer_engine::service::Changes;
    use sniffer_engine::test_support::has_rung_already;

    use super::{ConsoleListener, is_requested, request, reset, serialize_interrupt_tests};
    use crate::command::Listener as _;

    #[test]
    fn keeps_an_interrupt_that_arrived_before_a_command_listens() {
        let _keep_apart = serialize_interrupt_tests();
        reset();
        assert!(!is_requested());
        request();
        let changes = Changes::default();
        ConsoleListener.listen(&changes.doorbell());
        assert!(is_requested());
        request();
        assert!(has_rung_already(&changes));
        reset();
        assert!(!is_requested());
        ConsoleListener.stop_listening();
        request();
        assert!(!has_rung_already(&changes));
        assert!(is_requested());
        reset();
    }
}
