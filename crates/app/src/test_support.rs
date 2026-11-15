pub(crate) use sniffer_engine::test_support::{SteadyPinger, UnpluggedLookups, UnpluggedPinger};

#[cfg(test)]
pub(crate) struct TestPacer {
    now: std::sync::Mutex<std::time::Instant>,
}

#[cfg(test)]
impl Default for TestPacer {
    fn default() -> Self {
        Self {
            now: std::sync::Mutex::new(std::time::Instant::now()),
        }
    }
}

#[cfg(test)]
impl crate::command::Pacer for TestPacer {
    fn now(&self) -> std::time::Instant {
        *self
            .now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn wait(&self, _sniffer: &sniffer_engine::sniffer::Sniffer, duration: std::time::Duration) {
        *self
            .now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) += duration;
    }
}

#[cfg(test)]
pub(crate) fn until(
    sniffer: &sniffer_engine::sniffer::Sniffer,
    is_done: impl Fn(&sniffer_engine::capturing::Capturing) -> bool,
) -> bool {
    until_true(sniffer, || sniffer.capture(&is_done))
}

#[cfg(test)]
pub(crate) fn until_true(
    sniffer: &sniffer_engine::sniffer::Sniffer,
    is_done: impl Fn() -> bool,
) -> bool {
    sniffer_engine::test_support::until(sniffer.changes(), is_done)
}
