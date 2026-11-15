pub(crate) use sniffer_engine::test_support::{UnpluggedLookups, UnpluggedPinger};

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

#[cfg(test)]
pub(crate) fn engine(
    capture: sniffer_engine::test_support::TestCapture,
) -> sniffer_engine::test_support::TestEngine {
    sniffer_engine::test_support::TestEngine::default()
        .capturing(capture)
        .with_folders(Ok(sniffer_engine::test_support::Scratch::new().folders()))
        .watching(sniffer_engine::network::UnpluggedNetwork)
}

#[cfg(test)]
type Typed = std::sync::Mutex<Option<Box<dyn std::io::BufRead + Send>>>;

#[cfg(test)]
static NOTHING_TYPED: Typed = std::sync::Mutex::new(None);

#[cfg(test)]
fn no_engine() -> sniffer_engine::sniffer::Parts {
    unreachable!("this test assembles no engine")
}

#[cfg(test)]
pub(crate) fn is_never_interrupted() -> bool {
    false
}

#[cfg(test)]
pub(crate) fn host() -> crate::command::Host<'static> {
    crate::command::Host {
        parts: &no_engine,
        clock: &sniffer_engine::test_support::clock,
        pacer: &crate::command::REAL_PACER,
        typed: &NOTHING_TYPED,
        create: &crate::recording::create,
        link: &crate::recording::link,
        is_interrupted: &is_never_interrupted,
        pending_stop: std::sync::Mutex::new(None),
    }
}

#[cfg(test)]
impl<'host> crate::command::Host<'host> {
    pub(crate) fn assembling(
        mut self,
        parts: &'host dyn Fn() -> sniffer_engine::sniffer::Parts,
    ) -> Self {
        self.parts = parts;
        self
    }

    pub(crate) fn on_clock(mut self, clock: &'host dyn Fn() -> std::time::SystemTime) -> Self {
        self.clock = clock;
        self
    }

    pub(crate) fn pacing(mut self, pacer: &'host dyn crate::command::Pacer) -> Self {
        self.pacer = pacer;
        self
    }

    pub(crate) fn typing(mut self, typed: &'host Typed) -> Self {
        self.typed = typed;
        self
    }

    pub(crate) fn creating(
        mut self,
        create: &'host dyn Fn(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
    ) -> Self {
        self.create = create;
        self
    }

    pub(crate) fn linking(
        mut self,
        link: &'host dyn Fn(&str, &str) -> std::io::Result<()>,
    ) -> Self {
        self.link = link;
        self
    }

    pub(crate) fn interrupted_by(
        mut self,
        is_interrupted: &'host (dyn Fn() -> bool + Sync),
    ) -> Self {
        self.is_interrupted = is_interrupted;
        self
    }
}
