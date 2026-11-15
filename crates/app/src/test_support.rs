pub(crate) use sniffer_engine::test_support::{UnpluggedLookups, UnpluggedPinger};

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
    stepped()
        .capturing(capture)
        .with_folders(Ok(sniffer_engine::test_support::Scratch::new().folders()))
        .watching(sniffer_engine::network::UnpluggedNetwork)
}

#[cfg(test)]
pub(crate) fn stepped() -> sniffer_engine::test_support::TestEngine {
    sniffer_engine::test_support::TestEngine::default()
        .on(&sniffer_engine::test_support::ManualClock::stepped_by_waits())
}

#[cfg(test)]
pub(crate) fn busy_until_asked_to_stop<S: sniffer_engine::service::Service>(
    commands: &sniffer_engine::service::Commands<S>,
) {
    let deadline = std::time::Instant::now() + sniffer_engine::test_support::PATIENCE;
    while commands.is_accepting() && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
}

#[cfg(test)]
pub(crate) struct TypedLines {
    pub(crate) typed: Typed,
    has_read: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

#[cfg(test)]
impl TypedLines {
    pub(crate) fn new(text: &str) -> Self {
        let (is_read, has_read) = std::sync::mpsc::channel();
        Self {
            typed: std::sync::Mutex::new(Some(Box::new(Typing {
                text: std::io::Cursor::new(text.to_owned()),
                _is_read: is_read,
            }))),
            has_read: std::sync::Mutex::new(Some(has_read)),
        }
    }

    pub(crate) fn wait_once_taken(&self) {
        let is_taken = self
            .typed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_none();
        if is_taken
            && let Some(has_read) = self
                .has_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        {
            assert_eq!(
                has_read.recv_timeout(sniffer_engine::test_support::PATIENCE),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected),
                "the command reads every typed line"
            );
        }
    }
}

#[cfg(test)]
struct Typing {
    text: std::io::Cursor<String>,
    _is_read: std::sync::mpsc::Sender<()>,
}

#[cfg(test)]
impl std::io::Read for Typing {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.text.read(bytes)
    }
}

#[cfg(test)]
impl std::io::BufRead for Typing {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.text.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.text.consume(amount);
    }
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
