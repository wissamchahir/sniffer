use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Instant;

use crate::capture::{STATISTICS_INTERVAL, Statistics};
use crate::capturing::{self, CaptureService, Capturing, Feed, Run, RunNumber, Subscription};
use crate::datagram::Syn;
use crate::message::Message;
use crate::recording::{Entry, Note, RunStatistics, first_line};
use crate::service::{
    self, Changes, Commands, FinishError, Handle, Mailbox, Moment, Publisher, Service, Sink,
    StartError, StartFailure, Stopped, View,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordingFailure {
    Write(Message),
    Read(Message),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub datagrams: u64,
    pub notes: u64,
    pub closed: Option<RunNumber>,
    pub failure: Option<RecordingFailure>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Written {
    datagrams: u64,
    notes: u64,
    closed: Option<RunNumber>,
}

impl Written {
    fn count(&mut self, entry: &Entry) {
        match entry {
            Entry::Datagram(_) => self.datagrams = self.datagrams.saturating_add(1),
            Entry::Note { .. } => self.notes = self.notes.saturating_add(1),
            Entry::Closed { run, .. } => self.closed = Some(*run),
            Entry::Started { .. }
            | Entry::Resumed { .. }
            | Entry::Paused { .. }
            | Entry::Syn(_)
            | Entry::Statistics { .. }
            | Entry::Ended { .. } => {}
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecordingError {
    Create { path: String, reason: Message },
    Start(StartError),
    Stopped(Stopped),
    StillRunning(String),
    Failed(RecordingFailure),
}

impl From<FinishError> for RecordingError {
    fn from(error: FinishError) -> Self {
        match error {
            FinishError::Stopped(stopped) => Self::Stopped(stopped),
            FinishError::StillRunning(thread) => Self::StillRunning(thread),
        }
    }
}

pub enum Command {
    Note(Note),
    Unread(io::Error),
}

pub enum Event {
    Feed(Feed),
    Syn(Syn),
}

struct Output {
    path: PathBuf,
    is_kept: bool,
    state: OutputState,
}

enum OutputState {
    Writing(BufWriter<Box<dyn Write + Send>>),
    Failed(RecordingFailure),
}

impl Output {
    fn create(
        path: &str,
        create: impl FnOnce(&str) -> io::Result<Box<dyn Write + Send>>,
    ) -> io::Result<Self> {
        Ok(Self::new(path, create(path)?))
    }

    fn new(path: impl Into<PathBuf>, writer: impl Write + Send + 'static) -> Self {
        Self {
            path: path.into(),
            is_kept: false,
            state: OutputState::Writing(BufWriter::new(Box::new(writer))),
        }
    }

    fn write(&mut self, line: &dyn fmt::Display) -> Option<io::Result<()>> {
        match &mut self.state {
            OutputState::Writing(writer) => Some(writeln!(writer, "{line}")),
            OutputState::Failed(..) => None,
        }
    }

    fn flush(&mut self) -> Option<io::Result<()>> {
        match &mut self.state {
            OutputState::Writing(writer) => Some(writer.flush()),
            OutputState::Failed(..) => None,
        }
    }

    fn keep(&mut self) {
        if matches!(&self.state, OutputState::Writing(..)) {
            self.is_kept = true;
        }
    }

    fn fail(&mut self, failure: RecordingFailure) {
        self.state = OutputState::Failed(failure);
    }

    fn failure(&self) -> Option<&RecordingFailure> {
        match &self.state {
            OutputState::Writing(..) => None,
            OutputState::Failed(failure) => Some(failure),
        }
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.is_kept {
            if let OutputState::Writing(writer) = &mut self.state {
                *writer = BufWriter::new(Box::new(io::sink()));
            }
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct OpenRun {
    number: RunNumber,
    statistics: Option<Statistics>,
}

impl OpenRun {
    fn of(run: &Run) -> Self {
        Self {
            number: run.number,
            statistics: None,
        }
    }
}

pub struct Recorder {
    progress: Publisher<Progress>,
    written: Written,
    output: Output,
    read_failure: Option<RecordingFailure>,
    capture: View<Capturing>,
    open_run: Option<OpenRun>,
    next_save: Option<Instant>,
    is_joined: Arc<AtomicBool>,
}

pub struct Recording {
    recorder: Handle<Recorder>,
    capture: Commands<CaptureService>,
}

pub(crate) fn start(
    capture: &Handle<CaptureService>,
    changes: &Changes,
    path: &str,
    create: impl FnOnce(&str) -> io::Result<Box<dyn Write + Send>>,
) -> Result<Recording, RecordingError> {
    let output = Output::create(path, create).map_err(|error| RecordingError::Create {
        path: path.to_owned(),
        reason: Message::new(error.to_string()),
    })?;
    let view = capture.view();
    let capture = capture.commands();
    let recorder = attach(&capture, view, changes, output).map_err(RecordingError::Start)?;
    Ok(Recording { recorder, capture })
}

fn attach(
    capture: &Commands<CaptureService>,
    view: View<Capturing>,
    changes: &Changes,
    output: Output,
) -> Result<Handle<Recorder>, StartError> {
    attach_on(
        thread::Builder::new().name(Recorder::THREAD.to_owned()),
        capture,
        view,
        changes,
        output,
    )
}

fn attach_on(
    thread: thread::Builder,
    capture: &Commands<CaptureService>,
    view: View<Capturing>,
    changes: &Changes,
    output: Output,
) -> Result<Handle<Recorder>, StartError> {
    let is_joined = Arc::new(AtomicBool::new(false));
    let joined = Arc::clone(&is_joined);
    let handle = service::start_on(
        thread,
        Progress::default(),
        changes,
        move |progress, mailbox| Recorder::new(progress, &mailbox, output, capture, view, &joined),
    )?;
    if is_joined.load(Ordering::Acquire) {
        return Ok(handle);
    }
    let _ = handle.stop();
    Err(StartError {
        thread: Recorder::THREAD.to_owned(),
        failure: StartFailure::FeedRefused,
    })
}

impl Recording {
    #[must_use]
    pub fn progress(&self) -> Progress {
        self.recorder.read(Progress::clone)
    }

    #[must_use]
    pub fn backlog(&self) -> u64 {
        self.recorder.backlog()
    }

    #[must_use]
    pub fn left_behind(&self) -> u64 {
        self.recorder.left_behind()
    }

    #[must_use]
    pub fn note(&self, text: &str) -> bool {
        Note::new(text).is_some_and(|note| self.recorder.has_sent(Command::Note(note)))
    }

    pub fn take_notes(&self, reader: Box<dyn BufRead + Send>) {
        let notes = self.recorder.commands();
        thread::spawn(move || {
            for line in reader.lines() {
                let should_continue = match line {
                    Ok(line) => {
                        Note::new(&line).is_none_or(|note| notes.has_sent(Command::Note(note)))
                    }
                    Err(error) => {
                        let _ = notes.has_sent(Command::Unread(error));
                        false
                    }
                };
                if !should_continue {
                    break;
                }
            }
        });
    }

    pub fn finish(self) -> Result<Progress, RecordingError> {
        let (settled, is_settled) = mpsc::channel();
        let is_settling = self.capture.has_sent(capturing::Command::Stop)
            && self
                .capture
                .has_sent(capturing::Command::Settle(Sink::new(move |()| {
                    settled.send(()).is_ok()
                })));
        if is_settling {
            let _ = is_settled.recv_timeout(STATISTICS_INTERVAL);
        }
        let view = self.recorder.view();
        let finished = self.recorder.finish();
        let progress = view.read(Progress::clone);
        finished.map_err(RecordingError::from)?;
        match progress.failure {
            Some(failure) => Err(RecordingError::Failed(failure)),
            None => Ok(progress),
        }
    }
}

impl Recorder {
    fn new(
        progress: Publisher<Progress>,
        mailbox: &Mailbox<Self>,
        output: Output,
        capture: &Commands<CaptureService>,
        view: View<Capturing>,
        is_joined: &Arc<AtomicBool>,
    ) -> Self {
        is_joined.store(
            capture.has_subscribed(Subscription::Feed(
                mailbox.sink_reserving_room(Event::Feed, Feed::is_run_letter),
            )) && capture.has_subscribed(Subscription::Syns(
                mailbox.sink_reserving_room(Event::Syn, |_: &Syn| false),
            )),
            Ordering::Release,
        );
        Self {
            progress,
            written: Written::default(),
            output,
            read_failure: None,
            capture: view,
            open_run: None,
            next_save: None,
            is_joined: Arc::clone(is_joined),
        }
    }

    fn write(&mut self, line: &dyn fmt::Display) -> bool {
        match self.output.write(line) {
            Some(Ok(())) => true,
            Some(Err(error)) => {
                self.fail(&error);
                false
            }
            None => false,
        }
    }

    fn fail(&mut self, error: &io::Error) {
        let failure = RecordingFailure::Write(Message::new(error.to_string()));
        self.output.fail(failure);
        self.publish();
    }

    fn publish(&mut self) {
        let progress = Progress {
            datagrams: self.written.datagrams,
            notes: self.written.notes,
            closed: self.written.closed,
            failure: self
                .output
                .failure()
                .or(self.read_failure.as_ref())
                .cloned(),
        };
        self.progress.update(|current| *current = progress);
    }

    fn statistics(&mut self, now: Moment) {
        let latest = self.capture.read(|capturing| {
            let state = capturing.state();
            Some(RunStatistics {
                run: state.live_run()?.number,
                statistics: state.statistics()?,
            })
        });
        self.record_statistics(now, latest);
    }

    fn record_statistics(&mut self, now: Moment, latest: Option<RunStatistics>) {
        if let Some(statistics) = latest
            && let Some(open) = &mut self.open_run
            && open.number == statistics.run
            && open.statistics != Some(statistics.statistics)
        {
            open.statistics = Some(statistics.statistics);
            self.write(&Entry::Statistics {
                time: now.wall,
                statistics,
            });
        }
    }

    fn flush(&mut self) {
        if let Some(Err(error)) = self.output.flush() {
            self.fail(&error);
        }
        self.publish();
    }
}

impl Service for Recorder {
    type Command = Command;
    type Event = Event;
    type State = Progress;

    const THREAD: &str = "recorder";

    fn begin(&mut self, now: Moment) {
        self.write(&first_line());
        self.flush();
        if self.is_joined.load(Ordering::Acquire) {
            self.output.keep();
        }
        self.next_save = now.instant.checked_add(STATISTICS_INTERVAL);
    }

    fn command(&mut self, command: Command, now: Moment) {
        match command {
            Command::Note(note) => {
                let entry = Entry::Note {
                    time: now.wall,
                    note,
                };
                if self.write(&entry) {
                    self.written.count(&entry);
                }
                self.publish();
            }
            Command::Unread(error) => {
                self.read_failure = Some(RecordingFailure::Read(Message::new(error.to_string())));
                self.publish();
            }
        }
    }

    fn event(&mut self, event: Event, now: Moment) {
        match event {
            Event::Feed(feed) => self.hear(feed, now),
            Event::Syn(syn) => {
                let entry = Entry::Syn(syn);
                if self.write(&entry) {
                    self.written.count(&entry);
                }
            }
        }
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        self.next_save
    }

    fn wake(&mut self, now: Moment) {
        self.statistics(now);
        self.flush();
        self.next_save = now.instant.checked_add(STATISTICS_INTERVAL);
    }

    fn end(&mut self, now: Moment) {
        self.statistics(now);
        self.write(&Entry::Ended { time: now.wall });
        self.flush();
    }
}

impl Recorder {
    fn hear(&mut self, feed: Feed, now: Moment) {
        let time = now.wall;
        let should_publish = matches!(feed, Feed::Closed(_));
        let entry = match feed {
            Feed::Started(run) => {
                self.open_run = Some(OpenRun::of(&run));
                Entry::Started {
                    time,
                    opening: run.opening(),
                }
            }
            Feed::Resumed(run) => {
                self.open_run = Some(OpenRun::of(&run));
                Entry::Resumed {
                    time,
                    opening: run.opening(),
                }
            }
            Feed::Datagram(datagram) => Entry::Datagram(datagram),
            Feed::Paused(closing) => {
                self.record_statistics(now, closing.run_statistics());
                self.open_run = None;
                Entry::Paused {
                    time,
                    run: closing.run,
                }
            }
            Feed::Closed(closing) => {
                self.record_statistics(now, closing.run_statistics());
                self.open_run = None;
                Entry::Closed {
                    time,
                    run: closing.run,
                }
            }
        };
        if self.write(&entry) {
            self.written.count(&entry);
        }
        if should_publish {
            self.publish();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, Cursor, Write};
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex, PoisonError, mpsc};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};

    use super::{
        Event, Output, Progress, Recorder, Recording, RecordingError, RecordingFailure, Written,
        attach, attach_on,
    };
    use crate::adapter::{CaptureAdapter, Origin};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEvent, NpcapError, STATISTICS_INTERVAL, Statistics};
    use crate::capturing::{
        CaptureService, CaptureState, Capturing, Closing, Feed, Run, RunNumber,
    };
    use crate::datagram::{Datagram, Ports, Syn};
    use crate::message::Message;
    use crate::recording::{Entry, RunStatistics, Runs, entries, first_line};
    use crate::service::{
        self, Cause, Changes, FinishError, Handle, Moment, Service, StartFailure, Stopped,
        publishing,
    };
    use crate::sniffer::Sniffer;
    use crate::special::Registry;
    use crate::test_support::{ManualClock, Scratch, TestCapture, TestEngine};
    use crate::test_support::{has_started, until};

    const PATIENCE: Duration = crate::test_support::PATIENCE;

    fn create(path: &str) -> io::Result<Box<dyn Write + Send>> {
        Ok(Box::new(fs::File::create_new(path)?))
    }

    fn scratch_file() -> PathBuf {
        Scratch::new().path().join("recording")
    }

    fn delivering(events: Vec<CaptureEvent>) -> TestCapture {
        TestCapture::with(
            vec![crate::test_support::wi_fi()],
            crate::test_support::Opening::Delivers(events),
        )
    }

    fn lock<T>(shared: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[derive(Clone, Default)]
    struct File(Arc<Mutex<Vec<u8>>>);

    impl Write for File {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            lock(&self.0).extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl File {
        fn entries(&self) -> Vec<Entry> {
            let bytes = lock(&self.0).clone();
            entries(bytes.as_slice()).map_while(Result::ok).collect()
        }

        fn text(&self) -> String {
            String::from_utf8(lock(&self.0).clone()).expect("text")
        }
    }

    #[derive(Clone, Default)]
    struct Full {
        room: Arc<Mutex<usize>>,
        file: File,
    }

    impl Full {
        fn with_room(bytes: usize) -> Self {
            let full = Self::default();
            *lock(&full.room) = bytes;
            full
        }
    }

    impl Write for Full {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut room = lock(&self.room);
            *room = room
                .checked_sub(bytes.len())
                .ok_or_else(|| io::Error::other("the disk is full"))?;
            self.file.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }

    struct Gated {
        bytes: Arc<Mutex<Vec<u8>>>,
        is_first_flush: bool,
        flushed: mpsc::Sender<()>,
        gate: mpsc::Receiver<()>,
    }

    struct Gate {
        writer: Gated,
        is_flushed: mpsc::Receiver<()>,
        opener: mpsc::Sender<()>,
        bytes: Arc<Mutex<Vec<u8>>>,
    }

    impl Gate {
        fn new() -> Self {
            let bytes = Arc::new(Mutex::new(Vec::new()));
            let (flushed, is_flushed) = mpsc::channel();
            let (opener, gate) = mpsc::channel();
            Self {
                writer: Gated {
                    bytes: Arc::clone(&bytes),
                    is_first_flush: true,
                    flushed,
                    gate,
                },
                is_flushed,
                opener,
                bytes,
            }
        }
    }

    impl Write for Gated {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            lock(&self.bytes).extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.is_first_flush {
                self.is_first_flush = false;
                let _ = self.flushed.send(());
                let _ = self.gate.recv_timeout(PATIENCE);
            }
            Ok(())
        }
    }

    struct Panicking;

    impl Write for Panicking {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            panic!("the disk vanished")
        }
    }

    struct Unreadable;

    impl io::Read for Unreadable {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the console is gone"))
        }
    }

    fn datagram(bytes: u16) -> Datagram {
        Datagram {
            ports: Ports {
                local: 57_365,
                remote: 3478,
            },
            bytes,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_534),
            ..Datagram::sample(Ipv4Addr::new(162, 159, 207, 0).into())
        }
    }

    fn syn(remote: Ipv4Addr) -> Syn {
        Syn {
            ports: Ports {
                local: 6672,
                remote: 50_000,
            },
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_535),
            ..Syn::sample(remote.into())
        }
    }

    fn ipv6_datagram() -> Datagram {
        Datagram {
            local: "fd00::17"
                .parse::<std::net::Ipv6Addr>()
                .expect("an address")
                .into(),
            ..Datagram::sample(
                "2606:4700:4700::1111"
                    .parse::<std::net::Ipv6Addr>()
                    .expect("an address")
                    .into(),
            )
        }
    }

    fn run(number: u64) -> Run {
        Run {
            number: RunNumber::of(number),
            adapter: CaptureAdapter {
                name: "\\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}".to_owned(),
                description: "Wi-Fi".to_owned(),
                network: AddressBlock::try_from("192.168.137.0/24").expect("a block"),
                origin: Origin::ThisComputer,
            },
        }
    }

    fn engine(computer: &TestCapture) -> Sniffer {
        engine_on(computer, &ManualClock::default())
    }

    fn engine_on(computer: &TestCapture, clock: &ManualClock) -> Sniffer {
        let sniffer = TestEngine::default()
            .capturing(computer.clone())
            .on(clock)
            .build()
            .expect("the engine starts");
        assert!(until(&sniffer, || sniffer.capture().npcap.is_some()));
        sniffer
    }

    fn recording(sniffer: &Sniffer, file: &File) -> Recording {
        let scratch = Scratch::new();
        let path = scratch.path().join("recording");
        sniffer
            .record(path.to_str().expect("a path"), |_| {
                Ok(Box::new(file.clone()))
            })
            .expect("the recorder starts")
    }

    fn writing_to(sniffer: &Sniffer, writer: impl Write + Send + 'static) -> Recording {
        sniffer
            .record(scratch_file().to_str().expect("a path"), move |_| {
                Ok(Box::new(writer))
            })
            .expect("the recorder starts")
    }

    fn bare_capture(changes: &Changes) -> Handle<CaptureService> {
        service::start(Capturing::default(), changes, |publisher, mailbox| {
            CaptureService::new(
                publisher,
                Box::new(TestCapture::opened()),
                mailbox,
                Arc::new(Registry::built_in()),
            )
        })
        .expect("the capture service starts")
    }

    fn saved(
        sniffer: &Sniffer,
        recording: &Recording,
        clock: &ManualClock,
        datagrams: u64,
    ) -> Progress {
        assert!(until(&sniffer, || sniffer.handled().kept >= datagrams));
        assert!(sniffer.has_flushed_capture() && recording.recorder.has_flushed());
        clock.advance(STATISTICS_INTERVAL);
        assert!(recording.recorder.has_flushed() && recording.recorder.has_flushed());
        recording.progress()
    }

    fn kinds(entries: &[Entry]) -> Vec<String> {
        entries
            .iter()
            .map(|entry| match entry {
                Entry::Started { .. } => "started",
                Entry::Resumed { .. } => "resumed",
                Entry::Paused { .. } => "paused",
                Entry::Closed { .. } => "closed",
                Entry::Datagram(_) => "datagram",
                Entry::Syn(_) => "syn",
                Entry::Note { .. } => "note",
                Entry::Statistics { .. } => "statistics",
                Entry::Ended { .. } => "ended",
            })
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn records_a_packet_of_either_family() {
        let computer = delivering(vec![
            CaptureEvent::Datagram(datagram(48)),
            CaptureEvent::Datagram(ipv6_datagram()),
        ]);
        let clock = ManualClock::default();
        let sniffer = engine_on(&computer, &clock);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(has_started(&sniffer));
        assert_eq!(saved(&sniffer, &recording, &clock, 2).datagrams, 2);
        assert_eq!(recording.finish().map(|progress| progress.datagrams), Ok(2));
        assert_eq!(
            kinds(&file.entries()),
            ["started", "datagram", "datagram", "closed", "ended"]
        );
        assert_eq!(
            file.entries().get(1..3),
            Some(
                &[
                    Entry::Datagram(datagram(48)),
                    Entry::Datagram(ipv6_datagram())
                ][..]
            )
        );
    }

    #[test]
    fn records_a_syn_from_a_peer_the_console_sent_to_and_no_other() {
        let peer = Ipv4Addr::new(162, 159, 207, 0);
        let computer = delivering(vec![
            CaptureEvent::Syn(syn(peer)),
            CaptureEvent::Datagram(datagram(48)),
            CaptureEvent::Syn(syn(peer)),
            CaptureEvent::Syn(syn(Ipv4Addr::new(74, 125, 250, 130))),
        ]);
        let clock = ManualClock::default();
        let sniffer = engine_on(&computer, &clock);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(has_started(&sniffer));
        assert_eq!(saved(&sniffer, &recording, &clock, 1).datagrams, 1);
        assert_eq!(recording.finish().map(|progress| progress.datagrams), Ok(1));
        let saved = file.entries();
        assert_eq!(
            kinds(&saved),
            ["started", "datagram", "syn", "closed", "ended"]
        );
        assert_eq!(saved.get(2), Some(&Entry::Syn(syn(peer))));
    }

    #[test]
    fn records_a_run_its_datagrams_and_a_note_in_order() {
        let computer = delivering(vec![
            CaptureEvent::Datagram(datagram(48)),
            CaptureEvent::Datagram(datagram(60)),
        ]);
        let clock = ManualClock::default();
        let sniffer = engine_on(&computer, &clock);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(has_started(&sniffer));
        assert_eq!(saved(&sniffer, &recording, &clock, 2).datagrams, 2);
        assert_eq!(recording.backlog(), 0);
        assert_eq!(recording.left_behind(), 0);
        recording.take_notes(Box::new(Cursor::new("friend left\n")));
        assert!(until(&sniffer, || recording.progress().notes == 1));
        let progress = recording.finish().expect("the recording finishes");
        assert_eq!(progress.closed, Some(RunNumber::of(1)));
        let saved = file.entries();
        assert_eq!(
            kinds(&saved),
            ["started", "datagram", "datagram", "note", "closed", "ended"]
        );
        assert_eq!(
            saved.get(1..3),
            Some(&[Entry::Datagram(datagram(48)), Entry::Datagram(datagram(60))][..])
        );
        assert!(file.text().starts_with(&format!("{}\n", first_line())));
    }

    #[test]
    fn records_a_capture_it_joins_late_and_finishes_its_pause() {
        let computer = TestCapture::opened();
        let sniffer = engine(&computer);
        assert!(has_started(&sniffer));
        assert!(until(&sniffer, || matches!(
            sniffer.capture().state,
            CaptureState::Capturing { .. }
        )));
        let file = File::default();
        let recording = recording(&sniffer, &file);
        computer.unplug();
        assert!(until(&sniffer, || matches!(
            sniffer.capture().state,
            CaptureState::Paused { .. }
        )));
        let progress = recording.finish().expect("the recording finishes");
        assert_eq!(progress.closed, Some(RunNumber::of(1)));
        assert_eq!(
            kinds(&file.entries()),
            ["resumed", "paused", "closed", "ended"]
        );
    }

    #[test]
    fn writes_one_kernel_statistics_row_while_it_stays_the_same() {
        let statistics = Statistics {
            received: 32,
            dropped: 0,
        };
        let computer = delivering(vec![
            CaptureEvent::Statistics(statistics),
            CaptureEvent::Datagram(datagram(48)),
        ]);
        let clock = ManualClock::default();
        let sniffer = engine_on(&computer, &clock);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(has_started(&sniffer));
        assert_eq!(saved(&sniffer, &recording, &clock, 1).datagrams, 1);
        let progress = recording.finish().expect("the recording finishes");
        assert_eq!(progress.closed, Some(RunNumber::of(1)));
        let saved = file.entries();
        assert_eq!(
            saved
                .iter()
                .filter(|entry| matches!(entry, Entry::Statistics { .. }))
                .count(),
            1
        );
        assert!(saved.iter().any(|entry| matches!(
            entry,
            Entry::Statistics {
                statistics: found,
                ..
            } if found.run == RunNumber::of(1) && found.statistics == statistics
        )));
        let kinds = kinds(&saved);
        assert_eq!(kinds.first().map(String::as_str), Some("started"));
        assert_eq!(kinds.last().map(String::as_str), Some("ended"));
        assert_eq!(
            kinds.get(kinds.len().saturating_sub(2)).map(String::as_str),
            Some("closed")
        );
        assert!(kinds.iter().any(|kind| kind == "datagram"));
    }

    #[test]
    fn writes_the_kernel_statistics_once_each_time_they_change() {
        let first = Statistics {
            received: 32,
            dropped: 0,
        };
        let second = Statistics {
            received: 64,
            dropped: 1,
        };
        let computer = TestCapture::opened();
        let clock = ManualClock::default();
        let sniffer = engine_on(&computer, &clock);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        let statistics_rows = || {
            file.entries()
                .iter()
                .filter(|entry| matches!(entry, Entry::Statistics { .. }))
                .count()
        };
        assert!(has_started(&sniffer));
        assert!(until(&sniffer, || matches!(
            sniffer.capture().state,
            CaptureState::Capturing { .. }
        )));
        assert!(until(&sniffer, || computer
            .has_delivered(0, CaptureEvent::Statistics(first))));
        assert_eq!(saved(&sniffer, &recording, &clock, 0).datagrams, 0);
        assert_eq!(statistics_rows(), 1);
        assert!(computer.has_delivered(0, CaptureEvent::Datagram(datagram(48))));
        assert_eq!(saved(&sniffer, &recording, &clock, 1).datagrams, 1);
        assert_eq!(statistics_rows(), 1);
        assert!(computer.has_delivered(0, CaptureEvent::Statistics(second)));
        assert_eq!(saved(&sniffer, &recording, &clock, 1).datagrams, 1);
        assert_eq!(statistics_rows(), 2);
        assert!(computer.has_delivered(0, CaptureEvent::Statistics(second)));
        assert_eq!(saved(&sniffer, &recording, &clock, 1).datagrams, 1);
        assert_eq!(statistics_rows(), 2);
        let progress = recording.finish().expect("the recording finishes");
        assert_eq!(progress.closed, Some(RunNumber::of(1)));
        let saved = file.entries();
        for statistics in [first, second] {
            assert!(saved.iter().any(|entry| matches!(
                entry,
                Entry::Statistics {
                    statistics: found,
                    ..
                } if found.run == RunNumber::of(1) && found.statistics == statistics
            )));
        }
        let kinds = kinds(&saved);
        assert_eq!(kinds.first().map(String::as_str), Some("started"));
        assert_eq!(kinds.last().map(String::as_str), Some("ended"));
        assert_eq!(
            kinds.get(kinds.len().saturating_sub(2)).map(String::as_str),
            Some("closed")
        );
        assert!(kinds.iter().any(|kind| kind == "datagram"));
    }

    #[test]
    fn publishes_its_progress_and_statistics_once_a_tick_while_datagrams_arrive() {
        const BURST: u64 = 16;
        let computer = TestCapture::opened();
        let clock = ManualClock::default();
        let sniffer = engine_on(&computer, &clock);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        let statistics_rows = || {
            file.entries()
                .iter()
                .filter(|entry| matches!(entry, Entry::Statistics { .. }))
                .count()
        };
        assert!(has_started(&sniffer));
        assert!(until(&sniffer, || matches!(
            sniffer.capture().state,
            CaptureState::Capturing { .. }
        )));
        let mut statistics = Statistics::default();
        let mut fed = 0;
        for tick in 1..=2 {
            for _ in 0..BURST {
                statistics.received += 1;
                assert!(until(&sniffer, || computer
                    .has_delivered(0, CaptureEvent::Statistics(statistics))));
                assert!(computer.has_delivered(0, CaptureEvent::Datagram(datagram(48))));
                fed += 1;
            }
            assert!(until(&sniffer, || sniffer.handled().kept == fed));
            assert!(sniffer.has_flushed_capture());
            assert!(recording.recorder.has_flushed());
            assert_eq!(recording.progress().datagrams, fed - BURST);
            assert_eq!(saved(&sniffer, &recording, &clock, fed).datagrams, fed);
            assert_eq!(statistics_rows(), tick);
        }
        let progress = recording.finish().expect("the recording finishes");
        assert_eq!(progress.datagrams, fed);
        assert_eq!(progress.closed, Some(RunNumber::of(1)));
        let saved = file.entries();
        assert_eq!(
            saved
                .iter()
                .filter(|entry| matches!(entry, Entry::Datagram(_)))
                .count(),
            usize::try_from(fed).expect("a count")
        );
        assert_eq!(
            saved
                .iter()
                .filter(|entry| matches!(entry, Entry::Statistics { .. }))
                .count(),
            2
        );
    }

    #[test]
    fn keeps_the_last_statistics_of_a_run_that_pauses_or_closes() {
        let statistics = Statistics {
            received: 32,
            dropped: 7,
        };
        for is_paused in [true, false] {
            let computer = TestCapture::opened();
            let sniffer = engine(&computer);
            let file = File::default();
            let recording = recording(&sniffer, &file);
            assert!(has_started(&sniffer));
            assert!(until(&sniffer, || matches!(
                sniffer.capture().state,
                CaptureState::Capturing { .. }
            )));
            assert!(until(&sniffer, || computer
                .has_delivered(0, CaptureEvent::Statistics(statistics))));
            assert!(until(
                &sniffer,
                || matches!(sniffer.capture().state, CaptureState::Capturing {
                        statistics: Some(latest),
                        ..
                    } if latest == statistics)
            ));
            if is_paused {
                computer.unplug();
                assert!(until(&sniffer, || matches!(
                    sniffer.capture().state,
                    CaptureState::Paused { .. }
                )));
            }
            let progress = recording.finish().expect("the recording finishes");
            assert_eq!(progress.closed, Some(RunNumber::of(1)));
            let saved = file.entries();
            let kinds = kinds(&saved);
            let position = |kind: &str| kinds.iter().position(|found| found == kind);
            assert!(
                position("statistics").is_some_and(
                    |statistics| position("paused").is_none_or(|paused| statistics < paused)
                ),
                "{kinds:?}"
            );
            assert!(
                saved.iter().any(|entry| matches!(
                    entry,
                    Entry::Statistics {
                        statistics: found,
                        ..
                    } if found.run == RunNumber::of(1) && found.statistics == statistics
                )),
                "{saved:?}"
            );
        }
    }

    #[test]
    fn writes_no_statistics_of_a_run_its_file_has_not_opened_yet() {
        let first = Statistics {
            received: 32,
            dropped: 0,
        };
        let second = Statistics {
            received: 64,
            dropped: 1,
        };
        let now = Moment {
            instant: Instant::now(),
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(1_794_000_000),
        };
        let changes = Changes::default();
        let file = File::default();
        let mut recorder = Recorder {
            progress: publishing(Progress::default(), &changes),
            written: Written::default(),
            output: Output::new(scratch_file(), file.clone()),
            read_failure: None,
            capture: publishing(Capturing::default(), &changes).view(),
            open_run: None,
            next_save: None,
            is_joined: Arc::new(AtomicBool::new(true)),
        };
        recorder.begin(now);
        recorder.event(Event::Feed(Feed::Started(run(1))), now);
        recorder.record_statistics(
            now,
            Some(RunStatistics {
                run: RunNumber::of(2),
                statistics: second,
            }),
        );
        recorder.event(
            Event::Feed(Feed::Paused(Closing {
                run: RunNumber::of(1),
                statistics: Some(first),
            })),
            now,
        );
        recorder.event(Event::Feed(Feed::Resumed(run(2))), now);
        recorder.record_statistics(
            now,
            Some(RunStatistics {
                run: RunNumber::of(2),
                statistics: second,
            }),
        );
        recorder.flush();
        let saved = file.entries();
        let mut runs = Runs::new();
        for entry in &saved {
            runs.track(entry).expect("the recording reads back");
        }
        let resumed = saved
            .iter()
            .position(|entry| {
                matches!(
                    entry,
                    Entry::Resumed { opening, .. } if opening.run == RunNumber::of(2)
                )
            })
            .expect("the file resumes run 2");
        assert!(
            saved.iter().take(resumed).all(|entry| !matches!(
                entry,
                Entry::Statistics { statistics, .. } if statistics.run == RunNumber::of(2)
            )),
            "{saved:?}"
        );
        assert!(
            saved.iter().skip(resumed).any(|entry| matches!(
                entry,
                Entry::Statistics { statistics, .. } if statistics.run == RunNumber::of(2)
            )),
            "{saved:?}"
        );
    }

    #[test]
    fn records_a_capture_that_fails_to_open_as_a_run_that_closed() {
        let computer = TestCapture::with_spawn_failure("the adapter is gone");
        let sniffer = engine(&computer);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(has_started(&sniffer));
        assert!(until(&sniffer, || matches!(
            sniffer.capture().state,
            CaptureState::Failed { .. }
        )));
        let progress = recording.finish().expect("the recording finishes");
        assert_eq!(kinds(&file.entries()), ["started", "closed", "ended"]);
        assert_eq!(progress.closed, Some(RunNumber::of(1)));
    }

    #[test]
    fn pauses_a_run_that_fails_mid_capture_and_closes_it() {
        let computer = TestCapture::opened();
        let sniffer = engine(&computer);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(has_started(&sniffer));
        assert!(until(&sniffer, || matches!(
            sniffer.capture().state,
            CaptureState::Capturing { .. }
        )));
        assert!(until(&sniffer, || computer.has_delivered(
            0,
            CaptureEvent::Ended(crate::capture::CaptureEnd::Failed(
                crate::capture::CaptureFailure::Npcap(NpcapError::Said(Message::new("read error")))
            ))
        )));
        assert!(until(&sniffer, || matches!(
            sniffer.capture().state,
            CaptureState::Failed { .. }
        )));
        let progress = recording.finish().expect("the recording finishes");
        assert_eq!(progress.closed, Some(RunNumber::of(1)));
        assert_eq!(
            kinds(&file.entries()),
            ["started", "paused", "closed", "ended"]
        );
    }

    #[test]
    fn examines_a_recording_that_cannot_start_without_leaving_its_file() {
        let changes = Changes::default();
        let capture = bare_capture(&changes);
        let scratch = Scratch::new();
        let path = scratch.path().join("recording");
        let output =
            Output::create(path.to_str().expect("a path"), create).expect("the file is created");
        assert!(path.exists());
        let refused = attach_on(
            thread::Builder::new().stack_size(1 << 50),
            &capture.commands(),
            capture.view(),
            &changes,
            output,
        )
        .err()
        .expect("the thread cannot start");
        assert_eq!(refused.thread, "recorder");
        assert!(!path.exists());
    }

    #[test]
    fn refuses_a_recording_when_the_capture_feed_is_gone() {
        let changes = Changes::default();
        let running = bare_capture(&changes);
        let capture = running.commands();
        let view = running.view();
        assert_eq!(running.finish(), Ok(()));
        let scratch = Scratch::new();
        let path = scratch.path().join("recording");
        let output =
            Output::create(path.to_str().expect("a path"), create).expect("the file is created");
        let refused = attach(&capture, view, &Changes::default(), output)
            .err()
            .expect("the capture feed is gone");
        assert_eq!(refused.thread, "recorder");
        assert_eq!(refused.failure, StartFailure::FeedRefused);
        assert!(!path.exists());
    }

    #[test]
    fn the_first_line_reaches_the_disk_before_the_first_wake() {
        let sniffer = engine(&TestCapture::opened());
        let scratch = Scratch::new();
        let path = scratch.path().join("recording");
        let Gate {
            writer,
            is_flushed,
            opener,
            bytes,
        } = Gate::new();
        let recording = sniffer
            .record(path.to_str().expect("a path"), |_| Ok(Box::new(writer)))
            .expect("the recorder starts");
        assert_eq!(is_flushed.recv_timeout(PATIENCE), Ok(()));
        assert_eq!(
            String::from_utf8(lock(&bytes).clone()).expect("text"),
            format!("{}\n", first_line())
        );
        assert_eq!(recording.progress().failure, None);
        let _ = opener.send(());
        let _ = recording.finish();
    }

    #[test]
    fn reports_a_recording_it_cannot_write_and_counts_nothing_it_lost() {
        let header = format!("{}\n", first_line());
        let sniffer = engine(&TestCapture::opened());
        let full = Full::with_room(0);
        let recording = writing_to(&sniffer, full.clone());
        assert!(until(&sniffer, || recording.progress().failure.is_some()));
        assert_eq!(recording.progress().notes, 0);
        let error = recording.finish().expect_err("the disk is full");
        assert!(matches!(
            error,
            RecordingError::Failed(RecordingFailure::Write(message))
                if message.text() == "the disk is full"
        ));
        assert_eq!(full.file.text(), "");

        let sniffer = engine(&TestCapture::opened());
        let full = Full::with_room(header.len());
        let recording = writing_to(&sniffer, full.clone());
        recording.take_notes(Box::new(Cursor::new(format!("{}\n", "long ".repeat(2000)))));
        assert!(until(&sniffer, || recording.progress().failure.is_some()));
        assert_eq!(recording.progress().notes, 0);
        let error = recording.finish().expect_err("the disk is full");
        assert!(matches!(
            error,
            RecordingError::Failed(RecordingFailure::Write(message))
                if message.text() == "the disk is full"
        ));
        assert_eq!(full.file.text(), header);
    }

    #[test]
    fn a_finish_that_fell_short_becomes_a_recording_error() {
        let stopped = Stopped {
            thread: "recorder".to_owned(),
            cause: Cause::Said(Message::new("the disk gave up")),
            order: 0,
        };
        assert_eq!(
            RecordingError::from(FinishError::Stopped(stopped.clone())),
            RecordingError::Stopped(stopped)
        );
        assert_eq!(
            RecordingError::from(FinishError::StillRunning("recorder".to_owned())),
            RecordingError::StillRunning("recorder".to_owned())
        );
    }

    #[test]
    fn reports_a_recorder_that_panicked_as_a_failure() {
        let sniffer = engine(&TestCapture::opened());
        let recording = writing_to(&sniffer, Panicking);
        let error = recording.finish().expect_err("the recorder panicked");
        assert!(matches!(
            error,
            RecordingError::Stopped(ref stopped)
                if stopped.cause == Cause::Said(Message::new("the disk vanished"))
        ));
    }

    #[test]
    fn saves_a_note_queued_just_before_it_finishes() {
        let sniffer = engine(&TestCapture::opened());
        let Gate {
            writer,
            is_flushed,
            opener,
            bytes,
        } = Gate::new();
        let scratch = Scratch::new();
        let path = scratch.path().join("recording");
        let recording = sniffer
            .record(path.to_str().expect("a path"), |_| Ok(Box::new(writer)))
            .expect("the recorder starts");
        assert_eq!(is_flushed.recv_timeout(PATIENCE), Ok(()));
        assert!(!recording.note(" \t "));
        assert!(recording.note("friend left"));
        let view = recording.recorder.view();
        let finished = thread::spawn(move || recording.finish());
        let deadline = Instant::now() + PATIENCE;
        while view.is_accepting_letters() {
            assert!(
                Instant::now() < deadline,
                "the recorder never began to finish"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let _ = opener.send(());
        let progress = finished
            .join()
            .expect("the finish thread answers")
            .expect("the recording finishes");
        assert_eq!(progress.notes, 1);
        let saved = lock(&bytes).clone();
        let saved = entries(saved.as_slice())
            .map_while(Result::ok)
            .collect::<Vec<Entry>>();
        assert_eq!(kinds(&saved), ["note", "ended"]);
        assert!(saved.iter().any(
            |entry| matches!(entry, Entry::Note { note, .. } if note.to_string() == "friend left")
        ));
    }

    #[test]
    fn reports_a_note_it_cannot_read_and_still_closes_the_run() {
        let computer = TestCapture::opened();
        let sniffer = engine(&computer);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(has_started(&sniffer));
        assert!(until(&sniffer, || matches!(
            sniffer.capture().state,
            CaptureState::Capturing { .. }
        )));
        recording.take_notes(Box::new(io::BufReader::new(Unreadable)));
        assert!(
            until(&sniffer, || recording.progress().failure.is_some()),
            "the recorder never learned the notes could not be read"
        );
        assert!(matches!(
            recording.progress().failure,
            Some(RecordingFailure::Read(ref message)) if message.text() == "the console is gone"
        ));
        let error = recording.finish().expect_err("the notes could not be read");
        assert!(matches!(
            error,
            RecordingError::Failed(RecordingFailure::Read(message))
                if message.text() == "the console is gone"
        ));
        assert_eq!(kinds(&file.entries()), ["started", "closed", "ended"]);
    }
}
