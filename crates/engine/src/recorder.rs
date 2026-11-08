use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Instant;

use crate::capture::{STATISTICS_INTERVAL, Statistics};
use crate::capturing::{
    self, CaptureService, CaptureState, Capturing, Feed, Run, RunNumber, Subscription,
};
use crate::recording::{Entry, Note, Opening, first_line};
use crate::service::{
    self, Changes, Commands, Handle, Mailbox, Moment, Publisher, Service, Sink, StartError,
    Stopped, View,
};
use crate::sniffer::Sniffer;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub datagrams: u64,
    pub notes: u64,
    pub closed: Option<RunNumber>,
    pub failure: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecordingError {
    Create { path: String, reason: String },
    Start(StartError),
    Stopped(Stopped),
    Write(String),
}

impl fmt::Display for RecordingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Create { path, reason } => {
                write!(formatter, "Sniffer couldn't create {path}: {reason}")
            }
            Self::Start(error) => write!(
                formatter,
                "Sniffer couldn't start its {} thread: {}",
                error.thread, error.reason
            ),
            Self::Stopped(stopped) => stopped.fmt(formatter),
            Self::Write(failure) => formatter.write_str(failure),
        }
    }
}

pub enum Command {
    Note(Note),
    Unread(io::Error),
}

pub enum Event {
    Heard(Feed),
}

struct Output {
    path: PathBuf,
    writer: BufWriter<Box<dyn Write + Send>>,
    is_kept: bool,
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
            writer: BufWriter::new(Box::new(writer)),
            is_kept: false,
        }
    }

    fn write(&mut self, line: &dyn fmt::Display) -> io::Result<()> {
        writeln!(self.writer, "{line}")
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }

    fn keep(&mut self) {
        self.is_kept = true;
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.is_kept {
            self.writer = BufWriter::new(Box::new(io::sink()));
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub struct Recorder {
    progress: Publisher<Progress>,
    written: Progress,
    output: Option<Output>,
    capture: View<Capturing>,
    statistics: Option<(RunNumber, Statistics)>,
    next_save: Option<Instant>,
    is_joined: Arc<AtomicBool>,
}

pub struct Recording {
    recorder: Handle<Recorder>,
    capture: Commands<CaptureService>,
}

pub fn start(
    sniffer: &Sniffer,
    path: &str,
    create: impl FnOnce(&str) -> io::Result<Box<dyn Write + Send>>,
) -> Result<Recording, RecordingError> {
    let output = Output::create(path, create).map_err(|error| RecordingError::Create {
        path: path.to_owned(),
        reason: error.to_string(),
    })?;
    let capture = sniffer.capture.commands();
    let view = sniffer.capture.view();
    let recorder =
        attach(&capture, view, &sniffer.changes, output).map_err(RecordingError::Start)?;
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
        &changes.doorbell(),
        move |progress, mailbox| Recorder::new(progress, &mailbox, output, capture, view, &joined),
    )?;
    if is_joined.load(Ordering::Acquire) {
        return Ok(handle);
    }
    let _ = handle.stop();
    Err(StartError {
        thread: Recorder::THREAD.to_owned(),
        reason: "the capture feed refused it".to_owned(),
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

    pub fn take_notes(&self, reader: Box<dyn BufRead + Send>) {
        let notes = self.recorder.commands();
        thread::spawn(move || {
            for line in reader.lines() {
                let should_continue = match line {
                    Ok(line) => Note::new(&line).is_none_or(|note| notes.send(Command::Note(note))),
                    Err(error) => {
                        let _ = notes.send(Command::Unread(error));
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
        let is_settling = self.capture.send(capturing::Command::Stop)
            && self
                .capture
                .send(capturing::Command::Settle(Sink::new(move |()| {
                    settled.send(()).is_ok()
                })));
        if is_settling {
            let _ = is_settled.recv_timeout(STATISTICS_INTERVAL);
        }
        let view = self.recorder.view();
        let finished = self.recorder.finish();
        let progress = view.read(Progress::clone);
        finished.map_err(RecordingError::Stopped)?;
        match progress.failure {
            Some(failure) => Err(RecordingError::Write(failure)),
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
            capture.subscribe(Subscription::Feed(mailbox.sink(Event::Heard))),
            Ordering::Release,
        );
        Self {
            progress,
            written: Progress::default(),
            output: Some(output),
            capture: view,
            statistics: None,
            next_save: None,
            is_joined: Arc::clone(is_joined),
        }
    }

    fn write(&mut self, line: &dyn fmt::Display) {
        let is_written = match self.output.as_mut() {
            Some(output) => output.write(line),
            None => return,
        };
        if let Some(error) = is_written.err() {
            self.fail(&error);
        }
    }

    fn fail(&mut self, error: &io::Error) {
        self.written.failure = Some(format!("Sniffer couldn't write the recording: {error}"));
        self.output = None;
        self.publish();
    }

    fn publish(&mut self) {
        let written = self.written.clone();
        self.progress.update(|progress| *progress = written);
    }

    fn statistics(&mut self, now: Moment) {
        let latest = self.capture.read(|capturing| match capturing.state() {
            CaptureState::Capturing {
                run,
                statistics: Some(statistics),
            } => Some((run.number, *statistics)),
            CaptureState::Stopped
            | CaptureState::Capturing {
                statistics: None, ..
            }
            | CaptureState::Paused { .. }
            | CaptureState::Failed { .. } => None,
        });
        if let Some((run, statistics)) = latest {
            self.record_statistics(now, run, Some(statistics));
        }
    }

    fn record_statistics(&mut self, now: Moment, run: RunNumber, statistics: Option<Statistics>) {
        if let Some(statistics) = statistics
            && self.statistics != Some((run, statistics))
        {
            self.statistics = Some((run, statistics));
            self.write(&Entry::Statistics {
                time: now.wall,
                run,
                statistics,
            });
        }
    }

    fn flush(&mut self) {
        let is_flushed = match self.output.as_mut() {
            Some(output) => output.flush(),
            None => return,
        };
        if let Some(error) = is_flushed.err() {
            self.fail(&error);
        }
        self.publish();
    }
}

fn opening(run: &Run) -> Opening {
    Opening {
        run: run.number,
        origin: run.adapter.origin,
        network: run.adapter.network,
        adapter: run.adapter.id(),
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
        if self.is_joined.load(Ordering::Acquire)
            && let Some(output) = self.output.as_mut()
        {
            output.keep();
        }
        self.next_save = now.instant.checked_add(STATISTICS_INTERVAL);
    }

    fn command(&mut self, command: Command, now: Moment) {
        match command {
            Command::Note(note) => {
                self.written.notes += 1;
                self.write(&Entry::Note {
                    time: now.wall,
                    note,
                });
                self.publish();
            }
            Command::Unread(error) => {
                self.written.failure = Some(format!("Sniffer couldn't read a note: {error}"));
                self.publish();
            }
        }
    }

    fn event(&mut self, event: Event, now: Moment) {
        let Event::Heard(feed) = event;
        let time = now.wall;
        let should_publish = matches!(feed, Feed::Closed(_));
        let entry = match feed {
            Feed::Started(run) => Entry::Started {
                time,
                opening: opening(&run),
            },
            Feed::Resumed(run) => Entry::Resumed {
                time,
                opening: opening(&run),
            },
            Feed::Datagram(datagram) => {
                self.written.datagrams += 1;
                Entry::Datagram(datagram)
            }
            Feed::Paused(closing) => {
                self.record_statistics(now, closing.run, closing.statistics);
                Entry::Paused {
                    time,
                    run: closing.run,
                }
            }
            Feed::Closed(closing) => {
                self.record_statistics(now, closing.run, closing.statistics);
                self.written.closed = Some(closing.run);
                Entry::Closed {
                    time,
                    run: closing.run,
                }
            }
        };
        self.write(&entry);
        if should_publish {
            self.publish();
        }
    }

    fn due(&self) -> Option<Instant> {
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, Cursor, Write};
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, PoisonError, mpsc};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};

    use super::{Output, Recording, RecordingError, attach, attach_on, start};
    use crate::adapter::{Adapter, CaptureAdapter, InterfaceAddress};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEvent, STATISTICS_INTERVAL, Statistics};
    use crate::capturing::{CaptureState, CaptureSystem, Command as CaptureCommand, RunNumber};
    use crate::datagram::{Datagram, Direction, Ports};
    use crate::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use crate::recording::{Entry, entries, first_line};
    use crate::service::Sink;
    use crate::service::tests::until;
    use crate::sniffer::{Parts, Sniffer};
    use crate::special::Registry;

    const THIS_PC: Ipv4Addr = Ipv4Addr::new(192, 168, 18, 17);
    const PATIENCE: Duration = STATISTICS_INTERVAL.saturating_mul(5);

    fn scratch() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "sniffer-recorder-{}-{}.recording",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn create(path: &str) -> io::Result<Box<dyn Write + Send>> {
        Ok(Box::new(fs::File::create_new(path)?))
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            Self(scratch())
        }

        fn path(&self) -> &str {
            self.0.to_str().expect("a path")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[derive(Clone, Default)]
    struct Pc {
        adapters: Arc<Mutex<Vec<Adapter>>>,
        watch: Arc<Mutex<Option<Sink<()>>>>,
        events: Arc<Mutex<Vec<CaptureEvent>>>,
        feed: Arc<Mutex<Option<Sink<CaptureEvent>>>>,
        refusal: Arc<Mutex<Option<String>>>,
    }

    impl Pc {
        fn with(events: Vec<CaptureEvent>) -> Self {
            let pc = Self::default();
            *lock(&pc.adapters) = vec![Adapter {
                name: "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}".to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                addresses: vec![InterfaceAddress {
                    address: THIS_PC,
                    network: AddressBlock::new(THIS_PC, 24).expect("a block"),
                }],
            }];
            *lock(&pc.events) = events;
            pc
        }

        fn failing(reason: &str) -> Self {
            let pc = Self::with(Vec::new());
            *lock(&pc.refusal) = Some(reason.to_owned());
            pc
        }

        fn feed(&self, event: CaptureEvent) -> bool {
            lock(&self.feed)
                .as_ref()
                .is_some_and(|sink| sink.deliver(event))
        }

        fn unplug(&self) {
            lock(&self.adapters).clear();
            if let Some(watch) = lock(&self.watch).as_ref() {
                watch.deliver(());
            }
        }
    }

    fn lock<T>(shared: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    impl CaptureSystem for Pc {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            Ok(Npcap {
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, String> {
            Ok(lock(&self.adapters).clone())
        }

        fn internet_address(&self) -> Option<IpAddr> {
            Some(IpAddr::V4(THIS_PC))
        }

        fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>> {
            *lock(&self.watch) = Some(changes);
            Some(Box::new(()))
        }

        fn open(
            &self,
            _adapter: &CaptureAdapter,
            events: Sink<CaptureEvent>,
            _special: Arc<Registry>,
        ) -> Result<(), String> {
            if let Some(reason) = lock(&self.refusal).clone() {
                return Err(reason);
            }
            *lock(&self.feed) = Some(events);
            for event in lock(&self.events).drain(..) {
                let _ = self.feed(event);
            }
            Ok(())
        }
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
            remote: Ipv4Addr::new(162, 159, 207, 0),
            local: THIS_PC,
            hardware: None,
            ports: Ports {
                local: 57_365,
                remote: 3478,
            },
            direction: Direction::Sent,
            bytes,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_534),
        }
    }

    fn engine(pc: &Pc) -> Sniffer {
        let sniffer = Sniffer::assemble(
            Parts {
                network: Arc::new(crate::network::Unplugged),
                lists: Arc::new(crate::lists::tests::Pc::offline("recorder")),
                lookups: Box::new(crate::lookups::Unplugged),
                folders: Err(crate::folders::FolderError(
                    "this test keeps no history".to_owned(),
                )),
                capture: Box::new(pc.clone()),
            },
            None,
        )
        .expect("the engine starts");
        assert!(until(&sniffer.changes, PATIENCE, || sniffer
            .capture
            .read(|capturing| capturing.npcap().is_some())));
        sniffer
    }

    fn recording(sniffer: &Sniffer, file: &File) -> Recording {
        let path = scratch();
        start(sniffer, path.to_str().expect("a path"), |_| {
            Ok(Box::new(file.clone()))
        })
        .expect("the recorder starts")
    }

    fn with_output(sniffer: &Sniffer, output: Output) -> Recording {
        Recording {
            recorder: attach(
                &sniffer.capture.commands(),
                sniffer.capture.view(),
                &sniffer.changes,
                output,
            )
            .expect("the recorder starts"),
            capture: sniffer.capture.commands(),
        }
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
                Entry::Note { .. } => "note",
                Entry::Statistics { .. } => "statistics",
                Entry::Ended { .. } => "ended",
            })
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn records_a_run_its_datagrams_and_a_note_in_order() {
        let pc = Pc::with(vec![
            CaptureEvent::Datagram(datagram(48)),
            CaptureEvent::Datagram(datagram(60)),
        ]);
        let sniffer = engine(&pc);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(sniffer.capture.send(CaptureCommand::start()));
        assert!(until(&sniffer.changes, PATIENCE, || recording
            .progress()
            .datagrams
            == 2));
        assert_eq!(recording.backlog(), 0);
        assert_eq!(recording.left_behind(), 0);
        recording.take_notes(Box::new(Cursor::new("friend left\n")));
        assert!(until(&sniffer.changes, PATIENCE, || recording
            .progress()
            .notes
            == 1));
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
        let pc = Pc::with(Vec::new());
        let sniffer = engine(&pc);
        assert!(sniffer.capture.send(CaptureCommand::start()));
        assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
            |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
        )));
        let file = File::default();
        let recording = recording(&sniffer, &file);
        pc.unplug();
        assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
            |capturing| matches!(capturing.state(), CaptureState::Paused { .. })
        )));
        let progress = recording.finish().expect("the recording finishes");
        assert_eq!(progress.closed, Some(RunNumber::of(1)));
        assert_eq!(
            kinds(&file.entries()),
            ["resumed", "paused", "closed", "ended"]
        );
    }

    #[test]
    fn writes_the_kernel_statistics_once_each_time_they_change() {
        let statistics = Statistics {
            received: 32,
            dropped: 0,
        };
        let pc = Pc::with(vec![
            CaptureEvent::Statistics(statistics),
            CaptureEvent::Datagram(datagram(48)),
        ]);
        let sniffer = engine(&pc);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(sniffer.capture.send(CaptureCommand::start()));
        assert!(until(&sniffer.changes, PATIENCE, || recording
            .progress()
            .datagrams
            == 1));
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
                run,
                statistics: found,
                ..
            } if *run == RunNumber::of(1) && *found == statistics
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
    fn publishes_its_progress_and_statistics_once_a_tick_while_datagrams_arrive() {
        let pc = Pc::with(Vec::new());
        let sniffer = engine(&pc);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(sniffer.capture.send(CaptureCommand::start()));
        assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
            |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
        )));
        let is_feeding = Arc::new(AtomicBool::new(true));
        let sent = Arc::new(AtomicU64::new(0));
        let feeder = pc.clone();
        let feeding = {
            let is_feeding = Arc::clone(&is_feeding);
            let sent = Arc::clone(&sent);
            thread::spawn(move || {
                let mut statistics = Statistics::default();
                while is_feeding.load(Ordering::Acquire) {
                    statistics.received += 1;
                    assert!(feeder.feed(CaptureEvent::Statistics(statistics)));
                    assert!(feeder.feed(CaptureEvent::Datagram(datagram(48))));
                    sent.fetch_add(1, Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(2));
                }
            })
        };
        let watched = STATISTICS_INTERVAL + STATISTICS_INTERVAL / 2;
        let deadline = Instant::now() + watched;
        let mut last = recording.progress().datagrams;
        let mut published = 0;
        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
            let datagrams = recording.progress().datagrams;
            if datagrams != last {
                published += 1;
                last = datagrams;
            }
        }
        is_feeding.store(false, Ordering::Release);
        feeding.join().expect("the feeder stops");
        let fed = sent.load(Ordering::Relaxed);
        assert!(fed > 10, "{fed}");
        assert!(until(&sniffer.changes, PATIENCE, || recording
            .progress()
            .datagrams
            == fed));
        let progress = recording.finish().expect("the recording finishes");
        assert_eq!(progress.datagrams, fed);
        assert_eq!(progress.closed, Some(RunNumber::of(1)));
        assert!(
            published <= 2,
            "{published} progress changes in {watched:?}"
        );
        let saved = file.entries();
        assert_eq!(
            saved
                .iter()
                .filter(|entry| matches!(entry, Entry::Datagram(_)))
                .count(),
            usize::try_from(fed).expect("a count")
        );
        let statistics = saved
            .iter()
            .filter(|entry| matches!(entry, Entry::Statistics { .. }))
            .count();
        assert!(
            statistics <= 3,
            "{statistics} statistics entries in {watched:?}"
        );
    }

    #[test]
    fn keeps_the_last_statistics_of_a_run_that_pauses_or_closes() {
        let statistics = Statistics {
            received: 32,
            dropped: 7,
        };
        for is_paused in [true, false] {
            let pc = Pc::with(Vec::new());
            let sniffer = engine(&pc);
            let file = File::default();
            let recording = recording(&sniffer, &file);
            assert!(sniffer.capture.send(CaptureCommand::start()));
            assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
                |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
            )));
            assert!(until(&sniffer.changes, PATIENCE, || pc
                .feed(CaptureEvent::Statistics(statistics))));
            assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
                |capturing| matches!(
                    capturing.state(),
                    CaptureState::Capturing {
                        statistics: Some(latest),
                        ..
                    } if *latest == statistics
                )
            )));
            if is_paused {
                pc.unplug();
                assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
                    |capturing| matches!(capturing.state(), CaptureState::Paused { .. })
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
                        run,
                        statistics: found,
                        ..
                    } if *run == RunNumber::of(1) && *found == statistics
                )),
                "{saved:?}"
            );
        }
    }

    #[test]
    fn records_a_capture_that_fails_to_open_as_a_run_that_closed() {
        let pc = Pc::failing("the adapter is gone");
        let sniffer = engine(&pc);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(sniffer.capture.send(CaptureCommand::start()));
        assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
            |capturing| matches!(capturing.state(), CaptureState::Failed { .. })
        )));
        let progress = recording.finish().expect("the recording finishes");
        assert_eq!(kinds(&file.entries()), ["started", "closed", "ended"]);
        assert_eq!(progress.closed, Some(RunNumber::of(1)));
    }

    #[test]
    fn pauses_a_run_that_fails_mid_capture_and_closes_it() {
        let pc = Pc::with(Vec::new());
        let sniffer = engine(&pc);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(sniffer.capture.send(CaptureCommand::start()));
        assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
            |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
        )));
        assert!(until(&sniffer.changes, PATIENCE, || pc.feed(
            CaptureEvent::Ended(crate::capture::CaptureEnd::Failed(
                crate::capture::CaptureFailure::Npcap("read error".to_owned())
            ))
        )));
        assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
            |capturing| matches!(capturing.state(), CaptureState::Failed { .. })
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
        let sniffer = engine(&Pc::with(Vec::new()));
        let path = Scratch::new();
        let output = Output::create(path.path(), create).expect("the file is created");
        assert!(path.0.exists());
        let refused = attach_on(
            thread::Builder::new().stack_size(1 << 50),
            &sniffer.capture.commands(),
            sniffer.capture.view(),
            &sniffer.changes,
            output,
        )
        .err()
        .expect("the thread cannot start");
        assert_eq!(refused.thread, "recorder");
        assert!(
            RecordingError::Start(refused)
                .to_string()
                .starts_with("Sniffer couldn't start its recorder thread: ")
        );
        assert!(!path.0.exists());
    }

    #[test]
    fn refuses_a_recording_when_the_capture_feed_is_gone() {
        let sniffer = engine(&Pc::with(Vec::new()));
        let capture = sniffer.capture.commands();
        let view = sniffer.capture.view();
        assert!(sniffer.capture.stop().is_ok());
        let path = Scratch::new();
        let output = Output::create(path.path(), create).expect("the file is created");
        let refused = attach(&capture, view, &sniffer.changes, output)
            .err()
            .expect("the capture feed is gone");
        assert_eq!(refused.thread, "recorder");
        assert!(refused.reason.contains("capture"), "{}", refused.reason);
        assert!(!path.0.exists());
    }

    #[test]
    fn the_first_line_reaches_the_disk_before_the_first_wake() {
        let sniffer = engine(&Pc::with(Vec::new()));
        let path = Scratch::new();
        let Gate {
            writer,
            is_flushed,
            opener,
            bytes,
        } = Gate::new();
        let started = Instant::now();
        let recording =
            start(&sniffer, path.path(), |_| Ok(Box::new(writer))).expect("the recorder starts");
        assert_eq!(is_flushed.recv_timeout(PATIENCE), Ok(()));
        let waited = started.elapsed();
        assert!(waited < STATISTICS_INTERVAL, "{waited:?}");
        assert_eq!(
            String::from_utf8(lock(&bytes).clone()).expect("text"),
            format!("{}\n", first_line())
        );
        assert_eq!(recording.progress().failure, None);
        let _ = opener.send(());
        let _ = recording.finish();
    }

    #[test]
    fn reports_a_recording_it_cannot_write_and_writes_nothing_after() {
        let header = format!("{}\n", first_line());
        for (room, note) in [(0, "friend left"), (header.len(), &*"long ".repeat(2000))] {
            let sniffer = engine(&Pc::with(Vec::new()));
            let full = Full::with_room(room);
            let recording = with_output(&sniffer, Output::new(scratch(), full.clone()));
            if room == 0 {
                assert!(until(&sniffer.changes, PATIENCE, || recording
                    .progress()
                    .failure
                    .is_some()));
            } else {
                assert!(until(&sniffer.changes, PATIENCE, || full.file.text() == header));
            }
            recording.take_notes(Box::new(Cursor::new(format!("{note}\n"))));
            assert!(until(&sniffer.changes, PATIENCE, || recording
                .progress()
                .notes
                == 1));
            assert_eq!(
                recording.finish().err().map(|error| error.to_string()),
                Some("Sniffer couldn't write the recording: the disk is full".to_owned())
            );
            assert_eq!(full.file.text().len(), room, "{room}");
        }
    }

    #[test]
    fn reports_a_recorder_that_panicked_as_a_failure() {
        let sniffer = engine(&Pc::with(Vec::new()));
        let recording = with_output(&sniffer, Output::new(scratch(), Panicking));
        let error = recording.finish().expect_err("the recorder panicked");
        assert!(matches!(error, RecordingError::Stopped(_)));
        assert_eq!(
            error.to_string(),
            "Sniffer's recorder service stopped: the disk vanished"
        );
    }

    #[test]
    fn saves_a_note_queued_just_before_it_finishes() {
        let sniffer = engine(&Pc::with(Vec::new()));
        let file = File::default();
        let recording = recording(&sniffer, &file);
        recording.take_notes(Box::new(Cursor::new("friend left\n")));
        assert!(until(&sniffer.changes, PATIENCE, || recording
            .progress()
            .notes
            == 1));
        assert!(recording.finish().is_ok());
        assert_eq!(kinds(&file.entries()), ["note", "ended"]);
        assert!(file.entries().iter().any(
            |entry| matches!(entry, Entry::Note { note, .. } if note.to_string() == "friend left")
        ));
    }

    #[test]
    fn reports_a_note_it_cannot_read_and_still_closes_the_run() {
        let pc = Pc::with(Vec::new());
        let sniffer = engine(&pc);
        let file = File::default();
        let recording = recording(&sniffer, &file);
        assert!(sniffer.capture.send(CaptureCommand::start()));
        assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
            |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
        )));
        recording.take_notes(Box::new(io::BufReader::new(Unreadable)));
        assert!(
            until(&sniffer.changes, PATIENCE, || recording
                .progress()
                .failure
                .is_some()),
            "the recorder never learned the notes could not be read"
        );
        assert_eq!(
            recording.progress().failure.as_deref(),
            Some("Sniffer couldn't read a note: the console is gone")
        );
        let error = recording.finish().expect_err("the notes could not be read");
        assert_eq!(
            error.to_string(),
            "Sniffer couldn't read a note: the console is gone"
        );
        assert_eq!(kinds(&file.entries()), ["started", "closed", "ended"]);
    }
}
