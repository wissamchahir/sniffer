#[cfg(test)]
mod tests;

use std::fmt;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::mpsc;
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
pub struct RecordingFailure {
    pub reason: Message,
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
    Create {
        path: String,
        kind: io::ErrorKind,
        reason: Message,
    },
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Feed(Feed),
    Syn(Syn),
}

#[derive(Debug)]
struct Output {
    path: PathBuf,
    is_kept: bool,
    state: OutputState,
}

enum OutputState {
    Writing(BufWriter<Box<dyn Write + Send>>),
    Failed(RecordingFailure),
}

impl fmt::Debug for OutputState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutputState")
            .finish_non_exhaustive()
    }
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

    fn writer(&mut self) -> Option<&mut BufWriter<Box<dyn Write + Send>>> {
        match &mut self.state {
            OutputState::Writing(writer) => Some(writer),
            OutputState::Failed(..) => None,
        }
    }

    fn write(&mut self, line: &dyn fmt::Display) -> Option<io::Result<()>> {
        self.writer().map(|writer| writeln!(writer, "{line}"))
    }

    fn flush(&mut self) -> Option<io::Result<()>> {
        self.writer().map(Write::flush)
    }

    fn keep(&mut self) {
        if self.writer().is_some() {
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
            if let Some(writer) = self.writer() {
                *writer = BufWriter::new(Box::new(io::sink()));
            }
            drop(fs::remove_file(&self.path));
        }
    }
}

#[derive(Debug)]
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

#[derive(Debug)]
pub struct Recorder {
    progress: Publisher<Progress>,
    written: Written,
    output: Output,
    capture: View<Capturing>,
    open_run: Option<OpenRun>,
    next_save: Option<Instant>,
    has_joined: bool,
}

#[derive(Debug)]
pub struct Recording {
    recorder: Handle<Recorder>,
    capture: Commands<CaptureService>,
}

struct CaptureLink {
    commands: Commands<CaptureService>,
    view: View<Capturing>,
}

impl CaptureLink {
    fn of(capture: &Handle<CaptureService>) -> Self {
        Self {
            commands: capture.commands(),
            view: capture.view(),
        }
    }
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
        Note::new(text).is_some_and(|note| self.recorder.has_sent(note))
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
            is_settled
                .recv_timeout(STATISTICS_INTERVAL)
                .unwrap_or_default();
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
        capture: CaptureLink,
    ) -> Self {
        let CaptureLink { commands, view } = capture;
        let has_joined = commands.has_subscribed(Subscription::Feed(
            mailbox.sink_reserving_room(Event::Feed, Feed::is_run_letter),
        )) && commands.has_subscribed(Subscription::Syns(
            mailbox.sink_reserving_room(Event::Syn, |_: &Syn| false),
        ));
        Self {
            progress,
            written: Written::default(),
            output,
            capture: view,
            open_run: None,
            next_save: None,
            has_joined,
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

    fn record(&mut self, entry: &Entry) {
        if self.write(entry) {
            self.written.count(entry);
        }
    }

    fn fail(&mut self, error: &io::Error) {
        let failure = RecordingFailure {
            reason: Message::new(error.to_string()),
        };
        self.output.fail(failure);
        self.publish();
    }

    fn publish(&mut self) {
        let progress = Progress {
            datagrams: self.written.datagrams,
            notes: self.written.notes,
            closed: self.written.closed,
            failure: self.output.failure().cloned(),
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
            self.record(&Entry::Statistics {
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
        self.record(&entry);
        if should_publish {
            self.publish();
        }
    }
}

impl Service for Recorder {
    type Command = Note;
    type Event = Event;
    type State = Progress;

    const THREAD: &str = "recorder";

    fn begin(&mut self, now: Moment) {
        self.write(&first_line());
        self.flush();
        if self.has_joined {
            self.output.keep();
        }
        self.next_save = now.instant.checked_add(STATISTICS_INTERVAL);
    }

    fn command(&mut self, note: Note, now: Moment) {
        self.record(&Entry::Note {
            time: now.wall,
            note,
        });
        self.publish();
    }

    fn event(&mut self, event: Event, now: Moment) {
        match event {
            Event::Feed(feed) => self.hear(feed, now),
            Event::Syn(syn) => self.record(&Entry::Syn(syn)),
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
        self.record(&Entry::Ended { time: now.wall });
        self.flush();
    }
}

pub(crate) fn start(
    capture: &Handle<CaptureService>,
    changes: &Changes,
    path: &str,
    create: impl FnOnce(&str) -> io::Result<Box<dyn Write + Send>>,
) -> Result<Recording, RecordingError> {
    let output = Output::create(path, create).map_err(|error| RecordingError::Create {
        path: path.to_owned(),
        kind: error.kind(),
        reason: Message::new(error.to_string()),
    })?;
    let recorder =
        attach(CaptureLink::of(capture), changes, output).map_err(RecordingError::Start)?;
    Ok(Recording {
        recorder,
        capture: capture.commands(),
    })
}

fn attach(
    capture: CaptureLink,
    changes: &Changes,
    output: Output,
) -> Result<Handle<Recorder>, StartError> {
    attach_on(
        thread::Builder::new().name(Recorder::THREAD.to_owned()),
        capture,
        changes,
        output,
    )
}

fn attach_on(
    thread: thread::Builder,
    capture: CaptureLink,
    changes: &Changes,
    output: Output,
) -> Result<Handle<Recorder>, StartError> {
    let mut has_joined = false;
    let handle = service::start_on(thread, Progress::default(), changes, |progress, mailbox| {
        let recorder = Recorder::new(progress, &mailbox, output, capture);
        has_joined = recorder.has_joined;
        recorder
    })?;
    if has_joined {
        return Ok(handle);
    }
    drop(handle.stop());
    Err(StartError {
        thread: Recorder::THREAD.to_owned(),
        failure: StartFailure::FeedRefused,
    })
}
