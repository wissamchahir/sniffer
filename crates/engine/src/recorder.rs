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
mod tests;
