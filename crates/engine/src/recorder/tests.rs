use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use std::{fs, panic};

use super::{
    CaptureLink, Event, Output, Progress, Recorder, Recording, RecordingError, RecordingFailure,
    Written, attach, attach_on,
};
use crate::adapter::{CaptureAdapter, Origin};
use crate::block::Subnet;
use crate::capture::{Conclusion, Fault, NpcapError, Observation, STATISTICS_INTERVAL, Statistics};
use crate::capturing::{CaptureService, CaptureState, Capturing, Closing, Feed, Run, RunNumber};
use crate::datagram::{Datagram, Ports, Syn};
use crate::lock::Recovered as _;
use crate::message::Message;
use crate::recording::{Entry, RunStatistics, Runs, entries, first_line};
use crate::service::{
    self, Cause, Changes, FinishError, Handle, Moment, Service as _, StartFailure, Stopped,
    publishing,
};
use crate::sniffer::Sniffer;
use crate::special::Registry;
use crate::test_support;
use crate::test_support::after_epoch;
use crate::test_support::{ManualClock, Opening, Scratch, TestCapture, TestEngine};
use crate::test_support::{has_started, until};

const PATIENCE: Duration = test_support::PATIENCE;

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
            self.flushed.send(()).unwrap_or_default();
            self.gate.recv_timeout(PATIENCE).unwrap_or_default();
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
        panic::panic_any("the disk vanished")
    }
}

fn create(path: &str) -> io::Result<Box<dyn Write + Send>> {
    Ok(Box::new(fs::File::create_new(path)?))
}

fn scratch_file() -> PathBuf {
    Scratch::new().path().join("recording")
}

fn delivering(events: Vec<Observation>) -> TestCapture {
    TestCapture::with(vec![test_support::wi_fi()], Opening::Delivers(events))
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().recovered()
}

fn datagram(bytes: u16) -> Datagram {
    Datagram {
        ports: Ports {
            local: 57_365,
            remote: 3478,
        },
        bytes,
        time: after_epoch(Duration::from_secs(1_793_999_534)),
        ..Datagram::sample(Ipv4Addr::new(162, 159, 207, 0).into())
    }
}

fn syn(remote: Ipv4Addr) -> Syn {
    Syn {
        ports: Ports {
            local: 6672,
            remote: 50_000,
        },
        time: after_epoch(Duration::from_secs(1_793_999_535)),
        ..Syn::sample(remote.into())
    }
}

fn ipv6_datagram() -> Datagram {
    Datagram {
        local: "fd00::17".parse::<Ipv6Addr>().expect("an address").into(),
        ..Datagram::sample(
            "2606:4700:4700::1111"
                .parse::<Ipv6Addr>()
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
            network: Subnet::try_from("192.168.137.0/24").expect("a block"),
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
    assert!(has_woken(recording));
    recording.progress()
}

fn has_woken(recording: &Recording) -> bool {
    recording.recorder.has_flushed() && recording.recorder.has_flushed()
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
        Observation::Datagram(datagram(48)),
        Observation::Datagram(ipv6_datagram()),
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
        Observation::Syn(syn(peer)),
        Observation::Datagram(datagram(48)),
        Observation::Syn(syn(peer)),
        Observation::Syn(syn(Ipv4Addr::new(74, 125, 250, 130))),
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
        Observation::Datagram(datagram(48)),
        Observation::Datagram(datagram(60)),
    ]);
    let clock = ManualClock::default();
    let sniffer = engine_on(&computer, &clock);
    let file = File::default();
    let recording = recording(&sniffer, &file);
    assert!(has_started(&sniffer));
    assert_eq!(saved(&sniffer, &recording, &clock, 2).datagrams, 2);
    assert_eq!(recording.backlog(), 0);
    assert_eq!(recording.left_behind(), 0);
    assert!(recording.note("friend left"));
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
        Observation::Statistics(statistics),
        Observation::Datagram(datagram(48)),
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
        .has_delivered(0, Observation::Statistics(first))));
    assert_eq!(saved(&sniffer, &recording, &clock, 0).datagrams, 0);
    assert_eq!(statistics_rows(), 1);
    assert!(computer.has_delivered(0, Observation::Datagram(datagram(48))));
    assert_eq!(saved(&sniffer, &recording, &clock, 1).datagrams, 1);
    assert_eq!(statistics_rows(), 1);
    assert!(computer.has_delivered(0, Observation::Statistics(second)));
    assert_eq!(saved(&sniffer, &recording, &clock, 1).datagrams, 1);
    assert_eq!(statistics_rows(), 2);
    assert!(computer.has_delivered(0, Observation::Statistics(second)));
    assert_eq!(saved(&sniffer, &recording, &clock, 1).datagrams, 1);
    assert_eq!(statistics_rows(), 2);
    let progress = recording.finish().expect("the recording finishes");
    assert_eq!(progress.closed, Some(RunNumber::of(1)));
    let saved = file.entries();
    for statistics in [first, second] {
        assert!(
            saved.iter().any(|entry| matches!(
                entry,
                Entry::Statistics {
                    statistics: found,
                    ..
                } if found.run == RunNumber::of(1) && found.statistics == statistics
            )),
            "{statistics:?}"
        );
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
                .has_delivered(0, Observation::Statistics(statistics))));
            assert!(computer.has_delivered(0, Observation::Datagram(datagram(48))));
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

fn finished_after_statistics(statistics: Statistics, is_paused: bool) -> Vec<Entry> {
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
        .has_delivered(0, Observation::Statistics(statistics))));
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
    file.entries()
}

fn has_statistics_of_run_one(saved: &[Entry], statistics: Statistics) -> bool {
    saved.iter().any(|entry| {
        matches!(
            entry,
            Entry::Statistics {
                statistics: found,
                ..
            } if found.run == RunNumber::of(1) && found.statistics == statistics
        )
    })
}

#[test]
fn keeps_the_last_statistics_of_a_run_that_pauses() {
    let statistics = Statistics {
        received: 32,
        dropped: 7,
    };
    let saved = finished_after_statistics(statistics, true);
    let kinds = kinds(&saved);
    let position = |kind: &str| kinds.iter().position(|found| found == kind);
    assert!(
        position("statistics").is_some() && position("statistics") < position("paused"),
        "{kinds:?}"
    );
    assert!(position("paused").is_some(), "{kinds:?}");
    assert!(has_statistics_of_run_one(&saved, statistics), "{saved:?}");
}

#[test]
fn keeps_the_last_statistics_of_a_run_that_closes() {
    let statistics = Statistics {
        received: 32,
        dropped: 7,
    };
    let saved = finished_after_statistics(statistics, false);
    let kinds = kinds(&saved);
    let position = |kind: &str| kinds.iter().position(|found| found == kind);
    assert!(position("paused").is_none(), "{kinds:?}");
    assert!(
        position("statistics").is_some() && position("statistics") < position("closed"),
        "{kinds:?}"
    );
    assert!(has_statistics_of_run_one(&saved, statistics), "{saved:?}");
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
        wall: after_epoch(Duration::from_secs(1_794_000_000)),
    };
    let changes = Changes::default();
    let file = File::default();
    let mut recorder = Recorder {
        progress: publishing(Progress::default(), &changes),
        written: Written::default(),
        output: Output::new(scratch_file(), file.clone()),
        capture: publishing(Capturing::default(), &changes).view(),
        open_run: None,
        next_save: None,
        has_joined: true,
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
        Observation::Ended(Conclusion::Failed(Fault::Npcap(NpcapError::Said(
            Message::new("read error")
        ))))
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
        CaptureLink::of(&capture),
        &changes,
        output,
    )
    .expect_err("the thread cannot start");
    assert_eq!(refused.thread, "recorder");
    assert!(!path.exists());
}

#[test]
fn refuses_a_recording_when_the_capture_feed_is_gone() {
    let changes = Changes::default();
    let running = bare_capture(&changes);
    let capture = CaptureLink::of(&running);
    assert_eq!(running.finish(), Ok(()));
    let scratch = Scratch::new();
    let path = scratch.path().join("recording");
    let output =
        Output::create(path.to_str().expect("a path"), create).expect("the file is created");
    let refused =
        attach(capture, &Changes::default(), output).expect_err("the capture feed is gone");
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
    opener.send(()).unwrap_or_default();
    drop(recording.finish());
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
        RecordingError::Failed(RecordingFailure { reason })
            if reason.text() == "the disk is full"
    ));
    assert_eq!(full.file.text(), "");

    let short_sniffer = engine(&TestCapture::opened());
    let short_full = Full::with_room(header.len());
    let short_recording = writing_to(&short_sniffer, short_full.clone());
    assert!(short_recording.note(&"long ".repeat(2000)));
    assert!(until(&short_sniffer, || short_recording
        .progress()
        .failure
        .is_some()));
    assert_eq!(short_recording.progress().notes, 0);
    let short_error = short_recording.finish().expect_err("the disk is full");
    assert!(matches!(
        short_error,
        RecordingError::Failed(RecordingFailure { reason })
            if reason.text() == "the disk is full"
    ));
    assert_eq!(short_full.file.text(), header);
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
        &error,
        RecordingError::Stopped(stopped)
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
    opener.send(()).unwrap_or_default();
    let progress = finished
        .join()
        .expect("the finish thread answers")
        .expect("the recording finishes");
    assert_eq!(progress.notes, 1);
    let saved = lock(&bytes).clone();
    let saved_entries = entries(saved.as_slice())
        .map_while(Result::ok)
        .collect::<Vec<Entry>>();
    assert_eq!(kinds(&saved_entries), ["note", "ended"]);
    assert!(saved_entries.iter().any(
        |entry| matches!(entry, Entry::Note { note, .. } if note.to_string() == "friend left")
    ));
}

#[test]
fn prints_an_output_without_what_it_writes() {
    let output = Output::new("recording", Vec::new());
    assert_eq!(
        format!("{output:?}"),
        "Output { path: \"recording\", is_kept: false, state: OutputState { .. } }"
    );
}
