use std::io::{self, Write};
use std::net::IpAddr::V4;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, SystemTime};
use std::{fs, panic, thread};

use sniffer_engine::adapter::Choice;
use sniffer_engine::capture::{Fault, NpcapError, Observation};
use sniffer_engine::capturing::RunNumber;
use sniffer_engine::datagram::{Datagram, Fragmentation, Header, Ports, Syn};
use sniffer_engine::message::Message;
use sniffer_engine::recording::Entry;
use sniffer_engine::service::{Changes, Doorbell};
use sniffer_engine::sniffer::{Need, Parts, Readiness, Sniffer};
use sniffer_engine::test_support::{
    INTERNET_PEER, PATIENCE, THIS_COMPUTER, after_epoch, hold_capture_at_its_next_feed,
    recorded_computer, until, waiting_outside,
};

use super::record_to;
use crate::command::run;
use crate::recording;
use crate::test_support::{
    self, Opening, Recording, Scratch, TestCapture, run_creating, run_without_engine, wi_fi,
};

const FLOOD: usize = 33_000;

#[derive(Clone)]
struct Shown {
    bytes: Arc<Mutex<Vec<u8>>>,
    doorbell: Doorbell,
}

impl Write for Shown {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes
            .lock()
            .ok()
            .ok_or_else(|| io::Error::other("the output is poisoned"))?
            .extend_from_slice(bytes);
        self.doorbell.ring();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Shown {
    fn text(&self) -> String {
        String::from_utf8(self.bytes.lock().expect("the output").clone()).expect("text")
    }
}

struct Held {
    bytes: Arc<Mutex<Vec<u8>>>,
    is_first_flush: bool,
    flushed: mpsc::Sender<()>,
    gate: mpsc::Receiver<()>,
}

impl Write for Held {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes
            .lock()
            .ok()
            .ok_or_else(|| io::Error::other("the recording is poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.is_first_flush {
            self.is_first_flush = false;
            self.flushed.send(()).unwrap_or_default();
            waiting_outside(|| self.gate.recv_timeout(PATIENCE)).unwrap_or_default();
        }
        Ok(())
    }
}

struct Panicking {
    writes: usize,
}

impl Write for Panicking {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes = self.writes.saturating_add(1);
        if self.writes > 1 {
            panic::panic_any("the disk vanished");
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn datagram() -> Datagram {
    Datagram {
        ports: Ports {
            local: 50_000,
            remote: 3478,
        },
        bytes: 48,
        header: Some(Header {
            hop_limit: 128,
            differentiated_services: 0,
            congestion: 0,
            fragmentation: Some(Fragmentation {
                is_forbidden: false,
                has_zero_identification: false,
            }),
        }),
        time: after_epoch(Duration::from_secs(1_793_999_534)),
        ..Datagram::sample(INTERNET_PEER.into())
    }
}

#[test]
fn records_every_field_of_a_real_capture_and_the_analyser_reports_them() {
    let mut events: Vec<Observation> = recorded_computer()
        .expect("the real capture")
        .into_iter()
        .map(Observation::Datagram)
        .collect();
    events.insert(
        2,
        Observation::Syn(Syn {
            local: THIS_COMPUTER.into(),
            ports: Ports {
                local: 6672,
                remote: 50_000,
            },
            time: SystemTime::UNIX_EPOCH + Duration::new(1_793_999_534, 200_000_000),
            ..Syn::sample(Ipv4Addr::new(162, 159, 207, 0).into())
        }),
    );
    let recording = Recording::new();
    let outcome = run_creating(
        &["record", recording.path(), "--for", "1"],
        move || {
            test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(events.clone()),
            ))
            .parts()
        },
        "",
        recording::create,
    );
    assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
    let saved = fs::read_to_string(&recording.file).expect("the recording");
    for line in [
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 02:00:00:00:00:01 128 0 0 -",
        "1793999534.145557 received 192.168.1.17:57365 162.159.207.0:3478 60 02:00:00:00:00:02 58 0 0 D",
        "1793999535.462815 received 192.168.1.17:52594 74.125.250.129:19302 60 02:00:00:00:00:02 51 0 0 Z",
        "1793999534.200000 syn 192.168.1.17:6672 162.159.207.0:50000 -",
    ] {
        assert!(
            saved.lines().any(|written| written == line),
            "{line}\n{saved}"
        );
    }
    let analysed = run_without_engine(&["analyse", recording.path()]);
    assert_eq!((analysed.code, analysed.errors.as_str()), (0, ""));
    for expected in [
        "### Peer 1: 162.159.207.0, ",
        "- Sent hop limits: 128 x 4\n",
        "- Received hop limits: 58 x 4\n",
        "- Received Don't Fragment: set x 4\n",
        "- Received identification: not zero x 4\n",
        "- TCP SYN to the console: 1, first at 0.062357 s\n",
        "### Peer 2: 74.125.250.129, ",
        "- Sent hop limits: 128 x 8\n",
        "- Received hop limits: 51 x 4, 52 x 4\n",
        "- Received Don't Fragment: clear x 8\n",
        "- Received identification: zero x 8\n",
        "- TCP SYN to the console: none\n",
    ] {
        assert!(
            analysed.output.contains(expected),
            "{expected}\n{}",
            analysed.output
        );
    }
}

#[test]
fn records_a_capture_and_a_typed_note_to_a_new_file() {
    let recording = Recording::new();
    let outcome = run_creating(
        &["record", recording.path(), "--for", "1"],
        || {
            test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(vec![Observation::Datagram(datagram())]),
            ))
            .parts()
        },
        "friend left\n\n",
        recording::create,
    );
    assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
    assert!(
        outcome
            .output
            .contains(&format!("Recording to {}: ", recording.path())),
        "{}",
        outcome.output
    );
    assert!(outcome.output.ends_with(&format!(
        "\nSaved 1 packet and 1 note to {}.\n",
        recording.path()
    )));
    let saved = recording.entries();
    assert!(saved.contains(&Entry::Datagram(datagram())));
    assert!(saved.iter().any(
        |entry| matches!(entry, Entry::Note { note, .. } if note.to_string() == "friend left")
    ));
    assert!(matches!(
        saved.first(),
        Some(Entry::Started { .. } | Entry::Note { .. })
    ));
    assert!(matches!(
        saved.get(saved.len().saturating_sub(2)..),
        Some([Entry::Closed { .. }, Entry::Ended { .. }])
    ));
}

fn from_device(remote: &str, hardware: [u8; 6]) -> Observation {
    Observation::Datagram(Datagram {
        sender_hardware: Some(hardware),
        local_hardware: Some(hardware),
        time: after_epoch(Duration::from_secs(1_793_999_534)),
        ..Datagram::sample(remote.parse().expect("an address"))
    })
}

fn parts_with(scratch: Scratch, events: Vec<Observation>) -> impl Fn() -> Parts + Send + 'static {
    move || {
        test_support::engine(TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(events.clone()),
        ))
        .keeping(&scratch)
        .parts()
    }
}

#[test]
fn records_only_the_chosen_devices_packets() {
    let scratch = Scratch::new();
    let sony = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
    let phone = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let chosen = run_creating(
        &["choose", "--device", "28:6F:B9:01:02:03"],
        parts_with(scratch.clone(), Vec::new()),
        "",
        recording::create,
    );
    assert_eq!(chosen.code, 0, "{}", chosen.errors);
    let recording = Recording::new();
    let outcome = run_creating(
        &["record", recording.path(), "--for", "1"],
        parts_with(
            scratch,
            vec![
                from_device("74.125.250.129", sony),
                from_device("203.0.113.9", phone),
            ],
        ),
        "",
        recording::create,
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    assert!(
        outcome
            .output
            .contains("1 packet from other devices left out"),
        "{}",
        outcome.output
    );
    let saved = recording.entries();
    let packets: Vec<_> = saved
        .iter()
        .filter_map(|entry| match entry {
            Entry::Datagram(datagram) => Some(datagram.remote),
            Entry::Started { .. }
            | Entry::Resumed { .. }
            | Entry::Paused { .. }
            | Entry::Closed { .. }
            | Entry::Syn(_)
            | Entry::Note { .. }
            | Entry::Statistics { .. }
            | Entry::Ended { .. } => None,
        })
        .collect();
    assert_eq!(packets, [V4(INTERNET_PEER)]);
}

#[test]
fn records_the_pause_and_resume_you_type() {
    let recording = Recording::new();
    let outcome = run_creating(
        &["record", recording.path(), "--for", "1"],
        || {
            test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .parts()
        },
        "pause\nresume\n",
        recording::create,
    );
    assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
    let saved = recording.entries();
    assert!(
        saved
            .iter()
            .any(|entry| matches!(entry, Entry::Paused { run, .. } if *run == RunNumber::of(1)))
    );
    assert!(saved.iter().any(|entry| matches!(
        entry,
        Entry::Resumed { opening, .. } if opening.run == RunNumber::of(2)
    )));
    let paused = saved
        .iter()
        .position(|entry| matches!(entry, Entry::Paused { .. }))
        .expect("a paused line");
    let resumed = saved
        .iter()
        .position(|entry| matches!(entry, Entry::Resumed { .. }))
        .expect("a resumed line");
    assert!(paused < resumed, "{saved:?}");
}

#[test]
fn never_overwrites_a_file_and_opens_no_capture_for_it() {
    let recording = Recording::new();
    fs::write(&recording.file, "an evening's recording").expect("the file is written");
    let outcome = run_creating(
        &["record", recording.path()],
        || test_support::engine(TestCapture::with(vec![wi_fi()], Opening::Panics)).parts(),
        "",
        recording::create,
    );
    assert_eq!(outcome.code, 1);
    assert_eq!(
        outcome.errors,
        format!(
            "Sniffer couldn't create {}: the file already exists, so name a file that doesn't exist yet\n",
            recording.path()
        )
    );
    assert_eq!(
        fs::read_to_string(&recording.file).expect("the file"),
        "an evening's recording"
    );
}

#[test]
fn needs_the_file_to_record_to() {
    for arguments in [&["record"][..], &["record", "--for", "10"]] {
        let outcome = run_without_engine(arguments);
        assert_eq!(outcome.code, 2, "{arguments:?}: {}", outcome.errors);
        assert!(
            outcome
                .errors
                .starts_with("record takes one new file to record to.\nUsage: sniffer record FILE"),
            "{arguments:?}: {}",
            outcome.errors
        );
    }
}

#[test]
fn ends_with_the_capture_when_it_fails() {
    let recording = Recording::new();
    let outcome = run_creating(
        &["record", recording.path(), "--for", "5"],
        || {
            test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Fails(Fault::Npcap(NpcapError::Said(Message::new(
                    "the adapter is gone",
                )))),
            ))
            .parts()
        },
        "",
        recording::create,
    );
    assert_eq!(outcome.code, 1);
    let saved = recording.entries();
    assert!(
        matches!(
            saved.as_slice(),
            [
                Entry::Started { .. },
                Entry::Paused { .. },
                Entry::Closed { .. },
                Entry::Ended { .. }
            ]
        ),
        "{saved:?}"
    );
}

#[test]
fn closes_a_run_that_paused_before_the_end() {
    let recording = Recording::new();
    let outcome = run_creating(
        &["record", recording.path(), "--for", "1"],
        || {
            test_support::engine(TestCapture::with(vec![wi_fi()], Opening::Lists(Vec::new())))
                .parts()
        },
        "",
        recording::create,
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    let saved = recording.entries();
    assert!(matches!(
        saved.get(saved.len().saturating_sub(2)..),
        Some([Entry::Closed { .. }, Entry::Ended { .. }])
    ));
}

#[test]
fn saves_every_packet_the_capture_delivered() {
    let recording = Recording::new();
    let outcome = run_creating(
        &["record", recording.path(), "--for", "1"],
        || {
            test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(vec![Observation::Datagram(datagram()); 50]),
            ))
            .parts()
        },
        "",
        recording::create,
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    let saved = recording.entries();
    assert_eq!(
        saved
            .iter()
            .filter(|entry| matches!(entry, Entry::Datagram(_)))
            .count(),
        50
    );
    assert!(matches!(saved.first(), Some(Entry::Started { .. })));
    assert!(matches!(
        saved.get(saved.len().saturating_sub(2)..),
        Some([Entry::Closed { .. }, Entry::Ended { .. }])
    ));
    assert!(outcome.output.ends_with(&format!(
        "\nSaved 50 packets and 0 notes to {}.\n",
        recording.path()
    )));
}

#[test]
fn says_when_the_capture_service_left_packets_behind() {
    let computer = TestCapture::with(vec![wi_fi()], Opening::Holds);
    let sniffer = Sniffer::assemble(test_support::engine(computer.clone()).parts(), None)
        .expect("the Sniffer starts");
    assert_eq!(
        sniffer.ready(
            &[Need::Started(Some(Choice::Automatic))],
            None,
            &test_support::is_never_interrupted
        ),
        Readiness::Ready
    );
    assert_eq!(
        sniffer.capture().state.live_run().map(|run| run.number),
        Some(RunNumber::of(1))
    );
    let held =
        hold_capture_at_its_next_feed(&sniffer).expect("the capture service takes the subscriber");
    held.entered
        .recv()
        .expect("the capture service reaches the subscriber");
    let mut sent = 0_u64;
    while sniffer.left_behind() == 0 {
        assert!(computer.has_delivered(0, Observation::Datagram(datagram())));
        sent = sent.saturating_add(1);
    }
    let left_behind = sniffer.left_behind();
    held.release
        .send(())
        .expect("the capture service is released");
    let drained = sent.saturating_sub(1);
    assert!(test_support::until_true(&sniffer, || sniffer
        .handled()
        .total()
        == drained));
    let recording = Recording::new();
    let path = recording.path().to_owned();
    let host = test_support::host();
    let mut output = Vec::new();
    record_to(
        &sniffer,
        &path,
        Some(&Choice::Automatic),
        Some(Duration::ZERO),
        &mut output,
        &host,
    )
    .expect("the recording finishes");
    assert_eq!(sniffer.stop(), Ok(()));
    let text = String::from_utf8(output).expect("the output is text");
    assert_eq!(left_behind, 1);
    assert_eq!(
        text.matches(", leaving 1 packet behind").count(),
        2,
        "{text}"
    );
    let saved = text
        .lines()
        .find(|line| line.starts_with("Saved "))
        .expect("a saved line");
    assert!(saved.contains(", leaving 1 packet behind"), "{saved}");
}

#[test]
fn says_when_packets_were_left_behind() {
    let (flushed, is_flushed) = mpsc::channel();
    let (opener, gate) = mpsc::channel();
    let (reporter, is_reported) = mpsc::channel();
    let changes = Changes::default();
    let computer = TestCapture {
        opening_reporter: Some(Arc::new(Mutex::new(reporter))),
        doorbell: Some(changes.doorbell()),
        ..TestCapture::with(vec![wi_fi()], Opening::Holds)
    };
    let feeding = computer.clone();
    let shown = Shown {
        bytes: Arc::default(),
        doorbell: changes.doorbell(),
    };
    let console = shown.clone();
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let recording = Recording::new();
    let path = recording.path().to_owned();
    let (ended, ending) = mpsc::channel();
    let command = thread::spawn(move || {
        let parts = move || test_support::engine(feeding.clone()).parts();
        let gate_slot = Mutex::new(Some(gate));
        let flushed_slot = Mutex::new(Some(flushed));
        let create = move |_path: &str| -> io::Result<Box<dyn Write + Send>> {
            Ok(Box::new(Held {
                bytes: Arc::clone(&bytes),
                is_first_flush: true,
                flushed: flushed_slot
                    .lock()
                    .expect("the flush")
                    .take()
                    .expect("one flush"),
                gate: gate_slot
                    .lock()
                    .expect("the gate")
                    .take()
                    .expect("one gate"),
            }))
        };
        let host = test_support::host().assembling(&parts).creating(&create);
        let arguments = vec![
            "record".to_owned(),
            path,
            "--for".to_owned(),
            "3".to_owned(),
        ];
        let mut output = console;
        let mut errors = Vec::new();
        let code = run(&arguments, &mut output, &mut errors, &host);
        drop(ended.send((
            code,
            String::from_utf8(errors).expect("the errors are text"),
        )));
    });
    assert_eq!(is_flushed.recv_timeout(PATIENCE), Ok(()));
    assert_eq!(is_reported.recv_timeout(PATIENCE), Ok(()));
    assert!(until(&changes, || computer.open_count() > 0));
    assert_eq!(computer.open_count(), 1);
    for _ in 0..FLOOD {
        assert!(computer.has_delivered(0, Observation::Datagram(datagram())));
    }
    for _ in 0..FLOOD {
        assert!(computer.has_delivered(0, Observation::Datagram(datagram())));
    }
    assert!(until(&changes, || shown.text().contains("leaving ")));
    assert_eq!(opener.send(()), Ok(()));
    let (code, errors) = ending
        .recv_timeout(PATIENCE)
        .expect("the command ends in time");
    assert_eq!((code, errors.as_str()), (0, ""));
    command.join().expect("the command thread ends");
    let text = shown.text();
    let frames: Vec<&str> = text.split("\n\n").collect();
    assert!(frames.len() > 1, "{text}");
    assert!(
        frames
            .iter()
            .skip(1)
            .any(|frame| frame.contains("leaving ") && frame.contains(" behind.")),
        "{text}"
    );
    let saved = text
        .lines()
        .find(|line| line.starts_with("Saved "))
        .expect("a saved line");
    let left_behind = saved
        .split("leaving ")
        .nth(1)
        .and_then(|clause| clause.split(' ').next())
        .and_then(|count| count.parse::<u64>().ok())
        .expect("the saved line names the packets left behind");
    assert!(left_behind > 0, "{saved}");
}

fn panic_to_write(path: &str) -> io::Result<Box<dyn Write + Send>> {
    fs::File::create(path)?;
    Ok(Box::new(Panicking { writes: 0 }))
}

#[test]
fn says_when_the_recorder_thread_panicked() {
    let recording = Recording::new();
    let outcome = run_creating(
        &["record", recording.path(), "--for", "0"],
        || {
            test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .parts()
        },
        "",
        panic_to_write,
    );
    assert_eq!(
        (outcome.code, outcome.errors.as_str()),
        (1, "Sniffer's recorder service stopped: the disk vanished\n")
    );
}

#[test]
fn says_when_the_recording_could_not_be_saved() {
    for seconds in ["0", "3"] {
        let outcome = run_creating(
            &["record", "full.recording", "--for", seconds],
            || {
                test_support::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![Observation::Datagram(datagram())]),
                ))
                .parts()
            },
            "",
            |_| Ok(Box::new(<&mut [u8]>::default())),
        );
        assert_eq!(
            (outcome.code, outcome.errors.as_str()),
            (
                1,
                "Sniffer couldn't write the recording: failed to write the buffered data\n"
            ),
            "{seconds}"
        );
        assert!(!outcome.output.contains("Saved"));
    }
}
