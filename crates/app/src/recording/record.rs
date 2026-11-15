use std::io::Write;
use std::time::Duration;

use sniffer_engine::adapter::Choice;
use sniffer_engine::recording::MARKERS;
use sniffer_engine::sniffer::Sniffer;

use crate::capture::follow;
use crate::command::{
    ADAPTER_FLAG, CommandFailure, FOR_FLAG, Host, adapter_choice, options, seconds, unwritable,
    with_engine,
};
use crate::wording;

pub(super) fn record(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (path, rest) = super::first_path(arguments, "Name a new file to record to.")?;
    let options = options(rest, &[ADAPTER_FLAG, FOR_FLAG])?;
    let duration = seconds(&options)?;
    let choice = adapter_choice(&options);
    with_engine(host, |sniffer| {
        record_to(sniffer, path, choice.as_ref(), duration, output, host)
    })
}

fn record_to(
    sniffer: &Sniffer,
    path: &str,
    choice: Option<&Choice>,
    duration: Option<Duration>,
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let recording = sniffer
        .record(path, host.create)
        .map_err(|error| CommandFailure::Unable(wording::recording_error(&error)))?;
    let notes = recording.note_commands();
    let followed = follow(
        sniffer,
        choice,
        duration,
        output,
        host,
        &mut || {
            let progress = recording.progress();
            let left_behind = left_behind_suffix(
                recording
                    .left_behind()
                    .saturating_add(sniffer.left_behind()),
            );
            progress.failure.map_or_else(
                || {
                    Ok(format!(
                        "Recording to {path}: {}, {}{left_behind}.\nType a note and press Enter, marking what you do with one of: {}. Type pause or resume and press Enter to pause or resume the capture.\n",
                        wording::counted(progress.datagrams, "packet", "packets"),
                        wording::counted(progress.notes, "note", "notes"),
                        MARKERS.join(", ")
                    ))
                },
                |failure| Err(CommandFailure::Unable(wording::recording_failure(&failure))),
            )
        },
        None,
        Some(&notes),
    );
    let left_behind = left_behind_suffix(
        recording
            .left_behind()
            .saturating_add(sniffer.left_behind()),
    );
    let finished = recording.finish();
    followed?;
    let progress =
        finished.map_err(|error| CommandFailure::Unable(wording::recording_error(&error)))?;
    writeln!(
        output,
        "\nSaved {} and {} to {path}{left_behind}.",
        wording::counted(progress.datagrams, "packet", "packets"),
        wording::counted(progress.notes, "note", "notes")
    )
    .map_err(|error| unwritable(&error))
}

fn left_behind_suffix(left_behind: u64) -> String {
    match left_behind {
        0 => String::new(),
        left_behind => format!(
            ", leaving {} behind",
            wording::counted(left_behind, "packet", "packets")
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, SystemTime};

    use sniffer_engine::adapter::Choice;
    use sniffer_engine::capture::{CaptureEvent, CaptureFailure};
    use sniffer_engine::capturing::{Feed, RunNumber, Subscription};
    use sniffer_engine::datagram::{Datagram, Ports};
    use sniffer_engine::recording::Entry;
    use sniffer_engine::service::{Changes, Doorbell, Sink};
    use sniffer_engine::test_support::{INTERNET_PEER, PATIENCE, clock as now, until};

    use super::super::Recording;
    use super::record_to;
    use crate::capture::tests::{IntoParts, Opening, Scratch, TestCapture, wi_fi};
    use crate::command::tests::{run_creating, run_without_engine};
    use crate::command::{Host, REAL_PACER, run};
    use sniffer_engine::sniffer::{Need, Parts, Readiness, Sniffer};

    fn datagram() -> Datagram {
        Datagram {
            ports: Ports {
                local: 50_000,
                remote: 3478,
            },
            bytes: 48,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_534),
            ..Datagram::sample(INTERNET_PEER.into())
        }
    }

    #[test]
    fn records_a_capture_and_a_typed_note_to_a_new_file() {
        let recording = Recording::new();
        let outcome = run_creating(
            &["record", recording.path(), "--for", "1"],
            || {
                TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![CaptureEvent::Datagram(datagram())]),
                )
                .parts()
            },
            "friend left\n\n",
            crate::recording::create,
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

    fn from_device(remote: &str, hardware: [u8; 6]) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            hardware: Some(hardware),
            local_hardware: Some(hardware),
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_534),
            ..Datagram::sample(remote.parse().expect("an address"))
        })
    }

    fn parts_with(
        scratch: Scratch,
        events: Vec<CaptureEvent>,
    ) -> impl Fn() -> Parts + Send + 'static {
        move || {
            let mut parts =
                TestCapture::with(vec![wi_fi()], Opening::Delivers(events.clone())).parts();
            parts.folders = Ok(scratch.folders());
            parts
        }
    }

    #[test]
    fn records_only_the_chosen_devices_packets() {
        let scratch = Scratch::new();
        let sony = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];
        let phone = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let chosen = run_creating(
            &["choose", "--device", "28:6F:B9:01:02:03"],
            parts_with(scratch.clone(), Vec::new()),
            "",
            crate::recording::create,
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
            crate::recording::create,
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
                _ => None,
            })
            .collect();
        assert_eq!(packets, [std::net::IpAddr::V4(INTERNET_PEER)]);
    }

    #[test]
    fn records_the_pause_and_resume_you_type() {
        let recording = Recording::new();
        let outcome = run_creating(
            &["record", recording.path(), "--for", "1"],
            || TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts(),
            "pause\nresume\n",
            crate::recording::create,
        );
        assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
        let saved = recording.entries();
        assert!(
            saved.iter().any(
                |entry| matches!(entry, Entry::Paused { run, .. } if *run == RunNumber::of(1))
            )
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
        fs::write(&recording.0, "an evening's recording").expect("the file is written");
        let outcome = run_creating(
            &["record", recording.path()],
            || TestCapture::with(vec![wi_fi()], Opening::Panics).parts(),
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 1);
        assert!(
            outcome
                .errors
                .starts_with(&format!("Sniffer couldn't create {}: ", recording.path()))
        );
        assert_eq!(
            fs::read_to_string(&recording.0).expect("the file"),
            "an evening's recording"
        );
    }

    #[test]
    fn needs_the_file_to_record_to() {
        for arguments in [&["record"][..], &["record", "--for", "10"]] {
            let outcome = run_without_engine(arguments);
            assert_eq!(outcome.code, 2);
            assert!(
                outcome
                    .errors
                    .starts_with("Name a new file to record to.\nUsage: sniffer record FILE")
            );
        }
    }

    #[test]
    fn ends_with_the_capture_when_it_fails() {
        let recording = Recording::new();
        let outcome = run_creating(
            &["record", recording.path(), "--for", "5"],
            || {
                TestCapture::with(
                    vec![wi_fi()],
                    Opening::Fails(CaptureFailure::Npcap(
                        sniffer_engine::message::Message::new("the adapter is gone"),
                    )),
                )
                .parts()
            },
            "",
            crate::recording::create,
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
            || TestCapture::with(vec![wi_fi()], Opening::Lists(Vec::new())).parts(),
            "",
            crate::recording::create,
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
                TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![CaptureEvent::Datagram(datagram()); 50]),
                )
                .parts()
            },
            "",
            crate::recording::create,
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
            "\nSaved {} and {} to {}.\n",
            crate::wording::counted(50_u64, "packet", "packets"),
            crate::wording::counted(0_u64, "note", "notes"),
            recording.path()
        )));
    }

    #[derive(Clone)]
    struct Shown {
        bytes: Arc<Mutex<Vec<u8>>>,
        doorbell: Doorbell,
    }

    impl Write for Shown {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes
                .lock()
                .expect("the output")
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
                .expect("the recording")
                .extend_from_slice(bytes);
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

    fn is_never_interrupted() -> bool {
        false
    }

    const FLOOD: usize = 33_000;

    #[test]
    fn says_when_the_capture_service_left_packets_behind() {
        let computer = TestCapture::with(vec![wi_fi()], Opening::Holds);
        let sniffer =
            Sniffer::assemble(computer.clone().parts(), None).expect("the Sniffer starts");
        assert_eq!(
            sniffer.ready(
                &[Need::Started(Some(Choice::Automatic))],
                None,
                &is_never_interrupted
            ),
            Readiness::Ready
        );
        assert!(sniffer.capture(|capturing| capturing.state().live_run().is_some()));
        let sent_before = sniffer.capture(|capturing| capturing.feeds_sent());
        let (entered, is_entered) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(gate);
        let is_first = Arc::new(AtomicBool::new(true));
        let sink = Sink::new(move |_: Feed| {
            if is_first.swap(false, Ordering::AcqRel) {
                let _ = entered.send(());
                let _ = gate.lock().expect("the gate").recv();
            }
            true
        });
        assert!(
            sniffer
                .capture_commands()
                .has_subscribed(Subscription::Feed(sink))
        );
        is_entered
            .recv()
            .expect("the capture service reaches the subscriber");
        let mut sent = 0_u64;
        while sniffer.left_behind() == 0 {
            assert!(computer.has_delivered(0, CaptureEvent::Datagram(datagram())));
            sent = sent.saturating_add(1);
        }
        let left_behind = sniffer.left_behind();
        release.send(()).expect("the capture service is released");
        let drained = sent.saturating_sub(1);
        assert!(crate::test_support::until(&sniffer, |capturing| capturing
            .feeds_sent()
            == sent_before.saturating_add(drained)));
        let recording = Recording::new();
        let path = recording.path().to_owned();
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let typed = Mutex::new(None);
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &REAL_PACER,
            typed: &typed,
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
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
        assert!(sniffer.stop().is_ok());
        let text = String::from_utf8(output).expect("the output is text");
        let expected = format!(
            ", leaving {} behind",
            crate::wording::counted(left_behind, "packet", "packets")
        );
        assert_eq!(text.matches(&expected).count(), 2, "{text}");
        let saved = text
            .lines()
            .find(|line| line.starts_with("Saved "))
            .expect("a saved line");
        assert!(saved.contains(&expected), "{saved}");
    }

    #[test]
    fn says_when_packets_were_left_behind() {
        let (flushed, is_flushed) = mpsc::channel();
        let (opener, gate) = mpsc::channel();
        let (opened, is_opened) = mpsc::channel();
        let changes = Changes::default();
        let computer = TestCapture {
            opening_reporter: Some(Arc::new(Mutex::new(opened))),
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
            let parts = move || feeding.clone().parts();
            let gate = Mutex::new(Some(gate));
            let flushed = Mutex::new(Some(flushed));
            let create = move |_path: &str| -> io::Result<Box<dyn Write + Send>> {
                Ok(Box::new(Held {
                    bytes: Arc::clone(&bytes),
                    is_first_flush: true,
                    flushed: flushed
                        .lock()
                        .expect("the flush")
                        .take()
                        .expect("one flush"),
                    gate: gate.lock().expect("the gate").take().expect("one gate"),
                }))
            };
            let typed = Mutex::new(None);
            let host = Host {
                parts: &parts,
                clock: &now,
                pacer: &REAL_PACER,
                typed: &typed,
                create: &create,
                link: &crate::recording::link,
                is_interrupted: &is_never_interrupted,
                pending_stop: Mutex::new(None),
            };
            let arguments = vec![
                "record".to_owned(),
                path,
                "--for".to_owned(),
                "3".to_owned(),
            ];
            let mut output = console;
            let mut errors = Vec::new();
            let code = run(&arguments, &mut output, &mut errors, &host);
            let _ = ended.send((
                code,
                String::from_utf8(errors).expect("the errors are text"),
            ));
        });
        assert_eq!(is_flushed.recv_timeout(PATIENCE), Ok(()));
        assert_eq!(is_opened.recv_timeout(PATIENCE), Ok(()));
        assert!(until(&changes, || computer.open_count() > 0));
        assert_eq!(computer.open_count(), 1);
        for _ in 0..FLOOD {
            assert!(computer.has_delivered(0, CaptureEvent::Datagram(datagram())));
        }
        for _ in 0..FLOOD {
            assert!(computer.has_delivered(0, CaptureEvent::Datagram(datagram())));
        }
        assert!(until(&changes, || shown.text().contains("leaving ")));
        assert!(opener.send(()).is_ok());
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

    struct Panicking {
        writes: usize,
    }

    impl Write for Panicking {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            assert!(self.writes <= 1, "the disk vanished");
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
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
            || TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts(),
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
                    TestCapture::with(
                        vec![wi_fi()],
                        Opening::Delivers(vec![CaptureEvent::Datagram(datagram())]),
                    )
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
}
