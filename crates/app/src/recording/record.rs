use std::io::Write;
use std::time::Duration;

use sniffer_engine::adapter::Choice;
use sniffer_engine::sniffer::Sniffer;

use crate::capture::{Recorded, follow};
use crate::command::{
    ADAPTER_FLAG, CommandFailure, FOR_FLAG, Host, PROCESS_FLAG, adapter_choice, options,
    process_choice, seconds, unwritable, with_engine,
};
use crate::wording;

pub(super) fn record(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (path, rest) = super::first_path(arguments, wording::NO_RECORDING_FILE)?;
    let options = options(rest, &[ADAPTER_FLAG, FOR_FLAG, PROCESS_FLAG])?;
    let duration = seconds(&options)?;
    let process = process_choice(&options)?;
    let choice = adapter_choice(&options);
    with_engine(host, |sniffer| {
        if process.is_some() {
            let _ = sniffer.choose_process(process);
        }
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
    let followed = follow(
        sniffer,
        choice,
        duration,
        output,
        host,
        None,
        Some(&Recorded {
            path,
            recording: &recording,
        }),
    );
    let left_behind = recording
        .left_behind()
        .saturating_add(sniffer.left_behind());
    let finished = recording.finish();
    followed?;
    let progress =
        finished.map_err(|error| CommandFailure::Unable(wording::recording_error(&error)))?;
    writeln!(
        output,
        "{}",
        wording::saved(path, progress.datagrams, progress.notes, left_behind)
    )
    .map_err(|error| unwritable(&error))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, Write};
    use std::net::Ipv4Addr;

    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, SystemTime};

    use sniffer_engine::adapter::Choice;
    use sniffer_engine::capture::{CaptureEvent, CaptureFailure};
    use sniffer_engine::capturing::RunNumber;
    use sniffer_engine::datagram::{Datagram, Fragmentation, Header, Ports, Syn};
    use sniffer_engine::recording::Entry;
    use sniffer_engine::service::{Changes, Doorbell};
    use sniffer_engine::test_support::{
        INTERNET_PEER, PATIENCE, THIS_COMPUTER, recorded_computer, until,
    };

    use super::super::Recording;
    use super::record_to;
    use crate::capture::tests::{Opening, Scratch, TestCapture, wi_fi};
    use crate::command::run;
    use crate::command::tests::{run_creating, run_without_engine};
    use sniffer_engine::sniffer::{Need, Parts, Readiness, Sniffer};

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
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_534),
            ..Datagram::sample(INTERNET_PEER.into())
        }
    }

    #[test]
    fn records_every_field_of_a_real_capture_and_the_analyser_reports_them() {
        let mut events: Vec<CaptureEvent> = recorded_computer()
            .expect("the real capture")
            .into_iter()
            .map(CaptureEvent::Datagram)
            .collect();
        events.insert(
            2,
            CaptureEvent::Syn(Syn {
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
                crate::test_support::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(events.clone()),
                ))
                .parts()
            },
            "",
            crate::recording::create,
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
                crate::test_support::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![CaptureEvent::Datagram(datagram())]),
                ))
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
            crate::test_support::engine(TestCapture::with(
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
            || {
                crate::test_support::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .parts()
            },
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
        fs::write(&recording.file, "an evening's recording").expect("the file is written");
        let outcome = run_creating(
            &["record", recording.path()],
            || {
                crate::test_support::engine(TestCapture::with(vec![wi_fi()], Opening::Panics))
                    .parts()
            },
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
            fs::read_to_string(&recording.file).expect("the file"),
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
                crate::test_support::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Fails(CaptureFailure::Npcap(
                        sniffer_engine::capture::NpcapError::Said(
                            sniffer_engine::message::Message::new("the adapter is gone"),
                        ),
                    )),
                ))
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
            || {
                crate::test_support::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Lists(Vec::new()),
                ))
                .parts()
            },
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
                crate::test_support::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![CaptureEvent::Datagram(datagram()); 50]),
                ))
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
                let _ = sniffer_engine::test_support::waiting_outside(|| {
                    self.gate.recv_timeout(PATIENCE)
                });
            }
            Ok(())
        }
    }

    const FLOOD: usize = 33_000;

    #[test]
    fn says_when_the_capture_service_left_packets_behind() {
        let computer = TestCapture::with(vec![wi_fi()], Opening::Holds);
        let sniffer =
            Sniffer::assemble(crate::test_support::engine(computer.clone()).parts(), None)
                .expect("the Sniffer starts");
        assert_eq!(
            sniffer.ready(
                &[Need::Started(Some(Choice::Automatic))],
                None,
                &crate::test_support::is_never_interrupted
            ),
            Readiness::Ready
        );
        assert_eq!(
            sniffer.capture().state.live_run().map(|run| run.number),
            Some(RunNumber::of(1))
        );
        let held = sniffer_engine::test_support::hold_capture_at_its_next_feed(&sniffer)
            .expect("the capture service takes the subscriber");
        held.entered
            .recv()
            .expect("the capture service reaches the subscriber");
        let mut sent = 0_u64;
        while sniffer.left_behind() == 0 {
            assert!(computer.has_delivered(0, CaptureEvent::Datagram(datagram())));
            sent = sent.saturating_add(1);
        }
        let left_behind = sniffer.left_behind();
        held.release
            .send(())
            .expect("the capture service is released");
        let drained = sent.saturating_sub(1);
        assert!(crate::test_support::until_true(&sniffer, || sniffer
            .handled()
            .total()
            == drained));
        let recording = Recording::new();
        let path = recording.path().to_owned();
        let host = crate::test_support::host();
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
            let parts = move || crate::test_support::engine(feeding.clone()).parts();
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
            let host = crate::test_support::host()
                .assembling(&parts)
                .creating(&create);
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
        assert_eq!(is_reported.recv_timeout(PATIENCE), Ok(()));
        assert!(until(&changes, || computer.open_count() > 0));
        assert_eq!(computer.open_count(), 1);
        for _ in 0..FLOOD {
            assert!(computer.has_delivered(0, CaptureEvent::Datagram(datagram())));
        }
        for _ in 0..FLOOD {
            assert!(computer.has_delivered(0, CaptureEvent::Datagram(datagram())));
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
            || {
                crate::test_support::engine(TestCapture::with(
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
                    crate::test_support::engine(TestCapture::with(
                        vec![wi_fi()],
                        Opening::Delivers(vec![CaptureEvent::Datagram(datagram())]),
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
}
