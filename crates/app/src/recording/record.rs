use std::io::Write;

use sniffer_engine::recording::MARKERS;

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
        let recording = sniffer
            .record(path, host.create)
            .map_err(|error| CommandFailure::Unable(wording::recording_error(&error)))?;
        let notes = recording.note_commands();
        let followed = follow(
            sniffer,
            choice.as_ref(),
            duration,
            output,
            host,
            &mut || {
                let progress = recording.progress();
                progress.failure.map_or_else(
                || {
                    Ok(format!(
                        "Recording to {path}: {}, {}.\nType a note and press Enter, marking what you do with one of: {}. Type pause or resume and press Enter to pause or resume the capture.\n",
                        wording::counted(progress.datagrams, "packet", "packets"),
                        wording::counted(progress.notes, "note", "notes"),
                        MARKERS.join(", ")
                    ))
                },
                |failure| {
                    Err(CommandFailure::Unable(wording::recording_failure(&failure)))
                },
            )
            },
            None,
            Some(&notes),
        );
        let finished = recording.finish();
        followed?;
        let progress =
            finished.map_err(|error| CommandFailure::Unable(wording::recording_error(&error)))?;
        writeln!(
            output,
            "\nSaved {} and {} to {path}.",
            wording::counted(progress.datagrams, "packet", "packets"),
            wording::counted(progress.notes, "note", "notes")
        )
        .map_err(|error| unwritable(&error))
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, Write};
    use std::time::{Duration, SystemTime};

    use sniffer_engine::capture::{CaptureEvent, CaptureFailure};
    use sniffer_engine::capturing::RunNumber;
    use sniffer_engine::datagram::{Datagram, Ports};
    use sniffer_engine::recording::Entry;
    use sniffer_engine::test_support::INTERNET_PEER;

    use super::super::Recording;
    use crate::capture::tests::{IntoParts, Opening, Scratch, TestCapture, wi_fi};
    use crate::command::tests::{run_creating, run_without_engine};
    use sniffer_engine::sniffer::Parts;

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
