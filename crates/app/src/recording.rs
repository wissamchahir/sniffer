use std::ffi::OsStr;
use std::fs;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::PoisonError;

use sniffer_engine::analysis::{self, numbers};
use sniffer_engine::location::Locations;
use sniffer_engine::recording::MARKERS;

use crate::capture::follow;
use crate::command::{
    ADAPTER_FLAG, CommandFailure, FOR_FLAG, Host, SAVE_FLAG, Subcommand, chosen, options,
    positional, seconds, unwritable, with_engine,
};
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand<'static>] = &[
    Subcommand {
        name: "record",
        usage: "sniffer record FILE [--adapter ID] [--for N]",
        summary: "Captures as watch does and saves each packet's time, direction, addresses, ports and size to a new FILE, with each line you type as a note",
        run: record,
    },
    Subcommand {
        name: "analyse",
        usage: "sniffer analyse FILE [--save NEW]",
        summary: "Prints the report of a recording, with the session numbers, and saves those numbers alone to a new file",
        run: analyse,
    },
];

pub(crate) fn create(path: &str) -> io::Result<Box<dyn Write + Send>> {
    Ok(Box::new(File::create_new(path)?))
}

fn record(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (path, rest) = positional(arguments)
        .ok_or_else(|| CommandFailure::Usage("Name a new file to record to.".to_owned()))?;
    let options = options(rest, &[ADAPTER_FLAG, FOR_FLAG])?;
    let duration = seconds(&options)?;
    let choice = chosen(&options);
    with_engine(host, |sniffer| {
        let recording = sniffer
            .record(path, host.create)
            .map_err(|error| CommandFailure::Unable(error.to_string()))?;
        if let Some(typed) = host
            .typed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            recording.take_notes(typed);
        }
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
                        "Recording to {path}: {}, {}.\nType a note and press Enter, marking what you do with one of: {}.\n",
                        wording::counted(progress.datagrams, "packet", "packets"),
                        wording::counted(progress.notes, "note", "notes"),
                        MARKERS.join(", ")
                    ))
                },
                |failure| Err(CommandFailure::Unable(failure)),
            )
            },
        );
        let finished = recording.finish();
        followed?;
        let progress = finished.map_err(|error| CommandFailure::Unable(error.to_string()))?;
        writeln!(
            output,
            "\nSaved {} and {} to {path}.",
            wording::counted(progress.datagrams, "packet", "packets"),
            wording::counted(progress.notes, "note", "notes")
        )
        .map_err(|error| unwritable(&error))
    })
}

fn analyse(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (path, rest) = positional(arguments)
        .ok_or_else(|| CommandFailure::Usage("Name the recording to analyse.".to_owned()))?;
    let options = options(rest, &[SAVE_FLAG])?;
    let unable = |reason: &dyn std::fmt::Display| {
        CommandFailure::Unable(format!("Sniffer couldn't analyse {path}: {reason}"))
    };
    let file = File::open(path).map_err(|error| unable(&error))?;
    let name = Path::new(path)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(path);
    let locations = Locations::built_in();
    let facts = analysis::gather(io::BufReader::new(file), name, &|address| {
        locations.locate(address)
    })
    .map_err(|error| unable(&error))?;
    let numbers = numbers::section(&facts);
    write!(output, "{}\n{numbers}", facts.render()).map_err(|error| unwritable(&error))?;
    if let Some(saved) = options.get(SAVE_FLAG) {
        if Path::new(saved).exists() {
            return Err(CommandFailure::Unable(format!(
                "Sniffer couldn't save the numbers to {saved}: the file already exists"
            )));
        }
        let temporary = format!("{saved}.part");
        let written = (host.create)(&temporary)
            .and_then(|mut file| {
                file.write_all(numbers.as_bytes())
                    .and_then(|()| file.flush())
            })
            .and_then(|()| fs::rename(&temporary, saved));
        if let Some(error) = written.err() {
            let _ = fs::remove_file(&temporary);
            return Err(CommandFailure::Unable(format!(
                "Sniffer couldn't save the numbers to {saved}: {error}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};

    use sniffer_engine::capture::{CaptureEvent, CaptureFailure};
    use sniffer_engine::datagram::{AddressReading, Datagram, Direction, Ports};
    use sniffer_engine::recording::{Entry, entries, first_line};
    use sniffer_engine::test_support::INTERNET_PEER;

    use crate::capture::tests::{IntoParts, Opening, Pc, wi_fi};
    use crate::command::tests::{
        run_creating, run_typing, run_with, run_without_engine, run_without_engine_creating,
    };

    static FILES: AtomicUsize = AtomicUsize::new(0);

    struct Recording(PathBuf);

    impl Recording {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "sniffer-record-{}-{}.recording",
                std::process::id(),
                FILES.fetch_add(1, Ordering::Relaxed)
            )))
        }

        fn path(&self) -> &str {
            self.0.to_str().expect("a path in text")
        }

        fn entries(&self) -> Vec<Entry> {
            let text = fs::read(&self.0).expect("the recording");
            entries(text.as_slice())
                .collect::<Result<_, _>>()
                .expect("whole entries")
        }
    }

    impl Drop for Recording {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn datagram() -> Datagram {
        Datagram {
            remote: INTERNET_PEER.into(),
            reading: AddressReading::Ipv4Header,
            local: std::net::Ipv4Addr::new(192, 168, 18, 17).into(),
            hardware: None,
            ports: Ports {
                local: 50_000,
                remote: 3478,
            },
            direction: Direction::Sent,
            bytes: 48,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_534),
        }
    }

    #[test]
    fn records_a_capture_and_a_typed_note_to_a_new_file() {
        let recording = Recording::new();
        let outcome = run_typing(
            &["record", recording.path(), "--for", "1"],
            || {
                Pc::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![CaptureEvent::Datagram(datagram())]),
                )
                .parts()
            },
            "friend left\n\n",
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

    #[test]
    fn never_overwrites_a_file_and_opens_no_capture_for_it() {
        let recording = Recording::new();
        fs::write(&recording.0, "an evening's recording").expect("the file is written");
        let outcome = run_with(&["record", recording.path()], || {
            Pc::with(vec![wi_fi()], Opening::Panics).parts()
        });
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
        let outcome = run_with(&["record", recording.path(), "--for", "5"], || {
            Pc::with(
                vec![wi_fi()],
                Opening::Fails(CaptureFailure::Npcap("the adapter is gone".to_owned())),
            )
            .parts()
        });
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
        let outcome = run_with(&["record", recording.path(), "--for", "1"], || {
            Pc::with(vec![wi_fi()], Opening::Lists(Vec::new())).parts()
        });
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        let saved = recording.entries();
        assert!(matches!(
            saved.get(saved.len().saturating_sub(2)..),
            Some([Entry::Closed { .. }, Entry::Ended { .. }])
        ));
    }

    #[test]
    fn keeps_every_packet_of_the_shortest_recording() {
        for _ in 0..20 {
            let recording = Recording::new();
            let outcome = run_with(&["record", recording.path(), "--for", "0"], || {
                Pc::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![CaptureEvent::Datagram(datagram()); 50]),
                )
                .parts()
            });
            assert_eq!(outcome.code, 0, "{}", outcome.errors);
            let saved = recording.entries();
            let datagrams = saved
                .iter()
                .filter(|entry| matches!(entry, Entry::Datagram(_)))
                .count();
            assert!(matches!(saved.first(), Some(Entry::Started { .. })));
            assert!(matches!(
                saved.get(saved.len().saturating_sub(2)..),
                Some([Entry::Closed { .. }, Entry::Ended { .. }])
            ));
            assert!(outcome.output.ends_with(&format!(
                "\nSaved {} and {} to {}.\n",
                crate::wording::counted(datagrams, "packet", "packets"),
                crate::wording::counted(0_u64, "note", "notes"),
                recording.path()
            )));
        }
    }

    #[test]
    fn says_when_the_recording_could_not_be_saved() {
        for seconds in ["0", "3"] {
            let outcome = run_creating(
                &["record", "full.recording", "--for", seconds],
                || {
                    Pc::with(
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

    fn evening() -> String {
        format!(
            "{}\n\
             1793999000.000000 started 1 mobile-hotspot 192.168.137.0/24 {{3C5D6B5A}}\n\
             1793999001.000000 note home\n\
             1793999001.100000 sent 192.168.137.23:6672 81.2.0.1:6672 60 -\n\
             1793999001.200000 received 192.168.137.23:6672 81.2.0.1:6672 60 -\n\
             1793999002.000000 closed 1\n\
             1793999002.000000 ended\n",
            first_line()
        )
    }

    #[test]
    fn prints_the_report_of_a_recording_and_saves_its_numbers() {
        let recording = Recording::new();
        fs::write(&recording.0, evening()).expect("the recording is written");
        let numbers = Recording::new();
        let outcome = run_without_engine(&["analyse", recording.path(), "--save", numbers.path()]);
        assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
        let name = recording
            .0
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert!(outcome.output.starts_with(&format!("# Recording {name}\n")));
        assert!(outcome.output.contains("### Peer 1: 81.2.0.1, "));
        let saved = fs::read_to_string(&numbers.0).expect("the numbers");
        assert!(saved.starts_with(&format!(
            "## Session numbers\n\n- Recording: {name}, 2.000000 s, 2 packets\n"
        )));
        assert!(
            saved.contains("\n- Packets to show: 2 packets, from 1 unlisted addresses at home, ")
        );
        assert!(outcome.output.ends_with(&saved));
        assert!(!saved.contains("81.2.0.1"));
        let plain = run_without_engine(&["analyse", recording.path()]);
        assert_eq!((plain.code, plain.output), (0, outcome.output));
    }

    #[test]
    fn says_why_it_could_not_analyse_a_file() {
        let recording = Recording::new();
        let missing = run_without_engine(&["analyse", recording.path()]);
        assert_eq!(missing.code, 1);
        assert!(
            missing
                .errors
                .starts_with(&format!("Sniffer couldn't analyse {}: ", recording.path()))
        );
        fs::write(&recording.0, "Date,Time\n").expect("the file is written");
        let other = run_without_engine(&["analyse", recording.path()]);
        assert_eq!(
            (other.code, other.errors),
            (
                1,
                format!(
                    "Sniffer couldn't analyse {}: This file isn't a Sniffer recording.\n",
                    recording.path()
                )
            )
        );
        fs::write(&recording.0, evening()).expect("the recording is written");
        let taken = run_without_engine(&["analyse", recording.path(), "--save", recording.path()]);
        assert_eq!(taken.code, 1);
        assert!(taken.errors.starts_with(&format!(
            "Sniffer couldn't save the numbers to {}: ",
            recording.path()
        )));
        assert_eq!(
            fs::read_to_string(&recording.0).expect("the recording"),
            evening()
        );
        let usage = run_without_engine(&["analyse"]);
        assert_eq!(usage.code, 2);
        assert!(
            usage
                .errors
                .starts_with("Name the recording to analyse.\nUsage: sniffer analyse FILE")
        );
    }

    #[test]
    fn says_when_a_run_line_names_another_run() {
        let recording = Recording::new();
        fs::write(&recording.0, evening().replace("closed 1", "closed 2"))
            .expect("the recording is written");
        let wrong_run = run_without_engine(&["analyse", recording.path()]);
        assert_eq!(
            (wrong_run.code, wrong_run.errors),
            (
                1,
                format!(
                    "Sniffer couldn't analyse {}: The recording names run 2 while run 1 is open.\n",
                    recording.path()
                )
            )
        );
        fs::write(
            &recording.0,
            format!("{}\n1793999000.000000 closed 1\n", first_line()),
        )
        .expect("the recording is written");
        let no_run = run_without_engine(&["analyse", recording.path()]);
        assert_eq!(
            (no_run.code, no_run.errors),
            (
                1,
                format!(
                    "Sniffer couldn't analyse {}: The recording names run 1 while no run is open.\n",
                    recording.path()
                )
            )
        );
    }

    struct Failing;

    impl Write for Failing {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("the disk is full"))
        }
    }

    fn fail_to_write(path: &str) -> io::Result<Box<dyn Write + Send>> {
        fs::File::create(path)?;
        Ok(Box::new(Failing))
    }

    #[test]
    fn saves_the_numbers_to_a_temporary_file_and_leaves_nothing_when_it_fails() {
        let recording = Recording::new();
        fs::write(&recording.0, evening()).expect("the recording is written");
        let numbers = Recording::new();
        let part = format!("{}.part", numbers.path());
        let outcome = run_without_engine_creating(
            &["analyse", recording.path(), "--save", numbers.path()],
            fail_to_write,
        );
        assert_eq!(outcome.code, 1);
        assert!(outcome.errors.starts_with(&format!(
            "Sniffer couldn't save the numbers to {}: ",
            numbers.path()
        )));
        assert!(!Path::new(numbers.path()).exists());
        assert!(!Path::new(&part).exists());
    }
}
