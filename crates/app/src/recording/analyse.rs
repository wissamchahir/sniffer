use std::ffi::OsStr;
use std::fs;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

use sniffer_engine::analysis::{self, numbers};
use sniffer_engine::location::Locations;

use crate::command::{CommandFailure, Host, SAVE_FLAG, options, positional, unwritable};

pub(super) fn analyse(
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
    use std::path::Path;

    use sniffer_engine::recording::first_line;

    use super::super::Recording;
    use crate::command::tests::{run_without_engine, run_without_engine_creating};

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
