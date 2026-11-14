use std::ffi::OsStr;
use std::fs;
use std::fs::File;
use std::io::{self, ErrorKind, Write};
use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

use sniffer_engine::analysis;
use sniffer_engine::location::Locations;

use crate::command::{CommandFailure, Host, SAVE_FLAG, options, unwritable};
use crate::wording;
use sniffer_engine::storage::sweep_parts;

static STAGES: AtomicU64 = AtomicU64::new(0);

const INVALID_FUNCTION: i32 = 1;

pub(super) fn analyse(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (path, rest) = super::first_path(arguments, "Name the recording to analyse.")?;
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
    .map_err(|error| unable(&wording::read_error(&error)))?;
    let numbers = facts.section();
    write!(output, "{}\n{numbers}", facts.render()).map_err(|error| unwritable(&error))?;
    if let Some(saved) = options.get(SAVE_FLAG) {
        save_numbers(saved, &numbers, host).map_err(|error| {
            CommandFailure::Unable(format!(
                "Sniffer couldn't save the numbers to {saved}: {error}"
            ))
        })?;
    }
    Ok(())
}

struct Part {
    path: String,
}

impl Part {
    fn new(saved: &str) -> Self {
        Self {
            path: format!(
                "{saved}.part.{}-{}",
                process::id(),
                STAGES.fetch_add(1, Ordering::Relaxed)
            ),
        }
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn save_numbers(saved: &str, numbers: &str, host: &Host<'_>) -> io::Result<()> {
    sweep_parts(Path::new(saved));
    let part = Part::new(saved);
    let lock = write_part(&part.path, numbers, host)?;
    let linked = (host.link)(&part.path, saved);
    drop(lock);
    linked.map_err(save_failure)
}

fn save_failure(error: io::Error) -> io::Error {
    let kind = error.kind();
    let cannot_hold = kind == ErrorKind::Unsupported
        || (cfg!(windows) && error.raw_os_error() == Some(INVALID_FUNCTION));
    if cannot_hold {
        io::Error::new(ErrorKind::Unsupported, "this drive cannot hold the save")
    } else if kind == ErrorKind::AlreadyExists {
        io::Error::new(ErrorKind::AlreadyExists, "the file already exists")
    } else {
        error
    }
}

fn write_part(path: &str, numbers: &str, host: &Host<'_>) -> io::Result<File> {
    let mut file = (host.create)(path)?;
    file.write_all(numbers.as_bytes())?;
    file.flush()?;
    let lock = File::open(path)?;
    lock.try_lock()?;
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, Write};
    use std::path::Path;
    use std::sync::Mutex;

    use sniffer_engine::recording::first_line;

    use super::super::Recording;
    use crate::command::tests::{
        run_without_engine, run_without_engine_creating, run_without_engine_linking,
    };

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

    fn part_files(numbers: &Recording) -> Vec<String> {
        let path = Path::new(numbers.path());
        let folder = path.parent().expect("a folder");
        let prefix = format!(
            "{}.part",
            path.file_name().expect("a name").to_string_lossy()
        );
        let mut parts: Vec<String> = fs::read_dir(folder)
            .expect("the folder")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(&prefix))
            .collect();
        parts.sort();
        parts
    }

    fn create_the_target_first(path: &str) -> io::Result<Box<dyn Write + Send>> {
        let saved = RIVAL_TARGET
            .lock()
            .expect("the rival target")
            .take()
            .expect("a rival target");
        fs::write(&saved, "a rival's numbers")?;
        Ok(Box::new(fs::File::create_new(path)?))
    }

    static RIVAL_TARGET: Mutex<Option<String>> = Mutex::new(None);

    #[test]
    fn refuses_a_target_that_another_process_creates_before_the_save() {
        let recording = Recording::new();
        fs::write(&recording.0, evening()).expect("the recording is written");
        let numbers = Recording::new();
        *RIVAL_TARGET.lock().expect("the rival target") = Some(numbers.path().to_owned());
        let outcome = run_without_engine_creating(
            &["analyse", recording.path(), "--save", numbers.path()],
            create_the_target_first,
        );
        assert_eq!(outcome.code, 1);
        assert!(outcome.errors.starts_with(&format!(
            "Sniffer couldn't save the numbers to {}: ",
            numbers.path()
        )));
        assert_eq!(
            fs::read_to_string(&numbers.0).expect("the rival's numbers"),
            "a rival's numbers"
        );
        assert_eq!(part_files(&numbers), Vec::<String>::new());
    }

    #[test]
    fn saves_after_a_crashed_run_and_sweeps_its_parts() {
        let recording = Recording::new();
        fs::write(&recording.0, evening()).expect("the recording is written");
        let numbers = Recording::new();
        fs::write(format!("{}.part.4242-0", numbers.path()), "half").expect("an old part");
        let outcome = run_without_engine(&["analyse", recording.path(), "--save", numbers.path()]);
        assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
        assert!(
            fs::read_to_string(&numbers.0)
                .expect("the numbers")
                .starts_with("## Session numbers\n")
        );
        assert_eq!(part_files(&numbers), Vec::<String>::new());
    }

    #[test]
    fn sweeps_a_part_a_killed_run_left() {
        let recording = Recording::new();
        fs::write(&recording.0, evening()).expect("the recording is written");
        let numbers = Recording::new();
        let part = format!("{}.part.4242-0", numbers.path());
        fs::write(&part, "half").expect("a leftover part");
        let outcome = run_without_engine(&["analyse", recording.path(), "--save", numbers.path()]);
        assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
        assert!(!Path::new(&part).exists());
    }

    #[test]
    fn keeps_a_file_of_yours_whose_name_only_starts_like_a_part() {
        let recording = Recording::new();
        fs::write(&recording.0, evening()).expect("the recording is written");
        let numbers = Recording::new();
        let yours = format!("{}.part.two-of-my-own-notes.txt", numbers.path());
        fs::write(&yours, "my own notes").expect("a file of the user's");
        let outcome = run_without_engine(&["analyse", recording.path(), "--save", numbers.path()]);
        assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
        let is_kept = Path::new(&yours).exists();
        let _ = fs::remove_file(&yours);
        assert!(is_kept, "Sniffer deleted a file it never wrote");
    }

    fn cannot_link(_part: &str, _saved: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the drive has no hard links",
        ))
    }

    #[test]
    fn says_when_a_drive_cannot_hold_the_save() {
        let recording = Recording::new();
        fs::write(&recording.0, evening()).expect("the recording is written");
        let numbers = Recording::new();
        let outcome = run_without_engine_linking(
            &["analyse", recording.path(), "--save", numbers.path()],
            cannot_link,
        );
        assert_eq!(
            (outcome.code, outcome.errors),
            (
                1,
                format!(
                    "Sniffer couldn't save the numbers to {}: this drive cannot hold the save\n",
                    numbers.path()
                )
            )
        );
        assert!(!Path::new(numbers.path()).exists());
        assert_eq!(part_files(&numbers), Vec::<String>::new());
    }

    #[test]
    fn refuses_a_target_that_names_a_folder() {
        let recording = Recording::new();
        fs::write(&recording.0, evening()).expect("the recording is written");
        let folder = std::env::temp_dir().join("..");
        let path = folder.to_str().expect("a path in text");
        let outcome = run_without_engine(&["analyse", recording.path(), "--save", path]);
        assert_eq!(
            (outcome.code, outcome.errors),
            (
                1,
                format!("Sniffer couldn't save the numbers to {path}: the file already exists\n")
            )
        );
    }

    struct Vanishing(String);

    impl Write for Vanishing {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Vanishing {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn vanish_after_the_write(path: &str) -> io::Result<Box<dyn Write + Send>> {
        fs::File::create(path)?;
        Ok(Box::new(Vanishing(path.to_owned())))
    }

    #[test]
    fn fails_when_the_part_disappears_before_the_save_publishes_it() {
        let recording = Recording::new();
        fs::write(&recording.0, evening()).expect("the recording is written");
        let numbers = Recording::new();
        let outcome = run_without_engine_creating(
            &["analyse", recording.path(), "--save", numbers.path()],
            vanish_after_the_write,
        );
        assert_eq!(outcome.code, 1);
        assert!(outcome.errors.starts_with(&format!(
            "Sniffer couldn't save the numbers to {}: ",
            numbers.path()
        )));
        assert!(!Path::new(numbers.path()).exists());
        assert_eq!(part_files(&numbers), Vec::<String>::new());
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
    fn saves_the_numbers_to_a_part_and_leaves_nothing_when_it_fails() {
        let recording = Recording::new();
        fs::write(&recording.0, evening()).expect("the recording is written");
        let numbers = Recording::new();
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
        assert_eq!(part_files(&numbers), Vec::<String>::new());
    }
}
