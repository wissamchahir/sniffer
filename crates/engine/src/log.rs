use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::capturing::RunNumber;
use crate::folders::{FolderError, Folders};
use crate::lock::Recovered as _;
use crate::message::Message;
use crate::recording::RunLifecycle;
use crate::service::{Changes, Clock, Doorbell};
use crate::text::rfc3339;

pub const LOG_FILE: &str = "Sniffer.log";
pub const LOG_CEILING: u64 = 0x0010_0000;
pub const FOLLOW_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, Default)]
pub(crate) struct Log(Option<Arc<Mutex<Written>>>);

#[derive(Debug)]
struct Written {
    path: PathBuf,
    clock: Clock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LogEntry<'name> {
    Started(&'name str),
    Stopped(&'name str),
    Failed(&'name str),
    Run(RunNumber, RunLifecycle),
}

impl fmt::Display for LogEntry<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Started(thread) => write!(formatter, "service {thread} started"),
            Self::Stopped(thread) => write!(formatter, "service {thread} stopped"),
            Self::Failed(thread) => write!(formatter, "service {thread} failed"),
            Self::Run(run, lifecycle) => {
                let word = match lifecycle {
                    RunLifecycle::Started => "started",
                    RunLifecycle::Resumed => "resumed",
                    RunLifecycle::Paused => "paused",
                    RunLifecycle::Closed => "closed",
                };
                write!(formatter, "capture {} {word}", run.0)
            }
        }
    }
}

impl Log {
    pub(crate) fn beside(folders: &Result<Folders, FolderError>, clock: Clock) -> Self {
        folders.as_ref().map_or_else(
            |_| Self::default(),
            |present_folders| {
                Self(Some(Arc::new(Mutex::new(Written {
                    path: path_in(present_folders),
                    clock,
                }))))
            },
        )
    }

    pub(crate) fn write(&self, entry: LogEntry<'_>) {
        if let Some(written) = &self.0 {
            let locked_written = written.lock().recovered();
            let line = format!("{} {entry}\n", rfc3339(locked_written.clock.now().wall));
            drop(append(&locked_written.path, line.as_bytes()));
        }
    }
}

#[derive(Debug)]
pub struct Reader {
    changes: Changes,
    path: Result<PathBuf, FolderError>,
}

impl Reader {
    #[must_use]
    pub fn open(folders: Result<Folders, FolderError>, clock: Clock) -> Self {
        Self {
            changes: Changes::with_clock(clock),
            path: folders.map(|opened_folders| path_in(&opened_folders)),
        }
    }

    #[must_use]
    pub fn doorbell(&self) -> Doorbell {
        self.changes.doorbell()
    }

    pub fn read(&self) -> Result<Vec<u8>, Trouble> {
        let path = self
            .path
            .as_ref()
            .map_err(|error| Trouble::Folder(error.clone()))?;
        let held = newest(path, LOG_CEILING)
            .map_err(|error| Trouble::Unreadable(Message::new(error.to_string())))?;
        Ok(unseen(&held, &[]).to_vec())
    }

    pub fn follow(
        &self,
        show: &mut dyn FnMut(&[u8]) -> io::Result<()>,
        is_interrupted: &dyn Fn() -> bool,
    ) -> Result<(), Trouble> {
        let mut last = Vec::new();
        loop {
            let held = self.read()?;
            let fresh = unseen(&held, &last);
            if let Some(line) = fresh.split_inclusive(|byte| *byte == b'\n').next_back() {
                show(fresh).map_err(Trouble::Unwritable)?;
                last = line.to_vec();
            }
            if is_interrupted() {
                return Ok(());
            }
            self.changes.wait(FOLLOW_INTERVAL);
        }
    }
}

#[derive(Debug)]
pub enum Trouble {
    Folder(FolderError),
    Unreadable(Message),
    Unwritable(io::Error),
}

fn path_in(folders: &Folders) -> PathBuf {
    folders.local().join(LOG_FILE)
}

fn append(path: &Path, line: &[u8]) -> io::Result<()> {
    let held = fs::metadata(path).map_or(0, |metadata| metadata.len());
    let length = u64::try_from(line.len()).unwrap_or(u64::MAX);
    if held.saturating_add(length) > LOG_CEILING {
        let kept = newest(path, LOG_CEILING / 2)?;
        let partial = path.with_file_name(format!("{LOG_FILE}.{}.partial", process::id()));
        fs::write(&partial, kept)?;
        fs::rename(&partial, path)?;
    }
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(line)
}

fn newest(path: &Path, most: u64) -> io::Result<Vec<u8>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let start = file.metadata()?.len().saturating_sub(most);
    file.seek(SeekFrom::Start(start))?;
    let mut held = Vec::new();
    file.take(most).read_to_end(&mut held)?;
    if start == 0 {
        return Ok(held);
    }
    let first_end = memchr::memchr(b'\n', &held).map_or(held.len(), |end| end.saturating_add(1));
    Ok(held.split_off(first_end))
}

fn unseen<'held>(held: &'held [u8], last: &[u8]) -> &'held [u8] {
    let complete = memchr::memrchr(b'\n', held)
        .and_then(|end| held.get(..=end))
        .unwrap_or(&[]);
    if last.is_empty() {
        return complete;
    }
    let mut end = complete.len();
    for line in complete.split_inclusive(|byte| *byte == b'\n').rev() {
        if line == last {
            return complete.get(end..).unwrap_or(&[]);
        }
        end = end.saturating_sub(line.len());
    }
    complete
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::fs;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{LOG_CEILING, Log, LogEntry, Reader, Trouble, append, path_in};
    use crate::capturing::RunNumber;
    use crate::folders::FolderError;
    use crate::message::Message;
    use crate::recording::RunLifecycle;
    use crate::service::{Changes, FinishError, Moment, Service, start};
    use crate::test_support::{ManualClock, Scratch};
    use crate::text;

    struct Giving;

    impl Service for Giving {
        type Command = ();
        type Event = ();
        type State = ();

        const THREAD: &str = "giving";

        fn command(&mut self, (): (), _now: Moment) {
            panic!("the service gives up at 192.0.2.7");
        }

        fn event(&mut self, (): (), _now: Moment) {}
    }

    fn written(scratch: &Scratch) -> String {
        fs::read_to_string(path_in(&scratch.folders())).expect("the log is written")
    }

    fn times_removed(log: &str) -> Vec<&str> {
        log.lines()
            .filter_map(|line| line.split_once(' ').map(|(_, entry)| entry))
            .collect()
    }

    #[test]
    fn writes_a_services_start_and_its_stop_or_failure_without_the_panics_words() {
        let scratch = Scratch::new();
        let changes = Changes::default().logging(&Ok(scratch.folders()));
        let stopping = start((), &changes, |_, _| Giving).expect("the service starts");
        assert_eq!(stopping.finish(), Ok(()));
        let failing = start((), &changes, |_, _| Giving).expect("the service starts");
        assert!(failing.has_sent(()));
        assert!(matches!(failing.finish(), Err(FinishError::Stopped(_))));
        let log = written(&scratch);
        assert_eq!(
            times_removed(&log),
            [
                "service giving started",
                "service giving stopped",
                "service giving started",
                "service giving failed",
            ]
        );
        assert!(!log.contains("192.0.2.7"), "{log}");
    }

    #[test]
    fn stamps_each_line_with_the_engines_clock_in_rfc_3339() {
        let scratch = Scratch::new();
        let clock = ManualClock::default();
        let log = Log::beside(&Ok(scratch.folders()), clock.clock());
        log.write(LogEntry::Run(RunNumber::of(3), RunLifecycle::Paused));
        log.write(LogEntry::Run(RunNumber::of(3), RunLifecycle::Resumed));
        let expected = text::rfc3339(clock.now().wall);
        assert_eq!(
            written(&scratch),
            format!("{expected} capture 3 paused\n{expected} capture 3 resumed\n")
        );
    }

    #[test]
    fn neither_writes_nor_reads_a_log_without_folders() {
        let log = Log::beside(&Err(FolderError::Unnamed), ManualClock::default().clock());
        log.write(LogEntry::Started("nowhere"));
        let reader = Reader::open(Err(FolderError::Unnamed), ManualClock::default().clock());
        assert!(matches!(
            reader.read(),
            Err(Trouble::Folder(FolderError::Unnamed))
        ));
    }

    #[test]
    fn drops_the_oldest_half_when_a_line_would_pass_the_ceiling() {
        let scratch = Scratch::new();
        let path = path_in(&scratch.folders());
        fs::create_dir_all(scratch.folders().local()).expect("the folder is made");
        let line = "2026-11-16T10:00:00Z service filler started\n";
        let lines = usize::try_from(LOG_CEILING).expect("the ceiling fits") / line.len();
        let mut full = String::new();
        for number in 0..lines {
            write!(full, "{number:08} {line}").unwrap_or_default();
        }
        fs::write(&path, &full).expect("the log is filled");
        assert!(u64::try_from(full.len()).expect("fits") > LOG_CEILING - 100);
        append(&path, b"newest\n").expect("the line is written");
        let kept = fs::read_to_string(&path).expect("the log is read");
        let length = u64::try_from(kept.len()).expect("fits");
        assert!(length <= LOG_CEILING / 2 + 7, "{length}");
        assert!(length > LOG_CEILING / 2 - 100, "{length}");
        assert!(kept.ends_with(&format!("{:08} {line}newest\n", lines - 1)));
        let first = kept.lines().next().expect("a line is kept");
        assert_eq!(first.len() + 1, line.len() + 9, "{first}");
        assert!(!kept.contains(&format!("{:08} ", 0_i32)));
    }

    #[test]
    fn trims_through_a_part_file_of_its_own_and_leaves_another_sniffers_alone() {
        let scratch = Scratch::new();
        let path = path_in(&scratch.folders());
        fs::create_dir_all(scratch.folders().local()).expect("the folder is made");
        let other = path.with_file_name("Sniffer.log.partial");
        fs::write(&other, "another Sniffer's half-written trim\n").expect("the other is written");
        let line = "2026-11-16T10:00:00Z service filler started\n";
        let lines = usize::try_from(LOG_CEILING).expect("the ceiling fits") / line.len() + 1;
        fs::write(&path, line.repeat(lines)).expect("the log is filled");
        append(&path, b"newest\n").expect("the line is written");
        assert!(
            fs::read_to_string(&path)
                .expect("the log is read")
                .ends_with("newest\n")
        );
        assert_eq!(
            fs::read_to_string(&other).expect("the other is kept"),
            "another Sniffer's half-written trim\n"
        );
        let leftovers = fs::read_dir(scratch.folders().local())
            .expect("the folder is read")
            .count();
        assert_eq!(leftovers, 2);
    }

    #[test]
    fn reads_only_whole_lines_and_nothing_from_a_missing_log() {
        let scratch = Scratch::new();
        let reader = Reader::open(Ok(scratch.folders()), ManualClock::default().clock());
        assert_eq!(reader.read().expect("a missing log reads"), b"");
        fs::create_dir_all(scratch.folders().local()).expect("the folder is made");
        let path = path_in(&scratch.folders());
        fs::write(&path, "one\ntwo\nhalf").expect("the log is written");
        assert_eq!(reader.read().expect("the log reads"), b"one\ntwo\n");
        fs::remove_dir_all(scratch.folders().local()).expect("the folder goes");
        fs::create_dir_all(&path).expect("a folder takes the log's name");
        assert!(matches!(
            reader.read(),
            Err(Trouble::Unreadable(Message { .. }))
        ));
    }

    #[test]
    fn follows_new_lines_once_each_even_after_the_oldest_half_is_dropped() {
        let scratch = Scratch::new();
        fs::create_dir_all(scratch.folders().local()).expect("the folder is made");
        let path = path_in(&scratch.folders());
        fs::write(&path, "one\ntwo\n").expect("the log is written");
        let clock = ManualClock::stepped_by_waits();
        let reader = Reader::open(Ok(scratch.folders()), clock.clock());
        let looks = AtomicUsize::new(0);
        let mut shown = Vec::new();
        let followed = reader.follow(
            &mut |fresh| {
                shown.extend_from_slice(fresh);
                Ok(())
            },
            &|| match looks.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    fs::write(&path, "one\ntwo\nthree\n").expect("a line is added");
                    false
                }
                1 => false,
                2 => {
                    fs::write(&path, "three\nfour\n").expect("the oldest half goes");
                    false
                }
                _ => true,
            },
        );
        assert!(followed.is_ok());
        assert_eq!(
            String::from_utf8(shown).expect("text"),
            "one\ntwo\nthree\nfour\n"
        );
    }

    #[test]
    fn stops_following_when_the_output_fails() {
        let scratch = Scratch::new();
        fs::create_dir_all(scratch.folders().local()).expect("the folder is made");
        fs::write(path_in(&scratch.folders()), "one\n").expect("written");
        let reader = Reader::open(Ok(scratch.folders()), ManualClock::default().clock());
        let followed = reader.follow(&mut |_| Err(io::Error::other("closed")), &|| false);
        assert!(matches!(followed, Err(Trouble::Unwritable(_))));
    }
}
