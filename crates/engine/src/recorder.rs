use std::fmt;
use std::io::{self, BufWriter, Write};
use std::mem;
use std::time::Instant;

use crate::capture::{STATISTICS_INTERVAL, Statistics};
use crate::capturing::{self, CaptureService, CaptureState, Capturing, Feed, Run, RunNumber};
use crate::recording::{Entry, FIRST_LINE, Note, Opening};
use crate::service::{self, Handle, Mailbox, Moment, Publisher, Service, StartError, View};
use crate::sniffer::Sniffer;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub datagrams: u64,
    pub notes: u64,
    pub closed: Option<u64>,
    pub failure: Option<String>,
}

pub enum Command {
    Note(Note),
}

pub enum Event {
    Heard(Feed),
}

pub struct Recorder {
    progress: Publisher<Progress>,
    written: Progress,
    output: BufWriter<Box<dyn Write + Send>>,
    capture: View<Capturing>,
    statistics: Option<(RunNumber, Statistics)>,
    next_save: Option<Instant>,
}

pub fn start(
    sniffer: &Sniffer,
    output: Box<dyn Write + Send>,
) -> Result<Handle<Recorder>, StartError> {
    service::start(
        Progress::default(),
        &sniffer.changes.doorbell(),
        |progress, mailbox| Recorder::new(progress, &mailbox, output, &sniffer.capture),
    )
}

impl Recorder {
    fn new(
        progress: Publisher<Progress>,
        mailbox: &Mailbox<Self>,
        output: Box<dyn Write + Send>,
        capture: &Handle<CaptureService>,
    ) -> Self {
        capture.send(capturing::Command::Subscribe(mailbox.sink(Event::Heard)));
        Self {
            progress,
            written: Progress::default(),
            output: BufWriter::new(output),
            capture: capture.view(),
            statistics: None,
            next_save: None,
        }
    }

    fn write(&mut self, line: &dyn fmt::Display) {
        if self.written.failure.is_none()
            && let Some(error) = writeln!(self.output, "{line}").err()
        {
            self.fail(&error);
        }
    }

    fn fail(&mut self, error: &io::Error) {
        self.written.failure = Some(format!("Sniffer couldn't write the recording: {error}"));
        let _ = mem::replace(&mut self.output, BufWriter::new(Box::new(io::sink()))).into_parts();
        self.publish();
    }

    fn publish(&mut self) {
        let written = self.written.clone();
        self.progress.update(|progress| *progress = written);
    }

    fn statistics(&mut self, now: Moment) {
        let latest = self.capture.read(|capturing| match capturing.state() {
            CaptureState::Capturing {
                run,
                statistics: Some(statistics),
            } => Some((run.number, *statistics)),
            _ => None,
        });
        if let Some((run, statistics)) = latest.filter(|_| latest != self.statistics) {
            self.statistics = latest;
            self.write(&Entry::Statistics {
                time: now.wall,
                run: u64::from(run),
                statistics,
            });
        }
    }

    fn flush(&mut self) {
        if self.written.failure.is_none()
            && let Some(error) = self.output.flush().err()
        {
            self.fail(&error);
        }
        self.publish();
    }
}

fn opening(run: &Run) -> Opening {
    Opening {
        run: u64::from(run.number),
        origin: run.adapter.origin,
        network: run.adapter.network,
        adapter: run.adapter.id(),
    }
}

impl Service for Recorder {
    type Command = Command;
    type Event = Event;
    type State = Progress;

    const THREAD: &str = "recorder";

    fn begin(&mut self, now: Moment) {
        self.write(&FIRST_LINE);
        self.next_save = now.instant.checked_add(STATISTICS_INTERVAL);
    }

    fn command(&mut self, command: Command, now: Moment) {
        let Command::Note(note) = command;
        self.written.notes += 1;
        self.write(&Entry::Note {
            time: now.wall,
            note,
        });
        self.publish();
    }

    fn event(&mut self, event: Event, now: Moment) {
        let Event::Heard(feed) = event;
        let time = now.wall;
        let entry = match feed {
            Feed::Started(run) => Entry::Started {
                time,
                opening: opening(&run),
            },
            Feed::Resumed(run) => Entry::Resumed {
                time,
                opening: opening(&run),
            },
            Feed::Datagram(datagram) => {
                self.written.datagrams += 1;
                Entry::Datagram(datagram)
            }
            Feed::Paused(run) => Entry::Paused {
                time,
                run: u64::from(run),
            },
            Feed::Closed(run) => {
                self.written.closed = Some(u64::from(run));
                Entry::Closed {
                    time,
                    run: u64::from(run),
                }
            }
        };
        self.write(&entry);
        self.statistics(now);
        self.publish();
    }

    fn due(&self) -> Option<Instant> {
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

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, SystemTime};

    use super::{Command, Progress, start};
    use crate::adapter::{Adapter, CaptureAdapter, InterfaceAddress};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEvent, STATISTICS_INTERVAL, Statistics};
    use crate::capturing::{CaptureState, CaptureSystem, Command as CaptureCommand};
    use crate::datagram::{Datagram, Direction, Ports};
    use crate::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use crate::recording::{Entry, FIRST_LINE, Note, entries};
    use crate::service::Sink;
    use crate::service::tests::until;
    use crate::sniffer::{Parts, Sniffer};

    const THIS_PC: Ipv4Addr = Ipv4Addr::new(192, 168, 18, 17);
    const PATIENCE: Duration = STATISTICS_INTERVAL.saturating_mul(5);

    #[derive(Clone, Default)]
    struct Pc {
        adapters: Arc<Mutex<Vec<Adapter>>>,
        watch: Arc<Mutex<Option<Sink<()>>>>,
        events: Arc<Mutex<Vec<CaptureEvent>>>,
    }

    impl Pc {
        fn with(events: Vec<CaptureEvent>) -> Self {
            let pc = Self::default();
            *lock(&pc.adapters) = vec![Adapter {
                name: "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}".to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                addresses: vec![InterfaceAddress {
                    address: THIS_PC,
                    network: AddressBlock::new(THIS_PC, 24).expect("a block"),
                }],
            }];
            *lock(&pc.events) = events;
            pc
        }

        fn unplug(&self) {
            lock(&self.adapters).clear();
            if let Some(watch) = lock(&self.watch).as_ref() {
                watch.deliver(());
            }
        }
    }

    fn lock<T>(shared: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    impl CaptureSystem for Pc {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            Ok(Npcap {
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, String> {
            Ok(lock(&self.adapters).clone())
        }

        fn internet_address(&self) -> Option<IpAddr> {
            Some(IpAddr::V4(THIS_PC))
        }

        fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>> {
            *lock(&self.watch) = Some(changes);
            Some(Box::new(()))
        }

        fn open(
            &self,
            _adapter: &CaptureAdapter,
            events: Sink<CaptureEvent>,
        ) -> Result<(), String> {
            for event in lock(&self.events).drain(..) {
                events.deliver(event);
            }
            Ok(())
        }
    }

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

    fn datagram(bytes: u16) -> Datagram {
        Datagram {
            remote: Ipv4Addr::new(162, 159, 207, 0),
            local: THIS_PC,
            hardware: None,
            ports: Ports {
                local: 57_365,
                remote: 3478,
            },
            direction: Direction::Sent,
            bytes,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_534),
        }
    }

    fn engine(pc: &Pc) -> Sniffer {
        let sniffer = Sniffer::assemble(Parts {
            lists: Arc::new(crate::lists::tests::Pc::offline("recorder")),
            lookups: Box::new(crate::lookups::Unplugged),
            folders: Err(crate::folders::FolderError(
                "this test keeps no history".to_owned(),
            )),
            capture: Box::new(pc.clone()),
        })
        .expect("the engine starts");
        assert!(until(&sniffer.changes, PATIENCE, || sniffer
            .capture
            .read(|capturing| capturing.npcap().is_some())));
        sniffer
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
                Entry::Note { .. } => "note",
                Entry::Statistics { .. } => "statistics",
                Entry::Ended { .. } => "ended",
            })
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn records_a_run_its_datagrams_and_a_note_in_order() {
        let pc = Pc::with(vec![
            CaptureEvent::Datagram(datagram(48)),
            CaptureEvent::Datagram(datagram(60)),
        ]);
        let sniffer = engine(&pc);
        let file = File::default();
        let recorder = start(&sniffer, Box::new(file.clone())).expect("the recorder starts");
        assert!(sniffer.capture.send(CaptureCommand::Start));
        assert!(until(&sniffer.changes, PATIENCE, || recorder
            .read(|progress| progress.datagrams == 2)));
        assert!(recorder.send(Command::Note(Note::new("friend left").expect("a note"))));
        assert!(until(&sniffer.changes, PATIENCE, || recorder
            .read(|progress| progress.notes == 1)));
        assert!(sniffer.capture.send(CaptureCommand::Stop));
        assert!(until(&sniffer.changes, PATIENCE, || file
            .text()
            .contains(" closed 1\n")));
        assert!(recorder.stop());
        let saved = file.entries();
        assert_eq!(
            kinds(&saved),
            ["started", "datagram", "datagram", "note", "closed", "ended"]
        );
        assert_eq!(
            saved.get(1..3),
            Some(&[Entry::Datagram(datagram(48)), Entry::Datagram(datagram(60))][..])
        );
        assert!(file.text().starts_with(&format!("{FIRST_LINE}\n")));
    }

    #[test]
    fn records_a_capture_it_joins_late_and_its_pause() {
        let pc = Pc::with(Vec::new());
        let sniffer = engine(&pc);
        assert!(sniffer.capture.send(CaptureCommand::Start));
        assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
            |capturing| matches!(capturing.state(), CaptureState::Capturing { .. })
        )));
        let file = File::default();
        let recorder = start(&sniffer, Box::new(file.clone())).expect("the recorder starts");
        pc.unplug();
        assert!(until(&sniffer.changes, PATIENCE, || file
            .text()
            .contains(" paused 1\n")));
        assert!(recorder.stop());
        assert_eq!(kinds(&file.entries()), ["resumed", "paused", "ended"]);
    }

    #[test]
    fn writes_the_kernel_statistics_once_each_time_they_change() {
        let statistics = Statistics {
            received: 32,
            dropped: 0,
        };
        let pc = Pc::with(vec![
            CaptureEvent::Statistics(statistics),
            CaptureEvent::Datagram(datagram(48)),
        ]);
        let sniffer = engine(&pc);
        let file = File::default();
        let recorder = start(&sniffer, Box::new(file.clone())).expect("the recorder starts");
        assert!(sniffer.capture.send(CaptureCommand::Start));
        assert!(until(&sniffer.changes, PATIENCE, || sniffer.capture.read(
            |capturing| matches!(
                capturing.state(),
                CaptureState::Capturing {
                    statistics: Some(_),
                    ..
                }
            )
        )));
        assert!(until(&sniffer.changes, PATIENCE, || recorder
            .read(|progress| progress.datagrams == 1)));
        assert!(recorder.stop());
        assert_eq!(
            kinds(&file.entries()),
            ["started", "statistics", "datagram", "ended"]
        );
    }

    #[test]
    fn reports_a_recording_it_cannot_write_and_writes_nothing_after() {
        let first_line = format!("{FIRST_LINE}\n");
        for (room, note) in [
            (0, "friend left"),
            (first_line.len(), &*"long ".repeat(2000)),
        ] {
            let sniffer = engine(&Pc::with(Vec::new()));
            let full = Full::with_room(room);
            let recorder = start(&sniffer, Box::new(full.clone())).expect("the recorder starts");
            assert!(until(&sniffer.changes, PATIENCE, || full.file.text()
                == first_line
                || recorder.read(|progress| progress.failure.is_some())));
            assert!(recorder.send(Command::Note(Note::new(note).expect("a note"))));
            assert!(until(&sniffer.changes, PATIENCE, || recorder
                .read(|progress| progress.failure.is_some())));
            assert_eq!(
                recorder.read(Progress::clone).failure.as_deref(),
                Some("Sniffer couldn't write the recording: the disk is full")
            );
            assert!(recorder.stop());
            assert_eq!(full.file.text().len(), room, "{room}");
        }
    }

    #[test]
    fn saves_a_note_queued_just_before_it_finishes() {
        let sniffer = engine(&Pc::with(Vec::new()));
        let file = File::default();
        let recorder = start(&sniffer, Box::new(file.clone())).expect("the recorder starts");
        assert!(recorder.send(Command::Note(Note::new("friend left").expect("a note"))));
        assert!(recorder.finish().is_ok());
        assert_eq!(kinds(&file.entries()), ["note", "ended"]);
        assert!(file.entries().iter().any(
            |entry| matches!(entry, Entry::Note { note, .. } if note.to_string() == "friend left")
        ));
    }
}
