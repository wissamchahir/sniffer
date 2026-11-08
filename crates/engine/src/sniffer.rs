use std::fmt;
use std::sync::{Arc, OnceLock};

use crate::capturing::{CaptureService, CaptureSystem, Capturing, Command};
use crate::folders::{FolderError, Folders};
use crate::lists::{Lists, ListsService, ListsSystem};
use crate::lookups::{self, LookupService, LookupSystem, Lookups};
use crate::recorder::{Recording, RecordingError};
use crate::service::Sink;
use crate::service::{Changes, Commands, Handle, Mailbox, Service, StartError, Stopped, start};
use crate::session::{Numbers, Owners, Session, SessionService};
use crate::special::Registry;
use crate::storage::{Event, Problem, StorageService, Stored};

#[derive(Default)]
struct Wiring(OnceLock<StartError>);

impl Wiring {
    fn join<S: Service>(&self, commands: &Commands<S>, command: S::Command, next: &str) {
        if !commands.send(command) {
            let _ = self.0.set(StartError {
                thread: S::THREAD.to_owned(),
                reason: format!("it stopped before {next}"),
            });
        }
    }

    fn check(&self) -> Result<(), StartError> {
        self.0.get().map_or(Ok(()), |error| {
            Err(StartError {
                thread: error.thread.clone(),
                reason: error.reason.clone(),
            })
        })
    }
}

pub struct Parts {
    pub capture: Box<dyn CaptureSystem>,
    pub folders: Result<Folders, FolderError>,
    pub lookups: Box<dyn LookupSystem>,
    pub lists: Arc<dyn ListsSystem>,
}

pub struct SessionParts {
    pub numbers: Numbers,
    pub owners: Box<dyn Owners>,
}

#[cfg(windows)]
impl Parts {
    #[must_use]
    pub fn windows() -> Self {
        Self {
            capture: Box::new(crate::capturing::WindowsCapture::default()),
            folders: Folders::locate(),
            lookups: Box::new(lookups::WindowsLookups),
            lists: Arc::new(crate::lists::WindowsLists),
        }
    }
}

pub struct Sniffer {
    pub changes: Changes,
    pub capture: Handle<CaptureService>,
    pub storage: Handle<StorageService>,
    pub lookups: Handle<LookupService>,
    pub lists: Handle<ListsService>,
    session: Option<Handle<SessionService>>,
}

fn start_session(
    parts: SessionParts,
    events: Option<Mailbox<StorageService>>,
    capture: Commands<CaptureService>,
    changes: &Changes,
    wiring: Arc<Wiring>,
) -> Result<Handle<SessionService>, StartError> {
    let SessionParts { numbers, owners } = parts;
    start(
        Session::new(numbers),
        &changes.doorbell(),
        move |publisher, mailbox| {
            let fallback = Sink::new(|_: Event| false);
            let history = events.map_or(fallback, |events| events.sink(|event: Event| event));
            wiring.join(
                &capture,
                Command::RouteHistory(mailbox.sink(|feed| feed)),
                "the session feed joined it",
            );
            SessionService::new(publisher, owners, history)
        },
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopError {
    Save(Problem),
    Service(Stopped),
}

impl fmt::Display for StopError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Save(problem) => problem.fmt(formatter),
            Self::Service(stopped) => stopped.fmt(formatter),
        }
    }
}

fn start_capture(
    changes: &Changes,
    system: Box<dyn CaptureSystem>,
    special: Arc<Registry>,
) -> Result<Handle<CaptureService>, StartError> {
    start(
        Capturing::default(),
        &changes.doorbell(),
        move |publisher, mailbox| CaptureService::new(publisher, system, mailbox, special),
    )
}

impl Sniffer {
    pub fn assemble(parts: Parts, session: Option<SessionParts>) -> Result<Self, StartError> {
        let Parts {
            capture: capture_system,
            folders,
            lookups: lookup_system,
            lists: lists_system,
        } = parts;
        let changes = Changes::default();
        let wiring = Arc::new(Wiring::default());
        let special = Arc::new(Registry::built_in());
        let capture = start_capture(&changes, capture_system, Arc::clone(&special))?;
        let feed = capture.commands();
        let mut events = None;
        let slot = &mut events;
        let wire = Arc::clone(&wiring);
        let storage = start(
            Stored::default(),
            &changes.doorbell(),
            move |publisher, mailbox| {
                let service = StorageService::new(publisher, folders);
                wire.join(
                    &feed,
                    Command::RouteHistory(mailbox.sink(Event::Feed)),
                    "the history feed joined it",
                );
                *slot = Some(mailbox);
                service
            },
        );
        let storage = storage?;
        wiring.join(
            &capture.commands(),
            Command::Choose(storage.read(|stored| stored.notebook.choice().clone())),
            "the saved adapter choice was sent",
        );
        wiring.check()?;
        let feeds = capture.commands();
        let wire = Arc::clone(&wiring);
        let lookup_special = Arc::clone(&special);
        let lookups = start(
            Lookups::default(),
            &changes.doorbell(),
            move |publisher, mailbox| {
                wire.join(
                    &feeds,
                    Command::SubscribePeers(mailbox.sink(lookups::Event::Peer)),
                    "the lookup peers joined it",
                );
                LookupService::new(publisher, lookup_system, mailbox, lookup_special)
            },
        );
        let lookups = lookups?;
        wiring.check()?;
        let commands = capture.commands();
        let wire = Arc::clone(&wiring);
        let lists_special = Arc::clone(&special);
        let lists = start(
            Lists::default(),
            &changes.doorbell(),
            move |publisher, mailbox| {
                ListsService::new(
                    publisher,
                    lists_system,
                    mailbox,
                    Box::new(move |feed| {
                        wire.join(
                            &commands,
                            Command::Subscribe(feed),
                            "the list feed joined it",
                        );
                    }),
                    lists_special,
                )
            },
        );
        let lists = lists?;
        wiring.check()?;
        let session = session
            .map(|session| {
                start_session(
                    session,
                    events.take(),
                    capture.commands(),
                    &changes,
                    Arc::clone(&wiring),
                )
            })
            .transpose()?;
        wiring.check()?;
        Ok(Self {
            changes,
            capture,
            storage,
            lookups,
            lists,
            session,
        })
    }

    pub fn record(
        &self,
        path: &str,
        create: impl FnOnce(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
    ) -> Result<Recording, RecordingError> {
        crate::recorder::start(self, path, create)
    }

    #[must_use]
    pub fn session(&self) -> Option<&Handle<SessionService>> {
        self.session.as_ref()
    }

    #[must_use]
    pub fn died(&self) -> Option<Stopped> {
        [
            self.capture.death(),
            self.storage.death(),
            self.lookups.death(),
            self.lists.death(),
            self.session.as_ref().and_then(Handle::death),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|(order, _)| *order)
        .map(|(_, stopped)| stopped)
    }

    pub fn stop(mut self) -> Result<(), StopError> {
        let storage = self.storage.view();
        let mut outcomes = vec![self.capture.finish()];
        if let Some(session) = self.session.take() {
            outcomes.push(session.finish());
        }
        outcomes.push(self.lookups.finish());
        outcomes.push(self.lists.finish());
        outcomes.push(self.storage.finish());
        let saved = storage.read(|stored| stored.final_save.clone());
        let stopped = outcomes
            .into_iter()
            .filter_map(Result::err)
            .min_by_key(|stopped| stopped.order);
        stop_error(saved, stopped)
    }
}

fn stop_error(saved: Option<Problem>, outcome: Option<Stopped>) -> Result<(), StopError> {
    match (saved, outcome) {
        (Some(problem), _) => Err(StopError::Save(problem)),
        (None, Some(stopped)) => Err(StopError::Service(stopped)),
        (None, None) => Ok(()),
    }
}

pub struct StorageOnly {
    pub changes: Changes,
    pub storage: Handle<StorageService>,
}

impl StorageOnly {
    pub fn open(folders: Result<Folders, FolderError>) -> Result<Self, StartError> {
        let changes = Changes::default();
        let storage = start(
            Stored::default(),
            &changes.doorbell(),
            move |publisher, _mailbox| StorageService::new(publisher, folders),
        );
        let storage = storage?;
        Ok(Self { changes, storage })
    }

    pub fn stop(self) -> Result<(), StopError> {
        let saved = self.storage.view();
        let outcome = self.storage.finish().err();
        stop_error(saved.read(|stored| stored.final_save.clone()), outcome)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use super::{Parts, Sniffer, StopError, StorageOnly, Wiring};
    use crate::adapter::{Adapter, CaptureAdapter, Choice, InterfaceAddress};
    use crate::block::AddressBlock;
    use crate::capture::CaptureEvent;
    use crate::capturing::{CaptureService, CaptureState, CaptureSystem, Capturing, Command};
    use crate::database::tests::Scratch;
    use crate::datagram::{Datagram, Direction};
    use crate::folders::{FolderError, Folders};
    use crate::lists::Lists;
    use crate::lists::hiding::{Approved, MemoryRules, Proposal, RuleBook, RuleId, Target};
    use crate::lists::tests::Pc;
    use crate::location::Locations;
    use crate::lookups::{Lookup, Unplugged};
    use crate::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use crate::peers::Traffic;
    use crate::service::Sink;
    use crate::service::tests::until;
    use crate::service::{Changes, StartError, start};
    use crate::special::Registry;
    use crate::storage::{Command as StorageCommand, Edit, ask};

    const THIS_PC: Ipv4Addr = Ipv4Addr::new(192, 168, 18, 17);
    const GOOGLE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
    const CLOUDFLARE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

    struct PanickingPc(OnePc);

    impl CaptureSystem for PanickingPc {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            self.0.detect_npcap()
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, String> {
            self.0.list_adapters()
        }

        fn internet_address(&self) -> Option<IpAddr> {
            self.0.internet_address()
        }

        fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>> {
            self.0.watch_addresses(changes)
        }

        fn open(
            &self,
            _adapter: &CaptureAdapter,
            _events: Sink<CaptureEvent>,
            _special: Arc<Registry>,
        ) -> Result<(), String> {
            panic!("the capture service gave up");
        }
    }

    struct OnePc;

    fn datagram(remote: Ipv4Addr) -> Datagram {
        Datagram {
            ports: crate::datagram::Ports {
                local: 3074,
                remote: 3074,
            },
            remote,
            local: THIS_PC,
            hardware: None,
            direction: Direction::Sent,
            bytes: 100,
            time: SystemTime::UNIX_EPOCH,
        }
    }

    impl CaptureSystem for OnePc {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            Ok(Npcap {
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, String> {
            Ok(vec![Adapter {
                name: "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}".to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                addresses: vec![InterfaceAddress {
                    address: THIS_PC,
                    network: AddressBlock::new(THIS_PC, 24).expect("a block"),
                }],
            }])
        }

        fn internet_address(&self) -> Option<IpAddr> {
            Some(IpAddr::V4(THIS_PC))
        }

        fn watch_addresses(&self, _changes: Sink<()>) -> Option<Box<dyn Send>> {
            None
        }

        fn open(
            &self,
            _adapter: &CaptureAdapter,
            events: Sink<CaptureEvent>,
            _special: Arc<Registry>,
        ) -> Result<(), String> {
            events.deliver(CaptureEvent::Datagram(datagram(GOOGLE)));
            Ok(())
        }
    }

    struct TwoPcs;

    impl CaptureSystem for TwoPcs {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            OnePc.detect_npcap()
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, String> {
            OnePc.list_adapters()
        }

        fn internet_address(&self) -> Option<IpAddr> {
            OnePc.internet_address()
        }

        fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>> {
            OnePc.watch_addresses(changes)
        }

        fn open(
            &self,
            _adapter: &CaptureAdapter,
            events: Sink<CaptureEvent>,
            _special: Arc<Registry>,
        ) -> Result<(), String> {
            events.deliver(CaptureEvent::Datagram(datagram(GOOGLE)));
            events.deliver(CaptureEvent::Datagram(datagram(CLOUDFLARE)));
            Ok(())
        }
    }

    fn settle(sniffer: &Sniffer, is_done: impl Fn(&Capturing) -> bool) -> bool {
        until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.capture.read(&is_done)
        })
    }

    #[test]
    fn says_why_stopping_fell_short() {
        let save = StopError::Save(crate::storage::Problem::Failed("disk I/O error".to_owned()));
        let service = StopError::Service(crate::service::Stopped {
            thread: "storage".to_owned(),
            cause: "the disk gave up".to_owned(),
            order: 0,
        });
        assert_eq!(
            save.to_string(),
            "Sniffer couldn't use its storage: disk I/O error"
        );
        assert_eq!(
            service.to_string(),
            "Sniffer's storage service stopped: the disk gave up"
        );
    }

    #[test]
    fn starts_every_service_on_the_shared_doorbell() {
        let mut pc = Pc::new("sniffer");
        pc.can_exchange = false;
        let sniffer = Sniffer::assemble(
            Parts {
                capture: Box::new(TwoPcs),
                folders: Err(FolderError("no folders in this test".to_owned())),
                lookups: Box::new(Unplugged),
                lists: Arc::new(pc),
            },
            None,
        )
        .expect("the services start");
        assert!(settle(&sniffer, |capturing| capturing.npcap().is_some()));
        assert!(sniffer.capture.send(Command::start()));
        assert!(settle(&sniffer, |capturing| matches!(
            capturing.state(),
            CaptureState::Capturing { .. }
        )));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.lookups.read(|lookups| {
                [GOOGLE, CLOUDFLARE].into_iter().all(|address| {
                    lookups
                        .answers(address)
                        .is_some_and(|answers| answers.hostname == Lookup::Offline)
                })
            })
        }));
        assert!(until(&sniffer.changes, Duration::from_secs(10), || sniffer
            .lists
            .read(Lists::is_idle)));
    }

    #[test]
    fn says_which_service_died_first_and_why() {
        let mut pc = Pc::new("sniffer-died");
        pc.can_exchange = false;
        let sniffer = Sniffer::assemble(
            Parts {
                capture: Box::new(PanickingPc(OnePc)),
                folders: Err(FolderError("no folders in this test".to_owned())),
                lookups: Box::new(Unplugged),
                lists: Arc::new(pc),
            },
            None,
        )
        .expect("the services start");
        assert!(settle(&sniffer, |capturing| capturing.npcap().is_some()));
        assert!(sniffer.capture.send(Command::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.died().is_some()
        }));
        let died = sniffer.died().expect("the capture service died");
        assert_eq!(died.thread, "capturing");
        assert_eq!(died.cause, "the capture service gave up");
        let stopped = sniffer.stop().expect_err("a service died");
        assert_eq!(
            stopped.to_string(),
            "Sniffer's capturing service stopped: the capture service gave up"
        );
    }

    fn confirm(proposal: Proposal) -> Approved {
        match proposal {
            Proposal::Clear(approved) => approved,
            Proposal::Warn(warned) => warned.confirm(),
        }
    }

    #[test]
    fn one_sightings_read_joins_the_peer_with_its_capture_and_its_hiding_rule() {
        let mut pc = Pc::new("sightings");
        pc.can_exchange = false;
        let sniffer = Sniffer::assemble(
            Parts {
                capture: Box::new(OnePc),
                folders: Err(FolderError("no folders in this test".to_owned())),
                lookups: Box::new(Unplugged),
                lists: Arc::new(pc),
            },
            None,
        )
        .expect("the services start");
        assert!(settle(&sniffer, |capturing| capturing.npcap().is_some()));
        assert!(sniffer.capture.send(Command::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer
                .capture
                .read(|capturing| capturing.peers().count() == 1)
        }));
        let book = RuleBook::open(Box::new(MemoryRules::default())).expect("a rule book");
        let sightings = sniffer.sightings(&book);
        assert_eq!(sightings.rows.len(), 1);
        let row = &sightings.rows[0];
        assert_eq!(row.address, GOOGLE);
        assert_eq!(
            row.traffic.map(|traffic| traffic.sent),
            Some(Traffic {
                packets: 1,
                bytes: 100
            })
        );
        assert!(row.hidden_by.is_none());
        assert!(!sightings.is_measured);
        assert!(matches!(
            sightings.problems.first(),
            Some(crate::storage::Problem::NoFolders(_))
        ));
        let mut book = book;
        let warned = confirm(RuleBook::propose(
            Target::Network(46_555),
            None,
            &Locations::built_in(),
        ));
        book.add(warned).expect("the warned rule is added");
        let approved = confirm(RuleBook::propose(
            Target::Address(GOOGLE),
            None,
            &Locations::built_in(),
        ));
        book.add(approved).expect("the rule is added");
        let sightings = sniffer.sightings(&book);
        assert_eq!(
            sightings
                .rows
                .iter()
                .map(|row| row.hidden_by.map(|rule| rule.id))
                .collect::<Vec<_>>(),
            [Some(RuleId(2))]
        );
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn a_wiring_send_that_a_stopped_capture_refuses_names_it() {
        let changes = Changes::default();
        let capture = start(
            Capturing::default(),
            &changes.doorbell(),
            |publisher, mailbox| {
                CaptureService::new(
                    publisher,
                    Box::new(OnePc),
                    mailbox,
                    Arc::new(Registry::built_in()),
                )
            },
        )
        .expect("the capture service starts");
        let commands = capture.commands();
        let wiring = Wiring::default();
        wiring.join(
            &commands,
            Command::Choose(Choice::Automatic),
            "the saved adapter choice was sent",
        );
        assert_eq!(wiring.check(), Ok(()));
        assert!(capture.stop().is_ok());
        wiring.join(
            &commands,
            Command::Choose(Choice::Automatic),
            "the saved adapter choice was sent",
        );
        assert_eq!(
            wiring.check(),
            Err(StartError {
                thread: "capturing".to_owned(),
                reason: "it stopped before the saved adapter choice was sent".to_owned(),
            })
        );
    }

    #[test]
    fn a_storage_only_start_saves_the_notebook_without_the_other_services() {
        let scratch = Scratch::new("sniffer-storage-only");
        let folders = Folders::under(
            &scratch.path().join("Roaming"),
            &scratch.path().join("Local"),
        );
        let friend = Ipv4Addr::new(203, 0, 113, 7);
        let label = |storage: &StorageOnly| {
            storage.storage.read(|stored| {
                stored
                    .notebook
                    .peer(friend)
                    .and_then(|notes| notes.label.as_ref())
                    .map(|label| label.text.clone())
            })
        };
        let storage = StorageOnly::open(Ok(folders.clone())).expect("the storage starts");
        let edit = Edit::Label {
            peer: friend,
            text: Some("Friend".to_owned()),
        };
        assert_eq!(
            ask(&storage.storage, |reply| StorageCommand::Edit(edit, reply)),
            Ok(())
        );
        assert_eq!(label(&storage), Some("Friend".to_owned()));
        assert!(storage.stop().is_ok());
        let again = StorageOnly::open(Ok(folders)).expect("the storage starts again");
        assert_eq!(label(&again), Some("Friend".to_owned()));
        assert!(again.stop().is_ok());
    }
}
