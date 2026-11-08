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
    events: Option<Mailbox<StorageService>>,
    pub session: Option<Handle<SessionService>>,
    pub lookups: Handle<LookupService>,
    pub lists: Handle<ListsService>,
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

impl Sniffer {
    pub fn assemble(parts: Parts) -> Result<Self, StartError> {
        let Parts {
            capture: capture_system,
            folders,
            lookups: lookup_system,
            lists: lists_system,
        } = parts;
        let changes = Changes::default();
        let wiring = Arc::new(Wiring::default());
        let capture = start(
            Capturing::default(),
            &changes.doorbell(),
            move |publisher, mailbox| CaptureService::new(publisher, capture_system, mailbox),
        );
        capture.and_then(|capture| {
            let feed = capture.commands();
            let mut events = None;
            let slot = &mut events;
            let wire = Arc::clone(&wiring);
            start(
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
            )
            .and_then(|storage| {
                wiring.join(
                    &capture.commands(),
                    Command::Choose(storage.read(|stored| stored.notebook.choice().clone())),
                    "the saved adapter choice was sent",
                );
                wiring.check()?;
                let feeds = capture.commands();
                let wire = Arc::clone(&wiring);
                start(
                    Lookups::default(),
                    &changes.doorbell(),
                    move |publisher, mailbox| {
                        wire.join(
                            &feeds,
                            Command::Subscribe(mailbox.sink(lookups::Event::Feed)),
                            "the lookup feed joined it",
                        );
                        LookupService::new(publisher, lookup_system, mailbox)
                    },
                )
                .and_then(|lookup_service| {
                    wiring.check()?;
                    let commands = capture.commands();
                    let wire = Arc::clone(&wiring);
                    start(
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
                            )
                        },
                    )
                    .and_then(|lists| {
                        wiring.check()?;
                        Ok(Self {
                            changes,
                            capture,
                            storage,
                            events,
                            session: None,
                            lookups: lookup_service,
                            lists,
                        })
                    })
                })
            })
        })
    }

    pub fn record(
        &self,
        path: &str,
        create: impl FnOnce(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
    ) -> Result<Recording, RecordingError> {
        crate::recorder::start(self, path, create)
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
        match (saved, outcomes.into_iter().find_map(Result::err)) {
            (Some(problem), _) => Err(StopError::Save(problem)),
            (None, Some(stopped)) => Err(StopError::Service(stopped)),
            (None, None) => Ok(()),
        }
    }

    pub fn measure(&mut self, numbers: Numbers, owners: Box<dyn Owners>) -> Result<(), StartError> {
        let capture = self.capture.commands();
        let history = self
            .events
            .as_ref()
            .map(|mailbox| mailbox.sink(|event: Event| event));
        start(
            Session::new(numbers),
            &self.changes.doorbell(),
            move |publisher, mailbox| {
                let history = history.unwrap_or_else(|| Sink::new(|_| false));
                SessionService::new(publisher, owners, &capture, &mailbox, history)
            },
        )
        .map(|session| self.session = Some(session))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use super::{Parts, Sniffer, StopError, Wiring};
    use crate::adapter::{Adapter, CaptureAdapter, Choice, InterfaceAddress};
    use crate::block::AddressBlock;
    use crate::capture::CaptureEvent;
    use crate::capturing::{CaptureService, CaptureState, CaptureSystem, Capturing, Command};
    use crate::datagram::{Datagram, Direction};
    use crate::folders::FolderError;
    use crate::lists::Lists;
    use crate::lists::tests::Pc;
    use crate::lookups::{Lookup, Unplugged};
    use crate::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use crate::service::Sink;
    use crate::service::tests::until;
    use crate::service::{Changes, StartError, start};

    const THIS_PC: Ipv4Addr = Ipv4Addr::new(192, 168, 18, 17);
    const GOOGLE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

    struct OnePc;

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
        ) -> Result<(), String> {
            events.deliver(CaptureEvent::Datagram(Datagram {
                ports: crate::datagram::Ports {
                    local: 3074,
                    remote: 3074,
                },
                remote: GOOGLE,
                local: THIS_PC,
                hardware: None,
                direction: Direction::Sent,
                bytes: 100,
                time: SystemTime::UNIX_EPOCH,
            }));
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
        });
        assert_eq!(
            save.to_string(),
            "Sniffer couldn't use its storage: disk I/O error"
        );
        assert_eq!(service.to_string(), "Sniffer's storage service stopped.");
    }

    #[test]
    fn starts_every_service_on_the_shared_doorbell() {
        let mut pc = Pc::new("sniffer");
        pc.can_exchange = false;
        let sniffer = Sniffer::assemble(Parts {
            capture: Box::new(OnePc),
            folders: Err(FolderError("no folders in this test".to_owned())),
            lookups: Box::new(Unplugged),
            lists: Arc::new(pc),
        })
        .expect("the services start");
        assert!(settle(&sniffer, |capturing| capturing.npcap().is_some()));
        assert!(sniffer.capture.send(Command::Start));
        assert!(settle(&sniffer, |capturing| matches!(
            capturing.state(),
            CaptureState::Capturing { .. }
        )));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.lookups.read(|lookups| {
                lookups
                    .answers(GOOGLE)
                    .is_some_and(|answers| answers.hostname == Lookup::Offline)
            })
        }));
        assert!(until(&sniffer.changes, Duration::from_secs(10), || sniffer
            .lists
            .read(Lists::is_idle)));
    }

    #[test]
    fn a_wiring_send_that_a_stopped_capture_refuses_names_it() {
        let changes = Changes::default();
        let capture = start(
            Capturing::default(),
            &changes.doorbell(),
            |publisher, mailbox| CaptureService::new(publisher, Box::new(OnePc), mailbox),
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
        assert!(capture.stop());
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
}
