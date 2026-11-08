use std::sync::Arc;

use crate::capturing::{CaptureService, CaptureSystem, Capturing, Command};
use crate::folders::{FolderError, Folders};
use crate::lists::{Lists, ListsService, ListsSystem};
use crate::lookups::{self, LookupService, LookupSystem, Lookups};
use crate::service::Sink;
use crate::service::{Changes, Handle, StartError, start};
use crate::session::{self, Numbers, Owners, Session, SessionService};
use crate::storage::{self, Event, Reply, StorageService, Stored};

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
            capture: Box::new(crate::capturing::WindowsCapture),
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
    flush: Option<Arc<Sink<Event>>>,
    pub session: Option<Handle<SessionService>>,
    pub lookups: Handle<LookupService>,
    pub lists: Handle<ListsService>,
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
        let capture = start(
            Capturing::default(),
            &changes.doorbell(),
            move |publisher, mailbox| CaptureService::new(publisher, capture_system, mailbox),
        );
        capture.and_then(|capture| {
            let feed = capture.commands();
            let mut flush = None;
            let slot = &mut flush;
            start(
                Stored::default(),
                &changes.doorbell(),
                move |publisher, mailbox| {
                    let service = StorageService::new(publisher, folders);
                    feed.send(Command::Subscribe(mailbox.sink(Event::Feed)));
                    *slot = Some(Arc::new(mailbox.sink(|event| event)));
                    service
                },
            )
            .and_then(|storage| {
                capture.send(Command::Choose(
                    storage.read(|stored| stored.notebook.choice().clone()),
                ));
                let feeds = capture.commands();
                start(
                    Lookups::default(),
                    &changes.doorbell(),
                    move |publisher, mailbox| {
                        feeds.send(Command::Subscribe(mailbox.sink(lookups::Event::Feed)));
                        LookupService::new(publisher, lookup_system, mailbox)
                    },
                )
                .and_then(|lookup_service| {
                    let commands = capture.commands();
                    start(
                        Lists::default(),
                        &changes.doorbell(),
                        move |publisher, mailbox| {
                            ListsService::new(
                                publisher,
                                lists_system,
                                mailbox,
                                Box::new(move |feed| {
                                    commands.send(Command::Subscribe(feed));
                                }),
                            )
                        },
                    )
                    .map(|lists| Self {
                        changes,
                        capture,
                        storage,
                        flush,
                        session: None,
                        lookups: lookup_service,
                        lists,
                    })
                })
            })
        })
    }

    #[must_use]
    pub fn stop(self) -> bool {
        let is_capture_stopped = self.capture.stop();
        if let Some(flush) = &self.flush {
            let (reply, answer) = Reply::channel();
            flush.deliver(Event::Flush(reply));
            let _ = answer.recv();
        }
        self.storage.stop() && is_capture_stopped
    }

    pub fn measure(&mut self, numbers: Numbers, owners: Box<dyn Owners>) -> Result<(), StartError> {
        let capture = self.capture.commands();
        let events = self.flush.as_ref().map(Arc::clone);
        start(
            Session::new(numbers),
            &self.changes.doorbell(),
            move |publisher, mailbox| {
                let rejoins = Sink::new(move |rejoin: session::Rejoin| {
                    events.as_ref().is_some_and(|events| {
                        events.deliver(Event::Rejoin(storage::Rejoin {
                            datagram: rejoin.datagram,
                            previous_last: rejoin.previous_last,
                        }))
                    })
                });
                SessionService::new(publisher, owners, &capture, &mailbox, rejoins)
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

    use super::{Parts, Sniffer};
    use crate::adapter::{Adapter, CaptureAdapter, InterfaceAddress};
    use crate::block::AddressBlock;
    use crate::capture::CaptureEvent;
    use crate::capturing::{CaptureState, CaptureSystem, Capturing, Command};
    use crate::datagram::{Datagram, Direction};
    use crate::folders::FolderError;
    use crate::lists::Lists;
    use crate::lists::tests::Pc;
    use crate::lookups::{Lookup, Unplugged};
    use crate::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use crate::service::Sink;
    use crate::service::tests::until;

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

        fn list_adapters(&self, _npcap: &Npcap) -> Result<Vec<Adapter>, String> {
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
}
