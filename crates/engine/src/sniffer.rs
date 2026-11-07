use crate::capturing::{CaptureService, CaptureSystem, Capturing, Command};
use crate::folders::{FolderError, Folders};
use crate::service::Sink;
use crate::service::{Changes, Handle, StartError, start};
use crate::session::{Numbers, Owners, Session, SessionService};
use crate::storage::{Event, Reply, StorageService, Stored};

pub struct Parts {
    pub capture: Box<dyn CaptureSystem>,
    pub folders: Result<Folders, FolderError>,
}

#[cfg(windows)]
impl Parts {
    #[must_use]
    pub fn windows() -> Self {
        Self {
            capture: Box::new(crate::capturing::WindowsCapture),
            folders: Folders::locate(),
        }
    }
}

pub struct Sniffer {
    pub changes: Changes,
    pub capture: Handle<CaptureService>,
    pub storage: Handle<StorageService>,
    flush: Option<Sink<Event>>,
    pub session: Option<Handle<SessionService>>,
}

impl Sniffer {
    pub fn assemble(parts: Parts) -> Result<Self, StartError> {
        let Parts { capture, folders } = parts;
        let changes = Changes::default();
        let capture = start(
            Capturing::default(),
            &changes.doorbell(),
            move |publisher, mailbox| CaptureService::new(publisher, capture, mailbox),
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
                    *slot = Some(mailbox.sink(|event| event));
                    service
                },
            )
            .map(|storage| {
                capture.send(Command::Choose(
                    storage.read(|stored| stored.notebook.choice().clone()),
                ));
                Self {
                    changes,
                    capture,
                    storage,
                    flush,
                    session: None,
                }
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
        start(
            Session::new(numbers),
            &self.changes.doorbell(),
            move |publisher, mailbox| SessionService::new(publisher, owners, &capture, &mailbox),
        )
        .map(|session| self.session = Some(session))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use super::{Parts, Sniffer};
    use crate::adapter::{Adapter, CaptureAdapter, InterfaceAddress};
    use crate::block::AddressBlock;
    use crate::capture::CaptureEvent;
    use crate::capturing::{CaptureState, CaptureSystem, Capturing, Command};
    use crate::folders::FolderError;
    use crate::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use crate::service::Sink;
    use crate::service::tests::until;

    const THIS_PC: Ipv4Addr = Ipv4Addr::new(192, 168, 18, 17);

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
            _events: Sink<CaptureEvent>,
        ) -> Result<(), String> {
            Ok(())
        }
    }

    fn settle(sniffer: &Sniffer, is_done: impl Fn(&Capturing) -> bool) -> bool {
        until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.capture.read(&is_done)
        })
    }

    #[test]
    fn starts_the_capture_service_on_the_shared_doorbell() {
        let sniffer = Sniffer::assemble(Parts {
            capture: Box::new(OnePc),
            folders: Err(FolderError("no folders in this test".to_owned())),
        })
        .expect("the services start");
        assert!(settle(&sniffer, |capturing| capturing.npcap().is_some()));
        assert!(sniffer.capture.send(Command::Start));
        assert!(settle(&sniffer, |capturing| matches!(
            capturing.state(),
            CaptureState::Capturing { .. }
        )));
    }
}
