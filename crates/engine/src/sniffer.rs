use crate::capturing::{CaptureService, CaptureSystem, Capturing};
use crate::service::{Changes, Handle, StartError, start};

pub struct Parts {
    pub capture: Box<dyn CaptureSystem>,
}

#[cfg(windows)]
impl Parts {
    #[must_use]
    pub fn windows() -> Self {
        Self {
            capture: Box::new(crate::capturing::WindowsCapture),
        }
    }
}

pub struct Sniffer {
    pub changes: Changes,
    pub capture: Handle<CaptureService>,
}

impl Sniffer {
    pub fn assemble(parts: Parts) -> Result<Self, StartError> {
        let changes = Changes::default();
        start(
            Capturing::default(),
            &changes.doorbell(),
            move |publisher, mailbox| CaptureService::new(publisher, parts.capture, mailbox),
        )
        .map(|capture| Self { changes, capture })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use super::{Parts, Sniffer};
    use crate::adapter::{Adapter, CaptureAdapter, InterfaceAddress};
    use crate::block::AddressBlock;
    use crate::capture::CaptureEvent;
    use crate::capturing::{CaptureState, CaptureSystem, Capturing, Command};
    use crate::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use crate::service::Sink;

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
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sniffer.capture.read(&is_done) && Instant::now() < deadline {
            let _ = sniffer.changes.wait(Duration::from_millis(20));
        }
        sniffer.capture.read(is_done)
    }

    #[test]
    fn starts_the_capture_service_on_the_shared_doorbell() {
        let sniffer = Sniffer::assemble(Parts {
            capture: Box::new(OnePc),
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
