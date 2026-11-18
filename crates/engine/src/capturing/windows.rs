use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use super::CaptureSystem;
use crate::adapter::{self, Adapter, CaptureAdapter, ListFailure};
use crate::capture::{self, Observation, Unopened};
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::notification::AddressChanges;
use crate::npcap::{self, Defect, Npcap, NpcapLibrary};
use crate::processes::{self, Reading};
use crate::service::{Cause, Sink};
use crate::special::Registry;

#[derive(Debug, Default)]
pub struct WindowsCapture {
    loaded: OnceLock<NpcapLibrary>,
}

impl CaptureSystem for WindowsCapture {
    fn read_processes(&self) -> Result<Reading, Message> {
        processes::read()
    }

    fn detect_npcap(&self) -> Result<Npcap, Defect> {
        let loaded = npcap::detect()?;
        let npcap = loaded.npcap();
        self.loaded.set(loaded).unwrap_or_default();
        Ok(npcap)
    }

    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
        let Some(loaded) = self.loaded.get() else {
            return Err(ListFailure::NotLoaded);
        };
        adapter::list(loaded)
    }

    fn internet_address(&self) -> Option<IpAddr> {
        adapter::internet_address()
    }

    fn watch_addresses(&self, changes: Sink<()>, failures: Sink<Cause>) -> Option<Box<dyn Send>> {
        AddressChanges::start(
            move || {
                changes.has_delivered(());
            },
            move |cause| {
                failures.has_delivered(cause);
            },
        )
        .map(|watch| -> Box<dyn Send> { Box::new(watch) })
    }

    fn open(
        &self,
        adapter: &CaptureAdapter,
        mirroring: Mirroring,
        events: Sink<Observation>,
        special: Arc<Registry>,
    ) -> Result<(), Unopened> {
        let Some(loaded) = self.loaded.get() else {
            return Err(Unopened::NotLoaded);
        };
        capture::start(
            loaded,
            adapter.name.clone(),
            adapter.network,
            mirroring,
            special,
            move |event| events.has_delivered(event),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::adapter::{self, Adapter, choose};
    use crate::capture::Unopened;
    use crate::capturing::{CaptureState, CaptureSystem as _};
    use crate::mirroring::Mirroring;
    use crate::sniffer::{Need, Parts, Readiness, Sniffer};
    use crate::special::Registry;
    use crate::test_support::{Scratch, has_started, until};

    use super::WindowsCapture;
    use crate::block::Subnet;
    use crate::npcap;
    use crate::service::Sink;

    fn listed(scratch: &Scratch) -> Sniffer {
        let parts = Parts {
            folders: Ok(scratch.folders()),
            ..Parts::windows()
        };
        let sniffer = Sniffer::assemble(parts, None).expect("the services start");
        assert_eq!(
            sniffer.ready(&[Need::Settled(None)], None, &|| false),
            Readiness::Ready
        );
        sniffer
    }

    fn npcap_adapters() -> Vec<Adapter> {
        let loaded = npcap::detect().expect("Npcap loads");
        adapter::list(&loaded).expect("Npcap lists the adapters")
    }

    #[test]
    fn lists_no_adapter_before_npcap_is_loaded() {
        let capture = WindowsCapture::default();
        capture
            .list_adapters()
            .expect_err("Npcap is not loaded yet");
    }

    #[test]
    fn opens_no_capture_before_npcap_is_loaded() {
        let capture = WindowsCapture::default();
        let adapter = adapter::CaptureAdapter {
            name: "\\Device\\NPF_Loopback".to_owned(),
            description: "Adapter for loopback traffic capture".to_owned(),
            network: Subnet::try_from("127.0.0.0/8").expect("a block"),
            origin: adapter::Origin::ThisComputer,
        };
        let events = Sink::new(|_| true);
        assert_eq!(
            capture.open(
                &adapter,
                Mirroring::Off,
                events,
                Arc::new(Registry::built_in())
            ),
            Err(Unopened::NotLoaded)
        );
    }

    #[test]
    fn lists_the_adapters_npcap_gives_with_npcap() {
        let scratch = Scratch::new();
        let sniffer = listed(&scratch);
        let adapters = npcap_adapters();
        assert_ne!(adapters, []);
        assert_eq!(sniffer.adapters().listed, adapters);
    }

    #[test]
    fn picks_automatically_from_the_adapters_and_the_route_to_the_internet_with_npcap() {
        let scratch = Scratch::new();
        let sniffer = listed(&scratch);
        let adapters = npcap_adapters();
        let expected = choose(&adapters, adapter::internet_address());
        let expected_adapter = expected.expect("an adapter reaches the internet");
        assert_eq!(sniffer.adapters().automatic, Some(expected_adapter));
    }

    #[test]
    fn follows_the_address_changes_windows_reports_with_npcap() {
        let scratch = Scratch::new();
        let sniffer = listed(&scratch);
        assert!(sniffer.capture().is_following_adapters);
    }

    #[test]
    fn reports_the_kernel_count_of_the_adapter_automatic_picks_with_npcap() {
        let scratch = Scratch::new();
        let sniffer = listed(&scratch);
        assert!(has_started(&sniffer));
        assert!(until(&sniffer, || matches!(
            sniffer.capture().state,
            CaptureState::Capturing {
                statistics: Some(_),
                ..
            }
        )));
    }
}
