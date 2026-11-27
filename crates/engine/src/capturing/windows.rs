use std::net::IpAddr;
use std::sync::Arc;

use super::{CaptureSystem, LoadedCapture};
use crate::adapter::{self, Adapter, CaptureAdapter, ListFailure};
use crate::capture::{self, Observation, Unopened};
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::notification::AddressChanges;
use crate::npcap::{self, Defect, Npcap, NpcapLibrary};
use crate::processes::{self, Reading};
use crate::service::{Cause, Sink};
use crate::special::Registry;

#[derive(Clone, Copy, Debug)]
pub struct WindowsCapture;

impl CaptureSystem for WindowsCapture {
    fn read_processes(&self) -> Result<Reading, Message> {
        processes::read()
    }

    fn detect_npcap(&self) -> Result<(Npcap, Box<dyn LoadedCapture>), Defect> {
        let loaded = npcap::detect()?;
        Ok((loaded.npcap(), Box::new(loaded)))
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
}

impl LoadedCapture for NpcapLibrary {
    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
        adapter::list(self)
    }

    fn open(
        &self,
        adapter: &CaptureAdapter,
        mirroring: Mirroring,
        events: Sink<Vec<Observation>>,
        special: Arc<Registry>,
    ) -> Result<(), Unopened> {
        capture::start(
            self,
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
    use crate::adapter::{self, Adapter, choose};
    use crate::capturing::CaptureState;
    use crate::npcap;
    use crate::sniffer::{Need, Parts, Readiness, Sniffer};
    use crate::testing::{Scratch, has_started, until};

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
