use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use super::CaptureSystem;
use crate::adapter::{self, Adapter, AddressWatch, CaptureAdapter, ListFailure};
use crate::capture::{self, CaptureEvent, Unopened};
use crate::message::Message;
use crate::npcap::{self, Npcap, NpcapLibrary, NpcapProblem};
use crate::service::Sink;
use crate::special::Registry;

#[derive(Default)]
pub struct WindowsCapture {
    loaded: OnceLock<NpcapLibrary>,
}

impl CaptureSystem for WindowsCapture {
    fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
        let loaded = npcap::detect()?;
        let npcap = loaded.npcap();
        let _ = self.loaded.set(loaded);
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

    fn watch_addresses(&self, changes: Sink<()>, failures: Sink<Message>) -> Option<Box<dyn Send>> {
        AddressWatch::start(
            move || {
                changes.has_delivered(());
            },
            move |cause| {
                failures.has_delivered(cause);
            },
        )
        .map(|watch| Box::new(watch) as Box<dyn Send>)
    }

    fn open(
        &self,
        adapter: &CaptureAdapter,
        events: Sink<CaptureEvent>,
        special: Arc<Registry>,
    ) -> Result<(), Unopened> {
        let Some(loaded) = self.loaded.get() else {
            return Err(Unopened::NotLoaded);
        };
        capture::start(
            loaded,
            adapter.name.clone(),
            adapter.network,
            special,
            move |event| events.has_delivered(event),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use crate::adapter::{self, choose};
    use crate::capture::STATISTICS_INTERVAL;
    use crate::capturing::{CaptureState, CaptureSystem, Capturing, Command};
    use crate::sniffer::{Parts, Sniffer};
    use crate::special::Registry;
    use crate::test_support::settle_within;

    use super::WindowsCapture;

    const PATIENCE: Duration = crate::test_support::PATIENCE;

    fn listed() -> Sniffer {
        let sniffer = Sniffer::assemble(Parts::windows(), None).expect("the services start");
        assert!(settle_within(
            sniffer.changes_handle(),
            sniffer.capture_handle(),
            PATIENCE,
            |capturing| { capturing.is_settled() }
        ));
        sniffer
    }

    #[test]
    fn lists_no_adapter_before_npcap_is_loaded() {
        let capture = WindowsCapture::default();
        assert!(capture.list_adapters().is_err());
    }

    #[test]
    fn opens_no_capture_before_npcap_is_loaded() {
        let capture = WindowsCapture::default();
        let adapter = adapter::CaptureAdapter {
            name: "\\Device\\NPF_Loopback".to_owned(),
            description: "Adapter for loopback traffic capture".to_owned(),
            network: crate::block::AddressBlock::try_from("127.0.0.0/8").expect("a block"),
            origin: adapter::Origin::ThisComputer,
        };
        let events = crate::service::Sink::new(|_| true);
        assert!(
            capture
                .open(&adapter, events, Arc::new(Registry::built_in()))
                .is_err()
        );
    }

    #[test]
    fn lists_the_adapters_npcap_gives_with_npcap() {
        let sniffer = listed();
        let loaded = crate::npcap::detect().expect("Npcap loads");
        let adapters = adapter::list(&loaded).expect("Npcap lists the adapters");
        assert_ne!(adapters, []);
        assert_eq!(
            sniffer
                .capture_handle()
                .read(|capturing| capturing.adapters().to_vec()),
            adapters
        );
    }

    #[test]
    fn picks_automatically_from_the_adapters_and_the_route_to_the_internet_with_npcap() {
        let sniffer = listed();
        let loaded = crate::npcap::detect().expect("Npcap loads");
        let adapters = adapter::list(&loaded).expect("Npcap lists the adapters");
        let expected = choose(&adapters, adapter::internet_address());
        assert!(expected.is_some());
        assert_eq!(
            sniffer.capture_handle().read(Capturing::automatic),
            expected
        );
    }

    #[test]
    fn follows_the_address_changes_windows_reports_with_npcap() {
        let sniffer = listed();
        assert!(
            sniffer
                .capture_handle()
                .read(Capturing::is_following_adapters)
        );
    }

    #[test]
    fn reports_the_kernel_count_of_the_adapter_automatic_picks_with_npcap() {
        let sniffer = listed();
        assert!(sniffer.capture_handle().has_sent(Command::start()));
        assert!(settle_within(
            sniffer.changes_handle(),
            sniffer.capture_handle(),
            STATISTICS_INTERVAL * 2 + PATIENCE,
            |capturing| matches!(
                capturing.state(),
                CaptureState::Capturing {
                    statistics: Some(_),
                    ..
                }
            )
        ));
    }
}
