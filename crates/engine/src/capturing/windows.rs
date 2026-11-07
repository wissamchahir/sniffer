use std::net::IpAddr;

use super::CaptureSystem;
use crate::adapter::{self, Adapter, AddressWatch, CaptureAdapter};
use crate::capture::{self, CaptureEvent};
use crate::npcap::{self, Npcap, NpcapProblem};
use crate::service::Sink;

pub struct WindowsCapture;

impl CaptureSystem for WindowsCapture {
    fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
        npcap::detect()
    }

    fn list_adapters(&self, _npcap: &Npcap) -> Result<Vec<Adapter>, String> {
        adapter::list()
    }

    fn internet_address(&self) -> Option<IpAddr> {
        adapter::internet_address()
    }

    fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>> {
        AddressWatch::start(move || {
            changes.deliver(());
        })
        .map(|watch| Box::new(watch) as Box<dyn Send>)
    }

    fn open(&self, adapter: &CaptureAdapter, events: Sink<CaptureEvent>) -> Result<(), String> {
        capture::start(adapter.name.clone(), adapter.network, move |event| {
            events.deliver(event)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::adapter::{self, choose};
    use crate::capture::STATISTICS_INTERVAL;
    use crate::capturing::{CaptureState, Capturing, Command, Source};
    use crate::service::tests::until;
    use crate::sniffer::{Parts, Sniffer};

    const PATIENCE: Duration = Duration::from_secs(5);

    fn settle(sniffer: &Sniffer, within: Duration, is_done: impl Fn(&Capturing) -> bool) -> bool {
        until(&sniffer.changes, within, || sniffer.capture.read(&is_done))
    }

    fn listed() -> Sniffer {
        let sniffer = Sniffer::assemble(Parts::windows()).expect("the services start");
        assert!(settle(&sniffer, PATIENCE, |capturing| {
            capturing.source() != Source::Unchecked
        }));
        sniffer
    }

    #[test]
    fn lists_the_adapters_npcap_gives() {
        let sniffer = listed();
        let adapters = adapter::list().expect("Npcap lists the adapters");
        assert_ne!(adapters, []);
        assert_eq!(
            sniffer
                .capture
                .read(|capturing| capturing.adapters().to_vec()),
            adapters
        );
    }

    #[test]
    fn picks_automatically_from_the_adapters_and_the_route_to_the_internet() {
        let sniffer = listed();
        let adapters = adapter::list().expect("Npcap lists the adapters");
        let expected = choose(&adapters, adapter::internet_address());
        assert!(expected.is_some());
        assert_eq!(sniffer.capture.read(Capturing::automatic), expected);
    }

    #[test]
    fn follows_the_address_changes_windows_reports() {
        let sniffer = listed();
        assert!(sniffer.capture.read(Capturing::is_following_adapters));
    }

    #[test]
    fn reports_the_kernel_count_of_the_adapter_it_captures_on() {
        let sniffer = listed();
        assert!(sniffer.capture.send(Command::Start));
        assert!(settle(
            &sniffer,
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
