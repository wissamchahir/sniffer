use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use crate::adapter::{Adapter, CaptureAdapter, InterfaceAddress, ListFailure};
use crate::block::AddressBlock;
use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, STATISTICS_INTERVAL, Unopened};
use crate::capturing::CaptureSystem;
use crate::datagram::Datagram;
use crate::lists::hiding::{Approved, Proposal, RuleBook, Target};
use crate::location::Locations;
use crate::message::Message;
use crate::npcap::{CaptureAccess, Npcap, NpcapInstall, NpcapProblem, NpcapVersion};
use crate::service::Sink;
use crate::special::Registry;

const POLL: Duration = Duration::from_millis(5);
const PREFIX_LENGTH: u8 = 24;

pub const PATIENCE: Duration = STATISTICS_INTERVAL.saturating_mul(5);

pub const THIS_COMPUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 18, 17);
pub const HOTSPOT: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
pub const CONSOLE: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 23);
pub const GOOGLE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
pub const INTERNET_PEER: Ipv4Addr = Ipv4Addr::new(74, 125, 250, 129);
pub const FRIEND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
pub const WI_FI_ID: &str = "{8EAF1B11-C398-4664-A300-6F4B82485CE5}";
pub const HOTSPOT_ID: &str = "{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}";
pub const WI_FI_DESCRIPTION: &str = "Intel(R) Wi-Fi 6 AX201 160MHz";
pub const NOW: u64 = 1_794_052_800;

pub mod fixtures {
    pub const CLOUDFLARE: &[u8] =
        b"173.245.48.0/20\n103.21.244.0/22\n103.22.200.0/22\n103.31.4.0/22";
    pub const CLOUDFLARE_ONE_NETWORK: &[u8] = b"173.245.48.0/20\n";
    pub const CLOUDFLARE_V6: &[u8] = b"2400:cb00::/32\n2606:4700::/32\n";
    pub const COUNTRIES: &[u8] = include_bytes!("location/test-countries.mmdb");
    pub const COUNTRIES_V6: &[u8] = include_bytes!("location/test-countries-v6.mmdb");
    pub const NETWORKS: &[u8] = include_bytes!("location/test-networks.mmdb");
    pub const NETWORKS_V6: &[u8] = include_bytes!("location/test-networks-v6.mmdb");
    pub const CITIES: &[u8] = include_bytes!("lists/test-cities.mmdb");
    pub const CITIES_V6: &[u8] = include_bytes!("lists/test-cities-v6.mmdb");
    pub const CITIES_CITY_ONLY: &[u8] = include_bytes!("lists/test-cities-city-only.mmdb");
    pub const CITIES_NAMELESS: &[u8] = include_bytes!("lists/test-cities-nameless.mmdb");
}

#[must_use]
pub const fn standard() -> Npcap {
    Npcap {
        version: NpcapVersion::MINIMUM,
        access: CaptureAccess::StandardUser,
    }
}

pub fn outdated_npcap(major: u16, minor: u16) -> Result<Npcap, NpcapProblem> {
    NpcapInstall {
        is_service_registered: true,
        is_admin_only: false,
        library_version: Some(format!(
            "Npcap version {major}.{minor}, based on libpcap version 1.10.6"
        )),
    }
    .check()
}

#[must_use]
pub fn approved(target: Target) -> Approved {
    match RuleBook::propose(target, &Locations::built_in()) {
        Proposal::Clear(approved) => approved,
        Proposal::Warn(warned) => warned.confirm(),
    }
}

#[must_use]
pub fn adapter(id: &str, description: &str, address: Ipv4Addr) -> Adapter {
    let network = AddressBlock::new(address, PREFIX_LENGTH).unwrap_or(AddressBlock::MULTICAST);
    Adapter {
        name: format!("\\Device\\NPF_{id}"),
        description: description.to_owned(),
        addresses: vec![InterfaceAddress { address, network }],
    }
}

#[must_use]
pub fn wi_fi() -> Adapter {
    adapter(WI_FI_ID, WI_FI_DESCRIPTION, THIS_COMPUTER)
}

#[must_use]
pub fn hotspot() -> Adapter {
    adapter(
        HOTSPOT_ID,
        "Microsoft Wi-Fi Direct Virtual Adapter #2",
        HOTSPOT,
    )
}

#[derive(Clone, Default)]
pub enum Opening {
    #[default]
    Holds,
    Delivers(Vec<CaptureEvent>),
    DeliversWhen(Arc<Mutex<Receiver<()>>>, Vec<CaptureEvent>),
    Fails(CaptureFailure),
    Lists(Vec<Adapter>),
    ListsAfter(Duration, Vec<Adapter>),
    Panics,
}

pub struct Shared {
    pub adapters: Mutex<Result<Vec<Adapter>, ListFailure>>,
    pub watch: Mutex<Option<Sink<()>>>,
    pub captures: Mutex<Vec<Sink<CaptureEvent>>>,
    pub endings: Mutex<Vec<Option<Sender<CaptureEnd>>>>,
    pub refusal: Mutex<Option<Unopened>>,
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            adapters: Mutex::new(Ok(Vec::new())),
            watch: Mutex::new(None),
            captures: Mutex::new(Vec::new()),
            endings: Mutex::new(Vec::new()),
            refusal: Mutex::new(None),
        }
    }
}

#[derive(Clone)]
pub struct TestCapture {
    pub npcap: Option<Result<Npcap, NpcapProblem>>,
    pub internet_address: Option<IpAddr>,
    pub is_watching: bool,
    pub opening: Opening,
    pub gate: Option<Arc<Mutex<Receiver<()>>>>,
    pub opening_gate: Option<Arc<Mutex<Receiver<()>>>>,
    pub opening_reporter: Option<Arc<Mutex<Sender<()>>>>,
    pub panics_on_list: Option<u32>,
    pub should_panic_on_detection: bool,
    pub touched: Arc<AtomicBool>,
    pub lists: Arc<AtomicU32>,
    pub shared: Arc<Shared>,
}

impl Default for TestCapture {
    fn default() -> Self {
        Self {
            npcap: Some(Ok(standard())),
            internet_address: Some(IpAddr::V4(THIS_COMPUTER)),
            is_watching: true,
            opening: Opening::default(),
            gate: None,
            opening_gate: None,
            opening_reporter: None,
            panics_on_list: None,
            should_panic_on_detection: false,
            touched: Arc::default(),
            lists: Arc::default(),
            shared: Arc::default(),
        }
    }
}

impl TestCapture {
    #[must_use]
    pub fn with(adapters: Vec<Adapter>, opening: Opening) -> Self {
        Self {
            opening,
            shared: Arc::new(Shared {
                adapters: Mutex::new(Ok(adapters)),
                ..Shared::default()
            }),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn unchecked(mut self) -> Self {
        self.npcap = None;
        self
    }

    #[must_use]
    pub fn refusing(mut self, problem: NpcapProblem) -> Self {
        self.npcap = Some(Err(problem));
        self
    }

    #[must_use]
    pub fn opened() -> Self {
        Self::with(vec![wi_fi()], Opening::Holds)
    }

    #[must_use]
    pub fn delivering(datagrams: Vec<Datagram>) -> Self {
        Self::with(
            vec![wi_fi()],
            Opening::Delivers(datagrams.into_iter().map(CaptureEvent::Datagram).collect()),
        )
    }

    #[must_use]
    pub fn panicking() -> Self {
        Self {
            opening: Opening::Panics,
            ..Self::opened()
        }
    }

    #[must_use]
    pub fn with_spawn_failure(reason: &str) -> Self {
        let capture = Self::opened();
        *capture
            .shared
            .refusal
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Unopened::Thread(Message::new(reason)));
        capture
    }

    pub fn change_adapters(&self, adapters: Vec<Adapter>) {
        *self
            .shared
            .adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Ok(adapters);
        if let Some(watch) = self
            .shared
            .watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            watch.has_delivered(());
        }
    }

    pub fn unplug(&self) {
        self.change_adapters(Vec::new());
    }

    pub fn has_delivered(&self, index: usize, event: CaptureEvent) -> bool {
        self.shared
            .captures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(index)
            .is_some_and(|events| events.has_delivered(event))
    }

    pub fn has_ended(&self, index: usize, end: CaptureEnd) -> bool {
        self.shared
            .endings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(index)
            .and_then(Option::take)
            .is_some_and(|ending| ending.send(end).is_ok())
    }

    #[must_use]
    pub fn open_count(&self) -> usize {
        self.shared
            .captures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    #[must_use]
    pub fn listing_count(&self) -> u32 {
        self.lists.load(Ordering::Acquire)
    }
}

fn change_adapters(shared: &Shared, adapters: Vec<Adapter>) {
    *shared
        .adapters
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Ok(adapters);
    if let Some(watch) = shared
        .watch
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
    {
        watch.has_delivered(());
    }
}

impl CaptureSystem for TestCapture {
    fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
        self.touched.store(true, Ordering::Release);
        if let Some(gate) = &self.gate {
            let _ = gate.lock().unwrap_or_else(PoisonError::into_inner).recv();
        }
        assert!(
            !self.should_panic_on_detection,
            "this PC's Npcap check fails"
        );
        self.npcap.unwrap_or(Err(NpcapProblem::Missing))
    }

    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
        let call = self.lists.fetch_add(1, Ordering::AcqRel);
        let is_panicking = self.panics_on_list == Some(call);
        assert!(!is_panicking, "the adapter list can't be read");
        self.shared
            .adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn internet_address(&self) -> Option<IpAddr> {
        self.internet_address
    }

    fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>> {
        if !self.is_watching {
            return None;
        }
        *self
            .shared
            .watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(changes.clone());
        changes.has_delivered(());
        Some(Box::new(()))
    }

    fn open(
        &self,
        _adapter: &CaptureAdapter,
        events: Sink<CaptureEvent>,
        _special: Arc<Registry>,
    ) -> Result<(), Unopened> {
        if let Some(reporter) = &self.opening_reporter {
            let _ = reporter
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .send(());
        }
        if let Some(gate) = &self.opening_gate {
            let _ = gate.lock().unwrap_or_else(PoisonError::into_inner).recv();
        }
        if let Some(reason) = self
            .shared
            .refusal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Err(reason);
        }
        let is_asked_to_panic = matches!(self.opening, Opening::Panics);
        assert!(!is_asked_to_panic, "the capture can't open");
        let (ending, endings) = mpsc::channel();
        self.shared
            .captures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(events.clone());
        self.shared
            .endings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Some(ending));
        let shared = Arc::downgrade(&self.shared);
        let opening = self.opening.clone();
        let _ = thread::Builder::new()
            .name("test-capture".to_owned())
            .spawn(move || {
                let end = match opening {
                    Opening::Holds | Opening::Panics => None,
                    Opening::Delivers(delivered) => {
                        for event in delivered {
                            events.has_delivered(event);
                        }
                        None
                    }
                    Opening::DeliversWhen(release, delivered) => {
                        let _ = release
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .recv();
                        for event in delivered {
                            events.has_delivered(event);
                        }
                        None
                    }
                    Opening::Fails(failure) => Some(CaptureEnd::Failed(failure)),
                    Opening::Lists(adapters) => {
                        if let Some(shared) = shared.upgrade() {
                            change_adapters(&shared, adapters);
                        }
                        None
                    }
                    Opening::ListsAfter(delay, adapters) => {
                        thread::sleep(delay);
                        if let Some(shared) = shared.upgrade() {
                            change_adapters(&shared, adapters);
                        }
                        None
                    }
                };
                let end = match end {
                    Some(end) => end,
                    None => loop {
                        match endings.recv_timeout(POLL) {
                            Ok(end) => break end,
                            Err(RecvTimeoutError::Timeout) => {
                                if !events.has_delivered(CaptureEvent::Idle) {
                                    return;
                                }
                            }
                            Err(RecvTimeoutError::Disconnected) => break CaptureEnd::Stopped,
                        }
                    },
                };
                events.has_delivered(CaptureEvent::Ended(end));
            });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Arc;
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
    use std::time::Duration;

    use super::{Opening, PATIENCE, TestCapture, adapter, fixtures, standard, wi_fi};
    use crate::adapter::CaptureAdapter;
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, Unopened};
    use crate::capturing::CaptureSystem;
    use crate::datagram::{AddressReading, Datagram, Direction, Ports};
    use crate::message::Message;
    use crate::service::Sink;
    use crate::special::Registry;

    const OTHER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

    fn capture() -> CaptureAdapter {
        let adapter = wi_fi();
        CaptureAdapter {
            name: adapter.name,
            description: adapter.description,
            network: AddressBlock::new(super::THIS_COMPUTER, 24).expect("a block"),
            origin: crate::adapter::Origin::ThisComputer,
        }
    }

    fn datagram(remote: Ipv4Addr) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            ports: Ports {
                local: 3074,
                remote: 3074,
            },
            remote: remote.into(),
            reading: AddressReading::Ipv4Header,
            local: super::THIS_COMPUTER.into(),
            hardware: None,
            direction: Direction::Sent,
            bytes: 100,
            time: std::time::SystemTime::UNIX_EPOCH,
        })
    }

    fn opened(computer: &TestCapture) -> (Receiver<CaptureEvent>, Sink<CaptureEvent>) {
        let (events, heard) = mpsc::channel();
        let sink = Sink::new(move |event| events.send(event).is_ok());
        assert!(
            computer
                .open(&capture(), sink.clone(), Arc::new(Registry::built_in()))
                .is_ok()
        );
        (heard, sink)
    }

    #[test]
    fn sends_the_first_address_reading_when_the_watch_registers() {
        let computer = TestCapture::opened();
        let (rings, heard) = mpsc::channel();
        let watch = computer.watch_addresses(Sink::new(move |()| rings.send(()).is_ok()));
        assert!(watch.is_some());
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
    }

    #[test]
    fn says_when_windows_will_not_report_address_changes() {
        let computer = TestCapture {
            is_watching: false,
            ..TestCapture::opened()
        };
        assert!(computer.watch_addresses(Sink::new(|()| true)).is_none());
    }

    #[test]
    fn ends_every_capture_with_exactly_one_ended() {
        let computer = TestCapture::opened();
        let (heard, _sink) = opened(&computer);
        assert_eq!(computer.open_count(), 1);
        assert!(computer.has_ended(0, CaptureEnd::Stopped));
        assert_eq!(
            heard.recv_timeout(PATIENCE),
            Ok(CaptureEvent::Ended(CaptureEnd::Stopped))
        );
        assert!(!computer.has_ended(0, CaptureEnd::Stopped));
        assert!(matches!(
            heard.recv_timeout(PATIENCE),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn ends_a_capture_when_the_service_drops_it() {
        let computer = TestCapture::opened();
        let (heard, sink) = opened(&computer);
        drop(sink);
        drop(computer);
        assert_eq!(
            heard.recv_timeout(PATIENCE),
            Ok(CaptureEvent::Ended(CaptureEnd::Stopped))
        );
    }

    #[test]
    fn reports_a_refused_adapter_through_ended_failed() {
        let computer = TestCapture::with(
            vec![wi_fi()],
            Opening::Fails(CaptureFailure::Npcap(Message::new("the adapter is gone"))),
        );
        let (heard, _sink) = opened(&computer);
        assert_eq!(
            heard.recv_timeout(PATIENCE),
            Ok(CaptureEvent::Ended(CaptureEnd::Failed(
                CaptureFailure::Npcap(Message::new("the adapter is gone"))
            )))
        );
    }

    #[test]
    fn fails_open_only_when_the_capture_thread_cannot_spawn() {
        let computer = TestCapture::with_spawn_failure("no thread");
        assert_eq!(
            computer.open(
                &capture(),
                Sink::new(|_| true),
                Arc::new(Registry::built_in())
            ),
            Err(Unopened::Thread(Message::new("no thread")))
        );
        assert_eq!(computer.open_count(), 0);
    }

    #[test]
    fn panics_when_the_test_asks_for_a_capture_service_that_dies() {
        let computer = TestCapture {
            opening: Opening::Panics,
            ..TestCapture::opened()
        };
        let died = catch_unwind(AssertUnwindSafe(|| {
            let _ = computer.open(
                &capture(),
                Sink::new(|_| true),
                Arc::new(Registry::built_in()),
            );
        }));
        assert!(died.is_err());
    }

    #[test]
    fn holds_its_events_until_the_test_releases_them() {
        let (release, gate) = mpsc::channel();
        let computer = TestCapture::with(
            vec![wi_fi()],
            Opening::DeliversWhen(Arc::new(std::sync::Mutex::new(gate)), vec![datagram(OTHER)]),
        );
        let (heard, _sink) = opened(&computer);
        assert!(heard.try_recv().is_err());
        assert!(release.send(()).is_ok());
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(datagram(OTHER)));
    }

    #[test]
    fn lists_the_adapters_again_after_a_change_and_rings_the_watch() {
        let computer = TestCapture::opened();
        let (rings, heard) = mpsc::channel();
        assert!(
            computer
                .watch_addresses(Sink::new(move |()| rings.send(()).is_ok()))
                .is_some()
        );
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
        assert_eq!(computer.listing_count(), 0);
        computer.change_adapters(vec![adapter("OTHER", "Other adapter", OTHER)]);
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
        assert_eq!(
            computer.list_adapters().expect("the adapters list"),
            vec![adapter("OTHER", "Other adapter", OTHER)]
        );
        assert_eq!(computer.listing_count(), 1);
    }

    #[test]
    fn lists_the_adapters_again_after_a_delay() {
        let computer = TestCapture::with(
            vec![wi_fi()],
            Opening::ListsAfter(
                Duration::from_millis(10),
                vec![adapter("OTHER", "Other adapter", OTHER)],
            ),
        );
        let (rings, heard) = mpsc::channel();
        assert!(
            computer
                .watch_addresses(Sink::new(move |()| rings.send(()).is_ok()))
                .is_some()
        );
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
        assert!(
            computer
                .open(
                    &capture(),
                    Sink::new(|_| true),
                    Arc::new(Registry::built_in())
                )
                .is_ok()
        );
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
        assert_eq!(
            computer.list_adapters().expect("the adapters list"),
            vec![adapter("OTHER", "Other adapter", OTHER)]
        );
    }

    #[test]
    fn lists_the_adapters_a_capture_announces_at_once() {
        let other = vec![adapter("OTHER", "Other adapter", OTHER)];
        let computer = TestCapture::with(vec![wi_fi()], Opening::Lists(other.clone()));
        let (rings, heard) = mpsc::channel();
        assert!(
            computer
                .watch_addresses(Sink::new(move |()| rings.send(()).is_ok()))
                .is_some()
        );
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
        assert!(
            computer
                .open(
                    &capture(),
                    Sink::new(|_| true),
                    Arc::new(Registry::built_in())
                )
                .is_ok()
        );
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
        assert_eq!(computer.list_adapters().expect("the adapters list"), other);
    }

    #[test]
    fn says_which_npcap_it_has_and_which_address_is_the_internet() {
        let computer = TestCapture::opened();
        assert_eq!(computer.detect_npcap(), Ok(standard()));
        assert!(computer.touched.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(
            computer.internet_address(),
            Some(std::net::IpAddr::V4(super::THIS_COMPUTER))
        );
        assert_eq!(computer.list_adapters(), Ok(vec![wi_fi()]));
        assert!(!computer.has_delivered(0, datagram(OTHER)));
    }

    #[test]
    fn opens_every_saved_database_fixture_as_its_own_format() {
        use crate::location::{Cities, MaxMindDatabase, MaxMindLayout};

        assert!(
            MaxMindDatabase::open(fixtures::COUNTRIES.to_vec(), MaxMindLayout::Countries).is_ok()
        );
        assert!(
            MaxMindDatabase::open(fixtures::NETWORKS.to_vec(), MaxMindLayout::Networks).is_ok()
        );
        for cities in [
            fixtures::CITIES,
            fixtures::CITIES_CITY_ONLY,
            fixtures::CITIES_NAMELESS,
        ] {
            assert!(Cities::open(cities.to_vec()).is_ok());
        }
    }
}
