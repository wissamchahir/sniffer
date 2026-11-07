use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::SystemTime;

use iced::{Element, Subscription};
use sniffer_engine::adapter::{CaptureAdapter, choose};
use sniffer_engine::capture::{CaptureEnd, CaptureEvent, Statistics};
use sniffer_engine::location::Location;
use sniffer_engine::npcap::{Npcap, NpcapProblem};
use sniffer_engine::peers::Peers;

use crate::dashboard;
use crate::npcap_screen;
use crate::system::{System, Target};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Message {
    CheckNpcap,
    DownloadNpcap,
    AddressesChanged,
    Tick,
    Start,
    Stop,
    Captured(Vec<CaptureEvent>),
    Select(Ipv4Addr),
    CloseDetails,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Found(CaptureAdapter),
    Absent,
    Unlisted(String),
}

impl Source {
    fn find(system: &System) -> Self {
        match (system.list_adapters)() {
            Ok(adapters) => {
                choose(&adapters, (system.internet_address)()).map_or(Self::Absent, Self::Found)
            }
            Err(error) => Self::Unlisted(error),
        }
    }

    pub(crate) fn target(&self) -> Option<Target> {
        match self {
            Self::Found(adapter) => Some(Target {
                adapter: adapter.name.clone(),
                network: adapter.network,
            }),
            Self::Absent | Self::Unlisted(_) => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Capture {
    Stopped,
    Running,
    Paused(String),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Session {
    pub(crate) npcap: Npcap,
    pub(crate) source: Source,
    pub(crate) capture: Capture,
    pub(crate) statistics: Option<Statistics>,
    pub(crate) peers: Peers,
    pub(crate) locations: HashMap<Ipv4Addr, Location>,
    pub(crate) selected: Option<Ipv4Addr>,
    pub(crate) now: SystemTime,
}

impl Session {
    fn start(&mut self) {
        if self.source.target().is_some() {
            self.capture = Capture::Running;
            self.statistics = None;
            self.peers = Peers::default();
            self.locations.clear();
            self.selected = None;
        }
    }

    fn follow_source(&mut self) {
        let has_target = self.source.target().is_some();
        match self.capture {
            Capture::Paused(_) if has_target => self.capture = Capture::Running,
            Capture::Running if !has_target => {
                self.capture = Capture::Paused("the adapter is gone".to_owned());
            }
            Capture::Stopped | Capture::Running | Capture::Paused(_) => {}
        }
    }

    fn record(&mut self, events: Vec<CaptureEvent>, locate: fn(Ipv4Addr) -> Location) {
        for event in events {
            match event {
                CaptureEvent::Datagram(datagram) => {
                    self.peers.record(datagram);
                    self.locations
                        .entry(datagram.remote)
                        .or_insert_with(|| locate(datagram.remote));
                }
                CaptureEvent::Statistics(statistics) => self.statistics = Some(statistics),
                CaptureEvent::Idle | CaptureEvent::Ended(CaptureEnd::Stopped) => {}
                CaptureEvent::Ended(CaptureEnd::Finished) => {
                    self.capture = Capture::Paused("the capture ended".to_owned());
                }
                CaptureEvent::Ended(CaptureEnd::Failed(reason)) => {
                    self.capture = Capture::Paused(reason);
                }
            }
        }
    }

    pub(crate) fn status(&self) -> String {
        match (&self.capture, self.statistics) {
            (Capture::Running, Some(statistics)) => {
                format!("Kernel drops: {}", statistics.dropped)
            }
            (Capture::Paused(reason), _) => {
                format!("{reason}. Sniffer starts again when the adapter comes back.")
            }
            (Capture::Stopped | Capture::Running, _) => String::new(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Screen {
    Npcap(NpcapProblem),
    Ready(Box<Session>),
}

impl Screen {
    fn detect(system: &System) -> Self {
        match (system.detect_npcap)() {
            Ok(npcap) => Self::Ready(Box::new(Session {
                npcap,
                source: Source::find(system),
                capture: Capture::Stopped,
                statistics: None,
                peers: Peers::default(),
                locations: HashMap::new(),
                selected: None,
                now: (system.clock)(),
            })),
            Err(problem) => Self::Npcap(problem),
        }
    }
}

pub(crate) struct Sniffer {
    system: System,
    screen: Screen,
}

impl Sniffer {
    pub(crate) fn new(system: System) -> Self {
        Self {
            screen: Screen::detect(&system),
            system,
        }
    }

    pub(crate) fn update(&mut self, message: Message) {
        match message {
            Message::CheckNpcap => self.screen = Screen::detect(&self.system),
            Message::DownloadNpcap => (self.system.open_npcap_download)(),
            Message::AddressesChanged => {
                if let Screen::Ready(session) = &mut self.screen {
                    session.source = Source::find(&self.system);
                    session.follow_source();
                }
            }
            Message::Tick => {
                if let Screen::Ready(session) = &mut self.screen {
                    session.now = (self.system.clock)();
                }
            }
            Message::Start => {
                if let Screen::Ready(session) = &mut self.screen {
                    session.start();
                }
            }
            Message::Stop => {
                if let Screen::Ready(session) = &mut self.screen {
                    session.capture = Capture::Stopped;
                }
            }
            Message::Captured(events) => {
                if let Screen::Ready(session) = &mut self.screen {
                    session.record(events, self.system.locate);
                }
            }
            Message::Select(address) => {
                if let Screen::Ready(session) = &mut self.screen {
                    session.selected = Some(address);
                }
            }
            Message::CloseDetails => {
                if let Screen::Ready(session) = &mut self.screen {
                    session.selected = None;
                }
            }
        }
    }

    pub(crate) fn view(&self) -> Element<'_, Message> {
        match &self.screen {
            Screen::Npcap(problem) => npcap_screen::view(*problem),
            Screen::Ready(session) => dashboard::view(session),
        }
    }

    pub(crate) fn subscription(&self) -> Subscription<Message> {
        let Screen::Ready(session) = &self.screen else {
            return Subscription::none();
        };
        let mut subscriptions = vec![
            Subscription::run(self.system.address_changes).map(|()| Message::AddressesChanged),
            Subscription::run(self.system.seconds).map(|()| Message::Tick),
        ];
        if let (Capture::Running, Some(target)) = (&session.capture, session.source.target()) {
            subscriptions
                .push(Subscription::run_with(target, self.system.capture).map(Message::Captured));
        }
        Subscription::batch(subscriptions)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use iced::advanced::subscription::{EventStream, into_recipes};
    use iced::futures::StreamExt;
    use iced::futures::executor::block_on;
    use iced::futures::stream::{self, BoxStream};
    use iced_test::simulator;
    use sniffer_engine::adapter::{Adapter, InterfaceAddress};
    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::capture::{CaptureEnd, CaptureEvent, Statistics};
    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::location::{Continent, Country, Location, Network};
    use sniffer_engine::npcap::{Npcap, NpcapInstall, NpcapProblem};

    use super::{Message, Sniffer};
    use crate::system::{System, Target};

    const START_OF_SESSION: Duration = Duration::from_secs(1_793_999_535);

    thread_local! {
        static DETECTIONS: RefCell<VecDeque<Result<Npcap, NpcapProblem>>> = RefCell::default();
        static LISTINGS: RefCell<VecDeque<Result<Vec<Adapter>, String>>> = RefCell::default();
        static INTERNET: Cell<Option<IpAddr>> = const { Cell::new(None) };
        static NOW: Cell<SystemTime> = const { Cell::new(SystemTime::UNIX_EPOCH) };
        static DOWNLOADS_OPENED: Cell<u32> = const { Cell::new(0) };
        static LOOKUPS: Cell<u32> = const { Cell::new(0) };
    }

    fn locate(address: Ipv4Addr) -> Location {
        LOOKUPS.set(LOOKUPS.get() + 1);
        if address == Ipv4Addr::new(74, 125, 250, 129) {
            Location {
                country: Some(Country {
                    code: "US".to_owned(),
                    continent: Some(Continent::Americas),
                }),
                network: Some(Network {
                    number: 15_169,
                    name: "Google LLC".to_owned(),
                }),
            }
        } else {
            Location::default()
        }
    }

    fn detect() -> Result<Npcap, NpcapProblem> {
        DETECTIONS
            .with_borrow_mut(VecDeque::pop_front)
            .expect("a detection was expected")
    }

    fn list() -> Result<Vec<Adapter>, String> {
        LISTINGS
            .with_borrow_mut(VecDeque::pop_front)
            .expect("a listing was expected")
    }

    fn internet_address() -> Option<IpAddr> {
        INTERNET.get()
    }

    fn clock() -> SystemTime {
        NOW.get()
    }

    fn one_tick() -> BoxStream<'static, ()> {
        stream::iter([()]).boxed()
    }

    fn one_batch(_: &Target) -> BoxStream<'static, Vec<CaptureEvent>> {
        stream::iter([vec![CaptureEvent::Statistics(Statistics {
            received: 2,
            dropped: 0,
        })]])
        .boxed()
    }

    fn open_download() {
        DOWNLOADS_OPENED.set(DOWNLOADS_OPENED.get() + 1);
    }

    fn sniffer(
        detections: impl IntoIterator<Item = Result<Npcap, NpcapProblem>>,
        listings: impl IntoIterator<Item = Result<Vec<Adapter>, String>>,
    ) -> Sniffer {
        DETECTIONS.set(detections.into_iter().collect());
        LISTINGS.set(listings.into_iter().collect());
        NOW.set(SystemTime::UNIX_EPOCH + START_OF_SESSION);
        Sniffer::new(System {
            detect_npcap: detect,
            list_adapters: list,
            internet_address,
            clock,
            seconds: one_tick,
            address_changes: one_tick,
            capture: one_batch,
            locate,
            open_npcap_download: open_download,
        })
    }

    fn npcap(library_version: &str, is_admin_only: bool) -> Result<Npcap, NpcapProblem> {
        NpcapInstall {
            is_service_registered: true,
            is_admin_only,
            library_version: Some(library_version.to_owned()),
        }
        .check()
    }

    const NPCAP_1_88: &str = "Npcap version 1.88, based on libpcap version 1.10.6 (64-bit time_t)";

    fn adapter(description: &str, address: [u8; 4]) -> Adapter {
        let address = Ipv4Addr::from(address);
        Adapter {
            name: format!("\\Device\\NPF_{description}"),
            description: description.to_owned(),
            addresses: vec![InterfaceAddress {
                address,
                network: AddressBlock::new(address, 24).expect("a block"),
            }],
        }
    }

    fn pc(hotspot_address: [u8; 4]) -> Vec<Adapter> {
        vec![
            adapter("Intel(R) Wi-Fi 6 AX201 160MHz", [192, 168, 18, 17]),
            adapter("Microsoft Wi-Fi Direct Virtual Adapter #2", hotspot_address),
        ]
    }

    const SHARING_OFF: [u8; 4] = [169, 254, 105, 10];
    const SHARING_ON: [u8; 4] = [192, 168, 137, 1];
    const THIS_PC_NOTICE: &str = "No console adapter, so Sniffer captures this PC's own traffic. \
         Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.";
    const APPROVAL_NOTICE: &str =
        "Npcap asks for administrator approval each time a capture starts.";

    fn online() {
        INTERNET.set(Some(IpAddr::V4(Ipv4Addr::new(192, 168, 18, 17))));
    }

    fn ready(listings: impl IntoIterator<Item = Result<Vec<Adapter>, String>>) -> Sniffer {
        sniffer([npcap(NPCAP_1_88, false)], listings)
    }

    fn shows(sniffer: &Sniffer, line: &str) -> bool {
        simulator(sniffer.view()).find(line).is_ok()
    }

    fn click(sniffer: &mut Sniffer, label: &str) {
        let mut ui = simulator(sniffer.view());
        ui.click(label).expect("the button is on screen");
        let messages: Vec<Message> = ui.into_messages().collect();
        for message in messages {
            sniffer.update(message);
        }
    }

    fn datagram(remote: [u8; 4], direction: Direction, bytes: u16) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            remote: Ipv4Addr::from(remote),
            direction,
            bytes,
            time: SystemTime::UNIX_EPOCH + START_OF_SESSION,
        })
    }

    fn messages_of(sniffer: &Sniffer) -> Vec<Message> {
        into_recipes(sniffer.subscription())
            .into_iter()
            .flat_map(|recipe| {
                let events: EventStream = stream::empty().boxed();
                block_on(recipe.stream(events).collect::<Vec<_>>())
            })
            .collect()
    }

    #[test]
    fn opens_on_the_npcap_screen_when_npcap_is_missing() {
        let sniffer = sniffer([Err(NpcapProblem::Missing)], []);
        assert!(shows(&sniffer, "Sniffer needs Npcap"));
        assert!(shows(
            &sniffer,
            "Npcap lets Sniffer see the traffic that passes through this PC. \
             Its license doesn't let Sniffer install it for you, \
             so install it from npcap.com, then check again."
        ));
        assert!(shows(&sniffer, "Download Npcap"));
        assert!(shows(&sniffer, "Check again"));
    }

    #[test]
    fn asks_to_update_an_old_npcap() {
        let sniffer = sniffer(
            [npcap(
                "Npcap version 1.85, based on libpcap version 1.10.6",
                false,
            )],
            [],
        );
        assert!(shows(&sniffer, "Npcap 1.85 is too old"));
        assert!(shows(
            &sniffer,
            "Sniffer needs Npcap 1.86 or newer. \
             Install the newest Npcap from npcap.com over this one, then check again."
        ));
    }

    #[test]
    fn points_to_the_repair_for_a_broken_npcap() {
        let sniffer = sniffer([Err(NpcapProblem::Broken)], []);
        assert!(shows(&sniffer, "Npcap isn't working"));
        assert!(shows(
            &sniffer,
            "Npcap is installed, but Sniffer can't load it. \
             Repair it with FixInstall.bat in Npcap's folder, \
             or reinstall it from npcap.com, then check again."
        ));
    }

    #[test]
    fn download_opens_the_npcap_page() {
        let mut sniffer = sniffer([Err(NpcapProblem::Missing)], []);
        click(&mut sniffer, "Download Npcap");
        assert_eq!(DOWNLOADS_OPENED.get(), 1);
        assert!(shows(&sniffer, "Sniffer needs Npcap"));
    }

    #[test]
    fn check_again_opens_the_dashboard_once_npcap_is_installed() {
        online();
        let mut sniffer = sniffer(
            [Err(NpcapProblem::Missing), npcap(NPCAP_1_88, false)],
            [Ok(pc(SHARING_OFF))],
        );
        click(&mut sniffer, "Check again");
        for line in [
            "Sniffer",
            "Session",
            "STOPPED",
            "Start",
            "Npcap 1.88",
            "0 peers",
        ] {
            assert!(shows(&sniffer, line), "{line}");
        }
        assert!(shows(&sniffer, "Press Start, then join a session."));
        assert!(!shows(&sniffer, APPROVAL_NOTICE));
    }

    #[test]
    fn warns_about_the_approval_prompt_in_admin_only_mode() {
        let sniffer = sniffer([npcap(NPCAP_1_88, true)], [Ok(pc(SHARING_OFF))]);
        assert!(shows(&sniffer, APPROVAL_NOTICE));
    }

    #[test]
    fn names_the_console_adapter_it_found() {
        online();
        let sniffer = ready([Ok(pc(SHARING_ON))]);
        for line in [
            "Mobile Hotspot",
            "Microsoft Wi-Fi Direct Virtual Adapter #2",
            "192.168.137.0/24",
        ] {
            assert!(shows(&sniffer, line), "{line}");
        }
        assert!(!shows(&sniffer, THIS_PC_NOTICE));
    }

    #[test]
    fn captures_this_pc_when_no_console_adapter_exists() {
        online();
        let sniffer = ready([Ok(pc(SHARING_OFF))]);
        for line in [
            "This PC",
            "Intel(R) Wi-Fi 6 AX201 160MHz",
            "192.168.1.0/24",
            THIS_PC_NOTICE,
        ] {
            assert!(shows(&sniffer, line), "{line}");
        }
    }

    #[test]
    fn says_when_there_is_nothing_to_capture() {
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        assert!(shows(
            &sniffer,
            "No console adapter and no internet connection. \
             Turn on Mobile Hotspot or Internet Connection Sharing in Windows."
        ));
        assert!(shows(&sniffer, "No adapter"));
        click(&mut sniffer, "Start");
        sniffer.update(Message::Start);
        assert!(shows(&sniffer, "STOPPED"));
    }

    #[test]
    fn says_when_the_adapters_cannot_be_listed() {
        let sniffer = ready([Err("PacketGetAdapterNames: access denied".to_owned())]);
        assert!(shows(
            &sniffer,
            "Sniffer couldn't list the network adapters: PacketGetAdapterNames: access denied"
        ));
        assert!(shows(&sniffer, "No adapter"));
    }

    #[test]
    fn start_lists_each_peer_with_its_traffic_each_way() {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        click(&mut sniffer, "Start");
        assert!(shows(&sniffer, "CAPTURING"));
        assert!(shows(&sniffer, "Waiting for traffic."));
        sniffer.update(Message::Captured(vec![
            datagram([74, 125, 250, 129], Direction::Sent, 48),
            datagram([74, 125, 250, 129], Direction::Received, 60),
            datagram([74, 125, 250, 129], Direction::Sent, 48),
            datagram([1, 1, 1, 1], Direction::Sent, 32),
            CaptureEvent::Statistics(Statistics {
                received: 4,
                dropped: 0,
            }),
        ]));
        for line in [
            "Kernel drops: 0",
            "2 peers",
            "ADDRESS",
            "SENT",
            "RECEIVED",
            "LAST PACKET",
            "74.125.250.129",
            "96 B",
            "2 packets",
            "60 B",
            "1 packet",
            "1.1.1.1",
            "0 packets",
            "now",
        ] {
            assert!(shows(&sniffer, line), "{line}");
        }
    }

    #[test]
    fn counts_one_peer_in_the_singular() {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        click(&mut sniffer, "Start");
        sniffer.update(Message::Captured(vec![datagram(
            [74, 125, 250, 129],
            Direction::Sent,
            48,
        )]));
        assert!(shows(&sniffer, "1 peer"));
    }

    #[test]
    fn ages_the_last_packet_time_every_second() {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        click(&mut sniffer, "Start");
        sniffer.update(Message::Captured(vec![datagram(
            [74, 125, 250, 129],
            Direction::Received,
            60,
        )]));
        NOW.set(SystemTime::UNIX_EPOCH + START_OF_SESSION + Duration::from_secs(5));
        assert!(shows(&sniffer, "now"));
        sniffer.update(Message::Tick);
        assert!(shows(&sniffer, "5 s ago"));
    }

    #[test]
    fn stop_keeps_the_list_and_start_begins_a_new_one() {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        click(&mut sniffer, "Start");
        sniffer.update(Message::Captured(vec![datagram(
            [74, 125, 250, 129],
            Direction::Sent,
            48,
        )]));
        click(&mut sniffer, "Stop");
        assert!(shows(&sniffer, "STOPPED"));
        assert!(shows(&sniffer, "74.125.250.129"));
        click(&mut sniffer, "Start");
        assert!(!shows(&sniffer, "74.125.250.129"));
    }

    #[test]
    fn pauses_when_the_capture_fails_and_resumes_when_the_adapter_returns() {
        let mut sniffer = ready([Ok(pc(SHARING_ON)), Ok(pc(SHARING_OFF)), Ok(pc(SHARING_ON))]);
        click(&mut sniffer, "Start");
        sniffer.update(Message::Captured(vec![
            datagram([74, 125, 250, 129], Direction::Received, 60),
            CaptureEvent::Ended(CaptureEnd::Failed("read error".to_owned())),
        ]));
        assert!(shows(&sniffer, "PAUSED"));
        assert!(shows(
            &sniffer,
            "read error. Sniffer starts again when the adapter comes back."
        ));
        sniffer.update(Message::AddressesChanged);
        assert!(shows(&sniffer, "PAUSED"));
        sniffer.update(Message::AddressesChanged);
        assert!(shows(&sniffer, "CAPTURING"));
        assert!(shows(&sniffer, "74.125.250.129"));
    }

    #[test]
    fn pauses_when_the_adapter_disappears() {
        let mut sniffer = ready([Ok(pc(SHARING_ON)), Ok(pc(SHARING_ON)), Ok(pc(SHARING_OFF))]);
        click(&mut sniffer, "Start");
        sniffer.update(Message::AddressesChanged);
        assert!(shows(&sniffer, "CAPTURING"));
        sniffer.update(Message::AddressesChanged);
        assert!(shows(
            &sniffer,
            "the adapter is gone. Sniffer starts again when the adapter comes back."
        ));
    }

    #[test]
    fn pauses_when_a_capture_ends_and_ignores_its_own_stop() {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        click(&mut sniffer, "Start");
        sniffer.update(Message::Captured(vec![CaptureEvent::Ended(
            CaptureEnd::Stopped,
        )]));
        assert!(shows(&sniffer, "CAPTURING"));
        sniffer.update(Message::Captured(vec![CaptureEvent::Ended(
            CaptureEnd::Finished,
        )]));
        assert!(shows(
            &sniffer,
            "the capture ended. Sniffer starts again when the adapter comes back."
        ));
    }

    #[test]
    fn ignores_capture_messages_until_npcap_works() {
        let mut sniffer = sniffer([Err(NpcapProblem::Missing)], []);
        for message in [
            Message::AddressesChanged,
            Message::Tick,
            Message::Start,
            Message::Stop,
            Message::Captured(vec![datagram([74, 125, 250, 129], Direction::Sent, 48)]),
            Message::Select(Ipv4Addr::new(74, 125, 250, 129)),
            Message::CloseDetails,
        ] {
            sniffer.update(message);
        }
        assert!(shows(&sniffer, "Sniffer needs Npcap"));
        assert_eq!(messages_of(&sniffer), []);
    }

    fn capturing_two_peers() -> Sniffer {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        click(&mut sniffer, "Start");
        sniffer.update(Message::Captured(vec![
            datagram([74, 125, 250, 129], Direction::Sent, 48),
            datagram([74, 125, 250, 129], Direction::Received, 60),
            datagram([74, 125, 250, 129], Direction::Sent, 48),
            datagram([1, 1, 1, 1], Direction::Sent, 32),
        ]));
        sniffer
    }

    #[test]
    fn shows_the_country_and_network_of_each_peer() {
        let sniffer = capturing_two_peers();
        for line in [
            "COUNTRY",
            "NETWORK",
            "US",
            "Google LLC",
            "AS15169",
            "Unknown",
        ] {
            assert!(shows(&sniffer, line), "{line}");
        }
    }

    #[test]
    fn looks_up_each_peer_once() {
        let _ = capturing_two_peers();
        assert_eq!(LOOKUPS.get(), 2);
    }

    #[test]
    fn clicking_a_peer_opens_its_details_until_closed() {
        let mut sniffer = capturing_two_peers();
        assert!(!shows(&sniffer, "Continent"));
        click(&mut sniffer, "74.125.250.129");
        for line in [
            "Connection",
            "Sent",
            "96 B, 2 packets",
            "Received",
            "60 B, 1 packet",
            "Last packet",
            "Location",
            "Country",
            "Continent",
            "Americas",
            "Network",
            "ISP",
            "AS number",
        ] {
            assert!(shows(&sniffer, line), "{line}");
        }
        click(&mut sniffer, "Close");
        assert!(!shows(&sniffer, "Continent"));
    }

    #[test]
    fn details_say_unknown_where_the_built_in_data_has_nothing() {
        let mut sniffer = capturing_two_peers();
        click(&mut sniffer, "1.1.1.1");
        assert!(shows(&sniffer, "32 B, 1 packet"));
        assert!(!shows(&sniffer, "Americas"));
        let unknown = simulator(sniffer.view()).find("Unknown").is_ok();
        assert!(unknown);
    }

    #[test]
    fn start_closes_the_details_and_forgets_the_old_peers() {
        let mut sniffer = capturing_two_peers();
        click(&mut sniffer, "74.125.250.129");
        click(&mut sniffer, "Stop");
        assert!(shows(&sniffer, "Continent"));
        click(&mut sniffer, "Start");
        assert!(!shows(&sniffer, "Continent"));
        sniffer.update(Message::Captured(vec![datagram(
            [74, 125, 250, 129],
            Direction::Sent,
            48,
        )]));
        assert_eq!(LOOKUPS.get(), 3);
    }

    #[test]
    fn listens_for_addresses_and_seconds_and_runs_the_capture_only_while_capturing() {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        assert_eq!(
            messages_of(&sniffer),
            [Message::AddressesChanged, Message::Tick]
        );
        click(&mut sniffer, "Start");
        assert_eq!(
            messages_of(&sniffer),
            [
                Message::AddressesChanged,
                Message::Tick,
                Message::Captured(vec![CaptureEvent::Statistics(Statistics {
                    received: 2,
                    dropped: 0,
                })]),
            ]
        );
    }
}
