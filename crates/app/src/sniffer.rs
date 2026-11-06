use iced::widget::{button, center, column, row, text};
use iced::{Element, Length, Subscription};
use sniffer_engine::adapter::{CaptureAdapter, Origin, choose};
use sniffer_engine::capture::{CaptureEnd, CaptureEvent, Statistics};
use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapProblem};
use sniffer_engine::peers::Peers;

use crate::npcap_screen;
use crate::system::{System, Target};

const SPACING: u32 = 12;
const ADDRESS_WIDTH: u32 = 160;
const NUMBER_WIDTH: u32 = 150;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Message {
    CheckNpcap,
    DownloadNpcap,
    AddressesChanged,
    Start,
    Stop,
    Captured(Vec<CaptureEvent>),
}

#[derive(Debug, PartialEq, Eq)]
enum Source {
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

    fn target(&self) -> Option<Target> {
        match self {
            Self::Found(adapter) => Some(Target {
                adapter: adapter.name.clone(),
                network: adapter.network,
            }),
            Self::Absent | Self::Unlisted(_) => None,
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Found(adapter) if adapter.origin == Origin::ThisPc => format!(
                "This PC: {}. \
                 With no console adapter, Sniffer captures this PC's own traffic.",
                adapter.description
            ),
            Self::Found(adapter) => format!("{}: {}", adapter.origin, adapter.description),
            Self::Absent => "No console adapter and no internet connection. \
                 Turn on Mobile Hotspot or Internet Connection Sharing in Windows."
                .to_owned(),
            Self::Unlisted(error) => format!("Sniffer couldn't list the network adapters: {error}"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Capture {
    Stopped,
    Running,
    Paused(String),
}

#[derive(Debug, PartialEq, Eq)]
struct Session {
    npcap: Npcap,
    source: Source,
    capture: Capture,
    statistics: Option<Statistics>,
    peers: Peers,
}

impl Session {
    fn start(&mut self) {
        if self.source.target().is_some() {
            self.capture = Capture::Running;
            self.statistics = None;
            self.peers = Peers::default();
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

    fn record(&mut self, events: Vec<CaptureEvent>) {
        for event in events {
            match event {
                CaptureEvent::Datagram(datagram) => self.peers.record(datagram),
                CaptureEvent::Statistics(statistics) => self.statistics = Some(statistics),
                CaptureEvent::Ended(CaptureEnd::Stopped) => {}
                CaptureEvent::Ended(CaptureEnd::Finished) => {
                    self.capture = Capture::Paused("the capture ended".to_owned());
                }
                CaptureEvent::Ended(CaptureEnd::Failed(reason)) => {
                    self.capture = Capture::Paused(reason);
                }
            }
        }
    }

    fn status(&self) -> String {
        match &self.capture {
            Capture::Stopped => "Stopped.".to_owned(),
            Capture::Running => self.statistics.map_or_else(
                || "Capturing.".to_owned(),
                |statistics| format!("Capturing. Kernel drops: {}", statistics.dropped),
            ),
            Capture::Paused(reason) => {
                format!("Paused: {reason}. Sniffer starts again when the adapter comes back.")
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Screen {
    Npcap(NpcapProblem),
    Ready(Session),
}

impl Screen {
    fn detect(system: &System) -> Self {
        match (system.detect_npcap)() {
            Ok(npcap) => Self::Ready(Session {
                npcap,
                source: Source::find(system),
                capture: Capture::Stopped,
                statistics: None,
                peers: Peers::default(),
            }),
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
                    session.record(events);
                }
            }
        }
    }

    pub(crate) fn view(&self) -> Element<'_, Message> {
        match &self.screen {
            Screen::Npcap(problem) => npcap_screen::view(*problem),
            Screen::Ready(session) => ready(session),
        }
    }

    pub(crate) fn subscription(&self) -> Subscription<Message> {
        let Screen::Ready(session) = &self.screen else {
            return Subscription::none();
        };
        let addresses =
            Subscription::run(self.system.address_changes).map(|()| Message::AddressesChanged);
        match (&session.capture, session.source.target()) {
            (Capture::Running, Some(target)) => Subscription::batch([
                addresses,
                Subscription::run_with(target, self.system.capture).map(Message::Captured),
            ]),
            _ => addresses,
        }
    }
}

fn ready(session: &Session) -> Element<'_, Message> {
    let mut lines =
        column![text(format!("Npcap {} is ready.", session.npcap.version))].spacing(SPACING);
    if session.npcap.access == CaptureAccess::Administrators {
        lines = lines.push(text(
            "Npcap asks for administrator approval each time a capture starts.",
        ));
    }
    let control = if session.capture == Capture::Stopped {
        button("Start").on_press_maybe(session.source.target().map(|_| Message::Start))
    } else {
        button("Stop").on_press(Message::Stop)
    };
    lines = lines
        .push(text(session.source.describe()))
        .push(row![control, text(session.status())].spacing(SPACING));
    let mut table = column![row![
        cell("Address", ADDRESS_WIDTH),
        cell("Packets sent", NUMBER_WIDTH),
        cell("Bytes sent", NUMBER_WIDTH),
        cell("Packets received", NUMBER_WIDTH),
        cell("Bytes received", NUMBER_WIDTH),
    ]]
    .spacing(SPACING);
    for peer in session.peers.iter() {
        table = table.push(row![
            cell(peer.address.to_string(), ADDRESS_WIDTH),
            cell(peer.sent.packets.to_string(), NUMBER_WIDTH),
            cell(peer.sent.bytes.to_string(), NUMBER_WIDTH),
            cell(peer.received.packets.to_string(), NUMBER_WIDTH),
            cell(peer.received.bytes.to_string(), NUMBER_WIDTH),
        ]);
    }
    center(lines.push(table)).width(Length::Fill).into()
}

fn cell<'a>(content: impl text::IntoFragment<'a>, width: u32) -> Element<'a, Message> {
    text(content).width(width).into()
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
    use sniffer_engine::capture::{CaptureEnd, CaptureEvent, Statistics};
    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::npcap::{Npcap, NpcapInstall, NpcapProblem};

    use super::{Message, Sniffer};
    use crate::system::{System, Target};

    thread_local! {
        static DETECTIONS: RefCell<VecDeque<Result<Npcap, NpcapProblem>>> = RefCell::default();
        static LISTINGS: RefCell<VecDeque<Result<Vec<Adapter>, String>>> = RefCell::default();
        static INTERNET: Cell<Option<IpAddr>> = const { Cell::new(None) };
        static DOWNLOADS_OPENED: Cell<u32> = const { Cell::new(0) };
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

    fn one_change() -> BoxStream<'static, ()> {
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
        Sniffer::new(System {
            detect_npcap: detect,
            list_adapters: list,
            internet_address,
            address_changes: one_change,
            capture: one_batch,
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
                network: sniffer_engine::block::AddressBlock::new(address, 24).expect("a block"),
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

    fn datagram(direction: Direction, bytes: u16) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            remote: Ipv4Addr::new(74, 125, 250, 129),
            direction,
            bytes,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_535),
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
    fn check_again_opens_sniffer_once_npcap_is_installed() {
        online();
        let mut sniffer = sniffer(
            [Err(NpcapProblem::Missing), npcap(NPCAP_1_88, false)],
            [Ok(pc(SHARING_OFF))],
        );
        click(&mut sniffer, "Check again");
        assert!(shows(&sniffer, "Npcap 1.88 is ready."));
        assert!(!shows(
            &sniffer,
            "Npcap asks for administrator approval each time a capture starts."
        ));
    }

    #[test]
    fn warns_about_the_approval_prompt_in_admin_only_mode() {
        let sniffer = sniffer([npcap(NPCAP_1_88, true)], [Ok(pc(SHARING_OFF))]);
        assert!(shows(
            &sniffer,
            "Npcap asks for administrator approval each time a capture starts."
        ));
    }

    #[test]
    fn names_the_console_adapter_it_found() {
        online();
        let sniffer = ready([Ok(pc(SHARING_ON))]);
        assert!(shows(
            &sniffer,
            "Mobile Hotspot: Microsoft Wi-Fi Direct Virtual Adapter #2"
        ));
    }

    #[test]
    fn captures_this_pc_when_no_console_adapter_exists() {
        online();
        let sniffer = ready([Ok(pc(SHARING_OFF))]);
        assert!(shows(
            &sniffer,
            "This PC: Intel(R) Wi-Fi 6 AX201 160MHz. \
             With no console adapter, Sniffer captures this PC's own traffic."
        ));
    }

    #[test]
    fn says_when_there_is_nothing_to_capture() {
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        assert!(shows(
            &sniffer,
            "No console adapter and no internet connection. \
             Turn on Mobile Hotspot or Internet Connection Sharing in Windows."
        ));
        click(&mut sniffer, "Start");
        sniffer.update(Message::Start);
        assert!(shows(&sniffer, "Stopped."));
    }

    #[test]
    fn says_when_the_adapters_cannot_be_listed() {
        let sniffer = ready([Err("PacketGetAdapterNames: access denied".to_owned())]);
        assert!(shows(
            &sniffer,
            "Sniffer couldn't list the network adapters: PacketGetAdapterNames: access denied"
        ));
    }

    #[test]
    fn start_lists_each_peer_with_its_traffic_each_way() {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        click(&mut sniffer, "Start");
        assert!(shows(&sniffer, "Capturing."));
        sniffer.update(Message::Captured(vec![
            datagram(Direction::Sent, 48),
            datagram(Direction::Received, 60),
            datagram(Direction::Sent, 48),
            CaptureEvent::Statistics(Statistics {
                received: 3,
                dropped: 0,
            }),
        ]));
        assert!(shows(&sniffer, "Capturing. Kernel drops: 0"));
        for line in [
            "Address",
            "Packets sent",
            "Bytes sent",
            "Packets received",
            "Bytes received",
        ] {
            assert!(shows(&sniffer, line), "{line}");
        }
        for value in ["74.125.250.129", "2", "96", "1", "60"] {
            assert!(shows(&sniffer, value), "{value}");
        }
    }

    #[test]
    fn stop_keeps_the_list_and_start_begins_a_new_one() {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        click(&mut sniffer, "Start");
        sniffer.update(Message::Captured(vec![datagram(Direction::Sent, 48)]));
        click(&mut sniffer, "Stop");
        assert!(shows(&sniffer, "Stopped."));
        assert!(shows(&sniffer, "74.125.250.129"));
        click(&mut sniffer, "Start");
        assert!(!shows(&sniffer, "74.125.250.129"));
    }

    #[test]
    fn pauses_when_the_capture_fails_and_resumes_when_the_adapter_returns() {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_ON)), Ok(pc(SHARING_ON))]);
        click(&mut sniffer, "Start");
        sniffer.update(Message::Captured(vec![
            datagram(Direction::Received, 60),
            CaptureEvent::Ended(CaptureEnd::Failed("read error".to_owned())),
        ]));
        assert!(shows(
            &sniffer,
            "Paused: read error. Sniffer starts again when the adapter comes back."
        ));
        sniffer.update(Message::AddressesChanged);
        assert!(shows(&sniffer, "Capturing."));
        assert!(shows(&sniffer, "74.125.250.129"));
    }

    #[test]
    fn pauses_when_the_adapter_disappears() {
        let mut sniffer = ready([Ok(pc(SHARING_ON)), Ok(pc(SHARING_ON)), Ok(pc(SHARING_OFF))]);
        click(&mut sniffer, "Start");
        sniffer.update(Message::AddressesChanged);
        assert!(shows(&sniffer, "Capturing."));
        sniffer.update(Message::AddressesChanged);
        assert!(shows(
            &sniffer,
            "Paused: the adapter is gone. Sniffer starts again when the adapter comes back."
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
        assert!(shows(&sniffer, "Capturing."));
        sniffer.update(Message::Captured(vec![CaptureEvent::Ended(
            CaptureEnd::Finished,
        )]));
        assert!(shows(
            &sniffer,
            "Paused: the capture ended. Sniffer starts again when the adapter comes back."
        ));
    }

    #[test]
    fn ignores_capture_messages_until_npcap_works() {
        let mut sniffer = sniffer([Err(NpcapProblem::Missing)], []);
        for message in [
            Message::AddressesChanged,
            Message::Start,
            Message::Stop,
            Message::Captured(vec![datagram(Direction::Sent, 48)]),
        ] {
            sniffer.update(message);
        }
        assert!(shows(&sniffer, "Sniffer needs Npcap"));
        assert_eq!(messages_of(&sniffer), []);
    }

    #[test]
    fn listens_for_address_changes_and_runs_the_capture_only_while_capturing() {
        online();
        let mut sniffer = ready([Ok(pc(SHARING_OFF))]);
        assert_eq!(messages_of(&sniffer), [Message::AddressesChanged]);
        click(&mut sniffer, "Start");
        assert_eq!(
            messages_of(&sniffer),
            [
                Message::AddressesChanged,
                Message::Captured(vec![CaptureEvent::Statistics(Statistics {
                    received: 2,
                    dropped: 0,
                })]),
            ]
        );
    }
}
