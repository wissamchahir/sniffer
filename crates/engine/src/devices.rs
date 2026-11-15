use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use crate::adapter::CaptureAdapter;
use crate::datagram::Datagram;
use crate::message::Message;
use crate::peers::PEER_LIMIT;

const MOBILE_HOTSPOT: &str = "Mobile Hotspot";
const NEIGHBOUR_TABLE: &str = "neighbour table";
const CAPTURED_PACKETS: &str = "captured packets";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    pub address: IpAddr,
    pub hardware: [u8; 6],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Devices {
    known: Arc<Known>,
    left_out: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Known {
    hardware: HashSet<[u8; 6]>,
    arrival_order: Vec<Device>,
}

impl Devices {
    pub fn record(&mut self, datagram: Datagram) {
        if datagram.direction.is_received() {
            return;
        }
        let Some(hardware) = datagram.hardware else {
            return;
        };
        if self.known.hardware.contains(&hardware) {
            return;
        }
        if self.known.arrival_order.len() >= PEER_LIMIT {
            self.left_out = self.left_out.saturating_add(1);
            return;
        }
        let known = Arc::make_mut(&mut self.known);
        known.hardware.insert(hardware);
        known.arrival_order.push(Device {
            address: datagram.local,
            hardware,
        });
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Device> {
        self.known.arrival_order.iter()
    }

    #[must_use]
    pub fn left_out(&self) -> u64 {
        self.left_out
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.known.arrival_order.len()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.known.arrival_order.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeenBy {
    pub is_neighbour_table: bool,
    pub is_mobile_hotspot: bool,
    pub is_captured: bool,
}

impl fmt::Display for SeenBy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut is_first = true;
        for (is_named, name) in [
            (self.is_mobile_hotspot, MOBILE_HOTSPOT),
            (self.is_neighbour_table, NEIGHBOUR_TABLE),
            (self.is_captured, CAPTURED_PACKETS),
        ] {
            if is_named {
                if !is_first {
                    formatter.write_str(", ")?;
                }
                formatter.write_str(name)?;
                is_first = false;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeighbourState {
    Usable,
    Unreachable,
    Incomplete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeighbourRow {
    pub hardware: [u8; 6],
    pub addresses: Vec<IpAddr>,
    pub state: NeighbourState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hotspot {
    NotRunning,
    Clients(Vec<NeighbourRow>),
    Unreadable(Message),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    pub neighbour_table: Result<Vec<NeighbourRow>, Message>,
    pub hotspot: Hotspot,
    pub own_hardware: Vec<[u8; 6]>,
}

pub trait Neighbours: Send + Sync + 'static {
    fn read(&self, adapter: &CaptureAdapter) -> Reading;
}

pub struct NoNeighbours;

impl Neighbours for NoNeighbours {
    fn read(&self, _adapter: &CaptureAdapter) -> Reading {
        Reading {
            neighbour_table: Ok(Vec::new()),
            hotspot: Hotspot::NotRunning,
            own_hardware: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NeighbourProblem {
    Table(Message),
    Hotspot(Message),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbour {
    pub hardware: [u8; 6],
    pub addresses: Vec<IpAddr>,
    pub seen_by: SeenBy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Neighbourhood {
    pub neighbours: Vec<Neighbour>,
    pub problems: Vec<NeighbourProblem>,
}

pub fn merge(reading: Reading, captured: impl IntoIterator<Item = Device>) -> Neighbourhood {
    let Reading {
        neighbour_table,
        hotspot,
        own_hardware,
    } = reading;
    let mut merged = Merged::default();
    let mut problems = Vec::new();
    match neighbour_table {
        Ok(rows) => merged.add(rows, NamedBy::NeighbourTable, &own_hardware),
        Err(problem) => problems.push(NeighbourProblem::Table(problem)),
    }
    match hotspot {
        Hotspot::NotRunning => {}
        Hotspot::Clients(rows) => merged.add(rows, NamedBy::MobileHotspot, &own_hardware),
        Hotspot::Unreadable(problem) => problems.push(NeighbourProblem::Hotspot(problem)),
    }
    for device in captured {
        if is_device(device.hardware, &own_hardware) {
            merged.record(device.hardware, vec![device.address], NamedBy::Captured);
        }
    }
    Neighbourhood {
        neighbours: merged.neighbours,
        problems,
    }
}

#[derive(Clone, Copy)]
enum NamedBy {
    NeighbourTable,
    MobileHotspot,
    Captured,
}

impl NamedBy {
    fn mark(self, seen_by: &mut SeenBy) {
        match self {
            Self::NeighbourTable => seen_by.is_neighbour_table = true,
            Self::MobileHotspot => seen_by.is_mobile_hotspot = true,
            Self::Captured => seen_by.is_captured = true,
        }
    }
}

#[derive(Default)]
struct Merged {
    neighbours: Vec<Neighbour>,
}

impl Merged {
    fn add(
        &mut self,
        rows: impl IntoIterator<Item = NeighbourRow>,
        source: NamedBy,
        own_hardware: &[[u8; 6]],
    ) {
        for row in rows {
            if row.state == NeighbourState::Usable && is_device(row.hardware, own_hardware) {
                self.record(row.hardware, row.addresses, source);
            }
        }
    }

    fn record(&mut self, hardware: [u8; 6], addresses: Vec<IpAddr>, source: NamedBy) {
        if let Some(neighbour) = self
            .neighbours
            .iter_mut()
            .find(|neighbour| neighbour.hardware == hardware)
        {
            join(&mut neighbour.addresses, addresses);
            source.mark(&mut neighbour.seen_by);
        } else {
            let mut seen_by = SeenBy::default();
            source.mark(&mut seen_by);
            let mut kept = Vec::new();
            join(&mut kept, addresses);
            self.neighbours.push(Neighbour {
                hardware,
                addresses: kept,
                seen_by,
            });
        }
    }
}

fn join(addresses: &mut Vec<IpAddr>, more: Vec<IpAddr>) {
    for address in more {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
}

fn is_device(hardware: [u8; 6], own_hardware: &[[u8; 6]]) -> bool {
    let [first, second, third, fourth, fifth, sixth] = hardware;
    let is_group = first & 1 != 0;
    let is_unspecified = [first, second, third, fourth, fifth, sixth]
        .iter()
        .all(|byte| *byte == 0);
    !is_group && !is_unspecified && !own_hardware.contains(&hardware)
}

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::WindowsNeighbours;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, SystemTime};

    use super::{
        Device, Devices, Hotspot, Neighbour, NeighbourProblem, NeighbourRow, NeighbourState,
        Neighbours, NoNeighbours, Reading, SeenBy, merge,
    };
    use crate::adapter::{CaptureAdapter, Origin};
    use crate::block::AddressBlock;
    use crate::datagram::{Datagram, Direction, Ports};
    use crate::message::Message;
    use crate::recording::{self, Entry};

    const CONSOLE: [u8; 4] = [192, 168, 137, 23];
    const PHONE: [u8; 4] = [192, 168, 137, 50];
    const SONY: [u8; 6] = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];
    const PHONE_HARDWARE: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const RANDOM: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    const ROUTER: [u8; 6] = [0xac, 0xde, 0x48, 0x00, 0x00, 0x01];

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn datagram(
        remote: [u8; 4],
        local: [u8; 4],
        hardware: Option<[u8; 6]>,
        direction: Direction,
    ) -> Datagram {
        Datagram {
            local: Ipv4Addr::from(local).into(),
            hardware,
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction,
            bytes: 48,
            time: at(1),
            ..Datagram::sample(Ipv4Addr::from(remote).into())
        }
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    fn row(hardware: [u8; 6], addresses: &[&str], state: NeighbourState) -> NeighbourRow {
        NeighbourRow {
            hardware,
            addresses: addresses.iter().copied().map(address).collect(),
            state,
        }
    }

    fn adapter() -> CaptureAdapter {
        CaptureAdapter {
            name: "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}".to_owned(),
            description: "An adapter".to_owned(),
            network: AddressBlock::try_from("192.168.137.0/24").expect("a block"),
            origin: Origin::ThisComputer,
        }
    }

    fn captured(address: &str, hardware: [u8; 6]) -> Device {
        Device {
            address: self::address(address),
            hardware,
        }
    }

    #[test]
    fn keeps_each_device_that_sends_once_in_the_order_it_first_appears() {
        let mut devices = Devices::default();
        assert!(devices.is_empty());
        devices.record(datagram(
            [74, 125, 250, 129],
            CONSOLE,
            Some(SONY),
            Direction::Sent,
        ));
        devices.record(datagram(
            [74, 125, 250, 130],
            PHONE,
            Some(RANDOM),
            Direction::Sent,
        ));
        devices.record(datagram(
            [74, 125, 250, 131],
            CONSOLE,
            Some(SONY),
            Direction::Sent,
        ));
        devices.record(datagram(
            [74, 125, 250, 129],
            CONSOLE,
            Some(ROUTER),
            Direction::Received,
        ));
        devices.record(datagram(
            [74, 125, 250, 129],
            CONSOLE,
            None,
            Direction::Sent,
        ));
        assert_eq!(
            devices.iter().copied().collect::<Vec<_>>(),
            [
                Device {
                    address: IpAddr::V4(Ipv4Addr::from(CONSOLE)),
                    hardware: SONY,
                },
                Device {
                    address: IpAddr::V4(Ipv4Addr::from(PHONE)),
                    hardware: RANDOM,
                },
            ]
        );
        assert_eq!(devices.count(), 2);
        assert!(!devices.is_empty());
    }

    #[test]
    fn keeps_no_more_devices_than_peers_when_every_frame_names_a_new_hardware_address() {
        let mut devices = Devices::default();
        for number in 0..100_000_u32 {
            let [_, second, third, fourth] = number.to_be_bytes();
            devices.record(datagram(
                [74, 125, 250, 129],
                CONSOLE,
                Some([0x02, 0x00, 0x00, second, third, fourth]),
                Direction::Sent,
            ));
        }
        assert!(
            devices.count() <= crate::peers::PEER_LIMIT,
            "{} devices kept",
            devices.count()
        );
    }

    #[test]
    fn counts_the_frames_a_full_device_table_leaves_out() {
        let mut devices = Devices::default();
        let limit = u32::try_from(crate::peers::PEER_LIMIT).expect("the limit fits a count");
        for number in 0..=limit {
            let [_, second, third, fourth] = number.to_be_bytes();
            devices.record(datagram(
                [74, 125, 250, 129],
                CONSOLE,
                Some([0x02, 0x00, 0x00, second, third, fourth]),
                Direction::Sent,
            ));
        }
        assert_eq!(devices.count(), crate::peers::PEER_LIMIT);
        assert_eq!(devices.left_out(), 1);
    }

    #[test]
    fn counts_no_frames_left_out_until_the_device_table_is_full() {
        let mut devices = Devices::default();
        assert_eq!(devices.left_out(), 0);
        devices.record(datagram(
            [74, 125, 250, 129],
            CONSOLE,
            Some(SONY),
            Direction::Sent,
        ));
        assert_eq!(devices.count(), 1);
        assert_eq!(devices.left_out(), 0);
    }

    #[test]
    fn counts_every_frame_a_full_device_table_leaves_out() {
        let mut devices = Devices::default();
        let limit = u32::try_from(crate::peers::PEER_LIMIT).expect("the limit fits a count");
        for number in 0..limit + 3 {
            let [_, second, third, fourth] = number.to_be_bytes();
            devices.record(datagram(
                [74, 125, 250, 129],
                CONSOLE,
                Some([0x02, 0x00, 0x00, second, third, fourth]),
                Direction::Sent,
            ));
        }
        assert_eq!(devices.left_out(), 3);
    }

    #[test]
    fn keys_a_device_by_an_address_of_either_family() {
        let console = "fd00::23".parse::<Ipv6Addr>().expect("an address");
        let mut devices = Devices::default();
        devices.record(Datagram {
            local: IpAddr::V6(console),
            ..datagram([74, 125, 250, 129], CONSOLE, Some(SONY), Direction::Sent)
        });
        assert_eq!(
            devices.iter().next().map(|device| device.address),
            Some(IpAddr::V6(console))
        );
    }

    #[test]
    fn rebuilds_the_devices_a_recording_saw_send() {
        let recording = "sniffer-recording 2\n\
            1793999534.000000 started 1 this-pc 192.168.137.0/24 {3C5D6B5A}\n\
            1793999534.137643 sent 192.168.137.23:6672 81.12.40.7:6672 48 28:6F:B9:01:02:03\n\
            1793999534.237643 sent 192.168.137.50:6672 81.12.40.7:6672 48 02:00:00:00:00:01\n\
            1793999534.337643 received 81.12.40.7:6672 192.168.137.23:6672 48 02:00:00:00:00:02\n";
        let mut devices = Devices::default();
        for entry in recording::entries(recording.as_bytes()) {
            if let Ok(Entry::Datagram(datagram)) = entry {
                devices.record(datagram);
            }
        }
        assert_eq!(
            devices.iter().copied().collect::<Vec<_>>(),
            [
                Device {
                    address: IpAddr::V4(Ipv4Addr::from(CONSOLE)),
                    hardware: SONY,
                },
                Device {
                    address: IpAddr::V4(Ipv4Addr::from(PHONE)),
                    hardware: PHONE_HARDWARE,
                },
            ]
        );
    }

    #[test]
    fn merges_a_device_named_by_the_table_the_hotspot_and_a_capture() {
        let reading = Reading {
            neighbour_table: Ok(vec![row(SONY, &["192.168.137.23"], NeighbourState::Usable)]),
            hotspot: Hotspot::Clients(vec![row(
                SONY,
                &["192.168.137.23", "fd00::23"],
                NeighbourState::Usable,
            )]),
            own_hardware: vec![ROUTER],
        };
        let neighbourhood = merge(reading, [captured("fd00::24", SONY)]);
        assert_eq!(neighbourhood.problems, []);
        assert_eq!(
            neighbourhood.neighbours,
            [Neighbour {
                hardware: SONY,
                addresses: vec![
                    address("192.168.137.23"),
                    address("fd00::23"),
                    address("fd00::24"),
                ],
                seen_by: SeenBy {
                    is_neighbour_table: true,
                    is_mobile_hotspot: true,
                    is_captured: true,
                },
            }]
        );
        assert_eq!(
            neighbourhood
                .neighbours
                .first()
                .map(|neighbour| neighbour.seen_by.to_string()),
            Some("Mobile Hotspot, neighbour table, captured packets".to_owned())
        );
    }

    #[test]
    fn leaves_out_every_row_that_is_not_a_device() {
        let reading = Reading {
            neighbour_table: Ok(vec![
                row(
                    [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
                    &["224.0.0.1"],
                    NeighbourState::Usable,
                ),
                row(
                    [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                    &["192.168.137.255"],
                    NeighbourState::Usable,
                ),
                row([0; 6], &["0.0.0.0"], NeighbourState::Usable),
                row(ROUTER, &["192.168.137.1"], NeighbourState::Usable),
                row(SONY, &["192.168.137.23"], NeighbourState::Unreachable),
                row(
                    PHONE_HARDWARE,
                    &["192.168.137.50"],
                    NeighbourState::Incomplete,
                ),
                row(SONY, &["192.168.137.24"], NeighbourState::Usable),
            ]),
            hotspot: Hotspot::Clients(vec![row(SONY, &["192.168.137.25"], NeighbourState::Usable)]),
            own_hardware: vec![ROUTER],
        };
        let neighbourhood = merge(
            reading,
            [
                captured("192.168.137.99", SONY),
                captured("192.168.137.1", ROUTER),
                captured("224.0.0.2", [0x01, 0x00, 0x5e, 0x00, 0x00, 0x02]),
            ],
        );
        assert_eq!(neighbourhood.problems, []);
        assert_eq!(
            neighbourhood.neighbours,
            [Neighbour {
                hardware: SONY,
                addresses: vec![
                    address("192.168.137.24"),
                    address("192.168.137.25"),
                    address("192.168.137.99"),
                ],
                seen_by: SeenBy {
                    is_neighbour_table: true,
                    is_mobile_hotspot: true,
                    is_captured: true,
                },
            }]
        );
    }

    #[test]
    fn keeps_a_device_with_ipv4_and_ipv6_addresses() {
        let reading = Reading {
            neighbour_table: Ok(vec![row(
                SONY,
                &["192.168.137.23", "fd00::23"],
                NeighbourState::Usable,
            )]),
            hotspot: Hotspot::NotRunning,
            own_hardware: Vec::new(),
        };
        let neighbourhood = merge(reading, []);
        assert_eq!(
            neighbourhood.neighbours,
            [Neighbour {
                hardware: SONY,
                addresses: vec![address("192.168.137.23"), address("fd00::23")],
                seen_by: SeenBy {
                    is_neighbour_table: true,
                    is_mobile_hotspot: false,
                    is_captured: false,
                },
            }]
        );
    }

    #[test]
    fn says_no_hotspot_when_none_runs() {
        let reading = Reading {
            neighbour_table: Ok(vec![row(SONY, &["192.168.137.23"], NeighbourState::Usable)]),
            hotspot: Hotspot::NotRunning,
            own_hardware: Vec::new(),
        };
        let neighbourhood = merge(reading, []);
        assert_eq!(neighbourhood.problems, []);
        assert_eq!(
            neighbourhood
                .neighbours
                .first()
                .map(|neighbour| neighbour.seen_by.to_string()),
            Some("neighbour table".to_owned())
        );
    }

    #[test]
    fn keeps_the_order_of_the_first_source_that_named_a_device() {
        let reading = Reading {
            neighbour_table: Ok(vec![
                row(SONY, &["192.168.137.23"], NeighbourState::Usable),
                row(PHONE_HARDWARE, &["192.168.137.50"], NeighbourState::Usable),
            ]),
            hotspot: Hotspot::Clients(vec![
                row(PHONE_HARDWARE, &["fd00::50"], NeighbourState::Usable),
                row(ROUTER, &["192.168.137.1"], NeighbourState::Usable),
            ]),
            own_hardware: Vec::new(),
        };
        let neighbourhood = merge(reading, [captured("192.168.137.99", RANDOM)]);
        assert_eq!(
            neighbourhood
                .neighbours
                .iter()
                .map(|neighbour| neighbour.hardware)
                .collect::<Vec<_>>(),
            [SONY, PHONE_HARDWARE, ROUTER, RANDOM]
        );
    }

    #[test]
    fn says_which_source_could_not_be_read() {
        let reading = Reading {
            neighbour_table: Err(Message::new("the table refused")),
            hotspot: Hotspot::Unreadable(Message::new("the hotspot refused")),
            own_hardware: Vec::new(),
        };
        let neighbourhood = merge(reading, []);
        assert_eq!(neighbourhood.neighbours, []);
        assert_eq!(
            neighbourhood.problems,
            [
                NeighbourProblem::Table(Message::new("the table refused")),
                NeighbourProblem::Hotspot(Message::new("the hotspot refused")),
            ]
        );
    }

    #[test]
    fn a_system_that_names_nothing_names_no_device() {
        let reading = NoNeighbours.read(&adapter());
        assert_eq!(
            reading,
            Reading {
                neighbour_table: Ok(Vec::new()),
                hotspot: Hotspot::NotRunning,
                own_hardware: Vec::new(),
            }
        );
        assert_eq!(merge(reading, []), super::Neighbourhood::default());
    }

    #[test]
    fn the_neighbours_trait_reads_and_never_sends() {
        let source = include_str!("devices.rs");
        let declaration = source
            .split("pub trait Neighbours")
            .nth(1)
            .and_then(|rest| rest.split('}').next())
            .expect("the trait is declared");
        let methods: Vec<&str> = declaration
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("fn "))
            .collect();
        assert_eq!(
            methods,
            ["fn read(&self, adapter: &CaptureAdapter) -> Reading;"]
        );
    }
}
