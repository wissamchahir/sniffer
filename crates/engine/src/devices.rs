mod watching;
#[cfg(windows)]
mod windows;

#[cfg(test)]
mod tests;

use std::fmt::Debug;
use std::net::IpAddr;
use std::slice::Iter;
use std::sync::Arc;

use foldhash::HashSet;

use crate::adapter::CaptureAdapter;
use crate::datagram::Datagram;
use crate::message::Message;
use crate::peers::PEER_LIMIT;
use crate::source::Sourced;

#[cfg(windows)]
pub use windows::WindowsNeighbours;

pub use watching::DeviceChoice;
pub(crate) use watching::DeviceMatch;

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
        let Some(hardware) = datagram.sender_hardware else {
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

    pub fn iter(&self) -> Iter<'_, Device> {
        self.known.arrival_order.iter()
    }

    #[cfg(test)]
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

impl<'devices> IntoIterator for &'devices Devices {
    type Item = &'devices Device;
    type IntoIter = Iter<'devices, Device>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeenBy {
    pub is_neighbour_table: bool,
    pub is_mobile_hotspot: bool,
    pub is_captured: bool,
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

pub trait Neighbours: Debug + Send + Sync + 'static {
    fn read(&self, adapter: &CaptureAdapter) -> Reading;
}

#[derive(Debug, Clone, Copy)]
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
    pub maker: Option<Sourced<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Neighbourhood {
    pub neighbours: Vec<Neighbour>,
    pub problems: Vec<NeighbourProblem>,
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
                maker: None,
            });
        }
    }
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
