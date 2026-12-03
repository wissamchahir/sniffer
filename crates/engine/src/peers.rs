#[cfg(test)]
mod tests;

use std::mem;
use std::net::IpAddr;
use std::slice;
use std::sync::Arc;
use std::time::SystemTime;

use foldhash::{HashMap, HashSet};

use crate::charts::{PEER_SECONDS, Packets, Second, Series};
use crate::datagram::Datagram;
use crate::devices::Devices;
pub use crate::gaps::{Gaps, Ring};
use crate::hops::HopTrail;
use crate::ports::{Players, PortTrail};
use crate::processes::ProcessName;
use crate::rates::{Peaks, Rates};
pub use crate::sizes::Average;
use crate::sizes::Sizes;

pub const PEER_LIMIT: usize = 20_000;

const CHUNK: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketsBeforeConsoleSent {
    packets: u64,
    addresses: Arc<HashSet<IpAddr>>,
}

impl PacketsBeforeConsoleSent {
    fn record(&mut self, address: IpAddr) {
        self.packets = self.packets.saturating_add(1);
        if self.addresses.len() < PEER_LIMIT && !self.addresses.contains(&address) {
            Arc::make_mut(&mut self.addresses).insert(address);
        }
    }

    #[must_use]
    pub fn packets(&self) -> u64 {
        self.packets
    }

    #[must_use]
    pub fn addresses(&self) -> usize {
        self.addresses.len()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub packets: u64,
    pub bytes: u64,
    pub sizes: Option<Sizes>,
}

impl Traffic {
    pub(crate) fn add(&mut self, bytes: u16) {
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(u64::from(bytes));
        match &mut self.sizes {
            Some(sizes) => sizes.add(bytes),
            None => self.sizes = Some(Sizes::starting(bytes)),
        }
    }

    #[must_use]
    pub fn average_size(&self) -> Option<Average> {
        Average::of(self.bytes, self.packets)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flow {
    pub sent: Traffic,
    pub received: Traffic,
    pub sent_rates: Rates,
    pub received_rates: Rates,
    pub received_gaps: Gaps,
    pub remote_ports: PortTrail,
    pub local_ports: PortTrail,
    pub hops: Option<HopTrail>,
    pub remote_players: Players,
}

impl Flow {
    pub(crate) fn starting(datagram: &Datagram) -> Self {
        Self {
            sent: Traffic::default(),
            received: Traffic::default(),
            sent_rates: Rates::default(),
            received_rates: Rates::default(),
            received_gaps: Gaps::default(),
            remote_ports: PortTrail::of(datagram.ports.remote),
            local_ports: PortTrail::of(datagram.ports.local),
            hops: None,
            remote_players: Players::default(),
        }
    }

    pub(crate) fn add(&mut self, datagram: &Datagram) {
        datagram
            .direction
            .pick(&mut self.sent, &mut self.received)
            .add(datagram.bytes);
        datagram
            .direction
            .pick(&mut self.sent_rates, &mut self.received_rates)
            .add(datagram.time, datagram.bytes);
        if datagram.direction.is_received() {
            self.received_gaps.add(datagram.time);
        }
        self.remote_ports.add(datagram.ports.remote);
        self.local_ports.add(datagram.ports.local);
        if let Some(header) = datagram.header.filter(|_| datagram.direction.is_received()) {
            match &mut self.hops {
                Some(trail) => trail.add(header.hop_limit),
                None => self.hops = Some(HopTrail::of(header.hop_limit)),
            }
        }
        if datagram.direction.is_received() {
            self.remote_players.heard(datagram.ports.remote);
        }
    }

    pub(crate) fn finish_rates(&mut self, now: SystemTime) -> bool {
        let is_sent_finished = self.sent_rates.finish(now);
        let is_received_finished = self.received_rates.finish(now);
        is_sent_finished || is_received_finished
    }

    pub(crate) fn sent_peaks(&self, now: SystemTime) -> Peaks {
        self.sent_rates.peaks(now)
    }

    pub(crate) fn received_peaks(&self, now: SystemTime) -> Peaks {
        self.received_rates.peaks(now)
    }

    #[must_use]
    pub fn packets(&self) -> u64 {
        self.sent.packets.saturating_add(self.received.packets)
    }

    pub(crate) fn remote_port_list(&self) -> Vec<u16> {
        self.remote_ports.all().collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub address: IpAddr,
    pub flow: Flow,
    pub first_packet: SystemTime,
    pub last_packet: SystemTime,
    pub seconds: Series<Packets, PEER_SECONDS>,
}

impl Peer {
    fn starting(datagram: Datagram) -> Self {
        let mut peer = Self {
            address: datagram.remote,
            flow: Flow::starting(&datagram),
            first_packet: datagram.time,
            last_packet: datagram.time,
            seconds: Series::default(),
        };
        peer.add(datagram);
        peer
    }

    fn add(&mut self, datagram: Datagram) {
        self.flow.add(&datagram);
        self.first_packet = self.first_packet.min(datagram.time);
        self.last_packet = self.last_packet.max(datagram.time);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Peers {
    positions: Arc<HashMap<IpAddr, u32>>,
    chunks: Vec<Arc<[Peer]>>,
    newest: Vec<Peer>,
    processes: Arc<HashMap<IpAddr, ProcessName>>,
}

impl Peers {
    pub fn record(&mut self, datagram: Datagram, limit: usize) -> Admission {
        let remote = datagram.remote;
        let known_position = self.positions.get(&remote).copied();
        if let Some(peer) = known_position.and_then(|position| self.peer_mut(position)) {
            peer.add(datagram);
            return Admission::Kept { is_new: false };
        }
        if datagram.direction.is_received() {
            return Admission::Unanswered;
        }
        let count = self.count();
        let Some(new_position) = u32::try_from(count).ok().filter(|_| count < limit) else {
            return Admission::LeftOut;
        };
        Arc::make_mut(&mut self.positions).insert(remote, new_position);
        self.newest.push(Peer::starting(datagram));
        if self.newest.len() == CHUNK {
            self.chunks.push(Arc::from(mem::take(&mut self.newest)));
        }
        Admission::Kept { is_new: true }
    }

    pub fn count_second(&mut self, datagram: &Datagram, second: Second) {
        let position = self.positions.get(&datagram.remote).copied();
        if let Some(peer) = position.and_then(|known| self.peer_mut(known)) {
            peer.seconds.change(second, Packets::default(), |packets| {
                packets.count(datagram.direction);
            });
        }
    }

    fn name_process(&mut self, address: IpAddr, process: &ProcessName) {
        if self.positions.contains_key(&address) && self.processes.get(&address) != Some(process) {
            Arc::make_mut(&mut self.processes).insert(address, process.clone());
        }
    }

    #[must_use]
    pub fn process(&self, address: IpAddr) -> Option<&ProcessName> {
        self.processes.get(&address)
    }

    fn peer_mut(&mut self, position: u32) -> Option<&mut Peer> {
        let (chunk_index, slot) = Self::locate(usize::try_from(position).ok()?);
        match self.chunks.get_mut(chunk_index) {
            Some(chunk) => Arc::make_mut(chunk).get_mut(slot),
            None => self.newest.get_mut(slot),
        }
    }

    fn locate(position: usize) -> (usize, usize) {
        (position / CHUNK, position % CHUNK)
    }

    #[must_use]
    pub fn iter(&self) -> Iter<'_> {
        Iter {
            chunks: self.chunks.iter(),
            current: [].iter(),
            newest: self.newest.iter(),
        }
    }

    #[must_use]
    pub fn get(&self, address: IpAddr) -> Option<&Peer> {
        let (chunk_index, slot) =
            Self::locate(usize::try_from(*self.positions.get(&address)?).ok()?);
        match self.chunks.get(chunk_index) {
            Some(chunk) => chunk.get(slot),
            None => self.newest.get(slot),
        }
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.chunks
            .len()
            .saturating_mul(CHUNK)
            .saturating_add(self.newest.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty() && self.newest.is_empty()
    }
}

impl<'peers> IntoIterator for &'peers Peers {
    type Item = &'peers Peer;
    type IntoIter = Iter<'peers>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[derive(Clone, Debug)]
pub struct Iter<'peers> {
    chunks: slice::Iter<'peers, Arc<[Peer]>>,
    current: slice::Iter<'peers, Peer>,
    newest: slice::Iter<'peers, Peer>,
}

impl<'peers> Iterator for Iter<'peers> {
    type Item = &'peers Peer;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(peer) = self.current.next() {
                return Some(peer);
            }
            match self.chunks.next() {
                Some(chunk) => self.current = chunk.iter(),
                None => return self.newest.next(),
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self
            .current
            .len()
            .saturating_add(self.chunks.len().saturating_mul(CHUNK))
            .saturating_add(self.newest.len());
        (left, Some(left))
    }
}

impl ExactSizeIterator for Iter<'_> {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Kept { is_new: bool },
    Unanswered,
    LeftOut,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Roster {
    peers: Peers,
    devices: Devices,
    packets_before_console_sent: PacketsBeforeConsoleSent,
    left_out: u64,
    limit: usize,
}

impl Default for Roster {
    fn default() -> Self {
        Self {
            peers: Peers::default(),
            devices: Devices::default(),
            packets_before_console_sent: PacketsBeforeConsoleSent::default(),
            left_out: 0,
            limit: PEER_LIMIT,
        }
    }
}

impl Roster {
    pub(crate) fn name_process(&mut self, address: IpAddr, process: &ProcessName) {
        self.peers.name_process(address, process);
    }

    pub(crate) fn count_second(&mut self, datagram: &Datagram, second: Second) {
        self.peers.count_second(datagram, second);
    }

    pub(crate) fn record(&mut self, datagram: Datagram) -> Admission {
        match self.peers.record(datagram, self.limit) {
            Admission::Kept { is_new } => {
                self.devices.record(datagram);
                Admission::Kept { is_new }
            }
            Admission::Unanswered => {
                self.packets_before_console_sent.record(datagram.remote);
                Admission::Unanswered
            }
            Admission::LeftOut => {
                self.left_out = self.left_out.saturating_add(1);
                Admission::LeftOut
            }
        }
    }

    pub(crate) fn peers(&self) -> &Peers {
        &self.peers
    }

    pub(crate) fn devices(&self) -> &Devices {
        &self.devices
    }

    pub(crate) fn packets_before_console_sent(&self) -> &PacketsBeforeConsoleSent {
        &self.packets_before_console_sent
    }

    pub(crate) fn left_out(&self) -> u64 {
        self.left_out
    }

    #[cfg(test)]
    pub(crate) fn holding(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }
}
