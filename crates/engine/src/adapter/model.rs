use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use super::origin::Origin;
use crate::block::AddressBlock;

pub(super) const SHARING_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
pub(super) const HOTSPOT_DESCRIPTION: &str = "Microsoft Wi-Fi Direct Virtual Adapter";
const DEVICE_PREFIX: &str = "\\DEVICE\\NPF_";

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AdapterId(String);

impl AdapterId {
    #[must_use]
    pub fn of(name: &str) -> Self {
        let name = name.to_uppercase();
        Self(name.strip_prefix(DEVICE_PREFIX).unwrap_or(&name).to_owned())
    }
}

impl fmt::Display for AdapterId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceAddress {
    pub address: Ipv4Addr,
    pub network: AddressBlock,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub name: String,
    pub description: String,
    pub addresses: Vec<InterfaceAddress>,
}

impl Adapter {
    #[must_use]
    pub fn id(&self) -> AdapterId {
        AdapterId::of(&self.name)
    }

    pub(super) fn usable_address(&self) -> Option<InterfaceAddress> {
        self.addresses
            .iter()
            .copied()
            .find(|interface| !interface.address.is_link_local())
    }

    pub(super) fn address(&self, wanted: IpAddr) -> Option<InterfaceAddress> {
        self.addresses
            .iter()
            .copied()
            .find(|interface| IpAddr::V4(interface.address) == wanted)
    }

    pub(super) fn capture(&self, interface: InterfaceAddress, origin: Origin) -> CaptureAdapter {
        CaptureAdapter {
            name: self.name.clone(),
            description: self.description.clone(),
            network: interface.network,
            origin,
        }
    }
}

fn ipv4(address: IpAddr) -> Option<Ipv4Addr> {
    match address {
        IpAddr::V4(address) => Some(address),
        IpAddr::V6(_) => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReportedAddress {
    pub(super) address: Ipv4Addr,
    pub(super) netmask: Option<IpAddr>,
}

fn network(reported: ReportedAddress) -> Option<AddressBlock> {
    let netmask = ipv4(reported.netmask?)?;
    if netmask.is_unspecified() {
        return None;
    }
    AddressBlock::from_netmask(reported.address, netmask)
}

enum NetmaskProblem {
    Missing,
    Unreadable(IpAddr),
}

impl fmt::Display for NetmaskProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => formatter.write_str("has no netmask"),
            Self::Unreadable(netmask) => write!(formatter, "has the netmask {netmask}"),
        }
    }
}

fn console_netmask_problem(
    description: &str,
    addresses: &[ReportedAddress],
) -> Option<(Ipv4Addr, NetmaskProblem)> {
    let is_hotspot = description.starts_with(HOTSPOT_DESCRIPTION);
    let (host, netmask) = addresses.iter().find_map(|reported| {
        let is_console = (is_hotspot && !reported.address.is_link_local())
            || reported.address == SHARING_ADDRESS;
        is_console.then_some((reported.address, reported.netmask))
    })?;
    let problem = match netmask {
        None => Some(NetmaskProblem::Missing),
        Some(netmask) => {
            let is_unreadable = ipv4(netmask).is_none_or(|netmask| {
                netmask.is_unspecified()
                    || netmask == Ipv4Addr::BROADCAST
                    || AddressBlock::from_netmask(host, netmask).is_none()
            });
            is_unreadable.then_some(NetmaskProblem::Unreadable(netmask))
        }
    }?;
    Some((host, problem))
}

impl Adapter {
    pub(super) fn from_reported(
        name: String,
        description: String,
        reported: &[ReportedAddress],
    ) -> Result<Self, String> {
        if let Some((host, problem)) = console_netmask_problem(&description, reported) {
            return Err(format!(
                "the console adapter {name} has the address {host}, which {problem}, \
                 so Sniffer can't tell the console's traffic from this PC's."
            ));
        }
        let addresses = reported
            .iter()
            .filter_map(|reported| {
                Some(InterfaceAddress {
                    address: reported.address,
                    network: network(*reported)?,
                })
            })
            .collect();
        Ok(Self {
            name,
            description,
            addresses,
        })
    }
}

impl TryFrom<pcap::Device> for Adapter {
    type Error = String;

    fn try_from(device: pcap::Device) -> Result<Self, Self::Error> {
        let reported: Vec<ReportedAddress> = device
            .addresses
            .iter()
            .filter_map(|address| {
                Some(ReportedAddress {
                    address: ipv4(address.addr)?,
                    netmask: address.netmask,
                })
            })
            .collect();
        Self::from_reported(device.name, device.desc.unwrap_or_default(), &reported)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureAdapter {
    pub name: String,
    pub description: String,
    pub network: AddressBlock,
    pub origin: Origin,
}

impl CaptureAdapter {
    #[must_use]
    pub fn id(&self) -> AdapterId {
        AdapterId::of(&self.name)
    }

    #[must_use]
    pub fn is_listed(&self, adapters: &[Adapter]) -> bool {
        adapters.iter().any(|adapter| {
            adapter.name == self.name
                && adapter
                    .addresses
                    .iter()
                    .any(|interface| interface.network == self.network)
        })
    }
}

#[cfg(windows)]
pub fn list(_loaded: &crate::npcap::NpcapLibrary) -> Result<Vec<Adapter>, String> {
    let devices = pcap::Device::list().map_err(|error| error.to_string())?;
    devices.into_iter().map(Adapter::try_from).collect()
}
