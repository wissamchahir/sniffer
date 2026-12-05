#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use super::origin::{Origin, Sharing};
use crate::block::Subnet;
use crate::capture::NpcapError;
#[cfg(any(windows, test))]
use crate::libpcap;
#[cfg(windows)]
use crate::npcap::NpcapLibrary;
use crate::text;

const SHARING_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
const HOTSPOT_DESCRIPTION: &str = "Microsoft Wi-Fi Direct Virtual Adapter";
const DEVICE_PREFIX: &str = "\\DEVICE\\NPF_";

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AdapterId(String);

impl AdapterId {
    #[must_use]
    pub fn of(name: &str) -> Self {
        let uppercase_name = name.to_uppercase();
        Self(
            uppercase_name
                .strip_prefix(DEVICE_PREFIX)
                .unwrap_or(&uppercase_name)
                .to_owned(),
        )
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
    pub network: Subnet,
}

impl fmt::Display for InterfaceAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}",
            self.address,
            self.network.prefix_length()
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Link {
    #[default]
    Unread,
    Disconnected,
    Connected {
        is_hardware: bool,
        is_forwarding: bool,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Medium {
    #[default]
    Unread,
    Ethernet,
    WiFi,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub name: String,
    pub description: String,
    pub addresses: Vec<InterfaceAddress>,
    pub link: Link,
    pub medium: Medium,
}

impl Adapter {
    #[must_use]
    pub fn id(&self) -> AdapterId {
        AdapterId::of(&self.name)
    }

    #[must_use]
    pub fn name(&self) -> String {
        shown_name(&self.name, &self.description)
    }

    #[must_use]
    pub fn addresses_text(&self) -> String {
        if self.addresses.is_empty() {
            return "None".to_owned();
        }
        self.addresses
            .iter()
            .map(|interface| {
                format!(
                    "{}/{}",
                    text::own_address(IpAddr::V4(interface.address)),
                    interface.network.prefix_length()
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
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

    pub(super) fn sharing(
        &self,
        interface: InterfaceAddress,
        internet_address: Option<IpAddr>,
    ) -> Option<Sharing> {
        match (
            console_sharing(&self.description, interface.address),
            self.link,
        ) {
            (Some(Sharing::MobileHotspot), Link::Disconnected) => None,
            (Some(sharing), _) => Some(sharing),
            (
                None,
                Link::Connected {
                    is_hardware: true,
                    is_forwarding: true,
                },
            ) => (!interface.address.is_link_local()
                && internet_address.is_some_and(|internet| self.address(internet).is_none()))
            .then_some(Sharing::Forwarding),
            (None, Link::Unread | Link::Disconnected | Link::Connected { .. }) => None,
        }
    }

    pub(super) fn capture(&self, interface: InterfaceAddress, origin: Origin) -> CaptureAdapter {
        CaptureAdapter {
            name: self.name.clone(),
            description: self.description.clone(),
            network: interface.network,
            origin,
        }
    }

    #[cfg(any(windows, test))]
    pub(super) fn from_reported(
        name: String,
        description: String,
        reported: &[ReportedAddress],
    ) -> Result<Self, ListFailure> {
        if let Some((host, problem)) = console_netmask_problem(&description, reported) {
            return Err(ListFailure::ConsoleNetmask {
                adapter: name,
                host,
                problem,
            });
        }
        let addresses = reported
            .iter()
            .filter_map(|reported_address| {
                Some(InterfaceAddress {
                    address: reported_address.address,
                    network: network(*reported_address)?,
                })
            })
            .collect();
        Ok(Self {
            name,
            description,
            addresses,
            link: Link::Unread,
            medium: Medium::Unread,
        })
    }
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReportedAddress {
    pub(super) address: Ipv4Addr,
    pub(super) netmask: Option<IpAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetmaskProblem {
    Missing,
    Unreadable(IpAddr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListFailure {
    Npcap(NpcapError),
    ConsoleNetmask {
        adapter: String,
        host: Ipv4Addr,
        problem: NetmaskProblem,
    },
}

#[cfg(any(windows, test))]
impl TryFrom<libpcap::Device> for Adapter {
    type Error = ListFailure;

    fn try_from(device: libpcap::Device) -> Result<Self, Self::Error> {
        let reported: Vec<ReportedAddress> = device
            .addresses
            .iter()
            .filter_map(|address| {
                Some(ReportedAddress {
                    address: ipv4(address.address)?,
                    netmask: address.netmask,
                })
            })
            .collect();
        Self::from_reported(
            device.name,
            device.description.unwrap_or_default(),
            &reported,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureAdapter {
    pub name: String,
    pub description: String,
    pub network: Subnet,
    pub origin: Origin,
}

impl CaptureAdapter {
    #[must_use]
    pub fn id(&self) -> AdapterId {
        AdapterId::of(&self.name)
    }

    #[must_use]
    pub fn name(&self) -> String {
        shown_name(&self.name, &self.description)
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

fn console_sharing(description: &str, address: Ipv4Addr) -> Option<Sharing> {
    if description.starts_with(HOTSPOT_DESCRIPTION) {
        (!address.is_link_local()).then_some(Sharing::MobileHotspot)
    } else {
        (address == SHARING_ADDRESS).then_some(Sharing::InternetConnectionSharing)
    }
}

fn shown_name(name: &str, description: &str) -> String {
    if description.is_empty() {
        AdapterId::of(name).to_string()
    } else {
        description.to_owned()
    }
}

#[cfg(any(windows, test))]
fn ipv4(address: IpAddr) -> Option<Ipv4Addr> {
    match address {
        IpAddr::V4(ipv4_address) => Some(ipv4_address),
        IpAddr::V6(_) => None,
    }
}

#[cfg(any(windows, test))]
fn network(reported: ReportedAddress) -> Option<Subnet> {
    let netmask = ipv4(reported.netmask?)?;
    if netmask.is_unspecified() {
        return None;
    }
    Subnet::from_netmask(reported.address, netmask)
}

#[cfg(any(windows, test))]
fn console_netmask_problem(
    description: &str,
    addresses: &[ReportedAddress],
) -> Option<(Ipv4Addr, NetmaskProblem)> {
    let (host, netmask) = addresses
        .iter()
        .find(|reported| console_sharing(description, reported.address).is_some())
        .map(|reported| (reported.address, reported.netmask))?;
    let problem = match netmask {
        None => Some(NetmaskProblem::Missing),
        Some(reported_netmask) => {
            let is_unreadable = ipv4(reported_netmask).is_none_or(|ipv4_netmask| {
                ipv4_netmask.is_unspecified()
                    || ipv4_netmask == Ipv4Addr::BROADCAST
                    || Subnet::from_netmask(host, ipv4_netmask).is_none()
            });
            is_unreadable.then_some(NetmaskProblem::Unreadable(reported_netmask))
        }
    }?;
    Some((host, problem))
}

#[cfg(windows)]
pub fn list(loaded: &NpcapLibrary) -> Result<Vec<Adapter>, ListFailure> {
    let devices = libpcap::Device::list(loaded)
        .map_err(|error| ListFailure::Npcap(NpcapError::from(error)))?;
    let interfaces = super::windows::interfaces();
    devices
        .into_iter()
        .map(|device| {
            let mut adapter = Adapter::try_from(device)?;
            if let Some(interface) = interfaces
                .iter()
                .find(|interface| interface.id == adapter.id())
            {
                adapter.link = interface.link;
                adapter.medium = interface.medium;
            }
            Ok(adapter)
        })
        .collect()
}
