use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use super::origin::{Origin, Sharing};
use crate::block::Subnet;
use crate::capture::NpcapError;
#[cfg(any(windows, test))]
use crate::libpcap;
#[cfg(windows)]
use crate::npcap::NpcapLibrary;

const SHARING_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
const HOTSPOT_DESCRIPTION: &str = "Microsoft Wi-Fi Direct Virtual Adapter";
const DEVICE_PREFIX: &str = "\\DEVICE\\NPF_";

pub(super) fn console_sharing(description: &str, address: Ipv4Addr) -> Option<Sharing> {
    if description.starts_with(HOTSPOT_DESCRIPTION) {
        (!address.is_link_local()).then_some(Sharing::MobileHotspot)
    } else {
        (address == SHARING_ADDRESS).then_some(Sharing::InternetConnectionSharing)
    }
}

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

fn shown_name(name: &str, description: &str) -> String {
    if description.is_empty() {
        AdapterId::of(name).to_string()
    } else {
        description.to_owned()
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
            .map(ToString::to_string)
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
        })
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReportedAddress {
    pub(super) address: Ipv4Addr,
    pub(super) netmask: Option<IpAddr>,
}

#[cfg(any(windows, test))]
fn network(reported: ReportedAddress) -> Option<Subnet> {
    let netmask = ipv4(reported.netmask?)?;
    if netmask.is_unspecified() {
        return None;
    }
    Subnet::from_netmask(reported.address, netmask)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetmaskProblem {
    Missing,
    Unreadable(IpAddr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListFailure {
    NotLoaded,
    Npcap(NpcapError),
    ConsoleNetmask {
        adapter: String,
        host: Ipv4Addr,
        problem: NetmaskProblem,
    },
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

#[cfg(windows)]
pub fn list(loaded: &NpcapLibrary) -> Result<Vec<Adapter>, ListFailure> {
    let devices = libpcap::Device::list(loaded)
        .map_err(|error| ListFailure::Npcap(NpcapError::from(error)))?;
    devices.into_iter().map(Adapter::try_from).collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{Adapter, CaptureAdapter, InterfaceAddress};
    use crate::adapter::Origin;
    use crate::block::Subnet;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn adapter(description: &str, addresses: Vec<InterfaceAddress>) -> Adapter {
        Adapter {
            name: "\\DEVICE\\NPF_{ABC}".to_owned(),
            description: description.to_owned(),
            addresses,
        }
    }

    #[test]
    fn words_an_adapters_name_and_addresses() {
        let unnamed = adapter("", Vec::new());
        assert_eq!(unnamed.name(), "{ABC}");
        assert_eq!(unnamed.addresses_text(), "None");
        let named = adapter(
            "Wi-Fi",
            vec![InterfaceAddress {
                address: ADDRESS,
                network: Subnet::new(ADDRESS, 8).expect("a /8 block"),
            }],
        );
        assert_eq!(named.name(), "Wi-Fi");
        assert_eq!(named.addresses_text(), "10.0.0.2/8");
        let capture = CaptureAdapter {
            name: "\\DEVICE\\NPF_{ABC}".to_owned(),
            description: String::new(),
            network: Subnet::new(ADDRESS, 8).expect("a /8 block"),
            origin: Origin::Chosen,
        };
        assert_eq!(capture.name(), "{ABC}");
    }
}
