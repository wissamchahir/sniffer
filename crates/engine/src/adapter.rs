#[cfg(windows)]
mod windows;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use crate::block::AddressBlock;

#[cfg(windows)]
pub use windows::{AddressWatch, internet_address};

const SHARING_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
const HOTSPOT_DESCRIPTION: &str = "Microsoft Wi-Fi Direct Virtual Adapter";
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Choice {
    #[default]
    Automatic,
    Named(AdapterId),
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

    fn usable_address(&self) -> Option<InterfaceAddress> {
        self.addresses
            .iter()
            .copied()
            .find(|interface| !interface.address.is_link_local())
    }

    fn address(&self, wanted: IpAddr) -> Option<InterfaceAddress> {
        self.addresses
            .iter()
            .copied()
            .find(|interface| IpAddr::V4(interface.address) == wanted)
    }

    fn capture(&self, interface: InterfaceAddress, origin: Origin) -> CaptureAdapter {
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

impl From<pcap::Device> for Adapter {
    fn from(device: pcap::Device) -> Self {
        let addresses = device
            .addresses
            .iter()
            .filter_map(|address| {
                let host = ipv4(address.addr)?;
                let netmask = address
                    .netmask
                    .and_then(ipv4)
                    .unwrap_or(Ipv4Addr::BROADCAST);
                Some(InterfaceAddress {
                    address: host,
                    network: AddressBlock::from_netmask(host, netmask)?,
                })
            })
            .collect();
        Self {
            addresses,
            description: device.desc.unwrap_or_default(),
            name: device.name,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    MobileHotspot,
    InternetConnectionSharing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Console(Sharing),
    ThisPc,
    Chosen,
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Console(Sharing::MobileHotspot) => "Mobile Hotspot",
            Self::Console(Sharing::InternetConnectionSharing) => "Internet Connection Sharing",
            Self::ThisPc => "This PC",
            Self::Chosen => "Your choice",
        })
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

#[must_use]
pub fn choose(adapters: &[Adapter], internet_address: Option<IpAddr>) -> Option<CaptureAdapter> {
    console(adapters).or_else(|| this_pc(adapters, internet_address?))
}

#[must_use]
pub fn chosen(adapters: &[Adapter], id: &AdapterId) -> Option<CaptureAdapter> {
    let adapter = adapters.iter().find(|adapter| adapter.id() == *id)?;
    let interface = adapter
        .usable_address()
        .or_else(|| adapter.addresses.first().copied())?;
    Some(adapter.capture(interface, Origin::Chosen))
}

#[must_use]
pub fn find(
    adapters: &[Adapter],
    adapter: &CaptureAdapter,
    internet_address: Option<IpAddr>,
) -> Option<CaptureAdapter> {
    match adapter.origin {
        Origin::Console(_) => adapters
            .iter()
            .filter_map(console_adapter)
            .find(|found| found.origin == adapter.origin),
        Origin::ThisPc => this_pc(adapters, internet_address?),
        Origin::Chosen => chosen(adapters, &adapter.id()),
    }
}

#[must_use]
pub fn console(adapters: &[Adapter]) -> Option<CaptureAdapter> {
    adapters.iter().find_map(console_adapter)
}

fn console_adapter(adapter: &Adapter) -> Option<CaptureAdapter> {
    let (interface, sharing) = if adapter.description.starts_with(HOTSPOT_DESCRIPTION) {
        (adapter.usable_address()?, Sharing::MobileHotspot)
    } else {
        (
            adapter.address(IpAddr::V4(SHARING_ADDRESS))?,
            Sharing::InternetConnectionSharing,
        )
    };
    Some(adapter.capture(interface, Origin::Console(sharing)))
}

fn this_pc(adapters: &[Adapter], internet_address: IpAddr) -> Option<CaptureAdapter> {
    adapters.iter().find_map(|adapter| {
        Some(adapter.capture(adapter.address(internet_address)?, Origin::ThisPc))
    })
}

pub fn list() -> Result<Vec<Adapter>, String> {
    let devices = pcap::Device::list().map_err(|error| error.to_string())?;
    Ok(devices.into_iter().map(Adapter::from).collect())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{
        Adapter, AdapterId, CaptureAdapter, Choice, InterfaceAddress, Origin, Sharing, choose,
        chosen, find, list,
    };
    use crate::block::AddressBlock;

    fn adapter(name: &str, description: &str, address: [u8; 4], prefix_length: u8) -> Adapter {
        let address = Ipv4Addr::from(address);
        Adapter {
            name: name.to_owned(),
            description: description.to_owned(),
            addresses: vec![InterfaceAddress {
                address,
                network: AddressBlock::new(address, prefix_length).expect("a block"),
            }],
        }
    }

    fn recorded_pc(hotspot_address: [u8; 4], ethernet_address: [u8; 4]) -> Vec<Adapter> {
        vec![
            adapter(
                "\\Device\\NPF_{64573AB2-8F09-4D1C-9149-54BCD87CF97D}",
                "Hyper-V Virtual Ethernet Adapter",
                [172, 22, 160, 1],
                20,
            ),
            adapter(
                "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}",
                "Intel(R) Wi-Fi 6 AX201 160MHz",
                [192, 168, 18, 17],
                24,
            ),
            adapter(
                "\\Device\\NPF_{773F8938-E387-4C49-8973-E7E249562D55}",
                "Microsoft Wi-Fi Direct Virtual Adapter #2",
                hotspot_address,
                24,
            ),
            adapter(
                "\\Device\\NPF_{5F6D7EB5-C054-4B7F-BDE6-06AD4C77DA12}",
                "Microsoft Wi-Fi Direct Virtual Adapter",
                [169, 254, 217, 144],
                16,
            ),
            adapter(
                "\\Device\\NPF_Loopback",
                "Adapter for loopback traffic capture",
                [127, 0, 0, 1],
                8,
            ),
            adapter(
                "\\Device\\NPF_{2767E945-4140-4467-88D0-E01EE0481F21}",
                "Intel(R) Ethernet Connection (10) I219-LM",
                ethernet_address,
                24,
            ),
        ]
    }

    fn following(origin: Origin) -> CaptureAdapter {
        CaptureAdapter {
            name: "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}".to_owned(),
            description: "An adapter that went away".to_owned(),
            network: AddressBlock::try_from("10.0.0.0/24").expect("a block"),
            origin,
        }
    }

    const SHARING_OFF: ([u8; 4], [u8; 4]) = ([169, 254, 105, 10], [169, 254, 245, 29]);

    fn wifi_address() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 18, 17))
    }

    #[test]
    fn a_capture_adapter_is_listed_only_while_it_keeps_its_network() {
        let shared = recorded_pc([192, 168, 137, 1], SHARING_OFF.1);
        let hotspot = choose(&shared, None).expect("the hotspot");
        assert!(hotspot.is_listed(&shared));
        assert!(!hotspot.is_listed(&recorded_pc(SHARING_OFF.0, SHARING_OFF.1)));
        assert!(!hotspot.is_listed(&recorded_pc(SHARING_OFF.0, [192, 168, 137, 1])));
        assert!(!hotspot.is_listed(&[]));
    }

    #[test]
    fn finds_only_the_way_of_capturing_it_is_asked_for() {
        let hotspot_on = recorded_pc([192, 168, 137, 1], SHARING_OFF.1);
        let cable_on = recorded_pc(SHARING_OFF.0, [192, 168, 137, 1]);
        let hotspot = Origin::Console(Sharing::MobileHotspot);
        let cable = Origin::Console(Sharing::InternetConnectionSharing);
        assert_eq!(
            find(&hotspot_on, &following(hotspot), Some(wifi_address())).map(|found| found.origin),
            Some(hotspot)
        );
        assert_eq!(
            find(&hotspot_on, &following(cable), Some(wifi_address())),
            None
        );
        assert_eq!(
            find(&cable_on, &following(cable), Some(wifi_address())).map(|found| found.description),
            Some("Intel(R) Ethernet Connection (10) I219-LM".to_owned())
        );
        assert_eq!(
            find(&cable_on, &following(hotspot), Some(wifi_address())),
            None
        );
        assert_eq!(
            find(
                &hotspot_on,
                &following(Origin::ThisPc),
                Some(wifi_address())
            )
            .map(|found| found.origin),
            Some(Origin::ThisPc)
        );
        assert_eq!(find(&hotspot_on, &following(Origin::ThisPc), None), None);
    }

    #[test]
    fn names_an_adapter_by_its_windows_id_however_it_is_written() {
        let adapters = recorded_pc(SHARING_OFF.0, SHARING_OFF.1);
        let wifi = adapters.get(1).expect("the Wi-Fi adapter");
        assert_eq!(
            wifi.id().to_string(),
            "{8EAF1B11-C398-4664-A300-6F4B82485CE5}"
        );
        assert_eq!(
            AdapterId::of("{8eaf1b11-c398-4664-a300-6f4b82485ce5}"),
            wifi.id()
        );
        assert_eq!(
            AdapterId::of("\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}"),
            wifi.id()
        );
        assert_eq!(
            AdapterId::of("\\device\\npf_{8eaf1b11-c398-4664-a300-6f4b82485ce5}"),
            wifi.id()
        );
        assert_eq!(Choice::default(), Choice::Automatic);
    }

    #[test]
    fn captures_on_a_named_adapter_whatever_its_address_or_kind() {
        let adapters = recorded_pc(SHARING_OFF.0, SHARING_OFF.1);
        let idle_hotspot = AdapterId::of("{773F8938-E387-4C49-8973-E7E249562D55}");
        let named = chosen(&adapters, &idle_hotspot).expect("the named adapter");
        assert_eq!(named.origin, Origin::Chosen);
        assert_eq!(named.origin.to_string(), "Your choice");
        assert_eq!(
            named.network,
            AddressBlock::try_from("169.254.105.0/24").expect("a block")
        );
        assert_eq!(named.id(), idle_hotspot);
        assert_eq!(chosen(&adapters, &AdapterId::of("{NOT-THERE}")), None);
        assert_eq!(
            find(&adapters, &named, None).map(|found| found.name),
            Some(named.name)
        );
        let mut without_address = adapters;
        for adapter in &mut without_address {
            adapter.addresses.clear();
        }
        assert_eq!(chosen(&without_address, &idle_hotspot), None);
    }

    #[test]
    fn finds_a_hotspot_that_comes_back_on_another_adapter() {
        let mut adapters = recorded_pc(SHARING_OFF.0, SHARING_OFF.1);
        let first = adapters
            .iter_mut()
            .find(|adapter| adapter.description == "Microsoft Wi-Fi Direct Virtual Adapter")
            .expect("the second Wi-Fi Direct adapter");
        first.addresses = vec![InterfaceAddress {
            address: Ipv4Addr::new(192, 168, 137, 1),
            network: AddressBlock::try_from("192.168.137.0/24").expect("a block"),
        }];
        assert_eq!(
            find(
                &adapters,
                &following(Origin::Console(Sharing::MobileHotspot)),
                None
            )
            .map(|found| found.name),
            Some("\\Device\\NPF_{5F6D7EB5-C054-4B7F-BDE6-06AD4C77DA12}".to_owned())
        );
    }

    #[test]
    fn captures_this_pc_when_sharing_is_off() {
        let adapters = recorded_pc(SHARING_OFF.0, SHARING_OFF.1);
        assert_eq!(
            choose(&adapters, Some(wifi_address())),
            Some(CaptureAdapter {
                name: "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}".to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                network: AddressBlock::try_from("192.168.1.0/24").expect("a block"),
                origin: Origin::ThisPc,
            })
        );
    }

    #[test]
    fn finds_nothing_without_a_console_or_a_route_to_the_internet() {
        let adapters = recorded_pc(SHARING_OFF.0, SHARING_OFF.1);
        assert_eq!(choose(&adapters, None), None);
        assert_eq!(
            choose(&adapters, Some(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)))),
            None
        );
    }

    #[test]
    fn prefers_the_hotspot_once_it_has_an_address() {
        let adapters = recorded_pc([192, 168, 137, 1], SHARING_OFF.1);
        let chosen = choose(&adapters, Some(wifi_address())).expect("an adapter");
        assert_eq!(chosen.origin, Origin::Console(Sharing::MobileHotspot));
        assert_eq!(
            chosen.description,
            "Microsoft Wi-Fi Direct Virtual Adapter #2"
        );
        assert_eq!(
            chosen.network,
            AddressBlock::try_from("192.168.137.0/24").expect("a block")
        );
    }

    #[test]
    fn finds_the_hotspot_on_a_changed_sharing_range() {
        let adapters = recorded_pc([192, 168, 50, 1], SHARING_OFF.1);
        assert_eq!(
            choose(&adapters, None).map(|chosen| chosen.origin),
            Some(Origin::Console(Sharing::MobileHotspot))
        );
    }

    #[test]
    fn prefers_the_ethernet_adapter_that_shares_the_connection() {
        let adapters = recorded_pc(SHARING_OFF.0, [192, 168, 137, 1]);
        let chosen = choose(&adapters, Some(wifi_address())).expect("an adapter");
        assert_eq!(
            chosen.origin,
            Origin::Console(Sharing::InternetConnectionSharing)
        );
        assert_eq!(
            chosen.description,
            "Intel(R) Ethernet Connection (10) I219-LM"
        );
    }

    #[test]
    fn names_each_origin_as_windows_settings_does() {
        assert_eq!(
            Origin::Console(Sharing::MobileHotspot).to_string(),
            "Mobile Hotspot"
        );
        assert_eq!(
            Origin::Console(Sharing::InternetConnectionSharing).to_string(),
            "Internet Connection Sharing"
        );
        assert_eq!(Origin::ThisPc.to_string(), "This PC");
    }

    #[test]
    fn lists_the_loopback_adapter_of_this_system_with_its_network() {
        let adapters = list().expect("the system lists its adapters");
        let loopback = adapters
            .iter()
            .flat_map(|adapter| adapter.addresses.iter())
            .find(|interface| interface.address == Ipv4Addr::LOCALHOST)
            .expect("a loopback address");
        assert_eq!(
            loopback.network,
            AddressBlock::try_from("127.0.0.0/8").expect("a block")
        );
    }
}
