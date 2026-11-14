mod choice;
mod model;
mod origin;
#[cfg(windows)]
mod windows;

pub use choice::{Absence, Choice, choose, chosen, console, find};
#[cfg(windows)]
pub use model::list;
pub use model::{
    Adapter, AdapterId, CaptureAdapter, InterfaceAddress, ListFailure, NetmaskProblem,
};
pub use origin::{Origin, Sharing};
#[cfg(windows)]
pub use windows::{AddressWatch, internet_address};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[cfg(windows)]
    use super::list;
    use super::model::ReportedAddress;
    use super::{
        Absence, Adapter, AdapterId, CaptureAdapter, Choice, InterfaceAddress, ListFailure,
        NetmaskProblem, Origin, Sharing, choose, chosen, find,
    };
    use crate::block::AddressBlock;
    #[cfg(not(windows))]
    use crate::libpcap;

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

    fn recorded_computer(hotspot_address: [u8; 4], ethernet_address: [u8; 4]) -> Vec<Adapter> {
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

    fn reported(address: [u8; 4], netmask: Option<[u8; 4]>) -> ReportedAddress {
        ReportedAddress {
            address: Ipv4Addr::from(address),
            netmask: netmask.map(|netmask| IpAddr::V4(Ipv4Addr::from(netmask))),
        }
    }

    fn listed(description: &str, addresses: &[ReportedAddress]) -> Result<Adapter, ListFailure> {
        Adapter::from_reported(
            "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}".to_owned(),
            description.to_owned(),
            addresses,
        )
    }

    #[cfg(not(windows))]
    #[test]
    fn reads_what_pcap_reports_as_an_adapter() {
        let adapters: Vec<Adapter> = libpcap::Device::list()
            .expect("the system lists its adapters")
            .into_iter()
            .map(Adapter::try_from)
            .collect::<Result<_, _>>()
            .expect("every adapter pcap reports");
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

    #[test]
    fn reads_no_network_from_a_missing_or_unreadable_netmask() {
        for netmask in [None, Some([0, 0, 0, 0]), Some([255, 0, 255, 0])] {
            let adapter = listed(
                "Intel(R) Wi-Fi 6 AX201 160MHz",
                &[reported([192, 168, 18, 17], netmask)],
            )
            .expect("an adapter that is not the console's");
            assert_eq!(adapter.addresses, [], "{netmask:?}");
        }
        let adapter = listed(
            "Intel(R) Wi-Fi 6 AX201 160MHz",
            &[ReportedAddress {
                address: Ipv4Addr::new(192, 168, 18, 17),
                netmask: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            }],
        )
        .expect("an IPv4 address with an IPv6 netmask");
        assert_eq!(adapter.addresses, []);
        let adapter = listed(
            "Microsoft Wi-Fi Direct Virtual Adapter",
            &[reported([169, 254, 217, 144], None)],
        )
        .expect("an idle hotspot is not a console adapter");
        assert_eq!(adapter.addresses, []);
        let adapter = listed(
            "Intel(R) Ethernet Connection (10) I219-LM",
            &[reported([192, 168, 137, 1], Some([255, 255, 255, 0]))],
        )
        .expect("a readable console adapter");
        assert_eq!(
            adapter.addresses,
            vec![InterfaceAddress {
                address: Ipv4Addr::new(192, 168, 137, 1),
                network: AddressBlock::try_from("192.168.137.0/24").expect("a block"),
            }]
        );
        let adapter = listed(
            "Intel(R) Wi-Fi 6 AX201 160MHz",
            &[reported([192, 168, 18, 17], Some([255, 255, 255, 0]))],
        )
        .expect("a readable adapter");
        assert_eq!(
            adapter.addresses,
            vec![InterfaceAddress {
                address: Ipv4Addr::new(192, 168, 18, 17),
                network: AddressBlock::try_from("192.168.1.0/24").expect("a block"),
            }]
        );
    }

    #[test]
    fn keeps_a_point_to_point_netmask_on_an_adapter_that_is_not_the_consoles() {
        let adapter = listed(
            "WireGuard Tunnel",
            &[reported([10, 9, 9, 1], Some([255, 255, 255, 255]))],
        )
        .expect("an adapter that is not the console's");
        assert_eq!(
            adapter.addresses,
            vec![InterfaceAddress {
                address: Ipv4Addr::new(10, 9, 9, 1),
                network: AddressBlock::try_from("10.9.9.1/32").expect("a block"),
            }]
        );
    }

    #[test]
    fn refuses_a_console_adapter_whose_netmask_it_cannot_read() {
        let hotspot = listed(
            "Microsoft Wi-Fi Direct Virtual Adapter #2",
            &[reported([192, 168, 137, 1], None)],
        );
        assert!(matches!(
            hotspot,
            Err(ListFailure::ConsoleNetmask {
                problem: NetmaskProblem::Missing,
                ..
            })
        ));
        for netmask in [[0, 0, 0, 0], [255, 0, 255, 0], [255, 255, 255, 255]] {
            let sharing = listed(
                "Intel(R) Ethernet Connection (10) I219-LM",
                &[reported([192, 168, 137, 1], Some(netmask))],
            );
            assert!(
                matches!(
                    sharing,
                    Err(ListFailure::ConsoleNetmask {
                        problem: NetmaskProblem::Unreadable(found),
                        ..
                    }) if found == Ipv4Addr::from(netmask)
                ),
                "{netmask:?}"
            );
        }
        let sharing = listed(
            "Intel(R) Ethernet Connection (10) I219-LM",
            &[ReportedAddress {
                address: Ipv4Addr::new(192, 168, 137, 1),
                netmask: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            }],
        );
        assert!(matches!(
            sharing,
            Err(ListFailure::ConsoleNetmask {
                problem: NetmaskProblem::Unreadable(IpAddr::V6(netmask)),
                ..
            }) if netmask == Ipv6Addr::LOCALHOST
        ));
    }

    #[test]
    fn a_capture_adapter_is_listed_only_while_it_keeps_its_network() {
        let shared = recorded_computer([192, 168, 137, 1], SHARING_OFF.1);
        let hotspot = choose(&shared, None).expect("the hotspot");
        assert!(hotspot.is_listed(&shared));
        assert!(!hotspot.is_listed(&recorded_computer(SHARING_OFF.0, SHARING_OFF.1)));
        assert!(!hotspot.is_listed(&recorded_computer(SHARING_OFF.0, [192, 168, 137, 1])));
        assert!(!hotspot.is_listed(&[]));
    }

    #[test]
    fn finds_only_the_way_of_capturing_it_is_asked_for() {
        let hotspot_on = recorded_computer([192, 168, 137, 1], SHARING_OFF.1);
        let cable_on = recorded_computer(SHARING_OFF.0, [192, 168, 137, 1]);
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
                &following(Origin::ThisComputer),
                Some(wifi_address())
            )
            .map(|found| found.origin),
            Some(Origin::ThisComputer)
        );
        assert_eq!(
            find(&hotspot_on, &following(Origin::ThisComputer), None),
            None
        );
    }

    #[test]
    fn names_an_adapter_by_its_windows_id_however_it_is_written() {
        let adapters = recorded_computer(SHARING_OFF.0, SHARING_OFF.1);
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
    fn reads_each_choice_from_the_text_it_writes() {
        for choice in [
            Choice::Automatic,
            Choice::Chosen(AdapterId::of("{8EAF1B11-C398-4664-A300-6F4B82485CE5}")),
            Choice::Chosen(AdapterId::of(
                "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}",
            )),
        ] {
            assert_eq!(Choice::parse(&choice.to_string()), choice, "{choice}");
        }
        assert_eq!(Choice::parse("AUTOMATIC"), Choice::Automatic);
    }

    #[test]
    fn captures_on_a_named_adapter_whatever_its_address_or_kind() {
        let adapters = recorded_computer(SHARING_OFF.0, SHARING_OFF.1);
        let idle_hotspot = AdapterId::of("{773F8938-E387-4C49-8973-E7E249562D55}");
        let named = chosen(&adapters, &idle_hotspot).expect("the named adapter");
        assert_eq!(named.origin, Origin::Chosen);
        assert_eq!(named.origin.to_string(), "Your choice");
        assert_eq!(
            named.network,
            AddressBlock::try_from("169.254.105.0/24").expect("a block")
        );
        assert_eq!(named.id(), idle_hotspot);
        assert_eq!(
            chosen(&adapters, &AdapterId::of("{NOT-THERE}")),
            Err(Absence::UnknownAdapter(AdapterId::of("{NOT-THERE}")))
        );
        assert_eq!(
            find(&adapters, &named, None).map(|found| found.name),
            Some(named.name)
        );
        let mut without_address = adapters;
        for adapter in &mut without_address {
            adapter.addresses.clear();
        }
        assert_eq!(
            chosen(&without_address, &idle_hotspot),
            Err(Absence::NoAddress(idle_hotspot))
        );
    }

    #[test]
    fn finds_a_hotspot_that_comes_back_on_another_adapter() {
        let mut adapters = recorded_computer(SHARING_OFF.0, SHARING_OFF.1);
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
    fn captures_this_computer_when_sharing_is_off() {
        let adapters = recorded_computer(SHARING_OFF.0, SHARING_OFF.1);
        assert_eq!(
            choose(&adapters, Some(wifi_address())),
            Some(CaptureAdapter {
                name: "\\Device\\NPF_{8EAF1B11-C398-4664-A300-6F4B82485CE5}".to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
                network: AddressBlock::try_from("192.168.1.0/24").expect("a block"),
                origin: Origin::ThisComputer,
            })
        );
    }

    #[test]
    fn finds_nothing_without_a_console_or_a_route_to_the_internet() {
        let adapters = recorded_computer(SHARING_OFF.0, SHARING_OFF.1);
        assert_eq!(choose(&adapters, None), None);
        assert_eq!(
            choose(&adapters, Some(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)))),
            None
        );
    }

    #[test]
    fn prefers_the_hotspot_once_it_has_an_address() {
        let adapters = recorded_computer([192, 168, 137, 1], SHARING_OFF.1);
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
        let adapters = recorded_computer([192, 168, 50, 1], SHARING_OFF.1);
        assert_eq!(
            choose(&adapters, None).map(|chosen| chosen.origin),
            Some(Origin::Console(Sharing::MobileHotspot))
        );
    }

    #[test]
    fn prefers_the_ethernet_adapter_that_shares_the_connection() {
        let adapters = recorded_computer(SHARING_OFF.0, [192, 168, 137, 1]);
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
        assert_eq!(Origin::ThisComputer.to_string(), "This PC");
    }

    #[cfg(windows)]
    #[test]
    fn lists_the_loopback_adapter_npcap_reports_with_its_network_with_npcap() {
        let loaded = crate::npcap::detect().expect("Npcap loads");
        let adapters = list(&loaded).expect("the system lists its adapters");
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
