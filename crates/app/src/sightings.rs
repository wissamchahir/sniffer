use std::iter;
use std::time::SystemTime;

use sniffer_engine::lists::hiding::{Rule, Target};
use sniffer_engine::lists::ip_types::{Classification, Matched};
use sniffer_engine::location::{Locations, NetworkName};
use sniffer_engine::lookups::Hostname;
use sniffer_engine::peers::Traffic;
use sniffer_engine::session::{Kind, State};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::storage::RuleKey;

use crate::frame::Frame;
use crate::table;
use crate::wording::{self, UNKNOWN};

const ADDRESS_WIDTH: usize = 15;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SightingsLayout {
    Watch,
    Types,
}

pub(crate) fn render(
    frame: &Frame,
    sightings: &Sightings<'_>,
    now: SystemTime,
    locations: &Locations,
    layout: SightingsLayout,
) -> String {
    let mut lines = frame.lines(sightings.rows.len());
    if !frame.is_npcap_ready() {
        return format!("{}\n", lines.join("\n"));
    }
    lines.extend(sightings.devices.iter().map(|device| match &device.maker {
        Some(maker) => format!("Device {}, {maker}", device.device.address),
        None => format!("Device {}", device.device.address),
    }));
    let shown: Vec<&Sighting<'_>> = sightings
        .rows
        .iter()
        .filter(|sighting| sighting.hidden_by.is_none())
        .collect();
    if !shown.is_empty() {
        lines.extend(table::lines(
            iter::once(header(layout)).chain(
                shown
                    .iter()
                    .map(|sighting| row(sighting, now, locations, layout, sightings.is_measured)),
            ),
        ));
    }
    match layout {
        SightingsLayout::Watch => {
            lines.extend(hidden_lines(sightings));
            lines.extend(problems(sightings));
            lines.extend(lookups(sightings));
        }
        SightingsLayout::Types => {
            lines.extend(shown.iter().map(|sighting| typed_row(sighting)));
            lines.extend(hidden_lines(sightings));
        }
    }
    format!("{}\n", lines.join("\n"))
}

pub(crate) fn typed_rows(sightings: &Sightings<'_>) -> String {
    if sightings.rows.is_empty() {
        return String::new();
    }
    let rows: Vec<String> = sightings
        .rows
        .iter()
        .map(|sighting| typed_row(sighting))
        .collect();
    format!("{}\n", rows.join("\n"))
}

fn header(layout: SightingsLayout) -> Vec<String> {
    let mut header: Vec<String> = vec!["Country".to_owned()];
    if layout == SightingsLayout::Watch {
        header.push("City".to_owned());
    }
    header.extend(["Address", "Network", "Sent", "Received", "Last packet"].map(str::to_owned));
    if layout == SightingsLayout::Watch {
        header.extend(["Type", "Organization", "Label"].map(str::to_owned));
    }
    header.push("Session".to_owned());
    header
}

fn row(
    sighting: &Sighting<'_>,
    now: SystemTime,
    locations: &Locations,
    layout: SightingsLayout,
    is_measured: bool,
) -> Vec<String> {
    let location = locations.locate(sighting.address);
    let mut cells = vec![location.country.map_or_else(
        || UNKNOWN.to_owned(),
        |country| wording::shown(&country.code),
    )];
    if layout == SightingsLayout::Watch {
        cells.push(wording::place_text(sighting.place.clone()));
    }
    cells.extend([
        sighting.address.to_string(),
        location
            .network
            .as_ref()
            .map_or_else(|| UNKNOWN.to_owned(), network),
        traffic(sighting.traffic.map(|traffic| traffic.sent)),
        traffic(sighting.traffic.map(|traffic| traffic.received)),
        since(sighting.traffic.map(|traffic| traffic.last_packet), now),
    ]);
    if layout == SightingsLayout::Watch {
        cells.push(typed(sighting.classification));
        cells.push(
            sighting
                .organization
                .as_deref()
                .map_or_else(|| UNKNOWN.to_owned(), wording::shown),
        );
        cells.push(
            sighting
                .label
                .as_deref()
                .map_or_else(String::new, wording::shown),
        );
    }
    cells.push(session_column(sighting, is_measured));
    cells
}

fn hidden_lines(sightings: &Sightings<'_>) -> Vec<String> {
    let hidden: Vec<(&Sighting<'_>, &Rule)> = sightings
        .rows
        .iter()
        .filter_map(|sighting| sighting.hidden_by.map(|rule| (sighting, rule)))
        .collect();
    if hidden.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![wording::counted(hidden.len(), "hidden", "hidden")];
    lines.extend(hidden.into_iter().map(|(sighting, rule)| {
        format!(
            "{}, hidden by rule {}: {}",
            typed_row(sighting),
            rule.id.0,
            wording::shown(&describe(&rule.target))
        )
    }));
    lines
}

fn problems(sightings: &Sightings<'_>) -> Vec<String> {
    sightings
        .problems
        .iter()
        .map(|problem| format!("Storage: {problem}"))
        .collect()
}

fn lookups(sightings: &Sightings<'_>) -> Vec<String> {
    let found: Vec<String> = sightings
        .rows
        .iter()
        .filter(|sighting| sighting.hidden_by.is_none())
        .filter_map(|sighting| {
            let hostname = sighting.hostname.as_ref().map(hostname_text);
            (sighting.organization.is_some() || hostname.is_some()).then(|| {
                let parts: Vec<String> = [
                    Some(sighting.address.to_string()),
                    sighting.organization.as_deref().map(wording::shown),
                    hostname,
                ]
                .into_iter()
                .flatten()
                .collect();
                format!("  {}", parts.join("  "))
            })
        })
        .collect();
    if found.is_empty() {
        return Vec::new();
    }
    let mut lines = vec!["Lookups".to_owned()];
    lines.extend(found);
    lines
}

fn typed_row(sighting: &Sighting<'_>) -> String {
    format!(
        "{:<ADDRESS_WIDTH$}  {}",
        sighting.address.to_string(),
        typed(sighting.classification)
    )
}

fn session_column(sighting: &Sighting<'_>, is_measured: bool) -> String {
    if !is_measured {
        return "Unmeasured".to_owned();
    }
    match sighting.session {
        Some(session) => label(session.kind, session.state, session.rejoins),
        None => "New".to_owned(),
    }
}

fn label(kind: Kind, state: State, rejoins: u32) -> String {
    let kind = match kind {
        Kind::Unconfirmed => "Unconfirmed",
        Kind::Player => "Player",
        Kind::Relay => "Relay",
        Kind::Service => "Service",
    };
    let state = match state {
        State::Active => "active".to_owned(),
        State::Quiet => "quiet".to_owned(),
        State::BehindRelay(relay) => format!("behind relay {relay}"),
        State::Left => "left".to_owned(),
        State::Paused => "paused".to_owned(),
    };
    let rejoins = match rejoins {
        0 => String::new(),
        rejoins => format!(
            ", {}",
            wording::counted(u64::from(rejoins), "rejoin", "rejoins")
        ),
    };
    format!("{kind}, {state}{rejoins}")
}

fn typed(classification: Classification<'_>) -> String {
    let typing = classification.typing();
    let name = typing.ip_type.name();
    let matched = match typing.matched {
        Matched::List(owner) => format!(", {}", wording::shown(owner)),
        Matched::Company { name, network } => {
            format!(", {} {}", wording::shown(name), wording::as_number(network))
        }
        Matched::Network { owner, network } => {
            format!(
                ", {} {}",
                wording::shown(owner),
                wording::as_number(network)
            )
        }
        Matched::HostName => ", reverse DNS".to_owned(),
        Matched::Registration => ", RDAP".to_owned(),
        Matched::Nothing => String::new(),
    };
    let marks: Vec<&str> = [
        (typing.is_stale, "stale"),
        (
            matches!(classification, Classification::Provisional(_)),
            "provisional",
        ),
    ]
    .into_iter()
    .filter_map(|(is_marked, mark)| is_marked.then_some(mark))
    .collect();
    if marks.is_empty() {
        format!("{name}{matched}")
    } else {
        format!("{name}{matched} ({})", marks.join(", "))
    }
}

fn describe(target: &Target) -> String {
    RuleKey::of(target).to_string()
}

pub(crate) fn hostname_text(hostname: &Hostname) -> String {
    match hostname {
        Hostname::Verified(name) => format!("{}, verified", wording::shown(name)),
        Hostname::Unverified(name) => format!("{}, not verified", wording::shown(name)),
    }
}

fn network(network: &NetworkName) -> String {
    if network.name.is_empty() {
        wording::as_number(network.number)
    } else {
        format!(
            "{} ({})",
            wording::shown(&network.name),
            wording::as_number(network.number)
        )
    }
}

fn traffic(traffic: Option<Traffic>) -> String {
    traffic.map_or_else(|| UNKNOWN.to_owned(), wording::traffic)
}

fn since(last_packet: Option<SystemTime>, now: SystemTime) -> String {
    last_packet.map_or_else(
        || UNKNOWN.to_owned(),
        |last_packet| wording::ago(now, last_packet),
    )
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use sniffer_engine::capturing::{CaptureState, Snapshot, Source};
    use sniffer_engine::devices::Device;
    use sniffer_engine::lists::hiding::{Rule, RuleId, Target};
    use sniffer_engine::lists::ip_types::{Classification, IpType, Matched, Typing};
    use sniffer_engine::location::AsNumber;
    use sniffer_engine::location::Place;
    use sniffer_engine::location::{Locations, NetworkName};
    use sniffer_engine::lookups::Hostname;
    use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapVersion};
    use sniffer_engine::peers::Traffic;
    use sniffer_engine::session::{Kind, State};
    use sniffer_engine::sightings::{DeviceSighting, Sighting, Sightings, TrafficSighting};
    use sniffer_engine::storage::Problem;

    use super::{
        SightingsLayout, describe, label, network, render, since, traffic, typed, typed_rows,
    };
    use crate::frame::Frame;

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000)
    }

    fn place(region: Option<&str>, city: Option<&str>) -> Place {
        Place {
            region: region.map(str::to_owned),
            city: city.map(str::to_owned),
        }
    }

    fn sighting(address: [u8; 4], organization: Option<&str>) -> Sighting<'static> {
        Sighting {
            address: IpAddr::V4(Ipv4Addr::from(address)),
            traffic: Some(TrafficSighting {
                sent: Traffic {
                    packets: 1,
                    bytes: 48,
                },
                received: Traffic {
                    packets: 0,
                    bytes: 0,
                },
                last_packet: now() - Duration::from_secs(120),
            }),
            place: Some(place(Some("Uusimaa"), Some("Helsinki"))),
            classification: Classification::Known(Typing {
                ip_type: IpType::Hosting,
                matched: Matched::List("Cloudflare"),
                is_stale: false,
            }),
            organization: organization.map(str::to_owned),
            hostname: Some(Hostname::Verified("dns.google".to_owned())),
            label: None,
            hidden_by: None,
            session: None,
        }
    }

    fn frame() -> Frame {
        Frame {
            snapshot: Snapshot {
                npcap: Some(Ok(Npcap {
                    version: NpcapVersion::MINIMUM,
                    access: CaptureAccess::StandardUser,
                })),
                source: Source::Unchecked,
                is_following_adapters: true,
                offer: None,
                state: CaptureState::Stopped,
                peer_count: 0,
                packets_before_console_sent: 0,
                addresses_before_console_sent: 0,
                left_out: 0,
                unread_ipv6: 0,
                unread_teredo: 0,
            },
        }
    }

    #[test]
    fn names_each_type_with_whose_list_matched_and_its_marks() {
        let typing = |ip_type, matched| Typing {
            ip_type,
            matched,
            is_stale: false,
        };
        for (classification, text) in [
            (
                Classification::Known(typing(IpType::Vpn, Matched::List("NordVPN"))),
                "VPN, NordVPN",
            ),
            (
                Classification::Provisional(Typing {
                    is_stale: true,
                    ..typing(
                        IpType::GameServer,
                        Matched::Company {
                            name: "Rockstar",
                            network: AsNumber(46_555),
                        },
                    )
                }),
                "Game server, Rockstar AS46555 (stale, provisional)",
            ),
            (
                Classification::Known(Typing {
                    is_stale: true,
                    ..typing(
                        IpType::Isp,
                        Matched::Network {
                            owner: "APNIC",
                            network: AsNumber(3_320),
                        },
                    )
                }),
                "ISP, APNIC AS3320 (stale)",
            ),
            (
                Classification::Known(typing(IpType::Mobile, Matched::HostName)),
                "Mobile, reverse DNS",
            ),
            (
                Classification::Known(typing(IpType::Mobile, Matched::Registration)),
                "Mobile, RDAP",
            ),
            (
                Classification::Known(typing(IpType::Satellite, Matched::List("Starlink"))),
                "Satellite, Starlink",
            ),
            (
                Classification::Known(typing(IpType::Hosting, Matched::List("AWS"))),
                "Hosting, AWS",
            ),
            (
                Classification::Known(typing(IpType::Local, Matched::List("IANA"))),
                "Local, IANA",
            ),
            (
                Classification::Provisional(typing(IpType::Unknown, Matched::Nothing)),
                "Unknown (provisional)",
            ),
        ] {
            assert_eq!(typed(classification), text);
        }
    }

    #[test]
    fn describes_each_rule_it_names() {
        for (target, text) in [
            (
                Target::Address(Ipv4Addr::new(1, 1, 1, 1).into()),
                "address 1.1.1.1",
            ),
            (Target::Network(AsNumber(16_509)), "network AS16509"),
            (
                Target::Organization("Example Hosting".to_owned()),
                "organization Example Hosting",
            ),
        ] {
            assert_eq!(describe(&target), text);
        }
    }

    #[test]
    fn writes_sizes_in_bytes_kilobytes_megabytes_and_gigabytes_with_packets() {
        let written = |bytes, packets| traffic(Some(Traffic { packets, bytes }));
        assert_eq!(written(0, 0), "0 B, 0 packets");
        assert_eq!(written(999, 1), "999 B, 1 packet");
        assert_eq!(written(1_000, 2), "1.0 kB, 2 packets");
        assert_eq!(written(11_437, 17), "11.4 kB, 17 packets");
        assert_eq!(written(999_999, 17), "999.9 kB, 17 packets");
        assert_eq!(written(1_000_000, 17), "1.0 MB, 17 packets");
        assert_eq!(written(26_583_120, 17), "26.5 MB, 17 packets");
        assert_eq!(written(1_000_000_000, 17), "1.0 GB, 17 packets");
        assert_eq!(written(4_512_000_000, 17), "4.5 GB, 17 packets");
        assert_eq!(traffic(None), "Unknown");
    }

    #[test]
    fn writes_the_seconds_since_the_last_packet() {
        let ago = |seconds| since(Some(now()), now() + Duration::from_secs(seconds));
        assert_eq!(ago(0), "0 seconds ago");
        assert_eq!(
            since(Some(now() + Duration::from_secs(2)), now()),
            "0 seconds ago"
        );
        assert_eq!(ago(1), "1 second ago");
        assert_eq!(ago(95), "1 minute ago");
        assert_eq!(ago(7_300), "2 hours ago");
        assert_eq!(since(None, now()), "Unknown");
    }

    #[test]
    fn names_a_network_without_a_name_by_its_number() {
        assert_eq!(
            network(&NetworkName {
                number: AsNumber(64_512),
                name: String::new()
            }),
            "AS64512"
        );
        assert_eq!(
            network(&NetworkName {
                number: AsNumber(15_169),
                name: "Google LLC".to_owned()
            }),
            "Google LLC (AS15169)"
        );
    }

    #[test]
    fn names_each_kind_state_and_rejoin_count() {
        let relay = Ipv4Addr::new(185, 56, 65, 10);
        assert_eq!(
            [
                label(Kind::Relay, State::Quiet, 0),
                label(Kind::Service, State::Left, 1),
                label(Kind::Player, State::BehindRelay(IpAddr::V4(relay)), 2),
                label(Kind::Unconfirmed, State::Paused, 0),
            ],
            [
                "Relay, quiet",
                "Service, left, 1 rejoin",
                "Player, behind relay 185.56.65.10, 2 rejoins",
                "Unconfirmed, paused",
            ]
        );
    }

    #[test]
    fn words_one_frame_from_the_typed_sightings() {
        let mut shown = sighting([74, 125, 250, 129], Some("Cloudflare"));
        shown.label = Some("Friend".to_owned());
        let rule = Rule {
            id: RuleId(1),
            target: Target::Address(Ipv4Addr::new(198, 51, 100, 7).into()),
            note: None,
            is_on: true,
        };
        let mut hidden = sighting([198, 51, 100, 7], None);
        hidden.hidden_by = Some(&rule);
        let sightings = Sightings {
            rows: vec![shown, hidden],
            devices: vec![DeviceSighting {
                device: Device {
                    address: IpAddr::V4(Ipv4Addr::new(192, 168, 18, 17)),
                    hardware: [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03],
                },
                maker: Some("Intel Corporate".to_owned()),
            }],
            is_measured: false,
            problems: vec![Problem::Held],
        };
        let text = render(
            &frame(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Watch,
        );
        for expected in [
            "Country  City               Address",
            "Device 192.168.1.17, Intel Corporate\n",
            "Helsinki, Uusimaa",
            "48 B, 1 packet",
            "Hosting, Cloudflare",
            "Friend",
            "Unmeasured",
            "1 hidden\n",
            "198.51.100.7     Hosting, Cloudflare, hidden by rule 1: address 198.51.100.7\n",
            "Storage: Another Sniffer is using your storage. Close it and try again.\n",
            "Lookups\n  74.125.250.129  Cloudflare  dns.google, verified\n",
        ] {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
        assert!(!text.contains("Label: 74.125.250.129"));
    }

    #[test]
    fn says_nothing_when_there_are_no_typed_rows() {
        assert_eq!(typed_rows(&Sightings::default()), "");
    }

    #[test]
    fn words_the_same_organization_in_the_column_and_the_block() {
        let mut row = sighting([8, 8, 8, 8], Some("GOGL"));
        row.hostname = None;
        let sightings = Sightings {
            rows: vec![row],
            ..Sightings::default()
        };
        let text = render(
            &frame(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Watch,
        );
        assert!(
            text.lines().any(|line| line.starts_with("Unknown")
                && line.contains("8.8.8.8")
                && line.contains("GOGL")
                && line.ends_with("Unmeasured")),
            "{text}"
        );
        assert!(text.contains("Lookups\n  8.8.8.8  GOGL\n"), "{text}");
    }

    #[test]
    fn keeps_a_registry_text_on_one_line_in_the_row_and_the_block() {
        let mut row = sighting([8, 8, 8, 8], Some("GOGL\nStorage: fake"));
        row.hostname = Some(Hostname::Verified("dns.google\nStorage: fake".to_owned()));
        let sightings = Sightings {
            rows: vec![row],
            ..Sightings::default()
        };
        let text = render(
            &frame(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Watch,
        );
        assert!(text.contains("GOGL\\nStorage: fake"), "{text}");
        assert!(text.contains("dns.google\\nStorage: fake"), "{text}");
        assert!(!text.contains("\nStorage: fake"), "{text}");
    }

    #[test]
    fn shows_an_ipv6_peer_without_a_country_or_network() {
        let mut row = sighting([74, 125, 250, 129], None);
        row.address = IpAddr::V6("2606:4700:4700::1111".parse().expect("an IPv6 address"));
        let sightings = Sightings {
            rows: vec![row],
            ..Sightings::default()
        };
        let text = render(
            &frame(),
            &sightings,
            now(),
            &Locations::built_in(),
            SightingsLayout::Watch,
        );
        assert!(
            text.lines()
                .any(|line| line.starts_with("Unknown") && line.contains("2606:4700:4700::1111")),
            "{text}"
        );
    }

    #[test]
    fn keeps_a_lists_text_on_one_line() {
        let mut row = sighting([8, 8, 8, 8], Some("GOGL"));
        row.hostname = None;
        row.place = Some(place(Some("Uusimaa\nStorage: fake"), Some("Helsinki")));
        row.classification = Classification::Known(Typing {
            ip_type: IpType::Hosting,
            matched: Matched::Network {
                owner: "APNIC\nStorage: fake",
                network: AsNumber(3_320),
            },
            is_stale: false,
        });
        let rule = Rule {
            id: RuleId(1),
            target: Target::Organization("Org\nStorage: fake".to_owned()),
            note: None,
            is_on: true,
        };
        let mut hidden = sighting([1, 1, 1, 1], None);
        hidden.hidden_by = Some(&rule);
        let sightings = Sightings {
            rows: vec![row, hidden],
            ..Sightings::default()
        };
        let text = render(
            &frame(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Watch,
        );
        for expected in [
            "Helsinki, Uusimaa\\nStorage: fake",
            "APNIC\\nStorage: fake AS3320",
            "organization Org\\nStorage: fake",
        ] {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
        assert_eq!(
            network(&NetworkName {
                number: AsNumber(15_169),
                name: "Google\nStorage: fake".to_owned(),
            }),
            "Google\\nStorage: fake (AS15169)"
        );
        assert!(!text.contains("\nStorage: fake"), "{text}");
    }

    #[test]
    fn says_new_for_a_peer_a_measured_session_has_not_seen() {
        let sightings = Sightings {
            rows: vec![sighting([8, 8, 8, 8], None)],
            is_measured: true,
            ..Sightings::default()
        };
        let text = render(
            &frame(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Watch,
        );
        assert!(text.contains("New\n"), "{text}");
    }

    #[test]
    fn shows_a_peers_country_and_network_from_the_locations_it_is_given() {
        let sightings = Sightings {
            rows: vec![sighting([74, 125, 250, 129], Some("Google LLC"))],
            ..Sightings::default()
        };
        let text = render(
            &frame(),
            &sightings,
            now(),
            &Locations::built_in(),
            SightingsLayout::Watch,
        );
        let row = text
            .lines()
            .find(|line| line.contains("74.125.250.129"))
            .expect("a peer row");
        assert!(row.starts_with("US"), "{row}");
        assert!(row.contains("Google LLC (AS15169)"), "{row}");
        let unknown = render(
            &frame(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Watch,
        );
        let row = unknown
            .lines()
            .find(|line| line.contains("74.125.250.129"))
            .expect("a peer row");
        assert!(row.starts_with("Unknown"), "{row}");
        assert!(!row.contains("AS15169"), "{row}");
    }
}
