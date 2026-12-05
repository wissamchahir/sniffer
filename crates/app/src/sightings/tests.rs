mod players;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use sniffer_engine::adapter::Choice;
use sniffer_engine::capturing::{CaptureState, Snapshot, Source};
use sniffer_engine::charts::Second;
use sniffer_engine::devices::{Device, DeviceChoice};
use sniffer_engine::hiding::{Rule, RuleId, Target};
use sniffer_engine::lists::ip_types::{Classification, IpType, Matched, Typing};
use sniffer_engine::location::{AsNumber, Country, NetworkName, Place};
use sniffer_engine::lookups::ResolvedHostname;
use sniffer_engine::message::Message;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::npcap::{CaptureAccess, Npcap, Version};
use sniffer_engine::peers::Traffic;
use sniffer_engine::ports::PortTrail;
use sniffer_engine::processes::ProcessName;
use sniffer_engine::rates::{Factors, Rates};
use sniffer_engine::session::{Kind, Lobby, Owner, State};
use sniffer_engine::setting::{PlaceColumn, PlaceColumns};
use sniffer_engine::sightings::{
    DeviceSighting, Measured, SessionSighting, Sighting, Sightings, TrafficSighting,
};
use sniffer_engine::source::{Origin, Source as ValueSource, Sourced};
use sniffer_engine::storage::{DatabaseFailure, Problem, ProblemFailure};
use sniffer_engine::testing::{Sizes, before, clock as now};

use super::{
    ColumnSet, Layout, Places, Shown, WatchTable, classification_rows, rate, render, session_text,
    since, traffic,
};
use crate::testing::column;

fn every_column(shown: &Shown) -> WatchTable<'_> {
    WatchTable {
        columns: ColumnSet::All,
        width: None,
        shown,
        places: every_place(),
    }
}

fn every_place() -> Places {
    Places::every()
}

fn place(region: Option<&str>, city: Option<&str>) -> Place {
    Place {
        region: region.map(str::to_owned),
        city: city.map(str::to_owned),
    }
}

fn value_source() -> ValueSource {
    ValueSource {
        origin: Origin::Rdap,
        as_of: now(),
    }
}

fn sighting(address: [u8; 4], organization: Option<&str>) -> Sighting {
    let owned_organization = organization.map(str::to_owned);
    let source = value_source();
    Sighting {
        address: IpAddr::V4(Ipv4Addr::from(address)),
        traffic: Some(TrafficSighting {
            sent: Traffic {
                packets: 1,
                bytes: 48,
                sizes: Some(Sizes {
                    smallest: 48,
                    largest: 48,
                }),
            },
            received: Traffic {
                packets: 0,
                bytes: 0,
                sizes: None,
            },
            sent_rates: Rates::default(),
            received_rates: Rates::default(),
            remote_ports: PortTrail::of(6672),
            local_ports: PortTrail::of(6672),
            remote_players: 1,
            received_gaps: None,
            hops: None,
            first_packet: before(now(), Duration::from_secs(120)),
            last_packet: before(now(), Duration::from_secs(120)),
        }),
        country: None,
        country_source: None,
        place: Some(place(Some("Uusimaa"), Some("Helsinki"))),
        place_source: Some(source),
        network: None,
        network_source: None,
        classification: Classification::Known(Typing {
            ip_type: IpType::Hosting,
            matched: Matched::List("Cloudflare"),
            is_stale: false,
        }),
        classification_source: Some(source),
        owner: Owner::Unlisted,
        is_tunnel: false,
        organization_source: owned_organization.as_ref().map(|_| source),
        organization: owned_organization,
        hostname: Some(ResolvedHostname::Verified("dns.google".to_owned())),
        hostname_source: Some(source),
        label: None,
        note: None,
        seen_before: None,
        hidden_by: None,
        session: None,
        process: None,
        rate_factors: None,
    }
}

fn capture() -> Snapshot {
    Snapshot {
        npcap: Some(Ok(Npcap {
            version: Version::MINIMUM,
            access: CaptureAccess::StandardUser,
        })),
        source: Source::Unchecked,
        is_following_adapters: true,
        address_watch_failure: None,
        offer: None,
        state: CaptureState::Stopped,
        peer_count: 0,
        device_choice: DeviceChoice::AllDevices,
        mirroring: Mirroring::Off,
        other_devices: 0,
        can_tell_devices_apart: true,
        packets_before_console_sent: 0,
        addresses_before_console_sent: 0,
        left_out: 0,
        unread_ipv6: 0,
        unread_teredo: 0,
        choice: Choice::Automatic,
        start_refusal: None,
        process_choice: None,
        other_processes: 0,
        process_failure: None,
        paused_at: None,
    }
}

#[test]
fn names_the_process_in_a_peers_details_with_where_it_came_from() {
    let mut named = sighting([74, 125, 250, 129], None);
    let unnamed_details = super::peer_details(&named, None, every_place());
    assert!(
        !unnamed_details
            .iter()
            .any(|line| line.starts_with("Process")),
        "{unnamed_details:?}"
    );
    named.process = ProcessName::new("cs2.exe");
    assert_eq!(
        super::peer_details(&named, None, every_place())
            .last()
            .map(String::as_str),
        Some("Process: cs2.exe, from Windows' table of each UDP port's process")
    );
}

fn fast() -> Factors {
    use sniffer_engine::rates::{Factor, Factors};
    Factors {
        packets: Some(Factor {
            whole: 4,
            tenths: 0,
        }),
        bytes: Some(Factor {
            whole: 4,
            tenths: 1,
        }),
    }
}

#[test]
fn shows_a_peers_rate_factor_in_the_watch_table_and_not_in_the_types_table() {
    let mut shown = sighting([74, 125, 250, 129], None);
    shown.rate_factors = Some(fast());
    let sightings = Sightings {
        rows: vec![shown],
        ..Sightings::default()
    };
    let watch = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    assert!(watch.contains("Rate factor"), "{watch}");
    assert!(
        watch.lines().any(
            |line| line.contains("74.125.250.129") && line.contains("4.0x packets, 4.1x bytes")
        ),
        "{watch}"
    );
    let types = render(&capture(), &sightings, now(), Layout::Types);
    assert!(!types.contains("Rate factor"), "{types}");
    assert!(!types.contains("4.0x"), "{types}");
}

#[test]
fn says_unknown_for_a_peer_without_a_rate_factor_and_skips_an_empty_one() {
    let mut quiet = sighting([74, 125, 250, 129], None);
    quiet.rate_factors = Some(Factors {
        packets: None,
        bytes: None,
    });
    assert_eq!(super::factor(&quiet), "Unknown");
    quiet.rate_factors = None;
    assert_eq!(super::factor(&quiet), "Unknown");
    let details = super::peer_details(&quiet, None, every_place());
    assert!(
        !details.iter().any(|line| line.starts_with("Rate factor")),
        "{details:?}"
    );
}

#[test]
fn names_a_peers_owner_beside_its_ip_type_with_the_watch_columns_wording() {
    for (owner, shown) in [
        (Owner::Unlisted, "Unlisted"),
        (Owner::Company, "Company"),
        (Owner::PartyHost, "Party host"),
    ] {
        let mut row = sighting([74, 125, 250, 129], None);
        row.owner = owner;
        let details = super::peer_details(&row, None, every_place());
        let position = details
            .iter()
            .position(|line| line.starts_with("IP type: "))
            .expect("the IP type is shown");
        assert_eq!(
            details.get(position + 1).map(String::as_str),
            Some(format!("Owner: {shown}, from the AS list built into sniffer.exe").as_str()),
            "{details:?}"
        );
    }
}

#[test]
fn names_the_rate_factor_in_a_peers_details_with_what_it_is_measured_against() {
    let mut fast_peer = sighting([74, 125, 250, 129], None);
    fast_peer.rate_factors = Some(fast());
    assert_eq!(
        super::peer_details(&fast_peer, None, every_place())
            .iter()
            .find(|line| line.starts_with("Rate factor"))
            .map(String::as_str),
        Some(
            "Rate factor: 4.0x packets, 4.1x bytes, against the mean of the peers that spoke in the last whole second"
        )
    );
}

#[test]
fn shows_a_peers_zone_and_local_time_each_with_its_source() {
    use sniffer_engine::local_time::{LocalTime, PeerTime, Weekday};
    use sniffer_engine::location::Zone;

    let row = sighting([74, 125, 250, 129], None);
    let at = |time| PeerTime {
        zone: Sourced {
            value: Zone::named("America/Chicago"),
            source: value_source(),
        },
        time,
    };
    let saturday = LocalTime {
        weekday: Weekday::Saturday,
        hour: 6,
        minute: 0,
        utc_offset_minutes: -360,
    };
    let lines = |peer_time: Option<PeerTime>| {
        super::peer_details(&row, peer_time.as_ref(), every_place())
            .into_iter()
            .filter(|line| line.starts_with("Time zone") || line.starts_with("Local time"))
            .collect::<Vec<String>>()
    };
    assert_eq!(
        lines(Some(at(Some(saturday)))),
        [
            "Time zone: America/Chicago, from RDAP, 2026-11-07",
            "Local time: Saturday 06:00, UTC-6, from Windows' time zone rules",
        ]
    );
    assert_eq!(
        lines(Some(at(None))),
        ["Time zone: America/Chicago, from RDAP, 2026-11-07"]
    );
    assert_eq!(lines(None), Vec::<&str>::new());
}

#[test]
fn shows_the_time_a_peer_stayed_in_its_session() {
    let mut row = sighting([8, 8, 8, 8], None);
    row.hostname = None;
    row.session = Some(SessionSighting {
        kind: Kind::Player,
        state: State::Joined,
        rejoins: 2,
        first_seen: now() - Duration::from_secs(300),
        last_seen: now() - Duration::from_secs(60),
        last_rejoin: Some(now() - Duration::from_secs(120)),
        stayed: Duration::from_secs(90),
        stay_started: Second::default(),
    });
    let sightings = Sightings {
        rows: vec![row],
        measured: Some(Measured::default()),
        ..Sightings::default()
    };
    let text = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    let header = text
        .lines()
        .find(|line| line.contains("Stayed"))
        .expect("a Stayed header");
    assert!(header.contains("Session"), "{header}");
    assert!(
        text.lines()
            .any(|line| line.contains("Player, joined, 2 rejoins")
                && line.ends_with("1 minute 30 seconds")),
        "{text}"
    );
    let types = render(&capture(), &sightings, now(), Layout::Types);
    assert!(!types.contains("Stayed"), "{types}");
}

#[test]
fn shows_each_peers_owner_beside_its_type_only_in_the_watch_layout() {
    let peer_rows: Vec<Sighting> = [
        ([104, 255, 104, 10], Owner::Company),
        ([51, 137, 137, 111], Owner::PartyHost),
        ([74, 125, 250, 129], Owner::Unlisted),
    ]
    .into_iter()
    .map(|(address, owner)| Sighting {
        owner,
        ..sighting(address, None)
    })
    .collect();
    let sightings = Sightings {
        rows: peer_rows,
        ..Sightings::default()
    };
    let nothing_shown = Shown::default();
    let shown = |layout| render(&capture(), &sightings, now(), layout);
    let watch = shown(Layout::Watch {
        line: None,
        watching: None,
        table: every_column(&nothing_shown),
    });
    let column_rows = |heading| {
        column(&watch, heading)
            .into_iter()
            .take(sightings.rows.len())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        column_rows("Address"),
        ["104.255.104.10", "51.137.137.111", "74.125.250.129"]
    );
    assert_eq!(column_rows("Owner"), ["Company", "Party host", "Unlisted"]);
    let types = shown(Layout::Types);
    assert!(!types.contains("Owner"), "{types}");
}

#[test]
fn words_missing_traffic_as_unknown() {
    assert_eq!(traffic(None), "Unknown");
    assert_eq!(rate(None, now()), "Unknown");
}

#[test]
fn shows_each_directions_rate_for_the_last_whole_second_only_in_the_watch_layout() {
    let mut shown = sighting([74, 125, 250, 129], None);
    let mut sent_rates = Rates::default();
    sent_rates.add(now() - Duration::from_secs(1), 1_400);
    let mut received_rates = Rates::default();
    received_rates.add(now() - Duration::from_secs(1), 60);
    let traffic = shown.traffic.as_mut().expect("traffic");
    traffic.sent_rates = sent_rates;
    traffic.received_rates = received_rates;
    let sightings = Sightings {
        rows: vec![shown],
        ..Sightings::default()
    };
    let text = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    assert!(
        text.lines().any(|line| line.contains("74.125.250.129")
            && line.contains("1 packet/s, 1.4 kB/s")
            && line.contains("1 packet/s, 60 B/s")),
        "{text}"
    );
    assert!(text.contains("Sent rate"), "{text}");
    assert!(text.contains("Received rate"), "{text}");
    let types = render(&capture(), &sightings, now(), Layout::Types);
    assert!(!types.contains("packet/s"), "{types}");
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
fn names_each_kind_state_and_rejoin_count() {
    assert_eq!(
        [
            session_text(Kind::Relay, State::Joined, 0),
            session_text(Kind::Service, State::Left, 1),
            session_text(Kind::Player, State::Joined, 2),
            session_text(Kind::Unconfirmed, State::Paused, 0),
            session_text(Kind::Unconfirmed, State::NoDirectLink, 0),
        ],
        [
            "Relay, joined",
            "Service, left, 1 rejoin",
            "Player, joined, 2 rejoins",
            "Unconfirmed, paused",
            "Unconfirmed, no direct link",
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
        is_on: true,
    };
    let mut hidden = sighting([198, 51, 100, 7], None);
    hidden.hidden_by = Some(rule);
    let sightings = Sightings {
        rows: vec![shown, hidden],
        devices: vec![DeviceSighting {
            device: Device {
                address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 17)),
                hardware: [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03],
            },
            maker: Some(Sourced {
                value: "Intel Corporate".to_owned(),
                source: value_source(),
            }),
        }],
        measured: Some(Measured {
            lobby: Some(Lobby {
                since: before(now(), Duration::from_secs(95)),
                players: 22,
                no_direct_link: 0,
            }),
        }),
        problems: vec![
            Problem::Held,
            Problem::Failed(ProblemFailure::Refused(DatabaseFailure::Said(
                Message::new("disk I/O error"),
            ))),
        ],
    };
    let text = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    for expected in [
        "Country  City               Address",
        "Device 192.168.1.17, Intel Corporate, from RDAP, ",
        "Helsinki, Uusimaa",
        "48 B, 1 packet",
        "Hosting, Cloudflare",
        "Friend",
        "New      Unknown",
        "1 hidden\n",
        "198.51.100.7     Hosting, Cloudflare, hidden by rule 1: address 198.51.100.7\n",
        "Storage: Another Sniffer is using your storage. Close it and try again.\n",
        "Storage: Sniffer couldn't use its storage: disk I/O error\n",
        "Lookups\n  74.125.250.129  Cloudflare  dns.google, verified\n",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    assert!(!text.contains("Label: 74.125.250.129"), "{text}");
    let lobby = "Lobby since 2026-11-07 11:58, 22 players\n";
    assert!(text.contains(lobby), "{text}");
    assert!(
        text.find(lobby) < text.find("Device 192.168.1.17"),
        "{text}"
    );
    let types = render(&capture(), &sightings, now(), Layout::Types);
    assert!(!types.contains("Lobby since"), "{types}");
}

#[test]
fn pads_each_typed_row_to_the_widest_address_of_either_family() {
    let short = sighting([198, 51, 100, 7], None);
    let mut long = sighting([74, 125, 250, 129], None);
    long.address = IpAddr::V6("2606:4700:4700::1111".parse().expect("an IPv6 address"));
    let sightings = Sightings {
        rows: vec![short, long],
        ..Sightings::default()
    };
    let text = classification_rows(&sightings);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        [
            "198.51.100.7          Hosting, Cloudflare",
            "2606:4700:4700::1111  Hosting, Cloudflare"
        ],
        "{text}"
    );
}

#[test]
fn heads_the_watch_columns_and_the_types_columns_in_order() {
    let sightings = Sightings {
        rows: vec![sighting([74, 125, 250, 129], None)],
        ..Sightings::default()
    };
    let watch = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    let types = render(&capture(), &sightings, now(), Layout::Types);
    let headings = |text: &str| -> Vec<String> {
        let heading_line = text
            .lines()
            .find(|line| line.starts_with("Country"))
            .expect("a heading line");
        heading_line
            .split("  ")
            .map(str::trim)
            .filter(|heading| !heading.is_empty())
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(
        headings(&watch),
        [
            "Country",
            "City",
            "Address",
            "Network",
            "Sent",
            "Sent rate",
            "Received",
            "Received rate",
            "Rate factor",
            "Last packet",
            "Hops",
            "Type",
            "Owner",
            "Organization",
            "Label",
            "Seen before",
            "Note",
            "Session",
            "Stayed",
        ],
        "{watch}"
    );
    assert_eq!(
        headings(&types),
        [
            "Country",
            "Address",
            "Network",
            "Sent",
            "Received",
            "Last packet",
            "Session"
        ],
        "{types}"
    );
}

#[test]
fn says_nothing_when_there_are_no_typed_rows() {
    assert_eq!(classification_rows(&Sightings::default()), "");
}

#[test]
fn prints_no_table_heading_when_no_peer_is_shown() {
    let hidden_only = Sightings {
        rows: vec![{
            let mut hidden = sighting([198, 51, 100, 7], None);
            hidden.hidden_by = Some(Rule {
                id: RuleId(1),
                target: Target::Address(Ipv4Addr::new(198, 51, 100, 7).into()),
                is_on: true,
            });
            hidden
        }],
        ..Sightings::default()
    };
    for sightings in [&Sightings::default(), &hidden_only] {
        let watch = render(
            &capture(),
            sightings,
            now(),
            Layout::Watch {
                line: None,
                watching: None,
                table: every_column(&Shown::default()),
            },
        );
        let types = render(&capture(), sightings, now(), Layout::Types);
        for text in [watch, types] {
            assert!(!text.contains("Address"), "{text}");
        }
    }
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
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    assert!(
        text.lines().any(|line| line.starts_with("Unknown")
            && line.contains("8.8.8.8")
            && line.contains("GOGL")
            && line.ends_with("Unmeasured  Unknown")),
        "{text}"
    );
    assert!(text.contains("Lookups\n  8.8.8.8  GOGL\n"), "{text}");
}

#[test]
fn keeps_a_registry_text_on_one_line_in_the_row_and_the_block() {
    let mut row = sighting([8, 8, 8, 8], Some("GOGL\nStorage: fake"));
    row.hostname = Some(ResolvedHostname::Verified(
        "dns.google\nStorage: fake".to_owned(),
    ));
    let sightings = Sightings {
        rows: vec![row],
        ..Sightings::default()
    };
    let text = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    assert!(text.contains("GOGL\\nStorage: fake"), "{text}");
    assert!(text.contains("dns.google\\nStorage: fake"), "{text}");
    assert!(!text.contains("\nStorage: fake"), "{text}");
}

#[test]
fn marks_a_tunnel_address_in_the_details_and_the_watch() {
    let mut row = sighting([74, 125, 250, 129], None);
    row.address = IpAddr::V6("2002:c001:0203::".parse().expect("an IPv6 address"));
    row.is_tunnel = true;
    let details = super::peer_details(&row, None, every_place());
    assert!(
        details
            .iter()
            .any(|line| line.contains("Hosting, Cloudflare (tunnel)")),
        "{details:?}"
    );
    let sightings = Sightings {
        rows: vec![row],
        ..Sightings::default()
    };
    let text = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    assert!(text.contains("Hosting, Cloudflare (tunnel)"), "{text}");
    let plain = render(
        &capture(),
        &Sightings {
            rows: vec![sighting([74, 125, 250, 129], None)],
            ..Sightings::default()
        },
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    assert!(!plain.contains("tunnel"), "{plain}");
}

#[test]
fn marks_a_mobile_or_relay_peer_as_located_unreliably_in_the_details_and_the_watch() {
    let mut relay = sighting([172, 224, 226, 31], None);
    relay.classification = Classification::Known(Typing {
        ip_type: IpType::Relay,
        matched: Matched::List("iCloud Private Relay"),
        is_stale: false,
    });
    let details = super::peer_details(&relay, None, every_place());
    assert!(
        details
            .iter()
            .any(|line| line.contains("Relay, iCloud Private Relay (location unreliable)")),
        "{details:?}"
    );
    let hosting = sighting([74, 125, 250, 129], None);
    let sightings = Sightings {
        rows: vec![relay, hosting],
        ..Sightings::default()
    };
    let text = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    assert!(
        text.contains("Relay, iCloud Private Relay (location unreliable)"),
        "{text}"
    );
    assert!(text.contains("Hosting, Cloudflare"), "{text}");
    assert_eq!(text.matches("location unreliable").count(), 1, "{text}");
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
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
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
        is_on: true,
    };
    let mut hidden = sighting([1, 1, 1, 1], None);
    hidden.hidden_by = Some(rule);
    let sightings = Sightings {
        rows: vec![row, hidden],
        ..Sightings::default()
    };
    let text = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    for expected in [
        "Helsinki, Uusimaa\\nStorage: fake",
        "APNIC\\nStorage: fake AS3320",
        "organization Org\\nStorage: fake",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    assert!(!text.contains("\nStorage: fake"), "{text}");
}

#[test]
fn says_new_for_a_peer_a_measured_session_has_not_seen() {
    let sightings = Sightings {
        rows: vec![sighting([8, 8, 8, 8], None)],
        measured: Some(Measured::default()),
        ..Sightings::default()
    };
    let text = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    assert!(
        text.lines()
            .any(|line| line.contains("8.8.8.8") && line.ends_with("New      Unknown")),
        "{text}"
    );
}

#[test]
fn shows_the_country_and_network_its_sighting_carries() {
    let located_sighting = Sighting {
        country: Some(Country {
            code: "US".to_owned(),
        }),
        network: Some(NetworkName {
            number: AsNumber(15_169),
            name: "Google LLC".to_owned(),
        }),
        ..sighting([74, 125, 250, 129], Some("Google LLC"))
    };
    let unlocated_sighting = sighting([74, 125, 250, 130], Some("Google LLC"));
    let text = render(
        &capture(),
        &Sightings {
            rows: vec![located_sighting, unlocated_sighting],
            ..Sightings::default()
        },
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    let row = |address: &str| {
        text.lines()
            .find(|line| line.contains(address))
            .expect("a peer row")
            .to_owned()
    };
    let located_row = row("74.125.250.129");
    assert!(located_row.starts_with("United States"), "{located_row}");
    assert!(
        located_row.contains("Google LLC (AS15169)"),
        "{located_row}"
    );
    let unlocated_row = row("74.125.250.130");
    assert!(unlocated_row.starts_with("Unknown"), "{unlocated_row}");
    assert!(!unlocated_row.contains("AS15169"), "{unlocated_row}");
}

#[test]
fn shows_a_peers_hops_in_the_watch_table_and_its_details_with_the_source_and_changes() {
    use sniffer_engine::hops::HopTrail;

    let mut shown = sighting([74, 125, 250, 129], None);
    assert_eq!(super::hops_column(&shown), "Unknown");
    let details = super::peer_details(&shown, None, every_place());
    assert!(
        !details.iter().any(|line| line.starts_with("Hops")),
        "{details:?}"
    );
    let mut trail = HopTrail::of(50);
    if let Some(traffic) = &mut shown.traffic {
        traffic.hops = Some(trail);
    }
    assert_eq!(super::hops_column(&shown), "14");
    trail.add(52);
    if let Some(traffic) = &mut shown.traffic {
        traffic.hops = Some(trail);
    }
    assert_eq!(super::hops_column(&shown), "12, 1 change");
    assert_eq!(
        super::peer_details(&shown, None, every_place())
            .iter()
            .find(|line| line.starts_with("Hops"))
            .map(String::as_str),
        Some(
            "Hops: 12, 1 change, hop limit 52 of start 64, from the hop limit of the peer's received packets, against the nearest start value of 64 (IANA's default TTL), 128 (Microsoft's DefaultTTL) or 255, the largest the field holds; a change means the route changed"
        )
    );
    let sightings = Sightings {
        rows: vec![shown],
        ..Sightings::default()
    };
    let watch = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    assert!(watch.contains("Hops"), "{watch}");
    assert!(
        watch
            .lines()
            .any(|line| line.contains("74.125.250.129") && line.contains("12, 1 change")),
        "{watch}"
    );
    let types = render(&capture(), &sightings, now(), Layout::Types);
    assert!(!types.contains("Hops"), "{types}");
}

fn shared(mut shown: Sighting, players: usize) -> Sighting {
    if let Some(traffic) = shown.traffic.as_mut() {
        traffic.remote_players = players;
    }
    shown
}

#[test]
fn shows_two_players_on_the_row_beside_the_rate_factor() {
    let mut two = shared(sighting([203, 0, 113, 34], None), 2);
    two.rate_factors = Some(fast());
    assert_eq!(super::factor(&two), "4.0x packets, 4.1x bytes, 2 players");
    let sightings = Sightings {
        rows: vec![two],
        ..Sightings::default()
    };
    let watch = render(
        &capture(),
        &sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table: every_column(&Shown::default()),
        },
    );
    assert!(
        watch.lines().any(|line| line.contains("203.0.113.34")
            && line.contains("4.0x packets, 4.1x bytes, 2 players")),
        "{watch}"
    );
}

#[test]
fn shows_players_alone_when_the_rate_factor_is_unknown_and_nothing_for_one_player() {
    assert_eq!(
        super::factor(&shared(sighting([203, 0, 113, 34], None), 2)),
        "2 players"
    );
    let mut one = shared(sighting([203, 0, 113, 34], None), 1);
    one.rate_factors = Some(fast());
    assert_eq!(super::factor(&one), "4.0x packets, 4.1x bytes");
    assert_eq!(
        super::factor(&shared(sighting([203, 0, 113, 34], None), 1)),
        "Unknown"
    );
}

#[test]
fn names_the_players_in_a_peers_details_only_when_there_are_two_or_more() {
    let line = |players| {
        super::peer_details(
            &shared(sighting([203, 0, 113, 34], None), players),
            None,
            every_place(),
        )
        .into_iter()
        .find(|line| line.starts_with("Players"))
    };
    assert_eq!(
        line(2).as_deref(),
        Some("Players: 2 players, the peer kept sending from more than one port at once")
    );
    assert_eq!(line(1), None);
}

#[test]
fn shows_the_city_column_only_with_its_setting_and_loading_until_the_file_is_there() {
    let sightings = Sightings {
        rows: vec![sighting([74, 125, 250, 129], None)],
        ..Sightings::default()
    };
    let shown = Shown::default();
    let watch_with = |places: Places| {
        render(
            &capture(),
            &sightings,
            now(),
            Layout::Watch {
                line: None,
                watching: None,
                table: WatchTable {
                    places,
                    ..every_column(&shown)
                },
            },
        )
    };
    let hidden = watch_with(Places::default());
    assert!(hidden.contains("Country  Address"), "{hidden}");
    assert!(!hidden.contains("Helsinki"), "{hidden}");
    let loading = watch_with(Places {
        is_loading: true,
        ..every_place()
    });
    assert!(loading.contains("Country  City     Address"), "{loading}");
    assert!(loading.contains("Loading"), "{loading}");
    assert!(!loading.contains("Helsinki"), "{loading}");
    let region_only = watch_with(Places {
        columns: PlaceColumns::default().with(PlaceColumn::Region, true),
        is_loading: false,
    });
    assert!(region_only.contains("Uusimaa"), "{region_only}");
    assert!(!region_only.contains("Helsinki"), "{region_only}");
}
