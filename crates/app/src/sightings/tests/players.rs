use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use sniffer_engine::charts::Second;
use sniffer_engine::location::{AsNumber, Country, NetworkName};
use sniffer_engine::processes::ProcessName;
use sniffer_engine::rates::Rates;
use sniffer_engine::session::{Kind, Lobby, State};
use sniffer_engine::sightings::{Measured, SessionSighting, Sighting, Sightings};
use sniffer_engine::testing::{before, clock as now};

use super::{capture, sighting};
use crate::sightings::{ColumnSet, Layout, Places, Shown, WatchTable, render};

const REAL_NETWORKS: [&str; 27] = [
    "British Telecommunications Limited",
    "1&1 Versatel GmbH",
    "MEO-RESIDENCIAL MEO - SERVICOS DE COMUNICACOES E MULTIMEDIA S.A.",
    "Proximus NV",
    "Community Fibre Limited",
    "Virgin Media Limited",
    "Telefonica_de_EspaNa TELEFONICA DE ESPANA S.A.U.",
    "Vodafone Limited",
    "NOS_COMUNICACOES NOS COMUNICACOES, S.A.",
    "Virgin Media Limited",
    "Bouygues Telecom SA",
    "Virgin Media Limited",
    "Proximus NV",
    "British Telecommunications Limited",
    "wilhelm.tel GmbH",
    "Swisscom (Schweiz) AG",
    "British Telecommunications Limited",
    "Sunrise GmbH",
    "Hutchison 3G UK Limited",
    "Free Mobile SAS",
    "AS15704 XTRA TELECOM S.A.",
    "Community Fibre Limited",
    "KCOM Group Limited",
    "Digiweb ltd",
    "Solway-Comms-UK GRAIN COMMUNICATIONS LIMITED",
    "T-Mobile Czech Republic a.s.",
    "Deutsche Telekom AG",
];

fn players_table(shown: &Shown, width: Option<usize>) -> WatchTable<'_> {
    WatchTable {
        columns: ColumnSet::Players,
        width,
        shown,
        places: Places::default(),
    }
}

fn watch_frame(sightings: &Sightings, table: WatchTable<'_>) -> String {
    render(
        &capture(),
        sightings,
        now(),
        Layout::Watch {
            line: None,
            watching: None,
            table,
        },
    )
}

fn table_lines(frame: &str) -> Vec<&str> {
    frame
        .lines()
        .skip_while(|line| !line.starts_with("State "))
        .collect()
}

fn headings(frame: &str) -> Vec<String> {
    table_lines(frame).first().map_or_else(Vec::new, |header| {
        header
            .split("  ")
            .map(str::trim)
            .filter(|heading| !heading.is_empty())
            .map(str::to_owned)
            .collect()
    })
}

fn rates(packets: u16) -> Rates {
    let mut counted = Rates::default();
    for _ in 0..packets {
        counted.add(before(now(), Duration::from_secs(1)), 80);
    }
    counted
}

fn player(address: IpAddr, network: &str, received: u16, sent: u16) -> Sighting {
    let mut row = sighting([0, 0, 0, 0], None);
    row.address = address;
    row.country = Some(Country {
        code: "GB".to_owned(),
    });
    row.network = Some(NetworkName {
        number: AsNumber(2856),
        name: network.to_owned(),
    });
    if let Some(traffic) = row.traffic.as_mut() {
        traffic.received_rates = rates(received);
        traffic.sent_rates = rates(sent);
        traffic.last_packet = before(now(), Duration::from_secs(3));
    }
    row.seen_before = Some(4);
    row
}

fn in_session(mut row: Sighting, kind: Kind, state: Option<State>) -> Sighting {
    row.session = state.map(|present_state| SessionSighting {
        kind,
        state: present_state,
        rejoins: 0,
        first_seen: now(),
        last_seen: now(),
        last_rejoin: None,
        stayed: Duration::ZERO,
        stay_started: Second::default(),
    });
    row
}

fn documentation(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
}

#[test]
fn shows_eight_columns_with_both_rates_in_one_cell_a_short_age_and_cut_names() {
    let mut row = player(
        IpAddr::V4(Ipv4Addr::new(81, 2, 69, 160)),
        "British Telecommunications Limited",
        3,
        2,
    );
    row.label = Some("Friend from the lobby".to_owned());
    let sightings = Sightings {
        rows: vec![row],
        ..Sightings::default()
    };
    let frame = watch_frame(&sightings, players_table(&Shown::default(), None));
    assert_eq!(
        table_lines(&frame),
        [
            "State  Address      Country         Network                   Packets/s    Last packet  Seen before  Label",
            "new    81.2.69.160  United Kingdom  British Telecommunicati\u{2026}  3 in, 2 out  3 s          4            Friend from the\u{2026}",
        ]
    );
    assert!(!frame.contains("Lookups"), "{frame}");
    assert!(!frame.contains("AS2856"), "{frame}");
}

#[test]
fn cuts_a_label_of_wide_characters_to_the_columns_of_its_heading() {
    let mut row = player(
        IpAddr::V4(Ipv4Addr::new(81, 2, 69, 160)),
        "British Telecommunications Limited",
        3,
        2,
    );
    row.label = Some("\u{6771}\u{4eac}\u{306e}\u{53cb}\u{9054}".repeat(4));
    let sightings = Sightings {
        rows: vec![row],
        ..Sightings::default()
    };
    let frame = watch_frame(&sightings, players_table(&Shown::default(), None));
    assert_eq!(
        table_lines(&frame)
            .last()
            .map(|line| line.rsplit("  ").next()),
        Some(Some(
            "\u{6771}\u{4eac}\u{306e}\u{53cb}\u{9054}\u{6771}\u{4eac}\u{2026}"
        )),
        "seven wide characters and the ellipsis fill 15 of the label's 16 columns"
    );
}

#[test]
fn drops_the_label_when_its_wide_characters_pass_the_terminal_width() {
    let mut row = player(
        IpAddr::V4(Ipv4Addr::new(81, 2, 69, 160)),
        "British Telecommunications Limited",
        3,
        2,
    );
    row.label = Some("\u{6771}\u{4eac}\u{306e}\u{53cb}\u{9054}".to_owned());
    let sightings = Sightings {
        rows: vec![row],
        ..Sightings::default()
    };
    let shown = Shown::default();
    let fitting = watch_frame(&sightings, players_table(&shown, Some(111)));
    assert_eq!(
        table_lines(&fitting),
        [
            "State  Address      Country         Network                   Packets/s    Last packet  Seen before  Label",
            "new    81.2.69.160  United Kingdom  British Telecommunicati\u{2026}  3 in, 2 out  3 s          4            \u{6771}\u{4eac}\u{306e}\u{53cb}\u{9054}",
        ]
    );
    let one_column_short = watch_frame(&sightings, players_table(&shown, Some(110)));
    assert_eq!(
        table_lines(&one_column_short),
        [
            "State  Address      Country         Network                   Packets/s    Last packet  Seen before",
            "new    81.2.69.160  United Kingdom  British Telecommunicati\u{2026}  3 in, 2 out  3 s          4",
        ]
    );
}

#[test]
fn drops_label_process_seen_before_network_and_last_packet_in_that_order_as_the_terminal_narrows() {
    let mut row = player(documentation(7), "Virgin Media Limited", 12, 11);
    row.label = Some("Friend".to_owned());
    row.process = ProcessName::new("cs2.exe");
    let sightings = Sightings {
        rows: vec![row],
        ..Sightings::default()
    };
    let shown = Shown::default();
    let mut seen: Vec<Vec<String>> = Vec::new();
    for width in (1..=200).rev() {
        let columns = headings(&watch_frame(&sightings, players_table(&shown, Some(width))));
        if seen.last() != Some(&columns) {
            seen.push(columns);
        }
    }
    let kept = [
        "State",
        "Address",
        "Country",
        "Network",
        "Packets/s",
        "Last packet",
        "Seen before",
        "Label",
        "Process",
    ];
    let without = |dropped: &[&str]| -> Vec<String> {
        kept.iter()
            .filter(|heading| !dropped.contains(heading))
            .map(|&heading| heading.to_owned())
            .collect()
    };
    assert_eq!(
        seen,
        [
            without(&[]),
            without(&["Label"]),
            without(&["Label", "Process"]),
            without(&["Label", "Process", "Seen before"]),
            without(&["Label", "Process", "Seen before", "Network"]),
            without(&["Label", "Process", "Seen before", "Network", "Last packet"]),
        ]
    );
    let unlimited = watch_frame(&sightings, players_table(&shown, None));
    assert_eq!(headings(&unlimited), without(&[]));
}

#[test]
fn fits_a_thirty_player_lobby_with_an_ipv6_peer_in_a_120_column_terminal() {
    let mut rows: Vec<Sighting> = REAL_NETWORKS
        .iter()
        .chain(REAL_NETWORKS.iter().take(2))
        .zip(100_u8..)
        .map(|(network, last)| {
            let mut row = player(
                IpAddr::V4(Ipv4Addr::new(100, 100, 100, last)),
                network,
                21,
                20,
            );
            if last % 10 == 0 {
                row.label = Some("Crew from Thursday nights".to_owned());
            }
            in_session(row, Kind::Player, Some(State::Joined))
        })
        .collect();
    rows.push(in_session(
        player(
            IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x0DB8, 0x85A3, 0x1000, 0x1000, 0x8A2E, 0x1370, 0x7334,
            )),
            "Deutsche Telekom AG",
            8,
            8,
        ),
        Kind::Player,
        Some(State::Joined),
    ));
    rows.extend((1..=5).map(|last| {
        in_session(
            player(documentation(last), "Valve Corporation", 1, 1),
            Kind::Service,
            Some(State::Joined),
        )
    }));
    let sightings = Sightings {
        rows,
        measured: Some(Measured {
            lobby: Some(Lobby {
                since: now(),
                players: 30,
                no_direct_link: 0,
            }),
        }),
        ..Sightings::default()
    };
    let shown = Shown::default();
    let frame = watch_frame(&sightings, players_table(&shown, Some(120)));
    let widest = frame.lines().map(|line| line.chars().count()).max();
    assert!(widest.is_some_and(|width| width <= 120), "{frame}");
    assert_eq!(
        headings(&frame),
        [
            "State",
            "Address",
            "Country",
            "Network",
            "Packets/s",
            "Last packet"
        ]
    );
    assert_eq!(table_lines(&frame).len(), 33, "{frame}");
    assert!(
        frame.contains("2001:db8:85a3:1000:1000:8a2e:1370:7334"),
        "{frame}"
    );
    assert!(
        frame.ends_with(
            "5 services and relays: 203.0.113.1, 203.0.113.2, 203.0.113.3, 203.0.113.4, 203.0.113.5\n"
        ),
        "{frame}"
    );
    let wide = watch_frame(&sightings, players_table(&shown, Some(152)));
    assert_eq!(headings(&wide).len(), 8, "{wide}");
}

#[test]
fn groups_joined_new_left_and_unlinked_peers_marks_each_change_once_and_sums_up_services() {
    let joined = Some(State::Joined);
    let left = Some(State::Left);
    let row = |last, kind, state| in_session(sighting([203, 0, 113, last], None), kind, state);
    let before_frame = Sightings {
        rows: vec![
            row(2, Kind::Player, joined),
            row(3, Kind::Player, joined),
            row(6, Kind::Player, left),
            row(7, Kind::Unconfirmed, joined),
            row(9, Kind::Player, left),
        ],
        measured: Some(Measured::default()),
        ..Sightings::default()
    };
    let mut shown = Shown::default();
    shown.remember(&before_frame);
    let sightings = Sightings {
        rows: vec![
            row(1, Kind::Player, joined),
            row(2, Kind::Player, left),
            row(3, Kind::Player, joined),
            row(4, Kind::Service, joined),
            row(5, Kind::Unconfirmed, None),
            row(6, Kind::Player, left),
            row(7, Kind::Unconfirmed, Some(State::NoDirectLink)),
            row(8, Kind::Relay, left),
            row(9, Kind::Player, joined),
        ],
        measured: Some(Measured::default()),
        ..Sightings::default()
    };
    let frame = watch_frame(&sightings, players_table(&shown, None));
    let cells = "Unknown  Unknown  0 in, 0 out  2 min        Unknown";
    assert_eq!(
        table_lines(&frame),
        [
            "State  Address      Country  Network  Packets/s    Last packet  Seen before"
                .to_owned(),
            "Joined".to_owned(),
            format!("new    203.0.113.1  {cells}"),
            format!("       203.0.113.3  {cells}"),
            format!("new    203.0.113.9  {cells}"),
            "New".to_owned(),
            format!("new    203.0.113.5  {cells}"),
            "Left".to_owned(),
            format!("left   203.0.113.2  {cells}"),
            format!("       203.0.113.6  {cells}"),
            "No direct link".to_owned(),
            format!("       203.0.113.7  {cells}"),
            "2 services and relays: 203.0.113.4, 203.0.113.8".to_owned(),
        ]
    );
    shown.remember(&sightings);
    let next = watch_frame(&sightings, players_table(&shown, None));
    assert!(
        table_lines(&next)
            .iter()
            .all(|line| !line.starts_with("new ") && !line.starts_with("left ")),
        "{next}"
    );
}

#[test]
fn keeps_one_first_seen_list_marking_only_new_addresses_without_a_report() {
    let mut shown = Shown::default();
    shown.remember(&Sightings {
        rows: vec![sighting([203, 0, 113, 2], None)],
        ..Sightings::default()
    });
    let sightings = Sightings {
        rows: vec![
            sighting([203, 0, 113, 2], None),
            sighting([203, 0, 113, 1], None),
        ],
        ..Sightings::default()
    };
    let frame = watch_frame(&sightings, players_table(&shown, None));
    let cells = "Unknown  Unknown  0 in, 0 out  2 min        Unknown";
    assert_eq!(
        table_lines(&frame),
        [
            "State  Address      Country  Network  Packets/s    Last packet  Seen before"
                .to_owned(),
            format!("       203.0.113.2  {cells}"),
            format!("new    203.0.113.1  {cells}"),
        ]
    );
}

#[test]
fn names_as_many_services_as_the_width_holds_and_counts_the_rest() {
    let sightings = Sightings {
        rows: (1..=4)
            .map(|last| {
                in_session(
                    sighting([203, 0, 113, last], None),
                    Kind::Service,
                    Some(State::Joined),
                )
            })
            .collect(),
        measured: Some(Measured::default()),
        ..Sightings::default()
    };
    let shown = Shown::default();
    let frame = watch_frame(&sightings, players_table(&shown, Some(60)));
    assert!(
        frame.ends_with("4 services and relays: 203.0.113.1, 203.0.113.2 and 2 more\n"),
        "{frame}"
    );
    let narrow = watch_frame(&sightings, players_table(&shown, Some(10)));
    assert!(narrow.ends_with("4 services and relays\n"), "{narrow}");
}
