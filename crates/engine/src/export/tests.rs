use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime};

use super::{
    Cell, Fields, Rendered, column_names, csv, csv_with, json as json_text, json_with, kind_key,
    matched_kind, matched_name, matched_network, real, row, shown, state_key, write_csv_field,
};
use crate::VariantArray as _;
use crate::analysis::Spread;
use crate::charts::Second;
use crate::hiding::{Rule, RuleId, Target};
use crate::hops::HopTrail;
use crate::json;
use crate::json::Json;
use crate::lists;
use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
use crate::location::{AsNumber, Country, NetworkName, Place};
use crate::lookups::ResolvedHostname;
use crate::peers::Traffic;
use crate::ports::PortTrail;
use crate::processes::ProcessName;
use crate::rates::Rates;
use crate::session::{Kind, Owner, State};
use crate::sightings::{SessionSighting, Sighting, Sightings, TrafficSighting};
use crate::sizes::Sizes;
use crate::source::Source;
use crate::testing::after_epoch;
use crate::text;

fn csv_field(cell: &Cell) -> String {
    let mut output = String::new();
    write_csv_field(cell, &mut output);
    output
}

fn at(seconds: u64) -> SystemTime {
    after_epoch(Duration::from_secs(seconds))
}

fn address(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
}

fn source() -> Source {
    Source::rdap(at(1_762_527_385))
}

fn sighting(address: IpAddr) -> Sighting {
    let mut sent_rates = Rates::default();
    sent_rates.add(at(1_762_527_385), 48);
    sent_rates.add(at(1_762_527_385), 48);
    let mut received_rates = Rates::default();
    received_rates.add(at(1_762_527_385), 60);
    let mut remote_ports = PortTrail::of(3074);
    remote_ports.add(50_000);
    remote_ports.add(50_001);
    remote_ports.add(61_234);
    let local_ports = PortTrail::of(50_000);
    let received_gaps = Some(Spread {
        count: 4,
        minimum: 0,
        lower_quartile: 0,
        median: 10_000,
        upper_quartile: 10_000,
        maximum: 10_000,
    });
    Sighting {
        address,
        traffic: Some(TrafficSighting {
            sent: Traffic {
                packets: 2,
                bytes: 96,
                sizes: Some(Sizes {
                    smallest: 48,
                    largest: 48,
                }),
            },
            received: Traffic {
                packets: 5,
                bytes: 300,
                sizes: Some(Sizes {
                    smallest: 60,
                    largest: 60,
                }),
            },
            sent_rates,
            received_rates,
            remote_ports,
            local_ports,
            remote_players: 1,
            received_gaps,
            hops: Some(HopTrail {
                last: 50,
                changes: 1,
            }),
            first_packet: at(1_762_527_385),
            last_packet: at(1_762_527_385),
        }),
        country: Some(Country {
            code: "US".to_owned(),
        }),
        country_source: Some(source()),
        place: Some(Place {
            region: Some("Uusimaa".to_owned()),
            city: Some("Helsinki".to_owned()),
        }),
        place_source: Some(source()),
        network: Some(NetworkName {
            number: AsNumber(15_169),
            name: "Google LLC".to_owned(),
        }),
        network_source: Some(source()),
        classification: Classification::Known(Typing {
            ip_type: IpType::Hosting,
            matched: Matched::List("Cloudflare"),
            is_stale: false,
        }),
        classification_source: Some(source()),
        owner: Owner::Unlisted,
        is_tunnel: false,
        organization: Some("Cloudflare".to_owned()),
        organization_source: Some(source()),
        hostname: Some(ResolvedHostname::Verified("one.one.one.one".to_owned())),
        hostname_source: Some(source()),
        label: Some("Friend".to_owned()),
        note: Some("Met in a lobby".to_owned()),
        seen_before: Some(3),
        hidden_by: None,
        session: Some(SessionSighting {
            kind: Kind::Player,
            state: State::Joined,
            rejoins: 2,
            first_seen: at(1_762_527_200),
            last_seen: at(1_762_527_385),
            last_rejoin: Some(at(1_762_527_300)),
            stayed: Duration::from_secs(90),
            stay_started: Second::default(),
        }),
        process: None,
        rate_factors: None,
    }
}

fn with(rows: Vec<Sighting>) -> Sightings {
    Sightings {
        rows,
        ..Sightings::default()
    }
}

fn records(text: &str) -> Vec<Vec<String>> {
    lists::csv::records(text)
        .map(|record| record.fields)
        .collect()
}

fn column(name: &str) -> usize {
    column_names()
        .position(|column| column == name)
        .expect("a known column")
}

fn cell(text: &str, row: usize, name: &str) -> String {
    records(text)
        .get(row)
        .and_then(|record| record.get(column(name)))
        .cloned()
        .expect("a saved cell")
}

fn values(text: &str) -> Vec<Json> {
    json::parse(text.as_bytes())
        .expect("the saved JSON parses")
        .items()
        .to_vec()
}

#[test]
fn writes_the_header_of_the_one_column_list() {
    let saved = csv(&with(vec![sighting(address(7))]), at(1_762_527_386));
    let header: Vec<&str> = column_names().collect();
    assert_eq!(
        records(&saved)
            .first()
            .map(|record| record.iter().map(String::as_str).collect::<Vec<_>>()),
        Some(header)
    );
}

#[test]
fn writes_each_address_as_the_given_writer_writes_it_in_both_formats() {
    let sightings = with(vec![sighting(address(7))]);
    let now = at(1_762_527_386);
    let covered = |_: IpAddr| "covered".to_owned();
    let saved = csv_with(&sightings, now, &Fields::all(), &covered);
    assert_eq!(cell(&saved, 1, "address"), "covered");
    assert!(!saved.contains("203.0.113.7"));
    let written = json_with(&sightings, now, &Fields::all(), &covered);
    assert!(written.starts_with("[{\"address\":\"covered\","));
    assert!(!written.contains("203.0.113.7"));
    assert_eq!(cell(&csv(&sightings, now), 1, "address"), "203.0.113.7");
}

#[test]
fn writes_every_cell_of_a_row_from_the_one_column_list() {
    let saved = csv(&with(vec![sighting(address(7))]), at(1_762_527_386));
    let last_seen = text::rfc3339(at(1_762_527_385));
    let first_seen = text::rfc3339(at(1_762_527_200));
    let last_rejoin = text::rfc3339(at(1_762_527_300));
    let expected = [
        ("address", "203.0.113.7"),
        ("country", "US"),
        ("country_source", "RDAP"),
        ("country_source_date", last_seen.as_str()),
        ("region", "Uusimaa"),
        ("city", "Helsinki"),
        ("place_source", "RDAP"),
        ("network_number", "15169"),
        ("network_name", "Google LLC"),
        ("network_source", "RDAP"),
        ("sent_bytes", "96"),
        ("sent_packets", "2"),
        ("sent_smallest_packet", "48"),
        ("sent_largest_packet", "48"),
        ("received_bytes", "300"),
        ("received_packets", "5"),
        ("sent_packets_peak", "2"),
        ("sent_packets_peak_bytes", "96"),
        ("sent_packets_peak_at", last_seen.as_str()),
        ("sent_bytes_peak_packets", "2"),
        ("sent_bytes_peak", "96"),
        ("sent_bytes_peak_at", last_seen.as_str()),
        ("received_packets_peak", "1"),
        ("received_packets_peak_bytes", "60"),
        ("received_packets_peak_at", last_seen.as_str()),
        ("received_bytes_peak_packets", "1"),
        ("received_bytes_peak", "60"),
        ("received_bytes_peak_at", last_seen.as_str()),
        ("remote_ports_first", "3074"),
        ("remote_ports_last", "61234"),
        ("remote_ports_between", "50000 50001"),
        ("remote_ports_has_more", "false"),
        ("remote_ports_changes", "3"),
        ("local_ports_first", "50000"),
        ("local_ports_last", "50000"),
        ("local_ports_between", ""),
        ("local_ports_has_more", "false"),
        ("local_ports_changes", "0"),
        ("received_gap_count", "4"),
        ("received_gap_smallest", "0"),
        ("received_gap_lower_quartile", "0"),
        ("received_gap_median", "10000"),
        ("received_gap_upper_quartile", "10000"),
        ("received_gap_largest", "10000"),
        ("hop_limit", "50"),
        ("hops", "14"),
        ("hops_changes", "1"),
        ("last_packet", last_seen.as_str()),
        ("type", "hosting"),
        ("matched_kind", "list"),
        ("matched_name", "Cloudflare"),
        ("matched_network", ""),
        ("classification_source", "RDAP"),
        ("classification_source_date", last_seen.as_str()),
        ("organization", "Cloudflare"),
        ("organization_source", "RDAP"),
        ("hostname", "one.one.one.one"),
        ("is_hostname_verified", "true"),
        ("hostname_source", "RDAP"),
        ("label", "Friend"),
        ("session_kind", "player"),
        ("session_state", "joined"),
        ("session_rejoins", "2"),
        ("session_stayed_seconds", "90"),
        ("session_first_seen", first_seen.as_str()),
        ("session_last_rejoin", last_rejoin.as_str()),
        ("note", "Met in a lobby"),
        ("seen_before", "3"),
    ];
    for (name, value) in expected {
        assert_eq!(cell(&saved, 1, name), value, "{name}");
    }
}

#[test]
fn writes_the_one_column_list_as_typed_json_values() {
    let saved_json = json_text(&with(vec![sighting(address(7))]), at(1_762_527_386));
    let row = values(&saved_json).into_iter().next().expect("a saved row");
    let members: Vec<&str> = row
        .members()
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(members, column_names().collect::<Vec<_>>());
    assert_eq!(
        row.member("last_packet").and_then(Json::text),
        Some(text::rfc3339(at(1_762_527_385)).as_str())
    );
    assert_eq!(row.member("sent_bytes"), Some(&Json::Number(96.0)));
    assert_eq!(row.member("sent_packets_peak"), Some(&Json::Number(2.0)));
    assert_eq!(
        row.member("received_gap_median"),
        Some(&Json::Number(10_000.0))
    );
    assert_eq!(
        row.member("remote_ports_has_more"),
        Some(&Json::Bool(false))
    );
    assert_eq!(
        row.member("sent_packets_peak_at").and_then(Json::text),
        Some(text::rfc3339(at(1_762_527_385)).as_str())
    );
    assert_eq!(row.member("network_number"), Some(&Json::Number(15_169.0)));
    assert_eq!(row.member("is_hostname_verified"), Some(&Json::Bool(true)));
}

#[test]
fn writes_the_sent_peaks_before_the_received_totals_as_the_reference_shows() {
    let names: Vec<&str> = column_names().collect();
    let after = |name: &str| {
        let position = names.iter().position(|column| *column == name)?;
        names.get(position + 1).copied()
    };
    assert_eq!(after("sent_rate_bytes"), Some("sent_packets_peak"));
    assert_eq!(after("sent_bytes_peak_at"), Some("received_bytes"));

    let reference = include_str!("../../../../docs/development/json-output.md");
    let documented = reference
        .lines()
        .find(|line| line.starts_with("address,country,"))
        .expect("the saved columns in json-output.md");
    let saved = csv(&Sightings::default(), at(1_762_527_386));
    let written = records(&saved)
        .into_iter()
        .next()
        .expect("the saved header");
    assert_eq!(
        written,
        records(documented)
            .into_iter()
            .next()
            .expect("the documented header")
    );
}

#[test]
fn quotes_each_character_rfc_4180_requires_quoted_in_a_text_cell() {
    assert_eq!(csv_field(&Cell::Text("a,b".to_owned())), "\"a,b\"");
    assert_eq!(csv_field(&Cell::Text("a\"b".to_owned())), "\"a\"\"b\"");
    assert_eq!(csv_field(&Cell::Text("a\nb".to_owned())), "\"a\nb\"");
    assert_eq!(csv_field(&Cell::Text("a\rb".to_owned())), "\"a\rb\"");
    assert_eq!(
        csv_field(&Cell::Text("a,\"b\"\r\nc".to_owned())),
        "\"a,\"\"b\"\"\r\nc\""
    );

    let mut row = sighting(address(7));
    row.label = Some("a,b".to_owned());
    let saved = csv(&with(vec![row]), at(1_762_527_386));
    assert!(saved.contains("\"a,b\""), "{saved}");
    assert!(saved.ends_with("\r\n"), "{saved}");
}

#[test]
fn guards_a_cell_that_a_spreadsheet_would_run_as_a_formula() {
    for guard in ['=', '+', '-', '@'] {
        let text = format!("{guard}1+1");
        assert_eq!(
            csv_field(&Cell::Text(text.clone())),
            format!("'{text}"),
            "{guard}"
        );
    }
    assert_eq!(
        csv_field(&Cell::Text("=1,2".to_owned())),
        "\"'=1,2\"",
        "the guard comes before the quoting"
    );
    assert_eq!(csv_field(&Cell::Number(6)), "6");
    assert_eq!(csv_field(&Cell::Unknown), "");

    let mut row = sighting(address(7));
    row.label = Some("=1+1".to_owned());
    let saved = csv(&with(vec![row]), at(1_762_527_386));
    assert_eq!(cell(&saved, 1, "label"), "'=1+1");
}

#[test]
fn escapes_text_for_json() {
    let mut row = sighting(address(7));
    row.label = Some("a\"b\\c\n\u{7}".to_owned());
    let saved = json_text(&with(vec![row]), at(1_762_527_386));
    let saved_row = values(&saved).into_iter().next().expect("a saved row");
    assert_eq!(
        saved_row.member("label").and_then(Json::text),
        Some("a\"b\\c\n\u{7}")
    );
    assert!(saved.contains("\\u000a"), "{saved}");
    assert!(saved.contains("\\u0007"), "{saved}");
    assert!(saved.contains("a\\\"b\\\\c"), "{saved}");
}

fn reference_text(content: &str) -> String {
    let mut text = String::from("\"");
    for character in content.chars() {
        match character {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            control if control.is_control() => {
                write!(text, "\\u{:04x}", u32::from(control)).unwrap_or_default();
            }
            printable => text.push(printable),
        }
    }
    text.push('"');
    text
}

fn reference_json(sightings: &Sightings, now: SystemTime) -> String {
    let rows: Vec<String> = shown(sightings)
        .map(|sighting| {
            let members: Vec<String> = row(sighting, now, &real)
                .map(|(name, cell)| {
                    let value = match cell.rendered() {
                        Rendered::Null => "null".to_owned(),
                        Rendered::Bare(bare) => bare,
                        Rendered::Quoted(quoted) => reference_text(&quoted),
                    };
                    format!("{}:{value}", reference_text(name))
                })
                .collect();
            format!("{{{}}}", members.join(","))
        })
        .collect();
    format!("[{}]", rows.join(","))
}

#[test]
fn writes_the_same_json_bytes_as_rendering_each_cell_first() {
    const LABELS: [&str; 9] = [
        "plain",
        "a\"b\\c\n\u{7}",
        "\u{0}\u{1f}\u{7f}\u{80}\u{85}\u{9f}\u{a0}",
        "caf\u{e9} \u{65e5}\u{672c}\u{8a9e} \u{1f3ae}",
        "",
        "\"",
        "\\",
        "tab\there",
        "=1+1,\"x\"",
    ];
    let rows = (0..300_u64)
        .map(|index| {
            let mut present = sighting(address(u8::try_from(index % 250).unwrap_or(0)));
            present.label = LABELS
                .get(usize::try_from(index % 9).unwrap_or(0))
                .map(|label| (*label).to_owned());
            present.note = (index % 4 == 0)
                .then(|| LABELS[usize::try_from(index % 7).unwrap_or(0)].to_owned());
            present.hostname = (index % 5 != 0)
                .then(|| ResolvedHostname::Verified(format!("host-{index}.example")));
            present.country = (index % 6 != 0).then(|| Country {
                code: "US".to_owned(),
            });
            if index % 3 == 0 {
                present.session = None;
            } else if let Some(session) = present.session.as_mut() {
                session.stayed = Duration::new(
                    index.saturating_mul(37),
                    u32::try_from(index.saturating_mul(1_234_567) % 1_000_000_000).unwrap_or(0),
                );
                session.last_seen = at(1_762_527_000)
                    .checked_add(Duration::from_nanos(index.saturating_mul(98_765_431)))
                    .unwrap_or(SystemTime::UNIX_EPOCH);
            }
            if let Some(traffic) = present.traffic.as_mut() {
                traffic.last_packet = at(1_762_000_000)
                    .checked_add(Duration::new(
                        index,
                        u32::try_from(index.saturating_mul(7_000_001) % 1_000_000_000).unwrap_or(0),
                    ))
                    .unwrap_or(SystemTime::UNIX_EPOCH);
            }
            present
        })
        .collect::<Vec<_>>();
    let now = at(1_762_527_386);
    let sightings = with(rows);
    let written = json_text(&sightings, now);
    assert_eq!(written, reference_json(&sightings, now));
    assert_eq!(values(&written).len(), 300);
    for index in [0_u8, 1, 2, 3, 4, 5, 6, 7, 8] {
        let mut single = sighting(address(index));
        single.label = LABELS
            .get(usize::from(index))
            .map(|label| (*label).to_owned());
        let alone = with(vec![single]);
        assert_eq!(
            json_text(&alone, now),
            reference_json(&alone, now),
            "{index}"
        );
    }
}

#[test]
fn writes_an_unknown_value_as_an_empty_cell_and_null() {
    let mut row = sighting(address(7));
    row.traffic = None;
    row.country = None;
    row.country_source = None;
    row.place = None;
    row.place_source = None;
    row.network = None;
    row.network_source = None;
    row.classification = Classification::unknown();
    row.classification_source = None;
    row.organization = None;
    row.organization_source = None;
    row.hostname = None;
    row.hostname_source = None;
    row.label = None;
    row.note = None;
    row.seen_before = None;
    row.session = None;
    let sightings = with(vec![row]);
    let saved = csv(&sightings, at(1_762_527_386));
    for name in [
        "country",
        "country_source",
        "country_source_date",
        "sent_bytes",
        "sent_packets",
        "sent_smallest_packet",
        "sent_rate_packets",
        "sent_packets_peak",
        "sent_packets_peak_bytes",
        "sent_packets_peak_at",
        "sent_bytes_peak_packets",
        "sent_bytes_peak",
        "sent_bytes_peak_at",
        "received_packets_peak",
        "received_packets_peak_bytes",
        "received_packets_peak_at",
        "received_bytes_peak_packets",
        "received_bytes_peak",
        "received_bytes_peak_at",
        "remote_ports_first",
        "remote_ports_last",
        "remote_ports_between",
        "remote_ports_has_more",
        "remote_ports_changes",
        "local_ports_first",
        "local_ports_last",
        "local_ports_between",
        "local_ports_has_more",
        "local_ports_changes",
        "received_gap_count",
        "received_gap_smallest",
        "received_gap_lower_quartile",
        "received_gap_median",
        "received_gap_upper_quartile",
        "received_gap_largest",
        "hop_limit",
        "hops",
        "hops_changes",
        "received_bytes",
        "received_largest_packet",
        "last_packet",
        "region",
        "city",
        "place_source",
        "place_source_date",
        "network_number",
        "network_name",
        "network_source",
        "network_source_date",
        "matched_name",
        "matched_network",
        "classification_source",
        "classification_source_date",
        "organization",
        "organization_source",
        "organization_source_date",
        "hostname",
        "is_hostname_verified",
        "hostname_source",
        "hostname_source_date",
        "label",
        "session_kind",
        "session_state",
        "session_rejoins",
        "session_first_seen",
        "session_last_seen",
        "session_last_rejoin",
        "session_stayed_seconds",
        "note",
        "seen_before",
    ] {
        assert_eq!(cell(&saved, 1, name), "", "{name}");
    }
    assert_eq!(cell(&saved, 1, "type"), "unknown");
    assert_eq!(cell(&saved, 1, "matched_kind"), "nothing");
    assert_eq!(cell(&saved, 1, "is_type_stale"), "false");
    assert_eq!(cell(&saved, 1, "is_provisional"), "false");

    let saved_json = json_text(&sightings, at(1_762_527_386));
    let saved_row = values(&saved_json).into_iter().next().expect("a saved row");
    assert_eq!(saved_row.member("country"), Some(&Json::Null));
    assert_eq!(saved_row.member("sent_packets_peak"), Some(&Json::Null));
    assert_eq!(saved_row.member("remote_ports_has_more"), Some(&Json::Null));
    assert_eq!(saved_row.member("received_gap_median"), Some(&Json::Null));
    assert_eq!(saved_row.member("network_number"), Some(&Json::Null));
    assert_eq!(saved_row.member("label"), Some(&Json::Null));
    assert_eq!(saved_row.member("note"), Some(&Json::Null));
    assert_eq!(saved_row.member("seen_before"), Some(&Json::Null));
    assert_eq!(
        saved_row.member("session_last_rejoin").map(Json::text),
        Some(None)
    );
}

#[test]
fn writes_the_owner_of_each_peer_as_the_class_analyse_column_names() {
    let rows: Vec<Sighting> = Owner::VARIANTS
        .iter()
        .copied()
        .zip(1..)
        .map(|(owner, last)| Sighting {
            owner,
            ..sighting(address(last))
        })
        .collect();
    let saved = csv(&with(rows.clone()), at(1_762_527_386));
    assert_eq!(
        (1..=3)
            .map(|row| cell(&saved, row, "owner"))
            .collect::<Vec<_>>(),
        ["unlisted", "company", "party-host"]
    );
    let saved_json = json_text(&with(rows), at(1_762_527_386));
    assert_eq!(
        values(&saved_json)
            .iter()
            .map(|row| row.member("owner").and_then(Json::text))
            .collect::<Vec<_>>(),
        [Some("unlisted"), Some("company"), Some("party-host")]
    );
}

#[test]
fn writes_the_process_of_a_peer_and_leaves_a_console_peers_empty() {
    let mut playing = sighting(address(7));
    playing.process = ProcessName::new("cs2.exe");
    let console = sighting(address(8));
    let sightings = with(vec![playing, console]);
    let now = at(1_762_527_386);
    let saved = csv(&sightings, now);
    assert_eq!(cell(&saved, 1, "process"), "cs2.exe");
    assert_eq!(cell(&saved, 2, "process"), "");
    let saved_json = json_text(&sightings, now);
    let rows = values(&saved_json);
    assert_eq!(
        rows.first()
            .and_then(|row| row.member("process"))
            .and_then(Json::text),
        Some("cs2.exe")
    );
    assert_eq!(
        rows.get(1).and_then(|row| row.member("process")),
        Some(&Json::Null)
    );
    let columns: Vec<&str> = column_names().collect();
    let position = |name: &str| columns.iter().position(|column| *column == name);
    assert_eq!(
        position("process"),
        position("owner").map(|owner| owner + 1)
    );
}

#[test]
fn writes_an_unknown_session_as_null_in_json() {
    let mut row = sighting(address(7));
    row.session = None;
    let saved = json_text(&with(vec![row]), at(1_762_527_386));
    let saved_row = values(&saved).into_iter().next().expect("a saved row");
    for name in [
        "session_kind",
        "session_state",
        "session_rejoins",
        "session_first_seen",
        "session_last_seen",
        "session_last_rejoin",
        "session_stayed_seconds",
    ] {
        assert_eq!(saved_row.member(name), Some(&Json::Null), "{name}");
    }
}

#[test]
fn writes_an_ipv6_peer() {
    let peer = IpAddr::V6("2606:4700:4700::1111".parse().expect("an IPv6 address"));
    let saved = csv(&with(vec![sighting(peer)]), at(1_762_527_386));
    assert_eq!(cell(&saved, 1, "address"), "2606:4700:4700::1111");
    let saved_json = json_text(&with(vec![sighting(peer)]), at(1_762_527_386));
    assert_eq!(
        values(&saved_json)
            .first()
            .and_then(|row| row.member("address"))
            .and_then(Json::text),
        Some("2606:4700:4700::1111")
    );
}

#[test]
fn leaves_out_hidden_peers_and_keeps_the_frame_order() {
    let first = sighting(address(1));
    let mut hidden = sighting(address(2));
    hidden.hidden_by = Some(Rule {
        id: RuleId(1),
        target: Target::Address(hidden.address),
        is_on: true,
    });
    let third = sighting(address(3));
    let sightings = with(vec![first, hidden, third]);
    let saved = csv(&sightings, at(1_762_527_386));
    assert_eq!(
        [cell(&saved, 1, "address"), cell(&saved, 2, "address")],
        ["203.0.113.1".to_owned(), "203.0.113.3".to_owned()]
    );
    assert_eq!(records(&saved).len(), 3);
    let saved_json = json_text(&sightings, at(1_762_527_386));
    let saved_rows = values(&saved_json);
    let addresses: Vec<&str> = saved_rows
        .iter()
        .filter_map(|row| row.member("address").and_then(Json::text))
        .collect();
    assert_eq!(addresses, ["203.0.113.1", "203.0.113.3"]);
}

#[test]
fn writes_an_empty_table_as_a_header_and_no_rows() {
    let saved = csv(&Sightings::default(), at(1_762_527_386));
    let header: Vec<&str> = column_names().collect();
    assert_eq!(records(&saved).len(), 1);
    assert_eq!(
        records(&saved)
            .first()
            .map(|record| record.iter().map(String::as_str).collect::<Vec<_>>()),
        Some(header)
    );
    assert_eq!(json_text(&Sightings::default(), at(1_762_527_386)), "[]");
}

#[test]
fn writes_the_rate_of_the_last_whole_second_before_now() {
    let mut row = sighting(address(7));
    let mut sent_rates = Rates::default();
    sent_rates.add(at(100), 100);
    row.traffic.as_mut().expect("traffic").sent_rates = sent_rates;
    let sightings = with(vec![row]);
    let saved = csv(&sightings, at(101));
    assert_eq!(cell(&saved, 1, "sent_rate_packets"), "1");
    assert_eq!(cell(&saved, 1, "sent_rate_bytes"), "100");
    let saved_later = csv(&sightings, at(102));
    assert_eq!(cell(&saved_later, 1, "sent_rate_packets"), "0");
    assert_eq!(cell(&saved_later, 1, "sent_rate_bytes"), "0");
}

#[test]
fn names_each_match_and_its_network() {
    let mut row = sighting(address(7));
    row.classification = Classification::Known(Typing {
        ip_type: IpType::Hosting,
        matched: Matched::Company {
            name: "Valve".into(),
            network: AsNumber(32_590),
        },
        is_stale: true,
    });
    let saved = csv(&with(vec![row]), at(1_762_527_386));
    assert_eq!(cell(&saved, 1, "type"), "hosting");
    assert_eq!(cell(&saved, 1, "matched_kind"), "company");
    assert_eq!(cell(&saved, 1, "matched_name"), "Valve");
    assert_eq!(cell(&saved, 1, "matched_network"), "32590");
    assert_eq!(cell(&saved, 1, "is_type_stale"), "true");
    assert_eq!(cell(&saved, 1, "is_provisional"), "false");

    let mut mobile_row = sighting(address(8));
    mobile_row.classification = Classification::Provisional(Typing {
        ip_type: IpType::Mobile,
        matched: Matched::Hostname,
        is_stale: false,
    });
    let mobile_saved = csv(&with(vec![mobile_row]), at(1_762_527_386));
    assert_eq!(cell(&mobile_saved, 1, "type"), "mobile");
    assert_eq!(cell(&mobile_saved, 1, "matched_kind"), "hostname");
    assert_eq!(cell(&mobile_saved, 1, "matched_name"), "");
    assert_eq!(cell(&mobile_saved, 1, "matched_network"), "");
    assert_eq!(cell(&mobile_saved, 1, "is_provisional"), "true");
}

#[test]
fn names_every_match_kind() {
    let matches = [
        (Matched::List("Valve"), "list", Some("Valve"), None),
        (
            Matched::Company {
                name: "Valve".into(),
                network: AsNumber(32_590),
            },
            "company",
            Some("Valve"),
            Some(32_590),
        ),
        (
            Matched::Network {
                owner: "APNIC",
                network: AsNumber(3_320),
            },
            "network",
            Some("APNIC"),
            Some(3_320),
        ),
        (Matched::Hostname, "hostname", None, None),
        (Matched::Registration, "registration", None, None),
        (Matched::Nothing, "nothing", None, None),
    ];
    for (matched, kind, name, network) in matches {
        assert_eq!(matched_kind(&matched), kind, "{kind}");
        assert_eq!(matched_name(&matched), name, "{kind}");
        assert_eq!(
            matched_network(&matched).map(AsNumber::number),
            network,
            "{kind}"
        );
    }
}

#[test]
fn names_every_session_word() {
    assert_eq!(
        Kind::VARIANTS
            .iter()
            .copied()
            .map(kind_key)
            .collect::<Vec<_>>(),
        ["unconfirmed", "player", "relay", "service"]
    );
    assert_eq!(
        [
            State::Joined,
            State::Left,
            State::Paused,
            State::NoDirectLink
        ]
        .map(state_key),
        ["joined", "left", "paused", "no-direct-link"]
    );
}

#[test]
fn keeps_the_fraction_of_a_stayed_time() {
    let mut row = sighting(address(7));
    row.session.as_mut().expect("a session").stayed = Duration::from_millis(90_500);
    let sightings = with(vec![row]);
    let saved = csv(&sightings, at(1_762_527_386));
    assert_eq!(cell(&saved, 1, "session_stayed_seconds"), "90.5");
    let saved_json = json_text(&sightings, at(1_762_527_386));
    let saved_row = values(&saved_json).into_iter().next().expect("a saved row");
    assert_eq!(
        saved_row.member("session_stayed_seconds"),
        Some(&Json::Number(90.5))
    );
}

#[test]
fn names_a_relay_session() {
    let mut row = sighting(address(7));
    row.session = Some(SessionSighting {
        kind: Kind::Relay,
        state: State::Joined,
        rejoins: 0,
        first_seen: at(1_762_527_200),
        last_seen: at(1_762_527_385),
        last_rejoin: None,
        stayed: Duration::ZERO,
        stay_started: Second::default(),
    });
    let saved = csv(&with(vec![row]), at(1_762_527_386));
    assert_eq!(cell(&saved, 1, "session_kind"), "relay");
    assert_eq!(cell(&saved, 1, "session_state"), "joined");
    assert_eq!(cell(&saved, 1, "session_last_rejoin"), "");
}

#[test]
fn writes_only_the_named_fields_in_the_order_given() {
    let mut hidden = sighting(address(9));
    hidden.hidden_by = Some(Rule {
        id: RuleId(1),
        target: Target::Address(address(9)),
        is_on: true,
    });
    let mut friend = sighting(address(7));
    friend.label = Some("a,b".to_owned());
    let sightings = with(vec![friend, hidden]);
    let fields = Fields::named(["note", "address", "label", "sent_bytes"]);
    assert_eq!(
        csv_with(&sightings, at(1_762_527_386), &fields, &real),
        "note,address,label,sent_bytes\r\nMet in a lobby,203.0.113.7,\"a,b\",96\r\n"
    );
    assert_eq!(
        json_with(&sightings, at(1_762_527_386), &fields, &real),
        "[{\"note\":\"Met in a lobby\",\"address\":\"203.0.113.7\",\"label\":\"a,b\",\"sent_bytes\":96}]"
    );
}

#[test]
fn leaves_out_a_name_the_engine_doesnt_write_and_a_name_given_twice() {
    let fields = Fields::named(["city", "flag", "city", "region"]);
    assert_eq!(fields.names().collect::<Vec<_>>(), ["city", "region"]);
    assert_eq!(
        csv_with(&with(Vec::new()), at(1), &Fields::named(["traffic"]), &real),
        "\r\n"
    );
}
