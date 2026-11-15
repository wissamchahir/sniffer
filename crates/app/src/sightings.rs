use std::iter;
use std::time::SystemTime;

use sniffer_engine::capturing::Snapshot;
use sniffer_engine::hiding::Rule;
use sniffer_engine::line::LineState;
use sniffer_engine::local_time::PeerTime;
use sniffer_engine::location::Locations;
use sniffer_engine::peers::Traffic;
use sniffer_engine::processes::ProcessName;
use sniffer_engine::rates::Rates;
use sniffer_engine::session::{Kind, State};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::source::Source;

use crate::display;
use crate::table;
use crate::wording::{self, UNKNOWN};

const ADDRESS_WIDTH: usize = 15;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SightingsLayout {
    Watch,
    Types,
}

pub(crate) fn render(
    capture: &Snapshot,
    sightings: &Sightings,
    now: SystemTime,
    locations: &Locations,
    layout: SightingsLayout,
    line: Option<&LineState>,
    watching: Option<&str>,
) -> String {
    let mut lines = display::capture_lines(capture, sightings.rows.len());
    if let Some(watching) = watching {
        lines.extend(watching.lines().map(str::to_owned));
    }
    if !capture.is_npcap_ready() {
        return format!("{}\n", lines.join("\n"));
    }
    if let Some(line) = line {
        lines.push(wording::line(line));
    }
    lines.extend(
        sightings
            .devices
            .iter()
            .map(|device| wording::device(device.device.address, device.maker.as_ref())),
    );
    let shown: Vec<&Sighting> = sightings
        .rows
        .iter()
        .filter(|sighting| sighting.hidden_by.is_none())
        .collect();
    if !shown.is_empty() {
        let has_processes = layout == SightingsLayout::Watch
            && shown.iter().any(|sighting| process(sighting).is_some());
        lines.extend(table::lines(
            iter::once(header(layout))
                .chain(
                    shown.iter().map(|sighting| {
                        row(sighting, now, locations, layout, sightings.is_measured)
                    }),
                )
                .zip(
                    iter::once(wording::PROCESS_HEADING.to_owned()).chain(shown.iter().map(
                        |sighting| process(sighting).map_or_else(String::new, wording::shown),
                    )),
                )
                .map(|(mut cells, process)| {
                    if has_processes {
                        cells.push(process);
                    }
                    cells
                }),
        ));
    }
    match layout {
        SightingsLayout::Watch => {
            lines.extend(hidden_lines(sightings));
            lines.extend(problems(sightings));
            lines.extend(lookups(sightings));
        }
        SightingsLayout::Types => {
            lines.extend(shown.iter().map(|sighting| classification_row(sighting)));
            lines.extend(hidden_lines(sightings));
        }
    }
    format!("{}\n", lines.join("\n"))
}

pub(crate) fn classification_rows(sightings: &Sightings) -> String {
    if sightings.rows.is_empty() {
        return String::new();
    }
    let rows: Vec<String> = sightings.rows.iter().map(classification_row).collect();
    format!("{}\n", rows.join("\n"))
}

fn process(sighting: &Sighting) -> Option<&str> {
    sighting.process.as_ref().map(ProcessName::as_str)
}

pub(crate) fn peer_details(sighting: &Sighting, peer_time: Option<&PeerTime>) -> Vec<String> {
    let [country, place, network, kind, organization, hostname] = wording::PEER_DETAIL_LABELS;
    [
        detail(
            country,
            sighting
                .country
                .as_ref()
                .map(|country| wording::shown(&country.code)),
            sighting.country_source,
        ),
        detail(
            place,
            sighting.place.as_ref().map(wording::place),
            sighting.place_source,
        ),
        peer_time.and_then(|peer_time| {
            detail(
                wording::ZONE_LABEL,
                Some(wording::zone(peer_time.zone.value)),
                Some(peer_time.zone.source),
            )
        }),
        peer_time
            .and_then(|peer_time| peer_time.time)
            .map(wording::local_time_detail),
        detail(
            network,
            sighting.network.as_ref().map(wording::network_name),
            sighting.network_source,
        ),
        detail(
            kind,
            Some(wording::classification(
                &sighting.classification,
                sighting.is_tunnel,
            )),
            sighting.classification_source,
        ),
        detail(
            organization,
            sighting.organization.as_deref().map(wording::shown),
            sighting.organization_source,
        ),
        detail(
            hostname,
            sighting.hostname.as_ref().map(wording::hostname),
            sighting.hostname_source,
        ),
        sighting
            .rate_factors
            .and_then(wording::rate_factor)
            .map(|shown| {
                format!(
                    "{}: {shown}, {}",
                    wording::RATE_FACTOR_LABEL,
                    wording::RATE_FACTOR_SOURCE
                )
            }),
        process(sighting).map(|process| {
            format!(
                "{}: {}, {}",
                wording::PROCESS_HEADING,
                wording::shown(process),
                wording::PROCESS_SOURCE
            )
        }),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn detail(label: &str, shown: Option<String>, source: Option<Source>) -> Option<String> {
    Some(format!("{label}: {}, {}", shown?, wording::source(source?)))
}

fn header(layout: SightingsLayout) -> Vec<String> {
    let is_watch = layout == SightingsLayout::Watch;
    let [
        country,
        city,
        address,
        network,
        sent,
        sent_rate,
        received,
        received_rate,
        rate_factor,
        last_packet,
        kind,
        owner,
        organization,
        label,
        seen_before,
        note,
        session,
        stayed,
    ] = wording::SIGHTINGS_HEADINGS;
    let mut header = vec![country];
    if is_watch {
        header.push(city);
    }
    header.extend([address, network, sent]);
    if is_watch {
        header.push(sent_rate);
    }
    header.push(received);
    if is_watch {
        header.extend([received_rate, rate_factor]);
    }
    header.push(last_packet);
    if is_watch {
        header.extend([kind, owner, organization, label, seen_before, note]);
    }
    header.push(session);
    if is_watch {
        header.push(stayed);
    }
    header.into_iter().map(str::to_owned).collect()
}

fn row(
    sighting: &Sighting,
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
            .map_or_else(|| UNKNOWN.to_owned(), wording::network_name),
        traffic(sighting.traffic.map(|traffic| traffic.sent)),
    ]);
    if layout == SightingsLayout::Watch {
        cells.push(rate(
            sighting.traffic.map(|traffic| traffic.sent_rates),
            now,
        ));
    }
    cells.push(traffic(sighting.traffic.map(|traffic| traffic.received)));
    if layout == SightingsLayout::Watch {
        cells.push(rate(
            sighting.traffic.map(|traffic| traffic.received_rates),
            now,
        ));
        cells.push(factor(sighting));
    }
    cells.push(since(
        sighting.traffic.map(|traffic| traffic.last_packet),
        now,
    ));
    if layout == SightingsLayout::Watch {
        cells.push(wording::classification(
            &sighting.classification,
            sighting.is_tunnel,
        ));
        cells.push(wording::owner(sighting.owner).to_owned());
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
        cells.push(wording::seen_before(sighting.seen_before));
        cells.push(
            sighting
                .note
                .as_deref()
                .map_or_else(String::new, wording::shown),
        );
    }
    cells.push(session_column(sighting, is_measured));
    if layout == SightingsLayout::Watch {
        cells.push(stayed(sighting, is_measured));
    }
    cells
}

fn hidden_lines(sightings: &Sightings) -> Vec<String> {
    let hidden: Vec<(&Sighting, &Rule)> = sightings
        .rows
        .iter()
        .filter_map(|sighting| sighting.hidden_by.as_ref().map(|rule| (sighting, rule)))
        .collect();
    if hidden.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![wording::hidden_count(hidden.len())];
    lines.extend(hidden.into_iter().map(|(sighting, rule)| {
        wording::hidden_by(
            &classification_row(sighting),
            rule.id.0,
            &wording::shown(&wording::rule_target(&rule.target)),
        )
    }));
    lines
}

fn problems(sightings: &Sightings) -> Vec<String> {
    sightings
        .problems
        .iter()
        .map(|problem| wording::sighting_storage_problem(&wording::storage_problem(problem)))
        .collect()
}

fn lookups(sightings: &Sightings) -> Vec<String> {
    let found: Vec<String> = sightings
        .rows
        .iter()
        .filter(|sighting| sighting.hidden_by.is_none())
        .filter_map(|sighting| {
            let hostname = sighting.hostname.as_ref().map(wording::hostname);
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
    let mut lines = vec![wording::LOOKUPS_HEADING.to_owned()];
    lines.extend(found);
    lines
}

fn classification_row(sighting: &Sighting) -> String {
    format!(
        "{:<ADDRESS_WIDTH$}  {}",
        sighting.address.to_string(),
        wording::classification(&sighting.classification, sighting.is_tunnel)
    )
}

fn session_column(sighting: &Sighting, is_measured: bool) -> String {
    if !is_measured {
        return wording::UNMEASURED.to_owned();
    }
    match sighting.session {
        Some(session) => session_text(session.kind, session.state, session.rejoins),
        None => wording::NEW_SESSION.to_owned(),
    }
}

fn stayed(sighting: &Sighting, is_measured: bool) -> String {
    if !is_measured {
        return UNKNOWN.to_owned();
    }
    sighting.session.map_or_else(
        || UNKNOWN.to_owned(),
        |session| wording::duration(session.stayed),
    )
}

fn session_text(kind: Kind, state: State, rejoins: u32) -> String {
    format!(
        "{}, {}{}",
        wording::peer_kind(kind),
        wording::peer_state(state),
        wording::rejoins(rejoins)
    )
}

fn traffic(traffic: Option<Traffic>) -> String {
    traffic.map_or_else(|| UNKNOWN.to_owned(), wording::traffic)
}

fn rate(rates: Option<Rates>, now: SystemTime) -> String {
    rates.map_or_else(|| UNKNOWN.to_owned(), |rates| wording::rate(rates.at(now)))
}

fn factor(sighting: &Sighting) -> String {
    sighting
        .rate_factors
        .and_then(wording::rate_factor)
        .unwrap_or_else(|| UNKNOWN.to_owned())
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
    use std::time::Duration;

    use sniffer_engine::capturing::{CaptureState, Snapshot, Source};
    use sniffer_engine::devices::Device;
    use sniffer_engine::hiding::{Rule, RuleId, Target};
    use sniffer_engine::lists::ip_types::{Classification, IpType, Matched, Typing};
    use sniffer_engine::location::AsNumber;
    use sniffer_engine::location::Locations;
    use sniffer_engine::location::Place;
    use sniffer_engine::lookups::ResolvedHostname;
    use sniffer_engine::message::Message;
    use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapVersion};
    use sniffer_engine::peers::Traffic;
    use sniffer_engine::ports::PortTrail;
    use sniffer_engine::rates::Rates;
    use sniffer_engine::session::{Kind, Owner, State};
    use sniffer_engine::sightings::{
        DeviceSighting, SessionSighting, Sighting, Sightings, TrafficSighting,
    };
    use sniffer_engine::source::{Origin, Source as ValueSource, Sourced};
    use sniffer_engine::storage::{DatabaseFailure, Problem, ProblemFailure};
    use sniffer_engine::test_support::Sizes;
    use sniffer_engine::watching::DeviceChoice;

    use super::{SightingsLayout, classification_rows, rate, render, session_text, since, traffic};
    use crate::test_support::column;

    use sniffer_engine::test_support::clock as now;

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
        let organization = organization.map(str::to_owned);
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
                received_gaps: None,
                last_packet: now() - Duration::from_secs(120),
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
            organization_source: organization.as_ref().map(|_| source),
            organization,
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
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })),
            source: Source::Unchecked,
            is_following_adapters: true,
            address_watch_failure: None,
            offer: None,
            state: CaptureState::Stopped,
            peer_count: 0,
            device_choice: DeviceChoice::AllDevices,
            mirroring: sniffer_engine::mirroring::Mirroring::Off,
            other_devices: 0,
            can_tell_devices_apart: true,
            packets_before_console_sent: 0,
            addresses_before_console_sent: 0,
            left_out: 0,
            unread_ipv6: 0,
            unread_teredo: 0,
            choice: sniffer_engine::adapter::Choice::Automatic,
            start_refusal: None,
            process_choice: None,
            other_processes: 0,
            process_failure: None,
        }
    }

    #[test]
    fn names_the_process_in_a_peers_details_with_where_it_came_from() {
        let mut named = sighting([74, 125, 250, 129], None);
        assert!(
            !super::peer_details(&named, None)
                .iter()
                .any(|line| line.starts_with("Process"))
        );
        named.process = sniffer_engine::processes::ProcessName::new("cs2.exe");
        assert_eq!(
            super::peer_details(&named, None).last().map(String::as_str),
            Some("Process: cs2.exe, from Windows' table of each UDP port's process")
        );
    }

    fn fast() -> sniffer_engine::rates::Factors {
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
            &Locations::default(),
            SightingsLayout::Watch,
            None,
            None,
        );
        assert!(watch.contains("Rate factor"), "{watch}");
        assert!(
            watch
                .lines()
                .any(|line| line.contains("74.125.250.129")
                    && line.contains("4.0x packets, 4.1x bytes")),
            "{watch}"
        );
        let types = render(
            &capture(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Types,
            None,
            None,
        );
        assert!(!types.contains("Rate factor"), "{types}");
        assert!(!types.contains("4.0x"), "{types}");
    }

    #[test]
    fn says_unknown_for_a_peer_without_a_rate_factor_and_skips_an_empty_one() {
        let mut quiet = sighting([74, 125, 250, 129], None);
        quiet.rate_factors = Some(sniffer_engine::rates::Factors {
            packets: None,
            bytes: None,
        });
        assert_eq!(super::factor(&quiet), "Unknown");
        quiet.rate_factors = None;
        assert_eq!(super::factor(&quiet), "Unknown");
        assert!(
            !super::peer_details(&quiet, None)
                .iter()
                .any(|line| line.starts_with("Rate factor"))
        );
    }

    #[test]
    fn names_the_rate_factor_in_a_peers_details_with_what_it_is_measured_against() {
        let mut fast_peer = sighting([74, 125, 250, 129], None);
        fast_peer.rate_factors = Some(fast());
        assert_eq!(
            super::peer_details(&fast_peer, None)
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
            super::peer_details(&row, peer_time.as_ref())
                .into_iter()
                .filter(|line| line.starts_with("Time zone") || line.starts_with("Local time"))
                .collect::<Vec<String>>()
        };
        assert_eq!(
            lines(Some(at(Some(saturday)))),
            [
                "Time zone: America/Chicago, from RDAP, 2026-11-07",
                "Local time: Saturday 6:00 AM, UTC-6, from Windows' time zone rules",
            ]
        );
        assert_eq!(
            lines(Some(at(None))),
            ["Time zone: America/Chicago, from RDAP, 2026-11-07"]
        );
        assert_eq!(lines(None), [] as [&str; 0]);
    }

    #[test]
    fn shows_the_time_a_peer_stayed_in_its_session() {
        let mut row = sighting([8, 8, 8, 8], None);
        row.hostname = None;
        row.session = Some(SessionSighting {
            kind: Kind::Player,
            state: State::Active,
            rejoins: 2,
            first_seen: now() - Duration::from_secs(300),
            last_seen: now() - Duration::from_secs(60),
            last_rejoin: Some(now() - Duration::from_secs(120)),
            stayed: Duration::from_secs(90),
        });
        let sightings = Sightings {
            rows: vec![row],
            is_measured: true,
            ..Sightings::default()
        };
        let text = render(
            &capture(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Watch,
            None,
            None,
        );
        let header = text
            .lines()
            .find(|line| line.contains("Stayed"))
            .expect("a Stayed header");
        assert!(header.contains("Session"), "{header}");
        assert!(
            text.lines()
                .any(|line| line.contains("Player, active, 2 rejoins")
                    && line.ends_with("1 minute 30 seconds")),
            "{text}"
        );
        let types = render(
            &capture(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Types,
            None,
            None,
        );
        assert!(!types.contains("Stayed"), "{types}");
    }

    #[test]
    fn shows_each_peers_owner_beside_its_type_only_in_the_watch_layout() {
        let rows: Vec<Sighting> = [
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
            rows,
            ..Sightings::default()
        };
        let shown = |layout| {
            render(
                &capture(),
                &sightings,
                now(),
                &Locations::default(),
                layout,
                None,
                None,
            )
        };
        let watch = shown(SightingsLayout::Watch);
        let rows = |heading| {
            column(&watch, heading)
                .into_iter()
                .take(sightings.rows.len())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            rows("Address"),
            ["104.255.104.10", "51.137.137.111", "74.125.250.129"]
        );
        assert_eq!(rows("Owner"), ["Company", "PartyHost", "Unlisted"]);
        assert!(!shown(SightingsLayout::Types).contains("Owner"));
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
            &Locations::default(),
            SightingsLayout::Watch,
            None,
            None,
        );
        assert!(
            text.lines().any(|line| line.contains("74.125.250.129")
                && line.contains("1 packet/s, 1.4 kB/s")
                && line.contains("1 packet/s, 60 B/s")),
            "{text}"
        );
        assert!(text.contains("Sent rate"), "{text}");
        assert!(text.contains("Received rate"), "{text}");
        let types = render(
            &capture(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Types,
            None,
            None,
        );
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
        let relay = Ipv4Addr::new(185, 56, 65, 10);
        assert_eq!(
            [
                session_text(Kind::Relay, State::Quiet, 0),
                session_text(Kind::Service, State::Left, 1),
                session_text(Kind::Player, State::BehindRelay(IpAddr::V4(relay)), 2),
                session_text(Kind::Unconfirmed, State::Paused, 0),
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
            is_on: true,
        };
        let mut hidden = sighting([198, 51, 100, 7], None);
        hidden.hidden_by = Some(rule);
        let sightings = Sightings {
            rows: vec![shown, hidden],
            devices: vec![DeviceSighting {
                device: Device {
                    address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 17)),
                    hardware: [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03],
                },
                maker: Some(Sourced {
                    value: "Intel Corporate".to_owned(),
                    source: value_source(),
                }),
            }],
            is_measured: false,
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
            &Locations::default(),
            SightingsLayout::Watch,
            None,
            None,
        );
        for expected in [
            "Country  City               Address",
            "Device 192.168.1.17, Intel Corporate, from RDAP, ",
            "Helsinki, Uusimaa",
            "48 B, 1 packet",
            "Hosting, Cloudflare",
            "Friend",
            "Unmeasured",
            "1 hidden\n",
            "198.51.100.7     Hosting, Cloudflare, hidden by rule 1: address 198.51.100.7\n",
            "Storage: Another Sniffer is using your storage. Close it and try again.\n",
            "Storage: Sniffer couldn't use its storage: disk I/O error\n",
            "Lookups\n  74.125.250.129  Cloudflare  dns.google, verified\n",
        ] {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
        assert!(!text.contains("Label: 74.125.250.129"));
    }

    #[test]
    fn says_nothing_when_there_are_no_typed_rows() {
        assert_eq!(classification_rows(&Sightings::default()), "");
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
            &Locations::default(),
            SightingsLayout::Watch,
            None,
            None,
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
            &Locations::default(),
            SightingsLayout::Watch,
            None,
            None,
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
        let details = super::peer_details(&row, None);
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
            &Locations::built_in(),
            SightingsLayout::Watch,
            None,
            None,
        );
        assert!(text.contains("Hosting, Cloudflare (tunnel)"), "{text}");
        let plain = render(
            &capture(),
            &Sightings {
                rows: vec![sighting([74, 125, 250, 129], None)],
                ..Sightings::default()
            },
            now(),
            &Locations::built_in(),
            SightingsLayout::Watch,
            None,
            None,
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
        let details = super::peer_details(&relay, None);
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
            &Locations::built_in(),
            SightingsLayout::Watch,
            None,
            None,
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
            &Locations::built_in(),
            SightingsLayout::Watch,
            None,
            None,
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
            &Locations::default(),
            SightingsLayout::Watch,
            None,
            None,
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
            is_measured: true,
            ..Sightings::default()
        };
        let text = render(
            &capture(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Watch,
            None,
            None,
        );
        assert!(
            text.lines()
                .any(|line| line.contains("8.8.8.8") && line.ends_with("New      Unknown")),
            "{text}"
        );
    }

    #[test]
    fn shows_a_peers_country_and_network_from_the_locations_it_is_given() {
        let sightings = Sightings {
            rows: vec![sighting([74, 125, 250, 129], Some("Google LLC"))],
            ..Sightings::default()
        };
        let text = render(
            &capture(),
            &sightings,
            now(),
            &Locations::built_in(),
            SightingsLayout::Watch,
            None,
            None,
        );
        let row = text
            .lines()
            .find(|line| line.contains("74.125.250.129"))
            .expect("a peer row");
        assert!(row.starts_with("US"), "{row}");
        assert!(row.contains("Google LLC (AS15169)"), "{row}");
        let unknown = render(
            &capture(),
            &sightings,
            now(),
            &Locations::default(),
            SightingsLayout::Watch,
            None,
            None,
        );
        let row = unknown
            .lines()
            .find(|line| line.contains("74.125.250.129"))
            .expect("a peer row");
        assert!(row.starts_with("Unknown"), "{row}");
        assert!(!row.contains("AS15169"), "{row}");
    }
}
