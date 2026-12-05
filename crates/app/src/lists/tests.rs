use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc::{RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex, mpsc};
use std::{slice, thread};

use crate::testing::fixed;
use proptest::prelude::*;

use sniffer_engine::VariantArray as _;
use sniffer_engine::adapter::Adapter;
use sniffer_engine::block::Subnet;
use sniffer_engine::hiding::{Protocol, RuleKind, Target};
use sniffer_engine::http::HttpsAddress;
use sniffer_engine::lists::KnownDigests;
use sniffer_engine::lists::ip_types::IpType;
use sniffer_engine::local_time::ScriptedZoneClock;
use sniffer_engine::location::{AsNumber, Country};
use sniffer_engine::lookups::ScriptedSystem;
use sniffer_engine::message::Message;
use sniffer_engine::network::{Hold, NO_SERVER, ScriptedNetwork};
use sniffer_engine::service::Cause;
use sniffer_engine::sniffer::{Need, Parts, Readiness, Why};
use sniffer_engine::source::built_at;
use sniffer_engine::storage::refuse_rule;
use sniffer_engine::text::rfc3339;

use sniffer_engine::capture::Observation;
use sniffer_engine::datagram::{Datagram, Ports};

use super::hiding::{confirmed, parsed_target};
use crate::command::tests::reference;
use crate::command::{CONFIRM_FLAG, CommandFailure};
use crate::testing::{
    self, Opening, Outcome, TestCapture, ZONED_CITIES, fresh, is_always_interrupted, kept,
    kept_with, now, pages_serving, run_creating, run_creating_with, run_without_engine,
    served_network, wi_fi,
};
use crate::wording::TYPES_COMMAND;
use crate::{command, waiting};
use sniffer_engine::folders::FolderError;
use sniffer_engine::testing::{PATIENCE, Scratch, waiting_for};

const MOBILE_ADDRESS: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 160);
const MOBILE_NAME: &str = "109.56.0.1.mobile.3.dk";

type Seen = Arc<Mutex<Vec<(Result<(), RecvTimeoutError>, Result<(), TryRecvError>)>>>;

fn zoned(root: Scratch) -> impl Fn() -> Parts + Send + 'static {
    move || {
        testing::TestEngine::default()
            .keeping(&root)
            .watching(ScriptedNetwork::serving(pages_serving(ZONED_CITIES)))
            .zoning(
                ScriptedZoneClock::default()
                    .keeping("America/Chicago", -360)
                    .keeping("America/Denver", -420),
            )
            .capturing(TestCapture::with(Vec::new(), Opening::Delivers(Vec::new())))
            .parts()
    }
}

fn served() -> impl Fn() -> Parts + Send + 'static {
    kept(fresh(), Vec::new(), Vec::new())
}

fn file_names(root: &Scratch) -> Vec<String> {
    let mut folders = vec![root.folders().local().to_path_buf()];
    let mut names = Vec::new();
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
            if entry.path().is_dir() {
                folders.push(entry.path());
            } else {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    names
}

fn show_every_place(root: &Scratch) {
    for setting in ["columns.city", "columns.region", "columns.zone"] {
        let outcome = run_creating(
            &["set", setting, "on"],
            kept(root.clone(), Vec::new(), Vec::new()),
            "",
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
    }
}

fn lists_downloaded(root: &Scratch, adapters: Vec<Adapter>) {
    let outcome = run_creating(&["lists"], kept(root.clone(), adapters, Vec::new()), "");
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
}

fn released_when_waiting_for_the_lists(
    entered: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
    opened: &Arc<Mutex<mpsc::Receiver<()>>>,
) -> (impl Fn() -> bool + Send + Sync + 'static, Seen) {
    let seen = Seen::default();
    let record = Arc::clone(&seen);
    let shared_opened = Arc::clone(opened);
    let entered_slot = Mutex::new(entered);
    let release_slot = Mutex::new(Some(release));
    let is_interrupted = move || {
        if waiting_for() == Some(Need::Lists)
            && let Some(taken_release) = release_slot.lock().expect("the release").take()
        {
            record.lock().expect("the record").push((
                entered_slot
                    .lock()
                    .expect("the entry")
                    .recv_timeout(PATIENCE),
                shared_opened.lock().expect("the opening").try_recv(),
            ));
            taken_release.send(()).unwrap_or_default();
        }
        false
    };
    (is_interrupted, seen)
}

#[test]
fn types_waits_for_the_lists_before_it_starts_capturing() {
    let root = fresh();
    let (held, entered, release) = held_root();
    let (opened_sender, opened) = mpsc::channel();
    let shared_opened = Arc::new(Mutex::new(opened));
    let parts = move || {
        testing::TestEngine::default()
            .keeping(&root)
            .watching(held.clone())
            .capturing(TestCapture {
                opening_reporter: Some(Arc::new(Mutex::new(opened_sender.clone()))),
                ..TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
            })
            .parts()
    };
    let (is_interrupted, seen) =
        released_when_waiting_for_the_lists(entered, release, &shared_opened);
    let outcome = run_creating_with(
        &["types", "--for", "1", "--hide-address", "9.9.9.9"],
        parts,
        "",
        is_interrupted,
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    assert_eq!(
        *seen.lock().expect("the record"),
        vec![(Ok(()), Err(TryRecvError::Empty))],
        "the lists start was held and the capture hadn't opened when types waited for the lists"
    );
    assert_eq!(
        shared_opened.lock().expect("the opening").try_recv(),
        Ok(()),
        "the capture starts after the lists start"
    );
}

fn peer_datagram() -> Observation {
    Observation::Datagram(Datagram {
        ports: Ports {
            local: 6672,
            remote: 6672,
        },
        local: Ipv4Addr::new(192, 168, 137, 23).into(),
        sender_hardware: Some([0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03]),
        time: now(),
        ..Datagram::sample(Ipv4Addr::new(1, 2, 3, 4).into())
    })
}

fn held_root() -> (ScriptedNetwork, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (hold, entered, release) = Hold::new();
    (
        ScriptedNetwork::refusing(NO_SERVER).holding("lists", hold),
        entered,
        release,
    )
}

#[test]
fn watch_reads_the_cached_lists_before_its_first_frame() {
    let root = fresh();
    show_every_place(&root);
    lists_downloaded(&root, vec![wi_fi()]);
    let (held, entered, release) = held_root();
    let (opened_sender, opened) = mpsc::channel();
    let shared_opened = Arc::new(Mutex::new(opened));
    let parts = move || {
        testing::TestEngine::default()
            .keeping(&root)
            .watching(held.clone())
            .capturing(TestCapture {
                opening_reporter: Some(Arc::new(Mutex::new(opened_sender.clone()))),
                ..TestCapture::with(vec![wi_fi()], Opening::Delivers(vec![peer_datagram()]))
            })
            .parts()
    };
    let (is_interrupted, seen) =
        released_when_waiting_for_the_lists(entered, release, &shared_opened);
    let outcome = run_creating_with(
        &["watch", "--columns", "all", "--for", "1"],
        parts,
        "",
        is_interrupted,
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    assert_eq!(
        *seen.lock().expect("the record"),
        vec![(Ok(()), Ok(()))],
        "the capture started while the lists start was held, before watch waited for the lists"
    );
    let first = outcome.output.split("\n\n").next().expect("a frame");
    for expected in [
        "Helsinki, Uusimaa",
        "Device 192.168.137.23, Nokia Shanghai Bell Co., Ltd.",
    ] {
        assert!(first.contains(expected), "{first}");
    }
}

#[test]
fn says_no_watch_problem_when_the_served_network_watches_reach() {
    let root = fresh();
    let outcome = run_creating(&["lists"], kept(root, Vec::new(), Vec::new()), "");
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    assert!(
        !outcome.output.contains("couldn't watch"),
        "{}",
        outcome.output
    );
}

#[test]
fn details_reads_the_cached_lists_before_it_names_a_place() {
    let root = fresh();
    show_every_place(&root);
    lists_downloaded(&root, Vec::new());
    let (held, entered, release) = held_root();
    let parts = move || {
        testing::TestEngine::default()
            .keeping(&root)
            .watching(held.clone())
            .capturing(TestCapture::with(vec![], Opening::Panics))
            .parts()
    };
    let (_opener, opened) = mpsc::channel();
    let (is_interrupted, seen) =
        released_when_waiting_for_the_lists(entered, release, &Arc::new(Mutex::new(opened)));
    let outcome = run_creating_with(&["details", "1.2.3.4"], parts, "", is_interrupted);
    assert_eq!(
        *seen.lock().expect("the record"),
        vec![(Ok(()), Err(TryRecvError::Empty))],
        "details waited for the lists while the lists start was held"
    );
    assert!(
        outcome
            .output
            .contains("Region and city     Helsinki, Uusimaa"),
        "{}",
        outcome.output
    );
}

#[test]
fn names_the_zone_and_the_local_time_of_two_cities_and_none_for_a_city_without_a_point() {
    let root = fresh();
    show_every_place(&root);
    let listed = run_creating(&["lists"], zoned(root.clone()), "");
    assert_eq!(listed.code, 0, "{}", listed.errors);
    for (address, city, zone, local) in [
        (
            "5.6.7.8",
            "Dallas, Texas",
            "America/Chicago",
            "Saturday 06:00, UTC-6",
        ),
        (
            "9.10.11.12",
            "Denver, Colorado",
            "America/Denver",
            "Saturday 05:00, UTC-7",
        ),
    ] {
        let details = run_creating(&["details", address], zoned(root.clone()), "");
        assert!(
            details.output.contains(&format!(
                "  Region and city     {city}\n  Time zone           {zone}, from GeoNames cities5000, 2026-11-15\n  Local time          {local}, from Windows' time zone rules\n"
            )),
            "{}",
            details.output
        );
        let peer = run_creating(&["peer", "--peer", address], zoned(root.clone()), "");
        let lines: Vec<&str> = peer.output.lines().collect();
        for line in [
            format!("Time zone: {zone}, from GeoNames cities5000, 2026-11-15"),
            format!("Local time: {local}, from Windows' time zone rules"),
        ] {
            assert!(lines.contains(&line.as_str()), "{line}\n{}", peer.output);
        }
    }
    let details = run_creating(&["details", "13.14.15.16"], zoned(root.clone()), "");
    assert!(
        details.output.contains(
            "  Region and city     Helsinki, Uusimaa\n  Time zone           Unknown\n  Local time          Unknown\n"
        ),
        "{}",
        details.output
    );
    let peer = run_creating(&["peer", "--peer", "13.14.15.16"], zoned(root), "");
    assert!(
        peer.output
            .lines()
            .any(|line| line.starts_with("Region and city: Helsinki, Uusimaa, from ")),
        "{}",
        peer.output
    );
    assert!(
        !peer
            .output
            .lines()
            .any(|line| line.starts_with("Time zone") || line.starts_with("Local time")),
        "{}",
        peer.output
    );
}

#[test]
fn types_each_address_from_the_lists_it_kept() {
    let root = fresh();
    lists_downloaded(&root, Vec::new());
    let outcome = run_creating(
        &[
            "type",
            "173.245.48.1",
            "192.168.1.1",
            "8.8.8.8",
            "2001:db8::1",
            "104.28.0.5",
        ],
        kept(root.clone(), Vec::new(), Vec::new()),
        "",
    );
    assert_eq!(
        outcome.output,
        "173.245.48.1  Hosting, Cloudflare\n192.168.1.1   Local, IANA\n8.8.8.8       Hosting, Google AS15169\n2001:db8::1   Local, IANA\n104.28.0.5    Hosting, Cloudflare AS13335\n"
    );
    let typed = run_creating(
        &["type", "173.245.48.1", "--json"],
        kept(root, Vec::new(), Vec::new()),
        "",
    );
    assert_eq!((typed.code, typed.errors.as_str()), (0, ""));
    assert_eq!(
        typed.output,
        [
            "{\"peers\":[{\"address\":\"173.245.48.1\",\"country\":null,\"country_source\":null,\"country_source_date\":null,\"sent_bytes\":null,\"sent_packets\":null,\"sent_smallest_packet\":null,\"sent_largest_packet\":null,\"sent_rate_packets\":null,\"sent_rate_bytes\":null,\"sent_packets_peak\":null,\"sent_packets_peak_bytes\":null,\"sent_packets_peak_at\":null,\"sent_bytes_peak_packets\":null,\"sent_bytes_peak\":null,\"sent_bytes_peak_at\":null,\"received_bytes\":null,\"received_packets\":null,\"received_smallest_packet\":null,\"received_largest_packet\":null,\"received_rate_packets\":null,\"received_rate_bytes\":null,\"received_packets_peak\":null,\"received_packets_peak_bytes\":null,\"received_packets_peak_at\":null,\"received_bytes_peak_packets\":null,\"received_bytes_peak\":null,\"received_bytes_peak_at\":null,\"remote_ports_first\":null,\"remote_ports_last\":null,\"remote_ports_between\":null,\"remote_ports_has_more\":null,\"remote_ports_changes\":null,\"local_ports_first\":null,\"local_ports_last\":null,\"local_ports_between\":null,\"local_ports_has_more\":null,\"local_ports_changes\":null,\"received_gap_count\":null,\"received_gap_smallest\":null,\"received_gap_lower_quartile\":null,\"received_gap_median\":null,\"received_gap_upper_quartile\":null,\"received_gap_largest\":null,\"hop_limit\":null,\"hops\":null,\"hops_changes\":null,\"last_packet\":null,\"region\":null,\"city\":null,\"place_source\":null,\"place_source_date\":null,\"network_number\":13335,\"network_name\":\"Cloudflare, Inc.\",\"network_source\":\"ip-location-db origin-asn\",\"network_source_date\":\"",
            &rfc3339(built_at()),
            "\",\"type\":\"hosting\",\"matched_kind\":\"list\",\"matched_name\":\"Cloudflare\",\"matched_network\":null,\"is_type_stale\":false,\"is_provisional\":false,\"classification_source\":\"Cloudflare cloudflare\",\"classification_source_date\":\"2026-11-07T12:00:00Z\",\"organization\":null,\"organization_source\":null,\"organization_source_date\":null,\"hostname\":null,\"is_hostname_verified\":null,\"hostname_source\":null,\"hostname_source_date\":null,\"label\":null,\"owner\":\"unlisted\",\"process\":null,\"session_kind\":null,\"session_state\":null,\"session_rejoins\":null,\"session_first_seen\":null,\"session_last_seen\":null,\"session_last_rejoin\":null,\"session_stayed_seconds\":null,\"note\":null,\"seen_before\":null}]}\n",
        ]
        .concat()
    );
    reference::assert_documented_with_rows("type", &typed.output, &["peers"]);
    for (arguments, error) in [
        (
            vec!["type"],
            "type takes at least one IPv4 or IPv6 address.",
        ),
        (
            vec!["type", "nowhere"],
            "nowhere is not an IPv4 or IPv6 address.",
        ),
        (
            vec!["types"],
            "types needs --for N, the seconds to capture.",
        ),
    ] {
        let refused_outcome = run_without_engine(&arguments);
        assert_eq!(refused_outcome.code, 2, "{arguments:?}");
        assert!(
            refused_outcome.errors.starts_with(error),
            "{}",
            refused_outcome.errors
        );
    }
}

#[test]
fn starts_every_type_column_after_the_longest_address() {
    let root = fresh();
    lists_downloaded(&root, Vec::new());
    let addresses = ["173.245.48.1", "2001:4860:4860::8888", "8.8.8.8"];
    let outcome = run_creating(
        &["type", "173.245.48.1", "2001:4860:4860::8888", "8.8.8.8"],
        kept(root, Vec::new(), Vec::new()),
        "",
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    let longest = addresses
        .iter()
        .map(|address| address.len())
        .max()
        .expect("an address");
    assert_eq!(
        outcome.output.lines().count(),
        addresses.len(),
        "{}",
        outcome.output
    );
    for (line, address) in outcome.output.lines().zip(addresses) {
        let padded = format!("{address:<longest$}");
        let rest = line
            .strip_prefix(&padded)
            .expect("the address padded to the longest");
        assert!(rest.starts_with("  "), "{line}");
        assert_ne!(rest.chars().nth(2), Some(' '), "{line}");
    }
}

#[test]
fn types_a_mobile_address_from_the_lookups_it_asks() {
    let root = fresh();
    lists_downloaded(&root, Vec::new());
    let outcome = run_creating(
        &["type", "81.2.69.160"],
        kept_with(
            root,
            Vec::new(),
            Vec::new(),
            ScriptedSystem::default()
                .pointing(IpAddr::V4(MOBILE_ADDRESS), &[MOBILE_NAME])
                .addressing(MOBILE_NAME, &[IpAddr::V4(MOBILE_ADDRESS)]),
        ),
        "",
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    assert_eq!(
        outcome.output,
        "81.2.69.160  Mobile, reverse DNS (location unreliable)\n"
    );
}

#[test]
fn shows_each_peers_city_and_each_local_devices_maker() {
    let root = fresh();
    show_every_place(&root);
    lists_downloaded(&root, vec![wi_fi()]);
    let from = |local: [u8; 4], hardware: [u8; 6], remote: [u8; 4]| {
        Observation::Datagram(Datagram {
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            local: Ipv4Addr::from(local).into(),
            sender_hardware: Some(hardware),
            time: now(),
            ..Datagram::sample(Ipv4Addr::from(remote).into())
        })
    };
    let outcome = run_creating(
        &["watch", "--columns", "all", "--for", "1"],
        kept(
            root,
            vec![wi_fi()],
            vec![
                from(
                    [192, 168, 137, 23],
                    [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03],
                    [1, 2, 3, 4],
                ),
                from(
                    [192, 168, 137, 50],
                    [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                    [9, 9, 9, 9],
                ),
            ],
        ),
        "",
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    for expected in [
        "Country  City",
        "Helsinki, Uusimaa",
        "Device 192.168.137.23, Nokia Shanghai Bell Co., Ltd., from IEEE ieee-oui, ",
        "Device 192.168.137.50\n",
    ] {
        assert!(outcome.output.contains(expected), "{}", outcome.output);
    }
}

#[test]
fn types_every_peer_of_a_capture() {
    let root = fresh();
    lists_downloaded(&root, Vec::new());
    let peer = Observation::Datagram(Datagram {
        time: now(),
        ..Datagram::sample(Ipv4Addr::new(173, 245, 48, 1).into())
    });
    let outcome = run_creating(
        &["types", "--for", "1"],
        kept(root.clone(), vec![wi_fi()], vec![peer.clone()]),
        "",
    );
    assert_eq!(outcome.code, 0);
    assert!(
        outcome.output.contains("\n1 peer\n")
            && outcome
                .output
                .ends_with("\n173.245.48.1  Hosting, Cloudflare\n"),
        "{}",
        outcome.output
    );
    let typed = run_creating(
        &["types", "--for", "1", "--json"],
        kept(root.clone(), vec![wi_fi()], vec![peer]),
        "",
    );
    assert_eq!((typed.code, typed.errors.as_str()), (0, ""));
    assert_eq!(
        typed.output,
        [
            "{\"capture\":{\"npcap\":\"ready\",\"npcap_version\":\"1.86\",\"npcap_access\":\"standard_user\",\"adapter\":{\"id\":\"{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}\",\"name\":\"Intel(R) Wi-Fi 6 AX201 160MHz\",\"network\":\"192.168.1.0/24\",\"origin\":\"this-pc\"},\"mirroring\":\"off\",\"device\":\"all\",\"process\":null,\"state\":\"capturing\",\"peers\":1,\"other_devices\":0,\"other_processes\":0,\"packets_before_console_sent\":0,\"addresses_before_console_sent\":0,\"left_out\":0,\"unread_ipv6\":0,\"unread_teredo\":0,\"lines\":[\"Npcap 1.86, captures as a standard user\",\"Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24\",\"No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile hotspot or Internet Connection Sharing in Windows for a console.\",\"Capturing, run 1\",\"1 peer\"]},\"peers\":[{\"address\":\"173.245.48.1\",\"country\":null,\"country_source\":null,\"country_source_date\":null,\"sent_bytes\":100,\"sent_packets\":1,\"sent_smallest_packet\":100,\"sent_largest_packet\":100,\"sent_rate_packets\":1,\"sent_rate_bytes\":100,\"sent_packets_peak\":1,\"sent_packets_peak_bytes\":100,\"sent_packets_peak_at\":\"2026-11-07T12:00:00Z\",\"sent_bytes_peak_packets\":1,\"sent_bytes_peak\":100,\"sent_bytes_peak_at\":\"2026-11-07T12:00:00Z\",\"received_bytes\":0,\"received_packets\":0,\"received_smallest_packet\":null,\"received_largest_packet\":null,\"received_rate_packets\":0,\"received_rate_bytes\":0,\"received_packets_peak\":null,\"received_packets_peak_bytes\":null,\"received_packets_peak_at\":null,\"received_bytes_peak_packets\":null,\"received_bytes_peak\":null,\"received_bytes_peak_at\":null,\"remote_ports_first\":3074,\"remote_ports_last\":3074,\"remote_ports_between\":\"\",\"remote_ports_has_more\":false,\"remote_ports_changes\":0,\"local_ports_first\":3074,\"local_ports_last\":3074,\"local_ports_between\":\"\",\"local_ports_has_more\":false,\"local_ports_changes\":0,\"received_gap_count\":null,\"received_gap_smallest\":null,\"received_gap_lower_quartile\":null,\"received_gap_median\":null,\"received_gap_upper_quartile\":null,\"received_gap_largest\":null,\"hop_limit\":null,\"hops\":null,\"hops_changes\":null,\"last_packet\":\"2026-11-07T12:00:00Z\",\"region\":null,\"city\":null,\"place_source\":null,\"place_source_date\":null,\"network_number\":13335,\"network_name\":\"Cloudflare, Inc.\",\"network_source\":\"ip-location-db origin-asn\",\"network_source_date\":\"",
            &rfc3339(built_at()),
            "\",\"type\":\"hosting\",\"matched_kind\":\"list\",\"matched_name\":\"Cloudflare\",\"matched_network\":null,\"is_type_stale\":false,\"is_provisional\":false,\"classification_source\":\"Cloudflare cloudflare\",\"classification_source_date\":\"2026-11-07T12:00:00Z\",\"organization\":null,\"organization_source\":null,\"organization_source_date\":null,\"hostname\":null,\"is_hostname_verified\":null,\"hostname_source\":null,\"hostname_source_date\":null,\"label\":null,\"owner\":\"unlisted\",\"process\":null,\"session_kind\":null,\"session_state\":null,\"session_rejoins\":null,\"session_first_seen\":null,\"session_last_seen\":null,\"session_last_rejoin\":null,\"session_stayed_seconds\":null,\"note\":null,\"seen_before\":null}]}\n",
        ]
        .concat()
    );
    reference::assert_documented_with_rows("types", &typed.output, &["peers"]);
    let unable = run_creating(
        &["types", "--for", "60"],
        kept(root, Vec::new(), Vec::new()),
        "",
    );
    assert_eq!(unable.code, 1);
    assert!(
        unable
            .output
            .contains("No console adapter and no internet connection"),
        "{}",
        unable.output
    );
}

#[test]
fn says_when_the_capture_service_stops_like_watch() {
    let outcome = run_creating(
        &["types", "--for", "1"],
        || testing::engine(TestCapture::with(vec![wi_fi()], Opening::Panics)).parts(),
        "",
    );
    assert_eq!(
        (outcome.code, outcome.errors.as_str()),
        (
            1,
            "Sniffer's capturing service stopped: the capture can't open\n"
        )
    );
}

#[test]
fn says_when_the_capture_stops_after_it_starts() {
    let (release, gate) = mpsc::channel();
    let shared_gate = Arc::new(Mutex::new(gate));
    let (opened_sender, opened) = mpsc::channel();
    let parts = move || {
        testing::engine(TestCapture {
            opening_reporter: Some(Arc::new(Mutex::new(opened_sender.clone()))),
            opening_gate: Some(Arc::clone(&shared_gate)),
            ..TestCapture::with(vec![wi_fi()], Opening::Panics)
        })
        .parts()
    };
    let runner = thread::spawn(move || run_creating(&["types", "--for", "1"], parts, ""));
    opened.recv_timeout(PATIENCE).expect("the capture starts");
    release.send(()).expect("the capture continues");
    let outcome = runner.join().expect("the command ends");
    assert_eq!(
        (outcome.code, outcome.errors.as_str()),
        (
            1,
            "Sniffer's capturing service stopped: the capture can't open\n"
        )
    );
}

fn datagram(remote: [u8; 4]) -> Observation {
    Observation::Datagram(Datagram {
        time: now(),
        ..Datagram::sample(Ipv4Addr::from(remote).into())
    })
}

#[test]
fn hides_peers_by_rule_and_still_counts_them() {
    let root = fresh();
    lists_downloaded(&root, Vec::new());
    let outcome = run_creating(
        &[
            "types",
            "--for",
            "1",
            "--hide-type",
            "hosting",
            "--hide-block",
            "4.2.2.0/24",
            "--hide-organization",
            "Example Hosting",
        ],
        kept(
            root,
            vec![wi_fi()],
            vec![
                datagram([173, 245, 48, 1]),
                datagram([4, 2, 2, 2]),
                datagram([9, 9, 9, 9]),
            ],
        ),
        "",
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    assert!(outcome.output.contains("\n3 peers\n"), "{}", outcome.output);
    for hidden in ["173.245.48.1", "4.2.2.2"] {
        assert_eq!(
            outcome.output.matches(hidden).count(),
            1,
            "{}",
            outcome.output
        );
    }
    assert!(
        outcome.output.ends_with(
            "9.9.9.9       Unknown (provisional)\n\
             2 hidden\n\
             173.245.48.1  Hosting, Cloudflare, hidden by rule 1: type Hosting\n\
             4.2.2.2       Unknown (provisional), hidden by rule 2: block 4.2.2.0/24\n"
        ),
        "{}",
        outcome.output
    );
}

#[test]
fn keeps_each_hide_rule_for_the_next_run() {
    let root = fresh();
    let run = |arguments: &[&str]| {
        run_creating(
            arguments,
            kept(root.clone(), vec![wi_fi()], vec![datagram([9, 9, 9, 9])]),
            "",
        )
    };
    assert_eq!(run(&["lists"]).code, 0);
    let hiding = ["types", "--for", "1", "--hide-address", "9.9.9.9"];
    for outcome in [run(&hiding), run(&hiding), run(&["types", "--for", "1"])] {
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert!(
            outcome.output.ends_with(
                "1 hidden\n\
                 9.9.9.9  Unknown (provisional), hidden by rule 1: address 9.9.9.9\n"
            ),
            "{}",
            outcome.output
        );
    }
}

fn country_and_port_runs(root: &Scratch) -> impl Fn(&[&str]) -> Outcome + '_ {
    move |arguments| {
        run_creating(
            arguments,
            kept(
                root.clone(),
                vec![wi_fi()],
                vec![peer_datagram(), datagram([9, 9, 9, 9])],
            ),
            "",
        )
    }
}

fn hidden_by_country_and_port(run: &impl Fn(&[&str]) -> Outcome) -> Outcome {
    let listed = run(&["lists"]);
    assert_eq!(listed.code, 0, "{}", listed.errors);
    run(&[
        "types",
        "--for",
        "1",
        "--hide-country",
        "fi",
        "--hide-port",
        "3074/udp",
    ])
}

#[test]
fn hides_peers_by_country_and_by_port() {
    let root = fresh();
    let hiding = hidden_by_country_and_port(&country_and_port_runs(&root));
    assert_eq!(hiding.code, 0, "{}", hiding.errors);
    assert!(hiding.output.contains("\n2 hidden\n"), "{}", hiding.output);
    assert!(
        hiding.output.contains("hidden by rule 1: country Finland"),
        "{}",
        hiding.output
    );
    assert!(
        hiding.output.contains("hidden by rule 2: port 3074/udp"),
        "{}",
        hiding.output
    );
}

#[test]
fn keeps_the_country_and_port_rules_for_the_next_run() {
    let root = fresh();
    let run = country_and_port_runs(&root);
    let hiding = hidden_by_country_and_port(&run);
    let kept_for_next_run = run(&["types", "--for", "1"]);
    assert_eq!(kept_for_next_run.output, hiding.output);
}

#[test]
fn lists_the_kept_rules_as_text_and_as_json() {
    let root = fresh();
    let run = country_and_port_runs(&root);
    hidden_by_country_and_port(&run);
    let listed = run(&["rules"]);
    assert_eq!(listed.code, 0, "{}", listed.errors);
    assert_eq!(
        listed.output,
        "rule 1: country Finland\nrule 2: port 3074/udp\n"
    );
    let listed_json = run(&["rules", "--json"]);
    assert_eq!(
        (listed_json.code, listed_json.output.as_str()),
        (
            0,
            "{\"rules\":[{\"rule\":1,\"kind\":\"country\",\"pattern\":\"FI\",\"is_on\":true},{\"rule\":2,\"kind\":\"port\",\"pattern\":\"3074/udp\",\"is_on\":true}]}\n"
        )
    );
    reference::assert_documented("rules", &listed_json.output);
}

#[test]
fn removes_each_kept_rule_so_it_hides_no_peer_from_then_on() {
    let root = fresh();
    let run = country_and_port_runs(&root);
    hidden_by_country_and_port(&run);
    let removed = run(&["unhide", "country", "FI"]);
    assert_eq!(removed.code, 0, "{}", removed.errors);
    assert_eq!(
        removed.output,
        "The rule for country Finland hides no peer from now on.\n"
    );
    let after = run(&["types", "--for", "1"]);
    assert!(after.output.contains("\n1 hidden\n"), "{}", after.output);
    assert!(
        !after.output.contains("country Finland"),
        "{}",
        after.output
    );
    let removed_json = run(&["unhide", "port", "3074/udp", "--json"]);
    assert_eq!(
        (removed_json.code, removed_json.output.as_str()),
        (0, "{\"kind\":\"port\",\"pattern\":\"3074/udp\"}\n")
    );
    reference::assert_documented("unhide", &removed_json.output);
    let last = run(&["types", "--for", "1"]);
    assert!(!last.output.contains("hidden"), "{}", last.output);
    let removed_again = run(&["unhide", "port", "3074/udp"]);
    assert_eq!(removed_again.code, 1, "{}", removed_again.output);
    assert_eq!(run(&["rules"]).output, "No hide rules are kept.\n");
}

#[test]
fn refuses_an_option_rules_does_not_take() {
    let refused = run_without_engine(&["rules", "--for", "1"]);
    assert_eq!(refused.code, 2);
    assert!(refused.errors.contains("--for"), "{}", refused.errors);
}

#[test]
fn refuses_a_country_or_port_rule_it_cannot_read() {
    for (option, given, expects) in [
        (
            "--hide-country",
            "Finland",
            "a two-letter country code like FI",
        ),
        ("--hide-port", "70000", "a port from 0 to 65535"),
        ("--hide-port", "3074/icmp", "a port from 0 to 65535"),
    ] {
        let refused = run_creating(&["types", "--for", "1", option, given], served(), "");
        assert_eq!(refused.code, 2, "{option} {given}");
        assert!(
            refused
                .errors
                .starts_with(&format!("{option} takes {expects}")),
            "{}",
            refused.errors
        );
    }
}

#[test]
fn a_refused_types_command_keeps_no_hide_rule() {
    let root = fresh();
    let run = |arguments: &[&str]| {
        run_creating(arguments, kept(root.clone(), Vec::new(), Vec::new()), "")
    };
    let refused = run(&[
        "types",
        "--for",
        "0",
        "--hide-address",
        "9.9.9.9",
        "--hide-network",
        "AS32590",
    ]);
    assert_eq!(refused.code, 2, "{}", refused.errors);
    assert!(
        refused.errors.contains("add network:AS32590 to --confirm."),
        "{}",
        refused.errors
    );
    let unhidden = run(&["unhide", "address", "9.9.9.9"]);
    assert_eq!(
        unhidden.errors, "No kept hide rule hides address 9.9.9.9.\n",
        "the refused command kept its first rule: {}",
        unhidden.output
    );
    let stray = run(&[
        "types",
        "--for",
        "0",
        "--hide-address",
        "1.1.1.1",
        "--confirm",
        "address:1.1.1.1",
    ]);
    assert_eq!(stray.code, 2, "{}", stray.errors);
    let unhidden_unkept = run(&["unhide", "address", "1.1.1.1"]);
    assert_eq!(
        unhidden_unkept.errors, "No kept hide rule hides address 1.1.1.1.\n",
        "the refused command kept its rule: {}",
        unhidden_unkept.output
    );
}

#[test]
fn a_types_command_that_cannot_save_every_rule_saves_none() {
    let root = fresh();
    let run = |arguments: &[&str]| {
        run_creating(arguments, kept(root.clone(), Vec::new(), Vec::new()), "")
    };
    assert_eq!(run(&["lists"]).code, 0);
    assert_eq!(refuse_rule(&root.folders(), "203.0.113.9"), Ok(()));
    let refused = run(&[
        "types",
        "--for",
        "0",
        "--hide-type",
        "hosting",
        "--hide-address",
        "203.0.113.9",
    ]);
    assert_eq!(refused.code, 1, "{}", refused.errors);
    assert_eq!(refused.errors, "That hide rule already exists.\n");
    let unhidden = run(&["unhide", "type", "hosting"]);
    assert_eq!(
        unhidden.errors, "No kept hide rule hides type Hosting.\n",
        "the refused command kept its first rule: {}",
        unhidden.output
    );
}

#[test]
fn saves_and_removes_an_ipv6_address_and_block_rule() {
    let root = fresh();
    let run = |arguments: &[&str]| {
        run_creating(arguments, kept(root.clone(), vec![wi_fi()], Vec::new()), "")
    };
    for (option, kind, given) in [
        ("--hide-address", "address", "2001:4860:4860::8888"),
        ("--hide-block", "block", "2001:4860::/32"),
    ] {
        let added = run(&["types", "--for", "1", option, given]);
        assert_eq!(added.code, 0, "{}", added.errors);
        let removed = run(&["unhide", kind, given]);
        assert_eq!(removed.code, 0, "{}", removed.errors);
        assert!(
            removed
                .output
                .contains(&format!("The rule for {kind} {given} hides no peer")),
            "{}",
            removed.output
        );
        assert_eq!(run(&["unhide", kind, given]).code, 1, "{kind} {given}");
    }
}

#[test]
fn warns_before_hiding_a_game_server_network_until_confirmed() {
    for (rule, confirmation, warning) in [
        (
            ["--hide-network", "AS32590"],
            "network:AS32590",
            "--hide-network AS32590 would hide Game server networks: Valve AS32590.",
        ),
        (
            ["--hide-type", "game-server"],
            "type:game-server",
            "--hide-type game-server would hide Game server networks: ",
        ),
    ] {
        let mut arguments = vec!["types", "--for", "0"];
        arguments.extend(rule);
        let warned = run_creating(&arguments, served(), "");
        assert_eq!(warned.code, 2, "{rule:?}");
        assert!(
            warned.errors.starts_with(warning)
                && warned
                    .errors
                    .contains(&format!("add {confirmation} to --confirm.")),
            "{}",
            warned.errors
        );
        arguments.extend(["--confirm", confirmation]);
        let confirmed = run_creating(&arguments, served(), "");
        assert_eq!(confirmed.code, 1, "{}", confirmed.errors);
        assert!(confirmed.errors.is_empty(), "{}", confirmed.errors);
    }
    let both = run_creating(
        &[
            "types",
            "--for",
            "0",
            "--hide-network",
            "AS32590",
            "--hide-type",
            "game-server",
            "--confirm",
            "type:game-server,network:AS32590",
        ],
        served(),
        "",
    );
    assert!(both.errors.is_empty(), "{}", both.errors);
    let named = run_creating(
        &[
            "types",
            "--for",
            "0",
            "--hide-type",
            "Game server",
            "--confirm",
            "type:Game server",
        ],
        served(),
        "",
    );
    assert_eq!((named.code, named.errors.as_str()), (1, ""));
    let unneeded = run_creating(
        &[
            "types",
            "--for",
            "0",
            "--hide-address",
            "1.1.1.1",
            "--confirm",
            "address:1.1.1.1",
        ],
        served(),
        "",
    );
    assert_eq!(unneeded.code, 2);
    assert!(
        unneeded
            .errors
            .starts_with("--confirm address:1.1.1.1 confirms no rule that warns."),
        "{}",
        unneeded.errors
    );
}

#[test]
fn refuses_each_hiding_rule_it_cannot_read() {
    for (rule, error) in [
        (
            ["--hide-address", "nowhere"],
            "--hide-address takes an IP address, not nowhere.",
        ),
        (
            ["--hide-block", "1.2.3.4/40"],
            "--hide-block takes an IP block like 203.0.113.0/24 or 2001:db8::/32, not 1.2.3.4/40.",
        ),
        (
            ["--hide-network", "ASX"],
            "--hide-network takes an AS number like AS64496, not ASX.",
        ),
        (
            ["--hide-organization", " "],
            "--hide-organization takes an organization's name, not  .",
        ),
        (
            ["--confirm", "nonsense"],
            "--confirm nonsense confirms no rule that warns.",
        ),
        (
            ["--hide-type", "robots"],
            "--hide-type takes one of local, game-server, relay, vpn, satellite, hosting, mobile, education, isp, unknown, not robots.",
        ),
    ] {
        let mut arguments = vec!["types", "--for", "0"];
        arguments.extend(rule);
        let refused = run_without_engine(&arguments);
        assert_eq!(refused.code, 2, "{rule:?}");
        assert!(refused.errors.starts_with(error), "{}", refused.errors);
    }
}

#[test]
fn reads_a_hidden_type_by_its_key_or_its_shown_name() {
    for (typed, ip_type) in [
        ("game-server", IpType::GameServer),
        ("Game server", IpType::GameServer),
        ("  vpn ", IpType::Vpn),
        ("ISP", IpType::Isp),
    ] {
        assert_eq!(
            parsed_target(RuleKind::Type, typed),
            Some(Target::Type(ip_type)),
            "{typed}"
        );
    }
    assert_eq!(parsed_target(RuleKind::Type, "robots"), None);
    assert_eq!(parsed_target(RuleKind::Network, "Game server"), None);
}

#[test]
fn reads_types_and_confirmations_through_one_grammar() {
    for typed in ["hosting", "Hosting"] {
        let accepted = run_creating(&["types", "--for", "0", "--hide-type", typed], served(), "");
        assert_eq!(accepted.code, 1, "{}", accepted.errors);
        assert!(accepted.errors.is_empty(), "{}", accepted.errors);
    }
    let confirmed = run_creating(
        &[
            "types",
            "--for",
            "0",
            "--hide-network",
            "32590",
            "--confirm",
            "network:AS32590",
        ],
        served(),
        "",
    );
    assert_eq!(confirmed.code, 1, "{}", confirmed.errors);
    assert!(confirmed.errors.is_empty(), "{}", confirmed.errors);
}

#[test]
fn names_unhide_when_the_rule_is_not_one() {
    let refused = run_creating(&["unhide", "address", "nowhere"], served(), "");
    assert_eq!(refused.code, 2);
    assert!(
        refused
            .errors
            .starts_with("unhide address takes an IP address, not nowhere."),
        "{}",
        refused.errors
    );
}

#[test]
fn warns_before_hiding_a_game_server_address_block_or_organization_until_confirmed() {
    for (rule, confirmation, warning) in [
        (
            ["--hide-address", "155.133.224.10"],
            "address:155.133.224.10",
            "--hide-address 155.133.224.10 would hide Game server networks: Valve AS32590.",
        ),
        (
            ["--hide-block", "155.133.224.0/24"],
            "block:155.133.224.0/24",
            "--hide-block 155.133.224.0/24 would hide Game server networks: Valve AS32590.",
        ),
        (
            ["--hide-organization", "Valve"],
            "organization:Valve",
            "--hide-organization Valve would hide Game server networks: Valve AS32590.",
        ),
        (
            ["--hide-organization", "Valve Corporation"],
            "organization:Valve Corporation",
            "--hide-organization Valve Corporation would hide Game server networks: Valve AS32590.",
        ),
    ] {
        let mut arguments = vec!["types", "--for", "0"];
        arguments.extend(rule);
        let warned = run_creating(&arguments, served(), "");
        assert_eq!(warned.code, 2, "{rule:?}");
        assert!(
            warned.errors.starts_with(warning)
                && warned
                    .errors
                    .contains(&format!("add {confirmation} to --confirm.")),
            "{}",
            warned.errors
        );
        arguments.extend(["--confirm", confirmation]);
        let confirmed = run_creating(&arguments, served(), "");
        assert_eq!(confirmed.code, 1, "{}", confirmed.errors);
        assert!(confirmed.errors.is_empty(), "{}", confirmed.errors);
    }
}

#[test]
fn prints_every_list_with_its_age_records_and_last_error() {
    let outcome = run_creating(&["lists"], served(), "");
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    let lines: Vec<&str> = outcome.output.lines().collect();
    assert!(
        lines.iter().any(|line| line.starts_with("cloudflare ")
            && line.contains("Updated ")
            && line.contains("  4")),
        "{}",
        outcome.output
    );
    assert!(
        lines.iter().any(|line| line.starts_with("nordvpn ")
            && line.contains("Not downloaded yet")
            && line.ends_with("the server answered 404")),
        "{}",
        outcome.output
    );
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("iana ") && line.contains("Built in")),
        "{}",
        outcome.output
    );
    assert!(
        outcome
            .output
            .contains("\nCredits\n\ngluetun:\nMIT License\n\nCopyright (c) 2026 Quentin McGaw\n"),
        "{}",
        outcome.output
    );
    assert!(
        outcome.output.contains("\n\nbrianhama:\nMIT License\n"),
        "{}",
        outcome.output
    );
    assert!(
        outcome
            .output
            .contains("DB-IP:\nIP Geolocation by DB-IP, https://db-ip.com, under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/."),
        "{}",
        outcome.output
    );
}

#[test]
fn tries_a_list_once_from_another_address_and_keeps_nothing() {
    let parts = served();
    let refused = run_creating(
        &[
            "lists",
            "--try",
            "cloudflare",
            "--from",
            "https://example.com/page",
        ],
        parts,
        "",
    );
    assert!(refused.output.contains("Tried cloudflare once from https://example.com/page: refused, the download isn't the list: not JSON at byte 0; the list in use is unchanged."), "{}", refused.output);
    assert!(
        refused
            .output
            .lines()
            .any(|line| line.starts_with("cloudflare ") && line.contains("  4")),
        "{}",
        refused.output
    );
    let refused_json = run_creating(
        &[
            "lists",
            "--try",
            "cloudflare",
            "--from",
            "https://example.com/page",
            "--json",
        ],
        served(),
        "",
    );
    assert_eq!(refused_json.code, 1);
    assert!(
        refused_json.output.ends_with(
            "\"problem\":null,\"trial\":{\"key\":\"cloudflare\",\"from\":\"https://example.com/page\",\"records\":null,\"error\":\"the download isn't the list: not JSON at byte 0\"}}\n"
        ),
        "{}",
        refused_json.output
    );
    reference::assert_documented("lists", &refused_json.output);
    let accepted = run_creating(
        &[
            "lists",
            "--try",
            "cloudflare",
            "--from",
            "https://api.cloudflare.com/client/v4/ips",
        ],
        served(),
        "",
    );
    assert!(
        accepted
            .output
            .contains("it reads as 4 records, and Sniffer kept nothing from it."),
        "{}",
        accepted.output
    );
    assert_eq!(accepted.code, 0, "{}", accepted.errors);
}

#[test]
fn a_trial_that_is_refused_exits_with_1() {
    let unknown = run_creating(
        &[
            "lists",
            "--try",
            "nothing",
            "--from",
            "https://example.com/",
        ],
        served(),
        "",
    );
    assert!(
        unknown
            .output
            .contains("refused, no list is named nothing;"),
        "{}",
        unknown.output
    );
    assert_eq!(unknown.code, 1);
}

#[test]
fn refuses_options_it_cannot_follow() {
    for (arguments, message) in [
        (
            vec!["lists", "--try", "cloudflare"],
            "--try needs --from, and --from needs --try.",
        ),
        (
            vec![
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "http://example.com/",
            ],
            "--from takes an HTTPS address, not http://example.com/.",
        ),
        (
            vec!["lists", "--for", "soon"],
            "--for takes a whole number of seconds, not soon.",
        ),
    ] {
        let outcome = run_without_engine(&arguments);
        assert_eq!(outcome.code, 2, "{arguments:?}");
        assert!(outcome.errors.starts_with(message), "{}", outcome.errors);
    }
}

#[test]
fn refuses_a_duration_no_deadline_can_hold() {
    for arguments in [
        ["lists", "--for", "18446744073709551615"],
        ["types", "--for", "18446744073709551615"],
    ] {
        let outcome = run_without_engine(&arguments);
        assert_eq!(outcome.code, 2, "{arguments:?}");
        assert_eq!(outcome.output, "", "{arguments:?}");
        assert!(
            outcome.errors.starts_with(
                "--for takes a number of seconds Sniffer can wait, not 18446744073709551615.\nUsage: sniffer "
            ),
            "{}",
            outcome.errors
        );
    }
}

#[test]
fn says_when_a_trial_thread_stops_before_it_answers() {
    let outcome = run_creating(
        &[
            "lists",
            "--try",
            "cloudflare",
            "--from",
            "https://example.com/panic",
        ],
        served(),
        "",
    );
    assert_eq!(outcome.code, 1, "{}", outcome.errors);
    assert!(
        outcome.output.contains(
            "Tried cloudflare once from https://example.com/panic: refused, Sniffer's trial thread stopped before it answered; the list in use is unchanged."
        ),
        "{}",
        outcome.output
    );
}

#[test]
fn a_trial_stops_with_the_reason_its_lists_service_stopped() {
    let outcome = run_creating(
        &[
            "lists",
            "--try",
            "cloudflare",
            "--from",
            "https://example.com/",
        ],
        || {
            testing::engine(TestCapture::with(vec![wi_fi()], Opening::Panics))
                .with_folders(Err(FolderError::Windows(Message::new(
                    "this test keeps no lists",
                ))))
                .watching(
                    ScriptedNetwork::refusing(NO_SERVER)
                        .without_watch()
                        .dying_in_exchange("the lists service died during a trial"),
                )
                .parts()
        },
        "",
    );
    assert_eq!(outcome.code, 1, "{}", outcome.errors);
    assert_eq!(outcome.output, "");
    assert_eq!(
        outcome.errors,
        "Sniffer's lists service stopped: the lists service died during a trial\n"
    );
}

#[test]
fn an_interrupt_ends_the_wait_for_a_trial_answer() {
    let sniffer = testing::engine(TestCapture::with(vec![wi_fi()], Opening::Panics))
        .build()
        .expect("the Sniffer starts");
    assert_eq!(
        sniffer.ready(
            &[Need::Tried {
                key: "cloudflare".to_owned(),
                from: HttpsAddress::parse("https://example.com/").expect("an HTTPS address"),
            }],
            None,
            &is_always_interrupted
        ),
        Readiness::Interrupted
    );
    drop(sniffer.stop());
}

#[test]
fn a_trial_does_not_read_an_earlier_trials_answer() {
    let root = fresh();
    let sniffer = testing::engine(TestCapture::with(vec![wi_fi()], Opening::Panics))
        .keeping(&root)
        .watching(served_network())
        .build()
        .expect("the Sniffer starts");
    let tried = Need::Tried {
        key: "cloudflare".to_owned(),
        from: HttpsAddress::parse("https://api.cloudflare.com/client/v4/ips")
            .expect("an HTTPS address"),
    };
    assert_eq!(
        sniffer.ready(
            slice::from_ref(&tried),
            None,
            &testing::is_never_interrupted
        ),
        Readiness::Ready
    );
    assert_eq!(
        sniffer.lists().trial.map(|trial| trial.key),
        Some("cloudflare".to_owned())
    );
    let slow = Need::Tried {
        key: "cloudflare".to_owned(),
        from: HttpsAddress::parse("https://example.com/slow").expect("an HTTPS address"),
    };
    assert_eq!(
        sniffer.ready(
            slice::from_ref(&slow),
            Some(sniffer.now().instant),
            &testing::is_never_interrupted
        ),
        Readiness::Late(slow)
    );
    assert!(
        sniffer
            .lists()
            .trial
            .is_some_and(|trial| trial.key == "cloudflare"),
        "the earlier trial is still kept, which the lists command must not show"
    );
    drop(sniffer.stop());
}

#[test]
fn stops_waiting_at_its_deadline() {
    let outcome = run_creating(
        &[
            "lists",
            "--for",
            "1",
            "--try",
            "cloudflare",
            "--from",
            "https://example.com/slow",
        ],
        served(),
        "",
    );
    assert_eq!(outcome.code, 1);
    assert!(outcome.output.starts_with("List "), "{}", outcome.output);
    assert!(
        outcome.output.contains(
            "The trial of cloudflare from https://example.com/slow hadn't finished when Sniffer stopped waiting."
        ),
        "{}",
        outcome.output
    );
}

#[test]
fn a_lists_service_that_loaded_and_then_stopped_still_stops_a_command() {
    let root = fresh();
    let sniffer = testing::TestEngine::default()
        .keeping(&root)
        .watching(
            ScriptedNetwork::refusing(NO_SERVER)
                .without_watch()
                .dying_in_exchange("the lists service died after it loaded"),
        )
        .capturing(TestCapture::with(vec![wi_fi()], Opening::Panics))
        .build()
        .expect("the Sniffer starts");
    let readiness = || sniffer.ready(&[Need::Lists], None, &testing::is_never_interrupted);
    assert!(testing::until_true(&sniffer, || readiness() != Readiness::Ready));
    let current_readiness = readiness();
    assert!(
        matches!(
            &current_readiness,
            Readiness::Stopped(Why::Service(stopped))
                if stopped.thread == "lists"
                    && stopped.cause
                    == Cause::Said(Message::new(
                        "the lists service died after it loaded",
                    ))
        ),
        "{current_readiness:?}"
    );
    assert_eq!(
        waiting::answer(current_readiness),
        Err(CommandFailure::ServiceStopped(
            "Sniffer's lists service stopped: the lists service died after it loaded".to_owned()
        ))
    );
    drop(sniffer.stop());
}

#[test]
fn stops_with_the_reason_its_lists_service_stopped() {
    for arguments in [
        vec!["lists"],
        vec!["type", "192.168.1.1"],
        vec!["types", "--for", "0"],
        vec!["watch", "--for", "0"],
    ] {
        let outcome = run_creating(
            &arguments,
            || {
                testing::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .watching(
                    ScriptedNetwork::refusing(NO_SERVER)
                        .dying_in_watch("lists", "the lists service died"),
                )
                .parts()
            },
            "",
        );
        assert_eq!(outcome.code, 1, "{arguments:?}: {}", outcome.errors);
        assert_eq!(outcome.output, "", "{arguments:?}");
        assert_eq!(
            outcome.errors, "Sniffer's lists service stopped: the lists service died\n",
            "{arguments:?}"
        );
    }
}

#[test]
fn types_stops_with_the_reason_its_capture_service_stopped() {
    let outcome = run_creating(
        &["types", "--for", "3"],
        || {
            testing::engine(TestCapture {
                panics_on_list: Some(2),
                ..TestCapture::with(vec![wi_fi()], Opening::Lists(vec![wi_fi()]))
            })
            .parts()
        },
        "",
    );
    assert_eq!(outcome.code, 1, "{}", outcome.errors);
    assert_eq!(outcome.output, "");
    assert_eq!(
        outcome.errors,
        "Sniffer's capturing service stopped: the adapter list can't be read\n"
    );
}

#[test]
fn says_what_keeps_it_from_refreshing() {
    let outcome = run_creating(
        &[
            "lists",
            "--try",
            "cloudflare",
            "--from",
            "https://api.cloudflare.com/client/v4/ips",
        ],
        || {
            testing::TestEngine::default()
                .with_folders(Err(FolderError::Windows(Message::new(
                    "this test keeps no history",
                ))))
                .watching(ScriptedNetwork::offline())
                .capturing(TestCapture::with(Vec::new(), Opening::Delivers(Vec::new())))
                .parts()
        },
        "",
    );
    for expected in [
        "\ncloudflare ",
        "Sniffer couldn't find its cache folder: this test keeps no history",
        "refused, Sniffer couldn't open Windows' HTTP stack: the tests reach no server;",
        "IP Geolocation by DB-IP",
    ] {
        assert!(outcome.output.contains(expected), "{}", outcome.output);
    }
}

#[test]
fn says_when_it_cannot_hash_a_list_download() {
    let root = fresh();
    let refusing = move || {
        testing::TestEngine::default()
            .capturing(TestCapture::with(Vec::new(), Opening::Delivers(Vec::new())))
            .keeping(&root)
            .watching(served_network())
            .hashing(KnownDigests::refusing())
            .parts()
    };
    let outcome = run_creating(&["lists"], refusing, "");
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    assert!(
        outcome
            .output
            .lines()
            .any(|line| line.starts_with("origin-asn ")
                && line.contains("Sniffer couldn't hash the download to check it")),
        "{}",
        outcome.output
    );
}

fn a_target() -> impl Strategy<Value = Target> {
    prop_oneof![
        any::<u32>().prop_map(|bits| Target::Address(Ipv4Addr::from_bits(bits).into())),
        (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| Target::Block(
            Subnet::new(Ipv4Addr::from_bits(bits), prefix_length).expect("a block")
        )),
        any::<u32>().prop_map(|number| Target::Network(AsNumber(number))),
        "[a-z][a-z ]{0,10}[a-z]".prop_map(Target::Organization),
        prop::sample::select(IpType::VARIANTS.to_vec()).prop_map(Target::Type),
        "[A-Z]{2}".prop_map(|code| Target::Country(Country { code })),
        (
            any::<u16>(),
            prop::option::of(prop::sample::select(Protocol::VARIANTS))
        )
            .prop_map(|(port, protocol)| Target::Port { port, protocol }),
    ]
}

proptest! {
    #![proptest_config(fixed(256))]

    #[test]
    fn reads_back_every_confirmation_it_writes(
        targets in prop::collection::vec(a_target(), 1..4),
    ) {
        let entries: Vec<String> = targets.iter().map(Target::entry).collect();
        for (target, entry) in targets.iter().zip(&entries) {
            prop_assert_eq!(Target::from_entry(entry), Some(target.clone()), "{}", entry);
        }
        let given = entries.join(",");
        let arguments = [CONFIRM_FLAG.to_owned(), given.clone()];
        let options =
            command::options(&arguments, TYPES_COMMAND.options).expect("a confirmation");
        let expected: Vec<&str> = entries.iter().map(String::as_str).collect();
        prop_assert_eq!(confirmed(&options), expected, "{}", given);
    }

    #[test]
    fn splits_only_at_a_comma_before_a_rule_kind(
        entries in prop::collection::vec(a_confirmation_entry(), 2..5),
    ) {
        let given = entries.join(",");
        let arguments = [CONFIRM_FLAG.to_owned(), given.clone()];
        let options =
            command::options(&arguments, TYPES_COMMAND.options).expect("a confirmation");
        let expected: Vec<&str> = entries.iter().map(String::as_str).collect();
        prop_assert_eq!(confirmed(&options), expected, "{}", given);
    }
}

fn a_confirmation_entry() -> impl Strategy<Value = String> {
    let kind = (prop::sample::select(RuleKind::VARIANTS), any::<bool>()).prop_map(
        |(kind, is_uppercase)| {
            if is_uppercase {
                kind.name().to_ascii_uppercase()
            } else {
                kind.name().to_owned()
            }
        },
    );
    let unknown_kind =
        "[a-z]{1,8}".prop_filter("not a rule kind", |word| RuleKind::named(word).is_none());
    let value = prop_oneof![
        "[A-Za-z0-9 .]{0,8}",
        ("[A-Za-z0-9 .]{0,8}", "[A-Za-z]{1,6}")
            .prop_map(|(before, after)| format!("{before}, {after}")),
        ("[A-Za-z0-9 .]{0,8}", unknown_kind, "[a-z0-9]{0,4}")
            .prop_map(|(before, word, after)| format!("{before},{word}:{after}")),
    ];
    (kind, value)
        .prop_map(|(generated_kind, generated_value)| format!("{generated_kind}:{generated_value}"))
}

#[test]
fn prints_every_list_as_json() {
    let outcome = run_creating(&["lists", "--json"], served(), "");
    assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
    assert!(outcome.output.starts_with("{\"lists\":[{\"key\":\"iana\",\"owner\":\"IANA\",\"age\":\"built_in\",\"updated\":null,"), "{}", outcome.output);
    for part in [
        "{\"key\":\"cloudflare\",\"owner\":\"Cloudflare\",\"age\":\"updated\",\"updated\":\"2026-11-07T12:00:00Z\",\"is_stale\":false,\"is_fetching\":false,\"records\":4,\"error\":null}",
        "{\"key\":\"nordvpn\",\"owner\":\"NordVPN\",\"age\":\"not_downloaded\",\"updated\":null,\"is_stale\":false,\"is_fetching\":false,\"records\":null,\"error\":\"the server answered 404\"}",
    ] {
        assert!(outcome.output.contains(part), "{part}\n{}", outcome.output);
    }
    assert!(
        outcome
            .output
            .ends_with("],\"problem\":null,\"trial\":null}\n"),
        "{}",
        outcome.output
    );
    reference::assert_documented("lists", &outcome.output);
}

#[test]
fn counts_the_built_in_network_tables_with_no_error_in_text_and_json() {
    let text = run_creating(&["lists"], served(), "");
    assert_eq!((text.code, text.errors.as_str()), (0, ""));
    let row = text
        .output
        .lines()
        .find(|line| line.starts_with("network-tables "))
        .expect("the row is printed");
    let cells: Vec<&str> = row.split_whitespace().collect();
    assert_eq!(&cells[..4], ["network-tables", "Sniffer", "Built", "in"]);
    assert!(
        cells[4].parse::<usize>().is_ok_and(|records| records > 0),
        "{row}"
    );
    assert_eq!(cells.len(), 5, "{row}");
    let json = run_creating(&["lists", "--json"], served(), "");
    let start = "{\"key\":\"network-tables\",\"owner\":\"Sniffer\",\"age\":\"built_in\",\"updated\":null,\"is_stale\":false,\"is_fetching\":false,\"records\":";
    let after = json.output.split_once(start).expect("the row is printed").1;
    let (count, rest) = after.split_once(',').expect("the row goes on");
    assert!(
        count.parse::<usize>().is_ok_and(|records| records > 0),
        "{count}"
    );
    assert!(rest.starts_with("\"error\":null}"), "{rest}");
}

#[test]
fn leaves_out_the_place_rows_and_the_city_file_until_a_place_column_is_on() {
    let root = fresh();
    lists_downloaded(&root, Vec::new());
    let details = run_creating(
        &["details", "1.2.3.4"],
        kept(root.clone(), Vec::new(), Vec::new()),
        "",
    );
    assert!(
        details.output.starts_with("1.2.3.4\n"),
        "{}",
        details.output
    );
    assert!(details.output.contains("Owner"), "{}", details.output);
    for left_out in ["Region and city", "Time zone", "Local time"] {
        assert!(!details.output.contains(left_out), "{}", details.output);
    }
    let names = file_names(&root);
    assert!(
        names
            .iter()
            .any(|name| name.starts_with("dbip-country-lite")),
        "{names:?}"
    );
    assert!(
        !names.iter().any(|name| name.starts_with("dbip-city-lite")),
        "{names:?}"
    );
}

#[test]
fn keeps_the_city_file_when_every_place_column_turns_off_again() {
    let root = fresh();
    show_every_place(&root);
    let listed = run_creating(&["lists"], zoned(root.clone()), "");
    assert_eq!(listed.code, 0, "{}", listed.errors);
    let has_city_file =
        |names: &[String]| names.iter().any(|name| name.starts_with("dbip-city-lite"));
    assert!(has_city_file(&file_names(&root)), "{:?}", file_names(&root));
    for setting in ["columns.city", "columns.region", "columns.zone"] {
        let outcome = run_creating(&["set", setting, "off"], zoned(root.clone()), "");
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
    }
    let again = run_creating(&["lists"], zoned(root.clone()), "");
    assert_eq!(again.code, 0, "{}", again.errors);
    assert!(has_city_file(&file_names(&root)), "{:?}", file_names(&root));
    let details = run_creating(&["details", "5.6.7.8"], zoned(root.clone()), "");
    assert!(!details.output.contains("Dallas"), "{}", details.output);
    let shown = run_creating(&["set", "columns.city", "on"], zoned(root.clone()), "");
    assert_eq!(shown.code, 0, "{}", shown.errors);
    let city_only = run_creating(&["details", "5.6.7.8"], zoned(root), "");
    assert!(
        city_only
            .output
            .contains("  Region and city     Dallas\n  Abuse contact"),
        "{}",
        city_only.output
    );
}
