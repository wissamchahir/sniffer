use std::collections::HashSet;
use std::net::IpAddr;

use super::{CATALOGUE, GITHUB_RAW, GLUETUN, ListKind, Provider};
use crate::cache::FileName;
use crate::http::HttpsAddress;
use crate::lists::formats::addresses;

#[test]
fn reads_each_address_list_from_an_excerpt_of_its_real_feed() {
    for entry in CATALOGUE {
        let ListKind::Addresses {
            format, excerpt, ..
        } = &entry.kind
        else {
            continue;
        };
        let blocks = addresses(format, excerpt.text.as_bytes()).expect("the excerpt reads");
        let inside: IpAddr = excerpt.inside.parse().expect("an address");
        assert!(blocks.has_address(inside), "{}", entry.key);
    }
}

#[test]
fn reads_the_ipv6_ranges_of_each_feed_that_publishes_them() {
    for entry in CATALOGUE {
        let ListKind::Addresses {
            format,
            ipv6_excerpt: Some(excerpt),
            ..
        } = &entry.kind
        else {
            continue;
        };
        let blocks = addresses(format, excerpt.text.as_bytes()).expect("the excerpt reads");
        let inside: IpAddr = excerpt.inside.parse().expect("an address");
        assert!(inside.is_ipv6(), "{}", entry.key);
        assert!(blocks.has_address(inside), "{}", entry.key);
    }
}

#[test]
fn names_every_list_by_a_file_name_and_fetches_it_over_https() {
    let mut keys = HashSet::new();
    for entry in CATALOGUE {
        FileName::new(entry.key).expect("the list's key is a file name");
        assert!(keys.insert(entry.key), "{} twice", entry.key);
        let addresses = match &entry.source {
            Provider::Feed(download) => vec![download.address.to_owned()],
            Provider::Page { page, .. } => vec![page.address.to_owned()],
            Provider::Checksummed { file, checksum } => {
                vec![file.address.to_owned(), checksum.address.to_owned()]
            }
            Provider::Monthly { prefix, suffix, .. } => {
                vec![format!("{prefix}2026-11{suffix}")]
            }
        };
        for address in addresses {
            assert_eq!(HttpsAddress::parse_list(&address).err(), None, "{address}");
        }
    }
}

#[test]
fn credits_the_owners_whose_licenses_ask_for_it() {
    let brianhama = CATALOGUE
        .iter()
        .find(|entry| entry.key == "brianhama")
        .and_then(|entry| entry.credit)
        .map(|credit| credit.text)
        .expect("brianhama's notice");
    assert!(brianhama.starts_with("MIT License\n\nCopyright (c) 2025 Brian Hamachek"));
    let gluetun = CATALOGUE
        .iter()
        .find(|entry| entry.key == "expressvpn")
        .and_then(|entry| entry.credit)
        .expect("gluetun's notice");
    assert_eq!(gluetun.owner, "gluetun");
    assert!(
        gluetun
            .text
            .starts_with("MIT License\n\nCopyright (c) 2026 Quentin McGaw")
    );
}

#[test]
fn credits_gluetun_and_checks_every_list_from_its_repository_as_github_answers() {
    for entry in CATALOGUE {
        let is_from_gluetun = matches!(
            entry.source,
            Provider::Feed(remote)
                if remote.address.starts_with("https://raw.githubusercontent.com/qdm12/gluetun-servers/")
        );
        assert_eq!(
            entry.credit == Some(GLUETUN),
            is_from_gluetun,
            "{}",
            entry.key
        );
        if is_from_gluetun {
            assert_eq!(entry.every, GITHUB_RAW, "{}", entry.key);
        }
    }
}

#[test]
fn asks_the_registry_with_the_longest_assignment_first() {
    let sizes: Vec<u32> = CATALOGUE
        .iter()
        .filter_map(|entry| match entry.kind {
            ListKind::Makers { size } => Some(size.bits()),
            ListKind::Addresses { .. }
            | ListKind::Categories
            | ListKind::HostingNetworks
            | ListKind::Shares
            | ListKind::Special { .. }
            | ListKind::Countries
            | ListKind::Networks
            | ListKind::Cities
            | ListKind::Tables => None,
        })
        .collect();
    assert!(sizes.len() > 1);
    assert!(
        sizes.is_sorted_by(|first, second| first >= second),
        "{sizes:?}"
    );
}

#[test]
fn caps_each_download_at_four_times_the_size_it_must_hold() {
    for entry in CATALOGUE {
        let (held, largest) = match &entry.source {
            Provider::Feed(download) => (
                download.expected.measured.value(),
                download.expected.measured.value(),
            ),
            Provider::Page { page, file, .. } => (
                file.measured.value(),
                page.expected.measured.value().max(file.measured.value()),
            ),
            Provider::Checksummed { file, .. } => (
                file.expected.measured.value(),
                file.expected.measured.value(),
            ),
            Provider::Monthly {
                packed, unpacked, ..
            } => (unpacked.value(), packed.measured.value()),
        };
        assert_eq!(entry.ceiling(), held * 4, "{}", entry.key);
        assert_eq!(entry.is_large(), largest * 4 > 5_000_000, "{}", entry.key);
    }
}
