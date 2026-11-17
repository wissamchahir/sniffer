use std::fs;
use std::io;

use super::super::testing::{day, month, ready};
use super::load;
use crate::cache::FileName;
use crate::lists::catalogue::ListKind;
use crate::lists::failure::{Failure, SavedFailure};
use crate::lists::formats::ParseError;
use crate::lists::index::AssignmentSize;
use crate::lists::upkeep::file_name;
use crate::location::{Cities, GeoIpError, MaxMindDatabase, MaxMindLayout};
use crate::lookups::Family;
use crate::message::Message;
use crate::test_support::catalogue_entry;
use crate::test_support::fixtures::{
    CITIES, CLOUDFLARE_NONE, COUNTRIES, NETWORKS, NETWORKS_V6, looping,
};

const IPV4_SPECIAL: ListKind = ListKind::Special {
    family: Family::Ipv4,
};

#[test]
fn says_when_a_saved_list_cannot_be_read() {
    let (_scratch, shelf, ..) = ready();
    let origin = catalogue_entry("origin-asn");
    let name = FileName::new("origin-asn-20200101.mmdb").expect("a file name");
    let mut staged = shelf.stage(&name).expect("the shelf stages");
    io::Write::write_all(&mut staged, b"not a database").expect("the broken file writes");
    staged
        .written()
        .expect("the broken file syncs")
        .commit()
        .expect("the broken file commits");
    let problem = load(origin, &shelf, Some(&day("20200101"))).err();
    assert!(
        matches!(
            &problem,
            Some(Failure::Saved {
                list,
                reason: SavedFailure::Unparsed(ParseError::GeoIp(GeoIpError::Unreadable(_))),
            }) if list == "origin-asn"
        ),
        "{problem:?}"
    );
    assert_eq!(
        load(origin, &shelf, Some(&day("20200102")))
            .expect("a missing file is no problem")
            .map(|index| index.records()),
        None
    );
    let empty = FileName::new("cloudflare").expect("a file name");
    let mut empty_staged = shelf.stage(&empty).expect("the shelf stages");
    io::Write::write_all(&mut empty_staged, CLOUDFLARE_NONE).expect("the empty file writes");
    empty_staged
        .written()
        .expect("the empty file syncs")
        .commit()
        .expect("the empty file commits");
    assert_eq!(
        load(catalogue_entry("cloudflare"), &shelf, None).err(),
        Some(Failure::Saved {
            list: "cloudflare".to_owned(),
            reason: SavedFailure::Empty,
        })
    );
}

#[test]
fn says_when_a_saved_file_is_longer_than_its_ceiling() {
    let (_scratch, shelf, ..) = ready();
    for (key, stamp) in [
        ("cloudflare", None),
        ("dbip-city-lite", Some(month("2020-01"))),
    ] {
        let entry = catalogue_entry(key);
        let name = file_name(entry, stamp.as_ref()).expect("a file name");
        let mut staged = shelf.stage(&name).expect("the shelf stages");
        io::Write::write_all(&mut staged, b"x").expect("the file writes");
        staged
            .written()
            .expect("the file syncs")
            .commit()
            .expect("the file commits");
        fs::OpenOptions::new()
            .write(true)
            .open(shelf.path(&name))
            .expect("the file opens")
            .set_len(entry.ceiling() + 1)
            .expect("the file grows");
        assert_eq!(
            load(entry, &shelf, stamp.as_ref()).err(),
            Some(Failure::Saved {
                list: key.to_owned(),
                reason: SavedFailure::File(Message::new(
                    io::Error::from(io::ErrorKind::FileTooLarge).to_string()
                )),
            }),
            "{key}"
        );
    }
}

#[test]
fn refuses_a_saved_database_whose_tree_loops() {
    let (_scratch, shelf, ..) = ready();
    let name = FileName::new("origin-asn-20200101.mmdb").expect("a file name");
    let mut staged = shelf.stage(&name).expect("the shelf stages");
    io::Write::write_all(&mut staged, &looping(NETWORKS_V6)).expect("the looping file writes");
    staged
        .written()
        .expect("the looping file syncs")
        .commit()
        .expect("the looping file commits");
    assert_eq!(
        load(
            catalogue_entry("origin-asn"),
            &shelf,
            Some(&day("20200101"))
        )
        .err(),
        Some(Failure::Saved {
            list: "origin-asn".to_owned(),
            reason: SavedFailure::Empty,
        })
    );
}

#[test]
fn opens_each_kind_of_database_and_refuses_another_kind() {
    for (kind, fixture) in [
        (ListKind::Countries, COUNTRIES),
        (ListKind::Networks, NETWORKS),
        (ListKind::Cities, CITIES),
    ] {
        let index = kind.parse(fixture.to_vec()).expect("the fixture opens");
        assert_eq!(index.records(), 1);
        assert_eq!(index.blocks(), None);
    }
    for (kind, name, foreign, foreign_name) in [
        (ListKind::Countries, "countries", NETWORKS, "networks"),
        (ListKind::Countries, "countries", CITIES, "cities"),
        (ListKind::Networks, "networks", COUNTRIES, "countries"),
        (ListKind::Networks, "networks", CITIES, "cities"),
        (ListKind::Cities, "cities", COUNTRIES, "countries"),
        (ListKind::Cities, "cities", NETWORKS, "networks"),
    ] {
        let refusal = kind.parse(foreign.to_vec()).err();
        assert!(
            matches!(refusal, Some(ParseError::GeoIp(_))),
            "the {name} list did not refuse the {foreign_name} fixture with a GeoIp error: {refusal:?}"
        );
    }
    assert!(matches!(
        ListKind::Cities.parse(b"not a database".to_vec()),
        Err(ParseError::GeoIp(GeoIpError::Unreadable(_)))
    ));
    let registry =
        IPV4_SPECIAL.parse(b"Address Block,Globally Reachable\n10.0.0.0/8,False\n".to_vec());
    assert_eq!(registry.map(|index| index.records()), Ok(1));
    assert!(matches!(
        IPV4_SPECIAL.parse(b"Prefix\n10.0.0.0/8\n".to_vec()),
        Err(ParseError::NoRegistryRows)
    ));
    let ipv6_special = ListKind::Special {
        family: Family::Ipv6,
    };
    assert!(matches!(
        ipv6_special.parse(b"Address Block,Globally Reachable\n10.0.0.0/8,False\n".to_vec()),
        Err(ParseError::NoRegistryRows)
    ));
    assert_eq!(
        ipv6_special
            .parse(
                b"Address Block,Globally Reachable\n10.0.0.0/8,False\nfe80::/10,False\n".to_vec()
            )
            .map(|index| index.records()),
        Ok(1)
    );
    for (kind, list) in [
        (
            ListKind::HostingNetworks,
            b"ASN,Entity\n1442,x\n".as_slice(),
        ),
        (ListKind::Shares, b"AS,% of Country\nAS1,0.50\n".as_slice()),
        (
            ListKind::Makers {
                size: AssignmentSize::Large,
            },
            b"Registry,Assignment,Organization Name\nMA-L,286FB9,Nokia\n".as_slice(),
        ),
    ] {
        assert_eq!(
            kind.parse(list.to_vec()).map(|index| index.records()),
            Ok(1)
        );
    }
}

#[test]
fn counts_the_networks_a_database_holds_not_its_tree_nodes() {
    let database = MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
        .expect("the fixture opens");
    assert_eq!(database.records(), 1);
    assert_eq!(database.nodes(), 24);
    let countries = MaxMindDatabase::open(COUNTRIES.to_vec(), MaxMindLayout::Countries)
        .expect("the fixture opens");
    assert_eq!(countries.records(), 1);
    let cities = Cities::open(CITIES.to_vec()).expect("the fixture opens");
    assert_eq!(cities.records(), 1);
    assert_eq!(cities.nodes(), 24);
}
