use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, SystemTime};

use super::{
    AsNumber, BuiltIn, Cities, Country, GeoIpError, Geofeed, Location, Locations, MaxMindDatabase,
    MaxMindLayout, NetworkName, PACKED_COUNTRIES, PLAIN_NETWORKS, Place, Zone, inflate,
};
use crate::block::Subnet;
use crate::lookups::Family;
use crate::setting::{PlaceColumn, PlaceColumns};
use crate::special::SpecialBlocks;
use crate::testing::fixtures::{
    CITIES, CITIES_CITY_ONLY, CITIES_V6, CITIES_ZONES, COUNTRIES, COUNTRIES_V6, NETWORKS,
    NETWORKS_V6, looping,
};
use crate::testing::{INTERNET_PEER, PATIENCE};

#[test]
fn names_a_country_by_the_english_name_the_built_in_countries_give_its_code() {
    let name = |code: &str| {
        Country {
            code: code.to_owned(),
        }
        .name()
    };
    assert_eq!(name("DE"), Some("Germany"));
    assert_eq!(name("NL"), Some("The Netherlands"));
    assert_eq!(name("BQ"), Some("Bonaire, Saint Eustatius and Saba"));
    assert_eq!(
        name("ZZ"),
        None,
        "the built-in countries' code for no country"
    );
    assert_eq!(name("QQ"), None, "a code no country has");
}

fn located(locations: &Locations, address: [u8; 4]) -> (Option<String>, Option<AsNumber>) {
    let location = locations.locate(Ipv4Addr::from(address));
    (
        location
            .country
            .as_ref()
            .map(|country| country.code.clone()),
        location.network.map(|network| network.number),
    )
}

#[test]
fn locates_the_country_and_network_of_a_public_address() {
    assert_eq!(
        Locations::built_in().locate(INTERNET_PEER),
        Location {
            country: Some(Country {
                code: "US".to_owned(),
            }),
            network: Some(NetworkName {
                number: AsNumber(15_169),
                name: "Google LLC".to_owned(),
            }),
        }
    );
}

#[test]
fn locates_addresses_from_every_region_of_the_country_table() {
    let locations = Locations::built_in();
    for (address, country, network) in [
        ([102, 89, 42, 17], "NG", 29_465),
        ([133, 200, 9, 54], "JP", 2_518),
        ([51, 137, 137, 111], "GB", 8_075),
        ([1, 128, 9, 44], "AU", 1_221),
    ] {
        assert_eq!(
            located(&locations, address),
            (Some(country.to_owned()), Some(AsNumber(network))),
            "{country}"
        );
    }
}

#[test]
fn names_the_networks_of_game_companies() {
    let locations = Locations::built_in();
    assert_eq!(
        located(&locations, [104, 255, 104, 1]).1,
        Some(AsNumber(46_555))
    );
    assert_eq!(
        located(&locations, [185, 56, 64, 1]).1,
        Some(AsNumber(202_021))
    );
}

#[test]
fn opens_a_database_whose_tree_loops_and_refuses_it_when_counted() {
    let (opened, open) = mpsc::channel();
    thread::spawn(move || {
        let networks = MaxMindDatabase::open(looping(NETWORKS_V6), MaxMindLayout::Networks)
            .expect("the looping tree still opens");
        let cities = Cities::open(looping(CITIES_V6)).expect("the looping tree still opens");
        let address = IpAddr::from(Ipv6Addr::new(
            0x2A00, 0x1450, 0x4001, 0x82F, 0, 0, 0, 0x200E,
        ));
        drop(opened.send((
            (networks.is_empty(), networks.records(), networks.walked()),
            (cities.is_empty(), cities.records(), cities.walked()),
            (networks.network(address), cities.place(address)),
            (
                networks.network(IpAddr::from(INTERNET_PEER)),
                cities.place(IpAddr::from(INTERNET_PEER)),
            ),
        )));
    });
    let loops = || Err(GeoIpError::Loops);
    assert_eq!(
        open.recv_timeout(PATIENCE),
        Ok((
            (true, 0, loops()),
            (true, 0, loops()),
            (None, None),
            (None, None),
        )),
        "the looping tree answers nothing and is refused when counted"
    );
}

#[test]
fn keeps_the_record_counts_of_the_six_fixture_databases() {
    for (name, download, layout) in [
        ("networks", NETWORKS, MaxMindLayout::Networks),
        ("networks, version 6", NETWORKS_V6, MaxMindLayout::Networks),
        ("countries", COUNTRIES, MaxMindLayout::Countries),
        (
            "countries, version 6",
            COUNTRIES_V6,
            MaxMindLayout::Countries,
        ),
    ] {
        assert_eq!(
            MaxMindDatabase::open(download.to_vec(), layout)
                .expect("a fixture database")
                .records(),
            1,
            "{name}"
        );
    }
    for (name, download) in [("cities", CITIES), ("cities, version 6", CITIES_V6)] {
        assert_eq!(
            Cities::open(download.to_vec())
                .expect("a fixture database")
                .records(),
            1,
            "{name}"
        );
    }
}

#[test]
fn lists_the_networks_inside_a_block() {
    let locations = Locations::built_in();
    let inside = |text| {
        Subnet::try_from(text)
            .map(|block| locations.networks_within(block))
            .expect("a block")
    };
    assert_eq!(inside("104.255.104.0/24"), [AsNumber(46_555)]);
    assert_eq!(inside("192.0.2.0/24"), []);
    assert_eq!(inside("2001:4860::/32"), []);
}

#[test]
fn lists_the_networks_inside_an_ipv6_block() {
    let mut locations = Locations::built_in();
    locations.set_networks(Arc::new(
        MaxMindDatabase::open(NETWORKS_V6.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture is an ASN database"),
    ));
    let inside = |text| {
        Subnet::try_from(text)
            .map(|block| locations.networks_within(block))
            .expect("a block")
    };
    assert_eq!(inside("2a00:1450:4001:82f::/64"), [AsNumber(15_169)]);
    assert_eq!(inside("2a00:1450:4001:830::/64"), []);
    assert_eq!(inside("104.255.104.0/24"), []);
}

#[test]
fn finds_nothing_for_a_private_address() {
    assert_eq!(
        Locations::built_in().locate(Ipv4Addr::new(192, 168, 137, 1)),
        Location::default()
    );
}

#[test]
fn answers_from_a_refreshed_database_once_it_is_installed() {
    let before = Locations::built_in();
    let mut refreshed = before.clone();
    let address = Ipv4Addr::new(1, 2, 3, 4);
    let was = before.locate(address);
    assert_eq!(
        before.network_number(address),
        was.network.as_ref().map(|network| network.number)
    );
    let networks = MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
        .expect("the fixture is an ASN database");
    refreshed.set_networks(Arc::new(networks));
    let after = refreshed.locate(address);
    assert_eq!(
        after.network,
        Some(NetworkName {
            number: AsNumber(64_500),
            name: "Fixture Networks".to_owned(),
        })
    );
    assert_eq!(refreshed.network_number(address), Some(AsNumber(64_500)));
    assert_eq!(after.country, was.country);
    let countries = MaxMindDatabase::open(COUNTRIES.to_vec(), MaxMindLayout::Countries)
        .expect("the fixture is a country database");
    refreshed.set_countries(Arc::new(countries));
    assert_eq!(
        refreshed
            .locate(address)
            .country
            .map(|country| country.code),
        Some("FI".to_owned())
    );
    assert_eq!(
        refreshed.locate(Ipv4Addr::new(1, 2, 4, 4)),
        Location::default()
    );
    assert_eq!(refreshed.network_number(Ipv4Addr::new(1, 2, 4, 4)), None);
    assert_eq!(before.locate(address), was);
}

#[test]
fn keeps_two_location_snapshots_apart_in_one_process() {
    let first = Locations::built_in();
    let mut second = Locations::built_in();
    second.set_networks(Arc::new(
        MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture is an ASN database"),
    ));
    second.set_countries(Arc::new(
        MaxMindDatabase::open(COUNTRIES.to_vec(), MaxMindLayout::Countries)
            .expect("the fixture is a country database"),
    ));
    let address = Ipv4Addr::new(1, 2, 3, 4);
    assert_eq!(second.network_number(address), Some(AsNumber(64_500)));
    assert_ne!(first.network_number(address), Some(AsNumber(64_500)));
    assert_eq!(
        second.locate(address).country.map(|country| country.code),
        Some("FI".to_owned())
    );
    assert_ne!(
        first.locate(address).country.map(|country| country.code),
        Some("FI".to_owned())
    );
}

#[test]
fn places_an_address_in_its_region_and_city() {
    let mut locations = Locations::built_in();
    locations.set_countries(Arc::new(
        MaxMindDatabase::open(COUNTRIES.to_vec(), MaxMindLayout::Countries)
            .expect("the fixture is a country database"),
    ));
    locations.set_cities(Arc::new(
        Cities::open(CITIES.to_vec()).expect("the fixture is a city database"),
    ));
    assert_eq!(
        locations.place(Ipv4Addr::new(1, 2, 3, 4)),
        Some(Place {
            region: Some("Uusimaa".to_owned()),
            city: Some("Helsinki".to_owned()),
        })
    );
    assert_eq!(locations.place(Ipv4Addr::new(9, 9, 9, 9)), None);
    assert_eq!(Locations::built_in().place(Ipv4Addr::new(1, 2, 3, 4)), None);
}

#[test]
fn shows_the_city_beside_the_country_of_the_same_city_row() {
    let mut locations = Locations::built_in();
    locations.set_countries(Arc::new(
        MaxMindDatabase::open(COUNTRIES.to_vec(), MaxMindLayout::Countries)
            .expect("the fixture is a country database"),
    ));
    locations.set_cities(Arc::new(
        Cities::open(CITIES_CITY_ONLY.to_vec()).expect("the fixture is a city database"),
    ));
    let address = Ipv4Addr::new(1, 2, 3, 4);
    assert_eq!(
        locations
            .locate(address)
            .country
            .map(|country| country.code),
        Some("SG".to_owned())
    );
    assert_eq!(
        locations.place(address),
        Some(Place {
            region: None,
            city: Some("Singapore (Bishan)".to_owned()),
        })
    );
}

#[test]
fn locates_an_ipv6_address_in_the_country_and_city_of_its_city_row() {
    let mut locations = Locations::built_in();
    locations.set_countries(Arc::new(
        MaxMindDatabase::open(COUNTRIES_V6.to_vec(), MaxMindLayout::Countries)
            .expect("the fixture is a country database"),
    ));
    locations.set_networks(Arc::new(
        MaxMindDatabase::open(NETWORKS_V6.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture is an ASN database"),
    ));
    locations.set_cities(Arc::new(
        Cities::open(CITIES_V6.to_vec()).expect("the fixture is a city database"),
    ));
    let address = Ipv6Addr::new(0x2A00, 0x1450, 0x4001, 0x082F, 0, 0, 0, 0x200E);
    assert_eq!(
        locations.locate(address),
        Location {
            country: Some(Country {
                code: "DE".to_owned(),
            }),
            network: Some(NetworkName {
                number: AsNumber(15_169),
                name: "Google LLC".to_owned(),
            }),
        }
    );
    assert_eq!(
        locations.place(address),
        Some(Place {
            region: Some("Hesse".to_owned()),
            city: Some("Frankfurt am Main".to_owned()),
        })
    );
    assert_eq!(locations.network_number(address), Some(AsNumber(15_169)));
    assert_eq!(
        locations.locate(Ipv4Addr::new(1, 2, 3, 4)),
        Location::default()
    );
}

fn zoned(locations: &Locations, address: [u8; 4]) -> Option<&'static str> {
    locations.zone(IpAddr::from(address)).map(Zone::as_str)
}

fn locations_with_zones() -> Locations {
    let mut locations = Locations::built_in();
    locations.set_cities(Arc::new(
        Cities::open(CITIES_ZONES.to_vec()).expect("the fixture is a city database"),
    ));
    locations
}

#[test]
fn gives_an_address_the_zone_of_the_city_the_city_file_places_it_in() {
    let locations = locations_with_zones();
    for (address, zone) in [
        ([5, 6, 7, 8], Some("America/Chicago")),
        ([9, 10, 11, 12], Some("America/Denver")),
        ([13, 14, 15, 16], None),
        ([17, 18, 19, 20], None),
        ([99, 99, 99, 99], None),
    ] {
        assert_eq!(zoned(&locations, address), zone, "{address:?}");
    }
    assert_eq!(zoned(&Locations::built_in(), [5, 6, 7, 8]), None);
    assert_eq!(zoned(&Locations::default(), [5, 6, 7, 8]), None);
}

#[test]
fn gives_no_zone_where_a_geofeed_row_states_the_place() {
    let mut locations = locations_with_zones();
    locations.add_geofeed(
        "cloudflare-egress",
        Arc::new(Geofeed::new(&[(
            Subnet::try_from("5.6.7.0/24").expect("a block"),
            "US",
            "Dallas",
        )])),
    );
    assert_eq!(zoned(&locations, [5, 6, 7, 8]), None);
    assert_eq!(zoned(&locations, [9, 10, 11, 12]), Some("America/Denver"));
}

#[test]
fn takes_the_special_registry_a_location_starts_without() {
    let mut locations = Locations::default();
    locations.set_special(
        SpecialBlocks::parse(
            "Address Block,Globally Reachable\n8.8.8.0/24,False\n",
            Family::Ipv4,
        )
        .expect("a registry"),
    );
    assert!(!locations.is_public(Ipv4Addr::new(8, 8, 8, 8)));
}

#[test]
fn keeps_the_ipv6_registry_when_a_list_refreshes_the_ipv4_one() {
    let mut locations = Locations::built_in();
    locations.set_special(
        SpecialBlocks::parse(
            "Address Block,Globally Reachable\n8.8.8.0/24,False\n",
            Family::Ipv4,
        )
        .expect("a registry"),
    );
    assert!(
        locations.is_public(
            "2606:4700:4700::1111"
                .parse::<Ipv6Addr>()
                .expect("an address")
        )
    );
    assert!(!locations.is_public(Ipv4Addr::new(8, 8, 8, 8)));
}

#[test]
fn refuses_a_download_when_its_own_kind_cannot_be_read() {
    assert_eq!(
        MaxMindDatabase::opened(NETWORKS.to_vec(), None, MaxMindLayout::Networks).err(),
        Some(GeoIpError::BuiltInUnreadable)
    );
}

#[test]
fn refuses_a_download_that_is_not_the_same_kind_of_database() {
    for (name, download, layout) in [
        (
            "networks read as countries",
            NETWORKS,
            MaxMindLayout::Countries,
        ),
        (
            "countries read as networks",
            COUNTRIES,
            MaxMindLayout::Networks,
        ),
    ] {
        let opened = MaxMindDatabase::open(download.to_vec(), layout);
        assert!(
            matches!(opened, Err(GeoIpError::WrongDatabase { .. })),
            "{name}: {:?}",
            opened.err()
        );
    }
    assert!(matches!(
        MaxMindDatabase::open(b"not a database".to_vec(), MaxMindLayout::Countries),
        Err(GeoIpError::Unreadable(_))
    ));
    let version_six = MaxMindDatabase::open(COUNTRIES_V6.to_vec(), MaxMindLayout::Countries)
        .expect("a version 6 country database is the same kind of database");
    assert_eq!(
        version_six.built(),
        Some(SystemTime::UNIX_EPOCH + Duration::from_hours(498_348))
    );
    assert_eq!(version_six.records(), 1);
}

#[test]
fn opens_the_built_in_networks_database_with_a_build_time_and_nodes() {
    let built_in = MaxMindDatabase::open(PLAIN_NETWORKS.to_vec(), MaxMindLayout::Networks)
        .expect("the built-in copy is an ASN database");
    assert!(
        built_in
            .built()
            .is_some_and(|built| built > SystemTime::UNIX_EPOCH)
    );
    assert!(built_in.nodes() > 0);
}

#[test]
fn expects_of_a_download_the_kind_each_built_in_database_has() {
    let countries = inflate(PACKED_COUNTRIES).expect("the built-in copy inflates");
    assert!(countries.len() > PACKED_COUNTRIES.len());
    for (built_in, layout) in [
        (countries, MaxMindLayout::Countries),
        (PLAIN_NETWORKS.to_vec(), MaxMindLayout::Networks),
    ] {
        MaxMindDatabase::open(built_in, layout)
            .expect("a download is expected to be the kind the built-in copy is");
    }
}

#[test]
fn keeps_the_built_in_databases_closed_while_downloaded_ones_answer() {
    static COUNTRIES_BUILT_IN: BuiltIn = BuiltIn::packed(PACKED_COUNTRIES);
    static NETWORKS_BUILT_IN: BuiltIn = BuiltIn::plain(PLAIN_NETWORKS);
    let mut locations = Locations::built_from(&COUNTRIES_BUILT_IN, &NETWORKS_BUILT_IN);
    locations.set_networks(Arc::new(
        MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture is an ASN database"),
    ));
    locations.set_countries(Arc::new(
        MaxMindDatabase::open(COUNTRIES.to_vec(), MaxMindLayout::Countries)
            .expect("the fixture is a country database"),
    ));
    assert_eq!(
        located(&locations, [1, 2, 3, 4]),
        (Some("FI".to_owned()), Some(AsNumber(64_500)))
    );
    assert!(!COUNTRIES_BUILT_IN.is_opened());
    assert!(!NETWORKS_BUILT_IN.is_opened());
}

#[test]
fn opens_a_built_in_database_at_its_first_lookup_only() {
    static COUNTRIES_BUILT_IN: BuiltIn = BuiltIn::packed(PACKED_COUNTRIES);
    static NETWORKS_BUILT_IN: BuiltIn = BuiltIn::plain(PLAIN_NETWORKS);
    let locations = Locations::built_from(&COUNTRIES_BUILT_IN, &NETWORKS_BUILT_IN);
    assert!(!COUNTRIES_BUILT_IN.is_opened());
    assert!(!NETWORKS_BUILT_IN.is_opened());
    assert_eq!(
        locations
            .country(IpAddr::from(INTERNET_PEER))
            .map(|(country, _)| country.code),
        Some("US".to_owned())
    );
    assert!(COUNTRIES_BUILT_IN.is_opened());
    assert!(!NETWORKS_BUILT_IN.is_opened());
    assert_eq!(
        locations.network_number(INTERNET_PEER),
        Some(AsNumber(15_169))
    );
    assert!(NETWORKS_BUILT_IN.is_opened());
}

#[test]
fn answers_nothing_from_a_built_in_database_that_does_not_open() {
    static NOT_GZIP: BuiltIn = BuiltIn::packed(b"this is not a gzip file");
    static TOO_SHORT: BuiltIn = BuiltIn::packed(b"abc");
    static NOT_A_DATABASE: BuiltIn = BuiltIn::plain(b"not a database");
    assert_eq!(inflate(b"abc"), None);
    assert_eq!(inflate(b"this is not a gzip file"), None);
    for built_in in [&NOT_GZIP, &TOO_SHORT, &NOT_A_DATABASE] {
        let database = MaxMindDatabase::of(built_in, MaxMindLayout::Networks);
        let address = IpAddr::from(INTERNET_PEER);
        assert_eq!(database.country(address), None);
        assert_eq!(database.network(address), None);
        assert_eq!(database.network_number(address), None);
        assert_eq!(database.built(), None);
        assert_eq!(database.nodes(), 0);
        assert_eq!(database.walked(), Ok(0));
        assert!(database.is_empty());
        assert_eq!(database.within("8.8.8.0/24".parse().expect("a block")), []);
    }
}

#[test]
fn keeps_only_the_parts_of_a_place_whose_columns_are_shown() {
    let helsinki = Place {
        region: Some("Uusimaa".to_owned()),
        city: Some("Helsinki".to_owned()),
    };
    let columns = |is_city_shown, is_region_shown| {
        PlaceColumns::default()
            .with(PlaceColumn::City, is_city_shown)
            .with(PlaceColumn::Region, is_region_shown)
    };
    assert_eq!(helsinki.within(columns(true, true)), helsinki);
    assert_eq!(
        helsinki.within(columns(true, false)),
        Place {
            region: None,
            city: Some("Helsinki".to_owned()),
        }
    );
    assert_eq!(
        helsinki.within(columns(false, true)),
        Place {
            region: Some("Uusimaa".to_owned()),
            city: None,
        }
    );
    assert_eq!(
        helsinki.within(columns(false, false)),
        Place {
            region: None,
            city: None,
        }
    );
}
