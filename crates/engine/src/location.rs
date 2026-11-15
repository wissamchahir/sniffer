use std::fmt;

mod atlas;
mod geofeed;
#[cfg(test)]
mod hex;
mod reader;
mod zones;

pub use atlas::Locations;
pub(crate) use atlas::Origin;
pub(crate) use geofeed::{Geofeed, Stated};
pub use reader::GeoIpError;
pub(crate) use reader::{Cities, MaxMindDatabase, MaxMindLayout};
pub use zones::Zone;
pub(crate) use zones::ZoneCities;

#[cfg(test)]
use reader::BUILT_IN_NETWORKS;
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Country {
    pub code: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AsNumber(pub u32);

impl AsNumber {
    #[must_use]
    pub fn number(self) -> u32 {
        self.0
    }
}

impl fmt::Display for AsNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "AS{}", self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkName {
    pub number: AsNumber,
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Location {
    pub country: Option<Country>,
    pub network: Option<NetworkName>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub region: Option<String>,
    pub city: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use super::{
        AsNumber, BUILT_IN_NETWORKS, Cities, Country, GeoIpError, Geofeed, Location, Locations,
        MaxMindDatabase, MaxMindLayout, NetworkName, Place, Stated, Zone,
    };
    use crate::block::AddressBlock;
    use crate::lookups::Family;
    use crate::special::SpecialBlocks;
    use crate::test_support::INTERNET_PEER;
    use crate::test_support::fixtures::{
        CITIES, CITIES_CITY_ONLY, CITIES_V6, CITIES_ZONES, COUNTRIES, COUNTRIES_V6, NETWORKS,
        NETWORKS_V6, looping,
    };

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
        let (opened, open) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let networks = MaxMindDatabase::open(looping(NETWORKS_V6), MaxMindLayout::Networks)
                .expect("the looping tree still opens");
            let cities = Cities::open(looping(CITIES_V6)).expect("the looping tree still opens");
            let address = IpAddr::from(Ipv6Addr::new(
                0x2a00, 0x1450, 0x4001, 0x82f, 0, 0, 0, 0x200e,
            ));
            let _ = opened.send((
                (networks.is_empty(), networks.records(), networks.walked()),
                (cities.is_empty(), cities.records(), cities.walked()),
                (networks.network(address), cities.place(address)),
                (
                    networks.network(IpAddr::from(INTERNET_PEER)),
                    cities.place(IpAddr::from(INTERNET_PEER)),
                ),
            ));
        });
        let loops = || Err(GeoIpError::Loops);
        assert_eq!(
            open.recv_timeout(crate::test_support::PATIENCE),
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
        for (download, layout) in [
            (NETWORKS, MaxMindLayout::Networks),
            (NETWORKS_V6, MaxMindLayout::Networks),
            (COUNTRIES, MaxMindLayout::Countries),
            (COUNTRIES_V6, MaxMindLayout::Countries),
        ] {
            assert_eq!(
                MaxMindDatabase::open(download.to_vec(), layout)
                    .expect("a fixture database")
                    .records(),
                1
            );
        }
        for download in [CITIES, CITIES_V6] {
            assert_eq!(
                Cities::open(download.to_vec())
                    .expect("a fixture database")
                    .records(),
                1
            );
        }
    }

    #[test]
    fn lists_the_networks_inside_a_block() {
        let locations = Locations::built_in();
        let inside = |text| {
            AddressBlock::try_from(text)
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
            AddressBlock::try_from(text)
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
        let address = Ipv6Addr::new(0x2a00, 0x1450, 0x4001, 0x082f, 0, 0, 0, 0x200e);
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
            Arc::new(Geofeed::new(vec![(
                AddressBlock::try_from("5.6.7.0/24").expect("a block"),
                Stated::read("US", "Dallas").expect("a stated place"),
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
        for (download, layout) in [
            (NETWORKS, MaxMindLayout::Countries),
            (COUNTRIES, MaxMindLayout::Networks),
        ] {
            assert!(matches!(
                MaxMindDatabase::open(download.to_vec(), layout),
                Err(GeoIpError::WrongDatabase { .. })
            ));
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
        let refreshed = MaxMindDatabase::open(BUILT_IN_NETWORKS.to_vec(), MaxMindLayout::Networks)
            .expect("the built-in copy is an ASN database");
        assert_eq!(
            refreshed.built(),
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_930_746))
        );
        assert_eq!(refreshed.nodes(), 666_610);
    }
}
