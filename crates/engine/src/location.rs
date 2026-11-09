use std::fmt;

mod atlas;
#[cfg(test)]
mod hex;
mod reader;
mod regions;

pub use atlas::Locations;
pub(crate) use reader::{Cities, MaxMindDatabase, MaxMindLayout};
pub use regions::Continent;

#[cfg(test)]
use reader::BUILT_IN_NETWORKS;
#[cfg(test)]
use regions::{BUILT_IN_REGIONS, continents};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Country {
    pub code: String,
    pub continent: Option<Continent>,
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
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use super::{
        AsNumber, BUILT_IN_NETWORKS, BUILT_IN_REGIONS, Cities, Continent, Country, Location,
        Locations, MaxMindDatabase, MaxMindLayout, NetworkName, Place, continents,
    };
    use crate::block::AddressBlock;
    use crate::special::SpecialBlocks;
    use crate::test_support::INTERNET_PEER;
    use crate::test_support::fixtures::{
        CITIES, CITIES_V6, COUNTRIES, COUNTRIES_V6, NETWORKS, NETWORKS_V6,
    };

    fn located(
        locations: &Locations,
        address: [u8; 4],
    ) -> (Option<String>, Option<Continent>, Option<AsNumber>) {
        let location = locations.locate(Ipv4Addr::from(address));
        (
            location
                .country
                .as_ref()
                .map(|country| country.code.clone()),
            location.country.and_then(|country| country.continent),
            location.network.map(|network| network.number),
        )
    }

    #[test]
    fn locates_the_country_continent_and_network_of_a_public_address() {
        assert_eq!(
            Locations::built_in().locate(INTERNET_PEER),
            Location {
                country: Some(Country {
                    code: "US".to_owned(),
                    continent: Some(Continent::Americas),
                }),
                network: Some(NetworkName {
                    number: AsNumber(15_169),
                    name: "Google LLC".to_owned(),
                }),
            }
        );
    }

    #[test]
    fn locates_addresses_on_every_continent() {
        let locations = Locations::built_in();
        assert_eq!(
            located(&locations, [102, 89, 42, 17]),
            (
                Some("NG".to_owned()),
                Some(Continent::Africa),
                Some(AsNumber(29_465))
            )
        );
        assert_eq!(
            located(&locations, [133, 200, 9, 54]),
            (
                Some("JP".to_owned()),
                Some(Continent::Asia),
                Some(AsNumber(2_518))
            )
        );
        assert_eq!(
            located(&locations, [51, 137, 137, 111]),
            (
                Some("GB".to_owned()),
                Some(Continent::Europe),
                Some(AsNumber(8_075))
            )
        );
        assert_eq!(
            located(&locations, [1, 128, 9, 44]),
            (
                Some("AU".to_owned()),
                Some(Continent::Oceania),
                Some(AsNumber(1_221))
            )
        );
    }

    #[test]
    fn names_the_networks_of_game_companies() {
        let locations = Locations::built_in();
        assert_eq!(
            located(&locations, [104, 255, 104, 1]).2,
            Some(AsNumber(46_555))
        );
        assert_eq!(
            located(&locations, [185, 56, 64, 1]).2,
            Some(AsNumber(202_021))
        );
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
    fn locates_the_country_network_and_city_of_an_ipv6_address() {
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
                    code: "IE".to_owned(),
                    continent: Some(Continent::Europe),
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

    #[test]
    fn takes_the_special_registry_a_location_starts_without() {
        let mut locations = Locations::default();
        locations.set_special(
            SpecialBlocks::parse("Address Block,Globally Reachable\n8.8.8.0/24,False\n")
                .expect("a registry"),
        );
        assert!(!locations.is_public(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn keeps_the_ipv6_registry_when_a_list_refreshes_the_ipv4_one() {
        let mut locations = Locations::built_in();
        locations.set_special(
            SpecialBlocks::parse("Address Block,Globally Reachable\n8.8.8.0/24,False\n")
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
    fn refuses_a_download_that_is_not_the_same_kind_of_database() {
        for (download, layout) in [
            (NETWORKS, MaxMindLayout::Countries),
            (COUNTRIES, MaxMindLayout::Networks),
            (b"not a database".as_slice(), MaxMindLayout::Countries),
        ] {
            assert!(MaxMindDatabase::open(download.to_vec(), layout).is_err());
        }
        let version_six = MaxMindDatabase::open(COUNTRIES_V6.to_vec(), MaxMindLayout::Countries)
            .expect("a version 6 country database is the same kind of database");
        assert_eq!(version_six.built(), 1_794_052_800);
        assert_eq!(version_six.records(), 1);
        let refreshed = MaxMindDatabase::open(BUILT_IN_NETWORKS.to_vec(), MaxMindLayout::Networks)
            .expect("the built-in copy is an ASN database");
        assert_eq!(refreshed.built(), 1_793_930_746);
        assert_eq!(refreshed.nodes(), 666_610);
    }

    #[test]
    fn reads_every_region_of_the_un_table() {
        let continents = continents(BUILT_IN_REGIONS);
        assert_eq!(continents.len(), 247);
        assert_eq!(continents.get("DZ"), Some(&Continent::Africa));
        assert_eq!(continents.get("CA"), Some(&Continent::Americas));
        assert_eq!(continents.get("JP"), Some(&Continent::Asia));
        assert_eq!(continents.get("DE"), Some(&Continent::Europe));
        assert_eq!(continents.get("NZ"), Some(&Continent::Oceania));
        assert_eq!(continents.get("AQ"), None);
    }

    #[test]
    fn skips_a_region_that_is_not_a_continent() {
        let continents = continents("Region Name,ISO-alpha2 Codes\nAtlantis,XA\nEurope,DEFR\n");
        assert_eq!(continents.len(), 2);
        assert_eq!(continents.get("FR"), Some(&Continent::Europe));
        assert_eq!(continents.get("XA"), None);
    }

    #[test]
    fn names_each_continent_as_the_un_does() {
        let names: Vec<String> = [
            Continent::Africa,
            Continent::Americas,
            Continent::Asia,
            Continent::Europe,
            Continent::Oceania,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(names, ["Africa", "Americas", "Asia", "Europe", "Oceania"]);
    }
}
