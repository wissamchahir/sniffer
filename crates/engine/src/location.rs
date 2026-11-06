use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use maxminddb::{Reader, geoip2};

const BUILT_IN_COUNTRIES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/user-country-ipv4.mmdb"));
const BUILT_IN_NETWORKS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/origin-asn-ipv4.mmdb"));
const BUILT_IN_REGIONS: &str = include_str!("location/m49.csv");

static LOCATOR: LazyLock<Option<Locator>> =
    LazyLock::new(|| Locator::open(BUILT_IN_COUNTRIES, BUILT_IN_NETWORKS));
static CONTINENTS: LazyLock<HashMap<String, Continent>> =
    LazyLock::new(|| continents(BUILT_IN_REGIONS));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Continent {
    Africa,
    Americas,
    Asia,
    Europe,
    Oceania,
}

impl Continent {
    fn from_region(name: &str) -> Option<Self> {
        match name {
            "Africa" => Some(Self::Africa),
            "Americas" => Some(Self::Americas),
            "Asia" => Some(Self::Asia),
            "Europe" => Some(Self::Europe),
            "Oceania" => Some(Self::Oceania),
            _ => None,
        }
    }
}

impl fmt::Display for Continent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Africa => "Africa",
            Self::Americas => "Americas",
            Self::Asia => "Asia",
            Self::Europe => "Europe",
            Self::Oceania => "Oceania",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Country {
    pub code: String,
    pub continent: Option<Continent>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub number: u32,
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Location {
    pub country: Option<Country>,
    pub network: Option<Network>,
}

#[must_use]
pub fn locate(address: Ipv4Addr) -> Location {
    LOCATOR
        .as_ref()
        .map_or_else(Location::default, |locator| locator.locate(address))
}

struct Locator {
    countries: Reader<&'static [u8]>,
    networks: Reader<&'static [u8]>,
}

impl Locator {
    fn open(countries: &'static [u8], networks: &'static [u8]) -> Option<Self> {
        Some(Self {
            countries: Reader::from_source(countries).ok()?,
            networks: Reader::from_source(networks).ok()?,
        })
    }

    fn locate(&self, address: Ipv4Addr) -> Location {
        let address = IpAddr::V4(address);
        Location {
            country: self.country(address),
            network: self.network(address),
        }
    }

    fn country(&self, address: IpAddr) -> Option<Country> {
        let record = self
            .countries
            .lookup(address)
            .ok()?
            .decode::<geoip2::Country<'_>>()
            .ok()??;
        let code = record.country.iso_code?;
        Some(Country {
            code: code.to_owned(),
            continent: CONTINENTS.get(code).copied(),
        })
    }

    fn network(&self, address: IpAddr) -> Option<Network> {
        let record = self
            .networks
            .lookup(address)
            .ok()?
            .decode::<geoip2::Asn<'_>>()
            .ok()??;
        Some(Network {
            number: record.autonomous_system_number?,
            name: record
                .autonomous_system_organization
                .unwrap_or_default()
                .to_owned(),
        })
    }
}

fn continents(table: &str) -> HashMap<String, Continent> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (region, codes) = line.split_once(',')?;
            Some((Continent::from_region(region)?, codes))
        })
        .flat_map(|(continent, codes)| {
            codes
                .as_bytes()
                .chunks(2)
                .map(move |code| (String::from_utf8_lossy(code).into_owned(), continent))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{
        BUILT_IN_COUNTRIES, BUILT_IN_REGIONS, Continent, Country, Location, Locator, Network,
        continents, locate,
    };

    fn located(address: [u8; 4]) -> (Option<String>, Option<Continent>, Option<u32>) {
        let location = locate(Ipv4Addr::from(address));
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
            locate(Ipv4Addr::new(74, 125, 250, 129)),
            Location {
                country: Some(Country {
                    code: "US".to_owned(),
                    continent: Some(Continent::Americas),
                }),
                network: Some(Network {
                    number: 15_169,
                    name: "Google LLC".to_owned(),
                }),
            }
        );
    }

    #[test]
    fn locates_addresses_on_every_continent() {
        assert_eq!(
            located([102, 89, 42, 17]),
            (Some("NG".to_owned()), Some(Continent::Africa), Some(29_465))
        );
        assert_eq!(
            located([133, 200, 9, 54]),
            (Some("JP".to_owned()), Some(Continent::Asia), Some(2_518))
        );
        assert_eq!(
            located([51, 137, 137, 111]),
            (Some("GB".to_owned()), Some(Continent::Europe), Some(8_075))
        );
        assert_eq!(
            located([1, 128, 9, 44]),
            (Some("AU".to_owned()), Some(Continent::Oceania), Some(1_221))
        );
    }

    #[test]
    fn names_the_networks_of_game_companies() {
        assert_eq!(located([104, 255, 104, 1]).2, Some(46_555));
        assert_eq!(located([185, 56, 64, 1]).2, Some(202_021));
    }

    #[test]
    fn finds_nothing_for_a_private_address() {
        assert_eq!(locate(Ipv4Addr::new(192, 168, 137, 1)), Location::default());
    }

    #[test]
    fn refuses_data_that_is_not_a_database() {
        assert!(Locator::open(b"not a database", BUILT_IN_COUNTRIES).is_none());
        assert!(Locator::open(BUILT_IN_COUNTRIES, b"not a database").is_none());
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
