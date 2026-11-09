use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, OnceLock};

use ipnetwork::{IpNetwork, Ipv4Network};
use maxminddb::{Reader, WithinOptions, geoip2};

use crate::block::AddressBlock;
use crate::special::SpecialBlocks;

#[cfg(test)]
mod hex;

const BUILT_IN_COUNTRIES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/user-country-ipv4.mmdb"));
const BUILT_IN_NETWORKS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/origin-asn-ipv4.mmdb"));
const BUILT_IN_REGIONS: &str = include_str!("location/m49.csv");
const CITIES: &str = "DBIP-City-Lite";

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

#[derive(Clone, Default)]
pub struct Locations {
    countries: Option<Arc<MaxMindDatabase>>,
    networks: Option<Arc<MaxMindDatabase>>,
    cities: Option<Arc<Cities>>,
    special: Option<SpecialBlocks>,
}

impl Locations {
    #[must_use]
    pub fn built_in() -> Self {
        Self {
            countries: MaxMindDatabase::built_in(MaxMindLayout::Countries).map(Arc::new),
            networks: MaxMindDatabase::built_in(MaxMindLayout::Networks).map(Arc::new),
            cities: None,
            special: Some(SpecialBlocks::built_in()),
        }
    }

    pub(crate) fn set_countries(&mut self, database: Arc<MaxMindDatabase>) {
        self.countries = Some(database);
    }

    pub(crate) fn set_networks(&mut self, database: Arc<MaxMindDatabase>) {
        self.networks = Some(database);
    }

    pub(crate) fn set_cities(&mut self, cities: Arc<Cities>) {
        self.cities = Some(cities);
    }

    pub(crate) fn set_special(&mut self, special: SpecialBlocks) {
        match self.special.as_mut() {
            Some(held) => held.replace_ipv4(&special),
            None => self.special = Some(special),
        }
    }

    #[must_use]
    pub fn locate(&self, address: impl Into<IpAddr>) -> Location {
        let address = address.into();
        Location {
            country: self
                .countries
                .as_ref()
                .and_then(|database| country(&database.reader, address)),
            network: self
                .networks
                .as_ref()
                .and_then(|database| network(&database.reader, address)),
        }
    }

    #[must_use]
    pub fn place(&self, address: impl Into<IpAddr>) -> Option<Place> {
        self.cities.as_ref()?.place(address.into())
    }

    #[must_use]
    pub fn is_public(&self, address: impl Into<IpAddr>) -> bool {
        self.special
            .as_ref()
            .is_some_and(|special| special.is_public(address))
    }

    pub(crate) fn networks_within(&self, block: AddressBlock) -> Vec<AsNumber> {
        let IpAddr::V4(first) = block.first_address() else {
            return Vec::new();
        };
        let cidr = Ipv4Network::new(first, block.prefix_length())
            .ok()
            .map(IpNetwork::V4);
        self.networks
            .as_ref()
            .zip(cidr)
            .map(|(database, cidr)| networks_in(&database.reader, cidr))
            .unwrap_or_default()
    }

    pub(crate) fn network_number(&self, address: impl Into<IpAddr>) -> Option<AsNumber> {
        let database = self.networks.as_ref()?;
        autonomous_system(&database.reader, address.into())?
            .autonomous_system_number
            .map(AsNumber)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MaxMindLayout {
    Countries,
    Networks,
}

pub(crate) struct MaxMindDatabase {
    reader: Reader<Cow<'static, [u8]>>,
    records: OnceLock<usize>,
}

impl MaxMindDatabase {
    fn built_in(layout: MaxMindLayout) -> Option<Self> {
        let bytes = match layout {
            MaxMindLayout::Countries => BUILT_IN_COUNTRIES,
            MaxMindLayout::Networks => BUILT_IN_NETWORKS,
        };
        Some(Self {
            reader: Reader::from_source(Cow::Borrowed(bytes)).ok()?,
            records: OnceLock::new(),
        })
    }

    pub(crate) fn open(download: Vec<u8>, layout: MaxMindLayout) -> Result<Self, String> {
        let reader = Reader::from_source(Cow::Owned(download))
            .map_err(|error| format!("the file isn't a GeoIP database: {error}"))?;
        let expected = Self::built_in(layout)
            .map(|database| database.reader.metadata().database_type.clone())
            .unwrap_or_default();
        let found = reader.metadata().database_type.clone();
        if found != expected {
            return Err(format!("the database is {found}, not {expected}"));
        }
        Ok(Self {
            reader,
            records: OnceLock::new(),
        })
    }

    pub(crate) fn built(&self) -> u64 {
        self.reader.metadata().build_epoch
    }

    #[cfg(test)]
    pub(crate) fn nodes(&self) -> u32 {
        self.reader.metadata().node_count
    }

    pub(crate) fn records(&self) -> usize {
        *self.records.get_or_init(|| count(&self.reader))
    }
}

pub(crate) fn count<S: AsRef<[u8]>>(reader: &Reader<S>) -> usize {
    reader
        .networks(WithinOptions::default())
        .map_or(0, |networks| networks.flatten().count())
}

pub(crate) struct Cities {
    reader: Arc<Reader<Vec<u8>>>,
    records: OnceLock<usize>,
}

impl Cities {
    pub(crate) fn open(download: Vec<u8>) -> Result<Self, String> {
        let reader = Reader::from_source(download)
            .map_err(|error| format!("the file isn't a GeoIP database: {error}"))?;
        let found = &reader.metadata().database_type;
        if found != CITIES {
            return Err(format!("the database is {found}, not {CITIES}"));
        }
        Ok(Self {
            reader: Arc::new(reader),
            records: OnceLock::new(),
        })
    }

    pub(crate) fn built(&self) -> u64 {
        self.reader.metadata().build_epoch
    }

    #[cfg(test)]
    pub(crate) fn nodes(&self) -> u32 {
        self.reader.metadata().node_count
    }

    pub(crate) fn records(&self) -> usize {
        *self.records.get_or_init(|| count(&self.reader))
    }

    fn place(&self, address: IpAddr) -> Option<Place> {
        let record = self
            .reader
            .lookup(address)
            .ok()?
            .decode::<geoip2::City<'_>>()
            .ok()??;
        let place = Place {
            region: record
                .subdivisions
                .first()
                .and_then(|subdivision| subdivision.names.english)
                .map(str::to_owned),
            city: record.city.names.english.map(str::to_owned),
        };
        (place.region.is_some() || place.city.is_some()).then_some(place)
    }
}

fn country(reader: &Reader<Cow<'static, [u8]>>, address: IpAddr) -> Option<Country> {
    let record = reader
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

fn networks_in(reader: &Reader<Cow<'static, [u8]>>, cidr: IpNetwork) -> Vec<AsNumber> {
    reader
        .within(cidr, WithinOptions::default())
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|result| {
            result
                .ok()?
                .decode::<geoip2::Asn<'_>>()
                .ok()??
                .autonomous_system_number
                .map(AsNumber)
        })
        .collect()
}

fn network(reader: &Reader<Cow<'static, [u8]>>, address: IpAddr) -> Option<NetworkName> {
    let record = autonomous_system(reader, address)?;
    Some(NetworkName {
        number: AsNumber(record.autonomous_system_number?),
        name: record
            .autonomous_system_organization
            .unwrap_or_default()
            .to_owned(),
    })
}

fn autonomous_system<'reader>(
    reader: &'reader Reader<Cow<'static, [u8]>>,
    address: IpAddr,
) -> Option<geoip2::Asn<'reader>> {
    reader
        .lookup(address)
        .ok()?
        .decode::<geoip2::Asn<'_>>()
        .ok()?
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
