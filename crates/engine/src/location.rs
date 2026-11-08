use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, LazyLock, OnceLock, PoisonError, RwLock};

use ipnetwork::{IpNetwork, Ipv4Network};
use maxminddb::{Reader, WithinOptions, geoip2};

use crate::block::AddressBlock;

#[cfg(test)]
mod hex;

const BUILT_IN_COUNTRIES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/user-country-ipv4.mmdb"));
const BUILT_IN_NETWORKS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/origin-asn-ipv4.mmdb"));
const BUILT_IN_REGIONS: &str = include_str!("location/m49.csv");

static ATLAS: LazyLock<Atlas> = LazyLock::new(Atlas::built_in);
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
    ATLAS.locate(address)
}

pub(crate) fn atlas() -> &'static Atlas {
    &ATLAS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Layout {
    Countries,
    Networks,
}

pub(crate) struct Database {
    reader: Reader<Cow<'static, [u8]>>,
    records: OnceLock<usize>,
}

impl Database {
    fn built_in(layout: Layout) -> Option<Self> {
        let bytes = match layout {
            Layout::Countries => BUILT_IN_COUNTRIES,
            Layout::Networks => BUILT_IN_NETWORKS,
        };
        Some(Self {
            reader: Reader::from_source(Cow::Borrowed(bytes)).ok()?,
            records: OnceLock::new(),
        })
    }

    pub(crate) fn open(download: Vec<u8>, layout: Layout) -> Result<Self, String> {
        let reader = Reader::from_source(Cow::Owned(download))
            .map_err(|error| format!("the file isn't a GeoIP database: {error}"))?;
        let expected = Self::built_in(layout)
            .map(|database| {
                let metadata = database.reader.metadata();
                (metadata.database_type.clone(), metadata.ip_version)
            })
            .unwrap_or_default();
        let metadata = reader.metadata();
        let found = (metadata.database_type.clone(), metadata.ip_version);
        if found != expected {
            return Err(format!(
                "the database is {} for IPv{}, not {} for IPv{}",
                found.0, found.1, expected.0, expected.1
            ));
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

pub(crate) struct Atlas {
    countries: RwLock<Option<Arc<Database>>>,
    networks: RwLock<Option<Arc<Database>>>,
}

impl Atlas {
    pub(crate) fn built_in() -> Self {
        Self {
            countries: RwLock::new(Database::built_in(Layout::Countries).map(Arc::new)),
            networks: RwLock::new(Database::built_in(Layout::Networks).map(Arc::new)),
        }
    }

    fn slot(&self, layout: Layout) -> &RwLock<Option<Arc<Database>>> {
        match layout {
            Layout::Countries => &self.countries,
            Layout::Networks => &self.networks,
        }
    }

    pub(crate) fn install(&self, layout: Layout, database: Arc<Database>) {
        *self
            .slot(layout)
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(database);
    }

    pub(crate) fn database(&self, layout: Layout) -> Option<Arc<Database>> {
        self.slot(layout)
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn locate(&self, address: Ipv4Addr) -> Location {
        let address = IpAddr::V4(address);
        Location {
            country: self
                .database(Layout::Countries)
                .and_then(|database| country(&database.reader, address)),
            network: self
                .database(Layout::Networks)
                .and_then(|database| network(&database.reader, address)),
        }
    }

    pub(crate) fn networks_within(&self, block: AddressBlock) -> Vec<u32> {
        let cidr = Ipv4Network::new(block.first_address(), block.prefix_length())
            .ok()
            .map(IpNetwork::V4);
        self.database(Layout::Networks)
            .zip(cidr)
            .map(|(database, cidr)| networks_in(&database.reader, cidr))
            .unwrap_or_default()
    }

    pub(crate) fn network_number(&self, address: Ipv4Addr) -> Option<u32> {
        let database = self.database(Layout::Networks)?;
        autonomous_system(&database.reader, IpAddr::V4(address))?.autonomous_system_number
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

fn networks_in(reader: &Reader<Cow<'static, [u8]>>, cidr: IpNetwork) -> Vec<u32> {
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
        })
        .collect()
}

fn network(reader: &Reader<Cow<'static, [u8]>>, address: IpAddr) -> Option<Network> {
    let record = autonomous_system(reader, address)?;
    Some(Network {
        number: record.autonomous_system_number?,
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
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use super::{
        Atlas, BUILT_IN_NETWORKS, BUILT_IN_REGIONS, Continent, Country, Database, Layout, Location,
        Network, continents, locate,
    };
    use crate::block::AddressBlock;

    const FIXTURE_COUNTRIES: &[u8] = include_bytes!("location/test-countries.mmdb");
    const FIXTURE_NETWORKS: &[u8] = include_bytes!("location/test-networks.mmdb");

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
    fn lists_the_networks_inside_a_block() {
        let atlas = Atlas::built_in();
        let inside = |text| {
            AddressBlock::try_from(text)
                .map(|block| atlas.networks_within(block))
                .expect("a block")
        };
        assert_eq!(inside("104.255.104.0/24"), [46_555]);
        assert_eq!(inside("192.0.2.0/24"), []);
    }

    #[test]
    fn finds_nothing_for_a_private_address() {
        assert_eq!(locate(Ipv4Addr::new(192, 168, 137, 1)), Location::default());
    }

    #[test]
    fn answers_from_a_refreshed_database_once_it_is_installed() {
        let atlas = Atlas::built_in();
        let address = Ipv4Addr::new(1, 2, 3, 4);
        let before = atlas.locate(address);
        assert_eq!(
            atlas.network_number(address),
            before.network.as_ref().map(|network| network.number)
        );
        let networks = Database::open(FIXTURE_NETWORKS.to_vec(), Layout::Networks)
            .expect("the fixture is an ASN database");
        atlas.install(Layout::Networks, Arc::new(networks));
        let after = atlas.locate(address);
        assert_eq!(
            after.network,
            Some(Network {
                number: 64_500,
                name: "Fixture Networks".to_owned(),
            })
        );
        assert_eq!(atlas.network_number(address), Some(64_500));
        assert_eq!(after.country, before.country);
        let countries = Database::open(FIXTURE_COUNTRIES.to_vec(), Layout::Countries)
            .expect("the fixture is a country database");
        atlas.install(Layout::Countries, Arc::new(countries));
        assert_eq!(
            atlas.locate(address).country.map(|country| country.code),
            Some("FI".to_owned())
        );
        assert_eq!(atlas.locate(Ipv4Addr::new(1, 2, 4, 4)), Location::default());
        assert_eq!(atlas.network_number(Ipv4Addr::new(1, 2, 4, 4)), None);
        assert_eq!(locate(address), before);
    }

    #[test]
    fn refuses_a_download_that_is_not_the_same_kind_of_database() {
        for (download, layout) in [
            (FIXTURE_NETWORKS, Layout::Countries),
            (FIXTURE_COUNTRIES, Layout::Networks),
            (b"not a database".as_slice(), Layout::Countries),
        ] {
            assert!(Database::open(download.to_vec(), layout).is_err());
        }
        let mut for_ipv6 = FIXTURE_COUNTRIES.to_vec();
        let version = for_ipv6
            .windows(12)
            .position(|bytes| bytes == b"ip_version\xa1\x04")
            .expect("the fixture names its IP version")
            + 11;
        for_ipv6[version] = 6;
        assert_eq!(
            Database::open(for_ipv6, Layout::Countries).err(),
            Some(
                "the database is Country (compat=GeoLite2-Country) for IPv6, not Country (compat=GeoLite2-Country) for IPv4"
                    .to_owned()
            )
        );
        let refreshed = Database::open(BUILT_IN_NETWORKS.to_vec(), Layout::Networks)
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
