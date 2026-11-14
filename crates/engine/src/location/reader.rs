use std::borrow::Cow;
#[cfg(test)]
use std::cell::Cell;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnetwork::IpNetwork;
use maxminddb::{Reader, WithinOptions, geoip2};

use crate::location::{AsNumber, Country, NetworkName, Place};

const BUILT_IN_COUNTRIES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/user-country-ipv4.mmdb"));
pub(super) const BUILT_IN_NETWORKS: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/origin-asn-ipv4.mmdb"));
const CITIES: &str = "DBIP-City-Lite";

#[cfg(test)]
thread_local! {
    static WALKS: Cell<usize> = const { Cell::new(0) };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MaxMindLayout {
    Countries,
    Networks,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GeoIpError {
    Unreadable(String),
    BuiltInUnreadable,
    WrongDatabase { found: String, expected: String },
}

impl fmt::Display for GeoIpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(reason) => {
                write!(formatter, "the file isn't a GeoIP database: {reason}")
            }
            Self::BuiltInUnreadable => write!(
                formatter,
                "Sniffer can't read its own copy of a GeoIP database, so it can't tell a download's kind"
            ),
            Self::WrongDatabase { found, expected } => {
                write!(formatter, "the database is {found}, not {expected}")
            }
        }
    }
}

pub(crate) struct MaxMindDatabase {
    reader: Reader<Cow<'static, [u8]>>,
    records: Records,
    layout: MaxMindLayout,
}

fn built_in_reader(layout: MaxMindLayout) -> Option<Reader<Cow<'static, [u8]>>> {
    let bytes = match layout {
        MaxMindLayout::Countries => BUILT_IN_COUNTRIES,
        MaxMindLayout::Networks => BUILT_IN_NETWORKS,
    };
    Reader::from_source(Cow::Borrowed(bytes)).ok()
}

impl MaxMindDatabase {
    pub(super) fn built_in(layout: MaxMindLayout) -> Option<Self> {
        Some(Self {
            reader: built_in_reader(layout)?,
            records: OnceLock::from(Ok(0)),
            layout,
        })
    }

    pub(crate) fn open(download: Vec<u8>, layout: MaxMindLayout) -> Result<Self, GeoIpError> {
        let expected =
            built_in_reader(layout).map(|reader| reader.metadata().database_type.clone());
        Self::opened(download, expected, layout)
    }

    pub(super) fn opened(
        download: Vec<u8>,
        kind: Option<String>,
        layout: MaxMindLayout,
    ) -> Result<Self, GeoIpError> {
        let expected = kind.ok_or(GeoIpError::BuiltInUnreadable)?;
        let reader = Reader::from_source(Cow::Owned(download))
            .map_err(|error| GeoIpError::Unreadable(error.to_string()))?;
        let found = reader.metadata().database_type.clone();
        if found != expected {
            return Err(GeoIpError::WrongDatabase { found, expected });
        }
        Ok(Self {
            reader,
            records: OnceLock::new(),
            layout,
        })
    }

    pub(crate) fn layout(&self) -> MaxMindLayout {
        self.layout
    }

    pub(crate) fn built(&self) -> Option<SystemTime> {
        UNIX_EPOCH.checked_add(Duration::from_secs(self.reader.metadata().build_epoch))
    }

    #[cfg(test)]
    pub(crate) fn nodes(&self) -> u32 {
        self.reader.metadata().node_count
    }

    pub(crate) fn walked(&self) -> Result<usize, GeoIpError> {
        self.records.get_or_init(|| count(&self.reader)).clone()
    }

    pub(crate) fn records(&self) -> usize {
        self.walked().unwrap_or(0)
    }

    pub(crate) fn is_empty(&self) -> bool {
        !has_a_record(&self.reader)
    }

    pub(super) fn country(&self, address: IpAddr) -> Option<Country> {
        let record = self
            .reader
            .lookup(address)
            .ok()?
            .decode::<geoip2::Country<'_>>()
            .ok()??;
        let code = record.country.iso_code?;
        Some(Country {
            code: code.to_owned(),
        })
    }

    pub(super) fn network(&self, address: IpAddr) -> Option<NetworkName> {
        let record = autonomous_system(&self.reader, address)?;
        Some(NetworkName {
            number: AsNumber(record.autonomous_system_number?),
            name: record
                .autonomous_system_organization
                .unwrap_or_default()
                .to_owned(),
        })
    }

    pub(super) fn network_number(&self, address: IpAddr) -> Option<AsNumber> {
        Some(AsNumber(
            autonomous_system(&self.reader, address)?.autonomous_system_number?,
        ))
    }

    pub(super) fn within(&self, cidr: IpNetwork) -> Vec<AsNumber> {
        self.reader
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
}

type Records = OnceLock<Result<usize, GeoIpError>>;

fn most_items<S: AsRef<[u8]>>(reader: &Reader<S>) -> Result<usize, GeoIpError> {
    usize::try_from(reader.metadata().node_count)
        .map(|nodes| nodes.saturating_add(1))
        .map_err(|error| GeoIpError::Unreadable(error.to_string()))
}

fn has_a_record<S: AsRef<[u8]>>(reader: &Reader<S>) -> bool {
    most_items(reader).is_ok_and(|limit| {
        reader
            .networks(WithinOptions::default())
            .is_ok_and(|networks| networks.take(limit).any(|network| network.is_ok()))
    })
}

fn count<S: AsRef<[u8]>>(reader: &Reader<S>) -> Result<usize, GeoIpError> {
    #[cfg(test)]
    WALKS.with(|walks| walks.set(walks.get() + 1));
    let limit = most_items(reader)?;
    let networks = reader
        .networks(WithinOptions::default())
        .map_err(|error| GeoIpError::Unreadable(error.to_string()))?;
    let mut items = 0;
    let mut records = 0;
    for network in networks {
        items += 1;
        if items > limit {
            return Err(GeoIpError::Unreadable("its search tree loops".to_owned()));
        }
        if network.is_ok() {
            records += 1;
        }
    }
    Ok(records)
}

pub(crate) struct Cities {
    reader: Arc<Reader<Vec<u8>>>,
    records: Records,
}

impl Cities {
    pub(crate) fn open(download: Vec<u8>) -> Result<Self, GeoIpError> {
        let reader = Reader::from_source(download)
            .map_err(|error| GeoIpError::Unreadable(error.to_string()))?;
        let found = &reader.metadata().database_type;
        if found != CITIES {
            return Err(GeoIpError::WrongDatabase {
                found: found.clone(),
                expected: CITIES.to_owned(),
            });
        }
        Ok(Self {
            reader: Arc::new(reader),
            records: OnceLock::new(),
        })
    }

    pub(crate) fn built(&self) -> Option<SystemTime> {
        UNIX_EPOCH.checked_add(Duration::from_secs(self.reader.metadata().build_epoch))
    }

    #[cfg(test)]
    pub(crate) fn nodes(&self) -> u32 {
        self.reader.metadata().node_count
    }

    pub(crate) fn walked(&self) -> Result<usize, GeoIpError> {
        self.records.get_or_init(|| count(&self.reader)).clone()
    }

    pub(crate) fn records(&self) -> usize {
        self.walked().unwrap_or(0)
    }

    pub(crate) fn is_empty(&self) -> bool {
        !has_a_record(&self.reader)
    }

    pub(super) fn place(&self, address: IpAddr) -> Option<Place> {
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

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::{Cities, GeoIpError, MaxMindDatabase, MaxMindLayout, WALKS};
    use crate::test_support::fixtures::{CITIES, NETWORKS};

    #[test]
    fn opens_the_built_in_databases_without_walking_their_networks() {
        WALKS.with(|walks| walks.set(0));
        for layout in [MaxMindLayout::Countries, MaxMindLayout::Networks] {
            assert!(MaxMindDatabase::built_in(layout).is_some());
        }
        assert_eq!(
            WALKS.with(Cell::get),
            0,
            "the built-in databases are not walked"
        );
    }

    #[test]
    fn opens_a_download_without_walking_it_and_counts_its_records_once_when_asked() {
        WALKS.with(|walks| walks.set(0));
        let networks = MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture opens");
        let cities = Cities::open(CITIES.to_vec()).expect("the fixture opens");
        assert!(!networks.is_empty());
        assert!(!cities.is_empty());
        assert_eq!(
            WALKS.with(Cell::get),
            0,
            "opening and the empty check walk nothing"
        );
        assert_eq!((networks.records(), networks.walked()), (1, Ok(1)));
        assert_eq!((cities.records(), cities.walked()), (1, Ok(1)));
        assert_eq!(
            WALKS.with(Cell::get),
            2,
            "each database is walked once, when its count is asked for"
        );
    }

    #[test]
    fn says_why_a_geoip_file_will_not_open() {
        assert_eq!(
            GeoIpError::Unreadable("not a database".to_owned()).to_string(),
            "the file isn't a GeoIP database: not a database"
        );
        assert_eq!(
            GeoIpError::WrongDatabase {
                found: "DBIP-City-Lite".to_owned(),
                expected: "GeoIP2-Country".to_owned(),
            }
            .to_string(),
            "the database is DBIP-City-Lite, not GeoIP2-Country"
        );
    }
}
