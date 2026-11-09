use std::borrow::Cow;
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
    records: OnceLock<usize>,
    layout: MaxMindLayout,
}

impl MaxMindDatabase {
    pub(super) fn built_in(layout: MaxMindLayout) -> Option<Self> {
        let bytes = match layout {
            MaxMindLayout::Countries => BUILT_IN_COUNTRIES,
            MaxMindLayout::Networks => BUILT_IN_NETWORKS,
        };
        Some(Self {
            reader: Reader::from_source(Cow::Borrowed(bytes)).ok()?,
            records: OnceLock::new(),
            layout,
        })
    }

    pub(crate) fn open(download: Vec<u8>, layout: MaxMindLayout) -> Result<Self, GeoIpError> {
        let expected =
            Self::built_in(layout).map(|database| database.reader.metadata().database_type.clone());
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

    pub(crate) fn records(&self) -> usize {
        *self.records.get_or_init(|| count(&self.reader))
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

    pub(crate) fn records(&self) -> usize {
        *self.records.get_or_init(|| count(&self.reader))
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
    use super::GeoIpError;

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
