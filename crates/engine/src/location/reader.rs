use std::borrow::Cow;
#[cfg(test)]
use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnetwork::IpNetwork;
use maxminddb::{Metadata, Mmap, Reader, WithinOptions, geoip2};

use super::geofeed::NO_COUNTRY;
use super::packed::inflate;
use crate::location::{AsNumber, Coordinates, Country, NetworkName, Place, Zone, ZoneCities};
use crate::message::Message;

#[expect(
    clippy::large_include_file,
    reason = "the country data is shipped inside the .exe so lookups need no download"
)]
pub(super) const PACKED_COUNTRIES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/dbip-country-lite.mmdb.gz"));
#[expect(
    clippy::large_include_file,
    reason = "the network data is shipped inside the .exe so lookups need no download"
)]
pub(super) const PLAIN_NETWORKS: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/origin-asn-ipv4.mmdb"));
static BUILT_IN_COUNTRIES: BuiltIn = BuiltIn::packed(PACKED_COUNTRIES);
static BUILT_IN_NETWORKS: BuiltIn = BuiltIn::plain(PLAIN_NETWORKS);
static COUNTRY_NAMES: OnceLock<BTreeMap<String, String>> = OnceLock::new();
const COUNTRIES_KIND: &str = "DBIP-Country-Lite";
const NETWORKS_KIND: &str = "ASN (compat=GeoLite2-ASN)";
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

impl MaxMindLayout {
    fn kind(self) -> &'static str {
        match self {
            Self::Countries => COUNTRIES_KIND,
            Self::Networks => NETWORKS_KIND,
        }
    }

    fn built_in(self) -> &'static BuiltIn {
        match self {
            Self::Countries => &BUILT_IN_COUNTRIES,
            Self::Networks => &BUILT_IN_NETWORKS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeoIpError {
    Unreadable(Message),
    Loops,
    BuiltInUnreadable,
    WrongDatabase { found: Message, expected: Message },
}

impl GeoIpError {
    fn unreadable(error: impl fmt::Display) -> Self {
        Self::Unreadable(Message::new(error.to_string()))
    }
}

#[derive(Clone, Copy, Debug)]
enum Form {
    Packed,
    Plain,
}

#[derive(Debug)]
pub(super) struct BuiltIn {
    bytes: &'static [u8],
    form: Form,
    opened: OnceLock<Option<Opened>>,
}

impl BuiltIn {
    pub(super) const fn packed(bytes: &'static [u8]) -> Self {
        Self {
            bytes,
            form: Form::Packed,
            opened: OnceLock::new(),
        }
    }

    pub(super) const fn plain(bytes: &'static [u8]) -> Self {
        Self {
            bytes,
            form: Form::Plain,
            opened: OnceLock::new(),
        }
    }

    fn opened(&self) -> Option<&Opened> {
        self.opened
            .get_or_init(|| {
                let bytes = match self.form {
                    Form::Packed => Cow::Owned(inflate(self.bytes)?),
                    Form::Plain => Cow::Borrowed(self.bytes),
                };
                let reader = Reader::from_source(bytes).ok()?;
                Some(Opened::Loaded(reader))
            })
            .as_ref()
    }

    #[cfg(test)]
    pub(super) fn is_opened(&self) -> bool {
        self.opened.get().is_some()
    }
}

#[derive(Debug)]
enum Held {
    BuiltIn(&'static BuiltIn),
    Downloaded(Box<Opened>),
}

impl Held {
    fn opened(&self) -> Option<&Opened> {
        match self {
            Self::BuiltIn(built_in) => built_in.opened(),
            Self::Downloaded(opened) => Some(opened.as_ref()),
        }
    }
}

#[derive(Debug)]
pub(crate) struct MaxMindDatabase {
    reader: Held,
    records: Records,
    layout: MaxMindLayout,
}

impl MaxMindDatabase {
    pub(super) fn built_in(layout: MaxMindLayout) -> Self {
        Self::of(layout.built_in(), layout)
    }

    pub(super) fn of(built_in: &'static BuiltIn, layout: MaxMindLayout) -> Self {
        Self {
            reader: Held::BuiltIn(built_in),
            records: OnceLock::from(Ok(0)),
            layout,
        }
    }

    pub(crate) fn open(download: Vec<u8>, layout: MaxMindLayout) -> Result<Self, GeoIpError> {
        Self::opened(download, Some(layout.kind().to_owned()), layout)
    }

    pub(crate) fn mapped(path: &Path, layout: MaxMindLayout) -> Result<Self, GeoIpError> {
        let reader = unsafe { Reader::open_mmap(path) }.map_err(GeoIpError::unreadable)?;
        Self::checked(
            Opened::Mapped(reader),
            Some(layout.kind().to_owned()),
            layout,
        )
    }

    pub(super) fn opened(
        download: Vec<u8>,
        kind: Option<String>,
        layout: MaxMindLayout,
    ) -> Result<Self, GeoIpError> {
        let reader = Reader::from_source(Cow::Owned(download)).map_err(GeoIpError::unreadable)?;
        Self::checked(Opened::Loaded(reader), kind, layout)
    }

    fn checked(
        reader: Opened,
        kind: Option<String>,
        layout: MaxMindLayout,
    ) -> Result<Self, GeoIpError> {
        let expected = kind.ok_or(GeoIpError::BuiltInUnreadable)?;
        let found = &reader.metadata().database_type;
        if *found != expected {
            return Err(GeoIpError::WrongDatabase {
                found: Message::new(found.clone()),
                expected: Message::new(expected),
            });
        }
        Ok(Self {
            reader: Held::Downloaded(Box::new(reader)),
            records: OnceLock::new(),
            layout,
        })
    }

    pub(crate) fn remapped(&self, path: &Path) -> Option<Self> {
        let mapped = unsafe { Reader::open_mmap(path) }.ok()?;
        (mapped.metadata() == self.reader.opened()?.metadata()).then(|| Self {
            reader: Held::Downloaded(Box::new(Opened::Mapped(mapped))),
            records: self.records.clone(),
            layout: self.layout,
        })
    }

    #[cfg(test)]
    pub(crate) fn is_mapped(&self) -> bool {
        matches!(&self.reader, Held::Downloaded(opened) if matches!(**opened, Opened::Mapped(_)))
    }

    pub(crate) fn layout(&self) -> MaxMindLayout {
        self.layout
    }

    pub(crate) fn built(&self) -> Option<SystemTime> {
        built_at(self.reader.opened()?.metadata())
    }

    #[cfg(test)]
    pub(crate) fn nodes(&self) -> u32 {
        self.reader
            .opened()
            .map_or(0, |opened| opened.metadata().node_count)
    }

    pub(crate) fn walked(&self) -> Result<usize, GeoIpError> {
        self.records
            .get_or_init(|| self.reader.opened().map_or(Ok(0), Opened::count))
            .clone()
    }

    pub(crate) fn records(&self) -> usize {
        self.walked().unwrap_or(0)
    }

    pub(crate) fn is_empty(&self) -> bool {
        !self.reader.opened().is_some_and(Opened::has_a_record)
    }

    pub(super) fn country(&self, address: IpAddr) -> Option<Country> {
        let record = self.reader.opened()?.country(address)?;
        let code = record.country.iso_code.filter(|code| *code != NO_COUNTRY)?;
        Some(Country {
            code: code.to_owned(),
        })
    }

    pub(super) fn network(&self, address: IpAddr) -> Option<NetworkName> {
        let record = self.reader.opened()?.autonomous_system(address)?;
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
            self.reader
                .opened()?
                .autonomous_system(address)?
                .autonomous_system_number?,
        ))
    }

    pub(super) fn within(&self, network: IpNetwork) -> Vec<AsNumber> {
        self.reader
            .opened()
            .map_or_default(|opened| opened.within(network))
    }
}

type Records = OnceLock<Result<usize, GeoIpError>>;

#[derive(Debug)]
enum Opened {
    Loaded(Reader<Cow<'static, [u8]>>),
    Mapped(Reader<Mmap>),
}

impl Opened {
    fn metadata(&self) -> &Metadata {
        match self {
            Self::Loaded(reader) => reader.metadata(),
            Self::Mapped(reader) => reader.metadata(),
        }
    }

    fn count(&self) -> Result<usize, GeoIpError> {
        match self {
            Self::Loaded(reader) => count(reader),
            Self::Mapped(reader) => count(reader),
        }
    }

    fn country_names(&self) -> BTreeMap<String, String> {
        match self {
            Self::Loaded(reader) => country_names(reader),
            Self::Mapped(reader) => country_names(reader),
        }
    }

    fn has_a_record(&self) -> bool {
        match self {
            Self::Loaded(reader) => has_a_record(reader),
            Self::Mapped(reader) => has_a_record(reader),
        }
    }

    fn city(&self, address: IpAddr) -> Option<geoip2::City<'_>> {
        match self {
            Self::Loaded(reader) => city(reader, address),
            Self::Mapped(reader) => city(reader, address),
        }
    }

    fn country(&self, address: IpAddr) -> Option<geoip2::Country<'_>> {
        match self {
            Self::Loaded(reader) => country(reader, address),
            Self::Mapped(reader) => country(reader, address),
        }
    }

    fn autonomous_system(&self, address: IpAddr) -> Option<geoip2::Asn<'_>> {
        match self {
            Self::Loaded(reader) => autonomous_system(reader, address),
            Self::Mapped(reader) => autonomous_system(reader, address),
        }
    }

    fn within(&self, network: IpNetwork) -> Vec<AsNumber> {
        match self {
            Self::Loaded(reader) => within(reader, network),
            Self::Mapped(reader) => within(reader, network),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Cities {
    reader: Arc<Opened>,
    records: Records,
}

impl Cities {
    pub(crate) fn open(download: Vec<u8>) -> Result<Self, GeoIpError> {
        let reader = Reader::from_source(Cow::Owned(download)).map_err(GeoIpError::unreadable)?;
        Self::checked(Opened::Loaded(reader))
    }

    pub(crate) fn mapped(path: &Path) -> Result<Self, GeoIpError> {
        let reader = unsafe { Reader::open_mmap(path) }.map_err(GeoIpError::unreadable)?;
        Self::checked(Opened::Mapped(reader))
    }

    fn checked(reader: Opened) -> Result<Self, GeoIpError> {
        let found = &reader.metadata().database_type;
        if found != CITIES {
            return Err(GeoIpError::WrongDatabase {
                found: Message::new(found.clone()),
                expected: Message::new(CITIES),
            });
        }
        Ok(Self {
            reader: Arc::new(reader),
            records: OnceLock::new(),
        })
    }

    pub(crate) fn remapped(&self, path: &Path) -> Option<Self> {
        Self::mapped(path)
            .ok()
            .filter(|mapped| mapped.reader.metadata() == self.reader.metadata())
            .map(|mapped| Self {
                reader: mapped.reader,
                records: self.records.clone(),
            })
    }

    #[cfg(test)]
    pub(crate) fn is_mapped(&self) -> bool {
        matches!(*self.reader, Opened::Mapped(_))
    }

    pub(crate) fn built(&self) -> Option<SystemTime> {
        built_at(self.reader.metadata())
    }

    #[cfg(test)]
    pub(crate) fn nodes(&self) -> u32 {
        self.reader.metadata().node_count
    }

    pub(crate) fn walked(&self) -> Result<usize, GeoIpError> {
        self.records.get_or_init(|| self.reader.count()).clone()
    }

    pub(crate) fn records(&self) -> usize {
        self.walked().unwrap_or(0)
    }

    pub(crate) fn is_empty(&self) -> bool {
        !self.reader.has_a_record()
    }

    pub(crate) fn country(&self, address: IpAddr) -> Option<Country> {
        let code = self.reader.city(address)?.country.iso_code?;
        Some(Country {
            code: code.to_owned(),
        })
    }

    pub(crate) fn zone(&self, address: IpAddr) -> Option<Zone> {
        let record = self.reader.city(address)?;
        record.city.names.english?;
        ZoneCities::built_in()?.nearest(
            record.country.iso_code?,
            Coordinates::new(record.location.latitude?, record.location.longitude?)?,
        )
    }

    pub(crate) fn place(&self, address: IpAddr) -> Option<Place> {
        let record = self.reader.city(address)?;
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

fn built_at(metadata: &Metadata) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_secs(metadata.build_epoch))
}

fn most_items<S>(reader: &Reader<S>) -> Result<usize, GeoIpError>
where
    S: AsRef<[u8]>,
{
    usize::try_from(reader.metadata().node_count)
        .map(|nodes| nodes.saturating_add(1))
        .map_err(GeoIpError::unreadable)
}

fn has_a_record<S>(reader: &Reader<S>) -> bool
where
    S: AsRef<[u8]>,
{
    most_items(reader).is_ok_and(|limit| {
        reader
            .networks(WithinOptions::default())
            .is_ok_and(|networks| networks.take(limit).any(|network| network.is_ok()))
    })
}

fn count<S>(reader: &Reader<S>) -> Result<usize, GeoIpError>
where
    S: AsRef<[u8]>,
{
    #[cfg(test)]
    WALKS.with(|walks| walks.set(walks.get().saturating_add(1)));
    let limit = most_items(reader)?;
    let networks = reader
        .networks(WithinOptions::default())
        .map_err(GeoIpError::unreadable)?;
    let mut records = 0_usize;
    for (seen, network) in networks.enumerate() {
        if seen >= limit {
            return Err(GeoIpError::Loops);
        }
        if network.is_ok() {
            records = records.saturating_add(1);
        }
    }
    Ok(records)
}

fn city<S>(reader: &Reader<S>, address: IpAddr) -> Option<geoip2::City<'_>>
where
    S: AsRef<[u8]>,
{
    reader
        .lookup(address)
        .ok()?
        .decode::<geoip2::City<'_>>()
        .ok()?
}

pub(super) fn country_name(code: &str) -> Option<&'static str> {
    COUNTRY_NAMES
        .get_or_init(|| {
            BUILT_IN_COUNTRIES
                .opened()
                .map_or_else(BTreeMap::new, Opened::country_names)
        })
        .get(code)
        .map(String::as_str)
}

fn country_names<S>(reader: &Reader<S>) -> BTreeMap<String, String>
where
    S: AsRef<[u8]>,
{
    let mut decoded = HashSet::new();
    reader
        .networks(WithinOptions::default())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|lookup| lookup.offset().is_some_and(|offset| decoded.insert(offset)))
        .filter_map(|lookup| {
            let record = lookup.decode::<geoip2::Country<'_>>().ok()??.country;
            let code = record.iso_code.filter(|code| *code != NO_COUNTRY)?;
            Some((code.to_owned(), record.names.english?.trim().to_owned()))
        })
        .collect()
}

fn country<S>(reader: &Reader<S>, address: IpAddr) -> Option<geoip2::Country<'_>>
where
    S: AsRef<[u8]>,
{
    reader
        .lookup(address)
        .ok()?
        .decode::<geoip2::Country<'_>>()
        .ok()?
}

fn autonomous_system<S>(reader: &Reader<S>, address: IpAddr) -> Option<geoip2::Asn<'_>>
where
    S: AsRef<[u8]>,
{
    reader
        .lookup(address)
        .ok()?
        .decode::<geoip2::Asn<'_>>()
        .ok()?
}

fn within<S>(reader: &Reader<S>, network: IpNetwork) -> Vec<AsNumber>
where
    S: AsRef<[u8]>,
{
    reader
        .within(network, WithinOptions::default())
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|lookup| {
            lookup
                .ok()?
                .decode::<geoip2::Asn<'_>>()
                .ok()??
                .autonomous_system_number
                .map(AsNumber)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    #[cfg(windows)]
    use std::env;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    #[cfg(windows)]
    use std::path::PathBuf;

    use super::{Cities, GeoIpError, MaxMindDatabase, MaxMindLayout, Message, WALKS};
    use crate::location::{AsNumber, Country, NetworkName, Place, Zone};
    use crate::testing::Scratch;
    use crate::testing::fixtures::{
        CITIES, CITIES_CITY_ONLY, CITIES_NAMELESS, CITIES_V6, CITIES_ZONES, COUNTRIES, NETWORKS,
        NETWORKS_V6,
    };

    const HELSINKI: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));

    #[test]
    fn maps_a_city_file_and_answers_like_the_loaded_one() {
        let scratch = Scratch::new();
        let path = scratch.path().join("cities.mmdb");
        fs::write(&path, CITIES).expect("the fixture writes");
        WALKS.with(|walks| walks.set(0));
        let mapped = Cities::mapped(&path).expect("the fixture maps");
        let loaded = Cities::open(CITIES.to_vec()).expect("the fixture opens");
        assert!(mapped.is_mapped());
        assert!(!loaded.is_mapped());
        assert_eq!(
            mapped.place(HELSINKI).map(|place| place.city),
            Some(Some("Helsinki".to_owned()))
        );
        assert_eq!(mapped.place(HELSINKI), loaded.place(HELSINKI));
        assert_eq!(
            (mapped.built(), mapped.nodes(), mapped.is_empty()),
            (loaded.built(), loaded.nodes(), false)
        );
        assert_eq!(WALKS.with(Cell::get), 0, "mapping walks nothing");
        assert_eq!((mapped.walked(), mapped.records()), (Ok(1), 1));
    }

    #[test]
    fn maps_a_database_file_and_answers_like_the_loaded_one() {
        let scratch = Scratch::new();
        let networks_path = scratch.path().join("networks.mmdb");
        let countries_path = scratch.path().join("countries.mmdb");
        fs::write(&networks_path, NETWORKS).expect("the fixture writes");
        fs::write(&countries_path, COUNTRIES).expect("the fixture writes");
        WALKS.with(|walks| walks.set(0));
        let mapped_networks = MaxMindDatabase::mapped(&networks_path, MaxMindLayout::Networks)
            .expect("the fixture maps");
        let loaded_networks = MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture opens");
        let mapped_countries = MaxMindDatabase::mapped(&countries_path, MaxMindLayout::Countries)
            .expect("the fixture maps");
        assert!(mapped_networks.is_mapped() && mapped_countries.is_mapped());
        assert!(!loaded_networks.is_mapped());
        assert_eq!(
            mapped_networks.network(HELSINKI),
            Some(NetworkName {
                number: AsNumber(64_500),
                name: "Fixture Networks".to_owned(),
            })
        );
        assert_eq!(
            mapped_networks.network(HELSINKI),
            loaded_networks.network(HELSINKI)
        );
        assert_eq!(
            mapped_countries.country(HELSINKI),
            Some(Country {
                code: "FI".to_owned(),
            })
        );
        assert_eq!(
            (
                mapped_networks.built(),
                mapped_networks.nodes(),
                mapped_networks.is_empty(),
                mapped_networks.layout()
            ),
            (
                loaded_networks.built(),
                loaded_networks.nodes(),
                false,
                MaxMindLayout::Networks
            )
        );
        assert_eq!(WALKS.with(Cell::get), 0, "mapping walks nothing");
        assert_eq!(
            (mapped_networks.walked(), mapped_networks.records()),
            (Ok(1), 1)
        );
    }

    #[test]
    fn refuses_to_map_what_is_not_the_wanted_database() {
        let scratch = Scratch::new();
        let path = scratch.path().join("database.mmdb");
        let is_unreadable = |mapped: Result<MaxMindDatabase, GeoIpError>| {
            matches!(mapped.err(), Some(GeoIpError::Unreadable(_)))
        };
        assert!(
            is_unreadable(MaxMindDatabase::mapped(&path, MaxMindLayout::Networks)),
            "a missing file"
        );
        fs::write(&path, b"").expect("the empty file writes");
        assert!(
            is_unreadable(MaxMindDatabase::mapped(&path, MaxMindLayout::Networks)),
            "an empty file"
        );
        fs::write(&path, b"not a database").expect("the broken file writes");
        assert!(
            is_unreadable(MaxMindDatabase::mapped(&path, MaxMindLayout::Networks)),
            "a broken file"
        );
        fs::write(&path, CITIES).expect("the fixture writes");
        assert_eq!(
            MaxMindDatabase::mapped(&path, MaxMindLayout::Networks).err(),
            Some(GeoIpError::WrongDatabase {
                found: Message::new("DBIP-City-Lite"),
                expected: Message::new("ASN (compat=GeoLite2-ASN)"),
            })
        );
    }

    #[test]
    fn remaps_a_counted_database_only_onto_the_same_database() {
        let scratch = Scratch::new();
        let same = scratch.path().join("same.mmdb");
        let other = scratch.path().join("other.mmdb");
        fs::write(&same, NETWORKS).expect("the fixture writes");
        fs::write(&other, NETWORKS_V6).expect("the fixture writes");
        let loaded = MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture opens");
        assert_eq!(loaded.walked(), Ok(1));
        WALKS.with(|walks| walks.set(0));
        let remapped = loaded.remapped(&same).expect("the same database remaps");
        assert!(remapped.is_mapped());
        assert_eq!(remapped.layout(), MaxMindLayout::Networks);
        assert_eq!(remapped.records(), 1);
        assert_eq!(WALKS.with(Cell::get), 0, "the count comes with the remap");
        assert_eq!(remapped.network(HELSINKI), loaded.network(HELSINKI));
        assert!(loaded.remapped(&other).is_none(), "another database");
        assert!(
            loaded
                .remapped(&scratch.path().join("missing.mmdb"))
                .is_none(),
            "a missing file"
        );
    }

    #[test]
    fn reads_the_country_of_a_city_and_a_place_with_only_a_city() {
        let city_only = Cities::open(CITIES_CITY_ONLY.to_vec()).expect("the fixture opens");
        assert_eq!(
            city_only.country(HELSINKI),
            Some(Country {
                code: "SG".to_owned(),
            })
        );
        assert_eq!(
            city_only.place(HELSINKI),
            Some(Place {
                region: None,
                city: Some("Singapore (Bishan)".to_owned()),
            })
        );
        let nameless = Cities::open(CITIES_NAMELESS.to_vec()).expect("the fixture opens");
        assert_eq!(nameless.place(HELSINKI), None);
    }

    #[test]
    fn reads_the_zone_of_a_city_row_that_names_a_city_and_gives_its_point() {
        let cities = Cities::open(CITIES_ZONES.to_vec()).expect("the fixture opens");
        let zone = |address: [u8; 4]| cities.zone(IpAddr::from(address));
        assert_eq!(zone([5, 6, 7, 8]), Some(Zone::named("America/Chicago")));
        assert_eq!(zone([9, 10, 11, 12]), Some(Zone::named("America/Denver")));
        assert_eq!(zone([13, 14, 15, 16]), None, "a city with no point");
        assert_eq!(zone([17, 18, 19, 20]), None, "a point with no city");
        assert_eq!(zone([99, 99, 99, 99]), None, "an address no row covers");
        let helsinki = Cities::open(CITIES.to_vec()).expect("the fixture opens");
        assert_eq!(helsinki.zone(HELSINKI), None);
    }

    #[test]
    fn refuses_to_map_what_is_not_a_city_database() {
        let scratch = Scratch::new();
        let path = scratch.path().join("cities.mmdb");
        let is_unreadable = |mapped: Result<Cities, GeoIpError>| {
            matches!(mapped.err(), Some(GeoIpError::Unreadable(_)))
        };
        assert!(is_unreadable(Cities::mapped(&path)), "a missing file");
        fs::write(&path, b"").expect("the empty file writes");
        assert!(is_unreadable(Cities::mapped(&path)), "an empty file");
        fs::write(&path, b"not a database").expect("the broken file writes");
        assert!(is_unreadable(Cities::mapped(&path)), "a broken file");
        fs::write(&path, NETWORKS).expect("the fixture writes");
        assert_eq!(
            Cities::mapped(&path).err(),
            Some(GeoIpError::WrongDatabase {
                found: Message::new("ASN (compat=GeoLite2-ASN)"),
                expected: Message::new("DBIP-City-Lite"),
            })
        );
    }

    #[test]
    fn remaps_a_counted_city_file_only_onto_the_same_database() {
        let scratch = Scratch::new();
        let same = scratch.path().join("same.mmdb");
        let other = scratch.path().join("other.mmdb");
        fs::write(&same, CITIES).expect("the fixture writes");
        fs::write(&other, CITIES_V6).expect("the fixture writes");
        let loaded = Cities::open(CITIES.to_vec()).expect("the fixture opens");
        assert_eq!(loaded.walked(), Ok(1));
        WALKS.with(|walks| walks.set(0));
        let remapped = loaded.remapped(&same).expect("the same database remaps");
        assert!(remapped.is_mapped());
        assert_eq!(remapped.records(), 1);
        assert_eq!(WALKS.with(Cell::get), 0, "the count comes with the remap");
        assert_eq!(remapped.place(HELSINKI), loaded.place(HELSINKI));
        assert_eq!(
            loaded.remapped(&other).map(|cities| cities.records()),
            None,
            "another database"
        );
        assert_eq!(
            loaded
                .remapped(&scratch.path().join("missing.mmdb"))
                .map(|cities| cities.records()),
            None,
            "a missing file"
        );
    }

    #[test]
    fn opens_the_built_in_databases_without_walking_their_networks() {
        WALKS.with(|walks| walks.set(0));
        for layout in [MaxMindLayout::Countries, MaxMindLayout::Networks] {
            assert!(
                MaxMindDatabase::built_in(layout).nodes() > 0,
                "the built-in database reads"
            );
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

    #[cfg(windows)]
    fn working_set() -> usize {
        use sniffer_bindings::GetCurrentProcess;
        use sniffer_bindings::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};

        let mut counters = PROCESS_MEMORY_COUNTERS::default();
        let size = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS>()).expect("a small size");
        let process = unsafe { GetCurrentProcess() };
        unsafe { GetProcessMemoryInfo(process, &raw mut counters, size) }
            .ok()
            .expect("Windows reports the working set");
        counters.WorkingSetSize
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "needs SNIFFER_GEOIP_FILE, and SNIFFER_GEOIP_OPEN as walked, loaded or mapped"]
    #[expect(clippy::print_stdout, reason = "the test reports by printing")]
    fn measures_the_open_of_a_geoip_file() {
        use std::time::Instant;

        let path = PathBuf::from(
            env::var("SNIFFER_GEOIP_FILE").expect("SNIFFER_GEOIP_FILE names the file"),
        );
        let way = env::var("SNIFFER_GEOIP_OPEN").expect("SNIFFER_GEOIP_OPEN names the way");
        let layout = match env::var("SNIFFER_GEOIP_LAYOUT").as_deref() {
            Ok("countries") => Some(MaxMindLayout::Countries),
            Ok("networks") => Some(MaxMindLayout::Networks),
            _ => None,
        };
        let started = Instant::now();
        let bytes = (way != "mapped").then(|| fs::read(&path).expect("the file reads"));
        let read = started.elapsed();
        let opening = Instant::now();
        if let Some(known_layout) = layout {
            let database =
                MaxMindDatabase::open(bytes.expect("a daily file is loaded"), known_layout)
                    .expect("the file opens");
            let records = (way == "walked").then(|| database.records());
            println!(
                "way={way} read_ms={:.4} open_ms={:.4} working_set_after_open={} records={}",
                read.as_secs_f64() * 1_000.0_f64,
                opening.elapsed().as_secs_f64() * 1_000.0_f64,
                working_set(),
                records.map_or_else(|| "not walked".to_owned(), |count| count.to_string())
            );
            return;
        }
        let cities = match bytes {
            Some(file_bytes) => Cities::open(file_bytes),
            None => Cities::mapped(&path),
        }
        .expect("the file opens");
        let records = (way == "walked").then(|| cities.records());
        let open = opening.elapsed();
        let after_open = working_set();
        let looking = Instant::now();
        let found = (0..100_000_u32)
            .filter(|index| {
                cities
                    .place(IpAddr::V4(Ipv4Addr::from(index.wrapping_mul(42_949))))
                    .is_some()
            })
            .count();
        let looked = looking.elapsed();
        println!(
            "way={way} read_ms={:.4} open_ms={:.4} working_set_after_open={after_open} working_set_after_lookups={} found={found} lookups_per_second={:.0} records={}",
            read.as_secs_f64() * 1_000.0_f64,
            open.as_secs_f64() * 1_000.0_f64,
            working_set(),
            100_000.0_f64 / looked.as_secs_f64(),
            records.map_or_else(|| "not walked".to_owned(), |count| count.to_string())
        );
    }
}
