use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::packed::inflate;
use crate::source::{Provider, Source};
use crate::time::{Date, SECONDS_PER_DAY, days_of_date};

const PACKED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/geonames-cities5000.tsv.gz"));
const MAXIMUM_LATITUDE: f64 = 90.0;
const MAXIMUM_LONGITUDE: f64 = 180.0;
const FIRST_MONTH: u8 = 1;
const LAST_MONTH: u8 = 12;
const FIRST_DAY: u8 = 1;
const LAST_DAY: u8 = 31;

type Direction = [f64; 3];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Zone(&'static str);

impl Zone {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.0
    }

    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub const fn named(name: &'static str) -> Self {
        Self(name)
    }
}

struct City {
    direction: Direction,
    zone: &'static str,
}

impl City {
    fn read(line: &'static str) -> Option<(&'static str, Self)> {
        let mut columns = line.split('\t');
        let country = columns.next()?;
        let latitude = columns.next()?.parse().ok()?;
        let longitude = columns.next()?.parse().ok()?;
        let zone = columns.next()?;
        if columns.next().is_some() || country.is_empty() || zone.is_empty() {
            return None;
        }
        Some((
            country,
            Self {
                direction: Coordinates::new(latitude, longitude)?.direction(),
                zone,
            },
        ))
    }
}

pub(crate) struct ZoneCities {
    list: Provider,
    taken: SystemTime,
    countries: HashMap<&'static str, Vec<City>>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Coordinates {
    latitude: f64,
    longitude: f64,
}

impl Coordinates {
    pub(crate) fn new(latitude: f64, longitude: f64) -> Option<Self> {
        ((-MAXIMUM_LATITUDE..=MAXIMUM_LATITUDE).contains(&latitude)
            && (-MAXIMUM_LONGITUDE..=MAXIMUM_LONGITUDE).contains(&longitude))
        .then_some(Self {
            latitude,
            longitude,
        })
    }

    fn direction(self) -> Direction {
        let (sine_latitude, cosine_latitude) = self.latitude.to_radians().sin_cos();
        let (sine_longitude, cosine_longitude) = self.longitude.to_radians().sin_cos();
        [
            cosine_latitude * cosine_longitude,
            cosine_latitude * sine_longitude,
            sine_latitude,
        ]
    }
}

impl ZoneCities {
    fn parse(text: &'static str) -> Option<Self> {
        let mut lines = text.lines();
        let mut header = lines.next()?.split('\t');
        let owner = header.next()?;
        let key = header.next()?;
        let taken = day_of(header.next()?)?;
        let mut countries: HashMap<&'static str, Vec<City>> = HashMap::new();
        for (country, city) in lines.filter_map(City::read) {
            countries.entry(country).or_default().push(city);
        }
        Some(Self {
            list: Provider::named(owner, key),
            taken,
            countries,
        })
    }

    pub(crate) fn built_in() -> Option<&'static Self> {
        static CITIES: OnceLock<Option<ZoneCities>> = OnceLock::new();
        CITIES
            .get_or_init(|| Self::parse(built_in_text()?))
            .as_ref()
    }

    pub(crate) fn source(&self) -> Source {
        Source::built_in(self.list, self.taken)
    }

    pub(crate) fn nearest(&self, country: &str, coordinates: Coordinates) -> Option<Zone> {
        let place = coordinates.direction();
        self.countries
            .get(country)?
            .iter()
            .map(|city| (closeness(&city.direction, &place), city.zone))
            .max_by(|(first, _), (second, _)| first.total_cmp(second))
            .map(|(_, zone)| Zone(zone))
    }

    #[cfg(test)]
    pub(crate) fn records(&self) -> usize {
        self.countries.values().map(Vec::len).sum()
    }

    #[cfg(test)]
    pub(crate) fn zones(&self) -> Vec<Zone> {
        let mut zones: Vec<Zone> = self
            .countries
            .values()
            .flatten()
            .map(|city| Zone(city.zone))
            .collect();
        zones.sort_by_key(|zone| zone.0);
        zones.dedup();
        zones
    }
}

fn built_in_text() -> Option<&'static str> {
    static TEXT: OnceLock<Option<String>> = OnceLock::new();
    TEXT.get_or_init(|| String::from_utf8(inflate(PACKED)?).ok())
        .as_deref()
}

fn closeness(left: &Direction, right: &Direction) -> f64 {
    left.iter()
        .zip(right)
        .map(|(first, second)| first * second)
        .sum()
}

fn day_of(text: &str) -> Option<SystemTime> {
    let mut parts = text.split('-');
    let date = Date {
        year: parts.next()?.parse().ok()?,
        month: parts.next()?.parse().ok()?,
        day: parts.next()?.parse().ok()?,
    };
    if parts.next().is_some()
        || !(FIRST_MONTH..=LAST_MONTH).contains(&date.month)
        || !(FIRST_DAY..=LAST_DAY).contains(&date.day)
    {
        return None;
    }
    let seconds = days_of_date(date).checked_mul(SECONDS_PER_DAY)?;
    UNIX_EPOCH.checked_add(Duration::from_secs(u64::try_from(seconds).ok()?))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{Coordinates, Zone, ZoneCities, built_in_text, day_of};
    use crate::source::{Origin, Provider};
    use crate::text;

    #[expect(
        clippy::large_include_file,
        reason = "the test compares the packed city list with the file it was packed from"
    )]
    const SOURCE: &str = include_str!("geonames-cities5000.tsv");

    fn built_in() -> &'static ZoneCities {
        ZoneCities::built_in().expect("the built-in cities read")
    }

    fn zone_at(country: &str, latitude: f64, longitude: f64) -> Option<&'static str> {
        built_in()
            .nearest(country, Coordinates::new(latitude, longitude)?)
            .map(Zone::as_str)
    }

    #[test]
    fn keeps_every_row_of_the_built_in_file() {
        assert_eq!(built_in().records(), SOURCE.lines().count() - 1);
        assert!(built_in().records() > 70_000);
    }

    #[test]
    fn inflates_the_built_in_file_to_the_bytes_the_build_packed() {
        assert_eq!(built_in_text(), Some(SOURCE));
    }

    #[test]
    fn names_geonames_cities5000_taken_on_the_day_of_the_download() {
        let source = built_in().source();
        assert_eq!(
            source.origin,
            Origin::List(Provider::named("GeoNames", "cities5000"))
        );
        let header_date = SOURCE
            .lines()
            .next()
            .and_then(|header| header.split('\t').nth(2))
            .expect("the header of the file names its day");
        assert_eq!(text::date(source.as_of), header_date);
    }

    #[test]
    fn gives_each_american_city_the_zone_its_own_city_keeps() {
        for (name, latitude, longitude, zone) in [
            ("New York", 40.712_8_f64, -74.006_0_f64, "America/New_York"),
            ("Dallas", 32.783_1_f64, -96.806_7_f64, "America/Chicago"),
            ("Denver", 39.739_2_f64, -104.984_7_f64, "America/Denver"),
            ("Phoenix", 33.448_4_f64, -112.074_0_f64, "America/Phoenix"),
            (
                "Los Angeles",
                34.052_2_f64,
                -118.243_7_f64,
                "America/Los_Angeles",
            ),
            ("Honolulu", 21.306_9_f64, -157.858_3_f64, "Pacific/Honolulu"),
        ] {
            assert_eq!(zone_at("US", latitude, longitude), Some(zone), "{name}");
        }
    }

    #[test]
    fn gives_each_city_outside_america_the_zone_its_own_city_keeps() {
        for (name, country, latitude, longitude, zone) in [
            (
                "Helsinki",
                "FI",
                60.169_9_f64,
                24.938_4_f64,
                "Europe/Helsinki",
            ),
            ("Tokyo", "JP", 35.676_2_f64, 139.650_3_f64, "Asia/Tokyo"),
            ("Mumbai", "IN", 19.076_0_f64, 72.877_7_f64, "Asia/Kolkata"),
            (
                "Kathmandu",
                "NP",
                27.717_2_f64,
                85.324_0_f64,
                "Asia/Kathmandu",
            ),
            (
                "Sydney",
                "AU",
                -33.868_8_f64,
                151.209_3_f64,
                "Australia/Sydney",
            ),
            (
                "Adelaide",
                "AU",
                -34.928_5_f64,
                138.600_7_f64,
                "Australia/Adelaide",
            ),
        ] {
            assert_eq!(zone_at(country, latitude, longitude), Some(zone), "{name}");
        }
    }

    #[test]
    fn takes_the_zone_only_from_the_cities_of_the_named_country() {
        assert_eq!(zone_at("PT", 38.7223, -9.1393), Some("Europe/Lisbon"));
        assert_eq!(zone_at("ES", 38.7223, -9.1393), Some("Europe/Madrid"));
    }

    #[test]
    fn gives_no_zone_for_a_country_without_cities_or_a_point_off_the_globe() {
        assert_eq!(zone_at("ZZ", 0.0, 0.0), None);
        assert_eq!(zone_at("", 40.0, 10.0), None);
        for (latitude, longitude) in [
            (90.5_f64, 0.0_f64),
            (-90.5_f64, 0.0_f64),
            (0.0_f64, 180.5_f64),
            (0.0_f64, -180.5_f64),
            (f64::NAN, 0.0_f64),
            (0.0_f64, f64::NAN),
            (f64::INFINITY, 0.0_f64),
        ] {
            assert_eq!(zone_at("US", latitude, longitude), None, "{latitude}");
        }
    }

    #[test]
    fn lists_each_zone_of_the_built_in_cities_once() {
        let zones = built_in().zones();
        let names: Vec<&str> = zones.iter().map(|zone| zone.as_str()).collect();
        assert!(names.is_sorted_by(|before, after| before < after));
        for zone in [
            "America/Chicago",
            "Asia/Kathmandu",
            "Europe/Helsinki",
            "Pacific/Auckland",
        ] {
            assert!(names.contains(&zone), "{zone}");
        }
    }

    #[test]
    fn reads_a_file_row_by_row_and_skips_what_is_not_a_city() {
        let text = "Owner\tkey\t2026-01-31\n\
            FI\t60.17\t24.94\tEurope/Helsinki\n\
            FI\t61.50\t23.76\n\
            FI\t61.50\t23.76\tEurope/Helsinki\tmore\n\
            FI\tnorth\t23.76\tEurope/Helsinki\n\
            FI\t91.00\t23.76\tEurope/Helsinki\n\
            FI\t61.50\t181.00\tEurope/Helsinki\n\
            \t61.50\t23.76\tEurope/Helsinki\n\
            FI\t61.50\t23.76\t\n\
            SE\t59.33\t18.07\tEurope/Stockholm\n";
        let cities = ZoneCities::parse(text).expect("the header reads");
        assert_eq!(cities.records(), 2);
        let place = Coordinates::new(61.0, 24.0).expect("the coordinates are on Earth");
        assert_eq!(
            cities.nearest("FI", place).map(Zone::as_str),
            Some("Europe/Helsinki")
        );
        assert_eq!(
            cities.nearest("SE", place).map(Zone::as_str),
            Some("Europe/Stockholm")
        );
        assert_eq!(
            cities.source().origin,
            Origin::List(Provider::named("Owner", "key"))
        );
        assert_eq!(text::date(cities.source().as_of), "2026-01-31");
    }

    #[test]
    fn refuses_a_file_whose_header_is_not_an_owner_a_key_and_a_day() {
        for text in [
            "\nFI\t60.17\t24.94\tEurope/Helsinki\n",
            "Owner\nFI\t60.17\t24.94\tEurope/Helsinki\n",
            "Owner\tkey\nFI\t60.17\t24.94\tEurope/Helsinki\n",
            "Owner\tkey\tyesterday\nFI\t60.17\t24.94\tEurope/Helsinki\n",
            "Owner\tkey\t2026-13-01\nFI\t60.17\t24.94\tEurope/Helsinki\n",
            "Owner\tkey\t2026-00-10\nFI\t60.17\t24.94\tEurope/Helsinki\n",
            "Owner\tkey\t2026-01-00\nFI\t60.17\t24.94\tEurope/Helsinki\n",
            "Owner\tkey\t2026-01-32\nFI\t60.17\t24.94\tEurope/Helsinki\n",
            "Owner\tkey\t2026-01-15-01\nFI\t60.17\t24.94\tEurope/Helsinki\n",
        ] {
            assert!(ZoneCities::parse(text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn reads_the_day_of_a_download_as_midnight_utc() {
        let day = day_of("1970-01-02").expect("a day");
        assert_eq!(
            day.duration_since(UNIX_EPOCH).expect("after the epoch"),
            Duration::from_hours(24)
        );
        assert_eq!(day_of("1969-12-31"), None);
    }
}
