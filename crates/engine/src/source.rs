use std::fmt;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::StaticText;
use crate::lists::catalogue::CatalogueEntry;
use crate::text;

const BUILD_AT: &str = env!("SNIFFER_BUILD_AT");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ListSource {
    key: StaticText<'static>,
    owner: StaticText<'static>,
}

impl ListSource {
    pub(crate) fn of(entry: &'static CatalogueEntry<'static>) -> Self {
        Self {
            key: entry.key,
            owner: entry.owner,
        }
    }

    #[must_use]
    pub fn key(self) -> StaticText<'static> {
        self.key
    }

    #[must_use]
    pub fn owner(self) -> StaticText<'static> {
        self.owner
    }
}

impl fmt::Display for ListSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.owner, self.key)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    List(ListSource),
    Rdap,
    ReverseDns,
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::List(list) => write!(formatter, "{list}"),
            Self::Rdap => formatter.write_str("RDAP"),
            Self::ReverseDns => formatter.write_str("reverse DNS"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub origin: Origin,
    pub as_of: SystemTime,
}

impl Source {
    pub(crate) fn list(entry: &'static CatalogueEntry<'static>, as_of: SystemTime) -> Self {
        Self {
            origin: Origin::List(ListSource::of(entry)),
            as_of,
        }
    }

    pub(crate) fn rdap(as_of: SystemTime) -> Self {
        Self {
            origin: Origin::Rdap,
            as_of,
        }
    }

    pub(crate) fn reverse_dns(as_of: SystemTime) -> Self {
        Self {
            origin: Origin::ReverseDns,
            as_of,
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "from {}, {}",
            self.origin,
            text::date(self.as_of)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sourced<T> {
    pub value: T,
    pub source: Source,
}

impl<T> Sourced<T> {
    #[must_use]
    pub fn into_value(self) -> T {
        self.value
    }
}

#[must_use]
pub fn built_at() -> SystemTime {
    static AT: OnceLock<SystemTime> = OnceLock::new();
    *AT.get_or_init(|| {
        BUILD_AT
            .parse()
            .ok()
            .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
            .unwrap_or(UNIX_EPOCH)
    })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{BUILD_AT, ListSource, Origin, Source, Sourced, built_at};
    use crate::lists::catalogue::CATALOGUE;

    fn entry(key: &str) -> &'static crate::lists::catalogue::CatalogueEntry<'static> {
        CATALOGUE
            .iter()
            .find(|entry| entry.key == key)
            .expect("a catalogue entry")
    }

    #[test]
    fn names_a_list_from_the_catalogue_entry_it_was_built_from() {
        let list = ListSource::of(entry("user-country"));
        assert_eq!(list.key(), "user-country");
        assert_eq!(list.owner(), "ip-location-db");
        assert_eq!(list.to_string(), "ip-location-db user-country");
    }

    #[test]
    fn words_each_origin_and_the_date_a_value_is_from() {
        let at = UNIX_EPOCH + Duration::from_secs(1_762_527_385);
        assert_eq!(
            Source::list(entry("origin-asn"), at).to_string(),
            "from ip-location-db origin-asn, 2025-11-07"
        );
        assert_eq!(Source::rdap(at).to_string(), "from RDAP, 2025-11-07");
        assert_eq!(
            Source::reverse_dns(at).to_string(),
            "from reverse DNS, 2025-11-07"
        );
        assert_eq!(
            [Origin::Rdap, Origin::ReverseDns].map(|origin| origin.to_string()),
            ["RDAP".to_owned(), "reverse DNS".to_owned()]
        );
    }

    #[test]
    fn dates_the_data_built_into_the_program_at_the_build_time() {
        let seconds = BUILD_AT.parse().expect("the build script writes seconds");
        assert_eq!(
            built_at(),
            UNIX_EPOCH + Duration::from_secs(seconds),
            "the built-in data's age is the build's date"
        );
        assert!(built_at() > UNIX_EPOCH);
    }

    #[test]
    fn carries_a_value_and_its_source_as_one_value() {
        let source = Source::rdap(UNIX_EPOCH);
        assert_eq!(
            Sourced {
                value: "Google LLC".to_owned(),
                source,
            }
            .into_value(),
            "Google LLC"
        );
    }
}
