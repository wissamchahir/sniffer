use std::net::IpAddr;

use super::super::Lists;
use super::super::catalogue::ListKind;
use crate::location::{Country, Locations, NetworkName, Place};
use crate::source::Sourced;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Located {
    pub country: Option<Sourced<Country>>,
    pub place: Option<Sourced<Place>>,
    pub network: Option<Sourced<NetworkName>>,
}

impl Lists {
    #[must_use]
    pub fn located(&self, address: impl Into<IpAddr>) -> Located {
        self.located_in(&self.locations(), address)
    }

    #[must_use]
    pub fn located_in(&self, locations: &Locations, address: impl Into<IpAddr>) -> Located {
        let address = address.into();
        let location = locations.locate(address);
        Located {
            country: location.country.and_then(|country| {
                self.source_of(|kind| matches!(kind, ListKind::Countries))
                    .map(|source| Sourced {
                        value: country,
                        source,
                    })
            }),
            place: locations.place(address).and_then(|place| {
                self.source_of(|kind| matches!(kind, ListKind::Cities))
                    .map(|source| Sourced {
                        value: place,
                        source,
                    })
            }),
            network: location.network.and_then(|network| {
                self.source_of(|kind| matches!(kind, ListKind::Networks))
                    .map(|source| Sourced {
                        value: network,
                        source,
                    })
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, UNIX_EPOCH};

    use crate::lists::Lists;
    use crate::lists::catalogue::CATALOGUE;
    use crate::lists::details::holding_at;
    use crate::location::{AsNumber, Country, NetworkName, Place};
    use crate::source::{Source, Sourced, built_at};
    use crate::test_support::fixtures::{CITIES, COUNTRIES, NETWORKS};
    use crate::test_support::{INTERNET_PEER, NOW};

    fn entry(key: &str) -> &'static crate::lists::catalogue::CatalogueEntry<'static> {
        CATALOGUE
            .iter()
            .find(|entry| entry.key == key)
            .expect("a catalogue entry")
    }

    fn refreshed() -> Lists {
        holding_at(
            &[
                ("user-country", COUNTRIES),
                ("origin-asn", NETWORKS),
                ("dbip-city-lite", CITIES),
            ],
            Some(UNIX_EPOCH + Duration::from_secs(NOW)),
        )
    }

    #[test]
    fn names_the_country_list_and_when_the_refreshed_copy_arrived() {
        let at = UNIX_EPOCH + Duration::from_secs(NOW);
        let located = refreshed().located(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            located.country,
            Some(Sourced {
                value: Country {
                    code: "FI".to_owned(),
                },
                source: Source::list(entry("user-country"), at),
            })
        );
    }

    #[test]
    fn names_the_network_list_and_when_the_refreshed_copy_arrived() {
        let at = UNIX_EPOCH + Duration::from_secs(NOW);
        let located = refreshed().located(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            located.network,
            Some(Sourced {
                value: NetworkName {
                    number: AsNumber(64_500),
                    name: "Fixture Networks".to_owned(),
                },
                source: Source::list(entry("origin-asn"), at),
            })
        );
    }

    #[test]
    fn names_the_city_list_and_when_the_refreshed_copy_arrived() {
        let at = UNIX_EPOCH + Duration::from_secs(NOW);
        let located = refreshed().located(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            located.place,
            Some(Sourced {
                value: Place {
                    region: Some("Uusimaa".to_owned()),
                    city: Some("Helsinki".to_owned()),
                },
                source: Source::list(entry("dbip-city-lite"), at),
            })
        );
    }

    #[test]
    fn dates_the_built_in_copy_at_the_build_and_a_refreshed_copy_at_its_download() {
        let built_in = Lists::default().located(INTERNET_PEER);
        assert_eq!(
            built_in.country.as_ref().map(|country| country.source),
            Some(Source::list(entry("user-country"), built_at()))
        );
        assert_eq!(
            built_in.network.as_ref().map(|network| network.source),
            Some(Source::list(entry("origin-asn"), built_at()))
        );
        let at = UNIX_EPOCH + Duration::from_secs(NOW);
        let refreshed = refreshed().located(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            refreshed.country.as_ref().map(|country| country.source),
            Some(Source::list(entry("user-country"), at))
        );
        assert_eq!(
            refreshed.network.as_ref().map(|network| network.source),
            Some(Source::list(entry("origin-asn"), at))
        );
    }

    #[test]
    fn gives_no_source_to_a_value_no_list_holds() {
        let located = Lists::default().located(
            "2001:4860:4860::8888"
                .parse::<IpAddr>()
                .expect("an IPv6 address"),
        );
        assert_eq!(located, super::Located::default());
    }
}
