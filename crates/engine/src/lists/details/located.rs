use crate::location::{Country, NetworkName, Place};
use crate::source::Sourced;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Located {
    pub country: Option<Sourced<Country>>,
    pub place: Option<Sourced<Place>>,
    pub network: Option<Sourced<NetworkName>>,
    pub is_tunnel: bool,
}

#[cfg(test)]
mod tests {
    use crate::test_support::after_epoch;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use crate::lists::Lists;
    use crate::lists::details::holding_at;
    use crate::location::{AsNumber, Country, NetworkName, Place};
    use crate::source::{Source, Sourced, built_at};
    use crate::test_support::catalogue_entry;
    use crate::test_support::fixtures::{CITIES, CITIES_ATLAS, COUNTRIES, NETWORKS};
    use crate::test_support::{INTERNET_PEER, NOW};

    fn refreshed() -> Lists {
        holding_at(
            &[
                ("user-country", COUNTRIES),
                ("origin-asn", NETWORKS),
                ("dbip-city-lite", CITIES),
            ],
            Some(after_epoch(Duration::from_secs(NOW))),
        )
    }

    #[test]
    fn names_the_country_list_and_when_the_refreshed_copy_arrived() {
        let at = after_epoch(Duration::from_secs(NOW));
        let located = refreshed().located(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            located.country,
            Some(Sourced {
                value: Country {
                    code: "FI".to_owned(),
                },
                source: Source::list(catalogue_entry("dbip-city-lite"), at),
            })
        );
    }

    const CLOUDFLARE_LOCAL_IP_RANGES: &[u8] =
        b"104.28.67.232/32,,,,\n104.28.88.130/32,ES,ES-MD,Madrid,\n104.28.88.131/32,ES,ES-MD,Madrid,\n";

    type Told = (Option<(String, Source)>, Option<(Place, Source)>);

    fn told(lists: &Lists, address: &str) -> Told {
        let located = lists.located(address.parse::<IpAddr>().expect("an address"));
        (
            located
                .country
                .map(|country| (country.value.code, country.source)),
            located.place.map(|place| (place.value, place.source)),
        )
    }

    fn place(region: Option<&str>, city: &str) -> Place {
        Place {
            region: region.map(str::to_owned),
            city: Some(city.to_owned()),
        }
    }

    #[test]
    fn takes_the_country_from_a_geofeed_then_db_ip_then_user_country() {
        let at = after_epoch(Duration::from_secs(NOW));
        let lists = holding_at(
            &[
                ("cloudflare-egress", CLOUDFLARE_LOCAL_IP_RANGES),
                ("dbip-city-lite", CITIES_ATLAS),
            ],
            Some(at),
        );
        let geofeed = Source::list(catalogue_entry("cloudflare-egress"), at);
        let db_ip = Source::list(catalogue_entry("dbip-city-lite"), at);
        let user_country = Source::list(catalogue_entry("user-country"), built_at());
        assert_eq!(
            told(&lists, "104.28.88.130"),
            (
                Some(("ES".to_owned(), geofeed)),
                Some((place(None, "Madrid"), geofeed))
            )
        );
        assert_eq!(
            told(&lists, "104.28.88.129"),
            (
                Some(("DZ".to_owned(), db_ip)),
                Some((place(Some("Algiers"), "Algiers"), db_ip))
            )
        );
        for address in ["213.184.86.101", "2a09:3a00:3a00::1338"] {
            assert_eq!(
                told(&lists, address),
                (
                    Some(("DK".to_owned(), db_ip)),
                    Some((place(Some("Capital Region"), "Copenhagen"), db_ip))
                ),
                "{address}"
            );
        }
        assert_eq!(
            told(&Lists::default(), "213.184.86.101"),
            (Some(("NL".to_owned(), user_country)), None)
        );
        assert_eq!(
            told(&lists, "104.28.67.232"),
            (Some(("US".to_owned(), user_country)), None)
        );
    }

    #[test]
    fn names_the_network_list_and_when_the_refreshed_copy_arrived() {
        let at = after_epoch(Duration::from_secs(NOW));
        let located = refreshed().located(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            located.network,
            Some(Sourced {
                value: NetworkName {
                    number: AsNumber(64_500),
                    name: "Fixture Networks".to_owned(),
                },
                source: Source::list(catalogue_entry("origin-asn"), at),
            })
        );
    }

    #[test]
    fn names_the_city_list_and_when_the_refreshed_copy_arrived() {
        let at = after_epoch(Duration::from_secs(NOW));
        let located = refreshed().located(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            located.place,
            Some(Sourced {
                value: Place {
                    region: Some("Uusimaa".to_owned()),
                    city: Some("Helsinki".to_owned()),
                },
                source: Source::list(catalogue_entry("dbip-city-lite"), at),
            })
        );
    }

    #[test]
    fn dates_the_built_in_copy_at_the_build_and_a_refreshed_copy_at_its_download() {
        let built_in = Lists::default().located(INTERNET_PEER);
        assert_eq!(
            built_in.country.as_ref().map(|country| country.source),
            Some(Source::list(catalogue_entry("user-country"), built_at()))
        );
        assert_eq!(
            built_in.network.as_ref().map(|network| network.source),
            Some(Source::list(catalogue_entry("origin-asn"), built_at()))
        );
        let at = after_epoch(Duration::from_secs(NOW));
        let refreshed = holding_at(
            &[("user-country", COUNTRIES), ("origin-asn", NETWORKS)],
            Some(at),
        )
        .located(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            refreshed.country.as_ref().map(|country| country.source),
            Some(Source::list(catalogue_entry("user-country"), at))
        );
        assert_eq!(
            refreshed.network.as_ref().map(|network| network.source),
            Some(Source::list(catalogue_entry("origin-asn"), at))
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
