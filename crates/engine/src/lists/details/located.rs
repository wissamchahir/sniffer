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
    use std::net::{IpAddr, Ipv4Addr};

    use crate::lists::Lists;
    use crate::lists::details::holding_at;
    use crate::location::{AsNumber, Country, NetworkName, Place};
    use crate::source::{Source, Sourced, built_at};
    use crate::test_support::catalogue_entry;
    use crate::test_support::fixtures::{CITIES, CITIES_ATLAS, COUNTRIES, NETWORKS};
    use crate::test_support::{INTERNET_PEER, clock};

    const CLOUDFLARE_LOCAL_IP_RANGES: &[u8] =
        b"104.28.67.232/32,,,,\n104.28.88.130/32,ES,ES-MD,Madrid,\n104.28.88.131/32,ES,ES-MD,Madrid,\n";

    type Told = (Option<(String, Source)>, Option<(Place, Source)>);

    fn refreshed() -> Lists {
        holding_at(
            &[
                ("dbip-country-lite", COUNTRIES),
                ("origin-asn", NETWORKS),
                ("dbip-city-lite", CITIES),
            ],
            Some(clock()),
        )
    }

    #[test]
    fn names_the_country_list_and_when_the_refreshed_copy_arrived() {
        let at = clock();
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
    fn takes_the_country_from_a_geofeed_then_db_ip_city_then_db_ip_country() {
        let at = clock();
        let lists = holding_at(
            &[
                ("cloudflare-egress", CLOUDFLARE_LOCAL_IP_RANGES),
                ("dbip-city-lite", CITIES_ATLAS),
            ],
            Some(at),
        );
        let geofeed = Source::list(catalogue_entry("cloudflare-egress"), at);
        let db_ip = Source::list(catalogue_entry("dbip-city-lite"), at);
        let db_ip_country = Source::list(catalogue_entry("dbip-country-lite"), built_at());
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
            (Some(("DK".to_owned(), db_ip_country)), None)
        );
        assert_eq!(
            told(&lists, "104.28.67.232"),
            (Some(("IN".to_owned(), db_ip_country)), None)
        );
    }

    #[test]
    fn reads_the_built_in_country_right_for_two_players_the_old_file_got_wrong() {
        let lists = Lists::default();
        let built_in = Source::list(catalogue_entry("dbip-country-lite"), built_at());
        for (address, code) in [("165.120.0.1", "GB"), ("90.94.0.1", "ES")] {
            assert_eq!(
                told(&lists, address),
                (Some((code.to_owned(), built_in)), None),
                "{address}"
            );
        }
    }

    #[test]
    fn gives_no_country_to_a_private_address_the_built_in_file_marks_zz() {
        for address in ["10.1.2.3", "100.64.0.1", "192.0.2.1", "2001:db8::1"] {
            assert_eq!(told(&Lists::default(), address), (None, None), "{address}");
        }
    }

    #[test]
    fn names_the_network_list_and_when_the_refreshed_copy_arrived() {
        let at = clock();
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
        let at = clock();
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
            Some(Source::list(
                catalogue_entry("dbip-country-lite"),
                built_at()
            ))
        );
        assert_eq!(
            built_in.network.as_ref().map(|network| network.source),
            Some(Source::list(catalogue_entry("origin-asn"), built_at()))
        );
        let at = clock();
        let refreshed = holding_at(
            &[("dbip-country-lite", COUNTRIES), ("origin-asn", NETWORKS)],
            Some(at),
        )
        .located(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(
            refreshed.country.as_ref().map(|country| country.source),
            Some(Source::list(catalogue_entry("dbip-country-lite"), at))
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
        assert_eq!(located.place, None);
        assert_eq!(located.network, None);
        assert_eq!(
            located.country.map(|country| country.source),
            Some(Source::list(
                catalogue_entry("dbip-country-lite"),
                built_at()
            ))
        );
        let private = Lists::default().located(Ipv4Addr::new(10, 1, 2, 3));
        assert_eq!(private, super::Located::default());
    }
}
