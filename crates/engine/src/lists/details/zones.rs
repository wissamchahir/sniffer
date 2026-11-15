use std::net::IpAddr;

use super::super::Lists;
use crate::location::{Zone, ZoneCities};
use crate::source::Sourced;

impl Lists {
    #[must_use]
    pub fn zone(&self, address: impl Into<IpAddr>) -> Option<Sourced<Zone>> {
        let zone = self.locations().zone(address.into())?;
        Some(Sourced {
            value: zone,
            source: ZoneCities::built_in()?.source(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{Lists, Zone};
    use crate::lists::details::holding;
    use crate::source::{ListSource, Origin};
    use crate::test_support::fixtures::CITIES_ZONES;
    use crate::text;

    #[test]
    fn names_the_geonames_list_and_the_day_it_was_taken_beside_a_zone() {
        let lists = holding(&[("dbip-city-lite", CITIES_ZONES)]);
        let found = lists
            .zone(Ipv4Addr::new(5, 6, 7, 8))
            .expect("the city file places 5.6.7.8 in Dallas");
        assert_eq!(found.value, Zone::named("America/Chicago"));
        assert_eq!(
            found.source.origin,
            Origin::List(ListSource::named("GeoNames", "cities5000"))
        );
        assert_eq!(text::date(found.source.as_of), "2026-11-15");
        assert_eq!(
            lists
                .zone(Ipv4Addr::new(9, 10, 11, 12))
                .map(|zone| zone.value),
            Some(Zone::named("America/Denver"))
        );
    }

    #[test]
    fn gives_no_zone_without_a_city_file_or_for_a_city_with_no_point() {
        let lists = holding(&[("dbip-city-lite", CITIES_ZONES)]);
        assert_eq!(lists.zone(Ipv4Addr::new(13, 14, 15, 16)), None);
        assert_eq!(Lists::default().zone(Ipv4Addr::new(5, 6, 7, 8)), None);
    }
}
