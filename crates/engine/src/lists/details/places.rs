use std::net::IpAddr;

use super::super::Lists;
use crate::location::Place;

impl Lists {
    #[must_use]
    pub fn place(&self, address: impl Into<IpAddr>) -> Option<Place> {
        self.locations().place(address)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::Lists;
    use crate::lists::details::holding;
    use crate::location::Place;
    use crate::test_support::fixtures::{
        CITIES, CITIES_CITY_ONLY, CITIES_NAMELESS, CLOUDFLARE_ONE_NETWORK,
    };

    #[test]
    fn places_an_address_in_its_region_and_city() {
        let lists = holding(&[
            ("cloudflare", CLOUDFLARE_ONE_NETWORK),
            ("dbip-city-lite", CITIES),
        ]);
        assert_eq!(
            lists.place(Ipv4Addr::new(1, 2, 3, 4)),
            Some(Place {
                region: Some("Uusimaa".to_owned()),
                city: Some("Helsinki".to_owned()),
            })
        );
        assert_eq!(lists.place(Ipv4Addr::new(9, 9, 9, 9)), None);
        assert_eq!(
            holding(&[("dbip-city-lite", CITIES_CITY_ONLY)]).place(Ipv4Addr::new(1, 2, 3, 4)),
            Some(Place {
                region: None,
                city: Some("Singapore (Bishan)".to_owned()),
            })
        );
        assert_eq!(
            holding(&[("dbip-city-lite", CITIES_NAMELESS)]).place(Ipv4Addr::new(1, 2, 3, 4)),
            None
        );
        assert_eq!(Lists::default().place(Ipv4Addr::new(1, 2, 3, 4)), None);
    }
}
