use std::net::Ipv4Addr;

use super::holding;
use crate::lists::Lists;
use crate::location::Place;
use crate::test_support::fixtures::{CITIES, CLOUDFLARE_ONE_NETWORK, COUNTRIES};

#[test]
fn places_an_address_in_its_region_and_city() {
    let lists = holding(&[
        ("cloudflare", CLOUDFLARE_ONE_NETWORK),
        ("dbip-country-lite", COUNTRIES),
        ("dbip-city-lite", CITIES),
    ]);
    assert_eq!(
        lists.locations().place(Ipv4Addr::new(1, 2, 3, 4)),
        Some(Place {
            region: Some("Uusimaa".to_owned()),
            city: Some("Helsinki".to_owned()),
        })
    );
    assert_eq!(lists.locations().place(Ipv4Addr::new(9, 9, 9, 9)), None);
    assert_eq!(
        Lists::default()
            .locations()
            .place(Ipv4Addr::new(1, 2, 3, 4)),
        None
    );
}
