use std::net::{IpAddr, Ipv4Addr};

use maxminddb::geoip2;

use super::Lists;
use super::refresh::Index;

const LOCALLY_ADMINISTERED: u8 = 0b10;
const MULTICAST: u8 = 0b1;
const NOT_MAKERS: [&str; 2] = ["IEEE Registration Authority", "Private"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub region: Option<String>,
    pub city: Option<String>,
}

impl Lists {
    #[must_use]
    pub fn place(&self, address: Ipv4Addr) -> Option<Place> {
        let (reader, ..) = self.found(|index| match index {
            Index::Cities(cities) => Some(&cities.reader),
            _ => None,
        })?;
        let record = reader
            .lookup(IpAddr::V4(address))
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

    #[must_use]
    pub fn maker(&self, hardware: [u8; 6]) -> Option<String> {
        let [first, second, third, ..] = hardware;
        if first & (LOCALLY_ADMINISTERED | MULTICAST) != 0 {
            return None;
        }
        self.found(|index| match index {
            Index::Makers(makers) => makers
                .of(&[first, second, third])
                .map(|maker| &**maker)
                .filter(|maker| !NOT_MAKERS.contains(maker))
                .map(str::to_owned),
            _ => None,
        })
        .map(|(maker, ..)| maker)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use super::Place;
    use crate::lists::catalogue::CATALOGUE;
    use crate::lists::refresh::parse;
    use crate::lists::{Lists, Shelved};

    const FIXTURE_CITIES: &[u8] = include_bytes!("test-cities.mmdb");
    const CITY_ONLY: &[u8] = include_bytes!("test-cities-city-only.mmdb");
    const NAMELESS: &[u8] = include_bytes!("test-cities-nameless.mmdb");
    const CLOUDFLARE: &[u8] = b"173.245.48.0/20\n";
    const REGISTRY: &[u8] = b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",Shanghai\r\nMA-L,B84C87,IEEE Registration Authority,Piscataway\r\nMA-L,E4F14C,Private,\r\nMA-L,02608C,3COM,\r\nMA-L,111111,Private,\r\n";

    fn holding(kept: &[(&str, &[u8])]) -> Lists {
        Lists {
            shelved: CATALOGUE
                .iter()
                .map(|entry| {
                    let mut shelved = Shelved::default();
                    if let Some(index) = kept
                        .iter()
                        .find(|(key, _)| *key == entry.key)
                        .and_then(|(_, bytes)| parse(&entry.kind, bytes.to_vec()).ok())
                    {
                        shelved.hold(Arc::new(index));
                    }
                    shelved
                })
                .collect(),
            ..Lists::default()
        }
    }

    #[test]
    fn places_an_address_in_its_region_and_city() {
        let lists = holding(&[
            ("cloudflare", CLOUDFLARE),
            ("dbip-city-lite", FIXTURE_CITIES),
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
            holding(&[("dbip-city-lite", CITY_ONLY)]).place(Ipv4Addr::new(1, 2, 3, 4)),
            Some(Place {
                region: None,
                city: Some("Singapore (Bishan)".to_owned()),
            })
        );
        assert_eq!(
            holding(&[("dbip-city-lite", NAMELESS)]).place(Ipv4Addr::new(1, 2, 3, 4)),
            None
        );
        assert_eq!(Lists::default().place(Ipv4Addr::new(1, 2, 3, 4)), None);
    }

    #[test]
    fn names_the_maker_of_a_hardware_address() {
        let lists = holding(&[("cloudflare", CLOUDFLARE), ("ieee-oui", REGISTRY)]);
        assert_eq!(
            lists.maker([0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03]).as_deref(),
            Some("Nokia Shanghai Bell Co., Ltd.")
        );
        assert_eq!(lists.maker([0xac, 0xde, 0x48, 0, 0, 0]), None);
        for unmade in [
            [0xb8, 0x4c, 0x87, 0x12, 0x34, 0x56],
            [0xe4, 0xf1, 0x4c, 0x12, 0x34, 0x56],
            [0x02, 0x60, 0x8c, 0x9a, 0xbc, 0xde],
            [0x11, 0x11, 0x11, 0, 0, 1],
        ] {
            assert_eq!(lists.maker(unmade), None, "{unmade:02x?}");
        }
    }
}
