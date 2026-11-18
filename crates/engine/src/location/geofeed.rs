use std::collections::HashMap;
use std::net::IpAddr;

use crate::block::Subnet;
use crate::location::Country;

const COUNTRY_LETTERS: usize = 2;
pub(super) const NO_COUNTRY: &str = "ZZ";

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Stated {
    pub(crate) country: Country,
    pub(crate) city: Option<String>,
}

impl Stated {
    pub(crate) fn read(country: &str, city: &str) -> Option<Self> {
        let code = country.trim().to_ascii_uppercase();
        let is_country = code.len() == COUNTRY_LETTERS
            && code.bytes().all(|letter| letter.is_ascii_uppercase())
            && code != NO_COUNTRY;
        let trimmed_city = city.trim();
        is_country.then(|| Self {
            country: Country { code },
            city: (!trimmed_city.is_empty()).then(|| trimmed_city.to_owned()),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Level {
    is_ipv4: bool,
    length: u8,
    networks: Vec<IpAddr>,
    places: Vec<usize>,
}

struct Keyed {
    is_ipv4: bool,
    length: u8,
    network: IpAddr,
    place: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Geofeed {
    levels: Vec<Level>,
    places: Vec<Stated>,
}

impl Geofeed {
    pub(crate) fn new(rows: Vec<(Subnet, Stated)>) -> Self {
        let mut places: Vec<Stated> = Vec::new();
        let mut known: HashMap<Stated, usize> = HashMap::new();
        let mut keyed: Vec<Keyed> = Vec::with_capacity(rows.len());
        for (block, stated) in rows {
            let place = *known.entry(stated.clone()).or_insert_with(|| {
                places.push(stated);
                places.len().saturating_sub(1)
            });
            keyed.push(Keyed {
                is_ipv4: block.is_ipv4(),
                length: block.prefix_length(),
                network: block.first_address(),
                place,
            });
        }
        keyed.sort_by(|left, right| {
            right
                .length
                .cmp(&left.length)
                .then_with(|| left.is_ipv4.cmp(&right.is_ipv4))
                .then_with(|| left.network.cmp(&right.network))
        });
        keyed.dedup_by(|left, right| {
            left.is_ipv4 == right.is_ipv4
                && left.length == right.length
                && left.network == right.network
        });
        let mut levels: Vec<Level> = Vec::new();
        for Keyed {
            is_ipv4,
            length,
            network,
            place,
        } in keyed
        {
            match levels.last_mut() {
                Some(level) if level.is_ipv4 == is_ipv4 && level.length == length => {
                    level.networks.push(network);
                    level.places.push(place);
                }
                _ => levels.push(Level {
                    is_ipv4,
                    length,
                    networks: vec![network],
                    places: vec![place],
                }),
            }
        }
        Self { levels, places }
    }

    #[cfg(test)]
    pub(crate) fn records(&self) -> usize {
        self.levels.iter().map(|level| level.networks.len()).sum()
    }

    pub(crate) fn stated(&self, address: IpAddr) -> Option<&Stated> {
        self.levels
            .iter()
            .filter(|level| level.is_ipv4 == address.is_ipv4())
            .find_map(|level| {
                let network = Subnet::new(address, level.length)?.first_address();
                let index = level.networks.binary_search(&network).ok()?;
                level.places.get(index)
            })
            .and_then(|place| self.places.get(*place))
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{Geofeed, Stated};
    use crate::block::Subnet;
    use crate::location::Country;

    const CLOUDFLARE_LOCAL_IP_RANGES: &str = "104.22.240.0/20,US,US-OR,Portland,\n104.22.248.0/24,IN,,Dehradun,\n104.22.255.0/24,KZ,,Astana,\n104.28.67.232/32,,,,\n104.28.88.130/32,ES,ES-MD,Madrid,\n104.28.88.130/32,ES,ES-MD,Madrid,\n";
    const CONSTANT_GEOFEED: &str =
        "2001:19f0:5400::/38,US,US-GA,Atlanta,30318\n2001:19f0:5404::/48,US,US-GA,Atlanta,30318\n";

    fn feed(text: &str) -> Geofeed {
        Geofeed::new(
            text.lines()
                .filter_map(|line| {
                    let fields: Vec<&str> = line.split(',').collect();
                    let block = Subnet::try_from(*fields.first()?).ok()?;
                    Some((block, Stated::read(fields.get(1)?, fields.get(3)?)?))
                })
                .collect(),
        )
    }

    fn stated(feed: &Geofeed, text: &str) -> Option<(String, Option<String>)> {
        let address: IpAddr = text.parse().expect("an address");
        feed.stated(address)
            .map(|stated| (stated.country.code.clone(), stated.city.clone()))
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "the tests compare it with the Option the reader returns"
    )]
    fn said(country: &str, city: &str) -> Option<(String, Option<String>)> {
        Some((country.to_owned(), Some(city.to_owned())))
    }

    #[test]
    fn reads_a_country_case_blind_and_refuses_an_empty_or_unknown_one() {
        assert_eq!(
            Stated::read("es", " Madrid "),
            Some(Stated {
                country: Country {
                    code: "ES".to_owned(),
                },
                city: Some("Madrid".to_owned()),
            })
        );
        assert_eq!(Stated::read("US", "").map(|stated| stated.city), Some(None));
        for refused in ["", "ZZ", "USA", "U1"] {
            assert_eq!(Stated::read(refused, "Madrid"), None, "{refused}");
        }
    }

    #[test]
    fn answers_the_longest_matching_row_of_a_real_feed() {
        let cloudflare = feed(CLOUDFLARE_LOCAL_IP_RANGES);
        assert_eq!(cloudflare.records(), 4);
        assert_eq!(stated(&cloudflare, "104.28.88.130"), said("ES", "Madrid"));
        assert_eq!(stated(&cloudflare, "104.28.88.131"), None);
        assert_eq!(stated(&cloudflare, "104.28.67.232"), None);
        assert_eq!(stated(&cloudflare, "104.22.248.9"), said("IN", "Dehradun"));
        assert_eq!(stated(&cloudflare, "104.22.255.9"), said("KZ", "Astana"));
        assert_eq!(stated(&cloudflare, "104.22.249.9"), said("US", "Portland"));
        assert_eq!(stated(&cloudflare, "::ffff:104.22.249.9"), None);
        let constant = feed(CONSTANT_GEOFEED);
        assert_eq!(constant.records(), 2);
        assert_eq!(
            stated(&constant, "2001:19f0:5404::1"),
            said("US", "Atlanta")
        );
        assert_eq!(
            stated(&constant, "2001:19f0:5600::1"),
            said("US", "Atlanta")
        );
        assert_eq!(stated(&constant, "2001:19f0:5800::1"), None);
        assert_eq!(stated(&constant, "104.22.249.9"), None);
    }
}
