use std::collections::HashMap;
use std::net::IpAddr;

use foldhash::HashMap as TextMap;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Prefix {
    is_ipv4: bool,
    length: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Level {
    prefix: Prefix,
    networks: Vec<IpAddr>,
    places: Vec<usize>,
}

struct Keyed {
    prefix: Prefix,
    network: IpAddr,
    place: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Geofeed {
    levels: Vec<Level>,
    places: Vec<Stated>,
}

#[derive(Default)]
pub(crate) struct GeofeedBuilder<'text> {
    places: Vec<Stated>,
    known: HashMap<Stated, usize>,
    read: TextMap<(&'text str, &'text str), Option<usize>>,
    keyed: Vec<Keyed>,
}

impl<'text> GeofeedBuilder<'text> {
    pub(crate) fn with_capacity(rows: usize) -> Self {
        Self {
            keyed: Vec::with_capacity(rows),
            ..Self::default()
        }
    }

    pub(crate) fn add(&mut self, block: Subnet, country: &'text str, city: &'text str) {
        let place = if let Some(read_place) = self.read.get(&(country, city)) {
            *read_place
        } else {
            let read_place = Stated::read(country, city).map(|stated| self.place_of(stated));
            self.read.insert((country, city), read_place);
            read_place
        };
        let Some(present_place) = place else {
            return;
        };
        self.keyed.push(Keyed {
            prefix: Prefix {
                is_ipv4: block.is_ipv4(),
                length: block.prefix_length(),
            },
            network: block.first_address(),
            place: present_place,
        });
    }

    fn place_of(&mut self, stated: Stated) -> usize {
        if let Some(known_place) = self.known.get(&stated) {
            return *known_place;
        }
        let new_place = self.places.len();
        self.places.push(stated.clone());
        self.known.insert(stated, new_place);
        new_place
    }

    pub(crate) fn built(self) -> Geofeed {
        let Self {
            mut places,
            mut keyed,
            ..
        } = self;
        keyed.sort_by(|left, right| {
            right
                .prefix
                .length
                .cmp(&left.prefix.length)
                .then_with(|| left.prefix.is_ipv4.cmp(&right.prefix.is_ipv4))
                .then_with(|| left.network.cmp(&right.network))
        });
        keyed.dedup_by(|left, right| left.prefix == right.prefix && left.network == right.network);
        let levels = keyed
            .chunk_by(|left, right| left.prefix == right.prefix)
            .filter_map(|run| {
                let first = run.first()?;
                Some(Level {
                    prefix: first.prefix,
                    networks: run.iter().map(|keyed_row| keyed_row.network).collect(),
                    places: run.iter().map(|keyed_row| keyed_row.place).collect(),
                })
            })
            .collect();
        places.shrink_to_fit();
        Geofeed { levels, places }
    }
}

impl Geofeed {
    #[cfg(test)]
    pub(crate) fn new(rows: &[(Subnet, &str, &str)]) -> Self {
        let mut builder = GeofeedBuilder::with_capacity(rows.len());
        for (block, country, city) in rows {
            builder.add(*block, country, city);
        }
        builder.built()
    }

    #[cfg(test)]
    pub(crate) fn records(&self) -> usize {
        self.levels.iter().map(|level| level.networks.len()).sum()
    }

    pub(crate) fn stated(&self, address: IpAddr) -> Option<&Stated> {
        self.levels
            .iter()
            .filter(|level| level.prefix.is_ipv4 == address.is_ipv4())
            .find_map(|level| {
                let network = Subnet::new(address, level.prefix.length)?.first_address();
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
        let rows: Vec<(Subnet, &str, &str)> = text
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split(',').collect();
                let block = Subnet::try_from(*fields.first()?).ok()?;
                Some((block, *fields.get(1)?, *fields.get(3)?))
            })
            .collect();
        Geofeed::new(&rows)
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
    fn keeps_one_place_for_each_spelling_of_it_and_refuses_a_refused_row_again() {
        let spellings = feed(
            "1.0.0.0/24,es,, Madrid ,\n1.0.1.0/24,ES,,Madrid,\n1.0.2.0/24,ZZ,,Madrid,\n1.0.3.0/24,ZZ,,Madrid,\n1.0.4.0/24,ES,,Madrid,\n",
        );
        assert_eq!(spellings.places.len(), 1);
        assert_eq!(spellings.records(), 3);
        for address in ["1.0.0.9", "1.0.1.9", "1.0.4.9"] {
            assert_eq!(
                stated(&spellings, address),
                said("ES", "Madrid"),
                "{address}"
            );
        }
        for address in ["1.0.2.9", "1.0.3.9"] {
            assert_eq!(stated(&spellings, address), None, "{address}");
        }
    }

    #[test]
    fn keeps_no_room_past_the_rows_of_each_level() {
        let cloudflare = feed(CLOUDFLARE_LOCAL_IP_RANGES);
        assert_eq!(cloudflare.levels.len(), 3);
        for level in &cloudflare.levels {
            assert_eq!(level.networks.capacity(), level.networks.len());
            assert_eq!(level.places.capacity(), level.places.len());
        }
        assert_eq!(cloudflare.places.capacity(), cloudflare.places.len());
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
