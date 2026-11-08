use std::net::Ipv4Addr;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Blocks {
    ranges: Vec<(u32, u32)>,
}

impl Blocks {
    pub(crate) fn new(mut ranges: Vec<(u32, u32)>) -> Self {
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (first, last) in ranges {
            match merged.last_mut() {
                Some((_, end)) if first <= end.saturating_add(1) => *end = (*end).max(last),
                _ => merged.push((first, last)),
            }
        }
        Self { ranges: merged }
    }

    pub(crate) fn records(&self) -> usize {
        self.ranges.len()
    }

    pub(crate) fn contains(&self, address: Ipv4Addr) -> bool {
        let address = address.to_bits();
        self.ranges
            .partition_point(|(first, _)| *first <= address)
            .checked_sub(1)
            .and_then(|index| self.ranges.get(index))
            .is_some_and(|(_, last)| address <= *last)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Category {
    Hosting,
    Isp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sorted<K, V> {
    rows: Vec<(K, V)>,
}

pub(crate) type Categories = Sorted<u32, Category>;
pub(crate) type Networks = Sorted<u32, ()>;
pub(crate) type Shares = Sorted<u32, u32>;
pub(crate) type Makers = Sorted<[u8; 3], Box<str>>;

impl<K: Ord, V> Sorted<K, V> {
    pub(crate) fn keeping_the_first(mut rows: Vec<(K, V)>) -> Self {
        rows.sort_by(|(first, _), (second, _)| first.cmp(second));
        rows.dedup_by(|(first, _), (second, _)| first == second);
        Self { rows }
    }

    pub(crate) fn of(&self, key: &K) -> Option<&V> {
        self.rows
            .binary_search_by(|(listed, _)| listed.cmp(key))
            .ok()
            .and_then(|index| self.rows.get(index))
            .map(|(_, stored)| stored)
    }

    pub(crate) fn records(&self) -> usize {
        self.rows.len()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &(K, V)> {
        self.rows.iter()
    }
}

impl<K: Ord, V: Ord> Sorted<K, V> {
    pub(crate) fn keeping_the_highest(mut rows: Vec<(K, V)>) -> Self {
        rows.sort_unstable_by(|(first, held), (second, other)| {
            first.cmp(second).then_with(|| other.cmp(held))
        });
        rows.dedup_by(|(first, _), (second, _)| first == second);
        Self { rows }
    }
}

pub(crate) fn range(text: &str) -> Option<(u32, u32)> {
    let (address, prefix_length) = text.split_once('/').unwrap_or((text, "32"));
    let address = address.parse::<Ipv4Addr>().ok()?.to_bits();
    if !prefix_length.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let host_bits = 32_u32.checked_sub(prefix_length.parse().ok()?)?;
    let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
    Some((address & mask, address | !mask))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{Blocks, Categories, Category, Makers, Networks, Shares, range};

    #[test]
    fn finds_a_network_in_each_kind_of_network_list() {
        let categories = Categories::keeping_the_first(vec![
            (24_940, Category::Hosting),
            (1, Category::Isp),
            (24_940, Category::Isp),
        ]);
        assert_eq!(categories.records(), 2);
        assert_eq!(categories.of(&24_940).copied(), Some(Category::Hosting));
        assert_eq!(categories.of(&1).copied(), Some(Category::Isp));
        assert_eq!(categories.of(&2).copied(), None);
        let networks = Networks::keeping_the_first(vec![(3223, ()), (1442, ()), (3223, ())]);
        assert_eq!(networks.records(), 2);
        assert!(
            networks.of(&1442).is_some()
                && networks.of(&3223).is_some()
                && networks.of(&1443).is_none()
        );
        let shares = Shares::keeping_the_highest(vec![
            (24_940, 7),
            (55_836, 4856),
            (24_940, 146),
            (24_940, 9),
        ]);
        assert_eq!(shares.records(), 2);
        assert_eq!(shares.of(&24_940).copied(), Some(146));
        assert_eq!(shares.of(&55_836).copied(), Some(4856));
        assert_eq!(shares.of(&1).copied(), None);
        let makers = Makers::keeping_the_first(vec![
            ([0xE8, 0x0A, 0xB9], "Cisco Systems, Inc".into()),
            ([0x28, 0x6F, 0xB9], "Nokia Shanghai Bell Co., Ltd.".into()),
        ]);
        assert_eq!(makers.records(), 2);
        assert_eq!(
            makers.of(&[0x28, 0x6F, 0xB9]).map(|maker| &**maker),
            Some("Nokia Shanghai Bell Co., Ltd.")
        );
        assert_eq!(makers.of(&[0x28, 0x6F, 0xBA]), None);
    }

    #[test]
    fn states_which_row_wins_when_a_key_repeats() {
        let categories = Categories::keeping_the_first(vec![
            (7, Category::Hosting),
            (7, Category::Isp),
            (7, Category::Isp),
            (8, Category::Isp),
            (8, Category::Hosting),
        ]);
        assert_eq!(categories.records(), 2);
        assert_eq!(categories.of(&7).copied(), Some(Category::Hosting));
        assert_eq!(categories.of(&8).copied(), Some(Category::Isp));
        let shares = Shares::keeping_the_highest(vec![(7, 1), (7, 9), (7, 4), (8, 30), (8, 12)]);
        assert_eq!(shares.records(), 2);
        assert_eq!(shares.of(&7).copied(), Some(9));
        assert_eq!(shares.of(&8).copied(), Some(30));
        let makers = Makers::keeping_the_first(vec![
            ([1, 2, 3], "First".into()),
            ([1, 2, 3], "Second".into()),
            ([4, 5, 6], "Third".into()),
        ]);
        assert_eq!(makers.records(), 2);
        assert_eq!(makers.of(&[1, 2, 3]).map(|maker| &**maker), Some("First"));
        assert_eq!(makers.of(&[4, 5, 6]).map(|maker| &**maker), Some("Third"));
    }

    #[test]
    fn reads_an_address_or_a_block() {
        assert_eq!(range("104.28.0.0/14"), Some((0x681C_0000, 0x681F_FFFF)));
        assert_eq!(range("3.4.12.4/32"), Some((0x0304_0C04, 0x0304_0C04)));
        assert_eq!(range("155.133.248.36"), Some((0x9B85_F824, 0x9B85_F824)));
        assert_eq!(range("10.1.2.3/8"), Some((0x0A00_0000, 0x0AFF_FFFF)));
        assert_eq!(range("0.0.0.0/0"), Some((0, u32::MAX)));
        for text in [
            "2600:3c00::/32",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0/8",
            "",
            "10.0.0.0/8/8",
        ] {
            assert_eq!(range(text), None, "{text}");
        }
    }

    #[test]
    fn finds_an_address_in_merged_blocks() {
        let blocks = Blocks::new(
            [
                "10.0.0.0/24",
                "10.0.1.0/24",
                "10.0.0.128/25",
                "192.168.0.7",
                "0.0.0.0/32",
                "255.255.255.255/32",
            ]
            .iter()
            .map(|text| range(text).expect("a test block"))
            .collect(),
        );
        assert_eq!(blocks.records(), 4);
        assert_eq!(
            blocks.ranges,
            vec![
                (0, 0),
                (0x0A00_0000, 0x0A00_01FF),
                (0xC0A8_0007, 0xC0A8_0007),
                (u32::MAX, u32::MAX)
            ]
        );
        for (address, is_inside) in [
            ([10, 0, 0, 0], true),
            ([10, 0, 1, 255], true),
            ([10, 0, 2, 0], false),
            ([9, 255, 255, 255], false),
            ([192, 168, 0, 7], true),
            ([192, 168, 0, 8], false),
            ([0, 0, 0, 0], true),
            ([0, 0, 0, 1], false),
            ([255, 255, 255, 255], true),
            ([255, 255, 255, 254], false),
        ] {
            assert_eq!(
                blocks.contains(Ipv4Addr::from(address)),
                is_inside,
                "{address:?}"
            );
        }
        assert!(!Blocks::default().contains(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn counts_the_rows_a_list_holds_after_duplicates_collapse() {
        let blocks = Blocks::new(vec![(10, 20), (21, 30), (25, 40), (100, 100), (100, 100)]);
        assert_eq!(blocks.records(), 2);
        assert!(blocks.contains(Ipv4Addr::from(40)));
        assert!(blocks.contains(Ipv4Addr::from(100)));
        assert!(!blocks.contains(Ipv4Addr::from(41)));
    }
}
