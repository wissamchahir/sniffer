use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Range {
    Ipv4(u32, u32),
    Ipv6(u128, u128),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Blocks {
    ipv4: Vec<(u32, u32)>,
    ipv6: Vec<(u128, u128)>,
}

impl Blocks {
    pub(crate) fn new(ranges: Vec<Range>) -> Self {
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for range in ranges {
            match range {
                Range::Ipv4(first, last) => ipv4.push((first, last)),
                Range::Ipv6(first, last) => ipv6.push((first, last)),
            }
        }
        Self {
            ipv4: merged(ipv4),
            ipv6: merged(ipv6),
        }
    }

    pub(crate) fn records(&self) -> usize {
        self.ipv4.len() + self.ipv6.len()
    }

    pub(crate) fn contains(&self, address: impl Into<IpAddr>) -> bool {
        match address.into() {
            IpAddr::V4(address) => contains_in(&self.ipv4, address.to_bits()),
            IpAddr::V6(address) => contains_in(&self.ipv6, address.to_bits()),
        }
    }
}

trait After: Copy + Ord {
    fn after(self) -> Self;
}

impl After for u32 {
    fn after(self) -> Self {
        self.saturating_add(1)
    }
}

impl After for u128 {
    fn after(self) -> Self {
        self.saturating_add(1)
    }
}

fn merged<Number: After>(mut ranges: Vec<(Number, Number)>) -> Vec<(Number, Number)> {
    ranges.sort_unstable();
    let mut merged: Vec<(Number, Number)> = Vec::with_capacity(ranges.len());
    for (first, last) in ranges {
        match merged.last_mut() {
            Some((_, end)) if first <= end.after() => *end = (*end).max(last),
            _ => merged.push((first, last)),
        }
    }
    merged
}

fn contains_in<Number: Copy + Ord>(ranges: &[(Number, Number)], address: Number) -> bool {
    ranges
        .partition_point(|(first, _)| *first <= address)
        .checked_sub(1)
        .and_then(|index| ranges.get(index))
        .is_some_and(|(_, last)| address <= *last)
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

pub(crate) fn range(text: &str) -> Option<Range> {
    let (address, prefix_length) = match text.split_once('/') {
        Some((address, prefix_length)) => (address, Some(prefix_length)),
        None => (text, None),
    };
    match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(address) => {
            let prefix_length = prefix(prefix_length, 32)?;
            let bits = address.to_bits();
            let host_bits = 32 - u32::from(prefix_length);
            let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
            Some(Range::Ipv4(bits & mask, bits | !mask))
        }
        IpAddr::V6(address) => {
            let prefix_length = prefix(prefix_length, 128)?;
            let bits = address.to_bits();
            let host_bits = 128 - u32::from(prefix_length);
            let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
            Some(Range::Ipv6(bits & mask, bits | !mask))
        }
    }
}

fn prefix(text: Option<&str>, bits: u8) -> Option<u8> {
    let Some(text) = text else {
        return Some(bits);
    };
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let prefix_length = text.parse::<u8>().ok()?;
    (prefix_length <= bits).then_some(prefix_length)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::{Blocks, Categories, Category, Makers, Networks, Range, Shares, range};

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
    fn reads_an_address_or_a_block_of_either_family() {
        assert_eq!(
            range("104.28.0.0/14"),
            Some(Range::Ipv4(0x681C_0000, 0x681F_FFFF))
        );
        assert_eq!(
            range("3.4.12.4/32"),
            Some(Range::Ipv4(0x0304_0C04, 0x0304_0C04))
        );
        assert_eq!(
            range("155.133.248.36"),
            Some(Range::Ipv4(0x9B85_F824, 0x9B85_F824))
        );
        assert_eq!(
            range("10.1.2.3/8"),
            Some(Range::Ipv4(0x0A00_0000, 0x0AFF_FFFF))
        );
        assert_eq!(range("0.0.0.0/0"), Some(Range::Ipv4(0, u32::MAX)));
        assert_eq!(
            range("2600:3c00::/32"),
            Some(Range::Ipv6(
                0x2600_3c00_0000_0000_0000_0000_0000_0000,
                0x2600_3C00_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF
            ))
        );
        assert_eq!(
            range("2a04:4e40::1"),
            Some(Range::Ipv6(
                0x2a04_4e40_0000_0000_0000_0000_0000_0001,
                0x2a04_4e40_0000_0000_0000_0000_0000_0001
            ))
        );
        assert_eq!(range("::/0"), Some(Range::Ipv6(0, u128::MAX)));
        for text in [
            "10.0.0.0/33",
            "2600:3c00::/129",
            "10.0.0.0/999",
            "2600:3c00::/999",
            "10.0.0.0/",
            "2600:3c00::/",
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
            blocks.ipv4,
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
    fn finds_an_ipv6_address_in_merged_blocks_without_touching_the_ipv4_ones() {
        let blocks = Blocks::new(
            [
                "2400:cb00::/32",
                "2606:4700::/32",
                "2606:4700::/33",
                "2a04:4e40::/31",
                "2a04:4e40::/32",
                "8.8.8.0/24",
            ]
            .iter()
            .map(|text| range(text).expect("a test block"))
            .collect(),
        );
        assert_eq!(blocks.records(), 4);
        assert_eq!(
            blocks.ipv6,
            vec![
                (
                    0x2400_cb00_0000_0000_0000_0000_0000_0000,
                    0x2400_CB00_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF
                ),
                (
                    0x2606_4700_0000_0000_0000_0000_0000_0000,
                    0x2606_4700_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF
                ),
                (
                    0x2a04_4e40_0000_0000_0000_0000_0000_0000,
                    0x2A04_4E41_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF
                ),
            ]
        );
        for (address, is_inside) in [
            ("2400:cb00::1", true),
            ("2400:cb01::1", false),
            ("2606:4700:4700::1111", true),
            ("2606:4701::1", false),
            ("2a04:4e40::1", true),
            ("2a04:4e41::1", true),
            ("2a04:4e42::1", false),
        ] {
            let address: Ipv6Addr = address.parse().expect("an IPv6 address");
            assert_eq!(blocks.contains(address), is_inside, "{address}");
        }
        assert!(blocks.contains(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!blocks.contains(Ipv4Addr::new(8, 8, 9, 8)));
        assert!(!Blocks::default().contains(Ipv6Addr::LOCALHOST));
    }

    #[test]
    fn counts_the_rows_a_list_holds_after_duplicates_collapse() {
        let blocks = Blocks::new(vec![
            Range::Ipv4(10, 20),
            Range::Ipv4(21, 30),
            Range::Ipv4(25, 40),
            Range::Ipv4(100, 100),
            Range::Ipv4(100, 100),
            Range::Ipv6(10, 20),
            Range::Ipv6(21, 30),
        ]);
        assert_eq!(blocks.records(), 3);
        assert!(blocks.contains(Ipv4Addr::from(40)));
        assert!(blocks.contains(Ipv4Addr::from(100)));
        assert!(!blocks.contains(Ipv4Addr::from(41)));
        assert!(blocks.contains(Ipv6Addr::from(15)));
        assert!(blocks.contains(Ipv6Addr::from(30)));
        assert!(!blocks.contains(Ipv6Addr::from(31)));
    }
}
