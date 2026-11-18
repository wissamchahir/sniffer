use std::net::IpAddr;
use std::sync::Arc;

use crate::VariantArray;
use crate::block::IpRange;
use crate::location::{AsNumber, Geofeed};

const HARDWARE_ADDRESS_BITS: u32 = 48;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Blocks {
    ranges: Vec<IpRange>,
    geofeed: Option<Arc<Geofeed>>,
}

impl Blocks {
    pub(crate) fn stating(ranges: Vec<IpRange>, geofeed: Geofeed) -> Self {
        Self {
            geofeed: Some(Arc::new(geofeed)),
            ..Self::new(ranges)
        }
    }

    pub(crate) fn geofeed(&self) -> Option<&Arc<Geofeed>> {
        self.geofeed.as_ref()
    }

    pub(crate) fn new(mut ranges: Vec<IpRange>) -> Self {
        ranges.sort_unstable_by_key(|range| range.first());
        ranges.dedup_by(|range, end| {
            let is_next_to = end.is_next_to(*range);
            if is_next_to {
                *end = end.covering(*range);
            }
            is_next_to
        });
        ranges.shrink_to_fit();
        Self {
            ranges,
            geofeed: None,
        }
    }

    pub(crate) fn records(&self) -> usize {
        self.ranges.len()
    }

    pub(crate) fn has_address(&self, address: impl Into<IpAddr>) -> bool {
        let converted_address = address.into();
        self.ranges
            .partition_point(|range| range.first() <= converted_address)
            .checked_sub(1)
            .and_then(|index| self.ranges.get(index))
            .is_some_and(|range| range.has_address(converted_address))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Category {
    Hosting,
    Isp,
    Education,
}

impl Category {
    pub(crate) fn named(name: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|category| category.word() == name)
    }

    pub(crate) fn word<'word>(self) -> &'word str {
        match self {
            Self::Hosting => "hosting",
            Self::Isp => "isp",
            Self::Education => "education_research",
        }
    }

    pub(crate) fn precedence(self) -> u8 {
        match self {
            Self::Hosting => 0,
            Self::Isp => 1,
            Self::Education => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Share(u32);

impl Share {
    pub(crate) const fn of(hundredths: u32) -> Self {
        Self(hundredths)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Table<K, V> {
    rows: Vec<(K, V)>,
}

pub(crate) type Categories = Table<AsNumber, Category>;
pub(crate) type Networks = Table<AsNumber, ()>;
pub(crate) type Shares = Table<AsNumber, Share>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AssignmentSize {
    Large,
    Medium,
    Small,
}

impl AssignmentSize {
    pub(crate) const fn bits(self) -> u32 {
        match self {
            Self::Large => 24,
            Self::Medium => 28,
            Self::Small => 36,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Makers {
    size: AssignmentSize,
    table: Table<u64, Box<str>>,
}

impl Makers {
    pub(crate) fn keeping_the_first(size: AssignmentSize, rows: Vec<(u64, Box<str>)>) -> Self {
        Self {
            size,
            table: Table::keeping_the_first(rows),
        }
    }

    pub(crate) fn of(&self, hardware: [u8; 6]) -> Option<&str> {
        let [first, second, third, fourth, fifth, sixth] = hardware;
        let whole = u64::from_be_bytes([0, 0, first, second, third, fourth, fifth, sixth]);
        let assignment =
            whole.checked_shr(HARDWARE_ADDRESS_BITS.saturating_sub(self.size.bits()))?;
        self.table.of(&assignment).map(|maker| &**maker)
    }

    pub(crate) fn records(&self) -> usize {
        self.table.records()
    }
}

impl<K: PartialEq, V> Table<K, V> {
    fn deduplicated(mut rows: Vec<(K, V)>) -> Self {
        rows.dedup_by(|(first, _), (second, _)| first == second);
        rows.shrink_to_fit();
        Self { rows }
    }
}

impl<K: Ord, V> Table<K, V> {
    pub(crate) fn keeping_the_first(mut rows: Vec<(K, V)>) -> Self {
        rows.sort_by(|(first, _), (second, _)| first.cmp(second));
        Self::deduplicated(rows)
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

impl<K: Ord, V: Copy> Table<K, V> {
    pub(crate) fn keeping_the_ranked(mut rows: Vec<(K, V)>, rank: impl Fn(V) -> u8) -> Self {
        rows.sort_by(|(first, held), (second, other)| {
            first
                .cmp(second)
                .then_with(|| rank(*held).cmp(&rank(*other)))
        });
        Self::deduplicated(rows)
    }
}

impl<K: Ord, V: Ord> Table<K, V> {
    pub(crate) fn keeping_the_highest(mut rows: Vec<(K, V)>) -> Self {
        rows.sort_unstable_by(|(first, held), (second, other)| {
            first.cmp(second).then_with(|| other.cmp(held))
        });
        Self::deduplicated(rows)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use crate::test_support::fixed;
    use proptest::prelude::*;

    use super::{AssignmentSize, Blocks, Categories, Category, Makers, Networks, Share, Shares};
    use crate::block::{IpRange, Subnet};
    use crate::location::AsNumber;

    fn a_block() -> impl Strategy<Value = Subnet> {
        prop_oneof![
            (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| (
                IpAddr::V4(Ipv4Addr::from_bits(bits)),
                prefix_length
            )),
            (any::<u128>(), 0_u8..=128).prop_map(|(bits, prefix_length)| (
                IpAddr::V6(Ipv6Addr::from_bits(bits)),
                prefix_length
            )),
        ]
        .prop_map(|(address, prefix_length)| {
            Subnet::new(address, prefix_length).expect("a prefix in range")
        })
    }

    #[test]
    fn finds_a_network_in_each_kind_of_network_list() {
        let categories = Categories::keeping_the_ranked(
            vec![
                (AsNumber(24_940), Category::Hosting),
                (AsNumber(1), Category::Isp),
                (AsNumber(24_940), Category::Isp),
            ],
            Category::precedence,
        );
        assert_eq!(categories.records(), 2);
        assert_eq!(
            categories.of(&AsNumber(24_940)).copied(),
            Some(Category::Hosting)
        );
        assert_eq!(categories.of(&AsNumber(1)).copied(), Some(Category::Isp));
        assert_eq!(categories.of(&AsNumber(2)).copied(), None);
        let networks = Networks::keeping_the_first(vec![
            (AsNumber(3223), ()),
            (AsNumber(1442), ()),
            (AsNumber(3223), ()),
        ]);
        assert_eq!(networks.records(), 2);
        assert_eq!(networks.of(&AsNumber(1442)).copied(), Some(()));
        assert_eq!(networks.of(&AsNumber(3223)).copied(), Some(()));
        assert_eq!(networks.of(&AsNumber(1443)), None);
        let shares = Shares::keeping_the_highest(vec![
            (AsNumber(24_940), Share::of(7)),
            (AsNumber(55_836), Share::of(4856)),
            (AsNumber(24_940), Share::of(146)),
            (AsNumber(24_940), Share::of(9)),
        ]);
        assert_eq!(shares.records(), 2);
        assert_eq!(shares.of(&AsNumber(24_940)).copied(), Some(Share::of(146)));
        assert_eq!(shares.of(&AsNumber(55_836)).copied(), Some(Share::of(4856)));
        assert_eq!(shares.of(&AsNumber(1)).copied(), None);
        let makers = Makers::keeping_the_first(
            AssignmentSize::Large,
            vec![
                (0xE8_0AB9, "Cisco Systems, Inc".into()),
                (0x28_6FB9, "Nokia Shanghai Bell Co., Ltd.".into()),
            ],
        );
        assert_eq!(makers.records(), 2);
        assert_eq!(
            makers.of([0x28, 0x6F, 0xB9, 0x12, 0x34, 0x56]),
            Some("Nokia Shanghai Bell Co., Ltd.")
        );
        assert_eq!(makers.of([0x28, 0x6F, 0xBA, 0, 0, 0]), None);
    }

    #[test]
    fn states_which_row_wins_when_a_key_repeats() {
        let categories = Categories::keeping_the_ranked(
            vec![
                (AsNumber(7), Category::Hosting),
                (AsNumber(7), Category::Isp),
                (AsNumber(7), Category::Isp),
                (AsNumber(8), Category::Isp),
                (AsNumber(8), Category::Hosting),
            ],
            Category::precedence,
        );
        assert_eq!(categories.records(), 2);
        assert_eq!(
            categories.of(&AsNumber(7)).copied(),
            Some(Category::Hosting)
        );
        assert_eq!(
            categories.of(&AsNumber(8)).copied(),
            Some(Category::Hosting)
        );
        let shares = Shares::keeping_the_highest(vec![
            (AsNumber(7), Share::of(1)),
            (AsNumber(7), Share::of(9)),
            (AsNumber(7), Share::of(4)),
            (AsNumber(8), Share::of(30)),
            (AsNumber(8), Share::of(12)),
        ]);
        assert_eq!(shares.records(), 2);
        assert_eq!(shares.of(&AsNumber(7)).copied(), Some(Share::of(9)));
        assert_eq!(shares.of(&AsNumber(8)).copied(), Some(Share::of(30)));
        let makers = Makers::keeping_the_first(
            AssignmentSize::Large,
            vec![
                (0x01_0203, "First".into()),
                (0x01_0203, "Second".into()),
                (0x04_0506, "Third".into()),
            ],
        );
        assert_eq!(makers.records(), 2);
        assert_eq!(makers.of([1, 2, 3, 0, 0, 0]), Some("First"));
        assert_eq!(makers.of([4, 5, 6, 0, 0, 0]), Some("Third"));
    }

    #[test]
    fn keeps_no_room_past_the_rows_once_a_list_is_parsed() {
        let mut ranges = Vec::with_capacity(16);
        ranges.extend(
            ["10.0.0.0/24", "8.8.8.0/24", "10.0.1.0/24"]
                .map(|text| IpRange::try_from(text).expect("a test block")),
        );
        let blocks = Blocks::new(ranges);
        assert_eq!(blocks.records(), 2);
        assert_eq!(blocks.ranges.capacity(), 2);
        let mut rows = Vec::with_capacity(16);
        rows.extend([(AsNumber(7), ()), (AsNumber(8), ()), (AsNumber(7), ())]);
        let networks = Networks::keeping_the_first(rows);
        assert_eq!(networks.records(), 2);
        assert_eq!(networks.rows.capacity(), 2);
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
            .map(|text| IpRange::try_from(*text).expect("a test block"))
            .collect(),
        );
        assert_eq!(blocks.records(), 4);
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
                blocks.has_address(Ipv4Addr::from(address)),
                is_inside,
                "{address:?}"
            );
        }
        assert!(!Blocks::default().has_address(Ipv4Addr::new(1, 1, 1, 1)));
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
            .map(|text| IpRange::try_from(*text).expect("a test block"))
            .collect(),
        );
        assert_eq!(blocks.records(), 4);
        for (address, is_inside) in [
            ("2400:cb00::1", true),
            ("2400:cb01::1", false),
            ("2606:4700:4700::1111", true),
            ("2606:4701::1", false),
            ("2a04:4e40::1", true),
            ("2a04:4e41::1", true),
            ("2a04:4e42::1", false),
        ] {
            let parsed_address: Ipv6Addr = address.parse().expect("an IPv6 address");
            assert_eq!(
                blocks.has_address(parsed_address),
                is_inside,
                "{parsed_address}"
            );
        }
        assert!(blocks.has_address(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!blocks.has_address(Ipv4Addr::new(8, 8, 9, 8)));
        assert!(!Blocks::default().has_address(Ipv6Addr::LOCALHOST));
    }

    #[test]
    fn counts_the_rows_a_list_holds_after_duplicates_collapse() {
        let blocks = Blocks::new(vec![
            IpRange::new(Ipv4Addr::from(10), Ipv4Addr::from(20)).expect("a range"),
            IpRange::new(Ipv4Addr::from(21), Ipv4Addr::from(30)).expect("a range"),
            IpRange::new(Ipv4Addr::from(25), Ipv4Addr::from(40)).expect("a range"),
            IpRange::new(Ipv4Addr::from(100), Ipv4Addr::from(100)).expect("a range"),
            IpRange::new(Ipv4Addr::from(100), Ipv4Addr::from(100)).expect("a range"),
            IpRange::new(Ipv6Addr::from(10), Ipv6Addr::from(20)).expect("a range"),
            IpRange::new(Ipv6Addr::from(21), Ipv6Addr::from(30)).expect("a range"),
        ]);
        assert_eq!(blocks.records(), 3);
        assert!(blocks.has_address(Ipv4Addr::from(40)));
        assert!(blocks.has_address(Ipv4Addr::from(100)));
        assert!(!blocks.has_address(Ipv4Addr::from(41)));
        assert!(blocks.has_address(Ipv6Addr::from(15)));
        assert!(blocks.has_address(Ipv6Addr::from(30)));
        assert!(!blocks.has_address(Ipv6Addr::from(31)));
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn finds_exactly_the_addresses_of_every_generated_block(
            blocks in prop::collection::vec(a_block(), 0..32),
            probes in prop::collection::vec(a_block(), 1..16),
        ) {
            let ranges: Vec<IpRange> = blocks.iter().copied().map(IpRange::of).collect();
            let merged = Blocks::new(ranges.clone());
            prop_assert!(merged.records() <= ranges.len());
            for block in probes {
                let address = block.first_address();
                let expected = ranges.iter().any(|range| range.has_address(address));
                prop_assert_eq!(merged.has_address(address), expected, "{}", address);
            }
        }
    }
}
