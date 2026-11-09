use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Range {
    pub(crate) first: IpAddr,
    pub(crate) last: IpAddr,
}

impl Range {
    pub(crate) fn has_address(self, address: IpAddr) -> bool {
        self.first.is_ipv4() == self.last.is_ipv4()
            && self.first.is_ipv4() == address.is_ipv4()
            && (self.first..=self.last).contains(&address)
    }

    pub(crate) fn span(self) -> u128 {
        match (self.first, self.last) {
            (IpAddr::V4(first), IpAddr::V4(last)) => {
                u128::from(last.to_bits()).saturating_sub(u128::from(first.to_bits()))
            }
            (IpAddr::V6(first), IpAddr::V6(last)) => last.to_bits().saturating_sub(first.to_bits()),
            (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => u128::MAX,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ranges<T> {
    entries: Vec<(Range, T)>,
}

impl<T> Default for Ranges<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<T> Ranges<T> {
    pub(crate) fn insert(&mut self, range: Range, held: T) {
        let position = self.entries.partition_point(|(known, _)| *known < range);
        if let Some(entry) = self.entries.get_mut(position)
            && entry.0 == range
        {
            entry.1 = held;
            return;
        }
        self.entries.insert(position, (range, held));
    }

    pub(crate) fn covering(&self, address: IpAddr) -> impl Iterator<Item = &T> {
        let mut covering: Vec<&(Range, T)> = self
            .entries
            .iter()
            .filter(|(range, _)| range.has_address(address))
            .collect();
        covering.sort_by_key(|(range, _)| range.span());
        covering.into_iter().map(|(_, held)| held)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{Range, Ranges};
    use crate::test_support::GOOGLE;

    fn range(first: [u8; 4], last: [u8; 4]) -> Range {
        Range {
            first: IpAddr::V4(Ipv4Addr::from(first)),
            last: IpAddr::V4(Ipv4Addr::from(last)),
        }
    }

    fn range6(first: Ipv6Addr, last: Ipv6Addr) -> Range {
        Range {
            first: IpAddr::V6(first),
            last: IpAddr::V6(last),
        }
    }

    fn ipv4(address: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(address))
    }

    #[test]
    fn finds_the_narrowest_range_that_holds_an_address() {
        let mut ranges = Ranges::default();
        ranges.insert(range([8, 8, 0, 0], [8, 8, 255, 255]), "wide");
        ranges.insert(range([8, 8, 8, 0], [8, 8, 8, 255]), "narrow");
        ranges.insert(range([1, 1, 1, 1], [1, 1, 1, 1]), "single");
        assert_eq!(
            ranges
                .covering(ipv4([8, 8, 8, 9]))
                .copied()
                .collect::<Vec<_>>(),
            ["narrow", "wide"]
        );
        assert_eq!(
            ranges
                .covering(ipv4([8, 8, 4, 4]))
                .copied()
                .collect::<Vec<_>>(),
            ["wide"]
        );
        assert_eq!(
            ranges
                .covering(ipv4([1, 1, 1, 1]))
                .copied()
                .collect::<Vec<_>>(),
            ["single"]
        );
        assert_eq!(
            ranges
                .covering(ipv4([9, 9, 9, 9]))
                .copied()
                .collect::<Vec<_>>(),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn finds_a_narrower_range_that_starts_where_its_parent_starts() {
        let mut ranges = Ranges::default();
        ranges.insert(range([8, 8, 8, 0], [8, 8, 8, 255]), "parent");
        ranges.insert(range([8, 8, 8, 0], [8, 8, 8, 63]), "child");
        assert_eq!(
            ranges
                .covering(IpAddr::V4(GOOGLE))
                .copied()
                .collect::<Vec<_>>(),
            ["child", "parent"]
        );
    }

    #[test]
    fn keeps_one_value_for_each_range() {
        let mut ranges = Ranges::default();
        let held = range([8, 8, 8, 0], [8, 8, 8, 255]);
        ranges.insert(held, "first");
        ranges.insert(held, "second");
        assert_eq!(
            ranges
                .covering(IpAddr::V4(GOOGLE))
                .copied()
                .collect::<Vec<_>>(),
            ["second"]
        );
    }

    #[test]
    fn keeps_a_range_of_one_family_from_holding_an_address_of_the_other() {
        let mut ranges = Ranges::default();
        ranges.insert(range([8, 8, 8, 0], [8, 8, 8, 255]), "ipv4");
        ranges.insert(
            range6(Ipv6Addr::UNSPECIFIED, Ipv6Addr::from(u128::MAX)),
            "ipv6",
        );
        assert_eq!(
            ranges
                .covering(ipv4([8, 8, 8, 8]))
                .copied()
                .collect::<Vec<_>>(),
            ["ipv4"]
        );
        assert_eq!(
            ranges
                .covering(IpAddr::V6(Ipv6Addr::LOCALHOST))
                .copied()
                .collect::<Vec<_>>(),
            ["ipv6"]
        );
        let mixed = Range {
            first: IpAddr::V4(Ipv4Addr::LOCALHOST),
            last: IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        assert!(!mixed.has_address(ipv4([1, 2, 3, 4])));
        assert_eq!(mixed.span(), u128::MAX);
        assert_eq!(
            range6(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xff)
            )
            .span(),
            0xff
        );
    }
}
