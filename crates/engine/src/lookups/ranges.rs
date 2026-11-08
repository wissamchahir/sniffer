use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Range {
    pub(crate) first: Ipv4Addr,
    pub(crate) last: Ipv4Addr,
}

impl Range {
    pub(crate) fn contains(self, address: Ipv4Addr) -> bool {
        (self.first..=self.last).contains(&address)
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

    pub(crate) fn covering(&self, address: Ipv4Addr) -> impl Iterator<Item = &T> {
        let mut covering: Vec<&(Range, T)> = self
            .entries
            .iter()
            .filter(|(range, _)| range.contains(address))
            .collect();
        covering
            .sort_by_key(|(range, _)| range.last.to_bits().saturating_sub(range.first.to_bits()));
        covering.into_iter().map(|(_, held)| held)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{Range, Ranges};

    fn range(first: [u8; 4], last: [u8; 4]) -> Range {
        Range {
            first: Ipv4Addr::from(first),
            last: Ipv4Addr::from(last),
        }
    }

    #[test]
    fn finds_the_narrowest_range_that_holds_an_address() {
        let mut ranges = Ranges::default();
        ranges.insert(range([8, 8, 0, 0], [8, 8, 255, 255]), "wide");
        ranges.insert(range([8, 8, 8, 0], [8, 8, 8, 255]), "narrow");
        ranges.insert(range([1, 1, 1, 1], [1, 1, 1, 1]), "single");
        assert_eq!(
            ranges
                .covering(Ipv4Addr::new(8, 8, 8, 9))
                .copied()
                .collect::<Vec<_>>(),
            ["narrow", "wide"]
        );
        assert_eq!(
            ranges
                .covering(Ipv4Addr::new(8, 8, 4, 4))
                .copied()
                .collect::<Vec<_>>(),
            ["wide"]
        );
        assert_eq!(
            ranges
                .covering(Ipv4Addr::new(1, 1, 1, 1))
                .copied()
                .collect::<Vec<_>>(),
            ["single"]
        );
        assert_eq!(
            ranges
                .covering(Ipv4Addr::new(9, 9, 9, 9))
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
                .covering(Ipv4Addr::new(8, 8, 8, 8))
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
                .covering(Ipv4Addr::new(8, 8, 8, 8))
                .copied()
                .collect::<Vec<_>>(),
            ["second"]
        );
    }
}
