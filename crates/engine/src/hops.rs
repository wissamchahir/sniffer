const START_VALUES: [u8; 3] = [64, 128, 255];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopTrail {
    pub last: u8,
    pub changes: u32,
}

impl HopTrail {
    #[must_use]
    pub fn of(limit: u8) -> Self {
        Self {
            last: limit,
            changes: 0,
        }
    }

    pub fn add(&mut self, limit: u8) {
        if limit != self.last {
            self.changes = self.changes.saturating_add(1);
            self.last = limit;
        }
    }

    #[must_use]
    pub fn hops(&self) -> u8 {
        self.start().saturating_sub(self.last)
    }

    #[must_use]
    pub fn start(&self) -> u8 {
        start_of(self.last)
    }
}

#[must_use]
pub fn start_of(limit: u8) -> u8 {
    START_VALUES
        .iter()
        .copied()
        .find(|start| *start >= limit)
        .unwrap_or(u8::MAX)
}

#[cfg(test)]
mod tests {
    use super::HopTrail;

    fn hops_from(limit: u8) -> u8 {
        HopTrail::of(limit).hops()
    }

    #[test]
    fn counts_hops_from_the_nearest_start_value_at_or_above() {
        assert_eq!(hops_from(64), 0);
        assert_eq!(hops_from(42), 22);
        assert_eq!(hops_from(56), 8);
        assert_eq!(hops_from(65), 63);
        assert_eq!(hops_from(114), 14);
        assert_eq!(hops_from(112), 16);
        assert_eq!(hops_from(128), 0);
        assert_eq!(hops_from(129), 126);
        assert_eq!(hops_from(255), 0);
    }

    #[test]
    fn counts_a_change_only_when_the_limit_differs_from_the_last_one() {
        let mut trail = HopTrail::of(50);
        trail.add(50);
        assert_eq!((trail.last, trail.changes, trail.hops()), (50, 0, 14));
        trail.add(52);
        trail.add(52);
        assert_eq!((trail.last, trail.changes, trail.hops()), (52, 1, 12));
        trail.add(50);
        assert_eq!((trail.last, trail.changes), (50, 2));
    }

    #[test]
    fn saturates_the_change_count() {
        let mut trail = HopTrail {
            last: 50,
            changes: u32::MAX,
        };
        trail.add(51);
        assert_eq!(trail.changes, u32::MAX);
    }
}
