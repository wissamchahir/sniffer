use std::fmt;

use crate::text;

pub const BETWEEN_LIMIT: usize = 8;

const NO_PORTS: [u16; BETWEEN_LIMIT] = [0; BETWEEN_LIMIT];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortsBetween {
    ports: [u16; BETWEEN_LIMIT],
    length: u8,
}

impl Default for PortsBetween {
    fn default() -> Self {
        Self {
            ports: NO_PORTS,
            length: 0,
        }
    }
}

impl PortsBetween {
    pub fn ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.ports.iter().copied().take(usize::from(self.length))
    }

    #[must_use]
    pub fn count(&self) -> usize {
        usize::from(self.length)
    }

    fn contains(&self, port: u16) -> bool {
        self.ports().any(|kept| kept == port)
    }

    fn is_full(&self) -> bool {
        usize::from(self.length) >= BETWEEN_LIMIT
    }

    fn push(&mut self, port: u16) {
        if let Some(slot) = self.ports.get_mut(usize::from(self.length)) {
            *slot = port;
            self.length = self.length.saturating_add(1);
        }
    }

    fn forget(&mut self, port: u16) {
        let mut kept = Self::default();
        for between in self.ports() {
            if between != port {
                kept.push(between);
            }
        }
        *self = kept;
    }

    fn restored(ports: &[u16]) -> Option<Self> {
        if ports.len() > BETWEEN_LIMIT {
            return None;
        }
        let mut between = Self::default();
        for port in ports {
            if between.contains(*port) {
                return None;
            }
            between.push(*port);
        }
        Some(between)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortTrail {
    pub first: u16,
    pub last: u16,
    pub between: PortsBetween,
    pub has_more: bool,
    pub changes: u32,
}

impl PortTrail {
    #[must_use]
    pub fn of(port: u16) -> Self {
        Self {
            first: port,
            last: port,
            between: PortsBetween::default(),
            has_more: false,
            changes: 0,
        }
    }

    pub fn add(&mut self, port: u16) {
        if port == self.last {
            return;
        }
        let previous = self.last;
        self.changes = self.changes.saturating_add(1);
        self.last = port;
        self.between.forget(port);
        if previous == self.first || self.between.contains(previous) {
            return;
        }
        if self.between.is_full() {
            self.has_more = true;
        } else {
            self.between.push(previous);
        }
    }

    #[must_use]
    pub(crate) fn restored(
        first: u16,
        last: u16,
        between: &[u16],
        has_more: bool,
        changes: u32,
    ) -> Option<Self> {
        let between = PortsBetween::restored(between)?;
        if between.contains(first) || between.contains(last) {
            return None;
        }
        Some(Self {
            first,
            last,
            between,
            has_more,
            changes,
        })
    }
}

impl fmt::Display for PortTrail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let between = if self.between.count() == 0 {
            "none".to_owned()
        } else {
            self.between
                .ports()
                .map(|port| port.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let more = if self.has_more {
            ", and more".to_owned()
        } else {
            String::new()
        };
        write!(
            formatter,
            "first {}, last {}, between {between}{more}, {}",
            self.first,
            self.last,
            text::counted(self.changes, "change", "changes")
        )
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{BETWEEN_LIMIT, PortTrail};

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    #[test]
    fn keeps_one_port_as_both_the_first_and_the_last() {
        let mut trail = PortTrail::of(50_000);
        trail.add(50_000);
        trail.add(50_000);
        assert_eq!(
            (
                trail.first,
                trail.last,
                trail.between.count(),
                trail.has_more
            ),
            (50_000, 50_000, 0, false)
        );
        assert_eq!(trail.changes, 0);
        assert_eq!(
            trail.to_string(),
            "first 50000, last 50000, between none, 0 changes"
        );
    }

    #[test]
    fn counts_a_change_and_a_change_back() {
        let mut trail = PortTrail::of(3074);
        trail.add(3075);
        trail.add(3074);
        assert_eq!((trail.first, trail.last, trail.changes), (3074, 3074, 2));
        let between: Vec<u16> = trail.between.ports().collect();
        assert_eq!(between, [3075]);
        assert_eq!(
            trail.to_string(),
            "first 3074, last 3074, between 3075, 2 changes"
        );
    }

    #[test]
    fn words_the_ports_a_peer_used_and_how_often_they_changed() {
        let mut trail = PortTrail::of(3074);
        for port in [50_000, 50_001, 61_234] {
            trail.add(port);
        }
        assert_eq!(
            trail.to_string(),
            "first 3074, last 61234, between 50000 50001, 3 changes"
        );
        assert_eq!(trail.changes, 3);
        assert_eq!(trail.between.count(), 2);
    }

    #[test]
    fn keeps_the_first_eight_ports_between_and_marks_the_rest() {
        let mut trail = PortTrail::of(1);
        for port in 2..=12 {
            trail.add(port);
        }
        let between: Vec<u16> = trail.between.ports().collect();
        assert_eq!(between, [2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!((trail.first, trail.last), (1, 12));
        assert_eq!((trail.has_more, trail.changes), (true, 11));
        assert_eq!(
            trail.to_string(),
            "first 1, last 12, between 2 3 4 5 6 7 8 9, and more, 11 changes"
        );
    }

    #[test]
    fn stops_the_change_count_at_the_largest_number() {
        let mut trail = PortTrail {
            changes: u32::MAX,
            ..PortTrail::of(1)
        };
        trail.add(2);
        assert_eq!(trail.changes, u32::MAX);
        assert_eq!(trail.last, 2);
    }

    #[test]
    fn refuses_a_stored_trail_whose_ports_do_not_fit_together() {
        assert_eq!(
            PortTrail::restored(3074, 61234, &[50_000, 50_001], false, 3),
            Some({
                let mut trail = PortTrail::of(3074);
                trail.add(50_000);
                trail.add(50_001);
                trail.add(61_234);
                trail
            })
        );
        assert_eq!(
            PortTrail::restored(1, 12, &[2, 3, 4, 5, 6, 7, 8, 9, 10], false, 9),
            None
        );
        assert_eq!(PortTrail::restored(1, 2, &[1, 3], false, 1), None);
        assert_eq!(PortTrail::restored(1, 2, &[2, 3], false, 1), None);
        assert_eq!(PortTrail::restored(1, 4, &[2, 2], false, 2), None);
    }

    #[test]
    fn review_marks_more_however_often_ports_past_the_bound_alternate() {
        let mut trail = PortTrail::of(1);
        for port in 2..=10 {
            trail.add(port);
        }
        for _ in 0..50 {
            trail.add(11);
            trail.add(10);
        }
        assert!(
            trail.has_more,
            "the side used ports 1 to 11: first 1, last 10, eight between, so it used more"
        );
        assert_eq!(
            trail.to_string(),
            "first 1, last 10, between 2 3 4 5 6 7 8 9, and more, 109 changes"
        );
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn keeps_the_between_ports_bounded_and_apart_from_the_last(ports in prop::collection::vec(any::<u16>(), 1..64)) {
            let first = ports[0];
            let mut trail = PortTrail::of(first);
            for port in &ports[1..] {
                trail.add(*port);
            }
            prop_assert_eq!(trail.first, first);
            prop_assert_eq!(trail.last, *ports.last().expect("a port"));
            prop_assert!(trail.between.count() <= BETWEEN_LIMIT);
            prop_assert!(!trail.between.ports().any(|between| between == trail.last));
            prop_assert!(trail.between.ports().all(|between| between != trail.first));
        }
    }
}
