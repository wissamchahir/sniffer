pub const BETWEEN_LIMIT: usize = 8;

pub const PLAYER_PORTS: usize = 4;

pub const SWITCH_RETURNS: u8 = 1;

const NO_PORTS: [u16; BETWEEN_LIMIT] = [0; BETWEEN_LIMIT];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Between {
    ports: [u16; BETWEEN_LIMIT],
    length: u8,
}

impl Default for Between {
    fn default() -> Self {
        Self {
            ports: NO_PORTS,
            length: 0,
        }
    }
}

impl Between {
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Players {
    ports: [u16; PLAYER_PORTS],
    returns: [u8; PLAYER_PORTS],
    length: u8,
    last: u16,
}

impl Players {
    pub fn heard(&mut self, port: u16) {
        if self.length > 0 && self.last == port {
            return;
        }
        let previous = self.last;
        self.last = port;
        if let Some(position) = self.position(port) {
            if let Some(returns) = self.returns.get_mut(position) {
                *returns = returns.saturating_add(1);
            }
        } else if let Some(position) = self.free_position(previous) {
            self.place(position, port);
        }
    }

    #[must_use]
    pub fn count(&self) -> usize {
        if self.length == 0 {
            return 0;
        }
        self.tracked()
            .filter(|(_, returns)| *returns > SWITCH_RETURNS)
            .count()
            .max(1)
    }

    fn tracked(&self) -> impl Iterator<Item = (u16, u8)> + '_ {
        self.ports
            .iter()
            .copied()
            .zip(self.returns.iter().copied())
            .take(usize::from(self.length))
    }

    fn position(&self, port: u16) -> Option<usize> {
        self.tracked().position(|(tracked, _)| tracked == port)
    }

    fn free_position(&self, previous: u16) -> Option<usize> {
        if usize::from(self.length) < PLAYER_PORTS {
            return Some(usize::from(self.length));
        }
        self.tracked()
            .enumerate()
            .filter(|(_, (tracked, returns))| *tracked != previous && *returns <= SWITCH_RETURNS)
            .min_by_key(|(_, (_, returns))| *returns)
            .map(|(position, _)| position)
    }

    fn place(&mut self, position: usize, port: u16) {
        if let (Some(slot), Some(returns)) =
            (self.ports.get_mut(position), self.returns.get_mut(position))
        {
            *slot = port;
            *returns = 0;
        }
        if position >= usize::from(self.length) {
            self.length = self.length.saturating_add(1);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortTrail {
    pub first: u16,
    pub last: u16,
    pub between: Between,
    pub has_more: bool,
    pub changes: u32,
}

impl PortTrail {
    #[must_use]
    pub fn of(port: u16) -> Self {
        Self {
            first: port,
            last: port,
            between: Between::default(),
            has_more: false,
            changes: 0,
        }
    }

    pub fn all(&self) -> impl Iterator<Item = u16> + '_ {
        [self.first, self.last]
            .into_iter()
            .chain(self.between.ports())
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
        let restored_between = Between::restored(between)?;
        if restored_between.contains(first) || restored_between.contains(last) {
            return None;
        }
        Some(Self {
            first,
            last,
            between: restored_between,
            has_more,
            changes,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::test_support::fixed;
    use proptest::prelude::*;

    use super::{BETWEEN_LIMIT, Players, PortTrail};

    pub(crate) fn trail_parts(trail: &PortTrail) -> (u16, u16, Vec<u16>, bool, u32) {
        (
            trail.first,
            trail.last,
            trail.between.ports().collect(),
            trail.has_more,
            trail.changes,
        )
    }

    #[test]
    fn keeps_one_port_as_both_the_first_and_the_last() {
        let trail = {
            let mut trail = PortTrail::of(50_000);
            trail.add(50_000);
            trail.add(50_000);
            trail
        };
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
        assert_eq!(trail_parts(&trail), (50000, 50000, vec![], false, 0));
    }

    #[test]
    fn counts_a_change_and_a_change_back() {
        let trail = {
            let mut trail = PortTrail::of(3074);
            trail.add(3075);
            trail.add(3074);
            trail
        };
        assert_eq!((trail.first, trail.last, trail.changes), (3074, 3074, 2));
        let between: Vec<u16> = trail.between.ports().collect();
        assert_eq!(between, [3075]);
        assert_eq!(trail_parts(&trail), (3074, 3074, vec![3075], false, 2));
    }

    #[test]
    fn words_the_ports_a_peer_used_and_how_often_they_changed() {
        let mut trail = PortTrail::of(3074);
        for port in [50_000, 50_001, 61_234] {
            trail.add(port);
        }
        assert_eq!(
            trail_parts(&trail),
            (3074, 61234, vec![50000, 50001], false, 3)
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
            trail_parts(&trail),
            (1, 12, vec![2, 3, 4, 5, 6, 7, 8, 9], true, 11)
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
        for _ in 0_i32..50_i32 {
            trail.add(11);
            trail.add(10);
        }
        assert!(
            trail.has_more,
            "the side used ports 1 to 11: first 1, last 10, eight between, so it used more"
        );
        assert_eq!(
            trail_parts(&trail),
            (1, 10, vec![2, 3, 4, 5, 6, 7, 8, 9], true, 109)
        );
    }

    fn heard_in_order(ports: &[(u16, usize)]) -> Players {
        let mut players = Players::default();
        for (port, times) in ports {
            for _ in 0..*times {
                players.heard(*port);
            }
        }
        players
    }

    fn alternating(first: u16, second: u16, rounds: usize) -> Players {
        let mut players = Players::default();
        for _ in 0..rounds {
            players.heard(first);
            players.heard(second);
        }
        players
    }

    #[test]
    fn counts_two_players_behind_one_address_that_keep_alternating_ports() {
        assert_eq!(alternating(1043, 6672, 7279).count(), 2);
    }

    #[test]
    fn counts_three_players_that_each_keep_alternating() {
        let mut players = Players::default();
        for _ in 0_i32..50_i32 {
            for port in [1043, 6672, 50_000] {
                players.heard(port);
            }
        }
        assert_eq!(players.count(), 3);
    }

    #[test]
    fn counts_one_player_whose_port_only_switched_as_in_the_day_recording() {
        assert_eq!(
            heard_in_order(&[(17345, 2), (6672, 2), (17345, 1), (6672, 413)]).count(),
            1
        );
        assert_eq!(
            heard_in_order(&[(12700, 3), (12535, 2), (12700, 279)]).count(),
            1
        );
    }

    #[test]
    fn counts_one_player_that_switched_once_and_stayed() {
        assert_eq!(heard_in_order(&[(3074, 40), (50_000, 40)]).count(), 1);
    }

    #[test]
    fn counts_no_player_before_any_port_was_heard() {
        assert_eq!(Players::default().count(), 0);
    }

    #[test]
    fn counts_one_player_that_kept_one_port() {
        assert_eq!(heard_in_order(&[(6672, 1000)]).count(), 1);
    }

    #[test]
    fn keeps_counting_the_players_when_a_stranger_sends_from_every_port() {
        let mut players = alternating(1043, 6672, 5);
        for port in 10_000..=u16::MAX {
            players.heard(port);
        }
        assert_eq!(players.count(), 2);
        let mut flooded = Players::default();
        for port in 1..=u16::MAX {
            flooded.heard(port);
        }
        assert_eq!(flooded.count(), 1);
    }

    #[test]
    fn counts_a_player_that_returns_after_the_ports_were_all_taken() {
        let mut players = Players::default();
        for port in 1..=100 {
            players.heard(port);
        }
        for _ in 0_i32..5_i32 {
            players.heard(7000);
            players.heard(7001);
        }
        assert_eq!(players.count(), 2);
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
