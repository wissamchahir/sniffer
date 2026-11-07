use std::time::{Duration, SystemTime};

pub(super) const TICK: Duration = Duration::from_micros(1);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Clock {
    frozen: Duration,
    first_packet: Option<SystemTime>,
    last_packet: Option<SystemTime>,
}

impl Clock {
    pub(super) fn heard(&mut self, at: SystemTime) {
        let first = *self.first_packet.get_or_insert(at);
        self.last_packet = Some(self.last_packet.unwrap_or(first).max(at));
    }

    pub(super) fn reading(&self, at: SystemTime) -> Duration {
        self.first_packet.map_or(self.frozen, |first| {
            self.frozen
                .saturating_add(at.duration_since(first).unwrap_or_default())
        })
    }

    pub(super) fn freeze(&mut self) -> Duration {
        self.frozen = self
            .last_packet
            .map_or(self.frozen, |last| self.reading(last));
        self.first_packet = None;
        self.last_packet = None;
        self.frozen
    }

    pub(super) fn moment(&self, reading: Duration) -> Option<SystemTime> {
        self.first_packet?
            .checked_add(reading.checked_sub(self.frozen).unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::Clock;

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn counts_only_the_time_between_the_packets_of_each_run() {
        let mut clock = Clock::default();
        assert_eq!(clock.reading(at(100)), Duration::ZERO);
        assert_eq!(clock.moment(Duration::ZERO), None);
        clock.heard(at(100));
        clock.heard(at(110));
        clock.heard(at(105));
        assert_eq!(clock.reading(at(112)), Duration::from_secs(12));
        assert_eq!(clock.freeze(), Duration::from_secs(10));
        assert_eq!(clock.reading(at(500)), Duration::from_secs(10));
        assert_eq!(clock.moment(Duration::from_secs(12)), None);
        clock.heard(at(9_000));
        assert_eq!(clock.reading(at(9_005)), Duration::from_secs(15));
        assert_eq!(clock.reading(at(8_000)), Duration::from_secs(10));
        assert_eq!(clock.moment(Duration::from_secs(20)), Some(at(9_010)));
        assert_eq!(clock.moment(Duration::from_secs(3)), Some(at(9_000)));
        clock.freeze();
        clock.freeze();
        assert_eq!(clock.reading(at(9_999)), Duration::from_secs(10));
    }
}
