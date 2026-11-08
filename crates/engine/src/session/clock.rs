use std::time::{Duration, SystemTime};

pub(super) const TICK: Duration = Duration::from_micros(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Clock {
    Stopped {
        elapsed: Duration,
    },
    Running {
        started: SystemTime,
        last: SystemTime,
        elapsed: Duration,
    },
}

impl Default for Clock {
    fn default() -> Self {
        Self::Stopped {
            elapsed: Duration::ZERO,
        }
    }
}

impl Clock {
    pub(super) fn heard(&mut self, at: SystemTime) {
        *self = match *self {
            Self::Stopped { elapsed } => Self::Running {
                started: at,
                last: at,
                elapsed,
            },
            Self::Running {
                started,
                last,
                elapsed,
            } => Self::Running {
                started,
                last: last.max(at),
                elapsed,
            },
        };
    }

    pub(super) fn reading(&self, at: SystemTime) -> Duration {
        match *self {
            Self::Stopped { elapsed } => elapsed,
            Self::Running {
                started, elapsed, ..
            } => elapsed.saturating_add(at.duration_since(started).unwrap_or_default()),
        }
    }

    pub(super) fn freeze(&mut self) -> Duration {
        let elapsed = self.elapsed_at_last();
        *self = Self::Stopped { elapsed };
        elapsed
    }

    fn elapsed_at_last(&self) -> Duration {
        match *self {
            Self::Stopped { elapsed } => elapsed,
            Self::Running {
                started,
                last,
                elapsed,
            } => elapsed.saturating_add(last.duration_since(started).unwrap_or_default()),
        }
    }

    pub(super) fn moment(&self, reading: Duration) -> Option<SystemTime> {
        let Self::Running {
            started, elapsed, ..
        } = *self
        else {
            return None;
        };
        started.checked_add(reading.checked_sub(elapsed).unwrap_or_default())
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

    #[test]
    fn holds_a_run_and_its_stopped_time_in_one_value() {
        let mut clock = Clock::default();
        assert_eq!(
            clock,
            Clock::Stopped {
                elapsed: Duration::ZERO
            }
        );
        clock.heard(at(100));
        assert!(matches!(
            clock,
            Clock::Running { started, last, elapsed }
                if started == at(100) && last == at(100) && elapsed.is_zero()
        ));
        clock.heard(at(110));
        clock.heard(at(105));
        assert_eq!(clock.freeze(), Duration::from_secs(10));
        assert_eq!(
            clock,
            Clock::Stopped {
                elapsed: Duration::from_secs(10)
            }
        );
        clock.heard(at(9_000));
        assert!(matches!(
            clock,
            Clock::Running { started, elapsed, .. }
                if started == at(9_000) && elapsed == Duration::from_secs(10)
        ));
    }
}
