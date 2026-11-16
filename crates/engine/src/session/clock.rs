use std::time::{Duration, Instant, SystemTime};

pub(super) const TICK: Duration = Duration::from_micros(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Reference {
    time: SystemTime,
    instant: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Clock {
    Stopped {
        elapsed: Duration,
        reference: Option<Reference>,
    },
    Running {
        started: SystemTime,
        last: SystemTime,
        elapsed: Duration,
        reference: Reference,
        origin: Option<SystemTime>,
    },
}

impl Default for Clock {
    fn default() -> Self {
        Self::Stopped {
            elapsed: Duration::ZERO,
            reference: None,
        }
    }
}

impl Clock {
    pub(super) fn heard(&mut self, at: SystemTime, instant: Instant) -> Duration {
        let (clock, reading) = match *self {
            Self::Stopped { elapsed, .. } => (
                Self::Running {
                    started: at,
                    last: at,
                    elapsed,
                    reference: Reference { time: at, instant },
                    origin: None,
                },
                elapsed,
            ),
            Self::Running {
                started,
                last,
                elapsed,
                reference,
                origin,
            } => {
                let earliest_origin = origin.or_else(|| (at < started).then_some(at));
                let heard = match earliest_origin {
                    Some(present_origin) => started
                        .checked_add(at.duration_since(present_origin).unwrap_or_default())
                        .unwrap_or(started),
                    None => at,
                };
                let reading =
                    elapsed.saturating_add(heard.duration_since(started).unwrap_or_default());
                (
                    Self::Running {
                        started,
                        last: last.max(heard),
                        elapsed,
                        reference: if heard > reference.time {
                            Reference {
                                time: heard,
                                instant,
                            }
                        } else {
                            reference
                        },
                        origin: earliest_origin,
                    },
                    reading,
                )
            }
        };
        *self = clock;
        reading
    }

    pub(super) fn reading(&self, at: SystemTime) -> Duration {
        match *self {
            Self::Stopped { elapsed, .. } => elapsed,
            Self::Running {
                started, elapsed, ..
            } => elapsed.saturating_add(at.duration_since(started).unwrap_or_default()),
        }
    }

    pub(super) fn freeze(&mut self, reading: Duration) -> Duration {
        let elapsed = self.elapsed_at_last().max(reading);
        let reference = self.reference();
        *self = Self::Stopped { elapsed, reference };
        elapsed
    }

    fn elapsed_at_last(&self) -> Duration {
        match *self {
            Self::Stopped { elapsed, .. } => elapsed,
            Self::Running {
                started,
                last,
                elapsed,
                ..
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
        started.checked_add(reading.saturating_sub(elapsed))
    }

    pub(super) fn time_at(&self, instant: Instant) -> Option<SystemTime> {
        let reference = self.reference()?;
        Some(
            reference
                .time
                .checked_add(instant.saturating_duration_since(reference.instant))
                .unwrap_or(reference.time),
        )
    }

    pub(super) fn instant_at(&self, time: SystemTime) -> Option<Instant> {
        let reference = self.reference()?;
        let ahead = time.duration_since(reference.time).unwrap_or_default();
        Some(
            reference
                .instant
                .checked_add(ahead)
                .unwrap_or(reference.instant),
        )
    }

    fn reference(&self) -> Option<Reference> {
        match *self {
            Self::Stopped { reference, .. } => reference,
            Self::Running { reference, .. } => Some(reference),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant, SystemTime};

    use super::Clock;
    use crate::test_support::after_epoch;

    fn at(seconds: u64) -> SystemTime {
        after_epoch(Duration::from_secs(seconds))
    }

    #[test]
    fn counts_only_the_time_between_the_packets_of_each_run() {
        let start = Instant::now();
        let mut clock = Clock::default();
        assert_eq!(clock.reading(at(100)), Duration::ZERO);
        assert_eq!(clock.moment(Duration::ZERO), None);
        clock.heard(at(100), start);
        clock.heard(at(110), start + Duration::from_secs(1));
        clock.heard(at(105), start + Duration::from_secs(2));
        assert_eq!(clock.reading(at(112)), Duration::from_secs(12));
        assert_eq!(
            clock.freeze(Duration::from_secs(10)),
            Duration::from_secs(10)
        );
        assert_eq!(clock.reading(at(500)), Duration::from_secs(10));
        assert_eq!(clock.moment(Duration::from_secs(12)), None);
        clock.heard(at(9_000), start + Duration::from_secs(3));
        assert_eq!(clock.reading(at(9_005)), Duration::from_secs(15));
        assert_eq!(clock.reading(at(8_000)), Duration::from_secs(10));
        assert_eq!(clock.moment(Duration::from_secs(20)), Some(at(9_010)));
        assert_eq!(clock.moment(Duration::from_secs(3)), Some(at(9_000)));
        clock.freeze(Duration::from_secs(10));
        clock.freeze(Duration::from_secs(10));
        assert_eq!(clock.reading(at(9_999)), Duration::from_secs(10));
    }

    #[test]
    fn holds_a_run_and_its_stopped_time_in_one_value() {
        let start = Instant::now();
        let mut clock = Clock::default();
        assert_eq!(
            clock,
            Clock::Stopped {
                elapsed: Duration::ZERO,
                reference: None,
            }
        );
        clock.heard(at(100), start);
        assert!(matches!(
            clock,
            Clock::Running { started, last, elapsed, origin: None, .. }
                if started == at(100) && last == at(100) && elapsed.is_zero()
        ));
        clock.heard(at(110), start + Duration::from_secs(1));
        clock.heard(at(105), start + Duration::from_secs(2));
        assert_eq!(
            clock.freeze(Duration::from_secs(10)),
            Duration::from_secs(10)
        );
        assert_eq!(
            clock,
            Clock::Stopped {
                elapsed: Duration::from_secs(10),
                reference: Some(super::Reference {
                    time: at(110),
                    instant: start + Duration::from_secs(1),
                }),
            }
        );
        clock.heard(at(9_000), start + Duration::from_secs(3));
        assert!(matches!(
            clock,
            Clock::Running {
                started,
                last,
                elapsed,
                origin: None,
                ..
            } if started == at(9_000) && last == at(9_000) && elapsed == Duration::from_secs(10)
        ));
        clock.heard(at(9_005), start + Duration::from_secs(4));
        clock.heard(at(8_999), start + Duration::from_secs(5));
        assert_eq!(
            clock.freeze(Duration::from_secs(15)),
            Duration::from_secs(15)
        );
    }

    #[test]
    fn maps_a_deadline_to_a_wake_only_while_it_has_a_reference() {
        let start = Instant::now();
        let mut clock = Clock::default();
        assert_eq!(clock.time_at(start), None);
        assert_eq!(clock.instant_at(at(100)), None);
        clock.heard(at(100), start);
        assert_eq!(clock.time_at(start + Duration::from_secs(5)), Some(at(105)));
        assert_eq!(
            clock.time_at(start.checked_sub(Duration::from_secs(1)).unwrap_or(start)),
            Some(at(100))
        );
        assert_eq!(
            clock.instant_at(at(110)),
            Some(start + Duration::from_secs(10))
        );
        assert_eq!(clock.instant_at(at(99)), Some(start));
        clock.heard(at(90), start + Duration::from_secs(20));
        assert_eq!(clock.time_at(start + Duration::from_secs(5)), Some(at(105)));
        assert_eq!(
            clock.heard(at(110), start + Duration::from_secs(2)),
            Duration::from_secs(20)
        );
        assert_eq!(clock.time_at(start + Duration::from_secs(5)), Some(at(123)));
        assert_eq!(
            clock.instant_at(at(112)),
            Some(start + Duration::from_secs(2))
        );
        clock.freeze(Duration::from_secs(10));
        assert_eq!(clock.time_at(start + Duration::from_secs(5)), Some(at(123)));
        assert_eq!(
            clock.instant_at(at(112)),
            Some(start + Duration::from_secs(2))
        );
        clock.heard(at(200), start + Duration::from_secs(6));
        assert_eq!(clock.time_at(start + Duration::from_secs(7)), Some(at(201)));
        assert_eq!(
            clock.instant_at(at(202)),
            Some(start + Duration::from_secs(8))
        );
    }
}
