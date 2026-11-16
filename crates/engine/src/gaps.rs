use std::time::SystemTime;

use crate::analysis::Spread;

pub(crate) const CAPACITY: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Gaps {
    #[default]
    Empty,
    One(SystemTime),
    Many {
        previous: SystemTime,
        ring: Box<Ring>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ring {
    values: [Gap; CAPACITY],
    next: usize,
    length: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Gap {
    microseconds: u32,
}

impl Gap {
    fn between(previous: SystemTime, time: SystemTime) -> Self {
        Self {
            microseconds: time.duration_since(previous).map_or(0, |since| {
                u32::try_from(since.as_micros()).unwrap_or(u32::MAX)
            }),
        }
    }
}

impl Gaps {
    pub fn add(&mut self, time: SystemTime) {
        match self {
            Self::Empty => *self = Self::One(time),
            Self::One(previous) => {
                let mut ring = Box::<Ring>::default();
                ring.push(Gap::between(*previous, time));
                *self = Self::Many {
                    previous: time,
                    ring,
                };
            }
            Self::Many { previous, ring } => {
                ring.push(Gap::between(*previous, time));
                *previous = time;
            }
        }
    }

    #[must_use]
    pub fn spread(&self) -> Option<Spread> {
        let Self::Many { ring, .. } = self else {
            return None;
        };
        let values = ring
            .values
            .iter()
            .take(ring.length)
            .map(|gap| u64::from(gap.microseconds))
            .collect();
        Spread::of(values)
    }
}

impl Default for Ring {
    fn default() -> Self {
        Self {
            values: [Gap::default(); CAPACITY],
            next: 0,
            length: 0,
        }
    }
}

impl Ring {
    fn push(&mut self, gap: Gap) {
        if let Some(slot) = self.values.get_mut(self.next) {
            *slot = gap;
        }
        self.next = self.next.saturating_add(1) % CAPACITY;
        self.length = self.length.saturating_add(1).min(CAPACITY);
    }
}

#[cfg(test)]
mod tests {
    use crate::test_support::after_epoch;
    use std::time::{Duration, SystemTime};

    use super::{CAPACITY, Gaps};
    use crate::analysis::Spread;

    fn at(microseconds: u64) -> SystemTime {
        after_epoch(Duration::from_micros(microseconds))
    }

    fn gaps_of(times: &[u64]) -> Gaps {
        let mut gaps = Gaps::default();
        for time in times {
            gaps.add(at(*time));
        }
        gaps
    }

    fn steady(value: u64, count: usize) -> Spread {
        Spread {
            count,
            minimum: value,
            lower_quartile: value,
            median: value,
            upper_quartile: value,
            maximum: value,
        }
    }

    #[test]
    fn gives_no_gap_before_the_second_received_packet() {
        assert_eq!(gaps_of(&[]).spread(), None);
        assert_eq!(gaps_of(&[1_000]).spread(), None);
        assert_eq!(gaps_of(&[1_000, 17_600]).spread(), Some(steady(16_600, 1)));
    }

    #[test]
    fn measures_a_steady_stream_exactly() {
        let gaps = gaps_of(&[0, 16_600, 33_200, 49_800]);
        assert_eq!(gaps.spread(), Some(steady(16_600, 3)));
    }

    #[test]
    fn keeps_only_the_latest_sixty_four_gaps() {
        let mut time = 0;
        let mut times = vec![0];
        for gap in 1..=u64::try_from(CAPACITY).expect("the capacity fits") + 6 {
            time += gap * 1_000;
            times.push(time);
        }
        assert_eq!(
            gaps_of(&times).spread(),
            Some(Spread {
                count: CAPACITY,
                minimum: 7_000,
                lower_quartile: 22_000,
                median: 38_000,
                upper_quartile: 54_000,
                maximum: 70_000,
            })
        );
    }

    #[test]
    fn adds_zero_for_a_packet_whose_time_is_before_the_previous() {
        assert_eq!(
            gaps_of(&[0, 10_000, 5_000, 15_000]).spread(),
            Some(Spread {
                count: 3,
                minimum: 0,
                lower_quartile: 0,
                median: 10_000,
                upper_quartile: 10_000,
                maximum: 10_000,
            })
        );
    }

    #[test]
    fn stops_a_gap_at_the_largest_number() {
        assert_eq!(
            gaps_of(&[0, 10_000_000_000]).spread(),
            Some(steady(u64::from(u32::MAX), 1))
        );
    }
}
