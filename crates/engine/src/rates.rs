use std::time::{Duration, SystemTime};

use crate::sizes::TENTHS_PER_WHOLE;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rate {
    pub packets: u32,
    pub bytes: u64,
}

impl Rate {
    #[must_use]
    pub fn plus(self, other: Self) -> Self {
        Self {
            packets: self.packets.saturating_add(other.packets),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }

    fn of(bytes: u16) -> Self {
        Self {
            packets: 1,
            bytes: u64::from(bytes),
        }
    }

    fn add(&mut self, bytes: u16) {
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(u64::from(bytes));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peak {
    pub rate: Rate,
    pub start: SystemTime,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Peaks {
    pub packets: Option<Peak>,
    pub bytes: Option<Peak>,
}

impl Peaks {
    fn consider(&mut self, second: Second) {
        let peak = Peak {
            rate: second.rate,
            start: second.start,
        };
        if self
            .packets
            .is_none_or(|kept| peak.rate.packets > kept.rate.packets)
        {
            self.packets = Some(peak);
        }
        if self
            .bytes
            .is_none_or(|kept| peak.rate.bytes > kept.rate.bytes)
        {
            self.bytes = Some(peak);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Second {
    start: SystemTime,
    rate: Rate,
}

impl Second {
    fn starting(start: SystemTime, bytes: u16) -> Self {
        Self {
            start,
            rate: Rate::of(bytes),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rates {
    current: Option<Second>,
    last: Option<Second>,
    peaks: Peaks,
}

impl Rates {
    pub fn add(&mut self, time: SystemTime, bytes: u16) {
        let Some(start) = whole_second(time) else {
            return;
        };
        match self.current {
            Some(mut current) if start == current.start => {
                current.rate.add(bytes);
                self.current = Some(current);
            }
            Some(current) if start < current.start => {}
            Some(current) => {
                self.last = Some(current);
                self.peaks.consider(current);
                self.current = Some(Second::starting(start, bytes));
            }
            None => {
                if self.last.is_some_and(|last| start <= last.start) {
                    return;
                }
                self.current = Some(Second::starting(start, bytes));
            }
        }
    }

    #[must_use]
    pub fn at(&self, now: SystemTime) -> Rate {
        let Some(ended) =
            whole_second(now).and_then(|second| second.checked_sub(Duration::from_secs(1)))
        else {
            return Rate::default();
        };
        match (self.current, self.last) {
            (Some(current), _) if current.start == ended => current.rate,
            (_, Some(last)) if last.start == ended => last.rate,
            _ => Rate::default(),
        }
    }

    pub fn finish(&mut self, now: SystemTime) -> bool {
        let Some(current) = self.current else {
            return false;
        };
        let Some(now_second) = whole_second(now) else {
            return false;
        };
        if now_second <= current.start {
            return false;
        }
        self.last = Some(current);
        self.peaks.consider(current);
        self.current = None;
        true
    }

    #[must_use]
    pub fn peaks(&self, now: SystemTime) -> Peaks {
        let mut peaks = self.peaks;
        if let Some(current) = self.current
            && whole_second(now).is_some_and(|now_second| now_second > current.start)
        {
            peaks.consider(current);
        }
        peaks
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Factor {
    pub whole: u64,
    pub tenths: u8,
}

impl Factor {
    fn of(own: u64, total: u128, active: u128) -> Option<Self> {
        let tenths = u128::from(own)
            .saturating_mul(active)
            .saturating_mul(TENTHS_PER_WHOLE)
            .checked_div(total)?;
        Some(Self {
            whole: u64::try_from(tenths / TENTHS_PER_WHOLE).unwrap_or(u64::MAX),
            tenths: u8::try_from(tenths % TENTHS_PER_WHOLE).unwrap_or_default(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Factors {
    pub packets: Option<Factor>,
    pub bytes: Option<Factor>,
}

#[must_use]
pub fn factors(rates: &[Rate]) -> Vec<Option<Factors>> {
    let active: u128 = rates.iter().map(|rate| u128::from(rate.packets > 0)).sum();
    let packets: u128 = rates.iter().map(|rate| u128::from(rate.packets)).sum();
    let bytes: u128 = rates.iter().map(|rate| u128::from(rate.bytes)).sum();
    rates
        .iter()
        .map(|rate| {
            (active > 0).then(|| Factors {
                packets: Factor::of(u64::from(rate.packets), packets, active),
                bytes: Factor::of(rate.bytes, bytes, active),
            })
        })
        .collect()
}

fn whole_second(time: SystemTime) -> Option<SystemTime> {
    let since = time.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(since.as_secs()))
}

#[cfg(test)]
mod tests {
    use crate::test_support::after_epoch;
    use std::time::{Duration, SystemTime};

    use super::{Factor, Factors, Peak, Peaks, Rate, Rates, factors};

    fn at(seconds: u64) -> SystemTime {
        after_epoch(Duration::from_secs(seconds))
    }

    fn with(seconds: u64, bytes: u16) -> Rates {
        let mut rates = Rates::default();
        rates.add(at(seconds), bytes);
        rates
    }

    #[test]
    fn counts_the_packets_inside_one_whole_second() {
        let rates = {
            let mut rates = Rates::default();
            rates.add(at(10), 100);
            rates.add(at(10) + Duration::from_millis(300), 200);
            rates.add(at(10) + Duration::from_millis(900), 300);
            rates
        };
        assert_eq!(
            rates.at(at(11)),
            Rate {
                packets: 3,
                bytes: 600
            }
        );
        assert_eq!(
            rates.at(at(11) + Duration::from_millis(999)),
            rates.at(at(11))
        );
        assert_eq!(
            rates.at(at(10) + Duration::from_millis(500)),
            Rate::default(),
            "the second the packets are in has not ended"
        );
        assert_eq!(
            rates.peaks(at(10)).packets,
            None,
            "the second the packets are in is not a peak yet"
        );
    }

    #[test]
    fn keeps_a_packet_on_each_side_of_a_seconds_edge_apart() {
        let mut rates = Rates::default();
        rates.add(at(10) + Duration::from_millis(900), 100);
        rates.add(at(11) + Duration::from_millis(100), 200);
        assert_eq!(
            rates.at(at(11) + Duration::from_millis(500)),
            Rate {
                packets: 1,
                bytes: 100
            }
        );
        assert_eq!(
            rates.at(at(12)),
            Rate {
                packets: 1,
                bytes: 200
            }
        );
    }

    #[test]
    fn shows_zero_after_a_silent_gap_of_several_seconds() {
        let rates = with(10, 100);
        assert_eq!(
            rates.at(at(11)),
            Rate {
                packets: 1,
                bytes: 100
            }
        );
        assert_eq!(
            rates.peaks(at(11)).packets.map(|peak| peak.rate.packets),
            Some(1),
            "a whole second that ended counts as a peak without a later packet"
        );
        for now in [12, 13, 1_000] {
            assert_eq!(rates.at(at(now)), Rate::default(), "{now}");
        }
    }

    #[test]
    fn keeps_the_second_when_a_packet_arrives_out_of_order() {
        let mut rates = Rates::default();
        rates.add(at(20) + Duration::from_millis(200), 100);
        rates.add(at(19) + Duration::from_millis(800), 200);
        assert_eq!(
            rates.at(at(21)),
            Rate {
                packets: 1,
                bytes: 100
            }
        );
        assert!(rates.finish(at(21)));
        assert_eq!(
            rates.peaks(at(21)).packets,
            Some(Peak {
                rate: Rate {
                    packets: 1,
                    bytes: 100
                },
                start: at(20)
            })
        );
    }

    #[test]
    fn keeps_the_first_peak_when_a_later_second_is_slower() {
        let mut rates = Rates::default();
        for offset in [0, 100, 200] {
            rates.add(at(10) + Duration::from_millis(offset), 100);
        }
        rates.add(at(11) + Duration::from_millis(500), 50);
        assert!(rates.finish(at(12)));
        assert_eq!(
            rates.peaks(at(12)),
            Peaks {
                packets: Some(Peak {
                    rate: Rate {
                        packets: 3,
                        bytes: 300
                    },
                    start: at(10)
                }),
                bytes: Some(Peak {
                    rate: Rate {
                        packets: 3,
                        bytes: 300
                    },
                    start: at(10)
                })
            }
        );
    }

    #[test]
    fn keeps_the_earlier_second_when_a_later_one_reaches_the_same_peak() {
        let mut rates = Rates::default();
        for offset in [0, 100, 200] {
            rates.add(at(10) + Duration::from_millis(offset), 100);
        }
        for offset in [0, 100, 200] {
            rates.add(at(12) + Duration::from_millis(offset), 100);
        }
        assert!(rates.finish(at(15)));
        assert_eq!(
            rates.peaks(at(15)).packets.map(|peak| peak.start),
            Some(at(10))
        );
    }

    #[test]
    fn keeps_a_byte_peak_in_another_second_than_the_packet_peak() {
        let mut rates = Rates::default();
        rates.add(at(10) + Duration::from_millis(100), 1_000);
        for offset in [0, 100, 200] {
            rates.add(at(11) + Duration::from_millis(offset), 10);
        }
        assert!(rates.finish(at(12)));
        let peaks = rates.peaks(at(12));
        assert_eq!(
            (
                peaks.packets.map(|peak| (peak.rate.packets, peak.start)),
                peaks.bytes.map(|peak| (peak.rate.bytes, peak.start))
            ),
            (Some((3, at(11))), Some((1_000, at(10))))
        );
    }

    #[test]
    fn counts_a_packet_after_a_finish_only_from_a_later_second() {
        let mut rates = with(10, 100);
        assert!(rates.finish(at(12)));
        rates.add(at(10) + Duration::from_millis(500), 200);
        assert_eq!(rates.at(at(13)), Rate::default());
        rates.add(at(12) + Duration::from_millis(500), 300);
        assert_eq!(
            rates.at(at(13)),
            Rate {
                packets: 1,
                bytes: 300
            }
        );
    }

    #[test]
    fn gives_no_rate_before_the_first_packet_and_after_a_new_second() {
        let mut rates = Rates::default();
        assert_eq!(rates.at(at(10)), Rate::default());
        assert_eq!(rates.peaks(at(10)), Peaks::default());
        assert!(!rates.finish(at(10)));
        let mut before_epoch = Rates::default();
        before_epoch.add(SystemTime::UNIX_EPOCH - Duration::from_secs(1), 100);
        assert_eq!(before_epoch.at(at(10)), Rate::default());
        assert_eq!(before_epoch.peaks(at(10)), Peaks::default());
        assert!(!with(10, 100).finish(SystemTime::UNIX_EPOCH - Duration::from_secs(1)));
        assert_eq!(
            with(10, 100).peaks(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
            Peaks::default()
        );
        assert_eq!(
            with(10, 100).at(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
            Rate::default()
        );
    }

    #[test]
    fn stops_a_rate_at_the_largest_number() {
        let mut rate = Rate {
            packets: u32::MAX,
            bytes: u64::MAX,
        };
        rate.add(1);
        assert_eq!(
            rate,
            Rate {
                packets: u32::MAX,
                bytes: u64::MAX
            }
        );
    }

    fn rate(packets: u32, bytes: u64) -> Rate {
        Rate { packets, bytes }
    }

    fn written(found: Option<Factors>) -> Option<(Option<String>, Option<String>)> {
        found.map(|present_found| {
            (
                present_found
                    .packets
                    .map(|factor| format!("{}.{}", factor.whole, factor.tenths)),
                present_found
                    .bytes
                    .map(|factor| format!("{}.{}", factor.whole, factor.tenths)),
            )
        })
    }

    #[test]
    fn gives_the_one_fast_peer_of_a_session_its_factor_over_the_average() {
        let found = factors(&[
            rate(10, 1_000),
            rate(10, 1_000),
            rate(10, 1_000),
            rate(10, 1_000),
            rate(160, 20_000),
        ]);
        assert_eq!(
            found.iter().copied().map(written).collect::<Vec<_>>(),
            vec![
                Some((Some("0.2".to_owned()), Some("0.2".to_owned()))),
                Some((Some("0.2".to_owned()), Some("0.2".to_owned()))),
                Some((Some("0.2".to_owned()), Some("0.2".to_owned()))),
                Some((Some("0.2".to_owned()), Some("0.2".to_owned()))),
                Some((Some("4.0".to_owned()), Some("4.1".to_owned()))),
            ],
            "the average is the session's total over the five peers that spoke"
        );
    }

    #[test]
    fn leaves_peers_silent_in_the_second_out_of_the_average() {
        let found = factors(&[rate(20, 2_000), rate(0, 0), rate(20, 2_000)]);
        assert_eq!(
            found.iter().copied().map(written).collect::<Vec<_>>(),
            vec![
                Some((Some("1.0".to_owned()), Some("1.0".to_owned()))),
                Some((Some("0.0".to_owned()), Some("0.0".to_owned()))),
                Some((Some("1.0".to_owned()), Some("1.0".to_owned()))),
            ]
        );
    }

    #[test]
    fn adds_two_rates_and_saturates() {
        assert_eq!(rate(1, 10).plus(rate(2, 20)), rate(3, 30));
        assert_eq!(
            rate(u32::MAX, u64::MAX).plus(rate(1, 1)),
            rate(u32::MAX, u64::MAX)
        );
    }

    #[test]
    fn gives_no_factor_when_nobody_spoke_in_the_second() {
        assert_eq!(factors(&[rate(0, 0), rate(0, 0)]), vec![None, None]);
        assert_eq!(factors(&[]), Vec::new());
    }

    #[test]
    fn gives_no_byte_factor_when_every_packet_was_empty() {
        let found = factors(&[rate(3, 0), rate(1, 0)]);
        assert_eq!(
            found
                .first()
                .copied()
                .flatten()
                .map(|present_found| present_found.bytes),
            Some(None)
        );
    }

    #[test]
    fn counts_in_tenths_without_floating_point_and_saturates() {
        assert_eq!(
            Factor::of(1, 3, 1),
            Some(Factor {
                whole: 0,
                tenths: 3
            })
        );
        assert_eq!(
            Factor::of(2, 3, 1),
            Some(Factor {
                whole: 0,
                tenths: 6
            })
        );
        assert_eq!(
            Factor::of(u64::MAX, 1, 1 << 60).map(|found| found.whole),
            Some(u64::MAX)
        );
        assert_eq!(Factor::of(5, 0, 1), None);
    }
}
