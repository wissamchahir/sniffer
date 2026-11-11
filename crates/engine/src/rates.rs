use std::fmt;
use std::time::{Duration, SystemTime};

use crate::text;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rate {
    pub packets: u32,
    pub bytes: u64,
}

impl Rate {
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

impl fmt::Display for Rate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/s, {}/s",
            text::counted(self.packets, "packet", "packets"),
            text::size(self.bytes)
        )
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
            Some(current) if start == current.start => {
                let mut current = current;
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

fn whole_second(time: SystemTime) -> Option<SystemTime> {
    let since = time.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(since.as_secs()))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{Peak, Peaks, Rate, Rates};

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn with(seconds: u64, bytes: u16) -> Rates {
        let mut rates = Rates::default();
        rates.add(at(seconds), bytes);
        rates
    }

    #[test]
    fn counts_the_packets_inside_one_whole_second() {
        let mut rates = Rates::default();
        rates.add(at(10), 100);
        rates.add(at(10) + Duration::from_millis(300), 200);
        rates.add(at(10) + Duration::from_millis(900), 300);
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

    #[test]
    fn words_a_rate_in_packets_and_bytes_a_second() {
        let written = |packets, bytes| Rate { packets, bytes }.to_string();
        assert_eq!(written(0, 0), "0 packets/s, 0 B/s");
        assert_eq!(written(1, 999), "1 packet/s, 999 B/s");
        assert_eq!(written(12, 1_437), "12 packets/s, 1.4 kB/s");
        assert_eq!(written(3, 4_512_000), "3 packets/s, 4.5 MB/s");
    }
}
