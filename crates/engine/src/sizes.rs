use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sizes {
    pub smallest: u16,
    pub largest: u16,
}

impl Sizes {
    #[must_use]
    pub fn starting(bytes: u16) -> Self {
        Self {
            smallest: bytes,
            largest: bytes,
        }
    }

    pub fn add(&mut self, bytes: u16) {
        self.smallest = self.smallest.min(bytes);
        self.largest = self.largest.max(bytes);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Average {
    pub whole: u64,
    pub tenths: u8,
}

impl Average {
    #[must_use]
    pub fn of(bytes: u64, packets: u64) -> Option<Self> {
        if packets == 0 {
            return None;
        }
        let tenths = u128::from(bytes) * 10 / u128::from(packets);
        Some(Self {
            whole: u64::try_from(tenths / 10).unwrap_or(u64::MAX),
            tenths: u8::try_from(tenths % 10).unwrap_or_default(),
        })
    }
}

impl fmt::Display for Average {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.whole {
            0..1_000 => write!(formatter, "{}.{} B", self.whole, self.tenths),
            1_000..1_000_000 => write!(
                formatter,
                "{}.{} kB",
                self.whole / 1_000,
                self.whole % 1_000 / 100
            ),
            1_000_000..1_000_000_000 => write!(
                formatter,
                "{}.{} MB",
                self.whole / 1_000_000,
                self.whole % 1_000_000 / 100_000
            ),
            _ => write!(
                formatter,
                "{}.{} GB",
                self.whole / 1_000_000_000,
                self.whole % 1_000_000_000 / 100_000_000
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Average, Sizes};

    #[test]
    fn starts_both_sizes_at_the_only_packet() {
        assert_eq!(
            Sizes::starting(48),
            Sizes {
                smallest: 48,
                largest: 48
            }
        );
    }

    #[test]
    fn keeps_the_smallest_and_largest_of_many_packets() {
        let mut sizes = Sizes::starting(100);
        for bytes in [1_200, 48, 60, 1_199] {
            sizes.add(bytes);
        }
        assert_eq!((sizes.smallest, sizes.largest), (48, 1_200));
    }

    #[test]
    fn reads_no_average_without_a_packet() {
        assert_eq!(Average::of(0, 0), None);
        assert_eq!(Average::of(1_000, 0), None);
    }

    #[test]
    fn averages_in_whole_bytes_and_one_tenth_without_floating_point() {
        let written = |bytes, packets| Average::of(bytes, packets).map(|found| found.to_string());
        assert_eq!(written(562, 5), Some("112.4 B".to_owned()));
        assert_eq!(written(1, 3), Some("0.3 B".to_owned()));
        assert_eq!(written(2, 3), Some("0.6 B".to_owned()));
        assert_eq!(written(10_000, 3), Some("3.3 kB".to_owned()));
        assert_eq!(written(12_345, 10), Some("1.2 kB".to_owned()));
        assert_eq!(written(12_345_678, 10), Some("1.2 MB".to_owned()));
        assert_eq!(written(12_345_678_901, 10), Some("1.2 GB".to_owned()));
    }
}
