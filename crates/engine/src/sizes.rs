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

pub(crate) const TENTHS_PER_WHOLE: u128 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Average {
    pub whole: u64,
    pub tenths: u8,
}

impl Average {
    #[must_use]
    pub fn of(bytes: u64, packets: u64) -> Option<Self> {
        let remainder = u128::from(bytes.checked_rem(packets)?);
        let tenths = remainder
            .saturating_mul(TENTHS_PER_WHOLE)
            .checked_div(u128::from(packets))?;
        Some(Self {
            whole: bytes.checked_div(packets)?,
            tenths: u8::try_from(tenths).ok()?,
        })
    }
}

#[cfg(windows)]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "the assertion checks the range when compiling, and a const fn cannot call From"
)]
pub(crate) const fn bytes_of<Type>() -> u32 {
    assert!(
        size_of::<Type>() <= u32::MAX as usize,
        "the type is smaller than four gibibytes"
    );
    size_of::<Type>() as u32
}

#[cfg(test)]
mod tests {
    use super::{Average, Sizes};
    use crate::text;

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
        let written = |bytes, packets| Average::of(bytes, packets).map(text::average_size);
        assert_eq!(written(562, 5), Some("112.4 B".to_owned()));
        assert_eq!(written(1, 3), Some("0.3 B".to_owned()));
        assert_eq!(written(2, 3), Some("0.6 B".to_owned()));
        assert_eq!(written(10_000, 3), Some("3.3 kB".to_owned()));
        assert_eq!(written(12_345, 10), Some("1.2 kB".to_owned()));
        assert_eq!(written(12_345_678, 10), Some("1.2 MB".to_owned()));
        assert_eq!(written(12_345_678_901, 10), Some("1.2 GB".to_owned()));
    }

    #[cfg(windows)]
    #[test]
    fn counts_the_bytes_of_a_type_as_the_u32_windows_asks_for() {
        assert_eq!(super::bytes_of::<u32>(), 4);
        assert_eq!(super::bytes_of::<[u8; 32]>(), 32);
        assert_eq!(super::bytes_of::<()>(), 0);
    }
}
