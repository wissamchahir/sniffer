use std::fmt;
use std::str::FromStr;
use std::time::Duration;

pub(crate) const DECIMALS: u32 = 6;
pub(crate) const MILLIONTHS_PER_WHOLE: u64 = 10_u64.pow(DECIMALS);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Microseconds(u64);

impl Microseconds {
    #[must_use]
    pub const fn of(microseconds: u64) -> Self {
        Self(microseconds)
    }

    pub(crate) fn as_duration(self) -> Duration {
        Duration::from_micros(self.0)
    }
}

impl fmt::Display for Microseconds {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}.{:06}",
            self.0 / MILLIONTHS_PER_WHOLE,
            self.0 % MILLIONTHS_PER_WHOLE
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnreadableMicroseconds;

impl FromStr for Microseconds {
    type Err = UnreadableMicroseconds;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        millionths(text).map(Self).ok_or(UnreadableMicroseconds)
    }
}

pub(crate) fn whole(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

pub(crate) fn millionths(text: &str) -> Option<u64> {
    let (whole_part, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = u32::try_from(fraction.len()).ok()?;
    if digits > DECIMALS || (text.contains('.') && digits == 0) {
        return None;
    }
    let fraction = if fraction.is_empty() {
        0
    } else {
        whole(fraction)?
    };
    whole(whole_part)?
        .checked_mul(MILLIONTHS_PER_WHOLE)?
        .checked_add(fraction.checked_mul(10_u64.pow(DECIMALS - digits))?)
}

#[cfg(test)]
mod tests {
    use super::{Microseconds, UnreadableMicroseconds};

    #[test]
    fn writes_and_reads_the_same_number_of_microseconds() {
        for (microseconds, text) in [
            (0, "0.000000"),
            (1, "0.000001"),
            (999_999, "0.999999"),
            (1_000_000, "1.000000"),
            (1_793_999_534_137_643, "1793999534.137643"),
            (u64::MAX, "18446744073709.551615"),
        ] {
            let moment = Microseconds::of(microseconds);
            assert_eq!(moment.to_string(), text);
            assert_eq!(text.parse::<Microseconds>(), Ok(moment));
        }
    }

    #[test]
    fn reads_a_shorter_fraction_as_the_same_moment() {
        for (text, microseconds) in [
            ("0", 0),
            ("5", 5_000_000),
            ("0.5", 500_000),
            ("4.218", 4_218_000),
            ("600.5", 600_500_000),
        ] {
            assert_eq!(
                text.parse::<Microseconds>(),
                Ok(Microseconds::of(microseconds)),
                "{text}"
            );
        }
    }

    #[test]
    fn refuses_text_that_is_not_a_number_of_microseconds() {
        for text in [
            "",
            ".5",
            "4.",
            "-4",
            "+4",
            "4,5",
            "4.2181234",
            " 4",
            "4 ",
            "4.2x",
        ] {
            assert_eq!(
                text.parse::<Microseconds>(),
                Err(UnreadableMicroseconds),
                "{text}"
            );
        }
    }
}
