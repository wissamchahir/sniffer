use std::time::{SystemTime, UNIX_EPOCH};

use crate::time::{Date, SECONDS_PER_DAY, date_of_days};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Month {
    year: i64,
    month: u8,
}

impl Month {
    pub(crate) fn of(time: SystemTime) -> Self {
        let date = civil(time);
        Self {
            year: date.year,
            month: date.month,
        }
    }

    pub(crate) fn previous(self) -> Self {
        if self.month == 1 {
            Self {
                year: self.year - 1,
                month: 12,
            }
        } else {
            Self {
                year: self.year,
                month: self.month - 1,
            }
        }
    }

    pub(crate) fn name(self) -> String {
        format!("{:04}-{:02}", self.year, self.month)
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        let (year, month) = name.split_once('-')?;
        let is_digits = |digits: &str, width: usize| {
            digits.len() == width && digits.bytes().all(|byte| byte.is_ascii_digit())
        };
        if !(is_digits(year, 4) && is_digits(month, 2)) {
            return None;
        }
        let month: u8 = month.parse().ok()?;
        (1..=12).contains(&month).then_some(Self {
            year: year.parse().ok()?,
            month,
        })
    }

    pub(crate) fn count(self) -> i64 {
        self.year * 12 + i64::from(self.month)
    }
}

pub(crate) fn date_name(time: SystemTime) -> String {
    let date = civil(time);
    format!("{:04}{:02}{:02}", date.year, date.month, date.day)
}

fn civil(time: SystemTime) -> Date {
    let days = time
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs() / SECONDS_PER_DAY.unsigned_abs()).ok())
        .unwrap_or(0);
    date_of_days(days)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{Month, date_name};
    use crate::test_support::NOW;

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn month(name: &str) -> Month {
        Month::parse(name).expect("a month")
    }

    #[test]
    fn names_the_month_of_a_moment_in_utc() {
        for (seconds, name) in [
            (NOW, "2026-11"),
            (0, "1970-01"),
            (951_782_400, "2000-02"),
            (1_709_251_199, "2024-02"),
            (1_709_251_200, "2024-03"),
            (946_684_799, "1999-12"),
            (1_793_491_200, "2026-11"),
            (1_793_491_199, "2026-10"),
        ] {
            assert_eq!(Month::of(at(seconds)).name(), name, "{seconds}");
        }
        assert_eq!(
            Month::of(UNIX_EPOCH - Duration::from_secs(1)).name(),
            "1970-01"
        );
        assert_eq!(month("2026-01").previous().name(), "2025-12");
        assert_eq!(month("2026-11").previous().name(), "2026-10");
        for name in ["2026-13", "2026-00", "26-11", "2026-1", "abcd-ef", "2026"] {
            assert_eq!(Month::parse(name), None, "{name}");
        }
    }

    #[test]
    fn names_the_day_of_a_moment_in_utc() {
        assert_eq!(date_name(at(NOW)), "20261107");
        assert_eq!(date_name(UNIX_EPOCH), "19700101");
        assert_eq!(date_name(UNIX_EPOCH - Duration::from_secs(1)), "19700101");
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_back_every_month_it_names(year in 0_i64..=9999, month in 1_u8..=12) {
            let named = Month { year, month };
            prop_assert_eq!(Month::parse(&named.name()), Some(named), "{}", named.name());
            prop_assert_eq!(named.previous().count() + 1, named.count());
        }

        #[test]
        fn names_the_month_and_day_of_every_moment_in_range(
            seconds in 0_u64..=253_402_300_799,
        ) {
            let moment = UNIX_EPOCH + Duration::from_secs(seconds);
            let named = Month::of(moment).name();
            let day = date_name(moment);
            prop_assert_eq!(Month::parse(&named), Some(Month::of(moment)), "{}", named);
            prop_assert_eq!(day.len(), 8);
            prop_assert!(day.bytes().all(|byte| byte.is_ascii_digit()), "{}", day);
            let month_digits = named.replace('-', "");
            prop_assert_eq!(day.get(..6), Some(month_digits.as_str()), "{}", day);
        }

        #[test]
        fn reads_any_text_without_panicking(text in any::<String>()) {
            let _ = Month::parse(&text);
        }
    }
}
