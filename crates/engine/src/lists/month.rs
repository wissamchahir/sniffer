use std::time::SystemTime;

use crate::time::utc_of;

const MONTHS_PER_YEAR: u8 = 12;
pub(crate) const DAY_NAME_DIGITS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Month {
    year: i64,
    month: u8,
}

impl Month {
    pub(crate) fn of(time: SystemTime) -> Self {
        let date = utc_of(time).date;
        Self {
            year: date.year,
            month: date.month,
        }
    }

    pub(crate) fn previous(self) -> Self {
        if self.month == 1 {
            Self {
                year: self.year.saturating_sub(1),
                month: MONTHS_PER_YEAR,
            }
        } else {
            Self {
                year: self.year,
                month: self.month.saturating_sub(1),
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
        let month_number: u8 = month.parse().ok()?;
        (1..=MONTHS_PER_YEAR)
            .contains(&month_number)
            .then_some(Self {
                year: year.parse().ok()?,
                month: month_number,
            })
    }

    pub(crate) fn count(self) -> i64 {
        self.year
            .saturating_mul(i64::from(MONTHS_PER_YEAR))
            .saturating_add(i64::from(self.month))
    }
}

pub(crate) fn date_name(time: SystemTime) -> String {
    let date = utc_of(time).date;
    format!("{:04}{:02}{:02}", date.year, date.month, date.day)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use crate::test_support::fixed;
    use proptest::prelude::*;

    use super::{Month, date_name};
    use crate::test_support::{NOW, after_epoch};

    fn at(seconds: u64) -> SystemTime {
        after_epoch(Duration::from_secs(seconds))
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
            prop_assert_eq!(named.previous().count().saturating_add(1), named.count());
        }

        #[test]
        fn names_the_month_and_day_of_every_moment_in_range(
            seconds in 0_u64..=253_402_300_799,
        ) {
            let moment = after_epoch(Duration::from_secs(seconds));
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
            let _ignored = Month::parse(&text);
        }
    }
}
