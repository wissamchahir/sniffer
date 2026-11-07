use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::catalogue::Every;
use super::ledger::Memory;
use crate::http::RetryAfter;

const FIRST_RETRY: Duration = Duration::from_secs(60);
const LAST_RETRY: Duration = Duration::from_hours(6);
const MISSED_FOR_STALE: u32 = 3;
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
const LONGEST_MONTH_IN_DAYS: u64 = 31;
const DAYS_FROM_THE_YEAR_ZERO_TO_THE_EPOCH: i64 = 719_468;
const DAYS_PER_ERA: i64 = 146_097;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Retry {
    pub(crate) not_before: SystemTime,
    pub(crate) streak: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Month {
    year: i64,
    month: u8,
}

impl Month {
    pub(crate) fn of(time: SystemTime) -> Self {
        let (year, month, _) = civil(time);
        Self {
            year,
            month: u8::try_from(month).unwrap_or(1),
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

    fn count(self) -> i64 {
        self.year * 12 + i64::from(self.month)
    }
}

pub(crate) fn date_name(time: SystemTime) -> String {
    let (year, month, day) = civil(time);
    format!("{year:04}{month:02}{day:02}")
}

fn civil(time: SystemTime) -> (i64, i64, i64) {
    let days = time
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs() / SECONDS_PER_DAY).ok())
        .unwrap_or(0)
        + DAYS_FROM_THE_YEAR_ZERO_TO_THE_EPOCH;
    let era = days.div_euclid(DAYS_PER_ERA);
    let day_of_era = days.rem_euclid(DAYS_PER_ERA);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}

pub(crate) fn backoff(streak: u32) -> Duration {
    FIRST_RETRY
        .saturating_mul(2_u32.saturating_pow(streak.saturating_sub(1)))
        .min(LAST_RETRY)
}

pub(crate) fn retry(
    previous: Option<Retry>,
    told: Option<RetryAfter>,
    every: Every,
    now: SystemTime,
) -> Retry {
    let streak = previous.map_or(1, |retry| retry.streak.saturating_add(1));
    let ours = later(now, backoff(streak));
    let longest = later(now, interval(every));
    let theirs = match told {
        Some(RetryAfter::Delay(delay)) => later(now, delay.min(interval(every))),
        Some(RetryAfter::At(time)) => time,
        None => ours,
    };
    Retry {
        not_before: ours.max(theirs.min(longest)),
        streak,
    }
}

pub(crate) fn is_due(every: Every, memory: &Memory, held: Option<Month>, now: SystemTime) -> bool {
    let is_waiting = memory.retry.is_some_and(|retry| {
        retry
            .not_before
            .duration_since(now)
            .is_ok_and(|wait| !wait.is_zero() && wait <= interval(every))
    });
    let has_come = match every {
        Every::Never => false,
        Every::Days(_) => memory.confirmed.is_none_or(|confirmed| {
            now.duration_since(confirmed)
                .ok()
                .is_none_or(|age| age >= interval(every))
        }),
        Every::Month => held.is_none_or(|held| held < Month::of(now)),
    };
    has_come && !is_waiting
}

pub(crate) fn is_stale(
    every: Every,
    memory: &Memory,
    held: Option<Month>,
    now: SystemTime,
) -> bool {
    match every {
        Every::Never => false,
        Every::Days(_) => memory.confirmed.is_some_and(|confirmed| {
            now.duration_since(confirmed)
                .is_ok_and(|age| age >= interval(every).saturating_mul(MISSED_FOR_STALE))
        }),
        Every::Month => held.is_some_and(|held| {
            Month::of(now).count() - held.count() >= i64::from(MISSED_FOR_STALE)
        }),
    }
}

fn interval(every: Every) -> Duration {
    let days = match every {
        Every::Days(days) => days,
        Every::Month | Every::Never => LONGEST_MONTH_IN_DAYS,
    };
    Duration::from_secs(days.saturating_mul(SECONDS_PER_DAY))
}

fn later(now: SystemTime, delay: Duration) -> SystemTime {
    now.checked_add(delay).unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{Month, Retry, backoff, date_name, is_due, is_stale, retry};
    use crate::http::RetryAfter;
    use crate::lists::catalogue::Every;
    use crate::lists::ledger::Memory;

    const NOW: u64 = 1_794_052_800;
    const HOUR: u64 = 60 * 60;
    const DAY: u64 = 24 * HOUR;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn confirmed(seconds: u64) -> Memory {
        Memory {
            confirmed: Some(at(seconds)),
            ..Memory::default()
        }
    }

    fn month(name: &str) -> Month {
        Month::parse(name).expect("a month")
    }

    #[test]
    fn backs_off_from_a_minute_doubling_to_six_hours() {
        let waits: Vec<u64> = (1..=11).map(|streak| backoff(streak).as_secs()).collect();
        assert_eq!(
            waits,
            [
                60, 120, 240, 480, 960, 1920, 3840, 7680, 15_360, 21_600, 21_600
            ]
        );
        assert_eq!(backoff(u32::MAX).as_secs(), 21_600);
    }

    #[test]
    fn waits_as_long_as_the_server_asks_within_the_lists_interval() {
        let now = at(NOW);
        let first = retry(None, None, Every::Days(1), now);
        assert_eq!(
            first,
            Retry {
                not_before: at(NOW + 60),
                streak: 1
            }
        );
        let second = retry(Some(first), None, Every::Days(1), now);
        assert_eq!(
            second,
            Retry {
                not_before: at(NOW + 120),
                streak: 2
            }
        );
        for (told, not_before) in [
            (
                RetryAfter::Delay(Duration::from_secs(2 * HOUR)),
                NOW + 2 * HOUR,
            ),
            (RetryAfter::Delay(Duration::from_secs(365 * DAY)), NOW + DAY),
            (RetryAfter::At(at(NOW + 3 * HOUR)), NOW + 3 * HOUR),
            (RetryAfter::At(at(NOW - HOUR)), NOW + 60),
            (RetryAfter::Delay(Duration::MAX), NOW + DAY),
        ] {
            assert_eq!(
                retry(None, Some(told), Every::Days(1), now).not_before,
                at(not_before),
                "{told:?}"
            );
        }
        assert_eq!(
            retry(
                None,
                Some(RetryAfter::Delay(Duration::from_secs(90 * DAY))),
                Every::Month,
                now
            )
            .not_before,
            at(NOW + 31 * DAY)
        );
    }

    #[test]
    fn is_due_once_its_interval_has_passed_and_no_retry_waits() {
        let now = at(NOW);
        let daily = Every::Days(1);
        assert!(is_due(daily, &Memory::default(), None, now));
        assert!(!is_due(daily, &confirmed(NOW - 23 * HOUR), None, now));
        assert!(is_due(daily, &confirmed(NOW - DAY), None, now));
        assert!(is_due(daily, &confirmed(NOW + HOUR), None, now));
        let waiting = Memory {
            retry: Some(Retry {
                not_before: at(NOW + 60),
                streak: 1,
            }),
            ..confirmed(NOW - 2 * DAY)
        };
        assert!(!is_due(daily, &waiting, None, now));
        assert!(is_due(daily, &waiting, None, at(NOW + 60)));
        let ahead = Memory {
            retry: Some(retry(None, None, daily, at(NOW + 4 * 365 * DAY))),
            ..confirmed(NOW - 2 * DAY)
        };
        assert!(is_due(daily, &ahead, None, now));
        assert!(!is_due(Every::Never, &Memory::default(), None, now));
        assert!(is_due(Every::Month, &Memory::default(), None, now));
        assert!(is_due(
            Every::Month,
            &Memory::default(),
            Some(month("2026-10")),
            now
        ));
        assert!(!is_due(
            Every::Month,
            &Memory::default(),
            Some(month("2026-11")),
            now
        ));
    }

    #[test]
    fn is_stale_after_three_missed_refreshes() {
        let now = at(NOW);
        let daily = Every::Days(1);
        assert!(!is_stale(daily, &Memory::default(), None, now));
        assert!(!is_stale(daily, &confirmed(NOW - 3 * DAY + 1), None, now));
        assert!(is_stale(daily, &confirmed(NOW - 3 * DAY), None, now));
        assert!(!is_stale(daily, &confirmed(NOW + DAY), None, now));
        assert!(!is_stale(Every::Never, &confirmed(0), None, now));
        assert!(!is_stale(Every::Month, &Memory::default(), None, now));
        assert!(!is_stale(
            Every::Month,
            &Memory::default(),
            Some(month("2026-09")),
            now
        ));
        assert!(is_stale(
            Every::Month,
            &Memory::default(),
            Some(month("2026-08")),
            now
        ));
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
        assert_eq!(date_name(at(NOW)), "20261107");
        assert_eq!(date_name(at(1_709_251_199)), "20240229");
        assert_eq!(date_name(at(1_709_251_200)), "20240301");
        assert_eq!(month("2026-01").previous().name(), "2025-12");
        assert_eq!(month("2026-11").previous().name(), "2026-10");
        for name in ["2026-13", "2026-00", "26-11", "2026-1", "abcd-ef", "2026"] {
            assert_eq!(Month::parse(name), None, "{name}");
        }
    }
}
