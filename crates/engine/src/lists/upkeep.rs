use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::catalogue::{Downloadable, Entry, Every, Source};
use super::failure::Failure;
use crate::cache::FileName;
use crate::http::{FetchError, Validators};

const FIRST_RETRY: Duration = Duration::from_secs(60);
const LAST_RETRY: Duration = Duration::from_hours(6);
const MISSED_FOR_STALE: u32 = 3;
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
const LONGEST_MONTH_IN_DAYS: u64 = 31;
const DAYS_FROM_THE_YEAR_ZERO_TO_THE_EPOCH: i64 = 719_468;
const DAYS_PER_ERA: i64 = 146_097;
const DATABASE: &str = ".mmdb";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Retry {
    pub(crate) not_before: SystemTime,
    pub(crate) streak: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Memory {
    pub(crate) confirmed: Option<SystemTime>,
    pub(crate) validators: Validators,
    pub(crate) retry: Option<Retry>,
    pub(crate) error: Option<String>,
    pub(crate) stamp: Option<Stamp>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Stamp {
    Day(String),
    Month(Month),
}

impl Stamp {
    pub(crate) fn day(now: SystemTime) -> Self {
        Self::Day(date_name(now))
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        if let Some(month) = Month::parse(text) {
            return Some(Self::Month(month));
        }
        is_day(text).then(|| Self::Day(text.to_owned()))
    }

    pub(crate) fn name(&self) -> String {
        match self {
            Self::Day(day) => day.clone(),
            Self::Month(month) => month.name(),
        }
    }

    pub(crate) fn as_month(&self) -> Option<Month> {
        match self {
            Self::Month(month) => Some(*month),
            Self::Day(_) => None,
        }
    }
}

fn is_day(text: &str) -> bool {
    text.len() == 8 && text.bytes().all(|byte| byte.is_ascii_digit())
}

pub(crate) fn file_name(entry: &Entry<'_>, stamp: Option<&Stamp>) -> Option<FileName> {
    let name = match (&entry.source, stamp) {
        (Source::Checksummed { .. }, Some(Stamp::Day(day))) => {
            format!("{}-{day}{DATABASE}", entry.key)
        }
        (Source::Monthly { .. }, Some(Stamp::Month(month))) => {
            format!("{}-{}{DATABASE}", entry.key, month.name())
        }
        (Source::Checksummed { .. } | Source::Monthly { .. }, _) => return None,
        _ => entry.key.to_owned(),
    };
    FileName::new(&name)
}

impl Memory {
    pub(crate) fn succeeded(&mut self, now: SystemTime) {
        self.confirmed = Some(now);
        self.retry = None;
        self.error = None;
    }

    pub(crate) fn failed(&mut self, failure: &Failure, every: Every, now: SystemTime) {
        let told = match failure {
            Failure::Fetch(FetchError::Status { wait, .. }) => *wait,
            _ => None,
        };
        self.retry = Some(retry(self.retry, told, every, now));
        self.error = Some(failure.to_string());
    }

    pub(crate) fn stopped(&mut self) {
        self.error = Some(Failure::Stopped.to_string());
    }

    pub(crate) fn network_returned(&mut self) {
        self.retry = None;
    }

    pub(crate) fn is_due(&self, every: Every, now: SystemTime) -> bool {
        let is_waiting = self.retry.is_some_and(|retry| {
            retry
                .not_before
                .duration_since(now)
                .is_ok_and(|wait| !wait.is_zero() && wait <= interval(every))
        });
        let has_come = match every {
            Every::Never => false,
            Every::Days(_) => self.confirmed.is_none_or(|confirmed| {
                now.duration_since(confirmed)
                    .ok()
                    .is_none_or(|age| age >= interval(every))
            }),
            Every::Month => self.month().is_none_or(|held| held < Month::of(now)),
        };
        has_come && !is_waiting
    }

    pub(crate) fn is_stale(&self, every: Every, now: SystemTime) -> bool {
        match every {
            Every::Never => false,
            Every::Days(_) => self.confirmed.is_some_and(|confirmed| {
                now.duration_since(confirmed)
                    .is_ok_and(|age| age >= interval(every).saturating_mul(MISSED_FOR_STALE))
            }),
            Every::Month => self.month().is_some_and(|held| {
                Month::of(now).count() - held.count() >= i64::from(MISSED_FOR_STALE)
            }),
        }
    }

    fn month(&self) -> Option<Month> {
        self.stamp.as_ref().and_then(Stamp::as_month)
    }
}

pub(crate) fn can_start(entry: &Entry<'_>, is_capturing: bool) -> bool {
    !is_capturing || !entry.is_large()
}

pub(crate) fn next_to_start<'list, 'memory>(
    lists: impl Iterator<Item = (&'list Entry<'list>, &'memory Memory)>,
    is_capturing: bool,
    now: SystemTime,
) -> Option<(usize, &'list Entry<'list>, Downloadable<'list>)> {
    lists.enumerate().find_map(|(position, (entry, memory))| {
        let download = entry.downloadable()?;
        (can_start(entry, is_capturing) && memory.is_due(entry.every, now))
            .then_some((position, entry, download))
    })
}

pub(crate) fn next_wake<'list, 'memory>(
    lists: impl Iterator<Item = (&'list Entry<'list>, &'memory Memory)>,
    is_waiting: bool,
    is_capturing: bool,
    now: SystemTime,
) -> Option<SystemTime> {
    if !is_waiting {
        return None;
    }
    lists
        .filter(|(entry, _)| can_start(entry, is_capturing))
        .filter_map(|(_, memory)| memory.retry)
        .map(|retry| retry.not_before)
        .filter(|not_before| *not_before >= now)
        .min()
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
    told: Option<Duration>,
    every: Every,
    now: SystemTime,
) -> Retry {
    let streak = previous.map_or(1, |retry| retry.streak.saturating_add(1));
    let ours = later(now, backoff(streak));
    let longest = later(now, interval(every));
    let theirs = told.map_or(ours, |delay| later(now, delay.min(interval(every))));
    Retry {
        not_before: ours.max(theirs.min(longest)),
        streak,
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

    use super::{
        Memory, Month, Retry, Stamp, backoff, can_start, file_name, is_day, next_to_start,
        next_wake, retry,
    };
    use crate::cache::FileName;
    use crate::http::FetchError;
    use crate::lists::catalogue::{CATALOGUE, Entry, Every, Kind, Source};
    use crate::lists::failure::Failure;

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

    fn entry(key: &str) -> &'static Entry<'static> {
        CATALOGUE
            .iter()
            .find(|entry| entry.key == key)
            .expect("a catalogue entry")
    }

    fn waiting(seconds: u64) -> Retry {
        Retry {
            not_before: at(seconds),
            streak: 1,
        }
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
            (Some(Duration::from_secs(2 * HOUR)), NOW + 2 * HOUR),
            (Some(Duration::from_secs(365 * DAY)), NOW + DAY),
            (Some(Duration::from_secs(3 * HOUR)), NOW + 3 * HOUR),
            (Some(Duration::ZERO), NOW + 60),
            (Some(Duration::MAX), NOW + DAY),
        ] {
            assert_eq!(
                retry(None, told, Every::Days(1), now).not_before,
                at(not_before),
                "{told:?}"
            );
        }
        assert_eq!(
            retry(None, Some(Duration::from_secs(90 * DAY)), Every::Month, now).not_before,
            at(NOW + 31 * DAY)
        );
    }

    #[test]
    fn a_success_confirms_the_list_and_clears_its_wait_and_error() {
        let mut memory = Memory {
            retry: Some(waiting(NOW + 60)),
            error: Some("the server answered 503".to_owned()),
            ..Memory::default()
        };
        memory.succeeded(at(NOW));
        assert_eq!(memory.confirmed, Some(at(NOW)));
        assert_eq!(memory.retry, None);
        assert_eq!(memory.error, None);
    }

    #[test]
    fn a_failure_backs_off_and_keeps_the_wait_the_server_asked_for() {
        let mut memory = Memory::default();
        let unreachable = Failure::Fetch(FetchError::Unreachable("0x80072EE7".to_owned()));
        memory.failed(&unreachable, Every::Days(1), at(NOW));
        assert_eq!(memory.retry, Some(waiting(NOW + 60)));
        assert_eq!(
            memory.error.as_deref(),
            Some("the server can't be reached: 0x80072EE7")
        );
        memory.failed(&unreachable, Every::Days(1), at(NOW + 60));
        assert_eq!(
            memory.retry,
            Some(Retry {
                not_before: at(NOW + 60 + 120),
                streak: 2
            })
        );
        let mut told = Memory::default();
        told.failed(
            &Failure::Fetch(FetchError::Status {
                code: 503,
                wait: Some(Duration::from_secs(3 * HOUR)),
            }),
            Every::Days(1),
            at(NOW),
        );
        assert_eq!(
            told.retry,
            Some(Retry {
                not_before: at(NOW + 3 * HOUR),
                streak: 1
            })
        );
    }

    #[test]
    fn a_stopped_download_keeps_its_wait_and_says_why_it_stopped() {
        let mut memory = Memory {
            retry: Some(waiting(NOW + 60)),
            ..Memory::default()
        };
        memory.stopped();
        assert_eq!(
            memory.error.as_deref(),
            Some("a capture started, so the download waits")
        );
        assert_eq!(memory.retry, Some(waiting(NOW + 60)));
    }

    #[test]
    fn a_returned_network_clears_every_wait() {
        let mut memory = Memory {
            retry: Some(waiting(NOW + 60)),
            ..Memory::default()
        };
        memory.network_returned();
        assert_eq!(memory.retry, None);
    }

    #[test]
    fn is_due_once_its_interval_has_passed_and_no_retry_waits() {
        let now = at(NOW);
        let daily = Every::Days(1);
        assert!(Memory::default().is_due(daily, now));
        assert!(!confirmed(NOW - 23 * HOUR).is_due(daily, now));
        assert!(confirmed(NOW - DAY).is_due(daily, now));
        assert!(confirmed(NOW + HOUR).is_due(daily, now));
        let waiting = Memory {
            retry: Some(waiting(NOW + 60)),
            ..confirmed(NOW - 2 * DAY)
        };
        assert!(!waiting.is_due(daily, now));
        assert!(waiting.is_due(daily, at(NOW + 60)));
        let ahead = Memory {
            retry: Some(retry(None, None, daily, at(NOW + 4 * 365 * DAY))),
            ..confirmed(NOW - 2 * DAY)
        };
        assert!(ahead.is_due(daily, now));
        assert!(!Memory::default().is_due(Every::Never, now));
        assert!(Memory::default().is_due(Every::Month, now));
        assert!(
            Memory {
                stamp: Some(Stamp::Month(month("2026-10"))),
                ..Memory::default()
            }
            .is_due(Every::Month, now)
        );
        assert!(
            !Memory {
                stamp: Some(Stamp::Month(month("2026-11"))),
                ..Memory::default()
            }
            .is_due(Every::Month, now)
        );
        assert!(
            Memory {
                stamp: Some(Stamp::Day("20261107".to_owned())),
                ..Memory::default()
            }
            .is_due(Every::Month, now)
        );
    }

    #[test]
    fn is_stale_after_three_missed_refreshes() {
        let now = at(NOW);
        let daily = Every::Days(1);
        assert!(!Memory::default().is_stale(daily, now));
        assert!(!confirmed(NOW - 3 * DAY + 1).is_stale(daily, now));
        assert!(confirmed(NOW - 3 * DAY).is_stale(daily, now));
        assert!(!confirmed(NOW + DAY).is_stale(daily, now));
        assert!(!confirmed(0).is_stale(Every::Never, now));
        assert!(!Memory::default().is_stale(Every::Month, now));
        assert!(
            !Memory {
                stamp: Some(Stamp::Month(month("2026-09"))),
                ..Memory::default()
            }
            .is_stale(Every::Month, now)
        );
        assert!(
            Memory {
                stamp: Some(Stamp::Month(month("2026-08"))),
                ..Memory::default()
            }
            .is_stale(Every::Month, now)
        );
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
        assert_eq!(Stamp::day(at(NOW)), Stamp::Day("20261107".to_owned()));
        assert_eq!(Stamp::Month(month("2026-11")).name(), "2026-11");
        assert_eq!(
            Stamp::parse("20261107"),
            Some(Stamp::Day("20261107".to_owned()))
        );
        assert_eq!(
            Stamp::parse("2026-11"),
            Some(Stamp::Month(month("2026-11")))
        );
        assert_eq!(
            Stamp::parse("2026-11").map(|stamp| stamp.name()),
            Some("2026-11".to_owned())
        );
        assert_eq!(
            Stamp::parse("20261107").map(|stamp| stamp.name()),
            Some("20261107".to_owned())
        );
        for name in [
            "2026-13",
            "2026-00",
            "26-11",
            "2026-1",
            "abcd-ef",
            "2026",
            "2026117",
            "202611077",
            "2026-11-07",
            "",
        ] {
            assert_eq!(Stamp::parse(name), None, "{name}");
        }
        assert!(is_day("20261107"));
        assert!(!is_day("2026-11"));
        assert_eq!(month("2026-01").previous().name(), "2025-12");
        assert_eq!(month("2026-11").previous().name(), "2026-10");
        for name in ["2026-13", "2026-00", "26-11", "2026-1", "abcd-ef", "2026"] {
            assert_eq!(Month::parse(name), None, "{name}");
        }
    }

    #[test]
    fn names_one_file_for_a_list_and_the_stamp_its_source_uses() {
        let day = Stamp::Day("20261107".to_owned());
        let monthly = Stamp::Month(month("2026-11"));
        assert_eq!(
            file_name(entry("origin-asn"), Some(&day)),
            FileName::new("origin-asn-20261107.mmdb")
        );
        assert_eq!(
            file_name(entry("dbip-city-lite"), Some(&monthly)),
            FileName::new("dbip-city-lite-2026-11.mmdb")
        );
        assert_eq!(
            file_name(entry("cloudflare"), None),
            FileName::new("cloudflare")
        );
        assert_eq!(
            file_name(entry("cloudflare"), Some(&day)),
            FileName::new("cloudflare")
        );
        assert_eq!(file_name(entry("origin-asn"), Some(&monthly)), None);
        assert_eq!(file_name(entry("dbip-city-lite"), Some(&day)), None);
        assert_eq!(file_name(entry("dbip-city-lite"), None), None);
        let broken = Entry {
            key: "bad/name",
            owner: "somebody",
            kind: Kind::Special,
            source: Source::BuiltIn,
            every: Every::Never,
            credit: None,
        };
        assert_eq!(file_name(&broken, None), None);
    }

    #[test]
    fn starts_only_a_list_that_is_due_and_fits_outside_a_capture() {
        let now = at(NOW);
        let due = Memory::default();
        let start = |entry: &'static Entry<'static>, memory: &Memory, is_capturing| {
            next_to_start([(entry, memory)].into_iter(), is_capturing, now)
                .map(|(_, entry, _)| entry.key)
        };
        assert_eq!(start(entry("cloudflare"), &due, false), Some("cloudflare"));
        assert_eq!(start(entry("cloudflare"), &due, true), Some("cloudflare"));
        assert_eq!(start(entry("ipverse"), &due, false), Some("ipverse"));
        assert_eq!(start(entry("ipverse"), &due, true), None);
        assert_eq!(start(entry("cloudflare-warp"), &due, false), None);
        assert_eq!(start(entry("cloudflare"), &confirmed(NOW), false), None);
        assert_eq!(
            start(
                entry("cloudflare"),
                &Memory {
                    retry: Some(waiting(NOW + 60)),
                    ..Memory::default()
                },
                false
            ),
            None
        );
        assert!(can_start(entry("cloudflare"), true));
        assert!(!can_start(entry("ipverse"), true));
        assert!(can_start(entry("ipverse"), false));
    }

    #[test]
    fn wakes_for_the_soonest_retry_it_could_start() {
        let now = at(NOW);
        let mut memories = vec![Memory::default(); CATALOGUE.len()];
        let position = |key| {
            CATALOGUE
                .iter()
                .position(|entry| entry.key == key)
                .expect("a list")
        };
        memories[position("ipverse")].retry = Some(waiting(NOW + 60));
        memories[position("nordvpn")].retry = Some(waiting(NOW + 120));
        memories[position("mullvad")].retry = Some(waiting(NOW - 1));
        let lists = || CATALOGUE.iter().zip(&memories);
        assert_eq!(next_wake(lists(), true, false, now), Some(at(NOW + 60)));
        assert_eq!(next_wake(lists(), true, true, now), Some(at(NOW + 120)));
        assert_eq!(next_wake(lists(), false, false, now), None);
    }
}
