use std::time::{Duration, SystemTime};

use super::catalogue::{CatalogueEntry, Downloadable, Every, ListSource};
use super::failure::Failure;
use super::month::{Month, date_name};
use crate::cache::FileName;
use crate::http::{FetchError, Validators};
use crate::retry;
use crate::time::SECONDS_PER_DAY;

const MISSED_FOR_STALE: u32 = 3;
const LONGEST_MONTH_IN_DAYS: u64 = 31;
const DATABASE: &str = ".mmdb";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Retry {
    not_before: SystemTime,
    streak: u32,
    is_told: bool,
}

impl Retry {
    pub(crate) fn new(not_before: SystemTime, streak: u32, is_told: bool) -> Self {
        Self {
            not_before,
            streak,
            is_told,
        }
    }

    pub(crate) fn not_before(&self) -> SystemTime {
        self.not_before
    }

    pub(crate) fn streak(&self) -> u32 {
        self.streak
    }

    pub(crate) fn is_told(&self) -> bool {
        self.is_told
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Trouble {
    error: Failure,
    retry: Option<Retry>,
}

impl Trouble {
    pub(crate) fn new(error: Failure, retry: Option<Retry>) -> Self {
        Self { error, retry }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Memory {
    confirmed: Option<SystemTime>,
    validators: Validators,
    trouble: Option<Trouble>,
    stamp: Option<Stamp>,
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

pub(crate) fn file_name(entry: &CatalogueEntry, stamp: Option<&Stamp>) -> Option<FileName> {
    let name = match (&entry.source, stamp) {
        (ListSource::Checksummed { .. }, Some(Stamp::Day(day))) => {
            format!("{}-{day}{DATABASE}", entry.key)
        }
        (ListSource::Monthly { .. }, Some(Stamp::Month(month))) => {
            format!("{}-{}{DATABASE}", entry.key, month.name())
        }
        (ListSource::Checksummed { .. } | ListSource::Monthly { .. }, _) => return None,
        _ => entry.key.to_owned(),
    };
    FileName::new(&name)
}

impl Memory {
    pub(crate) fn new(
        confirmed: Option<SystemTime>,
        validators: Validators,
        trouble: Option<Trouble>,
        stamp: Option<Stamp>,
    ) -> Self {
        Self {
            confirmed,
            validators,
            trouble,
            stamp,
        }
    }

    pub(crate) fn confirmed(&self) -> Option<SystemTime> {
        self.confirmed
    }

    pub(crate) fn validators(&self) -> &Validators {
        &self.validators
    }

    pub(crate) fn retry(&self) -> Option<Retry> {
        self.trouble.as_ref().and_then(|trouble| trouble.retry)
    }

    pub(crate) fn error(&self) -> Option<&Failure> {
        self.trouble.as_ref().map(|trouble| &trouble.error)
    }

    pub(crate) fn stamp(&self) -> Option<&Stamp> {
        self.stamp.as_ref()
    }

    pub(crate) fn without_index(&self) -> Self {
        Self {
            trouble: self.trouble.clone(),
            ..Self::default()
        }
    }

    #[cfg(test)]
    fn confirmed_at(moment: SystemTime) -> Self {
        Self {
            confirmed: Some(moment),
            ..Self::default()
        }
    }

    #[cfg(test)]
    fn failed_until(mut self, retry: Retry) -> Self {
        self.trouble = Some(Trouble::new(
            Failure::Recorded(super::failure::FailureKind::Status),
            Some(retry),
        ));
        self
    }

    #[cfg(test)]
    fn with_stamp(mut self, stamp: Stamp) -> Self {
        self.stamp = Some(stamp);
        self
    }

    pub(crate) fn with_error(mut self, error: Failure) -> Self {
        self.trouble = Some(Trouble::new(error, self.retry()));
        self
    }

    pub(crate) fn refreshed(
        &mut self,
        validators: Validators,
        stamp: Option<Stamp>,
        now: SystemTime,
    ) {
        self.validators = validators;
        self.stamp = stamp;
        self.succeeded(now);
    }

    pub(crate) fn succeeded(&mut self, now: SystemTime) {
        self.confirmed = Some(now);
        self.trouble = None;
    }

    pub(crate) fn failed(&mut self, failure: &Failure, every: Every, now: SystemTime) {
        let told = match failure {
            Failure::Fetch(FetchError::Status { wait, .. }) => *wait,
            _ => None,
        };
        let retry = retry(self.retry(), told, every, now);
        self.trouble = Some(Trouble::new(failure.clone(), Some(retry)));
    }

    pub(crate) fn stopped(&mut self) {
        self.trouble = Some(Trouble::new(Failure::Stopped, self.retry()));
    }

    pub(crate) fn network_returned(&mut self) {
        if let Some(trouble) = &mut self.trouble {
            trouble.retry = trouble.retry.filter(|retry| retry.is_told);
        }
    }

    fn month(&self) -> Option<Month> {
        self.stamp.as_ref().and_then(Stamp::as_month)
    }
}

impl Every {
    pub(crate) fn is_due(self, memory: &Memory, now: SystemTime) -> bool {
        let is_waiting = memory.retry().is_some_and(|retry| {
            retry
                .not_before
                .duration_since(now)
                .is_ok_and(|wait| !wait.is_zero() && wait <= self.interval())
        });
        let has_come = match self {
            Self::Days(_) => memory.confirmed.is_none_or(|confirmed| {
                now.duration_since(confirmed)
                    .ok()
                    .is_none_or(|age| age >= self.interval())
            }),
            Self::Month => memory.month().is_none_or(|held| held < Month::of(now)),
        };
        has_come && !is_waiting
    }

    pub(crate) fn is_stale(self, memory: &Memory, now: SystemTime) -> bool {
        match self {
            Self::Days(_) => memory.confirmed.is_some_and(|confirmed| {
                now.duration_since(confirmed)
                    .is_ok_and(|age| age >= self.interval().saturating_mul(MISSED_FOR_STALE))
            }),
            Self::Month => memory.month().is_some_and(|held| {
                Month::of(now).count() - held.count() >= i64::from(MISSED_FOR_STALE)
            }),
        }
    }

    fn interval(self) -> Duration {
        let days = match self {
            Self::Days(days) => days,
            Self::Month => LONGEST_MONTH_IN_DAYS,
        };
        Duration::from_secs(days.saturating_mul(SECONDS_PER_DAY.unsigned_abs()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DownloadState {
    Unavailable,
    Ready,
    Capturing,
}

impl DownloadState {
    pub(crate) fn can_start(self, entry: &CatalogueEntry) -> bool {
        match self {
            Self::Unavailable => false,
            Self::Ready => true,
            Self::Capturing => !entry.is_large(),
        }
    }
}

pub(crate) fn next_to_start<'list, 'memory>(
    mut lists: impl Iterator<Item = (&'list CatalogueEntry, &'memory Memory)>,
    state: DownloadState,
    now: SystemTime,
) -> Option<(&'list CatalogueEntry, Downloadable)> {
    lists.find_map(|(entry, memory)| {
        (state.can_start(entry) && entry.every.is_due(memory, now))
            .then(|| (entry, entry.downloadable()))
    })
}

pub(crate) fn next_wake<'list, 'memory>(
    lists: impl Iterator<Item = (&'list CatalogueEntry, &'memory Memory)>,
    state: DownloadState,
    now: SystemTime,
) -> Option<SystemTime> {
    lists
        .filter(|(entry, _)| state.can_start(entry))
        .filter_map(|(_, memory)| memory.retry())
        .map(|retry| retry.not_before)
        .filter(|not_before| *not_before >= now)
        .min()
}

pub(crate) fn retry(
    previous: Option<Retry>,
    told: Option<Duration>,
    every: Every,
    now: SystemTime,
) -> Retry {
    let streak = previous.map_or(1, |retry| retry.streak.saturating_add(1));
    let ours = later(now, retry::delay(streak));
    let longest = later(now, every.interval());
    let theirs = told.map_or(ours, |delay| later(now, delay.min(every.interval())));
    let kept = theirs.min(longest);
    Retry {
        not_before: ours.max(kept),
        streak,
        is_told: told.is_some() && kept >= ours,
    }
}

fn later(now: SystemTime, delay: Duration) -> SystemTime {
    now.checked_add(delay).unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use crate::http::Unreached;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{
        DownloadState, Memory, Retry, Stamp, file_name, is_day, next_to_start, next_wake, retry,
    };
    use crate::cache::FileName;
    use crate::http::FetchError;
    use crate::lists::catalogue::{
        Bytes, CATALOGUE, CatalogueEntry, Every, Expected, Freshness, ListKind, ListSource, Remote,
    };
    use crate::lists::failure::Failure;
    use crate::lists::month::Month;
    use crate::message::Message;
    use crate::retry as retry_policy;
    use crate::test_support::NOW;

    const HOUR: u64 = 60 * 60;
    const DAY: u64 = 24 * HOUR;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn confirmed(seconds: u64) -> Memory {
        Memory::confirmed_at(at(seconds))
    }

    fn month(name: &str) -> Month {
        Month::parse(name).expect("a month")
    }

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn a_stamp() -> impl Strategy<Value = Stamp> {
        prop_oneof![
            (0_u32..100_000_000).prop_map(|day| Stamp::Day(format!("{day:08}"))),
            (0_i64..=9999, 1_u8..=12).prop_map(|(year, month)| {
                Stamp::Month(Month::parse(&format!("{year:04}-{month:02}")).expect("a month"))
            }),
        ]
    }

    fn entry(key: &str) -> &'static CatalogueEntry {
        CATALOGUE
            .iter()
            .find(|entry| entry.key == key)
            .expect("a catalogue entry")
    }

    fn waiting(seconds: u64) -> Retry {
        Retry {
            not_before: at(seconds),
            streak: 1,
            is_told: false,
        }
    }

    fn told(seconds: u64) -> Retry {
        Retry {
            is_told: true,
            ..waiting(seconds)
        }
    }

    #[test]
    fn backs_off_from_a_minute_doubling_to_six_hours() {
        let waits: Vec<u64> = (1..=11)
            .map(|streak| retry_policy::delay(streak).as_secs())
            .collect();
        assert_eq!(
            waits,
            [
                60, 120, 240, 480, 960, 1920, 3840, 7680, 15_360, 21_600, 21_600
            ]
        );
        assert_eq!(retry_policy::delay(u32::MAX).as_secs(), 21_600);
    }

    #[test]
    fn waits_as_long_as_the_server_asks_within_the_lists_interval() {
        let now = at(NOW);
        let first = retry(None, None, Every::Days(1), now);
        assert_eq!(
            first,
            Retry {
                not_before: at(NOW + 60),
                streak: 1,
                is_told: false
            }
        );
        let second = retry(Some(first), None, Every::Days(1), now);
        assert_eq!(
            second,
            Retry {
                not_before: at(NOW + 120),
                streak: 2,
                is_told: false
            }
        );
        for (told, not_before, is_told) in [
            (Some(Duration::from_secs(2 * HOUR)), NOW + 2 * HOUR, true),
            (Some(Duration::from_secs(365 * DAY)), NOW + DAY, true),
            (Some(Duration::from_secs(3 * HOUR)), NOW + 3 * HOUR, true),
            (Some(Duration::from_secs(30)), NOW + 60, false),
            (Some(Duration::ZERO), NOW + 60, false),
            (Some(Duration::MAX), NOW + DAY, true),
        ] {
            let asked = retry(None, told, Every::Days(1), now);
            assert_eq!(asked.not_before, at(not_before), "{told:?}");
            assert_eq!(asked.is_told, is_told, "{told:?}");
        }
        let monthly = retry(None, Some(Duration::from_secs(90 * DAY)), Every::Month, now);
        assert_eq!(monthly.not_before, at(NOW + 31 * DAY));
        assert!(monthly.is_told);
    }

    #[test]
    fn a_success_confirms_the_list_and_clears_its_wait_and_error() {
        let mut memory = Memory::default().failed_until(waiting(NOW + 60));
        memory.succeeded(at(NOW));
        assert_eq!(memory.confirmed, Some(at(NOW)));
        assert_eq!(memory.retry(), None);
        assert_eq!(memory.error(), None);
    }

    #[test]
    fn a_failure_backs_off_and_keeps_the_wait_the_server_asked_for() {
        let mut memory = Memory::default();
        let unreachable = Failure::Fetch(FetchError::Unreachable(Unreached::Said(Message::new(
            "0x80072EE7",
        ))));
        memory.failed(&unreachable, Every::Days(1), at(NOW));
        assert_eq!(memory.retry(), Some(waiting(NOW + 60)));
        assert_eq!(
            memory.error(),
            Some(&Failure::Fetch(FetchError::Unreachable(Unreached::Said(
                Message::new("0x80072EE7")
            ))))
        );
        memory.failed(&unreachable, Every::Days(1), at(NOW + 60));
        assert_eq!(
            memory.retry(),
            Some(Retry {
                not_before: at(NOW + 60 + 120),
                streak: 2,
                is_told: false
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
            told.retry(),
            Some(Retry {
                not_before: at(NOW + 3 * HOUR),
                streak: 1,
                is_told: true
            })
        );
    }

    #[test]
    fn a_stopped_download_keeps_its_wait_and_says_why_it_stopped() {
        let mut memory = Memory::default().failed_until(waiting(NOW + 60));
        memory.stopped();
        assert_eq!(memory.error(), Some(&Failure::Stopped));
        assert_eq!(memory.retry(), Some(waiting(NOW + 60)));
    }

    #[test]
    fn a_returned_network_clears_a_backoff_wait_and_keeps_the_wait_a_server_asked_for() {
        let mut memory = Memory::default().failed_until(waiting(NOW + 60));
        memory.network_returned();
        assert_eq!(memory.retry(), None);
        let mut asked = Memory::default().failed_until(told(NOW + 3 * HOUR));
        asked.network_returned();
        assert_eq!(asked.retry(), Some(told(NOW + 3 * HOUR)));
    }

    #[test]
    fn is_due_once_its_interval_has_passed_and_no_retry_waits() {
        let now = at(NOW);
        let daily = Every::Days(1);
        assert!(daily.is_due(&Memory::default(), now));
        assert!(!daily.is_due(&confirmed(NOW - 23 * HOUR), now));
        assert!(daily.is_due(&confirmed(NOW - DAY), now));
        assert!(daily.is_due(&confirmed(NOW + HOUR), now));
        let waiting = Memory::confirmed_at(at(NOW - 2 * DAY)).failed_until(waiting(NOW + 60));
        assert!(!daily.is_due(&waiting, now));
        assert!(daily.is_due(&waiting, at(NOW + 60)));
        let ahead = Memory::confirmed_at(at(NOW - 2 * DAY)).failed_until(retry(
            None,
            None,
            daily,
            at(NOW + 4 * 365 * DAY),
        ));
        assert!(daily.is_due(&ahead, now));
        assert!(Every::Month.is_due(&Memory::default(), now));
        assert!(Every::Month.is_due(
            &Memory::default().with_stamp(Stamp::Month(month("2026-10"))),
            now
        ));
        assert!(!Every::Month.is_due(
            &Memory::default().with_stamp(Stamp::Month(month("2026-11"))),
            now
        ));
        assert!(Every::Month.is_due(
            &Memory::default().with_stamp(Stamp::Day("20261107".to_owned())),
            now
        ));
    }

    #[test]
    fn is_stale_after_three_missed_refreshes() {
        let now = at(NOW);
        let daily = Every::Days(1);
        assert!(!daily.is_stale(&Memory::default(), now));
        assert!(!daily.is_stale(&confirmed(NOW - 3 * DAY + 1), now));
        assert!(daily.is_stale(&confirmed(NOW - 3 * DAY), now));
        assert!(!daily.is_stale(&confirmed(NOW + DAY), now));
        assert!(!Every::Month.is_stale(&Memory::default(), now));
        assert!(!Every::Month.is_stale(
            &Memory::default().with_stamp(Stamp::Month(month("2026-09"))),
            now
        ));
        assert!(Every::Month.is_stale(
            &Memory::default().with_stamp(Stamp::Month(month("2026-08"))),
            now
        ));
    }

    #[test]
    fn names_the_stamp_of_a_day_or_a_month() {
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
        let broken = CatalogueEntry {
            key: "bad/name",
            owner: "somebody",
            kind: ListKind::Special {
                family: crate::lookups::Family::Ipv4,
            },
            source: ListSource::Feed(Remote {
                address: "https://example.com/bad",
                expected: Expected {
                    measured: Bytes::of(1),
                    conditional: Freshness::Unconditional,
                },
            }),
            is_built_in: false,
            every: Every::Days(1),
            credit: None,
        };
        assert_eq!(file_name(&broken, None), None);
    }

    #[test]
    fn starts_only_a_list_that_is_due_and_fits_outside_a_capture() {
        let now = at(NOW);
        let due = Memory::default();
        let start = |entry: &'static CatalogueEntry, memory: &Memory, state| {
            next_to_start([(entry, memory)].into_iter(), state, now).map(|(entry, _)| entry.key)
        };
        assert_eq!(
            start(entry("cloudflare"), &due, DownloadState::Ready),
            Some("cloudflare")
        );
        assert_eq!(
            start(entry("cloudflare"), &due, DownloadState::Capturing),
            Some("cloudflare")
        );
        assert_eq!(
            start(entry("ipverse"), &due, DownloadState::Ready),
            Some("ipverse")
        );
        assert_eq!(
            start(entry("ipverse"), &due, DownloadState::Capturing),
            None
        );
        assert_eq!(
            start(entry("cloudflare"), &confirmed(NOW), DownloadState::Ready),
            None
        );
        assert_eq!(
            start(
                entry("cloudflare"),
                &Memory::default().failed_until(waiting(NOW + 60)),
                DownloadState::Ready
            ),
            None
        );
        assert!(DownloadState::Ready.can_start(entry("cloudflare")));
        assert!(DownloadState::Capturing.can_start(entry("cloudflare")));
        assert!(!DownloadState::Capturing.can_start(entry("ipverse")));
        assert!(!DownloadState::Unavailable.can_start(entry("cloudflare")));
    }

    #[test]
    fn wakes_for_the_soonest_retry_it_could_start() {
        let now = at(NOW);
        let mut lists: Vec<(&CatalogueEntry, Memory)> = CATALOGUE
            .iter()
            .map(|entry| (entry, Memory::default()))
            .collect();
        let position = |key| {
            CATALOGUE
                .iter()
                .position(|entry| entry.key == key)
                .expect("a list")
        };
        lists[position("ipverse")].1 = Memory::default().failed_until(waiting(NOW + 60));
        lists[position("nordvpn")].1 = Memory::default().failed_until(waiting(NOW + 120));
        lists[position("mullvad")].1 = Memory::default().failed_until(waiting(NOW - 1));
        let lists = || lists.iter().map(|(entry, memory)| (*entry, memory));
        assert_eq!(
            next_wake(lists(), DownloadState::Ready, now),
            Some(at(NOW + 60))
        );
        assert_eq!(
            next_wake(lists(), DownloadState::Capturing, now),
            Some(at(NOW + 120))
        );
        assert_eq!(next_wake(lists(), DownloadState::Unavailable, now), None);
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_back_every_stamp_it_names(stamp in a_stamp()) {
            prop_assert_eq!(Stamp::parse(&stamp.name()), Some(stamp.clone()));
            prop_assert_eq!(stamp.as_month().is_some(), matches!(stamp, Stamp::Month(_)));
        }

        #[test]
        fn reads_any_text_as_a_stamp_or_refuses_it(text in any::<String>()) {
            if let Some(stamp) = Stamp::parse(&text) {
                prop_assert_eq!(stamp.name(), text);
            }
        }
    }
}
