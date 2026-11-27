#[cfg(test)]
mod tests;

use std::time::{Duration, SystemTime};

use super::catalogue::{self, Every, Provider};
use super::failure::{Failure, FailureKind};
use super::month::{Day, Month};
use crate::cache::FileName;
use crate::http::{CHECK_EVERY, Validators};
use crate::retry;
use crate::time::SECONDS_PER_DAY;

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
    Day(Day),
    Month(Month),
}

impl Stamp {
    pub(crate) fn day(now: SystemTime) -> Self {
        Self::Day(Day::of(now))
    }

    #[cfg(test)]
    pub(crate) fn day_named(text: &str) -> Self {
        Self::Day(Day::parse(text).expect("a day name"))
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        if let Some(month) = Month::parse(text) {
            return Some(Self::Month(month));
        }
        Day::parse(text).map(Self::Day)
    }

    pub(crate) fn name(&self) -> String {
        match self {
            Self::Day(day) => day.name().to_owned(),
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
        let trouble = self.trouble.as_ref()?;
        trouble.retry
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
            Failure::Recorded(FailureKind::Status),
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

    pub(crate) fn failed(&mut self, error: &Failure, every: Every, now: SystemTime) {
        let told = match error {
            Failure::Fetch(fetch_error) => fetch_error.told_wait(),
            Failure::Address(_)
            | Failure::Unparsed(_)
            | Failure::Empty
            | Failure::TooFew { .. }
            | Failure::Older { .. }
            | Failure::Checksum
            | Failure::Unhashed
            | Failure::UnknownList(_)
            | Failure::NoTrial(_)
            | Failure::NotPublished(_)
            | Failure::Unpacked(_)
            | Failure::Unsaved(_)
            | Failure::NoFileName(_)
            | Failure::NotAFileName(_)
            | Failure::Unstarted(_)
            | Failure::ThreadStopped
            | Failure::Saved { .. }
            | Failure::Recorded(_)
            | Failure::Stopped => None,
        };
        let retry = retry(self.retry(), told, every, now);
        self.trouble = Some(Trouble::new(error.clone(), Some(retry)));
    }

    pub(crate) fn stopped(&mut self) {
        self.trouble = Some(Trouble::new(Failure::Stopped, self.retry()));
    }

    pub(crate) fn network_returned(&mut self) {
        if let Some(trouble) = &mut self.trouble {
            trouble.retry = trouble.retry.filter(|retry| retry.is_told);
        }
    }

    fn has_failed_check(&self) -> bool {
        self.error().is_some_and(|error| {
            !matches!(
                error.kind(),
                FailureKind::Stopped | FailureKind::NotPublished
            )
        })
    }

    fn month(&self) -> Option<Month> {
        self.stamp.as_ref().and_then(Stamp::as_month)
    }
}

impl Every {
    pub(crate) fn is_due(self, memory: &Memory, now: SystemTime) -> bool {
        let is_waiting = memory.retry().is_some_and(|retry| {
            retry.not_before.duration_since(now).is_ok_and(|wait| {
                !wait.is_zero() && wait <= self.period().max(retry::LONGEST_RETRY_DELAY)
            })
        });
        let has_come = match self {
            Self::Lifetime(_) => memory.confirmed.is_none_or(|confirmed| {
                now.duration_since(confirmed)
                    .ok()
                    .is_none_or(|age| age >= self.period())
            }),
            Self::Month => memory.month().is_none_or(|held| held < Month::of(now)),
        };
        has_come && !is_waiting
    }

    pub(crate) fn is_stale(self, memory: &Memory, now: SystemTime) -> bool {
        let has_expired = match self {
            Self::Lifetime(lifetime) => memory.confirmed.is_some_and(|confirmed| {
                now.duration_since(confirmed)
                    .is_ok_and(|age| age >= lifetime)
            }),
            Self::Month => memory.month().is_some_and(|held| held < Month::of(now)),
        };
        has_expired && memory.has_failed_check()
    }

    fn runs_out(self, memory: &Memory) -> Option<SystemTime> {
        match self {
            Self::Lifetime(_) => memory.confirmed?.checked_add(self.period()),
            Self::Month => None,
        }
    }

    fn period(self) -> Duration {
        match self {
            Self::Lifetime(lifetime) => lifetime.max(CHECK_EVERY),
            Self::Month => Duration::from_secs(
                LONGEST_MONTH_IN_DAYS.saturating_mul(SECONDS_PER_DAY.unsigned_abs()),
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DownloadState {
    Unavailable,
    Ready,
    Capturing,
}

impl DownloadState {
    pub(crate) fn can_start(self, entry: &catalogue::Entry) -> bool {
        if !entry.is_served {
            return false;
        }
        match self {
            Self::Unavailable => false,
            Self::Ready => true,
            Self::Capturing => !entry.is_large(),
        }
    }
}

pub(crate) fn file_name(entry: &catalogue::Entry, stamp: Option<&Stamp>) -> Option<FileName> {
    let name = match (&entry.source, stamp) {
        (Provider::Checksummed { .. }, Some(Stamp::Day(day))) => {
            format!("{}-{}{DATABASE}", entry.key, day.name())
        }
        (Provider::Monthly { .. }, Some(Stamp::Month(month))) => {
            format!("{}-{}{DATABASE}", entry.key, month.name())
        }
        (Provider::Checksummed { .. } | Provider::Monthly { .. }, _) => return None,
        (Provider::Feed(_) | Provider::Page { .. }, _) => entry.key.to_owned(),
    };
    FileName::new(&name)
}

pub(crate) fn next_to_start<'list, 'memory>(
    mut lists: impl Iterator<Item = (&'list catalogue::Entry, &'memory Memory)>,
    state: DownloadState,
    now: SystemTime,
) -> Option<&'list catalogue::Entry> {
    lists
        .find(|(entry, memory)| state.can_start(entry) && entry.every.is_due(memory, now))
        .map(|(entry, _)| entry)
}

pub(crate) fn next_wake<'list, 'memory>(
    lists: impl Iterator<Item = (&'list catalogue::Entry, &'memory Memory)>,
    state: DownloadState,
    now: SystemTime,
) -> Option<SystemTime> {
    lists
        .filter(|(entry, _)| state.can_start(entry))
        .flat_map(|(entry, memory)| {
            [
                memory.retry().map(|retry| retry.not_before),
                entry.every.runs_out(memory),
            ]
        })
        .flatten()
        .filter(|moment| *moment >= now)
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
    let longest = later(now, every.period());
    let theirs = told.map_or(ours, |delay| later(now, delay.min(every.period())));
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
