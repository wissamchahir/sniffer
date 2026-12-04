use std::collections::VecDeque;
use std::iter;
use std::time::Duration;

use crate::datagram::Direction;

pub const SESSION_SECONDS: usize = 600;
pub const PEER_SECONDS: usize = 120;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Second(pub u64);

impl Second {
    pub(crate) fn of(elapsed: Duration) -> Self {
        Self(elapsed.as_secs())
    }

    #[must_use]
    pub fn elapsed(self) -> Duration {
        Duration::from_secs(self.0)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Packets {
    pub received: u32,
    pub sent: u32,
}

impl Packets {
    pub(crate) fn count(&mut self, direction: Direction) {
        let counted = direction.pick(&mut self.sent, &mut self.received);
        *counted = counted.saturating_add(1);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Timeline<T> {
    pub last: Second,
    pub values: Vec<T>,
}

impl<T: Copy> Timeline<T> {
    #[must_use]
    pub fn first(&self) -> Option<Second> {
        let held = u64::try_from(self.values.len()).ok()?.checked_sub(1)?;
        self.last.0.checked_sub(held).map(Second)
    }

    #[must_use]
    pub fn at(&self, second: Second) -> Option<T> {
        let place = second.0.checked_sub(self.first()?.0)?;
        self.values.get(usize::try_from(place).ok()?).copied()
    }

    #[must_use]
    pub fn since(mut self, start: Second) -> Self {
        let before = self.first().map_or(0, |first| {
            usize::try_from(start.0.saturating_sub(first.0)).unwrap_or(usize::MAX)
        });
        self.values.drain(..before.min(self.values.len()));
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Until {
    Now(Second),
    LastPacket,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    pub since: Second,
    pub until: Until,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Charts {
    pub packets: Timeline<Packets>,
    pub players: Option<Timeline<usize>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Series<T, const LIMIT: usize> {
    first: Second,
    values: VecDeque<T>,
}

impl<T, const LIMIT: usize> Default for Series<T, LIMIT> {
    fn default() -> Self {
        Self {
            first: Second::default(),
            values: VecDeque::new(),
        }
    }
}

impl<T: Copy, const LIMIT: usize> Series<T, LIMIT> {
    pub(crate) fn change(&mut self, second: Second, gap: T, change: impl FnOnce(&mut T)) {
        if let Some(value) = self.slot(second, gap) {
            change(value);
        }
    }

    fn slot(&mut self, second: Second, gap: T) -> Option<&mut T> {
        if self.values.is_empty() {
            self.first = second;
        }
        let offset = second.0.checked_sub(self.first.0)?;
        let reach = self.values.len().saturating_add(LIMIT);
        let fits = usize::try_from(offset).ok().filter(|place| *place < reach);
        let place = if let Some(place) = fits {
            place
        } else {
            self.values.clear();
            self.first = second;
            0
        };
        while self.values.len() <= place {
            self.values.push_back(gap);
        }
        let excess = self.values.len().saturating_sub(LIMIT);
        self.values.drain(..excess);
        self.first = Second(
            self.first
                .0
                .saturating_add(u64::try_from(excess).unwrap_or(u64::MAX)),
        );
        self.values.get_mut(place.saturating_sub(excess))
    }

    fn last(&self) -> Option<Second> {
        let held = u64::try_from(self.values.len()).ok()?.checked_sub(1)?;
        Some(Second(self.first.0.saturating_add(held)))
    }

    #[must_use]
    pub fn kept(&self) -> Timeline<T> {
        Timeline {
            last: self.last().unwrap_or(self.first),
            values: self.values.iter().copied().collect(),
        }
    }

    pub(crate) fn until(&self, now: Second, quiet: T) -> Timeline<T> {
        let Some(last) = self.last() else {
            return Timeline {
                last: now,
                values: Vec::new(),
            };
        };
        let end = now.max(last);
        let quiet_seconds = usize::try_from(end.0.saturating_sub(last.0))
            .unwrap_or(usize::MAX)
            .min(LIMIT);
        let mut values: Vec<T> = self
            .values
            .iter()
            .copied()
            .chain(iter::repeat_n(quiet, quiet_seconds))
            .collect();
        let excess = values.len().saturating_sub(LIMIT);
        values.drain(..excess);
        Timeline { last: end, values }
    }
}

impl<const LIMIT: usize> Series<Packets, LIMIT> {
    pub(crate) fn busiest_received(&self, shown: Shown, seconds: usize) -> u32 {
        let Some(last) = self.last() else {
            return 0;
        };
        let end = match shown.until {
            Until::Now(now) => now.max(last),
            Until::LastPacket => last,
        };
        let span = u64::try_from(seconds.saturating_sub(1)).unwrap_or(u64::MAX);
        let from = end.0.saturating_sub(span).max(shown.since.0);
        self.values
            .iter()
            .zip(self.first.0..)
            .filter(|(_, second)| *second >= from)
            .map(|(packets, _)| packets.received)
            .max()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests;
