use crate::sparkline::ROW_SECONDS;
use sniffer_engine::adapter::AdapterId;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

pub(crate) const SECONDS: usize = ROW_SECONDS / 2;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Activity {
    sampled: Option<Instant>,
    totals: HashMap<AdapterId, u64>,
    seconds: HashMap<AdapterId, VecDeque<u64>>,
}

impl Activity {
    pub(crate) fn is_due(&self, now: Instant) -> bool {
        self.sampled
            .is_none_or(|sampled| now.saturating_duration_since(sampled) >= SAMPLE_INTERVAL)
    }

    pub(crate) fn record(&mut self, now: Instant, counts: Vec<(AdapterId, u64)>) {
        self.sampled = Some(now);
        for (id, total) in counts {
            if let Some(before) = self.totals.insert(id.clone(), total) {
                let seconds = self.seconds.entry(id).or_default();
                seconds.push_back(total.saturating_sub(before));
                if seconds.len() > SECONDS {
                    seconds.pop_front();
                }
            }
        }
    }

    pub(crate) fn of(&self, id: &AdapterId) -> Option<Vec<u64>> {
        self.seconds
            .get(id)
            .map(|seconds| seconds.iter().copied().collect())
    }
}
