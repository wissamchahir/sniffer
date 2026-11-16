use std::time::{Duration, SystemTime};

use crate::storage::PeerHistory;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    pub rejoins: u64,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub last_rejoin: Option<SystemTime>,
    pub stayed: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overview {
    pub last_session: Option<Times>,
    pub all_time: Option<Times>,
}

impl Times {
    pub(crate) fn of_joins(
        joins: impl IntoIterator<Item = (SystemTime, SystemTime)>,
    ) -> Option<Self> {
        let mut join_iterator = joins.into_iter();
        let (first, last) = join_iterator.next()?;
        let mut times = Self {
            rejoins: 0,
            first_seen: first,
            last_seen: last,
            last_rejoin: None,
            stayed: last.duration_since(first).unwrap_or_default(),
        };
        let mut latest_first = first;
        for (join_first, join_last) in join_iterator {
            times.rejoins = times.rejoins.saturating_add(1);
            times.first_seen = times.first_seen.min(join_first);
            times.last_seen = times.last_seen.max(join_last);
            times.stayed = times
                .stayed
                .saturating_add(join_last.duration_since(join_first).unwrap_or_default());
            latest_first = latest_first.max(join_first);
            times.last_rejoin = Some(latest_first);
        }
        Some(times)
    }
}

impl Overview {
    #[must_use]
    pub fn of_history(history: &PeerHistory) -> Self {
        Self {
            last_session: history.latest_session(),
            all_time: Some(Times {
                rejoins: history.summary.rejoins(),
                first_seen: history.summary.first_seen,
                last_seen: history.summary.last_seen,
                last_rejoin: history.last_rejoin(),
                stayed: history.stayed(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use super::{Overview, Times};
    use crate::storage::{PeerHistory, PeerSummary, SeenCounts};

    #[test]
    fn a_history_without_joins_has_no_session_side() {
        let first = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let last = first + Duration::from_secs(100);
        let history = PeerHistory {
            summary: PeerSummary {
                address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                first_seen: first,
                last_seen: last,
                sniffs: 2,
                join_count: 3,
                seen: SeenCounts::default(),
            },
            joins: Vec::new(),
        };
        assert_eq!(
            Overview::of_history(&history),
            Overview {
                last_session: None,
                all_time: Some(Times {
                    rejoins: 1,
                    first_seen: first,
                    last_seen: last,
                    last_rejoin: None,
                    stayed: Duration::ZERO,
                }),
            }
        );
    }
}
