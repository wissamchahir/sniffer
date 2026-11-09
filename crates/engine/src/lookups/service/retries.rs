use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::retry;
use crate::service::Moment;

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct BootstrapRetry {
    failures: u32,
    pub(super) not_before: Option<Instant>,
}

impl BootstrapRetry {
    pub(super) fn missed(&mut self, now: Moment, asked: Option<Duration>) {
        self.failures = self.failures.saturating_add(1);
        self.not_before = Some(not_before(now.instant, retry::delay(self.failures), asked));
    }
}

#[derive(Default)]
pub(super) struct Retries {
    failures: HashMap<IpAddr, u32>,
}

impl Retries {
    pub(super) fn failed(&mut self, address: IpAddr) -> Duration {
        let failures = self.failures.entry(address).or_insert(0);
        *failures = failures.saturating_add(1);
        retry::delay(*failures)
    }

    pub(super) fn succeeded(&mut self, address: IpAddr) {
        self.failures.remove(&address);
    }
}

fn not_before(now: Instant, ours: Duration, asked: Option<Duration>) -> Instant {
    let ours = now.checked_add(ours).unwrap_or(now);
    asked
        .and_then(|asked| now.checked_add(asked))
        .map_or(ours, |asked| asked.max(ours))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant, SystemTime};

    use super::{BootstrapRetry, Retries, not_before};
    use crate::service::Moment;

    const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const CONSOLE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 137, 2));

    #[test]
    fn retries_after_one_minute_doubling_up_to_six_hours() {
        let minutes: Vec<u64> = [1, 2, 3, 9, 10, 40]
            .map(|failures| crate::retry::delay(failures).as_secs() / 60)
            .to_vec();
        assert_eq!(minutes, [1, 2, 4, 256, 360, 360]);
    }

    #[test]
    fn keeps_a_failure_streak_for_each_address_until_it_succeeds() {
        let mut retries = Retries::default();
        assert_eq!(retries.failed(GOOGLE), Duration::from_mins(1));
        assert_eq!(retries.failed(GOOGLE), Duration::from_mins(2));
        assert_eq!(retries.failed(CONSOLE), Duration::from_mins(1));
        retries.succeeded(GOOGLE);
        assert_eq!(retries.failed(GOOGLE), Duration::from_mins(1));
    }

    #[test]
    fn waits_for_the_later_of_its_own_backoff_and_the_server() {
        let now = Instant::now();
        let minute = Duration::from_mins(1);
        let hour = Duration::from_hours(1);
        assert_eq!(not_before(now, minute, None), now + minute);
        assert_eq!(not_before(now, minute, Some(Duration::ZERO)), now + minute);
        assert_eq!(not_before(now, minute, Some(hour)), now + hour);
        assert_eq!(not_before(now, minute, Some(Duration::MAX)), now + minute);
    }

    #[test]
    fn waits_before_a_bootstrap_retry_by_the_same_backoff() {
        let now = Moment {
            instant: Instant::now(),
            wall: SystemTime::UNIX_EPOCH,
        };
        let mut retry = BootstrapRetry::default();
        retry.missed(now, None);
        assert_eq!(retry.not_before, Some(now.instant + Duration::from_mins(1)));
        retry.missed(now, Some(Duration::from_hours(1)));
        assert_eq!(
            retry.not_before,
            Some(now.instant + Duration::from_hours(1))
        );
    }
}
