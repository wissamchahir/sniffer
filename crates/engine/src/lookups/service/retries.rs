use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::super::hostname::Family;
use crate::retry;
use crate::service::Moment;

#[derive(Clone, Copy, Debug, Default)]
struct BootstrapRetry {
    failures: u32,
    not_before: Option<Instant>,
}

#[derive(Debug)]
pub(super) struct MissingBootstraps(HashMap<Family, BootstrapRetry>);

impl Default for MissingBootstraps {
    fn default() -> Self {
        Self(HashMap::from([
            (Family::Ipv4, BootstrapRetry::default()),
            (Family::Ipv6, BootstrapRetry::default()),
        ]))
    }
}

impl MissingBootstraps {
    pub(super) fn is_missing(&self, address: IpAddr) -> bool {
        self.0.contains_key(&Family::of(address))
    }

    pub(super) fn due(&self, address: IpAddr, now: Instant) -> Option<Family> {
        let family = Family::of(address);
        self.0
            .get(&family)
            .filter(|retry| retry.not_before.is_none_or(|not_before| not_before <= now))
            .map(|_| family)
    }

    pub(super) fn next_try(&self, address: IpAddr) -> Option<Instant> {
        self.0
            .get(&Family::of(address))
            .and_then(|retry| retry.not_before)
    }

    pub(super) fn found(&mut self, family: Family) {
        self.0.remove(&family);
    }

    pub(super) fn missed(&mut self, family: Family, now: Moment, asked: Option<Duration>) {
        if let Some(retry) = self.0.get_mut(&family) {
            retry.missed(now, asked);
        }
    }
}

impl BootstrapRetry {
    fn missed(&mut self, now: Moment, asked: Option<Duration>) {
        self.failures = self.failures.saturating_add(1);
        self.not_before = Some(retry::not_before(
            now.instant,
            retry::delay(self.failures),
            asked,
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use super::super::super::hostname::Family;
    use super::MissingBootstraps;
    use crate::retry;
    use crate::test_support;

    const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const GOOGLE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

    #[test]
    fn retries_after_one_minute_doubling_up_to_six_hours() {
        let minutes: Vec<u64> = [1, 2, 3, 9, 10, 40]
            .map(|failures| retry::delay(failures).as_secs() / 60)
            .to_vec();
        assert_eq!(minutes, [1, 2, 4, 256, 360, 360]);
    }

    #[test]
    fn waits_before_a_bootstrap_retry_by_the_same_backoff() {
        let now = test_support::moment();
        let mut missing = MissingBootstraps::default();
        assert_eq!(missing.due(GOOGLE, now.instant), Some(Family::Ipv4));
        assert_eq!(missing.next_try(GOOGLE), None);
        missing.missed(Family::Ipv4, now, None);
        let minute = now.instant + Duration::from_mins(1);
        assert_eq!(missing.next_try(GOOGLE), Some(minute));
        assert_eq!(missing.due(GOOGLE, now.instant), None);
        assert_eq!(missing.due(GOOGLE, minute), Some(Family::Ipv4));
        missing.missed(Family::Ipv4, now, Some(Duration::from_hours(1)));
        assert_eq!(
            missing.next_try(GOOGLE),
            Some(now.instant + Duration::from_hours(1))
        );
        assert_eq!(missing.due(GOOGLE_V6, now.instant), Some(Family::Ipv6));
    }

    #[test]
    fn stops_asking_for_a_bootstrap_once_found() {
        let now = test_support::moment();
        let mut missing = MissingBootstraps::default();
        missing.found(Family::Ipv4);
        missing.missed(Family::Ipv4, now, None);
        assert!(!missing.is_missing(GOOGLE));
        assert_eq!(missing.due(GOOGLE, now.instant), None);
        assert_eq!(missing.next_try(GOOGLE), None);
        assert!(missing.is_missing(GOOGLE_V6));
    }
}
