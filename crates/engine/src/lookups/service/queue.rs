use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::hosts::Hosts;
use crate::http::{HostName, HttpsAddress};
use crate::lookups::Bootstrap;
use crate::retry;
use crate::service::Moment;

#[derive(Debug)]
pub(super) struct Waiting {
    pub(super) address: IpAddr,
    not_before: Instant,
    host: Option<HostName>,
}

impl Waiting {
    fn new(address: IpAddr, not_before: Instant, host: Option<HostName>) -> Self {
        Self {
            address,
            not_before,
            host,
        }
    }

    pub(super) fn due(&self, bootstrap: &Bootstrap, hosts: &Hosts) -> Instant {
        let stored = self.host.as_ref().and_then(|host| hosts.until(host));
        let started = bootstrap
            .base(self.address)
            .map(HttpsAddress::host)
            .and_then(|host| hosts.until(host));
        stored
            .max(started)
            .map_or(self.not_before, |until| until.max(self.not_before))
    }
}

#[derive(Debug, Default)]
pub(super) struct Queue {
    waiting: VecDeque<Waiting>,
    failures: HashMap<IpAddr, u32>,
}

impl Queue {
    pub(super) fn add(&mut self, address: IpAddr, not_before: Instant, host: Option<HostName>) {
        self.waiting
            .push_back(Waiting::new(address, not_before, host));
    }

    pub(super) fn add_first(
        &mut self,
        address: IpAddr,
        not_before: Instant,
        host: Option<HostName>,
    ) {
        self.waiting
            .push_front(Waiting::new(address, not_before, host));
    }

    pub(super) fn due(&mut self, now: Moment) -> Option<Waiting> {
        self.take_where(|waiting| waiting.not_before <= now.instant)
    }

    pub(super) fn take_where(
        &mut self,
        is_wanted: impl FnMut(&Waiting) -> bool,
    ) -> Option<Waiting> {
        let position = self.waiting.iter().position(is_wanted)?;
        self.waiting.remove(position)
    }

    pub(super) fn fail(&mut self, address: IpAddr) {
        let failures = self.failures.entry(address).or_insert(0);
        *failures = failures.saturating_add(1);
    }

    pub(super) fn retry_delay(&self, address: IpAddr) -> Duration {
        retry::delay(self.failures.get(&address).copied().unwrap_or_default())
    }

    pub(super) fn succeed(&mut self, address: IpAddr) {
        self.failures.remove(&address);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    pub(super) fn each(&self) -> impl Iterator<Item = &Waiting> {
        self.waiting.iter()
    }

    pub(super) fn next_time(&self) -> Option<Instant> {
        self.waiting.iter().map(|waiting| waiting.not_before).min()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Queue;
    use crate::lookups::service::tests::{CONSOLE, GOOGLE};
    use crate::test_support;

    #[test]
    fn keeps_waiting_addresses_in_the_order_they_become_due() {
        let now = test_support::moment();
        let mut queue = Queue::default();
        assert!(queue.is_empty());
        assert_eq!(queue.next_time(), None);
        queue.add(GOOGLE, now.instant + Duration::from_mins(1), None);
        queue.add_first(CONSOLE, now.instant, None);
        assert_eq!(queue.next_time(), Some(now.instant));
        assert_eq!(queue.due(now).map(|waiting| waiting.address), Some(CONSOLE));
        assert_eq!(queue.due(now).map(|waiting| waiting.address), None);
        assert!(!queue.is_empty());
        assert_eq!(
            queue
                .each()
                .map(|waiting| waiting.address)
                .collect::<Vec<_>>(),
            [GOOGLE]
        );
    }

    #[test]
    fn keeps_a_failure_streak_for_each_address_until_it_succeeds() {
        let mut queue = Queue::default();
        queue.fail(GOOGLE);
        assert_eq!(queue.retry_delay(GOOGLE), Duration::from_mins(1));
        queue.fail(GOOGLE);
        assert_eq!(queue.retry_delay(GOOGLE), Duration::from_mins(2));
        queue.fail(CONSOLE);
        assert_eq!(queue.retry_delay(CONSOLE), Duration::from_mins(1));
        queue.succeed(GOOGLE);
        queue.fail(GOOGLE);
        assert_eq!(queue.retry_delay(GOOGLE), Duration::from_mins(1));
    }
}
