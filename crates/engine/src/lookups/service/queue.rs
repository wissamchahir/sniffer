use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::hosts::Hosts;
use super::retries::Retries;
use crate::http::{HostName, HttpsAddress};
use crate::lookups::Bootstrap;
use crate::service::Moment;

pub(super) struct Waiting {
    pub(super) address: IpAddr,
    not_before: Instant,
    host: Option<HostName>,
}

impl Waiting {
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

#[derive(Default)]
pub(super) struct Queue {
    waiting: VecDeque<Waiting>,
    retries: Retries,
}

impl Queue {
    pub(super) fn add(&mut self, address: IpAddr, not_before: Instant, host: Option<HostName>) {
        self.waiting.push_back(Waiting {
            address,
            not_before,
            host,
        });
    }

    pub(super) fn add_first(
        &mut self,
        address: IpAddr,
        not_before: Instant,
        host: Option<HostName>,
    ) {
        self.waiting.push_front(Waiting {
            address,
            not_before,
            host,
        });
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

    pub(super) fn failed(&mut self, address: IpAddr) -> Duration {
        self.retries.failed(address)
    }

    pub(super) fn succeed(&mut self, address: IpAddr) {
        self.retries.succeeded(address);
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
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use super::Queue;

    const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const CONSOLE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 137, 2));

    #[test]
    fn keeps_waiting_addresses_in_the_order_they_become_due() {
        let now = crate::test_support::moment();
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
}
