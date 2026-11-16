use std::net::IpAddr;
use std::time::Duration;

use super::super::hostname::Family;
use super::super::registry::{Fetch, Job, spacing};
use super::super::{Host, LookupFailure, Pending, Registration, Settled};
use super::{Fetching, LookupService};
use crate::http::{FetchError, HostName, NOT_FOUND, TOO_MANY_REQUESTS};
use crate::json;
use crate::lookups::Bootstrap;
use crate::service::Moment;

impl LookupService {
    pub(super) fn fetch_next(&mut self, now: Moment) {
        if !self.link.can_download() || self.fetching != Fetching::Idle {
            return;
        }
        let missing = self.registrations.each().find_map(|waiting| {
            let family = Family::of(waiting.address);
            let is_due = self.bootstrap_retries.get(&family).is_none_or(|retry| {
                retry
                    .not_before
                    .is_none_or(|not_before| not_before <= now.instant)
            });
            (self.bootstrap_missing.contains(&family) && is_due).then_some(family)
        });
        let job = match missing {
            Some(family) => Job::bootstrap(family),
            None if self.registrations.is_empty() => None,
            None => self.next_registration(now),
        };
        let Some(job) = job else {
            return;
        };
        let peer = job.peer();
        let host = self.hosts.of(job.host());
        let is_sent = self
            .courier
            .as_ref()
            .is_ok_and(|courier| courier.has_sent(job, self.mailbox.errand()));
        if is_sent && let Some(address) = peer {
            self.lookups.update(|lookups| {
                lookups.work_registration(address, Pending::InFlight { host });
            });
        }
        if is_sent {
            self.fetching = Fetching::Sent {
                has_link_changed: false,
            };
        }
    }

    fn next_registration(&mut self, now: Moment) -> Option<Job> {
        loop {
            let waiting = self.registrations.take_where(|waiting| {
                !self
                    .bootstrap_missing
                    .contains(&Family::of(waiting.address))
                    && waiting.due(&self.bootstrap, &self.hosts) <= now.instant
            })?;
            let address = waiting.address;
            let job = self
                .bootstrap
                .base(address)
                .and_then(|base| Job::registration(base, address));
            if let Some(job) = job {
                return Some(job);
            }
            let reason = match self.bootstrap.refusal(address) {
                Some(refusal) => LookupFailure::BootstrapRefused(refusal),
                None => LookupFailure::NoRegistry,
            };
            self.fail_registration(address, reason);
        }
    }

    pub(super) fn fetched(&mut self, fetch: Fetch, now: Moment) {
        let has_link_changed = self.fetching
            == Fetching::Sent {
                has_link_changed: true,
            };
        self.fetching = Fetching::Idle;
        match &fetch.job {
            Job::Bootstrap { family, .. } => {
                self.bootstrap_fetched(*family, fetch.outcome, now, has_link_changed);
            }
            Job::Registration { peer, .. } => {
                let address = *peer;
                let first_host = fetch.job.host();
                if first_host != &fetch.final_host {
                    self.host_answered(first_host, now);
                }
                self.registration_fetched(
                    address,
                    &fetch.final_host,
                    fetch.outcome,
                    now,
                    has_link_changed,
                );
            }
        }
        self.fetch_next(now);
    }

    fn bootstrap_fetched(
        &mut self,
        family: Family,
        outcome: Result<Vec<u8>, FetchError>,
        now: Moment,
        has_link_changed: bool,
    ) {
        let read = outcome
            .as_ref()
            .ok()
            .and_then(|bytes| json::parse(bytes))
            .and_then(|file| Bootstrap::read(&file));
        if let Some(bootstrap) = read {
            self.bootstrap.merge(bootstrap);
            self.bootstrap_missing.retain(|missing| *missing != family);
            self.bootstrap_retries.remove(&family);
            return;
        }
        if !self.link.can_download() || has_link_changed {
            return;
        }
        let wait = match &outcome {
            Err(FetchError::Status { wait, .. }) => *wait,
            _ => None,
        };
        let attempt = self.bootstrap_retries.entry(family).or_default();
        attempt.missed(now, wait);
        let reason = match outcome {
            Ok(_) => LookupFailure::BootstrapUnreadable,
            Err(error) => LookupFailure::from(error),
        };
        let waiting: Vec<IpAddr> = self
            .registrations
            .each()
            .map(|waiting| waiting.address)
            .filter(|address| Family::of(*address) == family)
            .collect();
        for address in waiting {
            self.retry_registration(address, None, reason.clone());
        }
    }

    fn registration_fetched(
        &mut self,
        address: IpAddr,
        host: &HostName,
        outcome: Result<Vec<u8>, FetchError>,
        now: Moment,
        has_link_changed: bool,
    ) {
        match outcome {
            Ok(bytes) => {
                self.host_answered(host, now);
                self.registration_answer(address, host, &bytes, now);
            }
            Err(FetchError::Status {
                code: NOT_FOUND, ..
            }) => {
                self.host_answered(host, now);
                self.keep_registration(address, Settled::Nothing, now);
            }
            Err(FetchError::Status { code, wait })
                if code == TOO_MANY_REQUESTS || wait.is_some() =>
            {
                self.registration_refused(address, host, code, wait, now);
            }
            Err(_) if !self.link.can_download() || has_link_changed => {
                self.waiting_again(address, now);
            }
            Err(error) => {
                self.registration_failed(address, host, LookupFailure::from(error), now);
            }
        }
    }

    fn host_answered(&mut self, host: &HostName, now: Moment) {
        self.hosts.answered(host, spacing(host), now);
        self.show_host(host);
    }

    fn registration_answer(&mut self, address: IpAddr, host: &HostName, bytes: &[u8], now: Moment) {
        match json::parse(bytes).and_then(|answer| Registration::read(&answer, address)) {
            Some(registration) => {
                self.registrations.succeed(address);
                self.keep_registration(address, Settled::Found(registration), now);
            }
            None => {
                self.registration_failed(address, host, LookupFailure::AnswerUnreadable, now);
            }
        }
    }

    fn registration_refused(
        &mut self,
        address: IpAddr,
        host: &HostName,
        code: u16,
        wait: Option<Duration>,
        now: Moment,
    ) {
        self.hosts.refused(host, wait, spacing(host), now);
        self.registrations
            .add_first(address, now.instant, Some(host.clone()));
        self.show_host(host);
        self.retry_registration(address, Some(host), LookupFailure::Status(code));
    }

    fn keep_registration(
        &mut self,
        address: IpAddr,
        registration: Settled<Registration>,
        now: Moment,
    ) {
        if let Some(kept) = &mut self.kept {
            kept.keep_registration(address, &registration, now.wall);
        }
        let problem = self.kept_problem();
        self.lookups.update(|lookups| {
            lookups.settle_registration(address, registration, now.wall);
            lookups.set_problem(problem);
        });
    }

    fn waiting_again(&mut self, address: IpAddr, now: Moment) {
        self.registrations.add_first(address, now.instant, None);
        let host = self.host_state(address);
        self.lookups.update(|lookups| {
            lookups.work_registration(address, Pending::Queued { host });
        });
    }

    fn registration_failed(
        &mut self,
        address: IpAddr,
        host: &HostName,
        reason: LookupFailure,
        now: Moment,
    ) {
        let delay = self.registrations.failed(address);
        self.registrations
            .add(address, now.instant + delay, Some(host.clone()));
        self.retry_registration(address, Some(host), reason);
    }

    pub(super) fn fail_registration(&mut self, address: IpAddr, reason: LookupFailure) {
        self.lookups
            .update(|lookups| lookups.fail_registration(address, reason));
    }

    fn retry_registration(
        &mut self,
        address: IpAddr,
        host: Option<&HostName>,
        reason: LookupFailure,
    ) {
        let host = host.map_or_else(|| self.host_state(address), |host| self.hosts.of(host));
        self.lookups.update(|lookups| {
            lookups.work_registration(address, Pending::Retrying { reason, host });
        });
    }

    fn host_state(&self, address: IpAddr) -> Host {
        self.bootstrap
            .base(address)
            .map_or(Host::Open, |base| self.hosts.of(base.host()))
    }

    pub(super) fn show_host(&mut self, host: &HostName) {
        let state = self.hosts.of(host);
        let waiting: Vec<IpAddr> = self
            .registrations
            .each()
            .map(|waiting| waiting.address)
            .filter(|address| {
                self.bootstrap
                    .base(*address)
                    .is_some_and(|base| base.host() == host)
            })
            .collect();
        if waiting.is_empty() {
            return;
        }
        self.lookups.update(|lookups| {
            for address in waiting {
                lookups.show_host(address, state);
            }
        });
    }
}

#[cfg(test)]
mod tests;
