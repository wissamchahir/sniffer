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
mod tests {
    use crate::http::Unreached;
    use std::time::{Duration, Instant};

    use super::super::tests::{
        ARIN, Fake, GOOGLE, IANA, IANA_V6, bootstrap, ipv4, ipv6, organization, run,
    };
    use crate::connectivity::Reach;
    use crate::http::AddressError;
    use crate::lookups::registry::LACNIC_SPACING;
    use crate::lookups::{
        Answers, Command, Host, Lookup, LookupFailure, Pending, ResolvedHostname, ScriptedLookups,
    };
    use crate::message::Message;
    use crate::test_support::ManualClock;
    use crate::test_support::{Scratch, until};

    fn is_retrying(answers: &Answers, reason: &LookupFailure) -> bool {
        matches!(
            &answers.registration,
            Lookup::Pending(Pending::Retrying { reason: found, .. }) if found == reason
        )
    }

    #[test]
    fn finds_each_peer_registration_once_through_the_bootstrap() {
        let fake = Fake::default();
        bootstrap(&fake);
        fake.serve(
            ARIN,
            200,
            include_bytes!("../../../samples/rdap-arin-8.8.8.8.json"),
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        running.peers.has_delivered(GOOGLE);
        running.peers.has_delivered(GOOGLE);
        assert!(running.has_settled(GOOGLE, |answers| organization(answers)
            == Some("Google LLC")));
        assert_eq!(fake.fetched(), [IANA, ARIN]);
    }

    #[test]
    fn asks_each_peer_for_its_own_registration() {
        let fake = Fake::default();
        bootstrap(&fake);
        let answer = include_bytes!("../../../samples/rdap-arin-8.8.8.8.json");
        fake.serve(ARIN, 200, answer);
        let neighbour = ipv4([8, 8, 8, 9]);
        let neighbour_url = "https://rdap.arin.net/registry/ip/8.8.8.9";
        fake.serve(neighbour_url, 200, answer);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        running.peers.has_delivered(GOOGLE);
        running.peers.has_delivered(neighbour);
        assert!(running.has_settled(GOOGLE, |answers| organization(answers)
            == Some("Google LLC")));
        assert!(
            running.has_settled(neighbour, |answers| organization(answers)
                == Some("Google LLC"))
        );
        assert_eq!(fake.fetched(), [IANA, ARIN, neighbour_url]);
    }

    #[test]
    fn a_parent_range_fetched_first_does_not_answer_for_a_more_specific_registration() {
        let fake = Fake::default();
        bootstrap(&fake);
        let parent_peer = ipv4([8, 1, 2, 3]);
        let child_peer = ipv4([8, 2, 0, 9]);
        fake.serve(
            "https://rdap.arin.net/registry/ip/8.1.2.3",
            200,
            br#"{"startAddress":"8.0.0.0","endAddress":"8.8.3.255","name":"LVLT-ORG-8-8","type":"DIRECT ALLOCATION","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Level 3 Parent, LLC"],["kind",{},"text","org"]]]}]}"#,
        );
        fake.serve(
            "https://rdap.arin.net/registry/ip/8.2.0.9",
            200,
            br#"{"startAddress":"8.2.0.0","endAddress":"8.2.0.255","name":"CUSTOMER-NET","type":"REASSIGNED","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Example Customer Inc"],["kind",{},"text","org"]]]}]}"#,
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(parent_peer)));
        assert!(
            running.has_settled(parent_peer, |answers| organization(answers)
                == Some("Level 3 Parent, LLC"))
        );
        assert!(running.handle.has_sent(Command::look_up(child_peer)));
        let is_child_settled = running.has_settled(child_peer, |answers| {
            organization(answers) == Some("Example Customer Inc")
        });
        let child_registration = running
            .handle
            .read(|lookups| lookups.answers(child_peer))
            .map(|answers| answers.registration);
        let fetched = fake.fetched();
        assert!(
            is_child_settled,
            "{child_registration:?} after fetching {fetched:?}"
        );
    }

    #[test]
    fn keeps_looking_up_ipv4_while_an_ipv6_bootstrap_waits() {
        let fake = Fake::default();
        bootstrap(&fake);
        fake.serve(IANA_V6, 503, b"");
        let registration = "https://rdap.arin.net/registry/ip/8.8.4.4";
        fake.serve(
            registration,
            200,
            br#"{"startAddress":"8.8.4.0","endAddress":"8.8.4.255","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Example LLC"],["kind",{},"text","org"]]]}]}"#,
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        let waiting = ipv6("2001:4860::1");
        let peer = ipv4([8, 8, 4, 4]);
        assert!(running.handle.has_sent(Command::look_up(waiting)));
        assert!(running.handle.has_sent(Command::look_up(peer)));
        assert!(running.has_settled(peer, |answers| organization(answers) == Some("Example LLC")));
        assert!(running.has_settled(waiting, |answers| is_retrying(
            answers,
            &LookupFailure::Status(503)
        )));
        assert_eq!(fake.fetched(), [IANA_V6, IANA, registration]);
    }

    #[test]
    fn asks_again_for_a_neighbour_after_a_restart() {
        let scratch = Scratch::new();
        let answer = include_bytes!("../../../samples/rdap-arin-8.8.8.8.json");
        let first = Fake {
            shelf_root: Some(scratch.path().to_path_buf()),
            ..Fake::default()
        };
        bootstrap(&first);
        first.serve(ARIN, 200, answer);
        let running = run(&first);
        first.set_reach(Reach::Internet);
        running.peers.has_delivered(GOOGLE);
        assert!(running.has_settled(GOOGLE, |answers| organization(answers)
            == Some("Google LLC")));
        let neighbour = ipv4([8, 8, 8, 9]);
        let neighbour_url = "https://rdap.arin.net/registry/ip/8.8.8.9";
        let again = Fake {
            shelf_root: Some(scratch.path().to_path_buf()),
            ..Fake::default()
        };
        bootstrap(&again);
        again.serve(neighbour_url, 200, answer);
        let running = run(&again);
        again.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(neighbour)));
        assert!(
            running.has_settled(neighbour, |answers| organization(answers)
                == Some("Google LLC"))
        );
        assert_eq!(again.fetched(), [IANA, neighbour_url]);
    }

    #[test]
    fn carries_on_when_a_fetch_thread_stops_mid_lookup() {
        let second = ipv4([8, 8, 4, 4]);
        let fake = Fake::default();
        fake.network.pages().panics_on(ARIN);
        bootstrap(&fake);
        fake.serve(
            "https://rdap.arin.net/registry/ip/8.8.4.4",
            200,
            br#"{"startAddress":"8.8.4.0","endAddress":"8.8.4.255","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Example LLC"],["kind",{},"text","org"]]]}]}"#,
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.handle.has_sent(Command::look_up(second)));
        assert!(running.has_settled(second, |answers| organization(answers)
            == Some("Example LLC")));
        let pending = running
            .handle
            .read(|lookups| lookups.answers(GOOGLE))
            .map(|answers| answers.registration);
        assert!(matches!(
            pending,
            Some(Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Lost,
                ..
            }))
        ));
    }

    #[test]
    fn says_nothing_for_an_unregistered_address_and_why_others_failed() {
        let fake = Fake::default();
        bootstrap(&fake);
        let unregistered = ipv4([8, 8, 4, 4]);
        let unlisted = ipv4([1, 1, 1, 1]);
        fake.serve("https://rdap.arin.net/registry/ip/8.8.4.4", 404, b"");
        fake.serve(ARIN, 200, b"garbled");
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        for address in [unregistered, unlisted, GOOGLE] {
            assert!(running.handle.has_sent(Command::look_up(address)));
        }
        assert!(
            running.has_settled(unregistered, |answers| answers.registration
                == Lookup::Nothing)
        );
        assert!(running.has_settled(unlisted, |answers| answers.registration
            == Lookup::Failed(LookupFailure::NoRegistry)));
        assert!(running.has_settled(GOOGLE, |answers| is_retrying(
            answers,
            &LookupFailure::AnswerUnreadable
        )));
    }

    #[test]
    fn says_when_iana_names_a_registry_base_sniffer_refuses() {
        let fake = Fake::default();
        fake.serve(
            IANA,
            200,
            br#"{"services":[[["8.0.0.0/8"],["https:\/\/rdap.example.net\/8.8.8.8\/"]],[["193.0.0.0/8"],["https:\/\/rdap.db.ripe.net\/"]]]}"#,
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.has_settled(GOOGLE, |answers| !matches!(
            &answers.registration,
            Lookup::Pending(Pending::Queued { .. })
        )));
        let answers = running
            .handle
            .read(|lookups| lookups.answers(GOOGLE))
            .expect("an answer");
        assert_eq!(
            answers.registration,
            Lookup::Failed(LookupFailure::BootstrapRefused(
                AddressError::CarriesAPublicAddress
            ))
        );
        assert_eq!(fake.fetched(), [IANA]);
    }

    #[test]
    fn says_where_a_queued_lookup_waits_when_its_registry_refuses() {
        let fake = Fake::default();
        bootstrap(&fake);
        let refused = ipv4([8, 8, 8, 8]);
        let other = ipv4([8, 8, 4, 4]);
        fake.serve_with_wait(ARIN, 503, b"", Some("90"));
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(refused)));
        assert!(running.has_settled(refused, |answers| matches!(
            &answers.registration,
            Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Status(503),
                host: Host::Refused { count: 1, .. },
            })
        )));
        assert!(running.handle.has_sent(Command::look_up(other)));
        assert!(running.has_settled(other, |answers| matches!(
            &answers.registration,
            Lookup::Pending(Pending::Queued {
                host: Host::Refused { count: 1, .. },
            })
        )));
    }

    #[test]
    fn holds_a_registry_after_a_503_that_names_a_wait() {
        let fake = Fake::default();
        bootstrap(&fake);
        let refused = ipv4([8, 8, 8, 8]);
        let other = ipv4([8, 8, 4, 4]);
        fake.serve_with_wait(ARIN, 503, b"", Some("90"));
        let before = Instant::now();
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(refused)));
        assert!(running.has_settled(refused, |answers| matches!(
            &answers.registration,
            Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Status(503),
                host: Host::Refused { count: 1, until },
            }) if *until >= before + Duration::from_secs(80)
                && *until <= before + Duration::from_secs(100)
        )));
        assert_eq!(fake.fetched(), [IANA, ARIN]);
        assert!(running.handle.has_sent(Command::look_up(other)));
        assert!(running.has_settled(other, |answers| matches!(
            &answers.registration,
            Lookup::Pending(Pending::Queued { .. })
        )));
        assert_eq!(fake.fetched(), [IANA, ARIN]);
    }

    #[test]
    fn reads_a_wait_that_the_bootstrap_names() {
        let fake = Fake::default();
        fake.serve_with_wait(IANA, 503, b"", Some("90"));
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.has_settled(GOOGLE, |answers| is_retrying(
            answers,
            &LookupFailure::Status(503)
        )));
        assert_eq!(fake.fetched(), [IANA]);
    }

    #[test]
    fn waits_out_a_refusal_and_reports_a_bootstrap_it_cannot_read() {
        let fake = Fake::default();
        bootstrap(&fake);
        let ripe = ipv4([193, 0, 6, 139]);
        fake.serve("https://rdap.db.ripe.net/ip/193.0.6.139", 429, b"");
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(ripe)));
        assert!(running.has_settled(ripe, |answers| is_retrying(
            answers,
            &LookupFailure::Status(429)
        )));
        assert_eq!(
            fake.fetched(),
            [IANA, "https://rdap.db.ripe.net/ip/193.0.6.139"]
        );
        let broken = Fake::default();
        broken.serve(IANA, 200, b"not json");
        let running = run(&broken);
        broken.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.has_settled(GOOGLE, |answers| is_retrying(
            answers,
            &LookupFailure::BootstrapUnreadable
        )));
    }

    #[test]
    fn spaces_two_lacnic_lookups_six_seconds_apart() {
        let clock = ManualClock::default();
        let fake = Fake::on(clock.clock());
        fake.serve(
            IANA,
            200,
            br#"{"services":[[["200.0.0.0/8"],["https:\/\/rdap.lacnic.net\/rdap\/"]]]}"#,
        );
        let first = ipv4([200, 3, 14, 10]);
        let second = ipv4([200, 160, 2, 3]);
        fake.serve("https://rdap.lacnic.net/rdap/ip/200.3.14.10", 404, b"");
        fake.serve("https://rdap.lacnic.net/rdap/ip/200.160.2.3", 404, b"");
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(first)));
        assert!(running.handle.has_sent(Command::look_up(second)));
        assert!(running.has_settled(first, |answers| answers.registration == Lookup::Nothing));
        assert!(running.has_settled(second, |answers| matches!(
            &answers.registration,
            Lookup::Pending(Pending::Queued {
                host: Host::Spaced { .. },
            })
        )));
        clock.advance(LACNIC_SPACING);
        assert!(running.handle.has_flushed());
        assert!(until(&running.changes, || {
            running.handle.read(|lookups| {
                lookups
                    .answers(second)
                    .is_some_and(|answers| answers.registration == Lookup::Nothing)
            })
        }));
        let asked_at = |name: &str| {
            fake.fetched_at()
                .into_iter()
                .find(|(address, _)| address.ends_with(name))
                .map(|(_, at)| at)
                .expect("the registry was asked")
        };
        let gap = asked_at("ip/200.160.2.3")
            .checked_duration_since(asked_at("ip/200.3.14.10"))
            .expect("the second lookup came after the first");
        assert_eq!(gap, LACNIC_SPACING);
    }

    #[test]
    fn pauses_the_host_a_redirect_ends_at_not_the_one_it_started_from() {
        let fake = Fake::default();
        bootstrap(&fake);
        let redirected = ipv4([8, 8, 8, 8]);
        let ripe = ipv4([193, 0, 6, 139]);
        let arin = ipv4([8, 8, 4, 4]);
        let arin_page = "https://rdap.arin.net/registry/ip/8.8.8.8";
        let ripe_page = "https://rdap.db.ripe.net/ip/8.8.8.8";
        let other_arin_page = "https://rdap.arin.net/registry/ip/8.8.4.4";
        fake.serve_redirecting(arin_page, ripe_page);
        fake.serve(ripe_page, 429, b"");
        fake.serve(other_arin_page, 404, b"");
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        for address in [redirected, ripe] {
            assert!(running.handle.has_sent(Command::look_up(address)));
        }
        assert!(running.has_settled(redirected, |answers| matches!(
            &answers.registration,
            Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Status(429),
                host: Host::Refused { count: 1, .. },
            })
        )));
        assert!(running.has_settled(ripe, |answers| matches!(
            &answers.registration,
            Lookup::Pending(Pending::Queued {
                host: Host::Refused { count: 1, .. },
            })
        )));
        assert!(running.handle.has_sent(Command::look_up(arin)));
        assert!(running.has_settled(arin, |answers| answers.registration == Lookup::Nothing));
        assert_eq!(fake.fetched(), [IANA, arin_page, other_arin_page]);
    }

    #[test]
    fn spaces_the_host_a_redirect_ends_at_not_the_one_it_started_from() {
        let fake = Fake::default();
        fake.serve(
            IANA,
            200,
            br#"{"services":[[["8.0.0.0/8"],["https:\/\/rdap.arin.net\/registry\/"]],[["200.0.0.0/8"],["https:\/\/rdap.lacnic.net\/rdap\/"]]]}"#,
        );
        let redirected = ipv4([8, 8, 8, 8]);
        let lacnic = ipv4([200, 3, 14, 10]);
        let arin_page = "https://rdap.arin.net/registry/ip/8.8.8.8";
        let lacnic_page = "https://rdap.lacnic.net/rdap/ip/8.8.8.8";
        fake.serve_redirecting(arin_page, lacnic_page);
        fake.serve(lacnic_page, 404, b"");
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(redirected)));
        assert!(
            running.has_settled(redirected, |answers| answers.registration
                == Lookup::Nothing)
        );
        assert!(running.handle.has_sent(Command::look_up(lacnic)));
        assert!(running.has_settled(lacnic, |answers| matches!(
            &answers.registration,
            Lookup::Pending(Pending::Queued {
                host: Host::Spaced { .. },
            })
        )));
        assert_eq!(fake.fetched(), [IANA, arin_page]);
    }

    #[test]
    fn spaces_the_host_first_asked_when_it_redirects_elsewhere() {
        let fake = Fake::default();
        fake.serve(
            IANA,
            200,
            br#"{"services":[[["8.0.0.0/8"],["https:\/\/rdap.arin.net\/registry\/"]],[["200.0.0.0/8"],["https:\/\/rdap.lacnic.net\/rdap\/"]]]}"#,
        );
        let redirected = ipv4([200, 3, 14, 10]);
        let next = ipv4([200, 160, 2, 3]);
        let lacnic_page = "https://rdap.lacnic.net/rdap/ip/200.3.14.10";
        let arin_page = "https://rdap.arin.net/registry/ip/200.3.14.10";
        let next_page = "https://rdap.lacnic.net/rdap/ip/200.160.2.3";
        fake.serve_redirecting(lacnic_page, arin_page);
        fake.serve(arin_page, 404, b"");
        fake.serve(next_page, 404, b"");
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(redirected)));
        assert!(
            running.has_settled(redirected, |answers| answers.registration
                == Lookup::Nothing)
        );
        assert!(running.handle.has_sent(Command::look_up(next)));
        let is_spaced = running.has_settled(next, |answers| {
            matches!(
                &answers.registration,
                Lookup::Pending(Pending::Queued {
                    host: Host::Spaced { .. },
                })
            )
        });
        let fetched = fake.fetched();
        assert!(
            is_spaced,
            "LACNIC was asked twice with no spacing: {fetched:?}"
        );
    }

    #[test]
    fn a_redirected_retry_waits_for_the_host_it_asks_first() {
        let clock = ManualClock::default();
        let fake = Fake::on(clock.clock());
        bootstrap(&fake);
        let redirected = ipv4([8, 8, 8, 8]);
        let other = ipv4([8, 8, 4, 4]);
        let arin_page = "https://rdap.arin.net/registry/ip/8.8.8.8";
        let ripe_page = "https://rdap.db.ripe.net/ip/8.8.8.8";
        let other_page = "https://rdap.arin.net/registry/ip/8.8.4.4";
        fake.serve_redirecting(arin_page, ripe_page);
        fake.serve_with_wait(ripe_page, 429, b"", Some("60"));
        fake.serve_with_wait(other_page, 503, b"", Some("7200"));
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(redirected)));
        assert!(running.has_settled(redirected, |answers| is_retrying(
            answers,
            &LookupFailure::Status(429)
        )));
        assert!(running.handle.has_sent(Command::look_up(other)));
        assert!(running.has_settled(other, |answers| is_retrying(
            answers,
            &LookupFailure::Status(503)
        )));
        assert_eq!(fake.fetched(), [IANA, arin_page, other_page]);
        clock.advance(Duration::from_secs(61));
        assert!(running.handle.has_gone_idle());
        assert_eq!(
            fake.fetched(),
            [IANA, arin_page, other_page],
            "ARIN asked for 7200 seconds and was asked again after 61"
        );
    }

    #[test]
    fn says_when_a_registry_cannot_be_reached() {
        let fake = Fake::default();
        bootstrap(&fake);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.has_settled(GOOGLE, |answers| is_retrying(
            answers,
            &LookupFailure::Unreachable(Unreached::Said(Message::new("no such page in the fake")))
        )));
        assert_eq!(fake.fetched(), [IANA, ARIN]);
    }

    #[test]
    fn says_when_iana_cannot_be_reached() {
        let fake = Fake::default();
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.has_settled(GOOGLE, |answers| is_retrying(
            answers,
            &LookupFailure::Unreachable(Unreached::Said(Message::new("no such page in the fake")))
        )));
        assert_eq!(fake.fetched(), [IANA]);
    }

    #[test]
    fn waits_offline_when_the_network_drops_while_asking_iana() {
        asks_again_after_waiting_offline(&going_offline_on(IANA), IANA);
    }

    #[test]
    fn waits_offline_when_the_network_drops_while_asking_a_registry() {
        let fake = going_offline_on(ARIN);
        bootstrap(&fake);
        asks_again_after_waiting_offline(&fake, ARIN);
    }

    fn going_offline_on(address: &str) -> Fake {
        let fake = Fake::default();
        Fake {
            network: fake.network.clone().going_offline_on(address),
            ..fake
        }
    }

    fn asks_again_after_waiting_offline(fake: &Fake, dropped: &str) {
        let running = run(fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.has_settled(GOOGLE, |answers| answers.registration == Lookup::Offline));
        let before = fake.fetched();
        fake.set_reach(Reach::Internet);
        assert!(until(&running.changes, || fake.fetched().len() > before.len()));
        assert_eq!(
            fake.fetched().get(before.len()).map(String::as_str),
            Some(dropped)
        );
    }

    #[test]
    fn retries_at_once_when_the_network_returns_before_a_fetch_answers() {
        for dropped in [IANA, ARIN] {
            let fake = Fake::default();
            let fake = Fake {
                network: fake.network.clone().blinking_offline_on(dropped),
                ..fake
            };
            if dropped == ARIN {
                bootstrap(&fake);
            }
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                until(&running.changes, || fake
                    .fetched()
                    .iter()
                    .filter(|address| *address == dropped)
                    .count()
                    == 2),
                "{dropped}"
            );
        }
    }

    #[test]
    fn keeps_answers_so_a_restart_looks_nothing_up_again() {
        let scratch = Scratch::new();
        let first = Fake {
            shelf_root: Some(scratch.path().to_path_buf()),
            ..Fake::resolving(
                ScriptedLookups::default()
                    .pointing(GOOGLE, &["dns.google"])
                    .addressing("dns.google", &[GOOGLE]),
            )
        };
        bootstrap(&first);
        first.serve(ARIN, 404, b"");
        let running = run(&first);
        first.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(
            running.has_settled(GOOGLE, |answers| answers.registration == Lookup::Nothing
                && answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned())))
        );
        let again = Fake {
            shelf_root: Some(scratch.path().to_path_buf()),
            ..Fake::default()
        };
        let running = run(&again);
        again.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(
            running.has_settled(GOOGLE, |answers| answers.registration == Lookup::Nothing
                && answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned())))
        );
        assert_eq!(again.lookups.asked(), Vec::<String>::new());
        assert_eq!(again.fetched(), Vec::<String>::new());
    }
}
