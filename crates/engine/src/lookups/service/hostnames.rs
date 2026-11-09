use super::super::hostname::{DnsReply, LookupProgress, Resolution};
use super::super::{Host, LookupFailure, Pending, Settled};
use super::{Event, LookupService};
use crate::service::Moment;

impl LookupService {
    pub(super) fn resolve_next(&mut self, now: Moment) {
        if !self.link.can_download() || self.resolution.is_some() {
            return;
        }
        if let Some(waiting) = self.hostnames.due(now) {
            self.lookups.update(|lookups| {
                lookups.work_hostname(waiting.address, Pending::InFlight { host: Host::Open });
            });
            self.walk(Resolution::pointer(waiting.address), now);
        }
    }

    fn walk(&mut self, progress: LookupProgress, now: Moment) {
        match progress {
            LookupProgress::Ask {
                resolution,
                question,
            } => {
                self.resolution = Some(resolution);
                let reply = self.mailbox.sink(Event::Resolved);
                self.system.resolve(&question, reply);
            }
            LookupProgress::Done {
                peer,
                hostname,
                lifetime,
            } => {
                self.hostnames.succeed(peer);
                let hostname = hostname.map_or(Settled::Nothing, Settled::Found);
                if let Some(kept) = &mut self.kept {
                    kept.keep_hostname(peer, &hostname, lifetime, now.wall);
                }
                let problem = self.kept_problem();
                self.lookups.update(|lookups| {
                    lookups.settle_hostname(peer, hostname);
                    lookups.set_problem(problem);
                });
                self.resolve_next(now);
            }
            LookupProgress::Failed { peer, .. } if !self.link.can_download() => {
                self.hostnames.add_first(peer, now.instant);
                self.lookups.update(|lookups| {
                    lookups.work_hostname(peer, Pending::Queued { host: Host::Open });
                });
                self.resolve_next(now);
            }
            LookupProgress::Failed { peer, reason } => {
                let delay = self.hostnames.failed(peer);
                self.hostnames.add(peer, now.instant + delay);
                self.lookups.update(|lookups| {
                    lookups.work_hostname(
                        peer,
                        Pending::Retrying {
                            reason: LookupFailure::Hostname(reason),
                            host: Host::Open,
                        },
                    );
                });
                self.resolve_next(now);
            }
        }
    }

    pub(super) fn resolved(&mut self, reply: DnsReply, now: Moment) {
        if let Some(resolution) = self.resolution.take() {
            self.walk(resolution.advance(reply), now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        Fake, GOOGLE, GOOGLE_V6, IANA_V6, addresses, has_settled, ipv4, ipv6, names, organization,
        run,
    };
    use crate::connectivity::Reach;
    use crate::lookups::{Command, DnsReply, Lookup, Registration, ResolvedHostname};

    use std::time::Duration;

    #[test]
    fn looks_up_each_peer_once_and_verifies_its_name() {
        let fake = Fake::answering(&[
            ("8.8.8.8.in-addr.arpa", names(&["dns.google"])),
            ("dns.google", addresses(&[GOOGLE])),
        ]);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.peers.has_delivered(GOOGLE));
        running.peers.has_delivered(GOOGLE);
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Verified(
                "dns.google".to_owned()
            ))));
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert_eq!(fake.asked(), ["8.8.8.8.in-addr.arpa", "dns.google"]);
    }

    #[test]
    fn looks_up_an_ipv6_peer_through_ip6_arpa_and_the_ipv6_bootstrap() {
        let reverse = "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa";
        let fake = Fake::answering(&[
            (reverse, names(&["dns.google"])),
            ("dns.google", addresses(&[GOOGLE_V6])),
        ]);
        fake.serve(
            IANA_V6,
            200,
            br#"{"services":[[["2001:4860::/32"],["https:\/\/rdap.arin.net\/registry\/"]]]}"#,
        );
        let registration = "https://rdap.arin.net/registry/ip/2001:4860:4860::8888";
        fake.serve(
            registration,
            200,
            br#"{"startAddress":"2001:4860::","endAddress":"2001:4860:ffff:ffff:ffff:ffff:ffff:ffff","name":"GOOGLE","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Google LLC"],["kind",{},"text","org"]]]}]}"#,
        );
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        running.peers.has_delivered(GOOGLE_V6);
        assert!(has_settled(&running, GOOGLE_V6, |answers| organization(
            answers
        ) == Some(
            "Google LLC"
        ) && answers
            .hostname
            == Lookup::Found(ResolvedHostname::Verified(
                "dns.google".to_owned()
            ))));
        assert_eq!(
            running
                .handle
                .read(|lookups| lookups.answers(GOOGLE_V6))
                .map(|answers| answers.registration),
            Some(Lookup::Found(Registration {
                first_address: ipv6("2001:4860::"),
                last_address: ipv6("2001:4860:ffff:ffff:ffff:ffff:ffff:ffff"),
                name: Some("GOOGLE".to_owned()),
                organization: Some("Google LLC".to_owned()),
                country: None,
                abuse: None,
                remarks: vec![],
            }))
        );
        assert_eq!(fake.asked(), [reverse, "dns.google"]);
        assert_eq!(fake.fetched(), [IANA_V6, registration]);
    }

    #[test]
    fn says_nothing_or_unverified_when_the_name_is_missing_or_points_elsewhere() {
        let elsewhere = ipv4([1, 1, 1, 1]);
        let fake = Fake::answering(&[
            ("8.8.8.8.in-addr.arpa", names(&["spoofed.example"])),
            ("spoofed.example", addresses(&[elsewhere])),
            (
                "1.1.1.1.in-addr.arpa",
                DnsReply::Missing {
                    lifetime: Duration::from_secs(517),
                },
            ),
        ]);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.handle.has_sent(Command::look_up(elsewhere)));
        assert!(has_settled(&running, GOOGLE, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Unverified(
                "spoofed.example".to_owned()
            ))));
        assert!(has_settled(&running, elsewhere, |answers| answers.hostname
            == Lookup::Nothing));
    }

    #[test]
    fn walks_past_a_pointer_name_that_is_not_a_hostname() {
        let orders: [&[&str]; 2] = [&["a..example", "dns.google"], &["dns.google", "a..example"]];
        for order in orders {
            let fake = Fake::answering(&[
                ("8.8.8.8.in-addr.arpa", names(order)),
                ("dns.google", addresses(&[GOOGLE])),
            ]);
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                has_settled(&running, GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified(
                        "dns.google".to_owned()
                    ))),
                "{order:?}"
            );
        }
    }

    #[test]
    fn chooses_the_same_verified_pointer_name_whatever_order_the_records_come_in() {
        let elsewhere = ipv4([1, 1, 1, 1]);
        let orders: [&[&str]; 2] = [
            &["spoofed.example", "dns.google"],
            &["dns.google", "spoofed.example"],
        ];
        for order in orders {
            let fake = Fake::answering(&[
                ("8.8.8.8.in-addr.arpa", names(order)),
                ("dns.google", addresses(&[GOOGLE])),
                ("spoofed.example", addresses(&[elsewhere])),
            ]);
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                has_settled(&running, GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified(
                        "dns.google".to_owned()
                    ))),
                "{order:?}"
            );
        }
    }

    #[test]
    fn walks_past_a_forward_query_that_fails() {
        let orders: [&[&str]; 2] = [
            &["broken.example", "dns.google"],
            &["dns.google", "broken.example"],
        ];
        for order in orders {
            let fake = Fake::answering(&[
                ("8.8.8.8.in-addr.arpa", names(order)),
                ("dns.google", addresses(&[GOOGLE])),
            ]);
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                has_settled(&running, GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified(
                        "dns.google".to_owned()
                    ))),
                "{order:?}"
            );
            assert_eq!(
                fake.asked(),
                ["8.8.8.8.in-addr.arpa", "broken.example", "dns.google"],
                "{order:?}"
            );
        }
    }

    #[test]
    fn chooses_the_same_unverified_pointer_name_whatever_order_the_records_come_in() {
        let elsewhere = ipv4([1, 1, 1, 1]);
        let orders: [&[&str]; 2] = [&["b.example", "a.example"], &["a.example", "b.example"]];
        for order in orders {
            let fake = Fake::answering(&[
                ("8.8.8.8.in-addr.arpa", names(order)),
                ("a.example", addresses(&[elsewhere])),
                ("b.example", addresses(&[elsewhere])),
            ]);
            let running = run(&fake);
            fake.set_reach(Reach::Internet);
            assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
            assert!(
                has_settled(&running, GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Unverified(
                        "a.example".to_owned()
                    ))),
                "{order:?}"
            );
        }
    }
}
