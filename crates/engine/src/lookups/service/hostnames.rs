use super::super::hostname::{DnsReply, LookupProgress, Question, Resolution};
use super::super::{Host, LookupFailure, Pending, Settled};
use super::{Event, LookupService};
use crate::service::Moment;

pub(super) struct PausedWalk {
    pub(super) resolution: Resolution,
    pub(super) question: Question,
}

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
        } else if let Some(paused) = self.paused_walks.pop_front() {
            self.ask(paused.resolution, &paused.question);
        }
    }

    fn ask(&mut self, resolution: Resolution, question: &Question) {
        self.resolution = Some(resolution);
        let reply = self.mailbox.sink(Event::Resolved);
        self.system.resolve(question, reply);
    }

    fn walk(&mut self, progress: LookupProgress, now: Moment) {
        match progress {
            LookupProgress::Ask {
                resolution,
                question,
            } => {
                if matches!(
                    resolution,
                    Resolution::Address {
                        fallback: Some(_),
                        ..
                    }
                ) {
                    self.paused_walks.push_back(PausedWalk {
                        resolution,
                        question,
                    });
                    self.resolve_next(now);
                } else {
                    self.ask(resolution, &question);
                }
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
                    lookups.settle_hostname(peer, hostname, now.wall);
                    lookups.set_problem(problem);
                });
                self.resolve_next(now);
            }
            LookupProgress::Failed { peer, .. } if !self.link.can_download() => {
                self.hostnames.add_first(peer, now.instant, None);
                self.lookups.update(|lookups| {
                    lookups.work_hostname(peer, Pending::Queued { host: Host::Open });
                });
                self.resolve_next(now);
            }
            LookupProgress::Failed { peer, reason } => {
                let delay = self.hostnames.failed(peer);
                self.hostnames.add(peer, now.instant + delay, None);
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
        Fake, GOOGLE, GOOGLE_V6, IANA_V6, addresses, ipv4, ipv6, names, organization, run,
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
        assert!(running.has_settled(GOOGLE, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned()))));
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
        assert!(
            running.has_settled(GOOGLE_V6, |answers| organization(answers)
                == Some("Google LLC")
                && answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned())))
        );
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
        assert!(running.has_settled(GOOGLE, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Unverified("spoofed.example".to_owned()))));
        assert!(running.has_settled(elsewhere, |answers| answers.hostname == Lookup::Nothing));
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
                running.has_settled(GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned()))),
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
                running.has_settled(GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned()))),
                "{order:?}"
            );
        }
    }

    #[test]
    fn keeps_one_peers_flood_of_pointer_names_from_stalling_the_next_peer() {
        let hostile = ipv4([1, 1, 1, 1]);
        let flood: Vec<String> = (0..500)
            .map(|number| format!("h{number:03}.attacker.example"))
            .collect();
        let flood: Vec<&str> = flood.iter().map(String::as_str).collect();
        let fake = Fake::answering(&[
            ("1.1.1.1.in-addr.arpa", names(&flood)),
            ("8.8.8.8.in-addr.arpa", names(&["dns.google"])),
            ("dns.google", addresses(&[GOOGLE])),
        ]);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(hostile)));
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.has_settled(GOOGLE, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned()))));
        let asked = fake.asked();
        let next_peer = asked
            .iter()
            .position(|name| name == "8.8.8.8.in-addr.arpa")
            .expect("the next peer's pointer query");
        let forwards = asked
            .iter()
            .filter(|name| name.ends_with(".attacker.example"))
            .count();
        assert!(
            next_peer < flood.len(),
            "the next peer waited behind {next_peer} queries, {forwards} forward queries for one peer"
        );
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
                running.has_settled(GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned()))),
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
    fn a_peer_with_many_pointer_names_does_not_hold_every_other_lookup_behind_its_walk() {
        let hostile: Vec<String> = (0..64)
            .map(|index| format!("h{index}.attacker.example"))
            .collect();
        let hostile: Vec<&str> = hostile.iter().map(String::as_str).collect();
        let other = ipv4([1, 1, 1, 1]);
        let fake = Fake::answering(&[
            ("8.8.8.8.in-addr.arpa", names(&hostile)),
            ("1.1.1.1.in-addr.arpa", names(&["one.one.one.one"])),
            ("one.one.one.one", addresses(&[other])),
        ]);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.handle.has_sent(Command::look_up(other)));
        assert!(running.has_settled(other, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Verified("one.one.one.one".to_owned()))));
        let asked = fake.asked();
        let waited = asked
            .iter()
            .position(|name| name == "1.1.1.1.in-addr.arpa")
            .expect("the second peer was asked");
        assert!(
            waited < hostile.len(),
            "the second peer waited behind {waited} questions, each up to 10 seconds"
        );
    }

    #[test]
    fn verifies_a_valid_name_after_a_walk_yields_between_forward_queries() {
        let other = ipv4([1, 1, 1, 1]);
        let mut pointer: Vec<String> = (0..32)
            .map(|index| format!("a{index:02}.attacker.example"))
            .collect();
        pointer.push("dns.google".to_owned());
        pointer.extend((0..32).map(|index| format!("z{index:02}.attacker.example")));
        let pointer: Vec<&str> = pointer.iter().map(String::as_str).collect();
        let fake = Fake::answering(&[
            ("8.8.8.8.in-addr.arpa", names(&pointer)),
            ("1.1.1.1.in-addr.arpa", names(&["one.one.one.one"])),
            ("one.one.one.one", addresses(&[other])),
            ("dns.google", addresses(&[GOOGLE])),
        ]);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.handle.has_sent(Command::look_up(other)));
        assert!(running.has_settled(GOOGLE, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned()))));
        assert!(running.has_settled(other, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Verified("one.one.one.one".to_owned()))));
    }

    #[test]
    fn a_peer_waits_at_most_one_query_behind_other_peers_walks() {
        let floods: [(std::net::IpAddr, &str, &str); 3] = [
            (ipv4([1, 1, 1, 1]), "1.1.1.1.in-addr.arpa", "a"),
            (ipv4([1, 1, 1, 2]), "2.1.1.1.in-addr.arpa", "b"),
            (ipv4([1, 1, 1, 3]), "3.1.1.1.in-addr.arpa", "c"),
        ];
        let mut replies = vec![
            ("8.8.8.8.in-addr.arpa".to_owned(), names(&["dns.google"])),
            ("dns.google".to_owned(), addresses(&[GOOGLE])),
        ];
        for (_, reverse, letter) in floods {
            let flood: Vec<String> = (0..500)
                .map(|number| format!("{letter}{number:03}.attacker.example"))
                .collect();
            let flood: Vec<&str> = flood.iter().map(String::as_str).collect();
            replies.push((reverse.to_owned(), names(&flood)));
        }
        let replies: Vec<(&str, DnsReply)> = replies
            .iter()
            .map(|(name, reply)| (name.as_str(), reply.clone()))
            .collect();
        let fake = Fake::answering(&replies);
        let running = run(&fake);
        fake.set_reach(Reach::Internet);
        for (address, _, _) in floods {
            assert!(running.handle.has_sent(Command::look_up(address)));
        }
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(running.has_settled(GOOGLE, |answers| answers.hostname
            == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned()))));
        let asked = fake.asked();
        let pointer = asked
            .iter()
            .position(|name| name == "8.8.8.8.in-addr.arpa")
            .expect("the peer's pointer query");
        let forward = asked
            .iter()
            .position(|name| name == "dns.google")
            .expect("the peer's forward query");
        let between = forward - pointer - 1;
        assert!(
            between <= 1,
            "the peer's check waited behind {between} queries of other peers' walks, each up to 10 seconds"
        );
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
                running.has_settled(GOOGLE, |answers| answers.hostname
                    == Lookup::Found(ResolvedHostname::Unverified("a.example".to_owned()))),
                "{order:?}"
            );
        }
    }
}
