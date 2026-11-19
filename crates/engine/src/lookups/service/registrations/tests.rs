use crate::http::Unreached;
use std::time::{Duration, Instant};

use super::super::tests::{
    ARIN, Fake, GOOGLE, IANA, IANA_V6, bootstrap, ipv4, ipv6, organization, run,
};
use crate::connectivity::Reach;
use crate::http::{AddressError, FetchError};
use crate::lookups::{
    Answers, Command, Host, Lookup, LookupFailure, Pending, ResolvedHostname, ScriptedSystem,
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
        include_bytes!("../../../../samples/rdap-arin-8.8.8.8.json"),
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
    let answer = include_bytes!("../../../../samples/rdap-arin-8.8.8.8.json");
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
        &LookupFailure::Fetch(FetchError::Status {
            code: 503,
            wait: None
        })
    )));
    assert_eq!(fake.fetched(), [IANA_V6, IANA, registration]);
}

#[test]
fn asks_again_for_a_neighbour_after_a_restart() {
    let scratch = Scratch::new();
    let answer = include_bytes!("../../../../samples/rdap-arin-8.8.8.8.json");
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
    let again_running = run(&again);
    again.set_reach(Reach::Internet);
    assert!(again_running.handle.has_sent(Command::look_up(neighbour)));
    assert!(
        again_running.has_settled(neighbour, |answers| organization(answers)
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
            reason: LookupFailure::Fetch(FetchError::Lost),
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
        assert!(
            running.handle.has_sent(Command::look_up(address)),
            "{address}"
        );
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
            reason: LookupFailure::Fetch(FetchError::Status {
                code: 503,
                wait: Some(_)
            }),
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
            reason: LookupFailure::Fetch(FetchError::Status { code: 503, wait: Some(_) }),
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
        &LookupFailure::Fetch(FetchError::Status {
            code: 503,
            wait: Some(Duration::from_secs(90))
        })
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
        &LookupFailure::Fetch(FetchError::Status {
            code: 429,
            wait: None
        })
    )));
    assert_eq!(
        fake.fetched(),
        [IANA, "https://rdap.db.ripe.net/ip/193.0.6.139"]
    );
    let broken = Fake::default();
    broken.serve(IANA, 200, b"not json");
    let broken_running = run(&broken);
    broken.set_reach(Reach::Internet);
    assert!(broken_running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(broken_running.has_settled(GOOGLE, |answers| is_retrying(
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
    clock.advance(Duration::from_secs(6));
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
    assert_eq!(gap, Duration::from_secs(6));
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
        assert!(
            running.handle.has_sent(Command::look_up(address)),
            "{address}"
        );
    }
    assert!(running.has_settled(redirected, |answers| matches!(
        &answers.registration,
        Lookup::Pending(Pending::Retrying {
            reason: LookupFailure::Fetch(FetchError::Status {
                code: 429,
                wait: None
            }),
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
        &LookupFailure::Fetch(FetchError::Status {
            code: 429,
            wait: Some(Duration::from_secs(60))
        })
    )));
    assert!(running.handle.has_sent(Command::look_up(other)));
    assert!(running.has_settled(other, |answers| is_retrying(
        answers,
        &LookupFailure::Fetch(FetchError::Status {
            code: 503,
            wait: Some(Duration::from_secs(7200))
        })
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
        &LookupFailure::Fetch(FetchError::Unreachable(Unreached::Said(Message::new(
            "no such page in the fake"
        ))))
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
        &LookupFailure::Fetch(FetchError::Unreachable(Unreached::Said(Message::new(
            "no such page in the fake"
        ))))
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
        let blinking_fake = Fake {
            network: fake.network.clone().blinking_offline_on(dropped),
            ..fake
        };
        if dropped == ARIN {
            bootstrap(&blinking_fake);
        }
        let running = run(&blinking_fake);
        blinking_fake.set_reach(Reach::Internet);
        assert!(running.handle.has_sent(Command::look_up(GOOGLE)));
        assert!(
            until(&running.changes, || blinking_fake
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
            ScriptedSystem::default()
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
    let again_running = run(&again);
    again.set_reach(Reach::Internet);
    assert!(again_running.handle.has_sent(Command::look_up(GOOGLE)));
    assert!(
        again_running.has_settled(GOOGLE, |answers| answers.registration == Lookup::Nothing
            && answers.hostname
                == Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned())))
    );
    assert_eq!(again.lookups.asked(), Vec::<String>::new());
    assert_eq!(again.fetched(), Vec::<String>::new());
}
