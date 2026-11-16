use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::local_time::PeerTime;
use sniffer_engine::location::Place;
use sniffer_engine::lookups::{Answers, Lookup, Registration};
use sniffer_engine::session::Owner;
use sniffer_engine::sniffer::{Answered, Need, Sniffer};

use crate::command::{CommandFailure, Host, Subcommand, unwritable, with_engine};
use crate::waiting;
use crate::wording;

const LABEL_WIDTH: usize = 18;

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "details",
    usage: wording::DETAILS_USAGE,
    summary: wording::DETAILS_SUMMARY,
    options: wording::NO_OPTIONS,
    examples: wording::DETAILS_EXAMPLES,
    run: details,
}];

fn details(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let [address] = arguments else {
        return Err(CommandFailure::Usage(wording::DETAILS_ARGUMENTS.to_owned()));
    };
    let address: IpAddr = address
        .parse()
        .map_err(|_| CommandFailure::Usage(wording::not_public(address)))?;
    with_engine(host, |sniffer| look_up(sniffer, address, output, host))
}

fn look_up(
    sniffer: &Sniffer,
    address: IpAddr,
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    waiting::ready(
        sniffer,
        host,
        &[Need::Lists, Need::Addresses(vec![address])],
    )?;
    let Some(answered) = sniffer.answers(address) else {
        return Err(CommandFailure::Usage(wording::not_public(address)));
    };
    let Answered {
        answers,
        place,
        problem,
        owner,
    } = answered;
    if let Some(problem) = problem {
        writeln!(output, "{}", wording::lookup_problem(&problem))
            .map_err(|error| unwritable(&error))?;
    }
    let peer_time = sniffer.local_time(address);
    write!(
        output,
        "{}",
        render(address, &answers, place, peer_time.as_ref(), owner)
    )
    .map_err(|error| unwritable(&error))?;
    (is_answered(&answers.registration) && is_answered(&answers.hostname))
        .then_some(())
        .ok_or(CommandFailure::Reported)
}

fn is_answered<T>(lookup: &Lookup<T>) -> bool {
    matches!(lookup, Lookup::Found(_) | Lookup::Nothing)
}

fn render(
    address: IpAddr,
    answers: &Answers,
    place: Option<Place>,
    peer_time: Option<&PeerTime>,
    owner: Owner,
) -> String {
    let registration = |read: fn(&Registration) -> String| {
        wording::lookup(&answers.registration, read, wording::NOT_REGISTERED)
    };
    let values = [
        registration(|found| wording::listed(found.organization())),
        registration(|found| {
            wording::address_block(
                found.first_address,
                found.last_address,
                found.name.as_deref(),
            )
        }),
        registration(|found| wording::listed(found.country.as_deref())),
        wording::place_text(place),
        wording::zone_text(peer_time),
        wording::local_time_text(peer_time),
        registration(|found| wording::listed(found.abuse.as_deref())),
        wording::lookup(&answers.hostname, wording::hostname, wording::NO_HOSTNAME),
        wording::owner(owner).to_owned(),
    ];
    let body: Vec<String> = wording::DETAILS_LABELS
        .iter()
        .zip(values)
        .map(|(label, text)| format!("  {label:<LABEL_WIDTH$}  {text}"))
        .collect();
    format!("{address}\n{}\n", body.join("\n"))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use sniffer_engine::folders::FolderError;
    use sniffer_engine::local_time::{LocalTime, PeerTime, Weekday};
    use sniffer_engine::location::{Place, Zone};
    use sniffer_engine::lookups::{
        Answers, Host as LookupHost, HostnameFailure, Lookup, LookupFailure, Pending, Registration,
        ResolvedHostname, ScriptedLookups,
    };
    use sniffer_engine::message::Message;
    use sniffer_engine::network::{Hold, NO_SERVER, ScriptedNetwork};
    use sniffer_engine::service::Cause;
    use sniffer_engine::session::Owner;
    use sniffer_engine::sniffer::{Need, Readiness, Sniffer, Why};
    use sniffer_engine::source::{Origin, Source, Sourced};

    use super::{look_up, render};
    use crate::capture::tests::{Opening, TestCapture};
    use crate::command::CommandFailure;
    use crate::command::tests::{run_creating, run_creating_with};
    use crate::test_support::{CLASSED_PEERS, classes_analysed, recording_of};
    use sniffer_engine::test_support::{GOOGLE as GOOGLE_IPV4, Page, ServedPages};

    const GOOGLE: IpAddr = IpAddr::V4(GOOGLE_IPV4);

    const GOOGLE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

    fn names() -> ScriptedLookups {
        ScriptedLookups::default()
            .pointing(GOOGLE_V6, &["dns.google"])
            .addressing("dns.google", &[GOOGLE_V6])
    }

    fn pages() -> ServedPages {
        let pages = ServedPages::default();
        pages.failing_missing("no such page in the fake");
        pages.serve(
            "https://data.iana.org/rdap/ipv6.json",
            Page::answering(
                200,
                br#"{"services":[[["2001:4860::/32"],["https:\/\/rdap.arin.net\/registry\/"]]]}"#,
            ),
        );
        pages.serve(
            "https://rdap.arin.net/registry/ip/2001:4860:4860::8888",
            Page::answering(
                200,
                br#"{"startAddress":"2001:4860::","endAddress":"2001:4860:ffff:ffff:ffff:ffff:ffff:ffff","name":"GOOGLE","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Google LLC"],["kind",{},"text","org"]]]},{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse"],["email",{},"text","network-abuse@google.com"]]]}]}"#,
            ),
        );
        pages
    }

    const GIVES_UP: &str = "the lookups service gives up";

    fn google() -> Registration {
        Registration {
            first_address: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 0)),
            last_address: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 255)),
            name: Some("GOGL".to_owned()),
            organization: Some("Google LLC".to_owned()),
            abuse: Some("network-abuse@google.com".to_owned()),
            ..Registration::default()
        }
    }

    #[test]
    fn shows_every_detail_of_a_peer_once_both_lookups_answer() {
        let answers = Answers {
            registration: Lookup::Found(google()),
            hostname: Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned())),
        };
        let place = Place {
            region: Some("Île-de-France".to_owned()),
            city: Some("Paris".to_owned()),
        };
        assert_eq!(
            render(GOOGLE, &answers, Some(place), None, Owner::Unlisted),
            "8.8.8.8\n  Organization        Google LLC\n  Address block       8.8.8.0 - 8.8.8.255 (GOGL)\n  Registered country  Not listed\n  Region and city     Paris, Île-de-France\n  Time zone           Unknown\n  Local time          Unknown\n  Abuse contact       network-abuse@google.com\n  Hostname            dns.google, verified\n  Owner               Unlisted\n"
        );
    }

    #[test]
    fn shows_the_zone_and_the_local_time_of_a_peer_beside_its_place() {
        let answers = Answers {
            registration: Lookup::Found(google()),
            hostname: Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned())),
        };
        let place = Place {
            region: Some("Madrid".to_owned()),
            city: Some("Madrid".to_owned()),
        };
        let peer_time = PeerTime {
            zone: Sourced {
                value: Zone::named("Europe/Madrid"),
                source: Source {
                    origin: Origin::Rdap,
                    as_of: sniffer_engine::test_support::clock(),
                },
            },
            time: Some(LocalTime {
                weekday: Weekday::Sunday,
                hour: 21,
                minute: 40,
                utc_offset_minutes: 60,
            }),
        };
        let shown = render(
            GOOGLE,
            &answers,
            Some(place.clone()),
            Some(&peer_time),
            Owner::Unlisted,
        );
        assert!(
            shown.contains(
                "  Region and city     Madrid, Madrid\n  Time zone           Europe/Madrid, from RDAP, 2026-11-07\n  Local time          Sunday 9:40 PM, UTC+1, from Windows' time zone rules\n  Abuse contact"
            ),
            "{shown}"
        );
        let without_a_clock = PeerTime {
            time: None,
            ..peer_time
        };
        let shown = render(
            GOOGLE,
            &answers,
            Some(place),
            Some(&without_a_clock),
            Owner::Unlisted,
        );
        assert!(
            shown.contains(
                "  Time zone           Europe/Madrid, from RDAP, 2026-11-07\n  Local time          Unknown\n"
            ),
            "{shown}"
        );
    }

    #[test]
    fn shows_every_detail_of_an_ipv6_peer_once_both_lookups_answer() {
        let peer = IpAddr::V6(
            "2001:4860:4860::8888"
                .parse::<std::net::Ipv6Addr>()
                .expect("an address"),
        );
        let registration = Registration {
            first_address: IpAddr::V6("2001:4860::".parse().expect("a block")),
            last_address: IpAddr::V6(
                "2001:4860:ffff:ffff:ffff:ffff:ffff:ffff"
                    .parse()
                    .expect("a block"),
            ),
            ..google()
        };
        let answers = Answers {
            registration: Lookup::Found(registration),
            hostname: Lookup::Found(ResolvedHostname::Verified("dns.google".to_owned())),
        };
        assert_eq!(
            render(peer, &answers, None, None, Owner::Unlisted),
            "2001:4860:4860::8888
  Organization        Google LLC
  Address block       2001:4860:: - 2001:4860:ffff:ffff:ffff:ffff:ffff:ffff (GOGL)
  Registered country  Not listed
  Region and city     Unknown
  Time zone           Unknown
  Local time          Unknown
  Abuse contact       network-abuse@google.com
  Hostname            dns.google, verified
  Owner               Unlisted
"
        );
    }

    #[test]
    fn details_prints_an_ipv6_peers_organization_block_and_verified_hostname() {
        let outcome = run_creating(
            &["details", "2001:4860:4860::8888"],
            || {
                crate::test_support::engine(TestCapture::with(vec![], Opening::Panics))
                    .resolving(names())
                    .watching(ScriptedNetwork::serving(pages()))
                    .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        for line in [
            "Organization        Google LLC",
            "Address block       2001:4860:: - 2001:4860:ffff:ffff:ffff:ffff:ffff:ffff (GOOGLE)",
            "Region and city     Unknown",
            "Hostname            dns.google, verified",
        ] {
            assert!(outcome.output.contains(line), "{line}\n{}", outcome.output);
        }
    }

    #[test]
    fn details_prints_organization_block_abuse_contact_and_verified_hostname_together() {
        let outcome = run_creating(
            &["details", "2001:4860:4860::8888"],
            || {
                crate::test_support::engine(TestCapture::with(vec![], Opening::Panics))
                    .resolving(names())
                    .watching(ScriptedNetwork::serving(pages()))
                    .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(
            outcome.output,
            "2001:4860:4860::8888
  Organization        Google LLC
  Address block       2001:4860:: - 2001:4860:ffff:ffff:ffff:ffff:ffff:ffff (GOOGLE)
  Registered country  Not listed
  Region and city     Unknown
  Time zone           Unknown
  Local time          Unknown
  Abuse contact       network-abuse@google.com
  Hostname            dns.google, verified
  Owner               Unlisted
"
        );
    }

    #[test]
    fn keeps_a_registry_text_on_one_line() {
        let registration = Registration {
            name: Some("BLOCK\nHostname".to_owned()),
            organization: Some("GOGL\nHostname".to_owned()),
            country: Some("US\nHostname".to_owned()),
            abuse: Some("abuse@example\nHostname".to_owned()),
            ..google()
        };
        let answers = Answers {
            registration: Lookup::Found(registration),
            hostname: Lookup::Found(ResolvedHostname::Verified(
                "dns.google\nHostname".to_owned(),
            )),
        };
        let text = render(GOOGLE, &answers, None, None, Owner::Unlisted);
        for expected in [
            "GOGL\\nHostname",
            "BLOCK\\nHostname",
            "US\\nHostname",
            "abuse@example\\nHostname",
            "dns.google\\nHostname",
        ] {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
        assert!(!text.contains("\nHostname"), "{text}");
    }

    #[test]
    fn says_why_a_detail_is_missing() {
        let unnamed = Registration {
            name: None,
            ..google()
        };
        let answers = Answers {
            registration: Lookup::Found(unnamed),
            hostname: Lookup::Found(ResolvedHostname::Unverified("spoofed.example".to_owned())),
        };
        assert!(
            render(GOOGLE, &answers, None, None, Owner::Unlisted).contains("8.8.8.0 - 8.8.8.255\n")
        );
        assert!(
            render(GOOGLE, &answers, None, None, Owner::Unlisted)
                .contains("spoofed.example, not verified")
        );
        let missing = Answers {
            registration: Lookup::Nothing,
            hostname: Lookup::Nothing,
        };
        assert!(
            render(GOOGLE, &missing, None, None, Owner::Unlisted)
                .contains("Organization        Not registered")
        );
        assert!(
            render(GOOGLE, &missing, None, None, Owner::Unlisted)
                .contains("Hostname            None")
        );
        assert!(
            render(GOOGLE, &missing, None, None, Owner::Unlisted)
                .contains("Region and city     Unknown")
        );
        let waiting = Answers {
            registration: Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Status(503),
                host: LookupHost::Open,
            }),
            hostname: Lookup::Pending(Pending::Queued {
                host: LookupHost::Open,
            }),
        };
        assert!(
            render(GOOGLE, &waiting, None, None, Owner::Unlisted)
                .contains("Couldn't look up: The registry answered 503")
        );
        assert!(
            render(GOOGLE, &waiting, None, None, Owner::Unlisted)
                .contains("Hostname            Looking up")
        );
    }

    #[test]
    fn names_the_block_when_the_registration_lists_no_organization() {
        let registration = Registration {
            organization: None,
            ..google()
        };
        let answers = Answers {
            registration: Lookup::Found(registration),
            hostname: Lookup::Nothing,
        };
        assert!(
            render(GOOGLE, &answers, None, None, Owner::Unlisted)
                .contains("Organization        GOGL")
        );
    }

    #[test]
    fn says_when_a_lookup_will_try_again_and_when_it_will_not() {
        let retrying = Answers {
            registration: Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Status(429),
                host: LookupHost::Open,
            }),
            hostname: Lookup::Pending(Pending::InFlight {
                host: LookupHost::Open,
            }),
        };
        let rendered = render(GOOGLE, &retrying, None, None, Owner::Unlisted);
        assert!(rendered.contains(
            "Organization        Couldn't look up: The registry answered 429, trying again"
        ));
        assert!(rendered.contains("Hostname            Looking up"));
        let failed = Answers {
            registration: Lookup::Failed(LookupFailure::NoRegistry),
            hostname: Lookup::Pending(Pending::Retrying {
                reason: LookupFailure::Hostname(HostnameFailure::TimedOut(Duration::from_secs(10))),
                host: LookupHost::Open,
            }),
        };
        let rendered = render(GOOGLE, &failed, None, None, Owner::Unlisted);
        assert!(
            rendered
                .contains("Organization        Couldn't look up: No registry lists this address\n")
        );
        assert!(rendered.contains(
            "Hostname            Couldn't look up: Windows didn't answer the DNS query within 10 seconds, trying again"
        ));
    }

    #[test]
    fn details_gives_each_address_the_class_analyse_gives_for_the_same_packets() {
        let by_analyse = classes_analysed(&recording_of(&CLASSED_PEERS));
        assert_eq!(by_analyse.len(), CLASSED_PEERS.len(), "{by_analyse:?}");
        for (address, class) in by_analyse {
            let outcome = run_creating(
                &["details", &address],
                || crate::test_support::engine(TestCapture::with(vec![], Opening::Panics)).parts(),
                "",
                crate::recording::create,
            );
            let owner = outcome
                .output
                .lines()
                .find_map(|line| line.trim_start().strip_prefix("Owner"))
                .map(str::trim);
            assert_eq!(owner, Some(class.as_str()), "{address}: {}", outcome.output);
        }
    }

    #[test]
    fn details_says_offline_and_refuses_an_address_it_cannot_look_up() {
        let offline = run_creating(
            &["details", "8.8.8.8"],
            || crate::test_support::engine(TestCapture::with(vec![], Opening::Panics)).parts(),
            "",
            crate::recording::create,
        );
        assert_eq!(offline.code, 1);
        assert!(
            offline
                .output
                .contains("Hostname            Not looked up, offline"),
            "{}",
            offline.output
        );
        for (arguments, problem) in [
            (
                &["details", "192.168.1.10"][..],
                "192.168.1.10 is not a public IP address.",
            ),
            (
                &["details", "fe80::1"][..],
                "fe80::1 is not a public IP address.",
            ),
            (
                &["details", "dns.google"][..],
                "dns.google is not a public IP address.",
            ),
            (&["details"][..], "details takes one address."),
        ] {
            let refused = run_creating(
                arguments,
                || crate::test_support::engine(TestCapture::with(vec![], Opening::Panics)).parts(),
                "",
                crate::recording::create,
            );
            assert_eq!(refused.code, 2);
            assert!(refused.errors.starts_with(problem), "{}", refused.errors);
        }
    }

    #[test]
    fn details_stops_with_the_reason_its_lookups_service_stopped() {
        let outcome = run_creating(
            &["details", "8.8.8.8"],
            move || {
                crate::test_support::engine(TestCapture::with(vec![], Opening::Panics))
                    .resolving(ScriptedLookups::dying(GIVES_UP))
                    .watching(
                        ScriptedNetwork::refusing(GIVES_UP).dying_in_watch("lookups", GIVES_UP),
                    )
                    .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "Sniffer's lookups service stopped: the lookups service gives up\n"
        );
    }

    #[test]
    fn details_stops_when_a_resolution_gives_up() {
        let outcome = run_creating(
            &["details", "8.8.8.8"],
            move || {
                crate::test_support::engine(TestCapture::with(vec![], Opening::Panics))
                    .resolving(ScriptedLookups::dying(GIVES_UP))
                    .watching(ScriptedNetwork::refusing(GIVES_UP))
                    .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "Sniffer's lookups service stopped: the lookups service gives up\n"
        );
    }

    #[test]
    fn a_lookup_that_never_answers_ends_at_its_deadline() {
        let (hold, _entered, release) = Hold::new();
        let sniffer = Sniffer::assemble(
            crate::test_support::engine(TestCapture::with(vec![], Opening::Panics))
                .resolving(ScriptedLookups::dying(GIVES_UP))
                .watching(ScriptedNetwork::refusing(GIVES_UP).holding("lookups", hold))
                .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let google = Need::Addresses(vec![GOOGLE]);
        let readiness = sniffer.ready(
            std::slice::from_ref(&google),
            Some(sniffer.now().instant),
            &crate::test_support::is_never_interrupted,
        );
        assert_eq!(readiness, Readiness::Late(google));
        assert_eq!(
            crate::waiting::answer(readiness),
            Err(CommandFailure::Unable(
                "Sniffer's lookups service didn't answer in time.".to_owned()
            ))
        );
        let _ = release.send(());
        let _ = sniffer.stop();
    }

    fn is_always_interrupted() -> bool {
        true
    }

    #[test]
    fn details_stops_with_no_reason_when_interrupted_before_its_answer() {
        let outcome = run_creating_with(
            &["details", "8.8.8.8"],
            || crate::test_support::engine(TestCapture::with(vec![], Opening::Panics)).parts(),
            "",
            crate::recording::create,
            crate::recording::link,
            is_always_interrupted,
        );
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.output, "");
        assert_eq!(outcome.errors, "");
    }

    #[test]
    fn details_says_when_lookup_answers_cannot_be_kept() {
        let outcome = run_creating(
            &["details", "8.8.8.8"],
            || {
                crate::test_support::engine(TestCapture::with(vec![], Opening::Panics))
                    .resolving(ScriptedLookups::default())
                    .watching(ScriptedNetwork::refusing("the fake has no HTTP"))
                    .with_folders(Err(FolderError::Windows(
                        sniffer_engine::message::Message::new("Windows named no folder"),
                    )))
                    .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 1);
        assert!(
            outcome
                .output
                .contains("Sniffer couldn't keep lookup answers: Windows named no folder"),
            "{}",
            outcome.output
        );
        assert!(
            outcome
                .output
                .contains("Hostname            Couldn't look up: Windows gave no DNS result"),
            "{}",
            outcome.output
        );
    }

    fn sniffer_with_two_deaths() -> Sniffer {
        let (hold, _entered, release) = Hold::new();
        let sniffer = Sniffer::assemble(
            crate::test_support::engine(TestCapture::with(vec![], Opening::Panics))
                .watching(
                    ScriptedNetwork::refusing(NO_SERVER)
                        .dying_in_watch("lists", "the lists service gives up")
                        .holding("lookups", hold)
                        .dying_in_watch("lookups", GIVES_UP),
                )
                .parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert!(crate::test_support::until_true(&sniffer, || sniffer
            .died()
            .is_some()));
        let lists = sniffer.ready(
            &[Need::Lists],
            None,
            &crate::test_support::is_never_interrupted,
        );
        assert!(
            matches!(lists, Readiness::Stopped(Why::Service(ref stopped)) if stopped.cause == Cause::Said(Message::new("the lists service gives up"))),
            "{lists:?}"
        );
        drop(release);
        let lookups_stopped = || {
            sniffer.ready(
                &[Need::Addresses(Vec::new())],
                None,
                &crate::test_support::is_never_interrupted,
            )
        };
        assert!(crate::test_support::until_true(
            &sniffer,
            || lookups_stopped() != Readiness::Ready
        ));
        let lookups = lookups_stopped();
        assert!(
            matches!(lookups, Readiness::Stopped(Why::Service(ref stopped)) if stopped.cause == Cause::Said(Message::new("the lookups service gives up"))),
            "{lookups:?}"
        );
        sniffer
    }

    #[test]
    fn details_names_the_service_that_died_first() {
        let sniffer = sniffer_with_two_deaths();
        let host = crate::test_support::host();
        let mut output = Vec::new();
        assert_eq!(
            look_up(&sniffer, GOOGLE, &mut output, &host).err(),
            Some(CommandFailure::Unable(
                "Sniffer's lists service stopped: the lists service gives up".to_owned()
            ))
        );
        assert_eq!(output, []);
        let _ = sniffer.stop();
    }

    #[test]
    fn a_wait_for_an_answer_names_the_lookups_service_that_died() {
        let sniffer = sniffer_with_two_deaths();
        assert_eq!(
            crate::waiting::answer(sniffer.ready(
                &[Need::Addresses(vec![GOOGLE])],
                None,
                &crate::test_support::is_never_interrupted
            )),
            Err(CommandFailure::Unable(
                "Sniffer's lookups service stopped: the lookups service gives up".to_owned()
            ))
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn details_says_nothing_when_interrupted_while_it_waits_for_a_dead_service() {
        let sniffer = sniffer_with_two_deaths();
        let host = crate::test_support::host().interrupted_by(&is_always_interrupted);
        let mut output = Vec::new();
        assert_eq!(
            look_up(&sniffer, GOOGLE, &mut output, &host).err(),
            Some(CommandFailure::Reported)
        );
        assert_eq!(output, []);
        let _ = sniffer.stop();
    }
}
