use std::io::Write;
use std::net::Ipv4Addr;
use std::time::Instant;

use sniffer_engine::lists::details::Place;
use sniffer_engine::lookups::{
    Answers, Command as LookupCommand, Hostname, LookUpAnswer, LookUpRefusal, Lookup, Pending,
    Registration,
};
use sniffer_engine::service::Reply;
use sniffer_engine::sniffer::Sniffer;

use crate::command::{Command, Failure, Host, unwritable, with_engine};
use crate::waiting;

const STOPPED: &str = "Sniffer's lookups service stopped.";

pub(crate) const COMMANDS: &[Command<'static>] = &[Command {
    name: "details",
    usage: "sniffer details ADDRESS",
    summary: "Looks up one public IPv4 address through RDAP and reverse DNS, and prints its details",
    run: details,
}];

enum Request {
    Waiting,
    NotPublic,
}

fn details(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let [address] = arguments else {
        return Err(Failure::Usage("details takes one address.".to_owned()));
    };
    let address: Ipv4Addr = address
        .parse()
        .map_err(|_| Failure::Usage(format!("{address} is not a public IPv4 address.")))?;
    with_engine(host, |sniffer| {
        match request(sniffer, host, address)? {
            Request::Waiting => wait_settled(sniffer, host, &[address])?,
            Request::NotPublic => {
                return Err(Failure::Usage(format!(
                    "{address} is not a public IPv4 address."
                )));
            }
        }
        crate::lists::wait_loaded(sniffer, host)?;
        let answers = sniffer
            .lookups
            .read(|lookups| lookups.answers(address))
            .ok_or_else(|| Failure::Unable(STOPPED.to_owned()))?;
        let place = sniffer.lists.read(|lists| lists.place(address));
        if let Some(problem) = sniffer
            .lookups
            .read(|lookups| lookups.problem().map(str::to_owned))
        {
            writeln!(output, "{problem}").map_err(|error| unwritable(&error))?;
        }
        write!(output, "{}", render(address, &answers, place))
            .map_err(|error| unwritable(&error))?;
        (is_answered(&answers.registration) && is_answered(&answers.hostname))
            .then_some(())
            .ok_or(Failure::Reported)
    })
}

fn request(sniffer: &Sniffer, host: &Host<'_>, address: Ipv4Addr) -> Result<Request, Failure> {
    request_within(sniffer, host, address, None)
}

fn request_within(
    sniffer: &Sniffer,
    host: &Host<'_>,
    address: Ipv4Addr,
    deadline: Option<Instant>,
) -> Result<Request, Failure> {
    let (reply, answer) = Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
    sniffer.lookups.send(LookupCommand::LookUp(address, reply));
    match waiting::answer(&answer, deadline, host.is_interrupted) {
        waiting::Waited::Ready(
            LookUpAnswer::Queued | LookUpAnswer::Refused(LookUpRefusal::AlreadyKnown),
        ) => Ok(Request::Waiting),
        waiting::Waited::Ready(LookUpAnswer::Refused(LookUpRefusal::NotPublic)) => {
            Ok(Request::NotPublic)
        }
        waiting::Waited::Ready(LookUpAnswer::Refused(LookUpRefusal::Stopped))
        | waiting::Waited::Stopped(_) => {
            let waited = waiting::until(
                &sniffer.changes,
                &sniffer.lookups,
                deadline,
                host.is_interrupted,
                |_| None::<()>,
            );
            match waited {
                waiting::Waited::Stopped(Some(stopped)) => {
                    Err(Failure::Unable(stopped.to_string()))
                }
                _ => Err(Failure::Unable(STOPPED.to_owned())),
            }
        }
        waiting::Waited::Late => Err(Failure::Unable(STOPPED.to_owned())),
        waiting::Waited::Interrupted => Err(Failure::Reported),
    }
}

fn wait_settled(sniffer: &Sniffer, host: &Host<'_>, addresses: &[Ipv4Addr]) -> Result<(), Failure> {
    waiting::until(
        &sniffer.changes,
        &sniffer.lookups,
        None,
        host.is_interrupted,
        |lookups| {
            addresses
                .iter()
                .all(|address| {
                    lookups
                        .answers(*address)
                        .as_ref()
                        .is_some_and(Answers::is_settled)
                })
                .then_some(())
        },
    )
    .ready(STOPPED)
}

pub(crate) fn settle(
    sniffer: &Sniffer,
    host: &Host<'_>,
    addresses: impl IntoIterator<Item = Ipv4Addr>,
) -> Result<(), Failure> {
    let mut waiting = Vec::new();
    for address in addresses {
        if matches!(request(sniffer, host, address)?, Request::Waiting) {
            waiting.push(address);
        }
    }
    wait_settled(sniffer, host, &waiting)
}

fn is_answered<T>(lookup: &Lookup<T>) -> bool {
    matches!(lookup, Lookup::Found(_) | Lookup::Nothing)
}

pub(crate) fn render(address: Ipv4Addr, answers: &Answers, place: Option<Place>) -> String {
    let registration =
        |read: fn(&Registration) -> String| shown(&answers.registration, read, "Not registered");
    let lines = [
        (
            "Organization",
            registration(|found| listed(found.organization())),
        ),
        (
            "Address block",
            registration(|found| match &found.name {
                Some(name) => format!("{} - {} ({name})", found.first, found.last),
                None => format!("{} - {}", found.first, found.last),
            }),
        ),
        (
            "Registered country",
            registration(|found| listed(found.country.as_deref())),
        ),
        ("Region and city", crate::lists::place_text(place)),
        (
            "Abuse contact",
            registration(|found| listed(found.abuse.as_deref())),
        ),
        ("Hostname", shown(&answers.hostname, hostname_text, "None")),
    ];
    let body: Vec<String> = lines
        .iter()
        .map(|(label, text)| format!("  {label:<18}  {text}"))
        .collect();
    format!("{address}\n{}\n", body.join("\n"))
}

fn listed(text: Option<&str>) -> String {
    text.unwrap_or("Not listed").to_owned()
}

fn hostname_text(hostname: &Hostname) -> String {
    match hostname {
        Hostname::Verified(name) => format!("{name}, verified"),
        Hostname::Unverified(name) => format!("{name}, not verified"),
    }
}

fn shown<T>(lookup: &Lookup<T>, read: impl FnOnce(&T) -> String, nothing: &str) -> String {
    match lookup {
        Lookup::Found(found) => read(found),
        Lookup::Nothing => nothing.to_owned(),
        Lookup::Pending(Pending::Retrying { reason }) => {
            format!("Couldn't look up: {reason}, trying again")
        }
        Lookup::Pending(Pending::Queued | Pending::InFlight) => "Looking up".to_owned(),
        Lookup::Offline => "Not looked up, offline".to_owned(),
        Lookup::Failed(reason) => format!("Couldn't look up: {reason}"),
    }
}

pub(crate) fn lines(
    addresses: &[Ipv4Addr],
    answers: impl Fn(Ipv4Addr) -> Option<Answers>,
) -> String {
    let found: Vec<String> = addresses
        .iter()
        .filter_map(|address| {
            let answers = answers(*address)?;
            let organization = match &answers.registration {
                Lookup::Found(registration) => registration.organization().map(str::to_owned),
                _ => None,
            };
            let hostname = match &answers.hostname {
                Lookup::Found(hostname) => Some(hostname_text(hostname)),
                _ => None,
            };
            (organization.is_some() || hostname.is_some()).then(|| {
                let parts: Vec<String> = [Some(address.to_string()), organization, hostname]
                    .into_iter()
                    .flatten()
                    .collect();
                format!("  {}", parts.join("  "))
            })
        })
        .collect();
    if found.is_empty() {
        String::new()
    } else {
        format!("Lookups\n{}\n", found.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use std::sync::mpsc::{self, Receiver};
    use std::time::{Instant, SystemTime};

    use sniffer_engine::cache::Shelf;
    use sniffer_engine::connectivity::Reach;
    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::http::Exchange;
    use sniffer_engine::lists::Lists;
    use sniffer_engine::lists::details::Place;
    use sniffer_engine::lists::hiding::{MemoryRules, Proposal, RuleBook, Target};
    use sniffer_engine::lists::ip_types::{Answer, HostName, Registered};
    use sniffer_engine::lookups::{
        Answers, Hostname, Lookup, LookupSystem, Pending, Question, Registration, Reply,
    };
    use sniffer_engine::peers::Peers;
    use sniffer_engine::service::Sink;
    use sniffer_engine::sniffer::{Parts, Sniffer};

    use super::{lines, render, request_within};
    use crate::capture::tests::{Opening, Pc};
    use crate::command::Failure;
    use crate::command::Host;
    use crate::command::tests::{run_creating_with, run_with};

    const GOOGLE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

    struct NoShelf;

    impl LookupSystem for NoShelf {
        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            changes.deliver(Reach::Internet);
            Some(Box::new(()))
        }

        fn resolve(&self, _question: &Question, reply: Sink<Reply>) {
            reply.deliver(Reply::Failed("the fake asks nothing".to_owned()));
        }

        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the fake has no HTTP".to_owned())
        }

        fn shelf(&self) -> Result<Option<Shelf>, String> {
            Err("Windows named no folder".to_owned())
        }
    }

    struct Dying {
        is_dying_early: bool,
        gate: Option<Mutex<Receiver<()>>>,
    }

    impl LookupSystem for Dying {
        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            if let Some(gate) = &self.gate {
                let _ = gate.lock().expect("the gate").recv();
            }
            assert!(!self.is_dying_early, "the lookups service gives up");
            changes.deliver(Reach::Internet);
            Some(Box::new(()))
        }

        fn resolve(&self, _question: &Question, _reply: Sink<Reply>) {
            panic!("the lookups service gives up");
        }

        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the lookups service gives up".to_owned())
        }

        fn shelf(&self) -> Result<Option<Shelf>, String> {
            Ok(None)
        }
    }

    fn google() -> Registration {
        Registration {
            first: Ipv4Addr::new(8, 8, 8, 0),
            last: Ipv4Addr::new(8, 8, 8, 255),
            name: Some("GOGL".to_owned()),
            organization: Some("Google LLC".to_owned()),
            country: None,
            abuse: Some("network-abuse@google.com".to_owned()),
            remarks: vec![],
        }
    }

    #[test]
    fn shows_every_detail_of_a_peer_once_both_lookups_answer() {
        let answers = Answers {
            registration: Lookup::Found(google()),
            hostname: Lookup::Found(Hostname::Verified("dns.google".to_owned())),
        };
        let place = Place {
            region: Some("Île-de-France".to_owned()),
            city: Some("Paris".to_owned()),
        };
        assert_eq!(
            render(GOOGLE, &answers, Some(place)),
            "8.8.8.8\n  Organization        Google LLC\n  Address block       8.8.8.0 - 8.8.8.255 (GOGL)\n  Registered country  Not listed\n  Region and city     Paris, Île-de-France\n  Abuse contact       network-abuse@google.com\n  Hostname            dns.google, verified\n"
        );
    }

    #[test]
    fn says_why_a_detail_is_missing() {
        let unnamed = Registration {
            name: None,
            ..google()
        };
        let answers = Answers {
            registration: Lookup::Found(unnamed),
            hostname: Lookup::Found(Hostname::Unverified("spoofed.example".to_owned())),
        };
        assert!(render(GOOGLE, &answers, None).contains("8.8.8.0 - 8.8.8.255\n"));
        assert!(render(GOOGLE, &answers, None).contains("spoofed.example, not verified"));
        let missing = Answers {
            registration: Lookup::Nothing,
            hostname: Lookup::Nothing,
        };
        assert!(render(GOOGLE, &missing, None).contains("Organization        Not registered"));
        assert!(render(GOOGLE, &missing, None).contains("Hostname            None"));
        assert!(render(GOOGLE, &missing, None).contains("Region and city     Unknown"));
        let waiting = Answers {
            registration: Lookup::Pending(Pending::Retrying {
                reason: "The registry answered 503".to_owned(),
            }),
            hostname: Lookup::Pending(Pending::Queued),
        };
        assert!(
            render(GOOGLE, &waiting, None).contains("Couldn't look up: The registry answered 503")
        );
        assert!(render(GOOGLE, &waiting, None).contains("Hostname            Looking up"));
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
        assert!(render(GOOGLE, &answers, None).contains("Organization        GOGL"));
    }

    #[test]
    fn says_when_a_lookup_will_try_again_and_when_it_will_not() {
        let retrying = Answers {
            registration: Lookup::Pending(Pending::Retrying {
                reason: "The registry answered 429".to_owned(),
            }),
            hostname: Lookup::Pending(Pending::InFlight),
        };
        let rendered = render(GOOGLE, &retrying, None);
        assert!(rendered.contains(
            "Organization        Couldn't look up: The registry answered 429, trying again"
        ));
        assert!(rendered.contains("Hostname            Looking up"));
        let failed = Answers {
            registration: Lookup::Failed("No registry lists this address".to_owned()),
            hostname: Lookup::Pending(Pending::Retrying {
                reason: "timed out".to_owned(),
            }),
        };
        let rendered = render(GOOGLE, &failed, None);
        assert!(
            rendered
                .contains("Organization        Couldn't look up: No registry lists this address\n")
        );
        assert!(rendered.contains("Hostname            Couldn't look up: timed out, trying again"));
    }

    #[test]
    fn lists_under_watch_only_the_peers_with_an_answer() {
        let mut peers = Peers::default();
        for remote in [GOOGLE, Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)] {
            peers.record(Datagram {
                ports: sniffer_engine::datagram::Ports {
                    local: 3074,
                    remote: 3074,
                },
                remote,
                local: Ipv4Addr::new(192, 168, 137, 2),
                hardware: None,
                direction: Direction::Received,
                bytes: 100,
                time: SystemTime::UNIX_EPOCH,
            });
        }
        let unnamed = Registration {
            organization: None,
            ..google()
        };
        let addresses: Vec<Ipv4Addr> = peers.iter().map(|peer| peer.address).collect();
        let text = lines(&addresses, |address| match address.octets() {
            [8, ..] => Some(Answers {
                registration: Lookup::Found(google()),
                hostname: Lookup::Found(Hostname::Verified("dns.google".to_owned())),
            }),
            [1, ..] => Some(Answers {
                registration: Lookup::Found(unnamed.clone()),
                hostname: Lookup::Offline,
            }),
            _ => Some(Answers {
                registration: Lookup::Pending(Pending::Queued),
                hostname: Lookup::Nothing,
            }),
        });
        assert_eq!(
            text,
            "Lookups\n  8.8.8.8  Google LLC  dns.google, verified\n  1.1.1.1  GOGL\n"
        );
        assert_eq!(lines(&[], |_| None), "");
    }

    #[test]
    fn details_says_offline_and_refuses_an_address_it_cannot_look_up() {
        let offline = run_with(&["details", "8.8.8.8"], || {
            Pc::with(vec![], Opening::Panics).parts()
        });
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
                "192.168.1.10 is not a public IPv4 address.",
            ),
            (
                &["details", "dns.google"][..],
                "dns.google is not a public IPv4 address.",
            ),
            (&["details"][..], "details takes one address."),
        ] {
            let refused = run_with(arguments, || Pc::with(vec![], Opening::Panics).parts());
            assert_eq!(refused.code, 2);
            assert!(refused.errors.starts_with(problem), "{}", refused.errors);
        }
    }

    #[test]
    fn details_stops_with_the_reason_its_lookups_service_stopped() {
        let outcome = run_with(&["details", "8.8.8.8"], || Parts {
            lookups: Box::new(Dying {
                is_dying_early: true,
                gate: None,
            }),
            ..Pc::with(vec![], Opening::Panics).parts()
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "Sniffer's lookups service stopped: the lookups service gives up\n"
        );
    }

    #[test]
    fn details_stops_when_a_resolution_gives_up() {
        let outcome = run_with(&["details", "8.8.8.8"], || Parts {
            lookups: Box::new(Dying {
                is_dying_early: false,
                gate: None,
            }),
            ..Pc::with(vec![], Opening::Panics).parts()
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "Sniffer's lookups service stopped: the lookups service gives up\n"
        );
    }

    fn is_never_interrupted() -> bool {
        false
    }

    #[test]
    fn a_lookup_that_never_answers_ends_at_its_deadline() {
        let (release, gate) = mpsc::channel();
        let sniffer = Sniffer::assemble(
            Parts {
                lookups: Box::new(Dying {
                    is_dying_early: false,
                    gate: Some(Mutex::new(gate)),
                }),
                ..Pc::with(vec![], Opening::Panics).parts()
            },
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the engine is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &SystemTime::now,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_never_interrupted,
        };
        assert_eq!(
            request_within(&sniffer, &host, GOOGLE, Some(Instant::now())).err(),
            Some(Failure::Unable(
                "Sniffer's lookups service stopped.".to_owned()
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
            || Pc::with(vec![], Opening::Panics).parts(),
            "",
            crate::recording::create,
            &is_always_interrupted,
        );
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.output, "");
        assert_eq!(outcome.errors, "");
    }

    struct Named(Registered);

    impl sniffer_engine::lists::ip_types::Lookups for Named {
        fn host_name(&self, _address: Ipv4Addr) -> Answer<HostName<'_>> {
            Answer::Nothing
        }

        fn registered(&self, _address: Ipv4Addr) -> Answer<&Registered> {
            Answer::Found(&self.0)
        }
    }

    #[test]
    fn agrees_on_one_organization_across_the_column_the_block_and_a_hide_rule() {
        let registration = Registration {
            organization: None,
            ..google()
        };
        let registered = Registered {
            name: registration.name.clone(),
            remarks: registration.remarks.clone(),
            organization: registration.organization.clone(),
        };
        let observed = Lists::default().observe(GOOGLE, &Named(registered));
        assert_eq!(observed.organization.as_deref(), Some("GOGL"));
        let text = lines(&[GOOGLE], |_| {
            Some(Answers {
                registration: Lookup::Found(registration.clone()),
                hostname: Lookup::Nothing,
            })
        });
        assert!(text.contains("8.8.8.8  GOGL"), "{text}");
        let mut book = RuleBook::open(Box::new(MemoryRules::default())).expect("a rule book");
        for organization in ["Rockstar", "gogl"] {
            let approved =
                match RuleBook::propose(Target::Organization(organization.to_owned()), None) {
                    Proposal::Clear(approved) => approved,
                    Proposal::Warn(warned) => warned.confirm(),
                };
            book.add(approved).expect("a rule");
        }
        let sorted = book.sort([observed]);
        assert_eq!(sorted.hidden.len(), 1);
        assert_eq!(
            sorted.hidden.first().map(|(_, rule)| rule.target.clone()),
            Some(Target::Organization("gogl".to_owned()))
        );
    }

    #[test]
    fn details_says_when_lookup_answers_cannot_be_kept() {
        let outcome = run_with(&["details", "8.8.8.8"], || {
            let mut parts = Pc::with(vec![], Opening::Panics).parts();
            parts.lookups = Box::new(NoShelf);
            parts
        });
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
                .contains("Hostname            Couldn't look up: the fake asks nothing"),
            "{}",
            outcome.output
        );
    }
}
