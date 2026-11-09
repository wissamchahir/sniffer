use std::io::Write;
use std::net::IpAddr;
use std::time::Instant;

use sniffer_engine::location::Place;
use sniffer_engine::lookups::{
    Answers, Command as LookupCommand, LookUpAnswer, LookUpRefusal, Lookup, Registration,
};
use sniffer_engine::service::Reply;
use sniffer_engine::sniffer::Sniffer;

use crate::command::{CommandFailure, Host, Subcommand, unwritable, with_engine};
use crate::waiting;

const STOPPED: &str = "Sniffer's lookups service stopped.";
const LABEL_WIDTH: usize = 18;

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "details",
    usage: "sniffer details ADDRESS",
    summary: "Looks up one public IP address through RDAP and reverse DNS, and prints its details",
    run: details,
}];

enum LookupRequest {
    Waiting,
    NotPublic,
}

fn details(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let [address] = arguments else {
        return Err(CommandFailure::Usage(
            "details takes one address.".to_owned(),
        ));
    };
    let address: IpAddr = address
        .parse()
        .map_err(|_| CommandFailure::Usage(format!("{address} is not a public IP address.")))?;
    with_engine(host, |sniffer| look_up(sniffer, address, output, host))
}

fn look_up(
    sniffer: &Sniffer,
    address: IpAddr,
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    match request(sniffer, host, address)? {
        LookupRequest::Waiting => wait_settled(sniffer, host, &[address])?,
        LookupRequest::NotPublic => {
            return Err(CommandFailure::Usage(format!(
                "{address} is not a public IP address."
            )));
        }
    }
    crate::lists::wait_loaded(sniffer, host)?;
    let answers = read_answers(sniffer, address)?;
    let place = sniffer.lists.read(|lists| lists.place(address));
    if let Some(problem) = sniffer.lookups.read(|lookups| lookups.problem().cloned()) {
        writeln!(output, "{}", crate::wording::lookup_problem(&problem))
            .map_err(|error| unwritable(&error))?;
    }
    write!(output, "{}", render(address, &answers, place)).map_err(|error| unwritable(&error))?;
    (is_answered(&answers.registration) && is_answered(&answers.hostname))
        .then_some(())
        .ok_or(CommandFailure::Reported)
}

fn read_answers(sniffer: &Sniffer, address: IpAddr) -> Result<Answers, CommandFailure> {
    sniffer
        .lookups
        .read(|lookups| lookups.answers(address))
        .ok_or_else(|| stop_failure(sniffer))
}

fn stop_failure(sniffer: &Sniffer) -> CommandFailure {
    match crate::capture::stopped(sniffer) {
        Err(failure) => failure,
        Ok(()) => CommandFailure::Unable(STOPPED.to_owned()),
    }
}

fn request(
    sniffer: &Sniffer,
    host: &Host<'_>,
    address: IpAddr,
) -> Result<LookupRequest, CommandFailure> {
    request_within(sniffer, host, address, None)
}

fn request_within(
    sniffer: &Sniffer,
    host: &Host<'_>,
    address: IpAddr,
    deadline: Option<Instant>,
) -> Result<LookupRequest, CommandFailure> {
    let (reply, answer) = Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
    sniffer
        .lookups
        .has_sent(LookupCommand::LookUp(address, reply));
    match waiting::answer(&answer, deadline, host.is_interrupted) {
        waiting::Waited::Ready(
            LookUpAnswer::Queued | LookUpAnswer::Refused(LookUpRefusal::AlreadyKnown),
        ) => Ok(LookupRequest::Waiting),
        waiting::Waited::Ready(LookUpAnswer::Refused(LookUpRefusal::NotPublic)) => {
            Ok(LookupRequest::NotPublic)
        }
        waiting::Waited::Ready(LookUpAnswer::Refused(LookUpRefusal::Stopped))
        | waiting::Waited::Stopped(_) => {
            match waiting::until(
                &sniffer.changes,
                &sniffer.lookups,
                deadline,
                host.is_interrupted,
                |_| None::<()>,
            ) {
                waiting::Waited::Interrupted => Err(CommandFailure::Reported),
                waiting::Waited::Ready(())
                | waiting::Waited::Stopped(_)
                | waiting::Waited::Late => Err(stop_failure(sniffer)),
            }
        }
        waiting::Waited::Late => Err(stop_failure(sniffer)),
        waiting::Waited::Interrupted => Err(CommandFailure::Reported),
    }
}

fn wait_settled(
    sniffer: &Sniffer,
    host: &Host<'_>,
    addresses: &[IpAddr],
) -> Result<(), CommandFailure> {
    match waiting::until(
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
    ) {
        waiting::Waited::Ready(()) => Ok(()),
        waiting::Waited::Interrupted => Err(CommandFailure::Reported),
        waiting::Waited::Stopped(_) | waiting::Waited::Late => Err(stop_failure(sniffer)),
    }
}

pub(crate) fn settle(
    sniffer: &Sniffer,
    host: &Host<'_>,
    addresses: impl IntoIterator<Item = impl Into<IpAddr>>,
) -> Result<(), CommandFailure> {
    let mut waiting = Vec::new();
    for address in addresses.into_iter().map(Into::into) {
        if matches!(request(sniffer, host, address)?, LookupRequest::Waiting) {
            waiting.push(address);
        }
    }
    wait_settled(sniffer, host, &waiting)
}

fn is_answered<T>(lookup: &Lookup<T>) -> bool {
    matches!(lookup, Lookup::Found(_) | Lookup::Nothing)
}

fn render(address: IpAddr, answers: &Answers, place: Option<Place>) -> String {
    let registration = |read: fn(&Registration) -> String| {
        crate::wording::lookup(&answers.registration, read, "Not registered")
    };
    let lines = [
        (
            "Organization",
            registration(|found| listed(found.organization())),
        ),
        (
            "Address block",
            registration(|found| match &found.name {
                Some(name) => format!(
                    "{} - {} ({})",
                    found.first_address,
                    found.last_address,
                    crate::wording::shown(name)
                ),
                None => format!("{} - {}", found.first_address, found.last_address),
            }),
        ),
        (
            "Registered country",
            registration(|found| listed(found.country.as_deref())),
        ),
        ("Region and city", crate::wording::place_text(place)),
        (
            "Abuse contact",
            registration(|found| listed(found.abuse.as_deref())),
        ),
        (
            "Hostname",
            crate::wording::lookup(&answers.hostname, ToString::to_string, "None"),
        ),
    ];
    let body: Vec<String> = lines
        .iter()
        .map(|(label, text)| format!("  {label:<LABEL_WIDTH$}  {text}"))
        .collect();
    format!("{address}\n{}\n", body.join("\n"))
}

fn listed(text: Option<&str>) -> String {
    text.map_or_else(|| "Not listed".to_owned(), crate::wording::shown)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc::{self, Receiver};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime};

    use sniffer_engine::connectivity::Reach;
    use sniffer_engine::folders::FolderError;
    use sniffer_engine::http::{Exchange, Headers, HttpsAddress, Incoming, Outgoing};
    use sniffer_engine::lists::{ListsSystem, SHA_256_BYTES};
    use sniffer_engine::location::Place;
    use sniffer_engine::lookups::{
        Answers, DnsReply, Host as LookupHost, HostnameFailure, Lookup, LookupFailure,
        LookupSystem, Pending, Question, Registration, ResolvedHostname,
    };
    use sniffer_engine::message::Message;
    use sniffer_engine::network::Network;
    use sniffer_engine::service::{Cause, Sink};
    use sniffer_engine::sniffer::{Parts, Sniffer};

    use super::{look_up, read_answers, render, request_within, wait_settled};
    use crate::capture::tests::{IntoParts, Opening, TestCapture};
    use crate::command::CommandFailure;
    use crate::command::Host;
    use crate::command::tests::{run_creating, run_creating_with};
    use crate::waiting::{Waited, until};
    use sniffer_engine::test_support::GOOGLE as GOOGLE_IPV4;

    const GOOGLE: IpAddr = IpAddr::V4(GOOGLE_IPV4);

    struct Names;

    impl LookupSystem for Names {
        fn resolve(&self, question: &Question, reply: Sink<DnsReply>) {
            let answer = match question {
                Question::Pointer(_) => DnsReply::Names {
                    names: vec!["dns.google".to_owned()],
                    lifetime: Duration::from_secs(72_883),
                },
                Question::Address { .. } => DnsReply::Addresses {
                    addresses: vec![IpAddr::V6(
                        "2001:4860:4860::8888".parse().expect("an address"),
                    )],
                    lifetime: Duration::from_secs(59),
                },
            };
            reply.has_delivered(answer);
        }
    }

    struct Served;

    impl Network for Served {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Ok(Box::new(Pages))
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            changes.has_delivered(Reach::Internet);
            Some(Box::new(()))
        }
    }

    struct Pages;

    impl Exchange for Pages {
        fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
            let address = outgoing.address().text();
            let body: Vec<u8> = match address {
                "https://data.iana.org/rdap/ipv6.json" => br#"{"services":[[["2001:4860::/32"],["https:\/\/rdap.arin.net\/registry\/"]]]}"#.to_vec(),
                "https://rdap.arin.net/registry/ip/2001:4860:4860::8888" => br#"{"startAddress":"2001:4860::","endAddress":"2001:4860:ffff:ffff:ffff:ffff:ffff:ffff","name":"GOOGLE","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Google LLC"],["kind",{},"text","org"]]]}]}"#.to_vec(),
                _ => return Err("no such page in the fake".to_owned()),
            };
            Ok(Incoming::new(
                200,
                address.to_owned(),
                SystemTime::now(),
                Headers::default(),
                Box::new(std::io::Cursor::new(body)),
            ))
        }
    }

    #[test]
    fn serves_the_two_pages_the_ipv6_details_test_names_and_no_other() {
        let mut pages = Pages;
        for text in [
            "https://data.iana.org/rdap/ipv6.json",
            "https://rdap.arin.net/registry/ip/2001:4860:4860::8888",
        ] {
            let address = HttpsAddress::parse(text).expect("an HTTPS address");
            let outgoing = Outgoing::new(&address, Vec::new(), Duration::from_secs(30));
            assert!(pages.exchange(&outgoing).is_ok(), "{text}");
        }
        let unknown = HttpsAddress::parse("https://rdap.example.net/registry/ip/2001:db8::1")
            .expect("an HTTPS address");
        let outgoing = Outgoing::new(&unknown, Vec::new(), Duration::from_secs(30));
        assert_eq!(
            pages.exchange(&outgoing).err(),
            Some("no such page in the fake".to_owned())
        );
    }

    struct NoShelf;

    impl LookupSystem for NoShelf {
        fn resolve(&self, _question: &Question, reply: Sink<DnsReply>) {
            reply.has_delivered(DnsReply::Failed(HostnameFailure::NoResult));
        }
    }

    impl Network for NoShelf {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the fake has no HTTP".to_owned())
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            changes.has_delivered(Reach::Internet);
            Some(Box::new(()))
        }
    }

    #[derive(Clone)]
    struct Dying {
        is_dying_early: bool,
        gate: Option<Arc<Mutex<Receiver<()>>>>,
    }

    impl LookupSystem for Dying {
        fn resolve(&self, _question: &Question, _reply: Sink<DnsReply>) {
            panic!("the lookups service gives up");
        }
    }

    impl Network for Dying {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the lookups service gives up".to_owned())
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            if std::thread::current().name() == Some("lookups") {
                if let Some(gate) = &self.gate {
                    let _ = gate.lock().expect("the gate").recv();
                }
                assert!(!self.is_dying_early, "the lookups service gives up");
            }
            changes.has_delivered(Reach::Internet);
            Some(Box::new(()))
        }
    }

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
            render(GOOGLE, &answers, Some(place)),
            "8.8.8.8\n  Organization        Google LLC\n  Address block       8.8.8.0 - 8.8.8.255 (GOGL)\n  Registered country  Not listed\n  Region and city     Paris, Île-de-France\n  Abuse contact       network-abuse@google.com\n  Hostname            dns.google, verified\n"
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
            render(peer, &answers, None),
            "2001:4860:4860::8888
  Organization        Google LLC
  Address block       2001:4860:: - 2001:4860:ffff:ffff:ffff:ffff:ffff:ffff (GOGL)
  Registered country  Not listed
  Region and city     Unknown
  Abuse contact       network-abuse@google.com
  Hostname            dns.google, verified
"
        );
    }

    #[test]
    fn details_prints_an_ipv6_peers_organization_block_and_verified_hostname() {
        let outcome = run_creating(
            &["details", "2001:4860:4860::8888"],
            || {
                let mut parts = TestCapture::with(vec![], Opening::Panics).parts();
                parts.lookups = Box::new(Names);
                parts.network = Arc::new(Served);
                parts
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
        let text = render(GOOGLE, &answers, None);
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
                reason: LookupFailure::Status(503),
                host: LookupHost::Open,
            }),
            hostname: Lookup::Pending(Pending::Queued {
                host: LookupHost::Open,
            }),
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
                reason: LookupFailure::Status(429),
                host: LookupHost::Open,
            }),
            hostname: Lookup::Pending(Pending::InFlight {
                host: LookupHost::Open,
            }),
        };
        let rendered = render(GOOGLE, &retrying, None);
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
        let rendered = render(GOOGLE, &failed, None);
        assert!(
            rendered
                .contains("Organization        Couldn't look up: No registry lists this address\n")
        );
        assert!(rendered.contains(
            "Hostname            Couldn't look up: Windows didn't answer the DNS query within 10 seconds, trying again"
        ));
    }

    #[test]
    fn details_says_offline_and_refuses_an_address_it_cannot_look_up() {
        let offline = run_creating(
            &["details", "8.8.8.8"],
            || TestCapture::with(vec![], Opening::Panics).parts(),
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
                || TestCapture::with(vec![], Opening::Panics).parts(),
                "",
                crate::recording::create,
            );
            assert_eq!(refused.code, 2);
            assert!(refused.errors.starts_with(problem), "{}", refused.errors);
        }
    }

    #[test]
    fn details_stops_with_the_reason_its_lookups_service_stopped() {
        let dying = Dying {
            is_dying_early: true,
            gate: None,
        };
        let outcome = run_creating(
            &["details", "8.8.8.8"],
            move || Parts {
                lookups: Box::new(dying.clone()),
                network: Arc::new(dying.clone()),
                ..TestCapture::with(vec![], Opening::Panics).parts()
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
        let dying = Dying {
            is_dying_early: false,
            gate: None,
        };
        let outcome = run_creating(
            &["details", "8.8.8.8"],
            move || Parts {
                lookups: Box::new(dying.clone()),
                network: Arc::new(dying.clone()),
                ..TestCapture::with(vec![], Opening::Panics).parts()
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

    fn is_never_interrupted() -> bool {
        false
    }

    #[test]
    fn a_lookup_that_never_answers_ends_at_its_deadline() {
        let (release, gate) = mpsc::channel();
        let dying = Dying {
            is_dying_early: false,
            gate: Some(Arc::new(Mutex::new(gate))),
        };
        let sniffer = Sniffer::assemble(
            Parts {
                lookups: Box::new(dying.clone()),
                network: Arc::new(dying.clone()),
                ..TestCapture::with(vec![], Opening::Panics).parts()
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
            Some(CommandFailure::Unable(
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
            || TestCapture::with(vec![], Opening::Panics).parts(),
            "",
            crate::recording::create,
            &is_always_interrupted,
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
                let mut parts = TestCapture::with(vec![], Opening::Panics).parts();
                parts.lookups = Box::new(NoShelf);
                parts.network = Arc::new(NoShelf);
                parts.folders = Err(FolderError::Windows("Windows named no folder".to_owned()));
                parts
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

    #[derive(Clone, Default)]
    struct DyingServices {
        gate: Option<Arc<Mutex<Receiver<()>>>>,
    }

    impl ListsSystem for DyingServices {
        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
            None
        }
    }

    impl Network for DyingServices {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the tests reach no server".to_owned())
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            match std::thread::current().name() {
                Some("lists") => panic!("the lists service gives up"),
                Some("lookups") => {
                    if let Some(gate) = &self.gate {
                        let _ = gate.lock().expect("the gate").recv();
                    }
                    panic!("the lookups service gives up");
                }
                _ => {
                    changes.has_delivered(Reach::Internet);
                    Some(Box::new(()))
                }
            }
        }
    }

    fn sniffer_with_two_deaths() -> Sniffer {
        let (release, gate) = mpsc::channel();
        let network = Arc::new(DyingServices {
            gate: Some(Arc::new(Mutex::new(gate))),
        });
        let sniffer = Sniffer::assemble(
            Parts {
                network: network.clone(),
                lists: network,
                ..TestCapture::with(vec![], Opening::Panics).parts()
            },
            None,
        )
        .expect("the Sniffer starts");
        let lists = until(
            &sniffer.changes,
            &sniffer.lists,
            Some(Instant::now() + Duration::from_secs(5)),
            &is_never_interrupted,
            |_| None::<()>,
        );
        assert!(
            matches!(lists, Waited::Stopped(Some(ref stopped)) if stopped.cause == Cause::Said(Message::new("the lists service gives up"))),
            "{lists:?}"
        );
        drop(release);
        let lookups = until(
            &sniffer.changes,
            &sniffer.lookups,
            Some(Instant::now() + Duration::from_secs(5)),
            &is_never_interrupted,
            |_| None::<()>,
        );
        assert!(
            matches!(lookups, Waited::Stopped(Some(ref stopped)) if stopped.cause == Cause::Said(Message::new("the lookups service gives up"))),
            "{lookups:?}"
        );
        sniffer
    }

    #[test]
    fn details_names_the_service_that_died_first() {
        let sniffer = sniffer_with_two_deaths();
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &SystemTime::now,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_never_interrupted,
        };
        let mut output = Vec::new();
        assert_eq!(
            look_up(&sniffer, GOOGLE, &mut output, &host).err(),
            Some(CommandFailure::Unable(
                "Sniffer's lists service stopped: the lists service gives up".to_owned()
            ))
        );
        assert_eq!(output, []);
        let _ = sniffer.stop();
        let fake = DyingServices::default();
        assert_eq!(fake.sha256(b"abc"), None);
        assert!(fake.watch_reach(Sink::new(|_| true)).is_some());
    }

    #[test]
    fn details_names_the_service_that_died_first_while_it_waits_for_an_answer() {
        let sniffer = sniffer_with_two_deaths();
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &SystemTime::now,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_never_interrupted,
        };
        assert_eq!(
            wait_settled(&sniffer, &host, &[GOOGLE]).err(),
            Some(CommandFailure::Unable(
                "Sniffer's lists service stopped: the lists service gives up".to_owned()
            ))
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn details_says_nothing_when_interrupted_while_it_waits_for_a_dead_service() {
        let sniffer = sniffer_with_two_deaths();
        let calls = AtomicU64::new(0);
        let is_interrupted = || calls.fetch_add(1, Ordering::Relaxed) > 0;
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &SystemTime::now,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_interrupted,
        };
        sniffer.changes.doorbell().ring();
        assert_eq!(
            request_within(&sniffer, &host, GOOGLE, None).err(),
            Some(CommandFailure::Reported)
        );
        sniffer.changes.doorbell().ring();
        assert_eq!(
            wait_settled(&sniffer, &host, &[GOOGLE]).err(),
            Some(CommandFailure::Reported)
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn details_names_the_service_that_died_first_when_an_answer_vanishes() {
        let sniffer = sniffer_with_two_deaths();
        assert_eq!(
            read_answers(&sniffer, GOOGLE).err(),
            Some(CommandFailure::Unable(
                "Sniffer's lists service stopped: the lists service gives up".to_owned()
            ))
        );
        let _ = sniffer.stop();
    }
}
