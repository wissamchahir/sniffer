use std::io::Write;
use std::iter;
use std::net::Ipv4Addr;

use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::lists::details::Place;
use sniffer_engine::lookups::{Answers, Command as LookupCommand, Hostname, Lookup, Registration};
use sniffer_engine::sniffer::Sniffer;
use sniffer_engine::special;

use crate::command::{Command, Failure, Host, unwritable, with_engine};

const STOPPED: &str = "Sniffer's lookups service stopped.";

pub(crate) const COMMANDS: &[Command<'static>] = &[Command {
    name: "details",
    usage: "sniffer details ADDRESS",
    summary: "Looks up one public IPv4 address through RDAP and reverse DNS, and prints its details",
    run: details,
}];

fn details(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let [address] = arguments else {
        return Err(Failure::Usage("details takes one address.".to_owned()));
    };
    let address: Ipv4Addr = address
        .parse()
        .ok()
        .filter(|address| special::is_public(*address))
        .ok_or_else(|| Failure::Usage(format!("{address} is not a public IPv4 address.")))?;
    with_engine(host, |sniffer| {
        settle(sniffer, [address])?;
        let answers = sniffer
            .lookups
            .read(|lookups| lookups.answers(address))
            .ok_or_else(|| Failure::Unable(STOPPED.to_owned()))?;
        let place = sniffer.lists.read(|lists| lists.place(address));
        write!(output, "{}", render(address, &answers, place))
            .map_err(|error| unwritable(&error))?;
        (is_answered(&answers.registration) && is_answered(&answers.hostname))
            .then_some(())
            .ok_or(Failure::Reported)
    })
}

pub(crate) fn settle(
    sniffer: &Sniffer,
    addresses: impl IntoIterator<Item = Ipv4Addr>,
) -> Result<(), Failure> {
    let addresses: Vec<Ipv4Addr> = addresses
        .into_iter()
        .filter(|address| special::is_public(*address))
        .collect();
    for address in &addresses {
        sniffer.lookups.send(LookupCommand::LookUp(*address));
    }
    let has_settled = iter::repeat_with(|| {
        let _ = sniffer.changes.wait(STATISTICS_INTERVAL);
        (
            sniffer.lookups.read(|lookups| {
                addresses
                    .iter()
                    .all(|address| lookups.answers(*address).as_ref().is_some_and(is_settled))
            }),
            sniffer.lookups.is_running(),
        )
    })
    .find(|(is_settled, is_running)| !is_running || *is_settled)
    .is_some_and(|(is_settled, _)| is_settled);
    has_settled
        .then_some(())
        .ok_or_else(|| Failure::Unable(STOPPED.to_owned()))
}

fn is_settled(answers: &Answers) -> bool {
    !matches!(answers.registration, Lookup::Waiting) && !matches!(answers.hostname, Lookup::Waiting)
}

fn is_answered<T>(lookup: &Lookup<T>) -> bool {
    matches!(lookup, Lookup::Found(_) | Lookup::Nothing)
}

pub(crate) fn render(address: Ipv4Addr, answers: &Answers, place: Option<Place>) -> String {
    let registration = |read: fn(&Registration) -> String| match &answers.registration {
        Lookup::Found(registration) => read(registration),
        Lookup::Nothing => "Not registered".to_owned(),
        other => state(other),
    };
    let lines = [
        (
            "Organization",
            registration(|found| listed(found.organization.as_deref())),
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
        (
            "Hostname",
            match &answers.hostname {
                Lookup::Found(hostname) => hostname_text(hostname),
                Lookup::Nothing => "None".to_owned(),
                other => state(other),
            },
        ),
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

fn state<T>(lookup: &Lookup<T>) -> String {
    match lookup {
        Lookup::Offline => "Not looked up, offline".to_owned(),
        Lookup::Failed(reason) => format!("Couldn't look up: {reason}"),
        Lookup::Waiting | Lookup::Nothing | Lookup::Found(_) => "Looking up".to_owned(),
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
                Lookup::Found(registration) => registration
                    .organization
                    .clone()
                    .or_else(|| registration.name.clone()),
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
    use std::time::SystemTime;

    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::lists::details::Place;
    use sniffer_engine::lookups::{Answers, Hostname, Lookup, Registration};
    use sniffer_engine::peers::Peers;

    use super::{lines, render};
    use crate::capture::tests::{Opening, Pc};
    use crate::command::tests::run_with;

    const GOOGLE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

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
            registration: Lookup::Failed("The registry answered 503".to_owned()),
            hostname: Lookup::Waiting,
        };
        assert!(
            render(GOOGLE, &waiting, None).contains("Couldn't look up: The registry answered 503")
        );
        assert!(render(GOOGLE, &waiting, None).contains("Hostname            Looking up"));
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
                registration: Lookup::Waiting,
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
}
