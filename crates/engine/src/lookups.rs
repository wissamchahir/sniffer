mod bootstrap;
mod hostname;
mod kept;
mod registration;
mod registry;
mod service;
#[cfg(windows)]
mod windows;

use std::borrow::Borrow;
use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::cache::Shelf;
use crate::connectivity::Reach;
use crate::http::{Exchange, Incoming, Outgoing};
use crate::lists::ip_types::{self, Answer, Registered};
use crate::service::Sink;

pub use bootstrap::Bootstrap;
pub use hostname::{Hostname, Question, Reply};
pub use registration::Registration;
pub use registry::{Fetch, Job, Wanted};
pub use service::{Asked, Command, Event, LookupService};
#[cfg(windows)]
pub use windows::WindowsLookups;

pub trait LookupSystem: Send + 'static {
    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>>;

    fn resolve(&self, question: &Question, reply: Sink<Reply>);

    fn exchange(&self) -> Result<Box<dyn Exchange>, String>;

    fn shelf(&self) -> Option<Shelf>;
}

const UNPLUGGED: &str = "Sniffer looks nothing up without a network";

pub struct Unplugged;

impl LookupSystem for Unplugged {
    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
        changes.deliver(Reach::Offline);
        Some(Box::new(()))
    }

    fn resolve(&self, _question: &Question, reply: Sink<Reply>) {
        reply.deliver(Reply::Failed(UNPLUGGED.to_owned()));
    }

    fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
        Ok(Box::new(Self))
    }

    fn shelf(&self) -> Option<Shelf> {
        None
    }
}

impl Exchange for Unplugged {
    fn exchange(&mut self, _outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
        Err(UNPLUGGED.to_owned())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup<T> {
    Waiting,
    Offline,
    Failed(String),
    Nothing,
    Found(T),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answers {
    pub registration: Lookup<Registration>,
    pub hostname: Lookup<Hostname>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lookups {
    found: HashMap<Ipv4Addr, Answers>,
    is_offline: bool,
}

impl Lookups {
    #[must_use]
    pub fn answers(&self, address: Ipv4Addr) -> Option<Answers> {
        let found = self.found.get(&address)?;
        Some(Answers {
            registration: self.shown(&found.registration),
            hostname: self.shown(&found.hostname),
        })
    }

    fn shown<T: Clone>(&self, lookup: &Lookup<T>) -> Lookup<T> {
        match lookup {
            Lookup::Waiting if self.is_offline => Lookup::Offline,
            other => other.clone(),
        }
    }

    #[must_use]
    pub fn answered(&self, addresses: impl IntoIterator<Item = Ipv4Addr>) -> Answered {
        Answered(
            addresses
                .into_iter()
                .filter_map(|address| {
                    let answers = self.answers(address)?;
                    let host_name = answer(answers.hostname, |hostname| match hostname {
                        Hostname::Verified(name) => Named {
                            name,
                            is_verified: true,
                        },
                        Hostname::Unverified(name) => Named {
                            name,
                            is_verified: false,
                        },
                    });
                    let registered = answer(answers.registration, |registration| Registered {
                        name: registration.name,
                        remarks: registration.remarks,
                        organization: registration.organization,
                    });
                    Some((address, (host_name, registered)))
                })
                .collect(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Named {
    name: String,
    is_verified: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answered(HashMap<Ipv4Addr, (Answer<Named>, Answer<Registered>)>);

impl ip_types::Lookups for Answered {
    fn host_name(&self, address: Ipv4Addr) -> Answer<ip_types::HostName<'_>> {
        match self.0.get(&address).map(|(host_name, _)| host_name) {
            Some(Answer::Found(named)) => Answer::Found(ip_types::HostName {
                name: &named.name,
                is_verified: named.is_verified,
            }),
            Some(Answer::Offline) => Answer::Offline,
            Some(Answer::Nothing) => Answer::Nothing,
            _ => Answer::Waiting,
        }
    }

    fn registered(&self, address: Ipv4Addr) -> Answer<&Registered> {
        lent(self.0.get(&address).map(|(_, registered)| registered))
    }
}

fn answer<T, U>(lookup: Lookup<T>, read: impl FnOnce(T) -> U) -> Answer<U> {
    match lookup {
        Lookup::Waiting | Lookup::Failed(_) => Answer::Waiting,
        Lookup::Offline => Answer::Offline,
        Lookup::Nothing => Answer::Nothing,
        Lookup::Found(found) => Answer::Found(read(found)),
    }
}

fn lent<Held: Borrow<Lent>, Lent: ?Sized>(answer: Option<&Answer<Held>>) -> Answer<&Lent> {
    match answer {
        Some(Answer::Found(found)) => Answer::Found(found.borrow()),
        Some(Answer::Offline) => Answer::Offline,
        Some(Answer::Nothing) => Answer::Nothing,
        _ => Answer::Waiting,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{
        Answered, Answers, Hostname, Lookup, LookupSystem, Lookups, Question, Registration, Reply,
        UNPLUGGED, Unplugged,
    };
    use crate::connectivity::Reach;
    use crate::http::{HttpsAddress, Outgoing};
    use crate::lists::Lists;
    use crate::lists::hiding::{MemoryRules, Proposal, RuleBook, Target};
    use crate::lists::ip_types::{
        Answer, Classification, HostName, IpType, Lookups as _, Matched, Registered, Typing,
    };
    use crate::service::Sink;

    const MOBILE: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 160);
    const FIXED: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 161);
    const FAILED: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 162);
    const UNASKED: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 163);
    const NO_NAME: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 164);

    fn heard() -> Answered {
        let answers = |registration, hostname| Answers {
            registration,
            hostname,
        };
        let registration = Registration {
            first: MOBILE,
            last: MOBILE,
            name: Some("EXAMPLE-NET".to_owned()),
            organization: Some("Example Mobile".to_owned()),
            country: None,
            abuse: None,
            remarks: vec!["Customer lines".to_owned()],
        };
        let mobile_name = Hostname::Verified("host-7.mobile.example.net".to_owned());
        let fixed_name = Hostname::Unverified("host-8.ftth.example.net".to_owned());
        Lookups {
            found: HashMap::from([
                (
                    MOBILE,
                    answers(Lookup::Found(registration), Lookup::Found(mobile_name)),
                ),
                (FIXED, answers(Lookup::Nothing, Lookup::Found(fixed_name))),
                (
                    FAILED,
                    answers(Lookup::Nothing, Lookup::Failed("timed out".to_owned())),
                ),
                (NO_NAME, answers(Lookup::Nothing, Lookup::Nothing)),
            ]),
            is_offline: false,
        }
        .answered([MOBILE, FIXED, FAILED, NO_NAME, UNASKED])
    }

    #[test]
    fn answers_the_ip_types_with_what_each_lookup_found() {
        let answered = heard();
        assert_eq!(
            [MOBILE, FIXED, FAILED, NO_NAME, UNASKED].map(|address| answered.host_name(address)),
            [
                Answer::Found(HostName {
                    name: "host-7.mobile.example.net",
                    is_verified: true,
                }),
                Answer::Found(HostName {
                    name: "host-8.ftth.example.net",
                    is_verified: false,
                }),
                Answer::Waiting,
                Answer::Nothing,
                Answer::Waiting,
            ]
        );
        let registered = Registered {
            name: Some("EXAMPLE-NET".to_owned()),
            remarks: vec!["Customer lines".to_owned()],
            organization: Some("Example Mobile".to_owned()),
        };
        assert_eq!(
            [MOBILE, FIXED, FAILED, NO_NAME, UNASKED].map(|address| answered.registered(address)),
            [
                Answer::Found(&registered),
                Answer::Nothing,
                Answer::Nothing,
                Answer::Nothing,
                Answer::Waiting,
            ]
        );
        let offline = Lookups {
            found: HashMap::from([(
                FAILED,
                Answers {
                    registration: Lookup::Waiting,
                    hostname: Lookup::Waiting,
                },
            )]),
            is_offline: true,
        }
        .answered([FAILED]);
        assert_eq!(
            (offline.host_name(FAILED), offline.registered(FAILED)),
            (Answer::Offline, Answer::Offline)
        );
    }

    #[test]
    fn types_and_hides_each_peer_by_what_its_lookups_answered() {
        let answered = heard();
        let lists = Lists::default();
        let typed = lists.observe(MOBILE, &answered);
        assert_eq!(
            typed.classification,
            Classification::Known(Typing {
                ip_type: IpType::Mobile,
                matched: Matched::HostName,
                is_stale: false,
            })
        );
        assert_eq!(typed.organization.as_deref(), Some("Example Mobile"));
        let waiting = lists.observe(UNASKED, &answered);
        for peer in [&waiting, &lists.observe(FAILED, &answered)] {
            assert!(matches!(
                peer.classification,
                Classification::Provisional(_)
            ));
        }
        let mut book = RuleBook::open(Box::new(MemoryRules::default())).expect("a rule book");
        let approve = |target| match RuleBook::propose(target, None) {
            Proposal::Clear(approved) => approved,
            Proposal::Warn(warned) => warned.confirm(),
        };
        let rule = book
            .add(approve(Target::Organization("Example Mobile".to_owned())))
            .expect("a rule");
        book.add(approve(Target::Type(IpType::GameServer)))
            .expect("a rule");
        let sorted = book.sort([typed, waiting]);
        assert_eq!(
            sorted
                .shown
                .iter()
                .map(|peer| peer.address)
                .collect::<Vec<_>>(),
            [UNASKED]
        );
        assert_eq!(
            sorted
                .hidden
                .iter()
                .map(|(peer, hiding)| (peer.address, hiding.id))
                .collect::<Vec<_>>(),
            [(MOBILE, rule)]
        );
    }

    #[test]
    fn an_unverified_mobile_name_does_not_make_a_peer_mobile() {
        let address = Ipv4Addr::new(81, 2, 69, 165);
        let answered = Lookups {
            found: HashMap::from([(
                address,
                Answers {
                    registration: Lookup::Nothing,
                    hostname: Lookup::Found(Hostname::Unverified(
                        "host-9.mobile.example.net".to_owned(),
                    )),
                },
            )]),
            is_offline: false,
        }
        .answered([address]);
        assert_eq!(
            Lists::default().observe(address, &answered).classification,
            Classification::Known(Typing {
                ip_type: IpType::Unknown,
                matched: Matched::Nothing,
                is_stale: false,
            })
        );
    }

    #[test]
    fn an_unplugged_system_reports_offline_and_reaches_nothing() {
        let (sender, receiver) = mpsc::channel();
        let watch = Unplugged.watch_reach(Sink::new(move |reach| sender.send(reach).is_ok()));
        assert!(watch.is_some());
        assert_eq!(receiver.try_recv(), Ok(Reach::Offline));
        let (sender, receiver) = mpsc::channel();
        Unplugged.resolve(
            &Question::Pointer(Ipv4Addr::new(8, 8, 8, 8)),
            Sink::new(move |reply| sender.send(reply).is_ok()),
        );
        assert!(matches!(receiver.try_recv(), Ok(Reply::Failed(_))));
        let address =
            HttpsAddress::parse("https://rdap.arin.net/registry/").expect("an HTTPS base");
        let refused = LookupSystem::exchange(&Unplugged).map(|mut exchange| {
            exchange
                .exchange(&Outgoing {
                    address: &address,
                    headers: vec![],
                    budget: Duration::from_secs(30),
                })
                .err()
        });
        assert_eq!(refused, Ok(Some(UNPLUGGED.to_owned())));
        assert!(Unplugged.shelf().is_none());
    }
}
