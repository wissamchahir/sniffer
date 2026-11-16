use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use super::LookupSystem;
use super::hostname::{DnsReply, Family, HostnameFailure, Question};
use crate::connectivity::Reach;
use crate::lock::Recovered as _;
use crate::network::ScriptedNetwork;
use crate::service::Sink;

const NAME_LIFETIME: Duration = Duration::from_secs(72_883);
const ADDRESS_LIFETIME: Duration = Duration::from_secs(59);

#[derive(Debug)]
enum Pointer {
    Names(Vec<String>),
    Nowhere(Duration),
}

#[derive(Debug, Default)]
struct Script {
    pointers: HashMap<IpAddr, Pointer>,
    addresses: HashMap<String, Vec<IpAddr>>,
    death: Option<String>,
    outage: Option<(String, ScriptedNetwork)>,
    asked: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ScriptedSystem {
    script: Arc<Mutex<Script>>,
}

impl ScriptedSystem {
    #[must_use]
    pub fn dying(reason: &str) -> Self {
        let lookups = Self::default();
        lookups.script().death = Some(reason.to_owned());
        lookups
    }

    fn script(&self) -> MutexGuard<'_, Script> {
        self.script.lock().recovered()
    }

    #[must_use]
    pub fn pointing(self, address: IpAddr, names: &[&str]) -> Self {
        self.script().pointers.insert(
            address,
            Pointer::Names(names.iter().map(|name| (*name).to_owned()).collect()),
        );
        self
    }

    #[must_use]
    pub fn unnamed(self, address: IpAddr, lifetime: Duration) -> Self {
        self.script()
            .pointers
            .insert(address, Pointer::Nowhere(lifetime));
        self
    }

    #[must_use]
    pub fn addressing(self, name: &str, addresses: &[IpAddr]) -> Self {
        self.script()
            .addresses
            .insert(name.to_owned(), addresses.to_vec());
        self
    }

    #[must_use]
    pub fn going_offline_on(self, name: &str, network: &ScriptedNetwork) -> Self {
        self.script().outage = Some((name.to_owned(), network.clone()));
        self
    }

    #[must_use]
    pub fn asked(&self) -> Vec<String> {
        self.script().asked.clone()
    }

    fn answer(&self, question: &Question) -> DnsReply {
        let script = self.script();
        let unknown = DnsReply::Failed(HostnameFailure::NoResult);
        match question {
            Question::Pointer(address) => match script.pointers.get(address) {
                Some(Pointer::Names(names)) => DnsReply::Names {
                    names: names.clone(),
                    lifetime: NAME_LIFETIME,
                },
                Some(Pointer::Nowhere(lifetime)) => DnsReply::Missing {
                    lifetime: *lifetime,
                },
                None => unknown,
            },
            Question::Address { name, family } => {
                let Some(addresses) = script.addresses.get(name) else {
                    return unknown;
                };
                let parsed_addresses: Vec<IpAddr> = addresses
                    .iter()
                    .copied()
                    .filter(|address| Family::of(*address) == *family)
                    .collect();
                if parsed_addresses.is_empty() {
                    DnsReply::Missing {
                        lifetime: Duration::ZERO,
                    }
                } else {
                    DnsReply::Addresses {
                        addresses: parsed_addresses,
                        lifetime: ADDRESS_LIFETIME,
                    }
                }
            }
        }
    }
}

impl LookupSystem for ScriptedSystem {
    fn resolve(&self, question: &Question, reply: Sink<DnsReply>) {
        let name = question.name();
        let (death, outage) = {
            let mut script = self.script();
            script.asked.push(name.clone());
            let outage = script
                .outage
                .as_ref()
                .filter(|(offline_on, _)| *offline_on == name)
                .map(|(_, network)| network.clone());
            (script.death.clone(), outage)
        };
        assert!(death.is_none(), "{}", death.unwrap_or_default());
        if let Some(network) = outage {
            network.set_reach(Reach::Offline);
        }
        reply.has_delivered(self.answer(question));
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::ScriptedSystem;
    use crate::lookups::hostname::{Data, DnsRecord, Section, Status, reply};
    use crate::lookups::{DnsReply, Family, HostnameFailure, LookupSystem as _, Question};
    use crate::service::Sink;

    const GOOGLE: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const GOOGLE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

    fn answer(lookups: &ScriptedSystem, question: &Question) -> Vec<DnsReply> {
        let (sender, receiver) = mpsc::channel();
        lookups.resolve(question, Sink::new(move |reply| sender.send(reply).is_ok()));
        receiver.try_iter().collect()
    }

    fn address(name: &str, family: Family) -> Question {
        Question::Address {
            name: name.to_owned(),
            family,
        }
    }

    #[test]
    fn answers_each_question_once_with_the_kind_and_family_the_real_adapter_gives() {
        let lookups = ScriptedSystem::default()
            .pointing(GOOGLE, &["dns.google"])
            .addressing("dns.google", &[GOOGLE, GOOGLE_V6])
            .addressing("v4.example", &[GOOGLE])
            .unnamed(GOOGLE_V6, Duration::from_secs(517));
        assert_eq!(
            answer(&lookups, &Question::Pointer(GOOGLE)),
            [DnsReply::Names {
                names: vec!["dns.google".to_owned()],
                lifetime: Duration::from_secs(72_883),
            }]
        );
        assert_eq!(
            answer(&lookups, &Question::Pointer(GOOGLE_V6)),
            [DnsReply::Missing {
                lifetime: Duration::from_secs(517),
            }]
        );
        assert_eq!(
            answer(&lookups, &address("dns.google", Family::Ipv4)),
            [DnsReply::Addresses {
                addresses: vec![GOOGLE],
                lifetime: Duration::from_secs(59),
            }]
        );
        assert_eq!(
            answer(&lookups, &address("dns.google", Family::Ipv6)),
            [DnsReply::Addresses {
                addresses: vec![GOOGLE_V6],
                lifetime: Duration::from_secs(59),
            }]
        );
        assert_eq!(
            answer(&lookups, &address("v4.example", Family::Ipv6)),
            [DnsReply::Missing {
                lifetime: Duration::ZERO,
            }]
        );
        assert_eq!(
            answer(
                &lookups,
                &Question::Pointer(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
            ),
            [DnsReply::Failed(HostnameFailure::NoResult)]
        );
        assert_eq!(
            answer(&lookups, &address("8.8.8.8.in-addr.arpa", Family::Ipv4)),
            [DnsReply::Failed(HostnameFailure::NoResult)]
        );
        assert_eq!(
            lookups.asked(),
            [
                "8.8.8.8.in-addr.arpa",
                "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa",
                "dns.google",
                "dns.google",
                "v4.example",
                "1.1.1.1.in-addr.arpa",
                "8.8.8.8.in-addr.arpa",
            ]
        );
    }

    #[test]
    fn answers_the_way_the_real_adapter_does_for_the_same_records() {
        let lookups = ScriptedSystem::default()
            .pointing(GOOGLE, &["dns.google"])
            .addressing("dns.google", &[GOOGLE, GOOGLE_V6])
            .unnamed(GOOGLE_V6, Duration::from_secs(517))
            .addressing("v4.example", &[GOOGLE]);
        let pointer = Question::Pointer(GOOGLE);
        let pointer_records = [DnsRecord::new(
            Section::Answer,
            Data::Name("dns.google".to_owned()),
            Duration::from_secs(72_883),
        )];
        assert_eq!(
            answer(&lookups, &pointer),
            [reply(Status::Answered, &pointer_records, &pointer)]
        );
        let ipv4 = address("dns.google", Family::Ipv4);
        let ipv4_records = [DnsRecord::new(
            Section::Answer,
            Data::Address(GOOGLE),
            Duration::from_secs(59),
        )];
        assert_eq!(
            answer(&lookups, &ipv4),
            [reply(Status::Answered, &ipv4_records, &ipv4)]
        );
        let ipv6 = address("dns.google", Family::Ipv6);
        let ipv6_records = [DnsRecord::new(
            Section::Answer,
            Data::Address(GOOGLE_V6),
            Duration::from_secs(59),
        )];
        assert_eq!(
            answer(&lookups, &ipv6),
            [reply(Status::Answered, &ipv6_records, &ipv6)]
        );
        let unnamed = Question::Pointer(GOOGLE_V6);
        let unnamed_records = [DnsRecord::new(
            Section::Authority,
            Data::Authority {
                minimum: Duration::from_secs(517),
            },
            Duration::from_secs(517),
        )];
        assert_eq!(
            answer(&lookups, &unnamed),
            [reply(Status::Missing, &unnamed_records, &unnamed)]
        );
        let absent = address("v4.example", Family::Ipv6);
        assert_eq!(
            answer(&lookups, &absent),
            [reply(Status::Missing, &[], &absent)]
        );
    }
}
