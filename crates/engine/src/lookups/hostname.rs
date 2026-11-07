use std::net::Ipv4Addr;
use std::time::Duration;

const LONGEST_NAME: usize = 253;
const LONGEST_LABEL: usize = 63;
#[cfg(any(windows, test))]
const LONGEST_TTL: u32 = i32::MAX.unsigned_abs();

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hostname {
    Unverified(String),
    Verified(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Question {
    Pointer(Ipv4Addr),
    Address(String),
}

impl Question {
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::Pointer(address) => {
                let [first, second, third, fourth] = address.octets();
                format!("{fourth}.{third}.{second}.{first}.in-addr.arpa")
            }
            Self::Address(name) => name.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Records {
        names: Vec<String>,
        addresses: Vec<Ipv4Addr>,
        lifetime: Duration,
    },
    Missing {
        lifetime: Duration,
    },
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Verify {
        name: String,
        lifetime: Duration,
    },
    Done {
        hostname: Option<Hostname>,
        lifetime: Duration,
    },
    Failed(String),
}

#[must_use]
pub(crate) fn after_pointer(reply: Reply) -> Step {
    match reply {
        Reply::Records {
            names, lifetime, ..
        } => match names.first().and_then(|name| hostname_text(name)) {
            Some(name) => Step::Verify { name, lifetime },
            None => Step::Done {
                hostname: None,
                lifetime,
            },
        },
        Reply::Missing { lifetime } => Step::Done {
            hostname: None,
            lifetime,
        },
        Reply::Failed(reason) => Step::Failed(reason),
    }
}

#[must_use]
pub(crate) fn after_address(
    name: String,
    lifetime: Duration,
    reply: Reply,
    peer: Ipv4Addr,
) -> Step {
    match reply {
        Reply::Records {
            addresses,
            lifetime: forward,
            ..
        } if addresses.contains(&peer) => Step::Done {
            hostname: Some(Hostname::Verified(name)),
            lifetime: lifetime.min(forward),
        },
        Reply::Records {
            lifetime: forward, ..
        }
        | Reply::Missing { lifetime: forward } => Step::Done {
            hostname: Some(Hostname::Unverified(name)),
            lifetime: lifetime.min(forward),
        },
        Reply::Failed(reason) => Step::Failed(reason),
    }
}

#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Section {
    Answer,
    Authority,
    Other,
}

#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Data {
    Name(String),
    Address(Ipv4Addr),
    Authority { minimum: u32 },
    Other,
}

#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) section: Section,
    pub(crate) data: Data,
    pub(crate) seconds: u32,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Answered,
    Missing,
    Failed(i32),
}

#[cfg(any(windows, test))]
pub(crate) fn reply(status: Status, records: &[Record]) -> Reply {
    match status {
        Status::Answered => {
            let answers: Vec<&Record> = records
                .iter()
                .filter(|record| record.section == Section::Answer)
                .collect();
            Reply::Records {
                names: answers
                    .iter()
                    .filter_map(|record| match &record.data {
                        Data::Name(name) => Some(name.clone()),
                        Data::Address(_) | Data::Authority { .. } | Data::Other => None,
                    })
                    .collect(),
                addresses: answers
                    .iter()
                    .filter_map(|record| match record.data {
                        Data::Address(address) => Some(address),
                        Data::Name(_) | Data::Authority { .. } | Data::Other => None,
                    })
                    .collect(),
                lifetime: seconds(answers.iter().map(|record| record.seconds).min()),
            }
        }
        Status::Missing => Reply::Missing {
            lifetime: seconds(
                records
                    .iter()
                    .filter(|record| record.section == Section::Authority)
                    .find_map(|record| match record.data {
                        Data::Authority { minimum } => Some(record.seconds.min(minimum)),
                        Data::Name(_) | Data::Address(_) | Data::Other => None,
                    }),
            ),
        },
        Status::Failed(code) => Reply::Failed(format!("DNS status {code}")),
    }
}

#[cfg(any(windows, test))]
fn seconds(found: Option<u32>) -> Duration {
    Duration::from_secs(u64::from(
        found.filter(|seconds| *seconds <= LONGEST_TTL).unwrap_or(0),
    ))
}

fn hostname_text(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let is_hostname = name.len() <= LONGEST_NAME
        && name.split('.').all(|label| {
            (1..=LONGEST_LABEL).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        });
    is_hostname.then(|| name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use super::{
        Data, Hostname, Question, Record, Reply, Section, Status, Step, after_address,
        after_pointer, reply,
    };

    const GOOGLE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
    const DAY: Duration = Duration::from_secs(72_883);
    const MINUTE: Duration = Duration::from_secs(59);

    fn names(names: &[&str], lifetime: Duration) -> Reply {
        Reply::Records {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            addresses: vec![],
            lifetime,
        }
    }

    fn addresses(addresses: &[Ipv4Addr], lifetime: Duration) -> Reply {
        Reply::Records {
            names: vec![],
            addresses: addresses.to_vec(),
            lifetime,
        }
    }

    fn record(section: Section, data: Data, seconds: u32) -> Record {
        Record {
            section,
            data,
            seconds,
        }
    }

    #[test]
    fn reads_the_answer_section_with_its_shortest_lifetime() {
        let records = [
            record(Section::Answer, Data::Other, 3196),
            record(Section::Answer, Data::Address(GOOGLE), 59),
            record(Section::Answer, Data::Name("dns.google".to_owned()), 72_883),
            record(Section::Other, Data::Address(Ipv4Addr::new(9, 9, 9, 9)), 1),
        ];
        assert_eq!(
            reply(Status::Answered, &records),
            Reply::Records {
                names: vec!["dns.google".to_owned()],
                addresses: vec![GOOGLE],
                lifetime: MINUTE
            }
        );
        assert_eq!(
            reply(Status::Answered, &[]),
            Reply::Records {
                names: vec![],
                addresses: vec![],
                lifetime: Duration::ZERO
            }
        );
    }

    #[test]
    fn keeps_a_missing_name_for_the_smaller_of_the_soa_lifetime_and_minimum() {
        let soa =
            |seconds, minimum| record(Section::Authority, Data::Authority { minimum }, seconds);
        assert_eq!(
            reply(
                Status::Missing,
                &[record(Section::Answer, Data::Other, 5), soa(517, 3600)]
            ),
            Reply::Missing {
                lifetime: Duration::from_secs(517)
            }
        );
        assert_eq!(
            reply(
                Status::Missing,
                &[record(Section::Authority, Data::Other, 5), soa(900, 300)]
            ),
            Reply::Missing {
                lifetime: Duration::from_secs(300)
            }
        );
        assert_eq!(
            reply(Status::Missing, &[]),
            Reply::Missing {
                lifetime: Duration::ZERO
            }
        );
        assert_eq!(
            reply(Status::Failed(9002), &[soa(900, 300)]),
            Reply::Failed("DNS status 9002".to_owned())
        );
    }

    #[test]
    fn asks_the_reverse_zone_with_the_address_backwards_and_a_name_as_given() {
        assert_eq!(
            Question::Pointer(Ipv4Addr::new(193, 0, 6, 139)).name(),
            "139.6.0.193.in-addr.arpa"
        );
        assert_eq!(
            Question::Address("dns.google".to_owned()).name(),
            "dns.google"
        );
    }

    #[test]
    fn verifies_the_first_name_when_its_addresses_point_back_for_the_shorter_lifetime() {
        assert_eq!(
            after_pointer(names(&["host-1_a.example"], DAY)),
            Step::Verify {
                name: "host-1_a.example".to_owned(),
                lifetime: DAY
            }
        );
        let step = after_pointer(names(&["DNS.google.", "other.example"], DAY));
        assert_eq!(
            step,
            Step::Verify {
                name: "dns.google".to_owned(),
                lifetime: DAY
            }
        );
        let back = addresses(&[Ipv4Addr::new(8, 8, 4, 4), GOOGLE], MINUTE);
        assert_eq!(
            after_address("dns.google".to_owned(), DAY, back, GOOGLE),
            Step::Done {
                hostname: Some(Hostname::Verified("dns.google".to_owned())),
                lifetime: MINUTE
            }
        );
    }

    #[test]
    fn keeps_a_name_that_points_elsewhere_or_nowhere_as_unverified() {
        let elsewhere = addresses(&[Ipv4Addr::new(1, 1, 1, 1)], DAY);
        assert_eq!(
            after_address("spoofed.example".to_owned(), MINUTE, elsewhere, GOOGLE),
            Step::Done {
                hostname: Some(Hostname::Unverified("spoofed.example".to_owned())),
                lifetime: MINUTE
            }
        );
        let nowhere = Reply::Missing { lifetime: MINUTE };
        assert_eq!(
            after_address("gone.example".to_owned(), DAY, nowhere, GOOGLE),
            Step::Done {
                hostname: Some(Hostname::Unverified("gone.example".to_owned())),
                lifetime: MINUTE
            }
        );
    }

    #[test]
    fn gives_no_hostname_for_a_missing_record_or_a_name_that_is_not_a_hostname() {
        let missing = Duration::from_secs(517);
        assert_eq!(
            after_pointer(Reply::Missing { lifetime: missing }),
            Step::Done {
                hostname: None,
                lifetime: missing
            }
        );
        let long_label = "a".repeat(64);
        let long_name = ["a"; 128].join(".");
        for hostile in [
            "\u{1b}[2J.example",
            "a..example",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert_eq!(
                after_pointer(names(&[hostile], DAY)),
                Step::Done {
                    hostname: None,
                    lifetime: DAY
                },
                "{hostile:?}"
            );
        }
    }

    #[test]
    fn passes_a_failure_on_from_either_query() {
        let failed = || Reply::Failed("DNS status 9002".to_owned());
        assert_eq!(
            after_pointer(failed()),
            Step::Failed("DNS status 9002".to_owned())
        );
        assert_eq!(
            after_address("dns.google".to_owned(), DAY, failed(), GOOGLE),
            Step::Failed("DNS status 9002".to_owned())
        );
    }

    #[test]
    fn keeps_nothing_for_a_lifetime_with_the_top_bit_set() {
        assert_eq!(
            reply(
                Status::Answered,
                &[record(Section::Answer, Data::Address(GOOGLE), u32::MAX)]
            ),
            Reply::Records {
                names: vec![],
                addresses: vec![GOOGLE],
                lifetime: Duration::ZERO
            }
        );
    }
}
