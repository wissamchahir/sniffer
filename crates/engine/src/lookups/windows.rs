use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use sniffer_bindings::as_u16;
use sniffer_bindings::{DNS_ERROR_RCODE_NAME_ERROR, DNS_INFO_NO_RECORDS};
use sniffer_bindings::{
    DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_TREAT_AS_FQDN, DNS_QUERY_WIRE_ONLY,
    DNS_RECORDA, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_PTR, DNS_TYPE_SOA, DnsCharSetUnicode,
    DnsSectionAnswer, DnsSectionAuthority,
};
use sniffer_bindings::{PSTR, PWSTR};

use super::LookupSystem;
use super::hostname::{
    Data, DnsRecord, DnsReply, Family, HostnameFailure, Question, Section, Status, reply,
};
use crate::notification::{Deadlines, DnsOutcome, QUERY_TIMEOUT, query};
use crate::service::Sink;

const DNS_SECTION_MASK: u32 = 0b11;
const DNS_CHARACTER_SET_SHIFT: u32 = 3;
const DNS_CHARACTER_SET_MASK: u32 = 0b11;

#[derive(Clone)]
pub struct WindowsSystem {
    deadlines: Arc<Deadlines>,
}

impl Default for WindowsSystem {
    fn default() -> Self {
        Self {
            deadlines: Arc::new(Deadlines::new("dns-timeout")),
        }
    }
}

impl fmt::Debug for WindowsSystem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WindowsSystem")
            .finish_non_exhaustive()
    }
}

impl LookupSystem for WindowsSystem {
    fn resolve(&self, question: &Question, reply: Sink<DnsReply>) {
        resolve(&self.deadlines, question, reply);
    }
}

fn resolve(deadlines: &Arc<Deadlines>, question: &Question, sink: Sink<DnsReply>) {
    let question_type = match question {
        Question::Pointer(_) => as_u16::DNS_TYPE_PTR,
        Question::Address {
            family: Family::Ipv4,
            ..
        } => as_u16::DNS_TYPE_A,
        Question::Address {
            family: Family::Ipv6,
            ..
        } => as_u16::DNS_TYPE_AAAA,
    };
    let options = u64::from(
        (DNS_QUERY_WIRE_ONLY
            | DNS_QUERY_NO_NETBT
            | DNS_QUERY_NO_MULTICAST
            | DNS_QUERY_TREAT_AS_FQDN)
            .cast_unsigned(),
    );
    let owned_question = question.clone();
    query(
        deadlines,
        &owned_question.name(),
        question_type,
        options,
        move |outcome| {
            sink.has_delivered(answer(&outcome, &owned_question));
        },
    );
}

fn answer(outcome: &DnsOutcome<'_>, question: &Question) -> DnsReply {
    match outcome {
        DnsOutcome::Answered(result) => {
            let status = match result.queryStatus.0 {
                0 => Status::Answered,
                code if code == DNS_INFO_NO_RECORDS || code == DNS_ERROR_RCODE_NAME_ERROR => {
                    Status::Missing
                }
                code => Status::Failed(code),
            };
            reply(status, &unsafe { records(result.queryRecords) }, question)
        }
        DnsOutcome::Missing => DnsReply::Failed(HostnameFailure::NoResult),
        DnsOutcome::Refused(status) => DnsReply::Failed(HostnameFailure::Refused(*status)),
        DnsOutcome::TimedOut => DnsReply::Failed(HostnameFailure::TimedOut(QUERY_TIMEOUT)),
    }
}

unsafe fn records(mut next: *const DNS_RECORDA) -> Vec<DnsRecord> {
    let mut found = Vec::new();
    while let Some(record) = unsafe { next.as_ref() } {
        let flags = unsafe { record.Flags.DW };
        let is_wide = i32::try_from((flags >> DNS_CHARACTER_SET_SHIFT) & DNS_CHARACTER_SET_MASK)
            == Ok(DnsCharSetUnicode);
        let section = match i32::try_from(flags & DNS_SECTION_MASK) {
            Ok(section) if section == DnsSectionAnswer => Section::Answer,
            Ok(section) if section == DnsSectionAuthority => Section::Authority,
            Ok(_) | Err(_) => Section::Other,
        };
        let content = match i32::from(record.wType) {
            DNS_TYPE_PTR => {
                let pointer_record = unsafe { record.Data.PTR };
                unsafe { text(pointer_record.pNameHost, is_wide) }.map_or(Data::Other, Data::Name)
            }
            DNS_TYPE_A => Data::Address(IpAddr::V4(Ipv4Addr::from(u32::from_be(unsafe {
                record.Data.A.IpAddress.0
            })))),
            DNS_TYPE_AAAA => {
                let address_record = unsafe { record.Data.AAAA };
                Data::Address(IpAddr::V6(Ipv6Addr::from(unsafe {
                    address_record.Ip6Address.IP6Byte
                })))
            }
            DNS_TYPE_SOA => Data::Authority {
                minimum: Duration::from_secs(u64::from(unsafe { record.Data.SOA.dwDefaultTtl })),
            },
            _ => Data::Other,
        };
        found.push(DnsRecord::new(
            section,
            content,
            Duration::from_secs(u64::from(record.dwTtl)),
        ));
        next = record.pNext;
    }
    found
}

unsafe fn text(name: PSTR, is_wide: bool) -> Option<String> {
    if name.is_null() {
        return None;
    }
    if is_wide {
        unsafe { PWSTR(name.0.cast()).to_string() }.ok()
    } else {
        unsafe { name.to_string() }.ok()
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;
    use std::slice;
    use std::sync::mpsc;
    use std::time::Duration;

    use sniffer_bindings::PSTR;
    use sniffer_bindings::as_u16;
    use sniffer_bindings::{
        DNS_A_DATA, DNS_AAAA_DATA, DNS_PTR_DATAA, DNS_RECORDA, DNS_RECORDA_0, DNS_RECORDA_1,
        DNS_SOA_DATAA, DnsCharSetAnsi, DnsCharSetUnicode, DnsSectionAnswer, DnsSectionAuthority,
        DnsSectionQuestion, IP4_ADDRESS, IP6_ADDRESS,
    };

    use super::{WindowsSystem, answer, records};
    use crate::lookups::LookupSystem as _;
    use crate::lookups::hostname::{
        Data, DnsRecord, DnsReply, Family, HostnameFailure, Question, Section,
    };
    use crate::notification::{self, DnsOutcome, QUERY_TIMEOUT};
    use crate::service::Sink;
    use crate::testing::PATIENCE;

    fn flags(section: i32, charset: i32) -> DNS_RECORDA_0 {
        let section_bits = u32::try_from(section).expect("a small section");
        let charset_bits = u32::try_from(charset).expect("a small charset");
        DNS_RECORDA_0 {
            DW: (charset_bits << super::DNS_CHARACTER_SET_SHIFT) | section_bits,
        }
    }

    fn pointer(flags: DNS_RECORDA_0, name: PSTR, seconds: u32) -> DNS_RECORDA {
        let mut record = DNS_RECORDA {
            wType: as_u16::DNS_TYPE_PTR,
            dwTtl: seconds,
            Flags: flags,
            ..DNS_RECORDA::default()
        };
        record.Data.Ptr = DNS_PTR_DATAA { pNameHost: name };
        record
    }

    fn address(address: Ipv4Addr, seconds: u32) -> DNS_RECORDA {
        DNS_RECORDA {
            wType: as_u16::DNS_TYPE_A,
            dwTtl: seconds,
            Flags: flags(DnsSectionAnswer, DnsCharSetAnsi),
            Data: DNS_RECORDA_1 {
                A: DNS_A_DATA {
                    IpAddress: IP4_ADDRESS(u32::from_ne_bytes(address.octets())),
                },
            },
            ..DNS_RECORDA::default()
        }
    }

    fn ipv6_address(address: Ipv6Addr, seconds: u32) -> DNS_RECORDA {
        DNS_RECORDA {
            wType: as_u16::DNS_TYPE_AAAA,
            dwTtl: seconds,
            Flags: flags(DnsSectionAnswer, DnsCharSetAnsi),
            Data: DNS_RECORDA_1 {
                AAAA: DNS_AAAA_DATA {
                    Ip6Address: IP6_ADDRESS {
                        IP6Byte: address.octets(),
                    },
                },
            },
            ..DNS_RECORDA::default()
        }
    }

    fn authority(minimum: u32, seconds: u32) -> DNS_RECORDA {
        DNS_RECORDA {
            wType: as_u16::DNS_TYPE_SOA,
            dwTtl: seconds,
            Flags: flags(DnsSectionAuthority, DnsCharSetAnsi),
            Data: DNS_RECORDA_1 {
                SOA: DNS_SOA_DATAA {
                    dwDefaultTtl: minimum,
                    ..DNS_SOA_DATAA::default()
                },
            },
            ..DNS_RECORDA::default()
        }
    }

    fn other(section: i32, seconds: u32) -> DNS_RECORDA {
        DNS_RECORDA {
            wType: as_u16::DNS_TYPE_MX,
            dwTtl: seconds,
            Flags: flags(section, DnsCharSetAnsi),
            ..DNS_RECORDA::default()
        }
    }

    fn link(chain: &mut [DNS_RECORDA]) {
        let base = chain.as_mut_ptr();
        for index in 0..chain.len() {
            let next = if index.saturating_add(1) == chain.len() {
                ptr::null_mut()
            } else {
                unsafe { base.add(index.saturating_add(1)) }
            };
            let record = unsafe { base.add(index) };
            unsafe { (*record).pNext = next };
        }
    }

    fn ask(question: &Question) -> DnsReply {
        let (sender, receiver) = mpsc::channel();
        WindowsSystem::default()
            .resolve(question, Sink::new(move |reply| sender.send(reply).is_ok()));
        receiver
            .recv_timeout(PATIENCE)
            .expect("Windows answers within its DNS timeout")
    }

    #[test]
    fn reads_a_record_chain_windows_builds() {
        let wide_name: Vec<u16> = "b\u{fc}cher.example".encode_utf16().chain([0]).collect();
        let narrow_name = CString::new("ansi.example").expect("a name");
        let mut chain = [
            pointer(
                flags(DnsSectionAnswer, DnsCharSetUnicode),
                PSTR::from_raw(wide_name.as_ptr().cast_mut().cast()),
                60,
            ),
            pointer(
                flags(DnsSectionAnswer, DnsCharSetAnsi),
                PSTR::from_raw(narrow_name.as_ptr().cast_mut().cast()),
                120,
            ),
            address(Ipv4Addr::new(1, 2, 3, 4), 300),
            ipv6_address(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1), 180),
            authority(517, 3600),
            other(DnsSectionQuestion, 86400),
            pointer(flags(DnsSectionAnswer, DnsCharSetUnicode), PSTR::null(), 30),
        ];
        link(&mut chain);
        let found = unsafe { records(chain.as_ptr()) };
        let seconds = Duration::from_secs;
        assert_eq!(
            found,
            [
                DnsRecord::new(
                    Section::Answer,
                    Data::Name("b\u{fc}cher.example".to_owned()),
                    seconds(60)
                ),
                DnsRecord::new(
                    Section::Answer,
                    Data::Name("ansi.example".to_owned()),
                    seconds(120)
                ),
                DnsRecord::new(
                    Section::Answer,
                    Data::Address(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
                    seconds(300)
                ),
                DnsRecord::new(
                    Section::Answer,
                    Data::Address(IpAddr::V6(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1))),
                    seconds(180)
                ),
                DnsRecord::new(
                    Section::Authority,
                    Data::Authority {
                        minimum: seconds(517)
                    },
                    seconds(3600)
                ),
                DnsRecord::new(Section::Other, Data::Other, seconds(86400)),
                DnsRecord::new(Section::Answer, Data::Other, seconds(30)),
            ]
        );
    }

    #[test]
    fn finds_the_name_of_a_public_address_and_the_addresses_of_that_name_over_the_internet() {
        let pointer = ask(&Question::Pointer(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(
            matches!(&pointer, DnsReply::Names { names, lifetime } if names == &["dns.google".to_owned()] && !lifetime.is_zero()),
            "{pointer:?}"
        );
        let forward = ask(&Question::Address {
            name: "dns.google".to_owned(),
            family: Family::Ipv4,
        });
        assert!(
            matches!(&forward, DnsReply::Addresses { addresses, .. } if addresses.contains(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))),
            "{forward:?}"
        );
        let forward6 = ask(&Question::Address {
            name: "dns.google".to_owned(),
            family: Family::Ipv6,
        });
        assert!(
            matches!(&forward6, DnsReply::Addresses { addresses, .. } if addresses.iter().any(IpAddr::is_ipv6)),
            "{forward6:?}"
        );
    }

    #[test]
    fn reads_a_reverse_name_nobody_registered_as_missing_over_the_internet() {
        let missing = ask(&Question::Pointer(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(matches!(missing, DnsReply::Missing { .. }), "{missing:?}");
    }

    #[test]
    fn asks_the_network_only_never_the_local_name_over_the_internet() {
        let empty = ask(&Question::Address {
            name: String::new(),
            family: Family::Ipv4,
        });
        assert!(
            !matches!(&empty, DnsReply::Addresses { addresses, .. } if !addresses.is_empty()),
            "{empty:?}"
        );
    }

    #[test]
    fn reads_a_local_name_from_the_hosts_file_without_a_lifetime() {
        let local = ask(&Question::Address {
            name: "localhost".to_owned(),
            family: Family::Ipv4,
        });
        assert!(
            matches!(&local, DnsReply::Addresses { addresses, lifetime } if addresses.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)) && lifetime.is_zero()),
            "{local:?}"
        );
    }

    #[test]
    fn gives_a_failure_for_a_name_windows_refuses_to_ask() {
        let refused = ask(&Question::Address {
            name: "a".repeat(300),
            family: Family::Ipv4,
        });
        assert!(matches!(refused, DnsReply::Failed(_)), "{refused:?}");
    }

    #[test]
    #[expect(clippy::print_stdout, reason = "the test reports by printing")]
    fn reads_every_record_of_an_answer_too_large_for_one_datagram_over_the_internet() {
        use sniffer_bindings::{DNS_PROTOCOL_TCP, DNS_QUERY_WIRE_ONLY};

        struct Wire {
            seen: String,
            header_len: usize,
            answers: u32,
            parsed: u32,
            is_truncated: bool,
        }

        impl Wire {
            fn unanswered(seen: &str) -> Self {
                Self {
                    seen: seen.to_owned(),
                    header_len: 0,
                    answers: 0,
                    parsed: 0,
                    is_truncated: true,
                }
            }
        }

        for name in ["google.com", "microsoft.com"] {
            let (sender, receiver) = mpsc::channel();
            notification::query(
                &WindowsSystem::default().deadlines,
                name,
                as_u16::DNS_TYPE_TEXT,
                u64::from(DNS_QUERY_WIRE_ONLY.cast_unsigned()),
                move |outcome| {
                    let wire = match outcome {
                        DnsOutcome::Answered(result) => {
                            let mut parsed = 0_u32;
                            let mut next: *const DNS_RECORDA = result.queryRecords;
                            while let Some(record) = unsafe { next.as_ref() } {
                                if record.wType == as_u16::DNS_TYPE_TEXT {
                                    parsed += 1;
                                }
                                next = record.pNext;
                            }
                            let prefix = if result.protocol == DNS_PROTOCOL_TCP.cast_unsigned() {
                                2
                            } else {
                                0
                            };
                            let header: Vec<u8> = if result.queryRawResponse.is_null() {
                                Vec::new()
                            } else {
                                let length = usize::try_from(result.queryRawResponseSize)
                                    .expect("a size")
                                    .min(12 + prefix);
                                let response = unsafe {
                                    slice::from_raw_parts(result.queryRawResponse, length)
                                };
                                response.get(prefix..).unwrap_or_default().to_vec()
                            };
                            let is_truncated = header.get(2).is_some_and(|flags| flags & 0x02 != 0);
                            let answers = match (header.get(6), header.get(7)) {
                                (Some(high), Some(low)) => u32::from(*high) * 256 + u32::from(*low),
                                _ => 0,
                            };
                            Wire {
                                seen: format!(
                                    "status {} bytes {} truncated {is_truncated} protocol {} header answers {answers} parsed records {parsed}",
                                    result.queryStatus.0,
                                    result.queryRawResponseSize,
                                    result.protocol
                                ),
                                header_len: header.len(),
                                answers,
                                parsed,
                                is_truncated,
                            }
                        }
                        DnsOutcome::Missing => Wire::unanswered("no result"),
                        DnsOutcome::Refused(status) => {
                            Wire::unanswered(&format!("refused {status}"))
                        }
                        DnsOutcome::TimedOut => Wire::unanswered("timed out"),
                    };
                    drop(sender.send(wire));
                },
            );
            let wire = receiver
                .recv_timeout(PATIENCE)
                .expect("Windows answers within its DNS timeout");
            println!("MEASURED {name} TXT: {}", wire.seen);
            assert_eq!(wire.header_len, 12, "{name} TXT: {}", wire.seen);
            assert!(!wire.is_truncated, "{name} TXT: {}", wire.seen);
            assert!(wire.parsed > 0, "{name} TXT: {}", wire.seen);
            assert_eq!(wire.parsed, wire.answers, "{name} TXT: {}", wire.seen);
        }
    }

    #[test]
    fn says_why_windows_gave_no_answer() {
        let pointer = Question::Pointer(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(
            answer(&DnsOutcome::TimedOut, &pointer),
            DnsReply::Failed(HostnameFailure::TimedOut(QUERY_TIMEOUT))
        );
        assert_eq!(
            answer(&DnsOutcome::Refused(9506), &pointer),
            DnsReply::Failed(HostnameFailure::Refused(9506))
        );
        assert_eq!(
            answer(&DnsOutcome::Missing, &pointer),
            DnsReply::Failed(HostnameFailure::NoResult)
        );
    }
}
