use std::net::Ipv4Addr;

use windows::Win32::Foundation::{DNS_ERROR_RCODE_NAME_ERROR, DNS_INFO_NO_RECORDS};
use windows::Win32::NetworkManagement::Dns::{
    DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_TREAT_AS_FQDN, DNS_QUERY_WIRE_ONLY,
    DNS_RECORDA, DNS_TYPE, DNS_TYPE_A, DNS_TYPE_PTR, DNS_TYPE_SOA, DnsCharSetUnicode,
    DnsSectionAnswer, DnsSectionAuthority,
};
use windows::core::{PSTR, PWSTR};

use super::LookupSystem;
use super::hostname::{Data, Question, Record, Reply, Section, Status, reply};
use crate::cache::{FileName, Shelf};
use crate::connectivity::{ConnectivityWatch, Reach};
use crate::folders::Folders;
use crate::http::{Exchange, WinHttp};
use crate::notification::{Outcome, QUERY_TIMEOUT, query};
use crate::service::Sink;

pub struct WindowsLookups;

impl LookupSystem for WindowsLookups {
    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
        ConnectivityWatch::start(move |reach| {
            changes.deliver(reach);
        })
        .map(|watch| -> Box<dyn Send> { Box::new(watch) })
    }

    fn resolve(&self, question: &Question, reply: Sink<Reply>) {
        resolve(question, reply);
    }

    fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
        WinHttp::open().map(|http| -> Box<dyn Exchange> { Box::new(http) })
    }

    fn shelf(&self) -> Result<Option<Shelf>, String> {
        let folders = Folders::locate().map_err(|error| error.0)?;
        let name = FileName::new("lookups")
            .ok_or_else(|| "Sniffer's cache files have no names".to_owned())?;
        Ok(Some(Shelf::open(&folders, &name)))
    }
}

fn resolve(question: &Question, sink: Sink<Reply>) {
    let question_type = match question {
        Question::Pointer(_) => DNS_TYPE_PTR.0,
        Question::Address(_) => DNS_TYPE_A.0,
    };
    let options = u64::from(
        (DNS_QUERY_WIRE_ONLY
            | DNS_QUERY_NO_NETBT
            | DNS_QUERY_NO_MULTICAST
            | DNS_QUERY_TREAT_AS_FQDN)
            .0,
    );
    let question = question.clone();
    query(&question.name(), question_type, options, move |outcome| {
        sink.deliver(answer(&outcome, &question));
    });
}

fn answer(outcome: &Outcome<'_>, question: &Question) -> Reply {
    match outcome {
        Outcome::Answered(result) => {
            let status = match result.queryStatus {
                0 => Status::Answered,
                code if code == DNS_INFO_NO_RECORDS
                    || u32::try_from(code) == Ok(DNS_ERROR_RCODE_NAME_ERROR.0) =>
                {
                    Status::Missing
                }
                code => Status::Failed(code),
            };
            reply(status, &unsafe { records(result.queryRecords) }, question)
        }
        Outcome::Missing => Reply::Failed("Windows gave no DNS result".to_owned()),
        Outcome::Refused(status) => {
            Reply::Failed(format!("Windows refused the DNS query, status {status}"))
        }
        Outcome::TimedOut => Reply::Failed(format!(
            "Windows didn't answer the DNS query within {} seconds",
            QUERY_TIMEOUT.as_secs()
        )),
    }
}

unsafe fn records(mut next: *const DNS_RECORDA) -> Vec<Record> {
    let mut found = Vec::new();
    while let Some(record) = unsafe { next.as_ref() } {
        let flags = unsafe { record.Flags.DW };
        let is_wide = i32::try_from((flags >> 3) & 3) == Ok(DnsCharSetUnicode.0);
        let section = match i32::try_from(flags & 3) {
            Ok(section) if section == DnsSectionAnswer.0 => Section::Answer,
            Ok(section) if section == DnsSectionAuthority.0 => Section::Authority,
            Ok(_) | Err(_) => Section::Other,
        };
        let content = match DNS_TYPE(record.wType) {
            DNS_TYPE_PTR => {
                unsafe { text(record.Data.PTR.pNameHost, is_wide) }.map_or(Data::Other, Data::Name)
            }
            DNS_TYPE_A => Data::Address(Ipv4Addr::from(u32::from_be(unsafe {
                record.Data.A.IpAddress
            }))),
            DNS_TYPE_SOA => Data::Authority {
                minimum: unsafe { record.Data.SOA.dwDefaultTtl },
            },
            _ => Data::Other,
        };
        found.push(Record {
            section,
            data: content,
            seconds: record.dwTtl,
        });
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
    use std::net::Ipv4Addr;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{WindowsLookups, answer, resolve};
    use crate::connectivity::Reach;
    use crate::lookups::LookupSystem;
    use crate::lookups::hostname::{Question, Reply};
    use crate::notification::Outcome;
    use crate::service::Sink;

    fn ask(question: &Question) -> Reply {
        let (sender, receiver) = mpsc::channel();
        resolve(question, Sink::new(move |reply| sender.send(reply).is_ok()));
        receiver
            .recv_timeout(Duration::from_secs(30))
            .expect("Windows answers within its DNS timeout")
    }

    #[test]
    fn finds_the_name_of_a_public_address_and_the_addresses_of_that_name() {
        let pointer = ask(&Question::Pointer(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(
            matches!(&pointer, Reply::Names { names, lifetime } if names == &["dns.google".to_owned()] && !lifetime.is_zero()),
            "{pointer:?}"
        );
        let forward = ask(&Question::Address("dns.google".to_owned()));
        assert!(
            matches!(&forward, Reply::Addresses { addresses, .. } if addresses.contains(&Ipv4Addr::new(8, 8, 8, 8))),
            "{forward:?}"
        );
    }

    #[test]
    fn reads_a_reverse_name_nobody_registered_as_missing() {
        let missing = ask(&Question::Pointer(Ipv4Addr::new(1, 2, 3, 4)));
        assert!(matches!(missing, Reply::Missing { .. }), "{missing:?}");
    }

    #[test]
    fn asks_only_the_network_never_the_local_name() {
        let empty = ask(&Question::Address(String::new()));
        assert!(
            !matches!(&empty, Reply::Addresses { addresses, .. } if !addresses.is_empty()),
            "{empty:?}"
        );
    }

    #[test]
    fn watches_connectivity_and_finds_its_cache_shelf_through_windows() {
        let (sender, receiver) = mpsc::channel();
        let watch = WindowsLookups.watch_reach(Sink::new(move |reach| sender.send(reach).is_ok()));
        assert!(watch.is_some());
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(5)),
            Ok(Reach::Internet)
        );
        assert!(WindowsLookups.shelf().is_ok_and(|shelf| shelf.is_some()));
        let (sender, receiver) = mpsc::channel();
        WindowsLookups.resolve(
            &Question::Pointer(Ipv4Addr::new(8, 8, 8, 8)),
            Sink::new(move |reply| sender.send(reply).is_ok()),
        );
        assert!(matches!(
            receiver.recv_timeout(Duration::from_secs(30)),
            Ok(Reply::Names { .. })
        ));
    }

    #[test]
    fn gives_a_failure_for_a_name_windows_refuses_to_ask() {
        let refused = ask(&Question::Address("a".repeat(300)));
        assert!(matches!(refused, Reply::Failed(_)), "{refused:?}");
    }

    #[test]
    fn says_why_windows_gave_no_answer() {
        let pointer = Question::Pointer(Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(
            answer(&Outcome::TimedOut, &pointer),
            Reply::Failed("Windows didn't answer the DNS query within 10 seconds".to_owned())
        );
        assert_eq!(
            answer(&Outcome::Refused(9506), &pointer),
            Reply::Failed("Windows refused the DNS query, status 9506".to_owned())
        );
        assert_eq!(
            answer(&Outcome::Missing, &pointer),
            Reply::Failed("Windows gave no DNS result".to_owned())
        );
    }
}
