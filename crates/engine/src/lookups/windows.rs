use std::ffi::c_void;
use std::net::Ipv4Addr;

use windows::Win32::Foundation::{
    DNS_ERROR_RCODE_NAME_ERROR, DNS_INFO_NO_RECORDS, DNS_REQUEST_PENDING,
};
use windows::Win32::NetworkManagement::Dns::{
    DNS_PROTOCOL_UDP, DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_RAW_CANCEL,
    DNS_QUERY_RAW_REQUEST, DNS_QUERY_RAW_REQUEST_VERSION1, DNS_QUERY_RAW_RESULT,
    DNS_QUERY_RAW_RESULTS_VERSION1, DNS_QUERY_TREAT_AS_FQDN, DNS_QUERY_WIRE_ONLY, DNS_RECORDA,
    DNS_TYPE, DNS_TYPE_A, DNS_TYPE_PTR, DNS_TYPE_SOA, DnsCharSetUnicode, DnsQueryRaw,
    DnsQueryRawResultFree, DnsSectionAnswer, DnsSectionAuthority,
};
use windows::core::{PSTR, PWSTR};

use super::LookupSystem;
use super::hostname::{Data, Question, Record, Reply, Section, Status, reply};
use crate::cache::{FileName, Shelf};
use crate::connectivity::{ConnectivityWatch, Reach};
use crate::folders::Folders;
use crate::http::{Exchange, WinHttp};
use crate::json::{self, Json};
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

    fn parse(&self, bytes: &[u8]) -> Option<Json> {
        json::parse(bytes)
    }

    fn shelf(&self) -> Option<Shelf> {
        let folders = Folders::locate().ok()?;
        Some(Shelf::open(&folders, &FileName::new("lookups")?))
    }
}

struct Pending {
    name: Vec<u16>,
    reply: Sink<Reply>,
}

fn resolve(question: &Question, answer: Sink<Reply>) {
    let pending = Box::into_raw(Box::new(Pending {
        name: question.name().encode_utf16().chain([0]).collect(),
        reply: answer,
    }));
    let request = DNS_QUERY_RAW_REQUEST {
        version: DNS_QUERY_RAW_REQUEST_VERSION1.0,
        resultsVersion: DNS_QUERY_RAW_RESULTS_VERSION1.0,
        dnsQueryName: PWSTR(unsafe { (*pending).name.as_mut_ptr() }),
        dnsQueryType: match question {
            Question::Pointer(_) => DNS_TYPE_PTR.0,
            Question::Address(_) => DNS_TYPE_A.0,
        },
        queryOptions: u64::from(
            (DNS_QUERY_WIRE_ONLY
                | DNS_QUERY_NO_NETBT
                | DNS_QUERY_NO_MULTICAST
                | DNS_QUERY_TREAT_AS_FQDN)
                .0,
        ),
        queryCompletionCallback: Some(answered),
        queryContext: pending.cast(),
        protocol: DNS_PROTOCOL_UDP,
        ..DNS_QUERY_RAW_REQUEST::default()
    };
    let mut cancel = DNS_QUERY_RAW_CANCEL::default();
    let status = unsafe { DnsQueryRaw(&raw const request, &raw mut cancel) };
    if status != DNS_REQUEST_PENDING {
        let pending = unsafe { Box::from_raw(pending) };
        pending.reply.deliver(Reply::Failed(format!(
            "Windows refused the DNS query, status {status}"
        )));
    }
}

unsafe extern "system" fn answered(context: *const c_void, results: *const DNS_QUERY_RAW_RESULT) {
    let pending = unsafe { Box::from_raw(context.cast_mut().cast::<Pending>()) };
    let answer = match unsafe { results.as_ref() } {
        Some(result) => {
            let status = match result.queryStatus {
                0 => Status::Answered,
                code if code == DNS_INFO_NO_RECORDS
                    || u32::try_from(code) == Ok(DNS_ERROR_RCODE_NAME_ERROR.0) =>
                {
                    Status::Missing
                }
                code => Status::Failed(code),
            };
            let answer = reply(status, &unsafe { records(result.queryRecords) });
            unsafe { DnsQueryRawResultFree(Some(results)) };
            answer
        }
        None => Reply::Failed("Windows gave no DNS result".to_owned()),
    };
    pending.reply.deliver(answer);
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

    use super::{WindowsLookups, resolve};
    use crate::connectivity::Reach;
    use crate::lookups::LookupSystem;
    use crate::lookups::hostname::{Question, Reply};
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
            matches!(&pointer, Reply::Records { names, lifetime, .. } if names == &["dns.google".to_owned()] && !lifetime.is_zero()),
            "{pointer:?}"
        );
        let forward = ask(&Question::Address("dns.google".to_owned()));
        assert!(
            matches!(&forward, Reply::Records { addresses, .. } if addresses.contains(&Ipv4Addr::new(8, 8, 8, 8))),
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
            !matches!(&empty, Reply::Records { addresses, .. } if !addresses.is_empty()),
            "{empty:?}"
        );
    }

    #[test]
    fn watches_connectivity_and_parses_json_through_windows() {
        let (sender, receiver) = mpsc::channel();
        let watch = WindowsLookups.watch_reach(Sink::new(move |reach| sender.send(reach).is_ok()));
        assert!(watch.is_some());
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(5)),
            Ok(Reach::Internet)
        );
        assert!(WindowsLookups.parse(br#"{"a":1}"#).is_some());
        assert!(WindowsLookups.shelf().is_some());
        let (sender, receiver) = mpsc::channel();
        WindowsLookups.resolve(
            &Question::Pointer(Ipv4Addr::new(8, 8, 8, 8)),
            Sink::new(move |reply| sender.send(reply).is_ok()),
        );
        assert!(matches!(
            receiver.recv_timeout(Duration::from_secs(30)),
            Ok(Reply::Records { .. })
        ));
    }

    #[test]
    fn gives_a_failure_for_a_name_windows_refuses_to_ask() {
        let refused = ask(&Question::Address("a".repeat(300)));
        assert!(matches!(refused, Reply::Failed(_)), "{refused:?}");
    }
}
