use std::ffi::c_void;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use sniffer_bindings::{
    ADDRESS_FAMILY, AF_INET6, HANDLE, INVALID_HANDLE_VALUE, IPAddr, SOCKADDR_IN6,
};
use sniffer_bindings::{
    ICMPV6_ECHO_REPLY_LH, IP_SUCCESS, Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle,
    IcmpCreateFile, IcmpSendEcho2Ex,
};

use super::Pinger;

const REQUEST_BYTES: usize = 32;
const TAIL_BYTES: usize = 32;

#[cfg(target_pointer_width = "32")]
type EchoReply = sniffer_bindings::ICMP_ECHO_REPLY;

#[cfg(target_pointer_width = "64")]
type EchoReply = sniffer_bindings::ICMP_ECHO_REPLY32;

#[repr(C)]
struct Ipv4Reply {
    reply: EchoReply,
    data: [u8; REQUEST_BYTES],
    tail: [u8; TAIL_BYTES],
}

impl Default for Ipv4Reply {
    fn default() -> Self {
        Self {
            reply: EchoReply::default(),
            data: [0; REQUEST_BYTES],
            tail: [0; TAIL_BYTES],
        }
    }
}

#[repr(C)]
struct Ipv6Reply {
    reply: ICMPV6_ECHO_REPLY_LH,
    data: [u8; REQUEST_BYTES],
    tail: [u8; TAIL_BYTES],
}

impl Default for Ipv6Reply {
    fn default() -> Self {
        Self {
            reply: ICMPV6_ECHO_REPLY_LH::default(),
            data: [0; REQUEST_BYTES],
            tail: [0; TAIL_BYTES],
        }
    }
}

pub struct WindowsPinger;

impl Pinger for WindowsPinger {
    fn ping(&self, target: IpAddr, timeout: Duration) -> Option<Duration> {
        match target {
            IpAddr::V4(address) => ping_ipv4(address, timeout),
            IpAddr::V6(address) => ping_ipv6(address, timeout),
        }
    }
}

fn milliseconds(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX)
}

fn opened(handle: HANDLE) -> Option<HANDLE> {
    (handle != INVALID_HANDLE_VALUE && !handle.0.is_null()).then_some(handle)
}

fn answered(replies: u32, status: u32, round_trip_milliseconds: u32) -> Option<Duration> {
    (replies != 0 && status == IP_SUCCESS.cast_unsigned())
        .then(|| Duration::from_millis(u64::from(round_trip_milliseconds)))
}

fn ping_ipv4(address: Ipv4Addr, timeout: Duration) -> Option<Duration> {
    let request = [0_u8; REQUEST_BYTES];
    let mut reply = Ipv4Reply::default();
    let handle = opened(unsafe { IcmpCreateFile() })?;
    let replies = unsafe {
        IcmpSendEcho2Ex(
            handle,
            None,
            None,
            None,
            IPAddr(0),
            IPAddr(u32::from_ne_bytes(address.octets())),
            request.as_ptr().cast::<c_void>(),
            u16::try_from(REQUEST_BYTES).ok()?,
            None,
            (&raw mut reply).cast::<c_void>(),
            u32::try_from(size_of::<Ipv4Reply>()).unwrap_or(u32::MAX),
            milliseconds(timeout),
        )
    };
    let _ = unsafe { IcmpCloseHandle(handle) };
    answered(replies, reply.reply.Status, reply.reply.RoundTripTime)
}

fn ping_ipv6(address: Ipv6Addr, timeout: Duration) -> Option<Duration> {
    let request = [0_u8; REQUEST_BYTES];
    let mut reply = Ipv6Reply::default();
    let source = SOCKADDR_IN6 {
        sin6_family: ADDRESS_FAMILY(AF_INET6 as u16),
        ..SOCKADDR_IN6::default()
    };
    let mut destination = SOCKADDR_IN6 {
        sin6_family: ADDRESS_FAMILY(AF_INET6 as u16),
        ..SOCKADDR_IN6::default()
    };
    destination.sin6_addr.u.Byte = address.octets();
    let handle = opened(unsafe { Icmp6CreateFile() })?;
    let replies = unsafe {
        Icmp6SendEcho2(
            handle,
            None,
            None,
            None,
            &raw const source,
            &raw const destination,
            request.as_ptr().cast::<c_void>(),
            u16::try_from(REQUEST_BYTES).ok()?,
            None,
            (&raw mut reply).cast::<c_void>(),
            u32::try_from(size_of::<Ipv6Reply>()).unwrap_or(u32::MAX),
            milliseconds(timeout),
        )
    };
    let _ = unsafe { IcmpCloseHandle(handle) };
    answered(replies, reply.reply.Status, reply.reply.RoundTripTime)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};
    use std::ptr;
    use std::time::Duration;

    use sniffer_bindings::{HANDLE, INVALID_HANDLE_VALUE, IP_SUCCESS};

    use super::{WindowsPinger, answered, opened};
    use crate::line::{DEFAULT_TARGET, ECHO_TIMEOUT, Pinger};

    #[test]
    fn pings_cloudflares_public_resolver_over_the_internet() {
        let answered = (0..3).find_map(|_| WindowsPinger.ping(DEFAULT_TARGET, ECHO_TIMEOUT));
        assert!(
            answered.is_some(),
            "1.1.1.1 did not answer an echo within a second, three times"
        );
    }

    #[test]
    fn reads_the_timeout_it_is_given() {
        assert_eq!(super::milliseconds(ECHO_TIMEOUT), 1_000);
    }

    #[test]
    fn measurements_names_the_echo_payload_and_reply_space() {
        assert_eq!(
            crate::test_support::measurement("The echo's payload"),
            Some(u64::try_from(super::REQUEST_BYTES).expect("the payload fits a u64"))
        );
        assert_eq!(
            crate::test_support::measurement("The echo reply's spare room"),
            Some(u64::try_from(super::TAIL_BYTES).expect("the spare room fits a u64"))
        );
    }

    #[test]
    fn pings_its_own_ipv6_loopback() {
        assert!(
            WindowsPinger
                .ping(IpAddr::V6(Ipv6Addr::LOCALHOST), ECHO_TIMEOUT)
                .is_some(),
            "::1 did not answer an echo"
        );
    }

    #[test]
    fn hears_nothing_from_the_ipv6_documentation_range() {
        let documentation = "2001:db8::1".parse::<Ipv6Addr>().expect("an address");
        assert_eq!(
            WindowsPinger.ping(IpAddr::V6(documentation), ECHO_TIMEOUT),
            None
        );
    }

    #[test]
    fn counts_an_echo_only_when_a_reply_came_back_successful() {
        let success = IP_SUCCESS.cast_unsigned();
        assert_eq!(answered(1, success, 7), Some(Duration::from_millis(7)));
        assert_eq!(answered(0, success, 7), None);
    }

    #[test]
    fn refuses_a_handle_windows_marks_as_failed() {
        assert_eq!(opened(INVALID_HANDLE_VALUE), None);
        assert_eq!(opened(HANDLE(ptr::null_mut())), None);
        let open = HANDLE(ptr::dangling_mut());
        assert_eq!(opened(open), Some(open));
    }
}
