use std::cell::RefCell;
use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::thread::LocalKey;
use std::time::Duration;

use sniffer_bindings::as_u16;
use sniffer_bindings::{
    ADDRESS_FAMILY, HANDLE, INVALID_HANDLE_VALUE, IO_STATUS_BLOCK, IPAddr, SOCKADDR_IN6,
};
use sniffer_bindings::{
    ICMPV6_ECHO_REPLY_LH, IP_DEST_HOST_UNREACHABLE, IP_DEST_NET_UNREACHABLE,
    IP_DEST_PORT_UNREACHABLE, IP_DEST_PROT_UNREACHABLE, IP_OPTION_INFORMATION, IP_REQ_TIMED_OUT,
    IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT, Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle,
    IcmpCreateFile, IcmpSendEcho2Ex,
};

use super::{Pinger, Reply, Unreachable};
use crate::sizes::bytes_of;

const REQUEST_SIZE: u16 = 32;
#[expect(
    clippy::as_conversions,
    reason = "a const cannot call From, and this widening never truncates"
)]
const REQUEST_BYTES: usize = REQUEST_SIZE as usize;
const ICMP_ERROR_MESSAGE_BYTES: usize = 8;
const TAIL_BYTES: usize = ICMP_ERROR_MESSAGE_BYTES + size_of::<IO_STATUS_BLOCK>();

const _: () = assert!(
    size_of::<RequestOptions>() == 8,
    "Windows reads eight bytes of request options on 32-bit and 64-bit"
);

const IPV4_REPLY_BYTES: u32 = bytes_of::<EchoBuffer<EchoReply>>();
const IPV6_REPLY_BYTES: u32 = bytes_of::<EchoBuffer<ICMPV6_ECHO_REPLY_LH>>();

#[cfg(target_pointer_width = "32")]
type EchoReply = sniffer_bindings::ICMP_ECHO_REPLY;

#[cfg(target_pointer_width = "64")]
type EchoReply = sniffer_bindings::ICMP_ECHO_REPLY32;

#[repr(C, align(8))]
struct RequestOptions {
    time_to_live: u8,
    type_of_service: u8,
    flags: u8,
    options_size: u8,
    options_data: u32,
}

impl RequestOptions {
    fn limiting(hop_limit: u8) -> Self {
        Self {
            time_to_live: hop_limit,
            type_of_service: 0,
            flags: 0,
            options_size: 0,
            options_data: 0,
        }
    }

    fn pointer(options: Option<&Self>) -> Option<*const IP_OPTION_INFORMATION> {
        options
            .map(|present_options| ptr::from_ref(present_options).cast::<IP_OPTION_INFORMATION>())
    }
}

#[derive(Default)]
#[repr(C)]
struct EchoBuffer<Answer> {
    reply: Answer,
    payload: [u8; REQUEST_BYTES],
    tail: [u8; TAIL_BYTES],
}

thread_local! {
    static IPV4_HANDLE: RefCell<Option<EchoHandle>> = const { RefCell::new(None) };
    static IPV6_HANDLE: RefCell<Option<EchoHandle>> = const { RefCell::new(None) };
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WindowsPinger;

impl Pinger for WindowsPinger {
    fn echo(&self, target: IpAddr, timeout: Duration, hop_limit: Option<u8>) -> Reply {
        match target {
            IpAddr::V4(address) => echo_ipv4(address, timeout, hop_limit),
            IpAddr::V6(address) => echo_ipv6(address, timeout, hop_limit),
        }
    }
}

struct Heard {
    replies: u32,
    error: u32,
    status: u32,
    from: IpAddr,
    round_trip: Duration,
    timeout: Duration,
}

impl Heard {
    fn reply(&self) -> Reply {
        if self.replies == 0 {
            return if self.error == IP_REQ_TIMED_OUT.cast_unsigned() {
                Reply::TimedOut
            } else {
                Reply::Failed { code: self.error }
            };
        }
        let from = self.from;
        let delay = self.round_trip;
        if delay > self.timeout {
            return Reply::TimedOut;
        }
        let unreachable = |kind| Reply::Unreachable { from, delay, kind };
        match self.status.cast_signed() {
            IP_SUCCESS => Reply::Answered { from, delay },
            IP_TTL_EXPIRED_TRANSIT => Reply::HopLimitExceeded { from, delay },
            IP_DEST_NET_UNREACHABLE => unreachable(Unreachable::Network),
            IP_DEST_HOST_UNREACHABLE => unreachable(Unreachable::Host),
            IP_DEST_PROT_UNREACHABLE => unreachable(Unreachable::Protocol),
            IP_DEST_PORT_UNREACHABLE => unreachable(Unreachable::Port),
            IP_REQ_TIMED_OUT => Reply::TimedOut,
            _ => Reply::Failed { code: self.status },
        }
    }
}

struct EchoHandle(HANDLE);

impl EchoHandle {
    fn open(created: HANDLE) -> Option<Self> {
        opened(created).map(Self)
    }

    fn kept(
        slot: &'static LocalKey<RefCell<Option<Self>>>,
        create: impl FnOnce() -> HANDLE,
    ) -> Option<Self> {
        slot.with_borrow_mut(Option::take)
            .or_else(|| Self::open(create()))
    }

    fn keep(self, slot: &'static LocalKey<RefCell<Option<Self>>>) {
        slot.with_borrow_mut(|kept| *kept = Some(self));
    }
}

impl Drop for EchoHandle {
    fn drop(&mut self) {
        let _ignored = unsafe { IcmpCloseHandle(self.0) };
    }
}

fn milliseconds(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX)
}

fn opened(created: HANDLE) -> Option<HANDLE> {
    (created != INVALID_HANDLE_VALUE && !created.0.is_null()).then_some(created)
}

fn last_error() -> u32 {
    io::Error::last_os_error()
        .raw_os_error()
        .map_or(0, i32::cast_unsigned)
}

fn ipv6_from(words: [u16; 8]) -> Ipv6Addr {
    Ipv6Addr::from(words.map(u16::from_be))
}

fn echo_ipv4(address: Ipv4Addr, timeout: Duration, hop_limit: Option<u8>) -> Reply {
    let request = [0_u8; REQUEST_BYTES];
    let mut reply = EchoBuffer::<EchoReply>::default();
    let options = hop_limit.map(RequestOptions::limiting);
    let Some(echo_handle) = EchoHandle::kept(&IPV4_HANDLE, || unsafe { IcmpCreateFile() }) else {
        return Reply::Failed { code: last_error() };
    };
    let replies = unsafe {
        IcmpSendEcho2Ex(
            echo_handle.0,
            None,
            None,
            None,
            IPAddr(0),
            IPAddr(u32::from_ne_bytes(address.octets())),
            request.as_ptr().cast::<c_void>(),
            REQUEST_SIZE,
            RequestOptions::pointer(options.as_ref()),
            (&raw mut reply).cast::<c_void>(),
            IPV4_REPLY_BYTES,
            milliseconds(timeout),
        )
    };
    let error = last_error();
    echo_handle.keep(&IPV4_HANDLE);
    Heard {
        replies,
        error,
        status: reply.reply.Status,
        from: IpAddr::V4(Ipv4Addr::from(reply.reply.Address.0.to_ne_bytes())),
        round_trip: Duration::from_millis(u64::from(reply.reply.RoundTripTime)),
        timeout,
    }
    .reply()
}

fn echo_ipv6(address: Ipv6Addr, timeout: Duration, hop_limit: Option<u8>) -> Reply {
    let request = [0_u8; REQUEST_BYTES];
    let mut reply = EchoBuffer::<ICMPV6_ECHO_REPLY_LH>::default();
    let options = hop_limit.map(RequestOptions::limiting);
    let source = SOCKADDR_IN6 {
        sin6_family: ADDRESS_FAMILY(as_u16::AF_INET6),
        ..SOCKADDR_IN6::default()
    };
    let mut destination = SOCKADDR_IN6 {
        sin6_family: ADDRESS_FAMILY(as_u16::AF_INET6),
        ..SOCKADDR_IN6::default()
    };
    destination.sin6_addr.u.Byte = address.octets();
    let Some(echo_handle) = EchoHandle::kept(&IPV6_HANDLE, || unsafe { Icmp6CreateFile() }) else {
        return Reply::Failed { code: last_error() };
    };
    let replies = unsafe {
        Icmp6SendEcho2(
            echo_handle.0,
            None,
            None,
            None,
            &raw const source,
            &raw const destination,
            request.as_ptr().cast::<c_void>(),
            REQUEST_SIZE,
            RequestOptions::pointer(options.as_ref()),
            (&raw mut reply).cast::<c_void>(),
            IPV6_REPLY_BYTES,
            milliseconds(timeout),
        )
    };
    let error = last_error();
    echo_handle.keep(&IPV6_HANDLE);
    let words = reply.reply.Address.sin6_addr;
    Heard {
        replies,
        error,
        status: reply.reply.Status,
        from: IpAddr::V6(ipv6_from(words)),
        round_trip: Duration::from_millis(u64::from(reply.reply.RoundTripTime)),
        timeout,
    }
    .reply()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;
    use std::thread::LocalKey;
    use std::time::{Duration, Instant};

    use sniffer_bindings::{
        HANDLE, INVALID_HANDLE_VALUE, IO_STATUS_BLOCK, IP_DEST_HOST_UNREACHABLE,
        IP_DEST_NET_UNREACHABLE, IP_DEST_PORT_UNREACHABLE, IP_DEST_PROT_UNREACHABLE,
        IP_REQ_TIMED_OUT, IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT,
    };

    use super::{EchoHandle, Heard, WindowsPinger, ipv6_from, opened};
    use crate::line::{DEFAULT_TARGET, ECHO_TIMEOUT, Pinger as _, Reply, Unreachable};
    use crate::ping::{INTERVAL, Prober, Request};
    use crate::service::Clock;
    use crate::testing;

    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const ERROR_NOT_SUPPORTED: u32 = 50;
    const IP_GENERAL_FAILURE: u32 = 11_050;

    fn heard(replies: u32, error: u32, status: u32) -> Heard {
        Heard {
            replies,
            error,
            status,
            from: IpAddr::V4(ROUTER),
            round_trip: Duration::from_millis(7),
            timeout: ECHO_TIMEOUT,
        }
    }

    #[test]
    fn an_echo_that_took_longer_than_the_timeout_is_lost_for_every_status() {
        let statuses = [
            IP_SUCCESS,
            IP_TTL_EXPIRED_TRANSIT,
            IP_DEST_NET_UNREACHABLE,
            IP_DEST_HOST_UNREACHABLE,
        ];
        for status in statuses {
            let late = Heard {
                timeout: Duration::from_millis(6),
                ..heard(1, 0, status.cast_unsigned())
            };
            assert_eq!(late.reply(), Reply::TimedOut, "status {status}");
        }
    }

    #[test]
    fn an_echo_answered_after_one_second_and_before_the_timeout_counts_as_answered() {
        let slow = Heard {
            round_trip: Duration::from_millis(2_500),
            ..heard(1, 0, IP_SUCCESS.cast_unsigned())
        };
        assert_eq!(
            slow.reply(),
            Reply::Answered {
                from: IpAddr::V4(ROUTER),
                delay: Duration::from_millis(2_500)
            }
        );
    }

    #[test]
    fn an_echo_that_took_exactly_the_timeout_still_counts() {
        let on_time = Heard {
            timeout: Duration::from_millis(7),
            ..heard(1, 0, IP_SUCCESS.cast_unsigned())
        };
        assert_eq!(
            on_time.reply(),
            Reply::Answered {
                from: IpAddr::V4(ROUTER),
                delay: Duration::from_millis(7)
            }
        );
    }

    #[test]
    fn pings_cloudflares_public_resolver_over_the_internet() {
        (0_i32..3_i32)
            .find_map(|_| WindowsPinger.ping(DEFAULT_TARGET, ECHO_TIMEOUT))
            .expect("1.1.1.1 answers an echo within a second, three times");
    }

    #[test]
    fn an_answer_later_than_a_one_millisecond_timeout_is_never_answered_over_the_internet() {
        let shortest = Duration::from_millis(1);
        let replies: Vec<Reply> = (0_i32..5_i32)
            .map(|_| WindowsPinger.echo(DEFAULT_TARGET, shortest, None))
            .collect();
        for reply in &replies {
            if let Some(delay) = reply.delay() {
                assert!(delay <= shortest, "{reply:?}");
            }
        }
    }

    #[test]
    fn reads_the_timeout_it_is_given() {
        assert_eq!(super::milliseconds(ECHO_TIMEOUT), 4_000);
    }

    #[test]
    fn measurements_names_the_echo_payload_and_reply_space() {
        assert_eq!(
            testing::measurement("The echo's payload"),
            Some(u64::try_from(super::REQUEST_BYTES).expect("the payload fits a u64"))
        );
        assert_eq!(
            testing::measurement("The echo reply's spare room"),
            Some(u64::try_from(super::ICMP_ERROR_MESSAGE_BYTES).expect("the room fits a u64"))
        );
        assert_eq!(
            super::TAIL_BYTES,
            super::ICMP_ERROR_MESSAGE_BYTES + size_of::<IO_STATUS_BLOCK>()
        );
    }

    #[test]
    fn real_echoes_to_the_ipv6_loopback_leave_one_interval_between_each_and_add_no_wait() {
        let count = 3_u32;
        let engine = Prober::open(Box::new(WindowsPinger), Clock::system());
        let mut run = engine
            .ping(Request {
                target: IpAddr::V6(Ipv6Addr::LOCALHOST),
                count,
                timeout: INTERVAL * 4,
            })
            .expect("one host");
        let started = Instant::now();
        while let Some(reply) = run.next(&|| false) {
            assert!(matches!(reply, Reply::Answered { .. }), "{reply:?}");
        }
        let elapsed = started.elapsed();
        let gaps = INTERVAL * (count - 1);
        assert!(elapsed >= gaps, "{elapsed:?}");
        assert!(elapsed < gaps + INTERVAL, "{elapsed:?}");
    }

    #[test]
    fn keeps_one_handle_for_each_family_across_the_echoes_of_a_thread() {
        let kept = |slot: &'static LocalKey<RefCell<Option<EchoHandle>>>| {
            slot.with_borrow(|handle| handle.as_ref().map(|present_handle| present_handle.0))
        };
        let loopbacks = [
            (IpAddr::V4(Ipv4Addr::LOCALHOST), &super::IPV4_HANDLE),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), &super::IPV6_HANDLE),
        ];
        for (loopback, slot) in loopbacks {
            assert_eq!(kept(slot), None, "{loopback}");
            let first = WindowsPinger.echo(loopback, ECHO_TIMEOUT, None);
            assert_ne!(first.failure_code(), Some(0), "{first:?}");
            let handle = kept(slot);
            assert!(handle.is_some(), "{loopback}");
            let second = WindowsPinger.echo(loopback, ECHO_TIMEOUT, None);
            assert_ne!(second.failure_code(), Some(0), "{second:?}");
            assert_eq!(kept(slot), handle, "{loopback}");
        }
    }

    #[test]
    fn pings_its_own_ipv6_loopback() {
        let round_trip = WindowsPinger
            .ping(IpAddr::V6(Ipv6Addr::LOCALHOST), ECHO_TIMEOUT)
            .expect("::1 answers an echo");
        assert!(round_trip <= ECHO_TIMEOUT, "{round_trip:?}");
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
    fn hears_the_ipv6_loopback_answer_from_its_own_address() {
        let loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let reply = WindowsPinger.echo(loopback, ECHO_TIMEOUT, None);
        assert_eq!(reply.responder(), Some(loopback), "{reply:?}");
        assert!(matches!(reply, Reply::Answered { .. }), "{reply:?}");
    }

    #[test]
    fn an_ipv6_echo_with_a_hop_limit_still_reaches_the_loopback() {
        let loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let reply = WindowsPinger.echo(loopback, ECHO_TIMEOUT, Some(1));
        assert_eq!(reply.responder(), Some(loopback), "{reply:?}");
        assert!(matches!(reply, Reply::Answered { .. }), "{reply:?}");
    }

    #[test]
    fn a_hop_limit_of_one_is_answered_by_a_router_before_the_target_over_the_internet() {
        let router = (0_i32..3_i32)
            .find_map(
                |_| match WindowsPinger.echo(DEFAULT_TARGET, ECHO_TIMEOUT, Some(1)) {
                    Reply::HopLimitExceeded { from, .. } => Some(from),
                    Reply::Answered { .. }
                    | Reply::Unreachable { .. }
                    | Reply::TimedOut
                    | Reply::Failed { .. } => None,
                },
            )
            .expect("the first router answers a hop limit of 1 with its time exceeded");
        assert_ne!(router, DEFAULT_TARGET);
    }

    #[test]
    fn the_largest_hop_limit_still_reaches_the_target_over_the_internet() {
        let from = (0_i32..3_i32)
            .find_map(
                |_| match WindowsPinger.echo(DEFAULT_TARGET, ECHO_TIMEOUT, Some(u8::MAX)) {
                    Reply::Answered { from, .. } => Some(from),
                    Reply::HopLimitExceeded { .. }
                    | Reply::Unreachable { .. }
                    | Reply::TimedOut
                    | Reply::Failed { .. } => None,
                },
            )
            .expect("1.1.1.1 answers an echo with the largest hop limit");
        assert_eq!(from, DEFAULT_TARGET);
    }

    #[test]
    fn names_what_each_status_windows_gives_means() {
        let from = IpAddr::V4(ROUTER);
        let delay = Duration::from_millis(7);
        let unreachable = |kind| Reply::Unreachable { from, delay, kind };
        let statuses = [
            (IP_SUCCESS, Reply::Answered { from, delay }),
            (
                IP_TTL_EXPIRED_TRANSIT,
                Reply::HopLimitExceeded { from, delay },
            ),
            (IP_DEST_NET_UNREACHABLE, unreachable(Unreachable::Network)),
            (IP_DEST_HOST_UNREACHABLE, unreachable(Unreachable::Host)),
            (IP_DEST_PROT_UNREACHABLE, unreachable(Unreachable::Protocol)),
            (IP_DEST_PORT_UNREACHABLE, unreachable(Unreachable::Port)),
            (IP_REQ_TIMED_OUT, Reply::TimedOut),
        ];
        for (status, expected) in statuses {
            assert_eq!(
                heard(1, 0, status.cast_unsigned()).reply(),
                expected,
                "status {status}"
            );
        }
        assert_eq!(
            heard(1, 0, IP_GENERAL_FAILURE).reply(),
            Reply::Failed {
                code: IP_GENERAL_FAILURE
            }
        );
    }

    #[test]
    fn a_call_with_no_reply_is_a_timeout_only_when_windows_says_so() {
        let success = IP_SUCCESS.cast_unsigned();
        assert_eq!(
            heard(0, IP_REQ_TIMED_OUT.cast_unsigned(), success).reply(),
            Reply::TimedOut
        );
        assert_eq!(
            heard(0, ERROR_NOT_SUPPORTED, success).reply(),
            Reply::Failed {
                code: ERROR_NOT_SUPPORTED
            }
        );
    }

    #[test]
    fn reads_an_ipv6_address_the_way_windows_writes_its_words() {
        let address = "2001:db8:1:2:3:4:5:6"
            .parse::<Ipv6Addr>()
            .expect("an address");
        let written = address.segments().map(u16::to_be);
        assert_eq!(ipv6_from(written), address);
        assert_eq!(
            written.map(u16::to_ne_bytes).as_flattened(),
            address.octets()
        );
    }

    #[test]
    fn refuses_a_handle_windows_marks_as_failed() {
        assert_eq!(opened(INVALID_HANDLE_VALUE), None);
        assert_eq!(opened(HANDLE(ptr::null_mut())), None);
        let open = HANDLE(ptr::dangling_mut());
        assert_eq!(opened(open), Some(open));
    }
}
