#[cfg(windows)]
mod windows;

#[cfg(any(windows, test))]
use std::panic::{self, AssertUnwindSafe};
use std::time::Duration;
#[cfg(any(windows, test))]
use std::time::{Instant, SystemTime};

use crate::StaticText;
use crate::arp::Claim;
#[cfg(any(windows, test))]
use crate::block::Subnet;
#[cfg(any(windows, test))]
use crate::datagram::LEFT_OUT_PORTS;
#[cfg(any(windows, test))]
use crate::datagram::LinkLayer;
use crate::datagram::{Datagram, FrameReading, Syn, Unread};
#[cfg(any(windows, test))]
use crate::libpcap;
use crate::message::Message;
#[cfg(any(windows, test))]
use crate::service::{self, Cause};
#[cfg(any(windows, test))]
use crate::special::Registry;
#[cfg(any(windows, test))]
use etherparse::{IpNumber, Ipv6Header};

#[cfg(any(windows, test))]
pub use crate::libpcap::{Error as LibpcapError, Stat};
#[cfg(windows)]
pub use windows::start;

pub const STATISTICS_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(any(windows, test))]
const IPV6_NEXT_HEADER_OFFSET: usize = 6;
#[cfg(any(windows, test))]
const TCP_FLAGS_OFFSET: usize = 13;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Statistics {
    pub received: u32,
    pub dropped: u32,
}

#[cfg(any(windows, test))]
impl From<Stat> for Statistics {
    fn from(statistics: Stat) -> Self {
        Self {
            received: statistics.received,
            dropped: statistics.dropped,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    Npcap(NpcapError),
    UnreadableLink(i32),
    Unopened(Unopened),
    Panicked(Message),
    PanickedUnsaid,
    Vanished,
    EndedOnItsOwn,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NpcapError {
    Said(Message),
    NoText,
    NulInText,
    TimedOut,
    NoMorePackets,
    NoHeader,
    NoData,
    NoExport(StaticText<'static>),
}

#[cfg(any(windows, test))]
impl From<libpcap::Error> for NpcapError {
    fn from(error: libpcap::Error) -> Self {
        match error {
            libpcap::Error::InvalidString => Self::NoText,
            libpcap::Error::InvalidInputString => Self::NulInText,
            libpcap::Error::PcapError(text) => Self::Said(Message::new(text)),
            libpcap::Error::TimeoutExpired => Self::TimedOut,
            libpcap::Error::NoMorePackets => Self::NoMorePackets,
            libpcap::Error::NoHeader => Self::NoHeader,
            libpcap::Error::NoData => Self::NoData,
            libpcap::Error::NoExport(name) => Self::NoExport(name),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unopened {
    NotLoaded,
    Thread(Message),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Conclusion {
    Finished,
    Stopped,
    Failed(Fault),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    Datagram(Datagram),
    Unread(Unread),
    Arp(Claim),
    Syn(Syn),
    Statistics(Statistics),
    Idle,
    Ended(Conclusion),
}

impl From<FrameReading> for Observation {
    fn from(reading: FrameReading) -> Self {
        match reading {
            FrameReading::Datagram(datagram) => Self::Datagram(datagram),
            FrameReading::Unread(unread) => Self::Unread(unread),
            FrameReading::Arp(claim) => Self::Arp(claim),
            FrameReading::Syn(syn) => Self::Syn(syn),
        }
    }
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum Next<'frame> {
    Frame {
        time: SystemTime,
        bytes: &'frame [u8],
    },
    Idle,
    Finished,
    Failed(Fault),
}

#[cfg(any(windows, test))]
impl From<libpcap::Error> for Next<'_> {
    fn from(error: libpcap::Error) -> Self {
        match error {
            libpcap::Error::TimeoutExpired => Self::Idle,
            libpcap::Error::NoMorePackets => Self::Finished,
            other @ (libpcap::Error::InvalidString
            | libpcap::Error::InvalidInputString
            | libpcap::Error::PcapError(_)
            | libpcap::Error::NoHeader
            | libpcap::Error::NoData
            | libpcap::Error::NoExport(_)) => Self::Failed(Fault::Npcap(NpcapError::from(other))),
        }
    }
}

#[cfg(any(windows, test))]
trait Frames {
    fn link_type(&self) -> libpcap::Linktype;

    fn next_frame(&mut self) -> Next<'_>;

    fn statistics(&mut self) -> Result<Option<Statistics>, Fault>;
}

#[cfg(any(windows, test))]
impl<T: libpcap::Activated> Frames for libpcap::Capture<T> {
    fn link_type(&self) -> libpcap::Linktype {
        self.get_datalink()
    }

    fn next_frame(&mut self) -> Next<'_> {
        match self.next_packet() {
            Ok(packet) => time_of(packet.header).map_or(Next::Idle, |time| Next::Frame {
                time,
                bytes: packet.data,
            }),
            Err(error) => Next::from(error),
        }
    }

    fn statistics(&mut self) -> Result<Option<Statistics>, Fault> {
        self.stats()
            .map(|statistics| Some(Statistics::from(statistics)))
            .map_err(|error| Fault::Npcap(NpcapError::from(error)))
    }
}

#[cfg(any(windows, test))]
fn time_of(header: &libpcap::PacketHeader) -> Option<SystemTime> {
    let seconds = u64::try_from(header.ts.tv_sec).ok()?;
    let microseconds = u64::try_from(header.ts.tv_usec).ok()?;
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))?
        .checked_add(Duration::from_micros(microseconds))
}

#[cfg(any(windows, test))]
struct Reporter<S: FnMut(Observation) -> bool> {
    send: S,
    end: Option<Conclusion>,
}

#[cfg(any(windows, test))]
impl<S: FnMut(Observation) -> bool> Reporter<S> {
    pub(crate) fn new(send: S) -> Self {
        Self { send, end: None }
    }

    pub(crate) fn report(mut self, work: impl FnOnce(&mut S) -> Conclusion) {
        self.end = Some(guarded(|| work(&mut self.send)));
    }
}

#[cfg(any(windows, test))]
impl<S: FnMut(Observation) -> bool> Drop for Reporter<S> {
    fn drop(&mut self) {
        let end = self
            .end
            .take()
            .unwrap_or(Conclusion::Failed(Fault::Vanished));
        (self.send)(Observation::Ended(end));
    }
}

#[cfg(any(windows, test))]
pub(crate) fn guarded(work: impl FnOnce() -> Conclusion) -> Conclusion {
    match panic::catch_unwind(AssertUnwindSafe(work)) {
        Ok(end) => end,
        Err(cause) => {
            let failure = match service::cause_of(cause.as_ref()) {
                Cause::Said(message) => Fault::Panicked(message),
                Cause::Unsaid => Fault::PanickedUnsaid,
            };
            Conclusion::Failed(failure)
        }
    }
}

#[cfg(any(windows, test))]
#[must_use]
pub(crate) fn filter(network: Subnet) -> String {
    let left_out = LEFT_OUT_PORTS
        .map(|port| format!("not port {port}"))
        .join(" and ");
    let ipv6_flags = Ipv6Header::LEN + TCP_FLAGS_OFFSET;
    format!(
        "(ip and udp and ip[6:2] & 0x1fff = 0 and {left_out} and \
         ((src net {network} and not dst net {network}) or \
         (dst net {network} and not src net {network}))) or \
         (ip6 and udp and {left_out}) or \
         (ip and tcp and ip[6:2] & 0x1fff = 0 and tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn and \
         dst net {network} and not src net {network}) or \
         (ip6 and ip6[{IPV6_NEXT_HEADER_OFFSET}] = {} and \
         ip6[{ipv6_flags}] & (tcp-syn|tcp-ack) = tcp-syn) or arp",
        IpNumber::TCP.0
    )
}

#[cfg(any(windows, test))]
fn run(
    frames: &mut impl Frames,
    network: Subnet,
    special: &Registry,
    statistics_interval: Duration,
    send: &mut impl FnMut(Observation) -> bool,
) -> Conclusion {
    let link_type = frames.link_type();
    let Some(link) = LinkLayer::of(link_type) else {
        return Conclusion::Failed(Fault::UnreadableLink(link_type.0));
    };
    let mut last_statistics = Instant::now();
    loop {
        match frames.next_frame() {
            Next::Frame { time, bytes } => {
                if let Some(reading) = FrameReading::of(bytes, link, network, time, special)
                    && !send(Observation::from(reading))
                {
                    return Conclusion::Stopped;
                }
            }
            Next::Idle => {
                if !send(Observation::Idle) {
                    return Conclusion::Stopped;
                }
            }
            Next::Finished => return Conclusion::Finished,
            Next::Failed(reason) => return Conclusion::Failed(reason),
        }
        if last_statistics.elapsed() >= statistics_interval {
            last_statistics = Instant::now();
            let statistics = match frames.statistics() {
                Ok(statistics) => statistics,
                Err(failure) => return Conclusion::Failed(failure),
            };
            if let Some(present_statistics) = statistics
                && !send(Observation::Statistics(present_statistics))
            {
                return Conclusion::Stopped;
            }
        }
    }
}

#[cfg(any(windows, test))]
fn filtered<T>(
    mut capture: libpcap::Capture<T>,
    network: Subnet,
) -> Result<libpcap::Capture<T>, libpcap::Error>
where
    T: libpcap::Activated,
{
    capture.filter(&filter(network))?;
    Ok(capture)
}

#[cfg(test)]
mod tests;
