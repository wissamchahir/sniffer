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
use crate::block::AddressBlock;
#[cfg(any(windows, test))]
use crate::datagram::LEFT_OUT_PORTS;
#[cfg(any(windows, test))]
use crate::datagram::LinkLayer;
use crate::datagram::{Datagram, Syn, Unread};
#[cfg(any(windows, test))]
use crate::libpcap;
use crate::message::Message;
#[cfg(any(windows, test))]
use crate::service::Cause;
#[cfg(any(windows, test))]
use crate::special::Registry;
#[cfg(any(windows, test))]
use etherparse::{IpNumber, Ipv6Header};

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
impl From<libpcap::Stat> for Statistics {
    fn from(statistics: libpcap::Stat) -> Self {
        Self {
            received: statistics.received,
            dropped: statistics.dropped,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureFailure {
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
pub enum CaptureEnd {
    Finished,
    Stopped,
    Failed(CaptureFailure),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureEvent {
    Datagram(Datagram),
    Unread(Unread),
    Arp(Claim),
    Syn(Syn),
    Statistics(Statistics),
    Idle,
    Ended(CaptureEnd),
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
    Failed(CaptureFailure),
}

#[cfg(any(windows, test))]
impl From<libpcap::Error> for Next<'_> {
    fn from(error: libpcap::Error) -> Self {
        match error {
            libpcap::Error::TimeoutExpired => Self::Idle,
            libpcap::Error::NoMorePackets => Self::Finished,
            other => Self::Failed(CaptureFailure::Npcap(NpcapError::from(other))),
        }
    }
}

#[cfg(any(windows, test))]
trait Frames {
    fn link_type(&self) -> libpcap::Linktype;

    fn next_frame(&mut self) -> Next<'_>;

    fn statistics(&mut self) -> Result<Option<Statistics>, CaptureFailure>;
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

    fn statistics(&mut self) -> Result<Option<Statistics>, CaptureFailure> {
        self.stats()
            .map(|statistics| Some(Statistics::from(statistics)))
            .map_err(|error| CaptureFailure::Npcap(NpcapError::from(error)))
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
struct Reporter<S: FnMut(CaptureEvent) -> bool> {
    send: S,
    end: Option<CaptureEnd>,
}

#[cfg(any(windows, test))]
impl<S: FnMut(CaptureEvent) -> bool> Reporter<S> {
    pub(crate) fn new(send: S) -> Self {
        Self { send, end: None }
    }

    pub(crate) fn report(mut self, work: impl FnOnce(&mut S) -> CaptureEnd) {
        self.end = Some(guarded(|| work(&mut self.send)));
    }
}

#[cfg(any(windows, test))]
impl<S: FnMut(CaptureEvent) -> bool> Drop for Reporter<S> {
    fn drop(&mut self) {
        let end = self
            .end
            .take()
            .unwrap_or(CaptureEnd::Failed(CaptureFailure::Vanished));
        (self.send)(CaptureEvent::Ended(end));
    }
}

#[cfg(any(windows, test))]
pub(crate) fn guarded(work: impl FnOnce() -> CaptureEnd) -> CaptureEnd {
    match panic::catch_unwind(AssertUnwindSafe(work)) {
        Ok(end) => end,
        Err(cause) => {
            let failure = match crate::service::cause_of(cause.as_ref()) {
                Cause::Said(message) => CaptureFailure::Panicked(message),
                Cause::Unsaid => CaptureFailure::PanickedUnsaid,
            };
            CaptureEnd::Failed(failure)
        }
    }
}

#[cfg(any(windows, test))]
#[must_use]
pub(crate) fn filter(network: AddressBlock) -> String {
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
    network: AddressBlock,
    special: &Registry,
    statistics_interval: Duration,
    send: &mut impl FnMut(CaptureEvent) -> bool,
) -> CaptureEnd {
    let link_type = frames.link_type();
    let Some(link) = LinkLayer::of(link_type) else {
        return CaptureEnd::Failed(CaptureFailure::UnreadableLink(link_type.0));
    };
    let mut last_statistics = Instant::now();
    loop {
        match frames.next_frame() {
            Next::Frame { time, bytes } => {
                let reading = Datagram::read(bytes, link, network, time, special)
                    .map(CaptureEvent::Datagram)
                    .or_else(|| Unread::of(bytes, link, network).map(CaptureEvent::Unread))
                    .or_else(|| Claim::of(bytes, link).map(CaptureEvent::Arp))
                    .or_else(|| {
                        Syn::read(bytes, link, network, time, special).map(CaptureEvent::Syn)
                    });
                if let Some(reading) = reading
                    && !send(reading)
                {
                    return CaptureEnd::Stopped;
                }
            }
            Next::Idle => {
                if !send(CaptureEvent::Idle) {
                    return CaptureEnd::Stopped;
                }
            }
            Next::Finished => return CaptureEnd::Finished,
            Next::Failed(reason) => return CaptureEnd::Failed(reason),
        }
        if last_statistics.elapsed() >= statistics_interval {
            last_statistics = Instant::now();
            let statistics = match frames.statistics() {
                Ok(statistics) => statistics,
                Err(failure) => return CaptureEnd::Failed(failure),
            };
            if let Some(statistics) = statistics
                && !send(CaptureEvent::Statistics(statistics))
            {
                return CaptureEnd::Stopped;
            }
        }
    }
}

#[cfg(any(windows, test))]
fn filtered<T: libpcap::Activated>(
    mut capture: libpcap::Capture<T>,
    network: AddressBlock,
) -> Result<libpcap::Capture<T>, libpcap::Error> {
    capture.filter(&filter(network), true)?;
    Ok(capture)
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, SystemTime};

    use super::{
        CaptureEnd, CaptureEvent, CaptureFailure, Frames, Next, NpcapError, Reporter, Statistics,
        filter, filtered, guarded, run,
    };
    use crate::block::AddressBlock;
    use crate::datagram::tests::{
        CONSOLE_V6, PLAYER_V6, datagram_specification, first_piece, fixed, frame_of, ipv6_udp,
        middle_piece, udp,
    };
    use crate::datagram::{Datagram, Direction, Fragmentation, Header, Ports, Syn, Unread};
    use crate::libpcap;
    use crate::message::Message;
    use crate::peers::{PEER_LIMIT, Peers, Traffic};
    use crate::recording::Entry;
    use crate::sizes::Sizes;
    use crate::special::Registry;
    use crate::test_support::{INTERNET_PEER, Scratch};

    const THIS_COMPUTER: &str = include_str!("../tests/recordings/this-pc.txt");

    struct Recording {
        path: PathBuf,
        _scratch: Scratch,
    }

    impl Recording {
        fn write(cut_bytes: usize) -> Self {
            let frames: Vec<(u32, u32, Vec<u8>)> = THIS_COMPUTER
                .lines()
                .map(|line| {
                    let (time, frame) = line.split_once(' ').expect("a time and a frame");
                    let (seconds, microseconds) =
                        time.split_once('.').expect("seconds and microseconds");
                    let bytes = frame
                        .as_bytes()
                        .chunks(2)
                        .map(|pair| {
                            let pair = std::str::from_utf8(pair).expect("hex digits");
                            u8::from_str_radix(pair, 16).expect("a hex byte")
                        })
                        .collect();
                    (
                        seconds.parse().expect("seconds"),
                        microseconds.parse().expect("microseconds"),
                        bytes,
                    )
                })
                .collect();
            Self::of(&frames, cut_bytes)
        }

        pub(super) fn of(frames: &[(u32, u32, Vec<u8>)], cut_bytes: usize) -> Self {
            let mut file = Vec::new();
            for number in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65_535, 1] {
                file.extend_from_slice(&number.to_le_bytes());
            }
            for (seconds, microseconds, bytes) in frames {
                let length = u32::try_from(bytes.len()).expect("a frame length");
                for number in [*seconds, *microseconds, length, length] {
                    file.extend_from_slice(&number.to_le_bytes());
                }
                file.extend_from_slice(bytes);
            }
            file.truncate(file.len() - cut_bytes);
            let scratch = Scratch::new();
            let path = scratch.path().join("recording.pcap");
            std::fs::write(&path, file).expect("the recording writes");
            Self {
                path,
                _scratch: scratch,
            }
        }

        #[cfg(windows)]
        fn open(&self) -> libpcap::Capture<libpcap::Offline> {
            super::windows::tests::open_recording(&self.path)
        }

        #[cfg(not(windows))]
        fn open(&self) -> libpcap::Capture<libpcap::Offline> {
            libpcap::Capture::from_file(&self.path).expect("the recording opens")
        }
    }

    impl Drop for Recording {
        fn drop(&mut self) {
            std::fs::remove_file(&self.path).expect("the recording is removed");
        }
    }

    fn this_computer() -> AddressBlock {
        AddressBlock::try_from("192.168.1.0/24").expect("a block")
    }

    fn special() -> Registry {
        Registry::built_in()
    }

    fn replay(capture: &mut impl Frames) -> (Vec<CaptureEvent>, CaptureEnd) {
        let mut events = Vec::new();
        let end = run(
            capture,
            this_computer(),
            &special(),
            Duration::MAX,
            &mut |event| {
                events.push(event);
                true
            },
        );
        (events, end)
    }

    fn peers(events: &[CaptureEvent]) -> Peers {
        let mut peers = Peers::default();
        for event in events {
            if let CaptureEvent::Datagram(datagram) = event {
                peers.record(*datagram, PEER_LIMIT);
            }
        }
        peers
    }

    fn summary(peers: &Peers) -> Vec<(String, Traffic, Traffic)> {
        peers
            .iter()
            .map(|peer| (peer.address.to_string(), peer.sent, peer.received))
            .collect()
    }

    fn expected_peers() -> Vec<(String, Traffic, Traffic)> {
        vec![
            (
                "162.159.207.0".to_owned(),
                Traffic {
                    packets: 4,
                    bytes: 192,
                    sizes: Some(Sizes {
                        smallest: 48,
                        largest: 48,
                    }),
                },
                Traffic {
                    packets: 4,
                    bytes: 240,
                    sizes: Some(Sizes {
                        smallest: 60,
                        largest: 60,
                    }),
                },
            ),
            (
                "74.125.250.129".to_owned(),
                Traffic {
                    packets: 8,
                    bytes: 384,
                    sizes: Some(Sizes {
                        smallest: 48,
                        largest: 48,
                    }),
                },
                Traffic {
                    packets: 8,
                    bytes: 480,
                    sizes: Some(Sizes {
                        smallest: 60,
                        largest: 60,
                    }),
                },
            ),
            (
                "1.1.1.1".to_owned(),
                Traffic {
                    packets: 2,
                    bytes: 64,
                    sizes: Some(Sizes {
                        smallest: 32,
                        largest: 32,
                    }),
                },
                Traffic::default(),
            ),
        ]
    }

    #[test]
    fn lists_every_public_address_of_the_recorded_computer_with_traffic_each_way() {
        let recording = Recording::write(0);
        let (events, end) = replay(&mut recording.open());
        assert_eq!(end, CaptureEnd::Finished);
        assert_eq!(summary(&peers(&events)), expected_peers());
    }

    #[test]
    fn the_kernel_filter_keeps_the_same_traffic_as_the_reader() {
        let recording = Recording::write(0);
        let mut capture = filtered(recording.open(), this_computer()).expect("the filter compiles");
        let (events, _) = replay(&mut capture);
        assert_eq!(summary(&peers(&events)), expected_peers());
    }

    fn fragments(source: [u8; 4], destination: [u8; 4], ports: (u16, u16)) -> [Vec<u8>; 2] {
        let whole = udp(source, destination, ports, 3000);
        [first_piece(&whole, 1480), middle_piece(&whole, 185, 1480)]
    }

    #[test]
    fn the_kernel_filter_counts_fragments_as_the_reader_does() {
        let [game_first, game_later] =
            fragments([192, 168, 1, 17], [74, 125, 250, 129], (50_000, 3478));
        let [answer_first, answer_later] = fragments([1, 1, 1, 1], [192, 168, 1, 17], (53, 50_001));
        let frames: Vec<(u32, u32, Vec<u8>)> = [game_first, game_later, answer_first, answer_later]
            .into_iter()
            .map(|frame| (1_793_999_534, 0, frame))
            .collect();
        let expected = vec![(
            "74.125.250.129".to_owned(),
            Traffic {
                packets: 1,
                bytes: 1500,
                sizes: Some(Sizes {
                    smallest: 1500,
                    largest: 1500,
                }),
            },
            Traffic::default(),
        )];
        let recording = Recording::of(&frames, 0);
        assert_eq!(summary(&peers(&replay(&mut recording.open()).0)), expected);
        let mut capture = filtered(recording.open(), this_computer()).expect("the filter compiles");
        let kept = std::iter::from_fn(|| match capture.next_frame() {
            Next::Frame { bytes, .. } => Some(bytes.len()),
            Next::Idle | Next::Finished | Next::Failed(_) => None,
        })
        .collect::<Vec<_>>();
        assert_eq!(kept, [1514]);
    }

    fn counted(events: &[CaptureEvent]) -> (u64, u64) {
        events
            .iter()
            .fold((0, 0), |(ipv6, teredo), event| match event {
                CaptureEvent::Unread(Unread::Ipv6) => (ipv6 + 1, teredo),
                CaptureEvent::Unread(Unread::Teredo) => (ipv6, teredo + 1),
                _ => (ipv6, teredo),
            })
    }

    fn expected_peers_beside_unread_packets() -> Vec<(String, Traffic, Traffic)> {
        vec![
            (
                "2001:4860::7".to_owned(),
                Traffic {
                    packets: 1,
                    bytes: 58,
                    sizes: Some(Sizes {
                        smallest: 58,
                        largest: 58,
                    }),
                },
                Traffic {
                    packets: 1,
                    bytes: 58,
                    sizes: Some(Sizes {
                        smallest: 58,
                        largest: 58,
                    }),
                },
            ),
            (
                "74.125.250.129".to_owned(),
                Traffic {
                    packets: 1,
                    bytes: 48,
                    sizes: Some(Sizes {
                        smallest: 48,
                        largest: 48,
                    }),
                },
                Traffic::default(),
            ),
            (
                "81.12.40.7".to_owned(),
                Traffic {
                    packets: 1,
                    bytes: 92,
                    sizes: Some(Sizes {
                        smallest: 92,
                        largest: 92,
                    }),
                },
                Traffic::default(),
            ),
        ]
    }

    const CONSOLE_TEREDO: [u8; 16] = [
        0x20, 0x01, 0, 0, 0x41, 0x36, 0xe3, 0x78, 0x80, 0, 0x3c, 0xaf, 0x3f, 0x57, 0x76, 0xe8,
    ];

    fn unread_teredo_packet() -> Vec<u8> {
        let mut packet = Vec::new();
        etherparse::PacketBuilder::ipv6(PLAYER_V6, CONSOLE_TEREDO, 64)
            .udp(6672, 6672)
            .write(&mut packet, &[0; 16])
            .expect("the unread packet is built");
        let mut frame = Vec::new();
        etherparse::PacketBuilder::ethernet2([2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 1])
            .ipv4([74, 125, 250, 129], [192, 168, 1, 17], 64)
            .udp(3544, 50_001)
            .write(&mut frame, &packet)
            .expect("the frame is built");
        frame
    }

    #[test]
    fn counts_only_the_ipv6_and_teredo_packets_it_cannot_read() {
        let mut game = Vec::new();
        etherparse::PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4([192, 168, 1, 17], [74, 125, 250, 129], 64)
            .udp(50_000, 3478)
            .write(&mut game, &[0; 20])
            .expect("the frame is built");
        let tunnel = unread_teredo_packet();
        let mut inner = Vec::new();
        etherparse::PacketBuilder::ipv6(
            [
                0x20, 0x01, 0, 0, 0x41, 0x36, 0xe3, 0x78, 0x80, 0, 0x3c, 0xaf, 0x3f, 0x57, 0x76,
                0xe8,
            ],
            [
                0x20, 0x01, 0, 0, 0x41, 0x36, 0xe3, 0x78, 0x80, 0, 0x63, 0xbf, 0xae, 0xf3, 0xd7,
                0xf8,
            ],
            64,
        )
        .udp(6672, 6672)
        .write(&mut inner, &[0; 16])
        .expect("the inner packet is built");
        let mut readable = Vec::new();
        etherparse::PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4([192, 168, 1, 17], [65, 54, 227, 120], 64)
            .udp(50_000, 3544)
            .write(&mut readable, &inner)
            .expect("the frame is built");
        let multicast = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
        let other = [
            0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08,
        ];
        let frames: Vec<(u32, u32, Vec<u8>)> = [
            ipv6_udp(CONSOLE_V6, PLAYER_V6, (6672, 6672), 10),
            ipv6_udp(PLAYER_V6, CONSOLE_V6, (6672, 6672), 10),
            ipv6_udp(CONSOLE_V6, PLAYER_V6, (60_795, 53), 10),
            ipv6_udp(CONSOLE_V6, multicast, (5353, 5353), 10),
            ipv6_udp(PLAYER_V6, other, (6672, 6672), 10),
            ipv6_udp(other, PLAYER_V6, (6672, 6672), 10),
            game,
            tunnel,
            readable,
        ]
        .into_iter()
        .map(|frame| (1_793_999_534, 0, frame))
        .collect();
        let recording = Recording::of(&frames, 0);
        let expected = expected_peers_beside_unread_packets();
        let (events, end) = replay(&mut recording.open());
        assert_eq!(end, CaptureEnd::Finished);
        assert_eq!(counted(&events), (2, 1));
        assert_eq!(summary(&peers(&events)), expected);
        let mut capture = filtered(recording.open(), this_computer()).expect("the filter compiles");
        let (events, _) = replay(&mut capture);
        assert_eq!(counted(&events), (2, 1));
        assert_eq!(summary(&peers(&events)), expected);
    }

    #[test]
    fn reads_the_ipv6_peers_and_counts_only_the_teredo_tunnel() {
        let mut game = Vec::new();
        etherparse::PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4([192, 168, 1, 17], [74, 125, 250, 129], 64)
            .udp(50_000, 3478)
            .write(&mut game, &[0; 20])
            .expect("the frame is built");
        let tunnel = unread_teredo_packet();
        let multicast = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
        let frames: Vec<(u32, u32, Vec<u8>)> = [
            ipv6_udp(CONSOLE_V6, PLAYER_V6, (6672, 6672), 10),
            ipv6_udp(PLAYER_V6, CONSOLE_V6, (6672, 6672), 10),
            ipv6_udp(CONSOLE_V6, PLAYER_V6, (60_795, 53), 10),
            ipv6_udp(CONSOLE_V6, multicast, (5353, 5353), 10),
            game,
            tunnel,
        ]
        .into_iter()
        .map(|frame| (1_793_999_534, 0, frame))
        .collect();
        let recording = Recording::of(&frames, 0);
        let expected = vec![
            (
                "2001:4860::7".to_owned(),
                Traffic {
                    packets: 1,
                    bytes: 58,
                    sizes: Some(Sizes {
                        smallest: 58,
                        largest: 58,
                    }),
                },
                Traffic {
                    packets: 1,
                    bytes: 58,
                    sizes: Some(Sizes {
                        smallest: 58,
                        largest: 58,
                    }),
                },
            ),
            (
                "74.125.250.129".to_owned(),
                Traffic {
                    packets: 1,
                    bytes: 48,
                    sizes: Some(Sizes {
                        smallest: 48,
                        largest: 48,
                    }),
                },
                Traffic::default(),
            ),
        ];
        let (events, end) = replay(&mut recording.open());
        assert_eq!(end, CaptureEnd::Finished);
        assert_eq!(counted(&events), (0, 1));
        assert_eq!(summary(&peers(&events)), expected);
        let mut capture = filtered(recording.open(), this_computer()).expect("the filter compiles");
        let (events, _) = replay(&mut capture);
        assert_eq!(counted(&events), (0, 1));
        assert_eq!(summary(&peers(&events)), expected);
    }

    proptest::proptest! {
        #![proptest_config(fixed(64))]

        #[test]
        fn the_kernel_filter_keeps_every_frame_the_reader_keeps(
            datagram_specifications in proptest::collection::vec(datagram_specification(Ipv4Addr::new(192, 168, 1, 17)), 1..24),
            seconds in 0_u32..=2_147_483_647,
            microseconds in 0_u32..1_000_000,
        ) {
            let frames: Vec<(u32, u32, Vec<u8>)> = datagram_specifications
                .iter()
                .map(|datagram_specification| (seconds, microseconds, frame_of(datagram_specification)))
                .collect();
            let recording = Recording::of(&frames, 0);
            let datagrams = |events: Vec<CaptureEvent>| {
                events
                    .into_iter()
                    .filter(|event| matches!(event, CaptureEvent::Datagram(_)))
                    .collect::<Vec<_>>()
            };
            let read = datagrams(replay(&mut recording.open()).0);
            let mut capture = filtered(recording.open(), this_computer()).expect("the filter compiles");
            proptest::prop_assert_eq!(datagrams(replay(&mut capture).0), read);
        }
    }

    #[test]
    fn keeps_the_capture_time_of_each_packet() {
        let recording = Recording::write(0);
        let (events, _) = replay(&mut recording.open());
        assert_eq!(
            events.first(),
            Some(&CaptureEvent::Datagram(Datagram {
                hardware: Some([2, 0, 0, 0, 0, 1]),
                local_hardware: Some([2, 0, 0, 0, 0, 1]),
                ports: Ports {
                    local: 57_365,
                    remote: 3478
                },
                bytes: 48,
                header: Some(Header {
                    hop_limit: 128,
                    differentiated_services: 0,
                    congestion: 0,
                    fragmentation: Some(Fragmentation {
                        is_forbidden: false,
                        has_zero_identification: false,
                    }),
                }),
                time: SystemTime::UNIX_EPOCH + Duration::from_micros(1_793_999_534_137_643),
                ..Datagram::sample(Ipv4Addr::new(162, 159, 207, 0).into())
            }))
        );
    }

    fn headers_of(events: &[CaptureEvent], remote: &str, direction: Direction) -> Vec<Header> {
        events
            .iter()
            .filter_map(|event| match event {
                CaptureEvent::Datagram(datagram)
                    if datagram.remote.to_string() == remote && datagram.direction == direction =>
                {
                    datagram.header
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn reads_the_ip_header_fields_of_each_packet_of_the_recorded_computer() {
        let recording = Recording::write(0);
        let (events, _) = replay(&mut recording.open());
        let header = |hop_limit, is_forbidden, has_zero_identification| Header {
            hop_limit,
            differentiated_services: 0,
            congestion: 0,
            fragmentation: Some(Fragmentation {
                is_forbidden,
                has_zero_identification,
            }),
        };
        assert_eq!(
            headers_of(&events, "162.159.207.0", Direction::Sent),
            vec![header(128, false, false); 4]
        );
        assert_eq!(
            headers_of(&events, "162.159.207.0", Direction::Received),
            vec![header(58, true, false); 4]
        );
        assert_eq!(
            headers_of(&events, "74.125.250.129", Direction::Sent),
            vec![header(128, false, false); 8]
        );
        assert_eq!(
            headers_of(&events, "74.125.250.129", Direction::Received),
            [
                vec![header(51, false, true); 4],
                vec![header(52, false, true); 4]
            ]
            .concat()
        );
        assert_eq!(
            headers_of(&events, "1.1.1.1", Direction::Sent),
            vec![header(128, false, false); 2]
        );
        assert_eq!(headers_of(&events, "1.1.1.1", Direction::Received), vec![]);
    }

    fn tcp_frame(
        source: [u8; 4],
        destination: [u8; 4],
        ports: (u16, u16),
        flags: impl FnOnce(
            etherparse::PacketBuilderStep<etherparse::TcpHeader>,
        ) -> etherparse::PacketBuilderStep<etherparse::TcpHeader>,
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        flags(
            etherparse::PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
                .ipv4(source, destination, 64)
                .tcp(ports.0, ports.1, 1, 64_240),
        )
        .write(&mut frame, &[])
        .expect("the frame is built");
        frame
    }

    fn tcp_frame_v6(
        source: [u8; 16],
        destination: [u8; 16],
        flags: impl FnOnce(
            etherparse::PacketBuilderStep<etherparse::TcpHeader>,
        ) -> etherparse::PacketBuilderStep<etherparse::TcpHeader>,
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        flags(
            etherparse::PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
                .ipv6(source, destination, 64)
                .tcp(50_000, 6672, 1, 64_240),
        )
        .write(&mut frame, &[])
        .expect("the frame is built");
        frame
    }

    fn syns(events: Vec<CaptureEvent>) -> Vec<CaptureEvent> {
        events
            .into_iter()
            .filter(|event| matches!(event, CaptureEvent::Syn(_)))
            .collect()
    }

    #[test]
    fn the_kernel_filter_keeps_a_tcp_syn_to_the_console_as_the_reader_does() {
        const PEER: [u8; 4] = [162, 159, 207, 0];
        const CONSOLE: [u8; 4] = [192, 168, 1, 17];
        let syn = |tcp: etherparse::PacketBuilderStep<etherparse::TcpHeader>| tcp.syn();
        let frames: Vec<(u32, u32, Vec<u8>)> = [
            tcp_frame(PEER, CONSOLE, (50_000, 6672), syn),
            tcp_frame(CONSOLE, PEER, (6672, 50_000), syn),
            tcp_frame(PEER, CONSOLE, (50_000, 6672), |tcp| tcp.syn().ack(2)),
            tcp_frame(PEER, CONSOLE, (50_000, 6672), |tcp| tcp.ack(2)),
            tcp_frame(PEER, CONSOLE, (50_000, 6672), |tcp| tcp),
            tcp_frame([192, 168, 1, 18], CONSOLE, (50_000, 6672), syn),
            tcp_frame_v6(PLAYER_V6, CONSOLE_V6, syn),
            tcp_frame_v6(PLAYER_V6, CONSOLE_V6, |tcp| tcp.syn().ack(2)),
            tcp_frame_v6(CONSOLE_V6, PLAYER_V6, syn),
        ]
        .into_iter()
        .map(|frame| (1_793_999_534, 0, frame))
        .collect();
        let recording = Recording::of(&frames, 0);
        let read = syns(replay(&mut recording.open()).0);
        assert_eq!(
            read.first(),
            Some(&CaptureEvent::Syn(Syn {
                remote: Ipv4Addr::from(PEER).into(),
                local: Ipv4Addr::from(CONSOLE).into(),
                hardware: Some([2, 0, 0, 0, 0, 1]),
                local_hardware: Some([2, 0, 0, 0, 0, 2]),
                ports: Ports {
                    local: 6672,
                    remote: 50_000
                },
                time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_534),
            }))
        );
        assert_eq!(read.len(), 2);
        let mut capture = filtered(recording.open(), this_computer()).expect("the filter compiles");
        assert_eq!(syns(replay(&mut capture).0), read);
        let mut counting =
            filtered(recording.open(), this_computer()).expect("the filter compiles");
        let kept = std::iter::from_fn(|| match counting.next_frame() {
            Next::Frame { .. } => Some(()),
            Next::Idle | Next::Finished | Next::Failed(_) => None,
        })
        .count();
        assert_eq!(
            kept, 3,
            "the kernel keeps every IPv6 SYN, as it keeps every IPv6 datagram, and the reader drops the console's own"
        );
    }

    #[test]
    fn writes_the_packet_lines_the_recording_format_shows() {
        const FORMAT: &str = include_str!("../../../docs/reference/recording-format.md");
        let recording = Recording::write(0);
        let (events, _) = replay(&mut recording.open());
        for index in [0, 1, 9] {
            let Some(CaptureEvent::Datagram(datagram)) = events.get(index) else {
                panic!("a datagram at {index}");
            };
            let line = Entry::Datagram(*datagram).to_string();
            assert!(FORMAT.contains(&line), "{line}");
        }
    }

    #[test]
    fn fails_on_a_recording_that_is_cut_short() {
        let recording = Recording::write(7);
        let (_, end) = replay(&mut recording.open());
        assert!(matches!(end, CaptureEnd::Failed(_)), "{end:?}");
    }

    struct Script {
        link_type: libpcap::Linktype,
        frames: Vec<Next<'static>>,
        statistics: Result<Option<Statistics>, CaptureFailure>,
    }

    impl Frames for Script {
        fn link_type(&self) -> libpcap::Linktype {
            self.link_type
        }

        fn next_frame(&mut self) -> Next<'_> {
            if self.frames.is_empty() {
                Next::Finished
            } else {
                self.frames.remove(0)
            }
        }

        fn statistics(&mut self) -> Result<Option<Statistics>, CaptureFailure> {
            self.statistics.clone()
        }
    }

    #[test]
    fn reports_statistics_when_they_are_due() {
        let statistics = Statistics {
            received: 32,
            dropped: 0,
        };
        let mut script = Script {
            link_type: libpcap::Linktype::ETHERNET,
            frames: vec![Next::Idle, Next::Idle],
            statistics: Ok(Some(statistics)),
        };
        let mut events = Vec::new();
        let end = run(
            &mut script,
            this_computer(),
            &special(),
            Duration::ZERO,
            &mut |event| {
                events.push(event);
                true
            },
        );
        assert_eq!(end, CaptureEnd::Finished);
        assert_eq!(
            events,
            [
                CaptureEvent::Idle,
                CaptureEvent::Statistics(statistics),
                CaptureEvent::Idle,
                CaptureEvent::Statistics(statistics)
            ]
        );
    }

    #[test]
    fn says_why_it_stops_when_the_kernel_statistics_cannot_be_read() {
        let mut script = Script {
            link_type: libpcap::Linktype::ETHERNET,
            frames: vec![Next::Idle],
            statistics: Err(CaptureFailure::Npcap(NpcapError::Said(Message::new(
                "no statistics",
            )))),
        };
        let mut events = Vec::new();
        let end = run(
            &mut script,
            this_computer(),
            &special(),
            Duration::ZERO,
            &mut |event| {
                events.push(event);
                true
            },
        );
        assert_eq!(
            end,
            CaptureEnd::Failed(CaptureFailure::Npcap(NpcapError::Said(Message::new(
                "no statistics"
            ))))
        );
        assert_eq!(events, [CaptureEvent::Idle]);
    }

    #[test]
    fn notices_nobody_listens_while_no_packet_or_statistics_arrive() {
        let mut script = Script {
            link_type: libpcap::Linktype::ETHERNET,
            frames: vec![Next::Idle, Next::Idle, Next::Idle],
            statistics: Ok(None),
        };
        let mut sends = 0;
        let end = run(
            &mut script,
            this_computer(),
            &special(),
            Duration::ZERO,
            &mut |_| {
                sends += 1;
                false
            },
        );
        assert_eq!((end, sends), (CaptureEnd::Stopped, 1));
    }

    #[test]
    fn stops_when_nobody_listens_anymore() {
        let mut script = Script {
            link_type: libpcap::Linktype::ETHERNET,
            frames: vec![Next::Frame {
                time: SystemTime::UNIX_EPOCH,
                bytes: &[],
            }],
            statistics: Ok(Some(Statistics::default())),
        };
        assert_eq!(
            run(
                &mut script,
                this_computer(),
                &special(),
                Duration::ZERO,
                &mut |_| false
            ),
            CaptureEnd::Stopped
        );
        let recording = Recording::write(0);
        assert_eq!(
            run(
                &mut recording.open(),
                this_computer(),
                &special(),
                Duration::MAX,
                &mut |_| false,
            ),
            CaptureEnd::Stopped
        );
    }

    #[test]
    fn removes_a_recording_while_a_child_started_during_its_replay_runs() {
        let recording = Recording::write(0);
        let replay = recording.open();
        let mut child = Command::new(env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                "capture::tests::alone::waits_until_its_input_ends",
                "--ignored",
                "--test-threads=1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the test binary starts");
        drop(replay);
        drop(recording);
        drop(child.stdin.take());
        let output = child.wait_with_output().expect("the child ends");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }

    mod alone {
        use std::io;

        #[test]
        #[ignore = "runs in a child process, started by the test that removes a recording beside it"]
        fn waits_until_its_input_ends() {
            io::copy(&mut io::stdin(), &mut io::sink()).expect("the input ends");
        }
    }

    #[test]
    fn a_recording_has_no_kernel_statistics() {
        let recording = Recording::write(0);
        let mut events = Vec::new();
        run(
            &mut recording.open(),
            this_computer(),
            &special(),
            Duration::ZERO,
            &mut |event| {
                events.push(event);
                true
            },
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, CaptureEvent::Statistics(_)))
        );
    }

    #[test]
    fn reads_pcap_errors_as_idle_finished_or_failed() {
        assert_eq!(Next::from(libpcap::Error::TimeoutExpired), Next::Idle);
        assert_eq!(Next::from(libpcap::Error::NoMorePackets), Next::Finished);
        assert_eq!(
            Next::from(libpcap::Error::PcapError("read error".to_owned())),
            Next::Failed(CaptureFailure::Npcap(NpcapError::Said(Message::new(
                "read error"
            ))))
        );
    }

    #[test]
    fn keeps_the_kernel_drop_count() {
        let statistics = Statistics::from(libpcap::Stat {
            received: 530_002,
            dropped: 3,
            if_dropped: 0,
        });
        assert_eq!(
            statistics,
            Statistics {
                received: 530_002,
                dropped: 3
            }
        );
    }

    #[test]
    fn filters_udp_and_each_tcp_syn_to_the_console_without_domain_name_or_time() {
        assert_eq!(
            filter(AddressBlock::try_from("192.168.137.0/24").expect("a block")),
            "(ip and udp and ip[6:2] & 0x1fff = 0 and not port 53 and not port 123 and \
             ((src net 192.168.137.0/24 and not dst net 192.168.137.0/24) or \
             (dst net 192.168.137.0/24 and not src net 192.168.137.0/24))) or \
             (ip6 and udp and not port 53 and not port 123) or \
             (ip and tcp and ip[6:2] & 0x1fff = 0 and tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn and \
             dst net 192.168.137.0/24 and not src net 192.168.137.0/24) or \
             (ip6 and ip6[6] = 6 and ip6[53] & (tcp-syn|tcp-ack) = tcp-syn) or arp"
        );
    }

    #[test]
    fn reports_the_sender_of_each_arp_frame_beside_the_udp_it_keeps() {
        use crate::arp::tests::{ROUTER, ROUTER_HARDWARE, arp_frame, claim};
        use etherparse::ArpOperation;

        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_535);
        let frames = [
            arp_frame(ArpOperation::REPLY, ROUTER_HARDWARE, ROUTER),
            udp([192, 168, 1, 17], [74, 125, 250, 129], (50_000, 3478), 20),
            arp_frame(
                ArpOperation::REQUEST,
                ROUTER_HARDWARE,
                Ipv4Addr::UNSPECIFIED,
            ),
        ];
        let mut script = Script {
            link_type: libpcap::Linktype::ETHERNET,
            frames: frames
                .into_iter()
                .map(|bytes| Next::Frame {
                    time,
                    bytes: bytes.leak(),
                })
                .collect(),
            statistics: Ok(None),
        };
        let (events, end) = replay(&mut script);
        assert_eq!(end, CaptureEnd::Finished);
        assert_eq!(events.len(), 2);
        assert_eq!(
            events.first(),
            Some(&CaptureEvent::Arp(claim(ROUTER, ROUTER_HARDWARE)))
        );
        assert!(matches!(events.get(1), Some(CaptureEvent::Datagram(_))));
    }

    #[test]
    fn reads_the_packets_of_an_adapter_without_ethernet() {
        let mut packet = Vec::new();
        etherparse::PacketBuilder::ipv4([192, 168, 1, 17], [74, 125, 250, 129], 64)
            .udp(50_000, 3478)
            .write(&mut packet, &[0; 20])
            .expect("the packet is built");
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_535);
        let mut script = Script {
            link_type: libpcap::Linktype(12),
            frames: vec![Next::Frame {
                time,
                bytes: packet.leak(),
            }],
            statistics: Ok(None),
        };
        let (events, end) = replay(&mut script);
        assert_eq!(end, CaptureEnd::Finished);
        assert_eq!(
            events,
            [CaptureEvent::Datagram(Datagram {
                ports: Ports {
                    local: 50_000,
                    remote: 3478
                },
                bytes: 48,
                header: Some(Header {
                    hop_limit: 64,
                    differentiated_services: 0,
                    congestion: 0,
                    fragmentation: Some(Fragmentation {
                        is_forbidden: true,
                        has_zero_identification: true,
                    }),
                }),
                time,
                ..Datagram::sample(INTERNET_PEER.into())
            })]
        );
    }

    #[test]
    fn says_once_how_a_capture_ended() {
        let mut events = Vec::new();
        Reporter::new(|event| {
            events.push(event);
            true
        })
        .report(|send| {
            assert!(send(CaptureEvent::Idle));
            CaptureEnd::Finished
        });
        assert_eq!(
            events,
            [
                CaptureEvent::Idle,
                CaptureEvent::Ended(CaptureEnd::Finished)
            ]
        );
    }

    #[test]
    fn says_why_a_capture_thread_panicked() {
        assert_eq!(
            guarded(|| panic!("the capture thread gave up")),
            CaptureEnd::Failed(CaptureFailure::Panicked(Message::new(
                "the capture thread gave up"
            )))
        );
        assert_eq!(guarded(|| CaptureEnd::Finished), CaptureEnd::Finished);
    }

    #[test]
    fn says_a_capture_thread_panicked_without_a_reason() {
        assert_eq!(
            guarded(|| std::panic::panic_any(7_u8)),
            CaptureEnd::Failed(CaptureFailure::PanickedUnsaid)
        );
    }

    #[test]
    fn says_a_capture_failed_when_its_thread_dies_without_an_end() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let outcome = std::panic::catch_unwind(move || {
            let _reporter = Reporter::new(move |event| sender.send(event).is_ok());
            panic!("the capture thread dies");
        });
        outcome.expect_err("the capture thread dies");
        assert_eq!(
            receiver.try_iter().collect::<Vec<_>>(),
            [CaptureEvent::Ended(CaptureEnd::Failed(
                CaptureFailure::Vanished
            ))]
        );
    }

    #[test]
    fn refuses_an_adapter_whose_packets_it_cannot_read() {
        let mut script = Script {
            link_type: libpcap::Linktype::LINUX_SLL,
            frames: vec![Next::Idle],
            statistics: Ok(Some(Statistics::default())),
        };
        assert_eq!(
            run(
                &mut script,
                this_computer(),
                &special(),
                Duration::ZERO,
                &mut |_| true
            ),
            CaptureEnd::Failed(CaptureFailure::UnreadableLink(113))
        );
    }
}
