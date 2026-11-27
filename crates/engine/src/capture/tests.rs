mod alone;

use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::panic;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::str;
use std::sync::mpsc;
use std::time::{Duration, SystemTime};

use proptest::collection;

use super::{
    Conclusion, Fault, Frames, Next, NpcapError, Observation, Reporter, Statistics, filter,
    filtered, guarded, run,
};
use crate::block::Subnet;
use crate::datagram::tests::{
    CONSOLE_V6, PLAYER_V6, datagram_specification, first_piece, frame_of, ipv6_udp, middle_piece,
    udp,
};
use crate::datagram::{Datagram, Direction, Fragmentation, Header, Ports, Syn, Unread};
use crate::libpcap;
use crate::message::Message;
use crate::peers::{PEER_LIMIT, Peers, Traffic};
use crate::recording::Entry;
use crate::sizes::Sizes;
use crate::special::Registry;
use crate::testing::{INTERNET_PEER, Scratch, fixed};

const THIS_COMPUTER: &str = include_str!("../../tests/recordings/this-pc.txt");

const CONSOLE_TEREDO: [u8; 16] = [
    0x20, 0x01, 0, 0, 0x41, 0x36, 0xE3, 0x78, 0x80, 0, 0x3C, 0xAF, 0x3F, 0x57, 0x76, 0xE8,
];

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
                        let hex_digits = str::from_utf8(pair).expect("hex digits");
                        u8::from_str_radix(hex_digits, 16).expect("a hex byte")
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
        for number in [0xA1B2_C3D4_u32, 0x0004_0002, 0, 0, 0xFFFF, 1] {
            file.extend_from_slice(&number.to_le_bytes());
        }
        for (seconds, microseconds, bytes) in frames {
            let length = u32::try_from(bytes.len()).expect("a frame length");
            for number in [*seconds, *microseconds, length, length] {
                file.extend_from_slice(&number.to_le_bytes());
            }
            file.extend_from_slice(bytes);
        }
        file.truncate(file.len().saturating_sub(cut_bytes));
        let scratch = Scratch::new();
        let path = scratch.path().join("recording.pcap");
        fs::write(&path, file).expect("the recording writes");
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
        fs::remove_file(&self.path).expect("the recording is removed");
    }
}

struct Script {
    link_type: libpcap::Linktype,
    frames: Vec<Next<'static>>,
    statistics: Result<Option<Statistics>, Fault>,
}

impl Frames for Script {
    fn link_type(&self) -> libpcap::Linktype {
        self.link_type
    }

    fn read_buffer(&mut self, each: &mut dyn FnMut(Next<'_>)) {
        if self.frames.is_empty() {
            each(Next::Finished);
        } else {
            each(self.frames.remove(0));
        }
    }

    fn statistics(&mut self) -> Result<Option<Statistics>, Fault> {
        self.statistics.clone()
    }

    fn copy_in_batches(&mut self) -> Result<(), Fault> {
        Ok(())
    }
}

struct Batching {
    script: Script,
    reads: usize,
    batched_after: Vec<usize>,
    answer: Result<(), Fault>,
}

impl Batching {
    fn of(frames: Vec<Next<'static>>, answer: Result<(), Fault>) -> Self {
        Self {
            script: Script {
                link_type: libpcap::Linktype::ETHERNET,
                frames,
                statistics: Ok(None),
            },
            reads: 0,
            batched_after: Vec::new(),
            answer,
        }
    }
}

impl Frames for Batching {
    fn link_type(&self) -> libpcap::Linktype {
        self.script.link_type()
    }

    fn read_buffer(&mut self, each: &mut dyn FnMut(Next<'_>)) {
        self.reads = self.reads.saturating_add(1);
        self.script.read_buffer(each);
    }

    fn statistics(&mut self) -> Result<Option<Statistics>, Fault> {
        self.script.statistics()
    }

    fn copy_in_batches(&mut self) -> Result<(), Fault> {
        self.batched_after.push(self.reads);
        self.answer.clone()
    }
}

fn this_computer() -> Subnet {
    Subnet::try_from("192.168.1.0/24").expect("a block")
}

fn special() -> Registry {
    Registry::built_in()
}

fn replay(capture: &mut impl Frames) -> (Vec<Observation>, Conclusion) {
    let mut events = Vec::new();
    let end = run(
        capture,
        this_computer(),
        &special(),
        Duration::MAX,
        &mut |observations| {
            events.extend(observations);
            true
        },
    );
    (events, end)
}

fn frame_lengths(capture: &mut impl Frames) -> Vec<usize> {
    let mut lengths = Vec::new();
    let mut is_reading = true;
    while is_reading {
        capture.read_buffer(&mut |next| match next {
            Next::Frame { bytes, .. } => lengths.push(bytes.len()),
            Next::Idle | Next::Finished | Next::Failed(_) => is_reading = false,
        });
    }
    lengths
}

fn peers(events: &[Observation]) -> Peers {
    let mut peers = Peers::default();
    for event in events {
        if let Observation::Datagram(datagram) = event {
            peers.record(*datagram, PEER_LIMIT);
        }
    }
    peers
}

fn summary(peers: &Peers) -> Vec<(String, Traffic, Traffic)> {
    peers
        .iter()
        .map(|peer| (peer.address.to_string(), peer.flow.sent, peer.flow.received))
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
    assert_eq!(end, Conclusion::Finished);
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
    assert_eq!(frame_lengths(&mut capture), [1514]);
}

fn counted(events: &[Observation]) -> (u64, u64) {
    events
        .iter()
        .fold((0_u64, 0_u64), |(ipv6, teredo), event| match event {
            Observation::Unread(Unread::Ipv6) => (ipv6.saturating_add(1), teredo),
            Observation::Unread(Unread::Teredo) => (ipv6, teredo.saturating_add(1)),
            Observation::Datagram(_)
            | Observation::Arp(_)
            | Observation::Syn(_)
            | Observation::Statistics(_)
            | Observation::Idle
            | Observation::Ended(_) => (ipv6, teredo),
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
            0x20, 0x01, 0, 0, 0x41, 0x36, 0xE3, 0x78, 0x80, 0, 0x3C, 0xAF, 0x3F, 0x57, 0x76, 0xE8,
        ],
        [
            0x20, 0x01, 0, 0, 0x41, 0x36, 0xE3, 0x78, 0x80, 0, 0x63, 0xBF, 0xAE, 0xF3, 0xD7, 0xF8,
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
    let multicast = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB];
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
    assert_eq!(end, Conclusion::Finished);
    assert_eq!(counted(&events), (2, 1));
    assert_eq!(summary(&peers(&events)), expected);
    let mut capture = filtered(recording.open(), this_computer()).expect("the filter compiles");
    let (later_events, _) = replay(&mut capture);
    assert_eq!(counted(&later_events), (2, 1));
    assert_eq!(summary(&peers(&later_events)), expected);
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
    let multicast = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB];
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
    assert_eq!(end, Conclusion::Finished);
    assert_eq!(counted(&events), (0, 1));
    assert_eq!(summary(&peers(&events)), expected);
    let mut capture = filtered(recording.open(), this_computer()).expect("the filter compiles");
    let (later_events, _) = replay(&mut capture);
    assert_eq!(counted(&later_events), (0, 1));
    assert_eq!(summary(&peers(&later_events)), expected);
}

proptest::proptest! {
    #![proptest_config(fixed(64))]

    #[test]
    fn the_kernel_filter_keeps_every_frame_the_reader_keeps(
        datagram_specifications in collection::vec(datagram_specification(Ipv4Addr::new(192, 168, 1, 17)), 1..24),
        seconds in 0_u32..=0x7FFF_FFFF,
        microseconds in 0_u32..1_000_000,
    ) {
        let frames: Vec<(u32, u32, Vec<u8>)> = datagram_specifications
            .iter()
            .map(|datagram_specification| (seconds, microseconds, frame_of(datagram_specification)))
            .collect();
        let recording = Recording::of(&frames, 0);
        let datagrams = |events: Vec<Observation>| {
            events
                .into_iter()
                .filter(|event| matches!(event, Observation::Datagram(_)))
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
        Some(&Observation::Datagram(Datagram {
            sender_hardware: Some([2, 0, 0, 0, 0, 1]),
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

fn headers_of(events: &[Observation], remote: &str, direction: Direction) -> Vec<Header> {
    events
        .iter()
        .filter_map(|event| match event {
            Observation::Datagram(datagram)
                if datagram.remote.to_string() == remote && datagram.direction == direction =>
            {
                datagram.header
            }
            Observation::Datagram(_)
            | Observation::Unread(_)
            | Observation::Arp(_)
            | Observation::Syn(_)
            | Observation::Statistics(_)
            | Observation::Idle
            | Observation::Ended(_) => None,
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

fn syns(events: Vec<Observation>) -> Vec<Observation> {
    events
        .into_iter()
        .filter(|event| matches!(event, Observation::Syn(_)))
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
        Some(&Observation::Syn(Syn {
            remote: Ipv4Addr::from(PEER).into(),
            local: Ipv4Addr::from(CONSOLE).into(),
            sender_hardware: Some([2, 0, 0, 0, 0, 1]),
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
    let mut counting = filtered(recording.open(), this_computer()).expect("the filter compiles");
    assert_eq!(
        frame_lengths(&mut counting).len(),
        3,
        "the kernel keeps every IPv6 SYN, as it keeps every IPv6 datagram, and the reader drops the console's own"
    );
}

#[test]
fn writes_the_packet_lines_the_recording_format_shows() {
    const FORMAT: &str = include_str!("../../../../docs/development/recording-format.md");
    let recording = Recording::write(0);
    let (events, _) = replay(&mut recording.open());
    for index in [0, 1, 9] {
        let Some(Observation::Datagram(datagram)) = events.get(index) else {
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
    assert!(matches!(end, Conclusion::Failed(_)), "{end:?}");
}

#[test]
fn reports_statistics_when_they_are_due_in_the_letter_of_their_buffer() {
    let statistics = Statistics {
        received: 32,
        dropped: 0,
    };
    let mut script = Script {
        link_type: libpcap::Linktype::ETHERNET,
        frames: vec![Next::Idle, Next::Idle],
        statistics: Ok(Some(statistics)),
    };
    let mut letters = Vec::new();
    let end = run(
        &mut script,
        this_computer(),
        &special(),
        Duration::ZERO,
        &mut |observations| {
            letters.push(observations);
            true
        },
    );
    assert_eq!(end, Conclusion::Finished);
    assert_eq!(
        letters,
        [
            vec![Observation::Idle, Observation::Statistics(statistics)],
            vec![Observation::Idle, Observation::Statistics(statistics)]
        ]
    );
}

#[test]
fn sends_every_frame_of_one_read_buffer_as_one_letter_in_order() {
    let recording = Recording::write(0);
    let (expected, _) = replay(&mut recording.open());
    let mut letters = Vec::new();
    let end = run(
        &mut recording.open(),
        this_computer(),
        &special(),
        Duration::MAX,
        &mut |observations| {
            letters.push(observations);
            true
        },
    );
    assert_eq!(end, Conclusion::Finished);
    assert!(expected.len() > 1, "the recording holds several frames");
    assert_eq!(letters, [expected]);
}

#[test]
fn copies_in_batches_once_from_the_first_frame_it_reads() {
    let frame = || Next::Frame {
        time: SystemTime::UNIX_EPOCH,
        bytes: &[],
    };
    let mut batching = Batching::of(
        vec![Next::Idle, Next::Idle, frame(), frame(), Next::Idle],
        Ok(()),
    );
    let (events, end) = replay(&mut batching);
    assert_eq!(end, Conclusion::Finished);
    assert_eq!(batching.batched_after, [3]);
    assert_eq!(
        events,
        [Observation::Idle, Observation::Idle, Observation::Idle]
    );
    let mut idle = Batching::of(vec![Next::Idle, Next::Idle], Ok(()));
    assert_eq!(replay(&mut idle).1, Conclusion::Finished);
    assert_eq!(idle.batched_after, [0_usize; 0]);
}

#[test]
fn says_why_it_stops_when_it_cannot_copy_in_batches() {
    let refusal = Fault::Npcap(NpcapError::Said(Message::new("no minimum copy")));
    let frame = udp([192, 168, 1, 17], [74, 125, 250, 129], (50_000, 3478), 20);
    let mut batching = Batching::of(
        vec![
            Next::Frame {
                time: SystemTime::UNIX_EPOCH,
                bytes: frame.leak(),
            },
            Next::Idle,
        ],
        Err(refusal.clone()),
    );
    let (events, end) = replay(&mut batching);
    assert_eq!(end, Conclusion::Failed(refusal));
    assert_eq!(batching.batched_after, [1]);
    assert_eq!(batching.reads, 1);
    assert_eq!(events.len(), 1, "{events:?}");
}

#[test]
fn says_why_it_stops_when_the_kernel_statistics_cannot_be_read() {
    let mut script = Script {
        link_type: libpcap::Linktype::ETHERNET,
        frames: vec![Next::Idle],
        statistics: Err(Fault::Npcap(NpcapError::Said(Message::new(
            "no statistics",
        )))),
    };
    let mut events = Vec::new();
    let end = run(
        &mut script,
        this_computer(),
        &special(),
        Duration::ZERO,
        &mut |observations| {
            events.extend(observations);
            true
        },
    );
    assert_eq!(
        end,
        Conclusion::Failed(Fault::Npcap(NpcapError::Said(Message::new(
            "no statistics"
        ))))
    );
    assert_eq!(events, [Observation::Idle]);
}

#[test]
fn notices_nobody_listens_while_no_packet_or_statistics_arrive() {
    let mut script = Script {
        link_type: libpcap::Linktype::ETHERNET,
        frames: vec![Next::Idle, Next::Idle, Next::Idle],
        statistics: Ok(None),
    };
    let mut sends = 0_i32;
    let end = run(
        &mut script,
        this_computer(),
        &special(),
        Duration::ZERO,
        &mut |_| {
            sends += 1_i32;
            false
        },
    );
    assert_eq!((end, sends), (Conclusion::Stopped, 1_i32));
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
        Conclusion::Stopped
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
        Conclusion::Stopped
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

#[test]
fn a_recording_has_no_kernel_statistics() {
    let recording = Recording::write(0);
    let mut events = Vec::new();
    run(
        &mut recording.open(),
        this_computer(),
        &special(),
        Duration::ZERO,
        &mut |observations| {
            events.extend(observations);
            true
        },
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Observation::Statistics(_)))
    );
}

#[test]
fn reads_pcap_errors_as_idle_finished_or_failed() {
    assert_eq!(Next::from(libpcap::Error::TimeoutExpired), Next::Idle);
    assert_eq!(Next::from(libpcap::Error::NoMorePackets), Next::Finished);
    assert_eq!(
        Next::from(libpcap::Error::PcapError("read error".to_owned())),
        Next::Failed(Fault::Npcap(NpcapError::Said(Message::new("read error"))))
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
        filter(Subnet::try_from("192.168.137.0/24").expect("a block")),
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
    assert_eq!(end, Conclusion::Finished);
    assert_eq!(events.len(), 2);
    assert_eq!(
        events.first(),
        Some(&Observation::Arp(claim(ROUTER, ROUTER_HARDWARE)))
    );
    assert!(matches!(events.get(1), Some(Observation::Datagram(_))));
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
    assert_eq!(end, Conclusion::Finished);
    assert_eq!(
        events,
        [Observation::Datagram(Datagram {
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
    Reporter::new(|observations| {
        events.extend(observations);
        true
    })
    .report(|send| {
        assert!(send(vec![Observation::Idle]));
        Conclusion::Finished
    });
    assert_eq!(
        events,
        [Observation::Idle, Observation::Ended(Conclusion::Finished)]
    );
}

#[test]
fn says_why_a_capture_thread_panicked() {
    assert_eq!(
        guarded(|| panic!("the capture thread gave up")),
        Conclusion::Failed(Fault::Panicked(Message::new("the capture thread gave up")))
    );
    assert_eq!(guarded(|| Conclusion::Finished), Conclusion::Finished);
}

#[test]
fn says_a_capture_thread_panicked_without_a_reason() {
    assert_eq!(
        guarded(|| panic::panic_any(7_u8)),
        Conclusion::Failed(Fault::PanickedUnsaid)
    );
}

#[test]
fn says_a_capture_failed_when_its_thread_dies_without_an_end() {
    let (sender, receiver) = mpsc::channel();
    let outcome = panic::catch_unwind(move || {
        let _reporter = Reporter::new(move |observations| sender.send(observations).is_ok());
        panic!("the capture thread dies");
    });
    outcome.expect_err("the capture thread dies");
    assert_eq!(
        receiver.try_iter().collect::<Vec<_>>(),
        [vec![Observation::Ended(Conclusion::Failed(
            Fault::Vanished
        ))]]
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
        Conclusion::Failed(Fault::UnreadableLink(113))
    );
}

fn tagged(frame: &[u8]) -> Vec<u8> {
    let (addresses, rest) = frame.split_at(12);
    [addresses, &[0x81, 0x00, 0x00, 0x05], rest].concat()
}

fn kind(event: &Observation) -> &'static str {
    match event {
        Observation::Datagram(_) => "datagram",
        Observation::Unread(Unread::Ipv6) => "unread ipv6",
        Observation::Unread(Unread::Teredo) => "unread teredo",
        Observation::Arp(_) => "arp",
        Observation::Syn(_) => "syn",
        Observation::Statistics(_) => "statistics",
        Observation::Idle => "idle",
        Observation::Ended(_) => "ended",
    }
}

#[test]
fn reads_each_frame_as_the_one_event_it_carries() {
    use crate::arp::tests::{ROUTER, ROUTER_HARDWARE, arp_frame};
    use etherparse::ArpOperation;

    const PEER_V6: [u8; 16] = [
        0x2A, 0x00, 0x14, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09,
    ];
    let game = udp([192, 168, 1, 17], [74, 125, 250, 129], (50_000, 3478), 20);
    let mut tunnel_to_a_left_out_port = unread_teredo_packet();
    if let Some(port) = tunnel_to_a_left_out_port.get_mut(36..38) {
        port.copy_from_slice(&53_u16.to_be_bytes());
    }
    let frames = [
        arp_frame(ArpOperation::REPLY, ROUTER_HARDWARE, ROUTER),
        tagged(&arp_frame(ArpOperation::REPLY, ROUTER_HARDWARE, ROUTER)),
        game.clone(),
        tagged(&game),
        udp([192, 168, 1, 17], [74, 125, 250, 129], (50_000, 53), 20),
        unread_teredo_packet(),
        tunnel_to_a_left_out_port,
        ipv6_udp(PLAYER_V6, PEER_V6, (6672, 6672), 10),
        ipv6_udp(
            CONSOLE_V6,
            [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            (6672, 6672),
            10,
        ),
        ipv6_udp(PLAYER_V6, CONSOLE_V6, (6672, 6672), 10),
        tcp_frame(
            [162, 159, 207, 0],
            [192, 168, 1, 17],
            (50_000, 3074),
            etherparse::PacketBuilderStep::syn,
        ),
        tcp_frame(
            [192, 168, 1, 17],
            [162, 159, 207, 0],
            (3074, 50_000),
            etherparse::PacketBuilderStep::syn,
        ),
    ];
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_535);
    let kinds = frames
        .into_iter()
        .map(|bytes| {
            let mut script = Script {
                link_type: libpcap::Linktype::ETHERNET,
                frames: vec![Next::Frame {
                    time,
                    bytes: bytes.leak(),
                }],
                statistics: Ok(None),
            };
            let (events, _) = replay(&mut script);
            events.iter().map(kind).collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        [
            vec!["arp"],
            vec!["arp"],
            vec!["datagram"],
            vec![],
            vec![],
            vec!["unread teredo"],
            vec!["unread teredo"],
            vec!["unread ipv6"],
            vec![],
            vec!["datagram"],
            vec!["syn"],
            vec![],
        ]
    );
}
