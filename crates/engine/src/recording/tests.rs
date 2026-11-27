use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, SystemTime};

use std::io::{self, Read};
use std::str;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::testing::after_epoch;
use crate::testing::fixed;
use etherparse::{IpDscp, IpEcn};
use proptest::option;
use proptest::prelude::*;

use super::{
    Entry, Keyword, LONGEST_LINE, LONGEST_NOTE, Layout, Message, Note, Opening, ReadError,
    RunLifecycle, RunStatistics, Runs, entries, exactly, first_line, parse, written,
};
use crate::VariantArray as _;
use crate::adapter::{AdapterId, Origin, Sharing};
use crate::block::Subnet;
use crate::capture::Statistics;
use crate::capturing::RunNumber;
use crate::datagram::{AddressReading, Datagram, Direction, Fragmentation, Header, Ports, Syn};

const LAYOUTS: [(u8, Layout); 4] = [
    (1, Layout::One),
    (2, Layout::Two),
    (3, Layout::Three),
    (4, Layout::Four),
];

const SONY: [u8; 6] = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];

const RECORDING: &str = "sniffer-recording 2\n\
        1793999534.000000 started 1 this-pc 192.168.1.0/24 {D2C4A6E8}\n\
        1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 -\r\n\
        1793999540.512000 note friend left\n";

struct Long {
    remaining: usize,
    read: Arc<AtomicUsize>,
}

impl Read for Long {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = bytes.len().min(self.remaining);
        self.remaining = self.remaining.saturating_sub(count);
        self.read.fetch_add(count, Ordering::Relaxed);
        bytes[..count].fill(b'a');
        Ok(count)
    }
}

struct Broken;

impl Read for Broken {
    fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the disk is gone"))
    }
}

fn at(microseconds: u64) -> SystemTime {
    after_epoch(Duration::from_micros(microseconds))
}

fn opening(run: RunNumber, origin: Origin) -> Opening {
    Opening {
        run,
        origin,
        network: Subnet::try_from("192.168.137.0/24").expect("a block"),
        adapter: AdapterId::of("\\Device\\NPF_{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}"),
    }
}

fn datagram(direction: Direction, remote_port: u16) -> Datagram {
    Datagram {
        ports: Ports {
            local: 57_365,
            remote: remote_port,
        },
        direction,
        bytes: 48,
        time: at(1_793_999_534_137_643),
        ..Datagram::sample(Ipv4Addr::new(162, 159, 207, 0).into())
    }
}

#[test]
fn writes_and_reads_a_version_four_packet_of_either_family() {
    assert_eq!(first_line(), "sniffer-recording 4");
    let player = "2606:4700:4700::1111"
        .parse::<Ipv6Addr>()
        .expect("an address");
    let console = "fd00::17".parse::<Ipv6Addr>().expect("an address");
    let entry = Entry::Datagram(Datagram {
        remote: player.into(),
        local: console.into(),
        reading: AddressReading::Ipv6Header,
        header: Some(Header {
            hop_limit: 56,
            differentiated_services: 46,
            congestion: 2,
            fragmentation: None,
        }),
        ..datagram(Direction::Sent, 3478)
    });
    let line = entry.to_string();
    assert_eq!(
        line,
        "1793999534.137643 sent [fd00::17]:57365 [2606:4700:4700::1111]:3478 48 - 56 46 2 -"
    );
    assert_eq!(read(&format!("{}\n{line}\n", first_line())), [Ok(entry)]);
    let ipv4 = datagram(Direction::Received, 0xF00F);
    let datagram_line = Entry::Datagram(ipv4).to_string();
    assert_eq!(
        read(&format!("{}\n{datagram_line}\n", first_line())),
        [Ok(Entry::Datagram(ipv4))]
    );
}

fn with_header(hop_limit: u8, fragmentation: Option<Fragmentation>) -> Datagram {
    Datagram {
        header: Some(Header {
            hop_limit,
            differentiated_services: 0,
            congestion: 0,
            fragmentation,
        }),
        ..datagram(Direction::Received, 3478)
    }
}

#[test]
fn writes_and_reads_each_flag_of_an_ipv4_header() {
    for (is_forbidden, has_zero_identification, flags) in [
        (false, false, "-"),
        (true, false, "D"),
        (false, true, "Z"),
        (true, true, "DZ"),
    ] {
        let packet = with_header(
            58,
            Some(Fragmentation {
                is_forbidden,
                has_zero_identification,
            }),
        );
        let line = Entry::Datagram(packet).to_string();
        assert_eq!(
            line,
            format!(
                "1793999534.137643 received 192.168.1.17:57365 162.159.207.0:3478 48 - 58 0 0 {flags}"
            )
        );
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Ok(Entry::Datagram(packet))]
        );
    }
}

#[test]
fn reads_the_extreme_values_of_each_header_field() {
    let packet = Datagram {
        header: Some(Header {
            hop_limit: u8::MAX,
            differentiated_services: IpDscp::MAX_U8,
            congestion: IpEcn::MAX_U8,
            fragmentation: Some(Fragmentation {
                is_forbidden: true,
                has_zero_identification: true,
            }),
        }),
        ..datagram(Direction::Received, 3478)
    };
    let line = Entry::Datagram(packet).to_string();
    assert_eq!(
        line,
        "1793999534.137643 received 192.168.1.17:57365 162.159.207.0:3478 48 - 255 63 3 DZ"
    );
    assert_eq!(
        read(&format!("{}\n{line}\n", first_line())),
        [Ok(Entry::Datagram(packet))]
    );
}

#[test]
fn writes_a_packet_whose_header_was_not_read_with_a_dash_for_each_field() {
    let line = Entry::Datagram(datagram(Direction::Sent, 3478)).to_string();
    assert!(line.ends_with(" 48 - - - - -"), "{line}");
    assert_eq!(
        read(&format!("{}\n{line}\n", first_line())),
        [Ok(Entry::Datagram(datagram(Direction::Sent, 3478)))]
    );
}

#[test]
fn reads_a_version_three_packet_with_no_header() {
    assert_eq!(
        read(
            "sniffer-recording 3\n\
                 1793999534.137643 sent [fd00::17]:57365 [2606:4700:4700::1111]:3478 48 -\n"
        ),
        [Ok(Entry::Datagram(Datagram {
            remote: "2606:4700:4700::1111"
                .parse::<Ipv6Addr>()
                .expect("an address")
                .into(),
            local: "fd00::17".parse::<Ipv6Addr>().expect("an address").into(),
            reading: AddressReading::Ipv6Header,
            ..datagram(Direction::Sent, 3478)
        }))]
    );
}

fn syn(remote: IpAddr, local: IpAddr, hardware: Option<[u8; 6]>) -> Syn {
    Syn {
        remote,
        local,
        sender_hardware: hardware,
        local_hardware: None,
        ports: Ports {
            local: 6672,
            remote: 50_000,
        },
        time: at(1_793_999_534_137_643),
    }
}

#[test]
fn writes_and_reads_a_syn_of_either_family() {
    let ipv4 = syn(
        Ipv4Addr::new(162, 159, 207, 0).into(),
        Ipv4Addr::new(192, 168, 1, 17).into(),
        Some(SONY),
    );
    let line = Entry::Syn(ipv4).to_string();
    assert_eq!(
        line,
        "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000 28:6F:B9:01:02:03"
    );
    assert_eq!(
        read(&format!("{}\n{line}\n", first_line())),
        [Ok(Entry::Syn(ipv4))]
    );
    let ipv6 = syn(
        "2606:4700:4700::1111"
            .parse::<Ipv6Addr>()
            .expect("an address")
            .into(),
        "fd00::17".parse::<Ipv6Addr>().expect("an address").into(),
        None,
    );
    let syn_line = Entry::Syn(ipv6).to_string();
    assert_eq!(
        syn_line,
        "1793999534.137643 syn [fd00::17]:6672 [2606:4700:4700::1111]:50000 -"
    );
    assert_eq!(
        read(&format!("{}\n{syn_line}\n", first_line())),
        [Ok(Entry::Syn(ipv6))]
    );
}

#[test]
fn refuses_a_syn_line_in_a_version_before_four() {
    for version in 1_i32..=3_i32 {
        let text = format!(
            "sniffer-recording {version}\n\
                 1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000 -\n"
        );
        assert_eq!(
            read(&text),
            [Err(ReadError::Unreadable { line: 2 })],
            "{text}"
        );
    }
}

#[test]
fn refuses_a_syn_line_it_does_not_write() {
    for line in [
        "1793999534.137643 syn",
        "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000",
        "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000 - -",
        "1793999534.137643 syn 192.168.1.17 162.159.207.0:50000 -",
        "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:65536 -",
        "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000 28:6f:b9:01:02:03",
        "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:050000 -",
        "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000 - 58 0 0 D",
    ] {
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Err(ReadError::Unreadable { line: 2 })],
            "{line}"
        );
    }
}

#[test]
fn refuses_a_version_four_header_it_does_not_write() {
    let ipv4 = "1793999534.137643 received 192.168.1.17:57365 162.159.207.0:3478 48 -";
    let ipv6 = "1793999534.137643 received [fd00::17]:57365 [2606:4700:4700::1111]:3478 48 -";
    for line in [
        format!("{ipv4} 256 0 0 -"),
        format!("{ipv4} 058 0 0 -"),
        format!("{ipv4} +58 0 0 -"),
        format!("{ipv4} 58 64 0 -"),
        format!("{ipv4} 58 0 4 -"),
        format!("{ipv4} 58 00 0 -"),
        format!("{ipv4} 58 0 0 ZD"),
        format!("{ipv4} 58 0 0 DD"),
        format!("{ipv4} 58 0 0 d"),
        format!("{ipv4} 58 0 0 DZZ"),
        format!("{ipv4} 58 0 0"),
        format!("{ipv4} 58 0 0 - -"),
        format!("{ipv4} - 0 0 -"),
        format!("{ipv4} 58 - 0 -"),
        format!("{ipv4} 58 0 - -"),
        format!("{ipv4} - - - D"),
        format!("{ipv6} 58 0 0 D"),
        format!("{ipv6} 58 0 0 Z"),
        format!("{ipv6} 58 0 0 DZ"),
    ] {
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Err(ReadError::Unreadable { line: 2 })],
            "{line}"
        );
    }
}

#[test]
fn reads_a_version_four_packet_with_one_end_of_each_family_as_ipv6() {
    let mixed = Datagram {
        remote: Ipv4Addr::new(162, 159, 207, 0).into(),
        local: "fd00::17".parse::<Ipv6Addr>().expect("an address").into(),
        reading: AddressReading::Ipv6Header,
        ..datagram(Direction::Sent, 3478)
    };
    let line = Entry::Datagram(mixed).to_string();
    assert_eq!(
        read(&format!("{}\n{line}\n", first_line())),
        [Ok(Entry::Datagram(mixed))]
    );
}

#[test]
fn writes_each_kind_of_entry_on_one_line_and_reads_it_back() {
    let entries = [
        (
            Entry::Started {
                time: at(1_793_999_534_000_000),
                opening: opening(RunNumber::of(1), Origin::ThisComputer),
            },
            "started",
        ),
        (
            Entry::Resumed {
                time: at(1_793_999_534_000_001),
                opening: opening(RunNumber::of(2), Origin::Console(Sharing::MobileHotspot)),
            },
            "resumed",
        ),
        (
            Entry::Started {
                time: at(1_793_999_534_000_002),
                opening: opening(
                    RunNumber::of(3),
                    Origin::Console(Sharing::InternetConnectionSharing),
                ),
            },
            "started",
        ),
        (
            Entry::Resumed {
                time: at(1_793_999_534_000_003),
                opening: opening(RunNumber::of(4), Origin::Chosen),
            },
            "resumed",
        ),
        (
            Entry::Paused {
                time: at(1_793_999_535_000_000),
                run: RunNumber::of(4),
            },
            "paused",
        ),
        (
            Entry::Closed {
                time: at(1_793_999_536_000_000),
                run: RunNumber::of(4),
            },
            "closed",
        ),
        (Entry::Datagram(datagram(Direction::Sent, 3478)), "sent"),
        (
            Entry::Datagram(datagram(Direction::Received, 0xF00F)),
            "received",
        ),
        (
            Entry::Note {
                time: at(1_793_999_540_512_000),
                note: Note::new("friend left").expect("a note"),
            },
            "note",
        ),
        (
            Entry::Statistics {
                time: at(1_793_999_541_000_000),
                statistics: RunStatistics {
                    run: RunNumber::of(4),
                    statistics: Statistics {
                        received: 530_002,
                        dropped: 3,
                    },
                },
            },
            "statistics",
        ),
        (
            Entry::Ended {
                time: at(1_793_999_600_000_000),
            },
            "ended",
        ),
    ];
    for (entry, word) in entries {
        let line = entry.to_string();
        assert!(!line.contains(['\n', '\r']), "{line}");
        assert_eq!(line.split(' ').nth(1), Some(word), "{line}");
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Ok(entry)],
            "{line}"
        );
    }
}

#[test]
fn keeps_every_keyword_it_writes_in_the_format() {
    assert_eq!(
        Keyword::VARIANTS
            .iter()
            .copied()
            .map(Keyword::word)
            .collect::<Vec<_>>(),
        [
            "started",
            "resumed",
            "paused",
            "closed",
            "sent",
            "received",
            "syn",
            "note",
            "statistics",
            "ended"
        ]
    );
    for &keyword in Keyword::VARIANTS {
        assert_eq!(Keyword::named(keyword.word()), Some(keyword));
    }
}

#[test]
fn follows_one_run_through_a_pause_and_a_resume() {
    let mut runs = Runs::new();
    assert_eq!(
        runs.track(&Entry::Started {
            time: at(0),
            opening: opening(RunNumber::of(1), Origin::ThisComputer),
        }),
        Ok(Some(RunLifecycle::Started))
    );
    assert_eq!(
        runs.track(&Entry::Statistics {
            time: at(1),
            statistics: RunStatistics {
                run: RunNumber::of(1),
                statistics: Statistics {
                    received: 4,
                    dropped: 0,
                },
            },
        }),
        Ok(None)
    );
    assert_eq!(
        runs.track(&Entry::Paused {
            time: at(2),
            run: RunNumber::of(1),
        }),
        Ok(Some(RunLifecycle::Paused))
    );
    assert_eq!(
        runs.track(&Entry::Resumed {
            time: at(3),
            opening: opening(RunNumber::of(2), Origin::ThisComputer),
        }),
        Ok(Some(RunLifecycle::Resumed))
    );
    assert_eq!(
        runs.track(&Entry::Closed {
            time: at(4),
            run: RunNumber::of(2),
        }),
        Ok(Some(RunLifecycle::Closed))
    );
    assert_eq!(
        runs.track(&Entry::Started {
            time: at(5),
            opening: opening(RunNumber::of(3), Origin::ThisComputer),
        }),
        Ok(Some(RunLifecycle::Started))
    );
    assert_eq!(
        runs.track(&Entry::Syn(syn(
            Ipv4Addr::new(162, 159, 207, 0).into(),
            Ipv4Addr::new(192, 168, 1, 17).into(),
            None
        ))),
        Ok(None)
    );
    assert_eq!(
        runs.track(&Entry::Ended { time: at(6) }),
        Ok(Some(RunLifecycle::Closed))
    );
    let mut attached = Runs::new();
    assert_eq!(
        attached.track(&Entry::Resumed {
            time: at(7),
            opening: opening(RunNumber::of(9), Origin::ThisComputer),
        }),
        Ok(Some(RunLifecycle::Resumed))
    );
}

#[test]
fn refuses_a_started_line_after_a_pause() {
    let mut runs = Runs::new();
    assert_eq!(
        runs.track(&Entry::Started {
            time: at(0),
            opening: opening(RunNumber::of(1), Origin::ThisComputer),
        }),
        Ok(Some(RunLifecycle::Started))
    );
    assert_eq!(
        runs.track(&Entry::Paused {
            time: at(1),
            run: RunNumber::of(1),
        }),
        Ok(Some(RunLifecycle::Paused))
    );
    assert_eq!(
        runs.track(&Entry::Started {
            time: at(2),
            opening: opening(RunNumber::of(2), Origin::ThisComputer),
        }),
        Err(ReadError::Run {
            named: RunNumber::of(2),
            open: Some(RunNumber::of(1))
        })
    );
}

#[test]
fn refuses_a_run_line_that_names_another_run() {
    let mut runs = Runs::new();
    assert_eq!(
        runs.track(&Entry::Started {
            time: at(0),
            opening: opening(RunNumber::of(1), Origin::ThisComputer),
        }),
        Ok(Some(RunLifecycle::Started))
    );
    for entry in [
        Entry::Paused {
            time: at(1),
            run: RunNumber::of(2),
        },
        Entry::Closed {
            time: at(2),
            run: RunNumber::of(2),
        },
        Entry::Statistics {
            time: at(3),
            statistics: RunStatistics {
                run: RunNumber::of(2),
                statistics: Statistics {
                    received: 4,
                    dropped: 0,
                },
            },
        },
        Entry::Started {
            time: at(4),
            opening: opening(RunNumber::of(2), Origin::ThisComputer),
        },
    ] {
        assert_eq!(
            runs.track(&entry),
            Err(ReadError::Run {
                named: RunNumber::of(2),
                open: Some(RunNumber::of(1))
            }),
            "{entry}"
        );
    }
    let mut closed = Runs::new();
    assert_eq!(
        closed.track(&Entry::Closed {
            time: at(5),
            run: RunNumber::of(1),
        }),
        Err(ReadError::Run {
            named: RunNumber::of(1),
            open: None
        })
    );
}

#[test]
fn writes_the_lines_a_reader_of_the_format_expects() {
    assert_eq!(
        Entry::Datagram(datagram(Direction::Sent, 3478)).to_string(),
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 - - - - -"
    );
    assert_eq!(
        Entry::Datagram(datagram(Direction::Received, 0xF00F)).to_string(),
        "1793999534.137643 received 192.168.1.17:57365 162.159.207.0:61455 48 - - - - -"
    );
    assert_eq!(
        Entry::Started {
            time: at(1_793_999_534_000_000),
            opening: opening(RunNumber::of(1), Origin::Console(Sharing::MobileHotspot)),
        }
        .to_string(),
        "1793999534.000000 started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}"
    );
    assert_eq!(
        Entry::Statistics {
            time: at(1_793_999_541_000_050),
            statistics: RunStatistics {
                run: RunNumber::of(1),
                statistics: Statistics {
                    received: 530_002,
                    dropped: 0
                },
            },
        }
        .to_string(),
        "1793999541.000050 statistics 1 530002 0"
    );
}

fn with_hardware(mut datagram: Datagram, hardware: [u8; 6]) -> Datagram {
    datagram.sender_hardware = Some(hardware);
    if datagram.direction == Direction::Sent {
        datagram.local_hardware = Some(hardware);
    }
    datagram
}

#[test]
fn keeps_a_packets_hardware_address() {
    let sent = with_hardware(datagram(Direction::Sent, 3478), SONY);
    assert_eq!(
        Entry::Datagram(sent).to_string(),
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:03 - - - -"
    );
    assert_eq!(
        read(&format!(
            "{}\n1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:03 - - - -\n",
            first_line()
        )),
        [Ok(Entry::Datagram(sent))]
    );
}

#[test]
fn reads_a_version_two_packet_with_its_hardware_address() {
    assert_eq!(
        read(
            "sniffer-recording 2\n\
                 1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:03\n"
        ),
        [Ok(Entry::Datagram(with_hardware(
            datagram(Direction::Sent, 3478),
            SONY
        )))]
    );
    assert_eq!(
        read(
            "sniffer-recording 2\n\
                 1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 -\n"
        ),
        [Ok(Entry::Datagram(datagram(Direction::Sent, 3478)))]
    );
}

#[test]
fn reads_a_version_one_packet_without_a_hardware_address() {
    assert_eq!(
        read(
            "sniffer-recording 1\n\
                 1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48\n"
        ),
        [Ok(Entry::Datagram(datagram(Direction::Sent, 3478)))]
    );
}

#[test]
fn keeps_a_version_one_or_two_recording_to_ipv4() {
    for (version, ipv4, ipv6, mixed) in [
        (
            1_i32,
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48",
            "1793999534.137643 sent [fd00::17]:57365 [2606:4700:4700::1111]:3478 48",
            "1793999534.137643 sent [fd00::17]:57365 162.159.207.0:3478 48",
        ),
        (
            2_i32,
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 -",
            "1793999534.137643 sent [fd00::17]:57365 [2606:4700:4700::1111]:3478 48 -",
            "1793999534.137643 sent [fd00::17]:57365 162.159.207.0:3478 48 -",
        ),
    ] {
        let text = format!("sniffer-recording {version}\n{ipv4}\n");
        assert!(
            matches!(read(&text).as_slice(), [Ok(Entry::Datagram(_))]),
            "{text}"
        );
        for refused in [ipv6, mixed] {
            let refused_text = format!("sniffer-recording {version}\n{refused}\n");
            assert_eq!(
                read(&refused_text),
                [Err(ReadError::Unreadable { line: 2 })],
                "{refused_text}"
            );
        }
    }
}

#[test]
fn refuses_a_packet_that_does_not_match_its_version() {
    for text in [
        "sniffer-recording 1\n\
             1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:03\n",
        "sniffer-recording 2\n\
             1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48\n",
        "sniffer-recording 3\n\
             1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 - 128 0 0 -\n",
        "sniffer-recording 4\n\
             1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 -\n",
    ] {
        assert_eq!(
            read(text),
            [Err(ReadError::Unreadable { line: 2 })],
            "{text}"
        );
    }
}

#[test]
fn writes_and_reads_every_origin() {
    for (origin, word) in [
        (Origin::ThisComputer, "this-pc"),
        (Origin::Console(Sharing::MobileHotspot), "mobile-hotspot"),
        (
            Origin::Console(Sharing::InternetConnectionSharing),
            "internet-connection-sharing",
        ),
        (Origin::Console(Sharing::Forwarding), "forwarding"),
        (Origin::Chosen, "chosen"),
    ] {
        let entry = Entry::Started {
            time: at(1_793_999_534_000_000),
            opening: opening(RunNumber::of(1), origin),
        };
        let line = entry.to_string();
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Ok(entry)],
            "{line}"
        );
        assert!(
            line.contains(&format!(" started 1 {word} ")),
            "{line} should say {word}"
        );
    }
}

#[test]
fn keeps_a_note_on_its_own_line() {
    let note = Note::new(" friend\nleft\r\n").expect("a note");
    assert_eq!(
        Entry::Note {
            time: at(1_793_999_540_512_000),
            note,
        }
        .to_string(),
        "1793999540.512000 note friend left"
    );
    assert_eq!(
        Note::new("friend\u{2028}left\tnow").map(|noted| noted.to_string()),
        Some("friend left now".to_owned())
    );
    assert_eq!(Note::new(" \t\r\n"), None);
}

#[test]
fn cuts_a_note_at_the_longest_line() {
    let kept = Note::new(&"a".repeat(LONGEST_NOTE)).expect("a note");
    assert_eq!(kept.to_string().len(), LONGEST_NOTE);
    let cut = Note::new(&"a".repeat(LONGEST_NOTE + 1)).expect("a note");
    assert_eq!(cut.to_string().len(), LONGEST_NOTE);
    assert!(
        Entry::Note {
            time: at(1_793_999_534_000_000),
            note: cut,
        }
        .to_string()
        .len()
            <= LONGEST_LINE
    );
}

#[test]
fn reads_back_a_note_cut_just_after_a_space() {
    let note = Note::new(&format!("{} left", "a".repeat(LONGEST_NOTE - 1))).expect("a note");
    assert_eq!(note.to_string(), "a".repeat(LONGEST_NOTE - 1));
    let entry = Entry::Note {
        time: at(1_793_999_534_000_000),
        note,
    };
    let text = format!("{}\n{entry}\n", first_line());
    assert_eq!(entries(text.as_bytes()).next(), Some(Ok(entry)));
}

#[test]
fn cuts_a_note_between_characters() {
    let text = "\u{e9}".repeat(LONGEST_NOTE);
    let note = Note::new(&text).expect("a note");
    assert_eq!(note.to_string().len(), LONGEST_NOTE - 1);
    assert_eq!(note.to_string(), "\u{e9}".repeat((LONGEST_NOTE - 1) / 2));
}

#[test]
fn keeps_an_opening_on_one_line_whatever_its_adapter_is_named() {
    let mut opening = opening(RunNumber::of(1), Origin::ThisComputer);
    opening.adapter = AdapterId::of("{X}\n1793999534.137643 ended");
    assert_eq!(
        opening.to_string(),
        "1 this-pc 192.168.137.0/24 {X} 1793999534.137643 ENDED"
    );
}

#[test]
fn refuses_a_line_it_does_not_write() {
    for line in [
        "",
        "ended",
        "1793999534.137643",
        "1793999534.1376 ended",
        "1793999534.13764x ended",
        "18446744073709551615.999999 ended",
        "1793999534.137643 ended now",
        "1793999534.137643 joined 1",
        "1793999534.137643 paused one",
        "1793999534.137643 closed",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0 48",
        "1793999534.137643 sent 192.168.1.17 162.159.207.0:3478 48",
        "1793999534.137643 sent 192.168.1.17 162.159.207.0 48",
        "1793999534.137643 received 192.168.1.17:1 162.159.207.256:2 48",
        "1793999534.137643 received 192.168.1.17:1 162.159.207.0:65536 48",
        "1793999534.137643 received 192.168.1.17:1 162.159.207.0:2 65536",
        "1793999534.137643 received 192.168.1.17:1 162.159.207.0:2",
        "1793999534.137643 received 192.168.1.17:1 162.159.207.0:2 48 49",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:03:04",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6f:b9:01:02:03",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28-6F-B9-01-02-03",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:0G",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:3",
        "1793999534.137643 note ",
        "1793999534.137643 statistics 1 530002",
        "1793999534.137643 statistics 1 530002 x",
        "1793999534.137643 started 1 console 192.168.137.0/24 {3C5D6B5A}",
        "1793999534.137643 started 1 this-pc 192.168.137.0/33 {3C5D6B5A}",
        "1793999534.137643 resumed x this-pc 192.168.137.0/24 {3C5D6B5A}",
        "1793999534.137643 resumed 1 this-pc 192.168.137.0/24",
        "+1793999534.137643 ended",
        "01793999534.137643 ended",
        "1793999534.+13764 ended",
        "1793999534.137643 paused 04",
        "1793999534.137643 sent 192.168.1.17:057365 162.159.207.0:3478 48",
        "1793999534.137643 sent 192.168.1.17:+57365 162.159.207.0:3478 48",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:03478 48",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 048",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 +48",
        "1793999534.137643 sent 192.168.01.17:57365 162.159.207.0:3478 48",
        "01793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48",
        "1793999534.1376430 sent 192.168.1.17:57365 162.159.207.0:3478 48",
        "1793999534.13764 sent 192.168.1.17:57365 162.159.207.0:3478 48",
        "1793999534 sent 192.168.1.17:57365 162.159.207.0:3478 48",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478  48",
        "1793999534.137643  sent 192.168.1.17:57365 162.159.207.0:3478 48",
        "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 ",
        "1793999534.137643 sent [::ffff:192.168.1.17]:5 162.159.207.0:3478 48",
        "1793999534.137643 sent [FE80::1]:5 [fe80::1]:3478 48",
        "1793999534.137643 sent [fe80:0:0:0:0:0:0:1]:5 [fe80::1]:3478 48",
        "1793999534.137643 sent [fe80::1%2]:5 [fe80::1]:3478 48",
        "1793999534.137643 sent [fe80::1]:05 [fe80::1]:3478 48",
        "1793999534.137643 note  friend",
        "1793999534.137643 note friend ",
        "1793999534.137643 note friend\tleft",
        "1793999534.137643 started 1 this-pc 192.168.137.5/24 {3C5D6B5A}",
        "1793999534.137643 started 1 this-pc 192.168.137.0/24 {3c5d6b5a}",
    ] {
        let read = read(&format!("sniffer-recording 3\n{line}\n"));
        assert!(
            matches!(read.as_slice(), [Err(ReadError::Unreadable { .. })]),
            "{line}: {read:?}"
        );
    }
}

fn read(text: &str) -> Vec<Result<Entry, ReadError>> {
    entries(text.as_bytes()).collect()
}

#[test]
fn reads_every_entry_of_a_recording_in_order() {
    let read = read(RECORDING);
    assert_eq!(read.len(), 3);
    assert!(matches!(read.first(), Some(Ok(Entry::Started { .. }))));
    assert_eq!(
        read.get(1),
        Some(&Ok(Entry::Datagram(datagram(Direction::Sent, 3478))))
    );
    assert!(matches!(read.get(2), Some(Ok(Entry::Note { .. }))));
    assert_eq!(entries("sniffer-recording 1\n".as_bytes()).count(), 0);
    assert_eq!(entries("sniffer-recording 2\n".as_bytes()).count(), 0);
    assert_eq!(entries("sniffer-recording 3\n".as_bytes()).count(), 0);
    assert_eq!(entries("sniffer-recording 4\n".as_bytes()).count(), 0);
}

#[test]
fn refuses_a_file_that_is_not_a_recording() {
    for text in [
        "",
        "sniffer-recording 1",
        "sniffer-recording 0\n1793999600.000000 ended\n",
        "sniffer-recording 01\n1793999600.000000 ended\n",
        "sniffer-recording\n1793999600.000000 ended\n",
        "sniffer-recording two\n1793999600.000000 ended\n",
        "1793999600.000000 ended\n",
    ] {
        assert_eq!(read(text), [Err(ReadError::NotARecording)], "{text}");
    }
}

#[test]
fn names_a_recording_written_by_a_newer_sniffer() {
    let read = read("sniffer-recording 5\n1793999600.000000 ended\n");
    assert_eq!(
        read.first(),
        Some(&Err(ReadError::Newer { found: 5, known: 4 }))
    );
}

#[test]
fn names_the_first_line_it_cannot_read_and_stops_there() {
    let text = format!("{RECORDING}1793999541.000000 joined 1\n1793999600.000000 ended\n");
    let read = read(&text);
    assert_eq!(read.len(), 4);
    assert_eq!(read.last(), Some(&Err(ReadError::Unreadable { line: 5 })));
}

#[test]
fn leaves_out_a_last_line_that_was_cut_short() {
    let text = format!("{RECORDING}1793999541.000000 sent 192.168.1.17:57365 162.159.207.0:3478 4");
    let read = read(&text);
    assert_eq!(read.len(), 4);
    assert_eq!(read.last(), Some(&Err(ReadError::Cut { line: 5 })));
}

#[test]
fn refuses_a_line_longer_than_the_longest_line() {
    let read = Arc::new(AtomicUsize::new(0));
    let offered = LONGEST_LINE.saturating_mul(10);
    let long = Long {
        remaining: offered,
        read: Arc::clone(&read),
    };
    let text = format!("{}\n", first_line());
    let entries: Vec<_> = entries(io::BufReader::with_capacity(
        1,
        io::Cursor::new(text).chain(long),
    ))
    .collect();
    assert_eq!(entries, [Err(ReadError::TooLong { line: 2 })]);
    assert!(read.load(Ordering::Relaxed) <= LONGEST_LINE.saturating_add(2));
}

#[test]
fn refuses_a_line_one_byte_longer_than_the_longest_line() {
    let prefix = "1793999534.000000 started 1 this-pc 192.168.137.0/24 ";
    let adapter = "A".repeat(LONGEST_LINE + 1 - prefix.len());
    let line = format!("{prefix}{adapter}\n");
    assert_eq!(line.trim_end_matches('\n').len(), LONGEST_LINE + 1);
    let read = read(&format!("{}\n{line}", first_line()));
    assert_eq!(read, [Err(ReadError::TooLong { line: 2 })]);
}

#[test]
fn reads_a_longest_line_that_ends_in_a_carriage_return() {
    let prefix = "1793999534.000000 started 1 this-pc 192.168.137.0/24 ";
    let adapter = "A".repeat(LONGEST_LINE - prefix.len());
    let line = format!("{prefix}{adapter}\r\n");
    assert_eq!(line.trim_end_matches("\r\n").len(), LONGEST_LINE);
    let mut long = opening(RunNumber::of(1), Origin::ThisComputer);
    long.adapter = AdapterId::of(&adapter);
    let read = read(&format!("{}\n{line}", first_line()));
    assert_eq!(
        read,
        [Ok(Entry::Started {
            time: at(1_793_999_534_000_000),
            opening: long,
        })]
    );
}

#[test]
fn says_why_a_recording_could_not_be_read() {
    let read: Vec<_> = entries(io::BufReader::new(
        RECORDING.as_bytes().take(20).chain(Broken),
    ))
    .collect();
    assert_eq!(
        read,
        [Err(ReadError::Failed(Message::new("the disk is gone")))]
    );
}

#[test]
fn reads_a_line_cut_inside_a_character_as_cut() {
    let mut text = format!("{RECORDING}1793999541.000000 note café").into_bytes();
    text.pop();
    let read: Vec<_> = entries(text.as_slice()).collect();
    assert_eq!(read.last(), Some(&Err(ReadError::Cut { line: 5 })));
}

#[test]
fn reads_a_line_of_the_longest_length_without_a_line_feed_as_cut() {
    let mut text = RECORDING.to_owned();
    text.push_str(&"a".repeat(LONGEST_LINE));
    let read: Vec<_> = entries(text.as_bytes()).collect();
    assert_eq!(read.last(), Some(&Err(ReadError::Cut { line: 5 })));
}

#[test]
fn names_a_line_that_is_not_text() {
    let mut text = format!("{RECORDING}1793999541.000000 note ").into_bytes();
    text.extend_from_slice(b"\xc3\n1793999600.000000 ended\n");
    let read: Vec<_> = entries(text.as_slice()).collect();
    assert_eq!(read.last(), Some(&Err(ReadError::Unreadable { line: 5 })));
}

#[test]
fn says_why_the_first_line_could_not_be_read() {
    let read: Vec<_> = entries(io::BufReader::new(
        RECORDING.as_bytes().take(10).chain(Broken),
    ))
    .collect();
    assert_eq!(
        read,
        [Err(ReadError::Failed(Message::new("the disk is gone")))]
    );
}

fn an_address() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        any::<u32>().prop_map(|bits| IpAddr::V4(Ipv4Addr::from(bits))),
        any::<u128>().prop_map(|bits| IpAddr::V6(Ipv6Addr::from(bits))),
    ]
}

fn a_time() -> impl Strategy<Value = SystemTime> {
    (1_700_000_000_000_000_u64..1_900_000_000_000_000).prop_map(at)
}

fn a_run() -> impl Strategy<Value = RunNumber> {
    any::<u64>().prop_map(RunNumber::of)
}

fn an_origin() -> impl Strategy<Value = Origin> {
    prop_oneof![
        Just(Origin::ThisComputer),
        Just(Origin::Console(Sharing::MobileHotspot)),
        Just(Origin::Console(Sharing::InternetConnectionSharing)),
        Just(Origin::Console(Sharing::Forwarding)),
        Just(Origin::Chosen),
    ]
}

fn a_block() -> impl Strategy<Value = Subnet> {
    prop_oneof![
        (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| {
            Subnet::new(Ipv4Addr::from(bits), prefix_length).expect("a block")
        }),
        (any::<u128>(), 0_u8..=128).prop_map(|(bits, prefix_length)| {
            Subnet::new(Ipv6Addr::from(bits), prefix_length).expect("a block")
        }),
    ]
}

fn an_adapter() -> impl Strategy<Value = AdapterId> {
    "[0-9A-Z{}_-]{1,40}".prop_map(|name| AdapterId::of(&name))
}

fn an_opening() -> impl Strategy<Value = Opening> {
    (a_run(), an_origin(), a_block(), an_adapter()).prop_map(|(run, origin, network, adapter)| {
        Opening {
            run,
            origin,
            network,
            adapter,
        }
    })
}

fn a_note() -> impl Strategy<Value = Note> {
    "[ -~]{1,64}".prop_filter_map("a note", |text| Note::new(&text))
}

fn a_header(is_ipv4: bool) -> impl Strategy<Value = Option<Header>> {
    option::of(
        (
            any::<u8>(),
            0..=IpDscp::MAX_U8,
            0..=IpEcn::MAX_U8,
            any::<bool>(),
            any::<bool>(),
        )
            .prop_map(
                move |(
                    hop_limit,
                    differentiated_services,
                    congestion,
                    is_forbidden,
                    has_zero_identification,
                )| Header {
                    hop_limit,
                    differentiated_services,
                    congestion,
                    fragmentation: is_ipv4.then_some(Fragmentation {
                        is_forbidden,
                        has_zero_identification,
                    }),
                },
            ),
    )
}

fn a_datagram() -> impl Strategy<Value = Datagram> {
    (
        an_address(),
        an_address(),
        a_time(),
        any::<u16>(),
        any::<u16>(),
        any::<u16>(),
        prop_oneof![Just(Direction::Sent), Just(Direction::Received)],
        option::of(any::<[u8; 6]>()),
    )
        .prop_flat_map(
            |(remote, local, time, local_port, remote_port, bytes, direction, hardware)| {
                a_header(remote.is_ipv4() && local.is_ipv4()).prop_map(move |header| Datagram {
                    reading: if remote.is_ipv4() && local.is_ipv4() {
                        AddressReading::Ipv4Header
                    } else {
                        AddressReading::Ipv6Header
                    },
                    local_hardware: match direction {
                        Direction::Sent => hardware,
                        Direction::Received => None,
                    },
                    remote,
                    local,
                    sender_hardware: hardware,
                    ports: Ports {
                        local: local_port,
                        remote: remote_port,
                    },
                    direction,
                    bytes,
                    header,
                    time,
                })
            },
        )
}

fn a_syn() -> impl Strategy<Value = Syn> {
    (
        an_address(),
        an_address(),
        a_time(),
        any::<u16>(),
        any::<u16>(),
        option::of(any::<[u8; 6]>()),
    )
        .prop_map(
            |(remote, local, time, local_port, remote_port, hardware)| Syn {
                remote,
                local,
                sender_hardware: hardware,
                local_hardware: None,
                ports: Ports {
                    local: local_port,
                    remote: remote_port,
                },
                time,
            },
        )
}

fn an_entry() -> impl Strategy<Value = Entry> {
    prop_oneof![
        (a_time(), an_opening()).prop_map(|(time, opening)| Entry::Started { time, opening }),
        (a_time(), an_opening()).prop_map(|(time, opening)| Entry::Resumed { time, opening }),
        (a_time(), a_run()).prop_map(|(time, run)| Entry::Paused { time, run }),
        (a_time(), a_run()).prop_map(|(time, run)| Entry::Closed { time, run }),
        a_datagram().prop_map(Entry::Datagram),
        a_syn().prop_map(Entry::Syn),
        (a_time(), a_note()).prop_map(|(time, note)| Entry::Note { time, note }),
        (a_time(), a_run(), any::<u32>(), any::<u32>()).prop_map(
            |(time, run, received, dropped)| Entry::Statistics {
                time,
                statistics: RunStatistics {
                    run,
                    statistics: Statistics { received, dropped },
                },
            },
        ),
        a_time().prop_map(|time| Entry::Ended { time }),
    ]
}

fn by_round_trip(line: &str, layout: Layout) -> Option<Entry> {
    parse(line, layout).filter(|entry| written(entry, layout) == line)
}

fn by_reader(line: &str, number: u8) -> Option<Entry> {
    let text = format!("sniffer-recording {number}\n{line}\n");
    match entries(text.as_bytes()).next() {
        Some(Ok(entry)) => Some(entry),
        Some(Err(_)) | None => None,
    }
}

fn changes_of(line: &str) -> Vec<String> {
    let mut changed = Vec::new();
    for place in 0..line.len() {
        if !line.is_char_boundary(place) || !line.is_char_boundary(place.saturating_add(1)) {
            continue;
        }
        let (start, rest) = line.split_at(place);
        let end = rest.get(1..).unwrap_or("");
        for replacement in ["0", "+", " ", "-", "a", "F", ":", "", "00"] {
            changed.push(format!("{start}{replacement}{end}"));
        }
        for insertion in ["0", "+", " "] {
            changed.push(format!("{start}{insertion}{rest}"));
        }
    }
    changed
}

proptest! {
    #![proptest_config(fixed(256))]

    #[test]
    fn accepts_the_lines_the_round_trip_accepts_and_no_others(entry in an_entry()) {
        for (number, layout) in LAYOUTS {
            let line = written(&entry, layout);
            prop_assert_eq!(by_reader(&line, number), by_round_trip(&line, layout), "{}", line);
            for changed in changes_of(&line) {
                prop_assert_eq!(
                    by_reader(&changed, number),
                    by_round_trip(&changed, layout),
                    "layout {}: {}",
                    number,
                    changed
                );
            }
        }
    }

    #[test]
    fn reads_back_every_entry_it_writes(entry in an_entry()) {
        let text = format!("{}\n{entry}\n", first_line());
        prop_assert_eq!(read(&text), [Ok(entry)], "{}", text);
    }

    #[test]
    fn writes_back_the_line_it_accepts(entry in an_entry()) {
        let line = entry.to_string();
        for place in 0..line.len() {
            let mut changed = line.clone().into_bytes();
            changed[place] = b'0';
            let mut text = format!("{}\n", first_line()).into_bytes();
            text.extend_from_slice(&changed);
            text.push(b'\n');
            let read: Vec<_> = entries(text.as_slice()).collect();
            if let [Ok(read_entry)] = read.as_slice() {
                let changed_text = str::from_utf8(&changed).expect("a line the reader accepts");
                prop_assert_eq!(read_entry.to_string(), changed_text, "byte {}", place);
            }
        }
    }
}

#[test]
fn splits_fields_only_into_exactly_the_count_asked_for() {
    let counts = (
        exactly::<2>("a b", ' '),
        exactly::<2>("a", ' '),
        exactly::<2>("a b c", ' '),
        exactly::<2>("a:b", ':'),
    );
    assert_eq!(counts, (Some(["a", "b"]), None, None, Some(["a", "b"])));
}
