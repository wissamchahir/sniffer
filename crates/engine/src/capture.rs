#[cfg(windows)]
mod windows;

use std::time::Duration;
#[cfg(any(windows, test))]
use std::time::{Instant, SystemTime};

use crate::block::AddressBlock;
use crate::datagram::Datagram;
#[cfg(any(windows, test))]
use crate::datagram::Link;

#[cfg(windows)]
pub use windows::start;

pub const STATISTICS_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Statistics {
    pub received: u32,
    pub dropped: u32,
}

impl From<pcap::Stat> for Statistics {
    fn from(statistics: pcap::Stat) -> Self {
        Self {
            received: statistics.received,
            dropped: statistics.dropped,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureEnd {
    Finished,
    Stopped,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureEvent {
    Datagram(Datagram),
    Statistics(Statistics),
    Idle,
    Ended(CaptureEnd),
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Next<'frame> {
    Frame {
        time: SystemTime,
        bytes: &'frame [u8],
    },
    Idle,
    Finished,
    Failed(String),
}

#[cfg(any(windows, test))]
impl From<pcap::Error> for Next<'_> {
    fn from(error: pcap::Error) -> Self {
        match error {
            pcap::Error::TimeoutExpired => Self::Idle,
            pcap::Error::NoMorePackets => Self::Finished,
            other => Self::Failed(other.to_string()),
        }
    }
}

#[cfg(any(windows, test))]
pub(crate) trait Frames {
    fn link_type(&self) -> pcap::Linktype;

    fn next_frame(&mut self) -> Next<'_>;

    fn statistics(&mut self) -> Option<Statistics> {
        None
    }
}

#[cfg(any(windows, test))]
impl<T: pcap::Activated> Frames for pcap::Capture<T> {
    fn link_type(&self) -> pcap::Linktype {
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
}

#[cfg(any(windows, test))]
fn time_of(header: &pcap::PacketHeader) -> Option<SystemTime> {
    let seconds = u64::try_from(header.ts.tv_sec).ok()?;
    let microseconds = u64::try_from(header.ts.tv_usec).ok()?;
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))?
        .checked_add(Duration::from_micros(microseconds))
}

#[cfg(any(windows, test))]
pub(crate) struct Reporter<S: FnMut(CaptureEvent) -> bool> {
    send: S,
    end: Option<CaptureEnd>,
}

#[cfg(any(windows, test))]
impl<S: FnMut(CaptureEvent) -> bool> Reporter<S> {
    pub(crate) fn new(send: S) -> Self {
        Self { send, end: None }
    }

    pub(crate) fn send(&mut self, event: CaptureEvent) -> bool {
        (self.send)(event)
    }

    pub(crate) fn finish(mut self, end: CaptureEnd) {
        self.end = Some(end);
    }
}

#[cfg(any(windows, test))]
impl<S: FnMut(CaptureEvent) -> bool> Drop for Reporter<S> {
    fn drop(&mut self) {
        let end = self.end.take().unwrap_or_else(|| {
            CaptureEnd::Failed("The capture stopped without saying why".to_owned())
        });
        (self.send)(CaptureEvent::Ended(end));
    }
}

#[must_use]
pub fn filter(network: AddressBlock) -> String {
    format!(
        "ip and udp and not port 53 and not port 123 and \
         ((src net {network} and not dst net {network}) or \
         (dst net {network} and not src net {network}))"
    )
}

#[cfg(any(windows, test))]
pub(crate) fn run(
    frames: &mut impl Frames,
    network: AddressBlock,
    statistics_interval: Duration,
    send: &mut impl FnMut(CaptureEvent) -> bool,
) -> CaptureEnd {
    let link_type = frames.link_type();
    let Some(link) = Link::of(link_type) else {
        return CaptureEnd::Failed(format!(
            "Sniffer can't read this adapter's packets, whose link type is {}",
            link_type.0
        ));
    };
    let mut last_statistics = Instant::now();
    loop {
        match frames.next_frame() {
            Next::Frame { time, bytes } => {
                if let Some(datagram) = Datagram::read(bytes, link, network, time)
                    && !send(CaptureEvent::Datagram(datagram))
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
            if let Some(statistics) = frames.statistics()
                && !send(CaptureEvent::Statistics(statistics))
            {
                return CaptureEnd::Stopped;
            }
        }
    }
}

#[cfg(any(windows, test))]
pub(crate) fn filtered<T: pcap::Activated>(
    mut capture: pcap::Capture<T>,
    network: AddressBlock,
) -> Result<pcap::Capture<T>, pcap::Error> {
    capture.filter(&filter(network), true)?;
    Ok(capture)
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};

    use super::{
        CaptureEnd, CaptureEvent, Frames, Next, Reporter, Statistics, filter, filtered, run,
    };
    use crate::block::AddressBlock;
    use crate::datagram::{Datagram, Direction};
    use crate::peers::{Peers, Traffic};

    const THIS_PC: &str = include_str!("../tests/recordings/this-pc.txt");
    static RECORDINGS_WRITTEN: AtomicUsize = AtomicUsize::new(0);

    struct Recording(PathBuf);

    impl Recording {
        fn write(cut_bytes: usize) -> Self {
            let mut file = Vec::new();
            for number in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65_535, 1] {
                file.extend_from_slice(&number.to_le_bytes());
            }
            for line in THIS_PC.lines() {
                let (time, frame) = line.split_once(' ').expect("a time and a frame");
                let (seconds, microseconds) =
                    time.split_once('.').expect("seconds and microseconds");
                let bytes: Vec<u8> = frame
                    .as_bytes()
                    .chunks(2)
                    .map(|pair| {
                        let pair = std::str::from_utf8(pair).expect("hex digits");
                        u8::from_str_radix(pair, 16).expect("a hex byte")
                    })
                    .collect();
                let length = u32::try_from(bytes.len()).expect("a frame length");
                for number in [
                    seconds.parse::<u32>().expect("seconds"),
                    microseconds.parse::<u32>().expect("microseconds"),
                    length,
                    length,
                ] {
                    file.extend_from_slice(&number.to_le_bytes());
                }
                file.extend_from_slice(&bytes);
            }
            file.truncate(file.len() - cut_bytes);
            let path = env::temp_dir().join(format!(
                "sniffer-recording-{}-{}.pcap",
                std::process::id(),
                RECORDINGS_WRITTEN.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, file).expect("the recording writes");
            Self(path)
        }

        #[cfg(windows)]
        fn open(&self) -> pcap::Capture<pcap::Offline> {
            super::windows::tests::open_recording(&self.0)
        }

        #[cfg(not(windows))]
        fn open(&self) -> pcap::Capture<pcap::Offline> {
            pcap::Capture::from_file(&self.0).expect("the recording opens")
        }
    }

    impl Drop for Recording {
        fn drop(&mut self) {
            std::fs::remove_file(&self.0).expect("the recording is removed");
        }
    }

    fn this_pc() -> AddressBlock {
        AddressBlock::try_from("192.168.1.0/24").expect("a block")
    }

    fn replay(capture: &mut impl Frames) -> (Vec<CaptureEvent>, CaptureEnd) {
        let mut events = Vec::new();
        let end = run(capture, this_pc(), Duration::MAX, &mut |event| {
            events.push(event);
            true
        });
        (events, end)
    }

    fn peers(events: &[CaptureEvent]) -> Peers {
        let mut peers = Peers::default();
        for event in events {
            if let CaptureEvent::Datagram(datagram) = event {
                peers.record(*datagram);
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
                },
                Traffic {
                    packets: 4,
                    bytes: 240,
                },
            ),
            (
                "74.125.250.129".to_owned(),
                Traffic {
                    packets: 8,
                    bytes: 384,
                },
                Traffic {
                    packets: 8,
                    bytes: 480,
                },
            ),
            (
                "1.1.1.1".to_owned(),
                Traffic {
                    packets: 2,
                    bytes: 64,
                },
                Traffic::default(),
            ),
        ]
    }

    #[test]
    fn lists_every_public_address_of_the_recorded_pc_with_traffic_each_way() {
        let recording = Recording::write(0);
        let (events, end) = replay(&mut recording.open());
        assert_eq!(end, CaptureEnd::Finished);
        assert_eq!(summary(&peers(&events)), expected_peers());
    }

    #[test]
    fn the_kernel_filter_keeps_the_same_traffic_as_the_reader() {
        let recording = Recording::write(0);
        let mut capture = filtered(recording.open(), this_pc()).expect("the filter compiles");
        let (events, _) = replay(&mut capture);
        assert_eq!(summary(&peers(&events)), expected_peers());
    }

    #[test]
    fn keeps_the_capture_time_of_each_packet() {
        let recording = Recording::write(0);
        let (events, _) = replay(&mut recording.open());
        assert_eq!(
            events.first(),
            Some(&CaptureEvent::Datagram(Datagram {
                remote: Ipv4Addr::new(162, 159, 207, 0),
                local: Ipv4Addr::new(192, 168, 18, 17),
                direction: Direction::Sent,
                bytes: 48,
                time: SystemTime::UNIX_EPOCH + Duration::from_micros(1_793_999_534_137_643),
            }))
        );
    }

    #[test]
    fn fails_on_a_recording_that_is_cut_short() {
        let recording = Recording::write(7);
        let (_, end) = replay(&mut recording.open());
        assert!(matches!(end, CaptureEnd::Failed(_)), "{end:?}");
    }

    struct Script {
        link_type: pcap::Linktype,
        frames: Vec<Next<'static>>,
        statistics: Option<Statistics>,
    }

    impl Frames for Script {
        fn link_type(&self) -> pcap::Linktype {
            self.link_type
        }

        fn next_frame(&mut self) -> Next<'_> {
            if self.frames.is_empty() {
                Next::Finished
            } else {
                self.frames.remove(0)
            }
        }

        fn statistics(&mut self) -> Option<Statistics> {
            self.statistics
        }
    }

    #[test]
    fn reports_statistics_when_they_are_due() {
        let statistics = Statistics {
            received: 32,
            dropped: 0,
        };
        let mut script = Script {
            link_type: pcap::Linktype::ETHERNET,
            frames: vec![Next::Idle, Next::Idle],
            statistics: Some(statistics),
        };
        let mut events = Vec::new();
        let end = run(&mut script, this_pc(), Duration::ZERO, &mut |event| {
            events.push(event);
            true
        });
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
    fn notices_nobody_listens_while_no_packet_or_statistics_arrive() {
        let mut script = Script {
            link_type: pcap::Linktype::ETHERNET,
            frames: vec![Next::Idle, Next::Idle, Next::Idle],
            statistics: None,
        };
        let mut sends = 0;
        let end = run(&mut script, this_pc(), Duration::ZERO, &mut |_| {
            sends += 1;
            false
        });
        assert_eq!((end, sends), (CaptureEnd::Stopped, 1));
    }

    #[test]
    fn stops_when_nobody_listens_anymore() {
        let mut script = Script {
            link_type: pcap::Linktype::ETHERNET,
            frames: vec![Next::Frame {
                time: SystemTime::UNIX_EPOCH,
                bytes: &[],
            }],
            statistics: Some(Statistics::default()),
        };
        assert_eq!(
            run(&mut script, this_pc(), Duration::ZERO, &mut |_| false),
            CaptureEnd::Stopped
        );
        let recording = Recording::write(0);
        assert_eq!(
            run(&mut recording.open(), this_pc(), Duration::MAX, &mut |_| {
                false
            }),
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
            this_pc(),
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
        assert_eq!(Next::from(pcap::Error::TimeoutExpired), Next::Idle);
        assert_eq!(Next::from(pcap::Error::NoMorePackets), Next::Finished);
        assert_eq!(
            Next::from(pcap::Error::PcapError("read error".to_owned())),
            Next::Failed("libpcap error: read error".to_owned())
        );
    }

    #[test]
    fn keeps_the_kernel_drop_count() {
        let statistics = Statistics::from(pcap::Stat {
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
    fn filters_udp_crossing_the_console_network_without_domain_name_or_time() {
        assert_eq!(
            filter(AddressBlock::try_from("192.168.137.0/24").expect("a block")),
            "ip and udp and not port 53 and not port 123 and \
             ((src net 192.168.137.0/24 and not dst net 192.168.137.0/24) or \
             (dst net 192.168.137.0/24 and not src net 192.168.137.0/24))"
        );
    }

    #[test]
    fn reads_the_packets_of_an_adapter_without_ethernet() {
        let mut packet = Vec::new();
        etherparse::PacketBuilder::ipv4([192, 168, 18, 17], [74, 125, 250, 129], 64)
            .udp(50_000, 3478)
            .write(&mut packet, &[0; 20])
            .expect("the packet is built");
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_535);
        let mut script = Script {
            link_type: pcap::Linktype(12),
            frames: vec![Next::Frame {
                time,
                bytes: packet.leak(),
            }],
            statistics: None,
        };
        let (events, end) = replay(&mut script);
        assert_eq!(end, CaptureEnd::Finished);
        assert_eq!(
            events,
            [CaptureEvent::Datagram(Datagram {
                remote: Ipv4Addr::new(74, 125, 250, 129),
                local: Ipv4Addr::new(192, 168, 18, 17),
                direction: Direction::Sent,
                bytes: 48,
                time,
            })]
        );
    }

    #[test]
    fn says_once_how_a_capture_ended() {
        let mut events = Vec::new();
        let mut reporter = Reporter::new(|event| {
            events.push(event);
            true
        });
        assert!(reporter.send(CaptureEvent::Idle));
        reporter.finish(CaptureEnd::Finished);
        assert_eq!(
            events,
            [
                CaptureEvent::Idle,
                CaptureEvent::Ended(CaptureEnd::Finished)
            ]
        );
    }

    #[test]
    fn says_a_capture_failed_when_its_thread_dies_without_an_end() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let outcome = std::panic::catch_unwind(move || {
            let _reporter = Reporter::new(move |event| sender.send(event).is_ok());
            panic!("the capture thread dies");
        });
        assert!(outcome.is_err());
        assert_eq!(
            receiver.try_iter().collect::<Vec<_>>(),
            [CaptureEvent::Ended(CaptureEnd::Failed(
                "The capture stopped without saying why".to_owned()
            ))]
        );
    }

    #[test]
    fn refuses_an_adapter_whose_packets_it_cannot_read() {
        let mut script = Script {
            link_type: pcap::Linktype::LINUX_SLL,
            frames: vec![Next::Idle],
            statistics: Some(Statistics::default()),
        };
        assert_eq!(
            run(&mut script, this_pc(), Duration::ZERO, &mut |_| true),
            CaptureEnd::Failed(
                "Sniffer can't read this adapter's packets, whose link type is 113".to_owned()
            )
        );
    }
}
