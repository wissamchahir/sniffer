use super::{
    CaptureEnd, CaptureEvent, Frames, Next, Reporter, STATISTICS_INTERVAL, Statistics, filtered,
    run,
};
use crate::block::AddressBlock;

const READ_TIMEOUT_MILLISECONDS: i32 = 1000;

struct Live(pcap::Capture<pcap::Active>);

impl Frames for Live {
    fn link_type(&self) -> pcap::Linktype {
        self.0.link_type()
    }

    fn next_frame(&mut self) -> Next<'_> {
        self.0.next_frame()
    }

    fn statistics(&mut self) -> Option<Statistics> {
        self.0.stats().ok().map(Statistics::from)
    }
}

fn open(adapter: &str, network: AddressBlock) -> Result<Live, String> {
    pcap::Capture::from_device(adapter)
        .and_then(|inactive| {
            inactive
                .promisc(false)
                .immediate_mode(true)
                .timeout(READ_TIMEOUT_MILLISECONDS)
                .open()
        })
        .and_then(|capture| filtered(capture, network))
        .map(Live)
        .map_err(|error| error.to_string())
}

pub fn start(
    adapter: String,
    network: AddressBlock,
    send: impl FnMut(CaptureEvent) -> bool + Send + 'static,
) -> Result<(), String> {
    start_on(
        std::thread::Builder::new().name("capture".to_owned()),
        adapter,
        network,
        send,
    )
}

fn start_on(
    thread: std::thread::Builder,
    adapter: String,
    network: AddressBlock,
    send: impl FnMut(CaptureEvent) -> bool + Send + 'static,
) -> Result<(), String> {
    thread
        .spawn(move || {
            let mut reporter = Reporter::new(send);
            let end = open(&adapter, network).map_or_else(CaptureEnd::Failed, |mut live| {
                run(&mut live, network, STATISTICS_INTERVAL, &mut |event| {
                    reporter.send(event)
                })
            });
            reporter.finish(end);
        })
        .map(drop)
        .map_err(|error| format!("Sniffer couldn't start the capture: {error}"))
}

#[cfg(test)]
pub(super) mod tests {
    use std::ffi::{CStr, c_char, c_void};
    use std::fs::File;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::windows::io::IntoRawHandle;
    use std::path::Path;
    use std::ptr::NonNull;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::{READ_TIMEOUT_MILLISECONDS, start, start_on};
    use crate::adapter::{choose, internet_address, list};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEnd, CaptureEvent, STATISTICS_INTERVAL};

    const ERROR_BUFFER_BYTES: usize = 256;

    unsafe extern "C" {
        fn pcap_hopen_offline(handle: isize, error: *mut c_char) -> *mut c_void;
    }

    pub(in crate::capture) fn open_recording(path: &Path) -> pcap::Capture<pcap::Offline> {
        let handle = File::open(path)
            .expect("the recording opens")
            .into_raw_handle();
        let mut error = [0_u8; ERROR_BUFFER_BYTES];
        let capture =
            unsafe { pcap_hopen_offline(handle.addr().cast_signed(), error.as_mut_ptr().cast()) };
        let capture = NonNull::new(capture.cast()).unwrap_or_else(|| {
            panic!(
                "libpcap can't read the recording: {:?}",
                CStr::from_bytes_until_nul(&error)
            )
        });
        pcap::Capture::from(capture)
    }

    #[test]
    fn reports_why_a_capture_could_not_start() {
        let (sender, receiver) = mpsc::channel();
        start(
            "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}".to_owned(),
            AddressBlock::try_from("192.168.137.0/24").expect("a block"),
            move |event| sender.send(event).is_ok(),
        )
        .expect("the capture thread starts");
        let event = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("an event");
        assert!(
            matches!(event, CaptureEvent::Ended(CaptureEnd::Failed(_))),
            "{event:?}"
        );
    }

    const DOCUMENTATION_ADDRESS: [u8; 4] = [192, 0, 2, 1];
    const DISCARD_PORT: u16 = 9;

    #[test]
    fn reports_the_kernel_count_of_captured_packets() {
        let adapters = list().expect("the system lists its adapters");
        let adapter = choose(&adapters, internet_address()).expect("an adapter to the internet");
        let (sender, receiver) = mpsc::channel();
        start(adapter.name, adapter.network, move |event| {
            sender.send(event).is_ok()
        })
        .expect("the capture thread starts");
        let probe = UdpSocket::bind("0.0.0.0:0").expect("a socket");
        let deadline = Instant::now() + STATISTICS_INTERVAL * 5;
        let counted = std::iter::from_fn(|| {
            let _ = probe.send_to(
                &[0; 8],
                (Ipv4Addr::from(DOCUMENTATION_ADDRESS), DISCARD_PORT),
            );
            receiver
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .ok()
        })
        .find_map(|event| match event {
            CaptureEvent::Statistics(statistics) if statistics.received > 0 => Some(statistics),
            _ => None,
        });
        assert!(counted.is_some(), "{counted:?}");
    }

    #[test]
    fn refuses_the_loopback_adapter_whose_packets_carry_no_ethernet_or_ip_link() {
        let (sender, receiver) = mpsc::channel();
        start(
            "\\Device\\NPF_Loopback".to_owned(),
            AddressBlock::try_from("127.0.0.0/8").expect("a block"),
            move |event| sender.send(event).is_ok(),
        )
        .expect("the capture thread starts");
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(5)).ok(),
            Some(CaptureEvent::Ended(CaptureEnd::Failed(
                "Sniffer can't read this adapter's packets, whose link type is 0".to_owned()
            )))
        );
    }

    const CONSOLE: [u8; 4] = [192, 168, 137, 23];
    const FIRST_PUBLIC_HOST: u32 = 0x5100_0000;
    const LOOPBACK_HEADER_BYTES: usize = 4;

    #[derive(Clone, Copy, Debug)]
    enum Shape {
        Strangers,
        NewPeers,
        KnownPeers,
    }

    impl Shape {
        fn rewrite(self, frame: &mut [u8], count: u32) {
            let limit = u32::try_from(crate::capturing::PEER_LIMIT).expect("the limit fits");
            let (host, is_sent) = match self {
                Self::Strangers => (count, false),
                Self::NewPeers => (count, true),
                Self::KnownPeers => (count % limit, count < limit || count.is_multiple_of(2)),
            };
            let host = Ipv4Addr::from(FIRST_PUBLIC_HOST.wrapping_add(host)).octets();
            let (source, destination) = if is_sent {
                (CONSOLE, host)
            } else {
                (host, CONSOLE)
            };
            frame[12..16].copy_from_slice(&source);
            frame[16..20].copy_from_slice(&destination);
        }
    }

    struct Rewritten {
        live: pcap::Capture<pcap::Active>,
        frame: Vec<u8>,
        count: u32,
        shape: Shape,
    }

    impl crate::capture::Frames for Rewritten {
        fn link_type(&self) -> pcap::Linktype {
            pcap::Linktype(12)
        }

        fn next_frame(&mut self) -> crate::capture::Next<'_> {
            let packet = match self.live.next_packet() {
                Ok(packet) => packet,
                Err(error) => return crate::capture::Next::from(error),
            };
            let Some(time) = crate::capture::time_of(packet.header) else {
                return crate::capture::Next::Idle;
            };
            self.frame.clear();
            self.frame
                .extend_from_slice(&packet.data[LOOPBACK_HEADER_BYTES..]);
            self.shape.rewrite(&mut self.frame, self.count);
            self.count = self.count.wrapping_add(1);
            crate::capture::Next::Frame {
                time,
                bytes: &self.frame,
            }
        }

        fn statistics(&mut self) -> Option<crate::capture::Statistics> {
            self.live.stats().ok().map(crate::capture::Statistics::from)
        }
    }

    struct Endless {
        frame: Vec<u8>,
        count: u32,
        total: u32,
        shape: Shape,
    }

    impl crate::capture::Frames for Endless {
        fn link_type(&self) -> pcap::Linktype {
            pcap::Linktype(12)
        }

        fn next_frame(&mut self) -> crate::capture::Next<'_> {
            if self.count == self.total {
                return crate::capture::Next::Finished;
            }
            self.shape.rewrite(&mut self.frame, self.count);
            self.count += 1;
            crate::capture::Next::Frame {
                time: std::time::SystemTime::now(),
                bytes: &self.frame,
            }
        }
    }

    #[derive(Clone, Copy)]
    enum Load {
        Loopback { port: u16 },
        Memory { total: u32 },
    }

    struct Flood {
        load: Load,
        shape: Shape,
        delivered: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl crate::capturing::CaptureSystem for Flood {
        fn detect_npcap(&self) -> Result<crate::npcap::Npcap, crate::npcap::NpcapProblem> {
            crate::npcap::detect()
        }

        fn list_adapters(
            &self,
            _npcap: &crate::npcap::Npcap,
        ) -> Result<Vec<crate::adapter::Adapter>, String> {
            let address = Ipv4Addr::new(192, 168, 137, 1);
            Ok(vec![crate::adapter::Adapter {
                name: "\\Device\\NPF_Loopback".to_owned(),
                description: "Npcap Loopback Adapter".to_owned(),
                addresses: vec![crate::adapter::InterfaceAddress {
                    address,
                    network: AddressBlock::new(address, 24).expect("a block"),
                }],
            }])
        }

        fn internet_address(&self) -> Option<std::net::IpAddr> {
            None
        }

        fn watch_addresses(&self, _changes: crate::service::Sink<()>) -> Option<Box<dyn Send>> {
            None
        }

        fn open(
            &self,
            adapter: &crate::adapter::CaptureAdapter,
            events: crate::service::Sink<CaptureEvent>,
        ) -> Result<(), String> {
            let network = adapter.network;
            let delivered = std::sync::Arc::clone(&self.delivered);
            let mut send = move |event: CaptureEvent| {
                if matches!(event, CaptureEvent::Datagram(_)) {
                    delivered.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                events.deliver(event)
            };
            let shape = self.shape;
            match self.load {
                Load::Loopback { port } => {
                    let live = pcap::Capture::from_device(adapter.name.as_str())
                        .and_then(|inactive| {
                            inactive
                                .promisc(false)
                                .immediate_mode(true)
                                .timeout(READ_TIMEOUT_MILLISECONDS)
                                .open()
                        })
                        .and_then(|mut live| {
                            live.filter(&format!("udp dst port {port}"), true)?;
                            Ok(live)
                        })
                        .map_err(|error| error.to_string())?;
                    let mut frames = Rewritten {
                        live,
                        frame: Vec::new(),
                        count: 0,
                        shape,
                    };
                    std::thread::spawn(move || {
                        crate::capture::run(&mut frames, network, STATISTICS_INTERVAL, &mut send)
                    });
                }
                Load::Memory { total } => {
                    let mut frame = Vec::new();
                    etherparse::PacketBuilder::ipv4(CONSOLE, CONSOLE, 64)
                        .udp(50_000, 3478)
                        .write(&mut frame, &[0; 64])
                        .expect("the frame is built");
                    let mut frames = Endless {
                        frame,
                        count: 0,
                        total,
                        shape,
                    };
                    std::thread::spawn(move || {
                        crate::capture::run(&mut frames, network, STATISTICS_INTERVAL, &mut send)
                    });
                }
            }
            Ok(())
        }
    }

    fn started(
        load: Load,
        shape: Shape,
    ) -> (
        crate::sniffer::Sniffer,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) {
        let delivered = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let sniffer = crate::sniffer::Sniffer::assemble(crate::sniffer::Parts {
            capture: Box::new(Flood {
                load,
                shape,
                delivered: std::sync::Arc::clone(&delivered),
            }),
            folders: Err(crate::folders::FolderError(
                "the flood measurement keeps no history".to_owned(),
            )),
            lookups: Box::new(crate::lookups::Unplugged),
            lists: std::sync::Arc::new(crate::lists::tests::Pc::offline("flood")),
        })
        .expect("the services start");
        assert!(crate::service::tests::until(
            &sniffer.changes,
            Duration::from_secs(5),
            || sniffer
                .capture
                .read(|capturing| capturing.npcap().is_some())
        ));
        assert!(sniffer.capture.send(crate::capturing::Command::Start));
        (sniffer, delivered)
    }

    fn handled(capturing: &crate::capturing::Capturing) -> u64 {
        capturing
            .peers()
            .iter()
            .map(|peer| peer.sent.packets + peer.received.packets)
            .sum::<u64>()
            + capturing.unanswered()
            + capturing.left_out()
    }

    const BLASTERS: usize = 3;
    const FLOOD_SECONDS: u64 = 10;
    const DRAIN_SECONDS: u64 = 10;

    fn flood(shape: Shape) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let receiver = UdpSocket::bind("127.0.0.1:0").expect("a receiving socket");
        let target = receiver.local_addr().expect("its address");
        let (sniffer, delivered) = started(
            Load::Loopback {
                port: target.port(),
            },
            shape,
        );
        assert!(crate::service::tests::until(
            &sniffer.changes,
            Duration::from_secs(5),
            || sniffer.capture.read(|capturing| matches!(
                capturing.state(),
                crate::capturing::CaptureState::Capturing {
                    statistics: Some(_),
                    ..
                }
            ))
        ));
        let sent = Arc::new(AtomicU64::new(0));
        let is_blasting = Arc::new(AtomicBool::new(true));
        let blasters: Vec<_> = (0..BLASTERS)
            .map(|_| {
                let sent = Arc::clone(&sent);
                let is_blasting = Arc::clone(&is_blasting);
                std::thread::spawn(move || {
                    let socket = UdpSocket::bind("127.0.0.1:0").expect("a sending socket");
                    while is_blasting.load(Ordering::Relaxed) {
                        if socket.send_to(&[0; 64], target).is_ok() {
                            sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        println!(
            "{shape:?} over loopback: second, sent, kernel received, kernel dropped, read by the capture thread, handled by the service, backlog, peers"
        );
        let start = Instant::now();
        for second in 1..=FLOOD_SECONDS + DRAIN_SECONDS {
            if second == FLOOD_SECONDS + 1 {
                is_blasting.store(false, Ordering::Relaxed);
            }
            std::thread::sleep(
                (start + Duration::from_secs(second)).saturating_duration_since(Instant::now()),
            );
            let (statistics, handled, peers) = sniffer.capture.read(|capturing| {
                let statistics = match capturing.state() {
                    crate::capturing::CaptureState::Capturing { statistics, .. } => *statistics,
                    _ => None,
                };
                (statistics, handled(capturing), capturing.peers().clone())
            });
            let read = delivered.load(Ordering::Relaxed);
            let statistics = statistics.unwrap_or_default();
            println!(
                "{second}, {}, {}, {}, {read}, {handled}, {}, {}",
                sent.load(Ordering::Relaxed),
                statistics.received,
                statistics.dropped,
                read.saturating_sub(handled),
                peers.count()
            );
        }
        for blaster in blasters {
            blaster.join().expect("the blaster ends");
        }
    }

    const CEILING_DATAGRAMS: u32 = 5_000_000;

    fn ceiling(shape: Shape) {
        let (sniffer, delivered) = started(
            Load::Memory {
                total: CEILING_DATAGRAMS,
            },
            shape,
        );
        let start = Instant::now();
        let total = u64::from(CEILING_DATAGRAMS);
        let mut read_in = None;
        let mut most_behind = 0;
        while sniffer.capture.read(handled) < total && start.elapsed() < Duration::from_secs(60) {
            let read = delivered.load(std::sync::atomic::Ordering::Relaxed);
            if read == total && read_in.is_none() {
                read_in = Some(start.elapsed());
            }
            most_behind = most_behind.max(read.saturating_sub(sniffer.capture.read(handled)));
            std::thread::sleep(Duration::from_millis(10));
        }
        let handled_in = start.elapsed();
        let rate =
            |elapsed: Duration| (f64::from(CEILING_DATAGRAMS) / elapsed.as_secs_f64()).round();
        println!(
            "{shape:?} from memory: {total} datagrams, capture thread {} a second, service {} a second, largest backlog seen every 10 ms {most_behind}",
            read_in.map_or(0.0, rate),
            rate(handled_in)
        );
    }

    #[test]
    #[ignore = "a load measurement on Npcap's loopback adapter, run by hand on the PC with --ignored --nocapture"]
    fn measures_throughput_and_kernel_drops_under_a_flood() {
        for shape in [Shape::Strangers, Shape::NewPeers, Shape::KnownPeers] {
            flood(shape);
        }
    }

    #[test]
    #[ignore = "a load measurement of the capture service alone, run by hand on the PC with --ignored --nocapture"]
    fn measures_the_most_datagrams_the_capture_service_handles() {
        for shape in [Shape::Strangers, Shape::NewPeers, Shape::KnownPeers] {
            ceiling(shape);
        }
    }

    const UNRESERVABLE_STACK_BYTES: usize = 1 << 50;

    #[test]
    fn reports_a_capture_thread_that_windows_cannot_create() {
        let started = start_on(
            std::thread::Builder::new().stack_size(UNRESERVABLE_STACK_BYTES),
            "\\Device\\NPF_Loopback".to_owned(),
            AddressBlock::try_from("127.0.0.0/8").expect("a block"),
            |_| true,
        );
        assert!(
            started
                .as_ref()
                .is_err_and(|reason| reason.starts_with("Sniffer couldn't start the capture: ")),
            "{started:?}"
        );
    }

    #[test]
    fn wakes_up_as_often_as_it_reports() {
        assert_eq!(
            u128::try_from(READ_TIMEOUT_MILLISECONDS).ok(),
            Some(STATISTICS_INTERVAL.as_millis())
        );
    }
}
