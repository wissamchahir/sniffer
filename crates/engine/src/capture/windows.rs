use std::sync::Arc;

use super::{
    CaptureEnd, CaptureEvent, CaptureFailure, Reporter, STATISTICS_INTERVAL, Unopened, filtered,
    run,
};
use crate::block::AddressBlock;
use crate::message::Message;
use crate::npcap::NpcapLibrary;
use crate::special::Registry;

fn opened(adapter: &str) -> Result<pcap::Capture<pcap::Active>, pcap::Error> {
    let timeout = i32::try_from(STATISTICS_INTERVAL.as_millis()).unwrap_or(i32::MAX);
    pcap::Capture::from_device(adapter).and_then(|inactive| {
        inactive
            .promisc(false)
            .immediate_mode(true)
            .timeout(timeout)
            .open()
    })
}

pub fn start(
    loaded: &NpcapLibrary,
    adapter: String,
    network: AddressBlock,
    special: Arc<Registry>,
    send: impl FnMut(CaptureEvent) -> bool + Send + 'static,
) -> Result<(), Unopened> {
    start_on(
        *loaded,
        std::thread::Builder::new().name("capture".to_owned()),
        adapter,
        network,
        special,
        send,
    )
}

fn start_on(
    _loaded: NpcapLibrary,
    thread: std::thread::Builder,
    adapter: String,
    network: AddressBlock,
    special: Arc<Registry>,
    send: impl FnMut(CaptureEvent) -> bool + Send + 'static,
) -> Result<(), Unopened> {
    thread
        .spawn(move || {
            Reporter::new(send).report(|send| {
                opened(&adapter)
                    .and_then(|capture| filtered(capture, network))
                    .map_or_else(
                        |error| {
                            CaptureEnd::Failed(CaptureFailure::Npcap(Message::new(
                                error.to_string(),
                            )))
                        },
                        |mut live| run(&mut live, network, &special, STATISTICS_INTERVAL, send),
                    )
            });
        })
        .map(drop)
        .map_err(|error| Unopened::Thread(Message::new(error.to_string())))
}

#[cfg(test)]
pub(super) mod tests {
    use std::ffi::{CStr, c_char, c_void};
    use std::fs::File;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, UdpSocket};
    use std::os::windows::io::IntoRawHandle;
    use std::path::Path;
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    use super::{opened, start, start_on};
    use crate::adapter::{choose, internet_address, list};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, STATISTICS_INTERVAL};
    use crate::npcap::detect;
    use crate::recorder;
    use crate::service::Handle;
    use crate::session::numbers::tests::REPORT;
    use crate::session::{EveryAddressUnlisted, Numbers};
    use crate::sniffer::Sniffer;
    use crate::special::Registry;
    use crate::test_support::{PATIENCE, Scratch, TestEngine};
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::GetCurrentProcess;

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
    fn reports_why_a_capture_could_not_start_with_npcap() {
        let loaded = detect().expect("Npcap loads");
        let (sender, receiver) = mpsc::channel();
        start(
            &loaded,
            "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}".to_owned(),
            AddressBlock::try_from("192.168.137.0/24").expect("a block"),
            Arc::new(Registry::built_in()),
            move |event| sender.send(event).is_ok(),
        )
        .expect("the capture thread starts");
        let event = receiver.recv_timeout(PATIENCE).expect("an event");
        assert!(
            matches!(event, CaptureEvent::Ended(CaptureEnd::Failed(_))),
            "{event:?}"
        );
    }

    const DOCUMENTATION_ADDRESS: [u8; 4] = [192, 0, 2, 1];
    const DISCARD_PORT: u16 = 9;

    #[test]
    fn reports_the_kernel_count_of_captured_packets_with_npcap_on_the_adapter_that_reaches_the_internet()
     {
        let loaded = detect().expect("Npcap loads");
        let adapters = list(&loaded).expect("the system lists its adapters");
        let adapter = choose(&adapters, internet_address()).expect("an adapter to the internet");
        let (sender, receiver) = mpsc::channel();
        start(
            &loaded,
            adapter.name,
            adapter.network,
            Arc::new(Registry::built_in()),
            move |event| sender.send(event).is_ok(),
        )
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
    fn refuses_the_loopback_adapter_whose_packets_carry_no_ethernet_or_ip_link_with_npcap() {
        let loaded = detect().expect("Npcap loads");
        let (sender, receiver) = mpsc::channel();
        start(
            &loaded,
            "\\Device\\NPF_Loopback".to_owned(),
            AddressBlock::try_from("127.0.0.0/8").expect("a block"),
            Arc::new(Registry::built_in()),
            move |event| sender.send(event).is_ok(),
        )
        .expect("the capture thread starts");
        assert_eq!(
            receiver.recv_timeout(PATIENCE).ok(),
            Some(CaptureEvent::Ended(CaptureEnd::Failed(
                CaptureFailure::UnreadableLink(0)
            )))
        );
    }

    const CONSOLE: [u8; 4] = [127, 0, 0, 1];
    const LOOPBACK_PEER: [u8; 4] = [127, 0, 0, 2];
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
            let limit = u32::try_from(crate::peers::PEER_LIMIT).expect("the limit fits");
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

        fn statistics(&mut self) -> Result<Option<crate::capture::Statistics>, CaptureFailure> {
            crate::capture::Frames::statistics(&mut self.live)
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

        fn statistics(&mut self) -> Result<Option<crate::capture::Statistics>, CaptureFailure> {
            Ok(None)
        }
    }

    #[derive(Clone, Copy)]
    enum Load {
        Loopback,
        Memory { total: u32 },
    }

    struct Flood {
        load: Load,
        shape: Shape,
        delivered: Arc<AtomicU64>,
    }

    impl crate::capturing::CaptureSystem for Flood {
        fn detect_npcap(&self) -> Result<crate::npcap::Npcap, crate::npcap::NpcapProblem> {
            detect().map(|loaded| loaded.npcap())
        }

        fn list_adapters(
            &self,
        ) -> Result<Vec<crate::adapter::Adapter>, crate::adapter::ListFailure> {
            let address = Ipv4Addr::LOCALHOST;
            Ok(vec![crate::adapter::Adapter {
                name: "\\Device\\NPF_Loopback".to_owned(),
                description: "Adapter for loopback traffic capture".to_owned(),
                addresses: vec![crate::adapter::InterfaceAddress {
                    address,
                    network: AddressBlock::new(address, 32).expect("a block"),
                }],
            }])
        }

        fn internet_address(&self) -> Option<IpAddr> {
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }

        fn watch_addresses(
            &self,
            _changes: crate::service::Sink<()>,
            _failures: crate::service::Sink<crate::message::Message>,
        ) -> Option<Box<dyn Send>> {
            None
        }

        fn open(
            &self,
            adapter: &crate::adapter::CaptureAdapter,
            events: crate::service::Sink<CaptureEvent>,
            special: Arc<Registry>,
        ) -> Result<(), crate::capture::Unopened> {
            let network = adapter.network;
            let delivered = Arc::clone(&self.delivered);
            let mut send = move |event: CaptureEvent| {
                if matches!(event, CaptureEvent::Datagram(_)) {
                    delivered.fetch_add(1, Ordering::Relaxed);
                }
                events.has_delivered(event)
            };
            let shape = self.shape;
            match self.load {
                Load::Loopback => {
                    let live = opened(&adapter.name)
                        .and_then(|capture| crate::capture::filtered(capture, network))
                        .map_err(|error| {
                            crate::capture::Unopened::Thread(crate::message::Message::new(
                                error.to_string(),
                            ))
                        })?;
                    let mut frames = Rewritten {
                        live,
                        frame: Vec::new(),
                        count: 0,
                        shape,
                    };
                    std::thread::spawn(move || {
                        crate::capture::run(
                            &mut frames,
                            network,
                            &special,
                            STATISTICS_INTERVAL,
                            &mut send,
                        )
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
                        crate::capture::run(
                            &mut frames,
                            network,
                            &special,
                            STATISTICS_INTERVAL,
                            &mut send,
                        )
                    });
                }
            }
            Ok(())
        }
    }

    fn flood_system(load: Load, shape: Shape, delivered: &Arc<AtomicU64>) -> Flood {
        Flood {
            load,
            shape,
            delivered: Arc::clone(delivered),
        }
    }

    fn ready(sniffer: &Sniffer) {
        assert!(crate::test_support::until(
            sniffer.changes_handle(),
            PATIENCE,
            || sniffer
                .capture_handle()
                .read(|capturing| capturing.npcap().is_some())
        ));
        assert!(
            sniffer
                .capture_handle()
                .has_sent(crate::capturing::Command::start())
        );
    }

    fn capture_only(load: Load, shape: Shape) -> (Sniffer, Arc<AtomicU64>) {
        let delivered = Arc::new(AtomicU64::new(0));
        let sniffer = TestEngine::new(Arc::new(crate::lists::tests::Computer::offline()))
            .capturing(flood_system(load, shape, &delivered))
            .build()
            .expect("the services start");
        ready(&sniffer);
        (sniffer, delivered)
    }

    fn full_engine(
        load: Load,
        shape: Shape,
    ) -> (Sniffer, Arc<AtomicU64>, recorder::Recording, Scratch) {
        let delivered = Arc::new(AtomicU64::new(0));
        let scratch = Scratch::new();
        let sniffer = TestEngine::new(Arc::new(crate::lists::tests::Computer::offline()))
            .capturing(flood_system(load, shape, &delivered))
            .keeping(&scratch)
            .with_session(
                Numbers::read(REPORT).expect("the report reads"),
                EveryAddressUnlisted,
            )
            .build()
            .expect("the services start");
        let recorder = sniffer
            .record(
                scratch
                    .path()
                    .join("flood.recording")
                    .to_str()
                    .expect("a path"),
                |path| Ok(Box::new(File::create_new(path)?)),
            )
            .expect("the recorder starts");
        ready(&sniffer);
        (sniffer, delivered, recorder, scratch)
    }

    struct Queues {
        capture: u64,
        storage: u64,
        lookups: u64,
        lists: u64,
        session: u64,
        recorder: u64,
    }

    impl Queues {
        fn backlogs(sniffer: &Sniffer, recorder: &recorder::Recording) -> Self {
            Self {
                capture: sniffer.capture_handle().backlog(),
                storage: sniffer.storage_handle().backlog(),
                lookups: sniffer.lookups_handle().backlog(),
                lists: sniffer.lists_handle().backlog(),
                session: sniffer.session_handle().map_or(0, Handle::backlog),
                recorder: recorder.backlog(),
            }
        }

        fn left_behind(sniffer: &Sniffer, recorder: &recorder::Recording) -> Self {
            Self {
                capture: sniffer.capture_handle().left_behind(),
                storage: sniffer.storage_handle().left_behind(),
                lookups: sniffer.lookups_handle().left_behind(),
                lists: sniffer.lists_handle().left_behind(),
                session: sniffer.session_handle().map_or(0, Handle::left_behind),
                recorder: recorder.left_behind(),
            }
        }

        fn largest(&self) -> u64 {
            [
                self.capture,
                self.storage,
                self.lookups,
                self.lists,
                self.session,
                self.recorder,
            ]
            .into_iter()
            .max()
            .unwrap_or(0)
        }

        fn note(&mut self, latest: &Self) {
            self.capture = self.capture.max(latest.capture);
            self.storage = self.storage.max(latest.storage);
            self.lookups = self.lookups.max(latest.lookups);
            self.lists = self.lists.max(latest.lists);
            self.session = self.session.max(latest.session);
            self.recorder = self.recorder.max(latest.recorder);
        }

        fn write(&self, label: &str, shape: Shape) {
            println!(
                "{shape:?} over loopback: {label}, capture {}, storage {}, lookups {}, lists {}, session {}, recorder {}",
                self.capture, self.storage, self.lookups, self.lists, self.session, self.recorder
            );
        }
    }

    fn working_set_bytes() -> usize {
        let mut counters = PROCESS_MEMORY_COUNTERS::default();
        let size = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS>()).expect("the structure fits");
        unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &raw mut counters, size) }
            .map_or(0, |()| counters.WorkingSetSize)
    }

    fn accepted(capturing: &crate::capturing::Capturing) -> u64 {
        capturing
            .peers()
            .iter()
            .map(|peer| peer.sent.packets + peer.received.packets)
            .sum()
    }

    fn handled(capturing: &crate::capturing::Capturing) -> u64 {
        accepted(capturing)
            + capturing.packets_before_console_sent().packets()
            + capturing.left_out()
    }

    const BLASTERS: usize = 3;
    const FLOOD_SECONDS: u64 = 10;
    const DRAIN_SECONDS: u64 = 10;

    fn start_blasters(
        target: std::net::SocketAddr,
    ) -> (
        Arc<AtomicU64>,
        Arc<AtomicBool>,
        Vec<std::thread::JoinHandle<()>>,
    ) {
        let sent = Arc::new(AtomicU64::new(0));
        let is_blasting = Arc::new(AtomicBool::new(true));
        let blasters = (0..BLASTERS)
            .map(|_| {
                let sent = Arc::clone(&sent);
                let is_blasting = Arc::clone(&is_blasting);
                std::thread::spawn(move || {
                    let socket =
                        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a sending socket");
                    while is_blasting.load(Ordering::Relaxed) {
                        if socket.send_to(&[0; 64], target).is_ok() {
                            sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        (sent, is_blasting, blasters)
    }

    fn flood(shape: Shape) {
        let receiver =
            UdpSocket::bind((Ipv4Addr::from(LOOPBACK_PEER), 0)).expect("a receiving socket");
        let target = receiver.local_addr().expect("its address");
        let (sniffer, delivered, recorder, scratch) = full_engine(Load::Loopback, shape);
        assert!(crate::test_support::until(
            sniffer.changes_handle(),
            PATIENCE,
            || sniffer.capture_handle().read(|capturing| matches!(
                capturing.state(),
                crate::capturing::CaptureState::Capturing {
                    statistics: Some(_),
                    ..
                }
            ))
        ));
        let (sent, is_blasting, blasters) = start_blasters(target);
        println!(
            "{shape:?} over loopback: second, sent, kernel received, kernel dropped, read by the capture thread, handled by the peer table, capture backlog, storage backlog, lookups backlog, lists backlog, session backlog, recorder backlog, largest backlog, capture left behind, storage left behind, lookups left behind, lists left behind, session left behind, recorder left behind, peers, working set bytes"
        );
        let mut largest = Queues::backlogs(&sniffer, &recorder);
        let mut left = Queues::left_behind(&sniffer, &recorder);
        let start = Instant::now();
        let mut sent_at_blast_end = 0;
        let mut dropped_at_blast_end = 0;
        for second in 1..=FLOOD_SECONDS + DRAIN_SECONDS {
            if second == FLOOD_SECONDS + 1 {
                is_blasting.store(false, Ordering::Relaxed);
            }
            std::thread::sleep(
                (start + Duration::from_secs(second)).saturating_duration_since(Instant::now()),
            );
            let (statistics, handled, peers) = sniffer.capture_handle().read(|capturing| {
                let statistics = match capturing.state() {
                    crate::capturing::CaptureState::Capturing { statistics, .. } => *statistics,
                    _ => None,
                };
                (statistics, handled(capturing), capturing.peers().count())
            });
            let read = delivered.load(Ordering::Relaxed);
            let statistics = statistics.unwrap_or_default();
            let backlogs = Queues::backlogs(&sniffer, &recorder);
            let left_behind = Queues::left_behind(&sniffer, &recorder);
            largest.note(&backlogs);
            left.note(&left_behind);
            if second == FLOOD_SECONDS + 1 {
                sent_at_blast_end = sent.load(Ordering::Relaxed);
                dropped_at_blast_end = statistics.dropped;
            }
            println!(
                "{second}, {}, {}, {}, {read}, {handled}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {peers}, {}",
                sent.load(Ordering::Relaxed),
                statistics.received,
                statistics.dropped,
                backlogs.capture,
                backlogs.storage,
                backlogs.lookups,
                backlogs.lists,
                backlogs.session,
                backlogs.recorder,
                backlogs.largest(),
                left_behind.capture,
                left_behind.storage,
                left_behind.lookups,
                left_behind.lists,
                left_behind.session,
                left_behind.recorder,
                working_set_bytes()
            );
        }
        for blaster in blasters {
            blaster.join().expect("the blaster ends");
        }
        let read = delivered.load(Ordering::Relaxed);
        assert!(read > 0, "{shape:?} read no datagram");
        assert!(crate::test_support::until(
            sniffer.changes_handle(),
            PATIENCE,
            || sniffer.capture_handle().read(handled) == read
                && recorder.progress().datagrams == sniffer.capture_handle().read(accepted)
        ));
        largest.write("largest backlog", shape);
        left.write("left behind", shape);
        println!(
            "{shape:?} over loopback: {} sent a second, {} handled a second, {} kernel drops",
            sent_at_blast_end / FLOOD_SECONDS,
            read / FLOOD_SECONDS,
            dropped_at_blast_end
        );
        assert!(recorder.finish().is_ok());
        assert!(sniffer.stop().is_ok());
        drop(scratch);
    }

    const CEILING_DATAGRAMS: u32 = 5_000_000;
    const CEILING_DEADLINE: Duration = Duration::from_secs(60);

    struct Measurement {
        shape: Shape,
        handled: u64,
        total: u64,
        elapsed: Duration,
        delivered: u64,
        read_in: Option<Duration>,
        dropped: u64,
        waiting: u64,
        largest_backlog: u64,
        is_ended_on_deadline: bool,
    }

    impl Measurement {
        fn rate(count: u64, elapsed: Duration) -> f64 {
            (count as f64 / elapsed.as_secs_f64()).round()
        }

        fn line(&self) -> String {
            let capture = match self.read_in {
                Some(read_in) => format!(
                    "capture thread read {} datagrams in {:.3} s, {} a second",
                    self.total,
                    read_in.as_secs_f64(),
                    Self::rate(self.total, read_in)
                ),
                None if self.delivered == self.total => format!(
                    "capture thread read {} datagrams in at most {:.3} s, at least {} a second",
                    self.delivered,
                    self.elapsed.as_secs_f64(),
                    Self::rate(self.delivered, self.elapsed)
                ),
                None => format!("capture thread read {} datagrams", self.delivered),
            };
            let ending = if self.is_ended_on_deadline {
                format!(
                    "the {} second deadline ended the run before every datagram was handled",
                    CEILING_DEADLINE.as_secs()
                )
            } else if self.handled < self.total {
                "the service handled every datagram that reached it".to_owned()
            } else {
                "the service handled every datagram".to_owned()
            };
            format!(
                "{:?} from memory: service handled {} of {} datagrams in {:.3} s, {} a second; {capture}; {} letters dropped at the queue ceiling, {} left waiting, largest queue backlog {}; {ending}",
                self.shape,
                self.handled,
                self.total,
                self.elapsed.as_secs_f64(),
                Self::rate(self.handled, self.elapsed),
                self.dropped,
                self.waiting,
                self.largest_backlog
            )
        }
    }

    fn ceiling(shape: Shape) {
        let (sniffer, delivered) = capture_only(
            Load::Memory {
                total: CEILING_DATAGRAMS,
            },
            shape,
        );
        let start = Instant::now();
        let total = u64::from(CEILING_DATAGRAMS);
        let mut read_in = None;
        let mut largest_backlog = 0;
        let is_ended_on_deadline;
        let mut has_looked = false;
        loop {
            let read = delivered.load(Ordering::Relaxed);
            let waiting_now = sniffer.capture_handle().backlog();
            largest_backlog = largest_backlog.max(waiting_now);
            if read == total && read_in.is_none() && has_looked {
                read_in = Some(start.elapsed());
            }
            has_looked = true;
            let is_settled = read == total && waiting_now == 0;
            if is_settled || start.elapsed() >= CEILING_DEADLINE {
                is_ended_on_deadline = !is_settled;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let elapsed = start.elapsed();
        if !is_ended_on_deadline {
            assert!(crate::test_support::until(
                sniffer.changes_handle(),
                PATIENCE,
                || sniffer.capture_handle().read(handled) + sniffer.capture_handle().left_behind()
                    >= total
            ));
        }
        let handled_now = sniffer.capture_handle().read(handled);
        let dropped = sniffer.capture_handle().left_behind();
        let waiting = sniffer.capture_handle().backlog();
        let measurement = Measurement {
            shape,
            handled: handled_now,
            total,
            elapsed,
            delivered: delivered.load(Ordering::Relaxed),
            read_in,
            dropped,
            waiting,
            largest_backlog,
            is_ended_on_deadline,
        };
        println!("{}", measurement.line());
    }

    #[test]
    fn reports_the_rate_the_service_handled_and_the_queue_counts() {
        let kept_up = Measurement {
            shape: Shape::Strangers,
            handled: 5_000_000,
            total: 5_000_000,
            elapsed: Duration::from_secs(1),
            delivered: 5_000_000,
            read_in: None,
            dropped: 0,
            waiting: 0,
            largest_backlog: 12,
            is_ended_on_deadline: false,
        };
        let line = kept_up.line();
        assert!(
            line.contains(
                "service handled 5000000 of 5000000 datagrams in 1.000 s, 5000000 a second"
            ),
            "{line}"
        );
        assert!(line.contains("at least 5000000 a second"), "{line}");
        assert!(!line.contains("capture thread 0 a second"), "{line}");
        assert!(
            line.contains("the service handled every datagram"),
            "{line}"
        );

        let dropped = Measurement {
            shape: Shape::KnownPeers,
            handled: 1_000_000,
            total: 5_000_000,
            elapsed: Duration::from_secs(2),
            delivered: 5_000_000,
            read_in: Some(Duration::from_secs(1)),
            dropped: 4_000_000,
            waiting: 0,
            largest_backlog: 32_760,
            is_ended_on_deadline: false,
        };
        let line = dropped.line();
        assert!(
            line.contains(
                "service handled 1000000 of 5000000 datagrams in 2.000 s, 500000 a second"
            ),
            "{line}"
        );
        assert!(
            line.contains("4000000 letters dropped at the queue ceiling"),
            "{line}"
        );
        assert!(
            line.contains("the service handled every datagram that reached it"),
            "{line}"
        );
        assert!(!line.contains("deadline"), "{line}");

        let cut = Measurement {
            shape: Shape::NewPeers,
            handled: 1_000_000,
            total: 5_000_000,
            elapsed: Duration::from_secs(60),
            delivered: 5_000_000,
            read_in: Some(Duration::from_secs(1)),
            dropped: 3_000_000,
            waiting: 1_000_000,
            largest_backlog: 32_760,
            is_ended_on_deadline: true,
        };
        let line = cut.line();
        assert!(line.contains("16667 a second"), "{line}");
        assert!(
            line.contains("the 60 second deadline ended the run"),
            "{line}"
        );
        assert!(line.contains("1000000 left waiting"), "{line}");
    }

    #[test]
    #[ignore = "a load measurement of the whole engine and the recorder on Npcap's loopback adapter, run by hand on the PC with --ignored --nocapture"]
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
    fn reports_a_capture_thread_that_windows_cannot_create_with_npcap() {
        let loaded = detect().expect("Npcap loads");
        let started = start_on(
            loaded,
            std::thread::Builder::new().stack_size(UNRESERVABLE_STACK_BYTES),
            "\\Device\\NPF_Loopback".to_owned(),
            AddressBlock::try_from("127.0.0.0/8").expect("a block"),
            Arc::new(Registry::built_in()),
            |_| true,
        );
        assert!(
            matches!(
                &started,
                Err(crate::capture::Unopened::Thread(message)) if !message.text().is_empty()
            ),
            "{started:?}"
        );
    }
}
