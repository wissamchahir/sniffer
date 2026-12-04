use std::fs::File;
use std::iter;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, Builder, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use super::{opened, start, start_on};
use crate::adapter::{
    Adapter, CaptureAdapter, InterfaceAddress, Link, ListFailure, Medium, Origin, find,
    internet_address, list,
};
use crate::block::Subnet;
use crate::capture::{
    Conclusion, Fault, Frames, Next, NpcapError, Observation, STATISTICS_INTERVAL, Statistics,
    Unopened,
};
use crate::capturing::{CaptureState, CaptureSystem, LoadedCapture};
use crate::libpcap;
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::npcap::{Defect, Npcap, NpcapLibrary, detect};
use crate::peers::PEER_LIMIT;
use crate::processes::Reading;
use crate::recorder;
use crate::service::{Cause, Sink};
use crate::session::numbers::tests::REPORT;
use crate::session::{EveryAddressUnlisted, Numbers};
use crate::sniffer::Sniffer;
use crate::special::Registry;
use crate::testing::{PATIENCE, Scratch, TestEngine};
use crate::{VariantArray, capture, testing};
use sniffer_bindings::GetCurrentProcess;
use sniffer_bindings::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};

const DOCUMENTATION_ADDRESS: [u8; 4] = [192, 0, 2, 1];
const DISCARD_PORT: u16 = 9;

const CONSOLE: [u8; 4] = [127, 0, 0, 1];
const LOOPBACK_PEER: [u8; 4] = [127, 0, 0, 2];
const FIRST_PUBLIC_HOST: u32 = 0x5100_0000;
const LOOPBACK_HEADER_BYTES: usize = 4;

const BLASTERS: usize = 3;
const FLOOD_SECONDS: u64 = 10;
const DRAIN_SECONDS: u64 = 10;

const CEILING_DATAGRAMS: u32 = 5_000_000;
const CEILING_DEADLINE: Duration = Duration::from_secs(60);

const UNRESERVABLE_STACK_BYTES: usize = 1 << 50;

#[derive(Clone, Copy, Debug, strum::Display, VariantArray)]
enum Shape {
    Strangers,
    NewPeers,
    KnownPeers,
}

impl Shape {
    fn rewrite(self, frame: &mut [u8], count: u32) {
        let limit = u32::try_from(PEER_LIMIT).expect("the limit fits");
        let (host, is_sent) = match self {
            Self::Strangers => (count, false),
            Self::NewPeers => (count, true),
            Self::KnownPeers => (
                count.checked_rem(limit).unwrap_or_default(),
                count < limit || count.is_multiple_of(2),
            ),
        };
        let host_octets = Ipv4Addr::from(FIRST_PUBLIC_HOST.wrapping_add(host)).octets();
        let (source, destination) = if is_sent {
            (CONSOLE, host_octets)
        } else {
            (host_octets, CONSOLE)
        };
        let (source_field, destination_field) = frame[12..20].split_at_mut(4);
        source_field.copy_from_slice(&source);
        destination_field.copy_from_slice(&destination);
    }
}

struct Rewritten {
    live: libpcap::Capture<libpcap::Active>,
    frame: Vec<u8>,
    count: u32,
    shape: Shape,
}

impl Frames for Rewritten {
    fn link_type(&self) -> libpcap::Linktype {
        libpcap::Linktype(12)
    }

    fn read_buffer(&mut self, each: &mut dyn FnMut(Next<'_>)) {
        let frame = &mut self.frame;
        let count = &mut self.count;
        let shape = self.shape;
        let read = self.live.dispatch(&mut |packet| {
            let Some(time) = capture::time_of(packet.header) else {
                each(Next::Idle);
                return;
            };
            frame.clear();
            frame.extend_from_slice(&packet.data[LOOPBACK_HEADER_BYTES..]);
            shape.rewrite(frame, *count);
            *count = count.wrapping_add(1);
            each(Next::Frame { time, bytes: frame });
        });
        if let Err(error) = read {
            each(Next::from(error));
        }
    }

    fn statistics(&mut self) -> Result<Option<Statistics>, Fault> {
        Frames::statistics(&mut self.live)
    }

    fn copy_in_batches(&mut self) -> Result<(), Fault> {
        Frames::copy_in_batches(&mut self.live)
    }
}

struct Endless {
    frame: Vec<u8>,
    count: u32,
    total: u32,
    shape: Shape,
}

impl Frames for Endless {
    fn link_type(&self) -> libpcap::Linktype {
        libpcap::Linktype(12)
    }

    fn read_buffer(&mut self, each: &mut dyn FnMut(Next<'_>)) {
        if self.count == self.total {
            each(Next::Finished);
            return;
        }
        self.shape.rewrite(&mut self.frame, self.count);
        self.count = self.count.saturating_add(1);
        each(Next::Frame {
            time: SystemTime::now(),
            bytes: &self.frame,
        });
    }

    fn statistics(&mut self) -> Result<Option<Statistics>, Fault> {
        Ok(None)
    }

    fn copy_in_batches(&mut self) -> Result<(), Fault> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
enum Load {
    Loopback,
    Memory { total: u32 },
}

#[derive(Clone, Debug)]
struct Flood {
    load: Load,
    shape: Shape,
    delivered: Arc<AtomicU64>,
}

impl CaptureSystem for Flood {
    fn read_processes(&self) -> Result<Reading, Message> {
        Ok(Reading::default())
    }

    fn detect_npcap(&self) -> Result<(Npcap, Box<dyn LoadedCapture>), Defect> {
        detect().map(|loaded| -> (Npcap, Box<dyn LoadedCapture>) {
            (loaded.npcap(), Box::new(self.clone()))
        })
    }

    fn internet_address(&self) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    fn watch_addresses(&self, _changes: Sink<()>, _failures: Sink<Cause>) -> Option<Box<dyn Send>> {
        None
    }
}

impl LoadedCapture for Flood {
    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
        let address = Ipv4Addr::LOCALHOST;
        Ok(vec![Adapter {
            link: Link::Unread,
            medium: Medium::Unread,
            name: "\\Device\\NPF_Loopback".to_owned(),
            description: "Adapter for loopback traffic capture".to_owned(),
            addresses: vec![InterfaceAddress {
                address,
                network: Subnet::new(address, 32).expect("a block"),
            }],
        }])
    }

    fn open(
        &self,
        adapter: &CaptureAdapter,
        mirroring: Mirroring,
        events: Sink<Vec<Observation>>,
        special: Arc<Registry>,
    ) -> Result<(), Unopened> {
        let network = adapter.network;
        let delivered = Arc::clone(&self.delivered);
        let mut send = move |observations: Vec<Observation>| {
            let datagrams = observations
                .iter()
                .filter(|observation| matches!(observation, Observation::Datagram(_)))
                .count();
            delivered.fetch_add(
                u64::try_from(datagrams).expect("a count fits a u64"),
                Ordering::Relaxed,
            );
            events.has_delivered(observations)
        };
        let shape = self.shape;
        match self.load {
            Load::Loopback => {
                let loaded = loaded_npcap();
                let live = opened(&loaded, &adapter.name, mirroring)
                    .and_then(|capture| capture::filtered(capture, network))
                    .map_err(|error| Unopened::Thread(Message::new(format!("{error:?}"))))?;
                let mut frames = Rewritten {
                    live,
                    frame: Vec::new(),
                    count: 0,
                    shape,
                };
                thread::spawn(move || {
                    capture::run(
                        &mut frames,
                        network,
                        &special,
                        STATISTICS_INTERVAL,
                        &mut send,
                    )
                });
            }
            Load::Memory { total } => {
                let mut frames = Endless {
                    frame: memory_frame(),
                    count: 0,
                    total,
                    shape,
                };
                thread::spawn(move || {
                    capture::run(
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
        let queues = sniffer.queues();
        Self {
            capture: queues.capture.backlog,
            storage: queues.storage.backlog,
            lookups: queues.lookups.backlog,
            lists: queues.lists.backlog,
            session: queues.session.backlog,
            recorder: recorder.backlog(),
        }
    }

    fn left_behind(sniffer: &Sniffer, recorder: &recorder::Recording) -> Self {
        let queues = sniffer.queues();
        Self {
            capture: queues.capture.left_behind,
            storage: queues.storage.left_behind,
            lookups: queues.lookups.left_behind,
            lists: queues.lists.left_behind,
            session: queues.session.left_behind,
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

    #[expect(clippy::print_stdout, reason = "the test reports by printing")]
    fn write(&self, label: &str, shape: Shape) {
        println!(
            "{shape} over loopback: {label}, capture {}, storage {}, lookups {}, lists {}, session {}, recorder {}",
            self.capture, self.storage, self.lookups, self.lists, self.session, self.recorder
        );
    }
}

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
    #[expect(
        clippy::as_conversions,
        clippy::cast_precision_loss,
        reason = "a packet count is far below the 2^53 an f64 holds exactly"
    )]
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

fn loaded_npcap() -> NpcapLibrary {
    detect().expect("Npcap loads")
}

pub(in crate::capture) fn open_recording(path: &Path) -> libpcap::Capture<libpcap::Offline> {
    let loaded = loaded_npcap();
    libpcap::Capture::from_file(&loaded, path).expect("the recording opens")
}

#[test]
fn opens_an_adapter_under_each_mirroring_with_npcap() {
    let loaded = detect().expect("Npcap loads");
    for &mirroring in Mirroring::VARIANTS {
        assert!(
            opened(&loaded, "\\Device\\NPF_Loopback", mirroring).is_ok(),
            "{mirroring}"
        );
    }
}

#[test]
fn reports_why_a_capture_could_not_start_with_npcap() {
    let loaded = detect().expect("Npcap loads");
    let (sender, receiver) = mpsc::channel();
    start(
        &loaded,
        "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}".to_owned(),
        Subnet::try_from("192.168.137.0/24").expect("a block"),
        Mirroring::Off,
        Arc::new(Registry::built_in()),
        move |observations: Vec<Observation>| {
            observations
                .into_iter()
                .all(|observation| sender.send(observation).is_ok())
        },
    )
    .expect("the capture thread starts");
    let event = receiver.recv_timeout(PATIENCE).expect("an event");
    assert!(
        matches!(
            event,
            Observation::Ended(Conclusion::Failed(Fault::Npcap(NpcapError::Said(_))))
        ),
        "{event:?}"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test sends loopback traffic for the capture to hear"
)]
fn reports_the_kernel_count_of_captured_packets_with_npcap_on_the_adapter_that_reaches_the_internet()
 {
    let loaded = detect().expect("Npcap loads");
    let adapters = list(&loaded).expect("the system lists its adapters");
    let this_computer = CaptureAdapter {
        name: String::new(),
        description: String::new(),
        network: Subnet::try_from("0.0.0.0/0").expect("a block"),
        origin: Origin::ThisComputer,
    };
    let adapter =
        find(&adapters, &this_computer, internet_address()).expect("an adapter to the internet");
    let (sender, receiver) = mpsc::channel();
    start(
        &loaded,
        adapter.name,
        adapter.network,
        Mirroring::Off,
        Arc::new(Registry::built_in()),
        move |observations: Vec<Observation>| {
            observations
                .into_iter()
                .all(|observation| sender.send(observation).is_ok())
        },
    )
    .expect("the capture thread starts");
    let probe = UdpSocket::bind("0.0.0.0:0").expect("a socket");
    let deadline = Instant::now() + STATISTICS_INTERVAL * 5;
    iter::from_fn(|| {
        drop(probe.send_to(
            &[0; 8],
            (Ipv4Addr::from(DOCUMENTATION_ADDRESS), DISCARD_PORT),
        ));
        receiver
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .ok()
    })
    .find_map(|event| match event {
        Observation::Statistics(statistics) if statistics.received > 0 => Some(statistics),
        Observation::Statistics(_)
        | Observation::Datagram(_)
        | Observation::Unread(_)
        | Observation::Arp(_)
        | Observation::Syn(_)
        | Observation::Idle
        | Observation::Ended(_) => None,
    })
    .expect("the adapter reports its kernel count");
}

#[test]
fn refuses_the_loopback_adapter_whose_packets_carry_no_ethernet_or_ip_link_with_npcap() {
    let loaded = detect().expect("Npcap loads");
    let (sender, receiver) = mpsc::channel();
    start(
        &loaded,
        "\\Device\\NPF_Loopback".to_owned(),
        Subnet::try_from("127.0.0.0/8").expect("a block"),
        Mirroring::Off,
        Arc::new(Registry::built_in()),
        move |observations: Vec<Observation>| {
            observations
                .into_iter()
                .all(|observation| sender.send(observation).is_ok())
        },
    )
    .expect("the capture thread starts");
    assert_eq!(
        receiver.recv_timeout(PATIENCE).ok(),
        Some(Observation::Ended(Conclusion::Failed(
            Fault::UnreadableLink(0)
        )))
    );
}

fn memory_frame() -> Vec<u8> {
    let mut frame = Vec::new();
    etherparse::PacketBuilder::ipv4(CONSOLE, CONSOLE, 64)
        .udp(50_000, 3478)
        .write(&mut frame, &[0; 64])
        .expect("the frame is built");
    frame
}

#[test]
fn rewrites_the_addresses_of_a_frame_by_the_shape_of_the_flood() {
    let limit = u32::try_from(PEER_LIMIT).expect("the limit fits");
    let host = |offset: u32| Ipv4Addr::from(FIRST_PUBLIC_HOST + offset).octets();
    for (shape, count, source, destination) in [
        (Shape::Strangers, 5, host(5), CONSOLE),
        (Shape::NewPeers, 5, CONSOLE, host(5)),
        (Shape::KnownPeers, 5, CONSOLE, host(5)),
        (Shape::KnownPeers, limit + 1, host(1), CONSOLE),
        (Shape::KnownPeers, limit + 2, CONSOLE, host(2)),
    ] {
        let mut frame = memory_frame();
        shape.rewrite(&mut frame, count);
        assert_eq!(frame[12..16], source, "{shape} at {count}");
        assert_eq!(frame[16..20], destination, "{shape} at {count}");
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
    assert!(testing::until(sniffer, || {
        sniffer.capture().npcap.is_some()
    }));
    assert!(testing::has_started(sniffer));
}

fn capture_only(shape: Shape) -> (Sniffer, Arc<AtomicU64>) {
    let load = Load::Memory {
        total: CEILING_DATAGRAMS,
    };
    let delivered = Arc::new(AtomicU64::new(0));
    let sniffer = TestEngine::default()
        .capturing(flood_system(load, shape, &delivered))
        .build()
        .expect("the services start");
    ready(&sniffer);
    (sniffer, delivered)
}

fn full_engine(shape: Shape) -> (Sniffer, Arc<AtomicU64>, recorder::Recording, Scratch) {
    let delivered = Arc::new(AtomicU64::new(0));
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .on_the_system_clock()
        .capturing(flood_system(Load::Loopback, shape, &delivered))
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

fn working_set_bytes() -> usize {
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    let size = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS>()).expect("the structure fits");
    let process = unsafe { GetCurrentProcess() };
    unsafe { GetProcessMemoryInfo(process, &raw mut counters, size) }
        .ok()
        .map_or(0, |()| counters.WorkingSetSize)
}

#[expect(
    clippy::disallowed_methods,
    reason = "the test sends loopback traffic for the capture to hear"
)]
fn start_blasters(target: SocketAddr) -> (Arc<AtomicU64>, Arc<AtomicBool>, Vec<JoinHandle<()>>) {
    let sent = Arc::new(AtomicU64::new(0));
    let is_blasting = Arc::new(AtomicBool::new(true));
    let blasters = (0..BLASTERS)
        .map(|_| {
            let shared_sent = Arc::clone(&sent);
            let shared_is_blasting = Arc::clone(&is_blasting);
            thread::spawn(move || {
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a sending socket");
                while shared_is_blasting.load(Ordering::Relaxed) {
                    if socket.send_to(&[0; 64], target).is_ok() {
                        shared_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        })
        .collect();
    (sent, is_blasting, blasters)
}

#[expect(clippy::print_stdout, reason = "the test reports by printing")]
fn flood(shape: Shape) {
    let receiver = UdpSocket::bind((Ipv4Addr::from(LOOPBACK_PEER), 0)).expect("a receiving socket");
    let target = receiver.local_addr().expect("its address");
    let (sniffer, delivered, recorder, scratch) = full_engine(shape);
    assert!(testing::until(&sniffer, || {
        matches!(
            sniffer.capture().state,
            CaptureState::Capturing {
                statistics: Some(_),
                ..
            }
        )
    }));
    let (sent, is_blasting, blasters) = start_blasters(target);
    println!(
        "{shape} over loopback: second, sent, kernel received, kernel dropped, read by the capture thread, handled by the peer table, capture backlog, storage backlog, lookups backlog, lists backlog, session backlog, recorder backlog, largest backlog, capture left behind, storage left behind, lookups left behind, lists left behind, session left behind, recorder left behind, peers, working set bytes"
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
        thread::sleep(
            start
                .checked_add(Duration::from_secs(second))
                .unwrap_or(start)
                .saturating_duration_since(Instant::now()),
        );
        let capture = sniffer.capture();
        let statistics = match capture.state {
            CaptureState::Capturing { statistics, .. } => statistics,
            CaptureState::Stopped | CaptureState::Paused { .. } | CaptureState::Failed { .. } => {
                None
            }
        };
        let handled = sniffer.handled().total();
        let peers = capture.peer_count;
        let read = delivered.load(Ordering::Relaxed);
        let reported_statistics = statistics.unwrap_or_default();
        let backlogs = Queues::backlogs(&sniffer, &recorder);
        let left_behind = Queues::left_behind(&sniffer, &recorder);
        largest.note(&backlogs);
        left.note(&left_behind);
        if second == FLOOD_SECONDS + 1 {
            sent_at_blast_end = sent.load(Ordering::Relaxed);
            dropped_at_blast_end = reported_statistics.dropped;
        }
        println!(
            "{second}, {}, {}, {}, {read}, {handled}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {peers}, {}",
            sent.load(Ordering::Relaxed),
            reported_statistics.received,
            reported_statistics.dropped,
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
    let is_settled = testing::until(&sniffer, || {
        sniffer.handled().total() == read && recorder.progress().datagrams == sniffer.handled().kept
    });
    assert!(
        is_settled,
        "{shape:?} handled {:?} of {read} read, and the recorder wrote {} datagrams",
        sniffer.handled(),
        recorder.progress().datagrams
    );
    largest.write("largest backlog", shape);
    left.write("left behind", shape);
    println!(
        "{shape} over loopback: {} sent a second, {} handled a second, {} kernel drops",
        sent_at_blast_end / FLOOD_SECONDS,
        read / FLOOD_SECONDS,
        dropped_at_blast_end
    );
    assert_eq!(recorder.finish().map(|_| ()), Ok(()));
    assert_eq!(sniffer.stop(), Ok(()));
    drop(scratch);
}

#[expect(clippy::print_stdout, reason = "the test reports by printing")]
fn ceiling(shape: Shape) {
    let (sniffer, delivered) = capture_only(shape);
    let start = Instant::now();
    let total = u64::from(CEILING_DATAGRAMS);
    let mut read_in = None;
    let mut largest_backlog = 0;
    let is_ended_on_deadline;
    let mut has_looked = false;
    loop {
        let read = delivered.load(Ordering::Relaxed);
        let waiting_now = sniffer.queues().capture.backlog;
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
        thread::sleep(Duration::from_millis(10));
    }
    let elapsed = start.elapsed();
    if !is_ended_on_deadline {
        assert!(testing::until(&sniffer, || sniffer
            .handled()
            .total()
            .saturating_add(sniffer.left_behind())
            >= total));
    }
    let handled_now = sniffer.handled().total();
    let dropped = sniffer.left_behind();
    let waiting = sniffer.queues().capture.backlog;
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
        line.contains("service handled 5000000 of 5000000 datagrams in 1.000 s, 5000000 a second"),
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
        largest_backlog: 0x7FF8,
        is_ended_on_deadline: false,
    };
    let dropped_line = dropped.line();
    assert!(
        dropped_line
            .contains("service handled 1000000 of 5000000 datagrams in 2.000 s, 500000 a second"),
        "{dropped_line}"
    );
    assert!(
        dropped_line.contains("4000000 letters dropped at the queue ceiling"),
        "{dropped_line}"
    );
    assert!(
        dropped_line.contains("the service handled every datagram that reached it"),
        "{dropped_line}"
    );
    assert!(!dropped_line.contains("deadline"), "{dropped_line}");

    let cut = Measurement {
        shape: Shape::NewPeers,
        handled: 1_000_000,
        total: 5_000_000,
        elapsed: Duration::from_secs(60),
        delivered: 5_000_000,
        read_in: Some(Duration::from_secs(1)),
        dropped: 3_000_000,
        waiting: 1_000_000,
        largest_backlog: 0x7FF8,
        is_ended_on_deadline: true,
    };
    let cut_line = cut.line();
    assert!(cut_line.contains("16667 a second"), "{cut_line}");
    assert!(
        cut_line.contains("the 60 second deadline ended the run"),
        "{cut_line}"
    );
    assert!(cut_line.contains("1000000 left waiting"), "{cut_line}");
}

#[test]
#[ignore = "a load measurement of the whole engine and the recorder on Npcap's loopback adapter, run by hand on Windows with --ignored --nocapture"]
fn measures_throughput_and_kernel_drops_under_a_flood() {
    for &shape in Shape::VARIANTS {
        flood(shape);
    }
}

#[test]
#[ignore = "a load measurement of the capture service alone, run by hand on Windows with --ignored --nocapture"]
fn measures_the_most_datagrams_the_capture_service_handles() {
    for &shape in Shape::VARIANTS {
        ceiling(shape);
    }
}

#[test]
fn reports_a_capture_thread_that_windows_cannot_create_with_npcap() {
    let loaded = detect().expect("Npcap loads");
    let started = start_on(
        loaded,
        Builder::new().stack_size(UNRESERVABLE_STACK_BYTES),
        "\\Device\\NPF_Loopback".to_owned(),
        Subnet::try_from("127.0.0.0/8").expect("a block"),
        Mirroring::Off,
        Arc::new(Registry::built_in()),
        |_| true,
    );
    assert!(
        matches!(
            &started,
            Err(Unopened::Thread(message)) if *message != Message::new("")
        ),
        "{started:?}"
    );
}
