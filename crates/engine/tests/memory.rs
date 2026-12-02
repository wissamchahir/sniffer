use std::alloc::{GlobalAlloc, Layout, System};
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use sniffer_engine::charts::{PEER_SECONDS, Second};
use sniffer_engine::datagram::{AddressReading, Datagram, Direction, Ports};
use sniffer_engine::devices::Devices;
use sniffer_engine::lock::Recovered as _;
use sniffer_engine::peers::{PEER_LIMIT, Peers};

static HELD: AtomicUsize = AtomicUsize::new(0);
static MOST_HELD: AtomicUsize = AtomicUsize::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static MEASURING: Mutex<()> = Mutex::new(());

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[cfg(windows)]
const BYTES_AT_TWENTY_THOUSAND_PEERS_MEASURED_ON_PC: usize = 16_072_112;
#[cfg(windows)]
const BYTES_PER_PEER_AT_ONE_THOUSAND_MEASURED_ON_PC: usize = 814;
#[cfg(windows)]
const BYTES_OF_ONE_SNAPSHOT_MEASURED_ON_PC: usize = 20_000;
#[cfg(windows)]
const CEILING_DIVISOR: usize = 20;

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        let held = HELD
            .fetch_add(layout.size(), Ordering::Relaxed)
            .saturating_add(layout.size());
        MOST_HELD.fetch_max(held, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }
}

fn datagram(host: u32, direction: Direction, millis: u64) -> Datagram {
    let [_, second, third, fourth] = host.to_be_bytes();
    Datagram {
        ports: Ports {
            local: 3074,
            remote: 3074,
        },
        remote: Ipv4Addr::from(0x5100_0000_u32.saturating_add(host)).into(),
        reading: AddressReading::Ipv4Header,
        local: Ipv4Addr::new(192, 168, 137, 23).into(),
        sender_hardware: Some([0x02, 0x00, 0x00, second, third, fourth]),
        local_hardware: None,
        direction,
        bytes: 48,
        header: None,
        time: SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_millis(millis))
            .unwrap_or(SystemTime::UNIX_EPOCH),
    }
}

fn filled(count: u32) -> Peers {
    let mut peers = Peers::default();
    for host in 0..count {
        for (direction, millis) in [
            (Direction::Sent, 0),
            (Direction::Received, 16),
            (Direction::Received, 32),
        ] {
            peers.record(datagram(host, direction, millis), PEER_LIMIT);
        }
    }
    peers
}

#[test]
fn a_snapshot_shares_the_devices_and_copies_them_only_for_a_new_device() {
    const DEVICES: u32 = 1_000;
    const ADDED: u32 = 2;
    let _measuring = MEASURING.lock().recovered();
    let mut devices = Devices::default();
    for host in 0..DEVICES {
        devices.record(datagram(host, Direction::Sent, 0));
    }
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    let snapshot = devices.clone();
    devices.record(datagram(0, Direction::Sent, 16));
    devices.record(datagram(DEVICES - 1, Direction::Sent, 16));
    assert_eq!(ALLOCATIONS.load(Ordering::Relaxed) - before, 0);
    devices.record(datagram(DEVICES, Direction::Sent, 16));
    let copied = ALLOCATIONS.load(Ordering::Relaxed) - before;
    assert!(copied > 0);
    devices.record(datagram(DEVICES + 1, Direction::Sent, 16));
    assert_eq!(ALLOCATIONS.load(Ordering::Relaxed) - before, copied);
    assert_eq!(usize::try_from(DEVICES), Ok(snapshot.count()));
    assert_eq!(usize::try_from(DEVICES + ADDED), Ok(devices.count()));
}

#[test]
#[ignore = "a measurement, run by hand on Windows with --ignored --nocapture"]
#[expect(clippy::print_stdout, reason = "the test reports by printing")]
fn measures_the_memory_each_peer_holds() {
    let _measuring = MEASURING.lock().recovered();
    println!("peers  held bytes  bytes per peer  most held while filling  with one snapshot");
    for count in [
        1_000,
        10_000,
        u32::try_from(PEER_LIMIT).expect("the limit fits"),
    ] {
        let before = HELD.load(Ordering::Relaxed);
        MOST_HELD.store(before, Ordering::Relaxed);
        let peers = filled(count);
        let held = HELD.load(Ordering::Relaxed) - before;
        let most = MOST_HELD.load(Ordering::Relaxed) - before;
        let snapshot = peers;
        let with_snapshot = HELD.load(Ordering::Relaxed) - before;
        let per_peer = held / usize::try_from(count).expect("a count");
        println!("{count:>5}  {held:>10}  {per_peer:>14}  {most:>23}  {with_snapshot:>16}");
        assert_eq!(snapshot.count(), usize::try_from(count).expect("a count"));
    }
}

#[test]
#[ignore = "a measurement, run by hand with --ignored --nocapture"]
#[expect(clippy::print_stdout, reason = "the test reports by printing")]
fn measures_the_memory_of_every_peer_with_full_seconds() {
    let _measuring = MEASURING.lock().recovered();
    let before = HELD.load(Ordering::Relaxed);
    let mut peers = filled(u32::try_from(PEER_LIMIT).expect("the limit fits"));
    let without_seconds = HELD.load(Ordering::Relaxed) - before;
    for host in 0..u32::try_from(PEER_LIMIT).expect("the limit fits") {
        for second in 0..u64::try_from(PEER_SECONDS).expect("the length fits") {
            peers.count_second(&datagram(host, Direction::Received, 0), Second(second));
        }
    }
    let with_seconds = HELD.load(Ordering::Relaxed) - before;
    println!("peers  without seconds  with {PEER_SECONDS} seconds each  added");
    println!(
        "{PEER_LIMIT:>5}  {without_seconds:>15}  {with_seconds:>24}  {:>5}",
        with_seconds - without_seconds
    );
    assert_eq!(peers.count(), PEER_LIMIT);
}

#[cfg(windows)]
fn filled_and_held(count: u32) -> (Peers, usize) {
    let before = HELD.load(Ordering::Relaxed);
    let peers = filled(count);
    let held = HELD.load(Ordering::Relaxed).saturating_sub(before);
    (peers, held)
}

#[test]
#[cfg(windows)]
fn keeps_the_measured_memory_of_each_peer() {
    const COUNT: u32 = 1_000;
    let _measuring = MEASURING.lock().recovered();
    let (peers, held) = filled_and_held(COUNT);
    assert!(
        held <= BYTES_PER_PEER_AT_ONE_THOUSAND_MEASURED_ON_PC
            * usize::try_from(COUNT).expect("a count"),
        "{held} at {COUNT}"
    );
    assert_eq!(peers.count(), usize::try_from(COUNT).expect("a count"));
}

#[test]
#[cfg(windows)]
fn keeps_the_measured_memory_of_a_full_table_and_one_snapshot() {
    let _measuring = MEASURING.lock().recovered();
    let (peers, held) = filled_and_held(u32::try_from(PEER_LIMIT).expect("the limit fits"));
    assert!(
        held <= BYTES_AT_TWENTY_THOUSAND_PEERS_MEASURED_ON_PC
            + BYTES_AT_TWENTY_THOUSAND_PEERS_MEASURED_ON_PC / CEILING_DIVISOR,
        "{held}"
    );
    let before_snapshot = HELD.load(Ordering::Relaxed);
    let snapshot = peers.clone();
    let shared = HELD.load(Ordering::Relaxed) - before_snapshot;
    assert!(
        shared
            <= BYTES_OF_ONE_SNAPSHOT_MEASURED_ON_PC
                + BYTES_OF_ONE_SNAPSHOT_MEASURED_ON_PC / CEILING_DIVISOR,
        "{shared}"
    );
    assert_eq!(snapshot.count(), peers.count());
    assert_eq!(peers.count(), PEER_LIMIT);
}
