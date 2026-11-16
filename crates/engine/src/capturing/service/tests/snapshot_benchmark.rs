use std::hint::black_box;
use std::marker::PhantomData;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::{
    Capturing, Direction, HOME, IDLE, PATIENCE, PEER_LIMIT, RunNumber, SHARED, computer_adapters,
    from, ready,
};
use crate::peers::Admission;
use crate::service::{Changes, Moment, Publisher, Service, View, start};

struct Quiet<T>(PhantomData<T>);

impl<T: Clone + Send + Sync + 'static> Service for Quiet<T> {
    type Command = ();
    type Event = ();
    type State = T;

    const THREAD: &str = "quiet";

    fn command(&mut self, (): (), _: Moment) {}

    fn event(&mut self, (): (), _: Moment) {}
}

fn publishing(initial: Capturing) -> (Publisher<Capturing>, View<Capturing>) {
    let changes = Changes::default();
    let (sender, receiver) = mpsc::channel();
    let handle = start(initial, &changes, move |publisher, _mailbox| {
        drop(sender.send(publisher));
        Quiet(PhantomData)
    })
    .expect("the quiet service starts");
    let publisher = receiver
        .recv_timeout(PATIENCE)
        .expect("the publisher arrives");
    let view = handle.view();
    handle.stop().expect("the quiet service stops");
    (publisher, view)
}

#[test]
#[ignore = "a measurement of a snapshot read over a full peer table, run by hand on Windows with --ignored --nocapture"]
#[expect(clippy::print_stdout, reason = "the test reports by printing")]
fn measures_a_snapshot_read_while_packets_arrive() {
    const UPDATES: usize = 200_000;
    let player = Ipv4Addr::from(0x5100_0000_u32);
    let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
    capturing.start();
    for host in 0..PEER_LIMIT {
        let address = Ipv4Addr::from(
            0x5100_0000_u32 + u32::try_from(host).expect("the limit fits an address"),
        );
        assert!(matches!(
            capturing.captured(RunNumber(1), &from(address, Direction::Sent)),
            Some(Admission::Kept { .. })
        ));
    }
    assert_eq!(capturing.peers().count(), PEER_LIMIT);

    let copy_started = Instant::now();
    let copy = capturing.clone();
    let copy_time = copy_started.elapsed();
    black_box(&copy);
    drop(copy);

    let (mut publisher, view) = publishing(capturing);
    let read_started = Instant::now();
    let read_peers = view.read(|state| state.peers().iter().count());
    let read_time = read_started.elapsed();
    black_box(read_peers);
    let alone_started = Instant::now();
    for _ in 0..UPDATES {
        publisher.update(|state| {
            let _ignored = state.captured(RunNumber(1), &from(player, Direction::Sent));
        });
    }
    let alone = alone_started.elapsed();

    let is_done = Arc::new(AtomicBool::new(false));
    let finished = Arc::clone(&is_done);
    let (begins, is_beginning) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut reads = 0usize;
        let mut copied = 0usize;
        let mut announced = false;
        while !finished.load(Ordering::Acquire) {
            copied += view.read(|state| {
                if !announced {
                    announced = true;
                    begins.send(()).unwrap_or_default();
                }
                state.peers().iter().count()
            });
            reads += 1;
        }
        (reads, copied)
    });
    is_beginning
        .recv_timeout(PATIENCE)
        .expect("the reader holds the table");
    let shared_started = Instant::now();
    for _ in 0..UPDATES {
        publisher.update(|state| {
            let _ignored = state.captured(RunNumber(1), &from(player, Direction::Sent));
        });
    }
    let shared = shared_started.elapsed();
    is_done.store(true, Ordering::Release);
    let (reads, copied) = reader.join().expect("the reader ends");

    let updates = u32::try_from(UPDATES).expect("the count fits");
    let milliseconds = |duration: Duration| duration.as_secs_f64() * 1_000.0_f64;
    println!(
        "snapshot benchmark: {PEER_LIMIT} peers, one copy {:.4} ms, one snapshot read {:.4} ms, {UPDATES} updates alone {:.4} ms ({:.4} ms each), {UPDATES} updates with a reader taking {reads} snapshots {:.4} ms ({:.4} ms each), {copied} peers copied",
        milliseconds(copy_time),
        milliseconds(read_time),
        milliseconds(alone),
        milliseconds(alone / updates),
        milliseconds(shared),
        milliseconds(shared / updates)
    );
    assert_eq!(reads * PEER_LIMIT, copied);
    assert_eq!(
        publisher.read(|state| state
            .peers()
            .get(player.into())
            .map(|peer| peer.flow.sent.packets)),
        Some(1 + 2 * u64::try_from(UPDATES).expect("the count fits"))
    );
    assert_eq!(publisher.read(|state| state.peers().count()), PEER_LIMIT);
}
