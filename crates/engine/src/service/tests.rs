use std::cell::Cell;
use std::iter;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use super::{
    Cause, Changes, Clock, DATAGRAM_CEILING, Doorbell, FinishError, Handle, Lifecycle,
    MAILBOX_CEILING, Mailbox, Moment, Publisher, Reply, Service, ServicePhase, Sink, StartError,
    StartFailure, Stopped, Unannounced, View, Wait, Worker, cause_of, start, start_on, wait_for,
};
use crate::lock::Recovered as _;
use crate::message::Message;
use crate::test_support;
use crate::test_support::{ManualClock, settle, until};

pub(crate) const PATIENCE: Duration = test_support::PATIENCE;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Tally {
    added: u64,
    heard: Vec<String>,
    wakes: u32,
    handled: Vec<String>,
}

enum Order {
    Add(u64),
    Relay(String),
    WakeIn(Duration),
    Fail,
}

struct Counter {
    tally: Publisher<Tally>,
    mailbox: Mailbox<Self>,
    alarm: Option<Instant>,
}

impl Service for Counter {
    type Command = Order;
    type Event = String;
    type State = Tally;

    const THREAD: &str = "counter";

    fn command(&mut self, order: Order, now: Moment) {
        match order {
            Order::Add(amount) => {
                let total = self.tally.read(|tally| tally.added).saturating_add(amount);
                self.tally.update(|tally| {
                    tally.added = total;
                    tally.handled.push("add".to_owned());
                });
            }
            Order::Relay(word) => {
                let sink = self.mailbox.sink(|relayed| relayed);
                thread::spawn(move || sink.has_delivered(word));
            }
            Order::WakeIn(delay) => self.alarm = now.instant.checked_add(delay),
            Order::Fail => panic!("the counter gives up"),
        }
    }

    fn event(&mut self, word: String, _now: Moment) {
        self.tally.update(|tally| tally.heard.push(word));
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        self.alarm
    }

    fn wake(&mut self, _now: Moment) {
        self.alarm = None;
        self.tally.update(|tally| {
            tally.wakes = tally.wakes.saturating_add(1);
            tally.handled.push("wake".to_owned());
        });
    }
}

struct Plain {
    log: Publisher<Vec<String>>,
    mailbox: Mailbox<Self>,
}

impl Service for Plain {
    type Command = String;
    type Event = String;
    type State = Vec<String>;

    const THREAD: &str = "plain";

    fn command(&mut self, word: String, _now: Moment) {
        let _ignored = self
            .mailbox
            .sink(|spoken: String| format!("{spoken} again"))
            .has_delivered(word);
    }

    fn event(&mut self, word: String, _now: Moment) {
        self.log.update(|log| log.push(word));
    }
}

struct Once {
    log: Publisher<Vec<String>>,
    mailbox: Mailbox<Self>,
    is_due: Cell<bool>,
}

impl Service for Once {
    type Command = String;
    type Event = String;
    type State = Vec<String>;

    const THREAD: &str = "once";

    fn command(&mut self, word: String, _now: Moment) {
        let _ignored = self
            .mailbox
            .sink(|spoken: String| format!("{spoken} again"))
            .has_delivered(word);
    }

    fn event(&mut self, word: String, _now: Moment) {
        self.log.update(|log| log.push(word));
    }

    fn due(&self, now: Moment) -> Option<Instant> {
        self.is_due
            .replace(false)
            .then(|| now.instant.checked_sub(Duration::from_millis(1)))
            .flatten()
    }
}

struct Slow {
    handled: Sender<u32>,
}

impl Service for Slow {
    type Command = ();
    type Event = u32;
    type State = ();

    const THREAD: &str = "slow";

    fn command(&mut self, (): (), _now: Moment) {
        self.handled.send(0).unwrap_or_default();
    }

    fn event(&mut self, number: u32, _now: Moment) {
        thread::sleep(Duration::from_millis(2));
        self.handled.send(number).unwrap_or_default();
    }

    fn end(&mut self, _now: Moment) {
        self.handled.send(u32::MAX).unwrap_or_default();
    }
}

struct Alarmed {
    log: Publisher<Vec<String>>,
    should_wake_now: bool,
    units: u32,
}

impl Service for Alarmed {
    type Command = String;
    type Event = String;
    type State = Vec<String>;

    const THREAD: &str = "alarmed";

    fn command(&mut self, word: String, _now: Moment) {
        self.log.update(|log| log.push(word));
    }

    fn event(&mut self, word: String, _now: Moment) {
        self.should_wake_now = true;
        self.log.update(|log| log.push(word));
    }

    fn due(&self, now: Moment) -> Option<Instant> {
        (self.should_wake_now || self.units > 0).then_some(now.instant)
    }

    fn wake(&mut self, _now: Moment) {
        if self.units > 0 {
            thread::sleep(Duration::from_millis(10));
            self.units = self.units.saturating_sub(1);
            self.log.update(|log| log.push("unit".to_owned()));
        } else {
            self.should_wake_now = false;
            self.log.update(|log| log.push("wake".to_owned()));
        }
    }
}

struct Counting {
    log: Publisher<Vec<String>>,
    dues: Arc<AtomicUsize>,
    doorbell: Doorbell,
}

impl Service for Counting {
    type Command = String;
    type Event = String;
    type State = Vec<String>;

    const THREAD: &str = "counting";

    fn command(&mut self, word: String, _now: Moment) {
        self.log.update(|log| log.push(word));
    }

    fn event(&mut self, word: String, _now: Moment) {
        self.log.update(|log| log.push(word));
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        self.dues.fetch_add(1, Ordering::Relaxed);
        self.doorbell.ring();
        None
    }
}

struct Flood {
    log: Publisher<Vec<String>>,
    first_event: Option<Instant>,
}

impl Service for Flood {
    type Command = ();
    type Event = ();
    type State = Vec<String>;

    const THREAD: &str = "flood";

    fn command(&mut self, (): (), _now: Moment) {}

    fn event(&mut self, (): (), now: Moment) {
        if self.first_event.is_none() {
            self.first_event = Some(now.instant);
        }
        thread::sleep(Duration::from_millis(2));
        self.log.update(|log| log.push("event".to_owned()));
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        let first = self.first_event?;
        first.checked_add(Duration::from_millis(20))
    }

    fn wake(&mut self, _now: Moment) {
        self.log.update(|log| log.push("wake".to_owned()));
    }
}

struct Timed {
    log: Publisher<Vec<String>>,
    alarm: Option<Instant>,
}

impl Service for Timed {
    type Command = ();
    type Event = ();
    type State = Vec<String>;

    const THREAD: &str = "timed";

    fn begin(&mut self, now: Moment) {
        self.alarm = now.instant.checked_add(Duration::from_millis(50));
    }

    fn command(&mut self, (): (), _now: Moment) {}

    fn event(&mut self, (): (), _now: Moment) {
        thread::sleep(Duration::from_millis(1));
        self.log.update(|log| log.push("event".to_owned()));
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        self.alarm
    }

    fn wake(&mut self, _now: Moment) {
        self.alarm = None;
        self.log.update(|log| log.push("wake".to_owned()));
    }
}

struct Gated {
    started: Sender<u32>,
    gate: Receiver<()>,
    heard: Sender<u32>,
}

impl Gated {
    fn pass(&self, number: u32) {
        self.started.send(number).unwrap_or_default();
        self.gate.recv_timeout(PATIENCE).unwrap_or_default();
        self.heard.send(number).unwrap_or_default();
    }
}

impl Service for Gated {
    type Command = u32;
    type Event = u32;
    type State = ();

    const THREAD: &str = "gated";

    const IS_FLOODED: bool = true;

    fn command(&mut self, number: u32, _now: Moment) {
        self.pass(number);
    }

    fn event(&mut self, number: u32, _now: Moment) {
        self.pass(number);
    }
}

struct Roomy(Gated);

impl Service for Roomy {
    type Command = u32;
    type Event = u32;
    type State = ();

    const THREAD: &str = "roomy";

    fn command(&mut self, number: u32, _now: Moment) {
        self.0.pass(number);
    }

    fn event(&mut self, number: u32, _now: Moment) {
        self.0.pass(number);
    }
}

struct Keeping {
    heard: Sender<u32>,
}

impl Service for Keeping {
    type Command = u32;
    type Event = u32;
    type State = ();

    const THREAD: &str = "keeping";

    fn command(&mut self, number: u32, _now: Moment) {
        self.heard.send(number).unwrap_or_default();
    }

    fn event(&mut self, number: u32, _now: Moment) {
        self.heard.send(number).unwrap_or_default();
    }

    fn end(&mut self, _now: Moment) {
        self.heard.send(u32::MAX).unwrap_or_default();
    }
}

struct Dying {
    heard: Sender<u32>,
}

impl Service for Dying {
    type Command = ();
    type Event = ();
    type State = ();

    const THREAD: &str = "dying";

    fn command(&mut self, (): (), now: Moment) {
        self.event((), now);
    }

    fn event(&mut self, (): (), _now: Moment) {
        panic!("the service gives up");
    }

    fn end(&mut self, _now: Moment) {
        self.heard.send(u32::MAX).unwrap_or_default();
    }
}

struct DyingSlowEnd {
    at_end: Sender<()>,
    go_on: Receiver<()>,
}

impl Service for DyingSlowEnd {
    type Command = ();
    type Event = ();
    type State = ();

    const THREAD: &str = "dying-slow-end";

    fn command(&mut self, (): (), _now: Moment) {
        panic!("the service gives up");
    }

    fn event(&mut self, (): (), _now: Moment) {}

    fn end(&mut self, _now: Moment) {
        self.at_end.send(()).unwrap_or_default();
        self.go_on.recv_timeout(PATIENCE).unwrap_or_default();
    }
}

struct DyingEnd;

impl Service for DyingEnd {
    type Command = ();
    type Event = ();
    type State = ();

    const THREAD: &str = "dying-end";

    fn command(&mut self, (): (), _now: Moment) {}

    fn event(&mut self, (): (), _now: Moment) {}

    fn end(&mut self, _now: Moment) {
        panic!("the end gives up");
    }
}

struct DyingDrop;

impl Service for DyingDrop {
    type Command = ();
    type Event = ();
    type State = ();

    const THREAD: &str = "dying-drop";

    fn command(&mut self, (): (), _now: Moment) {}

    fn event(&mut self, (): (), _now: Moment) {}
}

impl Drop for DyingDrop {
    fn drop(&mut self) {
        panic!("the service gives up as it drops");
    }
}

enum Work {
    Answer,
    Panic,
    Linger(Arc<AtomicBool>),
    Unstartable,
}

struct Spawner {
    log: Publisher<Vec<String>>,
    mailbox: Mailbox<Self>,
    workers: Vec<Worker>,
}

impl Service for Spawner {
    type Command = Work;
    type Event = String;
    type State = Vec<String>;

    const THREAD: &str = "spawner";

    fn command(&mut self, work: Work, _now: Moment) {
        let stack = matches!(work, Work::Unstartable).then_some(1 << 50_i32);
        let spawned = self.mailbox.spawn(
            "spawner-worker",
            stack,
            |answer| answer,
            "lost".to_owned(),
            move |stop| match work {
                Work::Answer | Work::Unstartable => {
                    thread::current().name().unwrap_or("unnamed").to_owned()
                }
                Work::Panic => panic!("the worker gives up"),
                Work::Linger(is_over) => {
                    while !stop.flag().load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(1));
                    }
                    thread::sleep(Duration::from_millis(200));
                    is_over.store(true, Ordering::Release);
                    "stopped".to_owned()
                }
            },
        );
        match spawned {
            Ok(worker) => self.workers.push(worker),
            Err(_) => self.log.update(|log| log.push("unstarted".to_owned())),
        }
    }

    fn event(&mut self, answer: String, _now: Moment) {
        self.log.update(|log| log.push(answer));
    }
}

struct Held {
    started: Sender<()>,
    gate: Receiver<()>,
}

impl Service for Held {
    type Command = ();
    type Event = ();
    type State = ();

    const THREAD: &str = "held";

    fn command(&mut self, (): (), _now: Moment) {
        self.started.send(()).unwrap_or_default();
        self.gate.recv().unwrap_or_default();
    }

    fn event(&mut self, (): (), _now: Moment) {}
}

struct Stalled {
    log: Publisher<Vec<String>>,
    updated: Sender<()>,
    gate: Receiver<()>,
}

impl Service for Stalled {
    type Command = ();
    type Event = String;
    type State = Vec<String>;

    const THREAD: &str = "gated";

    fn command(&mut self, (): (), _now: Moment) {}

    fn event(&mut self, word: String, _now: Moment) {
        let is_gated = word == "gated";
        self.log.update(|log| log.push(word));
        if is_gated {
            self.updated.send(()).unwrap_or_default();
            self.gate.recv().unwrap_or_default();
        }
    }
}

struct Words {
    log: Publisher<Vec<String>>,
}

impl Service for Words {
    type Command = ();
    type Event = String;
    type State = Vec<String>;

    const THREAD: &str = "words";

    fn command(&mut self, (): (), _now: Moment) {}

    fn event(&mut self, word: String, _now: Moment) {
        self.log.update(|log| log.push(word));
    }
}

struct Gate {
    starts: Receiver<u32>,
    opener: Sender<()>,
    numbers: Receiver<u32>,
}

fn counter(tally: Publisher<Tally>, mailbox: Mailbox<Counter>) -> Counter {
    Counter {
        tally,
        mailbox,
        alarm: None,
    }
}

fn gated() -> (Changes, Handle<Gated>, Sink<u32>, Gate) {
    let changes = Changes::default();
    let (started, starts) = mpsc::channel();
    let (opener, gate) = mpsc::channel();
    let (heard, numbers) = mpsc::channel();
    let (sinks, sink) = mpsc::channel();
    let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
        drop(sinks.send(mailbox.sink(|number: u32| number)));
        Gated {
            started,
            gate,
            heard,
        }
    })
    .expect("it starts");
    let received_sink = sink.recv().expect("a sink");
    (
        changes,
        handle,
        received_sink,
        Gate {
            starts,
            opener,
            numbers,
        },
    )
}

fn has_ended<T>(changes: &Changes, view: &View<T>) -> bool {
    until(changes, || !view.is_running())
}

#[test]
fn runs_each_command_on_its_own_thread_and_publishes_the_result() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert!(handle.has_sent(Order::Add(2)));
    assert!(handle.commands().has_sent(Order::Add(3)));
    assert!(settle(&changes, &handle.view(), |tally| tally.added == 5));
    assert_eq!(handle.read(|tally| tally.added), 5);
    assert!(handle.is_running());
}

#[test]
fn prints_each_piece_of_the_machinery_without_what_it_holds() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert_eq!(format!("{handle:?}"), "Handle { .. }");
    assert_eq!(format!("{:?}", Sink::new(|_: u8| true)), "Sink { .. }");
    assert_eq!(format!("{:?}", Clock::system()), "Clock { .. }");
    assert_eq!(
        format!("{:?}", ManualClock::default()),
        "ManualClock { .. }"
    );
}

#[test]
fn hears_what_another_thread_delivers_to_its_sink() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert!(handle.has_sent(Order::Relay("ping".to_owned())));
    assert!(settle(&changes, &handle.view(), |tally| tally.heard == ["ping"]));
}

#[test]
fn wakes_when_its_own_time_comes() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert!(handle.has_sent(Order::WakeIn(Duration::from_millis(20))));
    assert!(settle(&changes, &handle.view(), |tally| tally.wakes == 1));
    assert!(handle.has_sent(Order::WakeIn(Duration::ZERO)));
    assert!(settle(&changes, &handle.view(), |tally| tally.wakes == 2));
}

#[test]
fn wakes_only_once_its_clock_reaches_its_time() {
    let clock = ManualClock::default();
    let changes = Changes::with_clock(clock.clock());
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    let delay = Duration::from_millis(1);
    assert!(handle.has_sent(Order::WakeIn(delay)));
    assert!(handle.has_flushed());
    let reads = clock.reads();
    let deadline = Instant::now() + PATIENCE;
    while clock.reads() < reads + 3 && Instant::now() < deadline {
        thread::yield_now();
    }
    assert!(handle.has_flushed());
    assert_eq!(handle.read(|tally| tally.wakes), 0);
    clock.advance(delay);
    assert!(handle.has_gone_idle());
    assert_eq!(handle.read(|tally| tally.wakes), 1);
    assert_eq!(handle.stop(), Ok(()));
}

fn alarmed(events: u32, units: u32) -> (Changes, Handle<Alarmed>) {
    let changes = Changes::default();
    let handle = start(
        Vec::new(),
        &changes,
        move |log, mailbox: Mailbox<Alarmed>| {
            let sink = mailbox.sink(|word: String| word);
            for _ in 0..events {
                let _ignored = sink.has_delivered("event".to_owned());
            }
            Alarmed {
                log,
                should_wake_now: events > 0,
                units,
            }
        },
    )
    .expect("it starts");
    (changes, handle)
}

#[test]
fn a_batch_of_waiting_events_is_heard_before_its_timer_rings_again() {
    let (changes, handle) = alarmed(3, 0);
    assert!(settle(&changes, &handle.view(), |log| log.len() >= 5));
    assert_eq!(
        handle.read(Clone::clone),
        ["wake", "event", "event", "event", "wake"]
    );
}

#[test]
fn asks_for_the_time_once_for_each_batch_of_letters() {
    let changes = Changes::default();
    let dues = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&dues);
    let doorbell = changes.doorbell();
    let handle = start(
        Vec::new(),
        &changes,
        move |log, mailbox: Mailbox<Counting>| {
            let sink = mailbox.sink(|word: String| word);
            for event in 0_i32..3_i32 {
                assert!(sink.has_delivered("event".to_owned()), "event {event}");
            }
            Counting {
                log,
                dues: counted,
                doorbell,
            }
        },
    )
    .expect("it starts");
    assert!(settle(&changes, &handle.view(), |log| log.len() == 3));
    assert!(until(&changes, || { dues.load(Ordering::Relaxed) >= 2 }));
    assert_eq!(dues.load(Ordering::Relaxed), 2);
    assert!(handle.has_sent("command".to_owned()));
    assert!(settle(&changes, &handle.view(), |log| {
        log.iter().any(|word| word == "command")
    }));
}

#[test]
fn a_command_is_heard_while_due_work_remains() {
    let (changes, handle) = alarmed(0, 200);
    assert!(settle(&changes, &handle.view(), |log| !log.is_empty()));
    assert!(handle.has_sent("label".to_owned()));
    assert!(settle(&changes, &handle.view(), |log| {
        log.iter().any(|word| word == "label")
    }));
    assert!(settle(&changes, &handle.view(), |log| {
        log.iter().filter(|word| *word == "unit").count() == 200
    }));
    let log = handle.read(Clone::clone);
    let label = log
        .iter()
        .position(|word| word == "label")
        .expect("the label is heard");
    let last_unit = log
        .iter()
        .enumerate()
        .filter(|(_, word)| *word == "unit")
        .nth(199)
        .map(|(index, _)| index)
        .expect("two hundred units");
    assert!(
        label < last_unit,
        "the label at {label}, the 200th unit at {last_unit}"
    );
}

#[test]
fn a_command_goes_before_a_backlog_of_events() {
    let changes = Changes::default();
    let (handled, numbers) = mpsc::channel();
    let (sinks, sink) = mpsc::channel();
    let handle = start((), &changes, move |_, mailbox: Mailbox<Slow>| {
        drop(sinks.send(mailbox.sink(|number: u32| number)));
        Slow { handled }
    })
    .expect("it starts");
    let received_sink = sink.recv().expect("a sink");
    for number in 1..=2_000 {
        assert!(received_sink.has_delivered(number), "letter {number}");
    }
    assert!(handle.has_sent(()));
    let window = 50_i32;
    let position = (0_i32..window)
        .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
        .position(|number| number == 0);
    assert!(
        position.is_some(),
        "the command was not among the first {window} handled"
    );
}

#[test]
fn hears_each_waiting_event_while_due_work_remains() {
    let (changes, handle) = alarmed(3, 200);
    assert!(settle(&changes, &handle.view(), |log| {
        log.iter().filter(|word| *word == "event").count() == 3
    }));
}

#[test]
fn a_flood_wakes_each_interval_before_its_last_event() {
    let changes = Changes::default();
    let handle = start(Vec::new(), &changes, move |log, mailbox: Mailbox<Flood>| {
        let sink = mailbox.sink(|_event: ()| ());
        for event in 0_i32..2_000_i32 {
            assert!(sink.has_delivered(()), "event {event}");
        }
        Flood {
            log,
            first_event: None,
        }
    })
    .expect("it starts");
    assert!(settle(&changes, &handle.view(), |log| {
        log.iter().filter(|word| *word == "event").count() == 2_000
            && log.iter().any(|word| *word == "wake")
    }));
    let log = handle.read(Clone::clone);
    let last_event = log.iter().rposition(|word| *word == "event");
    let wakes_before = last_event.map_or(0, |last| {
        log.iter().take(last).filter(|word| *word == "wake").count()
    });
    assert!(
        wakes_before >= 2,
        "{wakes_before} wakes before the last event at {last_event:?}"
    );
}

#[test]
fn a_time_that_comes_during_a_flood_wakes_before_its_last_event() {
    let changes = Changes::default();
    let handle = start(Vec::new(), &changes, move |log, mailbox: Mailbox<Timed>| {
        let sink = mailbox.sink(|_event: ()| ());
        for event in 0_i32..1_000_i32 {
            assert!(sink.has_delivered(()), "event {event}");
        }
        Timed { log, alarm: None }
    })
    .expect("it starts");
    assert!(settle(&changes, &handle.view(), |log| {
        log.iter().filter(|word| *word == "event").count() == 1_000
            && log.iter().any(|word| *word == "wake")
    }));
    let log = handle.read(Clone::clone);
    let wake = log.iter().position(|word| *word == "wake");
    let last_event = log.iter().rposition(|word| *word == "event");
    assert!(
        wake.zip(last_event)
            .is_some_and(|(present_wake, event)| present_wake < event),
        "wake at {wake:?}, last event at {last_event:?}"
    );
}

#[test]
fn takes_every_waiting_command_before_the_next_event() {
    let (
        _changes,
        handle,
        received_sink,
        Gate {
            starts,
            opener,
            numbers,
        },
    ) = gated();
    for number in 1..=3 {
        assert!(received_sink.has_delivered(number), "letter {number}");
    }
    assert_eq!(starts.recv_timeout(PATIENCE), Ok(1));
    assert!(handle.has_sent(100));
    assert!(handle.has_sent(101));
    for _ in 1_i32..=5_i32 {
        assert_eq!(opener.send(()), Ok(()));
    }
    let order: Vec<u32> = (0_i32..5_i32)
        .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
        .collect();
    assert_eq!(order, [1, 100, 101, 2, 3]);
}

#[test]
fn a_flush_answers_after_every_letter_before_it() {
    let changes = Changes::default();
    let (started, starts) = mpsc::channel();
    let (opener, gate) = mpsc::channel();
    let (heard, numbers) = mpsc::channel();
    let handle = Arc::new(
        start((), &changes, move |_, _| Gated {
            started,
            gate,
            heard,
        })
        .expect("it starts"),
    );
    assert!(handle.has_sent(1));
    assert_eq!(starts.recv_timeout(PATIENCE), Ok(1));
    let flushing = Arc::clone(&handle);
    let (flushed, flush) = mpsc::channel();
    thread::spawn(move || {
        flushed.send(flushing.has_flushed()).unwrap_or_default();
    });
    assert_eq!(flush.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(opener.send(()), Ok(()));
    assert_eq!(flush.recv_timeout(PATIENCE), Ok(true));
    assert_eq!(numbers.try_recv(), Ok(1));
}

fn heard_after_a_stop(
    first: impl FnOnce(&Handle<Gated>, &Sink<u32>) -> bool,
) -> (Vec<u32>, Option<Cause>) {
    let (
        _changes,
        handle,
        received_sink,
        Gate {
            starts,
            opener,
            numbers,
        },
    ) = gated();
    assert!(first(&handle, &received_sink));
    assert_eq!(starts.recv_timeout(PATIENCE), Ok(1));
    for number in 2..=50 {
        assert!(handle.has_sent(number), "command {number}");
    }
    let view = handle.view();
    drop(handle);
    assert_eq!(opener.send(()), Ok(()));
    drop(opener);
    let heard_numbers = iter::from_fn(|| numbers.recv_timeout(PATIENCE).ok()).collect();
    (heard_numbers, view.died())
}

#[test]
fn stops_at_once_however_many_commands_wait() {
    assert_eq!(
        heard_after_a_stop(|handle, _| handle.has_sent(1)),
        (vec![1], None)
    );
}

#[test]
fn stops_at_once_however_many_commands_wait_behind_a_letter() {
    assert_eq!(
        heard_after_a_stop(|_, sink| sink.has_delivered(1)),
        (vec![1], None)
    );
}

#[test]
fn stop_waits_for_the_service_to_end() {
    let changes = Changes::default();
    let (handled, numbers) = mpsc::channel();
    let handle = start((), &changes, move |_, _| Slow { handled }).expect("it starts");
    let view = handle.view();
    let (stopped, stopping) = mpsc::channel();
    thread::spawn(move || stopped.send(handle.stop().is_ok()));
    assert_eq!(stopping.recv_timeout(PATIENCE), Ok(true));
    assert!(!view.is_running());
    assert_eq!(numbers.try_iter().last(), Some(u32::MAX));
}

#[test]
fn stop_says_when_the_service_had_panicked() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert!(handle.has_sent(Order::Fail));
    assert!(has_ended(&changes, &handle.view()));
    let stopped = handle.stop().expect_err("the counter panicked");
    assert_eq!(stopped.thread, "counter");
    assert_eq!(
        stopped.cause,
        Cause::Said(Message::new("the counter gives up"))
    );
}

#[test]
fn a_service_whose_time_comes_with_nothing_to_do_keeps_serving() {
    let changes = Changes::default();
    let handle = start(Vec::new(), &changes, |log, mailbox| Once {
        log,
        mailbox,
        is_due: Cell::new(true),
    })
    .expect("it starts");
    assert!(handle.has_sent("hello".to_owned()));
    assert!(settle(&changes, &handle.view(), |log| *log == ["hello again"]));
}

#[test]
fn a_service_without_a_timer_waits_for_its_next_letter() {
    let changes = Changes::default();
    let handle =
        start(Vec::new(), &changes, |log, mailbox| Plain { log, mailbox }).expect("it starts");
    let commands = handle.commands();
    assert!(commands.has_sent("hello".to_owned()));
    assert!(settle(&changes, &handle.view(), |log| *log == ["hello again"]));
}

#[test]
fn stops_when_its_handle_is_dropped_and_refuses_letters_from_then_on() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    let view = handle.view();
    let commands = handle.commands();
    drop(handle);
    assert!(!commands.has_sent(Order::Add(1)));
    assert!(has_ended(&changes, &view));
}

#[test]
fn finish_handles_every_waiting_command_and_letter_before_it_ends() {
    let changes = Changes::default();
    let (heard, numbers) = mpsc::channel();
    let (sinks, sink) = mpsc::channel();
    let handle = start((), &changes, move |_, mailbox: Mailbox<Keeping>| {
        drop(sinks.send(mailbox.sink(|number: u32| number)));
        Keeping { heard }
    })
    .expect("it starts");
    let received_sink = sink.recv().expect("a sink");
    let commands = handle.commands();
    for number in 1..=3 {
        assert!(received_sink.has_delivered(number), "letter {number}");
    }
    assert!(commands.has_sent(10));
    assert!(commands.has_sent(11));
    assert_eq!(handle.finish(), Ok(()));
    let mut heard_numbers = Vec::new();
    while let Ok(number) = numbers.recv_timeout(PATIENCE) {
        heard_numbers.push(number);
        if number == u32::MAX {
            break;
        }
    }
    assert_eq!(heard_numbers.pop(), Some(u32::MAX));
    heard_numbers.sort_unstable();
    assert_eq!(heard_numbers, [1, 2, 3, 10, 11]);
}

#[test]
fn finish_ends_a_service_that_panics_and_says_its_thread_stopped() {
    let changes = Changes::default();
    let (heard, numbers) = mpsc::channel();
    let handle = start((), &changes, move |_, _| Dying { heard }).expect("it starts");
    assert!(handle.has_sent(()));
    assert_eq!(
        handle.finish(),
        Err(FinishError::Stopped(Stopped {
            thread: "dying".to_owned(),
            cause: Cause::Said(Message::new("the service gives up")),
            order: 0,
        }))
    );
    assert_eq!(numbers.recv_timeout(PATIENCE), Ok(u32::MAX));
}

#[test]
fn finish_says_when_end_panics() {
    let changes = Changes::default();
    let (sinks, sink) = mpsc::channel();
    let handle = start((), &changes, move |_, mailbox: Mailbox<DyingEnd>| {
        drop(sinks.send(mailbox.sink(|()| ())));
        DyingEnd
    })
    .expect("it starts");
    let received_sink = sink.recv().expect("a sink");
    assert!(received_sink.has_delivered(()));
    assert!(handle.has_sent(()));
    assert_eq!(
        handle.finish(),
        Err(FinishError::Stopped(Stopped {
            thread: "dying-end".to_owned(),
            cause: Cause::Said(Message::new("the end gives up")),
            order: 0,
        }))
    );
}

#[test]
fn finish_says_when_a_service_panics_in_its_drop() {
    let changes = Changes::default();
    let (sinks, sink) = mpsc::channel();
    let handle = start((), &changes, move |_, mailbox: Mailbox<DyingDrop>| {
        drop(sinks.send(mailbox.sink(|()| ())));
        DyingDrop
    })
    .expect("it starts");
    let received_sink = sink.recv().expect("a sink");
    assert!(received_sink.has_delivered(()));
    assert!(handle.has_sent(()));
    let view = handle.view();
    assert_eq!(
        handle.finish(),
        Err(FinishError::Stopped(Stopped {
            thread: "dying-drop".to_owned(),
            cause: Cause::Said(Message::new("the service gives up as it drops")),
            order: 0,
        }))
    );
    assert_eq!(
        view.died(),
        Some(Cause::Said(Message::new(
            "the service gives up as it drops"
        )))
    );
}

#[test]
fn stops_at_once_however_many_letters_wait() {
    let changes = Changes::default();
    let (handled, numbers) = mpsc::channel();
    let (sinks, sink) = mpsc::channel();
    let handle = start((), &changes, move |_, mailbox: Mailbox<Slow>| {
        drop(sinks.send(mailbox.sink(|number: u32| number)));
        Slow { handled }
    })
    .expect("it starts");
    let received_sink = sink.recv().expect("a sink");
    for number in 1..=2_000 {
        assert!(received_sink.has_delivered(number), "letter {number}");
    }
    assert_eq!(numbers.recv_timeout(PATIENCE), Ok(1));
    let view = handle.view();
    drop(handle);
    assert!(has_ended(&changes, &view));
    assert!(!received_sink.has_delivered(0));
}

#[test]
fn runs_until_it_stops_even_with_nothing_to_publish() {
    let changes = Changes::default();
    let (handled, numbers) = mpsc::channel();
    let handle = start((), &changes, move |publisher, _| {
        drop(publisher);
        Slow { handled }
    })
    .expect("it starts");
    assert!(handle.has_sent(()));
    assert_eq!(numbers.recv_timeout(PATIENCE), Ok(0));
    assert!(handle.is_running());
    let view = handle.view();
    drop(handle);
    assert!(has_ended(&changes, &view));
}

#[test]
fn a_service_that_panics_is_no_longer_live_and_refuses_letters() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert!(handle.has_sent(Order::Fail));
    assert!(has_ended(&changes, &handle.view()));
    assert!(!handle.is_running());
    assert!(!handle.has_sent(Order::Add(1)));
}

#[test]
fn a_slow_reader_never_holds_up_the_service() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    let view = handle.view();
    let (entered, reading) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let reader = thread::spawn(move || {
        view.read(|tally| {
            entered.send(()).unwrap_or_default();
            released.recv_timeout(PATIENCE).unwrap_or_default();
            tally.added
        })
    });
    assert_eq!(reading.recv_timeout(PATIENCE), Ok(()));
    assert!(handle.has_sent(Order::Add(1)));
    assert!(settle(&changes, &handle.view(), |tally| tally.added == 1));
    assert!(!reader.is_finished());
    assert_eq!(release.send(()), Ok(()));
    assert_eq!(reader.join().ok(), Some(0));
}

fn spawner() -> (Changes, Handle<Spawner>) {
    let changes = Changes::default();
    let handle = start(Vec::new(), &changes, |log, mailbox| Spawner {
        log,
        mailbox,
        workers: Vec::new(),
    })
    .expect("it starts");
    (changes, handle)
}

#[test]
fn a_spawned_worker_delivers_its_one_answer_from_its_named_thread() {
    let (changes, handle) = spawner();
    assert!(handle.has_sent(Work::Answer));
    assert!(settle(&changes, &handle, |log| !log.is_empty()));
    assert!(handle.has_flushed());
    assert_eq!(handle.read(Clone::clone), vec!["spawner-worker".to_owned()]);
}

#[test]
fn goes_idle_only_once_a_spawned_worker_has_delivered_its_answer() {
    let (_changes, handle) = spawner();
    assert!(handle.has_sent(Work::Answer));
    assert!(handle.has_gone_idle());
    assert_eq!(handle.read(Clone::clone), vec!["spawner-worker".to_owned()]);
}

#[test]
fn goes_idle_only_once_a_timer_already_due_has_woken_it() {
    let clock = ManualClock::default();
    let changes = Changes::with_clock(clock.clock());
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert!(handle.has_sent(Order::WakeIn(Duration::from_secs(10))));
    assert!(handle.has_gone_idle());
    assert_eq!(handle.read(|tally| tally.wakes), 0);
    clock.advance(Duration::from_secs(10));
    assert!(handle.has_gone_idle());
    assert_eq!(handle.read(|tally| tally.wakes), 1);
}

#[test]
fn a_stepped_wait_lets_every_service_go_idle_then_moves_the_clock_and_wakes_the_due() {
    let clock = ManualClock::stepped_by_waits();
    let started = clock.now();
    let changes = Changes::with_clock(clock.clock());
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert!(handle.has_sent(Order::WakeIn(Duration::from_secs(10))));
    assert!(handle.has_sent(Order::Add(2)));
    changes.wait(Duration::from_secs(10));
    assert_eq!(clock.now().instant, started.instant);
    assert_eq!(handle.read(|tally| (tally.added, tally.wakes)), (2, 0));
    changes.wait(Duration::from_secs(10));
    assert_eq!(
        clock.now().instant.duration_since(started.instant),
        Duration::from_secs(10)
    );
    assert_eq!(handle.read(|tally| tally.wakes), 1);
    assert_eq!(handle.stop(), Ok(()));
}

#[test]
fn a_stepped_wait_keeps_the_clock_still_when_something_rang() {
    let clock = ManualClock::stepped_by_waits();
    let started = clock.now();
    let changes = Changes::with_clock(clock.clock());
    changes.doorbell().ring();
    changes.wait(Duration::from_secs(10));
    assert_eq!(clock.now().instant, started.instant);
    changes.wait(Duration::from_secs(10));
    assert_eq!(
        clock.now().instant.duration_since(started.instant),
        Duration::from_secs(10)
    );
}

#[test]
fn a_stepped_wait_lets_a_service_that_ended_go() {
    let clock = ManualClock::stepped_by_waits();
    let started = clock.now();
    let changes = Changes::with_clock(clock.clock());
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert!(handle.has_sent(Order::Fail));
    assert!(has_ended(&changes, &handle.view()));
    changes.wait(Duration::from_secs(1));
    assert_eq!(
        clock.now().instant.duration_since(started.instant),
        Duration::from_secs(1)
    );
}

#[test]
fn a_service_that_ended_never_says_it_went_idle() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert!(handle.has_sent(Order::Fail));
    assert!(has_ended(&changes, &handle.view()));
    assert!(!handle.has_gone_idle());
}

#[test]
fn a_spawned_worker_that_panics_delivers_lost_once() {
    let (changes, handle) = spawner();
    assert!(handle.has_sent(Work::Panic));
    assert!(settle(&changes, &handle, |log| !log.is_empty()));
    assert!(handle.has_flushed());
    assert_eq!(handle.read(Clone::clone), vec!["lost".to_owned()]);
}

#[test]
fn a_worker_that_cannot_start_delivers_nothing() {
    let (changes, handle) = spawner();
    assert!(handle.has_sent(Work::Unstartable));
    assert!(settle(&changes, &handle, |log| !log.is_empty()));
    assert!(handle.has_flushed());
    assert_eq!(handle.read(Clone::clone), vec!["unstarted".to_owned()]);
}

#[test]
fn finishing_a_service_stops_its_workers_and_joins_them() {
    let (_changes, handle) = spawner();
    let is_over = Arc::new(AtomicBool::new(false));
    assert!(handle.has_sent(Work::Linger(Arc::clone(&is_over))));
    assert!(handle.has_flushed());
    assert_eq!(handle.finish(), Ok(()));
    assert!(is_over.load(Ordering::Acquire));
}

#[test]
fn says_which_service_could_not_start() {
    let changes = Changes::default();
    let refused = start_on(
        thread::Builder::new().stack_size(1 << 50),
        Tally::default(),
        &changes,
        counter,
    );
    let error = refused.err();
    assert!(
        matches!(
            &error,
            Some(StartError {
                thread,
                failure: StartFailure::Thread(message),
            }) if thread == "counter" && !message.text().is_empty()
        ),
        "{error:?}"
    );
}

#[test]
fn a_cancelled_sink_refuses_what_it_used_to_deliver() {
    let (sender, receiver) = mpsc::channel();
    let (sink, cancel) =
        Sink::new(move |word: &str| sender.send(word.to_owned()).is_ok()).cancellable();
    assert!(sink.has_delivered("before"));
    drop(cancel);
    assert!(!sink.has_delivered("after"));
    assert_eq!(receiver.try_iter().collect::<Vec<_>>(), ["before"]);
}

#[test]
fn an_unanswered_reply_says_what_was_lost_and_an_answered_one_does_not() {
    let (reply, answers) = Reply::channel("lost");
    drop(reply);
    assert_eq!(answers.recv_timeout(PATIENCE), Ok("lost"));

    let (second_reply, second_answers) = Reply::channel("lost");
    second_reply.send("found");
    assert_eq!(second_answers.recv_timeout(PATIENCE), Ok("found"));
    assert_eq!(second_answers.try_recv(), Err(TryRecvError::Disconnected));
}

#[test]
fn counts_the_letters_waiting_before_a_service_hears_them() {
    let (
        _changes,
        handle,
        received_sink,
        Gate {
            starts,
            opener,
            numbers,
        },
    ) = gated();
    for number in 1..=3 {
        assert!(received_sink.has_delivered(number), "letter {number}");
    }
    assert_eq!(starts.recv_timeout(PATIENCE), Ok(1));
    assert_eq!(handle.backlog(), 2);
    for _ in 1_i32..=4_i32 {
        assert_eq!(opener.send(()), Ok(()));
    }
    let heard_numbers: Vec<u32> = (0_i32..3_i32)
        .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
        .collect();
    assert_eq!(heard_numbers, [1, 2, 3]);
    assert_eq!(handle.backlog(), 0);
}

#[test]
fn a_command_does_not_count_as_a_waiting_event() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    assert!(handle.has_sent(Order::Add(2)));
    assert!(settle(&changes, &handle.view(), |tally| tally.added == 2));
    assert_eq!(handle.backlog(), 0);
}

#[test]
fn a_letter_the_mailbox_refuses_does_not_stay_in_the_backlog() {
    let (sender, inbox) = mpsc::sync_channel(1);
    let letters = super::mailbox::Letters::Flooded(sender);
    drop(inbox);
    let lifecycle = Arc::new(Lifecycle::new(Arc::new(AtomicU64::new(0))));
    let backlog = Arc::new(AtomicU64::new(0));
    let left_behind = Arc::new(AtomicU64::new(0));
    let mailbox: Mailbox<Counter> = Mailbox {
        letters,
        lifecycle,
        backlog: Arc::clone(&backlog),
        left_behind: Arc::clone(&left_behind),
        probe: super::probe::Probe::new(&Changes::default().doorbell()),
    };
    assert!(
        !mailbox
            .sink(|word: String| word)
            .has_delivered("lost".to_owned())
    );
    assert_eq!(backlog.load(Ordering::Relaxed), 0);
    assert_eq!(left_behind.load(Ordering::Relaxed), 0);
}

#[test]
fn a_letter_the_sink_accepts_is_seen_by_a_drain_check() {
    let (sender, inbox) = mpsc::sync_channel(1);
    let letters = super::mailbox::Letters::Flooded(sender);
    let lifecycle = Arc::new(Lifecycle::new(Arc::new(AtomicU64::new(0))));
    let backlog = Arc::new(AtomicU64::new(0));
    let pending = Arc::new(AtomicU64::new(0));
    let left_behind = Arc::new(AtomicU64::new(0));
    let mailbox: Mailbox<Counter> = Mailbox {
        letters,
        lifecycle: Arc::clone(&lifecycle),
        backlog: Arc::clone(&backlog),
        left_behind: Arc::clone(&left_behind),
        probe: super::probe::Probe::new(&Changes::default().doorbell()),
    };
    let has_seen = Arc::new(AtomicBool::new(false));
    let sink = mailbox.sink_reserving_room(|word: String| word, {
        let shared_has_seen = Arc::clone(&has_seen);
        move |_| {
            lifecycle
                .phase
                .store(u8::from(ServicePhase::Draining), Ordering::Release);
            shared_has_seen.store(
                pending.load(Ordering::SeqCst) != 0 || backlog.load(Ordering::SeqCst) != 0,
                Ordering::SeqCst,
            );
            true
        }
    });
    let is_accepted = sink.has_delivered("word".to_owned());
    assert!(
        is_accepted,
        "the sink refused a letter in a running service"
    );
    assert!(
        has_seen.load(Ordering::SeqCst),
        "the sink accepted a letter a drain could not see"
    );
    assert_eq!(left_behind.load(Ordering::SeqCst), 0);
    drop(inbox);
}

#[test]
fn a_full_mailbox_leaves_the_newest_letter_behind_and_counts_it() {
    let (
        _changes,
        handle,
        received_sink,
        Gate {
            starts,
            opener,
            numbers,
        },
    ) = gated();
    assert!(received_sink.has_delivered(0));
    assert_eq!(starts.recv_timeout(PATIENCE), Ok(0));
    let ceiling = u32::try_from(MAILBOX_CEILING).expect("the ceiling fits a u32");
    for number in 1..=ceiling {
        assert!(received_sink.has_delivered(number), "letter {number}");
    }
    assert!(received_sink.has_delivered(u32::MAX));
    assert_eq!(handle.backlog(), u64::from(ceiling));
    assert_eq!(handle.left_behind(), 1);
    for _ in 0..=ceiling {
        assert_eq!(opener.send(()), Ok(()));
    }
    let heard_numbers: Vec<u32> = (0..=ceiling)
        .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
        .collect();
    assert_eq!(heard_numbers.len(), MAILBOX_CEILING + 1);
    assert!(!heard_numbers.contains(&u32::MAX));
    assert_eq!(handle.backlog(), 0);
    assert_eq!(handle.left_behind(), 1);
}

#[test]
fn a_service_that_is_not_flooded_keeps_every_run_letter_past_the_ceiling() {
    let changes = Changes::default();
    let (started, starts) = mpsc::channel();
    let (opener, gate) = mpsc::channel();
    let (heard, numbers) = mpsc::channel();
    let (sinks, sink) = mpsc::channel();
    let handle = start((), &changes, move |_, mailbox: Mailbox<Roomy>| {
        drop(sinks.send(mailbox.sink(|number: u32| number)));
        Roomy(Gated {
            started,
            gate,
            heard,
        })
    })
    .expect("it starts");
    let received_sink = sink.recv().expect("a sink");
    assert!(received_sink.has_delivered(0));
    assert_eq!(starts.recv_timeout(PATIENCE), Ok(0));
    let ceiling = u32::try_from(MAILBOX_CEILING).expect("the ceiling fits a u32");
    for number in 1..=ceiling.saturating_add(1) {
        assert!(received_sink.has_delivered(number), "letter {number}");
    }
    assert_eq!(handle.left_behind(), 0);
    assert_eq!(handle.backlog(), u64::from(ceiling) + 1);
    for _ in 0..=ceiling.saturating_add(1) {
        assert_eq!(opener.send(()), Ok(()));
    }
    let heard_count = (0..=ceiling.saturating_add(1))
        .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
        .count();
    assert_eq!(heard_count, MAILBOX_CEILING + 2);
    assert_eq!(handle.backlog(), 0);
    assert_eq!(handle.left_behind(), 0);
}

#[test]
fn a_letter_left_behind_counts_as_much_as_it_weighs() {
    let changes = Changes::default();
    let (started, starts) = mpsc::channel();
    let (opener, gate) = mpsc::channel();
    let (heard, numbers) = mpsc::channel();
    let (sinks, sink) = mpsc::channel();
    let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
        drop(sinks.send((
            mailbox.sink(|number: u32| number),
            mailbox.sink_weighing(|number: u32| number, |_| true, |number| u64::from(*number)),
        )));
        Gated {
            started,
            gate,
            heard,
        }
    })
    .expect("it starts");
    let (received_sink, weighed) = sink.recv().expect("two sinks");
    assert!(received_sink.has_delivered(0));
    assert_eq!(starts.recv_timeout(PATIENCE), Ok(0));
    let ceiling = u32::try_from(MAILBOX_CEILING).expect("the ceiling fits a u32");
    for number in 1..=ceiling {
        assert!(received_sink.has_delivered(number), "letter {number}");
    }
    assert!(weighed.has_delivered(7));
    assert_eq!(handle.left_behind(), 7);
    for _ in 0..=ceiling {
        assert_eq!(opener.send(()), Ok(()));
    }
    let heard_count = (0..=ceiling)
        .map_while(|_| numbers.recv_timeout(PATIENCE).ok())
        .count();
    assert_eq!(heard_count, MAILBOX_CEILING + 1);
    assert_eq!(handle.left_behind(), 7);
}

#[test]
fn a_letter_that_weighs_past_the_ceiling_is_left_behind_in_an_empty_queue() {
    let changes = Changes::default();
    let (started, starts) = mpsc::channel();
    let (opener, gate) = mpsc::channel();
    let (heard, numbers) = mpsc::channel();
    let (sinks, sink) = mpsc::channel();
    let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
        drop(sinks.send(mailbox.sink_weighing(
            |number: u32| number,
            |_| false,
            |number| u64::from(*number),
        )));
        Gated {
            started,
            gate,
            heard,
        }
    })
    .expect("it starts");
    let weighed = sink.recv().expect("a sink");
    let past = u32::try_from(DATAGRAM_CEILING + 1).expect("the ceiling fits a u32");
    assert!(weighed.has_delivered(1));
    assert_eq!(starts.recv_timeout(PATIENCE), Ok(1));
    assert!(weighed.has_delivered(past));
    assert_eq!(handle.backlog(), 0);
    assert_eq!(handle.left_behind(), u64::from(past));
    assert!(weighed.has_delivered(3));
    assert_eq!(handle.backlog(), 3);
    assert_eq!(opener.send(()), Ok(()));
    assert_eq!(opener.send(()), Ok(()));
    assert_eq!(numbers.recv_timeout(PATIENCE), Ok(1));
    assert_eq!(numbers.recv_timeout(PATIENCE), Ok(3));
    assert!(until(&changes, || handle.backlog() == 0));
}

#[test]
fn a_letter_that_weighs_the_whole_ceiling_is_delivered_to_an_empty_queue() {
    let changes = Changes::default();
    let (sinks, sink) = mpsc::channel();
    let handle = start(Vec::new(), &changes, move |log, mailbox: Mailbox<Plain>| {
        drop(sinks.send(mailbox.sink_weighing(
            |word: String| word,
            |_| false,
            |_| DATAGRAM_CEILING,
        )));
        Plain { log, mailbox }
    })
    .expect("it starts");
    let weighed = sink.recv().expect("a sink");
    assert!(weighed.has_delivered("heavy".to_owned()));
    assert!(settle(&changes, &handle.view(), |log| log == &["heavy"]));
    assert_eq!(handle.left_behind(), 0);
}

#[test]
fn finish_hears_a_letter_a_sink_was_still_delivering() {
    let changes = Changes::default();
    let (sinks, sink) = mpsc::channel();
    let (entered, inside) = mpsc::channel();
    let (opener, gate) = mpsc::channel::<()>();
    let gate_slot = Mutex::new(gate);
    let handle = start(Vec::new(), &changes, move |log, mailbox: Mailbox<Plain>| {
        drop(sinks.send(mailbox.sink_weighing(
            |word: String| word,
            move |_| {
                entered.send(()).unwrap_or_default();
                gate_slot
                    .lock()
                    .recovered()
                    .recv_timeout(PATIENCE)
                    .unwrap_or_default();
                true
            },
            |_| 1,
        )));
        Plain { log, mailbox }
    })
    .expect("it starts");
    let received_sink = sink.recv().expect("a sink");
    let delivery = thread::spawn(move || received_sink.has_delivered("late".to_owned()));
    assert_eq!(inside.recv_timeout(PATIENCE), Ok(()));
    let view = handle.view();
    let drain_waits = handle.drain_waits();
    let finisher = thread::spawn(move || handle.finish());
    assert!(until(&changes, || drain_waits.load(Ordering::SeqCst) > 0));
    assert!(
        view.is_running(),
        "the service ended with a letter still on its way"
    );
    assert_eq!(opener.send(()), Ok(()));
    assert_eq!(finisher.join().ok(), Some(Ok(())));
    assert_eq!(delivery.join().ok(), Some(true));
    assert_eq!(view.read(Clone::clone), ["late"]);
}

#[test]
fn a_full_queue_keeps_room_for_a_run_letter() {
    let changes = Changes::default();
    let (started, starts) = mpsc::channel();
    let (opener, gate) = mpsc::channel();
    let (heard, numbers) = mpsc::channel();
    let (sinks, sink) = mpsc::channel();
    let handle = start((), &changes, move |_, mailbox: Mailbox<Gated>| {
        drop(sinks.send((
            mailbox.sink_reserving_room(|number: u32| number, |_| false),
            mailbox.sink(|number: u32| number),
        )));
        Gated {
            started,
            gate,
            heard,
        }
    })
    .expect("it starts");
    let (datagram_sink, run_sink) = sink.recv().expect("two sinks");
    assert!(datagram_sink.has_delivered(0));
    assert_eq!(starts.recv_timeout(PATIENCE), Ok(0));
    let ceiling = u32::try_from(MAILBOX_CEILING).expect("the ceiling fits a u32");
    for number in 1..=ceiling.saturating_add(1) {
        assert!(datagram_sink.has_delivered(number), "letter {number}");
    }
    assert!(handle.left_behind() > 0, "the datagrams fill the queue");
    let left_behind = handle.left_behind();
    assert!(run_sink.has_delivered(u32::MAX));
    for _ in 0..=ceiling.saturating_add(1) {
        assert_eq!(opener.send(()), Ok(()));
    }
    let mut heard_numbers = Vec::new();
    while let Ok(number) = numbers.recv_timeout(PATIENCE) {
        heard_numbers.push(number);
        if number == u32::MAX {
            break;
        }
    }
    assert_eq!(
        heard_numbers.last(),
        Some(&u32::MAX),
        "the run letter arrives"
    );
    assert_eq!(handle.left_behind(), left_behind);
}

#[test]
fn names_the_cause_of_a_panic_in_every_payload_shape() {
    assert_eq!(
        cause_of(&"the thread gave up"),
        Cause::Said(Message::new("the thread gave up"))
    );
    assert_eq!(
        cause_of(&"the thread gave up".to_owned()),
        Cause::Said(Message::new("the thread gave up"))
    );
    assert_eq!(cause_of(&7_u8), Cause::Unsaid);
    assert_eq!(cause_of(&""), Cause::Unsaid);
}

#[test]
fn a_view_names_the_cause_of_a_panicked_service() {
    let changes = Changes::default();
    let handle = start(Tally::default(), &changes, counter).expect("it starts");
    let view = handle.view();
    assert!(handle.has_sent(Order::Fail));
    assert!(has_ended(&changes, &view));
    assert_eq!(
        view.died(),
        Some(Cause::Said(Message::new("the counter gives up")))
    );
}

#[test]
fn a_panicked_service_has_its_cause_before_its_end_publishes() {
    let changes = Changes::default();
    let (at_end, reached_end) = mpsc::channel();
    let (go_on, waiting) = mpsc::channel();
    let handle = start((), &changes, move |_, _| DyingSlowEnd {
        at_end,
        go_on: waiting,
    })
    .expect("it starts");
    assert!(handle.has_sent(()));
    assert_eq!(reached_end.recv_timeout(PATIENCE), Ok(()));
    assert_eq!(
        handle.view().died(),
        Some(Cause::Said(Message::new("the service gives up")))
    );
    go_on.send(()).unwrap_or_default();
}

#[test]
fn the_service_that_dies_first_has_the_earliest_order() {
    let changes = Changes::default();
    let (first_heard, first_numbers) = mpsc::channel();
    let (second_heard, second_numbers) = mpsc::channel();
    let first = start((), &changes, move |_, _| Dying { heard: first_heard }).expect("it starts");
    let second = start((), &changes, move |_, _| Dying {
        heard: second_heard,
    })
    .expect("it starts");
    assert!(second.has_sent(()));
    assert!(has_ended(&changes, &second.view()));
    assert!(first.has_sent(()));
    assert!(has_ended(&changes, &first.view()));
    let (first_order, first_stopped) = first.death().expect("the first died");
    let (second_order, second_stopped) = second.death().expect("the second died");
    assert_eq!(
        first_stopped.cause,
        Cause::Said(Message::new("the service gives up"))
    );
    assert_eq!(
        second_stopped.cause,
        Cause::Said(Message::new("the service gives up"))
    );
    assert!(second_order < first_order);
    drop((first_numbers, second_numbers));
}

#[test]
fn a_write_rings_once_when_announced_and_a_write_that_changes_nothing_never_rings() {
    let changes = Changes::default();
    let lifecycle = Arc::new(Lifecycle::new(Arc::new(AtomicU64::new(0))));
    let unannounced = Unannounced::new(changes.doorbell());
    let mut publisher = Publisher::new(View::new(0u32, lifecycle), unannounced.clone());
    assert_eq!(
        publisher.update_if(|value| *value == 0, |value| *value = 1),
        Some(())
    );
    publisher.update(|value| *value = 2);
    assert!(!test_support::has_rung_already(&changes));
    unannounced.announce();
    assert!(test_support::has_rung_already(&changes));
    unannounced.announce();
    assert!(!test_support::has_rung_already(&changes));
    assert_eq!(
        publisher.update_if(|value| *value != 2, |value| *value = 2),
        None
    );
    unannounced.announce();
    assert!(!test_support::has_rung_already(&changes));
    assert_eq!(publisher.read(|value| *value), 2);
}

#[test]
fn a_flush_answers_only_after_the_ring_for_what_came_before_it() {
    let changes = Changes::default();
    let (sinks, arriving) = mpsc::channel();
    let handle = start(Vec::new(), &changes, move |log, mailbox: Mailbox<Words>| {
        sinks
            .send(mailbox.sink(|word: String| word))
            .unwrap_or_default();
        Words { log }
    })
    .expect("it starts");
    let sink = arriving.recv_timeout(PATIENCE).expect("the sink arrives");
    assert!(handle.has_flushed());
    while test_support::has_rung_already(&changes) {}
    for round in 0_u8..100_u8 {
        assert!(sink.has_delivered("word".to_owned()), "word {round}");
        assert!(handle.has_flushed(), "flush after word {round}");
        assert!(
            test_support::has_rung_already(&changes),
            "ring for word {round}"
        );
    }
    assert_eq!(handle.read(Vec::len), 100);
    assert_eq!(handle.stop(), Ok(()));
}

#[test]
fn a_batch_rings_once_after_its_last_change_and_never_while_it_runs() {
    let changes = Changes::default();
    let (updated, has_updated) = mpsc::channel();
    let (gate, is_open) = mpsc::channel();
    let (sinks, arriving) = mpsc::channel();
    let handle = start(
        Vec::new(),
        &changes,
        move |log, mailbox: Mailbox<Stalled>| {
            sinks
                .send(mailbox.sink(|word: String| word))
                .unwrap_or_default();
            Stalled {
                log,
                updated,
                gate: is_open,
            }
        },
    )
    .expect("it starts");
    let sink = arriving.recv_timeout(PATIENCE).expect("the sink arrives");
    while test_support::has_rung_already(&changes) {}
    assert!(sink.has_delivered("gated".to_owned()));
    has_updated
        .recv_timeout(PATIENCE)
        .expect("the gated event changes the log");
    assert!(sink.has_delivered("after".to_owned()));
    assert!(!test_support::has_rung_already(&changes));
    assert_eq!(handle.read(Clone::clone), ["gated"]);
    gate.send(()).expect("the gate opens");
    assert!(test_support::has_rung(&changes));
    assert_eq!(handle.read(Clone::clone), ["gated", "after"]);
    assert_eq!(handle.stop(), Ok(()));
}

#[test]
fn the_doorbell_wakes_a_waiting_front_end_once_for_many_rings() {
    let changes = Changes::default();
    let doorbell = changes.doorbell();
    assert!(!test_support::has_rung_already(&changes));
    doorbell.ring();
    doorbell.ring();
    assert!(test_support::has_rung_already(&changes));
    assert!(!test_support::has_rung_already(&changes));
}

#[test]
fn finish_names_a_thread_that_is_still_running_at_its_deadline() {
    let changes = Changes::default();
    let (started, is_started) = mpsc::channel();
    let (gate, is_open) = mpsc::channel();
    let handle = start((), &changes, move |_, _| Held {
        started,
        gate: is_open,
    })
    .expect("it starts");
    let view = handle.view();
    assert!(handle.has_sent(()));
    is_started
        .recv_timeout(PATIENCE)
        .expect("the command starts");
    let began = Instant::now();
    assert_eq!(
        handle.finish_within(Duration::from_millis(50)),
        Err(FinishError::StillRunning("held".to_owned()))
    );
    assert!(
        began.elapsed() < PATIENCE,
        "finish waited past its deadline"
    );
    drop(gate);
    assert!(has_ended(&changes, &view));
}

#[test]
fn measurements_names_the_drain_poll() {
    assert_eq!(
        test_support::measurement("How often a draining service checks its queue"),
        Some(u64::try_from(super::DRAIN_POLL.as_millis()).expect("the drain poll fits a u64"))
    );
}

#[test]
fn numbers_each_update_a_reader_sees_and_skips_the_one_that_did_not_change() {
    let changes = Changes::default();
    let mut publisher = super::publishing(0_u32, &changes);
    let view = publisher.view();
    let seen = || view.read_revised(|value, revision| (*value, revision));
    assert_eq!(seen(), (0, 0));
    publisher.update(|value| *value += 1);
    assert_eq!(seen(), (1, 1));
    assert_eq!(
        publisher.update_if(|value| *value > 5, |value| *value += 1),
        None
    );
    assert_eq!(
        seen(),
        (1, 1),
        "an update that was not made is not numbered"
    );
    publisher.update(|value| *value += 1);
    assert_eq!(seen(), (2, 2));
}

#[test]
fn waits_until_the_due_instant_and_not_at_all_once_it_has_come() {
    let now = Moment {
        instant: Instant::now(),
        wall: SystemTime::UNIX_EPOCH,
    };
    let later = Duration::from_secs(3);
    assert_eq!(wait_for(None, now), Wait::Forever);
    assert_eq!(wait_for(Some(now.instant + later), now), Wait::For(later));
    assert_eq!(wait_for(Some(now.instant), now), Wait::Due);
    assert_eq!(wait_for(now.instant.checked_sub(later), now), Wait::Due);
}
