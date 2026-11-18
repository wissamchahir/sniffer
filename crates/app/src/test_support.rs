use std::io::{self, BufRead, Cursor};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::{fs, thread};

use sniffer_engine::adapter::Adapter;
use sniffer_engine::capture::Observation;
use sniffer_engine::capturing::Snapshot;
use sniffer_engine::lock::Recovered as _;
use sniffer_engine::lookups::ScriptedSystem;
use sniffer_engine::network::{ScriptedNetwork, Unplugged};
use sniffer_engine::recording::{Entry, entries};
use sniffer_engine::service::Doorbell;
use sniffer_engine::sniffer::{Parts, Sniffer};
use sniffer_engine::test_support::fixtures::{CLOUDFLARE, COUNTRIES};
use sniffer_engine::test_support::{
    self, ManualClock, PATIENCE, Page, ScriptedPinger, ServedPages, TestEngine,
};

use proptest::test_runner::{self, RngSeed};

use crate::command::{self, Host, Listener};
use crate::recording;
use crate::toast::{Notice, Refusal};

pub(crate) use sniffer_engine::test_support::UnpluggedPinger;
pub(crate) use sniffer_engine::test_support::clock as now;
pub(crate) use sniffer_engine::test_support::{
    Opening, Scratch, TestCapture, WI_FI_ID, hotspot, wi_fi,
};

pub(crate) const CLASSED_PEERS: [Ipv4Addr; 5] = [
    Ipv4Addr::new(104, 255, 104, 10),
    Ipv4Addr::new(185, 56, 64, 1),
    Ipv4Addr::new(51, 137, 137, 111),
    Ipv4Addr::new(74, 125, 250, 129),
    Ipv4Addr::new(81, 2, 69, 160),
];

static NOTHING_TYPED: Typed = Mutex::new(None);

const CITIES: &[u8] = include_bytes!("../tests/cities.mmdb.gz");

pub(crate) const ZONED_CITIES: &[u8] = include_bytes!("../tests/cities-zones.mmdb.gz");

const REGISTRY: &[u8] = b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",Shanghai\r\n";

const COUNTRIES_CHECKSUM: &[u8] =
    b"96f60dfbe497b04691503e3544431c368ebdbcac30f3d90ee382bdab3be3e898  user-country.mmdb\n";

const ORIGIN_ASN_CHECKSUM: &[u8] =
    b"9eaee397bad5d2b3aac15bd3b9699d4d412a907ff30e259b1c50ed0b86c94acc  origin-asn.mmdb\n";

const BOOTSTRAP: &[u8] =
    b"{\"services\":[[[\"8.0.0.0/8\",\"173.245.48.0/20\"],[\"https://rdap.arin.net/registry/\"]]]}";

pub(crate) struct TypedLines {
    pub(crate) typed: Typed,
    has_read: Mutex<Option<Receiver<()>>>,
}

impl TypedLines {
    pub(crate) fn new(text: &str) -> Self {
        let (is_read, has_read) = mpsc::channel();
        Self {
            typed: Mutex::new(Some(Box::new(Typing {
                text: Cursor::new(text.to_owned()),
                _is_read: is_read,
            }))),
            has_read: Mutex::new(Some(has_read)),
        }
    }

    pub(crate) fn wait_once_taken(&self) {
        let is_taken = self.typed.lock().recovered().is_none();
        if is_taken && let Some(has_read) = self.has_read.lock().recovered().take() {
            assert_eq!(
                has_read.recv_timeout(PATIENCE),
                Err(RecvTimeoutError::Disconnected),
                "the command reads every typed line"
            );
        }
    }
}

struct Typing {
    text: Cursor<String>,
    _is_read: Sender<()>,
}

impl io::Read for Typing {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.text.read(bytes)
    }
}

impl BufRead for Typing {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.text.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.text.consume(amount);
    }
}

type Typed = Mutex<Option<Box<dyn BufRead + Send>>>;

pub(crate) struct ClosesAt {
    pub(crate) written: Vec<u8>,
    pub(crate) at: &'static str,
}

impl ClosesAt {
    pub(crate) fn new(at: &'static str) -> Self {
        Self {
            written: Vec::new(),
            at,
        }
    }
}

impl io::Write for ClosesAt {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(bytes);
        if String::from_utf8_lossy(&self.written).contains(self.at) {
            Err(io::Error::other("the pipe closed"))
        } else {
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ListensToNothing;

impl Listener for ListensToNothing {
    fn listen(&self, _: &Doorbell) {}

    fn stop_listening(&self) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Moment {
    Listening,
    Stopped,
}

#[derive(Default)]
pub(crate) struct Listens(Mutex<Vec<Moment>>);

impl Listens {
    pub(crate) fn moments(&self) -> Vec<Moment> {
        self.0.lock().expect("the moments").clone()
    }
}

impl Listener for Listens {
    fn listen(&self, _: &Doorbell) {
        self.0.lock().expect("the moments").push(Moment::Listening);
    }

    fn stop_listening(&self) {
        self.0.lock().expect("the moments").push(Moment::Stopped);
    }
}

impl<'host> Host<'host> {
    pub(crate) fn assembling(mut self, parts: &'host dyn Fn() -> Parts) -> Self {
        self.parts = parts;
        self
    }

    pub(crate) fn typing(mut self, typed: &'host Typed) -> Self {
        self.typed = typed;
        self
    }

    pub(crate) fn creating(
        mut self,
        create: &'host dyn Fn(&str) -> io::Result<Box<dyn io::Write + Send>>,
    ) -> Self {
        self.create = create;
        self
    }

    pub(crate) fn interrupted_by(
        mut self,
        is_interrupted: &'host (dyn Fn() -> bool + Sync),
    ) -> Self {
        self.is_interrupted = is_interrupted;
        self
    }

    pub(crate) fn listening_to(mut self, listener: &'host Listens) -> Self {
        self.listener = listener;
        self
    }

    pub(crate) fn notifying(
        mut self,
        notify: &'host (dyn Fn(&Notice) -> Result<(), Refusal> + Sync),
    ) -> Self {
        self.notify = notify;
        self
    }
}

pub(crate) struct Outcome {
    pub(crate) code: u8,
    pub(crate) output: String,
    pub(crate) errors: String,
}

pub(crate) struct Recording {
    pub(crate) file: PathBuf,
    _scratch: Scratch,
}

impl Recording {
    pub(crate) fn new() -> Self {
        let scratch = Scratch::new();
        Self {
            file: scratch.path().join("test.recording"),
            _scratch: scratch,
        }
    }

    pub(crate) fn path(&self) -> &str {
        self.file.to_str().expect("a path in text")
    }

    pub(crate) fn entries(&self) -> Vec<Entry> {
        let text = fs::read(&self.file).expect("the recording");
        entries(text.as_slice())
            .collect::<Result<_, _>>()
            .expect("whole entries")
    }
}

pub(crate) fn until(sniffer: &Sniffer, is_done: impl Fn(&Snapshot) -> bool) -> bool {
    until_true(sniffer, || is_done(&sniffer.capture()))
}

pub(crate) fn recording_of(peers: &[Ipv4Addr]) -> String {
    use sniffer_engine::analysis::NetworkOwners;
    use sniffer_engine::session::{Owner, Owners as _};
    use sniffer_engine::test_support::recording_text::{STARTED, line, packet_between, recording};

    let owners = NetworkOwners::built_in();
    let mut lines = vec![line(0, STARTED)];
    let mut milliseconds: u64 = 1_000;
    for peer in peers {
        for direction in ["sent", "received", "sent", "received"] {
            milliseconds = milliseconds.saturating_add(100);
            let remote_port = if owners.owner((*peer).into()) == Owner::Unlisted {
                6672
            } else {
                61_456
            };
            lines.push(packet_between(
                milliseconds,
                direction,
                (6672, remote_port),
                peer,
                60,
            ));
        }
    }
    lines.push(line(10_000, "closed 1"));
    lines.push(line(10_000, "ended"));
    recording(&lines)
}

pub(crate) fn classes_analysed(recording: &str) -> Vec<(String, String)> {
    let scratch = Scratch::new();
    let path = scratch.path().join("classes.recording");
    fs::write(&path, recording).expect("the recording is written");
    let analysed = run_without_engine(&["analyse", &path.to_string_lossy()]);
    assert_eq!(analysed.code, 0, "{}", analysed.errors);
    analysed
        .output
        .lines()
        .filter_map(|line| {
            let (_, peer) = line.strip_prefix("### Peer ")?.split_once(": ")?;
            Some((
                peer.split(", ").next()?.to_owned(),
                peer.rsplit(", ").next()?.to_owned(),
            ))
        })
        .collect()
}

pub(crate) fn column(frame: &str, heading: &str) -> Vec<String> {
    let mut lines = frame
        .lines()
        .skip_while(|line| !line.starts_with("Country "));
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let start = header
        .split(heading)
        .next()
        .map_or(0, |before| before.chars().count());
    lines
        .map(|line| {
            let cells: String = line.chars().skip(start).collect();
            cells
                .split("  ")
                .next()
                .unwrap_or_default()
                .trim_end()
                .to_owned()
        })
        .collect()
}

pub(crate) fn until_true(sniffer: &Sniffer, is_done: impl Fn() -> bool) -> bool {
    test_support::until(sniffer, is_done)
}

pub(crate) fn engine(capture: TestCapture) -> TestEngine {
    engine_on(&ManualClock::stepped_by_waits(), capture)
}

pub(crate) fn engine_on(clock: &ManualClock, capture: TestCapture) -> TestEngine {
    TestEngine::default()
        .on(clock)
        .capturing(capture)
        .with_folders(Ok(Scratch::new().folders()))
        .watching(Unplugged)
}

pub(crate) fn stepped() -> TestEngine {
    TestEngine::default().on(&ManualClock::stepped_by_waits())
}

pub(crate) fn pinging_parts(pinger: &ScriptedPinger) -> Parts {
    stepped().pinging(pinger.clone()).parts()
}

pub(crate) fn no_engine() -> Parts {
    panic!("this test assembles no engine")
}

pub(crate) fn is_never_interrupted() -> bool {
    false
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the host's notifier answers with a Result"
)]
pub(crate) fn accepts_notice(_: &Notice) -> Result<(), Refusal> {
    Ok(())
}

pub(crate) fn host() -> Host<'static> {
    Host {
        parts: &no_engine,
        typed: &NOTHING_TYPED,
        create: &recording::create,
        is_interrupted: &is_never_interrupted,
        notify: &accepts_notice,
        listener: &ListensToNothing,
        pending_stop: Mutex::new(None),
    }
}

pub(crate) fn run_creating(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    typed: &str,
    create: fn(&str) -> io::Result<Box<dyn io::Write + Send>>,
) -> Outcome {
    run_creating_with(arguments, parts, typed, create, is_never_interrupted)
}

pub(crate) fn run_creating_with(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    typed: &str,
    create: fn(&str) -> io::Result<Box<dyn io::Write + Send>>,
    is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
) -> Outcome {
    run_notifying(
        arguments,
        parts,
        typed,
        create,
        is_interrupted,
        accepts_notice,
    )
}

pub(crate) fn run_notifying(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    typed: &str,
    create: fn(&str) -> io::Result<Box<dyn io::Write + Send>>,
    is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
    notify: impl Fn(&Notice) -> Result<(), Refusal> + Send + Sync + 'static,
) -> Outcome {
    let owned_arguments: Vec<String> = arguments
        .iter()
        .map(|&argument| argument.to_owned())
        .collect();
    let (sender, receiver) = mpsc::channel();
    let owned_typed = typed.to_owned();
    thread::spawn(move || {
        let (mut output, mut errors) = (Vec::new(), Vec::new());
        let typed_lines = TypedLines::new(&owned_typed);
        let is_interrupted_once_read = || {
            typed_lines.wait_once_taken();
            is_interrupted()
        };
        let host = host()
            .assembling(&parts)
            .typing(&typed_lines.typed)
            .creating(&create)
            .interrupted_by(&is_interrupted_once_read)
            .notifying(&notify);
        let code = command::run(&owned_arguments, &mut output, &mut errors, &host);
        drop(sender.send(Outcome {
            code,
            output: String::from_utf8(output).expect("the output is text"),
            errors: String::from_utf8(errors).expect("the errors are text"),
        }));
    });
    receiver
        .recv_timeout(PATIENCE)
        .expect("the command ends in time")
}

pub(crate) fn run_without_engine(arguments: &[&str]) -> Outcome {
    run_creating(arguments, no_engine, "", recording::create)
}

pub(crate) fn served_network() -> ScriptedNetwork {
    ScriptedNetwork::serving(pages())
}

fn pages() -> ServedPages {
    pages_serving(CITIES)
}

pub(crate) fn pages_serving(cities: &'static [u8]) -> ServedPages {
    let pages = ServedPages::default();
    pages.panics_on("example.com/panic");
    pages.serve_containing("client/v4/ips", Page::answering(200, CLOUDFLARE));
    pages.serve_containing("dbip-city-lite", Page::answering(200, cities));
    pages.serve_containing("oui.csv", Page::answering(200, REGISTRY));
    pages.serve_containing("rdap/ipv4.json", Page::answering(200, BOOTSTRAP));
    pages.serve(
        "https://github.com/sapics/ip-location-db/releases/download/checksum/user-country.mmdb.sha256",
        Page::answering(200, COUNTRIES_CHECKSUM),
    );
    pages.serve(
        "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb",
        Page::answering(200, COUNTRIES),
    );
    pages.serve(
        "https://github.com/sapics/ip-location-db/releases/download/checksum/origin-asn.mmdb.sha256",
        Page::answering(200, ORIGIN_ASN_CHECKSUM),
    );
    pages.serve(
        "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb",
        Page::answering(200, b"not a database"),
    );
    pages.serve_containing("example.com/slow", Page::answering(200, b"").slowing());
    pages.serve_containing("example.com", Page::answering(200, b"<html>"));
    pages
}

pub(crate) fn fresh() -> Scratch {
    Scratch::new()
}

pub(crate) fn kept(
    root: Scratch,
    adapters: Vec<Adapter>,
    events: Vec<Observation>,
) -> impl Fn() -> Parts + Send + 'static {
    kept_with(root, adapters, events, ScriptedSystem::default())
}

pub(crate) fn kept_with(
    root: Scratch,
    adapters: Vec<Adapter>,
    events: Vec<Observation>,
    lookups: ScriptedSystem,
) -> impl Fn() -> Parts + Send + 'static {
    move || {
        stepped()
            .keeping(&root)
            .watching(served_network())
            .resolving(lookups.clone())
            .capturing(TestCapture::with(
                adapters.clone(),
                Opening::Delivers(events.clone()),
            ))
            .parts()
    }
}

pub(crate) fn fixed(cases: u32) -> test_runner::Config {
    test_runner::Config {
        cases,
        rng_seed: RngSeed::Fixed(0),
        failure_persistence: None,
        ..test_runner::Config::default()
    }
}
