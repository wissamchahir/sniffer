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
use sniffer_engine::storage::SavedFile;
use sniffer_engine::testing::fixtures::{CLOUDFLARE, COUNTRIES};
use sniffer_engine::testing::{self, PATIENCE, Page, ScriptedPinger, ServedPages};

use proptest::test_runner::{self, RngSeed};

use crate::command::{self, Host, Listener, Saver};
use crate::recording;
use sniffer_engine::toast::{Notice, Refusal};

pub(crate) use sniffer_engine::testing::clock as now;
pub(crate) use sniffer_engine::testing::{
    Opening, Scratch, TestCapture, TestEngine, WI_FI_ID, hotspot, wi_fi,
};

pub(crate) const CLASSED_PEERS: [Ipv4Addr; 5] = [
    Ipv4Addr::new(155, 133, 224, 10),
    Ipv4Addr::new(162, 254, 192, 1),
    Ipv4Addr::new(51, 137, 137, 111),
    Ipv4Addr::new(74, 125, 250, 129),
    Ipv4Addr::new(81, 2, 69, 160),
];

static NOBODY_ASKED: Listens = Listens(Mutex::new(Vec::new()));

pub(crate) const NUMBERS_REPORT: &str = "## Session numbers\n\n\
    - Recording: synthetic.recording, 60 s, 900 packets\n\
    - Goodbye size: 67 bytes, from 9 players' last packets from the console, of a test, the game's goodbye\n\
    - Sends before an answer: 8 packets, from 9 peers, of a test, before their first answer\n\
    - Stream gap: 1 s, from 9 gaps, of a test, relay\n\
    - Stream lasts: 5 s, from 9 bursts, of a test, relay\n\
    - Voice smallest: not measured, no party chat\n\
    - Voice largest: not measured, no party chat\n\
    - Relaying above: not measured, no peer relay\n";

const CITIES: &[u8] = include_bytes!("../tests/cities.mmdb.gz");

pub(crate) const ZONED_CITIES: &[u8] = include_bytes!("../tests/cities-zones.mmdb.gz");

const REGISTRY: &[u8] = b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",Shanghai\r\n";

const ORIGIN_ASN_CHECKSUM: &[u8] =
    b"9eaee397bad5d2b3aac15bd3b9699d4d412a907ff30e259b1c50ed0b86c94acc  origin-asn.mmdb\n";

const BOOTSTRAP: &[u8] =
    b"{\"services\":[[[\"8.0.0.0/8\",\"173.245.48.0/20\"],[\"https://rdap.arin.net/registry/\"]]]}";

pub(crate) struct TypedLines {
    typed: Typed,
    has_read: Mutex<Option<Receiver<()>>>,
}

impl TypedLines {
    pub(crate) fn new(text: &str) -> Self {
        Self::reading(text.as_bytes().to_vec(), Later::Nothing)
    }

    pub(crate) fn live(lines: Receiver<String>, asking: Sender<()>) -> Self {
        Self::reading(Vec::new(), Later::Typed { lines, asking })
    }

    fn reading(text: Vec<u8>, later: Later) -> Self {
        let (is_read, has_read) = mpsc::channel();
        Self {
            typed: Mutex::new(Some(Box::new(Typing {
                pending: Cursor::new(text),
                later,
                _is_read: is_read,
            }))),
            has_read: Mutex::new(Some(has_read)),
        }
    }

    pub(crate) fn take(&self) -> Box<dyn BufRead + Send> {
        self.typed
            .lock()
            .recovered()
            .take()
            .unwrap_or_else(nothing_typed)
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

enum Later {
    Nothing,
    Typed {
        lines: Receiver<String>,
        asking: Sender<()>,
    },
}

struct Typing {
    pending: Cursor<Vec<u8>>,
    later: Later,
    _is_read: Sender<()>,
}

impl io::Read for Typing {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let amount = self.fill_buf()?.read(bytes)?;
        self.consume(amount);
        Ok(amount)
    }
}

impl BufRead for Typing {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let is_read_out = self.pending.position()
            >= u64::try_from(self.pending.get_ref().len()).unwrap_or(u64::MAX);
        if is_read_out && let Later::Typed { lines, asking } = &self.later {
            asking.send(()).unwrap_or_default();
            self.pending = Cursor::new(lines.recv().unwrap_or_default().into_bytes());
        }
        self.pending.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.pending.consume(amount);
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

    pub(crate) fn typing(mut self, typed: &'host dyn Fn() -> Box<dyn BufRead + Send>) -> Self {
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

    pub(crate) fn saving(mut self, save: &'host Saver) -> Self {
        self.save = save;
        self
    }

    pub(crate) fn interrupted_by(
        mut self,
        is_interrupted: &'host (dyn Fn() -> bool + Sync),
    ) -> Self {
        self.is_interrupted = is_interrupted;
        self
    }

    pub(crate) fn drawing_on(
        mut self,
        terminal: &'host (dyn Fn() -> Option<usize> + Sync),
    ) -> Self {
        self.terminal = terminal;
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
    use sniffer_engine::testing::recording_text::{STARTED, line, packet_between, recording};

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
    testing::until(sniffer, is_done)
}

pub(crate) fn engine(capture: TestCapture) -> TestEngine {
    TestEngine::default()
        .capturing(capture)
        .with_folders(Ok(Scratch::new().folders()))
        .watching(Unplugged)
}

pub(crate) fn pinging_parts(pinger: &ScriptedPinger) -> Parts {
    TestEngine::default().pinging(pinger.clone()).parts()
}

pub(crate) fn no_engine() -> Parts {
    panic!("this test assembles no engine")
}

fn nothing_typed() -> Box<dyn BufRead + Send> {
    Box::new(io::empty())
}

pub(crate) fn is_always_interrupted() -> bool {
    true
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

pub(crate) fn is_never_a_terminal() -> Option<usize> {
    None
}

pub(crate) fn host() -> Host<'static> {
    Host {
        parts: &no_engine,
        typed: &nothing_typed,
        create: &recording::create,
        save: &SavedFile::save,
        is_interrupted: &is_never_interrupted,
        notify: &accepts_notice,
        terminal: &is_never_a_terminal,
        listener: &NOBODY_ASKED,
        pending_stop: Mutex::new(None),
        unstopped: Mutex::new(None),
    }
}

pub(crate) fn run_creating(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    typed: &str,
) -> Outcome {
    run_creating_with(arguments, parts, typed, is_never_interrupted)
}

pub(crate) fn run_creating_with(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    typed: &str,
    is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
) -> Outcome {
    run_notifying(arguments, parts, typed, is_interrupted, accepts_notice)
}

pub(crate) fn run_notifying(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    typed: &str,
    is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
    notify: impl Fn(&Notice) -> Result<(), Refusal> + Send + Sync + 'static,
) -> Outcome {
    run_fully(
        arguments,
        parts,
        typed,
        recording::create,
        is_interrupted,
        notify,
    )
}

pub(crate) fn run_writing(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    create: fn(&str) -> io::Result<Box<dyn io::Write + Send>>,
) -> Outcome {
    run_fully(
        arguments,
        parts,
        "",
        create,
        is_never_interrupted,
        accepts_notice,
    )
}

fn run_fully(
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
        let typing = || typed_lines.take();
        let is_interrupted_once_read = || {
            typed_lines.wait_once_taken();
            is_interrupted()
        };
        let host = host()
            .assembling(&parts)
            .typing(&typing)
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
    run_creating(arguments, no_engine, "")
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
    pages.serve_containing("dbip-country-lite", Page::answering(200, COUNTRIES));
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
        TestEngine::default()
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
