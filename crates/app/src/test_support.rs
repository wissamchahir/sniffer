use sniffer_engine::adapter::Adapter;
use sniffer_engine::capture::CaptureEvent;
use sniffer_engine::lock::Recovered;
use sniffer_engine::lookups::ScriptedLookups;
use sniffer_engine::network::ScriptedNetwork;
use sniffer_engine::sniffer::Parts;
use sniffer_engine::test_support::fixtures::{CLOUDFLARE, COUNTRIES};
use sniffer_engine::test_support::{Page, ServedPages};

use crate::toast::{Notice, Refusal};

pub(crate) use sniffer_engine::test_support::UnpluggedPinger;
#[cfg(test)]
pub(crate) use sniffer_engine::test_support::clock as now;
#[cfg(test)]
pub(crate) use sniffer_engine::test_support::{
    Opening, Scratch, TestCapture, WI_FI_ID, hotspot, wi_fi,
};

#[cfg(test)]
pub(crate) fn until(
    sniffer: &sniffer_engine::sniffer::Sniffer,
    is_done: impl Fn(&sniffer_engine::capturing::Snapshot) -> bool,
) -> bool {
    until_true(sniffer, || is_done(&sniffer.capture()))
}

#[cfg(test)]
pub(crate) const CLASSED_PEERS: [std::net::Ipv4Addr; 5] = [
    std::net::Ipv4Addr::new(104, 255, 104, 10),
    std::net::Ipv4Addr::new(185, 56, 64, 1),
    std::net::Ipv4Addr::new(51, 137, 137, 111),
    std::net::Ipv4Addr::new(74, 125, 250, 129),
    std::net::Ipv4Addr::new(81, 2, 69, 160),
];

#[cfg(test)]
pub(crate) fn recording_of(peers: &[std::net::Ipv4Addr]) -> String {
    use std::fmt::Write as _;

    let mut text = format!(
        "{}\n1793999000.000000 started 1 mobile-hotspot 192.168.137.0/24 {{3C5D6B5A}}\n",
        sniffer_engine::recording::first_line()
    );
    let mut milliseconds: u64 = 0;
    for peer in peers {
        for direction in ["sent", "received", "sent", "received"] {
            milliseconds += 100;
            let _ = writeln!(
                text,
                "{}.{:06} {direction} 192.168.137.23:6672 {peer}:6672 60 - - - - -",
                1_793_999_001 + milliseconds / 1_000,
                milliseconds % 1_000 * 1_000
            );
        }
    }
    text.push_str("1793999010.000000 closed 1\n1793999010.000000 ended\n");
    text
}

#[cfg(test)]
pub(crate) fn classes_analysed(recording: &str) -> Vec<(String, String)> {
    let scratch = sniffer_engine::test_support::Scratch::new();
    let path = scratch.path().join("classes.recording");
    std::fs::write(&path, recording).expect("the recording is written");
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

#[cfg(test)]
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

#[cfg(test)]
pub(crate) fn until_true(
    sniffer: &sniffer_engine::sniffer::Sniffer,
    is_done: impl Fn() -> bool,
) -> bool {
    sniffer_engine::test_support::until(sniffer, is_done)
}

#[cfg(test)]
pub(crate) fn engine(
    capture: sniffer_engine::test_support::TestCapture,
) -> sniffer_engine::test_support::TestEngine {
    stepped()
        .capturing(capture)
        .with_folders(Ok(sniffer_engine::test_support::Scratch::new().folders()))
        .watching(sniffer_engine::network::UnpluggedNetwork)
}

#[cfg(test)]
pub(crate) fn stepped() -> sniffer_engine::test_support::TestEngine {
    sniffer_engine::test_support::TestEngine::default()
        .on(&sniffer_engine::test_support::ManualClock::stepped_by_waits())
}

#[cfg(test)]
pub(crate) struct TypedLines {
    pub(crate) typed: Typed,
    has_read: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

#[cfg(test)]
impl TypedLines {
    pub(crate) fn new(text: &str) -> Self {
        let (is_read, has_read) = std::sync::mpsc::channel();
        Self {
            typed: std::sync::Mutex::new(Some(Box::new(Typing {
                text: std::io::Cursor::new(text.to_owned()),
                _is_read: is_read,
            }))),
            has_read: std::sync::Mutex::new(Some(has_read)),
        }
    }

    pub(crate) fn wait_once_taken(&self) {
        let is_taken = self.typed.lock().recovered().is_none();
        if is_taken && let Some(has_read) = self.has_read.lock().recovered().take() {
            assert_eq!(
                has_read.recv_timeout(sniffer_engine::test_support::PATIENCE),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected),
                "the command reads every typed line"
            );
        }
    }
}

#[cfg(test)]
struct Typing {
    text: std::io::Cursor<String>,
    _is_read: std::sync::mpsc::Sender<()>,
}

#[cfg(test)]
impl std::io::Read for Typing {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.text.read(bytes)
    }
}

#[cfg(test)]
impl std::io::BufRead for Typing {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.text.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.text.consume(amount);
    }
}

#[cfg(test)]
type Typed = std::sync::Mutex<Option<Box<dyn std::io::BufRead + Send>>>;

#[cfg(test)]
static NOTHING_TYPED: Typed = std::sync::Mutex::new(None);

#[cfg(test)]
fn no_engine() -> sniffer_engine::sniffer::Parts {
    unreachable!("this test assembles no engine")
}

#[cfg(test)]
pub(crate) struct ClosesAt {
    pub(crate) written: Vec<u8>,
    pub(crate) at: &'static str,
}

#[cfg(test)]
impl ClosesAt {
    pub(crate) fn new(at: &'static str) -> Self {
        Self {
            written: Vec::new(),
            at,
        }
    }
}

#[cfg(test)]
impl std::io::Write for ClosesAt {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.written.extend_from_slice(bytes);
        if String::from_utf8_lossy(&self.written).contains(self.at) {
            Err(std::io::Error::other("the pipe closed"))
        } else {
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn is_never_interrupted() -> bool {
    false
}

#[cfg(test)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the host's notifier answers with a Result"
)]
pub(crate) fn accepts_notice(_: &crate::toast::Notice) -> Result<(), crate::toast::Refusal> {
    Ok(())
}

#[cfg(test)]
pub(crate) fn host() -> crate::command::Host<'static> {
    crate::command::Host {
        parts: &no_engine,
        typed: &NOTHING_TYPED,
        create: &crate::recording::create,
        link: &crate::recording::link,
        is_interrupted: &is_never_interrupted,
        notify: &accepts_notice,
        pending_stop: std::sync::Mutex::new(None),
    }
}

#[cfg(test)]
impl<'host> crate::command::Host<'host> {
    pub(crate) fn assembling(
        mut self,
        parts: &'host dyn Fn() -> sniffer_engine::sniffer::Parts,
    ) -> Self {
        self.parts = parts;
        self
    }

    pub(crate) fn typing(mut self, typed: &'host Typed) -> Self {
        self.typed = typed;
        self
    }

    pub(crate) fn creating(
        mut self,
        create: &'host dyn Fn(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
    ) -> Self {
        self.create = create;
        self
    }

    pub(crate) fn linking(
        mut self,
        link: &'host dyn Fn(&str, &str) -> std::io::Result<()>,
    ) -> Self {
        self.link = link;
        self
    }

    pub(crate) fn interrupted_by(
        mut self,
        is_interrupted: &'host (dyn Fn() -> bool + Sync),
    ) -> Self {
        self.is_interrupted = is_interrupted;
        self
    }

    pub(crate) fn notifying(
        mut self,
        notify: &'host (dyn Fn(&crate::toast::Notice) -> Result<(), crate::toast::Refusal> + Sync),
    ) -> Self {
        self.notify = notify;
        self
    }
}

#[cfg(test)]
pub(crate) struct Outcome {
    pub(crate) code: u8,
    pub(crate) output: String,
    pub(crate) errors: String,
}

#[cfg(test)]
pub(crate) fn run_creating(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    typed: &str,
    create: fn(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
) -> Outcome {
    run_creating_with(
        arguments,
        parts,
        typed,
        create,
        crate::recording::link,
        is_never_interrupted,
    )
}

#[cfg(test)]
pub(crate) fn run_creating_with(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    typed: &str,
    create: fn(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
    link: fn(&str, &str) -> std::io::Result<()>,
    is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
) -> Outcome {
    run_notifying(
        arguments,
        parts,
        typed,
        create,
        link,
        is_interrupted,
        accepts_notice,
    )
}

#[cfg(test)]
pub(crate) fn run_notifying(
    arguments: &[&str],
    parts: impl Fn() -> Parts + Send + 'static,
    typed: &str,
    create: fn(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
    link: fn(&str, &str) -> std::io::Result<()>,
    is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
    notify: impl Fn(&Notice) -> Result<(), Refusal> + Send + Sync + 'static,
) -> Outcome {
    let arguments: Vec<String> = arguments
        .iter()
        .map(|&argument| argument.to_owned())
        .collect();
    let (sender, receiver) = std::sync::mpsc::channel();
    let typed = typed.to_owned();
    std::thread::spawn(move || {
        let (mut output, mut errors) = (Vec::new(), Vec::new());
        let typed = TypedLines::new(&typed);
        let is_interrupted_once_read = || {
            typed.wait_once_taken();
            is_interrupted()
        };
        let host = host()
            .assembling(&parts)
            .typing(&typed.typed)
            .creating(&create)
            .linking(&link)
            .interrupted_by(&is_interrupted_once_read)
            .notifying(&notify);
        let code = crate::command::run(&arguments, &mut output, &mut errors, &host);
        let _ = sender.send(Outcome {
            code,
            output: String::from_utf8(output).expect("the output is text"),
            errors: String::from_utf8(errors).expect("the errors are text"),
        });
    });
    receiver
        .recv_timeout(sniffer_engine::test_support::PATIENCE)
        .expect("the command ends in time")
}

#[cfg(test)]
pub(crate) fn run_without_engine(arguments: &[&str]) -> Outcome {
    run_creating(arguments, || unreachable!(), "", crate::recording::create)
}

#[cfg(test)]
pub(crate) fn run_without_engine_creating(
    arguments: &[&str],
    create: fn(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
) -> Outcome {
    let parts = || -> Parts { unreachable!("no engine") };
    run_creating(arguments, parts, "", create)
}

#[cfg(test)]
pub(crate) fn run_without_engine_linking(
    arguments: &[&str],
    link: fn(&str, &str) -> std::io::Result<()>,
) -> Outcome {
    let parts = || -> Parts { unreachable!("no engine") };
    run_creating_with(
        arguments,
        parts,
        "",
        crate::recording::create,
        link,
        is_never_interrupted,
    )
}

#[cfg(test)]
const CITIES: &[u8] = include_bytes!("../tests/cities.mmdb.gz");

#[cfg(test)]
pub(crate) const ZONED_CITIES: &[u8] = include_bytes!("../tests/cities-zones.mmdb.gz");

#[cfg(test)]
const REGISTRY: &[u8] = b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",Shanghai\r\n";

#[cfg(test)]
const COUNTRIES_CHECKSUM: &[u8] =
    b"96f60dfbe497b04691503e3544431c368ebdbcac30f3d90ee382bdab3be3e898  user-country.mmdb\n";

#[cfg(test)]
const ORIGIN_ASN_CHECKSUM: &[u8] =
    b"9eaee397bad5d2b3aac15bd3b9699d4d412a907ff30e259b1c50ed0b86c94acc  origin-asn.mmdb\n";

#[cfg(test)]
const BOOTSTRAP: &[u8] =
    b"{\"services\":[[[\"8.0.0.0/8\",\"173.245.48.0/20\"],[\"https://rdap.arin.net/registry/\"]]]}";

#[cfg(test)]
pub(crate) fn served_network() -> ScriptedNetwork {
    ScriptedNetwork::serving(pages())
}

#[cfg(test)]
fn pages() -> ServedPages {
    pages_serving(CITIES)
}

#[cfg(test)]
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

#[cfg(test)]
pub(crate) fn fresh() -> Scratch {
    Scratch::new()
}

#[cfg(test)]
pub(crate) fn kept(
    root: Scratch,
    adapters: Vec<Adapter>,
    events: Vec<CaptureEvent>,
) -> impl Fn() -> Parts + Send + 'static {
    kept_with(root, adapters, events, ScriptedLookups::default())
}

#[cfg(test)]
pub(crate) fn kept_with(
    root: Scratch,
    adapters: Vec<Adapter>,
    events: Vec<CaptureEvent>,
    lookups: ScriptedLookups,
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
