use std::collections::VecDeque;
use std::io::{self, Cursor, Read};
use std::mem::DropGuard;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use std::{env, fs, process};

use crate::adapter::{Adapter, CaptureAdapter, InterfaceAddress, ListFailure};
use crate::block::AddressBlock;
#[cfg(test)]
use crate::cache::Shelf;
use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, Unopened};
use crate::capturing::{CaptureSystem, Feed, Subscription};
use crate::datagram::{Datagram, LinkLayer};
use crate::devices::{Neighbours, NoNeighbours};
use crate::folders::{FolderError, Folders};
use crate::hiding::{self, Approved, Target};
use crate::http::{
    EntityTag, Exchange, Header, Headers, Incoming, LastModified, Outgoing, RetryAfter, Unreached,
};
use crate::line::{Pinger, Reply};
use crate::lists::{KnownDigests, ListsSystem};
use crate::local_time::{NoZoneClock, ZoneClock};
use crate::location::Locations;
use crate::lookups::{LookupSystem, ScriptedLookups};
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::network::{Network, UnpluggedNetwork};
use crate::npcap::{CaptureAccess, Npcap, NpcapInstall, NpcapProblem, NpcapVersion};
use crate::processes::Reading;
use crate::service::Doorbell;
use crate::service::{Cause, Clock, Moment, Sink, StartError, Stepping};
use crate::session::{Numbers, Owners};
use crate::sniffer::{Need, Parts, Readiness, SessionParts, Sniffer};
use crate::special::Registry;
use crate::storage::{Command as StorageCommand, PeerHistory, Problem, Query, StorageReply};

mod wait;

pub use crate::connectivity::Reach;
pub use crate::service::waiting_outside;
pub use crate::sizes::Sizes;
pub use crate::sniffer::waiting_for;
pub use wait::{PATIENCE, Rings, has_rung, has_rung_already, settle, until};
pub const SECONDS_PER_DAY: i64 = crate::time::SECONDS_PER_DAY;

const PREFIX_LENGTH: u8 = 24;
const REDIRECT_LIMIT: usize = 8;
const REDIRECT_STATUS: u16 = 302;
const NOT_MODIFIED: u16 = 304;
const NOT_FOUND: u16 = 404;

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
pub struct ManualClock {
    base: Moment,
    elapsed: Arc<Mutex<Duration>>,
    reads: Arc<AtomicU64>,
    stepping: Option<Arc<Stepping>>,
}

impl Default for ManualClock {
    fn default() -> Self {
        Self {
            base: Clock::system().now(),
            elapsed: Arc::new(Mutex::new(Duration::ZERO)),
            reads: Arc::default(),
            stepping: None,
        }
    }
}

impl ManualClock {
    #[must_use]
    pub fn stepped_by_waits() -> Self {
        let clock = Self {
            base: moment(),
            ..Self::default()
        };
        let advanced = clock.clone();
        Self {
            stepping: Some(Arc::new(Stepping::new(move |by| advanced.advance(by)))),
            ..clock
        }
    }

    pub fn advance(&self, by: Duration) {
        let mut elapsed = self.elapsed.lock().unwrap_or_else(PoisonError::into_inner);
        *elapsed = elapsed.checked_add(by).unwrap_or(*elapsed);
    }

    #[must_use]
    pub fn reads(&self) -> u64 {
        self.reads.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn start(&self) -> SystemTime {
        self.base.wall
    }

    #[must_use]
    pub(crate) fn clock(&self) -> Clock {
        let followed = self.clone();
        let read = move || followed.now();
        match &self.stepping {
            Some(stepping) => Clock::stepped(read, Arc::clone(stepping)),
            None => Clock::from(read),
        }
    }

    #[must_use]
    pub fn stepping(&self, by: Duration) -> SystemTime {
        let wall = self.now().wall;
        self.advance(by);
        wall
    }

    #[must_use]
    pub fn now(&self) -> Moment {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let elapsed = *self.elapsed.lock().unwrap_or_else(PoisonError::into_inner);
        Moment {
            instant: self
                .base
                .instant
                .checked_add(elapsed)
                .unwrap_or(self.base.instant),
            wall: self
                .base
                .wall
                .checked_add(elapsed)
                .unwrap_or(self.base.wall),
        }
    }
}

#[derive(Clone)]
pub struct Scratch(Arc<ScratchFolder>);

struct ScratchFolder(PathBuf);

#[expect(
    clippy::new_without_default,
    reason = "a scratch folder is made by a test, not defaulted into being"
)]
impl Scratch {
    #[must_use]
    pub fn new() -> Self {
        let number = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let folder = env::temp_dir().join(format!("sniffer-test-{}-{number}", process::id()));
        let _ = fs::remove_dir_all(&folder);
        let _ = fs::create_dir_all(&folder);
        Self(Arc::new(ScratchFolder(folder)))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0.0
    }

    #[must_use]
    pub fn folders(&self) -> Folders {
        Folders::under(&self.0.0.join("Roaming"), &self.0.0.join("Local"))
    }

    #[cfg(test)]
    pub(crate) fn shelf(&self, owner: &str) -> Result<Shelf, FolderError> {
        self.folders().cache(owner)
    }

    #[must_use]
    pub fn cache_folder(&self) -> PathBuf {
        self.0.0.join("Local").join("Sniffer").join("Cache")
    }

    #[must_use]
    pub fn shelf_folder(&self, owner: &str) -> PathBuf {
        self.cache_folder().join(owner)
    }
}

impl Drop for ScratchFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub const STEADY_DELAY: Duration = Duration::from_millis(14);

#[must_use]
pub fn reply_after(target: IpAddr, delay: Option<Duration>) -> Reply {
    delay.map_or(Reply::TimedOut, |delay| Reply::Answered {
        from: target,
        delay,
    })
}

pub struct SteadyPinger;

impl Pinger for SteadyPinger {
    fn echo(&self, target: IpAddr, _timeout: Duration, _hop_limit: Option<u8>) -> Reply {
        reply_after(target, Some(STEADY_DELAY))
    }
}

pub struct UnpluggedPinger;

impl Pinger for UnpluggedPinger {
    fn echo(&self, _target: IpAddr, _timeout: Duration, _hop_limit: Option<u8>) -> Reply {
        Reply::TimedOut
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asked {
    pub target: IpAddr,
    pub timeout: Duration,
    pub hop_limit: Option<u8>,
}

#[derive(Default)]
struct Script {
    replies: VecDeque<Reply>,
    asked: Vec<Asked>,
}

#[derive(Clone, Default)]
pub struct ScriptedPinger {
    script: Arc<Mutex<Script>>,
}

impl ScriptedPinger {
    #[must_use]
    pub fn replying(replies: impl IntoIterator<Item = Reply>) -> Self {
        Self {
            script: Arc::new(Mutex::new(Script {
                replies: replies.into_iter().collect(),
                asked: Vec::new(),
            })),
        }
    }

    #[must_use]
    pub fn asked(&self) -> Vec<Asked> {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .asked
            .clone()
    }
}

impl Pinger for ScriptedPinger {
    fn echo(&self, target: IpAddr, timeout: Duration, hop_limit: Option<u8>) -> Reply {
        let mut script = self.script.lock().unwrap_or_else(PoisonError::into_inner);
        script.asked.push(Asked {
            target,
            timeout,
            hop_limit,
        });
        script.replies.pop_front().unwrap_or(Reply::TimedOut)
    }
}

pub struct TestEngine {
    capture: Box<dyn CaptureSystem>,
    folders: Result<Folders, FolderError>,
    network: Arc<dyn Network>,
    lookups: Box<dyn LookupSystem>,
    lists: Arc<dyn ListsSystem>,
    line: Box<dyn Pinger>,
    neighbours: Box<dyn Neighbours>,
    zones: Box<dyn ZoneClock>,
    session: Option<SessionParts>,
    clock: ManualClock,
}

impl Default for TestEngine {
    fn default() -> Self {
        Self {
            capture: Box::new(TestCapture::opened()),
            folders: Err(FolderError::Windows(Message::new(
                "this test keeps no folders",
            ))),
            network: Arc::new(UnpluggedNetwork),
            lookups: Box::new(ScriptedLookups::default()),
            lists: Arc::new(KnownDigests::default()),
            line: Box::new(SteadyPinger),
            neighbours: Box::new(NoNeighbours),
            zones: Box::new(NoZoneClock),
            session: None,
            clock: ManualClock::default(),
        }
    }
}

impl TestEngine {
    #[must_use]
    pub fn on(mut self, clock: &ManualClock) -> Self {
        self.clock = clock.clone();
        self
    }

    #[must_use]
    pub fn capturing(mut self, capture: impl CaptureSystem + 'static) -> Self {
        self.capture = Box::new(capture);
        self
    }

    #[must_use]
    pub fn with_folders(mut self, folders: Result<Folders, FolderError>) -> Self {
        self.folders = folders;
        self
    }

    #[must_use]
    pub fn keeping(mut self, scratch: &Scratch) -> Self {
        self.folders = Ok(scratch.folders());
        self
    }

    #[must_use]
    pub fn watching(mut self, network: impl Network + 'static) -> Self {
        self.network = Arc::new(network);
        self
    }

    #[must_use]
    pub fn resolving(mut self, lookups: impl LookupSystem + 'static) -> Self {
        self.lookups = Box::new(lookups);
        self
    }

    #[must_use]
    pub fn hashing(mut self, lists: impl ListsSystem + 'static) -> Self {
        self.lists = Arc::new(lists);
        self
    }

    #[must_use]
    pub fn pinging(mut self, line: impl Pinger + 'static) -> Self {
        self.line = Box::new(line);
        self
    }

    #[must_use]
    pub fn naming(mut self, neighbours: impl Neighbours + 'static) -> Self {
        self.neighbours = Box::new(neighbours);
        self
    }

    #[must_use]
    pub fn zoning(mut self, zones: impl ZoneClock) -> Self {
        self.zones = Box::new(zones);
        self
    }

    #[must_use]
    pub fn with_session(mut self, numbers: Numbers, owners: impl Owners + 'static) -> Self {
        self.session = Some(SessionParts {
            numbers,
            owners: Box::new(owners),
        });
        self
    }

    #[must_use]
    pub fn parts(self) -> Parts {
        Parts {
            capture: self.capture,
            folders: self.folders,
            network: self.network,
            lookups: self.lookups,
            lists: self.lists,
            line: self.line,
            neighbours: self.neighbours,
            zones: self.zones,
            clock: self.clock.clock(),
        }
    }

    pub fn build(mut self) -> Result<Sniffer, StartError> {
        let session = self.session.take();
        Sniffer::assemble(self.parts(), session)
    }
}

#[must_use]
pub fn has_started(sniffer: &Sniffer) -> bool {
    sniffer.ready(&[Need::Started(None)], None, &|| false) == Readiness::Ready
}

pub struct HeldStorage {
    pub started: Receiver<()>,
    pub finished: Receiver<()>,
}

#[must_use]
pub fn hold_storage_until_asked_to_stop(sniffer: &Sniffer) -> HeldStorage {
    let storage = sniffer.storage_handle().commands();
    let (started, has_started) = mpsc::channel();
    let (finished, has_finished) = mpsc::channel();
    let busy = StorageReply::to(Sink::new(move |_: Result<Vec<PeerHistory>, Problem>| {
        let _ = started.send(());
        let deadline = Instant::now() + PATIENCE;
        while storage.is_accepting() && Instant::now() < deadline {
            thread::yield_now();
        }
        let _ = finished.send(());
        true
    }));
    let _ = sniffer
        .storage_handle()
        .has_sent(StorageCommand::History(Query::Everyone, busy));
    HeldStorage {
        started: has_started,
        finished: has_finished,
    }
}

pub struct HeldCapture {
    pub entered: Receiver<()>,
    pub release: Sender<()>,
}

#[must_use]
pub fn hold_capture_at_its_next_feed(sniffer: &Sniffer) -> Option<HeldCapture> {
    let (entered, has_entered) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let gate = Mutex::new(gate);
    let is_first = AtomicBool::new(true);
    let sink = Sink::new(move |_: Feed| {
        if is_first.swap(false, Ordering::AcqRel) {
            let _ = entered.send(());
            let _ = gate.lock().unwrap_or_else(PoisonError::into_inner).recv();
        }
        true
    });
    sniffer
        .capture_handle()
        .has_subscribed(Subscription::Feed(sink))
        .then_some(HeldCapture {
            entered: has_entered,
            release,
        })
}

#[must_use]
pub fn clock() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(NOW)
}

#[must_use]
pub fn moment() -> Moment {
    moment_at(clock())
}

#[must_use]
pub fn moment_at(wall: SystemTime) -> Moment {
    Moment {
        instant: Instant::now(),
        wall,
    }
}

#[cfg(test)]
pub(crate) fn measurement(title: &str) -> Option<u64> {
    let value = include_str!("../../../docs/reference/measurements.md")
        .lines()
        .filter_map(|line| line.strip_prefix('|'))
        .find_map(|row| {
            let mut cells = row.split('|').map(str::trim);
            let name = cells.next()?;
            let value = cells.next()?;
            (name == title).then_some(value)
        })?;
    value
        .chars()
        .skip_while(|character| !character.is_ascii_digit())
        .take_while(|character| character.is_ascii_digit() || *character == ',')
        .filter(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()
}

#[must_use]
pub fn recorded_computer() -> Option<Vec<Datagram>> {
    let network = AddressBlock::try_from("192.168.1.0/24").ok()?;
    let special = Registry::built_in();
    let mut datagrams = Vec::new();
    for row in include_str!("../tests/recordings/this-pc.txt").lines() {
        let (time, frame) = row.split_once(' ')?;
        let (seconds, microseconds) = time.split_once('.')?;
        let time = SystemTime::UNIX_EPOCH
            + Duration::new(
                seconds.parse().ok()?,
                microseconds.parse::<u32>().ok()?.checked_mul(1_000)?,
            );
        let bytes = frame
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        datagrams.extend(Datagram::read(
            &bytes,
            LinkLayer::Ethernet,
            network,
            time,
            &special,
        ));
    }
    Some(datagrams)
}

pub const THIS_COMPUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 17);
pub const HOTSPOT: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
pub const CONSOLE: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 23);
pub const GOOGLE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
pub const INTERNET_PEER: Ipv4Addr = Ipv4Addr::new(74, 125, 250, 129);
pub const FRIEND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
pub const WI_FI_ID: &str = "{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}";
pub const HOTSPOT_ID: &str = "{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}";
pub const WI_FI_DESCRIPTION: &str = "Intel(R) Wi-Fi 6 AX201 160MHz";
pub const NOW: u64 = 1_794_052_800;

pub mod fixtures {
    #[must_use]
    pub fn looping(database: &[u8]) -> Vec<u8> {
        let tree_bytes = maxminddb::Reader::from_source(database).map_or(0, |reader| {
            let metadata = reader.metadata();
            usize::try_from(metadata.node_count)
                .unwrap_or(0)
                .saturating_mul(usize::from(metadata.record_size))
                / 4
        });
        database
            .iter()
            .enumerate()
            .map(|(place, byte)| if place < tree_bytes { 0 } else { *byte })
            .collect()
    }

    pub const CLOUDFLARE: &[u8] = br#"{"result":{"ipv4_cidrs":["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22"],"ipv6_cidrs":[],"etag":"38f79d050aa027e3be3865e495dcc9bc"},"success":true,"errors":[],"messages":[]}"#;
    pub const CLOUDFLARE_ONE_NETWORK: &[u8] =
        br#"{"result":{"ipv4_cidrs":["173.245.48.0/20"],"ipv6_cidrs":[]},"success":true}"#;
    pub const CLOUDFLARE_NONE: &[u8] =
        br#"{"result":{"ipv4_cidrs":[],"ipv6_cidrs":[]},"success":true}"#;
    pub const COUNTRIES: &[u8] = include_bytes!("location/test-countries.mmdb");
    pub const COUNTRIES_V6: &[u8] = include_bytes!("location/test-countries-v6.mmdb");
    pub const NETWORKS: &[u8] = include_bytes!("location/test-networks.mmdb");
    pub const NETWORKS_V6: &[u8] = include_bytes!("location/test-networks-v6.mmdb");
    pub const NETWORKS_V6_GAME: &[u8] = include_bytes!("location/test-networks-v6-game.mmdb");
    pub const NETWORKS_V6_SHARED_GAME: &[u8] =
        include_bytes!("location/test-networks-v6-shared.mmdb");
    pub const CITIES: &[u8] = include_bytes!("lists/test-cities.mmdb");
    pub const CITIES_V6: &[u8] = include_bytes!("lists/test-cities-v6.mmdb");
    pub const CITIES_CITY_ONLY: &[u8] = include_bytes!("lists/test-cities-city-only.mmdb");
    pub const CITIES_NAMELESS: &[u8] = include_bytes!("lists/test-cities-nameless.mmdb");
    pub const CITIES_ATLAS: &[u8] = include_bytes!("lists/test-cities-atlas.mmdb");
    pub const CITIES_ZONES: &[u8] = include_bytes!("lists/test-cities-zones.mmdb");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Matched {
    Whole,
    Part,
}

#[derive(Clone)]
enum Answer {
    Page(Page),
    Panic,
}

#[derive(Clone)]
enum Shape {
    Whole,
    Trickling,
    Slow,
    Stopping(Arc<AtomicBool>),
    Endless,
    Broken,
}

#[derive(Clone)]
pub struct Page {
    status: u16,
    headers: Headers,
    body: Vec<u8>,
    shape: Shape,
    redirect: Option<String>,
    received: SystemTime,
}

impl Page {
    #[must_use]
    pub fn answering(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: Headers::default(),
            body: body.into(),
            shape: Shape::Whole,
            redirect: None,
            received: SystemTime::now(),
        }
    }

    #[must_use]
    pub fn empty(status: u16) -> Self {
        Self::answering(status, Vec::new())
    }

    #[must_use]
    pub fn redirecting(to: &str) -> Self {
        Self {
            redirect: Some(to.to_owned()),
            ..Self::empty(REDIRECT_STATUS)
        }
    }

    #[must_use]
    pub fn with_entity_tag(mut self, tag: &str) -> Self {
        self.headers.entity_tag = Some(EntityTag::of(tag.to_owned()));
        self
    }

    #[must_use]
    pub fn with_last_modified(mut self, date: &str) -> Self {
        self.headers.last_modified = Some(LastModified::of(date.to_owned()));
        self
    }

    #[must_use]
    pub fn with_retry_after(mut self, wait: &str) -> Self {
        self.headers.retry_after = Some(RetryAfter::of(wait.to_owned()));
        self
    }

    #[must_use]
    pub fn trickling(mut self) -> Self {
        self.shape = Shape::Trickling;
        self
    }

    #[must_use]
    pub fn slowing(mut self) -> Self {
        self.shape = Shape::Slow;
        self
    }

    #[must_use]
    pub fn stopping(mut self, stop: Arc<AtomicBool>) -> Self {
        self.shape = Shape::Stopping(stop);
        self
    }

    #[must_use]
    pub fn endless(mut self) -> Self {
        self.shape = Shape::Endless;
        self
    }

    #[must_use]
    pub fn broken(mut self) -> Self {
        self.shape = Shape::Broken;
        self
    }

    #[must_use]
    pub fn with_content_length(mut self, length: u64) -> Self {
        self.headers.content_length = Some(length);
        self
    }

    #[must_use]
    pub fn received_at(mut self, received: SystemTime) -> Self {
        self.received = received;
        self
    }

    fn reader(&self) -> Box<dyn Read> {
        match &self.shape {
            Shape::Whole => Box::new(Cursor::new(self.body.clone())),
            Shape::Trickling => Box::new(Trickle),
            Shape::Slow => Box::new(Slow),
            Shape::Stopping(stop) => Box::new(Stopping {
                body: Cursor::new(self.body.clone()),
                stop: Arc::clone(stop),
            }),
            Shape::Endless => Box::new(Cursor::new(self.body.clone()).chain(io::repeat(b'x'))),
            Shape::Broken => Box::new(Cursor::new(self.body.clone()).chain(Broken)),
        }
    }
}

#[derive(Clone)]
struct ServedPage {
    text: String,
    matched: Matched,
    answer: Answer,
}

#[derive(Clone, Default)]
enum Missing {
    #[default]
    NotFound,
    Failing(String),
}

struct AskedPage {
    address: String,
    headers: Vec<Header>,
    at: Instant,
}

type RequestObserver = Arc<dyn Fn(&str, &[Header]) + Send + Sync>;

#[derive(Default)]
struct Served {
    pages: Vec<ServedPage>,
    missing: Missing,
    asked: Vec<AskedPage>,
    doorbell: Option<Doorbell>,
}

#[derive(Clone, Default)]
pub struct ServedPages {
    shared: Arc<Mutex<Served>>,
    observer: Option<RequestObserver>,
    clock: Clock,
}

impl ServedPages {
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn serve(&self, address: &str, page: Page) {
        self.insert(address, Matched::Whole, Answer::Page(page));
    }

    pub fn serve_containing(&self, fragment: &str, page: Page) {
        self.insert(fragment, Matched::Part, Answer::Page(page));
    }

    pub fn panics_on(&self, fragment: &str) {
        self.insert(fragment, Matched::Part, Answer::Panic);
    }

    pub fn ring_when_asked(&self, doorbell: Doorbell) {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .doorbell = Some(doorbell);
    }

    pub fn failing_missing(&self, reason: &str) {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .missing = Missing::Failing(reason.to_owned());
    }

    #[must_use]
    pub fn on_request(
        mut self,
        observer: impl Fn(&str, &[Header]) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_held_elsewhere(&self) -> bool {
        Arc::strong_count(&self.shared) > 1
    }

    #[must_use]
    pub fn asked(&self) -> Vec<(String, Vec<Header>)> {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .asked
            .iter()
            .map(|asked| (asked.address.clone(), asked.headers.clone()))
            .collect()
    }

    #[must_use]
    pub fn asked_at(&self) -> Vec<(String, Instant)> {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .asked
            .iter()
            .map(|asked| (asked.address.clone(), asked.at))
            .collect()
    }

    fn insert(&self, text: &str, matched: Matched, answer: Answer) {
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(page) = shared
            .pages
            .iter_mut()
            .find(|page| page.matched == matched && page.text == text)
        {
            page.answer = answer;
        } else {
            shared.pages.push(ServedPage {
                text: text.to_owned(),
                matched,
                answer,
            });
        }
    }

    fn page_for(shared: &Served, address: &str) -> Result<Page, Unreached> {
        let served = shared.pages.iter().find(|page| match page.matched {
            Matched::Whole => address == page.text,
            Matched::Part => address.contains(&page.text),
        });
        match served {
            Some(served) => match &served.answer {
                Answer::Page(page) => Ok(page.clone()),
                Answer::Panic => unreachable!("the fetch gave up"),
            },
            None => match &shared.missing {
                Missing::NotFound => Ok(Page::empty(NOT_FOUND)),
                Missing::Failing(reason) => Err(Unreached::Said(Message::new(reason.clone()))),
            },
        }
    }
}

impl Exchange for ServedPages {
    fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, Unreached> {
        let address = outgoing.address().text().to_owned();
        let headers = outgoing.headers().to_vec();
        if let Some(observer) = &self.observer {
            observer(&address, &headers);
        }
        let mut final_address = address;
        let mut page = {
            let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            shared.asked.push(AskedPage {
                address: final_address.clone(),
                headers: headers.clone(),
                at: self.clock.now().instant,
            });
            if let Some(doorbell) = &shared.doorbell {
                doorbell.ring();
            }
            Self::page_for(&shared, &final_address)?
        };
        for _ in 0..REDIRECT_LIMIT {
            let Some(destination) = page.redirect.clone() else {
                break;
            };
            final_address = destination;
            let shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            page = Self::page_for(&shared, &final_address)?;
        }
        if page.redirect.is_some() {
            return Err(Unreached::Said(Message::new(
                "the fake redirected too many times",
            )));
        }
        let received = page.received;
        let is_not_modified = answers_not_modified(&page, &headers, received);
        let status = if is_not_modified {
            NOT_MODIFIED
        } else {
            page.status
        };
        let body: Box<dyn Read> = if is_not_modified {
            Box::new(io::empty())
        } else {
            page.reader()
        };
        Ok(Incoming::new(
            status,
            final_address,
            received,
            page.headers,
            body,
        ))
    }
}

fn answers_not_modified(page: &Page, headers: &[Header], received: SystemTime) -> bool {
    if let Some(tag) = page.headers.entity_tag.as_ref()
        && headers
            .iter()
            .any(|header| matches!(header, Header::IfNoneMatch(asked) if asked == tag))
    {
        return true;
    }
    let Some(page_date) = page.headers.last_modified.as_ref() else {
        return false;
    };
    let Some(asked_date) = headers.iter().find_map(|header| match header {
        Header::IfModifiedSince(asked) => Some(asked),
        Header::AcceptRdapJson | Header::IfNoneMatch(_) => None,
    }) else {
        return false;
    };
    page_date.is_no_later_than(asked_date, received)
}

struct Trickle;

impl Read for Trickle {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        crate::service::waiting_outside(|| thread::sleep(Duration::from_millis(1)));
        Ok(bytes.first_mut().map_or(0, |first| {
            *first = b'[';
            1
        }))
    }
}

struct Slow;

impl Read for Slow {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        crate::service::waiting_outside(|| thread::sleep(Duration::from_millis(200)));
        Ok(bytes.first_mut().map_or(0, |first| {
            *first = b'[';
            1
        }))
    }
}

struct Stopping {
    body: Cursor<Vec<u8>>,
    stop: Arc<AtomicBool>,
}

impl Read for Stopping {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stop.store(true, Ordering::Release);
        self.body.read(bytes)
    }
}

struct Broken;

impl Read for Broken {
    fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::ConnectionReset))
    }
}

#[must_use]
pub const fn standard() -> Npcap {
    Npcap {
        version: NpcapVersion::MINIMUM,
        access: CaptureAccess::StandardUser,
    }
}

pub fn outdated_npcap(major: u16, minor: u16) -> Result<Npcap, NpcapProblem> {
    NpcapInstall {
        is_service_registered: true,
        is_admin_only: false,
        library_version: Some(format!(
            "Npcap version {major}.{minor}, based on libpcap version 1.10.6"
        )),
    }
    .check()
}

#[must_use]
pub fn approved(target: Target) -> Vec<Approved> {
    let locations = Locations::built_in();
    let confirmations = [target.clone()];
    hiding::approve(vec![target.clone()], &[], &locations)
        .or_else(|_| hiding::approve(vec![target], &confirmations, &locations))
        .unwrap_or_default()
}

#[must_use]
pub fn adapter(name: &str, description: &str, address: Ipv4Addr) -> Adapter {
    let network = AddressBlock::new(address, PREFIX_LENGTH).unwrap_or(AddressBlock::MULTICAST);
    Adapter {
        name: name.to_owned(),
        description: description.to_owned(),
        addresses: vec![InterfaceAddress { address, network }],
    }
}

#[must_use]
pub fn wi_fi() -> Adapter {
    adapter(
        &format!("\\Device\\NPF_{WI_FI_ID}"),
        WI_FI_DESCRIPTION,
        THIS_COMPUTER,
    )
}

#[must_use]
pub fn hotspot() -> Adapter {
    adapter(
        &format!("\\Device\\NPF_{HOTSPOT_ID}"),
        "Microsoft Wi-Fi Direct Virtual Adapter #2",
        HOTSPOT,
    )
}

#[derive(Clone, Default)]
pub enum Opening {
    #[default]
    Holds,
    Delivers(Vec<CaptureEvent>),
    Replays {
        first: Vec<CaptureEvent>,
        later: Vec<CaptureEvent>,
    },
    DeliversWhen(Arc<Mutex<Receiver<()>>>, Vec<CaptureEvent>),
    Fails(CaptureFailure),
    Lists(Vec<Adapter>),
    Panics,
}

pub struct Shared {
    pub adapters: Mutex<Result<Vec<Adapter>, ListFailure>>,
    pub watch: Mutex<Option<Sink<()>>>,
    pub captures: Mutex<Vec<Sink<CaptureEvent>>>,
    endings: Endings,
    pub refusal: Mutex<Option<Unopened>>,
    pub detection: Mutex<Option<Result<Npcap, NpcapProblem>>>,
    pub failures: Mutex<Vec<Sink<Cause>>>,
    pub opened: Mutex<Vec<CaptureAdapter>>,
    pub opened_mirroring: Mutex<Vec<Mirroring>>,
    pub probe: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub registrations: AtomicU32,
    pub processes: Mutex<Result<Reading, Message>>,
    pub process_reads: AtomicU32,
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            adapters: Mutex::new(Ok(Vec::new())),
            watch: Mutex::new(None),
            captures: Mutex::new(Vec::new()),
            endings: Endings::default(),
            refusal: Mutex::new(None),
            detection: Mutex::new(None),
            failures: Mutex::new(Vec::new()),
            opened: Mutex::new(Vec::new()),
            opened_mirroring: Mutex::new(Vec::new()),
            probe: Mutex::new(None),
            registrations: AtomicU32::new(0),
            processes: Mutex::new(Ok(Reading::default())),
            process_reads: AtomicU32::new(0),
        }
    }
}

#[derive(Default)]
struct Endings(Mutex<Vec<Option<Sink<CaptureEvent>>>>);

impl Endings {
    fn push(&self, unended: Option<Sink<CaptureEvent>>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(unended);
    }

    fn take(&self, index: usize) -> Option<Sink<CaptureEvent>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(index)
            .and_then(Option::take)
    }
}

impl Drop for Endings {
    fn drop(&mut self) {
        let unended = self.0.get_mut().unwrap_or_else(PoisonError::into_inner);
        for events in unended.drain(..).flatten() {
            events.has_delivered(CaptureEvent::Ended(CaptureEnd::Stopped));
        }
    }
}

#[derive(Clone)]
pub struct TestCapture {
    pub npcap: Option<Result<Npcap, NpcapProblem>>,
    pub internet_address: Option<IpAddr>,
    pub is_watching: bool,
    pub opening: Opening,
    pub gate: Option<Arc<Mutex<Receiver<()>>>>,
    pub opening_gate: Option<Arc<Mutex<Receiver<()>>>>,
    pub opening_reporter: Option<Arc<Mutex<Sender<()>>>>,
    pub panics_on_list: Option<u32>,
    pub should_panic_on_detection: bool,
    pub touched: Arc<AtomicBool>,
    pub lists: Arc<AtomicU32>,
    pub doorbell: Option<Doorbell>,
    pub shared: Arc<Shared>,
}

impl Default for TestCapture {
    fn default() -> Self {
        Self {
            npcap: Some(Ok(standard())),
            internet_address: Some(IpAddr::V4(THIS_COMPUTER)),
            is_watching: true,
            opening: Opening::default(),
            gate: None,
            opening_gate: None,
            opening_reporter: None,
            panics_on_list: None,
            should_panic_on_detection: false,
            touched: Arc::default(),
            lists: Arc::default(),
            doorbell: None,
            shared: Arc::default(),
        }
    }
}

impl TestCapture {
    #[must_use]
    pub fn with(adapters: Vec<Adapter>, opening: Opening) -> Self {
        Self {
            opening,
            shared: Arc::new(Shared {
                adapters: Mutex::new(Ok(adapters)),
                ..Shared::default()
            }),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn unchecked(mut self) -> Self {
        self.npcap = None;
        self
    }

    #[must_use]
    pub fn refusing(mut self, problem: NpcapProblem) -> Self {
        self.npcap = Some(Err(problem));
        self
    }

    #[must_use]
    pub fn opened() -> Self {
        Self::with(vec![wi_fi()], Opening::Holds)
    }

    #[must_use]
    pub fn delivering(datagrams: Vec<Datagram>) -> Self {
        Self::with(
            vec![wi_fi()],
            Opening::Delivers(datagrams.into_iter().map(CaptureEvent::Datagram).collect()),
        )
    }

    #[must_use]
    pub fn panicking() -> Self {
        Self {
            opening: Opening::Panics,
            ..Self::opened()
        }
    }

    #[must_use]
    pub fn with_spawn_failure(reason: &str) -> Self {
        let capture = Self::opened();
        *capture
            .shared
            .refusal
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Unopened::Thread(Message::new(reason)));
        capture
    }

    pub fn change_adapters(&self, adapters: Vec<Adapter>) {
        *self
            .shared
            .adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Ok(adapters);
        if let Some(watch) = self
            .shared
            .watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            watch.has_delivered(());
        }
    }

    pub fn set_adapters(&self, adapters: Vec<Adapter>) {
        *self
            .shared
            .adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Ok(adapters);
    }

    pub fn change_detection(&self, detection: Result<Npcap, NpcapProblem>) {
        *self
            .shared
            .detection
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(detection);
    }

    pub fn refuse_opens(&self, refusal: Option<Unopened>) {
        *self
            .shared
            .refusal
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = refusal;
    }

    pub fn probe_listings(&self, probe: impl Fn() + Send + Sync + 'static) {
        *self
            .shared
            .probe
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(probe));
    }

    pub fn has_failed_watch(&self, cause: Cause) -> bool {
        self.shared
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .first()
            .is_some_and(|failures| failures.has_delivered(cause))
    }

    #[must_use]
    pub fn watch_count(&self) -> u32 {
        self.shared.registrations.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn opened_mirroring(&self) -> Vec<Mirroring> {
        self.shared
            .opened_mirroring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn opened_adapters(&self) -> Vec<CaptureAdapter> {
        self.shared
            .opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn plug(&self) {
        self.change_adapters(vec![wi_fi()]);
    }

    pub fn unplug(&self) {
        self.change_adapters(Vec::new());
    }

    pub fn has_delivered_to_latest(&self, event: CaptureEvent) -> bool {
        self.shared
            .captures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .is_some_and(|events| events.has_delivered(event))
    }

    pub fn has_delivered(&self, index: usize, event: CaptureEvent) -> bool {
        self.shared
            .captures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(index)
            .is_some_and(|events| events.has_delivered(event))
    }

    #[must_use]
    pub fn has_ended(&self, index: usize, end: CaptureEnd) -> bool {
        self.shared
            .endings
            .take(index)
            .is_some_and(|events| events.has_delivered(CaptureEvent::Ended(end)))
    }

    #[must_use]
    pub fn open_count(&self) -> usize {
        self.shared
            .captures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    #[must_use]
    pub fn listing_count(&self) -> u32 {
        self.lists.load(Ordering::Acquire)
    }
}

fn change_adapters(shared: &Shared, adapters: Vec<Adapter>) {
    *shared
        .adapters
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Ok(adapters);
    if let Some(watch) = shared
        .watch
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
    {
        watch.has_delivered(());
    }
}

impl CaptureSystem for TestCapture {
    fn read_processes(&self) -> Result<Reading, Message> {
        self.shared.process_reads.fetch_add(1, Ordering::AcqRel);
        self.shared
            .processes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
        self.touched.store(true, Ordering::Release);
        if let Some(gate) = &self.gate {
            let _ = crate::service::waiting_outside(|| {
                gate.lock().unwrap_or_else(PoisonError::into_inner).recv()
            });
        }
        assert!(
            !self.should_panic_on_detection,
            "this PC's Npcap check fails"
        );
        let changed = *self
            .shared
            .detection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        changed.or(self.npcap).unwrap_or(Err(NpcapProblem::Missing))
    }

    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
        let call = self.lists.fetch_add(1, Ordering::AcqRel);
        let is_panicking = self.panics_on_list == Some(call);
        assert!(!is_panicking, "the adapter list can't be read");
        let probe = self
            .shared
            .probe
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(probe) = probe {
            probe();
        }
        let adapters = self
            .shared
            .adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(doorbell) = &self.doorbell {
            doorbell.ring();
        }
        adapters
    }

    fn internet_address(&self) -> Option<IpAddr> {
        self.internet_address
    }

    fn watch_addresses(&self, changes: Sink<()>, failures: Sink<Cause>) -> Option<Box<dyn Send>> {
        self.shared.registrations.fetch_add(1, Ordering::AcqRel);
        self.shared
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(failures);
        if !self.is_watching {
            return None;
        }
        *self
            .shared
            .watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(changes.clone());
        changes.has_delivered(());
        Some(Box::new(DropGuard::new(
            Arc::downgrade(&self.shared),
            |shared: Weak<Shared>| {
                if let Some(shared) = shared.upgrade() {
                    *shared.watch.lock().unwrap_or_else(PoisonError::into_inner) = None;
                }
            },
        )))
    }

    fn open(
        &self,
        adapter: &CaptureAdapter,
        mirroring: Mirroring,
        events: Sink<CaptureEvent>,
        _special: Arc<Registry>,
    ) -> Result<(), Unopened> {
        if let Some(reporter) = &self.opening_reporter {
            let _ = reporter
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .send(());
        }
        if let Some(gate) = &self.opening_gate {
            let _ = crate::service::waiting_outside(|| {
                gate.lock().unwrap_or_else(PoisonError::into_inner).recv()
            });
        }
        if let Some(reason) = self
            .shared
            .refusal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Err(reason);
        }
        let is_asked_to_panic = matches!(self.opening, Opening::Panics);
        assert!(!is_asked_to_panic, "the capture can't open");
        let is_first = {
            let mut captures = self
                .shared
                .captures
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            captures.push(events.clone());
            captures.len() == 1
        };
        self.shared
            .opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(adapter.clone());
        self.shared
            .opened_mirroring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(mirroring);
        if let Some(doorbell) = &self.doorbell {
            doorbell.ring();
        }
        let is_ended = match self.opening.clone() {
            Opening::Holds | Opening::Panics => false,
            Opening::Delivers(delivered) => {
                deliver(&events, delivered);
                false
            }
            Opening::Replays { first, later } => {
                deliver(&events, if is_first { first } else { later });
                false
            }
            Opening::DeliversWhen(release, delivered) => {
                let gated = events.clone();
                later(move || {
                    let _ = release
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .recv();
                    deliver(&gated, delivered);
                })?;
                false
            }
            Opening::Fails(failure) => {
                events.has_delivered(CaptureEvent::Ended(CaptureEnd::Failed(failure)));
                true
            }
            Opening::Lists(adapters) => {
                change_adapters(&self.shared, adapters);
                false
            }
        };
        self.shared.endings.push((!is_ended).then_some(events));
        Ok(())
    }
}

fn deliver(events: &Sink<CaptureEvent>, delivered: Vec<CaptureEvent>) {
    for event in delivered {
        events.has_delivered(event);
    }
}

fn later(work: impl FnOnce() + Send + 'static) -> Result<(), Unopened> {
    thread::Builder::new()
        .name("test-capture".to_owned())
        .spawn(work)
        .map(drop)
        .map_err(|error| Unopened::Thread(Message::new(error.to_string())))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Arc;
    use std::sync::mpsc::{self, Receiver, TryRecvError};
    use std::time::Duration;

    use super::{
        Opening, PATIENCE, Page, ServedPages, TestCapture, adapter, fixtures, standard, wi_fi,
    };
    use crate::adapter::CaptureAdapter;
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, NpcapError, Unopened};
    use crate::capturing::CaptureSystem;
    use crate::datagram::Datagram;
    use crate::http::{
        Accept, Ceiling, Conditional, FetchError, Fetched, Http, HttpsAddress, Request, Unreached,
        Validators,
    };
    use crate::message::Message;
    use crate::mirroring::Mirroring;
    use crate::service::Sink;
    use crate::special::Registry;

    const OTHER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
    const PAGE: &str = "https://example.com/page";
    const OTHER_PAGE: &str = "https://example.com/other";
    const DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
    const LATER_DATE: &str = "Mon, 07 Nov 1994 08:49:37 GMT";
    const EARLIER_DATE: &str = "Sat, 05 Nov 1994 08:49:37 GMT";

    fn capture() -> CaptureAdapter {
        let adapter = wi_fi();
        CaptureAdapter {
            name: adapter.name,
            description: adapter.description,
            network: AddressBlock::new(super::THIS_COMPUTER, 24).expect("a block"),
            origin: crate::adapter::Origin::ThisComputer,
        }
    }

    fn datagram(remote: Ipv4Addr) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram::sample(remote.into()))
    }

    fn opened(computer: &TestCapture) -> (Receiver<CaptureEvent>, Sink<CaptureEvent>) {
        let (events, heard) = mpsc::channel();
        let sink = Sink::new(move |event| events.send(event).is_ok());
        assert_eq!(
            computer.open(
                &capture(),
                Mirroring::Off,
                sink.clone(),
                Arc::new(Registry::built_in())
            ),
            Ok(())
        );
        (heard, sink)
    }

    #[test]
    fn sends_the_first_address_reading_when_the_watch_registers() {
        let computer = TestCapture::opened();
        let (rings, heard) = mpsc::channel();
        let watch = computer.watch_addresses(
            Sink::new(move |()| rings.send(()).is_ok()),
            Sink::new(|_| true),
        );
        assert_eq!(watch.as_ref().map(drop), Some(()));
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
    }

    #[test]
    fn says_when_windows_will_not_report_address_changes() {
        let computer = TestCapture {
            is_watching: false,
            ..TestCapture::opened()
        };
        assert_eq!(
            computer
                .watch_addresses(Sink::new(|()| true), Sink::new(|_| true))
                .map(drop),
            None
        );
    }

    #[test]
    fn ends_every_capture_with_exactly_one_ended() {
        let computer = TestCapture::opened();
        let (heard, _sink) = opened(&computer);
        assert_eq!(computer.open_count(), 1);
        assert!(computer.has_ended(0, CaptureEnd::Stopped));
        assert_eq!(
            heard.try_recv(),
            Ok(CaptureEvent::Ended(CaptureEnd::Stopped))
        );
        assert!(!computer.has_ended(0, CaptureEnd::Stopped));
        assert_eq!(heard.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn queues_its_scripted_events_before_open_returns() {
        let computer = TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(vec![datagram(OTHER), datagram(super::THIS_COMPUTER)]),
        );
        let (heard, _sink) = opened(&computer);
        assert_eq!(heard.try_recv(), Ok(datagram(OTHER)));
        assert_eq!(heard.try_recv(), Ok(datagram(super::THIS_COMPUTER)));
        assert_eq!(heard.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn ends_a_capture_when_the_service_drops_it() {
        let computer = TestCapture::opened();
        let (heard, sink) = opened(&computer);
        drop(sink);
        drop(computer);
        assert_eq!(
            heard.try_recv(),
            Ok(CaptureEvent::Ended(CaptureEnd::Stopped))
        );
    }

    #[test]
    fn reports_a_refused_adapter_through_ended_failed() {
        let computer = TestCapture::with(
            vec![wi_fi()],
            Opening::Fails(CaptureFailure::Npcap(NpcapError::Said(Message::new(
                "the adapter is gone",
            )))),
        );
        let (heard, _sink) = opened(&computer);
        assert_eq!(
            heard.try_recv(),
            Ok(CaptureEvent::Ended(CaptureEnd::Failed(
                CaptureFailure::Npcap(NpcapError::Said(Message::new("the adapter is gone")))
            )))
        );
    }

    #[test]
    fn fails_open_only_when_the_capture_thread_cannot_spawn() {
        let computer = TestCapture::with_spawn_failure("no thread");
        assert_eq!(
            computer.open(
                &capture(),
                Mirroring::Off,
                Sink::new(|_| true),
                Arc::new(Registry::built_in())
            ),
            Err(Unopened::Thread(Message::new("no thread")))
        );
        assert_eq!(computer.open_count(), 0);
    }

    #[test]
    fn panics_when_the_test_asks_for_a_capture_service_that_dies() {
        let computer = TestCapture {
            opening: Opening::Panics,
            ..TestCapture::opened()
        };
        let died = catch_unwind(AssertUnwindSafe(|| {
            let _ = computer.open(
                &capture(),
                Mirroring::Off,
                Sink::new(|_| true),
                Arc::new(Registry::built_in()),
            );
        }));
        died.expect_err("the test capture panics as asked");
    }

    #[test]
    fn holds_its_events_until_the_test_releases_them() {
        let (release, gate) = mpsc::channel();
        let computer = TestCapture::with(
            vec![wi_fi()],
            Opening::DeliversWhen(Arc::new(std::sync::Mutex::new(gate)), vec![datagram(OTHER)]),
        );
        let (heard, _sink) = opened(&computer);
        assert_eq!(heard.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(release.send(()), Ok(()));
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(datagram(OTHER)));
    }

    #[test]
    fn lists_the_adapters_again_after_a_change_and_rings_the_watch() {
        let computer = TestCapture::opened();
        let (rings, heard) = mpsc::channel();
        let watch = computer.watch_addresses(
            Sink::new(move |()| rings.send(()).is_ok()),
            Sink::new(|_| true),
        );
        assert_eq!(watch.as_ref().map(drop), Some(()));
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
        assert_eq!(computer.listing_count(), 0);
        computer.change_adapters(vec![adapter("\\Device\\NPF_OTHER", "Other adapter", OTHER)]);
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
        assert_eq!(
            computer.list_adapters().expect("the adapters list"),
            vec![adapter("\\Device\\NPF_OTHER", "Other adapter", OTHER)]
        );
        assert_eq!(computer.listing_count(), 1);
    }

    #[test]
    fn stops_ringing_a_watch_after_its_guard_is_dropped() {
        let computer = TestCapture::opened();
        let (rings, heard) = mpsc::channel();
        let sink = Sink::new(move |()| rings.send(()).is_ok());
        let watch = computer.watch_addresses(sink.clone(), Sink::new(|_| true));
        assert_eq!(watch.as_ref().map(drop), Some(()));
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
        drop(watch);
        computer.change_adapters(vec![adapter("\\Device\\NPF_OTHER", "Other adapter", OTHER)]);
        assert_eq!(heard.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn lists_the_adapters_a_capture_announces_at_once() {
        let other = vec![adapter("\\Device\\NPF_OTHER", "Other adapter", OTHER)];
        let computer = TestCapture::with(vec![wi_fi()], Opening::Lists(other.clone()));
        let (rings, heard) = mpsc::channel();
        let watch = computer.watch_addresses(
            Sink::new(move |()| rings.send(()).is_ok()),
            Sink::new(|_| true),
        );
        assert_eq!(watch.as_ref().map(drop), Some(()));
        assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
        assert_eq!(
            computer.open(
                &capture(),
                Mirroring::Off,
                Sink::new(|_| true),
                Arc::new(Registry::built_in())
            ),
            Ok(())
        );
        assert_eq!(heard.try_recv(), Ok(()));
        assert_eq!(computer.list_adapters().expect("the adapters list"), other);
    }

    #[test]
    fn says_which_npcap_it_has_and_which_address_is_the_internet() {
        let computer = TestCapture::opened();
        assert_eq!(computer.detect_npcap(), Ok(standard()));
        assert!(computer.touched.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(
            computer.internet_address(),
            Some(std::net::IpAddr::V4(super::THIS_COMPUTER))
        );
        assert_eq!(computer.list_adapters(), Ok(vec![wi_fi()]));
        assert!(!computer.has_delivered(0, datagram(OTHER)));
    }

    #[test]
    fn opens_every_saved_database_fixture_as_its_own_format() {
        use crate::location::{Cities, MaxMindDatabase, MaxMindLayout};

        MaxMindDatabase::open(fixtures::COUNTRIES.to_vec(), MaxMindLayout::Countries)
            .expect("the countries fixture opens");
        MaxMindDatabase::open(fixtures::NETWORKS.to_vec(), MaxMindLayout::Networks)
            .expect("the networks fixture opens");
        for cities in [
            fixtures::CITIES,
            fixtures::CITIES_CITY_ONLY,
            fixtures::CITIES_NAMELESS,
            fixtures::CITIES_ATLAS,
        ] {
            Cities::open(cities.to_vec()).expect("the cities fixture opens");
        }
    }

    fn fetch(
        pages: &ServedPages,
        text: &str,
        validators: Option<&Validators>,
    ) -> (Result<Fetched, FetchError>, Vec<u8>) {
        let address = HttpsAddress::parse(text).expect("the test address is HTTPS");
        let conditional = match validators {
            Some(validators) => Conditional::IfChanged(validators),
            None => Conditional::Unconditional,
        };
        let mut saved = Vec::new();
        let result = Http::new(Box::new(pages.clone())).fetch(
            &Request {
                address: &address,
                conditional,
                ceiling: Ceiling(u64::MAX),
                accept: Accept::Anything,
                budget: Duration::from_secs(30),
                stop: None,
            },
            &mut saved,
        );
        (result, saved)
    }

    #[test]
    fn serves_a_page_by_its_whole_address_or_a_part_of_it() {
        let pages = ServedPages::default();
        pages.serve(
            PAGE,
            Page::answering(200, b"exact").with_entity_tag("\"exact\""),
        );
        pages.serve_containing("/part", Page::answering(200, b"partial"));
        let (result, body) = fetch(&pages, PAGE, None);
        assert_eq!(
            result,
            Ok(Fetched::Changed {
                validators: Validators::parse(Some("\"exact\"".to_owned()), None),
            })
        );
        assert_eq!(body, b"exact");
        let (result, body) = fetch(&pages, "https://example.com/a/part", None);
        assert_eq!(
            result,
            Ok(Fetched::Changed {
                validators: Validators::default(),
            })
        );
        assert_eq!(body, b"partial");
        assert_eq!(pages.asked().len(), 2);
    }

    #[test]
    fn answers_404_unless_the_test_says_a_missing_page_is_a_failure() {
        let pages = ServedPages::default();
        assert_eq!(
            fetch(&pages, PAGE, None).0,
            Err(FetchError::Status {
                code: 404,
                wait: None,
            })
        );
        pages.failing_missing("no such page in the fake");
        assert_eq!(
            fetch(&pages, PAGE, None).0,
            Err(FetchError::Unreachable(Unreached::Said(Message::new(
                "no such page in the fake"
            ))))
        );
    }

    #[test]
    fn answers_not_modified_for_a_matching_entity_tag_or_a_later_date() {
        let pages = ServedPages::default();
        pages.serve(
            PAGE,
            Page::answering(200, b"list")
                .with_entity_tag("\"tag\"")
                .with_last_modified(DATE),
        );
        let tag = Validators::parse(Some("\"tag\"".to_owned()), None);
        assert_eq!(fetch(&pages, PAGE, Some(&tag)).0, Ok(Fetched::Unchanged));
        let later = Validators::parse(None, Some(LATER_DATE.to_owned()));
        assert_eq!(fetch(&pages, PAGE, Some(&later)).0, Ok(Fetched::Unchanged));
        let earlier = Validators::parse(None, Some(EARLIER_DATE.to_owned()));
        let (result, body) = fetch(&pages, PAGE, Some(&earlier));
        assert!(matches!(result, Ok(Fetched::Changed { .. })));
        assert_eq!(body, b"list");
        let unreadable = Validators::parse(None, Some("not a date".to_owned()));
        let (result, body) = fetch(&pages, PAGE, Some(&unreadable));
        assert!(matches!(result, Ok(Fetched::Changed { .. })));
        assert_eq!(body, b"list");
    }

    #[test]
    fn follows_a_redirect_to_the_page_and_address_it_names() {
        let pages = ServedPages::default();
        pages.serve("https://example.com/old", Page::redirecting(OTHER_PAGE));
        pages.serve(OTHER_PAGE, Page::answering(200, b"new"));
        let (result, body) = fetch(&pages, "https://example.com/old", None);
        assert_eq!(
            result,
            Ok(Fetched::Changed {
                validators: Validators::default(),
            })
        );
        assert_eq!(body, b"new");
        assert_eq!(
            pages.asked(),
            [("https://example.com/old".to_owned(), Vec::new())]
        );
        pages.serve(
            "https://example.com/insecure",
            Page::redirecting("http://example.com/new"),
        );
        assert_eq!(
            fetch(&pages, "https://example.com/insecure", None).0,
            Err(FetchError::LeftHttps(Message::new(
                "http://example.com/new"
            )))
        );
        pages.serve(
            "https://example.com/loop-one",
            Page::redirecting("https://example.com/loop-two"),
        );
        pages.serve(
            "https://example.com/loop-two",
            Page::redirecting("https://example.com/loop-one"),
        );
        assert_eq!(
            fetch(&pages, "https://example.com/loop-one", None).0,
            Err(FetchError::Unreachable(Unreached::Said(Message::new(
                "the fake redirected too many times"
            ))))
        );
    }

    #[test]
    fn sends_the_retry_after_a_page_names() {
        let pages = ServedPages::default();
        pages.serve(PAGE, Page::answering(503, b"").with_retry_after("90"));
        assert_eq!(
            fetch(&pages, PAGE, None).0,
            Err(FetchError::Status {
                code: 503,
                wait: Some(Duration::from_secs(90)),
            })
        );
    }
}
