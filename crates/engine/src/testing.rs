pub mod recording_text;
mod sentences;
mod source;
mod wait;

pub mod fixtures;

#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, VecDeque};
use std::fmt::{Debug, Formatter};
use std::io::{self, Cursor, Read};
use std::mem::DropGuard;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use std::{env, fs, process};
use std::{fmt, str};

#[cfg(test)]
use proptest::test_runner::{Config, RngSeed};

#[cfg(test)]
use self::fixtures::{CLOUDFLARE, CLOUDFLARE_NONE, CLOUDFLARE_ONE_NETWORK, COUNTRIES, NETWORKS};
use crate::adapter::{Adapter, CaptureAdapter, InterfaceAddress, Link, ListFailure, Medium};
use crate::analysis::NetworkOwners;
use crate::block::Subnet;
#[cfg(test)]
use crate::cache::Shelf;
use crate::capture::{Conclusion, Fault, Observation, Unopened};
use crate::capturing::{CaptureSystem, Feed, LoadedCapture, Subscription};
use crate::datagram::{Datagram, FrameReading, LinkLayer};
use crate::devices::{
    Hotspot, NeighbourRow, Neighbours, NoNeighbours, Reading as NeighbourReading,
};
use crate::folders::{FolderError, Folders};
use crate::formats::{Locale, ScriptedLocale};
use crate::hiding::{self, Approved, Target};
#[cfg(test)]
use crate::http::TOO_MANY_REQUESTS;
use crate::http::{
    EntityTag, Exchange, Header, Headers, Incoming, LastModified, NOT_FOUND, Outgoing, RetryAfter,
    Unreached,
};
use crate::json::{self, Json};
use crate::line::{Pinger, Reply};
#[cfg(test)]
use crate::lists::catalogue::{self, CATALOGUE};
#[cfg(test)]
use crate::lists::ip_types::{self, Hostname, LookupAnswers, Registered};
use crate::lists::{Hasher, KnownDigests};
use crate::local_time::{NoZoneClock, ZoneClock};
use crate::location::Locations;
use crate::lock::Recovered as _;
use crate::lookups::{LookupSystem, ScriptedSystem};
use crate::message::Message;
use crate::mirroring::Mirroring;
#[cfg(test)]
use crate::network::ScriptedNetwork;
use crate::network::{Network, Unplugged};
use crate::npcap::{CaptureAccess, Defect, Npcap, NpcapInstall, Version};
use crate::processes::Reading;
use crate::service::Doorbell;
use crate::service::{Cause, Clock, Moment, Sink, StartError, Stepping};
use crate::session::{Numbers, Owner, Owners};
use crate::sniffer::{Need, Parts, Readiness, Sniffer};
use crate::special::Registry;
#[cfg(test)]
use crate::storage::File;
use crate::storage::{Command as StorageCommand, PeerSummary, Problem, StorageReply};
use crate::time;
use crate::uplink::{NoSurvey, Survey, Uplink};

pub use crate::connectivity::Reach;
pub use crate::service::waiting_outside;
pub use crate::sizes::Sizes;
pub use crate::sniffer::waiting_for;
pub use sentences::sentences;
pub use source::{SourceFile, source_files};
pub use wait::{PATIENCE, Rings, has_rung, has_rung_already, settle, until};

pub const SECONDS_PER_DAY: i64 = time::SECONDS_PER_DAY;

const PREFIX_LENGTH: u8 = 24;
const REDIRECT_LIMIT: usize = 8;
const REDIRECT_STATUS: u16 = 302;
const NOT_MODIFIED: u16 = 304;

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

pub const STEADY_DELAY: Duration = Duration::from_millis(14);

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

#[cfg(test)]
pub(crate) const IANA: &[u8] = b"Address Block,Globally Reachable\n10.0.0.0/8,False\n";
#[cfg(test)]
pub(crate) const IANA_V6: &[u8] = b"Address Block,Globally Reachable\n2001:db8::/32,False\n";
#[cfg(test)]
pub(crate) const MULLVAD: &[u8] = br#"[{"ipv4_addr_in":"45.142.26.2"}]"#;
#[cfg(test)]
pub(crate) const TAG: &str = "\"seven\"";

#[derive(Clone)]
pub struct ManualClock {
    base: Moment,
    elapsed: Arc<Mutex<Duration>>,
    reads: Arc<AtomicU64>,
    stepping: Option<Arc<Stepping>>,
}

impl Debug for ManualClock {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManualClock")
            .finish_non_exhaustive()
    }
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

    #[must_use]
    pub fn starting_at(wall: SystemTime) -> Self {
        Self {
            base: moment_at(wall),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn at(&self, seconds: u64) -> Moment {
        let offset = Duration::from_secs(seconds);
        Moment {
            instant: self
                .base
                .instant
                .checked_add(offset)
                .unwrap_or(self.base.instant),
            wall: self.base.wall.checked_add(offset).unwrap_or(self.base.wall),
        }
    }

    pub fn advance(&self, by: Duration) {
        let mut elapsed = self.elapsed.lock().recovered();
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
    pub fn now(&self) -> Moment {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let elapsed = *self.elapsed.lock().recovered();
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

#[derive(Clone, Debug)]
pub struct Scratch(Arc<ScratchFolder>);

#[derive(Debug)]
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
        drop(fs::remove_dir_all(&folder));
        drop(fs::create_dir_all(&folder));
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
        drop(fs::remove_dir_all(&self.0));
    }
}

#[derive(Clone, Debug, Default)]
pub struct ScriptedNeighbours {
    readings: Arc<Mutex<VecDeque<NeighbourReading>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl ScriptedNeighbours {
    #[must_use]
    pub fn showing(rows: Vec<NeighbourRow>) -> Self {
        Self::answering(table_of(rows))
    }

    #[must_use]
    pub fn answering(reading: NeighbourReading) -> Self {
        Self {
            readings: Arc::new(Mutex::new(VecDeque::from([reading]))),
            asked: Arc::default(),
        }
    }

    pub fn show(&self, rows: Vec<NeighbourRow>) {
        *self.readings.lock().recovered() = VecDeque::from([table_of(rows)]);
    }

    #[must_use]
    pub fn then(self, rows: Vec<NeighbourRow>) -> Self {
        self.readings.lock().recovered().push_back(table_of(rows));
        self
    }

    #[must_use]
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().recovered().clone()
    }
}

impl Neighbours for ScriptedNeighbours {
    fn read(&self, adapter: &CaptureAdapter) -> NeighbourReading {
        self.asked.lock().recovered().push(adapter.name.clone());
        let mut readings = self.readings.lock().recovered();
        let reading = if readings.len() > 1 {
            readings.pop_front()
        } else {
            readings.front().cloned()
        };
        reading.unwrap_or_else(|| table_of(Vec::new()))
    }
}

#[derive(Clone, Debug, Default)]
pub struct ScriptedSurvey {
    uplink: Uplink,
}

impl ScriptedSurvey {
    #[must_use]
    pub fn showing(uplink: Uplink) -> Self {
        Self { uplink }
    }
}

impl Survey for ScriptedSurvey {
    fn read(&self) -> Uplink {
        self.uplink.clone()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asked {
    pub target: IpAddr,
    pub timeout: Duration,
    pub hop_limit: Option<u8>,
}

#[derive(Clone, Copy, Debug, Default)]
enum Unscripted {
    #[default]
    TimesOut,
    AnswersSteadily,
    Breaks,
}

#[derive(Debug, Default)]
struct Script {
    replies: VecDeque<Reply>,
    asked: Vec<Asked>,
}

#[derive(Debug)]
struct Hold {
    entered: Option<Sender<()>>,
    release: Receiver<()>,
}

#[derive(Clone, Debug, Default)]
pub struct ScriptedPinger {
    script: Arc<Mutex<Script>>,
    unscripted: Unscripted,
    hold: Option<Arc<Mutex<Hold>>>,
}

impl ScriptedPinger {
    #[must_use]
    pub fn replying(replies: impl IntoIterator<Item = Reply>) -> Self {
        Self {
            script: Arc::new(Mutex::new(Script {
                replies: replies.into_iter().collect(),
                asked: Vec::new(),
            })),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn steady() -> Self {
        Self {
            unscripted: Unscripted::AnswersSteadily,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn broken() -> Self {
        Self {
            unscripted: Unscripted::Breaks,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn held_until(self, release: Receiver<()>) -> Self {
        self.held(None, release)
    }

    #[must_use]
    pub fn held_telling(self, entered: Sender<()>, release: Receiver<()>) -> Self {
        self.held(Some(entered), release)
    }

    fn held(mut self, entered: Option<Sender<()>>, release: Receiver<()>) -> Self {
        self.hold = Some(Arc::new(Mutex::new(Hold { entered, release })));
        self
    }

    #[must_use]
    pub fn asked(&self) -> Vec<Asked> {
        self.script.lock().recovered().asked.clone()
    }
}

impl Pinger for ScriptedPinger {
    fn echo(&self, target: IpAddr, timeout: Duration, hop_limit: Option<u8>) -> Reply {
        if let Some(hold) = &self.hold {
            let held = hold.lock().recovered();
            if let Some(entered) = &held.entered {
                entered.send(()).unwrap_or_default();
            }
            waiting_outside(|| held.release.recv()).unwrap_or_default();
        }
        let mut script = self.script.lock().recovered();
        script.asked.push(Asked {
            target,
            timeout,
            hop_limit,
        });
        script
            .replies
            .pop_front()
            .unwrap_or_else(|| match self.unscripted {
                Unscripted::TimesOut => Reply::TimedOut,
                Unscripted::AnswersSteadily => reply_after(target, Some(STEADY_DELAY)),
                Unscripted::Breaks => {
                    gives_up_when(true, "the pinger broke");
                    Reply::TimedOut
                }
            })
    }
}

#[derive(Debug)]
pub struct ScriptedOwners {
    owner: fn(IpAddr) -> Owner,
    visits: AtomicUsize,
    held_at: usize,
    hold: Mutex<Option<Hold>>,
}

impl ScriptedOwners {
    #[must_use]
    pub fn answering(owner: fn(IpAddr) -> Owner) -> Self {
        Self {
            owner,
            visits: AtomicUsize::new(0),
            held_at: 0,
            hold: Mutex::new(None),
        }
    }

    #[must_use]
    pub fn held_until(self, visit: usize, release: Receiver<()>) -> Self {
        self.held(visit, None, release)
    }

    #[must_use]
    pub fn held_telling(self, entered: Sender<()>, release: Receiver<()>) -> Self {
        self.held(1, Some(entered), release)
    }

    fn held(mut self, visit: usize, entered: Option<Sender<()>>, release: Receiver<()>) -> Self {
        self.held_at = visit;
        self.hold = Mutex::new(Some(Hold { entered, release }));
        self
    }
}

impl Default for ScriptedOwners {
    fn default() -> Self {
        Self::answering(|_| Owner::Unlisted)
    }
}

impl Owners for ScriptedOwners {
    fn owner(&self, address: IpAddr) -> Owner {
        let visit = self.visits.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        if visit == self.held_at
            && let Some(hold) = self.hold.lock().recovered().take()
        {
            if let Some(entered) = hold.entered {
                entered.send(()).unwrap_or_default();
            }
            waiting_outside(|| hold.release.recv()).unwrap_or_default();
        }
        (self.owner)(address)
    }
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct ScriptedAnswers {
    pub(crate) hostname: ip_types::Answer<Hostname<'static>>,
    pub(crate) registered: ip_types::Answer<Box<Registered>>,
}

#[cfg(test)]
impl ScriptedAnswers {
    pub(crate) const SILENT: Self = Self {
        hostname: ip_types::Answer::Nothing,
        registered: ip_types::Answer::Nothing,
    };
}

#[cfg(test)]
impl LookupAnswers for ScriptedAnswers {
    fn hostname(&self, _address: IpAddr) -> ip_types::Answer<Hostname<'_>> {
        self.hostname
    }

    fn registered(&self, _address: IpAddr) -> ip_types::Answer<&Registered> {
        match &self.registered {
            ip_types::Answer::Waiting => ip_types::Answer::Waiting,
            ip_types::Answer::Offline => ip_types::Answer::Offline,
            ip_types::Answer::Nothing => ip_types::Answer::Nothing,
            ip_types::Answer::Found(found) => ip_types::Answer::Found(found),
        }
    }
}

#[derive(Debug)]
pub struct TestEngine {
    capture: Box<dyn CaptureSystem>,
    folders: Result<Folders, FolderError>,
    network: Arc<dyn Network>,
    lookups: Box<dyn LookupSystem>,
    lists: Arc<dyn Hasher>,
    line: Box<dyn Pinger>,
    neighbours: Box<dyn Neighbours>,
    survey: Box<dyn Survey>,
    zones: Box<dyn ZoneClock>,
    locale: Arc<dyn Locale>,
    owners: Arc<dyn Owners>,
    session: Option<Numbers>,
    clock: Clock,
}

impl Default for TestEngine {
    fn default() -> Self {
        Self {
            capture: Box::new(TestCapture::opened()),
            folders: Err(FolderError::Windows(Message::new(
                "this test keeps no folders",
            ))),
            network: Arc::new(Unplugged),
            lookups: Box::new(ScriptedSystem::default()),
            lists: Arc::new(KnownDigests::default()),
            line: Box::new(ScriptedPinger::steady()),
            neighbours: Box::new(NoNeighbours),
            survey: Box::new(NoSurvey),
            zones: Box::new(NoZoneClock),
            locale: Arc::new(ScriptedLocale::default()),
            owners: Arc::new(NetworkOwners::built_in()),
            session: None,
            clock: ManualClock::stepped_by_waits().clock(),
        }
    }
}

impl TestEngine {
    #[must_use]
    pub fn on(mut self, clock: &ManualClock) -> Self {
        self.clock = clock.clock();
        self
    }

    #[must_use]
    pub fn on_the_system_clock(mut self) -> Self {
        self.clock = Clock::system();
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
    pub fn hashing(mut self, lists: impl Hasher + 'static) -> Self {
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
    pub fn surveying(mut self, survey: impl Survey) -> Self {
        self.survey = Box::new(survey);
        self
    }

    #[must_use]
    pub fn zoning(mut self, zones: impl ZoneClock) -> Self {
        self.zones = Box::new(zones);
        self
    }

    #[must_use]
    pub fn speaking(mut self, locale: impl Locale) -> Self {
        self.locale = Arc::new(locale);
        self
    }

    #[must_use]
    pub fn owning(mut self, owners: impl Owners) -> Self {
        self.owners = Arc::new(owners);
        self
    }

    #[must_use]
    pub fn with_session(mut self, numbers: Numbers, owners: impl Owners) -> Self {
        self.session = Some(numbers);
        self.owning(owners)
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
            survey: self.survey,
            zones: self.zones,
            locale: self.locale,
            owners: self.owners,
            clock: self.clock,
        }
    }

    pub fn build(mut self) -> Result<Sniffer, StartError> {
        let session = self.session.take();
        Sniffer::assemble(self.parts(), session)
    }
}

#[derive(Debug)]
pub struct HeldStorage {
    pub started: Receiver<()>,
    pub finished: Receiver<()>,
}

#[derive(Debug)]
pub struct HeldCapture {
    pub entered: Receiver<()>,
    pub release: Sender<()>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Matched {
    Whole,
    Part,
}

#[derive(Clone, Debug)]
enum Answer {
    Page(Page),
    Panic,
}

#[derive(Clone, Debug)]
enum Shape {
    Whole,
    Trickling,
    Slow,
    Stopping(Arc<AtomicBool>),
    Endless,
    Broken,
}

#[derive(Clone, Debug)]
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
        self.headers.entity_tag = EntityTag::parse(tag.to_owned());
        self
    }

    #[must_use]
    pub fn with_last_modified(mut self, date: &str) -> Self {
        self.headers.last_modified = LastModified::parse(date.to_owned());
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

#[derive(Clone, Debug)]
struct ServedPage {
    text: String,
    matched: Matched,
    answer: Answer,
}

#[derive(Clone, Debug, Default)]
enum Missing {
    #[default]
    NotFound,
    Failing(String),
}

#[derive(Debug)]
struct AskedPage {
    address: String,
    headers: Vec<Header>,
    at: Instant,
}

type RequestObserver = Arc<dyn Fn(&str, &[Header]) + Send + Sync>;

#[derive(Debug, Default)]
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

impl Debug for ServedPages {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServedPages")
            .finish_non_exhaustive()
    }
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
        self.shared.lock().recovered().doorbell = Some(doorbell);
    }

    pub fn failing_missing(&self, reason: &str) {
        self.shared.lock().recovered().missing = Missing::Failing(reason.to_owned());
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
            .recovered()
            .asked
            .iter()
            .map(|asked| (asked.address.clone(), asked.headers.clone()))
            .collect()
    }

    #[must_use]
    pub fn asked_at(&self) -> Vec<(String, Instant)> {
        self.shared
            .lock()
            .recovered()
            .asked
            .iter()
            .map(|asked| (asked.address.clone(), asked.at))
            .collect()
    }

    fn insert(&self, text: &str, matched: Matched, answer: Answer) {
        let mut shared = self.shared.lock().recovered();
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
        let answer = served.map(|present_served| &present_served.answer);
        gives_up_when(matches!(answer, Some(Answer::Panic)), "the fetch gave up");
        match answer {
            Some(Answer::Page(page)) => Ok(page.clone()),
            Some(Answer::Panic) | None => match &shared.missing {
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
            let mut shared = self.shared.lock().recovered();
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
            let shared = self.shared.lock().recovered();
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

struct Trickle;

impl Read for Trickle {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        waiting_outside(|| thread::sleep(Duration::from_millis(1)));
        Ok(bytes.first_mut().map_or(0, |first| {
            *first = b'[';
            1
        }))
    }
}

struct Slow;

impl Read for Slow {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        waiting_outside(|| thread::sleep(Duration::from_millis(200)));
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

#[derive(Clone, Debug, Default)]
pub enum Opening {
    #[default]
    Holds,
    Delivers(Vec<Observation>),
    Replays {
        first: Vec<Observation>,
        later: Vec<Observation>,
    },
    DeliversWhen(Arc<Mutex<Receiver<()>>>, Vec<Observation>),
    Fails(Fault),
    Lists(Vec<Adapter>),
    Panics,
}

pub struct Shared {
    pub adapters: Mutex<Result<Vec<Adapter>, ListFailure>>,
    pub watch: Mutex<Option<Sink<()>>>,
    pub captures: Mutex<Vec<Sink<Vec<Observation>>>>,
    pub endings: Endings,
    pub refusal: Mutex<Option<Unopened>>,
    pub detection: Mutex<Option<Result<Npcap, Defect>>>,
    pub failures: Mutex<Vec<Sink<Cause>>>,
    pub opened: Mutex<Vec<CaptureAdapter>>,
    pub opened_mirroring: Mutex<Vec<Mirroring>>,
    pub probe: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub registrations: AtomicU32,
    pub processes: Mutex<Result<Reading, Message>>,
    pub process_reads: AtomicU32,
}

impl Debug for Shared {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Shared").finish_non_exhaustive()
    }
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

#[derive(Debug, Default)]
pub struct Endings(Mutex<Vec<Option<Sink<Observation>>>>);

impl Endings {
    fn push(&self, unended: Option<Sink<Observation>>) {
        self.0.lock().recovered().push(unended);
    }

    fn take(&self, index: usize) -> Option<Sink<Observation>> {
        self.0
            .lock()
            .recovered()
            .get_mut(index)
            .and_then(Option::take)
    }
}

impl Drop for Endings {
    fn drop(&mut self) {
        let unended = self.0.get_mut().recovered();
        for events in unended.drain(..).flatten() {
            events.has_delivered(Observation::Ended(Conclusion::Stopped));
        }
    }
}

#[derive(Clone, Debug)]
pub struct TestCapture {
    pub npcap: Option<Result<Npcap, Defect>>,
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
    pub fn refusing(mut self, problem: Defect) -> Self {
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
            Opening::Delivers(datagrams.into_iter().map(Observation::Datagram).collect()),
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
        *capture.shared.refusal.lock().recovered() = Some(Unopened::Thread(Message::new(reason)));
        capture
    }

    pub fn change_adapters(&self, adapters: Vec<Adapter>) {
        *self.shared.adapters.lock().recovered() = Ok(adapters);
        if let Some(watch) = self.shared.watch.lock().recovered().as_ref() {
            watch.has_delivered(());
        }
    }

    pub fn set_adapters(&self, adapters: Vec<Adapter>) {
        *self.shared.adapters.lock().recovered() = Ok(adapters);
    }

    pub fn change_detection(&self, detection: Result<Npcap, Defect>) {
        *self.shared.detection.lock().recovered() = Some(detection);
    }

    pub fn refuse_opens(&self, refusal: Option<Unopened>) {
        *self.shared.refusal.lock().recovered() = refusal;
    }

    pub fn probe_listings(&self, probe: impl Fn() + Send + Sync + 'static) {
        *self.shared.probe.lock().recovered() = Some(Arc::new(probe));
    }

    #[must_use]
    pub fn has_failed_watch(&self, cause: Cause) -> bool {
        self.shared
            .failures
            .lock()
            .recovered()
            .first()
            .is_some_and(|failures| failures.has_delivered(cause))
    }

    #[must_use]
    pub fn watch_count(&self) -> u32 {
        self.shared.registrations.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn opened_mirroring(&self) -> Vec<Mirroring> {
        self.shared.opened_mirroring.lock().recovered().clone()
    }

    #[must_use]
    pub fn opened_adapters(&self) -> Vec<CaptureAdapter> {
        self.shared.opened.lock().recovered().clone()
    }

    pub fn plug(&self) {
        self.change_adapters(vec![wi_fi()]);
    }

    pub fn unplug(&self) {
        self.change_adapters(Vec::new());
    }

    #[must_use]
    pub fn has_delivered_to_latest(&self, event: Observation) -> bool {
        self.shared
            .captures
            .lock()
            .recovered()
            .last()
            .is_some_and(|batches| batches.has_delivered(vec![event]))
    }

    #[must_use]
    pub fn has_delivered(&self, index: usize, event: Observation) -> bool {
        self.has_delivered_together(index, vec![event])
    }

    #[must_use]
    pub fn has_delivered_together(&self, index: usize, observations: Vec<Observation>) -> bool {
        self.shared
            .captures
            .lock()
            .recovered()
            .get(index)
            .is_some_and(|batches| batches.has_delivered(observations))
    }

    #[must_use]
    pub fn has_ended(&self, index: usize, end: Conclusion) -> bool {
        self.shared
            .endings
            .take(index)
            .is_some_and(|events| events.has_delivered(Observation::Ended(end)))
    }

    #[must_use]
    pub fn open_count(&self) -> usize {
        self.shared.captures.lock().recovered().len()
    }

    #[must_use]
    pub fn listing_count(&self) -> u32 {
        self.lists.load(Ordering::Acquire)
    }
}

impl CaptureSystem for TestCapture {
    fn read_processes(&self) -> Result<Reading, Message> {
        self.shared.process_reads.fetch_add(1, Ordering::AcqRel);
        self.shared.processes.lock().recovered().clone()
    }

    fn detect_npcap(&self) -> Result<(Npcap, Box<dyn LoadedCapture>), Defect> {
        self.touched.store(true, Ordering::Release);
        if let Some(gate) = &self.gate {
            waiting_outside(|| gate.lock().recovered().recv()).unwrap_or_default();
        }
        gives_up_when(
            self.should_panic_on_detection,
            "this PC's Npcap check fails",
        );
        let changed = *self.shared.detection.lock().recovered();
        changed
            .or(self.npcap)
            .unwrap_or(Err(Defect::Missing))
            .map(|npcap| -> (Npcap, Box<dyn LoadedCapture>) { (npcap, Box::new(self.clone())) })
    }

    fn internet_address(&self) -> Option<IpAddr> {
        self.internet_address
    }

    fn watch_addresses(&self, changes: Sink<()>, failures: Sink<Cause>) -> Option<Box<dyn Send>> {
        self.shared.registrations.fetch_add(1, Ordering::AcqRel);
        self.shared.failures.lock().recovered().push(failures);
        if !self.is_watching {
            return None;
        }
        *self.shared.watch.lock().recovered() = Some(changes.clone());
        changes.has_delivered(());
        Some(Box::new(DropGuard::new(
            Arc::downgrade(&self.shared),
            |shared: Weak<Shared>| {
                if let Some(upgraded_shared) = shared.upgrade() {
                    *upgraded_shared.watch.lock().recovered() = None;
                }
            },
        )))
    }
}

impl LoadedCapture for TestCapture {
    fn list_adapters(&self) -> Result<Vec<Adapter>, ListFailure> {
        let call = self.lists.fetch_add(1, Ordering::AcqRel);
        gives_up_when(
            self.panics_on_list == Some(call),
            "the adapter list can't be read",
        );
        let probe = self.shared.probe.lock().recovered().clone();
        if let Some(present_probe) = probe {
            present_probe();
        }
        let adapters = self.shared.adapters.lock().recovered().clone();
        if let Some(doorbell) = &self.doorbell {
            doorbell.ring();
        }
        adapters
    }

    fn open(
        &self,
        adapter: &CaptureAdapter,
        mirroring: Mirroring,
        batches: Sink<Vec<Observation>>,
        _special: Arc<Registry>,
    ) -> Result<(), Unopened> {
        let events = batches.clone().one_at_a_time();
        if let Some(reporter) = &self.opening_reporter {
            reporter.lock().recovered().send(()).unwrap_or_default();
        }
        if let Some(gate) = &self.opening_gate {
            gate.lock().recovered().recv().unwrap_or_default();
        }
        if let Some(reason) = self.shared.refusal.lock().recovered().clone() {
            return Err(reason);
        }
        gives_up_when(
            matches!(self.opening, Opening::Panics),
            "the capture can't open",
        );
        self.shared.opened.lock().recovered().push(adapter.clone());
        self.shared
            .opened_mirroring
            .lock()
            .recovered()
            .push(mirroring);
        let is_first = {
            let mut captures = self.shared.captures.lock().recovered();
            captures.push(batches);
            captures.len() == 1
        };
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
                    release.lock().recovered().recv().unwrap_or_default();
                    deliver(&gated, delivered);
                })?;
                false
            }
            Opening::Fails(failure) => {
                events.has_delivered(Observation::Ended(Conclusion::Failed(failure)));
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

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct Computer {
    pub(super) root: Scratch,
    pub(super) trickles: String,
    pub(super) slows: String,
    pub(super) panics_on: Option<String>,
    pub(super) pages: ServedPages,
    pub(super) reports: Option<Reach>,
    pub(super) has_no_watch: bool,
    pub(super) hashing: KnownDigests,
    pub(super) can_exchange: bool,
    pub(super) has_folders: bool,
    pub(super) folders_problem: Option<String>,
    pub(super) retry_after: Option<(String, String)>,
}

#[cfg(test)]
impl Computer {
    pub(crate) fn new() -> Self {
        Self {
            root: Scratch::new(),
            trickles: "nothing trickles".to_owned(),
            slows: "nothing slows".to_owned(),
            panics_on: None,
            pages: ServedPages::default(),
            reports: Some(Reach::Internet),
            has_no_watch: false,
            hashing: KnownDigests::default(),
            can_exchange: true,
            has_folders: true,
            folders_problem: None,
            retry_after: None,
        }
    }

    pub(super) fn asked(&self) -> Vec<(String, Vec<Header>)> {
        self.pages.asked()
    }

    pub(super) fn served_pages(&self) -> ServedPages {
        let pages = self.pages.clone();
        if let Some((key, wait)) = &self.retry_after {
            pages.serve_containing(key, Page::empty(TOO_MANY_REQUESTS).with_retry_after(wait));
        }
        if let Some(fragment) = &self.panics_on {
            pages.panics_on(fragment);
        }
        pages.panics_on("example.com/panic");
        pages.serve_containing(&self.trickles, Page::empty(200).trickling());
        pages.serve_containing(&self.slows, Page::empty(200).slowing());
        pages.serve_containing("client/v4/ips", Page::answering(200, CLOUDFLARE));
        pages.serve_containing(
            "example.com/one",
            Page::answering(200, CLOUDFLARE_ONE_NETWORK),
        );
        pages.serve_containing(
            "example.com/hostile",
            Page::answering(200, br#"[{"station":"1.2.3.4\nfake\u001b[31m"}]"#),
        );
        pages.serve_containing("example.com/none", Page::answering(200, b"# nothing\n"));
        pages.serve_containing(
            "example.com/no-ranges",
            Page::answering(200, CLOUDFLARE_NONE),
        );
        pages.serve_containing("iana-ipv4-special", Page::answering(200, IANA));
        pages.serve_containing("iana-ipv6-special", Page::answering(200, IANA_V6));
        pages.serve_containing(
            "mullvad",
            Page::answering(200, MULLVAD).with_entity_tag(TAG),
        );
        pages.serve_containing("dbip-country-lite", Page::answering(200, COUNTRIES));
        pages.serve_containing(
            "checksum/origin-asn.mmdb.sha256",
            Page::answering(200, KnownDigests::published(NETWORKS)),
        );
        pages.serve_containing("latest/origin-asn", Page::answering(200, NETWORKS));
        pages
    }

    pub(crate) fn network(&self) -> ScriptedNetwork {
        let network = ScriptedNetwork::serving(self.served_pages()).reporting(self.reports);
        let exchange_network = if self.can_exchange {
            network
        } else {
            network.refusing_exchange("WinHTTP didn't open")
        };
        if self.has_no_watch {
            exchange_network.without_watch()
        } else {
            exchange_network
        }
    }

    pub(super) fn shelf(&self) -> PathBuf {
        self.root.shelf_folder("lists")
    }

    pub(super) fn folders(&self) -> Result<Folders, FolderError> {
        if let Some(problem) = &self.folders_problem {
            return Err(FolderError::Windows(Message::new(problem.clone())));
        }
        if self.has_folders {
            Ok(self.root.folders())
        } else {
            Err(FolderError::Windows(Message::new(
                "Windows knows no local application data folder",
            )))
        }
    }
}

#[must_use]
pub fn reply_after(target: IpAddr, delay: Option<Duration>) -> Reply {
    delay.map_or(Reply::TimedOut, |present_delay| Reply::Answered {
        from: target,
        delay: present_delay,
    })
}

fn table_of(rows: Vec<NeighbourRow>) -> NeighbourReading {
    NeighbourReading {
        neighbour_table: Ok(rows),
        hotspot: Hotspot::NotRunning,
        own_hardware: Vec::new(),
    }
}

#[must_use]
pub fn has_started(sniffer: &Sniffer) -> bool {
    sniffer.ready(&[Need::Started(None)], None, &|| false) == Readiness::Ready
}

#[must_use]
pub fn hold_storage_until_asked_to_stop(sniffer: &Sniffer) -> HeldStorage {
    let storage = sniffer.storage_handle().commands();
    let (started, has_started) = mpsc::channel();
    let (finished, has_finished) = mpsc::channel();
    let busy = StorageReply::to(Sink::new(move |_: Result<Vec<PeerSummary>, Problem>| {
        started.send(()).unwrap_or_default();
        let now = Instant::now();
        let deadline = now.checked_add(PATIENCE).unwrap_or(now);
        while storage.is_accepting() && Instant::now() < deadline {
            thread::yield_now();
        }
        finished.send(()).unwrap_or_default();
        true
    }));
    let _ignored = sniffer
        .storage_handle()
        .has_sent(StorageCommand::Everyone(busy));
    HeldStorage {
        started: has_started,
        finished: has_finished,
    }
}

#[must_use]
pub fn hold_capture_at_its_next_feed(sniffer: &Sniffer) -> Option<HeldCapture> {
    let (entered, has_entered) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let gate_slot = Mutex::new(gate);
    let is_first = AtomicBool::new(true);
    let sink = Sink::new(move |_: Feed| {
        if is_first.swap(false, Ordering::AcqRel) {
            entered.send(()).unwrap_or_default();
            gate_slot.lock().recovered().recv().unwrap_or_default();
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

pub(crate) fn gives_up_when(is_asked: bool, message: &str) {
    assert!(!is_asked, "{message}");
}

#[must_use]
pub fn after(time: SystemTime, duration: Duration) -> SystemTime {
    time.checked_add(duration).unwrap_or(time)
}

#[must_use]
pub fn before(time: SystemTime, duration: Duration) -> SystemTime {
    time.checked_sub(duration).unwrap_or(time)
}

#[must_use]
pub fn after_epoch(duration: Duration) -> SystemTime {
    after(SystemTime::UNIX_EPOCH, duration)
}

#[must_use]
pub fn clock() -> SystemTime {
    after_epoch(Duration::from_secs(NOW))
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
    let value = include_str!("../../../docs/development/measurements.md")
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
    let network = Subnet::try_from("192.168.1.0/24").ok()?;
    let special = Registry::built_in();
    let mut datagrams = Vec::new();
    for row in include_str!("../tests/recordings/this-pc.txt").lines() {
        let (stamp, frame) = row.split_once(' ')?;
        let (seconds, microseconds) = stamp.split_once('.')?;
        let time = after_epoch(Duration::new(
            seconds.parse().ok()?,
            microseconds.parse::<u32>().ok()?.checked_mul(1_000)?,
        ));
        let bytes = frame
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).ok()?, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        if let Some(FrameReading::Datagram(datagram)) =
            FrameReading::of(&bytes, LinkLayer::Ethernet, network, time, &special)
        {
            datagrams.push(datagram);
        }
    }
    Some(datagrams)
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

#[must_use]
pub const fn standard() -> Npcap {
    Npcap {
        version: Version::MINIMUM,
        access: CaptureAccess::StandardUser,
    }
}

pub fn outdated_npcap() -> Result<Npcap, Defect> {
    NpcapInstall {
        is_service_registered: true,
        is_admin_only: false,
        library_version: Some("Npcap version 1.85, based on libpcap version 1.10.6".to_owned()),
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
    let network = Subnet::new(address, PREFIX_LENGTH).unwrap_or(Subnet::MULTICAST);
    Adapter {
        link: Link::Unread,
        medium: Medium::Unread,
        name: name.to_owned(),
        description: description.to_owned(),
        addresses: vec![InterfaceAddress { address, network }],
    }
}

#[must_use]
pub fn wi_fi() -> Adapter {
    Adapter {
        medium: Medium::WiFi,
        ..adapter(
            &format!("\\Device\\NPF_{WI_FI_ID}"),
            WI_FI_DESCRIPTION,
            THIS_COMPUTER,
        )
    }
}

#[must_use]
pub fn hotspot() -> Adapter {
    Adapter {
        medium: Medium::WiFi,
        ..adapter(
            &format!("\\Device\\NPF_{HOTSPOT_ID}"),
            "Microsoft Wi-Fi Direct Virtual Adapter #2",
            HOTSPOT,
        )
    }
}

fn change_adapters(shared: &Shared, adapters: Vec<Adapter>) {
    *shared.adapters.lock().recovered() = Ok(adapters);
    if let Some(watch) = shared.watch.lock().recovered().as_ref() {
        watch.has_delivered(());
    }
}

fn deliver(events: &Sink<Observation>, delivered: Vec<Observation>) {
    for event in delivered {
        events.has_delivered(event);
    }
}

fn later(work: impl FnOnce() + Send + 'static) -> Result<(), Unopened> {
    thread::Builder::new()
        .name("test-capture".to_owned())
        .spawn(work)
        .map(drop)
        .map_err(|error| Unopened::Thread(Message::of_io(&error)))
}

#[must_use]
pub fn json_paths(text: &str) -> Option<BTreeSet<String>> {
    let json = json::parse(text.as_bytes())?;
    let mut paths = BTreeSet::new();
    gather_paths(&json, "", &mut paths);
    Some(paths)
}

fn gather_paths(json: &Json, prefix: &str, paths: &mut BTreeSet<String>) {
    match json {
        Json::Object(members) => {
            for (key, member) in members {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                gather_paths(member, &path, paths);
                paths.insert(path);
            }
        }
        Json::List(items) => {
            for item in items {
                gather_paths(item, prefix, paths);
            }
        }
        Json::Null | Json::Bool(_) | Json::Number(_) | Json::Text(_) => {}
    }
}

#[cfg(test)]
pub(crate) fn at(milliseconds: u64) -> SystemTime {
    after(
        after_epoch(Duration::from_secs(1_793_999_534)),
        Duration::from_millis(milliseconds),
    )
}

#[cfg(test)]
pub(crate) fn catalogue_entry(key: &str) -> &'static catalogue::Entry {
    CATALOGUE
        .iter()
        .find(|entry| entry.key == key)
        .expect("a catalogue entry")
}

#[cfg(test)]
pub(crate) fn fixed(cases: u32) -> Config {
    Config {
        cases,
        rng_seed: RngSeed::Fixed(0),
        failure_persistence: None,
        ..Config::default()
    }
}

#[cfg(test)]
pub(crate) fn refuse_joins(folders: &Folders) {
    let database = File::History.open(folders.local()).expect("history opens");
    database
        .execute(
            "CREATE TRIGGER refuse BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;",
        )
        .expect("a trigger that refuses");
}
