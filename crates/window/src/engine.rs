use crate::attention::{Arrival, Arrivals};
use crate::clearing::{Clear, Cleared};
use crate::peers::Status;
use crate::sparkline::{self, Look};
#[cfg(windows)]
use sniffer_engine::adapter;
use sniffer_engine::adapter::AdapterId;
use sniffer_engine::alerts::Alert;
use sniffer_engine::arp;
use sniffer_engine::capture::{Fault, STATISTICS_INTERVAL};
use sniffer_engine::capturing::{CaptureState, Snapshot};
use sniffer_engine::charts::{Charts, Second, Shown};
use sniffer_engine::hiding::{HideError, Outcome, Target};
use sniffer_engine::line::Quality;
use sniffer_engine::recording::{Entry, entries};
use sniffer_engine::replay::Replay;
use sniffer_engine::service::StartError;
use sniffer_engine::session::Numbers;
use sniffer_engine::setting::PlaceColumns;
use sniffer_engine::sightings::Sightings;
use sniffer_engine::sniffer::{Need, Parts, Sniffer};
use sniffer_engine::storage::{
    Attention, Edit, Export, ExportFailure, ImportMode, ImportReport, NotebookFile, Pending,
    Problem, SavedList, read_bounded,
};
#[cfg(test)]
use sniffer_engine::testing::{Rings, until};
use sniffer_engine::watch::{NEW_PEER_WAIT, View, Watcher};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::BufReader;
use std::mem;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use strum::VariantArray;

#[cfg(test)]
mod tests;

pub(crate) const LOOK_INTERVAL: Duration = NEW_PEER_WAIT;
const LOOKS_PER_SECOND: u128 = STATISTICS_INTERVAL.as_millis() / LOOK_INTERVAL.as_millis();

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Launch {
    replay: Option<PathBuf>,
    numbers: Option<PathBuf>,
}

impl Launch {
    pub(crate) fn read(given: impl IntoIterator<Item = OsString>) -> Result<Self, Unstarted> {
        let mut launch = Self::default();
        let mut arguments = given.into_iter();
        while let Some(flag) = arguments.next() {
            let path = arguments
                .next()
                .map(PathBuf::from)
                .ok_or(Unstarted::Usage)?;
            let slot = match flag.to_str() {
                Some("--replay") => &mut launch.replay,
                Some("--numbers") => &mut launch.numbers,
                _ => return Err(Unstarted::Usage),
            };
            if slot.replace(path).is_some() {
                return Err(Unstarted::Usage);
            }
        }
        Ok(launch)
    }

    fn parts(&self) -> Result<Parts, Unstarted> {
        match &self.replay {
            Some(path) => Ok(Parts::offline(Box::new(replay(path)?))),
            None => windows_parts(),
        }
    }

    fn numbers(&self) -> Result<Option<Numbers>, Unstarted> {
        let Some(path) = &self.numbers else {
            return Ok(None);
        };
        let bytes = File::open(path)
            .ok()
            .and_then(|file| read_bounded(file).ok())
            .ok_or_else(|| Unstarted::Unread(path.clone()))?;
        let refused = || Unstarted::NotNumbers(path.clone());
        let text = str::from_utf8(&bytes).ok().ok_or_else(refused)?;
        Numbers::read(text).ok().map(Some).ok_or_else(refused)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unstarted {
    Usage,
    #[cfg_attr(
        all(windows, not(test)),
        expect(dead_code, reason = "the build for this system always has a capture")
    )]
    OnlyOnWindows,
    Unread(PathBuf),
    NotARecording(PathBuf),
    NotNumbers(PathBuf),
    Failed(StartError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Control {
    Start,
    Pause,
    Resume,
    Stop,
}

impl Control {
    pub(crate) fn is_offered(self, capture: &Snapshot) -> bool {
        match (self, &capture.state) {
            (Self::Start, CaptureState::Stopped | CaptureState::Failed { .. })
            | (Self::Pause, CaptureState::Capturing { .. })
            | (Self::Resume, CaptureState::Paused { .. })
            | (Self::Stop, CaptureState::Capturing { .. } | CaptureState::Paused { .. }) => true,
            (Self::Start, CaptureState::Capturing { .. } | CaptureState::Paused { .. })
            | (Self::Pause | Self::Resume, _)
            | (Self::Stop, CaptureState::Stopped | CaptureState::Failed { .. }) => false,
        }
    }

    pub(crate) fn can_act(self, capture: &Snapshot) -> bool {
        self != Self::Start || capture.can_start()
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct News {
    pub(crate) alerts: Vec<Alert>,
    pub(crate) arp_warnings: Vec<arp::Warning>,
    pub(crate) arrivals: Vec<Arrival>,
    pub(crate) failure: Option<Fault>,
}

impl News {
    fn take(&mut self, view: &mut View) {
        self.alerts.append(&mut view.alerts);
        self.arp_warnings.append(&mut view.arp_warnings);
    }
}

pub(crate) struct Running {
    sniffer: Sniffer,
    watcher: Watcher,
    view: View,
    news: News,
    left_behind: u64,
    places: PlaceColumns,
    is_loading_cities: bool,
    notebook: Result<NotebookFile, Problem>,
    lists: Vec<SavedList>,
    attention: BTreeMap<String, Attention>,
    arrivals: Arrivals,
    saved: Sightings,
    charts: Charts,
    line: Quality,
    busiest: u32,
    looks: u128,
    cleared: Cleared,
}

impl Running {
    fn new(sniffer: Sniffer) -> Self {
        let mut watcher = Watcher::default();
        let mut view = watcher.look(&sniffer, None);
        let mut news = News::default();
        news.take(&mut view);
        let mut arrivals = Arrivals::default();
        news.arrivals = arrivals.fresh(&view.sightings);
        let mut running = Self {
            news,
            left_behind: sniffer.left_behind(),
            places: sniffer.columns(),
            is_loading_cities: sniffer.is_loading_cities(),
            notebook: Err(Problem::Stopped),
            lists: Vec::new(),
            attention: BTreeMap::new(),
            arrivals,
            saved: Sightings::default(),
            charts: sniffer.charts(),
            line: sniffer.line(),
            busiest: 0,
            sniffer,
            watcher,
            view,
            looks: 0,
            cleared: Cleared::default(),
        };
        running.busiest = busiest(&running.sniffer, &running.view, running.charts.packets.last);
        running.read_notebook();
        running
    }

    fn look(&mut self) -> bool {
        self.looks = 0;
        let mut view = self.watcher.look(&self.sniffer, None);
        self.news.take(&mut view);
        let mut fresh = self.arrivals.fresh(&view.sightings);
        self.news.arrivals.append(&mut fresh);
        self.cleared.keep(&mut view.sightings);
        self.left_behind = self.sniffer.left_behind();
        self.places = self.sniffer.columns();
        self.is_loading_cities = self.sniffer.is_loading_cities();
        self.charts = self.sniffer.charts();
        self.line = self.sniffer.line();
        self.busiest = busiest(&self.sniffer, &view, self.charts.packets.last);
        let is_new =
            view.revision != self.view.revision || second(view.now) != second(self.view.now);
        if let CaptureState::Failed { reason, .. } = &view.capture.state
            && !matches!(self.view.capture.state, CaptureState::Failed { .. })
        {
            self.news.failure = Some(reason.clone());
        }
        self.view = view;
        self.read_notebook() || is_new
    }

    fn read_notebook(&mut self) -> bool {
        let notebook = self.sniffer.notebook_file();
        let addresses: Vec<IpAddr> = notebook
            .as_ref()
            .map_or_else(|_| Vec::new(), saved_addresses);
        let saved = self.sniffer.sightings_of(&addresses);
        let lists = self.sniffer.saved_lists().unwrap_or_default();
        let attention = self.sniffer.list_attention().unwrap_or_default();
        let is_new = notebook != self.notebook
            || saved != self.saved
            || lists != self.lists
            || attention != self.attention;
        self.notebook = notebook;
        self.saved = saved;
        self.lists = lists;
        self.attention = attention;
        is_new
    }
}

pub(crate) enum Engine {
    Running(Box<Running>),
    Unstarted(Unstarted),
    Stopped,
}

impl Engine {
    pub(crate) fn start(launch: Result<Launch, Unstarted>) -> Self {
        let assembled = launch.and_then(|chosen| {
            let numbers = chosen.numbers()?;
            let sniffer = Sniffer::assemble(chosen.parts()?, numbers).map_err(Unstarted::Failed)?;
            Ok((sniffer, chosen.replay.is_some()))
        });
        match assembled {
            Ok((sniffer, is_replay)) => {
                if is_replay {
                    let _started =
                        sniffer.ready(&[Need::Settled(None), Need::Started(None)], None, &|| false);
                }
                Self::running(sniffer)
            }
            Err(unstarted) => Self::Unstarted(unstarted),
        }
    }

    pub(crate) fn running(sniffer: Sniffer) -> Self {
        Self::Running(Box::new(Running::new(sniffer)))
    }

    pub(crate) fn view(&self) -> Option<&View> {
        match self {
            Self::Running(running) => Some(&running.view),
            Self::Unstarted(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn charts(&self) -> Option<(&Charts, &Quality)> {
        match self {
            Self::Running(running) => Some((&running.charts, &running.line)),
            Self::Unstarted(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn scale(&self) -> Option<(Second, u32)> {
        match self {
            Self::Running(running) => Some((running.charts.packets.last, running.busiest)),
            Self::Unstarted(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn take_news(&mut self) -> News {
        match self {
            Self::Running(running) => mem::take(&mut running.news),
            Self::Unstarted(_) | Self::Stopped => News::default(),
        }
    }

    pub(crate) fn left_behind(&self) -> u64 {
        match self {
            Self::Running(running) => running.left_behind,
            Self::Unstarted(_) | Self::Stopped => 0,
        }
    }

    pub(crate) fn places(&self) -> PlaceColumns {
        match self {
            Self::Running(running) => running.places,
            Self::Unstarted(_) | Self::Stopped => PlaceColumns::default(),
        }
    }

    pub(crate) fn is_loading_cities(&self) -> bool {
        match self {
            Self::Running(running) => running.is_loading_cities,
            Self::Unstarted(_) | Self::Stopped => false,
        }
    }

    pub(crate) fn notebook(&self) -> Result<&NotebookFile, Problem> {
        match self {
            Self::Running(running) => running.notebook.as_ref().map_err(Clone::clone),
            Self::Unstarted(_) | Self::Stopped => Err(Problem::Stopped),
        }
    }

    pub(crate) fn lists(&self) -> &[SavedList] {
        match self {
            Self::Running(running) => &running.lists,
            Self::Unstarted(_) | Self::Stopped => &[],
        }
    }

    pub(crate) fn attention(&self) -> &BTreeMap<String, Attention> {
        static NONE: BTreeMap<String, Attention> = BTreeMap::new();
        match self {
            Self::Running(running) => &running.attention,
            Self::Unstarted(_) | Self::Stopped => &NONE,
        }
    }

    pub(crate) fn attention_of(&self, list: &str) -> Attention {
        self.attention().get(list).copied().unwrap_or_default()
    }

    pub(crate) fn latest_arrival(&self, list: &str) -> Option<SystemTime> {
        match self {
            Self::Running(running) => {
                let notebook = running.notebook.as_ref().ok()?;
                running.arrivals.latest(notebook, list)
            }
            Self::Unstarted(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn saved(&self) -> Option<&Sightings> {
        match self {
            Self::Running(running) => Some(&running.saved),
            Self::Unstarted(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn edit(&self, edit: Edit) -> Option<Pending<()>> {
        match self {
            Self::Running(running) => Some(running.sniffer.edit(edit)),
            Self::Unstarted(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn edit_together(&self, edits: Vec<Edit>) -> Option<Pending<()>> {
        match self {
            Self::Running(running) => Some(running.sniffer.edit_together(edits)),
            Self::Unstarted(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn undo(&self) -> Option<Pending<()>> {
        match self {
            Self::Running(running) => Some(running.sniffer.undo()),
            Self::Unstarted(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn check_import(
        &self,
        file: &NotebookFile,
        mode: ImportMode,
    ) -> Result<ImportReport, Problem> {
        match self {
            Self::Running(running) => running.sniffer.check_import(file, mode),
            Self::Unstarted(_) | Self::Stopped => Err(Problem::Stopped),
        }
    }

    pub(crate) fn import(
        &self,
        file: NotebookFile,
        mode: ImportMode,
    ) -> Option<Pending<ImportReport>> {
        match self {
            Self::Running(running) => Some(running.sniffer.import(file, mode)),
            Self::Unstarted(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn export(&self) -> Result<Export, ExportFailure> {
        match self {
            Self::Running(running) => running.sniffer.export(),
            Self::Unstarted(_) | Self::Stopped => Err(ExportFailure::Notebook(Problem::Stopped)),
        }
    }

    pub(crate) fn hide(
        &mut self,
        targets: Vec<Target>,
        confirmations: &[Target],
    ) -> Result<Vec<Outcome>, HideError> {
        let Self::Running(running) = self else {
            return Err(HideError::Unsaved(Problem::Stopped));
        };
        let hidden = running.sniffer.hide(targets, confirmations);
        running.look();
        hidden
    }

    pub(crate) fn sniffer(&self) -> Option<&Sniffer> {
        match self {
            Self::Running(running) => Some(&running.sniffer),
            Self::Unstarted(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn unstarted(&self) -> Option<&Unstarted> {
        match self {
            Self::Unstarted(unstarted) => Some(unstarted),
            Self::Running(_) | Self::Stopped => None,
        }
    }

    pub(crate) fn follow(&mut self) -> bool {
        let Self::Running(running) = self else {
            return false;
        };
        running.looks = running.looks.saturating_add(1);
        let has_changed = running.sniffer.has_changed_within(Duration::ZERO);
        if has_changed || running.looks >= LOOKS_PER_SECOND {
            running.look()
        } else {
            false
        }
    }

    pub(crate) fn act(&mut self, control: Control) {
        let Self::Running(running) = self else {
            return;
        };
        let sniffer = &running.sniffer;
        match control {
            Control::Start => {
                let _started = sniffer.ready(&[Need::Started(None)], None, &|| false);
                running.cleared.forget();
            }
            Control::Pause => {
                let _paused = sniffer.pause();
            }
            Control::Resume => {
                let _resumed = sniffer.resume();
            }
            Control::Stop => {
                let _stopped = sniffer.stop_capture();
            }
        }
        running.look();
    }

    pub(crate) fn clear(&mut self, clear: Clear) {
        let Self::Running(running) = self else {
            return;
        };
        match clear {
            Clear::Left => running.cleared.clear_left(&mut running.view.sightings),
            Clear::Table => {
                let _started = running
                    .sniffer
                    .ready(&[Need::Started(None)], None, &|| false);
                running.cleared.forget();
                running.look();
            }
        }
    }

    pub(crate) fn refresh(&mut self) {
        if let Self::Running(running) = self {
            running.look();
        }
    }

    pub(crate) fn stop(&mut self) {
        if let Self::Running(running) = mem::replace(self, Self::Stopped) {
            drop(running.sniffer.stop());
        }
    }
}

#[cfg(test)]
impl Engine {
    pub(crate) fn wait_for_charts(&mut self, is_done: impl Fn(&Charts, &Quality) -> bool) -> bool {
        let Self::Running(running) = self else {
            return false;
        };
        let sniffer = &running.sniffer;
        until(&Rung(sniffer), || {
            is_done(&sniffer.charts(), &sniffer.line())
        })
    }

    pub(crate) fn wait_for(&mut self, is_done: impl Fn(&Snapshot) -> bool) -> bool {
        let Self::Running(running) = self else {
            return false;
        };
        let sniffer = &running.sniffer;
        until(&Rung(sniffer), || is_done(&sniffer.capture()))
    }

    pub(crate) fn settle(&mut self) {
        if let Self::Running(running) = self {
            let _settled =
                running
                    .sniffer
                    .ready(&[Need::Settled(None), Need::Lists], None, &|| false);
            running.look();
        }
    }
}

#[cfg(test)]
struct Rung<'engine>(&'engine Sniffer);

#[cfg(test)]
impl Rings for Rung<'_> {
    fn has_rung_within(&self, longest: Duration) -> bool {
        self.0.has_changed_within(longest)
    }
}

#[cfg(windows)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "every other system has no capture of its own"
)]
fn windows_parts() -> Result<Parts, Unstarted> {
    Ok(Parts::windows())
}

#[cfg(not(windows))]
fn windows_parts() -> Result<Parts, Unstarted> {
    Err(Unstarted::OnlyOnWindows)
}

fn replay(path: &Path) -> Result<Replay, Unstarted> {
    let file = File::open(path)
        .ok()
        .ok_or_else(|| Unstarted::Unread(path.to_path_buf()))?;
    let mut datagrams = Vec::new();
    for entry in entries(BufReader::new(file)) {
        match entry {
            Ok(Entry::Datagram(datagram)) => datagrams.push(datagram),
            Ok(_) => {}
            Err(_) => return Err(Unstarted::NotARecording(path.to_path_buf())),
        }
    }
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    Ok(Replay::as_recorded(name, datagrams))
}

fn busiest(sniffer: &Sniffer, view: &View, now: Second) -> u32 {
    let rows: Vec<(IpAddr, Shown)> = view
        .sightings
        .rows
        .iter()
        .filter_map(|sighting| {
            let status = Status::of(sighting, &view.sightings);
            let look = Look::of(sighting, status, view.now);
            let shown = Shown {
                since: sparkline::stay_started(sighting),
                until: look.until(now),
            };
            look.sets_scale().then_some((sighting.address, shown))
        })
        .collect();
    sniffer.busiest_received(&rows, sparkline::ROW_SECONDS)
}

fn saved_addresses(notebook: &NotebookFile) -> Vec<IpAddr> {
    let mut addresses: Vec<IpAddr> = notebook
        .labels
        .keys()
        .chain(notebook.notes.keys())
        .chain(notebook.lists.keys())
        .copied()
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

fn second(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(windows)]
pub(crate) fn packet_counts() -> Vec<(AdapterId, u64)> {
    adapter::packet_counts()
}

#[cfg(not(windows))]
pub(crate) const fn packet_counts() -> Vec<(AdapterId, u64)> {
    Vec::new()
}
