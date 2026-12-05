mod shown;

#[cfg(test)]
mod tests;

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::alerts::Alert;
use crate::arp;
use crate::capturing::Snapshot;
use crate::line::Quality;
use crate::recorder::{Progress, Recording};
use crate::setting::PlaceColumns;
use crate::sightings::Sightings;
use crate::sniffer::Sniffer;
use crate::storage::Problem;
use shown::Shown;

pub const NEW_PEER_WAIT: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Revision(u64);

impl Revision {
    #[must_use]
    pub fn number(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug)]
pub struct View {
    pub revision: Revision,
    pub now: SystemTime,
    pub capture: Snapshot,
    pub sightings: Sightings,
    pub places: PlaceColumns,
    pub line: Option<Quality>,
    pub maker: Option<String>,
    pub recording: Option<RecordingProgress>,
    pub arp_warnings: Vec<arp::Warning>,
    pub alerts: Vec<Alert>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingProgress {
    pub progress: Progress,
    pub left_behind: u64,
}

impl RecordingProgress {
    #[must_use]
    pub fn of(recording: &Recording, sniffer: &Sniffer) -> Self {
        Self {
            progress: recording.progress(),
            left_behind: recording
                .left_behind()
                .saturating_add(sniffer.left_behind()),
        }
    }
}

#[derive(Debug, Default)]
pub struct Watcher {
    shown: Option<Shown>,
    told: HashSet<arp::Warning>,
    alerts_told: u64,
    revision: Revision,
    seen: HashMap<IpAddr, u64>,
}

impl Watcher {
    pub fn look(&mut self, sniffer: &Sniffer, recording: Option<&Recording>) -> View {
        let capture = sniffer.capture();
        let mut sightings = sniffer.sightings();
        self.remember_seen(&mut sightings, |address| sniffer.sessions_before(address));
        let line = Some(sniffer.line()).filter(|line| line.sent > 0);
        let maker = capture
            .device_choice
            .hardware()
            .and_then(|hardware| sniffer.maker(hardware));
        let recording_progress =
            recording.map(|present_recording| RecordingProgress::of(present_recording, sniffer));
        let arp_warnings = sniffer
            .arp_warnings()
            .into_iter()
            .filter(|warning| self.told.insert(*warning))
            .collect();
        let alerts = sniffer.alerts(&sightings);
        self.alerts_told = self
            .alerts_told
            .saturating_add(u64::try_from(alerts.len()).unwrap_or(u64::MAX));
        self.revise(View {
            revision: self.revision,
            now: capture.paused_at.unwrap_or_else(|| sniffer.now().wall),
            capture,
            sightings,
            places: sniffer.columns(),
            line,
            maker,
            recording: recording_progress,
            arp_warnings,
            alerts,
        })
    }

    fn remember_seen(
        &mut self,
        sightings: &mut Sightings,
        sessions_before: impl Fn(IpAddr) -> Result<u64, Problem>,
    ) {
        let mut has_failed = false;
        for sighting in sightings
            .rows
            .iter_mut()
            .filter(|sighting| sighting.is_shown())
        {
            let address = sighting.address;
            sighting.seen_before = match self.seen.entry(address) {
                Entry::Occupied(known) => Some(*known.get()),
                Entry::Vacant(_) if has_failed => None,
                Entry::Vacant(unknown) => {
                    let answer = sessions_before(address).ok();
                    has_failed = answer.is_none();
                    answer.map(|count| *unknown.insert(count))
                }
            };
        }
    }

    fn revise(&mut self, mut view: View) -> View {
        let shown = Shown::of(&view, self.told.len(), self.alerts_told);
        if self.shown.as_ref() != Some(&shown) {
            self.revision = Revision(self.revision.0.wrapping_add(1));
            self.shown = Some(shown);
        }
        view.revision = self.revision;
        view
    }
}
