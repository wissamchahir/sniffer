mod columns;
mod files;
mod history;
mod notebook;
mod notebook_file;
mod reply;
mod saved_file;
mod service;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::adapter::Choice;
use crate::alerts::{AlertSettings, switch_word};
use crate::mirroring::Mirroring;
use crate::setting::Setting;
use crate::watching::DeviceChoice;

pub use crate::database::{DatabaseFailure, DatabaseRefusal};
use crate::hiding::{Rule, RuleBook};
#[cfg(any(test, feature = "test-support"))]
pub(crate) use files::File;
pub use files::FileFailure;
#[cfg(test)]
use files::Unopened;
pub use history::{PeerHistory, SeenCounts, StoredJoin};
use notebook::{Change, Notes, PeerLists, Settings};
pub use notebook::{
    Edit, EditError, LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE, ListName, NonEmptyText,
    PeerNotes, Stamped, TextKind, has_words,
};
pub use notebook_file::{
    AddressList, AddressListFailure, Contents, Counts, EntryProblem, Export, ExportFailure, FORMAT,
    ImportFailure, ImportReport, LONGEST_FILE, MOST_ADDRESSES, NotebookFile, Section, VERSION,
};
pub use reply::{Problem, ProblemFailure, StorageReply, ask};
pub use saved_file::{Policy, SaveFailure, SavedFile};
pub use service::{Command, Event, Query, StorageService};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub(crate) notes: Notes,
    pub(crate) lists: PeerLists,
    pub(crate) rules: RuleBook,
    pub(crate) settings: Settings,
    pub skipped: usize,
    pub(crate) notebook_problem: Option<Problem>,
    pub history_problem: Option<Problem>,
    pub final_save_problem: Option<Problem>,
    pub saved: LastSave,
    pub warnings: Vec<Problem>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LastSave {
    #[default]
    Never,
    At(SystemTime),
}

impl LastSave {
    #[must_use]
    pub fn is_saved(self) -> bool {
        matches!(self, Self::At(_))
    }

    #[must_use]
    pub(crate) fn after(self, is_saved: bool, wall: SystemTime) -> Self {
        if is_saved { Self::At(wall) } else { self }
    }
}

impl Stored {
    #[must_use]
    pub fn choice(&self) -> &Choice {
        self.settings.choice()
    }

    #[must_use]
    pub fn device_choice(&self) -> DeviceChoice {
        self.settings.device()
    }

    #[must_use]
    pub fn mirroring(&self) -> Mirroring {
        self.settings.mirroring()
    }

    #[must_use]
    pub fn line_target(&self) -> IpAddr {
        self.settings.line_target()
    }

    #[must_use]
    pub fn is_lookups_enabled(&self) -> bool {
        self.settings.is_lookups_enabled()
    }

    #[must_use]
    pub fn setting(&self, setting: Setting) -> String {
        match setting {
            Setting::CaptureAdapter => self.choice().to_string(),
            Setting::CaptureDevice => self.device_choice().to_string(),
            Setting::LineTarget => self.line_target().to_string(),
            Setting::LookupsEnabled => switch_word(self.is_lookups_enabled()).to_owned(),
        }
    }

    #[must_use]
    pub fn alerts(&self) -> AlertSettings {
        self.settings.alerts()
    }

    pub(crate) fn readable(&self) -> Result<(), Problem> {
        match &self.notebook_problem {
            Some(problem) => Err(problem.clone()),
            None => Ok(()),
        }
    }

    pub fn notes(&self, peer: IpAddr) -> Result<PeerNotes, Problem> {
        self.readable()?;
        Ok(PeerNotes {
            label: self.notes.label(peer).cloned(),
            note: self.notes.note(peer).cloned(),
            lists: self.lists.of(peer),
        })
    }

    pub fn rules(&self) -> Result<Vec<Rule>, Problem> {
        self.readable()?;
        Ok(self.rules.rules().to_vec())
    }

    #[must_use]
    pub fn label(&self, peer: IpAddr) -> Option<&Stamped> {
        self.notes.label(peer)
    }

    #[must_use]
    pub fn note(&self, peer: IpAddr) -> Option<&Stamped> {
        self.notes.note(peer)
    }

    pub fn labels(&self) -> Result<Vec<(IpAddr, String)>, Problem> {
        self.readable()?;
        Ok(self
            .notes
            .labels()
            .map(|(peer, label)| (peer, label.text.clone()))
            .collect())
    }

    pub fn file(&self) -> Result<NotebookFile, Problem> {
        self.readable()?;
        Ok(NotebookFile {
            labels: self
                .notes
                .labels()
                .map(|(peer, label)| (peer, label.text.clone()))
                .collect(),
            notes: self
                .notes
                .notes()
                .map(|(peer, note)| (peer, note.text.clone()))
                .collect(),
            lists: self
                .lists
                .members()
                .iter()
                .map(|(peer, names)| (*peer, names.clone()))
                .collect(),
        })
    }

    pub fn check_import(
        &self,
        file: &NotebookFile,
        is_replace: bool,
    ) -> Result<ImportReport, Problem> {
        self.readable()?;
        let mut report = ImportReport::default();
        for (peer, text) in &file.labels {
            count_text(
                self.notes.label(*peer).map(|stamped| stamped.text.as_str()),
                text,
                is_replace,
                &mut report.labels,
            );
        }
        for (peer, text) in &file.notes {
            count_text(
                self.notes.note(*peer).map(|stamped| stamped.text.as_str()),
                text,
                is_replace,
                &mut report.notes,
            );
        }
        for (peer, lists) in &file.lists {
            for list in lists {
                if self.lists.has(*peer, list) {
                    report.lists.keep();
                } else {
                    report.lists.add();
                }
            }
        }
        Ok(report)
    }

    pub fn check_add_to_list(
        &self,
        list: &ListName,
        addresses: &AddressList,
    ) -> Result<Counts, Problem> {
        self.readable()?;
        let mut counts = Counts::default();
        let peers: BTreeSet<IpAddr> = addresses.addresses().iter().copied().collect();
        for peer in peers {
            if self.lists.has(peer, list.text()) {
                counts.keep();
            } else {
                counts.add();
            }
        }
        Ok(counts)
    }

    pub(crate) fn apply(&mut self, change: Change) {
        match change {
            Change::Note(change) => self.notes.apply(change),
            Change::List(change) => self.lists.apply(change),
            Change::AddedRule(rule) => self.rules.insert(rule),
            Change::ChangedRule(rule) => self.rules.update(&rule),
            Change::RemovedRule(id) => self.rules.remove(id),
            Change::Chose(choice) => self.settings.apply_choice(choice),
            Change::ChoseDevice(device) => self.settings.apply_device(device),
            Change::ChoseMirroring(mirroring) => self.settings.apply_mirroring(mirroring),
            Change::ChoseTarget(target) => self.settings.apply_line_target(target),
            Change::SetLookups(is_enabled) => self.settings.apply_lookups_enabled(is_enabled),
            Change::SetAlert { kind, is_enabled } => self.settings.apply_alert(kind, is_enabled),
        }
    }
}

fn count_text(current: Option<&str>, given: &str, is_replace: bool, counts: &mut Counts) {
    match current.filter(|text| has_words(text)) {
        None => counts.add(),
        Some(current) if is_replace && current != given => counts.replace(),
        Some(_) => counts.keep(),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn refuse_rule(folders: &crate::folders::Folders, pattern: &str) -> Result<(), Problem> {
    let pattern = pattern.replace('\'', "''");
    File::Notebook.open(folders.local())?.execute(&format!(
        "CREATE TRIGGER refuse BEFORE INSERT ON rules WHEN new.value = '{pattern}' BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;"
    ))?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
