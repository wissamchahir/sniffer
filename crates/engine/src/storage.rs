mod address_list;
mod columns;
mod database;
mod files;
mod history;
mod notebook;
mod notebook_file;
mod reply;
mod saved_file;
mod service;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::adapter::Choice;
use crate::alerts::{AlertSettings, switch_word};
use crate::devices::DeviceChoice;
use crate::formats::FormatChoices;
use crate::mirroring::Mirroring;
use crate::setting::{PlaceColumns, Setting, WindowWord};

#[cfg(any(test, feature = "testing"))]
use crate::folders::Folders;
use crate::hiding::{Rule, RuleBook};
pub use address_list::{AddressList, AddressListFailure};
pub use database::{DatabaseFailure, DatabaseRefusal};
#[cfg(any(test, feature = "testing"))]
pub(crate) use files::File;
pub use files::FileFailure;
#[cfg(test)]
use files::Unopened;
pub use history::{PeerHistory, PeerSummary, SeenCounts, SniffNumber, StoredJoin};
pub use notebook::{
    Attention, Edit, EditError, LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE, ListColor,
    ListName, Mark, NonEmptyText, PeerNotes, SavedList, SettingValue, TextKind, has_words,
};
use notebook::{Change, Notes, PeerLists, Settings};
pub use notebook_file::{
    Contents, Counts, EntryProblem, Export, ExportFailure, FORMAT, ImportFailure, ImportMode,
    ImportReport, LONGEST_FILE, MOST_ADDRESSES, NotebookFile, ReadProblem, SavedListProblem,
    Section, VERSION, read_bounded,
};
pub(crate) use reply::send;
pub use reply::{Pending, Problem, ProblemFailure, StorageReply, ask};
pub use saved_file::{Policy, SaveFailure, SavedFile};
pub use service::{Command, Event, StorageService};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub(crate) notes: Notes,
    pub(crate) lists: PeerLists,
    pub(crate) rules: RuleBook,
    pub(crate) settings: Settings,
    pub(crate) skipped: usize,
    pub(crate) notebook_problem: Option<Problem>,
    pub(crate) history_problem: Option<Problem>,
    pub(crate) final_save_problem: Option<Problem>,
    pub(crate) saved: LastSave,
    pub(crate) warnings: Vec<Problem>,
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
            Setting::CityColumn | Setting::RegionColumn | Setting::ZoneColumn => switch_word(
                setting
                    .column()
                    .is_some_and(|column| self.columns().is_shown(column)),
            )
            .to_owned(),
            Setting::Clock => self.format_choices().clock.word().to_owned(),
            Setting::Dates => self.format_choices().dates.word().to_owned(),
            Setting::Numbers => self.format_choices().numbers.word().to_owned(),
            Setting::DateZone => self.format_choices().zone.word().to_owned(),
            Setting::Addresses => self.format_choices().addresses.word().to_owned(),
            Setting::OwnAddresses => self.format_choices().own_addresses.word().to_owned(),
        }
    }

    #[must_use]
    pub fn format_choices(&self) -> FormatChoices {
        self.settings.formats().clone()
    }

    #[must_use]
    pub fn columns(&self) -> PlaceColumns {
        self.settings.columns()
    }

    #[must_use]
    pub fn alerts(&self) -> AlertSettings {
        self.settings.alerts()
    }

    #[must_use]
    pub fn window_choices(&self) -> BTreeMap<WindowWord, WindowWord> {
        self.settings.window().clone()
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
            label: self.notes.label(peer).map(str::to_owned),
            note: self.notes.note(peer).map(str::to_owned),
            lists: self.lists.of(peer),
        })
    }

    pub fn saved_lists(&self) -> Result<Vec<SavedList>, Problem> {
        self.readable()?;
        Ok(self.lists.saved().to_vec())
    }

    pub fn list_attention(&self) -> Result<BTreeMap<String, Attention>, Problem> {
        self.readable()?;
        Ok(self.lists.attention().clone())
    }

    pub fn rules(&self) -> Result<Vec<Rule>, Problem> {
        self.readable()?;
        Ok(self.rules.rules().to_vec())
    }

    #[must_use]
    pub fn label(&self, peer: IpAddr) -> Option<&str> {
        self.notes.label(peer)
    }

    #[must_use]
    pub fn note(&self, peer: IpAddr) -> Option<&str> {
        self.notes.note(peer)
    }

    pub fn labels(&self) -> Result<Vec<(IpAddr, String)>, Problem> {
        self.readable()?;
        Ok(self.label_pairs())
    }

    fn label_pairs(&self) -> Vec<(IpAddr, String)> {
        self.notes
            .labels()
            .map(|(peer, label)| (peer, label.to_owned()))
            .collect()
    }

    pub fn file(&self) -> Result<NotebookFile, Problem> {
        self.readable()?;
        Ok(NotebookFile {
            labels: self.label_pairs().into_iter().collect(),
            notes: self
                .notes
                .notes()
                .map(|(peer, note)| (peer, note.to_owned()))
                .collect(),
            lists: self
                .lists
                .members()
                .iter()
                .map(|(peer, names)| (*peer, names.clone()))
                .collect(),
            saved_lists: self.lists.saved().to_vec(),
        })
    }

    pub fn check_import(
        &self,
        file: &NotebookFile,
        mode: ImportMode,
    ) -> Result<ImportReport, Problem> {
        self.readable()?;
        Ok(notebook::check_import(self, file, mode)?)
    }

    pub fn check_add_to_list(
        &self,
        list: &ListName,
        addresses: &AddressList,
    ) -> Result<Counts, Problem> {
        self.readable()?;
        Ok(notebook::check_add_to_list(self, list, addresses)?)
    }

    pub(crate) fn apply(&mut self, change: Change) {
        match change {
            Change::Note(note_change) => self.notes.apply(note_change),
            Change::List(list_change) => self.lists.apply(list_change),
            Change::AddedRule(rule) => self.rules.insert(rule),
            Change::ChangedRule(rule) => self.rules.update(&rule),
            Change::RemovedRule(id) => self.rules.remove(id),
            Change::Set(values) => {
                for value in values {
                    self.settings.apply(value);
                }
            }
        }
    }
}

#[cfg(any(test, feature = "testing"))]
pub fn refuse_rule(folders: &Folders, pattern: &str) -> Result<(), Problem> {
    let escaped_pattern = pattern.replace('\'', "''");
    File::Notebook.open(folders.local())?.execute(&format!(
        "CREATE TRIGGER refuse BEFORE INSERT ON rules WHEN new.value = '{escaped_pattern}' BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;"
    ))?;
    Ok(())
}

#[cfg(any(test, feature = "testing"))]
pub fn refuse_setting(folders: &Folders, name: &str) -> Result<(), Problem> {
    let escaped_name = name.replace('\'', "''");
    File::Notebook.open(folders.local())?.execute(&format!(
        "CREATE TRIGGER refuse_setting BEFORE INSERT ON settings WHEN new.name = '{escaped_name}' BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;"
    ))?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
