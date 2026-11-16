mod columns;
mod files;
mod history;
mod notebook;
mod notebook_file;
mod reply;
mod service;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::adapter::Choice;
use crate::alerts::AlertSettings;
use crate::mirroring::Mirroring;
use crate::watching::DeviceChoice;

pub use crate::database::{DatabaseFailure, DatabaseRefusal};
use crate::hiding::{Rule, RuleBook};
#[cfg(any(test, feature = "test-support"))]
use files::File;
#[cfg(test)]
use files::Unopened;
pub use files::{FileFailure, sweep_parts, write_atomically};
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
pub(crate) mod tests {
    use crate::database::DatabaseFailure;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Cursor;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::{
        AddressList, Command, Contents, Counts, Edit, EditError, Event, ExportFailure, File,
        FileFailure, ImportFailure, LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE, LastSave,
        ListName, NonEmptyText, NotebookFile, Problem, ProblemFailure, Query, StorageReply,
        StorageService, Stored, TextKind, ask, refuse_rule,
    };
    use crate::adapter::Choice;
    use crate::block::AddressBlock;
    use crate::capturing::{CaptureState, Closing, Feed};
    use crate::datagram::Direction;
    use crate::folders::{FolderError, Folders};
    use crate::hiding::{HideError, Outcome, Protocol, Rule, RuleId, Target};
    use crate::line::{Pinger, Reply};
    use crate::lists::Observed;
    use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
    use crate::location::{AsNumber, Country};
    use crate::lock::Recovered;
    use crate::message::Message;
    use crate::service::{Changes, Sink, start};
    use crate::sniffer::{Need, Readiness, Sniffer, StopError, StorageOnly, Why};
    use crate::storage::history;
    use crate::storage::history::tests::datagram_at;
    #[cfg(unix)]
    use crate::storage::service::open_file;
    use crate::test_support::Scratch;
    use crate::test_support::{FRIEND, ManualClock, TestCapture, TestEngine, approved};
    use crate::test_support::{PATIENCE, has_started, settle, until};

    pub(crate) fn refuse_joins(folders: &Folders) {
        let database = File::History.open(folders.local()).expect("history opens");
        database
            .execute(
                "CREATE TRIGGER refuse BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;",
            )
            .expect("a trigger that refuses");
    }

    fn sniffer(folders: Result<Folders, FolderError>, computer: TestCapture) -> Sniffer {
        sniffer_on(folders, computer, &ManualClock::default())
    }

    fn sniffer_on(
        folders: Result<Folders, FolderError>,
        computer: TestCapture,
        clock: &ManualClock,
    ) -> Sniffer {
        TestEngine::default()
            .capturing(computer)
            .with_folders(folders)
            .on(clock)
            .build()
            .expect("the services start")
    }

    fn label(text: &str) -> Edit {
        Edit::Label {
            peer: FRIEND.into(),
            text: NonEmptyText::parse(text),
        }
    }

    fn rule_targets() -> [Target; 5] {
        [
            Target::Address(FRIEND.into()),
            Target::Block(AddressBlock::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")),
            Target::Network(AsNumber(13_335)),
            Target::Organization("Example Mobile".to_owned()),
            Target::Type(IpType::GameServer),
        ]
    }

    fn saved_rules(sniffer: &Sniffer) -> [RuleId; 5] {
        rule_targets().map(|target| {
            match ask(sniffer.storage_handle(), |reply| {
                Command::Hide(approved(target), reply)
            })
            .as_deref()
            {
                Ok([Outcome::Added(id)]) => *id,
                saved => panic!("one rule is added, not {saved:?}"),
            }
        })
    }

    fn kept(stored: &Stored) -> Vec<(RuleId, Target, bool)> {
        stored
            .rules
            .rules()
            .iter()
            .map(|rule| (rule.id, rule.target.clone(), rule.is_on))
            .collect()
    }

    #[test]
    fn a_failed_save_keeps_the_time_of_the_last_good_one() {
        let first = std::time::UNIX_EPOCH + Duration::from_secs(10);
        let later = std::time::UNIX_EPOCH + Duration::from_secs(20);
        let saved = LastSave::Never.after(true, first);
        assert_eq!(saved, LastSave::At(first));
        assert_eq!(saved.after(false, later), LastSave::At(first));
        assert_eq!(saved.after(true, later), LastSave::At(later));
        assert_eq!(LastSave::Never.after(false, later), LastSave::Never);
        assert!(!LastSave::Never.is_saved());
    }

    #[test]
    fn a_saved_line_target_is_used_by_the_next_sniffer() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let storage = StorageOnly::open(Ok(folders.clone())).expect("the storage opens");
        let target = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
        assert_eq!(storage.edit(Edit::LineTarget(target)), Ok(()));
        assert_eq!(storage.stop(), Ok(()));
        let pinger = RecordingPinger::default();
        let sniffer = TestEngine::default()
            .capturing(TestCapture::opened())
            .with_folders(Ok(folders))
            .pinging(pinger.clone())
            .build()
            .expect("the services start");
        assert_eq!(sniffer.line_target(), target);
        assert!(has_started(&sniffer));
        assert!(until(&sniffer, || { !pinger.asked().is_empty() }));
        assert_eq!(pinger.asked(), [target]);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[derive(Clone, Default)]
    struct RecordingPinger {
        asked: Arc<Mutex<Vec<IpAddr>>>,
    }

    impl RecordingPinger {
        fn asked(&self) -> Vec<IpAddr> {
            self.asked.lock().recovered().clone()
        }
    }

    impl Pinger for RecordingPinger {
        fn echo(&self, target: IpAddr, _timeout: Duration, _hop_limit: Option<u8>) -> Reply {
            self.asked.lock().recovered().push(target);
            Reply::TimedOut
        }
    }

    #[test]
    fn hide_rules_saved_in_the_notebook_hide_the_same_peers_after_a_restart() {
        let scratch = Scratch::new();
        let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let targets = rule_targets();
        let ids = saved_rules(&first);
        assert_eq!(
            ask(first.storage_handle(), |reply| Command::Hide(
                approved(Target::Network(AsNumber(13_335))),
                reply
            )),
            Ok(vec![Outcome::AlreadyOn(ids[2])])
        );
        assert_eq!(
            ask(first.storage_handle(), |reply| {
                Command::TurnRuleOff(RuleId(99), reply)
            }),
            Err(Problem::Edit(EditError::NoSuchRule))
        );
        assert_eq!(
            ask(first.storage_handle(), |reply| {
                Command::TurnRuleOff(ids[1], reply)
            }),
            Ok(())
        );
        assert_eq!(
            ask(first.storage_handle(), |reply| {
                Command::RemoveRule(ids[0], reply)
            }),
            Ok(())
        );
        assert_eq!(
            ask(first.storage_handle(), |reply| {
                Command::RemoveRule(ids[0], reply)
            }),
            Err(Problem::Edit(EditError::NoSuchRule))
        );
        let before = first.storage_handle().read(kept);
        assert_eq!(first.stop(), Ok(()));
        let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(second.storage_handle().read(kept), before);
        assert_eq!(
            before,
            [
                (ids[1], targets[1].clone(), false),
                (ids[2], targets[2].clone(), true),
                (ids[3], targets[3].clone(), true),
                (ids[4], targets[4].clone(), true),
            ]
        );
        assert_eq!(second.stop(), Ok(()));
    }

    #[test]
    fn a_removed_rule_number_is_never_reused() {
        let scratch = Scratch::new();
        let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(
            saved_rules(&first),
            [RuleId(1), RuleId(2), RuleId(3), RuleId(4), RuleId(5),]
        );
        let added = RuleId(6);
        assert_eq!(
            first.hide(
                vec![Target::Address(Ipv4Addr::new(203, 0, 113, 8).into())],
                &[]
            ),
            Ok(vec![Outcome::Added(added)])
        );
        assert_eq!(
            ask(first.storage_handle(), |reply| {
                Command::RemoveRule(added, reply)
            }),
            Ok(())
        );
        assert_eq!(
            first.hide(
                vec![Target::Address(Ipv4Addr::new(203, 0, 113, 9).into())],
                &[]
            ),
            Ok(vec![Outcome::Added(RuleId(7))])
        );
        assert_eq!(first.stop(), Ok(()));
    }

    #[test]
    fn hiding_keeps_a_rule_already_on_turns_on_one_off_and_adds_the_rest() {
        const QUIET: Duration = Duration::from_millis(300);
        let scratch = Scratch::new();
        let sniffer = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let friend = || Target::Address(FRIEND.into());
        let hosting = || Target::Type(IpType::Hosting);
        assert_eq!(
            sniffer.hide(vec![friend()], &[]),
            Ok(vec![Outcome::Added(RuleId(1))])
        );
        assert_eq!(
            ask(sniffer.storage_handle(), |reply| {
                Command::TurnRuleOff(RuleId(1), reply)
            }),
            Ok(())
        );
        assert_eq!(
            sniffer.hide(vec![hosting(), friend()], &[]),
            Ok(vec![
                Outcome::Added(RuleId(2)),
                Outcome::TurnedOn(RuleId(1))
            ])
        );
        let rules = sniffer.rules().expect("the rules");
        assert_eq!(
            rules,
            [
                Rule {
                    id: RuleId(1),
                    target: friend(),
                    is_on: true,
                },
                Rule {
                    id: RuleId(2),
                    target: hosting(),
                    is_on: true,
                },
            ]
        );
        loop {
            let started = Instant::now();
            sniffer.wait(QUIET);
            if started.elapsed() >= QUIET {
                break;
            }
        }
        assert_eq!(
            sniffer.hide(vec![friend(), hosting()], &[]),
            Ok(vec![
                Outcome::AlreadyOn(RuleId(1)),
                Outcome::AlreadyOn(RuleId(2))
            ])
        );
        let started = Instant::now();
        sniffer.wait(QUIET);
        assert!(
            started.elapsed() >= QUIET,
            "a rule already on was written again"
        );
        assert_eq!(sniffer.rules(), Ok(rules));
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn a_hide_that_fails_partway_changes_no_rule() {
        let scratch = Scratch::new();
        let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let friend = || Target::Address(FRIEND.into());
        let hosting = || Target::Type(IpType::Hosting);
        let refused = || Target::Address(Ipv4Addr::new(203, 0, 113, 9).into());
        assert_eq!(
            first.hide(vec![friend()], &[]),
            Ok(vec![Outcome::Added(RuleId(1))])
        );
        assert_eq!(
            ask(first.storage_handle(), |reply| {
                Command::TurnRuleOff(RuleId(1), reply)
            }),
            Ok(())
        );
        let before = first.rules().expect("the rules");
        assert_eq!(first.stop(), Ok(()));
        assert_eq!(refuse_rule(&scratch.folders(), "203.0.113.9"), Ok(()));
        let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(
            second.hide(vec![friend(), hosting(), refused()], &[]),
            Err(HideError::Unsaved(Problem::Edit(EditError::DuplicateRule)))
        );
        assert_eq!(second.rules().as_ref(), Ok(&before));
        assert_eq!(second.stop(), Ok(()));
        let third = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(third.rules(), Ok(before));
        assert_eq!(third.stop(), Ok(()));
    }

    #[test]
    fn saved_country_and_port_rules_hide_their_peers_after_a_restart() {
        let scratch = Scratch::new();
        let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let country = Target::Country(Country {
            code: "FI".to_owned(),
        });
        let port = Target::Port {
            port: 3074,
            protocol: Some(Protocol::Udp),
        };
        assert_eq!(
            first.hide(vec![country.clone(), port.clone()], &[]),
            Ok(vec![Outcome::Added(RuleId(1)), Outcome::Added(RuleId(2))])
        );
        assert_eq!(first.stop(), Ok(()));
        let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(
            second.storage_handle().read(kept),
            [(RuleId(1), country, true), (RuleId(2), port, true)]
        );
        let peer = |address: Ipv4Addr, country: Option<&str>, ports: Vec<u16>| Observed {
            address: address.into(),
            network: None,
            organization: None,
            country: country.map(str::to_owned),
            ports,
            classification: Classification::Known(Typing {
                ip_type: IpType::Isp,
                matched: Matched::Hostname,
                is_stale: false,
            }),
            classification_source: None,
        };
        let hidden_by = |sniffer: &Sniffer| {
            sniffer.storage_handle().read(|stored| {
                stored
                    .rules
                    .sort([
                        peer(Ipv4Addr::new(192, 0, 2, 1), Some("FI"), vec![50_000]),
                        peer(Ipv4Addr::new(192, 0, 2, 2), Some("SE"), vec![50_000, 3074]),
                        peer(Ipv4Addr::new(192, 0, 2, 3), Some("SE"), vec![50_000]),
                    ])
                    .hidden
                    .iter()
                    .map(|(peer, rule)| (peer.address, rule.id))
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(
            hidden_by(&second),
            [
                (Ipv4Addr::new(192, 0, 2, 1).into(), RuleId(1)),
                (Ipv4Addr::new(192, 0, 2, 2).into(), RuleId(2)),
            ]
        );
        assert_eq!(
            ask(second.storage_handle(), |reply| {
                Command::RemoveRule(RuleId(1), reply)
            }),
            Ok(())
        );
        assert_eq!(second.stop(), Ok(()));
        let third = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(
            hidden_by(&third),
            [(Ipv4Addr::new(192, 0, 2, 2).into(), RuleId(2))]
        );
        assert_eq!(third.stop(), Ok(()));
    }

    #[test]
    fn a_saved_organization_rule_hides_the_peer_it_names() {
        let scratch = Scratch::new();
        let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let targets = rule_targets();
        saved_rules(&first);
        let peer = |address: Ipv4Addr, organization: Option<&str>| Observed {
            address: address.into(),
            network: None,
            organization: organization.map(str::to_owned),
            country: None,
            ports: Vec::new(),
            classification: Classification::Known(Typing {
                ip_type: IpType::Mobile,
                matched: Matched::Hostname,
                is_stale: false,
            }),
            classification_source: None,
        };
        let (shown, hidden) = first.storage_handle().read(|stored| {
            let sorted = stored.rules.sort([
                peer(Ipv4Addr::new(192, 0, 2, 1), None),
                peer(Ipv4Addr::new(81, 2, 69, 160), Some("Example Mobile")),
            ]);
            (
                sorted
                    .shown
                    .iter()
                    .map(|peer| peer.address)
                    .collect::<Vec<_>>(),
                sorted
                    .hidden
                    .iter()
                    .map(|(peer, rule)| (peer.address, rule.target.clone()))
                    .collect::<Vec<_>>(),
            )
        });
        assert_eq!(shown, [IpAddr::from(Ipv4Addr::new(192, 0, 2, 1))]);
        assert_eq!(
            hidden,
            [(Ipv4Addr::new(81, 2, 69, 160).into(), targets[3].clone())]
        );
        assert_eq!(first.stop(), Ok(()));
    }

    #[test]
    fn a_rule_saved_after_its_storage_stopped_says_its_storage_stopped() {
        let scratch = Scratch::new();
        let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let commands = first.storage_handle().commands();
        let (reply, answer) = StorageReply::channel();
        assert_eq!(first.stop(), Ok(()));
        commands.has_sent(Command::Hide(
            approved(Target::Address(FRIEND.into())),
            reply,
        ));
        assert_eq!(answer.recv(), Ok(Err(Problem::Stopped)));
    }

    #[test]
    fn a_saved_label_is_published_before_the_reply_and_kept_after_a_restart() {
        let scratch = Scratch::new();
        let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let (published, heard) = mpsc::channel();
        let view = first.storage_handle().view();
        let reply = StorageReply::to(Sink::new(move |_answer| {
            published
                .send(view.read(|stored| stored.label(FRIEND.into()).cloned()))
                .is_ok()
        }));
        assert!(
            first
                .storage_handle()
                .has_sent(Command::Edit(label("Friend"), reply))
        );
        let at_reply = heard.recv_timeout(PATIENCE).expect("the reply arrives");
        assert_eq!(at_reply.map(|label| label.text), Some("Friend".to_owned()));
        let refused = ask(first.storage_handle(), |reply| {
            Command::Edit(
                Edit::AddToList {
                    list: String::new(),
                    peer: FRIEND.into(),
                },
                reply,
            )
        });
        assert_eq!(refused, Err(Problem::Edit(EditError::EmptyListName)));
        assert_eq!(first.stop(), Ok(()));
        let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let kept = second
            .storage_handle()
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
    }

    #[test]
    fn an_ipv6_label_and_an_ipv6_block_rule_survive_a_restart_and_hide_the_peer() {
        const FRIEND6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
        let scratch = Scratch::new();
        let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(
            ask(first.storage_handle(), |reply| Command::Edit(
                Edit::Label {
                    peer: IpAddr::V6(FRIEND6),
                    text: NonEmptyText::parse("Friend"),
                },
                reply
            )),
            Ok(())
        );
        let block = AddressBlock::try_from("2001:4860::/32").expect("an IPv6 block");
        assert_eq!(
            first.hide(vec![Target::Block(block)], &[]),
            Ok(vec![Outcome::Added(RuleId(1))])
        );
        assert_eq!(first.stop(), Ok(()));
        let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let kept = second
            .storage_handle()
            .read(|stored| stored.label(IpAddr::V6(FRIEND6)).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
        let (rules, shown, hidden) = second.storage_handle().read(|stored| {
            let rules = stored
                .rules
                .rules()
                .iter()
                .map(|rule| (rule.id, rule.target.clone()))
                .collect::<Vec<_>>();
            let sorted = stored.rules.sort([Observed {
                address: IpAddr::V6(FRIEND6),
                network: None,
                organization: None,
                country: None,
                ports: Vec::new(),
                classification: Classification::Known(Typing {
                    ip_type: IpType::Isp,
                    matched: Matched::Hostname,
                    is_stale: false,
                }),
                classification_source: None,
            }]);
            (
                rules,
                sorted.shown.len(),
                sorted
                    .hidden
                    .iter()
                    .map(|(peer, rule)| (peer.address, rule.id))
                    .collect::<Vec<_>>(),
            )
        });
        assert_eq!(rules, [(RuleId(1), Target::Block(block))]);
        assert_eq!(shown, 0);
        assert_eq!(hidden, [(IpAddr::V6(FRIEND6), RuleId(1))]);
        assert_eq!(second.stop(), Ok(()));
    }

    #[test]
    fn an_edit_answers_from_its_commit_and_a_bad_row_leaves_the_rest_readable() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let database = File::Notebook.open(folders.local()).expect("a notebook");
        database
            .execute("INSERT INTO peers(address, label) VALUES ('203.0.113.7', 'Friend'); INSERT INTO lists(name) VALUES (CAST(x'ff' AS TEXT));")
            .expect("a saved label and a bad list row");
        drop(database);
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        assert_eq!(opened.storage_handle().read(|stored| stored.skipped), 1);
        assert_eq!(
            opened
                .storage_handle()
                .read(|stored| stored.notebook_problem.clone()),
            None
        );
        let published = |sniffer: &Sniffer| {
            sniffer
                .storage_handle()
                .read(|stored| stored.label(FRIEND.into()).map(|label| label.text.clone()))
        };
        assert_eq!(published(&opened), Some("Friend".to_owned()));
        assert_eq!(
            ask(opened.storage_handle(), |reply| Command::Edit(
                label("Best friend"),
                reply
            )),
            Ok(())
        );
        assert_eq!(published(&opened), Some("Best friend".to_owned()));
        assert_eq!(opened.stop(), Ok(()));
        let again = sniffer(Ok(folders), TestCapture::opened());
        assert_eq!(published(&again), Some("Best friend".to_owned()));
    }

    #[test]
    fn exports_imports_and_reimports_a_notebook_with_ipv4_ipv6_and_escaped_text() {
        const FRIEND6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
        let first = Scratch::new();
        let storage = StorageOnly::open(Ok(first.folders())).expect("the storage starts");
        for edit in [
            Edit::Label {
                peer: FRIEND.into(),
                text: NonEmptyText::parse("Friend \"from\" GTA\\heist"),
            },
            Edit::Note {
                peer: FRIEND.into(),
                text: NonEmptyText::parse("Met in a heist\tat 03:00\nSecond line"),
            },
            Edit::Label {
                peer: IpAddr::V6(FRIEND6),
                text: NonEmptyText::parse("Café six"),
            },
            Edit::AddToList {
                list: "Friends".to_owned(),
                peer: FRIEND.into(),
            },
            Edit::AddToList {
                list: "Watch".to_owned(),
                peer: IpAddr::V6(FRIEND6),
            },
            Edit::Choose(Choice::Chosen(crate::adapter::AdapterId::of(
                "{D2C4A6E8-1B3D}",
            ))),
        ] {
            storage.edit(edit).expect("the edit is saved");
        }
        let export = storage.export().expect("the notebook exports");
        assert!(!export.text().contains("D2C4A6E8"));
        assert_eq!(
            export.contents(),
            Contents {
                labels: 2,
                notes: 1,
                lists: 2
            }
        );
        let exported = read_back(&storage);
        assert_eq!(
            NotebookFile::read(export.text().as_bytes()),
            Ok(exported.clone())
        );
        assert_eq!(storage.stop(), Ok(()));

        let second = Scratch::new();
        let storage = StorageOnly::open(Ok(second.folders())).expect("the storage starts");
        let report = storage.import(exported.clone(), false).expect("it imports");
        assert_eq!(
            report,
            super::ImportReport {
                labels: Counts {
                    added: 2,
                    kept: 0,
                    replaced: 0
                },
                notes: Counts {
                    added: 1,
                    kept: 0,
                    replaced: 0
                },
                lists: Counts {
                    added: 2,
                    kept: 0,
                    replaced: 0
                },
            }
        );
        assert_eq!(read_back(&storage), exported);
        assert_eq!(storage.stop(), Ok(()));
    }

    fn read_back(storage: &StorageOnly) -> NotebookFile {
        let export = storage.export().expect("the notebook exports");
        NotebookFile::read(export.text().as_bytes()).expect("the export reads back")
    }

    fn import_file(text: &str) -> NotebookFile {
        NotebookFile {
            labels: BTreeMap::from([
                (IpAddr::from(FRIEND), text.to_owned()),
                (
                    IpAddr::from(Ipv4Addr::new(198, 51, 100, 20)),
                    "New".to_owned(),
                ),
            ]),
            notes: BTreeMap::from([(IpAddr::from(FRIEND), format!("{text} note"))]),
            lists: BTreeMap::from([(
                IpAddr::from(FRIEND),
                BTreeSet::from(["Friends".to_owned(), "Watch".to_owned()]),
            )]),
        }
    }

    #[test]
    fn import_keeps_the_pcs_own_and_replace_makes_the_file_win() {
        let scratch = Scratch::new();
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        for edit in [
            label("Own"),
            Edit::Note {
                peer: FRIEND.into(),
                text: NonEmptyText::parse("Own note"),
            },
            Edit::AddToList {
                list: "Friends".to_owned(),
                peer: FRIEND.into(),
            },
        ] {
            storage.edit(edit).expect("the edit is saved");
        }
        let merged = storage
            .import(import_file("File"), false)
            .expect("the import merges");
        assert_eq!(
            merged,
            super::ImportReport {
                labels: Counts {
                    added: 1,
                    kept: 1,
                    replaced: 0
                },
                notes: Counts {
                    added: 0,
                    kept: 1,
                    replaced: 0
                },
                lists: Counts {
                    added: 1,
                    kept: 1,
                    replaced: 0
                },
            }
        );
        let kept = read_back(&storage);
        assert_eq!(
            kept.labels.get(&IpAddr::from(FRIEND)),
            Some(&"Own".to_owned())
        );
        assert_eq!(
            kept.notes.get(&IpAddr::from(FRIEND)),
            Some(&"Own note".to_owned())
        );
        assert_eq!(
            kept.lists.get(&IpAddr::from(FRIEND)),
            Some(&BTreeSet::from(["Friends".to_owned(), "Watch".to_owned()]))
        );
        assert_eq!(
            kept.labels
                .get(&IpAddr::from(Ipv4Addr::new(198, 51, 100, 20))),
            Some(&"New".to_owned())
        );

        let replaced = storage
            .import(import_file("File"), true)
            .expect("the import replaces");
        assert_eq!(
            replaced,
            super::ImportReport {
                labels: Counts {
                    added: 0,
                    kept: 1,
                    replaced: 1
                },
                notes: Counts {
                    added: 0,
                    kept: 0,
                    replaced: 1
                },
                lists: Counts {
                    added: 0,
                    kept: 2,
                    replaced: 0
                },
            }
        );
        let won = read_back(&storage);
        assert_eq!(
            won.labels.get(&IpAddr::from(FRIEND)),
            Some(&"File".to_owned())
        );
        assert_eq!(
            won.notes.get(&IpAddr::from(FRIEND)),
            Some(&"File note".to_owned())
        );
        assert_eq!(
            won.lists.get(&IpAddr::from(FRIEND)),
            Some(&BTreeSet::from(["Friends".to_owned(), "Watch".to_owned()]))
        );
        assert_eq!(storage.stop(), Ok(()));
    }

    #[test]
    fn importing_one_file_twice_with_replace_reports_nothing_replaced() {
        let scratch = Scratch::new();
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        storage
            .import(import_file("File"), true)
            .expect("the first import adds");
        let before = read_back(&storage);
        let again = storage
            .import(import_file("File"), true)
            .expect("the second import keeps");
        assert_eq!(
            again,
            super::ImportReport {
                labels: Counts {
                    added: 0,
                    kept: 2,
                    replaced: 0
                },
                notes: Counts {
                    added: 0,
                    kept: 1,
                    replaced: 0
                },
                lists: Counts {
                    added: 0,
                    kept: 2,
                    replaced: 0
                },
            }
        );
        assert_eq!(read_back(&storage), before);
        assert_eq!(storage.stop(), Ok(()));
    }

    #[test]
    fn a_bad_entry_changes_nothing() {
        let scratch = Scratch::new();
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        storage.edit(label("Own")).expect("the edit is saved");
        let before = read_back(&storage);
        let text = r#"{"format":"sniffer-notebook","version":1,"labels":{"198.51.100.20":"Good","203.0.113.7.8":"Bad"},"notes":{},"lists":{}}"#;
        assert_eq!(
            NotebookFile::read(Cursor::new(text)),
            Err(ImportFailure::Entry {
                address: Message::new("203.0.113.7.8"),
                problem: super::EntryProblem::NotAnAddress
            })
        );
        assert_eq!(read_back(&storage), before);
        assert_eq!(storage.stop(), Ok(()));
    }

    #[test]
    fn checking_an_import_or_a_list_file_reports_counts_and_refused_lines_without_saving() {
        let scratch = Scratch::new();
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        storage.edit(label("Own")).expect("the edit is saved");
        storage
            .edit(Edit::AddToList {
                list: "Friends".to_owned(),
                peer: FRIEND.into(),
            })
            .expect("the peer is on the list");
        let before = read_back(&storage);
        assert_eq!(
            storage.check_import(&import_file("File"), false),
            Ok(super::ImportReport {
                labels: Counts {
                    added: 1,
                    kept: 1,
                    replaced: 0,
                },
                notes: Counts {
                    added: 1,
                    kept: 0,
                    replaced: 0,
                },
                lists: Counts {
                    added: 1,
                    kept: 1,
                    replaced: 0,
                },
            })
        );
        assert_eq!(
            storage.check_import(&import_file("File"), true),
            Ok(super::ImportReport {
                labels: Counts {
                    added: 1,
                    kept: 0,
                    replaced: 1,
                },
                notes: Counts {
                    added: 1,
                    kept: 0,
                    replaced: 0,
                },
                lists: Counts {
                    added: 1,
                    kept: 1,
                    replaced: 0,
                },
            })
        );
        let checked = AddressList::check(Cursor::new(
            "203.0.113.7\nnot-an-address\n198.51.100.20\nstill-bad\n",
        ))
        .expect("the list checks");
        assert_eq!(checked.refused_lines(), [2, 4]);
        let friends = ListName::parse("Friends").expect("a list name");
        assert_eq!(
            storage.check_add_to_list(&friends, &checked),
            Ok(Counts {
                added: 1,
                kept: 1,
                replaced: 0,
            })
        );
        assert_eq!(read_back(&storage), before);
        assert_eq!(storage.stop(), Ok(()));
    }

    fn addresses(text: &str) -> AddressList {
        AddressList::read(Cursor::new(text)).expect("an address list")
    }

    #[test]
    fn adds_every_address_to_a_list_once_and_keeps_one_already_on_it() {
        let scratch = Scratch::new();
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        storage
            .edit(Edit::AddToList {
                list: "Friends".to_owned(),
                peer: FRIEND.into(),
            })
            .expect("the edit is saved");
        let friends = ListName::parse("Friends").expect("a list name");
        assert_eq!(
            storage.add_to_list(
                friends.clone(),
                addresses("203.0.113.7\n198.51.100.20\n198.51.100.20\n")
            ),
            Ok(Counts {
                added: 1,
                kept: 1,
                replaced: 0
            })
        );
        let lists = BTreeSet::from(["Friends".to_owned()]);
        assert_eq!(
            read_back(&storage).lists,
            BTreeMap::from([
                (IpAddr::from(Ipv4Addr::new(198, 51, 100, 20)), lists.clone()),
                (IpAddr::from(FRIEND), lists.clone()),
            ])
        );
        assert_eq!(
            storage
                .notes(Ipv4Addr::new(198, 51, 100, 20).into())
                .map(|notes| notes.lists),
            Ok(lists)
        );
        assert_eq!(
            storage.add_to_list(friends, addresses("")),
            Ok(Counts::default())
        );
        assert_eq!(storage.stop(), Ok(()));
    }

    #[test]
    fn an_add_to_a_list_that_fails_part_way_adds_nobody() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        File::Notebook
            .open(folders.local())
            .expect("the notebook opens")
            .execute(
                "CREATE TRIGGER refuse BEFORE INSERT ON members WHEN new.address = '203.0.113.7' BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;",
            )
            .expect("a refusing member table");
        let storage = StorageOnly::open(Ok(folders)).expect("the storage starts");
        assert_eq!(
            storage.add_to_list(
                ListName::parse("Friends").expect("a list name"),
                addresses("198.51.100.20\n203.0.113.7\n")
            ),
            Err(Problem::Failed(ProblemFailure::Refused(
                DatabaseFailure::Said(Message::new("the disk said no"))
            )))
        );
        assert_eq!(read_back(&storage), NotebookFile::default());
        assert_eq!(
            storage
                .notes(Ipv4Addr::new(198, 51, 100, 20).into())
                .map(|notes| notes.lists),
            Ok(BTreeSet::new())
        );
        assert_eq!(storage.stop(), Ok(()));
    }

    #[test]
    fn an_import_that_fails_half_way_writes_nothing() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let database = File::Notebook
            .open(folders.local())
            .expect("the notebook opens");
        database
            .execute("DROP TABLE members;")
            .expect("a broken list table");
        drop(database);
        let storage = StorageOnly::open(Ok(folders.clone())).expect("the storage starts");
        let file = NotebookFile {
            labels: BTreeMap::from([(IpAddr::from(FRIEND), "Friend".to_owned())]),
            notes: BTreeMap::from([(IpAddr::from(FRIEND), "Note".to_owned())]),
            lists: BTreeMap::from([(IpAddr::from(FRIEND), BTreeSet::from(["Friends".to_owned()]))]),
        };
        assert!(matches!(
            storage.import(file, false),
            Err(Problem::Failed(_))
        ));
        assert_eq!(storage.stop(), Ok(()));
        let database = File::Notebook
            .open(folders.local())
            .expect("the notebook reopens");
        let mut rows = 0;
        database
            .prepare("SELECT count(*) FROM peers")
            .expect("a query")
            .rows(&[], |row| {
                rows = row.required_integer(0)?;
                Ok(())
            })
            .expect("its answer");
        assert_eq!(rows, 0);
    }

    #[test]
    fn every_notebook_read_refuses_the_problem_the_notebook_reported() {
        let scratch = Scratch::new();
        let first = StorageOnly::open(Ok(scratch.folders())).expect("the first storage");
        first.edit(label("Own")).expect("the edit is saved");
        let second = StorageOnly::open(Ok(scratch.folders())).expect("the second storage");
        assert_eq!(second.export(), Err(ExportFailure::Notebook(Problem::Held)));
        assert_eq!(second.notes(FRIEND.into()), Err(Problem::Held));
        let held = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(held.notes(FRIEND.into()), Err(Problem::Held));
        assert_eq!(held.rules(), Err(Problem::Held));
        assert_eq!(held.stop(), Ok(()));
        assert_eq!(second.stop(), Ok(()));
        assert_eq!(
            first
                .notes(FRIEND.into())
                .map(|notes| notes.label.map(|label| label.text)),
            Ok(Some("Own".to_owned()))
        );
        assert_eq!(first.stop(), Ok(()));
    }

    #[test]
    fn a_label_note_or_list_name_past_its_limit_is_refused() {
        let scratch = Scratch::new();
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        let cases = [
            (
                Edit::Label {
                    peer: FRIEND.into(),
                    text: NonEmptyText::parse(&"a".repeat(LONGEST_LABEL + 1)),
                },
                TextKind::Label,
                LONGEST_LABEL,
            ),
            (
                Edit::Note {
                    peer: FRIEND.into(),
                    text: NonEmptyText::parse(&"a".repeat(LONGEST_NOTE + 1)),
                },
                TextKind::Note,
                LONGEST_NOTE,
            ),
            (
                Edit::AddToList {
                    list: "a".repeat(LONGEST_LIST_NAME + 1),
                    peer: FRIEND.into(),
                },
                TextKind::ListName,
                LONGEST_LIST_NAME,
            ),
        ];
        for (edit, kind, longest) in cases {
            assert_eq!(
                storage.edit(edit),
                Err(Problem::Edit(EditError::TooLong { kind, longest }))
            );
        }
        assert_eq!(read_back(&storage), NotebookFile::default());
        assert_eq!(
            ListName::parse("Friends").map(|list| list.text().to_owned()),
            Ok("Friends".to_owned())
        );
        assert_eq!(ListName::parse(" "), Err(EditError::EmptyListName));
        assert_eq!(
            ListName::parse(&"a".repeat(LONGEST_LIST_NAME + 1)),
            Err(EditError::TooLong {
                kind: TextKind::ListName,
                longest: LONGEST_LIST_NAME
            })
        );
        assert_eq!(storage.stop(), Ok(()));
    }

    #[test]
    fn keeps_a_new_notebook_in_the_local_folder() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        assert_eq!(
            opened
                .storage_handle()
                .read(|stored| stored.notebook_problem.clone()),
            None
        );
        assert!(folders.local().join("Sniffer.sqlite").is_file());
        assert!(!folders.roaming().join("Sniffer.sqlite").exists());
    }

    #[test]
    fn moves_a_notebook_left_in_the_roaming_folder_to_the_local_one() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let old = File::Notebook
            .open(folders.roaming())
            .expect("the old notebook");
        super::notebook::apply(&old, &label("Friend")).expect("a stored label");
        drop(old);
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        let kept = opened
            .storage_handle()
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
        assert!(folders.local().join("Sniffer.sqlite").is_file());
        assert!(!folders.roaming().join("Sniffer.sqlite").exists());
    }

    #[test]
    fn keeps_a_label_in_the_roaming_log_when_a_move_stopped_after_the_main_file() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let live = scratch.path().join("Live");
        let old = File::Notebook.open(&live).expect("the old notebook");
        super::notebook::apply(&old, &label("Friend")).expect("a stored label");
        std::fs::create_dir_all(folders.roaming()).expect("the roaming folder");
        for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal"] {
            std::fs::copy(live.join(name), folders.roaming().join(name))
                .expect("a killed run's files");
        }
        drop(old);
        std::fs::create_dir_all(folders.local()).expect("the local folder");
        std::fs::rename(
            folders.roaming().join("Sniffer.sqlite"),
            folders.local().join("Sniffer.sqlite"),
        )
        .expect("the first rename of the move");
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        let kept = opened
            .storage_handle()
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
    }

    #[test]
    fn keeps_a_label_when_the_roaming_log_move_fails_and_a_later_start_finishes_it() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let live = scratch.path().join("Live");
        let old = File::Notebook.open(&live).expect("the old notebook");
        super::notebook::apply(&old, &label("Friend")).expect("a stored label");
        std::fs::create_dir_all(folders.roaming()).expect("the roaming folder");
        for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal"] {
            std::fs::copy(live.join(name), folders.roaming().join(name))
                .expect("a killed run's files");
        }
        drop(old);
        std::fs::create_dir_all(folders.local()).expect("the local folder");
        std::fs::create_dir(folders.local().join("Sniffer.sqlite-wal"))
            .expect("a blocked roaming log");
        let failed = sniffer(Ok(folders.clone()), TestCapture::opened());
        assert!(matches!(
            failed
                .storage_handle()
                .read(|stored| stored.notebook_problem.clone()),
            Some(Problem::Failed(_))
        ));
        assert!(folders.roaming().join("Sniffer.sqlite").is_file());
        assert_eq!(failed.stop(), Ok(()));
        std::fs::remove_dir(folders.local().join("Sniffer.sqlite-wal"))
            .expect("the roaming log again");
        let opened = sniffer(Ok(folders), TestCapture::opened());
        let kept = opened
            .storage_handle()
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
    }

    #[test]
    fn keeps_a_local_label_in_its_own_log_when_the_roaming_folder_holds_a_stale_log() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let stale = scratch.path().join("Stale");
        let old = File::Notebook.open(&stale).expect("an old notebook");
        super::notebook::apply(&old, &label("Old")).expect("an old label");
        std::fs::create_dir_all(folders.roaming()).expect("the roaming folder");
        std::fs::copy(
            stale.join("Sniffer.sqlite-wal"),
            folders.roaming().join("Sniffer.sqlite-wal"),
        )
        .expect("a stale roaming log");
        drop(old);
        let live = scratch.path().join("Live");
        let current = File::Notebook.open(&live).expect("the local notebook");
        super::notebook::apply(&current, &label("Friend")).expect("a stored label");
        std::fs::create_dir_all(folders.local()).expect("the local folder");
        for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal"] {
            std::fs::copy(live.join(name), folders.local().join(name))
                .expect("a killed run's files");
        }
        drop(current);
        let opened = sniffer(Ok(folders), TestCapture::opened());
        let (kept, problem) = opened.storage_handle().read(|stored| {
            (
                stored.label(FRIEND.into()).cloned(),
                stored.notebook_problem.clone(),
            )
        });
        assert_eq!(problem, None);
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
    }

    #[test]
    fn control_keeps_a_local_label_in_its_own_log() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let live = scratch.path().join("Live");
        let current = File::Notebook.open(&live).expect("the local notebook");
        super::notebook::apply(&current, &label("Friend")).expect("a stored label");
        std::fs::create_dir_all(folders.local()).expect("the local folder");
        for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal"] {
            std::fs::copy(live.join(name), folders.local().join(name))
                .expect("a killed run's files");
        }
        drop(current);
        let opened = sniffer(Ok(folders), TestCapture::opened());
        let kept = opened
            .storage_handle()
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
    }

    #[test]
    fn sets_aside_a_notebook_whose_tables_are_corrupt_and_starts_a_new_one() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let notebook = File::Notebook.open(folders.local()).expect("the notebook");
        super::notebook::apply(&notebook, &label("Friend")).expect("a stored label");
        drop(notebook);
        let path = folders.local().join("Sniffer.sqlite");
        let mut bytes = std::fs::read(&path).expect("its bytes");
        assert!(bytes.len() > 8192);
        for byte in bytes.iter_mut().skip(4096) {
            *byte = 0xFF;
        }
        std::fs::write(&path, bytes).expect("a notebook with corrupt tables");
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        let (problem, warnings) = opened
            .storage_handle()
            .read(|stored| (stored.notebook_problem.clone(), stored.warnings.clone()));
        let edited = ask(opened.storage_handle(), |reply| {
            Command::Edit(label("Again"), reply)
        });
        assert_eq!((problem, warnings.len(), edited), (None, 1, Ok(())));
        assert!(folders.local().join("Sniffer.sqlite.corrupt").is_file());
    }

    #[test]
    fn sets_aside_a_history_whose_tables_are_corrupt_and_starts_a_new_one() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let first = sniffer(
            Ok(folders.clone()),
            TestCapture::delivering(vec![datagram_at(FRIEND, Direction::Sent, 100)]),
        );
        assert!(has_started(&first));
        assert!(until(&first, || { first.capture().peer_count == 1 }));
        assert_eq!(first.stop(), Ok(()));
        let path = folders.local().join("History.sqlite");
        let mut bytes = std::fs::read(&path).expect("its bytes");
        assert!(bytes.len() > 8192);
        for byte in bytes.iter_mut().skip(4096) {
            *byte = 0xFF;
        }
        std::fs::write(&path, bytes).expect("a history with corrupt tables");
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        let asked = ask(opened.storage_handle(), |reply| {
            Command::History(Query::Everyone, reply)
        });
        let warnings = opened.storage_handle().read(|stored| stored.warnings.len());
        assert_eq!((asked, warnings), (Ok(Vec::new()), 1));
        assert!(folders.local().join("History.sqlite.corrupt").is_file());
    }

    #[test]
    fn keeps_the_local_notebook_when_the_roaming_folder_also_holds_one() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        for (folder, text) in [(&folders.local(), "Local"), (&folders.roaming(), "Roaming")] {
            let database = File::Notebook.open(folder).expect("a notebook");
            super::notebook::apply(&database, &label(text)).expect("a stored label");
        }
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        let kept = opened
            .storage_handle()
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Local".to_owned()));
        assert!(folders.roaming().join("Sniffer.sqlite").is_file());
    }

    #[test]
    fn a_held_storage_is_a_problem_and_the_capture_still_runs() {
        let scratch = Scratch::new();
        let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(
            second
                .storage_handle()
                .read(|stored| stored.notebook_problem.clone()),
            Some(Problem::Held)
        );
        assert_eq!(
            second
                .storage_handle()
                .read(|stored| stored.history_problem.clone()),
            Some(Problem::Held)
        );
        assert_eq!(
            ask(second.storage_handle(), |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Err(Problem::Held)
        );
        assert_eq!(
            ask(second.storage_handle(), |reply| Command::History(
                Query::Everyone,
                reply
            )),
            Err(Problem::Held)
        );
        assert!(has_started(&second));
        assert!(until(&second, || matches!(
            second.capture().state,
            CaptureState::Capturing { .. }
        )));
        assert_eq!(
            ask(first.storage_handle(), |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Ok(())
        );
    }

    #[test]
    fn leaves_a_newer_sniffers_file_alone_and_says_so() {
        let scratch = Scratch::new();
        let local = scratch.folders().local().to_owned();
        std::fs::create_dir_all(&local).expect("a folder");
        crate::database::Database::open(&local.join("Sniffer.sqlite"))
            .and_then(|future| future.execute("PRAGMA user_version = 9;"))
            .expect("a newer file");
        let opened = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(
            opened
                .storage_handle()
                .read(|stored| stored.notebook_problem.clone()),
            Some(Problem::Newer { found: 9, known: 5 })
        );
        assert_eq!(
            opened
                .storage_handle()
                .read(|stored| stored.history_problem.clone()),
            None
        );
    }

    #[test]
    fn sets_a_corrupt_notebook_aside_and_starts_a_fresh_one() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        std::fs::create_dir_all(folders.local()).expect("a folder");
        std::fs::write(folders.local().join("Sniffer.sqlite"), "not a database")
            .expect("a corrupt file");
        let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
        let (unavailable, warnings) = opened
            .storage_handle()
            .read(|stored| (stored.notebook_problem.clone(), stored.warnings.clone()));
        assert_eq!(unavailable, None);
        assert_eq!(
            warnings,
            [Problem::Corrupt {
                file: "Sniffer.sqlite".to_owned(),
                kept_as: "Sniffer.sqlite.corrupt".to_owned()
            }]
        );
        assert_eq!(
            std::fs::read(folders.local().join("Sniffer.sqlite.corrupt")).ok(),
            Some(b"not a database".to_vec())
        );
        assert_eq!(
            ask(opened.storage_handle(), |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Ok(())
        );
        assert_eq!(opened.stop(), Ok(()));
        let again = sniffer(Ok(folders), TestCapture::opened());
        assert_eq!(
            again
                .storage_handle()
                .read(|stored| stored.warnings.clone()),
            []
        );
        let kept = again
            .storage_handle()
            .read(|stored| stored.label(FRIEND.into()).cloned());
        assert_eq!(kept.map(|label| label.text), Some("Friend".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_corrupt_file_it_cannot_set_aside() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new();
        let folder = scratch.path().join("Sniffer");
        std::fs::create_dir_all(&folder).expect("a folder");
        std::fs::write(folder.join("Sniffer.sqlite"), "not a database").expect("a corrupt file");
        let mut permissions = std::fs::metadata(&folder)
            .expect("the folder")
            .permissions();
        permissions.set_mode(0o555);
        std::fs::set_permissions(&folder, permissions.clone()).expect("a read-only folder");
        let (database, warning) = open_file(File::Notebook, &folder);
        assert!(matches!(database.err(), Some(Problem::Failed(_))));
        assert_eq!(warning, None);
        permissions.set_mode(0o755);
        std::fs::set_permissions(&folder, permissions).expect("the folder again");
    }

    #[test]
    fn refuses_the_notebook_when_its_new_folder_cannot_be_made() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let old = File::Notebook
            .open(folders.roaming())
            .expect("the old notebook");
        drop(old);
        std::fs::create_dir_all(folders.local().parent().expect("a parent"))
            .expect("the local folder");
        std::fs::write(folders.local(), "a file where the folder goes").expect("a file");
        let opened = sniffer(Ok(folders), TestCapture::opened());
        assert!(matches!(
            opened
                .storage_handle()
                .read(|stored| stored.notebook_problem.clone()),
            Some(Problem::Failed(_))
        ));
    }

    #[test]
    fn without_folders_storage_says_why() {
        let lost = sniffer(
            Err(FolderError::Windows(Message::new("Element not found."))),
            TestCapture::opened(),
        );
        let problem = Problem::NoFolders(FolderError::Windows(Message::new("Element not found.")));
        assert_eq!(
            lost.storage_handle()
                .read(|stored| stored.notebook_problem.clone()),
            Some(problem.clone())
        );
        assert_eq!(
            ask(lost.storage_handle(), |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Err(problem)
        );
    }

    #[test]
    fn reads_a_peers_notes_from_the_storage_alone() {
        let scratch = Scratch::new();
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage opens");
        assert_eq!(
            storage
                .notes(FRIEND.into())
                .map(|notes| notes.label.map(|label| label.text)),
            Ok(None)
        );
        storage.edit(label("Friend")).expect("the label is saved");
        assert_eq!(
            storage
                .notes(FRIEND.into())
                .map(|notes| notes.label.map(|label| label.text)),
            Ok(Some("Friend".to_owned()))
        );
        assert_eq!(storage.stop(), Ok(()));
        let lost = StorageOnly::open(Err(FolderError::Unnamed)).expect("the storage opens");
        assert!(matches!(
            lost.notes(FRIEND.into()),
            Err(Problem::NoFolders(FolderError::Unnamed))
        ));
        assert_eq!(lost.stop(), Ok(()));
    }

    #[test]
    fn reads_a_peers_notes_while_the_other_services_run() {
        let scratch = Scratch::new();
        let running = sniffer(Ok(scratch.folders()), TestCapture::opened());
        assert_eq!(
            running
                .notes(FRIEND.into())
                .map(|notes| notes.label.map(|label| label.text)),
            Ok(None)
        );
        assert_eq!(
            ask(running.storage_handle(), |reply| Command::Edit(
                label("Friend"),
                reply
            )),
            Ok(())
        );
        assert_eq!(
            running
                .notes(FRIEND.into())
                .map(|notes| notes.label.map(|label| label.text)),
            Ok(Some("Friend".to_owned()))
        );
        assert_eq!(running.stop(), Ok(()));
        let lost = sniffer(Err(FolderError::Unnamed), TestCapture::opened());
        assert!(matches!(
            lost.notes(FRIEND.into()),
            Err(Problem::NoFolders(FolderError::Unnamed))
        ));
        assert_eq!(lost.stop(), Ok(()));
    }

    #[test]
    fn an_unnamed_folder_failure_does_not_read_as_a_missing_appdata_folder() {
        let lost = sniffer(Err(FolderError::Unnamed), TestCapture::opened());
        assert_eq!(
            lost.storage_handle()
                .read(|stored| stored.notebook_problem.clone()),
            Some(Problem::NoFolders(FolderError::Unnamed))
        );
    }

    #[test]
    fn a_missing_folder_does_not_fail_a_command_that_never_saved() {
        let lost = sniffer(
            Err(FolderError::Windows(Message::new("Element not found."))),
            TestCapture::opened(),
        );
        assert_eq!(lost.stop(), Ok(()));
    }

    #[test]
    fn records_the_capture_feed_saves_it_after_five_seconds_and_again_at_the_end() {
        let scratch = Scratch::new();
        let clock = ManualClock::default();
        let watching = sniffer_on(
            Ok(scratch.folders()),
            TestCapture::delivering(vec![
                datagram_at(FRIEND, Direction::Sent, 100),
                datagram_at(FRIEND, Direction::Received, 60),
            ]),
            &clock,
        );
        assert!(has_started(&watching));
        assert!(until(&watching, || watching.handled().kept == 2));
        assert!(watching.has_flushed_capture() && watching.has_flushed_capture());
        let storage = watching.storage_handle();
        assert!(storage.has_flushed());
        let is_saved_after = |step: Duration| {
            clock.advance(step);
            assert!(storage.has_flushed() && storage.has_flushed());
            storage.read(|stored| stored.saved.is_saved())
        };
        assert!(!is_saved_after(
            history::SAVE_INTERVAL
                .checked_sub(Duration::from_nanos(1))
                .unwrap()
        ));
        assert!(is_saved_after(Duration::from_nanos(1)));
        let found = ask(watching.storage_handle(), |reply| {
            Command::History(Query::Peer(FRIEND.into()), reply)
        })
        .expect("history answers");
        assert_eq!(
            found
                .iter()
                .map(|found| (found.address, found.sniffs))
                .collect::<Vec<_>>(),
            [(IpAddr::from(FRIEND), 1)]
        );
        assert!(watching.stop_capture());
        assert_eq!(watching.stop(), Ok(()));
        let again = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let everyone = ask(again.storage_handle(), |reply| {
            Command::History(Query::Everyone, reply)
        })
        .expect("history answers");
        assert_eq!(
            everyone
                .iter()
                .map(|found| (found.join_count, found.sniffs))
                .collect::<Vec<_>>(),
            [(1, 1)]
        );
    }

    #[test]
    fn a_reply_never_sent_answers_that_the_service_stopped() {
        let (reply, answer) = StorageReply::<()>::channel();
        drop(reply);
        assert_eq!(answer.recv(), Ok(Err(Problem::Stopped)));
        let (sender, heard) = mpsc::channel();
        let reply = StorageReply::to(Sink::new(move |answer| sender.send(answer).is_ok()));
        reply.send(Ok(7));
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), [Ok(7)]);
    }

    #[test]
    fn names_the_problem_of_each_file_that_will_not_open() {
        let scratch = Scratch::new();
        let path = scratch.path().join("broken.sqlite");
        std::fs::write(&path, "not a database").expect("a broken file");
        let corrupt = crate::database::Database::open(&path)
            .and_then(|database| database.execute("SELECT 1"))
            .expect_err("SQLite refuses the file");
        assert_eq!(
            Problem::from(super::Unopened::Database(corrupt)),
            Problem::Failed(ProblemFailure::Unreadable)
        );
        assert_eq!(
            Problem::from(super::Unopened::Foreign("Sniffer.sqlite".to_owned())),
            Problem::Failed(ProblemFailure::Foreign("Sniffer.sqlite".to_owned()))
        );
        let file = FileFailure::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(
            Problem::from(super::Unopened::File(file.clone())),
            Problem::Failed(ProblemFailure::File(file.clone()))
        );
    }

    #[test]
    fn an_edit_failure_reads_like_a_storage_failure() {
        assert_eq!(
            Problem::from(EditError::Failed(DatabaseFailure::Said(Message::new(
                "disk I/O error"
            )))),
            Problem::Failed(ProblemFailure::Refused(DatabaseFailure::Said(
                Message::new("disk I/O error")
            )))
        );
    }

    #[test]
    fn a_packet_after_a_failed_save_leaves_the_problem_standing() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        let database = File::History.open(folders.local()).expect("history opens");
        database
            .execute("DROP TABLE joins;")
            .expect("a broken file");
        drop(database);
        let changes = Changes::default();
        let (sender, receiver) = mpsc::channel::<Sink<Event>>();
        let watching = start(Stored::default(), &changes, move |publisher, mailbox| {
            sender
                .send(mailbox.sink(|event| event))
                .expect("the test takes the sink");
            StorageService::new(publisher, Ok(folders))
        })
        .expect("the storage service starts");
        let events = receiver.recv().expect("a sink");
        let run = crate::storage::history::tests::real_run();
        let packet = || Event::Datagram {
            datagram: datagram_at(FRIEND, Direction::Sent, 10),
            is_join_start: false,
        };
        assert!(events.has_delivered(Event::Feed(Feed::Started(run.clone()))));
        assert!(events.has_delivered(packet()));
        assert!(events.has_delivered(Event::Feed(Feed::Paused(Closing {
            run: run.number,
            statistics: None,
        }))));
        assert!(settle(&changes, &watching, |stored| matches!(
            stored.history_problem.clone(),
            Some(Problem::Failed(_))
        )));
        assert!(events.has_delivered(packet()));
        assert!(matches!(
            watching.read(|stored| stored.history_problem.clone()),
            Some(Problem::Failed(_))
        ));
        assert_eq!(watching.stop(), Ok(()));
    }

    #[test]
    fn a_resumed_capture_keeps_a_failed_history_save_visible() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        refuse_joins(&folders);
        let changes = Changes::default();
        let (sender, receiver) = mpsc::channel::<Sink<Event>>();
        let watching = start(Stored::default(), &changes, move |publisher, mailbox| {
            sender
                .send(mailbox.sink(|event| event))
                .expect("the test takes the sink");
            StorageService::new(publisher, Ok(folders))
        })
        .expect("the storage service starts");
        let events = receiver.recv().expect("a sink");
        let run = crate::storage::history::tests::real_run();
        assert!(events.has_delivered(Event::Feed(Feed::Started(run.clone()))));
        assert!(events.has_delivered(Event::Datagram {
            datagram: datagram_at(FRIEND, Direction::Sent, 100),
            is_join_start: false,
        }));
        assert!(events.has_delivered(Event::Feed(Feed::Paused(Closing {
            run: run.number,
            statistics: None,
        }))));
        assert!(until(&changes, || matches!(
            watching.read(|stored| stored.history_problem.clone()),
            Some(Problem::Failed(_))
        )));
        assert!(events.has_delivered(Event::Feed(Feed::Resumed(run))));
        assert!(crate::test_support::has_rung(&changes));
        assert!(matches!(
            watching.read(|stored| stored.history_problem.clone()),
            Some(Problem::Failed(_))
        ));
        assert_eq!(watching.stop(), Ok(()));
    }

    #[test]
    fn stop_saves_every_packet_the_capture_already_fed() {
        let scratch = Scratch::new();
        let count = u32::try_from(crate::peers::PEER_LIMIT).expect("the limit fits");
        let datagrams = (0..count)
            .map(|index| crate::datagram::Datagram {
                bytes: 60,
                time: std::time::SystemTime::now(),
                ..crate::datagram::Datagram::sample(Ipv4Addr::from(0x0A00_0000 + index).into())
            })
            .collect();
        let watching = sniffer(Ok(scratch.folders()), TestCapture::delivering(datagrams));
        let (release, gate) = mpsc::channel::<()>();
        let gate = Mutex::new(gate);
        let busy = StorageReply::to(Sink::new(move |_| {
            gate.lock().is_ok_and(|gate| gate.recv().is_ok())
        }));
        assert!(
            watching
                .storage_handle()
                .has_sent(Command::History(Query::Everyone, busy))
        );
        assert!(has_started(&watching));
        assert!(until(&watching, || watching.capture().peer_count
            == crate::peers::PEER_LIMIT));
        let releasing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            release.send(())
        });
        assert_eq!(watching.stop(), Ok(()));
        releasing
            .join()
            .expect("the release thread ends")
            .expect("the capture still waits for the release");
        let again = sniffer(Ok(scratch.folders()), TestCapture::opened());
        let everyone = ask(again.storage_handle(), |reply| {
            Command::History(Query::Everyone, reply)
        })
        .expect("history answers");
        assert_eq!(everyone.len(), crate::peers::PEER_LIMIT);
    }

    const KILLED_FOLDER: &str = "SNIFFER_KILLED_FOLDER";

    #[test]
    fn labels_lists_and_history_survive_a_process_killed_without_a_clean_stop() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command as Process, Stdio};

        use crate::storage::history::everyone;
        use crate::storage::history::tests::wall;
        use crate::storage::notebook::load;

        let scratch = Scratch::new();
        let mut child = Process::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                "storage::tests::alone::writes_and_waits_to_be_killed",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(KILLED_FOLDER, scratch.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the test binary starts");
        let stdout = child.stdout.take().expect("the child has an output");
        let is_written = BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .any(|line| line.ends_with("written"));
        assert!(is_written, "the child wrote nothing");
        child.kill().expect("the child is killed");
        let status = child.wait().expect("the child ends");
        assert!(!status.success());
        let loaded = load(
            &File::Notebook
                .open(scratch.path())
                .expect("the notebook reopens"),
        )
        .expect("the notebook reads");
        assert_eq!(
            loaded
                .notes
                .label(FRIEND.into())
                .map(|label| label.text.as_str()),
            Some("Killed friend")
        );
        assert_eq!(
            loaded.lists.of(FRIEND.into()),
            ["Friends".to_owned()].into()
        );
        let found = everyone(
            &File::History.open(scratch.path()).expect("history reopens"),
            wall(60),
        )
        .expect("history reads");
        assert_eq!(
            found.iter().map(|peer| peer.address).collect::<Vec<_>>(),
            [IpAddr::from(FRIEND)]
        );
        assert_eq!(found.first().map(|peer| peer.join_count), Some(1));
    }

    mod alone {
        use std::io::{self, Write};
        use std::net::IpAddr;

        use super::KILLED_FOLDER;
        use crate::capturing::Feed;
        use crate::datagram::Direction;
        use crate::storage::files::File;
        use crate::storage::history::HistoryRecorder;
        use crate::storage::history::tests::{Clock, datagram, real_run};
        use crate::storage::notebook::apply;
        use crate::storage::{Edit, NonEmptyText};
        use crate::test_support::FRIEND;

        #[test]
        #[ignore = "runs in a child process that the parent test kills"]
        #[expect(clippy::print_stdout, reason = "the test reports by printing")]
        fn writes_and_waits_to_be_killed() {
            let folder = std::env::var_os(KILLED_FOLDER).expect("the folder of the parent test");
            let folder = std::path::PathBuf::from(folder);
            let notebook = File::Notebook.open(&folder).expect("the notebook opens");
            let history = File::History.open(&folder).expect("history opens");
            for edit in [
                Edit::Label {
                    peer: IpAddr::from(FRIEND),
                    text: NonEmptyText::parse("Killed friend"),
                },
                Edit::AddToList {
                    list: "Friends".to_owned(),
                    peer: IpAddr::from(FRIEND),
                },
            ] {
                apply(&notebook, &edit).expect("the edit saves");
            }
            let clock = Clock::new();
            let mut recorder = HistoryRecorder::default();
            recorder.feed(&Feed::Started(real_run()), &history, clock.at(0));
            recorder.feed(
                &datagram(FRIEND, Direction::Sent, 100, 1),
                &history,
                clock.at(1),
            );
            recorder.save(&history, clock.at(6)).expect("history saves");
            println!("written");
            io::stdout().flush().expect("the output flushes");
            io::copy(&mut io::stdin(), &mut io::sink()).expect("the input ends");
        }
    }

    #[test]
    fn stop_says_when_the_last_save_failed() {
        let scratch = Scratch::new();
        let folders = scratch.folders();
        refuse_joins(&folders);
        let watching = sniffer(
            Ok(folders),
            TestCapture::delivering(vec![datagram_at(FRIEND, Direction::Sent, 100)]),
        );
        assert!(has_started(&watching));
        assert!(until(&watching, || { watching.capture().peer_count == 1 }));
        assert!(matches!(
            watching.stop(),
            Err(StopError::Save(Problem::Failed(_)))
        ));
    }

    #[test]
    fn stop_says_when_the_capture_had_panicked() {
        let scratch = Scratch::new();
        let broken = sniffer(Ok(scratch.folders()), TestCapture::panicking());
        assert!(matches!(
            broken.ready(&[Need::Started(None)], None, &|| false),
            Readiness::Stopped(Why::Service(_))
        ));
        assert!(until(&broken, || broken.died().is_some()));
        assert!(matches!(broken.stop(), Err(StopError::Service(_))));
    }
}
