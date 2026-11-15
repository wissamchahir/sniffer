use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::adapter::Choice;
use crate::alerts::AlertKind;
use crate::database::{Database, DatabaseError, DatabaseFailure, Row, Value};
use crate::hiding::{Outcome, Rule, RuleBook, RuleId, Step};
use crate::mirroring::Mirroring;
use crate::recording::LONGEST_LINE;
use crate::storage::notebook_file::{AddressList, Counts, ImportReport, NotebookFile};
use crate::watching::DeviceChoice;

mod notes;
mod peer_lists;
mod rules;
mod settings;

pub(crate) use notes::Notes;
pub(crate) use peer_lists::PeerLists;
pub(crate) use settings::Settings;

const LAYOUT_1: &str = "
    CREATE TABLE peers(
        address INTEGER PRIMARY KEY,
        label TEXT,
        label_changed INTEGER,
        note TEXT,
        note_changed INTEGER
    ) STRICT;
    CREATE TABLE lists(name TEXT PRIMARY KEY) STRICT;
    CREATE TABLE members(
        list TEXT NOT NULL REFERENCES lists(name) ON DELETE CASCADE,
        address INTEGER NOT NULL,
        PRIMARY KEY(list, address)
    ) STRICT;
    CREATE TABLE rules(
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        note TEXT,
        is_on INTEGER NOT NULL,
        changed INTEGER NOT NULL,
        PRIMARY KEY(kind, value)
    ) STRICT;
    CREATE TABLE settings(name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
";

const LAYOUT_2: &str = "
    CREATE TABLE rules_with_id(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        note TEXT,
        is_on INTEGER NOT NULL,
        changed INTEGER NOT NULL,
        UNIQUE(kind, value)
    ) STRICT;
    INSERT INTO rules_with_id(kind, value, note, is_on, changed)
        SELECT kind, value, note, is_on, changed FROM rules ORDER BY rowid;
    UPDATE rules_with_id SET value = CASE value
        WHEN 'Local' THEN 'local'
        WHEN 'Game server' THEN 'game-server'
        WHEN 'VPN' THEN 'vpn'
        WHEN 'Satellite' THEN 'satellite'
        WHEN 'Hosting' THEN 'hosting'
        WHEN 'Mobile' THEN 'mobile'
        WHEN 'ISP' THEN 'isp'
        WHEN 'Unknown' THEN 'unknown'
        ELSE value
    END WHERE kind = 'type';
    DROP TABLE rules;
    ALTER TABLE rules_with_id RENAME TO rules;
";

const LAYOUT_3: &str = "ALTER TABLE rules DROP COLUMN changed;";

const LAYOUT_5: &str = "
    ALTER TABLE peers DROP COLUMN label_changed;
    ALTER TABLE peers DROP COLUMN note_changed;
";

const LAYOUT_4: &str = "
    CREATE TABLE peers_by_text(
        address TEXT PRIMARY KEY,
        label TEXT,
        label_changed INTEGER,
        note TEXT,
        note_changed INTEGER
    ) STRICT;
    INSERT INTO peers_by_text(address, label, label_changed, note, note_changed)
        SELECT printf('%d.%d.%d.%d', (address >> 24) & 255, (address >> 16) & 255, (address >> 8) & 255, address & 255), label, label_changed, note, note_changed FROM peers;
    DROP TABLE peers;
    ALTER TABLE peers_by_text RENAME TO peers;
    CREATE TABLE members_by_text(
        list TEXT NOT NULL REFERENCES lists(name) ON DELETE CASCADE,
        address TEXT NOT NULL,
        PRIMARY KEY(list, address)
    ) STRICT;
    INSERT INTO members_by_text(list, address)
        SELECT list, printf('%d.%d.%d.%d', (address >> 24) & 255, (address >> 16) & 255, (address >> 8) & 255, address & 255) FROM members;
    DROP TABLE members;
    ALTER TABLE members_by_text RENAME TO members;
";

pub(crate) const TABLES: &[&str] = &["lists", "members", "peers", "rules", "settings"];
pub(crate) const LAYOUTS: &[&str] = &[LAYOUT_1, LAYOUT_2, LAYOUT_3, LAYOUT_4, LAYOUT_5];

pub const LONGEST_LABEL: usize = 256;
pub const LONGEST_NOTE: usize = LONGEST_LINE;
pub const LONGEST_LIST_NAME: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextKind {
    Label,
    Note,
    ListName,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonEmptyText(String);

impl NonEmptyText {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        has_words(text).then(|| Self(text.to_owned()))
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListName(String);

impl ListName {
    pub fn parse(text: &str) -> Result<Self, EditError> {
        peer_lists::check_name(text)?;
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamped {
    pub text: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerNotes {
    pub label: Option<Stamped>,
    pub note: Option<Stamped>,
    pub lists: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    Label {
        peer: IpAddr,
        text: Option<NonEmptyText>,
    },
    Note {
        peer: IpAddr,
        text: Option<NonEmptyText>,
    },
    AddToList {
        list: String,
        peer: IpAddr,
    },
    RemoveFromList {
        list: String,
        peer: IpAddr,
    },
    Choose(Choice),
    ChooseDevice(DeviceChoice),
    ChooseMirroring(Mirroring),
    LineTarget(IpAddr),
    SetAlert {
        kind: AlertKind,
        is_enabled: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditError {
    EmptyListName,
    NotOnList,
    DuplicateRule,
    NoSuchRule,
    TooLong { kind: TextKind, longest: usize },
    RuleNotReturned,
    Failed(DatabaseFailure),
}

impl From<DatabaseError> for EditError {
    fn from(error: DatabaseError) -> Self {
        Self::Failed(error.failure().clone())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Note(notes::Change),
    List(peer_lists::Change),
    AddedRule(Rule),
    ChangedRule(Rule),
    RemovedRule(RuleId),
    Chose(Choice),
    ChoseDevice(DeviceChoice),
    ChoseMirroring(Mirroring),
    ChoseTarget(IpAddr),
    SetAlert { kind: AlertKind, is_enabled: bool },
}

pub(crate) struct Loaded {
    pub notes: Notes,
    pub lists: PeerLists,
    pub rules: RuleBook,
    pub settings: Settings,
    pub skipped: usize,
}

#[must_use]
pub fn has_words(text: &str) -> bool {
    !text.trim().is_empty()
}

pub(crate) fn load(database: &Database) -> Result<Loaded, DatabaseError> {
    let (notes, notes_skipped) = Notes::load(database)?;
    let (lists, lists_skipped) = PeerLists::load(database)?;
    let (rules, rules_skipped) = rules::load(database)?;
    let (settings, settings_skipped) = Settings::load(database)?;
    Ok(Loaded {
        notes,
        lists,
        rules,
        settings,
        skipped: notes_skipped + lists_skipped + rules_skipped + settings_skipped,
    })
}

pub(crate) fn apply(database: &Database, edit: &Edit) -> Result<Change, EditError> {
    database.transaction(|database| match edit {
        Edit::Label { peer, text } => {
            notes::write_label(database, *peer, text.as_ref().map(NonEmptyText::text))
                .map(Change::Note)
        }
        Edit::Note { peer, text } => {
            notes::write_note(database, *peer, text.as_ref().map(NonEmptyText::text))
                .map(Change::Note)
        }
        Edit::AddToList { list, peer } => peer_lists::add(database, list, *peer).map(Change::List),
        Edit::RemoveFromList { list, peer } => {
            peer_lists::remove(database, list, *peer).map(Change::List)
        }
        Edit::Choose(choice) => settings::choose(database, choice).map(Change::Chose),
        Edit::ChooseDevice(choice) => {
            settings::choose_device(database, *choice).map(Change::ChoseDevice)
        }
        Edit::ChooseMirroring(mirroring) => {
            settings::choose_mirroring(database, *mirroring).map(Change::ChoseMirroring)
        }
        Edit::LineTarget(target) => {
            settings::set_line_target(database, *target).map(Change::ChoseTarget)
        }
        Edit::SetAlert { kind, is_enabled } => settings::set_alert(database, *kind, *is_enabled)
            .map(|(kind, is_enabled)| Change::SetAlert { kind, is_enabled }),
    })
}

pub(crate) struct Imported {
    pub report: ImportReport,
    pub changes: Vec<Change>,
}

pub(crate) fn import(
    database: &Database,
    file: &NotebookFile,
    is_replace: bool,
) -> Result<Imported, EditError> {
    database.transaction(|database| {
        let mut imported = Imported {
            report: ImportReport::default(),
            changes: Vec::new(),
        };
        for (peer, text) in &file.labels {
            match text_of(database, *peer, "label")? {
                None => {
                    let change = notes::write_label(database, *peer, Some(text))?;
                    imported.changes.push(Change::Note(change));
                    imported.report.labels.add();
                }
                Some(current) if is_replace && current != *text => {
                    let change = notes::write_label(database, *peer, Some(text))?;
                    imported.changes.push(Change::Note(change));
                    imported.report.labels.replace();
                }
                Some(_) => imported.report.labels.keep(),
            }
        }
        for (peer, text) in &file.notes {
            match text_of(database, *peer, "note")? {
                None => {
                    let change = notes::write_note(database, *peer, Some(text))?;
                    imported.changes.push(Change::Note(change));
                    imported.report.notes.add();
                }
                Some(current) if is_replace && current != *text => {
                    let change = notes::write_note(database, *peer, Some(text))?;
                    imported.changes.push(Change::Note(change));
                    imported.report.notes.replace();
                }
                Some(_) => imported.report.notes.keep(),
            }
        }
        for (peer, lists) in &file.lists {
            for list in lists {
                join(
                    database,
                    list,
                    *peer,
                    &mut imported.report.lists,
                    &mut imported.changes,
                )?;
            }
        }
        Ok(imported)
    })
}

pub(crate) struct Joined {
    pub counts: Counts,
    pub changes: Vec<Change>,
}

pub(crate) fn add_to_list(
    database: &Database,
    list: &ListName,
    addresses: &AddressList,
) -> Result<Joined, EditError> {
    database.transaction(|database| {
        let mut joined = Joined {
            counts: Counts::default(),
            changes: Vec::new(),
        };
        let peers: BTreeSet<IpAddr> = addresses.addresses().iter().copied().collect();
        for peer in peers {
            join(
                database,
                list.text(),
                peer,
                &mut joined.counts,
                &mut joined.changes,
            )?;
        }
        Ok(joined)
    })
}

fn join(
    database: &Database,
    list: &str,
    peer: IpAddr,
    counts: &mut Counts,
    changes: &mut Vec<Change>,
) -> Result<(), EditError> {
    if is_on_list(database, list, peer)? {
        counts.keep();
    } else {
        changes.push(Change::List(peer_lists::add(database, list, peer)?));
        counts.add();
    }
    Ok(())
}

fn text_of(
    database: &Database,
    peer: IpAddr,
    column: &str,
) -> Result<Option<String>, DatabaseError> {
    let address = peer.to_string();
    let sql = format!("SELECT {column} FROM peers WHERE address = ?");
    let mut found = None;
    database
        .prepare(&sql)?
        .rows(&[Value::Text(&address)], |row| {
            found = row.text(0)?;
            Ok(())
        })?;
    Ok(found.filter(|text| has_words(text)))
}

fn is_on_list(database: &Database, list: &str, peer: IpAddr) -> Result<bool, DatabaseError> {
    let address = peer.to_string();
    let mut found = false;
    database
        .prepare("SELECT 1 FROM members WHERE list = ? AND address = ?")?
        .rows(&[Value::Text(list), Value::Text(&address)], |_row| {
            found = true;
            Ok(())
        })?;
    Ok(found)
}

pub(crate) fn checked(
    text: Option<&str>,
    longest: usize,
    kind: TextKind,
) -> Result<Option<&str>, EditError> {
    match text {
        Some(text) if text.len() > longest => Err(EditError::TooLong { kind, longest }),
        other => Ok(other),
    }
}

pub(crate) struct Hidden {
    pub(crate) outcomes: Vec<Outcome>,
    pub(crate) changes: Vec<Change>,
}

pub(crate) fn hide(database: &Database, steps: Vec<Step>) -> Result<Hidden, EditError> {
    database.transaction(|database| {
        let mut hidden = Hidden {
            outcomes: Vec::with_capacity(steps.len()),
            changes: Vec::with_capacity(steps.len()),
        };
        for step in steps {
            let (outcome, change) = match step {
                Step::Keep(id) => (Outcome::AlreadyOn(id), None),
                Step::TurnOn(id) => {
                    let rule = rules::change(database, id, true)?;
                    (Outcome::TurnedOn(rule.id), Some(Change::ChangedRule(rule)))
                }
                Step::Add(target) => {
                    let rule = rules::add(database, &target)?;
                    (Outcome::Added(rule.id), Some(Change::AddedRule(rule)))
                }
            };
            hidden.outcomes.push(outcome);
            hidden.changes.extend(change);
        }
        Ok(hidden)
    })
}

pub(crate) fn change_rule(database: &Database, id: RuleId, is_on: bool) -> Result<Rule, EditError> {
    rules::change(database, id, is_on)
}

pub(crate) fn remove_rule(database: &Database, id: RuleId) -> Result<RuleId, EditError> {
    rules::remove(database, id)
}

struct Read<T> {
    rows: Vec<T>,
    skipped: usize,
}

impl<T> Read<T> {
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            skipped: 0,
        }
    }
}

fn read<T>(
    database: &Database,
    sql: &str,
    values: &[Value<'_>],
    mut parse: impl FnMut(&Row<'_>) -> Result<T, DatabaseError>,
) -> Result<Read<T>, DatabaseError> {
    let mut found = Read::new();
    database.prepare(sql)?.rows(values, |row| {
        match parse(row) {
            Ok(row) => found.rows.push(row),
            Err(_) => found.skipped += 1,
        }
        Ok(())
    })?;
    Ok(found)
}

#[cfg(test)]
mod tests {
    use crate::alerts::{AlertKind, AlertSettings};
    use crate::database::DatabaseFailure;
    use crate::mirroring::Mirroring;
    use std::collections::BTreeSet;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};

    use super::{
        Edit, EditError, Loaded, NonEmptyText, PeerNotes, Stamped, apply, change_rule, hide, load,
        remove_rule,
    };
    use crate::adapter::{AdapterId, Choice};
    use crate::block::AddressBlock;
    use crate::database::{Database, Value};
    use crate::hiding::{Outcome, RuleId, RuleKind, Step, Target};
    use crate::line::DEFAULT_TARGET;
    use crate::lists::ip_types::IpType;
    use crate::location::AsNumber;
    use crate::message::Message;
    use crate::storage::files::{File, read_integer};
    use crate::test_support::FRIEND;
    use crate::test_support::Scratch;
    use crate::watching::DeviceChoice;

    const STRANGER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    const BAD_ROWS: &[u8] = include_bytes!("../../tests/fixtures/notebook-bad-rows.sqlite");

    fn edit(database: &Database, change: &Edit, _seconds: u64) -> Result<(), EditError> {
        apply(database, change).map(|_| ())
    }

    fn opened(database: &Database) -> Loaded {
        load(database).expect("it reads back")
    }

    fn add_rule(database: &Database, target: &Target) -> Result<RuleId, EditError> {
        match hide(database, vec![Step::Add(target.clone())])?
            .outcomes
            .as_slice()
        {
            [Outcome::Added(id)] => Ok(*id),
            outcomes => panic!("one rule is added, not {outcomes:?}"),
        }
    }

    fn key(kind: RuleKind, pattern: &str) -> Target {
        Target::parse(kind, pattern).expect("a rule")
    }

    fn notes(loaded: &Loaded, peer: IpAddr) -> PeerNotes {
        PeerNotes {
            label: loaded.notes.label(peer).cloned(),
            note: loaded.notes.note(peer).cloned(),
            lists: loaded.lists.of(peer),
        }
    }

    fn peers(loaded: &Loaded) -> Vec<IpAddr> {
        let mut addresses: BTreeSet<IpAddr> = loaded.notes.peers().collect();
        addresses.extend(loaded.lists.peers());
        addresses.into_iter().collect()
    }

    fn kept(loaded: &Loaded) -> Vec<(RuleId, Target, bool)> {
        loaded
            .rules
            .rules()
            .iter()
            .map(|rule| (rule.id, rule.target.clone(), rule.is_on))
            .collect()
    }

    #[test]
    fn keeps_every_kind_of_change_across_a_reopen() {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        let changes = [
            Edit::Label {
                peer: FRIEND.into(),
                text: NonEmptyText::parse("Friend from GTA"),
            },
            Edit::Note {
                peer: FRIEND.into(),
                text: NonEmptyText::parse("Plays most evenings"),
            },
            Edit::AddToList {
                list: "Friends".to_owned(),
                peer: FRIEND.into(),
            },
            Edit::AddToList {
                list: "Watch".to_owned(),
                peer: STRANGER,
            },
            Edit::Choose(Choice::Chosen(AdapterId::of(
                "\\Device\\NPF_{D2C4A6E8-1B3D}",
            ))),
            Edit::ChooseDevice(DeviceChoice::Device([0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03])),
            Edit::ChooseMirroring(Mirroring::On),
            Edit::SetAlert {
                kind: AlertKind::ListedPeer,
                is_enabled: true,
            },
            Edit::SetAlert {
                kind: AlertKind::LineLoss,
                is_enabled: true,
            },
            Edit::SetAlert {
                kind: AlertKind::LineLoss,
                is_enabled: false,
            },
        ];
        for (seconds, change) in (1..).zip(changes) {
            assert_eq!(edit(&database, &change, seconds), Ok(()));
        }
        add_rule(&database, &key(RuleKind::Network, "AS13335")).expect("a network rule");
        let hosting = add_rule(&database, &key(RuleKind::Type, "Hosting")).expect("a hosting rule");
        change_rule(&database, hosting, false).expect("a switched off rule");
        drop(database);
        let loaded = opened(&File::Notebook.open(scratch.path()).expect("it reopens"));
        assert_eq!(
            notes(&loaded, FRIEND.into()),
            PeerNotes {
                label: Some(Stamped {
                    text: "Friend from GTA".to_owned()
                }),
                note: Some(Stamped {
                    text: "Plays most evenings".to_owned()
                }),
                lists: BTreeSet::from(["Friends".to_owned()]),
            }
        );
        assert_eq!(peers(&loaded), [STRANGER, FRIEND.into()]);
        assert_eq!(
            loaded.lists.names().collect::<Vec<_>>(),
            ["Friends", "Watch"]
        );
        assert_eq!(
            kept(&loaded),
            [
                (RuleId(1), Target::Network(AsNumber(13_335)), true),
                (RuleId(2), Target::Type(IpType::Hosting), false),
            ]
        );
        assert_eq!(
            loaded.settings.choice(),
            &Choice::Chosen(AdapterId::of("{D2C4A6E8-1B3D}"))
        );
        assert_eq!(
            loaded.settings.device(),
            DeviceChoice::Device([0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03])
        );
        assert_eq!(loaded.settings.mirroring(), Mirroring::On);
        assert_eq!(
            loaded.settings.alerts(),
            AlertSettings::default().with(AlertKind::ListedPeer, true)
        );
    }

    #[test]
    fn clearing_a_label_keeps_the_note_and_the_lists() {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        for change in [
            Edit::Label {
                peer: FRIEND.into(),
                text: NonEmptyText::parse("Friend"),
            },
            Edit::Note {
                peer: FRIEND.into(),
                text: NonEmptyText::parse("Kind"),
            },
            Edit::AddToList {
                list: "Friends".to_owned(),
                peer: FRIEND.into(),
            },
            Edit::Label {
                peer: FRIEND.into(),
                text: None,
            },
            Edit::Label {
                peer: STRANGER,
                text: NonEmptyText::parse("Stranger"),
            },
            Edit::Label {
                peer: STRANGER,
                text: NonEmptyText::parse(" \t\n"),
            },
            Edit::Choose(Choice::Chosen(AdapterId::of("{D2C4A6E8-1B3D}"))),
        ] {
            assert_eq!(edit(&database, &change, 1), Ok(()));
        }
        let loaded = opened(&database);
        let friend = notes(&loaded, FRIEND.into());
        assert_eq!(friend.label, None);
        assert_eq!(
            friend.note.as_ref().map(|note| note.text.as_str()),
            Some("Kind")
        );
        assert_eq!(friend.lists, BTreeSet::from(["Friends".to_owned()]));
        assert_eq!(notes(&loaded, STRANGER), PeerNotes::default());
        assert_eq!(
            loaded.settings.choice(),
            &Choice::Chosen(AdapterId::of("{D2C4A6E8-1B3D}"))
        );
        assert_eq!(Choice::AUTOMATIC_WORD, "automatic");
        assert_eq!(edit(&database, &Edit::Choose(Choice::Automatic), 2), Ok(()));
        assert_eq!(opened(&database).settings.choice(), &Choice::Automatic);
        let target = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
        assert_eq!(edit(&database, &Edit::LineTarget(target), 2), Ok(()));
        assert_eq!(opened(&database).settings.line_target(), target);
        assert_eq!(edit(&database, &Edit::LineTarget(FRIEND.into()), 3), Ok(()));
        assert_eq!(opened(&database).settings.line_target(), IpAddr::V4(FRIEND));
        assert_eq!(
            edit(
                &database,
                &Edit::RemoveFromList {
                    list: "Friends".to_owned(),
                    peer: FRIEND.into()
                },
                2
            ),
            Ok(())
        );
        assert_eq!(
            edit(
                &database,
                &Edit::Note {
                    peer: FRIEND.into(),
                    text: None
                },
                2
            ),
            Ok(())
        );
        let loaded = opened(&database);
        assert_eq!(notes(&loaded, FRIEND.into()), PeerNotes::default());
        assert_eq!(loaded.lists.names().collect::<Vec<_>>(), ["Friends"]);
    }

    #[test]
    fn a_rule_that_sqlite_refuses_for_another_reason_is_no_duplicate() {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .execute("DROP TABLE rules;")
            .expect("a broken file");
        let added = add_rule(&database, &key(RuleKind::Type, "Hosting"));
        assert_eq!(
            added.err(),
            Some(EditError::Failed(DatabaseFailure::Said(Message::new(
                "no such table: rules"
            ))))
        );
    }

    #[test]
    fn changes_and_deletes_only_rules_that_exist() {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        let address = key(RuleKind::Address, "203.0.113.7");
        let saved = add_rule(&database, &address).expect("a saved rule");
        assert_eq!(saved, RuleId(1));
        assert_eq!(add_rule(&database, &address), Err(EditError::DuplicateRule));
        let quiet = change_rule(&database, saved, false).expect("a switched rule");
        assert!(!quiet.is_on);
        assert_eq!(
            kept(&opened(&database)),
            [(
                RuleId(1),
                Target::Address(Ipv4Addr::new(203, 0, 113, 7).into()),
                false
            )]
        );
        assert_eq!(
            change_rule(&database, RuleId(9), true),
            Err(EditError::NoSuchRule)
        );
        assert_eq!(
            remove_rule(&database, RuleId(9)),
            Err(EditError::NoSuchRule)
        );
        assert_eq!(remove_rule(&database, saved), Ok(saved));
        assert_eq!(opened(&database).rules.rules(), []);
        assert_eq!(
            edit(
                &database,
                &Edit::AddToList {
                    list: " ".to_owned(),
                    peer: FRIEND.into()
                },
                7
            ),
            Err(EditError::EmptyListName)
        );
        assert_eq!(
            edit(
                &database,
                &Edit::RemoveFromList {
                    list: " ".to_owned(),
                    peer: FRIEND.into()
                },
                7
            ),
            Err(EditError::EmptyListName)
        );
        assert_eq!(
            edit(
                &database,
                &Edit::RemoveFromList {
                    list: "Never".to_owned(),
                    peer: FRIEND.into()
                },
                7
            ),
            Err(EditError::NotOnList)
        );
        for (kind, pattern) in [
            (RuleKind::Block, "198.51.100.0/24"),
            (RuleKind::Organization, "x"),
        ] {
            add_rule(&database, &key(kind, pattern)).expect("a saved rule");
        }
        let targets: Vec<Target> = opened(&database)
            .rules
            .rules()
            .iter()
            .map(|rule| rule.target.clone())
            .collect();
        assert_eq!(
            targets,
            [
                Target::Block(
                    AddressBlock::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")
                ),
                Target::Organization("x".to_owned()),
            ]
        );
    }

    #[test]
    fn gives_each_saved_rule_a_number_and_keeps_the_old_rows() {
        let scratch = Scratch::new();
        let database = Database::open(&scratch.path().join("Sniffer.sqlite")).expect("a file");
        database.execute(super::LAYOUT_1).expect("the first layout");
        database
            .execute("PRAGMA user_version = 1;")
            .expect("an older version");
        database
            .execute(
                "INSERT INTO rules(kind, value, note, is_on, changed) \
                 VALUES ('type', 'Game server', 'Kept', 0, 5); \
                 INSERT INTO rules(kind, value, note, is_on, changed) \
                 VALUES ('network', 'AS46555', NULL, 1, 6);",
            )
            .expect("old rules");
        drop(database);
        let database = File::Notebook.open(scratch.path()).expect("it upgrades");
        assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(5));
        assert_eq!(
            read_integer(&database, "PRAGMA application_id"),
            Ok(File::Notebook.application())
        );
        assert_eq!(
            read_integer(
                &database,
                "SELECT count(*) FROM pragma_table_info('rules') WHERE name = 'changed'"
            ),
            Ok(0)
        );
        let mut rows = Vec::new();
        database
            .prepare("SELECT id, kind, value, note, is_on FROM rules ORDER BY id")
            .expect("a query")
            .rows(&[], |row| {
                rows.push((
                    row.required_integer(0)?,
                    row.required_text(1)?,
                    row.required_text(2)?,
                    row.text(3)?,
                    row.required_integer(4)?,
                ));
                Ok(())
            })
            .expect("the old rules");
        assert_eq!(
            rows,
            [
                (
                    1,
                    "type".to_owned(),
                    "game-server".to_owned(),
                    Some("Kept".to_owned()),
                    0
                ),
                (2, "network".to_owned(), "AS46555".to_owned(), None, 1),
            ]
        );
        database
            .execute(
                "INSERT INTO rules(kind, value, note, is_on) \
                 VALUES ('address', '203.0.113.7', NULL, 1);",
            )
            .expect("a new rule");
        assert_eq!(read_integer(&database, "SELECT max(id) FROM rules"), Ok(3));
    }

    #[test]
    fn drops_the_rule_change_time_from_a_saved_layout_two() {
        let scratch = Scratch::new();
        let database = Database::open(&scratch.path().join("Sniffer.sqlite")).expect("a file");
        database.execute(super::LAYOUT_1).expect("the first layout");
        database
            .execute(super::LAYOUT_2)
            .expect("the second layout");
        database
            .execute(
                "PRAGMA user_version = 2; \
                 INSERT INTO rules(kind, value, note, is_on, changed) \
                 VALUES ('type', 'hosting', 'Cloud', 0, 7);",
            )
            .expect("a layout two rule");
        drop(database);
        let database = File::Notebook.open(scratch.path()).expect("it upgrades");
        assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(5));
        assert_eq!(
            read_integer(
                &database,
                "SELECT count(*) FROM pragma_table_info('rules') WHERE name = 'changed'"
            ),
            Ok(0)
        );
        assert_eq!(read_integer(&database, "SELECT count(*) FROM rules"), Ok(1));
        let mut rule = None;
        database
            .prepare("SELECT id, kind, value, note, is_on FROM rules")
            .expect("a query")
            .rows(&[], |row| {
                rule = Some((
                    row.required_integer(0)?,
                    row.required_text(1)?,
                    row.required_text(2)?,
                    row.text(3)?,
                    row.required_integer(4)?,
                ));
                Ok(())
            })
            .expect("the old rule");
        assert_eq!(
            rule,
            Some((
                1,
                "type".to_owned(),
                "hosting".to_owned(),
                Some("Cloud".to_owned()),
                0
            ))
        );
    }

    #[test]
    fn moves_a_saved_layout_three_address_to_text_and_keeps_its_label_and_list() {
        let scratch = Scratch::new();
        let database = Database::open(&scratch.path().join("Sniffer.sqlite")).expect("a file");
        for layout in [super::LAYOUT_1, super::LAYOUT_2, super::LAYOUT_3] {
            database.execute(layout).expect("an older layout");
        }
        database
            .execute(
                "PRAGMA user_version = 3; \
                 INSERT INTO lists(name) VALUES ('Friends'); \
                 INSERT INTO peers(address, label, label_changed) VALUES (3405803783, 'Friend', 5); \
                 INSERT INTO members(list, address) VALUES ('Friends', 3405803783);",
            )
            .expect("a layout three notebook");
        drop(database);
        let database = File::Notebook.open(scratch.path()).expect("it upgrades");
        assert_eq!(read_integer(&database, "PRAGMA user_version"), Ok(5));
        for column in ["label_changed", "note_changed"] {
            assert_eq!(
                read_integer(
                    &database,
                    &format!(
                        "SELECT count(*) FROM pragma_table_info('peers') WHERE name = '{column}'"
                    )
                ),
                Ok(0)
            );
        }
        let loaded = load(&database).expect("it reads back");
        assert_eq!(
            notes(&loaded, FRIEND.into()),
            PeerNotes {
                label: Some(Stamped {
                    text: "Friend".to_owned(),
                }),
                note: None,
                lists: BTreeSet::from(["Friends".to_owned()]),
            }
        );
    }

    #[test]
    fn skips_and_counts_a_bad_row_in_every_table() {
        let scratch = Scratch::new();
        fs::write(scratch.path().join("Sniffer.sqlite"), BAD_ROWS).expect("the fixture is written");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        let loaded = load(&database).expect("it reads the good rows");
        assert_eq!(loaded.skipped, 5);
        assert_eq!(
            notes(&loaded, FRIEND.into()),
            PeerNotes {
                label: Some(Stamped {
                    text: "Friend".to_owned(),
                }),
                note: None,
                lists: BTreeSet::from(["Friends".to_owned()]),
            }
        );
        assert_eq!(loaded.lists.names().collect::<Vec<_>>(), ["Friends"]);
        assert_eq!(
            kept(&loaded),
            [(RuleId(1), Target::Address(FRIEND.into()), true)]
        );
        assert_eq!(loaded.settings.choice(), &Choice::Automatic);
    }

    #[test]
    fn reads_each_alert_as_off_unless_its_row_says_on() {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        assert_eq!(
            opened(&database).settings.alerts(),
            AlertSettings::default()
        );
        for (name, value) in [
            ("alert-new-peer", "on"),
            ("alert-listed-peer", "maybe"),
            ("alert-new-device", "OFF"),
            ("alert-line-loss", " On "),
            ("alert-from-a-newer-sniffer", "on"),
        ] {
            database
                .prepare("INSERT INTO settings(name, value) VALUES (?, ?)")
                .expect("an insert")
                .run(&[Value::Text(name), Value::Text(value)])
                .expect("SQLite stores the row");
        }
        let loaded = load(&database).expect("it reads the rows");
        assert_eq!(loaded.skipped, 0);
        assert_eq!(
            loaded.settings.alerts(),
            AlertSettings::default()
                .with(AlertKind::NewPeer, true)
                .with(AlertKind::LineLoss, true)
        );
    }

    #[test]
    fn reads_the_line_target_or_the_default() {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        assert_eq!(opened(&database).settings.line_target(), DEFAULT_TARGET);
        database
            .prepare("INSERT INTO settings(name, value) VALUES (?, ?)")
            .expect("an insert")
            .run(&[Value::Text("line-target"), Value::Text("not an address")])
            .expect("SQLite stores the row");
        assert_eq!(opened(&database).settings.line_target(), DEFAULT_TARGET);
        let ipv6 = "2606:4700:4700::1111".parse().expect("an address");
        assert_eq!(edit(&database, &Edit::LineTarget(ipv6), 1), Ok(()));
        assert_eq!(opened(&database).settings.line_target(), ipv6);
    }

    #[test]
    fn skips_a_saved_rule_sniffer_cannot_read() {
        for (kind, value) in [("colour", "red"), ("type", "robots")] {
            let scratch = Scratch::new();
            let database = File::Notebook.open(scratch.path()).expect("it opens");
            database
                .prepare("INSERT INTO rules(kind, value, note, is_on) VALUES (?, ?, NULL, 1)")
                .expect("an insert")
                .run(&[Value::Text(kind), Value::Text(value)])
                .expect("SQLite stores the row");
            let loaded = load(&database).expect("it skips the row");
            assert_eq!(loaded.skipped, 1);
            assert_eq!(loaded.rules.rules(), []);
        }
    }

    #[test]
    fn skips_a_saved_rule_without_a_number() {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .prepare(
                "INSERT INTO rules(id, kind, value, note, is_on) VALUES (-1, 'type', 'hosting', NULL, 1)",
            )
            .expect("an insert")
            .run(&[])
            .expect("SQLite stores a negative number");
        let loaded = load(&database).expect("it skips the row");
        assert_eq!(loaded.skipped, 1);
        assert_eq!(loaded.rules.rules(), []);
    }

    #[test]
    fn skips_a_stored_value_that_is_not_an_address() {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .prepare("INSERT INTO peers(address, label) VALUES (?, 'x')")
            .expect("an insert")
            .run(&[Value::Text("203.0.113.7.8")])
            .expect("SQLite stores any text");
        let loaded = load(&database).expect("it skips the row");
        assert_eq!(loaded.skipped, 1);
        assert_eq!(loaded.notes.peers().count(), 0);
    }

    #[test]
    fn a_missing_table_still_fails_the_load() {
        for table in ["peers", "rules", "settings"] {
            let scratch = Scratch::new();
            let database = File::Notebook.open(scratch.path()).expect("it opens");
            database
                .execute(&format!("DROP TABLE {table};"))
                .expect("a broken file");
            assert_eq!(
                load(&database).err().map(|error| error.failure().clone()),
                Some(DatabaseFailure::Said(Message::new(format!(
                    "no such table: {table}"
                ))))
            );
        }
    }

    #[test]
    fn an_edit_reports_a_missing_table() {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .execute("DROP TABLE peers;")
            .expect("a broken file");
        for edit in [
            Edit::Label {
                peer: FRIEND.into(),
                text: NonEmptyText::parse("Friend"),
            },
            Edit::Note {
                peer: FRIEND.into(),
                text: NonEmptyText::parse("Note"),
            },
        ] {
            assert_eq!(
                apply(&database, &edit).err(),
                Some(EditError::Failed(DatabaseFailure::Said(Message::new(
                    "no such table: peers"
                ))))
            );
        }
        database
            .execute("DROP TABLE rules;")
            .expect("a broken file");
        assert_eq!(
            change_rule(&database, RuleId(1), true),
            Err(EditError::Failed(DatabaseFailure::Said(Message::new(
                "no such table: rules"
            ))))
        );
        assert_eq!(
            remove_rule(&database, RuleId(1)),
            Err(EditError::Failed(DatabaseFailure::Said(Message::new(
                "no such table: rules"
            ))))
        );
    }
}
