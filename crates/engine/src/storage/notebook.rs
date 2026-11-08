use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::time::SystemTime;

use crate::adapter::{AdapterId, Choice};
use crate::block::AddressBlock;
use crate::database::{Database, DatabaseError, Value};
use crate::lists::hiding::{Rule, RuleId, Target};
use crate::lists::ip_types::IpType;
use crate::storage::columns::{address, millis, number, time};

const AUTOMATIC: &str = "automatic";
const ADAPTER: &str = "adapter";
const DEVICE: &str = "\\DEVICE\\NPF_";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamped {
    pub text: String,
    pub changed: SystemTime,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerNotes {
    pub label: Option<Stamped>,
    pub note: Option<Stamped>,
    pub lists: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleKind {
    Address,
    Block,
    Network,
    Organization,
    Type,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleKey {
    kind: RuleKind,
    pattern: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HideRule {
    pub key: RuleKey,
    pub note: Option<String>,
    pub is_on: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    Label {
        peer: Ipv4Addr,
        text: Option<String>,
    },
    Note {
        peer: Ipv4Addr,
        text: Option<String>,
    },
    AddToList {
        list: String,
        peer: Ipv4Addr,
    },
    RemoveFromList {
        list: String,
        peer: Ipv4Addr,
    },
    AddRule(HideRule),
    ChangeRule(HideRule),
    DeleteRule {
        key: RuleKey,
    },
    Choose(Choice),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    EmptyListName,
    NotOnList,
    DuplicateRule,
    NoSuchRule,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notebook {
    peers: BTreeMap<Ipv4Addr, PeerNotes>,
    lists: BTreeSet<String>,
    rules: Vec<Rule>,
    choice: Choice,
}

impl RuleKind {
    pub const ALL: [Self; 5] = [
        Self::Address,
        Self::Block,
        Self::Network,
        Self::Organization,
        Self::Type,
    ];

    #[must_use]
    pub fn name<'name>(self) -> &'name str {
        match self {
            Self::Address => "address",
            Self::Block => "block",
            Self::Network => "network",
            Self::Organization => "organization",
            Self::Type => "type",
        }
    }

    #[must_use]
    pub fn option<'option>(self) -> &'option str {
        match self {
            Self::Address => "--hide-address",
            Self::Block => "--hide-block",
            Self::Network => "--hide-network",
            Self::Organization => "--hide-organization",
            Self::Type => "--hide-type",
        }
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.name().eq_ignore_ascii_case(name))
    }

    #[must_use]
    pub fn of_option(option: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.option() == option)
    }

    #[must_use]
    pub fn expects(self) -> String {
        match self {
            Self::Address => "an IPv4 address".to_owned(),
            Self::Block => "an IPv4 block like 203.0.113.0/24".to_owned(),
            Self::Network => "an AS number like AS46555".to_owned(),
            Self::Organization => "an organization's name".to_owned(),
            Self::Type => format!(
                "one of {}",
                IpType::ALL
                    .iter()
                    .map(|ip_type| ip_type.key())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

impl RuleKey {
    #[must_use]
    pub fn of(target: &Target) -> Self {
        let (kind, pattern) = match target {
            Target::Address(address) => (RuleKind::Address, address.to_string()),
            Target::Block(block) => (RuleKind::Block, block.to_string()),
            Target::Network(network) => (RuleKind::Network, format!("AS{network}")),
            Target::Organization(organization) => (RuleKind::Organization, organization.clone()),
            Target::Type(ip_type) => (RuleKind::Type, ip_type.key().to_owned()),
        };
        Self { kind, pattern }
    }

    #[must_use]
    pub fn target(&self) -> Option<Target> {
        match self.kind {
            RuleKind::Address => self.pattern.parse().ok().map(Target::Address),
            RuleKind::Block => AddressBlock::try_from(self.pattern.as_str())
                .ok()
                .map(Target::Block),
            RuleKind::Network => self
                .pattern
                .strip_prefix("AS")
                .or_else(|| self.pattern.strip_prefix("as"))
                .unwrap_or(&self.pattern)
                .parse()
                .ok()
                .map(Target::Network),
            RuleKind::Organization => (!self.pattern.trim().is_empty())
                .then(|| Target::Organization(self.pattern.clone())),
            RuleKind::Type => IpType::of(&self.pattern).map(Target::Type),
        }
    }

    #[must_use]
    pub fn parse(kind: RuleKind, text: &str) -> Option<(Self, Target)> {
        let key = Self {
            kind,
            pattern: text.trim().to_owned(),
        };
        key.target().map(|target| (Self::of(&target), target))
    }

    #[must_use]
    pub fn from_entry(entry: &str) -> Option<Self> {
        let (kind, pattern) = entry.split_once(':')?;
        Self::parse(RuleKind::named(kind)?, pattern).map(|(key, _)| key)
    }

    #[must_use]
    pub fn entry(&self) -> String {
        format!("{}:{}", self.kind.name(), self.pattern)
    }
}

impl fmt::Display for RuleKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            RuleKind::Address => write!(formatter, "address {}", self.pattern),
            RuleKind::Block => write!(formatter, "block {}", self.pattern),
            RuleKind::Network => write!(formatter, "network {}", self.pattern),
            RuleKind::Organization => write!(formatter, "organization {}", self.pattern),
            RuleKind::Type => write!(
                formatter,
                "type {}",
                IpType::of(&self.pattern).unwrap_or(IpType::Unknown).name()
            ),
        }
    }
}

impl Notebook {
    #[must_use]
    pub fn peer(&self, peer: Ipv4Addr) -> Option<&PeerNotes> {
        self.peers.get(&peer)
    }

    pub fn peers(&self) -> impl Iterator<Item = (Ipv4Addr, &PeerNotes)> {
        self.peers.iter().map(|(address, notes)| (*address, notes))
    }

    pub fn lists(&self) -> impl Iterator<Item = &str> {
        self.lists.iter().map(String::as_str)
    }

    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    #[must_use]
    pub fn choice(&self) -> &Choice {
        &self.choice
    }

    pub(crate) fn load(database: &Database) -> Result<Self, DatabaseError> {
        let mut notebook = Self::default();
        database.prepare("SELECT address, label, label_changed, note, note_changed FROM peers WHERE label IS NOT NULL OR note IS NOT NULL")?.rows(&[], |row| {
            let notes = notebook.peers.entry(address(row.required_integer(0)?)?).or_default();
            notes.label = stamped(row.text(1)?, row.integer(2)?)?;
            notes.note = stamped(row.text(3)?, row.integer(4)?)?;
            Ok(())
        })?;
        database
            .prepare("SELECT name FROM lists")?
            .rows(&[], |row| {
                notebook.lists.insert(row.required_text(0)?);
                Ok(())
            })?;
        database
            .prepare("SELECT list, address FROM members")?
            .rows(&[], |row| {
                let peer = address(row.required_integer(1)?)?;
                notebook
                    .peers
                    .entry(peer)
                    .or_default()
                    .lists
                    .insert(row.required_text(0)?);
                Ok(())
            })?;
        database
            .prepare("SELECT id, kind, value, note, is_on FROM rules ORDER BY id")?
            .rows(&[], |row| {
                let id = u64::try_from(row.required_integer(0)?).map_err(|_| {
                    DatabaseError::refused("the storage holds a hide rule without a number")
                })?;
                let kind = RuleKind::named(&row.required_text(1)?).ok_or_else(|| {
                    DatabaseError::refused("the storage holds a hide rule of an unknown kind")
                })?;
                let key = RuleKey {
                    kind,
                    pattern: row.required_text(2)?,
                };
                let target = key.target().ok_or_else(|| {
                    DatabaseError::refused("the storage holds a hide rule Sniffer can't read")
                })?;
                notebook.rules.push(Rule {
                    id: RuleId(id),
                    target,
                    note: row.text(3)?,
                    is_on: row.required_integer(4)? != 0,
                });
                Ok(())
            })?;
        database
            .prepare("SELECT value FROM settings WHERE name = ?")?
            .rows(&[Value::Text(ADAPTER)], |row| {
                notebook.choice = match row.required_text(0)?.as_str() {
                    AUTOMATIC => Choice::Automatic,
                    id => Choice::Named(AdapterId::of(id)),
                };
                Ok(())
            })?;
        Ok(notebook)
    }
}

pub(crate) fn apply(
    database: &Database,
    edit: &Edit,
    now: SystemTime,
) -> Result<Result<(), Refusal>, DatabaseError> {
    let changed = Value::Integer(millis(now));
    database.transaction(|database| match edit {
        Edit::Label { peer, text } => set(database, SET_LABEL, *peer, text.as_deref(), changed),
        Edit::Note { peer, text } => set(database, SET_NOTE, *peer, text.as_deref(), changed),
        Edit::AddToList { list, .. } | Edit::RemoveFromList { list, .. } if list.trim().is_empty() => {
            Ok(Err(Refusal::EmptyListName))
        }
        Edit::AddToList { list, peer } => {
            database.prepare("INSERT OR IGNORE INTO lists(name) VALUES (?)")?.run(&[Value::Text(list)])?;
            database
                .prepare("INSERT OR IGNORE INTO members(list, address) VALUES (?, ?)")?
                .run(&[Value::Text(list), Value::Integer(number(*peer))])?;
            Ok(Ok(()))
        }
        Edit::RemoveFromList { list, peer } => {
            let count = database
                .prepare("DELETE FROM members WHERE list = ? AND address = ?")?
                .run(&[Value::Text(list), Value::Integer(number(*peer))])?;
            Ok(if count == 0 { Err(Refusal::NotOnList) } else { Ok(()) })
        }
        Edit::AddRule(rule) => match database
            .prepare("INSERT INTO rules(kind, value, note, is_on, changed) VALUES (?, ?, ?, ?, ?)")?
            .run(&rule_values(rule, changed))
        {
            Err(error) if error.is_constraint() => Ok(Err(Refusal::DuplicateRule)),
            added => added.map(|_| Ok(())),
        },
        Edit::ChangeRule(rule) => {
            let [kind, pattern, note, is_on, changed] = rule_values(rule, changed);
            let count = database
                .prepare("UPDATE rules SET note = ?, is_on = ?, changed = ? WHERE kind = ? AND value = ?")?
                .run(&[note, is_on, changed, kind, pattern])?;
            Ok(if count == 0 { Err(Refusal::NoSuchRule) } else { Ok(()) })
        }
        Edit::DeleteRule { key } => {
            let count = database
                .prepare("DELETE FROM rules WHERE kind = ? AND value = ?")?
                .run(&[
                    Value::Text(key.kind.name()),
                    Value::Text(&key.pattern),
                ])?;
            Ok(if count == 0 { Err(Refusal::NoSuchRule) } else { Ok(()) })
        }
        Edit::Choose(choice) => {
            let id = match choice {
                Choice::Automatic => AUTOMATIC.to_owned(),
                Choice::Named(id) => format!("{DEVICE}{id}"),
            };
            database
                .prepare("INSERT INTO settings(name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value")?
                .run(&[Value::Text(ADAPTER), Value::Text(&id)])?;
            Ok(Ok(()))
        }
    })
}

const SET_LABEL: &str = "INSERT INTO peers(address, label, label_changed) VALUES (?, ?, ?) ON CONFLICT(address) DO UPDATE SET label = excluded.label, label_changed = excluded.label_changed";
const SET_NOTE: &str = "INSERT INTO peers(address, note, note_changed) VALUES (?, ?, ?) ON CONFLICT(address) DO UPDATE SET note = excluded.note, note_changed = excluded.note_changed";

fn set(
    database: &Database,
    sql: &str,
    peer: Ipv4Addr,
    text: Option<&str>,
    changed: Value<'_>,
) -> Result<Result<(), Refusal>, DatabaseError> {
    let text = text
        .filter(|text| !text.is_empty())
        .map_or(Value::Null, Value::Text);
    database
        .prepare(sql)?
        .run(&[Value::Integer(number(peer)), text, changed])?;
    Ok(Ok(()))
}

fn rule_values<'rule>(rule: &'rule HideRule, changed: Value<'rule>) -> [Value<'rule>; 5] {
    [
        Value::Text(rule.key.kind.name()),
        Value::Text(&rule.key.pattern),
        rule.note.as_deref().map_or(Value::Null, Value::Text),
        Value::Integer(i64::from(rule.is_on)),
        changed,
    ]
}

fn stamped(text: Option<String>, changed: Option<i64>) -> Result<Option<Stamped>, DatabaseError> {
    let Some(text) = text else {
        return Ok(None);
    };
    let changed = changed.ok_or_else(|| {
        DatabaseError::refused("the storage holds a label or note without the time it changed")
    })?;
    Ok(Some(Stamped {
        text,
        changed: time(changed)?,
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use super::{Edit, HideRule, Notebook, PeerNotes, Refusal, RuleKey, RuleKind, Stamped, apply};
    use crate::adapter::{AdapterId, Choice};
    use crate::block::AddressBlock;
    use crate::database::tests::Scratch;
    use crate::database::{Database, Value};
    use crate::lists::hiding::{RuleId, Target};
    use crate::lists::ip_types::IpType;
    use crate::storage::files::File;

    const FRIEND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const STRANGER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + seconds)
    }

    fn edit(database: &Database, change: &Edit, seconds: u64) -> Result<(), Refusal> {
        apply(database, change, at(seconds)).expect("SQLite takes the change")
    }

    fn rule(kind: RuleKind, pattern: &str, note: Option<&str>, is_on: bool) -> HideRule {
        HideRule {
            key: RuleKey::parse(kind, pattern).expect("a rule").0,
            note: note.map(str::to_owned),
            is_on,
        }
    }

    fn kept(notebook: &Notebook) -> Vec<(RuleId, Target, Option<String>, bool)> {
        notebook
            .rules()
            .iter()
            .map(|rule| (rule.id, rule.target.clone(), rule.note.clone(), rule.is_on))
            .collect()
    }

    #[test]
    fn keeps_every_kind_of_change_across_a_reopen() {
        let scratch = Scratch::new("notebook-reopen");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        let changes = [
            Edit::Label {
                peer: FRIEND,
                text: Some("Friend from GTA".to_owned()),
            },
            Edit::Note {
                peer: FRIEND,
                text: Some("Plays most evenings".to_owned()),
            },
            Edit::AddToList {
                list: "Friends".to_owned(),
                peer: FRIEND,
            },
            Edit::AddToList {
                list: "Watch".to_owned(),
                peer: STRANGER,
            },
            Edit::AddRule(rule(RuleKind::Network, "AS13335", Some("Cloudflare"), true)),
            Edit::AddRule(rule(RuleKind::Type, "Hosting", None, false)),
            Edit::Choose(Choice::Named(AdapterId::of(
                "\\Device\\NPF_{8EAF1B11-C398}",
            ))),
        ];
        for (seconds, change) in (1..).zip(changes) {
            assert_eq!(edit(&database, &change, seconds), Ok(()));
        }
        drop(database);
        let notebook = Notebook::load(&File::Notebook.open(scratch.path()).expect("it reopens"))
            .expect("it reads back");
        assert_eq!(
            notebook.peer(FRIEND),
            Some(&PeerNotes {
                label: Some(Stamped {
                    text: "Friend from GTA".to_owned(),
                    changed: at(1)
                }),
                note: Some(Stamped {
                    text: "Plays most evenings".to_owned(),
                    changed: at(2)
                }),
                lists: BTreeSet::from(["Friends".to_owned()]),
            })
        );
        assert_eq!(
            notebook
                .peers()
                .map(|(address, _)| address)
                .collect::<Vec<_>>(),
            [STRANGER, FRIEND]
        );
        assert_eq!(notebook.lists().collect::<Vec<_>>(), ["Friends", "Watch"]);
        assert_eq!(
            kept(&notebook),
            [
                (
                    RuleId(1),
                    Target::Network(13_335),
                    Some("Cloudflare".to_owned()),
                    true
                ),
                (RuleId(2), Target::Type(IpType::Hosting), None, false),
            ]
        );
        assert_eq!(
            notebook.choice(),
            &Choice::Named(AdapterId::of("{8EAF1B11-C398}"))
        );
    }

    #[test]
    fn clearing_a_label_keeps_the_note_and_the_lists() {
        let scratch = Scratch::new("notebook-clear");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        for change in [
            Edit::Label {
                peer: FRIEND,
                text: Some("Friend".to_owned()),
            },
            Edit::Note {
                peer: FRIEND,
                text: Some("Kind".to_owned()),
            },
            Edit::AddToList {
                list: "Friends".to_owned(),
                peer: FRIEND,
            },
            Edit::Label {
                peer: FRIEND,
                text: None,
            },
            Edit::Label {
                peer: STRANGER,
                text: Some("Stranger".to_owned()),
            },
            Edit::Label {
                peer: STRANGER,
                text: Some(String::new()),
            },
            Edit::Choose(Choice::Named(AdapterId::of(
                "\\Device\\NPF_\\Device\\NPF_{X}",
            ))),
        ] {
            assert_eq!(edit(&database, &change, 1), Ok(()));
        }
        let notebook = Notebook::load(&database).expect("it reads back");
        let friend = notebook.peer(FRIEND).expect("the friend stays");
        assert_eq!(friend.label, None);
        assert_eq!(
            friend.note.as_ref().map(|note| note.text.as_str()),
            Some("Kind")
        );
        assert_eq!(friend.lists, BTreeSet::from(["Friends".to_owned()]));
        assert_eq!(notebook.peer(STRANGER), None);
        assert_eq!(
            notebook.choice(),
            &Choice::Named(AdapterId::of("\\Device\\NPF_\\Device\\NPF_{X}"))
        );
        assert_eq!(edit(&database, &Edit::Choose(Choice::Automatic), 2), Ok(()));
        assert_eq!(
            Notebook::load(&database).expect("it reads back").choice(),
            &Choice::Automatic
        );
        assert_eq!(
            edit(
                &database,
                &Edit::RemoveFromList {
                    list: "Friends".to_owned(),
                    peer: FRIEND
                },
                2
            ),
            Ok(())
        );
        assert_eq!(
            edit(
                &database,
                &Edit::Note {
                    peer: FRIEND,
                    text: None
                },
                2
            ),
            Ok(())
        );
        let notebook = Notebook::load(&database).expect("it reads back");
        assert_eq!(notebook.peer(FRIEND), None);
        assert_eq!(notebook.lists().collect::<Vec<_>>(), ["Friends"]);
    }

    #[test]
    fn a_rule_that_sqlite_refuses_for_another_reason_is_no_duplicate() {
        let scratch = Scratch::new("notebook-broken-rules");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .execute("DROP TABLE rules;")
            .expect("a broken file");
        let added = apply(
            &database,
            &Edit::AddRule(rule(RuleKind::Type, "Hosting", None, true)),
            at(1),
        );
        assert_eq!(
            added.err().map(|error| error.to_string()),
            Some("no such table: rules".to_owned())
        );
    }

    #[test]
    fn changes_and_deletes_only_rules_that_exist() {
        let scratch = Scratch::new("notebook-rules");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        let address = rule(RuleKind::Address, "203.0.113.7", None, true);
        assert_eq!(edit(&database, &Edit::AddRule(address.clone()), 1), Ok(()));
        assert_eq!(
            edit(&database, &Edit::AddRule(address), 2),
            Err(Refusal::DuplicateRule)
        );
        let quiet = rule(RuleKind::Address, "203.0.113.7", Some("A server"), false);
        assert_eq!(edit(&database, &Edit::ChangeRule(quiet.clone()), 3), Ok(()));
        assert_eq!(
            kept(&Notebook::load(&database).expect("it reads back")),
            [(
                RuleId(1),
                Target::Address(Ipv4Addr::new(203, 0, 113, 7)),
                Some("A server".to_owned()),
                false
            )]
        );
        let missing = rule(RuleKind::Block, "203.0.113.0/24", None, true);
        assert_eq!(
            edit(&database, &Edit::ChangeRule(missing), 4),
            Err(Refusal::NoSuchRule)
        );
        let delete = |pattern: &str| Edit::DeleteRule {
            key: RuleKey::parse(RuleKind::Address, pattern)
                .expect("a rule")
                .0,
        };
        assert_eq!(
            edit(&database, &delete("203.0.113.8"), 5),
            Err(Refusal::NoSuchRule)
        );
        assert_eq!(edit(&database, &delete("203.0.113.7"), 6), Ok(()));
        assert_eq!(
            Notebook::load(&database).expect("it reads back").rules(),
            []
        );
        assert_eq!(
            edit(
                &database,
                &Edit::AddToList {
                    list: " ".to_owned(),
                    peer: FRIEND
                },
                7
            ),
            Err(Refusal::EmptyListName)
        );
        assert_eq!(
            edit(
                &database,
                &Edit::RemoveFromList {
                    list: " ".to_owned(),
                    peer: FRIEND
                },
                7
            ),
            Err(Refusal::EmptyListName)
        );
        assert_eq!(
            edit(
                &database,
                &Edit::RemoveFromList {
                    list: "Never".to_owned(),
                    peer: FRIEND
                },
                7
            ),
            Err(Refusal::NotOnList)
        );
        for (kind, pattern) in [
            (RuleKind::Block, "198.51.100.0/24"),
            (RuleKind::Organization, "x"),
        ] {
            assert_eq!(
                edit(
                    &database,
                    &Edit::AddRule(rule(kind, pattern, None, true)),
                    8
                ),
                Ok(())
            );
        }
        let targets: Vec<Target> = Notebook::load(&database)
            .expect("it reads back")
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
    fn reads_and_prints_every_rule_it_saves() {
        let targets = [
            Target::Address(Ipv4Addr::new(203, 0, 113, 7)),
            Target::Block(AddressBlock::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")),
            Target::Network(46_555),
            Target::Organization("Example Hosting".to_owned()),
            Target::Type(IpType::GameServer),
        ];
        for target in targets {
            let key = RuleKey::of(&target);
            assert_eq!(key.target(), Some(target));
        }
        for ip_type in IpType::ALL {
            let target = Target::Type(ip_type);
            let key = RuleKey::of(&target);
            assert_eq!(key.entry(), format!("type:{}", ip_type.key()));
            assert_eq!(
                RuleKey::parse(RuleKind::Type, ip_type.name())
                    .expect("a display name reads")
                    .1,
                target.clone()
            );
            assert_eq!(
                RuleKey::parse(RuleKind::Type, ip_type.key())
                    .expect("a kebab name reads")
                    .1,
                target
            );
        }
        assert_eq!(
            RuleKey::parse(RuleKind::Network, "46555")
                .expect("a bare AS number reads")
                .0
                .entry(),
            "network:AS46555"
        );
        assert_eq!(
            RuleKey::from_entry("network:AS46555")
                .expect("a confirmation reads")
                .to_string(),
            "network AS46555"
        );
        assert_eq!(
            RuleKey::of(&Target::Type(IpType::GameServer)).to_string(),
            "type Game server"
        );
    }

    #[test]
    fn refuses_a_saved_rule_sniffer_cannot_read() {
        for (kind, value, problem) in [
            (
                "colour",
                "red",
                "the storage holds a hide rule of an unknown kind",
            ),
            (
                "type",
                "robots",
                "the storage holds a hide rule Sniffer can't read",
            ),
        ] {
            let scratch = Scratch::new("notebook-unreadable-rule");
            let database = File::Notebook.open(scratch.path()).expect("it opens");
            database
                .prepare(
                    "INSERT INTO rules(kind, value, note, is_on, changed) VALUES (?, ?, NULL, 1, 0)",
                )
                .expect("an insert")
                .run(&[Value::Text(kind), Value::Text(value)])
                .expect("SQLite stores the row");
            assert_eq!(
                Notebook::load(&database)
                    .err()
                    .map(|error| error.to_string()),
                Some(problem.to_owned())
            );
        }
    }

    #[test]
    fn refuses_a_saved_rule_without_a_number() {
        let scratch = Scratch::new("notebook-rule-number");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .prepare(
                "INSERT INTO rules(id, kind, value, note, is_on, changed) VALUES (-1, 'type', 'hosting', NULL, 1, 0)",
            )
            .expect("an insert")
            .run(&[])
            .expect("SQLite stores a negative number");
        assert_eq!(
            Notebook::load(&database)
                .err()
                .map(|error| error.to_string()),
            Some("the storage holds a hide rule without a number".to_owned())
        );
    }

    #[test]
    fn refuses_a_saved_label_without_the_time_it_changed() {
        let scratch = Scratch::new("notebook-changed-time");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .prepare("INSERT INTO peers(address, label, label_changed) VALUES (?, 'x', NULL)")
            .expect("an insert")
            .run(&[Value::Integer(i64::from(u32::from(FRIEND)))])
            .expect("SQLite stores a label without a time");
        assert_eq!(
            Notebook::load(&database)
                .err()
                .map(|error| error.to_string()),
            Some("the storage holds a label or note without the time it changed".to_owned())
        );
    }

    #[test]
    fn refuses_a_stored_number_that_is_not_an_address() {
        let scratch = Scratch::new("notebook-address");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .prepare("INSERT INTO peers(address, label, label_changed) VALUES (?, 'x', 0)")
            .expect("an insert")
            .run(&[Value::Integer(1 << 33)])
            .expect("SQLite stores any number");
        assert_eq!(
            Notebook::load(&database)
                .err()
                .map(|error| error.to_string()),
            Some("the storage holds a number that isn't an address".to_owned())
        );
    }
}
