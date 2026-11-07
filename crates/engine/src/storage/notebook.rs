use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use crate::adapter::{AdapterId, Choice};
use crate::database::{Database, DatabaseError, Value};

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
pub struct HideRule {
    pub kind: RuleKind,
    pub pattern: String,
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
        kind: RuleKind,
        pattern: String,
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
    rules: Vec<HideRule>,
    choice: Choice,
}

impl RuleKind {
    const ALL: [Self; 5] = [
        Self::Address,
        Self::Block,
        Self::Network,
        Self::Organization,
        Self::Type,
    ];

    fn name<'name>(self) -> &'name str {
        match self {
            Self::Address => "address",
            Self::Block => "block",
            Self::Network => "network",
            Self::Organization => "organization",
            Self::Type => "type",
        }
    }

    fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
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
    pub fn rules(&self) -> &[HideRule] {
        &self.rules
    }

    #[must_use]
    pub fn choice(&self) -> &Choice {
        &self.choice
    }

    pub(crate) fn load(database: &Database) -> Result<Self, DatabaseError> {
        let mut notebook = Self::default();
        database.prepare("SELECT address, label, label_changed, note, note_changed FROM peers WHERE label IS NOT NULL OR note IS NOT NULL")?.rows(&[], |row| {
            let notes = notebook.peers.entry(address(row.integer(0)?)?).or_default();
            notes.label = stamped(row.text(1)?, row.integer(2)?);
            notes.note = stamped(row.text(3)?, row.integer(4)?);
            Ok(())
        })?;
        database
            .prepare("SELECT name FROM lists")?
            .rows(&[], |row| {
                notebook.lists.extend(row.text(0)?);
                Ok(())
            })?;
        database
            .prepare("SELECT list, address FROM members")?
            .rows(&[], |row| {
                let peer = address(row.integer(1)?)?;
                notebook
                    .peers
                    .entry(peer)
                    .or_default()
                    .lists
                    .extend(row.text(0)?);
                Ok(())
            })?;
        database
            .prepare("SELECT kind, value, note, is_on FROM rules ORDER BY changed, kind, value")?
            .rows(&[], |row| {
                let kind = row.text(0)?.as_deref().and_then(RuleKind::named);
                let pattern = row.text(1)?.unwrap_or_default();
                let note = row.text(2)?;
                let is_on = row.integer(3)? != Some(0);
                notebook.rules.extend(kind.map(|kind| HideRule {
                    kind,
                    pattern,
                    note,
                    is_on,
                }));
                Ok(())
            })?;
        database
            .prepare("SELECT value FROM settings WHERE name = ?")?
            .rows(&[Value::Text(ADAPTER)], |row| {
                notebook.choice = match row.text(0)?.as_deref() {
                    Some(AUTOMATIC) | None => Choice::Automatic,
                    Some(id) => Choice::Named(AdapterId::of(id)),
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
        Edit::DeleteRule { kind, pattern } => {
            let count = database
                .prepare("DELETE FROM rules WHERE kind = ? AND value = ?")?
                .run(&[Value::Text(kind.name()), Value::Text(pattern)])?;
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
        Value::Text(rule.kind.name()),
        Value::Text(&rule.pattern),
        rule.note.as_deref().map_or(Value::Null, Value::Text),
        Value::Integer(i64::from(rule.is_on)),
        changed,
    ]
}

pub(crate) fn millis(time: SystemTime) -> i64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        })
}

pub(crate) fn time(millis: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(u64::try_from(millis).unwrap_or_default())
}

pub(crate) fn number(peer: Ipv4Addr) -> i64 {
    i64::from(u32::from(peer))
}

pub(crate) fn address(number: Option<i64>) -> Result<Ipv4Addr, DatabaseError> {
    number
        .and_then(|number| u32::try_from(number).ok())
        .map(Ipv4Addr::from)
        .ok_or_else(|| {
            DatabaseError::refused("Sniffer.sqlite holds a number that isn't an address")
        })
}

fn stamped(text: Option<String>, changed: Option<i64>) -> Option<Stamped> {
    text.map(|text| Stamped {
        text,
        changed: time(changed.unwrap_or_default()),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use super::{
        Edit, HideRule, Notebook, PeerNotes, Refusal, RuleKind, Stamped, apply, millis, time,
    };
    use crate::adapter::{AdapterId, Choice};
    use crate::database::tests::Scratch;
    use crate::database::{Database, Value};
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
            kind,
            pattern: pattern.to_owned(),
            note: note.map(str::to_owned),
            is_on,
        }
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
            notebook.rules(),
            [
                rule(RuleKind::Network, "AS13335", Some("Cloudflare"), true),
                rule(RuleKind::Type, "Hosting", None, false),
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
            Notebook::load(&database).expect("it reads back").rules(),
            [quiet]
        );
        let missing = rule(RuleKind::Block, "203.0.113.0/24", None, true);
        assert_eq!(
            edit(&database, &Edit::ChangeRule(missing), 4),
            Err(Refusal::NoSuchRule)
        );
        let delete = |pattern: &str| Edit::DeleteRule {
            kind: RuleKind::Address,
            pattern: pattern.to_owned(),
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
        for kind in [RuleKind::Block, RuleKind::Organization] {
            assert_eq!(
                edit(&database, &Edit::AddRule(rule(kind, "x", None, true)), 8),
                Ok(())
            );
        }
        let kinds: Vec<RuleKind> = Notebook::load(&database)
            .expect("it reads back")
            .rules()
            .iter()
            .map(|rule| rule.kind)
            .collect();
        assert_eq!(kinds, [RuleKind::Block, RuleKind::Organization]);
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
            Some("Sniffer.sqlite holds a number that isn't an address".to_owned())
        );
    }

    #[test]
    fn keeps_times_to_the_millisecond_and_clamps_times_before_1970() {
        let moment = SystemTime::UNIX_EPOCH + Duration::from_millis(1_762_524_985_123);
        assert_eq!(millis(moment), 1_762_524_985_123);
        assert_eq!(time(millis(moment)), moment);
        assert_eq!(millis(SystemTime::UNIX_EPOCH - Duration::from_secs(1)), 0);
        assert_eq!(time(-5), SystemTime::UNIX_EPOCH);
    }
}
