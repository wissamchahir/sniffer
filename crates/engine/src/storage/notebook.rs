use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::adapter::{AdapterId, Choice};
use crate::block::AddressBlock;
use crate::database::{Database, DatabaseError, Row, Value};
use crate::lists::hiding::{Rule, RuleId, Target};
use crate::lists::ip_types::IpType;
use crate::lists::{AS_PREFIX, AS_PREFIX_LOWERCASE};
use crate::storage::columns::{address, millis, time};

const ADAPTER: &str = "adapter";
const DEVICE: &str = "\\DEVICE\\NPF_";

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

pub(crate) const LAYOUTS: &[&str] = &[LAYOUT_1, LAYOUT_2, LAYOUT_3, LAYOUT_4];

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
    Label { peer: IpAddr, text: Option<String> },
    Note { peer: IpAddr, text: Option<String> },
    AddToList { list: String, peer: IpAddr },
    RemoveFromList { list: String, peer: IpAddr },
    AddRule(HideRule),
    ChangeRule(HideRule),
    DeleteRule { key: RuleKey },
    Choose(Choice),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditError {
    EmptyListName,
    NotOnList,
    DuplicateRule,
    NoSuchRule,
    Failed(String),
}

impl fmt::Display for EditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyListName => formatter.write_str("A list needs a name."),
            Self::NotOnList => formatter.write_str("That peer isn't on that list."),
            Self::DuplicateRule => formatter.write_str("That hide rule already exists."),
            Self::NoSuchRule => formatter.write_str("There is no such hide rule."),
            Self::Failed(reason) => {
                write!(formatter, "Sniffer couldn't use its storage: {reason}")
            }
        }
    }
}

impl From<DatabaseError> for EditError {
    fn from(error: DatabaseError) -> Self {
        Self::Failed(error.to_string())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Label { peer: IpAddr, text: Option<Stamped> },
    Note { peer: IpAddr, text: Option<Stamped> },
    AddedToList { list: String, peer: IpAddr },
    RemovedFromList { list: String, peer: IpAddr },
    AddedRule(Rule),
    ChangedRule(Rule),
    RemovedRule(RuleId),
    Chose(Choice),
}

pub(crate) struct Loaded {
    pub notebook: Notebook,
    pub skipped: usize,
}

#[must_use]
pub fn has_words(text: &str) -> bool {
    !text.trim().is_empty()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notebook {
    peers: BTreeMap<IpAddr, PeerNotes>,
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
            Self::Address => "an IP address".to_owned(),
            Self::Block => "an IP block like 203.0.113.0/24 or 2001:db8::/32".to_owned(),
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
            Target::Network(network) => (RuleKind::Network, format!("{AS_PREFIX}{network}")),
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
                .strip_prefix(AS_PREFIX)
                .or_else(|| self.pattern.strip_prefix(AS_PREFIX_LOWERCASE))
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
    pub fn peer(&self, peer: IpAddr) -> Option<&PeerNotes> {
        self.peers.get(&peer)
    }

    pub fn peers(&self) -> impl Iterator<Item = (IpAddr, &PeerNotes)> {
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

    pub(crate) fn load(database: &Database) -> Result<Loaded, DatabaseError> {
        let mut notebook = Self::default();
        let mut skipped = 0;
        let peers = read(
            database,
            "SELECT address, label, label_changed, note, note_changed FROM peers WHERE label IS NOT NULL OR note IS NOT NULL",
            &[],
            |row| {
                Ok((
                    address(&row.required_text(0)?)?,
                    PeerNotes {
                        label: stamped(row.text(1)?, row.integer(2)?)?,
                        note: stamped(row.text(3)?, row.integer(4)?)?,
                        lists: BTreeSet::new(),
                    },
                ))
            },
        )?;
        skipped += peers.skipped;
        for (peer, notes) in peers.rows {
            notebook.peers.insert(peer, notes);
        }
        let lists = read(database, "SELECT name FROM lists", &[], |row| {
            row.required_text(0)
        })?;
        skipped += lists.skipped;
        notebook.lists.extend(lists.rows);
        let members = read(database, "SELECT list, address FROM members", &[], |row| {
            Ok((row.required_text(0)?, address(&row.required_text(1)?)?))
        })?;
        skipped += members.skipped;
        for (list, peer) in members.rows {
            notebook.peers.entry(peer).or_default().lists.insert(list);
        }
        let rules = read(
            database,
            "SELECT id, kind, value, note, is_on FROM rules ORDER BY id",
            &[],
            read_rule,
        )?;
        skipped += rules.skipped;
        notebook.rules.extend(rules.rows);
        let settings = read(
            database,
            "SELECT value FROM settings WHERE name = ?",
            &[Value::Text(ADAPTER)],
            |row| row.required_text(0),
        )?;
        skipped += settings.skipped;
        if let Some(id) = settings.rows.last() {
            notebook.choice = if id.as_str() == Choice::AUTOMATIC_WORD {
                Choice::Automatic
            } else {
                Choice::Named(AdapterId::of(id))
            };
        }
        Ok(Loaded { notebook, skipped })
    }

    pub(crate) fn apply(&mut self, change: Change) {
        match change {
            Change::Label { peer, text } => {
                self.notes(peer).label = text;
                self.forget_empty(peer);
            }
            Change::Note { peer, text } => {
                self.notes(peer).note = text;
                self.forget_empty(peer);
            }
            Change::AddedToList { list, peer } => {
                self.lists.insert(list.clone());
                self.notes(peer).lists.insert(list);
            }
            Change::RemovedFromList { list, peer } => {
                if let Some(notes) = self.peers.get_mut(&peer) {
                    notes.lists.remove(&list);
                }
                self.forget_empty(peer);
            }
            Change::AddedRule(rule) => self.rules.push(rule),
            Change::ChangedRule(rule) => {
                if let Some(found) = self.rules.iter_mut().find(|found| found.id == rule.id) {
                    found.note = rule.note;
                    found.is_on = rule.is_on;
                }
            }
            Change::RemovedRule(id) => self.rules.retain(|rule| rule.id != id),
            Change::Chose(choice) => self.choice = choice,
        }
    }

    fn notes(&mut self, peer: IpAddr) -> &mut PeerNotes {
        self.peers.entry(peer).or_default()
    }

    fn forget_empty(&mut self, peer: IpAddr) {
        let is_empty = self.peers.get(&peer).is_some_and(|notes| {
            notes.label.is_none() && notes.note.is_none() && notes.lists.is_empty()
        });
        if is_empty {
            self.peers.remove(&peer);
        }
    }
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

fn read_rule(row: &Row<'_>) -> Result<Rule, DatabaseError> {
    let id = u64::try_from(row.required_integer(0)?)
        .map_err(|_| DatabaseError::refused("the storage holds a hide rule without a number"))?;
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
    Ok(Rule {
        id: RuleId(id),
        target,
        note: row.text(3)?,
        is_on: row.required_integer(4)? != 0,
    })
}

pub(crate) fn apply(
    database: &Database,
    edit: &Edit,
    now: SystemTime,
) -> Result<Change, EditError> {
    let changed = Value::Integer(millis(now));
    database.transaction(|database| match edit {
        Edit::Label { peer, text } => label(database, *peer, text.as_deref(), now, changed),
        Edit::Note { peer, text } => note(database, *peer, text.as_deref(), now, changed),
        Edit::AddToList { list, peer } => add_to_list(database, list, *peer),
        Edit::RemoveFromList { list, peer } => remove_from_list(database, list, *peer),
        Edit::AddRule(rule) => add_rule(database, rule),
        Edit::ChangeRule(rule) => change_rule(database, rule),
        Edit::DeleteRule { key } => delete_rule(database, key),
        Edit::Choose(choice) => choose(database, choice),
    })
}

fn label(
    database: &Database,
    peer: IpAddr,
    text: Option<&str>,
    now: SystemTime,
    changed: Value<'_>,
) -> Result<Change, EditError> {
    let text = written(text, now);
    save_text(database, SET_LABEL, peer, text.as_ref(), changed)?;
    Ok(Change::Label { peer, text })
}

fn note(
    database: &Database,
    peer: IpAddr,
    text: Option<&str>,
    now: SystemTime,
    changed: Value<'_>,
) -> Result<Change, EditError> {
    let text = written(text, now);
    save_text(database, SET_NOTE, peer, text.as_ref(), changed)?;
    Ok(Change::Note { peer, text })
}

fn save_text(
    database: &Database,
    sql: &str,
    peer: IpAddr,
    text: Option<&Stamped>,
    changed: Value<'_>,
) -> Result<(), EditError> {
    set(
        database,
        sql,
        peer,
        text.map(|stamped| stamped.text.as_str()),
        changed,
    )?;
    Ok(())
}

fn add_to_list(database: &Database, list: &str, peer: IpAddr) -> Result<Change, EditError> {
    if !has_words(list) {
        return Err(EditError::EmptyListName);
    }
    database
        .prepare("INSERT OR IGNORE INTO lists(name) VALUES (?)")?
        .run(&[Value::Text(list)])?;
    database
        .prepare("INSERT OR IGNORE INTO members(list, address) VALUES (?, ?)")?
        .run(&[Value::Text(list), Value::Text(&peer.to_string())])?;
    Ok(Change::AddedToList {
        list: list.to_owned(),
        peer,
    })
}

fn remove_from_list(database: &Database, list: &str, peer: IpAddr) -> Result<Change, EditError> {
    if !has_words(list) {
        return Err(EditError::EmptyListName);
    }
    let count = database
        .prepare("DELETE FROM members WHERE list = ? AND address = ?")?
        .run(&[Value::Text(list), Value::Text(&peer.to_string())])?;
    if count == 0 {
        Err(EditError::NotOnList)
    } else {
        Ok(Change::RemovedFromList {
            list: list.to_owned(),
            peer,
        })
    }
}

fn add_rule(database: &Database, rule: &HideRule) -> Result<Change, EditError> {
    let mut added = None;
    let outcome = database
        .prepare("INSERT INTO rules(kind, value, note, is_on) VALUES (?, ?, ?, ?) RETURNING id, kind, value, note, is_on")?
        .rows(&rule_values(rule), |row| {
            added = Some(read_rule(row)?);
            Ok(())
        });
    match outcome {
        Err(error) if error.is_constraint() => Err(EditError::DuplicateRule),
        written => {
            written?;
            added
                .map(Change::AddedRule)
                .ok_or_else(|| EditError::Failed("the stored rule came back empty".to_owned()))
        }
    }
}

fn change_rule(database: &Database, rule: &HideRule) -> Result<Change, EditError> {
    let [kind, pattern, note, is_on] = rule_values(rule);
    let mut found = None;
    database
        .prepare("UPDATE rules SET note = ?, is_on = ? WHERE kind = ? AND value = ? RETURNING id, kind, value, note, is_on")?
        .rows(&[note, is_on, kind, pattern], |row| {
            found = Some(read_rule(row)?);
            Ok(())
        })?;
    found.map(Change::ChangedRule).ok_or(EditError::NoSuchRule)
}

fn delete_rule(database: &Database, key: &RuleKey) -> Result<Change, EditError> {
    let mut removed = None;
    database
        .prepare(
            "DELETE FROM rules WHERE kind = ? AND value = ? RETURNING id, kind, value, note, is_on",
        )?
        .rows(
            &[Value::Text(key.kind.name()), Value::Text(&key.pattern)],
            |row| {
                removed = Some(read_rule(row)?);
                Ok(())
            },
        )?;
    removed
        .map(|rule| Change::RemovedRule(rule.id))
        .ok_or(EditError::NoSuchRule)
}

fn choose(database: &Database, choice: &Choice) -> Result<Change, EditError> {
    let id = match choice {
        Choice::Automatic => Choice::AUTOMATIC_WORD.to_owned(),
        Choice::Named(id) => format!("{DEVICE}{id}"),
    };
    database
        .prepare("INSERT INTO settings(name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value")?
        .run(&[Value::Text(ADAPTER), Value::Text(&id)])?;
    Ok(Change::Chose(choice.clone()))
}

const SET_LABEL: &str = "INSERT INTO peers(address, label, label_changed) VALUES (?, ?, ?) ON CONFLICT(address) DO UPDATE SET label = excluded.label, label_changed = excluded.label_changed";
const SET_NOTE: &str = "INSERT INTO peers(address, note, note_changed) VALUES (?, ?, ?) ON CONFLICT(address) DO UPDATE SET note = excluded.note, note_changed = excluded.note_changed";

fn written(text: Option<&str>, changed: SystemTime) -> Option<Stamped> {
    text.filter(|text| has_words(text)).map(|text| Stamped {
        text: text.to_owned(),
        changed,
    })
}

fn set(
    database: &Database,
    sql: &str,
    peer: IpAddr,
    text: Option<&str>,
    changed: Value<'_>,
) -> Result<(), DatabaseError> {
    database.prepare(sql)?.run(&[
        Value::Text(&peer.to_string()),
        text.map_or(Value::Null, Value::Text),
        changed,
    ])?;
    Ok(())
}

fn rule_values(rule: &HideRule) -> [Value<'_>; 4] {
    [
        Value::Text(rule.key.kind.name()),
        Value::Text(&rule.key.pattern),
        rule.note.as_deref().map_or(Value::Null, Value::Text),
        Value::Integer(i64::from(rule.is_on)),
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
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use super::{
        Edit, EditError, HideRule, Notebook, PeerNotes, RuleKey, RuleKind, Stamped, apply,
    };
    use crate::adapter::{AdapterId, Choice};
    use crate::block::AddressBlock;
    use crate::database::tests::Scratch;
    use crate::database::{Database, Value};
    use crate::lists::hiding::{RuleId, Target};
    use crate::lists::ip_types::IpType;
    use crate::storage::files::{File, number};

    const FRIEND: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const STRANGER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + seconds)
    }

    fn edit(database: &Database, change: &Edit, seconds: u64) -> Result<(), EditError> {
        apply(database, change, at(seconds)).map(|_| ())
    }

    fn loaded(database: &Database) -> Notebook {
        Notebook::load(database).expect("it reads back").notebook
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
        let notebook = loaded(&File::Notebook.open(scratch.path()).expect("it reopens"));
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
        let notebook = loaded(&database);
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
        assert_eq!(Choice::AUTOMATIC_WORD, "automatic");
        assert_eq!(edit(&database, &Edit::Choose(Choice::Automatic), 2), Ok(()));
        assert_eq!(loaded(&database).choice(), &Choice::Automatic);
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
        let notebook = loaded(&database);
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
            added.err(),
            Some(EditError::Failed("no such table: rules".to_owned()))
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
            Err(EditError::DuplicateRule)
        );
        let quiet = rule(RuleKind::Address, "203.0.113.7", Some("A server"), false);
        assert_eq!(edit(&database, &Edit::ChangeRule(quiet.clone()), 3), Ok(()));
        assert_eq!(
            kept(&loaded(&database)),
            [(
                RuleId(1),
                Target::Address(Ipv4Addr::new(203, 0, 113, 7).into()),
                Some("A server".to_owned()),
                false
            )]
        );
        let missing = rule(RuleKind::Block, "203.0.113.0/24", None, true);
        assert_eq!(
            edit(&database, &Edit::ChangeRule(missing), 4),
            Err(EditError::NoSuchRule)
        );
        let delete = |pattern: &str| Edit::DeleteRule {
            key: RuleKey::parse(RuleKind::Address, pattern)
                .expect("a rule")
                .0,
        };
        assert_eq!(
            edit(&database, &delete("203.0.113.8"), 5),
            Err(EditError::NoSuchRule)
        );
        assert_eq!(edit(&database, &delete("203.0.113.7"), 6), Ok(()));
        assert_eq!(loaded(&database).rules(), []);
        assert_eq!(
            edit(
                &database,
                &Edit::AddToList {
                    list: " ".to_owned(),
                    peer: FRIEND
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
                    peer: FRIEND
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
                    peer: FRIEND
                },
                7
            ),
            Err(EditError::NotOnList)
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
        let targets: Vec<Target> = loaded(&database)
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
            Target::Address(Ipv4Addr::new(203, 0, 113, 7).into()),
            Target::Block(AddressBlock::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")),
            Target::Network(46_555),
            Target::Organization("Example Hosting".to_owned()),
            Target::Type(IpType::GameServer),
        ];
        for target in targets {
            let key = RuleKey::of(&target);
            assert_eq!(key.target(), Some(target));
        }
        assert_eq!(
            RuleKey::of(&Target::Network(46_555)).entry(),
            "network:AS46555"
        );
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
    fn gives_each_saved_rule_a_number_and_keeps_the_old_rows() {
        let scratch = Scratch::new("notebook-rule-number-layout");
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
        assert_eq!(number(&database, "PRAGMA user_version"), Ok(4));
        assert_eq!(
            number(&database, "PRAGMA application_id"),
            Ok(File::Notebook.application())
        );
        assert_eq!(
            number(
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
        assert_eq!(number(&database, "SELECT max(id) FROM rules"), Ok(3));
    }

    #[test]
    fn drops_the_rule_change_time_from_a_saved_layout_two() {
        let scratch = Scratch::new("notebook-rule-change-time");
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
        assert_eq!(number(&database, "PRAGMA user_version"), Ok(4));
        assert_eq!(
            number(
                &database,
                "SELECT count(*) FROM pragma_table_info('rules') WHERE name = 'changed'"
            ),
            Ok(0)
        );
        assert_eq!(number(&database, "SELECT count(*) FROM rules"), Ok(1));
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
        let scratch = Scratch::new("notebook-address-text");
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
        assert_eq!(number(&database, "PRAGMA user_version"), Ok(4));
        let loaded = Notebook::load(&database).expect("it reads back");
        assert_eq!(
            loaded.notebook.peer(FRIEND),
            Some(&PeerNotes {
                label: Some(Stamped {
                    text: "Friend".to_owned(),
                    changed: SystemTime::UNIX_EPOCH + Duration::from_millis(5),
                }),
                note: None,
                lists: BTreeSet::from(["Friends".to_owned()]),
            })
        );
    }

    #[test]
    fn skips_and_counts_a_bad_row_in_every_table() {
        let scratch = Scratch::new("notebook-bad-rows");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .execute(&format!(
                "INSERT INTO peers(address, label, label_changed) VALUES ('{}', 'Friend', 0); \
                 INSERT INTO peers(address, label, label_changed) VALUES ('{}', 'Bad', 0); \
                 INSERT INTO lists(name) VALUES ('Friends'); \
                 INSERT INTO lists(name) VALUES (CAST(x'ff' AS TEXT)); \
                 INSERT INTO members(list, address) VALUES ('Friends', '{}'); \
                 INSERT INTO members(list, address) VALUES ('Friends', -1); \
                 INSERT INTO rules(kind, value, note, is_on) VALUES ('address', '203.0.113.7', NULL, 1); \
                 INSERT INTO rules(kind, value, note, is_on) VALUES ('colour', 'red', NULL, 1); \
                 INSERT INTO settings(name, value) VALUES ('adapter', CAST(x'ff' AS TEXT));",
                "203.0.113.7",
                "not an address",
                "203.0.113.7",
            ))
            .expect("the rows");
        let loaded = Notebook::load(&database).expect("it reads the good rows");
        assert_eq!(loaded.skipped, 5);
        assert_eq!(
            loaded.notebook.peer(FRIEND),
            Some(&PeerNotes {
                label: Some(Stamped {
                    text: "Friend".to_owned(),
                    changed: SystemTime::UNIX_EPOCH,
                }),
                note: None,
                lists: BTreeSet::from(["Friends".to_owned()]),
            })
        );
        assert_eq!(loaded.notebook.lists().collect::<Vec<_>>(), ["Friends"]);
        assert_eq!(
            kept(&loaded.notebook),
            [(RuleId(1), Target::Address(FRIEND), None, true)]
        );
        assert_eq!(loaded.notebook.choice(), &Choice::Automatic);
    }

    #[test]
    fn skips_a_saved_rule_sniffer_cannot_read() {
        for (kind, value) in [("colour", "red"), ("type", "robots")] {
            let scratch = Scratch::new("notebook-unreadable-rule");
            let database = File::Notebook.open(scratch.path()).expect("it opens");
            database
                .prepare("INSERT INTO rules(kind, value, note, is_on) VALUES (?, ?, NULL, 1)")
                .expect("an insert")
                .run(&[Value::Text(kind), Value::Text(value)])
                .expect("SQLite stores the row");
            let loaded = Notebook::load(&database).expect("it skips the row");
            assert_eq!(loaded.skipped, 1);
            assert_eq!(loaded.notebook.rules(), []);
        }
    }

    #[test]
    fn skips_a_saved_rule_without_a_number() {
        let scratch = Scratch::new("notebook-rule-number");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .prepare(
                "INSERT INTO rules(id, kind, value, note, is_on) VALUES (-1, 'type', 'hosting', NULL, 1)",
            )
            .expect("an insert")
            .run(&[])
            .expect("SQLite stores a negative number");
        let loaded = Notebook::load(&database).expect("it skips the row");
        assert_eq!(loaded.skipped, 1);
        assert_eq!(loaded.notebook.rules(), []);
    }

    #[test]
    fn skips_a_saved_label_without_the_time_it_changed() {
        let scratch = Scratch::new("notebook-changed-time");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .prepare("INSERT INTO peers(address, label, label_changed) VALUES (?, 'x', NULL)")
            .expect("an insert")
            .run(&[Value::Text(&FRIEND.to_string())])
            .expect("SQLite stores a label without a time");
        let loaded = Notebook::load(&database).expect("it skips the row");
        assert_eq!(loaded.skipped, 1);
        assert_eq!(loaded.notebook.peers().count(), 0);
    }

    #[test]
    fn skips_a_stored_value_that_is_not_an_address() {
        let scratch = Scratch::new("notebook-address");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .prepare("INSERT INTO peers(address, label, label_changed) VALUES (?, 'x', 0)")
            .expect("an insert")
            .run(&[Value::Text("203.0.113.7.8")])
            .expect("SQLite stores any text");
        let loaded = Notebook::load(&database).expect("it skips the row");
        assert_eq!(loaded.skipped, 1);
        assert_eq!(loaded.notebook.peers().count(), 0);
    }

    #[test]
    fn a_missing_table_still_fails_the_load() {
        for table in ["peers", "rules", "settings"] {
            let scratch = Scratch::new("notebook-missing-table");
            let database = File::Notebook.open(scratch.path()).expect("it opens");
            database
                .execute(&format!("DROP TABLE {table};"))
                .expect("a broken file");
            assert_eq!(
                Notebook::load(&database)
                    .err()
                    .map(|error| error.to_string()),
                Some(format!("no such table: {table}"))
            );
        }
    }

    #[test]
    fn an_edit_reports_a_missing_table() {
        let scratch = Scratch::new("notebook-edit-missing-table");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .execute("DROP TABLE peers;")
            .expect("a broken file");
        for edit in [
            Edit::Label {
                peer: FRIEND,
                text: Some("Friend".to_owned()),
            },
            Edit::Note {
                peer: FRIEND,
                text: Some("Note".to_owned()),
            },
        ] {
            assert_eq!(
                apply(&database, &edit, at(1)).err(),
                Some(EditError::Failed("no such table: peers".to_owned()))
            );
        }
        database
            .execute("DROP TABLE rules;")
            .expect("a broken file");
        let key = RuleKey::parse(RuleKind::Address, "203.0.113.7")
            .expect("a rule")
            .0;
        assert_eq!(
            apply(&database, &Edit::DeleteRule { key }, at(1)).err(),
            Some(EditError::Failed("no such table: rules".to_owned()))
        );
    }

    #[test]
    fn deleting_an_unreadable_rule_reports_a_storage_failure() {
        let scratch = Scratch::new("notebook-delete-unreadable");
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .execute("INSERT INTO rules(id, kind, value, note, is_on) VALUES (-1, 'address', '203.0.113.7', NULL, 1);")
            .expect("a bad rule");
        let key = RuleKey::parse(RuleKind::Address, "203.0.113.7")
            .expect("a rule")
            .0;
        assert_eq!(
            apply(&database, &Edit::DeleteRule { key }, at(1)).err(),
            Some(EditError::Failed(
                "the storage holds a hide rule without a number".to_owned()
            ))
        );
    }
}
