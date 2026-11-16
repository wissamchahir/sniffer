#[cfg(test)]
mod tests;

use std::fmt::Write as _;
use std::io::ErrorKind;
use std::time::SystemTime;

use super::catalogue::{CATALOGUE, CatalogueEntry};
use super::failure::{Failure, FailureKind};
use super::upkeep::{Memory, Retry, Stamp, Trouble};
use crate::cache::{Durability, FileName, Held, Shelf};
use crate::http::{EntityTag, LastModified, Validators};
use crate::message::Message;
use crate::time;

pub(crate) const NAME: &str = "ledger.tsv";
pub(crate) const LOCK: &str = "ledger.lock";
const VERSION_PREFIX: &str = "ledger ";
const CURRENT_VERSION: u64 = 3;
const OLDEST_ESCAPED_VERSION: u64 = 1;
const TOLD: &str = "told";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerProblem {
    Read(UnreadLedger),
    Save(Message),
    Unreadable(UnreadLedger),
    Held,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnreadLedger {
    File(Message),
    UnknownVersion(u64),
    NoVersion,
}

pub(super) enum Claim {
    Held,
    Failed(Message),
}

#[derive(Debug)]
enum Standing {
    Unclaimed,
    Held(#[expect(dead_code, reason = "held until the ledger lets go of it")] Held),
    HeldElsewhere,
    Refused(UnreadLedger),
}

#[derive(Debug)]
pub(crate) struct Ledger {
    name: FileName,
    lock: FileName,
    standing: Standing,
}

impl Ledger {
    pub(crate) fn new() -> Self {
        Self {
            name: FileName::known(NAME),
            lock: FileName::known(LOCK),
            standing: Standing::Unclaimed,
        }
    }

    pub(crate) fn has_file(&self, file: &FileName) -> bool {
        *file == self.name || *file == self.lock
    }

    pub(crate) fn is_holding(&self) -> bool {
        matches!(self.standing, Standing::Held(_))
    }

    pub(crate) fn is_held_elsewhere(&self) -> bool {
        matches!(self.standing, Standing::HeldElsewhere)
    }

    pub(crate) fn load(&mut self, cache: &Shelf) -> Result<Vec<(String, Memory)>, LedgerProblem> {
        drop(self.claim(cache));
        let memories = match cache.read(&self.name, longest()) {
            Ok(Some(ledger)) => decode(&ledger),
            Ok(None) => Ok(Vec::new()),
            Err(error) => Err(UnreadLedger::File(Message::new(error.to_string()))),
        };
        memories.map_err(|reason| {
            self.standing = Standing::Refused(reason.clone());
            LedgerProblem::Read(reason)
        })
    }

    pub(crate) fn save(
        &mut self,
        cache: &Shelf,
        memories: &[(&str, Memory)],
    ) -> Result<(), LedgerProblem> {
        if let Standing::Refused(reason) = &self.standing {
            return Err(LedgerProblem::Unreadable(reason.clone()));
        }
        match self.claim(cache) {
            Ok(()) => {}
            Err(Claim::Held) => return Err(LedgerProblem::Held),
            Err(Claim::Failed(reason)) => return Err(LedgerProblem::Save(reason)),
        }
        let ledger = encode(memories.iter().map(|(key, memory)| (*key, memory)));
        cache
            .put(&self.name, &ledger, Durability::Synced)
            .map_err(|error| LedgerProblem::Save(Message::new(error.to_string())))
    }

    pub(super) fn claim(&mut self, cache: &Shelf) -> Result<(), Claim> {
        if self.is_holding() {
            return Ok(());
        }
        match cache.hold(&self.lock) {
            Ok(held) => {
                self.standing = Standing::Held(held);
                Ok(())
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                self.standing = Standing::HeldElsewhere;
                Err(Claim::Held)
            }
            Err(error) => {
                self.standing = Standing::Unclaimed;
                Err(Claim::Failed(Message::new(error.to_string())))
            }
        }
    }
}

#[derive(Default)]
struct RetryColumns {
    streak: String,
    not_before: String,
    told: &'static str,
}

#[derive(Clone, Copy)]
enum Encoding {
    Escaped,
    Plain,
}

pub(crate) fn encode<'memory>(
    memories: impl IntoIterator<Item = (&'memory str, &'memory Memory)>,
) -> Vec<u8> {
    let mut ledger = format!("{VERSION_PREFIX}{CURRENT_VERSION}");
    ledger.push('\n');
    for (key, memory) in memories {
        let error = memory.error().map(|error| error.kind().word());
        let retry = memory.retry().and_then(|retry| {
            let not_before = seconds(Some(retry.not_before()));
            (!not_before.is_empty()).then(|| RetryColumns {
                streak: retry.streak().to_string(),
                not_before,
                told: if retry.is_told() { TOLD } else { "" },
            })
        });
        let RetryColumns {
            streak,
            not_before,
            told,
        } = retry.unwrap_or_default();
        let stamp = memory.stamp().map(Stamp::name);
        writeln!(
            ledger,
            "{key}\t{}\t{}\t{}\t{streak}\t{not_before}\t{}\t{}\t{told}",
            seconds(memory.confirmed()),
            escape(
                memory
                    .validators()
                    .entity_tag
                    .as_ref()
                    .map_or("", EntityTag::text)
            ),
            escape(
                memory
                    .validators()
                    .last_modified
                    .as_ref()
                    .map_or("", LastModified::text)
            ),
            error.unwrap_or_default(),
            escape(stamp.as_deref().unwrap_or_default()),
        )
        .unwrap_or_default();
    }
    ledger.into_bytes()
}

fn decode(ledger: &[u8]) -> Result<Vec<(String, Memory)>, UnreadLedger> {
    let ledger_text = String::from_utf8_lossy(ledger);
    match version(&ledger_text)? {
        Some(CURRENT_VERSION) => Ok(memories(
            ledger_text.lines().skip(1),
            Encoding::Escaped,
            FailureKind::of,
        )),
        Some(OLDEST_ESCAPED_VERSION..CURRENT_VERSION) => Ok(memories(
            ledger_text.lines().skip(1),
            Encoding::Escaped,
            unknown,
        )),
        Some(version) => Err(UnreadLedger::UnknownVersion(version)),
        None => Ok(memories(ledger_text.lines(), Encoding::Plain, unknown)),
    }
}

fn longest() -> u64 {
    CATALOGUE
        .iter()
        .map(CatalogueEntry::ceiling)
        .fold(0, u64::saturating_add)
}

fn version(ledger: &str) -> Result<Option<u64>, UnreadLedger> {
    let Some(version) = ledger
        .lines()
        .next()
        .and_then(|line| line.strip_prefix(VERSION_PREFIX))
    else {
        return Ok(None);
    };
    version
        .parse()
        .map(Some)
        .ok()
        .ok_or(UnreadLedger::NoVersion)
}

fn unknown(_: &str) -> FailureKind {
    FailureKind::Unknown
}

fn memories<'ledger>(
    lines: impl Iterator<Item = &'ledger str>,
    encoding: Encoding,
    kind: fn(&str) -> FailureKind,
) -> Vec<(String, Memory)> {
    lines
        .filter_map(|line| memory(line, encoding, kind))
        .collect()
}

fn memory(
    line: &str,
    encoding: Encoding,
    kind: fn(&str) -> FailureKind,
) -> Option<(String, Memory)> {
    let mut fields = line.split('\t');
    let key = fields.next()?;
    if key.is_empty() {
        return None;
    }
    let confirmed = fields.next().and_then(time::parse_seconds_since_epoch);
    let entity_tag = fields.next().and_then(|field| text(field, encoding));
    let last_modified = fields.next().and_then(|field| text(field, encoding));
    let streak = fields.next().and_then(|field| field.parse().ok());
    let not_before = fields.next().and_then(time::parse_seconds_since_epoch);
    let error = fields
        .next()
        .filter(|field| !field.is_empty())
        .map(|field| Failure::Recorded(kind(field)));
    let stamp = fields
        .next()
        .and_then(|field| text(field, encoding))
        .and_then(|text| Stamp::parse(&text));
    let is_told = fields.next().is_some_and(|field| field == TOLD);
    Some((
        key.to_owned(),
        Memory::new(
            confirmed,
            Validators::parse(entity_tag, last_modified),
            error.map(|recorded_error| {
                Trouble::new(recorded_error, retry(streak, not_before, is_told))
            }),
            stamp,
        ),
    ))
}

fn retry(streak: Option<u32>, not_before: Option<SystemTime>, is_told: bool) -> Option<Retry> {
    match (streak, not_before) {
        (Some(known_streak), Some(known_not_before)) => {
            Some(Retry::new(known_not_before, known_streak, is_told))
        }
        _ => None,
    }
}

fn seconds(at: Option<SystemTime>) -> String {
    at.and_then(time::seconds_since_epoch)
        .map_or(String::new(), |seconds| seconds.to_string())
}

fn escape(field: &str) -> String {
    let mut escaped = String::with_capacity(field.len());
    for character in field.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '\t' => escaped.push_str("\\t"),
            '\r' => escaped.push_str("\\r"),
            '\n' => escaped.push_str("\\n"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn unescape(field: &str) -> String {
    let mut plain = String::with_capacity(field.len());
    let mut characters = field.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            plain.push(character);
            continue;
        }
        match characters.next() {
            Some('t') => plain.push('\t'),
            Some('r') => plain.push('\r'),
            Some('n') => plain.push('\n'),
            Some('\\') | None => plain.push('\\'),
            Some(other) => {
                plain.push('\\');
                plain.push(other);
            }
        }
    }
    plain
}

fn text(field: &str, encoding: Encoding) -> Option<String> {
    (!field.is_empty()).then(|| match encoding {
        Encoding::Escaped => unescape(field),
        Encoding::Plain => field.to_owned(),
    })
}
