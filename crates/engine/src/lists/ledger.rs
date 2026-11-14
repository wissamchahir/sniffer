use std::fmt::Write as _;
use std::io::ErrorKind;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::catalogue::{CATALOGUE, CatalogueEntry};
use super::failure::Failure;
use super::upkeep::{Memory, Retry, Stamp};
use crate::cache::{Durability, FileName, Held, Shelf};
use crate::http::{EntityTag, LastModified, Validators};
use crate::message::Message;

pub(crate) const NAME: &str = "ledger.tsv";
pub(crate) const LOCK: &str = "ledger.lock";
const VERSION: &str = "ledger 2";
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

pub(crate) struct Ledger {
    name: FileName,
    lock: FileName,
    held: Option<Held>,
    is_held_elsewhere: bool,
    refusal: Option<UnreadLedger>,
}

impl Ledger {
    pub(crate) fn new() -> Self {
        Self {
            name: FileName::known(NAME),
            lock: FileName::known(LOCK),
            held: None,
            is_held_elsewhere: false,
            refusal: None,
        }
    }

    pub(crate) fn has_file(&self, file: &FileName) -> bool {
        *file == self.name || *file == self.lock
    }

    pub(crate) fn is_holding(&self) -> bool {
        self.held.is_some()
    }

    pub(crate) fn is_held_elsewhere(&self) -> bool {
        self.is_held_elsewhere
    }

    pub(crate) fn load(&mut self, cache: &Shelf) -> Result<Vec<(String, Memory)>, LedgerProblem> {
        let _ = self.claim(cache);
        let memories = match cache.read(&self.name, longest()) {
            Ok(Some(ledger)) => decode(&ledger),
            Ok(None) => Ok(Vec::new()),
            Err(error) => Err(UnreadLedger::File(Message::new(error.to_string()))),
        };
        match memories {
            Ok(memories) => {
                self.refusal = None;
                Ok(memories)
            }
            Err(reason) => {
                self.refusal = Some(reason.clone());
                Err(LedgerProblem::Read(reason))
            }
        }
    }

    pub(crate) fn save(
        &mut self,
        cache: &Shelf,
        memories: &[(&str, Memory)],
    ) -> Result<(), LedgerProblem> {
        if let Some(refusal) = &self.refusal {
            return Err(LedgerProblem::Unreadable(refusal.clone()));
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
        if self.held.is_some() {
            return Ok(());
        }
        match cache.hold(&self.lock) {
            Ok(held) => {
                self.held = Some(held);
                self.is_held_elsewhere = false;
                Ok(())
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                self.is_held_elsewhere = true;
                Err(Claim::Held)
            }
            Err(error) => {
                self.is_held_elsewhere = false;
                Err(Claim::Failed(Message::new(error.to_string())))
            }
        }
    }
}

pub(crate) fn encode<'memory>(
    memories: impl IntoIterator<Item = (&'memory str, &'memory Memory)>,
) -> Vec<u8> {
    let mut ledger = String::from(VERSION);
    ledger.push('\n');
    for (key, memory) in memories {
        let error = memory
            .error()
            .map(|error| error.recorded().replace(['\t', '\r', '\n'], " "));
        let retry = memory.retry().and_then(|retry| {
            let not_before = seconds(Some(retry.not_before()));
            (!not_before.is_empty()).then(|| {
                (
                    retry.streak().to_string(),
                    not_before,
                    if retry.is_told() { TOLD } else { "" }.to_owned(),
                )
            })
        });
        let (streak, not_before, told) = retry.unwrap_or_default();
        let stamp = memory.stamp().map(Stamp::name);
        let _ = writeln!(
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
        );
    }
    ledger.into_bytes()
}

fn decode(ledger: &[u8]) -> Result<Vec<(String, Memory)>, UnreadLedger> {
    let ledger = String::from_utf8_lossy(ledger);
    match version(&ledger)? {
        Some(1 | 2) => Ok(memories(ledger.lines().skip(1), true)),
        Some(version) => Err(UnreadLedger::UnknownVersion(version)),
        None => Ok(memories(ledger.lines(), false)),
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
        .and_then(|line| line.strip_prefix("ledger "))
    else {
        return Ok(None);
    };
    version
        .parse()
        .map(Some)
        .map_err(|_| UnreadLedger::NoVersion)
}

fn memories<'ledger>(
    lines: impl Iterator<Item = &'ledger str>,
    is_escaped: bool,
) -> Vec<(String, Memory)> {
    lines.filter_map(|line| memory(line, is_escaped)).collect()
}

fn memory(line: &str, is_escaped: bool) -> Option<(String, Memory)> {
    let mut fields = line.split('\t');
    let key = fields.next()?;
    if key.is_empty() {
        return None;
    }
    let confirmed = fields.next().and_then(time);
    let entity_tag = fields.next().and_then(|field| text(field, is_escaped));
    let last_modified = fields.next().and_then(|field| text(field, is_escaped));
    let streak = fields.next().and_then(|field| field.parse().ok());
    let not_before = fields.next().and_then(time);
    let error = fields
        .next()
        .and_then(raw)
        .map(|error| Failure::Stored(Message::new(error)));
    let stamp = fields
        .next()
        .and_then(|field| text(field, is_escaped))
        .and_then(|text| Stamp::parse(&text));
    let is_told = fields.next().is_some_and(|field| field == TOLD);
    Some((
        key.to_owned(),
        Memory::new(
            confirmed,
            Validators::parse(entity_tag, last_modified),
            retry(streak, not_before, is_told),
            error,
            stamp,
        ),
    ))
}

fn retry(streak: Option<u32>, not_before: Option<SystemTime>, is_told: bool) -> Option<Retry> {
    match (streak, not_before) {
        (Some(streak), Some(not_before)) => Some(Retry::new(not_before, streak, is_told)),
        _ => None,
    }
}

fn seconds(time: Option<SystemTime>) -> String {
    time.and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(String::new(), |since| since.as_secs().to_string())
}

fn time(seconds: &str) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_secs(seconds.parse().ok()?))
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

fn raw(field: &str) -> Option<String> {
    (!field.is_empty()).then(|| field.to_owned())
}

fn text(field: &str, is_escaped: bool) -> Option<String> {
    (!field.is_empty()).then(|| {
        if is_escaped {
            unescape(field)
        } else {
            field.to_owned()
        }
    })
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::process;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{Ledger, LedgerProblem, UnreadLedger, decode, encode, escape, longest};
    use crate::cache::{FileName, Shelf};
    use crate::folders::Folders;
    use crate::http::{EntityTag, LastModified, Validators};
    use crate::lists::Failure;
    use crate::lists::month::Month;
    use crate::lists::upkeep::{Memory, Retry, Stamp};
    use crate::message::Message;
    use crate::test_support::NOW;

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn a_plain_text() -> impl Strategy<Value = String> {
        prop::collection::vec(
            any::<char>().prop_filter("no line break or tab", |character| {
                !matches!(character, '\t' | '\r' | '\n')
            }),
            1..12,
        )
        .prop_map(|characters| characters.into_iter().collect())
    }

    fn a_field_value() -> impl Strategy<Value = String> {
        prop::collection::vec(
            any::<char>().prop_filter("an ASCII field value", |character| {
                character.is_ascii_graphic() || matches!(character, ' ' | '\t')
            }),
            1..12,
        )
        .prop_map(|characters| characters.into_iter().collect())
    }

    fn a_stamp() -> impl Strategy<Value = Option<Stamp>> {
        prop_oneof![
            Just(None),
            (0_u32..100_000_000).prop_map(|day| Some(Stamp::Day(format!("{day:08}")))),
            (0_i64..=9999, 1_u8..=12).prop_map(|(year, month)| {
                Some(Stamp::Month(
                    Month::parse(&format!("{year:04}-{month:02}")).expect("a month"),
                ))
            }),
        ]
    }

    fn a_memory() -> impl Strategy<Value = Memory> {
        (
            0_u64..=253_402_300_799,
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            0_u64..=253_402_300_799,
            any::<u32>(),
            a_field_value(),
            a_field_value(),
            a_plain_text(),
            a_stamp(),
        )
            .prop_map(
                |(
                    confirmed,
                    has_entity_tag,
                    has_last_modified,
                    has_retry,
                    is_told,
                    not_before,
                    streak,
                    entity_tag,
                    last_modified,
                    error,
                    stamp,
                )| {
                    Memory::new(
                        Some(UNIX_EPOCH + Duration::from_secs(confirmed)),
                        Validators {
                            entity_tag: has_entity_tag.then(|| EntityTag::of(entity_tag)),
                            last_modified: has_last_modified
                                .then(|| LastModified::of(last_modified)),
                        },
                        has_retry.then(|| {
                            Retry::new(
                                UNIX_EPOCH + Duration::from_secs(not_before),
                                streak,
                                is_told,
                            )
                        }),
                        Some(Failure::Stored(Message::new(error))),
                        stamp,
                    )
                },
            )
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn remembered() -> Memory {
        Memory::new(
            Some(at(NOW)),
            Validators::parse(
                Some("\"6aedb464-9668\"".to_owned()),
                Some("Fri, 06 Nov 2026 11:05:08 GMT".to_owned()),
            ),
            Some(Retry::new(at(NOW + 60), 1, true)),
            Some(Failure::Stored(Message::new("Mullvad answered 503"))),
            Some(Stamp::Day("20261107".to_owned())),
        )
    }

    fn scratch(test: &str) -> (PathBuf, Shelf) {
        let root = env::temp_dir().join(format!("sniffer-ledger-{test}-{}", process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("a scratch folder");
        let folders = Folders::under(&root, &root);
        let shelf = Shelf::open(&folders, &FileName::new("lists").expect("a shelf name"));
        (root, shelf)
    }

    #[test]
    fn remembers_each_list_across_a_restart() {
        let lists = [("mullvad", remembered()), ("nordvpn", Memory::default())];
        let ledger = encode(lists.iter().map(|(key, memory)| (*key, memory)));
        assert_eq!(
            decode(&ledger).expect("a ledger"),
            lists.map(|(key, memory)| (key.to_owned(), memory))
        );
    }

    #[test]
    fn writes_a_version_line_first() {
        assert!(encode([("mullvad", &remembered())]).starts_with(b"ledger 2\n"));
    }

    #[test]
    fn keeps_a_ledger_from_before_the_version_line() {
        let ledger = b"mullvad\t1794052800\t\"seven\"\t\t2\t1794052860\tno luck\t20261107\n";
        let [(key, memory)] =
            <[(String, Memory); 1]>::try_from(decode(ledger).expect("an old ledger"))
                .expect("one list");
        assert_eq!(key, "mullvad");
        assert_eq!(memory.confirmed(), Some(at(NOW)));
        assert_eq!(
            memory.validators().entity_tag.as_ref().map(EntityTag::text),
            Some("\"seven\"")
        );
        assert_eq!(
            memory.stamp().cloned(),
            Some(Stamp::Day("20261107".to_owned()))
        );
    }

    #[test]
    fn keeps_a_line_with_an_unknown_extra_field() {
        let ledger = b"ledger 1\naws\t1794052800\t\"tag\"\t\t2\t1794052860\t\t20261107\t\textra\n";
        let [(key, memory)] =
            <[(String, Memory); 1]>::try_from(decode(ledger).expect("a ledger")).expect("one list");
        assert_eq!(key, "aws");
        assert_eq!(memory.confirmed(), Some(at(NOW)));
        assert_eq!(
            memory.validators().entity_tag.as_ref().map(EntityTag::text),
            Some("\"tag\"")
        );
        assert_eq!(
            memory.stamp().cloned(),
            Some(Stamp::Day("20261107".to_owned()))
        );
    }

    #[test]
    fn keeps_a_lines_stamp_when_one_time_is_unreadable() {
        let ledger = b"aws\tsoon\t\"tag\"\t\t2\t1794052860\tan error\t20261107\n";
        let [(key, memory)] =
            <[(String, Memory); 1]>::try_from(decode(ledger).expect("a ledger")).expect("one list");
        assert_eq!(key, "aws");
        assert_eq!(memory.confirmed(), None);
        assert_eq!(memory.retry(), Some(Retry::new(at(NOW + 60), 2, false)));
        assert_eq!(
            memory.validators().entity_tag.as_ref().map(EntityTag::text),
            Some("\"tag\"")
        );
        assert_eq!(
            memory.error(),
            Some(&Failure::Stored(Message::new("an error")))
        );
        assert_eq!(
            memory.stamp().cloned(),
            Some(Stamp::Day("20261107".to_owned()))
        );
    }

    #[test]
    fn refuses_a_ledger_from_a_newer_sniffer() {
        let reason = decode(b"ledger 3\nmullvad\t1794052800\t\t\t\t\t\t\n")
            .expect_err("a newer version is refused");
        assert_eq!(reason, UnreadLedger::UnknownVersion(3));
    }

    #[test]
    fn keeps_a_line_whole_when_a_field_holds_a_tab_or_a_backslash() {
        let memory = Memory::new(
            Some(at(NOW)),
            Validators::parse(
                Some("\"a\tb\\c\"".to_owned()),
                Some("Fri,\t06 Nov 2026".to_owned()),
            ),
            Some(Retry::new(at(NOW + 60), 1, false)),
            Some(Failure::Stored(Message::new("line one\r\nline\ttwo"))),
            Some(Stamp::Day("20261107".to_owned())),
        );
        let [(key, decoded)] = <[(String, Memory); 1]>::try_from(
            decode(&encode([("aws", &memory)])).expect("a ledger"),
        )
        .expect("one list");
        assert_eq!(key, "aws");
        assert_eq!(decoded.validators(), memory.validators());
        assert_eq!(decoded.stamp(), memory.stamp());
        assert_eq!(
            decoded.error(),
            Some(&Failure::Stored(Message::new("line one  line two")))
        );
    }

    #[test]
    fn keeps_a_field_with_an_escape_it_does_not_know() {
        let ledger = b"ledger 1\naws\t\t\\q\\\t\t\t\t\t20261107\n";
        let [(key, memory)] =
            <[(String, Memory); 1]>::try_from(decode(ledger).expect("a ledger")).expect("one list");
        assert_eq!(key, "aws");
        assert_eq!(
            memory.validators().entity_tag.as_ref().map(EntityTag::text),
            Some("\\q\\")
        );
        assert_eq!(
            memory.stamp().cloned(),
            Some(Stamp::Day("20261107".to_owned()))
        );
    }

    #[test]
    fn escapes_every_character_that_could_break_a_line() {
        assert_eq!(escape("\t\r\n\\"), "\\t\\r\\n\\\\");
    }

    #[test]
    fn drops_a_saved_validator_that_could_start_a_header() {
        let ledger = b"ledger 1\naws\t\t\"tag\"\\r\\nCookie: x\t\t\t\t\t20261107\n";
        let [(key, memory)] =
            <[(String, Memory); 1]>::try_from(decode(ledger).expect("a ledger")).expect("one list");
        assert_eq!(key, "aws");
        assert_eq!(memory.validators().entity_tag, None);
        assert_eq!(memory.validators().last_modified, None);
    }

    #[test]
    fn refuses_a_ledger_whose_version_is_not_a_number() {
        let reason = decode(b"ledger one\n").expect_err("a malformed version is refused");
        assert_eq!(reason, UnreadLedger::NoVersion);
    }

    #[test]
    fn keeps_a_line_whose_retry_time_it_cannot_write() {
        let remembered = remembered();
        let memory = Memory::new(
            remembered.confirmed(),
            remembered.validators().clone(),
            Some(Retry::new(UNIX_EPOCH - Duration::from_secs(1), 2, true)),
            remembered.error().cloned(),
            remembered.stamp().cloned(),
        );
        let decoded = decode(&encode([("mullvad", &memory)])).expect("a ledger");
        let [(key, decoded)] = <[(String, Memory); 1]>::try_from(decoded).expect("one list");
        assert_eq!(key, "mullvad");
        assert_eq!(decoded.retry(), None);
        assert_eq!(decoded.error(), remembered.error());
        assert_eq!(decoded.stamp(), remembered.stamp());
    }

    #[test]
    fn forgets_only_the_lines_with_no_key() {
        let ledger = b"\t1794052800\t\t\t\t\t\t\naws\t1794052800\t\t\t\t\t\t\n";
        assert_eq!(
            decode(ledger).expect("a ledger"),
            [(
                "aws".to_owned(),
                Memory::new(Some(at(NOW)), Validators::default(), None, None, None)
            )]
        );
    }

    #[test]
    fn reads_the_ledger_of_a_second_sniffer_but_refuses_to_write_it() {
        let (root, shelf) = scratch("held");
        let mut first = Ledger::new();
        let mut second = Ledger::new();
        first.load(&shelf).expect("the first reads");
        second.load(&shelf).expect("the second reads");
        first
            .save(&shelf, &[("mullvad", remembered())])
            .expect("the first saves");
        let refusal = second
            .save(&shelf, &[("nordvpn", remembered())])
            .expect_err("the second is refused");
        assert!(matches!(refusal, LedgerProblem::Held), "{refusal:?}");
        drop(first);
        second
            .save(&shelf, &[("nordvpn", remembered())])
            .expect("the second saves once the first leaves");
        let kept = shelf
            .read(&second.name, longest())
            .expect("a read")
            .expect("a ledger");
        assert_eq!(
            decode(&kept)
                .expect("a ledger")
                .iter()
                .map(|(key, _)| key.as_str())
                .collect::<Vec<_>>(),
            ["nordvpn"]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn says_when_it_cannot_hold_the_ledger() {
        let (root, shelf) = scratch("unholdable");
        fs::create_dir_all(
            root.join("Sniffer")
                .join("Cache")
                .join("lists")
                .join("ledger.lock"),
        )
        .expect("a folder where the lock belongs");
        let mut ledger = Ledger::new();
        ledger.load(&shelf).expect("the ledger reads");
        let refusal = ledger
            .save(&shelf, &[("mullvad", remembered())])
            .expect_err("the save is refused");
        assert!(matches!(refusal, LedgerProblem::Save(_)), "{refusal:?}");
        let _ = fs::remove_dir_all(&root);
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_back_every_line_it_writes(key in "[a-z][a-z0-9_-]{0,11}", memory in a_memory()) {
            let [(decoded_key, decoded_memory)] =
                <[(String, Memory); 1]>::try_from(decode(&encode([(key.as_str(), &memory)])).expect("a ledger"))
                    .expect("one line");
            prop_assert_eq!(decoded_key, key);
            prop_assert_eq!(decoded_memory, memory);
        }

        #[test]
        fn reads_any_bytes_without_panicking(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
            let _ = decode(&bytes);
        }
    }
}
