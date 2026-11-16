use std::fmt::Write as _;
use std::io::ErrorKind;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::catalogue::{CATALOGUE, CatalogueEntry};
use super::failure::{Failure, FailureKind};
use super::upkeep::{Memory, Retry, Stamp, Trouble};
use crate::cache::{Durability, FileName, Held, Shelf};
use crate::http::{EntityTag, LastModified, Validators};
use crate::message::Message;

pub(crate) const NAME: &str = "ledger.tsv";
pub(crate) const LOCK: &str = "ledger.lock";
const VERSION: &str = "ledger 3";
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

enum Standing {
    Unclaimed,
    Held(#[expect(dead_code, reason = "held until the ledger lets go of it")] Held),
    HeldElsewhere,
    Refused(UnreadLedger),
}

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
        let _ = self.claim(cache);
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

pub(crate) fn encode<'memory>(
    memories: impl IntoIterator<Item = (&'memory str, &'memory Memory)>,
) -> Vec<u8> {
    let mut ledger = String::from(VERSION);
    ledger.push('\n');
    for (key, memory) in memories {
        let error = memory.error().map(|error| error.kind().word());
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
        Some(3) => Ok(memories(ledger.lines().skip(1), true, FailureKind::of)),
        Some(1 | 2) => Ok(memories(ledger.lines().skip(1), true, unknown)),
        Some(version) => Err(UnreadLedger::UnknownVersion(version)),
        None => Ok(memories(ledger.lines(), false, unknown)),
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

fn unknown(_: &str) -> FailureKind {
    FailureKind::Unknown
}

fn memories<'ledger>(
    lines: impl Iterator<Item = &'ledger str>,
    is_escaped: bool,
    kind: fn(&str) -> FailureKind,
) -> Vec<(String, Memory)> {
    lines
        .filter_map(|line| memory(line, is_escaped, kind))
        .collect()
}

fn memory(line: &str, is_escaped: bool, kind: fn(&str) -> FailureKind) -> Option<(String, Memory)> {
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
        .filter(|field| !field.is_empty())
        .map(|field| Failure::Recorded(kind(field)));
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
            error.map(|error| Trouble::new(error, retry(streak, not_before, is_told))),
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
    use std::fs;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{Ledger, LedgerProblem, NAME, UnreadLedger, decode, encode, escape, longest};
    use crate::VariantArray;
    use crate::cache::{Durability, FileName, Shelf};
    use crate::http::{EntityTag, FetchError, LastModified, Validators};
    use crate::lists::month::Month;
    use crate::lists::upkeep::{Memory, Retry, Stamp, Trouble};
    use crate::lists::{Failure, FailureKind};
    use crate::test_support::NOW;
    use crate::test_support::Scratch;

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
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
            prop::sample::select(FailureKind::VARIANTS),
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
                        Some(Trouble::new(
                            Failure::Recorded(error),
                            has_retry.then(|| {
                                Retry::new(
                                    UNIX_EPOCH + Duration::from_secs(not_before),
                                    streak,
                                    is_told,
                                )
                            }),
                        )),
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
            Some(Trouble::new(
                Failure::Recorded(FailureKind::Status),
                Some(Retry::new(at(NOW + 60), 1, true)),
            )),
            Some(Stamp::Day("20261107".to_owned())),
        )
    }

    fn scratch() -> (Scratch, Shelf) {
        let scratch = Scratch::new();
        let shelf = Shelf::open(
            &scratch.folders(),
            &FileName::new("lists").expect("a shelf name"),
        );
        (scratch, shelf)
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
    fn saves_a_failures_kind_and_not_its_sentence() {
        let memory = Memory::new(
            None,
            Validators::default(),
            Some(Trouble::new(
                Failure::Fetch(FetchError::Status {
                    code: 503,
                    wait: None,
                }),
                None,
            )),
            None,
        );
        assert_eq!(
            String::from_utf8_lossy(&encode([("mullvad", &memory)])),
            "ledger 3\nmullvad\t\t\t\t\t\tstatus\t\t\n"
        );
    }

    #[test]
    fn reads_an_old_ledgers_sentence_as_an_unknown_failure_it_retries() {
        let ledger =
            b"ledger 2\nmullvad\t1794052800\t\t\t2\t1794052860\tthe server answered 503\t\ttold\n";
        let [(key, memory)] =
            <[(String, Memory); 1]>::try_from(decode(ledger).expect("an old ledger"))
                .expect("one list");
        assert_eq!(key, "mullvad");
        assert_eq!(
            memory.error(),
            Some(&Failure::Recorded(FailureKind::Unknown))
        );
        assert_eq!(memory.retry(), Some(Retry::new(at(NOW + 60), 2, true)));
    }

    #[test]
    fn reads_a_kind_it_does_not_know_as_an_unknown_failure() {
        let ledger = b"ledger 3\nmullvad\t\t\t\t\t\tsolar-flare\t\t\n";
        let [(_, memory)] =
            <[(String, Memory); 1]>::try_from(decode(ledger).expect("a ledger")).expect("one list");
        assert_eq!(
            memory.error(),
            Some(&Failure::Recorded(FailureKind::Unknown))
        );
    }

    #[test]
    fn writes_a_version_line_first() {
        assert!(encode([("mullvad", &remembered())]).starts_with(b"ledger 3\n"));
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
            Some(&Failure::Recorded(FailureKind::Unknown))
        );
        assert_eq!(
            memory.stamp().cloned(),
            Some(Stamp::Day("20261107".to_owned()))
        );
    }

    #[test]
    fn refuses_a_ledger_from_a_newer_sniffer() {
        let reason = decode(b"ledger 4\nmullvad\t1794052800\t\t\t\t\t\t\n")
            .expect_err("a newer version is refused");
        assert_eq!(reason, UnreadLedger::UnknownVersion(4));
    }

    #[test]
    fn keeps_a_line_whole_when_a_field_holds_a_tab_or_a_backslash() {
        let memory = Memory::new(
            Some(at(NOW)),
            Validators::parse(
                Some("\"a\tb\\c\"".to_owned()),
                Some("Fri,\t06 Nov 2026".to_owned()),
            ),
            Some(Trouble::new(
                Failure::Recorded(FailureKind::Unfinished),
                Some(Retry::new(at(NOW + 60), 1, false)),
            )),
            Some(Stamp::Day("20261107".to_owned())),
        );
        let [(key, decoded)] = <[(String, Memory); 1]>::try_from(
            decode(&encode([("aws", &memory)])).expect("a ledger"),
        )
        .expect("one list");
        assert_eq!(key, "aws");
        assert_eq!(decoded.validators(), memory.validators());
        assert_eq!(decoded.stamp(), memory.stamp());
        assert_eq!(decoded.error(), memory.error());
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
            remembered.error().cloned().map(|error| {
                Trouble::new(
                    error,
                    Some(Retry::new(UNIX_EPOCH - Duration::from_secs(1), 2, true)),
                )
            }),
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
    fn forgets_a_wait_that_no_failure_explains() {
        let ledger = b"ledger 3\naws\t1794052800\t\t\t2\t1794052860\t\t\ttold\n";
        let [(key, memory)] =
            <[(String, Memory); 1]>::try_from(decode(ledger).expect("a ledger")).expect("one list");
        assert_eq!(key, "aws");
        assert_eq!(memory.retry(), None);
        assert_eq!(memory.error(), None);
        assert_eq!(memory.confirmed(), Some(at(NOW)));
    }

    #[test]
    fn forgets_only_the_lines_with_no_key() {
        let ledger = b"\t1794052800\t\t\t\t\t\t\naws\t1794052800\t\t\t\t\t\t\n";
        assert_eq!(
            decode(ledger).expect("a ledger"),
            [(
                "aws".to_owned(),
                Memory::new(Some(at(NOW)), Validators::default(), None, None)
            )]
        );
    }

    #[test]
    fn reads_the_ledger_of_a_second_sniffer_but_refuses_to_write_it() {
        let (_scratch, shelf) = scratch();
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
    }

    #[test]
    fn leaves_the_lock_to_another_sniffer_while_it_refuses_the_ledger() {
        let (_scratch, shelf) = scratch();
        shelf
            .put(&FileName::known(NAME), b"ledger 9\n", Durability::Synced)
            .expect("a ledger from a newer Sniffer");
        let mut first = Ledger::new();
        assert_eq!(
            first.load(&shelf).err(),
            Some(LedgerProblem::Read(UnreadLedger::UnknownVersion(9)))
        );
        assert_eq!(
            first.save(&shelf, &[("mullvad", remembered())]).err(),
            Some(LedgerProblem::Unreadable(UnreadLedger::UnknownVersion(9)))
        );
        assert!(!first.is_holding());
        let mut second = Ledger::new();
        assert!(matches!(second.claim(&shelf), Ok(())));
        assert!(second.is_holding());
    }

    #[test]
    fn says_when_it_cannot_hold_the_ledger() {
        let (scratch, shelf) = scratch();
        fs::create_dir_all(scratch.shelf_folder("lists").join("ledger.lock"))
            .expect("a folder where the lock belongs");
        let mut ledger = Ledger::new();
        ledger.load(&shelf).expect("the ledger reads");
        let refusal = ledger
            .save(&shelf, &[("mullvad", remembered())])
            .expect_err("the save is refused");
        assert!(matches!(refusal, LedgerProblem::Save(_)), "{refusal:?}");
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
