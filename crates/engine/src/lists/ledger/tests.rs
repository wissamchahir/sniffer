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
                        entity_tag: has_entity_tag
                            .then(|| EntityTag::parse(entity_tag))
                            .flatten(),
                        last_modified: has_last_modified
                            .then(|| LastModified::parse(last_modified))
                            .flatten(),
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
    let [(key, memory)] = <[(String, Memory); 1]>::try_from(decode(ledger).expect("an old ledger"))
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
    let [(key, memory)] = <[(String, Memory); 1]>::try_from(decode(ledger).expect("an old ledger"))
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
    let [(key, decoded)] =
        <[(String, Memory); 1]>::try_from(decode(&encode([("aws", &memory)])).expect("a ledger"))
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
