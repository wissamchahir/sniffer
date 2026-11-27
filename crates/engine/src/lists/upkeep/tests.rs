use crate::http::Unreached;
use crate::testing::after_epoch;
use crate::testing::catalogue_entry;
use std::time::{Duration, SystemTime};

use crate::testing::fixed;
use proptest::prelude::*;

use super::{DownloadState, Memory, Retry, Stamp, file_name, next_to_start, next_wake, retry};
use crate::cache::FileName;
use crate::http::FetchError;
use crate::lists::catalogue::{
    self, Bytes, CATALOGUE, Every, Expected, Freshness, ListKind, Provider, Remote,
};
use crate::lists::failure::{Failure, FailureKind};
use crate::lists::month::Month;
use crate::lookups::Family;
use crate::message::Message;
use crate::retry as retry_policy;
use crate::testing::NOW;

const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

fn at(seconds: u64) -> SystemTime {
    after_epoch(Duration::from_secs(seconds))
}

fn confirmed(seconds: u64) -> Memory {
    Memory::confirmed_at(at(seconds))
}

fn month(name: &str) -> Month {
    Month::parse(name).expect("a month")
}

fn a_stamp() -> impl Strategy<Value = Stamp> {
    prop_oneof![
        (0_u32..100_000_000).prop_map(|day| Stamp::day_named(&format!("{day:08}"))),
        (0_i64..=9999, 1_u8..=12).prop_map(|(year, month)| {
            Stamp::Month(Month::parse(&format!("{year:04}-{month:02}")).expect("a month"))
        }),
    ]
}

fn a_near_stamp() -> impl Strategy<Value = String> {
    prop_oneof![
        "[0-9]{8}",
        "[0-9]{4}-[0-9]{2}",
        "[0-9]{9,10}",
        "[0-9-]{0,10}",
        any::<String>(),
    ]
}

fn is_stamp_text(text: &str) -> bool {
    let is_digits = |digits: &str| digits.bytes().all(|byte| byte.is_ascii_digit());
    if text.len() == 8 {
        return is_digits(text);
    }
    match text.split_once('-') {
        Some((year, month)) => {
            year.len() == 4
                && month.len() == 2
                && is_digits(year)
                && is_digits(month)
                && (1..=12).contains(&month.parse::<u8>().unwrap_or(0))
        }
        None => false,
    }
}

fn waiting(seconds: u64) -> Retry {
    Retry {
        not_before: at(seconds),
        streak: 1,
        is_told: false,
    }
}

fn told(seconds: u64) -> Retry {
    Retry {
        is_told: true,
        ..waiting(seconds)
    }
}

#[test]
fn backs_off_from_a_minute_doubling_to_six_hours() {
    let waits: Vec<u64> = (1..=11)
        .map(|streak| retry_policy::delay(streak).as_secs())
        .collect();
    assert_eq!(
        waits,
        [
            60, 120, 240, 480, 960, 1920, 3840, 7680, 15_360, 21_600, 21_600
        ]
    );
    assert_eq!(retry_policy::delay(u32::MAX).as_secs(), 21_600);
}

#[test]
fn waits_as_long_as_the_server_asks_within_the_lists_interval() {
    let now = at(NOW);
    let first = retry(None, None, Every::Lifetime(Duration::from_secs(DAY)), now);
    assert_eq!(
        first,
        Retry {
            not_before: at(NOW + 60),
            streak: 1,
            is_told: false
        }
    );
    let second = retry(
        Some(first),
        None,
        Every::Lifetime(Duration::from_secs(DAY)),
        now,
    );
    assert_eq!(
        second,
        Retry {
            not_before: at(NOW + 120),
            streak: 2,
            is_told: false
        }
    );
    for (told, not_before, is_told) in [
        (Some(Duration::from_secs(2 * HOUR)), NOW + 2 * HOUR, true),
        (Some(Duration::from_secs(365 * DAY)), NOW + DAY, true),
        (Some(Duration::from_secs(3 * HOUR)), NOW + 3 * HOUR, true),
        (Some(Duration::from_secs(60)), NOW + 60, true),
        (Some(Duration::from_secs(30)), NOW + 60, false),
        (Some(Duration::ZERO), NOW + 60, false),
        (Some(Duration::MAX), NOW + DAY, true),
    ] {
        let asked = retry(None, told, Every::Lifetime(Duration::from_secs(DAY)), now);
        assert_eq!(asked.not_before, at(not_before), "{told:?}");
        assert_eq!(asked.is_told, is_told, "{told:?}");
    }
    let monthly = retry(None, Some(Duration::from_secs(90 * DAY)), Every::Month, now);
    assert_eq!(monthly.not_before, at(NOW + 31 * DAY));
    assert!(monthly.is_told);
}

#[test]
fn a_success_confirms_the_list_and_clears_its_wait_and_error() {
    let mut memory = Memory::default().failed_until(waiting(NOW + 60));
    memory.succeeded(at(NOW));
    assert_eq!(memory.confirmed, Some(at(NOW)));
    assert_eq!(memory.retry(), None);
    assert_eq!(memory.error(), None);
}

#[test]
fn a_failure_backs_off_and_keeps_the_wait_the_server_asked_for() {
    let mut memory = Memory::default();
    let unreachable = Failure::Fetch(FetchError::Unreachable(Unreached::Said(Message::new(
        "0x80072EE7",
    ))));
    memory.failed(
        &unreachable,
        Every::Lifetime(Duration::from_secs(DAY)),
        at(NOW),
    );
    assert_eq!(memory.retry(), Some(waiting(NOW + 60)));
    assert_eq!(
        memory.error(),
        Some(&Failure::Fetch(FetchError::Unreachable(Unreached::Said(
            Message::new("0x80072EE7")
        ))))
    );
    memory.failed(
        &unreachable,
        Every::Lifetime(Duration::from_secs(DAY)),
        at(NOW + 60),
    );
    assert_eq!(
        memory.retry(),
        Some(Retry {
            not_before: at(NOW + 60 + 120),
            streak: 2,
            is_told: false
        })
    );
    let mut told = Memory::default();
    told.failed(
        &Failure::Fetch(FetchError::Status {
            code: 503,
            wait: Some(Duration::from_secs(3 * HOUR)),
        }),
        Every::Lifetime(Duration::from_secs(DAY)),
        at(NOW),
    );
    assert_eq!(
        told.retry(),
        Some(Retry {
            not_before: at(NOW + 3 * HOUR),
            streak: 1,
            is_told: true
        })
    );
}

#[test]
fn a_list_due_each_hour_waits_out_a_backoff_longer_than_the_hour() {
    let hourly = Every::Lifetime(Duration::ZERO);
    let refused = Failure::TooFew {
        records: 1,
        held: 4,
    };
    let mut memory = confirmed(NOW - DAY);
    let mut now = NOW;
    let mut waits = Vec::new();
    for _ in 0_u8..12 {
        assert!(hourly.is_due(&memory, at(now)));
        memory.failed(&refused, hourly, at(now));
        let next = memory
            .retry()
            .and_then(|retry| retry.not_before.duration_since(at(0)).ok())
            .map_or(now, |since| since.as_secs());
        assert!(!hourly.is_due(&memory, at(now + 1)));
        assert!(!hourly.is_due(&memory, at(next - 1)));
        waits.push((next - now) / 60);
        now = next;
    }
    assert_eq!(waits, [1, 2, 4, 8, 16, 32, 64, 128, 256, 360, 360, 360]);
}

#[test]
fn a_stopped_download_keeps_its_wait_and_says_why_it_stopped() {
    let mut memory = Memory::default().failed_until(waiting(NOW + 60));
    memory.stopped();
    assert_eq!(memory.error(), Some(&Failure::Stopped));
    assert_eq!(memory.retry(), Some(waiting(NOW + 60)));
}

#[test]
fn a_returned_network_clears_a_backoff_wait_and_keeps_the_wait_a_server_asked_for() {
    let mut memory = Memory::default().failed_until(waiting(NOW + 60));
    memory.network_returned();
    assert_eq!(memory.retry(), None);
    let mut asked = Memory::default().failed_until(told(NOW + 3 * HOUR));
    asked.network_returned();
    assert_eq!(asked.retry(), Some(told(NOW + 3 * HOUR)));
}

#[test]
fn is_due_at_the_last_check_before_its_lifetime_ends_and_no_retry_waits() {
    let now = at(NOW);
    let daily = Every::Lifetime(Duration::from_secs(DAY));
    assert!(daily.is_due(&Memory::default(), now));
    assert!(!daily.is_due(&confirmed(NOW - 23 * HOUR), now));
    assert!(daily.is_due(&confirmed(NOW - DAY), now));
    assert!(daily.is_due(&confirmed(NOW + HOUR), now));
    let waiting = Memory::confirmed_at(at(NOW - 2 * DAY)).failed_until(waiting(NOW + 60));
    assert!(!daily.is_due(&waiting, now));
    assert!(daily.is_due(&waiting, at(NOW + 60)));
    let ahead = Memory::confirmed_at(at(NOW - 2 * DAY)).failed_until(retry(
        None,
        None,
        daily,
        at(NOW + 4 * 365 * DAY),
    ));
    assert!(daily.is_due(&ahead, now));
    assert!(Every::Month.is_due(&Memory::default(), now));
    assert!(Every::Month.is_due(
        &Memory::default().with_stamp(Stamp::Month(month("2026-10"))),
        now
    ));
    assert!(!Every::Month.is_due(
        &Memory::default().with_stamp(Stamp::Month(month("2026-11"))),
        now
    ));
    assert!(Every::Month.is_due(
        &Memory::default().with_stamp(Stamp::day_named("20261107")),
        now
    ));
}

#[test]
fn waits_out_a_backoff_longer_than_the_lists_interval() {
    let hourly = Every::Lifetime(Duration::from_secs(HOUR));
    let mut memory = Memory::default();
    for _ in 0_u32..7 {
        memory.failed(&Failure::Recorded(FailureKind::Status), hourly, at(NOW));
    }
    assert_eq!(
        memory.retry().map(|retry| retry.not_before),
        Some(at(NOW + 3_840))
    );
    assert!(!hourly.is_due(&memory, at(NOW)));
    assert!(!hourly.is_due(&memory, at(NOW + 3_839)));
    assert!(hourly.is_due(&memory, at(NOW + 3_840)));
}

#[test]
fn a_list_without_a_lifetime_is_due_an_hour_after_its_last_answer_and_wakes_the_check_then() {
    let now = at(NOW);
    let unstated = Every::Lifetime(Duration::ZERO);
    let github = Every::Lifetime(Duration::from_secs(300));
    let four_hours = Every::Lifetime(Duration::from_secs(4 * HOUR));
    for every in [unstated, github] {
        assert!(
            every.is_due(&confirmed(NOW - HOUR), now),
            "{every:?} an hour after its last answer"
        );
        assert!(
            !every.is_due(&confirmed(NOW - HOUR + 1), now),
            "{every:?} a second before the hour"
        );
        assert_eq!(
            every.runs_out(&confirmed(NOW)),
            Some(at(NOW + HOUR)),
            "{every:?}"
        );
        let asked = retry(None, Some(Duration::from_secs(2 * HOUR)), every, now);
        assert_eq!(asked.not_before, at(NOW + HOUR), "{every:?}");
        assert!(asked.is_told, "{every:?}");
    }
    assert!(four_hours.is_due(&confirmed(NOW - 4 * HOUR), now));
    assert!(!four_hours.is_due(&confirmed(NOW - 4 * HOUR + 1), now));
    assert_eq!(four_hours.runs_out(&Memory::default()), None);
    assert_eq!(Every::Month.runs_out(&confirmed(NOW)), None);
    let asked = retry(None, Some(Duration::from_secs(5 * HOUR)), four_hours, now);
    assert_eq!(asked.not_before, at(NOW + 4 * HOUR));
    assert!(unstated.is_stale(&confirmed(NOW).failed_until(waiting(NOW + 60)), now));
    assert!(!unstated.is_stale(&confirmed(NOW), now));
}

#[test]
fn wakes_when_the_first_held_list_runs_out_or_a_retry_comes() {
    let entry = catalogue_entry("cloudflare");
    let held = confirmed(NOW);
    let wake =
        |memory: &Memory, state, now| next_wake([(entry, memory)].into_iter(), state, at(now));
    assert_eq!(entry.every, Every::Lifetime(Duration::ZERO));
    assert_eq!(wake(&held, DownloadState::Ready, NOW), Some(at(NOW + HOUR)));
    assert_eq!(
        wake(&held, DownloadState::Ready, NOW + HOUR),
        Some(at(NOW + HOUR))
    );
    assert_eq!(wake(&held, DownloadState::Ready, NOW + HOUR + 1), None);
    assert_eq!(wake(&held, DownloadState::Unavailable, NOW), None);
    let retrying = confirmed(NOW).failed_until(waiting(NOW + 60));
    assert_eq!(
        wake(&retrying, DownloadState::Ready, NOW),
        Some(at(NOW + 60))
    );
    assert_eq!(wake(&Memory::default(), DownloadState::Ready, NOW), None);
}

#[test]
fn is_stale_once_its_interval_has_passed_and_its_latest_check_failed() {
    let now = at(NOW);
    let daily = Every::Lifetime(Duration::from_secs(DAY));
    let failed = |memory: Memory| memory.failed_until(waiting(NOW + 60));
    assert!(!daily.is_stale(&failed(Memory::default()), now));
    assert!(!daily.is_stale(&confirmed(NOW - 3 * DAY), now));
    assert!(!daily.is_stale(&failed(confirmed(NOW - DAY + 1)), now));
    assert!(daily.is_stale(&failed(confirmed(NOW - DAY)), now));
    assert!(!daily.is_stale(&failed(confirmed(NOW + DAY)), now));
    let mut stopped = confirmed(NOW - 3 * DAY);
    stopped.stopped();
    assert!(!daily.is_stale(&stopped, now));
    let recorded_stop =
        confirmed(NOW - 3 * DAY).with_error(Failure::Recorded(FailureKind::Stopped));
    assert!(!daily.is_stale(&recorded_stop, now));
    let october = || Memory::default().with_stamp(Stamp::Month(month("2026-10")));
    assert!(!Every::Month.is_stale(&october(), now));
    assert!(Every::Month.is_stale(&failed(october()), now));
    let mut unpublished = october();
    unpublished.failed(
        &Failure::NotPublished("2026-11".to_owned()),
        Every::Month,
        now,
    );
    assert!(!Every::Month.is_stale(&unpublished, now));
    assert!(!Every::Month.is_stale(&failed(Memory::default()), now));
    assert!(!Every::Month.is_stale(
        &failed(Memory::default().with_stamp(Stamp::Month(month("2026-11")))),
        now
    ));
}

#[test]
fn names_the_stamp_of_a_day_or_a_month() {
    assert_eq!(Stamp::day(at(NOW)), Stamp::day_named("20261107"));
    assert_eq!(Stamp::Month(month("2026-11")).name(), "2026-11");
    assert_eq!(Stamp::parse("20261107"), Some(Stamp::day_named("20261107")));
    assert_eq!(
        Stamp::parse("2026-11"),
        Some(Stamp::Month(month("2026-11")))
    );
    assert_eq!(
        Stamp::parse("2026-11").map(|stamp| stamp.name()),
        Some("2026-11".to_owned())
    );
    assert_eq!(
        Stamp::parse("20261107").map(|stamp| stamp.name()),
        Some("20261107".to_owned())
    );
    for name in [
        "2026-13",
        "2026-00",
        "26-11",
        "2026-1",
        "abcd-ef",
        "2026",
        "2026117",
        "202611077",
        "2026-11-07",
        "",
    ] {
        assert_eq!(Stamp::parse(name), None, "{name}");
    }
}

#[test]
fn names_one_file_for_a_list_and_the_stamp_its_source_uses() {
    let day = Stamp::day_named("20261107");
    let monthly = Stamp::Month(month("2026-11"));
    assert_eq!(
        file_name(catalogue_entry("origin-asn"), Some(&day)),
        FileName::new("origin-asn-20261107.mmdb")
    );
    assert_eq!(
        file_name(catalogue_entry("dbip-city-lite"), Some(&monthly)),
        FileName::new("dbip-city-lite-2026-11.mmdb")
    );
    assert_eq!(
        file_name(catalogue_entry("cloudflare"), None),
        FileName::new("cloudflare")
    );
    assert_eq!(
        file_name(catalogue_entry("cloudflare"), Some(&day)),
        FileName::new("cloudflare")
    );
    assert_eq!(
        file_name(catalogue_entry("origin-asn"), Some(&monthly)),
        None
    );
    assert_eq!(
        file_name(catalogue_entry("dbip-city-lite"), Some(&day)),
        None
    );
    assert_eq!(file_name(catalogue_entry("dbip-city-lite"), None), None);
    let broken = catalogue::Entry {
        key: "bad/name",
        owner: "somebody",
        kind: ListKind::Special {
            family: Family::Ipv4,
        },
        source: Provider::Feed(Remote {
            address: "https://example.com/bad",
            expected: Expected {
                measured: Bytes::of(1),
                conditional: Freshness::Unconditional,
            },
        }),
        is_built_in: false,
        is_served: true,
        every: Every::Lifetime(Duration::from_secs(DAY)),
        credit: None,
    };
    assert_eq!(file_name(&broken, None), None);
}

#[test]
fn starts_only_a_list_that_is_due_and_fits_outside_a_capture() {
    let now = at(NOW);
    let due = Memory::default();
    let start = |entry: &'static catalogue::Entry, memory: &Memory, state| {
        next_to_start([(entry, memory)].into_iter(), state, now)
            .map(|started_entry| started_entry.key)
    };
    assert_eq!(
        start(catalogue_entry("cloudflare"), &due, DownloadState::Ready),
        Some("cloudflare")
    );
    assert_eq!(
        start(
            catalogue_entry("cloudflare"),
            &due,
            DownloadState::Capturing
        ),
        Some("cloudflare")
    );
    assert_eq!(
        start(catalogue_entry("ipverse"), &due, DownloadState::Ready),
        Some("ipverse")
    );
    assert_eq!(
        start(catalogue_entry("ipverse"), &due, DownloadState::Capturing),
        None
    );
    assert_eq!(
        start(
            catalogue_entry("cloudflare"),
            &confirmed(NOW),
            DownloadState::Ready
        ),
        None
    );
    assert_eq!(
        start(
            catalogue_entry("cloudflare"),
            &Memory::default().failed_until(waiting(NOW + 60)),
            DownloadState::Ready
        ),
        None
    );
    assert!(DownloadState::Ready.can_start(catalogue_entry("cloudflare")));
    assert!(DownloadState::Capturing.can_start(catalogue_entry("cloudflare")));
    assert!(!DownloadState::Capturing.can_start(catalogue_entry("ipverse")));
    assert!(!DownloadState::Unavailable.can_start(catalogue_entry("cloudflare")));
    assert!(!DownloadState::Ready.can_start(catalogue_entry("network-tables")));
    assert!(!DownloadState::Capturing.can_start(catalogue_entry("network-tables")));
}

#[test]
fn wakes_for_the_soonest_retry_it_could_start() {
    let now = at(NOW);
    let mut lists: Vec<(&catalogue::Entry, Memory)> = CATALOGUE
        .iter()
        .map(|entry| (entry, Memory::default()))
        .collect();
    let position = |key| {
        CATALOGUE
            .iter()
            .position(|entry| entry.key == key)
            .expect("a list")
    };
    lists[position("ipverse")].1 = Memory::default().failed_until(waiting(NOW + 60));
    lists[position("nordvpn")].1 = Memory::default().failed_until(waiting(NOW + 120));
    lists[position("mullvad")].1 = Memory::default().failed_until(waiting(NOW - 1));
    let list_pairs = || lists.iter().map(|(entry, memory)| (*entry, memory));
    assert_eq!(
        next_wake(list_pairs(), DownloadState::Ready, now),
        Some(at(NOW + 60))
    );
    assert_eq!(
        next_wake(list_pairs(), DownloadState::Capturing, now),
        Some(at(NOW + 120))
    );
    assert_eq!(
        next_wake(list_pairs(), DownloadState::Unavailable, now),
        None
    );
}

proptest! {
    #![proptest_config(fixed(256))]

    #[test]
    fn reads_back_every_stamp_it_names(stamp in a_stamp()) {
        prop_assert_eq!(Stamp::parse(&stamp.name()), Some(stamp.clone()));
        prop_assert_eq!(stamp.as_month().is_some(), matches!(stamp, Stamp::Month(_)));
    }

    #[test]
    fn reads_any_text_as_a_stamp_or_refuses_it(text in a_near_stamp()) {
        let parsed = Stamp::parse(&text);
        prop_assert_eq!(parsed.is_some(), is_stamp_text(&text), "{}", text);
        if let Some(stamp) = parsed {
            prop_assert_eq!(stamp.name(), text);
        }
    }
}
