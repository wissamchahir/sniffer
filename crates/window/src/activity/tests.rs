use super::{Activity, SECONDS};
use sniffer_engine::adapter::AdapterId;
use sniffer_engine::testing::WI_FI_ID;
use std::time::{Duration, Instant};

fn wi_fi() -> AdapterId {
    AdapterId::of(WI_FI_ID)
}

#[test]
fn a_second_holds_the_packets_counted_since_the_one_before() {
    let start = Instant::now();
    let mut activity = Activity::default();
    activity.record(start, vec![(wi_fi(), 100)]);
    assert_eq!(activity.of(&wi_fi()), None);
    activity.record(start, vec![(wi_fi(), 130)]);
    activity.record(start, vec![(wi_fi(), 130)]);
    assert_eq!(activity.of(&wi_fi()), Some(vec![30, 0]));
}

#[test]
fn a_counter_that_restarts_counts_no_packets() {
    let start = Instant::now();
    let mut activity = Activity::default();
    activity.record(start, vec![(wi_fi(), 100)]);
    activity.record(start, vec![(wi_fi(), 40)]);
    assert_eq!(activity.of(&wi_fi()), Some(vec![0]));
}

#[test]
fn only_the_latest_seconds_are_kept() {
    let start = Instant::now();
    let mut activity = Activity::default();
    for total in 0..=u64::try_from(SECONDS)
        .expect("the seconds fit")
        .saturating_add(2)
    {
        activity.record(start, vec![(wi_fi(), total * total)]);
    }
    let kept = activity.of(&wi_fi()).expect("the adapter was counted");
    assert_eq!(kept.len(), SECONDS);
    assert_eq!(kept.first(), Some(&5));
}

#[test]
fn the_next_sample_is_due_a_second_after_the_last() {
    let start = Instant::now();
    let mut activity = Activity::default();
    assert!(activity.is_due(start));
    activity.record(start, Vec::new());
    assert!(!activity.is_due(start + Duration::from_millis(999)));
    assert!(activity.is_due(start + Duration::from_secs(1)));
}
