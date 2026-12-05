use super::Held;
use crate::peers::{Column, Sort};
use crate::sidebar::Place;
use std::net::{IpAddr, Ipv4Addr};

const FIRST: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const SECOND: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
const THIRD: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));
const NEWCOMER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4));
const LATECOMER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
const ROWS: [IpAddr; 5] = [FIRST, SECOND, THIRD, NEWCOMER, LATECOMER];

const BY_RATE: Option<Sort> = Some(Sort {
    column: Column::ReceivedRate,
    is_descending: true,
});

fn address_of(row: usize) -> Option<IpAddr> {
    ROWS.get(row).copied()
}

#[test]
fn held_rows_keep_their_order_when_the_live_sort_moves_them() {
    let held = Held::of(Place::Everyone, BY_RATE, &[FIRST, SECOND, THIRD]);
    assert_eq!(held.arrange(vec![2, 0, 1], address_of), vec![0, 1, 2]);
}

#[test]
fn rows_that_arrive_after_the_hold_follow_it_in_their_live_order() {
    let held = Held::of(Place::Everyone, BY_RATE, &[FIRST, SECOND]);
    assert_eq!(held.arrange(vec![4, 1, 3, 0], address_of), vec![0, 1, 4, 3]);
}

#[test]
fn a_row_the_search_hides_leaves_the_others_in_the_held_order() {
    let held = Held::of(Place::Everyone, BY_RATE, &[FIRST, SECOND, THIRD]);
    assert_eq!(held.arrange(vec![2, 0], address_of), vec![0, 2]);
}

#[test]
fn a_hold_counts_only_for_the_place_and_sort_it_was_taken_in() {
    let held = Held::of(Place::Everyone, BY_RATE, &[FIRST]);
    assert!(held.is_for(&Place::Everyone, BY_RATE));
    assert!(!held.is_for(&Place::Joined, BY_RATE));
    assert!(!held.is_for(&Place::Everyone, None));
}
