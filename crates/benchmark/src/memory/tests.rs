use std::hint::black_box;

use super::Peak;

const BLOCK: usize = 4 * 1024 * 1024;

#[test]
fn counts_a_block_held_after_it_begins() {
    let peak = Peak::begin();
    let block = black_box(vec![1_u8; BLOCK]);
    assert!(
        peak.most_held() >= BLOCK / 2,
        "a held block of {BLOCK} bytes went mostly uncounted: {}",
        peak.most_held()
    );
    drop(block);
}

#[test]
fn keeps_the_peak_after_the_block_is_dropped() {
    let peak = Peak::begin();
    drop(black_box(vec![1_u8; BLOCK]));
    assert!(
        peak.most_held() >= BLOCK / 2,
        "the peak fell back to {}",
        peak.most_held()
    );
}
