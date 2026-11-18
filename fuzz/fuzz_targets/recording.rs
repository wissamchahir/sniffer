#![no_main]

use std::hint::black_box;

use libfuzzer_sys::fuzz_target;
use sniffer_engine::fuzzing;

fuzz_target!(|bytes: &[u8]| {
    black_box(fuzzing::reads_recording(bytes));
    assert!(fuzzing::reads_a_line_as_the_round_trip_does(bytes));
});
