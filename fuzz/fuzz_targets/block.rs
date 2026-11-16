#![no_main]

use std::hint::black_box;

use libfuzzer_sys::fuzz_target;
use sniffer_engine::fuzzing;

fuzz_target!(|bytes: &[u8]| {
    black_box(fuzzing::reads_address_block(bytes));
});
