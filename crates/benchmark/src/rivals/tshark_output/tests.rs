use std::io::{self, BufReader, Cursor, ErrorKind, Read};
use std::net::Ipv4Addr;
use std::sync::Mutex;

use sniffer_engine::lock::Recovered as _;

use super::{read_errors, read_lines, take_errors, take_line};
use crate::seen::Seen;

const WATCHED: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 210);
const FRESH: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 246);

const LINE: &str =
    "    1 0.000000000 192.168.56.1 \u{2192} 1.0.0.210   UDP 106 54321 \u{2192} 6672 Len=64\n";

struct Broken;

impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(ErrorKind::BrokenPipe.into())
    }
}

#[test]
fn counts_the_lines_that_name_a_watched_address() {
    let mut seen = Seen::default();
    take_line(&mut seen, LINE, &[WATCHED, FRESH], 0.5);
    take_line(&mut seen, LINE, &[WATCHED, FRESH], 0.6);
    assert_eq!(seen.counted(WATCHED), 2);
    assert_eq!(seen.counted(FRESH), 0);
    assert_eq!(seen.first_shown(WATCHED), Some(0.5_f64));
    assert_eq!(seen.first_shown(FRESH), None);
    assert_eq!(seen.lines, 2);
}

#[test]
fn needs_the_address_between_spaces() {
    let mut seen = Seen::default();
    take_line(
        &mut seen,
        "1 0.0 1.0.0.2101 \u{2192} 1.0.0.210\n",
        &[WATCHED],
        0.5,
    );
    assert_eq!(seen.counted(WATCHED), 0);
    assert_eq!(seen.lines, 1);
}

#[test]
fn reads_the_dropped_count_from_the_lines_of_stderr() {
    let mut seen = Seen::default();
    take_errors(
        &mut seen,
        "Capturing on 'Ethernet 3'\n 30000 packets captured\n0 packets dropped from Ethernet 3\n",
    );
    assert_eq!(seen.kernel_drops, Some(0));
    assert_eq!(
        seen.errors,
        [
            "Capturing on 'Ethernet 3'",
            " 30000 packets captured",
            "0 packets dropped from Ethernet 3"
        ]
    );
}

#[test]
fn leaves_the_drop_count_unset_when_stderr_has_none() {
    let mut seen = Seen::default();
    take_errors(&mut seen, "0 packets captured\nCapturing on 'Ethernet 3'\n");
    assert_eq!(seen.kernel_drops, None);
    assert_eq!(seen.errors.len(), 2);
}

#[test]
fn reads_packet_lines_from_a_reader() {
    let shared = Mutex::new(Seen::default());
    let text = format!("{LINE}{LINE}unrelated line\n");
    let counter = Mutex::new(0.0_f64);
    read_lines(
        BufReader::new(Cursor::new(text)),
        &[WATCHED],
        &shared,
        || {
            let mut ticks = counter.lock().recovered();
            *ticks += 1.0_f64;
            *ticks
        },
    );
    let seen = shared.lock().recovered();
    assert_eq!(seen.lines, 3);
    assert_eq!(seen.counted(WATCHED), 2);
    assert_eq!(seen.first_shown(WATCHED), Some(1.0_f64));
}

#[test]
fn stops_at_a_line_that_is_not_text() {
    let shared = Mutex::new(Seen::default());
    let mut bytes = LINE.as_bytes().to_vec();
    bytes.extend_from_slice(&[0xFF, 0xFE, b'\n']);
    bytes.extend_from_slice(LINE.as_bytes());
    read_lines(
        BufReader::new(Cursor::new(bytes)),
        &[WATCHED],
        &shared,
        || 0.0_f64,
    );
    assert_eq!(shared.lock().recovered().counted(WATCHED), 1);
}

#[test]
fn reads_all_of_stderr() {
    let shared = Mutex::new(Seen::default());
    read_errors(
        Cursor::new("Capturing on 'Ethernet 3'\n7 packets dropped from Ethernet 3\n"),
        &shared,
    );
    let seen = shared.lock().recovered();
    assert_eq!(seen.kernel_drops, Some(7));
    assert_eq!(seen.errors.len(), 2);
}

#[test]
fn keeps_nothing_from_a_stderr_that_breaks() {
    let shared = Mutex::new(Seen::default());
    read_errors(Broken, &shared);
    assert!(shared.lock().recovered().errors.is_empty());
}
