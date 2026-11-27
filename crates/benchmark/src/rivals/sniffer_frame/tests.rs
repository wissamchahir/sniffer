use std::io::{self, BufReader, Cursor, ErrorKind, Read};
use std::net::Ipv4Addr;
use std::sync::Mutex;

use sniffer_engine::lock::Recovered as _;

use super::{read, take};
use crate::seen::Seen;

const WATCHED: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 210);
const OTHER: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 211);

struct Broken;

impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(ErrorKind::BrokenPipe.into())
    }
}

fn frame(drops: &str, peers: &str) -> String {
    format!(
        "{{\"capture\":{{\"npcap\":\"ready\",\"state\":\"capturing\",\"lines\":[\"Npcap 1.88, captures as a standard user\",\"Capturing, run 1{drops}\",\"1 peer\"]}},\"peers\":[{peers}]}}"
    )
}

fn peer(address: &str, sent: &str, received: &str) -> String {
    format!(
        "{{\"address\":\"{address}\",\"country\":null,\"sent_bytes\":64,\"sent_packets\":{sent},\"received_bytes\":0,\"received_packets\":{received},\"network_name\":\"Cloudflare, Inc.\"}}"
    )
}

#[test]
fn counts_sent_and_received_packets_of_a_watched_peer() {
    let mut seen = Seen::default();
    let line = frame(
        ", kernel drops 3",
        &format!(
            "{},{}",
            peer("1.0.0.210", "1000", "18"),
            peer("1.0.0.211", "5", "5")
        ),
    );
    take(&mut seen, &line, &[WATCHED], 1.5);
    assert_eq!(seen.counted(WATCHED), 1018);
    assert_eq!(seen.counted(OTHER), 0);
    assert_eq!(seen.first_shown(WATCHED), Some(1.5_f64));
    assert_eq!(seen.first_shown(OTHER), None);
    assert_eq!(seen.kernel_drops, Some(3));
    assert_eq!(seen.lines, 1);
}

#[test]
fn keeps_the_first_time_and_the_newest_count() {
    let mut seen = Seen::default();
    take(
        &mut seen,
        &frame("", &peer("1.0.0.210", "1", "0")),
        &[WATCHED],
        1.0,
    );
    take(
        &mut seen,
        &frame("", &peer("1.0.0.210", "20", "3")),
        &[WATCHED],
        2.0,
    );
    assert_eq!(seen.first_shown(WATCHED), Some(1.0_f64));
    assert_eq!(seen.counted(WATCHED), 23);
    assert_eq!(seen.kernel_drops, None);
}

#[test]
fn counts_a_null_packet_count_as_zero() {
    let mut seen = Seen::default();
    take(
        &mut seen,
        &frame("", &peer("1.0.0.210", "null", "7")),
        &[WATCHED],
        1.0,
    );
    assert_eq!(seen.counted(WATCHED), 7);
}

#[test]
fn reads_the_digits_after_kernel_drops_like_the_scratch_harness() {
    let mut seen = Seen::default();
    take(&mut seen, &frame(", kernel drops 1,204", ""), &[], 1.0);
    assert_eq!(seen.kernel_drops, Some(1204));
    take(&mut seen, &frame(", kernel drops none", ""), &[], 2.0);
    assert_eq!(seen.kernel_drops, None);
}

#[test]
fn skips_peers_that_are_not_ipv4_addresses_or_have_no_address() {
    let mut seen = Seen::default();
    let line = frame(
        "",
        &format!(
            "{},{{\"sent_packets\":1}},{{\"address\":9}}",
            peer("2001:db8::1", "1", "1")
        ),
    );
    take(&mut seen, &line, &[WATCHED], 1.0);
    assert!(seen.counts.is_empty());
    assert_eq!(seen.lines, 1);
}

#[test]
fn counts_a_frame_without_capture_or_peers_and_skips_text_that_is_not_json() {
    let mut seen = Seen::default();
    take(&mut seen, "{}", &[WATCHED], 1.0);
    take(&mut seen, "[1,2]", &[WATCHED], 1.0);
    assert_eq!(seen.lines, 2);
    take(&mut seen, "Capturing on 'Ethernet 3'", &[WATCHED], 1.0);
    assert_eq!(seen.lines, 2);
}

#[test]
fn reads_frames_line_by_line_with_the_clock_of_each_line() {
    let shared = Mutex::new(Seen::default());
    let text = format!(
        "{}\nnot json\n{}\n",
        frame("", &peer("1.0.0.210", "1", "0")),
        frame("", &peer("1.0.0.210", "9", "0"))
    );
    let counter = Mutex::new(0.0_f64);
    read(Cursor::new(text), &[WATCHED], &shared, || {
        let mut ticks = counter.lock().recovered();
        *ticks += 1.0_f64;
        *ticks
    });
    let seen = shared.lock().recovered();
    assert_eq!(seen.lines, 2);
    assert_eq!(seen.counted(WATCHED), 9);
    assert_eq!(seen.first_shown(WATCHED), Some(1.0_f64));
}

#[test]
fn stops_reading_when_the_pipe_breaks() {
    let shared = Mutex::new(Seen::default());
    read(BufReader::new(Broken), &[WATCHED], &shared, || 0.0_f64);
    assert_eq!(shared.lock().recovered().lines, 0);
}
