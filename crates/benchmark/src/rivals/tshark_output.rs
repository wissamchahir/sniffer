#[cfg(test)]
mod tests;

use std::io::{BufRead, Read};
use std::net::Ipv4Addr;
use std::sync::Mutex;

use sniffer_engine::lock::Recovered as _;

use super::seen::Seen;

pub(crate) fn take_line(seen: &mut Seen, line: &str, addresses: &[Ipv4Addr], at: f64) {
    seen.note_line();
    for address in addresses {
        if line.contains(&format!(" {address} ")) {
            seen.note_first(*address, at);
            let count = seen.counted(*address).saturating_add(1);
            seen.counts.insert(*address, count);
        }
    }
}

pub(crate) fn take_errors(seen: &mut Seen, text: &str) {
    for line in text.lines() {
        if line.contains("dropped") {
            let digits: String = line
                .trim()
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            seen.kernel_drops = digits.parse().ok();
        }
        seen.errors.push(line.to_owned());
    }
}

pub(crate) fn read_lines(
    mut reader: impl BufRead,
    addresses: &[Ipv4Addr],
    seen: &Mutex<Seen>,
    clock: impl Fn() -> f64,
) {
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let at = clock();
        take_line(&mut seen.lock().recovered(), &line, addresses, at);
    }
}

pub(crate) fn read_errors(mut reader: impl Read, seen: &Mutex<Seen>) {
    let mut text = String::new();
    let read = reader.read_to_string(&mut text);
    drop(read);
    take_errors(&mut seen.lock().recovered(), &text);
}
