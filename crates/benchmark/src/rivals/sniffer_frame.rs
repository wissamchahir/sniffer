#[cfg(test)]
mod tests;

use std::io::BufRead;
use std::net::Ipv4Addr;
use std::sync::Mutex;

use sniffer_engine::lock::Recovered as _;

use super::json::Json;
use super::seen::Seen;

const KERNEL_DROPS: &str = "kernel drops ";

pub(crate) fn take(seen: &mut Seen, line: &str, wanted: &[Ipv4Addr], at: f64) {
    let Some(frame) = Json::parse(line) else {
        return;
    };
    seen.note_line();
    let lines = frame
        .get("capture")
        .and_then(|capture| capture.get("lines"))
        .and_then(Json::as_array)
        .unwrap_or_default();
    for text in lines.iter().filter_map(Json::as_str) {
        if let Some(rest) = text.split(KERNEL_DROPS).nth(1) {
            let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
            seen.kernel_drops = digits.parse().ok();
        }
    }
    let peers = frame
        .get("peers")
        .and_then(Json::as_array)
        .unwrap_or_default();
    for peer in peers {
        let Some(address) = peer
            .get("address")
            .and_then(Json::as_str)
            .and_then(|text| text.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        if !wanted.contains(&address) {
            continue;
        }
        seen.note_first(address, at);
        let packets =
            packets_of(peer, "sent_packets").saturating_add(packets_of(peer, "received_packets"));
        seen.counts.insert(address, packets);
    }
}

fn packets_of(peer: &Json, name: &str) -> u64 {
    peer.get(name).and_then(Json::as_u64).unwrap_or(0)
}

pub(crate) fn read(
    reader: impl BufRead,
    wanted: &[Ipv4Addr],
    seen: &Mutex<Seen>,
    clock: impl Fn() -> f64,
) {
    for line in reader.lines() {
        let Ok(text) = line else {
            break;
        };
        let at = clock();
        take(&mut seen.lock().recovered(), &text, wanted, at);
    }
}
