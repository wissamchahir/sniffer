#[cfg(test)]
mod tests;

use std::ffi::OsStr;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime};

use sniffer_engine::lock::Recovered as _;

use super::seen::Seen;

const COLUMN_SEPARATOR: char = '\u{2502}';
const ARROWS: [char; 2] = ['\u{2193}', '\u{2191}'];
const POLL: Duration = Duration::from_millis(50);

pub(crate) fn folder_in(local_app_data: &OsStr) -> PathBuf {
    Path::new(local_app_data)
        .join("Session Sniffer")
        .join("Sessions Logging")
}

pub(crate) fn packets_of(text: &str, address: Ipv4Addr) -> Option<u64> {
    let wanted = address.to_string();
    let mut header: Vec<String> = Vec::new();
    for line in text.lines() {
        let cells: Vec<String> = line
            .split(COLUMN_SEPARATOR)
            .map(|cell| cell.trim().trim_end_matches(ARROWS).trim().to_owned())
            .collect();
        if cells.iter().any(|cell| cell == "IP Address") {
            header = cells;
            continue;
        }
        if cells.contains(&wanted) {
            let column = header.iter().position(|cell| cell == "Packets")?;
            return cells.get(column)?.replace(',', "").parse().ok();
        }
    }
    None
}

pub(crate) fn newest_log(folder: &Path, after: SystemTime) -> Option<PathBuf> {
    let mut best: Option<(SystemTime, PathBuf)> = None;
    let mut stack = vec![folder.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let (Ok(modified), Ok(created)) = (metadata.modified(), metadata.created()) else {
                continue;
            };
            if created < after {
                continue;
            }
            if best.as_ref().is_none_or(|(time, _)| modified > *time) {
                best = Some((modified, path));
            }
        }
    }
    best.map(|(_, path)| path)
}

pub(crate) fn take(seen: &mut Seen, text: &str, addresses: &[Ipv4Addr], at: f64) {
    seen.note_line();
    for address in addresses {
        if let Some(count) = packets_of(text, *address) {
            seen.note_first(*address, at);
            seen.counts.insert(*address, count);
        }
    }
}

pub(crate) fn watch(
    folder: &Path,
    began: SystemTime,
    addresses: &[Ipv4Addr],
    seen: &Mutex<Seen>,
    stop: &AtomicBool,
    clock: impl Fn() -> f64,
) {
    while !stop.load(Ordering::Relaxed) {
        if let Some(path) = newest_log(folder, began)
            && let Ok(text) = fs::read_to_string(&path)
        {
            let at = clock();
            take(&mut seen.lock().recovered(), &text, addresses, at);
        }
        thread::sleep(POLL);
    }
}
