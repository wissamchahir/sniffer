use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use sniffer_engine::lock::Recovered as _;

use super::{folder_in, newest_log, packets_of, take, watch};
use crate::seen::Seen;

const ADDRESS: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 245);
const OTHER: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 248);

fn row(cells: &[&str]) -> String {
    let joined = cells.join(" \u{2502} ");
    format!("\u{2502} {joined} \u{2502}\n")
}

fn log(connected: &[[&str; 5]], left: &[[&str; 5]]) -> String {
    let mut text = String::from("\u{250c}\u{2500}\u{2500}\u{2510}\n");
    text.push_str("\u{2502}     Players connected in your session (2):     \u{2502}\n");
    text.push_str(&row(&[
        "Usernames",
        "T. Packets",
        "Packets",
        "Packets Sent",
        "IP Address",
    ]));
    for cells in connected {
        text.push_str(&row(cells));
    }
    text.push_str("\u{2502}     Players who've left your session (0):     \u{2502}\n");
    text.push_str(&row(&[
        "Usernames",
        "T. Packets",
        "Last Seen",
        "Packets",
        "IP Address",
    ]));
    for cells in left {
        text.push_str(&row(cells));
    }
    text
}

fn folder(name: &str) -> PathBuf {
    env::temp_dir().join(format!("sniffer-rivals-{}-{name}", process::id()))
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().expect("a parent")).expect("the folder");
    fs::write(path, text).expect("the log");
}

#[test]
fn reads_the_packets_column_of_the_row_naming_the_address() {
    let text = log(
        &[
            ["", "11,567", "11,402", "165", "1.0.0.245"],
            ["", "9", "7", "2", "1.0.0.248"],
        ],
        &[],
    );
    assert_eq!(packets_of(&text, ADDRESS), Some(11_402));
    assert_eq!(packets_of(&text, OTHER), Some(7));
    assert_eq!(packets_of(&text, Ipv4Addr::new(1, 0, 0, 249)), None);
}

#[test]
fn strips_thousands_separators_and_arrows_from_a_cell() {
    let text = log(&[["", "9", "1,018 \u{2193}", "1", "1.0.0.245"]], &[]);
    assert_eq!(packets_of(&text, ADDRESS), Some(1018));
    let up = log(&[["", "9", "12\u{2191}", "1", "1.0.0.245"]], &[]);
    assert_eq!(packets_of(&up, ADDRESS), Some(12));
}

#[test]
fn uses_the_header_of_the_table_the_row_sits_in() {
    let text = log(&[], &[["", "42", "11/19/2026", "40", "1.0.0.245"]]);
    assert_eq!(packets_of(&text, ADDRESS), Some(40));
}

#[test]
fn reads_nothing_from_a_row_before_a_header_or_without_a_number() {
    let before = row(&["", "7", "7", "7", "1.0.0.245"]);
    assert_eq!(packets_of(&before, ADDRESS), None);
    let words = log(&[["", "7", "many", "7", "1.0.0.245"]], &[]);
    assert_eq!(packets_of(&words, ADDRESS), None);
    let no_column = format!(
        "{}{}",
        row(&["Usernames", "T. Packets", "IP Address"]),
        row(&["", "7", "1.0.0.245"])
    );
    assert_eq!(packets_of(&no_column, ADDRESS), None);
    let short = format!(
        "{}{}",
        row(&["Usernames", "T. Packets", "Packets", "IP Address"]),
        "\u{2502} 1.0.0.245 \u{2502}\n"
    );
    assert_eq!(packets_of(&short, ADDRESS), None);
}

#[test]
fn finds_the_log_folder_under_local_app_data() {
    assert_eq!(
        folder_in(OsStr::new("C:\\Users\\x\\AppData\\Local")),
        Path::new("C:\\Users\\x\\AppData\\Local")
            .join("Session Sniffer")
            .join("Sessions Logging")
    );
}

#[test]
fn takes_a_log_into_the_counts_of_the_watched_addresses() {
    let mut seen = Seen::default();
    let text = log(&[["", "7", "7", "7", "1.0.0.248"]], &[]);
    take(&mut seen, &text, &[ADDRESS, OTHER], 10.5);
    assert_eq!(seen.lines, 1);
    assert_eq!(seen.counted(OTHER), 7);
    assert_eq!(seen.first_shown(OTHER), Some(10.5_f64));
    assert_eq!(seen.first_shown(ADDRESS), None);
    assert_eq!(seen.counts.len(), 1);
}

#[test]
fn finds_the_newest_log_made_after_the_start_in_any_subfolder() {
    let root = folder("newest");
    let old = root.join("2026").join("11").join("19").join("old.log");
    let new = root.join("2026").join("11").join("19").join("new.log");
    write(&old, "old");
    write(&new, "new");
    let now = SystemTime::now();
    File::options()
        .write(true)
        .open(&old)
        .expect("the old log")
        .set_modified(now)
        .expect("a modified time");
    File::options()
        .write(true)
        .open(&new)
        .expect("the new log")
        .set_modified(now + Duration::from_secs(5))
        .expect("a modified time");
    assert_eq!(newest_log(&root, SystemTime::UNIX_EPOCH), Some(new));
    assert_eq!(newest_log(&root, now + Duration::from_secs(3600)), None);
    assert_eq!(
        newest_log(&root.join("missing"), SystemTime::UNIX_EPOCH),
        None
    );
    fs::remove_dir_all(&root).expect("the folder is removed");
}

#[test]
fn watches_the_newest_log_until_told_to_stop() {
    let root = folder("watch");
    let began = SystemTime::now() - Duration::from_secs(60);
    write(
        &root.join("2026-11-19_15-21-11.log"),
        &log(&[["", "30", "30", "30", "1.0.0.245"]], &[]),
    );
    let shared = Mutex::new(Seen::default());
    let stop = AtomicBool::new(false);
    let start = Instant::now();
    thread::scope(|scope| {
        scope.spawn(|| {
            watch(&root, began, &[ADDRESS], &shared, &stop, || {
                start.elapsed().as_secs_f64()
            });
        });
        while shared.lock().recovered().counted(ADDRESS) == 0 && start.elapsed().as_secs() < 10 {
            thread::sleep(Duration::from_millis(10));
        }
        stop.store(true, Ordering::Relaxed);
    });
    let seen = shared.lock().recovered();
    assert_eq!(seen.counted(ADDRESS), 30);
    assert!(seen.lines >= 1);
    assert!(seen.first_shown(ADDRESS).is_some());
    fs::remove_dir_all(&root).expect("the folder is removed");
}
