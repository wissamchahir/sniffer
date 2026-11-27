use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{self, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use sniffer_engine::lock::Recovered as _;

use super::{kill_tree, launch, sampler};
use crate::arguments::{Cell, Scenario, Tool};
use crate::failure::RivalsFailure;

const ADDRESS: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 210);

fn script(name: &str, lines: &[&str]) -> PathBuf {
    let path = env::temp_dir().join(format!("sniffer-rivals-{}-{name}.cmd", process::id()));
    fs::write(&path, lines.join("\r\n")).expect("the script");
    path
}

fn cell(tool: Tool, program: PathBuf) -> Cell {
    Cell {
        tool,
        scenario: Scenario::Start,
        address: ADDRESS,
        rate: 0,
        second: None,
        program,
        adapter: Some("{BDB65D87-5C07-41B0-8525-48A4D0B89D94}".to_owned()),
    }
}

#[test]
fn reads_the_frames_a_sniffer_prints() {
    let program = script(
        "sniffer",
        &[
            "@echo off",
            "echo {\"capture\":{\"lines\":[\"Capturing, run 1, kernel drops 2\"]},\"peers\":[{\"address\":\"1.0.0.210\",\"sent_packets\":3,\"received_packets\":4}]}",
        ],
    );
    let running = launch(&cell(Tool::Sniffer, program.clone()), 5, &[ADDRESS]).expect("a launch");
    let (shared, elapsed) = running.end(0.0);
    fs::remove_file(program).expect("the script is removed");
    let seen = shared.lock().recovered();
    assert_eq!(seen.counted(ADDRESS), 7);
    assert_eq!(seen.kernel_drops, Some(2));
    assert!(seen.first_shown(ADDRESS).is_some());
    assert!(elapsed > 0.0_f64);
}

#[test]
fn reads_the_lines_and_errors_a_tshark_prints() {
    let program = script(
        "tshark",
        &[
            "@echo off",
            "echo     1 0.000000 192.168.56.1 -^> 1.0.0.210 UDP 106 Len=64",
            "echo Capturing on 'Ethernet 3' 1>&2",
            "echo 0 packets dropped from Ethernet 3 1>&2",
        ],
    );
    let running = launch(&cell(Tool::Tshark, program.clone()), 5, &[ADDRESS]).expect("a launch");
    let (shared, _) = running.end(0.0);
    fs::remove_file(program).expect("the script is removed");
    let seen = shared.lock().recovered();
    assert_eq!(seen.counted(ADDRESS), 1);
    assert_eq!(seen.kernel_drops, Some(0));
    assert_eq!(seen.errors.len(), 2);
}

#[test]
fn kills_a_session_sniffer_tree_when_the_time_is_up() {
    let program = script(
        "session",
        &[
            "@echo off",
            "powershell -NoProfile -Command Start-Sleep -Seconds 60",
        ],
    );
    let running = launch(&cell(Tool::Session, program.clone()), 5, &[ADDRESS]).expect("a launch");
    let stop = Arc::new(AtomicBool::new(false));
    let sampling = sampler(running.id(), running.start, Arc::clone(&stop));
    thread::sleep(Duration::from_millis(1200));
    assert!(!running.has_shown(ADDRESS));
    let started = Instant::now();
    let (_, elapsed) = running.end(1.5);
    stop.store(true, Ordering::Relaxed);
    let samples = sampling.join().expect("the sampler finishes");
    fs::remove_file(program).expect("the script is removed");
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(elapsed >= 1.5_f64);
    assert!(samples.len() >= 2);
    assert!(samples.iter().any(|sample| sample.processes >= 1));
}

#[test]
fn refuses_a_program_that_is_not_there() {
    let missing = PathBuf::from("sniffer-rivals-no-such-program.exe");
    let failure = launch(&cell(Tool::Tshark, missing.clone()), 5, &[ADDRESS]);
    assert!(
        matches!(&failure, Err(RivalsFailure::Launch { program, .. }) if *program == missing),
        "{failure:?}"
    );
}

#[test]
fn kills_a_process_and_its_children() {
    let mut child = Command::new("powershell")
        .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 60"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("a child process");
    kill_tree(child.id());
    let status = child.wait().expect("the child is reaped");
    assert!(!status.success());
}
