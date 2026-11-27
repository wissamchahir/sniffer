use std::collections::BTreeMap;
use std::process::{self, Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::{parent_pairs, sample, tree};

fn sleeper() -> Child {
    Command::new("powershell")
        .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("a child process")
}

#[test]
fn lists_this_process_and_its_parent_in_the_snapshot() {
    let pairs = parent_pairs().expect("a snapshot");
    let this = process::id();
    assert!(pairs.iter().any(|(process, _)| *process == this));
}

#[test]
fn finds_a_child_in_the_tree_of_this_process() {
    let mut child = sleeper();
    let found = tree(process::id());
    child.kill().expect("the child is killed");
    child.wait().expect("the child is reaped");
    assert!(found.contains(&process::id()));
    assert!(found.contains(&child.id()));
}

#[test]
fn samples_the_memory_and_processor_time_of_this_process() {
    let mut cpu = BTreeMap::new();
    let start = Instant::now();
    let mut burn = 0_u64;
    while start.elapsed() < Duration::from_millis(200) {
        burn = burn.wrapping_add(1);
    }
    assert!(burn > 0);
    let first = sample(process::id(), start, &mut cpu);
    assert!(first.processes >= 1);
    assert!(first.working > 0.0_f64);
    assert!(first.private > 0.0_f64);
    assert!(first.cpu > 0.0_f64);
    assert!(first.cycles > 0.0_f64);
    assert!(first.clock_cycles > 0.0_f64);
    assert!(first.at >= 0.2_f64);
    assert!(cpu.contains_key(&process::id()));
    let second = sample(process::id(), start, &mut cpu);
    assert!(second.cpu >= first.cpu);
    assert!(second.cycles >= first.cycles);
    assert!(second.clock_cycles > first.clock_cycles);
    assert!(second.at >= first.at);
}

#[test]
fn counts_the_processes_of_the_whole_tree() {
    let mut cpu = BTreeMap::new();
    let mut child = sleeper();
    let sampled = sample(process::id(), Instant::now(), &mut cpu);
    child.kill().expect("the child is killed");
    child.wait().expect("the child is reaped");
    assert!(sampled.processes >= 2, "{}", sampled.processes);
    assert!(cpu.contains_key(&child.id()));
}

#[test]
fn skips_a_process_that_cannot_be_opened() {
    let mut cpu = BTreeMap::new();
    let sampled = sample(u32::MAX - 3, Instant::now(), &mut cpu);
    assert_eq!(sampled.processes, 0);
    assert!(cpu.is_empty());
}
