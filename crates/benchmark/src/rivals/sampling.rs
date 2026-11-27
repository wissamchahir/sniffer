#[cfg(test)]
mod tests;

use std::arch::x86_64::_rdtsc;
use std::collections::BTreeMap;
use std::mem::size_of;
use std::time::Instant;

use sniffer_bindings::{
    CloseHandle, CreateToolhelp32Snapshot, FILETIME, GetProcessMemoryInfo, GetProcessTimes, HANDLE,
    INVALID_HANDLE_VALUE, OpenProcess, PROCESS_MEMORY_COUNTERS_EX,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESSENTRY32W, Process32FirstW, Process32NextW,
    QueryProcessCycleTime, TH32CS_SNAPPROCESS,
};

use super::process_tree::descendants;
use super::statistics::{Sample, exact, megabytes, seconds_of_ticks};

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        let _ignored = unsafe { CloseHandle(self.0) };
    }
}

fn parent_pairs() -> Option<Vec<(u32, u32)>> {
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS.cast_unsigned(), 0) };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let snapshot = Owned(handle);
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX),
        ..PROCESSENTRY32W::default()
    };
    let mut pairs = Vec::new();
    let mut found = unsafe { Process32FirstW(snapshot.0, &raw mut entry) };
    while found.as_bool() {
        pairs.push((entry.th32ProcessID, entry.th32ParentProcessID));
        found = unsafe { Process32NextW(snapshot.0, &raw mut entry) };
    }
    Some(pairs)
}

pub(crate) fn tree(root: u32) -> Vec<u32> {
    parent_pairs().map_or_else(|| vec![root], |pairs| descendants(root, &pairs))
}

fn clock_cycles() -> f64 {
    exact(unsafe { _rdtsc() })
}

pub(crate) fn sample(
    root: u32,
    start: Instant,
    cpu_seen: &mut BTreeMap<u32, (f64, f64)>,
) -> Sample {
    let mut result = Sample {
        at: start.elapsed().as_secs_f64(),
        clock_cycles: clock_cycles(),
        ..Sample::default()
    };
    for process in tree(root) {
        let opened = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION.cast_unsigned(),
                false,
                process,
            )
        };
        if opened.0.is_null() {
            continue;
        }
        let handle = Owned(opened);
        let (mut created, mut exited, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        let timed = unsafe {
            GetProcessTimes(
                handle.0,
                &raw mut created,
                &raw mut exited,
                &raw mut kernel,
                &raw mut user,
            )
        };
        let mut cycles = 0_u64;
        let has_cycles = unsafe { QueryProcessCycleTime(handle.0, &raw mut cycles) };
        if timed.as_bool() && has_cycles.as_bool() {
            cpu_seen.insert(
                process,
                (
                    seconds_of_ticks(kernel.dwLowDateTime, kernel.dwHighDateTime)
                        + seconds_of_ticks(user.dwLowDateTime, user.dwHighDateTime),
                    exact(cycles),
                ),
            );
        }
        let mut counters = PROCESS_MEMORY_COUNTERS_EX {
            cb: u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).unwrap_or(u32::MAX),
            ..PROCESS_MEMORY_COUNTERS_EX::default()
        };
        let counted =
            unsafe { GetProcessMemoryInfo(handle.0, (&raw mut counters).cast(), counters.cb) };
        if counted.as_bool() {
            result.working += megabytes(counters.WorkingSetSize);
            result.private += megabytes(counters.PrivateUsage);
        }
        result.processes = result.processes.saturating_add(1);
    }
    result.cpu = cpu_seen.values().map(|(seconds, _)| seconds).sum();
    result.cycles = cpu_seen.values().map(|(_, cycles)| cycles).sum();
    result
}
