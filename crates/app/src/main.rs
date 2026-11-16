#[cfg(any(windows, test))]
mod alerts;
#[cfg(any(windows, test))]
mod capture;
#[cfg(any(windows, test))]
mod check;
#[cfg(any(windows, test))]
mod command;

#[cfg(any(windows, test))]
mod completion;
#[cfg(any(windows, test))]
mod devices;
#[cfg(any(windows, test))]
mod display;
#[cfg(any(windows, test))]
mod export;

#[cfg(any(windows, test))]
mod interrupt;
#[cfg(any(windows, test))]
mod json;
#[cfg(any(windows, test))]
mod lists;
#[cfg(any(windows, test))]
mod logs;
#[cfg(any(windows, test))]
mod lookups;
#[cfg(any(windows, test))]
mod ping;
#[cfg(any(windows, test))]
mod recording;
#[cfg(any(windows, test))]
mod session;
#[cfg(any(windows, test))]
mod settings;
#[cfg(any(windows, test))]
mod sightings;
#[cfg(any(windows, test))]
mod storage;
#[cfg(any(windows, test))]
mod table;
#[cfg(test)]
mod test_support;
#[cfg(any(windows, test))]
mod toast;
#[cfg(any(windows, test))]
mod traceroute;
#[cfg(any(windows, test))]
mod waiting;
#[cfg(windows)]
mod windows;
#[cfg(any(windows, test))]
mod wording;
#[cfg(not(any(windows, test)))]
#[path = "wording/platform.rs"]
mod wording;

#[cfg(test)]
mod tests;

use std::process::ExitCode;

#[cfg(windows)]
fn main() -> ExitCode {
    windows::main()
}

#[cfg(not(windows))]
#[expect(
    clippy::print_stderr,
    reason = "a build that can't run says so before it exits"
)]
fn main() -> ExitCode {
    eprintln!("{}", wording::WINDOWS_ONLY);
    ExitCode::FAILURE
}
