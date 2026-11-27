#![expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "the harness reports by printing"
)]
#![cfg_attr(
    all(not(windows), not(test)),
    expect(
        dead_code,
        reason = "the measurement runs on Windows only, and its parts are tested on every system"
    )
)]

mod arguments;
mod failure;
mod generator;
mod invocation;
mod json;
mod plan;
mod process_tree;
mod report;
#[cfg(windows)]
mod running;
#[cfg(windows)]
mod sampling;
#[cfg(windows)]
mod scenario;
mod seen;
mod session_log;
mod sniffer_frame;
mod statistics;
mod tshark_output;

#[cfg(test)]
mod tests;

use std::env;
use std::ffi::OsString;
use std::process::ExitCode;

use strum as _;

use arguments::Cell;
use failure::RivalsFailure;
use json::Json;

fn main() -> ExitCode {
    match run(env::args_os().skip(1)) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("{failure}");
            ExitCode::FAILURE
        }
    }
}

fn run(arguments: impl IntoIterator<Item = OsString>) -> Result<Json, RivalsFailure> {
    measure(&Cell::parse(arguments)?)
}

#[cfg(windows)]
fn measure(cell: &Cell) -> Result<Json, RivalsFailure> {
    scenario::run(cell)
}

#[cfg(not(windows))]
fn measure(_cell: &Cell) -> Result<Json, RivalsFailure> {
    Err(RivalsFailure::WindowsOnly)
}
