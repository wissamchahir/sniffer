#[cfg(any(windows, test))]
mod capture;
#[cfg(any(windows, test))]
mod command;

#[cfg(any(windows, test))]
mod display;

#[cfg(any(windows, test))]
mod frame;
#[cfg(any(windows, test))]
mod interrupt;
#[cfg(any(windows, test))]
mod lists;
#[cfg(any(windows, test))]
mod lookups;
#[cfg(any(windows, test))]
mod recording;
#[cfg(any(windows, test))]
mod session;
#[cfg(any(windows, test))]
mod sightings;
#[cfg(any(windows, test))]
mod storage;
#[cfg(any(windows, test))]
mod table;
#[cfg(test)]
mod test_support;
#[cfg(any(windows, test))]
mod waiting;
#[cfg(windows)]
mod windows;
#[cfg(any(windows, test))]
mod wording;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    windows::main()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("Sniffer runs on Windows 11.");
    std::process::ExitCode::FAILURE
}
