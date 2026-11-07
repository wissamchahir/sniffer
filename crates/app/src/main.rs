#[cfg(any(windows, test))]
mod capture;
#[cfg(any(windows, test))]
mod command;
#[cfg(any(windows, test))]
mod frame;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    windows::main()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("Sniffer runs on Windows 11.");
    std::process::ExitCode::FAILURE
}
