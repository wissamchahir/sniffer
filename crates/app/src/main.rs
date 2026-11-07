#[cfg(windows)]
fn main() {}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("Sniffer runs on Windows 11.");
    std::process::ExitCode::FAILURE
}
