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

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    windows::main()
}

#[cfg(not(windows))]
#[expect(
    clippy::print_stderr,
    reason = "a build that can't run says so before it exits"
)]
fn main() -> std::process::ExitCode {
    eprintln!("{}", wording::WINDOWS_ONLY);
    std::process::ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use sniffer_engine::test_support::source_files;

    #[test]
    fn every_app_test_engine_runs_on_a_clock_its_waits_step() {
        let unstepped = [
            concat!("TestEngine", "::default()"),
            concat!("ManualClock", "::default()"),
        ];
        let files = source_files(env!("CARGO_MANIFEST_DIR")).expect("the sources read");
        for file in files.iter().filter(|file| file.path != "test_support.rs") {
            for needle in unstepped {
                assert!(
                    !file.text.contains(needle),
                    "{} builds an engine on {needle}, whose clock no wait steps, so a timed wait never ends",
                    file.path
                );
            }
        }
    }
}
