#![expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "the benchmark reports by printing"
)]

mod failure;
mod measure;
mod memory;
mod replay;
mod table;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use failure::BenchmarkFailure;
#[cfg(windows)]
use sniffer_bindings as _;

fn main() -> ExitCode {
    match run(env::args_os().skip(1)) {
        Ok(rendered) => {
            print!("{rendered}");
            ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("{failure}");
            ExitCode::FAILURE
        }
    }
}

fn run(mut arguments: impl Iterator<Item = OsString>) -> Result<String, BenchmarkFailure> {
    let path = arguments.next().ok_or(BenchmarkFailure::Usage)?;
    if arguments.next().is_some() {
        return Err(BenchmarkFailure::Usage);
    }
    let recording = fs::read_to_string(&path)
        .map_err(|source| BenchmarkFailure::Unreadable { path, source })?;
    table::Table::measure(&recording, executable_beside_benchmark()).map(|table| table.render())
}

fn executable_beside_benchmark() -> Option<u64> {
    let current = env::current_exe().ok()?;
    executable_in(current.parent()?)
}

fn executable_in(folder: &Path) -> Option<u64> {
    ["sniffer.exe", "sniffer"].into_iter().find_map(|name| {
        fs::metadata(folder.join(name))
            .ok()
            .map(|metadata| metadata.len())
    })
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::ffi::OsString;
    use std::fs;
    use std::iter;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::process;
    use std::time::SystemTime;

    use sniffer_engine::adapter::{AdapterId, Origin};
    use sniffer_engine::block::Subnet;
    use sniffer_engine::capturing::RunNumber;
    use sniffer_engine::datagram::{AddressReading, Datagram, Direction, Ports};
    use sniffer_engine::recording::{Entry, Opening, first_line};

    use super::{BenchmarkFailure, executable_in, run};

    fn folder(name: &str) -> PathBuf {
        env::temp_dir().join(format!("sniffer-benchmark-{}-{name}", process::id()))
    }

    fn recording() -> String {
        let opening = Opening {
            run: RunNumber::of(1),
            origin: Origin::ThisComputer,
            network: Subnet::try_from("192.168.137.0/24").expect("a network"),
            adapter: AdapterId::of("{00000000-0000-0000-0000-000000000000}"),
        };
        let datagram = Datagram {
            remote: Ipv4Addr::new(203, 0, 113, 7).into(),
            reading: AddressReading::Ipv4Header,
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            sender_hardware: None,
            local_hardware: None,
            ports: Ports {
                local: 3074,
                remote: 3478,
            },
            direction: Direction::Sent,
            bytes: 48,
            header: None,
            time: SystemTime::UNIX_EPOCH,
        };
        format!(
            "{}\n{}\n{}\n",
            first_line(),
            Entry::Started {
                time: SystemTime::UNIX_EPOCH,
                opening,
            },
            Entry::Datagram(datagram)
        )
    }

    #[test]
    fn refuses_an_invocation_without_a_recording() {
        assert!(matches!(run(iter::empty()), Err(BenchmarkFailure::Usage)));
    }

    #[test]
    fn refuses_an_invocation_with_two_recordings() {
        assert!(matches!(
            run([
                OsString::from("one.recording"),
                OsString::from("two.recording")
            ]
            .into_iter()),
            Err(BenchmarkFailure::Usage)
        ));
    }

    #[test]
    fn refuses_a_recording_that_is_not_there() {
        let missing = folder("missing").join("nothing.recording");
        let failure = run(iter::once(missing.clone().into_os_string()));
        assert!(
            matches!(&failure, Err(BenchmarkFailure::Unreadable { path, .. }) if path == missing.as_os_str()),
            "{failure:?}"
        );
    }

    #[test]
    fn prints_the_table_of_a_recording_on_disk() {
        let folder = folder("recording");
        assert_eq!(
            fs::create_dir_all(&folder).map_err(|error| error.kind()),
            Ok(())
        );
        let path = folder.join("evening.recording");
        assert_eq!(
            fs::write(&path, recording()).map_err(|error| error.kind()),
            Ok(())
        );
        let rendered = run(iter::once(path.into_os_string()));
        assert!(
            rendered.is_ok_and(|table| table.contains("whole engine")),
            "the table of the recording"
        );
        assert_eq!(
            fs::remove_dir_all(&folder).map_err(|error| error.kind()),
            Ok(())
        );
    }

    #[test]
    fn finds_the_sniffer_beside_the_benchmark() {
        let folder = folder("executable");
        assert_eq!(
            fs::create_dir_all(&folder).map_err(|error| error.kind()),
            Ok(())
        );
        assert_eq!(executable_in(&folder), None);
        assert_eq!(
            fs::write(folder.join("sniffer.exe"), [0_u8; 12]).map_err(|error| error.kind()),
            Ok(())
        );
        assert_eq!(executable_in(&folder), Some(12));
        assert_eq!(
            fs::remove_file(folder.join("sniffer.exe")).map_err(|error| error.kind()),
            Ok(())
        );
        assert_eq!(
            fs::write(folder.join("sniffer"), [0_u8; 7]).map_err(|error| error.kind()),
            Ok(())
        );
        assert_eq!(executable_in(&folder), Some(7));
        assert_eq!(
            fs::remove_dir_all(&folder).map_err(|error| error.kind()),
            Ok(())
        );
    }
}
