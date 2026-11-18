use std::iter;

use sniffer_engine::text;

use super::failure::BenchmarkFailure;
use super::measure::{self, Measurement};

const MODE_WIDTH: usize = 17;
const COUNT_WIDTH: usize = 10;
const UNIT_WIDTH: usize = 11;
const SECONDS_WIDTH: usize = 11;
const RATE_WIDTH: usize = 12;
const MOST_HELD_WIDTH: usize = 20;
const START_WIDTH: usize = 12;
const SECONDS_PRECISION: usize = 6;
const WHOLE_ENGINE_RUNS: &str = "whole engine runs every service but the session model, offline: no folder, network, lookups, list downloads or echoes\n";

pub(crate) struct Table {
    measurements: Vec<Measurement>,
    executable_bytes: Option<u64>,
}

impl Table {
    pub(crate) fn measure(
        recording: &str,
        executable_bytes: Option<u64>,
    ) -> Result<Self, BenchmarkFailure> {
        measure::measure(recording).map(|measurements| Self {
            measurements,
            executable_bytes,
        })
    }

    pub(crate) fn render(&self) -> String {
        let header = format!(
            "{:<MODE_WIDTH$}{:>COUNT_WIDTH$} {:<UNIT_WIDTH$}{:>SECONDS_WIDTH$}{:>RATE_WIDTH$}{:>MOST_HELD_WIDTH$}{:>START_WIDTH$}\n",
            "mode", "count", "unit", "seconds", "a second", "most held", "start"
        );
        let rows = self.measurements.iter().map(|measurement| {
            format!(
                "{:<MODE_WIDTH$}{:>COUNT_WIDTH$} {:<UNIT_WIDTH$}{:>SECONDS_WIDTH$.SECONDS_PRECISION$}{:>RATE_WIDTH$}{:>MOST_HELD_WIDTH$}{:>START_WIDTH$.SECONDS_PRECISION$}\n",
                measurement.mode.name(),
                text::grouped(measurement.count),
                measurement.mode.unit(),
                measurement.elapsed.as_secs_f64(),
                text::grouped(measurement.rate()),
                bytes(u64::try_from(measurement.most_held).unwrap_or(u64::MAX)),
                measurement.start.as_secs_f64()
            )
        });
        let executable = match self.executable_bytes {
            Some(bytes) => format!("sniffer.exe {}\n", self::bytes(bytes)),
            None => "sniffer.exe absent\n".to_owned(),
        };
        iter::once(header)
            .chain(rows)
            .chain(iter::once(WHOLE_ENGINE_RUNS.to_owned()))
            .chain(iter::once(executable))
            .collect()
    }
}

fn bytes(count: u64) -> String {
    let unit = if count == 1 { "byte" } else { "bytes" };
    format!("{} {unit}", text::grouped(count))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use sniffer_engine::adapter::{AdapterId, Origin};
    use sniffer_engine::block::Subnet;
    use sniffer_engine::capturing::RunNumber;
    use sniffer_engine::datagram::{AddressReading, Datagram, Direction, Ports};
    use sniffer_engine::recording::{Entry, Opening, first_line};

    use super::Table;

    const COMPUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 23);
    const FRIENDS: [Ipv4Addr; 3] = [
        Ipv4Addr::new(203, 0, 113, 7),
        Ipv4Addr::new(203, 0, 113, 8),
        Ipv4Addr::new(203, 0, 113, 9),
    ];
    const NAMES: [&str; 4] = ["floor", "parse", "parse and table", "whole engine"];

    fn at(microseconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_micros(microseconds))
            .expect("a time in range")
    }

    fn recording() -> (String, u64, u64) {
        let mut text = format!("{}\n", first_line());
        let opening = Opening {
            run: RunNumber::of(1),
            origin: Origin::ThisComputer,
            network: Subnet::try_from("192.168.137.0/24").expect("a network"),
            adapter: AdapterId::of("{00000000-0000-0000-0000-000000000000}"),
        };
        text.push_str(
            &Entry::Started {
                time: at(1_793_999_534_000_000),
                opening,
            }
            .to_string(),
        );
        text.push('\n');
        let mut datagrams = 0_u64;
        for (index, friend) in FRIENDS.iter().enumerate() {
            for step in 0..8_u16 {
                let direction = if index == 2 || !step.is_multiple_of(2) {
                    Direction::Received
                } else {
                    Direction::Sent
                };
                let offset = u64::from(step)
                    .saturating_mul(1_000)
                    .saturating_add(u64::try_from(index).expect("a small index"));
                let datagram = Datagram {
                    remote: (*friend).into(),
                    reading: AddressReading::Ipv4Header,
                    local: COMPUTER.into(),
                    sender_hardware: None,
                    local_hardware: None,
                    ports: Ports {
                        local: 3074_u16
                            .saturating_add(u16::try_from(index).expect("a small index")),
                        remote: 3478,
                    },
                    direction,
                    bytes: 48_u16.saturating_add(step),
                    header: None,
                    time: at(1_793_999_534_100_000_u64.saturating_add(offset)),
                };
                text.push_str(&Entry::Datagram(datagram).to_string());
                text.push('\n');
                datagrams = datagrams.saturating_add(1);
            }
        }
        text.push_str(
            &Entry::Ended {
                time: at(1_793_999_600_000_000),
            }
            .to_string(),
        );
        text.push('\n');
        let lines = datagrams.saturating_add(1 + 1 + 1);
        (text, lines, datagrams)
    }

    fn count_in(rendered: &str, name: &str) -> u64 {
        let row = rendered
            .lines()
            .find(|line| line.starts_with(name))
            .expect("the row is in the table");
        let rest = row
            .strip_prefix(name)
            .expect("the row starts with its name");
        rest.split_whitespace()
            .next()
            .and_then(|cell| cell.replace(',', "").parse().ok())
            .expect("the row's count")
    }

    #[test]
    fn the_table_shows_the_floor_first_and_every_mode_after_it() {
        let (recording, _, _) = recording();
        let rendered = Table::measure(&recording, Some(4_182_016))
            .expect("the recording is measured")
            .render();
        let rows: Vec<&str> = rendered.lines().skip(1).collect();
        for (row, name) in rows.iter().zip(NAMES) {
            assert!(row.starts_with(name), "{row} is not a {name} row");
        }
        assert_eq!(rows.len(), NAMES.len() + 2, "{rendered}");
        assert_eq!(
            rows.get(NAMES.len()).copied(),
            Some(
                "whole engine runs every service but the session model, offline: no folder, network, lookups, list downloads or echoes"
            ),
            "{rendered}"
        );
    }

    #[test]
    fn every_mode_counts_every_datagram_and_the_floor_counts_every_line() {
        let (recording, lines, datagrams) = recording();
        let rendered = Table::measure(&recording, None)
            .expect("the recording is measured")
            .render();
        assert_eq!(count_in(&rendered, "floor"), lines, "{rendered}");
        for name in ["parse", "parse and table", "whole engine"] {
            assert_eq!(count_in(&rendered, name), datagrams, "{name}: {rendered}");
        }
    }

    #[test]
    fn the_table_names_the_size_of_the_sniffer_build() {
        let (recording, _, _) = recording();
        let table = Table::measure(&recording, Some(4_182_016)).expect("the recording is measured");
        let rendered = table.render();
        assert!(
            rendered.contains("sniffer.exe 4,182,016 bytes"),
            "{rendered}"
        );
        let absent = Table {
            measurements: table.measurements,
            executable_bytes: None,
        }
        .render();
        assert!(absent.contains("sniffer.exe absent"), "{absent}");
    }

    #[test]
    fn a_file_that_is_not_a_recording_is_refused() {
        match Table::measure("not a recording\n", None) {
            Ok(_) => panic!("a file that is not a recording must be refused"),
            Err(reason) => {
                assert_eq!(reason.to_string(), "NotARecording");
            }
        }
    }
}
