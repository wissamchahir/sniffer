pub mod numbers;

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::io::BufRead;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::capturing::RunNumber;
use crate::company::{MICROSOFT_NETWORKS, ROCKSTAR_NETWORKS, SONY_NETWORKS};
use crate::datagram::{Datagram, Direction};
use crate::location::Location;
use crate::microseconds::Microseconds;
use crate::recording::{Entry, ReadError, RunLifecycle, RunStatistics, Runs, entries};
use crate::session::Owner;

const COMPANIES: [(&[u32], Owner); 3] = [
    (ROCKSTAR_NETWORKS, Owner::Company),
    (SONY_NETWORKS, Owner::PartyHost),
    (MICROSOFT_NETWORKS, Owner::PartyHost),
];

#[must_use]
pub fn owner(location: &Location) -> Owner {
    location
        .network
        .as_ref()
        .and_then(|network| {
            COMPANIES
                .iter()
                .find(|(networks, _)| networks.contains(&network.number.number()))
        })
        .map_or(Owner::Unlisted, |(_, owner)| *owner)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub stretch: u32,
    pub time: u64,
    pub direction: Direction,
    pub bytes: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Series {
    pub address: IpAddr,
    pub location: Location,
    pub owner: Owner,
    pub packets: Vec<Packet>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Spread {
    pub count: usize,
    pub minimum: u64,
    pub lower_quartile: u64,
    pub median: u64,
    pub upper_quartile: u64,
    pub maximum: u64,
}

impl Spread {
    #[must_use]
    pub fn of(mut values: Vec<u64>) -> Option<Self> {
        values.sort_unstable();
        let rank = |numerator: usize| {
            let index = (values.len() * numerator).div_ceil(4).saturating_sub(1);
            values.get(index).copied()
        };
        Some(Self {
            count: values.len(),
            minimum: *values.first()?,
            lower_quartile: rank(1)?,
            median: rank(2)?,
            upper_quartile: rank(3)?,
            maximum: *values.last()?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    Ended,
    Cut,
    Unended,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub name: String,
    pub first: Option<u64>,
    pub last: Option<u64>,
    pub observed: u64,
    pub runs: Vec<RunNumber>,
    pub statistics: Vec<RunStatistics>,
    pub notes: Vec<(u64, String)>,
    pub ending: Ending,
    pub packets: u64,
    pub series: Vec<Series>,
}

#[must_use]
pub fn microseconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_micros()).unwrap_or(u64::MAX)
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stretching {
    Before,
    Open { since: u64, number: u32 },
    Closed { number: u32 },
}

impl Stretching {
    fn number(self) -> u32 {
        match self {
            Self::Before => 0,
            Self::Open { number, .. } | Self::Closed { number } => number,
        }
    }

    fn close(&mut self, time: u64) -> Option<u64> {
        let Self::Open { since, number } = *self else {
            return None;
        };
        *self = Self::Closed {
            number: number.saturating_add(1),
        };
        Some(time.saturating_sub(since))
    }

    fn open(&mut self, time: u64) -> Option<u64> {
        let closed = self.close(time);
        let number = self.number().saturating_add(1);
        *self = Self::Open {
            since: time,
            number,
        };
        closed
    }
}

struct Tally<'locate> {
    facts: Facts,
    index: HashMap<IpAddr, usize>,
    stretching: Stretching,
    runs: Runs,
    locate: &'locate dyn Fn(IpAddr) -> Location,
}

impl Tally<'_> {
    fn add(&mut self, entry: Entry) -> Result<(), ReadError> {
        let lifecycle = self.runs.track(&entry)?;
        let time = microseconds(entry.time());
        self.facts.first = Some(self.facts.first.map_or(time, |first| first.min(time)));
        self.facts.last = Some(self.facts.last.map_or(time, |last| last.max(time)));
        match lifecycle {
            Some(RunLifecycle::Started | RunLifecycle::Resumed) => {
                let closed = self.stretching.open(time);
                self.close(closed);
            }
            Some(RunLifecycle::Paused | RunLifecycle::Closed) => {
                let closed = self.stretching.close(time);
                self.close(closed);
            }
            None => {}
        }
        match entry {
            Entry::Started { opening, .. } | Entry::Resumed { opening, .. } => {
                self.facts.runs.push(opening.run);
            }
            Entry::Datagram(datagram) => self.datagram(&datagram),
            Entry::Note { note, .. } => self.facts.notes.push((time, note.to_string())),
            Entry::Statistics { statistics, .. } => self.facts.statistics.push(statistics),
            Entry::Paused { .. } | Entry::Closed { .. } | Entry::Ended { .. } => {}
        }
        Ok(())
    }

    fn close(&mut self, closed: Option<u64>) {
        if let Some(closed) = closed {
            self.facts.observed = self.facts.observed.saturating_add(closed);
        }
    }

    fn datagram(&mut self, datagram: &Datagram) {
        self.facts.packets += 1;
        let series = &mut self.facts.series;
        let locate = self.locate;
        let index = *self.index.entry(datagram.remote).or_insert_with(|| {
            let location = locate(datagram.remote);
            series.push(Series {
                address: datagram.remote,
                owner: owner(&location),
                location,
                packets: Vec::new(),
            });
            series.len() - 1
        });
        if let Some(series) = series.get_mut(index) {
            series.packets.push(Packet {
                stretch: self.stretching.number(),
                time: microseconds(datagram.time),
                direction: datagram.direction,
                bytes: datagram.bytes,
            });
        }
    }
}

pub fn gather(
    input: impl BufRead,
    name: &str,
    locate: &dyn Fn(IpAddr) -> Location,
) -> Result<Facts, ReadError> {
    let mut tally = Tally {
        facts: Facts {
            name: name.to_owned(),
            first: None,
            last: None,
            observed: 0,
            runs: Vec::new(),
            statistics: Vec::new(),
            notes: Vec::new(),
            ending: Ending::Unended,
            packets: 0,
            series: Vec::new(),
        },
        index: HashMap::new(),
        stretching: Stretching::Before,
        runs: Runs::new(),
        locate,
    };
    for entry in entries(input) {
        match entry {
            Ok(entry) => {
                tally.facts.ending = if matches!(entry, Entry::Ended { .. }) {
                    Ending::Ended
                } else {
                    Ending::Unended
                };
                tally.add(entry)?;
            }
            Err(ReadError::Cut { .. }) => tally.facts.ending = Ending::Cut,
            Err(error) => return Err(error),
        }
    }
    let last = tally.facts.last.unwrap_or_default();
    let closed = tally.stretching.close(last);
    tally.close(closed);
    for series in &mut tally.facts.series {
        series
            .packets
            .sort_by_key(|packet| (packet.stretch, packet.time));
    }
    Ok(tally.facts)
}

#[must_use]
pub fn gaps(packets: &[Packet], is_counted: impl Fn(&Packet) -> bool) -> Vec<(u64, u64)> {
    let mut counted = packets.iter().filter(|packet| is_counted(packet));
    let mut gaps = Vec::new();
    if let Some(mut previous) = counted.next() {
        for packet in counted {
            if packet.stretch == previous.stretch {
                gaps.push((previous.time, packet.time));
            }
            previous = packet;
        }
    }
    gaps
}

impl Facts {
    #[must_use]
    pub fn render(&self) -> String {
        let start = self.first.unwrap_or_default();
        let since = |time: u64| Microseconds::of(time.saturating_sub(start));
        let mut text = String::new();
        let _ = writeln!(text, "# Recording {}\n\n## Recording\n", self.name);
        let _ = writeln!(
            text,
            "- Observed for {} s, in {} runs, {} packets, {}",
            Microseconds::of(self.observed),
            self.runs.len(),
            self.packets,
            match self.ending {
                Ending::Ended => "ended",
                Ending::Cut => "cut short, its last line left out",
                Ending::Unended => "stopped without its end line",
            }
        );
        let _ = writeln!(
            text,
            "- Every time below is in seconds since the first entry"
        );
        let last_of_each_run = self
            .statistics
            .iter()
            .enumerate()
            .filter(|(index, statistics)| {
                self.statistics
                    .get(index + 1)
                    .is_none_or(|next| next.run != statistics.run)
            });
        for (_, statistics) in last_of_each_run {
            let _ = writeln!(
                text,
                "- Kernel, run {}: {} packets received, {} dropped",
                statistics.run, statistics.statistics.received, statistics.statistics.dropped
            );
        }
        let _ = writeln!(text, "\n## Notes\n");
        for (time, note) in &self.notes {
            let _ = writeln!(text, "- {} s {note}", since(*time));
        }
        let _ = writeln!(text, "\n## Peers");
        for (number, series) in self.series.iter().enumerate() {
            render_peer(&mut text, number + 1, series, start);
        }
        text
    }
}

fn render_peer(text: &mut String, number: usize, series: &Series, start: u64) {
    let since = |time: u64| Microseconds::of(time.saturating_sub(start));
    let network = series.location.network.as_ref().map_or_else(
        || "unknown network".to_owned(),
        |network| format!("{} ({})", network.name, network.number),
    );
    let country = series
        .location
        .country
        .as_ref()
        .map_or("unknown country", |country| country.code.as_str());
    let _ = writeln!(
        text,
        "\n### Peer {}: {}, {country}, {network}, {:?}\n",
        number, series.address, series.owner
    );
    if let (Some(first), Some(last)) = (series.packets.first(), series.packets.last()) {
        let _ = writeln!(
            text,
            "- First packet {} s, last {} s",
            since(first.time),
            since(last.time)
        );
    }
    for direction in [Direction::Sent, Direction::Received] {
        let packets = series
            .packets
            .iter()
            .filter(|packet| packet.direction == direction);
        let sizes: Vec<u64> = packets.map(|packet| u64::from(packet.bytes)).collect();
        let gaps = gaps(&series.packets, |packet| packet.direction == direction)
            .iter()
            .map(|(from, to)| to.saturating_sub(*from))
            .collect();
        let _ = writeln!(
            text,
            "- {direction:?}: {} packets, {} bytes; sizes {}; gaps {}",
            sizes.len(),
            sizes.iter().sum::<u64>(),
            Spread::of(sizes).map_or_else(|| "none".to_owned(), |spread| spread.to_string()),
            Spread::of(gaps).map_or_else(
                || "none".to_owned(),
                |spread| {
                    format!(
                        "{} s",
                        [
                            spread.minimum,
                            spread.lower_quartile,
                            spread.median,
                            spread.upper_quartile,
                            spread.maximum
                        ]
                        .map(|gap| Microseconds::of(gap).to_string())
                        .join(", ")
                    )
                }
            )
        );
    }
}

impl fmt::Display for Spread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}, {}, {}, {}, {} bytes",
            self.minimum, self.lower_quartile, self.median, self.upper_quartile, self.maximum
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{Ending, Facts, Owner, Packet, Spread, Stretching, gaps, gather, owner};
    use crate::capture::Statistics;
    use crate::capturing::RunNumber;
    use crate::datagram::Direction;
    use crate::location::{AsNumber, Location, NetworkName};
    use crate::recording::RunStatistics;

    pub(crate) const PLAYER: Ipv4Addr = Ipv4Addr::new(81, 12, 40, 7);
    pub(crate) const RELAY: Ipv4Addr = Ipv4Addr::new(185, 56, 65, 1);
    pub(crate) const VOICE: Ipv4Addr = Ipv4Addr::new(100, 42, 96, 9);

    pub(crate) fn locate(address: IpAddr) -> Location {
        let IpAddr::V4(address) = address else {
            return Location::default();
        };
        Location {
            country: None,
            network: match address {
                RELAY => Some(NetworkName {
                    number: AsNumber(46_555),
                    name: "Rockstar Games".to_owned(),
                }),
                VOICE => Some(NetworkName {
                    number: AsNumber(33_353),
                    name: "Sony Interactive Entertainment".to_owned(),
                }),
                _ => None,
            },
        }
    }

    pub(crate) fn line(milliseconds: u64, rest: &str) -> String {
        format!(
            "{}.{:06} {rest}\n",
            1_793_999_000 + milliseconds / 1000,
            milliseconds % 1000 * 1000
        )
    }

    pub(crate) fn packet(
        milliseconds: u64,
        direction: &str,
        remote: Ipv4Addr,
        bytes: u16,
    ) -> String {
        line(
            milliseconds,
            &format!(
                "{direction} {}:6672 {remote}:6672 {bytes} -",
                crate::test_support::CONSOLE
            ),
        )
    }

    pub(crate) fn ipv6_packet(
        milliseconds: u64,
        direction: &str,
        remote: &str,
        bytes: u16,
    ) -> String {
        line(
            milliseconds,
            &format!("{direction} 192.168.137.23:6672 [{remote}]:6672 {bytes} -"),
        )
    }

    pub(crate) fn recording(lines: &[String]) -> String {
        format!("{}\n{}", crate::recording::first_line(), lines.concat())
    }

    pub(crate) fn facts(text: &str) -> Facts {
        gather(text.as_bytes(), "test.recording", &locate).expect("a recording")
    }

    const STARTED: &str = "started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}";

    #[test]
    fn numbers_each_stretch_once_and_closes_it_once() {
        let mut stretching = Stretching::Before;
        assert_eq!(stretching.number(), 0);
        assert_eq!(stretching.close(10), None);
        assert_eq!(stretching.number(), 0);
        assert_eq!(stretching.open(10), None);
        assert_eq!(stretching.number(), 1);
        assert_eq!(stretching.open(20), Some(10));
        assert_eq!(stretching.number(), 3);
        assert_eq!(stretching.close(25), Some(5));
        assert_eq!(stretching.number(), 4);
        assert_eq!(stretching.close(30), None);
    }

    #[test]
    fn keeps_an_ipv6_peer_with_an_unknown_location() {
        let text = recording(&[
            line(0, STARTED),
            ipv6_packet(1_000, "sent", "2606:4700:4700::1111", 100),
        ]);
        let facts = facts(&text);
        assert_eq!(facts.packets, 1);
        let series = facts.series.first().expect("the IPv6 peer");
        assert_eq!(
            series.address,
            IpAddr::V6("2606:4700:4700::1111".parse().expect("an address"))
        );
        assert_eq!(series.location, Location::default());
    }

    #[test]
    fn gathers_each_peers_packets_in_time_order_within_each_stretch() {
        let text = recording(&[
            line(0, STARTED),
            packet(1500, "received", PLAYER, 120),
            packet(1000, "sent", PLAYER, 100),
            packet(2000, "sent", RELAY, 60),
            line(3000, "note playing"),
            line(4000, "statistics 1 530 2"),
            line(5000, "paused 1"),
            line(9000, "resumed 2 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}"),
            packet(9500, "received", PLAYER, 130),
            line(10000, "closed 2"),
            line(10000, "ended"),
        ]);
        let facts = facts(&text);
        assert_eq!(facts.observed, 6_000_000);
        assert_eq!(facts.runs, [RunNumber::of(1), RunNumber::of(2)]);
        assert_eq!(facts.packets, 4);
        assert_eq!(facts.ending, Ending::Ended);
        assert_eq!(facts.notes, [(1_793_999_003_000_000, "playing".to_owned())]);
        assert_eq!(
            facts.statistics,
            [RunStatistics {
                run: RunNumber::of(1),
                statistics: Statistics {
                    received: 530,
                    dropped: 2
                },
            }]
        );
        let addresses: Vec<_> = facts
            .series
            .iter()
            .map(|series| (series.address, series.owner))
            .collect();
        assert_eq!(
            addresses,
            [
                (IpAddr::V4(PLAYER), Owner::Unlisted),
                (IpAddr::V4(RELAY), Owner::Company)
            ]
        );
        let player: Vec<_> = facts
            .series
            .first()
            .expect("the player")
            .packets
            .iter()
            .map(|packet| {
                (
                    packet.stretch,
                    packet.time - 1_793_999_000_000_000,
                    packet.bytes,
                )
            })
            .collect();
        assert_eq!(
            player,
            [
                (1, 1_000_000, 100),
                (1, 1_500_000, 120),
                (3, 9_500_000, 130)
            ]
        );
    }

    #[test]
    fn refuses_a_recording_whose_run_line_names_another_run() {
        let text = recording(&[line(0, STARTED), line(1000, "closed 2")]);
        assert_eq!(
            gather(text.as_bytes(), "test.recording", &locate),
            Err(crate::recording::ReadError::Run {
                named: RunNumber::of(2),
                open: Some(RunNumber::of(1))
            })
        );
    }

    #[test]
    fn says_how_a_recording_ended() {
        let started = line(0, STARTED);
        let cut = format!(
            "{}1793999001.000000 sent",
            recording(std::slice::from_ref(&started))
        );
        assert_eq!(facts(&cut).ending, Ending::Cut);
        assert_eq!(facts(&cut).observed, 0);
        let unended = recording(&[started, packet(2000, "sent", PLAYER, 48)]);
        assert_eq!(facts(&unended).ending, Ending::Unended);
        assert_eq!(facts(&unended).observed, 2_000_000);
        assert_eq!(facts(&recording(&[])).first, None);
        assert_eq!(
            gather("sniffer-recording 3\n".as_bytes(), "x", &locate),
            Err(crate::recording::ReadError::Newer { found: 3, known: 2 })
        );
    }

    #[test]
    fn summarizes_by_the_nearest_rank_five_numbers() {
        assert_eq!(
            Spread::of(vec![8, 1, 7, 2, 6, 3, 5, 4]),
            Some(Spread {
                count: 8,
                minimum: 1,
                lower_quartile: 2,
                median: 4,
                upper_quartile: 6,
                maximum: 8
            })
        );
        assert_eq!(
            Spread::of(vec![5]).map(|spread| (spread.lower_quartile, spread.upper_quartile)),
            Some((5, 5))
        );
        assert_eq!(Spread::of(Vec::new()), None);
    }

    #[test]
    fn sorts_rockstar_sony_and_microsoft_networks() {
        let owned = |number: u32| {
            owner(&Location {
                country: None,
                network: Some(NetworkName {
                    number: AsNumber(number),
                    name: String::new(),
                }),
            })
        };
        assert_eq!(
            [46_555, 202_021, 33_353, 25_562, 8075, 8068, 5089].map(owned),
            [
                Owner::Company,
                Owner::Company,
                Owner::PartyHost,
                Owner::PartyHost,
                Owner::PartyHost,
                Owner::Unlisted,
                Owner::Unlisted
            ]
        );
        assert_eq!(owner(&Location::default()), Owner::Unlisted);
    }

    #[test]
    fn measures_no_gap_across_a_pause() {
        let at = |stretch, time| Packet {
            stretch,
            time,
            direction: Direction::Received,
            bytes: 48,
        };
        assert_eq!(
            gaps(&[at(0, 1), at(0, 4), at(1, 90), at(1, 95)], |_| true),
            [(1, 4), (90, 95)]
        );
        assert_eq!(gaps(&[], |_| true), []);
    }

    #[test]
    fn reports_the_recording_its_notes_and_each_peer() {
        let text = recording(&[
            line(0, STARTED),
            packet(1000, "sent", PLAYER, 100),
            packet(1500, "received", PLAYER, 120),
            packet(2000, "received", PLAYER, 140),
            line(3000, "note playing"),
            line(3500, "statistics 1 500 0"),
            line(4000, "statistics 1 530 2"),
            line(5000, "closed 1"),
            line(5000, "ended"),
        ]);
        let report = facts(&text).render();
        for expected in [
            "# Recording test.recording\n",
            "- Observed for 5.000000 s, in 1 runs, 3 packets, ended\n",
            "- Kernel, run 1: 530 packets received, 2 dropped\n",
            "- 3.000000 s playing\n",
            "### Peer 1: 81.12.40.7, unknown country, unknown network, Unlisted\n",
            "- First packet 1.000000 s, last 2.000000 s\n",
            "- Sent: 1 packets, 100 bytes; sizes 100, 100, 100, 100, 100 bytes; gaps none\n",
            "- Received: 2 packets, 260 bytes; sizes 120, 120, 120, 140, 140 bytes; gaps 0.500000, 0.500000, 0.500000, 0.500000, 0.500000 s\n",
        ] {
            assert!(report.contains(expected), "{expected}\n{report}");
        }
        assert!(!report.contains("500 packets received"), "{report}");
    }

    #[test]
    fn survives_times_at_the_end_of_the_clock() {
        use std::fmt::Write as _;

        let mut text = format!("{}\n", crate::recording::first_line());
        for run in 1..=40 {
            let _ = write!(
                text,
                "0.000000 resumed {run} this-pc 192.168.1.0/24 {{8EAF1B11}}\n500000000000.000000 paused {run}\n"
            );
        }
        assert_eq!(facts(&text).observed, u64::MAX);
    }

    #[test]
    fn calls_a_recording_ended_only_when_its_last_entry_is_the_end() {
        let text = recording(&[
            line(0, STARTED),
            line(1000, "ended"),
            line(2000, "resumed 2 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}"),
            packet(3000, "received", PLAYER, 48),
        ]);
        assert_eq!(facts(&text).ending, Ending::Unended);
    }

    #[test]
    fn measures_no_gap_from_a_packet_before_the_capture_started() {
        let text = recording(&[
            packet(0, "received", PLAYER, 48),
            line(10_000, STARTED),
            packet(11_000, "received", PLAYER, 48),
            line(12_000, "ended"),
        ]);
        let report = facts(&text).render();
        assert!(
            report.contains(
                "- Received: 2 packets, 96 bytes; sizes 48, 48, 48, 48, 48 bytes; gaps none\n"
            ),
            "{report}"
        );
        assert!(report.contains("- Sent: 0 packets, 0 bytes; sizes none; gaps none\n"));
    }

    #[test]
    fn reports_how_the_recording_ended_and_each_peers_network() {
        let started = line(0, STARTED);
        let peers = [
            packet(1000, "sent", RELAY, 48),
            packet(1500, "sent", VOICE, 48),
        ];
        let unended = recording(&[started.clone(), peers[0].clone(), peers[1].clone()]);
        let report = facts(&unended).render();
        assert!(
            report.contains(", 2 packets, stopped without its end line\n"),
            "{report}"
        );
        assert!(report.contains(
            "### Peer 1: 185.56.65.1, unknown country, Rockstar Games (AS46555), Company\n"
        ));
        assert!(report.contains("### Peer 2: 100.42.96.9, unknown country, Sony Interactive Entertainment (AS33353), PartyHost\n"));
        let cut = format!("{unended}1793999002.000000 sent");
        assert!(
            facts(&cut)
                .render()
                .contains(", 2 packets, cut short, its last line left out\n")
        );
    }
}
