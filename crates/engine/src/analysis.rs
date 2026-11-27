mod lobbies;
pub mod numbers;
mod owners;

#[cfg(test)]
pub(crate) mod tests;

pub use lobbies::{LobbyStretch, TypedCount, lobbies};
pub use owners::{NetworkOwners, owner};

use std::collections::{BTreeMap, HashMap};
use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::VariantArray as _;
use crate::capturing::RunNumber;
use crate::datagram::{Datagram, Direction, Fragmentation, Header, Ports, Syn};
use crate::location::Location;
use crate::recording::{Entry, ReadError, RunLifecycle, RunStatistics, Runs, entries};
use crate::session::{GamePorts, Owner, is_company};
use crate::time::microseconds_since_epoch;

const QUARTERS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub run: u32,
    pub time: u64,
    pub direction: Direction,
    pub bytes: u16,
    pub ports: Ports,
    pub header: Option<Header>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Series {
    pub address: IpAddr,
    pub location: Location,
    pub owner: Owner,
    pub packets: Vec<Packet>,
    pub syns: Vec<u64>,
    pub is_on_game_port: bool,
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
    pub(crate) fn of(mut values: Vec<u64>) -> Option<Self> {
        values.sort_unstable();
        let rank = |numerator: usize| {
            let index = values
                .len()
                .saturating_mul(numerator)
                .div_ceil(QUARTERS)
                .saturating_sub(1);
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OneWay {
    pub packets: usize,
    pub bytes: u64,
    pub sizes: Option<Spread>,
    pub gaps: Option<Spread>,
}

pub type Counted<Value> = BTreeMap<Value, u64>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FragmentationCounts {
    pub forbidden: u64,
    pub allowed: u64,
    pub zero_identification: u64,
    pub nonzero_identification: u64,
}

impl FragmentationCounts {
    fn add(&mut self, fragmentation: Fragmentation) {
        let flag = if fragmentation.is_forbidden {
            &mut self.forbidden
        } else {
            &mut self.allowed
        };
        *flag = flag.saturating_add(1);
        let identification = if fragmentation.has_zero_identification {
            &mut self.zero_identification
        } else {
            &mut self.nonzero_identification
        };
        *identification = identification.saturating_add(1);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub lengths: Counted<u16>,
    pub source_ports: Counted<u16>,
    pub destination_ports: Counted<u16>,
    pub hop_limits: Counted<u8>,
    pub differentiated_services: Counted<u8>,
    pub congestion: Counted<u8>,
    pub fragmentation: FragmentationCounts,
    pub with_header: u64,
    pub without_header: u64,
}

impl Series {
    #[must_use]
    pub fn counts(&self, direction: Direction) -> Counts {
        let mut counts = Counts::default();
        for packet in self
            .packets
            .iter()
            .filter(|packet| packet.direction == direction)
        {
            count(&mut counts.lengths, packet.bytes);
            count(
                &mut counts.source_ports,
                direction.pick(packet.ports.local, packet.ports.remote),
            );
            count(
                &mut counts.destination_ports,
                direction.pick(packet.ports.remote, packet.ports.local),
            );
            match packet.header {
                Some(header) => {
                    counts.with_header = counts.with_header.saturating_add(1);
                    count(&mut counts.hop_limits, header.hop_limit);
                    count(
                        &mut counts.differentiated_services,
                        header.differentiated_services,
                    );
                    count(&mut counts.congestion, header.congestion);
                    if let Some(fragmentation) = header.fragmentation {
                        counts.fragmentation.add(fragmentation);
                    }
                }
                None => counts.without_header = counts.without_header.saturating_add(1),
            }
        }
        counts
    }

    #[must_use]
    pub fn one_way(&self, direction: Direction) -> OneWay {
        let sizes: Vec<u64> = self
            .packets
            .iter()
            .filter(|packet| packet.direction == direction)
            .map(|packet| u64::from(packet.bytes))
            .collect();
        let gaps = gaps(&self.packets, |packet| packet.direction == direction)
            .iter()
            .map(|(from, to)| to.saturating_sub(*from))
            .collect();
        OneWay {
            packets: sizes.len(),
            bytes: sizes.iter().sum(),
            sizes: Spread::of(sizes),
            gaps: Spread::of(gaps),
        }
    }

    fn is_player(&self) -> bool {
        !self.is_company() && self.is_two_way()
    }

    fn is_company(&self) -> bool {
        is_company(self.owner, self.is_on_game_port)
    }

    fn is_two_way(&self) -> bool {
        Direction::VARIANTS.iter().all(|direction| {
            self.packets
                .iter()
                .any(|packet| packet.direction == *direction)
        })
    }

    fn uses_game_port(&self, game_ports: &GamePorts) -> bool {
        self.packets
            .iter()
            .any(|packet| game_ports.is_heard_on(self.owner, packet.direction, packet.ports))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingName(Option<String>);

impl RecordingName {
    #[must_use]
    pub fn parse(name: &str) -> Self {
        let has_ipv4 = name
            .split(|character: char| !(character.is_ascii_digit() || character == '.'))
            .any(|part| part.trim_matches('.').parse::<Ipv4Addr>().is_ok());
        let has_ipv6 = name
            .split(|character: char| {
                !(character.is_ascii_hexdigit() || character == ':' || character == '.')
            })
            .any(|part| part.trim_matches('.').parse::<Ipv6Addr>().is_ok());
        let is_safe =
            !(has_ipv4 || has_ipv6 || name.chars().any(char::is_control) || name.trim().is_empty());
        Self(is_safe.then(|| name.to_owned()))
    }

    #[must_use]
    pub fn text(&self) -> Option<&str> {
        self.0.as_deref()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pause {
    pub start: u64,
    pub length: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub first: u64,
    pub last: u64,
}

impl Extent {
    fn reaching(extent: Option<Self>, time: u64) -> Self {
        extent.map_or(
            Self {
                first: time,
                last: time,
            },
            |known| Self {
                first: known.first.min(time),
                last: known.last.max(time),
            },
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub name: RecordingName,
    pub extent: Option<Extent>,
    pub observed: u64,
    pub runs: Vec<RunNumber>,
    pub pauses: Vec<Pause>,
    pub statistics: Vec<RunStatistics>,
    pub notes: Vec<(u64, String)>,
    pub ending: Ending,
    pub can_hold_syns: bool,
    pub packets: u64,
    pub series: Vec<Series>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunCounter {
    Before,
    Open { since: u64, number: u32 },
    Closed { number: u32 },
}

impl RunCounter {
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
    run_counter: RunCounter,
    paused_since: Option<u64>,
    runs: Runs,
    locate: &'locate dyn Fn(IpAddr) -> Location,
}

impl<'locate> Tally<'locate> {
    fn new(name: &str, locate: &'locate dyn Fn(IpAddr) -> Location) -> Self {
        Self {
            facts: Facts {
                name: RecordingName::parse(name),
                extent: None,
                observed: 0,
                runs: Vec::new(),
                pauses: Vec::new(),
                statistics: Vec::new(),
                notes: Vec::new(),
                ending: Ending::Unended,
                can_hold_syns: false,
                packets: 0,
                series: Vec::new(),
            },
            index: HashMap::new(),
            run_counter: RunCounter::Before,
            paused_since: None,
            runs: Runs::new(),
            locate,
        }
    }

    fn finish(mut self) -> Facts {
        if let Some(extent) = self.facts.extent {
            self.close_run(extent.last);
        }
        for series in &mut self.facts.series {
            series
                .packets
                .sort_by_key(|packet| (packet.run, packet.time));
            series.syns.sort_unstable();
        }
        let game_ports = game_ports(&self.facts.series);
        for series in &mut self.facts.series {
            series.is_on_game_port = series.uses_game_port(&game_ports);
        }
        self.facts
    }

    fn add(&mut self, entry: Entry) -> Result<(), ReadError> {
        let lifecycle = self.runs.track(&entry)?;
        let time = microseconds_since_epoch(entry.time());
        self.facts.extent = Some(Extent::reaching(self.facts.extent, time));
        match lifecycle {
            Some(RunLifecycle::Started) => {
                self.paused_since = None;
                self.open_run(time);
            }
            Some(RunLifecycle::Resumed) => {
                if let Some(start) = self.paused_since.take() {
                    self.facts.pauses.push(Pause {
                        start,
                        length: time.saturating_sub(start),
                    });
                }
                self.open_run(time);
            }
            Some(RunLifecycle::Paused) => {
                self.paused_since = Some(time);
                self.close_run(time);
            }
            Some(RunLifecycle::Closed) => {
                self.paused_since = None;
                self.close_run(time);
            }
            None => {}
        }
        match entry {
            Entry::Started { opening, .. } | Entry::Resumed { opening, .. } => {
                self.facts.runs.push(opening.run);
            }
            Entry::Datagram(datagram) => self.datagram(&datagram),
            Entry::Syn(syn) => self.syn(&syn),
            Entry::Note { note, .. } => self.facts.notes.push((time, note.to_string())),
            Entry::Statistics { statistics, .. } => self.facts.statistics.push(statistics),
            Entry::Paused { .. } | Entry::Closed { .. } | Entry::Ended { .. } => {}
        }
        Ok(())
    }

    fn open_run(&mut self, time: u64) {
        let closed = self.run_counter.open(time);
        self.observe(closed);
    }

    fn close_run(&mut self, time: u64) {
        let closed = self.run_counter.close(time);
        self.observe(closed);
    }

    fn observe(&mut self, closed: Option<u64>) {
        if let Some(closed_total) = closed {
            self.facts.observed = self.facts.observed.saturating_add(closed_total);
        }
    }

    fn series_of(&mut self, address: IpAddr) -> Option<&mut Series> {
        let series = &mut self.facts.series;
        let locate = self.locate;
        let index = *self.index.entry(address).or_insert_with(|| {
            let location = locate(address);
            series.push(Series {
                address,
                owner: owner(&location),
                location,
                packets: Vec::new(),
                syns: Vec::new(),
                is_on_game_port: false,
            });
            series.len().saturating_sub(1)
        });
        series.get_mut(index)
    }

    fn datagram(&mut self, datagram: &Datagram) {
        self.facts.packets = self.facts.packets.saturating_add(1);
        let run = self.run_counter.number();
        if let Some(series) = self.series_of(datagram.remote) {
            series.packets.push(Packet {
                run,
                time: microseconds_since_epoch(datagram.time),
                direction: datagram.direction,
                bytes: datagram.bytes,
                ports: datagram.ports,
                header: datagram.header,
            });
        }
    }

    fn syn(&mut self, syn: &Syn) {
        if let Some(series) = self.series_of(syn.remote) {
            series.syns.push(microseconds_since_epoch(syn.time));
        }
    }
}

fn count<Value>(counted: &mut Counted<Value>, value: Value)
where
    Value: Ord,
{
    let times = counted.entry(value).or_insert(0);
    *times = times.saturating_add(1);
}

pub fn gather(
    input: impl BufRead,
    name: &str,
    locate: &dyn Fn(IpAddr) -> Location,
) -> Result<Facts, ReadError> {
    let mut tally = Tally::new(name, locate);
    let mut entries = entries(input);
    for entry in entries.by_ref() {
        match entry {
            Ok(read_entry) => {
                tally.facts.ending = if matches!(read_entry, Entry::Ended { .. }) {
                    Ending::Ended
                } else {
                    Ending::Unended
                };
                tally.add(read_entry)?;
            }
            Err(ReadError::Cut { .. }) => tally.facts.ending = Ending::Cut,
            Err(error) => return Err(error),
        }
    }
    tally.facts.can_hold_syns = entries.can_hold_syns();
    Ok(tally.finish())
}

fn game_ports(all_series: &[Series]) -> GamePorts {
    let mut game_ports = GamePorts::default();
    for series in all_series {
        let is_two_way = series.is_two_way();
        for packet in &series.packets {
            game_ports.learn(series.owner, is_two_way, packet.ports);
        }
    }
    game_ports
}

#[must_use]
fn gaps(packets: &[Packet], is_counted: impl Fn(&Packet) -> bool) -> Vec<(u64, u64)> {
    let mut counted = packets.iter().filter(|packet| is_counted(packet));
    let mut gaps = Vec::new();
    if let Some(mut previous) = counted.next() {
        for packet in counted {
            if packet.run == previous.run {
                gaps.push((previous.time, packet.time));
            }
            previous = packet;
        }
    }
    gaps
}
