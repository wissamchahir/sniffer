use std::fmt;
use std::io::{BufRead, Read};
use std::net::SocketAddr;
use std::str;
use std::time::SystemTime;

use etherparse::{IpDscp, IpEcn};

use crate::adapter::{AdapterId, Origin};
use crate::block::AddressBlock;
use crate::capture::Statistics;
use crate::capturing::RunNumber;
use crate::datagram::{AddressReading, Datagram, Direction, Fragmentation, Header, Ports, Syn};
use crate::message::Message;
use crate::microseconds::Microseconds;

const TITLE: &str = "sniffer-recording";

pub const LONGEST_LINE: usize = 16_384;
const LONGEST_NOTE: usize = LONGEST_LINE - 33;

#[must_use]
pub fn first_line() -> String {
    format!("{TITLE} {}", Layout::NUMBER)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keyword {
    Started,
    Resumed,
    Paused,
    Closed,
    Sent,
    Received,
    Syn,
    Note,
    Statistics,
    Ended,
}

impl Keyword {
    const ALL: [Self; 10] = [
        Self::Started,
        Self::Resumed,
        Self::Paused,
        Self::Closed,
        Self::Sent,
        Self::Received,
        Self::Syn,
        Self::Note,
        Self::Statistics,
        Self::Ended,
    ];

    const fn word<'word>(self) -> &'word str {
        match self {
            Self::Started => "started",
            Self::Resumed => "resumed",
            Self::Paused => "paused",
            Self::Closed => "closed",
            Self::Sent => "sent",
            Self::Received => "received",
            Self::Syn => "syn",
            Self::Note => "note",
            Self::Statistics => "statistics",
            Self::Ended => "ended",
        }
    }

    fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|keyword| keyword.word() == word)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout {
    One,
    Two,
    Three,
    Four,
}

impl Layout {
    const NEWEST: Self = Self::Four;
    const NUMBER: u64 = 4;

    fn of(number: u64) -> Option<Self> {
        match number {
            1 => Some(Self::One),
            2 => Some(Self::Two),
            3 => Some(Self::Three),
            4 => Some(Self::Four),
            _ => None,
        }
    }

    fn has_ipv6(self) -> bool {
        matches!(self, Self::Three | Self::Four)
    }

    fn has_syn(self) -> bool {
        matches!(self, Self::Four)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    Home,
    Joining,
    Playing,
    Idle,
    PartyOn,
    PartyOff,
}

impl Marker {
    pub const ALL: [Self; 6] = [
        Self::Home,
        Self::Joining,
        Self::Playing,
        Self::Idle,
        Self::PartyOn,
        Self::PartyOff,
    ];

    #[must_use]
    pub const fn word<'word>(self) -> &'word str {
        match self {
            Self::Home => "home",
            Self::Joining => "joining",
            Self::Playing => "playing",
            Self::Idle => "idle",
            Self::PartyOn => "party on",
            Self::PartyOff => "party off",
        }
    }

    #[must_use]
    pub fn named(note: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|marker| marker.word() == note)
    }
}

pub const MARKERS: [&str; 6] = [
    Marker::Home.word(),
    Marker::Joining.word(),
    Marker::Playing.word(),
    Marker::Idle.word(),
    Marker::PartyOn.word(),
    Marker::PartyOff.word(),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note(String);

impl Note {
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let line = one_line(text);
        let line = line.trim();
        (!line.is_empty()).then(|| Self(cut(line, LONGEST_NOTE).to_owned()))
    }
}

fn cut(text: &str, longest: usize) -> &str {
    if text.len() <= longest {
        return text;
    }
    let mut end = longest;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.split_at_checked(end).map_or("", |(start, _)| start)
}

impl fmt::Display for Note {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub run: RunNumber,
    pub origin: Origin,
    pub network: AddressBlock,
    pub adapter: AdapterId,
}

impl fmt::Display for Opening {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {} {} {}",
            self.run,
            self.origin.word(),
            self.network,
            one_line(&self.adapter.to_string())
        )
    }
}

fn one_line(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() || character.is_whitespace() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunStatistics {
    pub run: RunNumber,
    pub statistics: Statistics,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Started {
        time: SystemTime,
        opening: Opening,
    },
    Resumed {
        time: SystemTime,
        opening: Opening,
    },
    Paused {
        time: SystemTime,
        run: RunNumber,
    },
    Closed {
        time: SystemTime,
        run: RunNumber,
    },
    Datagram(Datagram),
    Syn(Syn),
    Note {
        time: SystemTime,
        note: Note,
    },
    Statistics {
        time: SystemTime,
        statistics: RunStatistics,
    },
    Ended {
        time: SystemTime,
    },
}

struct Time(SystemTime);

impl fmt::Display for Time {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let since = self
            .0
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        write!(
            formatter,
            "{}",
            Microseconds::of(u64::try_from(since.as_micros()).unwrap_or(u64::MAX))
        )
    }
}

impl Entry {
    #[must_use]
    pub fn time(&self) -> SystemTime {
        match self {
            Self::Started { time, .. }
            | Self::Resumed { time, .. }
            | Self::Paused { time, .. }
            | Self::Closed { time, .. }
            | Self::Note { time, .. }
            | Self::Statistics { time, .. }
            | Self::Ended { time } => *time,
            Self::Datagram(datagram) => datagram.time,
            Self::Syn(syn) => syn.time,
        }
    }

    fn write(&self, formatter: &mut fmt::Formatter<'_>, layout: Layout) -> fmt::Result {
        let keyword = self.keyword().word();
        match self {
            Self::Started { time, opening } | Self::Resumed { time, opening } => {
                write!(formatter, "{} {keyword} {opening}", Time(*time))
            }
            Self::Paused { time, run } | Self::Closed { time, run } => {
                write!(formatter, "{} {keyword} {run}", Time(*time))
            }
            Self::Datagram(datagram) => {
                let (local, remote) = (
                    SocketAddr::new(datagram.local, datagram.ports.local),
                    SocketAddr::new(datagram.remote, datagram.ports.remote),
                );
                match layout {
                    Layout::One => write!(
                        formatter,
                        "{} {keyword} {local} {remote} {}",
                        Time(datagram.time),
                        datagram.bytes
                    ),
                    Layout::Two | Layout::Three => write!(
                        formatter,
                        "{} {keyword} {local} {remote} {} {}",
                        Time(datagram.time),
                        datagram.bytes,
                        Hardware(datagram.hardware)
                    ),
                    Layout::Four => write!(
                        formatter,
                        "{} {keyword} {local} {remote} {} {} {}",
                        Time(datagram.time),
                        datagram.bytes,
                        Hardware(datagram.hardware),
                        HeaderFields(datagram.header)
                    ),
                }
            }
            Self::Syn(syn) => write!(
                formatter,
                "{} {keyword} {} {} {}",
                Time(syn.time),
                SocketAddr::new(syn.local, syn.ports.local),
                SocketAddr::new(syn.remote, syn.ports.remote),
                Hardware(syn.hardware)
            ),
            Self::Note { time, note } => write!(formatter, "{} {keyword} {note}", Time(*time)),
            Self::Statistics { time, statistics } => write!(
                formatter,
                "{} {keyword} {} {} {}",
                Time(*time),
                statistics.run,
                statistics.statistics.received,
                statistics.statistics.dropped
            ),
            Self::Ended { time } => write!(formatter, "{} {keyword}", Time(*time)),
        }
    }

    fn keyword(&self) -> Keyword {
        match self {
            Self::Started { .. } => Keyword::Started,
            Self::Resumed { .. } => Keyword::Resumed,
            Self::Paused { .. } => Keyword::Paused,
            Self::Closed { .. } => Keyword::Closed,
            Self::Datagram(datagram) => datagram.direction.pick(Keyword::Sent, Keyword::Received),
            Self::Syn(_) => Keyword::Syn,
            Self::Note { .. } => Keyword::Note,
            Self::Statistics { .. } => Keyword::Statistics,
            Self::Ended { .. } => Keyword::Ended,
        }
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(formatter, Layout::NEWEST)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunLifecycle {
    Started,
    Resumed,
    Paused,
    Closed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Runs {
    open: Option<Open>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Open {
    Live(RunNumber),
    Paused(RunNumber),
}

impl Runs {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn track(&mut self, entry: &Entry) -> Result<Option<RunLifecycle>, ReadError> {
        match entry {
            Entry::Started { opening, .. } => self.open(opening.run, RunLifecycle::Started),
            Entry::Resumed { opening, .. } => self.open(opening.run, RunLifecycle::Resumed),
            Entry::Paused { run, .. } => {
                self.check(*run)?;
                self.open = Some(Open::Paused(*run));
                Ok(Some(RunLifecycle::Paused))
            }
            Entry::Closed { run, .. } => {
                self.check(*run)?;
                self.open = None;
                Ok(Some(RunLifecycle::Closed))
            }
            Entry::Statistics { statistics, .. } => {
                self.check(statistics.run)?;
                Ok(None)
            }
            Entry::Ended { .. } => Ok(self.open.take().map(|_| RunLifecycle::Closed)),
            Entry::Datagram(_) | Entry::Syn(_) | Entry::Note { .. } => Ok(None),
        }
    }

    fn open(
        &mut self,
        run: RunNumber,
        lifecycle: RunLifecycle,
    ) -> Result<Option<RunLifecycle>, ReadError> {
        match self.open {
            None => {}
            Some(Open::Paused(_)) if lifecycle == RunLifecycle::Resumed => {}
            Some(Open::Live(open) | Open::Paused(open)) => {
                return Err(ReadError::Run {
                    named: run,
                    open: Some(open),
                });
            }
        }
        self.open = Some(Open::Live(run));
        Ok(Some(lifecycle))
    }

    fn check(&self, run: RunNumber) -> Result<(), ReadError> {
        match self.open {
            Some(Open::Live(open) | Open::Paused(open)) if open == run => Ok(()),
            Some(Open::Live(open) | Open::Paused(open)) => Err(ReadError::Run {
                named: run,
                open: Some(open),
            }),
            None => Err(ReadError::Run {
                named: run,
                open: None,
            }),
        }
    }
}

struct Hardware(Option<[u8; 6]>);

impl fmt::Display for Hardware {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some([first, second, third, fourth, fifth, sixth]) = self.0 else {
            return formatter.write_str("-");
        };
        write!(
            formatter,
            "{first:02X}:{second:02X}:{third:02X}:{fourth:02X}:{fifth:02X}:{sixth:02X}"
        )
    }
}

struct HeaderFields(Option<Header>);

impl fmt::Display for HeaderFields {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(header) = self.0 else {
            return formatter.write_str("- - - -");
        };
        let flags = match header.fragmentation {
            Some(Fragmentation {
                is_forbidden: true,
                has_zero_identification: true,
            }) => "DZ",
            Some(Fragmentation {
                is_forbidden: true, ..
            }) => "D",
            Some(Fragmentation {
                has_zero_identification: true,
                ..
            }) => "Z",
            Some(_) | None => "-",
        };
        write!(
            formatter,
            "{} {} {} {flags}",
            header.hop_limit, header.differentiated_services, header.congestion
        )
    }
}

struct WrittenReport<'entry> {
    entry: &'entry Entry,
    layout: Layout,
}

impl fmt::Display for WrittenReport<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.entry.write(formatter, self.layout)
    }
}

fn written(entry: &Entry, layout: Layout) -> String {
    WrittenReport { entry, layout }.to_string()
}

fn parse(line: &str, layout: Layout) -> Option<Entry> {
    let (time, rest) = line.split_once(' ')?;
    let time = moment(time)?;
    let (kind, fields) = rest.split_once(' ').unwrap_or((rest, ""));
    let keyword = Keyword::named(kind)?;
    match keyword {
        Keyword::Started => Some(Entry::Started {
            time,
            opening: opening(fields)?,
        }),
        Keyword::Resumed => Some(Entry::Resumed {
            time,
            opening: opening(fields)?,
        }),
        Keyword::Paused => Some(Entry::Paused {
            time,
            run: fields.parse().ok()?,
        }),
        Keyword::Closed => Some(Entry::Closed {
            time,
            run: fields.parse().ok()?,
        }),
        Keyword::Sent => datagram(time, Direction::Sent, fields, layout).map(Entry::Datagram),
        Keyword::Received => {
            datagram(time, Direction::Received, fields, layout).map(Entry::Datagram)
        }
        Keyword::Syn => layout
            .has_syn()
            .then(|| syn(time, fields))
            .flatten()
            .map(Entry::Syn),
        Keyword::Note => Some(Entry::Note {
            time,
            note: Note::new(fields)?,
        }),
        Keyword::Statistics => {
            let [run, received, dropped] = exactly(fields)?;
            Some(Entry::Statistics {
                time,
                statistics: RunStatistics {
                    run: run.parse().ok()?,
                    statistics: Statistics {
                        received: received.parse().ok()?,
                        dropped: dropped.parse().ok()?,
                    },
                },
            })
        }
        Keyword::Ended => fields.is_empty().then_some(Entry::Ended { time }),
    }
}

fn moment(text: &str) -> Option<SystemTime> {
    let microseconds: Microseconds = text.parse().ok()?;
    SystemTime::UNIX_EPOCH.checked_add(microseconds.as_duration())
}

fn exactly<const COUNT: usize>(fields: &str) -> Option<[&str; COUNT]> {
    fields.split(' ').collect::<Vec<_>>().try_into().ok()
}

fn opening(fields: &str) -> Option<Opening> {
    let mut words = fields.splitn(4, ' ');
    let (run, origin, network, adapter) =
        (words.next()?, words.next()?, words.next()?, words.next()?);
    Some(Opening {
        run: run.parse().ok()?,
        origin: Origin::named(origin)?,
        network: AddressBlock::try_from(network).ok()?,
        adapter: AdapterId::of(adapter),
    })
}

fn datagram(
    time: SystemTime,
    direction: Direction,
    fields: &str,
    layout: Layout,
) -> Option<Datagram> {
    let (local, remote, bytes, address, header_fields) = match layout {
        Layout::One => {
            let [local, remote, bytes] = exactly(fields)?;
            (local, remote, bytes, "-", None)
        }
        Layout::Two | Layout::Three => {
            let [local, remote, bytes, address] = exactly(fields)?;
            (local, remote, bytes, address, None)
        }
        Layout::Four => {
            let [
                local,
                remote,
                bytes,
                address,
                hop_limit,
                differentiated,
                congestion,
                flags,
            ] = exactly(fields)?;
            (
                local,
                remote,
                bytes,
                address,
                Some([hop_limit, differentiated, congestion, flags]),
            )
        }
    };
    let hardware = if address == "-" {
        None
    } else {
        Some(hardware(address)?)
    };
    let (local, remote) = (
        local.parse::<SocketAddr>().ok()?,
        remote.parse::<SocketAddr>().ok()?,
    );
    if !layout.has_ipv6() && (local.is_ipv6() || remote.is_ipv6()) {
        return None;
    }
    let header = match header_fields {
        None | Some(["-", "-", "-", "-"]) => None,
        Some(header_fields) => Some(header_of(
            header_fields,
            local.is_ipv4() && remote.is_ipv4(),
        )?),
    };
    Some(Datagram {
        remote: remote.ip(),
        reading: if remote.is_ipv4() && local.is_ipv4() {
            AddressReading::Ipv4Header
        } else {
            AddressReading::Ipv6Header
        },
        local: local.ip(),
        hardware,
        local_hardware: match direction {
            Direction::Sent => hardware,
            Direction::Received => None,
        },
        ports: Ports {
            local: local.port(),
            remote: remote.port(),
        },
        direction,
        bytes: bytes.parse().ok()?,
        header,
        time,
    })
}

fn syn(time: SystemTime, fields: &str) -> Option<Syn> {
    let [local, remote, address] = exactly(fields)?;
    let (local, remote) = (
        local.parse::<SocketAddr>().ok()?,
        remote.parse::<SocketAddr>().ok()?,
    );
    let hardware = if address == "-" {
        None
    } else {
        Some(hardware(address)?)
    };
    Some(Syn {
        remote: remote.ip(),
        local: local.ip(),
        hardware,
        local_hardware: None,
        ports: Ports {
            local: local.port(),
            remote: remote.port(),
        },
        time,
    })
}

fn header_of(
    [hop_limit, differentiated_services, congestion, flags]: [&str; 4],
    is_ipv4: bool,
) -> Option<Header> {
    let fragmentation = if is_ipv4 {
        let (is_forbidden, has_zero_identification) = match flags {
            "-" => (false, false),
            "D" => (true, false),
            "Z" => (false, true),
            "DZ" => (true, true),
            _ => return None,
        };
        Some(Fragmentation {
            is_forbidden,
            has_zero_identification,
        })
    } else if flags == "-" {
        None
    } else {
        return None;
    };
    Some(Header {
        hop_limit: hop_limit.parse().ok()?,
        differentiated_services: IpDscp::try_new(differentiated_services.parse().ok()?)
            .ok()?
            .value(),
        congestion: IpEcn::try_new(congestion.parse().ok()?).ok()?.value(),
        fragmentation,
    })
}

fn hardware(text: &str) -> Option<[u8; 6]> {
    let pieces: [&str; 6] = text.split(':').collect::<Vec<_>>().try_into().ok()?;
    let mut address = [0; 6];
    for (place, piece) in address.iter_mut().zip(pieces) {
        *place = hexadecimal(piece)?;
    }
    Some(address)
}

fn hexadecimal(text: &str) -> Option<u8> {
    let is_hexadecimal = text.len() == 2
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'A'..=b'F'));
    is_hexadecimal
        .then(|| u8::from_str_radix(text, 16).ok())
        .flatten()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    NotARecording,
    Newer {
        found: u64,
        known: u64,
    },
    Unreadable {
        line: usize,
    },
    TooLong {
        line: usize,
    },
    Cut {
        line: usize,
    },
    Run {
        named: RunNumber,
        open: Option<RunNumber>,
    },
    Failed(Message),
}

pub struct Entries<R> {
    input: R,
    layout: Option<Layout>,
    line: usize,
    bytes: Vec<u8>,
    is_done: bool,
}

pub fn entries<R: BufRead>(input: R) -> Entries<R> {
    Entries {
        input,
        layout: None,
        line: 0,
        bytes: Vec::new(),
        is_done: false,
    }
}

#[cfg(feature = "fuzzing")]
#[must_use]
pub(crate) fn reads_bytes(bytes: &[u8]) -> usize {
    let mut runs = Runs::new();
    let mut count: usize = 0;
    for entry in entries(bytes).flatten() {
        let _ = runs.track(&entry);
        count = count.saturating_add(1);
    }
    count
}

enum Line<'text> {
    Whole(Option<&'text str>),
    Cut,
}

impl<R: BufRead> Entries<R> {
    #[must_use]
    pub fn can_hold_syns(&self) -> bool {
        self.layout.is_some_and(Layout::has_syn)
    }

    fn next_line(&mut self) -> Option<Result<Line<'_>, ReadError>> {
        self.bytes.clear();
        let limit = u64::try_from(LONGEST_LINE)
            .unwrap_or(u64::MAX)
            .saturating_add(2);
        let read = self
            .input
            .by_ref()
            .take(limit)
            .read_until(b'\n', &mut self.bytes);
        match read {
            Ok(0) => None,
            Ok(_) => {
                self.line += 1;
                let line = match self.bytes.strip_suffix(b"\n") {
                    Some(line) => line.strip_suffix(b"\r").unwrap_or(line),
                    None if self.bytes.len() > LONGEST_LINE => {
                        return Some(Err(ReadError::TooLong { line: self.line }));
                    }
                    None => return Some(Ok(Line::Cut)),
                };
                if line.len() > LONGEST_LINE {
                    return Some(Err(ReadError::TooLong { line: self.line }));
                }
                Some(Ok(Line::Whole(str::from_utf8(line).ok())))
            }
            Err(error) => Some(Err(ReadError::Failed(Message::new(error.to_string())))),
        }
    }

    fn first(&mut self) -> Option<ReadError> {
        match self.next_line() {
            Some(Ok(Line::Whole(Some(line)))) => match version(line) {
                Ok(layout) => {
                    self.layout = Some(layout);
                    None
                }
                Err(error) => Some(error),
            },
            Some(Err(error)) => Some(error),
            Some(Ok(_)) | None => Some(ReadError::NotARecording),
        }
    }
}

fn version(line: &str) -> Result<Layout, ReadError> {
    let number = line
        .strip_prefix(TITLE)
        .and_then(|rest| rest.strip_prefix(' '))
        .ok_or(ReadError::NotARecording)?;
    let found: u64 = number.parse().map_err(|_| ReadError::NotARecording)?;
    if found.to_string() != number {
        return Err(ReadError::NotARecording);
    }
    if found > Layout::NUMBER {
        return Err(ReadError::Newer {
            found,
            known: Layout::NUMBER,
        });
    }
    Layout::of(found).ok_or(ReadError::NotARecording)
}

impl<R: BufRead> Iterator for Entries<R> {
    type Item = Result<Entry, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.is_done {
            return None;
        }
        if self.line == 0
            && let Some(error) = self.first()
        {
            self.is_done = true;
            return Some(Err(error));
        }
        let layout = self.layout.unwrap_or(Layout::NEWEST);
        let line = self.line + 1;
        let item = match self.next_line()? {
            Ok(Line::Whole(Some(text))) => parse(text, layout)
                .filter(|entry| written(entry, layout) == text)
                .ok_or(ReadError::Unreadable { line }),
            Ok(Line::Whole(None)) => Err(ReadError::Unreadable { line }),
            Ok(Line::Cut) => Err(ReadError::Cut { line }),
            Err(error) => Err(error),
        };
        self.is_done = item.is_err();
        Some(item)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, SystemTime};

    use std::io::{self, Read};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use etherparse::{IpDscp, IpEcn};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{
        Entry, Keyword, LONGEST_LINE, LONGEST_NOTE, Message, Note, Opening, ReadError,
        RunLifecycle, RunStatistics, Runs, entries, first_line,
    };
    use crate::adapter::{AdapterId, Origin, Sharing};
    use crate::block::AddressBlock;
    use crate::capture::Statistics;
    use crate::capturing::RunNumber;
    use crate::datagram::{AddressReading, Datagram, Direction, Fragmentation, Header, Ports, Syn};

    fn at(microseconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_micros(microseconds)
    }

    fn opening(run: RunNumber, origin: Origin) -> Opening {
        Opening {
            run,
            origin,
            network: AddressBlock::try_from("192.168.137.0/24").expect("a block"),
            adapter: AdapterId::of("\\Device\\NPF_{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}"),
        }
    }

    fn datagram(direction: Direction, remote_port: u16) -> Datagram {
        Datagram {
            ports: Ports {
                local: 57_365,
                remote: remote_port,
            },
            direction,
            bytes: 48,
            time: at(1_793_999_534_137_643),
            ..Datagram::sample(Ipv4Addr::new(162, 159, 207, 0).into())
        }
    }

    #[test]
    fn writes_and_reads_a_version_four_packet_of_either_family() {
        assert_eq!(first_line(), "sniffer-recording 4");
        let player = "2606:4700:4700::1111"
            .parse::<Ipv6Addr>()
            .expect("an address");
        let console = "fd00::17".parse::<Ipv6Addr>().expect("an address");
        let entry = Entry::Datagram(Datagram {
            remote: player.into(),
            local: console.into(),
            reading: AddressReading::Ipv6Header,
            header: Some(Header {
                hop_limit: 56,
                differentiated_services: 46,
                congestion: 2,
                fragmentation: None,
            }),
            ..datagram(Direction::Sent, 3478)
        });
        let line = entry.to_string();
        assert_eq!(
            line,
            "1793999534.137643 sent [fd00::17]:57365 [2606:4700:4700::1111]:3478 48 - 56 46 2 -"
        );
        assert_eq!(read(&format!("{}\n{line}\n", first_line())), [Ok(entry)]);
        let ipv4 = datagram(Direction::Received, 61_455);
        let line = Entry::Datagram(ipv4).to_string();
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Ok(Entry::Datagram(ipv4))]
        );
    }

    fn with_header(hop_limit: u8, fragmentation: Option<Fragmentation>) -> Datagram {
        Datagram {
            header: Some(Header {
                hop_limit,
                differentiated_services: 0,
                congestion: 0,
                fragmentation,
            }),
            ..datagram(Direction::Received, 3478)
        }
    }

    #[test]
    fn writes_and_reads_each_flag_of_an_ipv4_header() {
        for (is_forbidden, has_zero_identification, flags) in [
            (false, false, "-"),
            (true, false, "D"),
            (false, true, "Z"),
            (true, true, "DZ"),
        ] {
            let packet = with_header(
                58,
                Some(Fragmentation {
                    is_forbidden,
                    has_zero_identification,
                }),
            );
            let line = Entry::Datagram(packet).to_string();
            assert_eq!(
                line,
                format!(
                    "1793999534.137643 received 192.168.1.17:57365 162.159.207.0:3478 48 - 58 0 0 {flags}"
                )
            );
            assert_eq!(
                read(&format!("{}\n{line}\n", first_line())),
                [Ok(Entry::Datagram(packet))]
            );
        }
    }

    #[test]
    fn reads_the_extreme_values_of_each_header_field() {
        let packet = Datagram {
            header: Some(Header {
                hop_limit: u8::MAX,
                differentiated_services: IpDscp::MAX_U8,
                congestion: IpEcn::MAX_U8,
                fragmentation: Some(Fragmentation {
                    is_forbidden: true,
                    has_zero_identification: true,
                }),
            }),
            ..datagram(Direction::Received, 3478)
        };
        let line = Entry::Datagram(packet).to_string();
        assert_eq!(
            line,
            "1793999534.137643 received 192.168.1.17:57365 162.159.207.0:3478 48 - 255 63 3 DZ"
        );
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Ok(Entry::Datagram(packet))]
        );
    }

    #[test]
    fn writes_a_packet_whose_header_was_not_read_with_a_dash_for_each_field() {
        let line = Entry::Datagram(datagram(Direction::Sent, 3478)).to_string();
        assert!(line.ends_with(" 48 - - - - -"), "{line}");
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Ok(Entry::Datagram(datagram(Direction::Sent, 3478)))]
        );
    }

    #[test]
    fn reads_a_version_three_packet_with_no_header() {
        assert_eq!(
            read(
                "sniffer-recording 3\n\
                 1793999534.137643 sent [fd00::17]:57365 [2606:4700:4700::1111]:3478 48 -\n"
            ),
            [Ok(Entry::Datagram(Datagram {
                remote: "2606:4700:4700::1111"
                    .parse::<Ipv6Addr>()
                    .expect("an address")
                    .into(),
                local: "fd00::17".parse::<Ipv6Addr>().expect("an address").into(),
                reading: AddressReading::Ipv6Header,
                ..datagram(Direction::Sent, 3478)
            }))]
        );
    }

    fn syn(remote: IpAddr, local: IpAddr, hardware: Option<[u8; 6]>) -> Syn {
        Syn {
            remote,
            local,
            hardware,
            local_hardware: None,
            ports: Ports {
                local: 6672,
                remote: 50_000,
            },
            time: at(1_793_999_534_137_643),
        }
    }

    #[test]
    fn writes_and_reads_a_syn_of_either_family() {
        let ipv4 = syn(
            Ipv4Addr::new(162, 159, 207, 0).into(),
            Ipv4Addr::new(192, 168, 1, 17).into(),
            Some(SONY),
        );
        let line = Entry::Syn(ipv4).to_string();
        assert_eq!(
            line,
            "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000 28:6F:B9:01:02:03"
        );
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Ok(Entry::Syn(ipv4))]
        );
        let ipv6 = syn(
            "2606:4700:4700::1111"
                .parse::<Ipv6Addr>()
                .expect("an address")
                .into(),
            "fd00::17".parse::<Ipv6Addr>().expect("an address").into(),
            None,
        );
        let line = Entry::Syn(ipv6).to_string();
        assert_eq!(
            line,
            "1793999534.137643 syn [fd00::17]:6672 [2606:4700:4700::1111]:50000 -"
        );
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Ok(Entry::Syn(ipv6))]
        );
    }

    #[test]
    fn refuses_a_syn_line_in_a_version_before_four() {
        for version in 1..=3 {
            let text = format!(
                "sniffer-recording {version}\n\
                 1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000 -\n"
            );
            assert_eq!(
                read(&text),
                [Err(ReadError::Unreadable { line: 2 })],
                "{text}"
            );
        }
    }

    #[test]
    fn refuses_a_syn_line_it_does_not_write() {
        for line in [
            "1793999534.137643 syn",
            "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000",
            "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000 - -",
            "1793999534.137643 syn 192.168.1.17 162.159.207.0:50000 -",
            "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:65536 -",
            "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000 28:6f:b9:01:02:03",
            "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:050000 -",
            "1793999534.137643 syn 192.168.1.17:6672 162.159.207.0:50000 - 58 0 0 D",
        ] {
            assert_eq!(
                read(&format!("{}\n{line}\n", first_line())),
                [Err(ReadError::Unreadable { line: 2 })],
                "{line}"
            );
        }
    }

    #[test]
    fn refuses_a_version_four_header_it_does_not_write() {
        let ipv4 = "1793999534.137643 received 192.168.1.17:57365 162.159.207.0:3478 48 -";
        let ipv6 = "1793999534.137643 received [fd00::17]:57365 [2606:4700:4700::1111]:3478 48 -";
        for line in [
            format!("{ipv4} 256 0 0 -"),
            format!("{ipv4} 058 0 0 -"),
            format!("{ipv4} +58 0 0 -"),
            format!("{ipv4} 58 64 0 -"),
            format!("{ipv4} 58 0 4 -"),
            format!("{ipv4} 58 00 0 -"),
            format!("{ipv4} 58 0 0 ZD"),
            format!("{ipv4} 58 0 0 DD"),
            format!("{ipv4} 58 0 0 d"),
            format!("{ipv4} 58 0 0 DZZ"),
            format!("{ipv4} 58 0 0"),
            format!("{ipv4} 58 0 0 - -"),
            format!("{ipv4} - 0 0 -"),
            format!("{ipv4} 58 - 0 -"),
            format!("{ipv4} 58 0 - -"),
            format!("{ipv4} - - - D"),
            format!("{ipv6} 58 0 0 D"),
            format!("{ipv6} 58 0 0 Z"),
            format!("{ipv6} 58 0 0 DZ"),
        ] {
            assert_eq!(
                read(&format!("{}\n{line}\n", first_line())),
                [Err(ReadError::Unreadable { line: 2 })],
                "{line}"
            );
        }
    }

    #[test]
    fn reads_a_version_four_packet_with_one_end_of_each_family_as_ipv6() {
        let mixed = Datagram {
            remote: Ipv4Addr::new(162, 159, 207, 0).into(),
            local: "fd00::17".parse::<Ipv6Addr>().expect("an address").into(),
            reading: AddressReading::Ipv6Header,
            ..datagram(Direction::Sent, 3478)
        };
        let line = Entry::Datagram(mixed).to_string();
        assert_eq!(
            read(&format!("{}\n{line}\n", first_line())),
            [Ok(Entry::Datagram(mixed))]
        );
    }

    #[test]
    fn writes_each_kind_of_entry_on_one_line_and_reads_it_back() {
        let entries = [
            (
                Entry::Started {
                    time: at(1_793_999_534_000_000),
                    opening: opening(RunNumber::of(1), Origin::ThisComputer),
                },
                "started",
            ),
            (
                Entry::Resumed {
                    time: at(1_793_999_534_000_001),
                    opening: opening(RunNumber::of(2), Origin::Console(Sharing::MobileHotspot)),
                },
                "resumed",
            ),
            (
                Entry::Started {
                    time: at(1_793_999_534_000_002),
                    opening: opening(
                        RunNumber::of(3),
                        Origin::Console(Sharing::InternetConnectionSharing),
                    ),
                },
                "started",
            ),
            (
                Entry::Resumed {
                    time: at(1_793_999_534_000_003),
                    opening: opening(RunNumber::of(4), Origin::Chosen),
                },
                "resumed",
            ),
            (
                Entry::Paused {
                    time: at(1_793_999_535_000_000),
                    run: RunNumber::of(4),
                },
                "paused",
            ),
            (
                Entry::Closed {
                    time: at(1_793_999_536_000_000),
                    run: RunNumber::of(4),
                },
                "closed",
            ),
            (Entry::Datagram(datagram(Direction::Sent, 3478)), "sent"),
            (
                Entry::Datagram(datagram(Direction::Received, 61_455)),
                "received",
            ),
            (
                Entry::Note {
                    time: at(1_793_999_540_512_000),
                    note: Note::new("friend left").expect("a note"),
                },
                "note",
            ),
            (
                Entry::Statistics {
                    time: at(1_793_999_541_000_000),
                    statistics: RunStatistics {
                        run: RunNumber::of(4),
                        statistics: Statistics {
                            received: 530_002,
                            dropped: 3,
                        },
                    },
                },
                "statistics",
            ),
            (
                Entry::Ended {
                    time: at(1_793_999_600_000_000),
                },
                "ended",
            ),
        ];
        for (entry, word) in entries {
            let line = entry.to_string();
            assert!(!line.contains(['\n', '\r']), "{line}");
            assert_eq!(line.split(' ').nth(1), Some(word), "{line}");
            assert_eq!(
                read(&format!("{}\n{line}\n", first_line())),
                [Ok(entry)],
                "{line}"
            );
        }
    }

    #[test]
    fn keeps_every_keyword_it_writes_in_the_format() {
        assert_eq!(
            Keyword::ALL.map(Keyword::word),
            [
                "started",
                "resumed",
                "paused",
                "closed",
                "sent",
                "received",
                "syn",
                "note",
                "statistics",
                "ended"
            ]
        );
        for keyword in Keyword::ALL {
            assert_eq!(Keyword::named(keyword.word()), Some(keyword));
        }
    }

    #[test]
    fn follows_one_run_through_a_pause_and_a_resume() {
        let mut runs = Runs::new();
        assert_eq!(
            runs.track(&Entry::Started {
                time: at(0),
                opening: opening(RunNumber::of(1), Origin::ThisComputer),
            }),
            Ok(Some(RunLifecycle::Started))
        );
        assert_eq!(
            runs.track(&Entry::Statistics {
                time: at(1),
                statistics: RunStatistics {
                    run: RunNumber::of(1),
                    statistics: Statistics {
                        received: 4,
                        dropped: 0,
                    },
                },
            }),
            Ok(None)
        );
        assert_eq!(
            runs.track(&Entry::Paused {
                time: at(2),
                run: RunNumber::of(1),
            }),
            Ok(Some(RunLifecycle::Paused))
        );
        assert_eq!(
            runs.track(&Entry::Resumed {
                time: at(3),
                opening: opening(RunNumber::of(2), Origin::ThisComputer),
            }),
            Ok(Some(RunLifecycle::Resumed))
        );
        assert_eq!(
            runs.track(&Entry::Closed {
                time: at(4),
                run: RunNumber::of(2),
            }),
            Ok(Some(RunLifecycle::Closed))
        );
        assert_eq!(
            runs.track(&Entry::Started {
                time: at(5),
                opening: opening(RunNumber::of(3), Origin::ThisComputer),
            }),
            Ok(Some(RunLifecycle::Started))
        );
        assert_eq!(
            runs.track(&Entry::Syn(syn(
                Ipv4Addr::new(162, 159, 207, 0).into(),
                Ipv4Addr::new(192, 168, 1, 17).into(),
                None
            ))),
            Ok(None)
        );
        assert_eq!(
            runs.track(&Entry::Ended { time: at(6) }),
            Ok(Some(RunLifecycle::Closed))
        );
        let mut attached = Runs::new();
        assert_eq!(
            attached.track(&Entry::Resumed {
                time: at(7),
                opening: opening(RunNumber::of(9), Origin::ThisComputer),
            }),
            Ok(Some(RunLifecycle::Resumed))
        );
    }

    #[test]
    fn refuses_a_started_line_after_a_pause() {
        let mut runs = Runs::new();
        assert_eq!(
            runs.track(&Entry::Started {
                time: at(0),
                opening: opening(RunNumber::of(1), Origin::ThisComputer),
            }),
            Ok(Some(RunLifecycle::Started))
        );
        assert_eq!(
            runs.track(&Entry::Paused {
                time: at(1),
                run: RunNumber::of(1),
            }),
            Ok(Some(RunLifecycle::Paused))
        );
        assert_eq!(
            runs.track(&Entry::Started {
                time: at(2),
                opening: opening(RunNumber::of(2), Origin::ThisComputer),
            }),
            Err(ReadError::Run {
                named: RunNumber::of(2),
                open: Some(RunNumber::of(1))
            })
        );
    }

    #[test]
    fn refuses_a_run_line_that_names_another_run() {
        let mut runs = Runs::new();
        assert_eq!(
            runs.track(&Entry::Started {
                time: at(0),
                opening: opening(RunNumber::of(1), Origin::ThisComputer),
            }),
            Ok(Some(RunLifecycle::Started))
        );
        for entry in [
            Entry::Paused {
                time: at(1),
                run: RunNumber::of(2),
            },
            Entry::Closed {
                time: at(2),
                run: RunNumber::of(2),
            },
            Entry::Statistics {
                time: at(3),
                statistics: RunStatistics {
                    run: RunNumber::of(2),
                    statistics: Statistics {
                        received: 4,
                        dropped: 0,
                    },
                },
            },
            Entry::Started {
                time: at(4),
                opening: opening(RunNumber::of(2), Origin::ThisComputer),
            },
        ] {
            assert_eq!(
                runs.track(&entry),
                Err(ReadError::Run {
                    named: RunNumber::of(2),
                    open: Some(RunNumber::of(1))
                }),
                "{entry}"
            );
        }
        let mut closed = Runs::new();
        assert_eq!(
            closed.track(&Entry::Closed {
                time: at(5),
                run: RunNumber::of(1),
            }),
            Err(ReadError::Run {
                named: RunNumber::of(1),
                open: None
            })
        );
    }

    #[test]
    fn writes_the_lines_a_reader_of_the_format_expects() {
        assert_eq!(
            Entry::Datagram(datagram(Direction::Sent, 3478)).to_string(),
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 - - - - -"
        );
        assert_eq!(
            Entry::Datagram(datagram(Direction::Received, 61_455)).to_string(),
            "1793999534.137643 received 192.168.1.17:57365 162.159.207.0:61455 48 - - - - -"
        );
        assert_eq!(
            Entry::Started {
                time: at(1_793_999_534_000_000),
                opening: opening(RunNumber::of(1), Origin::Console(Sharing::MobileHotspot)),
            }
            .to_string(),
            "1793999534.000000 started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}"
        );
        assert_eq!(
            Entry::Statistics {
                time: at(1_793_999_541_000_050),
                statistics: RunStatistics {
                    run: RunNumber::of(1),
                    statistics: Statistics {
                        received: 530_002,
                        dropped: 0
                    },
                },
            }
            .to_string(),
            "1793999541.000050 statistics 1 530002 0"
        );
    }

    fn with_hardware(mut datagram: Datagram, hardware: [u8; 6]) -> Datagram {
        datagram.hardware = Some(hardware);
        if datagram.direction == Direction::Sent {
            datagram.local_hardware = Some(hardware);
        }
        datagram
    }

    const SONY: [u8; 6] = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];

    #[test]
    fn keeps_a_packets_hardware_address() {
        let sent = with_hardware(datagram(Direction::Sent, 3478), SONY);
        assert_eq!(
            Entry::Datagram(sent).to_string(),
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:03 - - - -"
        );
        assert_eq!(
            read(&format!(
                "{}\n1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:03 - - - -\n",
                first_line()
            )),
            [Ok(Entry::Datagram(sent))]
        );
    }

    #[test]
    fn reads_a_version_two_packet_with_its_hardware_address() {
        assert_eq!(
            read(
                "sniffer-recording 2\n\
                 1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:03\n"
            ),
            [Ok(Entry::Datagram(with_hardware(
                datagram(Direction::Sent, 3478),
                SONY
            )))]
        );
        assert_eq!(
            read(
                "sniffer-recording 2\n\
                 1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 -\n"
            ),
            [Ok(Entry::Datagram(datagram(Direction::Sent, 3478)))]
        );
    }

    #[test]
    fn reads_a_version_one_packet_without_a_hardware_address() {
        assert_eq!(
            read(
                "sniffer-recording 1\n\
                 1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48\n"
            ),
            [Ok(Entry::Datagram(datagram(Direction::Sent, 3478)))]
        );
    }

    #[test]
    fn keeps_a_version_one_or_two_recording_to_ipv4() {
        for (version, ipv4, ipv6, mixed) in [
            (
                1,
                "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48",
                "1793999534.137643 sent [fd00::17]:57365 [2606:4700:4700::1111]:3478 48",
                "1793999534.137643 sent [fd00::17]:57365 162.159.207.0:3478 48",
            ),
            (
                2,
                "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 -",
                "1793999534.137643 sent [fd00::17]:57365 [2606:4700:4700::1111]:3478 48 -",
                "1793999534.137643 sent [fd00::17]:57365 162.159.207.0:3478 48 -",
            ),
        ] {
            let text = format!("sniffer-recording {version}\n{ipv4}\n");
            assert!(
                matches!(read(&text).as_slice(), [Ok(Entry::Datagram(_))]),
                "{text}"
            );
            for refused in [ipv6, mixed] {
                let text = format!("sniffer-recording {version}\n{refused}\n");
                assert_eq!(
                    read(&text),
                    [Err(ReadError::Unreadable { line: 2 })],
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn refuses_a_packet_that_does_not_match_its_version() {
        for text in [
            "sniffer-recording 1\n\
             1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:03\n",
            "sniffer-recording 2\n\
             1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48\n",
            "sniffer-recording 3\n\
             1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 - 128 0 0 -\n",
            "sniffer-recording 4\n\
             1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 -\n",
        ] {
            assert_eq!(
                read(text),
                [Err(ReadError::Unreadable { line: 2 })],
                "{text}"
            );
        }
    }

    #[test]
    fn writes_and_reads_every_origin() {
        for (origin, word) in [
            (Origin::ThisComputer, "this-pc"),
            (Origin::Console(Sharing::MobileHotspot), "mobile-hotspot"),
            (
                Origin::Console(Sharing::InternetConnectionSharing),
                "internet-connection-sharing",
            ),
            (Origin::Chosen, "chosen"),
        ] {
            let entry = Entry::Started {
                time: at(1_793_999_534_000_000),
                opening: opening(RunNumber::of(1), origin),
            };
            let line = entry.to_string();
            assert_eq!(
                read(&format!("{}\n{line}\n", first_line())),
                [Ok(entry)],
                "{line}"
            );
            assert!(
                line.contains(&format!(" started 1 {word} ")),
                "{line} should say {word}"
            );
        }
    }

    #[test]
    fn keeps_a_note_on_its_own_line() {
        let note = Note::new(" friend\nleft\r\n").expect("a note");
        assert_eq!(
            Entry::Note {
                time: at(1_793_999_540_512_000),
                note,
            }
            .to_string(),
            "1793999540.512000 note friend left"
        );
        assert_eq!(
            Note::new("friend\u{2028}left\tnow").map(|note| note.to_string()),
            Some("friend left now".to_owned())
        );
        assert_eq!(Note::new(" \t\r\n"), None);
    }

    #[test]
    fn cuts_a_note_at_the_longest_line() {
        let kept = Note::new(&"a".repeat(16_351)).expect("a note");
        assert_eq!(kept.to_string().len(), 16_351);
        let cut = Note::new(&"a".repeat(16_352)).expect("a note");
        assert_eq!(cut.to_string().len(), 16_351);
        assert!(
            Entry::Note {
                time: at(1_793_999_534_000_000),
                note: cut,
            }
            .to_string()
            .len()
                <= LONGEST_LINE
        );
    }

    #[test]
    fn cuts_a_note_between_characters() {
        let text = "é".repeat(LONGEST_NOTE);
        let note = Note::new(&text).expect("a note");
        assert!(note.to_string().len() <= LONGEST_NOTE);
        assert!(text.starts_with(note.to_string().as_str()));
    }

    #[test]
    fn keeps_an_opening_on_one_line_whatever_its_adapter_is_named() {
        let mut opening = opening(RunNumber::of(1), Origin::ThisComputer);
        opening.adapter = AdapterId::of("{X}\n1793999534.137643 ended");
        assert_eq!(
            opening.to_string(),
            "1 this-pc 192.168.137.0/24 {X} 1793999534.137643 ENDED"
        );
    }

    #[test]
    fn refuses_a_line_it_does_not_write() {
        for line in [
            "",
            "ended",
            "1793999534.137643",
            "1793999534.1376 ended",
            "1793999534.13764x ended",
            "18446744073709551615.999999 ended",
            "1793999534.137643 ended now",
            "1793999534.137643 joined 1",
            "1793999534.137643 paused one",
            "1793999534.137643 closed",
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0 48",
            "1793999534.137643 sent 192.168.1.17 162.159.207.0:3478 48",
            "1793999534.137643 sent 192.168.1.17 162.159.207.0 48",
            "1793999534.137643 received 192.168.1.17:1 162.159.207.256:2 48",
            "1793999534.137643 received 192.168.1.17:1 162.159.207.0:65536 48",
            "1793999534.137643 received 192.168.1.17:1 162.159.207.0:2 65536",
            "1793999534.137643 received 192.168.1.17:1 162.159.207.0:2",
            "1793999534.137643 received 192.168.1.17:1 162.159.207.0:2 48 49",
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02",
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:03:04",
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6f:b9:01:02:03",
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28-6F-B9-01-02-03",
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:0G",
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 28:6F:B9:01:02:3",
            "1793999534.137643 note ",
            "1793999534.137643 statistics 1 530002",
            "1793999534.137643 statistics 1 530002 x",
            "1793999534.137643 started 1 console 192.168.137.0/24 {3C5D6B5A}",
            "1793999534.137643 started 1 this-pc 192.168.137.0/33 {3C5D6B5A}",
            "1793999534.137643 resumed x this-pc 192.168.137.0/24 {3C5D6B5A}",
            "1793999534.137643 resumed 1 this-pc 192.168.137.0/24",
            "+1793999534.137643 ended",
            "01793999534.137643 ended",
            "1793999534.+13764 ended",
            "1793999534.137643 paused 04",
            "1793999534.137643 sent 192.168.1.17:057365 162.159.207.0:3478 48",
            "1793999534.137643 note  friend",
            "1793999534.137643 note friend ",
            "1793999534.137643 note friend\tleft",
            "1793999534.137643 started 1 this-pc 192.168.137.5/24 {3C5D6B5A}",
            "1793999534.137643 started 1 this-pc 192.168.137.0/24 {3c5d6b5a}",
        ] {
            let read = read(&format!("sniffer-recording 3\n{line}\n"));
            assert!(
                matches!(read.as_slice(), [Err(ReadError::Unreadable { .. })]),
                "{line}: {read:?}"
            );
        }
    }

    const RECORDING: &str = "sniffer-recording 2\n\
        1793999534.000000 started 1 this-pc 192.168.1.0/24 {D2C4A6E8}\n\
        1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 -\r\n\
        1793999540.512000 note friend left\n";

    fn read(text: &str) -> Vec<Result<Entry, ReadError>> {
        entries(text.as_bytes()).collect()
    }

    #[test]
    fn reads_every_entry_of_a_recording_in_order() {
        let read = read(RECORDING);
        assert_eq!(read.len(), 3);
        assert!(matches!(read.first(), Some(Ok(Entry::Started { .. }))));
        assert_eq!(
            read.get(1),
            Some(&Ok(Entry::Datagram(datagram(Direction::Sent, 3478))))
        );
        assert!(matches!(read.get(2), Some(Ok(Entry::Note { .. }))));
        assert_eq!(entries("sniffer-recording 1\n".as_bytes()).count(), 0);
        assert_eq!(entries("sniffer-recording 2\n".as_bytes()).count(), 0);
        assert_eq!(entries("sniffer-recording 3\n".as_bytes()).count(), 0);
        assert_eq!(entries("sniffer-recording 4\n".as_bytes()).count(), 0);
    }

    #[test]
    fn refuses_a_file_that_is_not_a_recording() {
        for text in [
            "",
            "sniffer-recording 1",
            "sniffer-recording 0\n1793999600.000000 ended\n",
            "sniffer-recording 01\n1793999600.000000 ended\n",
            "sniffer-recording\n1793999600.000000 ended\n",
            "sniffer-recording two\n1793999600.000000 ended\n",
            "1793999600.000000 ended\n",
        ] {
            assert_eq!(read(text), [Err(ReadError::NotARecording)], "{text}");
        }
    }

    #[test]
    fn names_a_recording_written_by_a_newer_sniffer() {
        let read = read("sniffer-recording 5\n1793999600.000000 ended\n");
        assert_eq!(
            read.first(),
            Some(&Err(ReadError::Newer { found: 5, known: 4 }))
        );
    }

    #[test]
    fn names_the_first_line_it_cannot_read_and_stops_there() {
        let text = format!("{RECORDING}1793999541.000000 joined 1\n1793999600.000000 ended\n");
        let read = read(&text);
        assert_eq!(read.len(), 4);
        assert_eq!(read.last(), Some(&Err(ReadError::Unreadable { line: 5 })));
    }

    #[test]
    fn leaves_out_a_last_line_that_was_cut_short() {
        let text =
            format!("{RECORDING}1793999541.000000 sent 192.168.1.17:57365 162.159.207.0:3478 4");
        let read = read(&text);
        assert_eq!(read.len(), 4);
        assert_eq!(read.last(), Some(&Err(ReadError::Cut { line: 5 })));
    }

    struct Long {
        remaining: usize,
        read: Arc<AtomicUsize>,
    }

    impl Read for Long {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let count = bytes.len().min(self.remaining);
            self.remaining -= count;
            self.read.fetch_add(count, Ordering::Relaxed);
            bytes[..count].fill(b'a');
            Ok(count)
        }
    }

    #[test]
    fn refuses_a_line_longer_than_the_longest_line() {
        let read = Arc::new(AtomicUsize::new(0));
        let offered = LONGEST_LINE.saturating_mul(10);
        let long = Long {
            remaining: offered,
            read: Arc::clone(&read),
        };
        let text = format!("{}\n", first_line());
        let entries: Vec<_> = entries(io::BufReader::with_capacity(
            1,
            io::Cursor::new(text).chain(long),
        ))
        .collect();
        assert_eq!(entries, [Err(ReadError::TooLong { line: 2 })]);
        assert!(read.load(Ordering::Relaxed) <= LONGEST_LINE.saturating_add(2));
    }

    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the disk is gone"))
        }
    }

    #[test]
    fn refuses_a_line_one_byte_longer_than_the_longest_line() {
        let prefix = "1793999534.000000 started 1 this-pc 192.168.137.0/24 ";
        let adapter = "A".repeat(LONGEST_LINE + 1 - prefix.len());
        let line = format!("{prefix}{adapter}\n");
        assert_eq!(line.trim_end_matches('\n').len(), LONGEST_LINE + 1);
        let read = read(&format!("{}\n{line}", first_line()));
        assert_eq!(read, [Err(ReadError::TooLong { line: 2 })]);
    }

    #[test]
    fn reads_a_longest_line_that_ends_in_a_carriage_return() {
        let prefix = "1793999534.000000 started 1 this-pc 192.168.137.0/24 ";
        let adapter = "A".repeat(LONGEST_LINE - prefix.len());
        let line = format!("{prefix}{adapter}\r\n");
        assert_eq!(line.trim_end_matches("\r\n").len(), LONGEST_LINE);
        let read = read(&format!("{}\n{line}", first_line()));
        assert!(matches!(read.first(), Some(Ok(Entry::Started { .. }))));
    }

    #[test]
    fn says_why_a_recording_could_not_be_read() {
        let read: Vec<_> = entries(io::BufReader::new(
            RECORDING.as_bytes().take(20).chain(Broken),
        ))
        .collect();
        assert_eq!(
            read,
            [Err(ReadError::Failed(Message::new("the disk is gone")))]
        );
    }

    #[test]
    fn reads_a_line_cut_inside_a_character_as_cut() {
        let mut text = format!("{RECORDING}1793999541.000000 note café").into_bytes();
        text.pop();
        let read: Vec<_> = entries(text.as_slice()).collect();
        assert_eq!(read.last(), Some(&Err(ReadError::Cut { line: 5 })));
    }

    #[test]
    fn reads_a_line_of_the_longest_length_without_a_line_feed_as_cut() {
        let mut text = RECORDING.to_owned();
        text.push_str(&"a".repeat(LONGEST_LINE));
        let read: Vec<_> = entries(text.as_bytes()).collect();
        assert_eq!(read.last(), Some(&Err(ReadError::Cut { line: 5 })));
    }

    #[test]
    fn names_a_line_that_is_not_text() {
        let mut text = format!("{RECORDING}1793999541.000000 note ").into_bytes();
        text.extend_from_slice(b"\xc3\n1793999600.000000 ended\n");
        let read: Vec<_> = entries(text.as_slice()).collect();
        assert_eq!(read.last(), Some(&Err(ReadError::Unreadable { line: 5 })));
    }

    #[test]
    fn says_why_the_first_line_could_not_be_read() {
        let read: Vec<_> = entries(io::BufReader::new(
            RECORDING.as_bytes().take(10).chain(Broken),
        ))
        .collect();
        assert_eq!(
            read,
            [Err(ReadError::Failed(Message::new("the disk is gone")))]
        );
    }

    fn an_address() -> impl Strategy<Value = IpAddr> {
        prop_oneof![
            any::<u32>().prop_map(|bits| IpAddr::V4(Ipv4Addr::from(bits))),
            any::<u128>().prop_map(|bits| IpAddr::V6(Ipv6Addr::from(bits))),
        ]
    }

    fn a_time() -> impl Strategy<Value = SystemTime> {
        (1_700_000_000_000_000_u64..1_900_000_000_000_000).prop_map(at)
    }

    fn a_run() -> impl Strategy<Value = RunNumber> {
        any::<u64>().prop_map(RunNumber::of)
    }

    fn an_origin() -> impl Strategy<Value = Origin> {
        prop_oneof![
            Just(Origin::ThisComputer),
            Just(Origin::Console(Sharing::MobileHotspot)),
            Just(Origin::Console(Sharing::InternetConnectionSharing)),
            Just(Origin::Chosen),
        ]
    }

    fn a_block() -> impl Strategy<Value = AddressBlock> {
        prop_oneof![
            (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| {
                AddressBlock::new(Ipv4Addr::from(bits), prefix_length).expect("a block")
            }),
            (any::<u128>(), 0_u8..=128).prop_map(|(bits, prefix_length)| {
                AddressBlock::new(Ipv6Addr::from(bits), prefix_length).expect("a block")
            }),
        ]
    }

    fn an_adapter() -> impl Strategy<Value = AdapterId> {
        "[0-9A-Z{}_-]{1,40}".prop_map(|name| AdapterId::of(&name))
    }

    fn an_opening() -> impl Strategy<Value = Opening> {
        (a_run(), an_origin(), a_block(), an_adapter()).prop_map(
            |(run, origin, network, adapter)| Opening {
                run,
                origin,
                network,
                adapter,
            },
        )
    }

    fn a_note() -> impl Strategy<Value = Note> {
        "[ -~]{1,64}".prop_filter_map("a note", |text| Note::new(&text))
    }

    fn a_header(is_ipv4: bool) -> impl Strategy<Value = Option<Header>> {
        proptest::option::of(
            (
                any::<u8>(),
                0..=IpDscp::MAX_U8,
                0..=IpEcn::MAX_U8,
                any::<bool>(),
                any::<bool>(),
            )
                .prop_map(
                    move |(
                        hop_limit,
                        differentiated_services,
                        congestion,
                        is_forbidden,
                        has_zero_identification,
                    )| Header {
                        hop_limit,
                        differentiated_services,
                        congestion,
                        fragmentation: is_ipv4.then_some(Fragmentation {
                            is_forbidden,
                            has_zero_identification,
                        }),
                    },
                ),
        )
    }

    fn a_datagram() -> impl Strategy<Value = Datagram> {
        (
            an_address(),
            an_address(),
            a_time(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            prop_oneof![Just(Direction::Sent), Just(Direction::Received)],
            proptest::option::of(any::<[u8; 6]>()),
        )
            .prop_flat_map(
                |(remote, local, time, local_port, remote_port, bytes, direction, hardware)| {
                    a_header(remote.is_ipv4() && local.is_ipv4()).prop_map(move |header| Datagram {
                        reading: if remote.is_ipv4() && local.is_ipv4() {
                            AddressReading::Ipv4Header
                        } else {
                            AddressReading::Ipv6Header
                        },
                        local_hardware: match direction {
                            Direction::Sent => hardware,
                            Direction::Received => None,
                        },
                        remote,
                        local,
                        hardware,
                        ports: Ports {
                            local: local_port,
                            remote: remote_port,
                        },
                        direction,
                        bytes,
                        header,
                        time,
                    })
                },
            )
    }

    fn a_syn() -> impl Strategy<Value = Syn> {
        (
            an_address(),
            an_address(),
            a_time(),
            any::<u16>(),
            any::<u16>(),
            proptest::option::of(any::<[u8; 6]>()),
        )
            .prop_map(
                |(remote, local, time, local_port, remote_port, hardware)| Syn {
                    remote,
                    local,
                    hardware,
                    local_hardware: None,
                    ports: Ports {
                        local: local_port,
                        remote: remote_port,
                    },
                    time,
                },
            )
    }

    fn an_entry() -> impl Strategy<Value = Entry> {
        prop_oneof![
            (a_time(), an_opening()).prop_map(|(time, opening)| Entry::Started { time, opening }),
            (a_time(), an_opening()).prop_map(|(time, opening)| Entry::Resumed { time, opening }),
            (a_time(), a_run()).prop_map(|(time, run)| Entry::Paused { time, run }),
            (a_time(), a_run()).prop_map(|(time, run)| Entry::Closed { time, run }),
            a_datagram().prop_map(Entry::Datagram),
            a_syn().prop_map(Entry::Syn),
            (a_time(), a_note()).prop_map(|(time, note)| Entry::Note { time, note }),
            (a_time(), a_run(), any::<u32>(), any::<u32>()).prop_map(
                |(time, run, received, dropped)| Entry::Statistics {
                    time,
                    statistics: RunStatistics {
                        run,
                        statistics: Statistics { received, dropped },
                    },
                },
            ),
            a_time().prop_map(|time| Entry::Ended { time }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn reads_back_every_entry_it_writes(entry in an_entry()) {
            let text = format!("{}\n{entry}\n", first_line());
            prop_assert_eq!(read(&text), [Ok(entry)], "{}", text);
        }

        #[test]
        fn writes_back_the_line_it_accepts(entry in an_entry()) {
            let line = entry.to_string();
            for place in 0..line.len() {
                let mut changed = line.clone().into_bytes();
                changed[place] = b'0';
                let mut text = format!("{}\n", first_line()).into_bytes();
                text.extend_from_slice(&changed);
                text.push(b'\n');
                let read: Vec<_> = entries(text.as_slice()).collect();
                if let [Ok(read)] = read.as_slice() {
                    let changed = std::str::from_utf8(&changed).expect("a line the reader accepts");
                    prop_assert_eq!(read.to_string(), changed, "byte {}", place);
                }
            }
        }
    }
}
