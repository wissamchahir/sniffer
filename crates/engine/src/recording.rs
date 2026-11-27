#[cfg(test)]
mod tests;

use std::io::{BufRead, Read as _};
use std::net::SocketAddr;
use std::str;
use std::time::SystemTime;
use std::{array, fmt};

use etherparse::{IpDscp, IpEcn};

use crate::VariantArray;
use crate::adapter::{AdapterId, Origin};
use crate::block::Subnet;
use crate::capture::Statistics;
use crate::capturing::RunNumber;
use crate::datagram::{AddressReading, Datagram, Direction, Fragmentation, Header, Ports, Syn};
use crate::message::Message;
use crate::microseconds::{DECIMALS, Microseconds};
use crate::text::HardwareAddress;
use crate::time::microseconds_since_epoch;

const TITLE: &str = "sniffer-recording";
const ABSENT: &str = "-";
const FLAG_FORBIDDEN: &str = "D";
const FLAG_ZERO_IDENTIFICATION: &str = "Z";
const FLAGS_FORBIDDEN_AND_ZERO_IDENTIFICATION: &str = "DZ";

pub const LONGEST_LINE: usize = 0x4000;
const LONGEST_NOTE: usize = LONGEST_LINE - 33;
#[expect(
    clippy::as_conversions,
    reason = "a const cannot call From, and this widening never truncates"
)]
const LONGEST_LINE_WITH_ENDING: u64 = LONGEST_LINE as u64 + 2;
pub const COUNT_NOTE: &str = "count";

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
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
        Self::VARIANTS
            .iter()
            .copied()
            .find(|keyword| keyword.word() == word)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum Marker {
    Home,
    Joining,
    Playing,
    Idle,
    PartyOn,
    PartyOff,
}

impl Marker {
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
        Self::VARIANTS
            .iter()
            .copied()
            .find(|marker| marker.word() == note)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note(String);

impl Note {
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let line = one_line(text);
        let trimmed_line = line.trim();
        (!trimmed_line.is_empty())
            .then(|| Self(cut(trimmed_line, LONGEST_NOTE).trim_end().to_owned()))
    }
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
    pub network: Subnet,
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
        write!(
            formatter,
            "{}",
            Microseconds::of(microseconds_since_epoch(self.0))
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
        let time = Time(self.time());
        match self {
            Self::Started { opening, .. } | Self::Resumed { opening, .. } => {
                write!(formatter, "{time} {keyword} {opening}")
            }
            Self::Paused { run, .. } | Self::Closed { run, .. } => {
                write!(formatter, "{time} {keyword} {run}")
            }
            Self::Datagram(datagram) => {
                let (local, remote) = (
                    SocketAddr::new(datagram.local, datagram.ports.local),
                    SocketAddr::new(datagram.remote, datagram.ports.remote),
                );
                match layout {
                    Layout::One => write!(
                        formatter,
                        "{time} {keyword} {local} {remote} {}",
                        datagram.bytes
                    ),
                    Layout::Two | Layout::Three => write!(
                        formatter,
                        "{time} {keyword} {local} {remote} {} {}",
                        datagram.bytes,
                        Hardware(datagram.sender_hardware)
                    ),
                    Layout::Four => write!(
                        formatter,
                        "{time} {keyword} {local} {remote} {} {} {}",
                        datagram.bytes,
                        Hardware(datagram.sender_hardware),
                        HeaderFields(datagram.header)
                    ),
                }
            }
            Self::Syn(syn) => write!(
                formatter,
                "{time} {keyword} {} {} {}",
                SocketAddr::new(syn.local, syn.ports.local),
                SocketAddr::new(syn.remote, syn.ports.remote),
                Hardware(syn.sender_hardware)
            ),
            Self::Note { note, .. } => write!(formatter, "{time} {keyword} {note}"),
            Self::Statistics { statistics, .. } => write!(
                formatter,
                "{time} {keyword} {} {} {}",
                statistics.run, statistics.statistics.received, statistics.statistics.dropped
            ),
            Self::Ended { .. } => write!(formatter, "{time} {keyword}"),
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

impl Open {
    fn number(self) -> RunNumber {
        match self {
            Self::Live(number) | Self::Paused(number) => number,
        }
    }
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
            Some(held) => {
                return Err(ReadError::Run {
                    named: run,
                    open: Some(held.number()),
                });
            }
        }
        self.open = Some(Open::Live(run));
        Ok(Some(lifecycle))
    }

    fn check(&self, run: RunNumber) -> Result<(), ReadError> {
        match self.open {
            Some(held) if held.number() == run => Ok(()),
            Some(held) => Err(ReadError::Run {
                named: run,
                open: Some(held.number()),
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
        match self.0 {
            Some(address) => HardwareAddress(address).fmt(formatter),
            None => formatter.write_str(ABSENT),
        }
    }
}

struct HeaderFields(Option<Header>);

impl fmt::Display for HeaderFields {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(header) = self.0 else {
            return write!(formatter, "{ABSENT} {ABSENT} {ABSENT} {ABSENT}");
        };
        let flags = match header.fragmentation {
            Some(Fragmentation {
                is_forbidden: true,
                has_zero_identification: true,
            }) => FLAGS_FORBIDDEN_AND_ZERO_IDENTIFICATION,
            Some(Fragmentation {
                is_forbidden: true, ..
            }) => FLAG_FORBIDDEN,
            Some(Fragmentation {
                has_zero_identification: true,
                ..
            }) => FLAG_ZERO_IDENTIFICATION,
            Some(_) | None => ABSENT,
        };
        write!(
            formatter,
            "{} {} {} {flags}",
            header.hop_limit, header.differentiated_services, header.congestion
        )
    }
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

#[derive(Clone, Copy, Debug)]
enum Stage {
    Header,
    Body(Layout),
    Rejected,
    Finished(Layout),
}

#[derive(Debug)]
pub struct Entries<R> {
    input: R,
    stage: Stage,
    line: usize,
    bytes: Vec<u8>,
}

enum Line<'text> {
    Whole(Option<&'text str>),
    Cut,
}

impl<R: BufRead> Entries<R> {
    #[must_use]
    pub fn can_hold_syns(&self) -> bool {
        match self.stage {
            Stage::Header | Stage::Rejected => false,
            Stage::Body(layout) | Stage::Finished(layout) => layout.has_syn(),
        }
    }

    fn next_line(&mut self) -> Option<Result<Line<'_>, ReadError>> {
        self.bytes.clear();
        let read = self
            .input
            .by_ref()
            .take(LONGEST_LINE_WITH_ENDING)
            .read_until(b'\n', &mut self.bytes);
        match read {
            Ok(0) => None,
            Ok(_) => {
                self.line = self.line.saturating_add(1);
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
            Err(error) => Some(Err(ReadError::Failed(Message::of_io(&error)))),
        }
    }

    fn first(&mut self) -> Result<Layout, ReadError> {
        match self.next_line() {
            Some(Ok(Line::Whole(Some(line)))) => version(line),
            Some(Err(error)) => Err(error),
            Some(Ok(_)) | None => Err(ReadError::NotARecording),
        }
    }
}

impl<R: BufRead> Iterator for Entries<R> {
    type Item = Result<Entry, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        let layout = match self.stage {
            Stage::Rejected | Stage::Finished(_) => return None,
            Stage::Header => match self.first() {
                Ok(layout) => {
                    self.stage = Stage::Body(layout);
                    layout
                }
                Err(error) => {
                    self.stage = Stage::Rejected;
                    return Some(Err(error));
                }
            },
            Stage::Body(layout) => layout,
        };
        let line = self.line.saturating_add(1);
        let item = match self.next_line()? {
            Ok(Line::Whole(Some(text))) => parse(text, layout)
                .filter(|entry| is_checked_by_field(entry) || written(entry, layout) == text)
                .ok_or(ReadError::Unreadable { line }),
            Ok(Line::Whole(None)) => Err(ReadError::Unreadable { line }),
            Ok(Line::Cut) => Err(ReadError::Cut { line }),
            Err(error) => Err(error),
        };
        if item.is_err() {
            self.stage = Stage::Finished(layout);
        }
        Some(item)
    }
}

type SplitFields<'text> = (
    &'text str,
    &'text str,
    &'text str,
    &'text str,
    Option<[&'text str; 4]>,
);

#[must_use]
pub fn first_line() -> String {
    format!("{TITLE} {}", Layout::NUMBER)
}

fn cut(text: &str, longest: usize) -> &str {
    if text.len() <= longest {
        return text;
    }
    let mut end = longest;
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.split_at_checked(end).map_or("", |(start, _)| start)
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

fn written(entry: &Entry, layout: Layout) -> String {
    fmt::from_fn(|formatter| entry.write(formatter, layout)).to_string()
}

fn parse(line: &str, layout: Layout) -> Option<Entry> {
    let (time, rest) = line.split_once(' ')?;
    let parsed_time = moment(time)?;
    let (kind, fields) = rest.split_once(' ').unwrap_or((rest, ""));
    let keyword = Keyword::named(kind)?;
    match keyword {
        Keyword::Started => Some(Entry::Started {
            time: parsed_time,
            opening: opening(fields)?,
        }),
        Keyword::Resumed => Some(Entry::Resumed {
            time: parsed_time,
            opening: opening(fields)?,
        }),
        Keyword::Paused => Some(Entry::Paused {
            time: parsed_time,
            run: fields.parse().ok()?,
        }),
        Keyword::Closed => Some(Entry::Closed {
            time: parsed_time,
            run: fields.parse().ok()?,
        }),
        Keyword::Sent => {
            datagram(parsed_time, Direction::Sent, fields, layout).map(Entry::Datagram)
        }
        Keyword::Received => {
            datagram(parsed_time, Direction::Received, fields, layout).map(Entry::Datagram)
        }
        Keyword::Syn => layout
            .has_syn()
            .then(|| syn(parsed_time, fields))
            .flatten()
            .map(Entry::Syn),
        Keyword::Note => Some(Entry::Note {
            time: parsed_time,
            note: Note::new(fields)?,
        }),
        Keyword::Statistics => {
            let [run, received, dropped] = exactly(fields, ' ')?;
            Some(Entry::Statistics {
                time: parsed_time,
                statistics: RunStatistics {
                    run: run.parse().ok()?,
                    statistics: Statistics {
                        received: received.parse().ok()?,
                        dropped: dropped.parse().ok()?,
                    },
                },
            })
        }
        Keyword::Ended => fields
            .is_empty()
            .then_some(Entry::Ended { time: parsed_time }),
    }
}

fn is_canonical_number(text: &str) -> bool {
    matches!(text.as_bytes(), [b'0'] | [b'1'..=b'9', ..])
        && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_canonical_port(endpoint: &str) -> bool {
    endpoint
        .rsplit_once(':')
        .is_some_and(|(_, port)| is_canonical_number(port))
}

fn is_checked_by_field(entry: &Entry) -> bool {
    matches!(
        entry,
        Entry::Datagram(datagram) if datagram.reading == AddressReading::Ipv4Header
    )
}

fn moment(text: &str) -> Option<SystemTime> {
    let (seconds, fraction) = text.split_once('.')?;
    if !is_canonical_number(seconds) || fraction.len() != usize::try_from(DECIMALS).ok()? {
        return None;
    }
    let microseconds: Microseconds = text.parse().ok()?;
    SystemTime::UNIX_EPOCH.checked_add(microseconds.as_duration())
}

fn exactly<const COUNT: usize>(fields: &str, separator: char) -> Option<[&str; COUNT]> {
    let mut pieces = fields.split(separator);
    let mut is_short = false;
    let array = array::from_fn(|_| {
        pieces.next().unwrap_or_else(|| {
            is_short = true;
            ""
        })
    });
    (!is_short && pieces.next().is_none()).then_some(array)
}

fn opening(fields: &str) -> Option<Opening> {
    let mut words = fields.splitn(4, ' ');
    let (run, origin, network, adapter) =
        (words.next()?, words.next()?, words.next()?, words.next()?);
    Some(Opening {
        run: run.parse().ok()?,
        origin: Origin::named(origin)?,
        network: Subnet::try_from(network).ok()?,
        adapter: AdapterId::of(adapter),
    })
}

fn split_fields(fields: &str, layout: Layout) -> Option<SplitFields<'_>> {
    Some(match layout {
        Layout::One => {
            let [local, remote, bytes] = exactly(fields, ' ')?;
            (local, remote, bytes, ABSENT, None)
        }
        Layout::Two | Layout::Three => {
            let [local, remote, bytes, address] = exactly(fields, ' ')?;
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
            ] = exactly(fields, ' ')?;
            (
                local,
                remote,
                bytes,
                address,
                Some([hop_limit, differentiated, congestion, flags]),
            )
        }
    })
}

fn optional_hardware(address: &str) -> Option<Hardware> {
    match address {
        ABSENT => Some(Hardware(None)),
        text => hardware(text).map(|parsed| Hardware(Some(parsed))),
    }
}

fn datagram(
    time: SystemTime,
    direction: Direction,
    fields: &str,
    layout: Layout,
) -> Option<Datagram> {
    let (local, remote, bytes, address, header_fields) = split_fields(fields, layout)?;
    let Hardware(hardware) = optional_hardware(address)?;
    let (local_endpoint, remote_endpoint) = endpoints(local, remote)?;
    if !layout.has_ipv6() && (local_endpoint.is_ipv6() || remote_endpoint.is_ipv6()) {
        return None;
    }
    let header = match header_fields {
        None | Some([ABSENT, ABSENT, ABSENT, ABSENT]) => None,
        Some(present_header_fields) => Some(header_of(
            present_header_fields,
            local_endpoint.is_ipv4() && remote_endpoint.is_ipv4(),
        )?),
    };
    Some(Datagram {
        remote: remote_endpoint.ip(),
        reading: if remote_endpoint.is_ipv4() && local_endpoint.is_ipv4() {
            AddressReading::Ipv4Header
        } else {
            AddressReading::Ipv6Header
        },
        local: local_endpoint.ip(),
        sender_hardware: hardware,
        local_hardware: match direction {
            Direction::Sent => hardware,
            Direction::Received => None,
        },
        ports: Ports {
            local: local_endpoint.port(),
            remote: remote_endpoint.port(),
        },
        direction,
        bytes: canonical(bytes)?,
        header,
        time,
    })
}

fn syn(time: SystemTime, fields: &str) -> Option<Syn> {
    let [local, remote, address] = exactly(fields, ' ')?;
    let (local_endpoint, remote_endpoint) = endpoints(local, remote)?;
    let Hardware(hardware) = optional_hardware(address)?;
    Some(Syn {
        remote: remote_endpoint.ip(),
        local: local_endpoint.ip(),
        sender_hardware: hardware,
        local_hardware: None,
        ports: Ports {
            local: local_endpoint.port(),
            remote: remote_endpoint.port(),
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
            ABSENT => (false, false),
            FLAG_FORBIDDEN => (true, false),
            FLAG_ZERO_IDENTIFICATION => (false, true),
            FLAGS_FORBIDDEN_AND_ZERO_IDENTIFICATION => (true, true),
            _ => return None,
        };
        Some(Fragmentation {
            is_forbidden,
            has_zero_identification,
        })
    } else if flags == ABSENT {
        None
    } else {
        return None;
    };
    Some(Header {
        hop_limit: canonical(hop_limit)?,
        differentiated_services: IpDscp::try_new(canonical(differentiated_services)?)
            .ok()?
            .value(),
        congestion: IpEcn::try_new(canonical(congestion)?).ok()?.value(),
        fragmentation,
    })
}

fn canonical<Number>(text: &str) -> Option<Number>
where
    Number: str::FromStr,
{
    is_canonical_number(text)
        .then(|| text.parse().ok())
        .flatten()
}

fn endpoints(local: &str, remote: &str) -> Option<(SocketAddr, SocketAddr)> {
    (is_canonical_port(local) && is_canonical_port(remote))
        .then(|| Some((local.parse().ok()?, remote.parse().ok()?)))
        .flatten()
}

fn hardware(text: &str) -> Option<[u8; 6]> {
    let pieces: [&str; 6] = exactly(text, ':')?;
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

#[must_use]
pub fn typed_count(note: &str) -> Option<u32> {
    let (word, count) = note.split_once(' ')?;
    if word != COUNT_NOTE {
        return None;
    }
    count.trim().parse().ok()
}

#[must_use]
pub fn entries<R>(input: R) -> Entries<R>
where
    R: BufRead,
{
    Entries {
        input,
        stage: Stage::Header,
        line: 0,
        bytes: Vec::new(),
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

#[cfg(feature = "fuzzing")]
#[must_use]
pub(crate) fn agrees_with_round_trip(bytes: &[u8]) -> bool {
    const LAYOUTS: [Layout; 4] = [Layout::One, Layout::Two, Layout::Three, Layout::Four];
    let Some((first, rest)) = bytes.split_first() else {
        return true;
    };
    let Ok(line) = str::from_utf8(rest) else {
        return true;
    };
    let index = usize::from(*first) & (LAYOUTS.len() - 1);
    let Some(layout) = LAYOUTS.get(index).copied() else {
        return true;
    };
    if line.contains(['\r', '\n']) {
        return true;
    }
    let text = format!("{TITLE} {}\n{line}\n", index + 1);
    let by_round_trip = parse(line, layout).filter(|entry| written(entry, layout) == line);
    let by_reader = match entries(text.as_bytes()).next() {
        Some(Ok(entry)) => Some(entry),
        Some(Err(_)) | None => None,
    };
    by_round_trip == by_reader
}

fn version(line: &str) -> Result<Layout, ReadError> {
    let number = line
        .strip_prefix(TITLE)
        .and_then(|rest| rest.strip_prefix(' '))
        .ok_or(ReadError::NotARecording)?;
    let found: u64 = number.parse().ok().ok_or(ReadError::NotARecording)?;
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
