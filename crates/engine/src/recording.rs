use std::fmt;
use std::io::BufRead;
use std::net::SocketAddrV4;
use std::str::{self, FromStr};
use std::time::{Duration, SystemTime};

use crate::adapter::{AdapterId, Origin, Sharing};
use crate::block::AddressBlock;
use crate::capture::Statistics;
use crate::datagram::{Datagram, Direction, Ports};

pub const FIRST_LINE: &str = "sniffer-recording 1";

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

const ORIGINS: [(Origin, &str); 4] = [
    (Origin::ThisPc, "this-pc"),
    (Origin::Console(Sharing::MobileHotspot), "mobile-hotspot"),
    (
        Origin::Console(Sharing::InternetConnectionSharing),
        "internet-connection-sharing",
    ),
    (Origin::Chosen, "chosen"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note(String);

impl Note {
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let line = one_line(text);
        let line = line.trim();
        (!line.is_empty()).then(|| Self(line.to_owned()))
    }
}

impl fmt::Display for Note {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub run: u64,
    pub origin: Origin,
    pub network: AddressBlock,
    pub adapter: AdapterId,
}

impl fmt::Display for Opening {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let origin = ORIGINS
            .iter()
            .find(|(origin, _)| *origin == self.origin)
            .map_or("", |(_, word)| word);
        write!(
            formatter,
            "{} {origin} {} {}",
            self.run,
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
        run: u64,
    },
    Closed {
        time: SystemTime,
        run: u64,
    },
    Datagram(Datagram),
    Note {
        time: SystemTime,
        note: Note,
    },
    Statistics {
        time: SystemTime,
        run: u64,
        statistics: Statistics,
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
            "{}.{:06}",
            since.as_secs(),
            since.subsec_micros()
        )
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Started { time, opening } => {
                write!(formatter, "{} started {opening}", Time(*time))
            }
            Self::Resumed { time, opening } => {
                write!(formatter, "{} resumed {opening}", Time(*time))
            }
            Self::Paused { time, run } => write!(formatter, "{} paused {run}", Time(*time)),
            Self::Closed { time, run } => write!(formatter, "{} closed {run}", Time(*time)),
            Self::Datagram(datagram) => {
                let direction = match datagram.direction {
                    Direction::Sent => "sent",
                    Direction::Received => "received",
                };
                write!(
                    formatter,
                    "{} {direction} {} {} {}",
                    Time(datagram.time),
                    SocketAddrV4::new(datagram.local, datagram.ports.local),
                    SocketAddrV4::new(datagram.remote, datagram.ports.remote),
                    datagram.bytes
                )
            }
            Self::Note { time, note } => write!(formatter, "{} note {note}", Time(*time)),
            Self::Statistics {
                time,
                run,
                statistics,
            } => write!(
                formatter,
                "{} statistics {run} {} {}",
                Time(*time),
                statistics.received,
                statistics.dropped
            ),
            Self::Ended { time } => write!(formatter, "{} ended", Time(*time)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnreadableLine;

impl FromStr for Entry {
    type Err = UnreadableLine;

    fn from_str(line: &str) -> Result<Self, Self::Err> {
        entry(line)
            .filter(|entry| entry.to_string() == line)
            .ok_or(UnreadableLine)
    }
}

fn entry(line: &str) -> Option<Entry> {
    let (time, rest) = line.split_once(' ')?;
    let time = moment(time)?;
    let (kind, fields) = rest.split_once(' ').unwrap_or((rest, ""));
    match kind {
        "started" => Some(Entry::Started {
            time,
            opening: opening(fields)?,
        }),
        "resumed" => Some(Entry::Resumed {
            time,
            opening: opening(fields)?,
        }),
        "paused" => Some(Entry::Paused {
            time,
            run: fields.parse().ok()?,
        }),
        "closed" => Some(Entry::Closed {
            time,
            run: fields.parse().ok()?,
        }),
        "sent" => datagram(time, Direction::Sent, fields).map(Entry::Datagram),
        "received" => datagram(time, Direction::Received, fields).map(Entry::Datagram),
        "note" => Some(Entry::Note {
            time,
            note: Note::new(fields)?,
        }),
        "statistics" => {
            let [run, received, dropped] = exactly(fields)?;
            Some(Entry::Statistics {
                time,
                run: run.parse().ok()?,
                statistics: Statistics {
                    received: received.parse().ok()?,
                    dropped: dropped.parse().ok()?,
                },
            })
        }
        "ended" => fields.is_empty().then_some(Entry::Ended { time }),
        _ => None,
    }
}

fn moment(text: &str) -> Option<SystemTime> {
    let (seconds, microseconds) = text.split_once('.')?;
    let microseconds = (microseconds.len() == 6)
        .then(|| microseconds.parse().ok())
        .flatten()?;
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds.parse().ok()?))?
        .checked_add(Duration::from_micros(microseconds))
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
        origin: ORIGINS
            .iter()
            .find(|(_, word)| *word == origin)
            .map(|(origin, _)| *origin)?,
        network: AddressBlock::try_from(network).ok()?,
        adapter: AdapterId::of(adapter),
    })
}

fn datagram(time: SystemTime, direction: Direction, fields: &str) -> Option<Datagram> {
    let [local, remote, bytes] = exactly(fields)?;
    let (local, remote) = (
        local.parse::<SocketAddrV4>().ok()?,
        remote.parse::<SocketAddrV4>().ok()?,
    );
    Some(Datagram {
        remote: *remote.ip(),
        local: *local.ip(),
        hardware: None,
        ports: Ports {
            local: local.port(),
            remote: remote.port(),
        },
        direction,
        bytes: bytes.parse().ok()?,
        time,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    NotARecording,
    Unreadable { line: usize },
    Cut { line: usize },
    Failed(String),
}

impl fmt::Display for ReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotARecording => formatter.write_str("This file isn't a Sniffer recording."),
            Self::Unreadable { line } => {
                write!(formatter, "Line {line} isn't a line Sniffer writes.")
            }
            Self::Cut { line } => write!(
                formatter,
                "The recording is cut short in line {line}, which was left out."
            ),
            Self::Failed(reason) => write!(formatter, "The recording can't be read: {reason}"),
        }
    }
}

pub struct Entries<R> {
    input: R,
    line: usize,
    bytes: Vec<u8>,
    is_done: bool,
}

pub fn entries<R: BufRead>(input: R) -> Entries<R> {
    Entries {
        input,
        line: 0,
        bytes: Vec::new(),
        is_done: false,
    }
}

enum Line<'text> {
    Whole(Option<&'text str>),
    Cut,
}

impl<R: BufRead> Entries<R> {
    fn next_line(&mut self) -> Option<Result<Line<'_>, ReadError>> {
        self.bytes.clear();
        match self.input.read_until(b'\n', &mut self.bytes) {
            Ok(0) => None,
            Ok(_) => {
                self.line += 1;
                Some(Ok(match self.bytes.strip_suffix(b"\n") {
                    Some(line) => {
                        Line::Whole(str::from_utf8(line.strip_suffix(b"\r").unwrap_or(line)).ok())
                    }
                    None => Line::Cut,
                }))
            }
            Err(error) => Some(Err(ReadError::Failed(error.to_string()))),
        }
    }

    fn first(&mut self) -> Option<ReadError> {
        match self.next_line() {
            Some(Ok(Line::Whole(Some(FIRST_LINE)))) => None,
            Some(Err(error)) => Some(error),
            Some(Ok(_)) | None => Some(ReadError::NotARecording),
        }
    }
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
        let line = self.line + 1;
        let item = match self.next_line()? {
            Ok(Line::Whole(text)) => text
                .and_then(|text| text.parse::<Entry>().ok())
                .ok_or(ReadError::Unreadable { line }),
            Ok(Line::Cut) => Err(ReadError::Cut { line }),
            Err(error) => Err(error),
        };
        self.is_done = item.is_err();
        Some(item)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use std::io::{self, Read};

    use super::{Entry, Note, Opening, ReadError, UnreadableLine, entries};
    use crate::adapter::{AdapterId, Origin, Sharing};
    use crate::block::AddressBlock;
    use crate::capture::Statistics;
    use crate::datagram::{Datagram, Direction, Ports};

    fn at(microseconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_micros(microseconds)
    }

    fn opening(run: u64, origin: Origin) -> Opening {
        Opening {
            run,
            origin,
            network: AddressBlock::try_from("192.168.137.0/24").expect("a block"),
            adapter: AdapterId::of("\\Device\\NPF_{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}"),
        }
    }

    fn datagram(direction: Direction, remote_port: u16) -> Datagram {
        Datagram {
            remote: Ipv4Addr::new(162, 159, 207, 0),
            local: Ipv4Addr::new(192, 168, 18, 17),
            hardware: None,
            ports: Ports {
                local: 57_365,
                remote: remote_port,
            },
            direction,
            bytes: 48,
            time: at(1_793_999_534_137_643),
        }
    }

    #[test]
    fn writes_each_kind_of_entry_on_one_line_and_reads_it_back() {
        let entries = [
            Entry::Started {
                time: at(1_793_999_534_000_000),
                opening: opening(1, Origin::ThisPc),
            },
            Entry::Resumed {
                time: at(1_793_999_534_000_001),
                opening: opening(2, Origin::Console(Sharing::MobileHotspot)),
            },
            Entry::Started {
                time: at(1_793_999_534_000_002),
                opening: opening(3, Origin::Console(Sharing::InternetConnectionSharing)),
            },
            Entry::Resumed {
                time: at(1_793_999_534_000_003),
                opening: opening(4, Origin::Chosen),
            },
            Entry::Paused {
                time: at(1_793_999_535_000_000),
                run: 4,
            },
            Entry::Closed {
                time: at(1_793_999_536_000_000),
                run: 4,
            },
            Entry::Datagram(datagram(Direction::Sent, 3478)),
            Entry::Datagram(datagram(Direction::Received, 61_455)),
            Entry::Note {
                time: at(1_793_999_540_512_000),
                note: Note::new("friend left").expect("a note"),
            },
            Entry::Statistics {
                time: at(1_793_999_541_000_000),
                run: 4,
                statistics: Statistics {
                    received: 530_002,
                    dropped: 3,
                },
            },
            Entry::Ended {
                time: at(1_793_999_600_000_000),
            },
        ];
        for entry in entries {
            let line = entry.to_string();
            assert!(!line.contains(['\n', '\r']), "{line}");
            assert_eq!(line.parse::<Entry>(), Ok(entry), "{line}");
        }
    }

    #[test]
    fn writes_the_lines_a_reader_of_the_format_expects() {
        assert_eq!(
            Entry::Datagram(datagram(Direction::Sent, 3478)).to_string(),
            "1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48"
        );
        assert_eq!(
            Entry::Datagram(datagram(Direction::Received, 61_455)).to_string(),
            "1793999534.137643 received 192.168.1.17:57365 162.159.207.0:61455 48"
        );
        assert_eq!(
            Entry::Started {
                time: at(1_793_999_534_000_000),
                opening: opening(1, Origin::Console(Sharing::MobileHotspot)),
            }
            .to_string(),
            "1793999534.000000 started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}"
        );
        assert_eq!(
            Entry::Statistics {
                time: at(1_793_999_541_000_050),
                run: 1,
                statistics: Statistics {
                    received: 530_002,
                    dropped: 0
                },
            }
            .to_string(),
            "1793999541.000050 statistics 1 530002 0"
        );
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
    fn keeps_an_opening_on_one_line_whatever_its_adapter_is_named() {
        let mut opening = opening(1, Origin::ThisPc);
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
            assert_eq!(line.parse::<Entry>(), Err(UnreadableLine), "{line}");
        }
    }

    const RECORDING: &str = "sniffer-recording 1\n\
        1793999534.000000 started 1 this-pc 192.168.1.0/24 {8EAF1B11}\n\
        1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48\r\n\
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
    }

    #[test]
    fn refuses_a_file_that_is_not_a_recording() {
        for text in [
            "",
            "sniffer-recording 1",
            "sniffer-recording 2\n1793999600.000000 ended\n",
            "1793999600.000000 ended\n",
        ] {
            assert_eq!(read(text), [Err(ReadError::NotARecording)], "{text}");
        }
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

    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the disk is gone"))
        }
    }

    #[test]
    fn says_why_a_recording_could_not_be_read() {
        let read: Vec<_> = entries(io::BufReader::new(
            RECORDING.as_bytes().take(20).chain(Broken),
        ))
        .collect();
        assert_eq!(
            read,
            [Err(ReadError::Failed("the disk is gone".to_owned()))]
        );
        assert_eq!(
            [
                ReadError::NotARecording,
                ReadError::Unreadable { line: 5 },
                ReadError::Cut { line: 6 },
                ReadError::Failed("the disk is gone".to_owned()),
            ]
            .map(|error| error.to_string()),
            [
                "This file isn't a Sniffer recording.",
                "Line 5 isn't a line Sniffer writes.",
                "The recording is cut short in line 6, which was left out.",
                "The recording can't be read: the disk is gone",
            ]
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
            [Err(ReadError::Failed("the disk is gone".to_owned()))]
        );
    }
}
