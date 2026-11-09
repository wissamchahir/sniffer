use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::iter;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use crate::capturing::Feed;
use crate::database::{Database, DatabaseError, Statement, Value};
use crate::datagram::{Datagram, Direction};
use crate::peers::Traffic;
use crate::service::Moment;
use crate::storage::columns::{address, millis, time};

pub(crate) const SAVE_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Health {
    #[default]
    Clean,
    Unsaved {
        since: Instant,
    },
    Failing {
        since: Instant,
        error: DatabaseError,
    },
}

impl Health {
    pub(crate) fn error(&self) -> Option<&DatabaseError> {
        match self {
            Self::Failing { error, .. } => Some(error),
            Self::Clean | Self::Unsaved { .. } => None,
        }
    }

    fn due(&self) -> Option<Instant> {
        match self {
            Self::Clean => None,
            Self::Unsaved { since } | Self::Failing { since, .. } => {
                since.checked_add(SAVE_INTERVAL)
            }
        }
    }

    fn mark_unsaved(&mut self, now: Moment) {
        if matches!(self, Self::Clean) {
            *self = Self::Unsaved { since: now.instant };
        }
    }
}

const LAYOUT_1: &str = "
    CREATE TABLE sniffs(number INTEGER PRIMARY KEY, started INTEGER NOT NULL) STRICT;
    CREATE TABLE joins(
        sniff INTEGER NOT NULL REFERENCES sniffs(number),
        address INTEGER NOT NULL,
        first INTEGER NOT NULL,
        last INTEGER NOT NULL,
        packets_sent INTEGER NOT NULL,
        bytes_sent INTEGER NOT NULL,
        packets_received INTEGER NOT NULL,
        bytes_received INTEGER NOT NULL,
        PRIMARY KEY(sniff, address, first)
    ) STRICT;
    CREATE INDEX joins_by_address ON joins(address, first);
    CREATE TABLE peers(
        address INTEGER PRIMARY KEY,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        sniffs INTEGER NOT NULL,
        joins INTEGER NOT NULL
    ) STRICT;
";

const LAYOUT_2: &str = "
    CREATE TABLE joins_by_number(
        number INTEGER PRIMARY KEY,
        sniff INTEGER NOT NULL REFERENCES sniffs(number),
        address INTEGER NOT NULL,
        first INTEGER NOT NULL,
        last INTEGER NOT NULL,
        packets_sent INTEGER NOT NULL,
        bytes_sent INTEGER NOT NULL,
        packets_received INTEGER NOT NULL,
        bytes_received INTEGER NOT NULL
    ) STRICT;
    INSERT INTO joins_by_number(number, sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received)
        SELECT rowid, sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received FROM joins;
    DROP TABLE joins;
    ALTER TABLE joins_by_number RENAME TO joins;
    CREATE INDEX joins_by_address ON joins(address, first);
";

const LAYOUT_3: &str = "ALTER TABLE sniffs DROP COLUMN started;";

const LAYOUT_4: &str = "
    CREATE TABLE joins_by_text(
        number INTEGER PRIMARY KEY,
        sniff INTEGER NOT NULL REFERENCES sniffs(number),
        address TEXT NOT NULL,
        first INTEGER NOT NULL,
        last INTEGER NOT NULL,
        packets_sent INTEGER NOT NULL,
        bytes_sent INTEGER NOT NULL,
        packets_received INTEGER NOT NULL,
        bytes_received INTEGER NOT NULL
    ) STRICT;
    INSERT INTO joins_by_text(number, sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received)
        SELECT number, sniff, printf('%d.%d.%d.%d', (address >> 24) & 255, (address >> 16) & 255, (address >> 8) & 255, address & 255), first, last, packets_sent, bytes_sent, packets_received, bytes_received FROM joins;
    DROP TABLE joins;
    ALTER TABLE joins_by_text RENAME TO joins;
    CREATE INDEX joins_by_address ON joins(address, first);
    CREATE TABLE peers_by_text(
        address TEXT PRIMARY KEY,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        sniffs INTEGER NOT NULL,
        joins INTEGER NOT NULL
    ) STRICT;
    INSERT INTO peers_by_text(address, first_seen, last_seen, sniffs, joins)
        SELECT printf('%d.%d.%d.%d', (address >> 24) & 255, (address >> 16) & 255, (address >> 8) & 255, address & 255), first_seen, last_seen, sniffs, joins FROM peers;
    DROP TABLE peers;
    ALTER TABLE peers_by_text RENAME TO peers;
";

pub(crate) const LAYOUTS: &[&str] = &[LAYOUT_1, LAYOUT_2, LAYOUT_3, LAYOUT_4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredJoin {
    pub sniff: i64,
    pub first: SystemTime,
    pub last: SystemTime,
    pub sent: Traffic,
    pub received: Traffic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerHistory {
    pub address: IpAddr,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub sniffs: u64,
    pub joins: Vec<StoredJoin>,
    pub join_count: u64,
}

impl PeerHistory {
    #[must_use]
    pub fn rejoins(&self) -> u64 {
        self.join_count.saturating_sub(self.sniffs)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinState {
    Unsaved,
    Saved(i64),
    Changed(i64),
}

impl JoinState {
    fn is_dirty(self) -> bool {
        !matches!(self, Self::Saved(_))
    }

    fn number(self) -> Option<i64> {
        match self {
            Self::Unsaved => None,
            Self::Saved(number) | Self::Changed(number) => Some(number),
        }
    }

    fn changed(self) -> Self {
        match self {
            Self::Unsaved => Self::Unsaved,
            Self::Saved(number) | Self::Changed(number) => Self::Changed(number),
        }
    }
}

struct OpenJoin {
    state: JoinState,
    first: SystemTime,
    last: SystemTime,
    sent: Traffic,
    received: Traffic,
    is_rejoin: bool,
}

impl OpenJoin {
    fn starting(datagram: &Datagram) -> Self {
        Self {
            state: JoinState::Unsaved,
            first: datagram.time,
            last: datagram.time,
            sent: Traffic::default(),
            received: Traffic::default(),
            is_rejoin: false,
        }
    }

    fn rejoining(datagram: &Datagram) -> Self {
        Self {
            is_rejoin: true,
            ..Self::starting(datagram)
        }
    }
}

struct Joins {
    latest: OpenJoin,
    earlier: Vec<OpenJoin>,
}

impl Joins {
    fn starting(datagram: &Datagram) -> Self {
        Self {
            latest: OpenJoin::starting(datagram),
            earlier: Vec::new(),
        }
    }

    fn is_dirty(&self) -> bool {
        self.latest.state.is_dirty() || self.earlier.iter().any(|open| open.state.is_dirty())
    }

    fn each(&self) -> impl Iterator<Item = &OpenJoin> {
        self.earlier.iter().chain(iter::once(&self.latest))
    }

    fn at_mut(&mut self, index: usize) -> Option<&mut OpenJoin> {
        if index == self.earlier.len() {
            Some(&mut self.latest)
        } else {
            self.earlier.get_mut(index)
        }
    }
}

struct Sniff {
    number: Option<i64>,
    joins: BTreeMap<IpAddr, Joins>,
}

impl Sniff {
    fn new() -> Self {
        Self {
            number: None,
            joins: BTreeMap::new(),
        }
    }

    fn is_dirty(&self) -> bool {
        self.joins.values().any(Joins::is_dirty)
    }
}

#[derive(Default)]
pub(crate) struct HistoryRecorder {
    open: Option<Sniff>,
    closed: Vec<Sniff>,
    health: Health,
}

impl HistoryRecorder {
    pub(crate) fn health(&self) -> &Health {
        &self.health
    }

    pub(crate) fn due(&self) -> Option<Instant> {
        self.health.due()
    }

    pub(crate) fn feed(&mut self, feed: &Feed, history: &Database, now: Moment) {
        match feed {
            Feed::Started(_) => {
                self.end_sniff();
                self.open = Some(Sniff::new());
                let _ = self.save(history, now);
            }
            Feed::Resumed(_) => {
                self.open.get_or_insert_with(Sniff::new);
            }
            Feed::Datagram(datagram) => self.heard(*datagram, false, now),
            Feed::Paused(_) => {
                let _ = self.save(history, now);
            }
            Feed::Closed(_) => {
                self.end_sniff();
                let _ = self.save(history, now);
            }
        }
    }

    fn end_sniff(&mut self) {
        self.closed.extend(self.open.take().filter(Sniff::is_dirty));
    }

    pub(crate) fn heard(&mut self, datagram: Datagram, is_join_start: bool, now: Moment) {
        self.heard_at(datagram.remote, datagram, is_join_start, now);
    }

    fn heard_at(&mut self, remote: IpAddr, datagram: Datagram, is_join_start: bool, now: Moment) {
        let Some(sniff) = &mut self.open else {
            return;
        };
        let (joins, is_join_start) = match sniff.joins.entry(remote) {
            Entry::Occupied(occupied) => (occupied.into_mut(), is_join_start),
            Entry::Vacant(vacant) => (vacant.insert(Joins::starting(&datagram)), false),
        };
        if is_join_start {
            let started = OpenJoin::rejoining(&datagram);
            joins
                .earlier
                .push(std::mem::replace(&mut joins.latest, started));
        }
        let open = &mut joins.latest;
        let traffic = match datagram.direction {
            Direction::Sent => &mut open.sent,
            Direction::Received => &mut open.received,
        };
        traffic.packets = traffic.packets.saturating_add(1);
        traffic.bytes = traffic.bytes.saturating_add(u64::from(datagram.bytes));
        open.first = open.first.min(datagram.time);
        open.last = open.last.max(datagram.time);
        open.state = open.state.changed();
        self.health.mark_unsaved(now);
    }

    pub(crate) fn save(&mut self, history: &Database, now: Moment) -> Result<(), DatabaseError> {
        let is_open_unsaved = self.open.as_ref().is_some_and(Sniff::is_dirty);
        if self.closed.is_empty() && !is_open_unsaved {
            self.health = Health::Clean;
            return Ok(());
        }
        let mut failure = None;
        let mut kept = Vec::new();
        for sniff in self.closed.drain(..) {
            if let Some(error) = history
                .transaction(|history| write_sniff(history, &sniff))
                .err()
            {
                failure.get_or_insert(error);
                kept.push(sniff);
            }
        }
        self.closed = kept;
        if let Some(sniff) = self.open.as_mut().filter(|_| is_open_unsaved) {
            match history.transaction(|history| write_sniff(history, sniff)) {
                Ok(written) => {
                    sniff.number = Some(written.number);
                    for saved in &written.joins {
                        if let Some(open) = sniff
                            .joins
                            .get_mut(&saved.peer)
                            .and_then(|joins| joins.at_mut(saved.index))
                        {
                            open.state = JoinState::Saved(saved.number);
                        }
                    }
                }
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        if let Some(error) = failure {
            self.health = Health::Failing {
                since: now.instant,
                error: error.clone(),
            };
            Err(error)
        } else {
            self.health = Health::Clean;
            Ok(())
        }
    }
}

struct WrittenSniff {
    number: i64,
    joins: Vec<WrittenJoin>,
}

struct WrittenJoin {
    peer: IpAddr,
    index: usize,
    number: i64,
}

struct JoinRow {
    sniff: i64,
    address: String,
    first: SystemTime,
    last: SystemTime,
    sent: Traffic,
    received: Traffic,
}

impl JoinRow {
    fn inserting(&self) -> [(&str, Value<'_>); 8] {
        [
            (":sniff", Value::Integer(self.sniff)),
            (":address", Value::Text(&self.address)),
            (":first", Value::Integer(millis(self.first))),
            (":last", Value::Integer(millis(self.last))),
            (":packets_sent", Value::Integer(stored(self.sent.packets))),
            (":bytes_sent", Value::Integer(stored(self.sent.bytes))),
            (
                ":packets_received",
                Value::Integer(stored(self.received.packets)),
            ),
            (
                ":bytes_received",
                Value::Integer(stored(self.received.bytes)),
            ),
        ]
    }

    fn updating(&self, number: i64) -> [(&str, Value<'_>); 7] {
        [
            (":first", Value::Integer(millis(self.first))),
            (":last", Value::Integer(millis(self.last))),
            (":packets_sent", Value::Integer(stored(self.sent.packets))),
            (":bytes_sent", Value::Integer(stored(self.sent.bytes))),
            (
                ":packets_received",
                Value::Integer(stored(self.received.packets)),
            ),
            (
                ":bytes_received",
                Value::Integer(stored(self.received.bytes)),
            ),
            (":number", Value::Integer(number)),
        ]
    }
}

fn insert_join(insert: &mut Statement<'_>, row: &JoinRow) -> Result<i64, DatabaseError> {
    let mut number = 0;
    insert.rows_named(&row.inserting(), |answer| {
        number = answer.required_integer(0)?;
        Ok(())
    })?;
    Ok(number)
}

fn write_sniff(history: &Database, sniff: &Sniff) -> Result<WrittenSniff, DatabaseError> {
    let sniff_number = if let Some(sniff_number) = sniff.number {
        sniff_number
    } else {
        let mut inserted = 0;
        history
            .prepare("INSERT INTO sniffs DEFAULT VALUES RETURNING number")?
            .rows(&[], |row| {
                inserted = row.required_integer(0)?;
                Ok(())
            })?;
        inserted
    };
    let mut insert = history.prepare(INSERT_JOIN)?;
    let mut update = history.prepare(UPDATE_JOIN)?;
    let mut count = history.prepare(COUNT_PEER)?;
    let mut rejoin = history.prepare(COUNT_REJOIN)?;
    let mut touch = history.prepare(TOUCH_PEER)?;
    let mut written = Vec::new();
    for (peer, joins) in sniff.joins.iter().filter(|(_, joins)| joins.is_dirty()) {
        let address = peer.to_string();
        for (index, open) in joins
            .each()
            .enumerate()
            .filter(|(_, open)| open.state.is_dirty())
        {
            let first = Value::Integer(millis(open.first));
            let last = Value::Integer(millis(open.last));
            let row = JoinRow {
                sniff: sniff_number,
                address: address.clone(),
                first: open.first,
                last: open.last,
                sent: open.sent,
                received: open.received,
            };
            match open.state.number() {
                None => {
                    let join_number = insert_join(&mut insert, &row)?;
                    written.push(WrittenJoin {
                        peer: *peer,
                        index,
                        number: join_number,
                    });
                    if open.is_rejoin {
                        rejoin.run(&[Value::Text(&address), first, last])?;
                    } else {
                        count.run(&[Value::Text(&address), first, last])?;
                    }
                }
                Some(join_number) => {
                    let number = if update.run_named(&row.updating(join_number))? == 0 {
                        insert_join(&mut insert, &row)?
                    } else {
                        join_number
                    };
                    written.push(WrittenJoin {
                        peer: *peer,
                        index,
                        number,
                    });
                    touch.run(&[Value::Text(&address), first, last])?;
                }
            }
        }
    }
    Ok(WrittenSniff {
        number: sniff_number,
        joins: written,
    })
}

const INSERT_JOIN: &str = "INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) VALUES (:sniff, :address, :first, :last, :packets_sent, :bytes_sent, :packets_received, :bytes_received) RETURNING number";
const UPDATE_JOIN: &str = "UPDATE joins SET first = :first, last = :last, packets_sent = :packets_sent, bytes_sent = :bytes_sent, packets_received = :packets_received, bytes_received = :bytes_received WHERE number = :number";
const COUNT_PEER: &str = "INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) VALUES (?1, ?2, ?3, 1, 1) ON CONFLICT(address) DO UPDATE SET first_seen = min(first_seen, ?2), last_seen = max(last_seen, ?3), sniffs = sniffs + 1, joins = joins + 1";
const COUNT_REJOIN: &str = "INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) VALUES (?1, ?2, ?3, 0, 1) ON CONFLICT(address) DO UPDATE SET first_seen = min(first_seen, ?2), last_seen = max(last_seen, ?3), joins = joins + 1";
const TOUCH_PEER: &str = "UPDATE peers SET first_seen = min(first_seen, ?2), last_seen = max(last_seen, ?3) WHERE address = ?1";

fn stored(count: u64) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

fn counted(count: i64) -> Result<u64, DatabaseError> {
    u64::try_from(count).map_err(|_| DatabaseError::refused("the storage holds a count below zero"))
}

pub(crate) fn everyone(history: &Database) -> Result<Vec<PeerHistory>, DatabaseError> {
    summaries(
        history,
        "SELECT address, first_seen, last_seen, sniffs, joins FROM peers ORDER BY last_seen DESC, address",
        &[],
    )
}

fn summaries(
    history: &Database,
    sql: &str,
    values: &[Value<'_>],
) -> Result<Vec<PeerHistory>, DatabaseError> {
    let mut found = Vec::new();
    history.prepare(sql)?.rows(values, |row| {
        found.push(PeerHistory {
            address: address(&row.required_text(0)?)?,
            first_seen: time(row.required_integer(1)?)?,
            last_seen: time(row.required_integer(2)?)?,
            sniffs: counted(row.required_integer(3)?)?,
            join_count: counted(row.required_integer(4)?)?,
            joins: Vec::new(),
        });
        Ok(())
    })?;
    Ok(found)
}

pub(crate) fn peer(history: &Database, peer: IpAddr) -> Result<Option<PeerHistory>, DatabaseError> {
    let text = peer.to_string();
    let mut found = summaries(
        history,
        "SELECT address, first_seen, last_seen, sniffs, joins FROM peers WHERE address = ?",
        &[Value::Text(&text)],
    )?
    .pop();
    if let Some(found) = &mut found {
        history
            .prepare("SELECT sniff, first, last, packets_sent, bytes_sent, packets_received, bytes_received FROM joins WHERE address = ? ORDER BY first, number")?
            .rows(&[Value::Text(&text)], |row| {
                found.joins.push(StoredJoin {
                    sniff: row.required_integer(0)?,
                    first: time(row.required_integer(1)?)?,
                    last: time(row.required_integer(2)?)?,
                    sent: Traffic { packets: counted(row.required_integer(3)?)?, bytes: counted(row.required_integer(4)?)? },
                    received: Traffic { packets: counted(row.required_integer(5)?)?, bytes: counted(row.required_integer(6)?)? },
                });
                Ok(())
            })?;
    }
    Ok(found)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime};

    use super::{Health, HistoryRecorder, SAVE_INTERVAL, StoredJoin, everyone, peer};
    use crate::capture::CaptureEvent;
    use crate::capturing::{CaptureService, CaptureState, Capturing, Closing, Command, Feed, Run};
    use crate::database::Database;
    use crate::database::tests::Scratch;
    use crate::datagram::{AddressReading, Datagram, Direction};
    use crate::peers::Traffic;
    use crate::service::tests::until;
    use crate::service::{Changes, Moment, start};
    use crate::special::Registry;
    use crate::storage::files::{File, number};
    use crate::test_support::{FRIEND, Opening, THIS_PC, TestCapture};

    const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

    pub(crate) struct OnePc;

    impl OnePc {
        pub(crate) fn quiet() -> TestCapture {
            TestCapture::opened()
        }

        pub(crate) fn panicking() -> TestCapture {
            TestCapture {
                opening: Opening::Panics,
                ..TestCapture::opened()
            }
        }

        pub(crate) fn delivering(datagrams: Vec<Datagram>) -> TestCapture {
            TestCapture::with(
                vec![crate::test_support::wi_fi()],
                Opening::Delivers(datagrams.into_iter().map(CaptureEvent::Datagram).collect()),
            )
        }
    }

    pub(crate) fn datagram_at(remote: Ipv4Addr, direction: Direction, bytes: u16) -> Datagram {
        Datagram {
            ports: crate::datagram::Ports {
                local: 3074,
                remote: 3074,
            },
            remote: remote.into(),
            reading: AddressReading::Ipv4Header,
            local: THIS_PC.into(),
            hardware: None,
            direction,
            bytes,
            time: SystemTime::now(),
        }
    }

    pub(crate) fn real_run() -> Run {
        let changes = Changes::default();
        let capture = start(
            Capturing::default(),
            &changes.doorbell(),
            |publisher, mailbox| {
                CaptureService::new(
                    publisher,
                    Box::new(OnePc::quiet()),
                    mailbox,
                    Arc::new(Registry::built_in()),
                )
            },
        )
        .expect("the capture starts");
        assert!(until(&changes, Duration::from_secs(1), || capture
            .read(|capturing| capturing.npcap().is_some())));
        assert!(capture.send(Command::start()));
        let live = |capturing: &Capturing| match capturing.state() {
            CaptureState::Capturing { run, .. } => Some(run.clone()),
            _ => None,
        };
        assert!(until(&changes, Duration::from_secs(1), || capture
            .read(|capturing| live(capturing).is_some())));
        assert_eq!(live(&Capturing::default()), None);
        capture.read(live).expect("a live run")
    }

    pub(crate) struct Clock(Instant);

    impl Clock {
        pub(crate) fn new() -> Self {
            Self(Instant::now())
        }

        pub(crate) fn at(&self, seconds: u64) -> Moment {
            Moment {
                instant: self.0 + Duration::from_secs(seconds),
                wall: wall(seconds),
            }
        }
    }

    pub(crate) fn wall(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + seconds)
    }

    pub(crate) fn datagram(
        remote: Ipv4Addr,
        direction: Direction,
        bytes: u16,
        seconds: u64,
    ) -> Feed {
        Feed::Datagram(datagram_of(remote, direction, bytes, seconds))
    }

    fn datagram_of(remote: Ipv4Addr, direction: Direction, bytes: u16, seconds: u64) -> Datagram {
        Datagram {
            ports: crate::datagram::Ports {
                local: 3074,
                remote: 3074,
            },
            remote: remote.into(),
            reading: AddressReading::Ipv4Header,
            local: Ipv4Addr::new(192, 168, 18, 17).into(),
            hardware: None,
            direction,
            bytes,
            time: wall(seconds),
        }
    }

    fn joins(history: &Database) -> i64 {
        number(history, "SELECT count(*) FROM joins").expect("a count")
    }

    fn feed(recorder: &mut HistoryRecorder, history: &Database, heard: &Feed, moment: Moment) {
        recorder.feed(heard, history, moment);
    }

    fn is_failing(recorder: &HistoryRecorder) -> bool {
        matches!(recorder.health(), Health::Failing { .. })
    }

    #[test]
    fn a_rejoining_datagram_starts_a_new_join_so_the_later_packet_is_not_in_the_old_one() {
        let scratch = Scratch::new("history-rejoin-order");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let mut recorder = HistoryRecorder::default();
        feed(&mut recorder, &history, &Feed::Started(run), clock.at(0));
        recorder.heard(
            datagram_of(FRIEND, Direction::Sent, 10, 1),
            false,
            clock.at(1),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Sent, 20, 2),
            false,
            clock.at(2),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Received, 30, 3),
            true,
            clock.at(3),
        );
        recorder.heard(
            datagram_of(FRIEND, Direction::Received, 40, 4),
            false,
            clock.at(4),
        );
        recorder.save(&history, clock.at(5)).expect("it saves");
        let found = peer(&history, FRIEND.into())
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count, found.rejoins()), (1, 2, 1));
        let joins: Vec<(SystemTime, SystemTime, u64, u64)> = found
            .joins
            .iter()
            .map(|join| {
                (
                    join.first,
                    join.last,
                    join.sent.packets,
                    join.received.packets,
                )
            })
            .collect();
        assert_eq!(joins, [(wall(1), wall(2), 2, 0), (wall(3), wall(4), 0, 2)]);
    }

    #[test]
    fn a_join_whose_first_moves_onto_another_join_is_still_saved() {
        let scratch = Scratch::new("history-first-collision");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 5),
            clock.at(1),
        );
        recorder.save(&history, clock.at(6)).expect("it saves");
        recorder.heard(
            datagram_of(FRIEND, Direction::Received, 20, 9),
            true,
            clock.at(7),
        );
        recorder
            .save(&history, clock.at(8))
            .expect("it saves the rejoin");
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 30, 5),
            clock.at(9),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 40, 10),
            clock.at(10),
        );
        recorder
            .save(&history, clock.at(11))
            .expect("it saves the join whose first moved");
        let found = peer(&history, FRIEND.into())
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count, found.rejoins()), (1, 2, 1));
        assert_eq!((found.first_seen, found.last_seen), (wall(5), wall(10)));
        let joins: Vec<(SystemTime, SystemTime, u64, u64, u64, u64)> = found
            .joins
            .iter()
            .map(|join| {
                (
                    join.first,
                    join.last,
                    join.sent.packets,
                    join.sent.bytes,
                    join.received.packets,
                    join.received.bytes,
                )
            })
            .collect();
        assert_eq!(
            joins,
            [
                (wall(5), wall(5), 1, 10, 0, 0),
                (wall(5), wall(10), 1, 30, 2, 60),
            ]
        );
    }

    #[test]
    fn counts_each_join_after_the_first_in_a_sniff_as_a_rejoin() {
        let found = super::PeerHistory {
            address: FRIEND.into(),
            first_seen: wall(0),
            last_seen: wall(9),
            sniffs: 2,
            joins: Vec::new(),
            join_count: 5,
        };
        assert_eq!(found.rejoins(), 3);
    }

    #[test]
    fn counts_in_memory_and_saves_five_seconds_after_the_first_unsaved_packet() {
        let scratch = Scratch::new("history-interval");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let mut recorder = HistoryRecorder::default();
        assert_eq!(recorder.due(), None);
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 100, 1),
            clock.at(1),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 60, 2),
            clock.at(2),
        );
        assert_eq!(recorder.due(), Some(clock.at(1).instant + SAVE_INTERVAL));
        assert_eq!(joins(&history), 0);
        recorder.save(&history, clock.at(6)).expect("it saves");
        assert_eq!(recorder.due(), None);
        assert_eq!(joins(&history), 1);
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 40, 9),
            clock.at(9),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Paused(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(10),
        );
        assert_eq!(recorder.due(), None);
        feed(
            &mut recorder,
            &history,
            &Feed::Resumed(run.clone()),
            clock.at(11),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(SERVER, Direction::Received, 1200, 12),
            clock.at(12),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Closed(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(13),
        );
        assert_eq!(recorder.due(), None);
        let found = peer(&history, FRIEND.into())
            .expect("a query")
            .expect("the friend is in history");
        assert_eq!((found.sniffs, found.join_count, found.rejoins()), (1, 1, 0));
        assert_eq!((found.first_seen, found.last_seen), (wall(1), wall(9)));
        assert_eq!(
            found.joins,
            [StoredJoin {
                sniff: 1,
                first: wall(1),
                last: wall(9),
                sent: Traffic {
                    packets: 2,
                    bytes: 140
                },
                received: Traffic {
                    packets: 1,
                    bytes: 60
                },
            }]
        );
        let addresses: Vec<IpAddr> = everyone(&history)
            .expect("a query")
            .iter()
            .map(|found| found.address)
            .collect();
        assert_eq!(addresses, [IpAddr::from(SERVER), IpAddr::from(FRIEND)]);
        assert_eq!(peer(&history, Ipv4Addr::new(192, 0, 2, 1).into()), Ok(None));
    }

    #[test]
    fn a_new_sniff_closes_the_last_and_counts_the_peer_again() {
        let scratch = Scratch::new("history-sniffs");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 0),
            clock.at(0),
        );
        assert_eq!(recorder.due(), None);
        feed(
            &mut recorder,
            &history,
            &Feed::Resumed(run.clone()),
            clock.at(1),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Resumed(run.clone()),
            clock.at(1),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 2),
            clock.at(2),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(3),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 4),
            clock.at(4),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 3),
            clock.at(5),
        );
        recorder.save(&history, clock.at(9)).expect("it saves");
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 1),
            clock.at(10),
        );
        recorder.save(&history, clock.at(15)).expect("it saves");
        let found = peer(&history, FRIEND.into())
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count), (2, 2));
        assert_eq!((found.first_seen, found.last_seen), (wall(1), wall(4)));
        let spans: Vec<(i64, SystemTime, SystemTime)> = found
            .joins
            .iter()
            .map(|join| (join.sniff, join.first, join.last))
            .collect();
        assert_eq!(spans, [(2, wall(1), wall(4)), (1, wall(2), wall(2))]);
    }

    #[test]
    fn keeps_unsaved_counts_after_a_failed_save_and_tries_again_later() {
        let scratch = Scratch::new("history-failed");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(real_run()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        refuse_joins(&history);
        assert!(recorder.save(&history, clock.at(6)).is_err());
        assert_eq!(recorder.due(), Some(clock.at(6).instant + SAVE_INTERVAL));
        feed(
            &mut recorder,
            &history,
            &Feed::Closed(Closing {
                run: real_run().number,
                statistics: None,
            }),
            clock.at(7),
        );
        assert!(is_failing(&recorder));
        make_room(&history);
        recorder.save(&history, clock.at(12)).expect("it saves now");
        assert_eq!(joins(&history), 1);
        history.execute("DROP TABLE peers;").expect("a broken file");
        assert!(peer(&history, FRIEND.into()).is_err());
        assert!(everyone(&history).is_err());
    }

    fn refuse_joins(history: &Database) {
        history
            .execute("CREATE TRIGGER refuse BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
            .expect("a full disk");
    }

    fn make_room(history: &Database) {
        history.execute("DROP TRIGGER refuse;").expect("room again");
    }

    fn refuse_joins_for(history: &Database, peer: Ipv4Addr) {
        history
            .execute(&format!(
                "CREATE TRIGGER refuse BEFORE INSERT ON joins WHEN NEW.address = '{peer}' BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            ))
            .expect("a full disk");
    }

    fn join_spans(history: &Database, address: IpAddr) -> Vec<(SystemTime, SystemTime, u64, u64)> {
        peer(history, address)
            .expect("a query")
            .map(|found| {
                found
                    .joins
                    .iter()
                    .map(|join| {
                        (
                            join.first,
                            join.last,
                            join.sent.packets,
                            join.received.packets,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn spans(history: &Database) -> Vec<(i64, SystemTime, SystemTime)> {
        peer(history, FRIEND.into())
            .expect("a query")
            .map(|found| {
                found
                    .joins
                    .iter()
                    .map(|join| (join.sniff, join.first, join.last))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn a_failure_survives_a_resume_and_a_later_packet_until_a_save_succeeds() {
        let scratch = Scratch::new("history-failure-resumed");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        refuse_joins(&history);
        feed(
            &mut recorder,
            &history,
            &Feed::Paused(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(2),
        );
        assert!(is_failing(&recorder));
        assert_eq!(recorder.due(), Some(clock.at(2).instant + SAVE_INTERVAL));
        feed(
            &mut recorder,
            &history,
            &Feed::Resumed(run.clone()),
            clock.at(3),
        );
        assert!(is_failing(&recorder));
        assert_eq!(recorder.due(), Some(clock.at(2).instant + SAVE_INTERVAL));
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 4),
            clock.at(4),
        );
        assert!(is_failing(&recorder));
        assert_eq!(recorder.due(), Some(clock.at(2).instant + SAVE_INTERVAL));
        make_room(&history);
        recorder.save(&history, clock.at(7)).expect("it saves now");
        assert_eq!(recorder.health(), &Health::Clean);
        assert_eq!(recorder.due(), None);
    }

    #[test]
    fn a_failed_save_at_the_end_of_a_sniff_keeps_the_next_sniff_apart() {
        let scratch = Scratch::new("history-failed-close");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        refuse_joins(&history);
        feed(
            &mut recorder,
            &history,
            &Feed::Closed(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(2),
        );
        assert!(is_failing(&recorder));
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(3),
        );
        assert!(is_failing(&recorder));
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 11),
            clock.at(11),
        );
        make_room(&history);
        feed(
            &mut recorder,
            &history,
            &Feed::Closed(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(12),
        );
        assert_eq!(recorder.due(), None);
        assert_eq!(
            spans(&history),
            [(1, wall(1), wall(1)), (2, wall(11), wall(11))]
        );
        let found = peer(&history, FRIEND.into())
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count), (2, 2));
    }

    #[test]
    fn packets_heard_while_the_disk_refuses_wait_for_the_next_save() {
        let scratch = Scratch::new("history-failed-open");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let mut recorder = HistoryRecorder::default();
        refuse_joins(&history);
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Paused(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(2),
        );
        assert!(is_failing(&recorder));
        assert_eq!(recorder.due(), Some(clock.at(2).instant + SAVE_INTERVAL));
        make_room(&history);
        feed(
            &mut recorder,
            &history,
            &Feed::Closed(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(7),
        );
        assert_eq!(spans(&history), [(1, wall(1), wall(1))]);
    }

    #[test]
    fn a_sniff_that_cannot_be_written_does_not_hold_back_a_later_one() {
        let scratch = Scratch::new("history-one-bad-sniff");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let mut recorder = HistoryRecorder::default();
        refuse_joins_for(&history, FRIEND);
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(2),
        );
        assert!(is_failing(&recorder));
        feed(
            &mut recorder,
            &history,
            &datagram(SERVER, Direction::Received, 20, 3),
            clock.at(3),
        );
        feed(
            &mut recorder,
            &history,
            &Feed::Paused(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(4),
        );
        assert!(is_failing(&recorder));
        assert_eq!(join_spans(&history, FRIEND.into()), []);
        assert_eq!(
            join_spans(&history, SERVER.into()),
            [(wall(3), wall(3), 0, 1)]
        );
        make_room(&history);
        recorder.save(&history, clock.at(9)).expect("it saves now");
        assert_eq!(
            join_spans(&history, FRIEND.into()),
            [(wall(1), wall(1), 1, 0)]
        );
        assert_eq!(recorder.due(), None);
    }

    #[test]
    fn a_join_row_gone_from_the_file_is_inserted_again() {
        let scratch = Scratch::new("history-missing-join");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        recorder.save(&history, clock.at(2)).expect("it saves");
        history.execute("DELETE FROM joins;").expect("a lost row");
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Received, 20, 4),
            clock.at(4),
        );
        recorder
            .save(&history, clock.at(5))
            .expect("it saves again");
        let found = peer(&history, FRIEND.into())
            .expect("a query")
            .expect("the friend");
        assert_eq!((found.sniffs, found.join_count), (1, 1));
        assert_eq!(
            join_spans(&history, FRIEND.into()),
            [(wall(1), wall(4), 1, 1)]
        );
        assert_eq!(
            (
                found.first_seen,
                found.last_seen,
                found.joins[0].sent.bytes,
                found.joins[0].received.bytes
            ),
            (wall(1), wall(4), 10, 20)
        );
    }

    #[test]
    fn an_ipv6_peers_history_survives_a_reopened_file() {
        let scratch = Scratch::new("history-ipv6");
        let folder = scratch.path();
        let history = File::History.open(folder).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let friend: IpAddr = "2001:4860:4860::8888".parse().expect("an address");
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        recorder.heard_at(
            friend,
            datagram_of(FRIEND, Direction::Sent, 100, 1),
            false,
            clock.at(1),
        );
        recorder.heard_at(
            friend,
            datagram_of(FRIEND, Direction::Received, 60, 2),
            false,
            clock.at(2),
        );
        recorder.save(&history, clock.at(6)).expect("it saves");
        drop(history);
        let history = File::History.open(folder).expect("it reopens");
        let found = peer(&history, friend)
            .expect("a query")
            .expect("the friend");
        assert_eq!(
            (
                found.address,
                found.first_seen,
                found.last_seen,
                found.sniffs
            ),
            (friend, wall(1), wall(2), 1)
        );
        assert_eq!(
            (
                found.joins[0].sent.packets,
                found.joins[0].sent.bytes,
                found.joins[0].received.packets,
                found.joins[0].received.bytes,
            ),
            (1, 100, 1, 60)
        );
        assert_eq!(
            everyone(&history)
                .expect("a query")
                .iter()
                .map(|found| found.address)
                .collect::<Vec<_>>(),
            [friend]
        );
    }

    #[test]
    fn moves_a_saved_layout_three_address_to_text_and_keeps_its_history() {
        let scratch = Scratch::new("history-address-text");
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        for layout in [super::LAYOUT_1, super::LAYOUT_2, super::LAYOUT_3] {
            history.execute(layout).expect("an older layout");
        }
        history
            .execute(
                "PRAGMA user_version = 3; \
                 INSERT INTO sniffs(number) VALUES (1); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, 3405803783, 2000, 3000, 4, 400, 5, 500); \
                 INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) \
                 VALUES (3405803783, 2000, 3000, 1, 1);",
            )
            .expect("a layout three history");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(number(&history, "PRAGMA user_version"), Ok(4));
        let found = peer(&history, Ipv4Addr::new(203, 0, 113, 7).into())
            .expect("a query")
            .expect("the peer");
        assert_eq!(
            (found.address.to_string(), found.first_seen, found.last_seen),
            (
                "203.0.113.7".to_owned(),
                SystemTime::UNIX_EPOCH + Duration::from_millis(2000),
                SystemTime::UNIX_EPOCH + Duration::from_millis(3000)
            )
        );
        assert_eq!(
            (
                found.joins[0].sent.packets,
                found.joins[0].sent.bytes,
                found.joins[0].received.packets,
                found.joins[0].received.bytes,
            ),
            (4, 400, 5, 500)
        );
    }

    #[test]
    fn gives_each_saved_join_a_number_and_keeps_the_old_rows() {
        let scratch = Scratch::new("history-join-number-layout");
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        history.execute(super::LAYOUT_1).expect("the first layout");
        history
            .execute("PRAGMA user_version = 1;")
            .expect("an older version");
        history
            .execute(
                "INSERT INTO sniffs(number, started) VALUES (1, 1000); \
                 INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, 3405803783, 2000, 3000, 4, 400, 5, 500);",
            )
            .expect("an old join");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(number(&history, "PRAGMA user_version"), Ok(4));
        assert_eq!(
            number(&history, "PRAGMA application_id"),
            Ok(File::History.application())
        );
        assert_eq!(
            number(
                &history,
                "SELECT count(*) FROM pragma_table_info('sniffs') WHERE name = 'started'"
            ),
            Ok(0)
        );
        let mut rows = Vec::new();
        history
            .prepare("SELECT number, sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received FROM joins")
            .expect("a query")
            .rows(&[], |row| {
                rows.push((
                    row.required_integer(0)?,
                    row.required_integer(1)?,
                    row.required_text(2)?,
                    row.required_integer(3)?,
                    row.required_integer(4)?,
                    row.required_integer(5)?,
                    row.required_integer(6)?,
                    row.required_integer(7)?,
                    row.required_integer(8)?,
                ));
                Ok(())
            })
            .expect("the old join");
        assert_eq!(
            rows,
            [(1, 1, "203.0.113.7".to_owned(), 2000, 3000, 4, 400, 5, 500)]
        );
        history
            .execute(
                "INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received) \
                 VALUES (1, '203.0.113.7', 2000, 4000, 1, 10, 1, 10);",
            )
            .expect("a second join at the same first");
        assert_eq!(number(&history, "SELECT count(*) FROM joins"), Ok(2));
    }

    #[test]
    fn drops_the_sniff_start_time_from_a_saved_layout_two() {
        let scratch = Scratch::new("history-sniff-start-time");
        let history = Database::open(&scratch.path().join("History.sqlite")).expect("a file");
        history.execute(super::LAYOUT_1).expect("the first layout");
        history.execute(super::LAYOUT_2).expect("the second layout");
        history
            .execute(
                "PRAGMA user_version = 2; \
                 INSERT INTO sniffs(number, started) VALUES (7, 1000);",
            )
            .expect("a layout two sniff");
        drop(history);
        let history = File::History.open(scratch.path()).expect("it upgrades");
        assert_eq!(number(&history, "PRAGMA user_version"), Ok(4));
        assert_eq!(
            number(
                &history,
                "SELECT count(*) FROM pragma_table_info('sniffs') WHERE name = 'started'"
            ),
            Ok(0)
        );
        assert_eq!(number(&history, "SELECT number FROM sniffs"), Ok(7));
    }

    #[test]
    fn refuses_a_saved_peer_whose_number_is_not_an_address() {
        let scratch = Scratch::new("history-address");
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute("INSERT INTO peers VALUES ('8589934592', 0, 0, 1, 1)")
            .expect("SQLite stores any text");
        assert_eq!(
            everyone(&history).err().map(|error| error.to_string()),
            Some("the storage holds a value that isn't an address".to_owned())
        );
    }

    #[test]
    fn refuses_a_saved_count_below_zero() {
        let scratch = Scratch::new("history-count-below-zero");
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute("INSERT INTO peers VALUES ('203.0.113.7', 0, 0, -1, 1)")
            .expect("SQLite stores any number");
        assert_eq!(
            everyone(&history).err().map(|error| error.to_string()),
            Some("the storage holds a count below zero".to_owned())
        );
    }

    #[test]
    fn refuses_a_saved_time_before_1970() {
        let scratch = Scratch::new("history-time-before-1970");
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute("INSERT INTO peers VALUES ('203.0.113.7', 0, -1, 1, 1)")
            .expect("SQLite stores any number");
        assert_eq!(
            everyone(&history).err().map(|error| error.to_string()),
            Some("the storage holds a time Sniffer never saved".to_owned())
        );
    }

    #[cfg(windows)]
    #[test]
    fn refuses_a_saved_time_past_windows_range() {
        let scratch = Scratch::new("history-distant-time");
        let history = File::History.open(scratch.path()).expect("it opens");
        history
            .execute("INSERT INTO peers VALUES ('203.0.113.7', 0, 9223372036854775807, 1, 1)")
            .expect("SQLite stores any number");
        assert_eq!(
            everyone(&history).err().map(|error| error.to_string()),
            Some("the storage holds a time Sniffer never saved".to_owned())
        );
    }

    #[test]
    fn nothing_unsaved_means_nothing_due_even_when_the_file_breaks() {
        let scratch = Scratch::new("history-nothing-due");
        let history = File::History.open(scratch.path()).expect("it opens");
        let clock = Clock::new();
        let run = real_run();
        let mut recorder = HistoryRecorder::default();
        feed(
            &mut recorder,
            &history,
            &Feed::Started(run.clone()),
            clock.at(0),
        );
        feed(
            &mut recorder,
            &history,
            &datagram(FRIEND, Direction::Sent, 10, 1),
            clock.at(1),
        );
        recorder.save(&history, clock.at(6)).expect("it saves");
        history.execute("DROP TABLE joins;").expect("a broken file");
        feed(
            &mut recorder,
            &history,
            &Feed::Paused(Closing {
                run: run.number,
                statistics: None,
            }),
            clock.at(7),
        );
        assert_eq!(recorder.due(), None);
    }
}
