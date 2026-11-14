use std::net::IpAddr;
use std::time::SystemTime;

use super::query::{JoinNumber, SniffNumber};
use super::{JoinKind, StoredRun};
use crate::analysis::Spread;
use crate::database::{Database, DatabaseError, Statement, Value};
use crate::peers::Traffic;
use crate::ports::PortTrail;
use crate::rates::{Peak, Peaks};
use crate::storage::columns::milliseconds;
use crate::storage::files::read_integer;

pub(crate) const LAYOUT_1: &str = "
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

pub(crate) const LAYOUT_2: &str = "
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

pub(crate) const LAYOUT_3: &str = "ALTER TABLE sniffs DROP COLUMN started;";

pub(crate) const LAYOUT_4: &str = "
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

pub(crate) const LAYOUT_5: &str = "
    ALTER TABLE joins ADD COLUMN most_packets_sent INTEGER;
    ALTER TABLE joins ADD COLUMN most_packets_sent_bytes INTEGER;
    ALTER TABLE joins ADD COLUMN most_packets_sent_at INTEGER;
    ALTER TABLE joins ADD COLUMN most_bytes_sent_packets INTEGER;
    ALTER TABLE joins ADD COLUMN most_bytes_sent INTEGER;
    ALTER TABLE joins ADD COLUMN most_bytes_sent_at INTEGER;
    ALTER TABLE joins ADD COLUMN most_packets_received INTEGER;
    ALTER TABLE joins ADD COLUMN most_packets_received_bytes INTEGER;
    ALTER TABLE joins ADD COLUMN most_packets_received_at INTEGER;
    ALTER TABLE joins ADD COLUMN most_bytes_received_packets INTEGER;
    ALTER TABLE joins ADD COLUMN most_bytes_received INTEGER;
    ALTER TABLE joins ADD COLUMN most_bytes_received_at INTEGER;
";

macro_rules! gap_columns {
    () => {
        "
    ALTER TABLE joins ADD COLUMN gap_count INTEGER;
    ALTER TABLE joins ADD COLUMN gap_smallest INTEGER;
    ALTER TABLE joins ADD COLUMN gap_lower_quartile INTEGER;
    ALTER TABLE joins ADD COLUMN gap_median INTEGER;
    ALTER TABLE joins ADD COLUMN gap_upper_quartile INTEGER;
    ALTER TABLE joins ADD COLUMN gap_largest INTEGER;
"
    };
}

pub(crate) const LAYOUT_6: &str = concat!(
    "
    ALTER TABLE joins ADD COLUMN smallest_bytes_sent INTEGER;
    ALTER TABLE joins ADD COLUMN largest_bytes_sent INTEGER;
    ALTER TABLE joins ADD COLUMN smallest_bytes_received INTEGER;
    ALTER TABLE joins ADD COLUMN largest_bytes_received INTEGER;",
    gap_columns!()
);

const GAP_COLUMNS: &str = gap_columns!();
const HAS_GAP_COLUMNS: &str =
    "SELECT count(*) FROM pragma_table_info('joins') WHERE name = 'gap_count'";

pub(crate) const LAYOUT_7: &str = "
    ALTER TABLE joins ADD COLUMN remote_first INTEGER;
    ALTER TABLE joins ADD COLUMN remote_last INTEGER;
    ALTER TABLE joins ADD COLUMN remote_between TEXT;
    ALTER TABLE joins ADD COLUMN remote_more INTEGER;
    ALTER TABLE joins ADD COLUMN remote_changes INTEGER;
    ALTER TABLE joins ADD COLUMN local_first INTEGER;
    ALTER TABLE joins ADD COLUMN local_last INTEGER;
    ALTER TABLE joins ADD COLUMN local_between TEXT;
    ALTER TABLE joins ADD COLUMN local_more INTEGER;
    ALTER TABLE joins ADD COLUMN local_changes INTEGER;
";

pub(crate) const TABLES: &[&str] = &["joins", "peers", "sniffs"];
pub(crate) const LAYOUTS: &[&str] = &[
    LAYOUT_1, LAYOUT_2, LAYOUT_3, LAYOUT_4, LAYOUT_5, LAYOUT_6, LAYOUT_7,
];

pub(crate) fn add_missing_gap_columns(history: &Database) -> Result<(), DatabaseError> {
    if read_integer(history, HAS_GAP_COLUMNS)? == 0 {
        history.transaction(|history| history.execute(GAP_COLUMNS))?;
    }
    Ok(())
}

pub(super) struct WrittenRun {
    pub(super) number: SniffNumber,
    pub(super) joins: Vec<WrittenJoin>,
}

pub(super) struct WrittenJoin {
    pub(super) peer: IpAddr,
    pub(super) index: usize,
    pub(super) number: JoinNumber,
}

struct JoinRow {
    sniff: SniffNumber,
    address: String,
    kind: JoinKind,
    first: SystemTime,
    last: SystemTime,
    sent: Traffic,
    received: Traffic,
    sent_peaks: Peaks,
    received_peaks: Peaks,
    gaps: Option<Spread>,
    remote_ports: PortTrail,
    local_ports: PortTrail,
    remote_between: String,
    local_between: String,
}

struct Statements<'database> {
    insert: Statement<'database>,
    update: Statement<'database>,
    count: Statement<'database>,
}

impl<'database> Statements<'database> {
    fn prepare(history: &'database Database) -> Result<Self, DatabaseError> {
        Ok(Self {
            insert: history.prepare(INSERT_JOIN)?,
            update: history.prepare(UPDATE_JOIN)?,
            count: history.prepare(COUNT_PEER)?,
        })
    }
}

enum SavedJoin {
    New { number: JoinNumber, kind: JoinKind },
    Existing { number: JoinNumber },
}

impl JoinRow {
    fn inserting(&self) -> Vec<(&str, Value<'_>)> {
        let mut values = vec![
            (":sniff", Value::Integer(self.sniff.value())),
            (":address", Value::Text(&self.address)),
            (":first", Value::Integer(milliseconds(self.first))),
            (":last", Value::Integer(milliseconds(self.last))),
            (":packets_sent", Value::Integer(stored(self.sent.packets))),
            (":bytes_sent", Value::Integer(stored(self.sent.bytes))),
            (
                ":smallest_bytes_sent",
                stored_size(self.sent.sizes.map(|sizes| sizes.smallest)),
            ),
            (
                ":largest_bytes_sent",
                stored_size(self.sent.sizes.map(|sizes| sizes.largest)),
            ),
            (
                ":packets_received",
                Value::Integer(stored(self.received.packets)),
            ),
            (
                ":bytes_received",
                Value::Integer(stored(self.received.bytes)),
            ),
            (
                ":smallest_bytes_received",
                stored_size(self.received.sizes.map(|sizes| sizes.smallest)),
            ),
            (
                ":largest_bytes_received",
                stored_size(self.received.sizes.map(|sizes| sizes.largest)),
            ),
        ];
        values.extend(peak_values(
            (
                ":most_packets_sent",
                ":most_packets_sent_bytes",
                ":most_packets_sent_at",
            ),
            (
                ":most_bytes_sent_packets",
                ":most_bytes_sent",
                ":most_bytes_sent_at",
            ),
            self.sent_peaks,
        ));
        values.extend(peak_values(
            (
                ":most_packets_received",
                ":most_packets_received_bytes",
                ":most_packets_received_at",
            ),
            (
                ":most_bytes_received_packets",
                ":most_bytes_received",
                ":most_bytes_received_at",
            ),
            self.received_peaks,
        ));
        values.extend(gap_values(self.gaps, GAP_NAMES));
        values.extend(port_values(
            (
                ":remote_first",
                ":remote_last",
                ":remote_between",
                ":remote_more",
                ":remote_changes",
            ),
            self.remote_ports,
            &self.remote_between,
        ));
        values.extend(port_values(
            (
                ":local_first",
                ":local_last",
                ":local_between",
                ":local_more",
                ":local_changes",
            ),
            self.local_ports,
            &self.local_between,
        ));
        values
    }

    fn updating(&self, number: JoinNumber) -> Vec<(&str, Value<'_>)> {
        let mut values = vec![
            (":first", Value::Integer(milliseconds(self.first))),
            (":last", Value::Integer(milliseconds(self.last))),
            (":packets_sent", Value::Integer(stored(self.sent.packets))),
            (":bytes_sent", Value::Integer(stored(self.sent.bytes))),
            (
                ":smallest_bytes_sent",
                stored_size(self.sent.sizes.map(|sizes| sizes.smallest)),
            ),
            (
                ":largest_bytes_sent",
                stored_size(self.sent.sizes.map(|sizes| sizes.largest)),
            ),
            (
                ":packets_received",
                Value::Integer(stored(self.received.packets)),
            ),
            (
                ":bytes_received",
                Value::Integer(stored(self.received.bytes)),
            ),
            (
                ":smallest_bytes_received",
                stored_size(self.received.sizes.map(|sizes| sizes.smallest)),
            ),
            (
                ":largest_bytes_received",
                stored_size(self.received.sizes.map(|sizes| sizes.largest)),
            ),
        ];
        values.extend(peak_values(
            (
                ":most_packets_sent",
                ":most_packets_sent_bytes",
                ":most_packets_sent_at",
            ),
            (
                ":most_bytes_sent_packets",
                ":most_bytes_sent",
                ":most_bytes_sent_at",
            ),
            self.sent_peaks,
        ));
        values.extend(peak_values(
            (
                ":most_packets_received",
                ":most_packets_received_bytes",
                ":most_packets_received_at",
            ),
            (
                ":most_bytes_received_packets",
                ":most_bytes_received",
                ":most_bytes_received_at",
            ),
            self.received_peaks,
        ));
        values.extend(gap_values(self.gaps, GAP_NAMES));
        values.extend(port_values(
            (
                ":remote_first",
                ":remote_last",
                ":remote_between",
                ":remote_more",
                ":remote_changes",
            ),
            self.remote_ports,
            &self.remote_between,
        ));
        values.extend(port_values(
            (
                ":local_first",
                ":local_last",
                ":local_between",
                ":local_more",
                ":local_changes",
            ),
            self.local_ports,
            &self.local_between,
        ));
        values.push((":number", Value::Integer(number.value())));
        values
    }
}

fn port_values<'names>(
    (first_name, last_name, between_name, more_name, changes_name): (
        &'names str,
        &'names str,
        &'names str,
        &'names str,
        &'names str,
    ),
    trail: PortTrail,
    between: &'names str,
) -> [(&'names str, Value<'names>); 5] {
    [
        (first_name, Value::Integer(i64::from(trail.first))),
        (last_name, Value::Integer(i64::from(trail.last))),
        (between_name, Value::Text(between)),
        (
            more_name,
            Value::Integer(i64::from(u8::from(trail.has_more))),
        ),
        (changes_name, Value::Integer(i64::from(trail.changes))),
    ]
}

fn between_text(trail: PortTrail) -> String {
    trail
        .between
        .ports()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

fn peak_values<'names>(
    (packets_name, packets_bytes_name, packets_at_name): (&'names str, &'names str, &'names str),
    (bytes_packets_name, bytes_name, bytes_at_name): (&'names str, &'names str, &'names str),
    peaks: Peaks,
) -> Vec<(&'names str, Value<'static>)> {
    vec![
        (packets_name, peak_packets(peaks.packets)),
        (packets_bytes_name, peak_bytes(peaks.packets)),
        (packets_at_name, peak_start(peaks.packets)),
        (bytes_packets_name, peak_packets(peaks.bytes)),
        (bytes_name, peak_bytes(peaks.bytes)),
        (bytes_at_name, peak_start(peaks.bytes)),
    ]
}

fn peak_packets(peak: Option<Peak>) -> Value<'static> {
    peak.map_or(Value::Null, |peak| {
        Value::Integer(i64::from(peak.rate.packets))
    })
}

fn peak_bytes(peak: Option<Peak>) -> Value<'static> {
    peak.map_or(Value::Null, |peak| Value::Integer(stored(peak.rate.bytes)))
}

fn peak_start(peak: Option<Peak>) -> Value<'static> {
    peak.map_or(Value::Null, |peak| Value::Integer(milliseconds(peak.start)))
}

fn stored_size(size: Option<u16>) -> Value<'static> {
    size.map_or(Value::Null, |bytes| Value::Integer(i64::from(bytes)))
}

const GAP_NAMES: [&str; 6] = [
    ":gap_count",
    ":gap_smallest",
    ":gap_lower_quartile",
    ":gap_median",
    ":gap_upper_quartile",
    ":gap_largest",
];

fn gap_values(gaps: Option<Spread>, names: [&str; 6]) -> Vec<(&str, Value<'static>)> {
    match gaps {
        Some(spread) => vec![
            (
                names[0],
                Value::Integer(i64::try_from(spread.count).unwrap_or(i64::MAX)),
            ),
            (names[1], Value::Integer(stored(spread.minimum))),
            (names[2], Value::Integer(stored(spread.lower_quartile))),
            (names[3], Value::Integer(stored(spread.median))),
            (names[4], Value::Integer(stored(spread.upper_quartile))),
            (names[5], Value::Integer(stored(spread.maximum))),
        ],
        None => names.map(|name| (name, Value::Null)).to_vec(),
    }
}

fn insert_join(insert: &mut Statement<'_>, row: &JoinRow) -> Result<JoinNumber, DatabaseError> {
    let mut number = JoinNumber::of(0);
    insert.rows_named(&row.inserting(), |answer| {
        number = JoinNumber::of(answer.required_integer(0)?);
        Ok(())
    })?;
    Ok(number)
}

fn save_run(
    statements: &mut Statements<'_>,
    row: &JoinRow,
    number: Option<JoinNumber>,
) -> Result<SavedJoin, DatabaseError> {
    match number {
        None => Ok(SavedJoin::New {
            number: insert_join(&mut statements.insert, row)?,
            kind: row.kind,
        }),
        Some(join_number) => {
            let number = if statements.update.run_named(&row.updating(join_number))? == 0 {
                insert_join(&mut statements.insert, row)?
            } else {
                join_number
            };
            Ok(SavedJoin::Existing { number })
        }
    }
}

fn count_peers(
    statements: &mut Statements<'_>,
    row: &JoinRow,
    saved: &SavedJoin,
) -> Result<(), DatabaseError> {
    let first = Value::Integer(milliseconds(row.first));
    let last = Value::Integer(milliseconds(row.last));
    let (is_new, is_first) = match saved {
        SavedJoin::New { kind, .. } => (true, *kind == JoinKind::First),
        SavedJoin::Existing { .. } => (false, false),
    };
    let values = [
        Value::Text(&row.address),
        first,
        last,
        Value::Integer(i64::from(is_first)),
        Value::Integer(i64::from(is_new)),
    ];
    statements.count.run(&values)?;
    Ok(())
}

pub(super) fn write_run(
    history: &Database,
    run: &StoredRun,
    now: SystemTime,
) -> Result<WrittenRun, DatabaseError> {
    let run_number = if let Some(run_number) = run.number {
        run_number
    } else {
        let mut inserted = SniffNumber::of(0);
        history
            .prepare("INSERT INTO sniffs DEFAULT VALUES RETURNING number")?
            .rows(&[], |row| {
                inserted = SniffNumber::of(row.required_integer(0)?);
                Ok(())
            })?;
        inserted
    };
    let mut statements = Statements::prepare(history)?;
    let mut written = Vec::new();
    for (peer, joins) in run.joins.iter().filter(|(_, joins)| joins.is_dirty()) {
        let address = peer.to_string();
        for (index, open) in joins
            .each()
            .enumerate()
            .filter(|(_, open)| open.state.is_dirty())
        {
            let row = JoinRow {
                sniff: run_number,
                address: address.clone(),
                kind: open.kind,
                first: open.first,
                last: open.last,
                sent: open.sent,
                received: open.received,
                sent_peaks: open.sent_rates.peaks(now),
                received_peaks: open.received_rates.peaks(now),
                gaps: open.gaps.spread(),
                remote_ports: open.remote_ports,
                local_ports: open.local_ports,
                remote_between: between_text(open.remote_ports),
                local_between: between_text(open.local_ports),
            };
            let saved = save_run(&mut statements, &row, open.state.number())?;
            count_peers(&mut statements, &row, &saved)?;
            written.push(WrittenJoin {
                peer: *peer,
                index,
                number: match saved {
                    SavedJoin::New { number, .. } | SavedJoin::Existing { number } => number,
                },
            });
        }
    }
    Ok(WrittenRun {
        number: run_number,
        joins: written,
    })
}

const INSERT_JOIN: &str = "INSERT INTO joins(sniff, address, first, last, packets_sent, bytes_sent, packets_received, bytes_received, most_packets_sent, most_packets_sent_bytes, most_packets_sent_at, most_bytes_sent_packets, most_bytes_sent, most_bytes_sent_at, most_packets_received, most_packets_received_bytes, most_packets_received_at, most_bytes_received_packets, most_bytes_received, most_bytes_received_at, smallest_bytes_sent, largest_bytes_sent, smallest_bytes_received, largest_bytes_received, gap_count, gap_smallest, gap_lower_quartile, gap_median, gap_upper_quartile, gap_largest, remote_first, remote_last, remote_between, remote_more, remote_changes, local_first, local_last, local_between, local_more, local_changes) VALUES (:sniff, :address, :first, :last, :packets_sent, :bytes_sent, :packets_received, :bytes_received, :most_packets_sent, :most_packets_sent_bytes, :most_packets_sent_at, :most_bytes_sent_packets, :most_bytes_sent, :most_bytes_sent_at, :most_packets_received, :most_packets_received_bytes, :most_packets_received_at, :most_bytes_received_packets, :most_bytes_received, :most_bytes_received_at, :smallest_bytes_sent, :largest_bytes_sent, :smallest_bytes_received, :largest_bytes_received, :gap_count, :gap_smallest, :gap_lower_quartile, :gap_median, :gap_upper_quartile, :gap_largest, :remote_first, :remote_last, :remote_between, :remote_more, :remote_changes, :local_first, :local_last, :local_between, :local_more, :local_changes) RETURNING number";
const UPDATE_JOIN: &str = "UPDATE joins SET first = :first, last = :last, packets_sent = :packets_sent, bytes_sent = :bytes_sent, packets_received = :packets_received, bytes_received = :bytes_received, most_packets_sent = :most_packets_sent, most_packets_sent_bytes = :most_packets_sent_bytes, most_packets_sent_at = :most_packets_sent_at, most_bytes_sent_packets = :most_bytes_sent_packets, most_bytes_sent = :most_bytes_sent, most_bytes_sent_at = :most_bytes_sent_at, most_packets_received = :most_packets_received, most_packets_received_bytes = :most_packets_received_bytes, most_packets_received_at = :most_packets_received_at, most_bytes_received_packets = :most_bytes_received_packets, most_bytes_received = :most_bytes_received, most_bytes_received_at = :most_bytes_received_at, smallest_bytes_sent = :smallest_bytes_sent, largest_bytes_sent = :largest_bytes_sent, smallest_bytes_received = :smallest_bytes_received, largest_bytes_received = :largest_bytes_received, gap_count = :gap_count, gap_smallest = :gap_smallest, gap_lower_quartile = :gap_lower_quartile, gap_median = :gap_median, gap_upper_quartile = :gap_upper_quartile, gap_largest = :gap_largest, remote_first = :remote_first, remote_last = :remote_last, remote_between = :remote_between, remote_more = :remote_more, remote_changes = :remote_changes, local_first = :local_first, local_last = :local_last, local_between = :local_between, local_more = :local_more, local_changes = :local_changes WHERE number = :number";
const COUNT_PEER: &str = "INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(address) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen), sniffs = sniffs + excluded.sniffs, joins = joins + excluded.joins";

fn stored(count: u64) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}
