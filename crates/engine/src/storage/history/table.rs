use std::net::IpAddr;
use std::time::SystemTime;

use super::join_columns::{
    ADDRESS, FIRST, GAPS, GapColumns, INSERT, LAST, LOCAL_PORTS, NUMBER, PeakColumns, PeaksColumns,
    PortColumns, RECEIVED, RECEIVED_PEAKS, REMOTE_PORTS, SENT, SENT_PEAKS, SNIFF, TrafficColumns,
    UPDATE,
};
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
        history.transaction(|transaction_history| transaction_history.execute(GAP_COLUMNS))?;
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
            insert: history.prepare(&INSERT)?,
            update: history.prepare(&UPDATE)?,
            count: history.prepare(COUNT_PEER)?,
        })
    }
}

enum SavedJoin {
    New { number: JoinNumber, kind: JoinKind },
    Existing { number: JoinNumber },
}

impl JoinRow {
    fn measures(&self) -> Vec<(&'static str, Value<'_>)> {
        let mut values = vec![
            (FIRST, Value::Integer(milliseconds(self.first))),
            (LAST, Value::Integer(milliseconds(self.last))),
        ];
        values.extend(traffic_values(&SENT, self.sent));
        values.extend(traffic_values(&RECEIVED, self.received));
        values.extend(peaks_values(&SENT_PEAKS, self.sent_peaks));
        values.extend(peaks_values(&RECEIVED_PEAKS, self.received_peaks));
        values.extend(gap_values(&GAPS, self.gaps));
        values.extend(port_values(
            &REMOTE_PORTS,
            self.remote_ports,
            &self.remote_between,
        ));
        values.extend(port_values(
            &LOCAL_PORTS,
            self.local_ports,
            &self.local_between,
        ));
        values
    }

    fn inserting(&self) -> Vec<(&'static str, Value<'_>)> {
        let mut values = vec![
            (SNIFF, Value::Integer(self.sniff.value())),
            (ADDRESS, Value::Text(&self.address)),
        ];
        values.extend(self.measures());
        values
    }

    fn updating(&self, number: JoinNumber) -> Vec<(&'static str, Value<'_>)> {
        let mut values = self.measures();
        values.push((NUMBER, Value::Integer(number.value())));
        values
    }
}

fn traffic_values(
    columns: &TrafficColumns,
    traffic: Traffic,
) -> [(&'static str, Value<'static>); 4] {
    [
        (columns.packets, Value::Integer(stored(traffic.packets))),
        (columns.bytes, Value::Integer(stored(traffic.bytes))),
        (
            columns.smallest,
            stored_size(traffic.sizes.map(|sizes| sizes.smallest)),
        ),
        (
            columns.largest,
            stored_size(traffic.sizes.map(|sizes| sizes.largest)),
        ),
    ]
}

fn port_values<'between>(
    columns: &PortColumns,
    trail: PortTrail,
    between: &'between str,
) -> [(&'static str, Value<'between>); 5] {
    [
        (columns.first, Value::Integer(i64::from(trail.first))),
        (columns.last, Value::Integer(i64::from(trail.last))),
        (columns.between, Value::Text(between)),
        (
            columns.more,
            Value::Integer(i64::from(u8::from(trail.has_more))),
        ),
        (columns.changes, Value::Integer(i64::from(trail.changes))),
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

fn peaks_values(columns: &PeaksColumns, peaks: Peaks) -> [(&'static str, Value<'static>); 6] {
    let [packets_packets, packets_bytes, packets_start] =
        peak_values(&columns.packets, peaks.packets);
    let [bytes_packets, bytes_bytes, bytes_start] = peak_values(&columns.bytes, peaks.bytes);
    [
        packets_packets,
        packets_bytes,
        packets_start,
        bytes_packets,
        bytes_bytes,
        bytes_start,
    ]
}

fn peak_values(columns: &PeakColumns, peak: Option<Peak>) -> [(&'static str, Value<'static>); 3] {
    match peak {
        Some(present_peak) => [
            (
                columns.packets,
                Value::Integer(i64::from(present_peak.rate.packets)),
            ),
            (
                columns.bytes,
                Value::Integer(stored(present_peak.rate.bytes)),
            ),
            (
                columns.start,
                Value::Integer(milliseconds(present_peak.start)),
            ),
        ],
        None => [
            (columns.packets, Value::Null),
            (columns.bytes, Value::Null),
            (columns.start, Value::Null),
        ],
    }
}

fn stored_size(size: Option<u16>) -> Value<'static> {
    size.map_or(Value::Null, |bytes| Value::Integer(i64::from(bytes)))
}

fn gap_values(columns: &GapColumns, gaps: Option<Spread>) -> [(&'static str, Value<'static>); 6] {
    let names = [
        columns.count,
        columns.smallest,
        columns.lower_quartile,
        columns.median,
        columns.upper_quartile,
        columns.largest,
    ];
    let values = match gaps {
        Some(spread) => [
            Value::Integer(i64::try_from(spread.count).unwrap_or(i64::MAX)),
            Value::Integer(stored(spread.minimum)),
            Value::Integer(stored(spread.lower_quartile)),
            Value::Integer(stored(spread.median)),
            Value::Integer(stored(spread.upper_quartile)),
            Value::Integer(stored(spread.maximum)),
        ],
        None => [Value::Null; 6],
    };
    let [
        count,
        smallest,
        lower_quartile,
        median,
        upper_quartile,
        largest,
    ] = names;
    let [
        count_value,
        smallest_value,
        lower_value,
        median_value,
        upper_value,
        largest_value,
    ] = values;
    [
        (count, count_value),
        (smallest, smallest_value),
        (lower_quartile, lower_value),
        (median, median_value),
        (upper_quartile, upper_value),
        (largest, largest_value),
    ]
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
            let saved_number = if statements.update.run_named(&row.updating(join_number))? == 0 {
                insert_join(&mut statements.insert, row)?
            } else {
                join_number
            };
            Ok(SavedJoin::Existing {
                number: saved_number,
            })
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
                sent: open.flow.sent,
                received: open.flow.received,
                sent_peaks: open.flow.sent_rates.peaks(now),
                received_peaks: open.flow.received_rates.peaks(now),
                gaps: open.flow.received_gaps.spread(),
                remote_ports: open.flow.remote_ports,
                local_ports: open.flow.local_ports,
                remote_between: between_text(open.flow.remote_ports),
                local_between: between_text(open.flow.local_ports),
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

const COUNT_PEER: &str = "INSERT INTO peers(address, first_seen, last_seen, sniffs, joins) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(address) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen), sniffs = sniffs + excluded.sniffs, joins = joins + excluded.joins";

fn stored(count: u64) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}
