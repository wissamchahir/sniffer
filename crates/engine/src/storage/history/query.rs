use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::analysis::Spread;
use crate::database::{Database, DatabaseError, DatabaseRefusal, Value};
use crate::gaps::CAPACITY;
use crate::peers::Traffic;
use crate::ports::PortTrail;
use crate::rates::{Peak, Peaks, Rate};
use crate::sizes::Sizes;
use crate::storage::columns::{address, time};
use crate::times::Times;

use super::counted;
use super::join_columns::{
    FIRST, GAPS, GapColumns, LAST, LOCAL_PORTS, PeakColumns, PeaksColumns, PortColumns, RECEIVED,
    RECEIVED_PEAKS, REMOTE_PORTS, SELECT, SENT, SENT_PEAKS, SNIFF, Selected, TrafficColumns,
};
use super::seen::{self, SeenCounts};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SniffNumber(i64);

impl SniffNumber {
    pub(crate) const fn of(number: i64) -> Self {
        Self(number)
    }

    pub(crate) const fn value(self) -> i64 {
        self.0
    }
}

impl fmt::Display for SniffNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct JoinNumber(i64);

impl JoinNumber {
    pub(crate) const fn of(number: i64) -> Self {
        Self(number)
    }

    pub(crate) const fn value(self) -> i64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredJoin {
    pub sniff: SniffNumber,
    pub first: SystemTime,
    pub last: SystemTime,
    pub sent: Traffic,
    pub received: Traffic,
    pub sent_peaks: Peaks,
    pub received_peaks: Peaks,
    pub gaps: Option<Spread>,
    pub remote_ports: Option<PortTrail>,
    pub local_ports: Option<PortTrail>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerSummary {
    pub address: IpAddr,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub sniffs: u64,
    pub join_count: u64,
    pub seen: SeenCounts,
}

impl PeerSummary {
    #[must_use]
    pub fn rejoins(&self) -> u64 {
        self.join_count.saturating_sub(self.sniffs)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerHistory {
    pub summary: PeerSummary,
    pub joins: Vec<StoredJoin>,
}

impl PeerHistory {
    #[must_use]
    pub fn last_rejoin(&self) -> Option<SystemTime> {
        let mut seen = BTreeSet::new();
        let mut last = None;
        for join in &self.joins {
            if seen.insert(join.sniff) {
                continue;
            }
            last = Some(last.map_or(join.first, |at: SystemTime| at.max(join.first)));
        }
        last
    }

    #[must_use]
    pub fn stayed(&self) -> Duration {
        self.joins.iter().fold(Duration::ZERO, |total, join| {
            total.saturating_add(join.last.duration_since(join.first).unwrap_or_default())
        })
    }

    #[must_use]
    pub fn latest_session(&self) -> Option<Times> {
        let newest = self.joins.iter().map(|join| join.sniff).max()?;
        Times::of_joins(
            self.joins
                .iter()
                .filter(|join| join.sniff == newest)
                .map(|join| (join.first, join.last)),
        )
    }
}

pub(crate) fn everyone(
    history: &Database,
    now: SystemTime,
) -> Result<Vec<PeerSummary>, DatabaseError> {
    summaries(
        history,
        "SELECT address, first_seen, last_seen, sniffs, joins FROM peers ORDER BY last_seen DESC, address",
        &[],
        now,
    )
}

pub(crate) fn sessions_before(
    history: &Database,
    peer: IpAddr,
    current: Option<SniffNumber>,
) -> Result<u64, DatabaseError> {
    let text = peer.to_string();
    let current_value = current.map_or(Value::Null, |number| Value::Integer(number.value()));
    let mut count = 0;
    history
        .prepare(
            "SELECT count(DISTINCT sniff) FROM joins WHERE address = ?1 AND (?2 IS NULL OR sniff != ?2)",
        )?
        .rows(&[Value::Text(&text), current_value], |row| {
            count = counted(row.required_integer(0)?)?;
            Ok(())
        })?;
    Ok(count)
}

struct Row {
    address: IpAddr,
    first_seen: SystemTime,
    last_seen: SystemTime,
    sniffs: u64,
    join_count: u64,
}

fn summaries(
    history: &Database,
    sql: &str,
    values: &[Value<'_>],
    now: SystemTime,
) -> Result<Vec<PeerSummary>, DatabaseError> {
    let mut rows = Vec::new();
    history.prepare(sql)?.rows(values, |row| {
        rows.push(Row {
            address: address(&row.required_text(0)?)?,
            first_seen: time(row.required_integer(1)?)?,
            last_seen: time(row.required_integer(2)?)?,
            sniffs: counted(row.required_integer(3)?)?,
            join_count: counted(row.required_integer(4)?)?,
        });
        Ok(())
    })?;
    let mut found = Vec::with_capacity(rows.len());
    for row in rows {
        found.push(PeerSummary {
            address: row.address,
            first_seen: row.first_seen,
            last_seen: row.last_seen,
            sniffs: row.sniffs,
            join_count: row.join_count,
            seen: seen::counts(history, row.address, now)?,
        });
    }
    Ok(found)
}

pub(crate) fn peer(
    history: &Database,
    peer: IpAddr,
    now: SystemTime,
) -> Result<Option<PeerHistory>, DatabaseError> {
    let text = peer.to_string();
    let Some(summary) = summaries(
        history,
        "SELECT address, first_seen, last_seen, sniffs, joins FROM peers WHERE address = ?",
        &[Value::Text(&text)],
        now,
    )?
    .pop() else {
        return Ok(None);
    };
    let mut joins = Vec::new();
    history
        .prepare(&SELECT)?
        .rows(&[Value::Text(&text)], |row| {
            let selected_row = Selected::of(row);
            joins.push(StoredJoin {
                sniff: SniffNumber::of(selected_row.required_integer(SNIFF)?),
                first: time(selected_row.required_integer(FIRST)?)?,
                last: time(selected_row.required_integer(LAST)?)?,
                sent: traffic(&selected_row, &SENT)?,
                received: traffic(&selected_row, &RECEIVED)?,
                sent_peaks: peaks(&selected_row, &SENT_PEAKS)?,
                received_peaks: peaks(&selected_row, &RECEIVED_PEAKS)?,
                gaps: stored_gaps(&selected_row, &GAPS)?,
                remote_ports: ports(&selected_row, &REMOTE_PORTS)?,
                local_ports: ports(&selected_row, &LOCAL_PORTS)?,
            });
            Ok(())
        })?;
    Ok(Some(PeerHistory { summary, joins }))
}

fn traffic(row: &Selected<'_, '_>, columns: &TrafficColumns) -> Result<Traffic, DatabaseError> {
    let packets = counted(row.required_integer(columns.packets)?)?;
    Ok(Traffic {
        packets,
        bytes: counted(row.required_integer(columns.bytes)?)?,
        sizes: stored_sizes(
            packets,
            row.integer(columns.smallest)?,
            row.integer(columns.largest)?,
        )?,
    })
}

fn peaks(row: &Selected<'_, '_>, columns: &PeaksColumns) -> Result<Peaks, DatabaseError> {
    Ok(Peaks {
        packets: peak(row, &columns.packets)?,
        bytes: peak(row, &columns.bytes)?,
    })
}

fn peak(row: &Selected<'_, '_>, columns: &PeakColumns) -> Result<Option<Peak>, DatabaseError> {
    match (
        row.integer(columns.packets)?,
        row.integer(columns.bytes)?,
        row.integer(columns.start)?,
    ) {
        (None, None, None) => Ok(None),
        (Some(packets), Some(bytes), Some(start)) => Ok(Some(Peak {
            rate: Rate {
                packets: rate_count(packets)?,
                bytes: counted(bytes)?,
            },
            start: time(start)?,
        })),
        _ => Err(DatabaseError::refused(DatabaseRefusal::HalfPeak)),
    }
}

fn rate_count(count: i64) -> Result<u32, DatabaseError> {
    u32::try_from(counted(count)?)
        .ok()
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::RateAboveCount))
}

fn stored_sizes(
    packets: u64,
    smallest: Option<i64>,
    largest: Option<i64>,
) -> Result<Option<Sizes>, DatabaseError> {
    if packets == 0 {
        return match (smallest, largest) {
            (None, None) => Ok(None),
            _ => Err(DatabaseError::refused(DatabaseRefusal::SizesWithoutPacket)),
        };
    }
    match (smallest, largest) {
        (None, None) => Ok(None),
        (Some(present_smallest), Some(present_largest)) => {
            let smallest_size = packet_size(present_smallest)?;
            let largest_size = packet_size(present_largest)?;
            if smallest_size > largest_size {
                return Err(DatabaseError::refused(
                    DatabaseRefusal::SmallestAboveLargest,
                ));
            }
            Ok(Some(Sizes {
                smallest: smallest_size,
                largest: largest_size,
            }))
        }
        _ => Err(DatabaseError::refused(DatabaseRefusal::OneSizeEnd)),
    }
}

fn ports(
    row: &Selected<'_, '_>,
    columns: &PortColumns,
) -> Result<Option<PortTrail>, DatabaseError> {
    let first = row.integer(columns.first)?;
    let last = row.integer(columns.last)?;
    let between = row.text(columns.between)?;
    let more = row.integer(columns.more)?;
    let changes = row.integer(columns.changes)?;
    match (first, last, between, more, changes) {
        (None, None, None, None, None) => Ok(None),
        (
            Some(present_first),
            Some(present_last),
            Some(present_between),
            Some(present_more),
            Some(present_changes),
        ) => {
            let ports = present_between
                .split_whitespace()
                .map(|port| {
                    port.parse::<u16>()
                        .ok()
                        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NotAPort))
                })
                .collect::<Result<Vec<u16>, DatabaseError>>()?;
            let trail = PortTrail::restored(
                port(present_first)?,
                port(present_last)?,
                &ports,
                bounded_count(present_more)? > 0,
                bounded_count(present_changes)?,
            )
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::PortsOffTrail))?;
            Ok(Some(trail))
        }
        _ => Err(DatabaseError::refused(DatabaseRefusal::HalfPortTrail)),
    }
}

fn stored_gaps(
    row: &Selected<'_, '_>,
    columns: &GapColumns,
) -> Result<Option<Spread>, DatabaseError> {
    let [
        count,
        smallest,
        lower_quartile,
        median,
        upper_quartile,
        largest,
    ] = [
        row.integer(columns.count)?,
        row.integer(columns.smallest)?,
        row.integer(columns.lower_quartile)?,
        row.integer(columns.median)?,
        row.integer(columns.upper_quartile)?,
        row.integer(columns.largest)?,
    ];
    match (
        count,
        smallest,
        lower_quartile,
        median,
        upper_quartile,
        largest,
    ) {
        (None, None, None, None, None, None) => Ok(None),
        (
            Some(present_count),
            Some(present_smallest),
            Some(present_lower_quartile),
            Some(present_median),
            Some(present_upper_quartile),
            Some(present_largest),
        ) => {
            let counted_total = usize::try_from(counted(present_count)?)
                .ok()
                .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::TooManyGaps))?;
            if counted_total == 0 || counted_total > CAPACITY {
                return Err(DatabaseError::refused(DatabaseRefusal::GapCountOutsideRing));
            }
            let [
                minimum,
                lower_quartile_gap,
                median_gap,
                upper_quartile_gap,
                maximum,
            ] = [
                gap_microseconds(present_smallest)?,
                gap_microseconds(present_lower_quartile)?,
                gap_microseconds(present_median)?,
                gap_microseconds(present_upper_quartile)?,
                gap_microseconds(present_largest)?,
            ];
            if !(minimum <= lower_quartile_gap
                && lower_quartile_gap <= median_gap
                && median_gap <= upper_quartile_gap
                && upper_quartile_gap <= maximum)
            {
                return Err(DatabaseError::refused(DatabaseRefusal::GapsOutOfOrder));
            }
            Ok(Some(Spread {
                count: counted_total,
                minimum,
                lower_quartile: lower_quartile_gap,
                median: median_gap,
                upper_quartile: upper_quartile_gap,
                maximum,
            }))
        }
        _ => Err(DatabaseError::refused(DatabaseRefusal::HalfGapSpread)),
    }
}

fn packet_size(size: i64) -> Result<u16, DatabaseError> {
    u16::try_from(size)
        .ok()
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NotAPacketSize))
}

fn gap_microseconds(saved: i64) -> Result<u64, DatabaseError> {
    u32::try_from(saved)
        .map(u64::from)
        .ok()
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::GapNotACount))
}

fn port(saved: i64) -> Result<u16, DatabaseError> {
    u16::try_from(saved)
        .ok()
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::PortAboveRange))
}

fn bounded_count(saved: i64) -> Result<u32, DatabaseError> {
    u32::try_from(saved)
        .ok()
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::CountAboveRange))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use super::{PeerHistory, PeerSummary, SeenCounts, SniffNumber, StoredJoin};
    use crate::peers::Traffic;
    use crate::rates::Peaks;

    fn stored_join(sniff: i64, first: u64, last: u64) -> StoredJoin {
        StoredJoin {
            sniff: SniffNumber::of(sniff),
            first: SystemTime::UNIX_EPOCH + Duration::from_secs(first),
            last: SystemTime::UNIX_EPOCH + Duration::from_secs(last),
            sent: Traffic::default(),
            received: Traffic::default(),
            sent_peaks: Peaks::default(),
            received_peaks: Peaks::default(),
            gaps: None,
            remote_ports: None,
            local_ports: None,
        }
    }

    #[test]
    fn a_peer_that_never_rejoined_has_no_last_rejoin_time() {
        let found = PeerHistory {
            summary: PeerSummary {
                address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                first_seen: SystemTime::UNIX_EPOCH + Duration::from_secs(10),
                last_seen: SystemTime::UNIX_EPOCH + Duration::from_secs(20),
                sniffs: 1,
                join_count: 1,
                seen: SeenCounts::default(),
            },
            joins: vec![stored_join(1, 10, 20)],
        };
        assert_eq!(found.last_rejoin(), None);
        assert_eq!(found.stayed(), Duration::from_secs(10));
    }

    #[test]
    fn a_stay_whose_last_packet_is_earlier_adds_no_time() {
        let found = PeerHistory {
            summary: PeerSummary {
                address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                first_seen: SystemTime::UNIX_EPOCH + Duration::from_secs(10),
                last_seen: SystemTime::UNIX_EPOCH + Duration::from_secs(20),
                sniffs: 1,
                join_count: 1,
                seen: SeenCounts::default(),
            },
            joins: vec![stored_join(1, 20, 10)],
        };
        assert_eq!(found.stayed(), Duration::ZERO);
    }
}
