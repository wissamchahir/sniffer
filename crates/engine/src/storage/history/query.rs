use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::analysis::Spread;
use crate::database::{Database, DatabaseError, Row, Value};
use crate::gaps::CAPACITY;
use crate::peers::Traffic;
use crate::ports::PortTrail;
use crate::rates::{Peak, Peaks, Rate};
use crate::sizes::Sizes;
use crate::storage::columns::{address, time};
use crate::text;
use crate::times::Times;

use super::counted;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerHistory {
    pub address: IpAddr,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub sniffs: u64,
    pub joins: Vec<StoredJoin>,
    pub join_count: u64,
    pub seen: SeenCounts,
}

impl PeerHistory {
    #[must_use]
    pub fn rejoins(&self) -> u64 {
        self.join_count.saturating_sub(self.sniffs)
    }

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
        let mut first_seen = None;
        let mut last_seen = None;
        let mut stayed = Duration::ZERO;
        let mut join_count = 0_u64;
        let mut last_first = None;
        for join in self.joins.iter().filter(|join| join.sniff == newest) {
            join_count = join_count.saturating_add(1);
            first_seen = Some(first_seen.map_or(join.first, |at: SystemTime| at.min(join.first)));
            last_seen = Some(last_seen.map_or(join.last, |at: SystemTime| at.max(join.last)));
            stayed =
                stayed.saturating_add(join.last.duration_since(join.first).unwrap_or_default());
            last_first = Some(last_first.map_or(join.first, |at: SystemTime| at.max(join.first)));
        }
        Some(Times {
            rejoins: join_count.saturating_sub(1),
            first_seen: first_seen?,
            last_seen: last_seen?,
            last_rejoin: (join_count > 1).then_some(last_first?),
            stayed,
        })
    }

    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "Seen in {}, {}, {}, first {}, last {}",
            text::counted(self.sniffs, "sniff", "sniffs"),
            text::counted(self.join_count, "join", "joins"),
            text::counted(self.rejoins(), "rejoin", "rejoins"),
            text::utc(self.first_seen),
            text::utc(self.last_seen)
        )
    }
}

pub(crate) fn everyone(
    history: &Database,
    now: SystemTime,
) -> Result<Vec<PeerHistory>, DatabaseError> {
    summaries(
        history,
        "SELECT address, first_seen, last_seen, sniffs, joins FROM peers ORDER BY last_seen DESC, address",
        &[],
        now,
    )
}

struct Summary {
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
) -> Result<Vec<PeerHistory>, DatabaseError> {
    let mut summaries = Vec::new();
    history.prepare(sql)?.rows(values, |row| {
        summaries.push(Summary {
            address: address(&row.required_text(0)?)?,
            first_seen: time(row.required_integer(1)?)?,
            last_seen: time(row.required_integer(2)?)?,
            sniffs: counted(row.required_integer(3)?)?,
            join_count: counted(row.required_integer(4)?)?,
        });
        Ok(())
    })?;
    let mut found = Vec::with_capacity(summaries.len());
    for summary in summaries {
        found.push(PeerHistory {
            address: summary.address,
            first_seen: summary.first_seen,
            last_seen: summary.last_seen,
            sniffs: summary.sniffs,
            joins: Vec::new(),
            join_count: summary.join_count,
            seen: seen::counts(history, summary.address, now)?,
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
    let mut found = summaries(
        history,
        "SELECT address, first_seen, last_seen, sniffs, joins FROM peers WHERE address = ?",
        &[Value::Text(&text)],
        now,
    )?
    .pop();
    if let Some(found) = &mut found {
        history
            .prepare("SELECT sniff, first, last, packets_sent, bytes_sent, packets_received, bytes_received, most_packets_sent, most_packets_sent_bytes, most_packets_sent_at, most_bytes_sent_packets, most_bytes_sent, most_bytes_sent_at, most_packets_received, most_packets_received_bytes, most_packets_received_at, most_bytes_received_packets, most_bytes_received, most_bytes_received_at, smallest_bytes_sent, largest_bytes_sent, smallest_bytes_received, largest_bytes_received, gap_count, gap_smallest, gap_lower_quartile, gap_median, gap_upper_quartile, gap_largest, remote_first, remote_last, remote_between, remote_more, remote_changes, local_first, local_last, local_between, local_more, local_changes FROM joins WHERE address = ? ORDER BY first, number")?
            .rows(&[Value::Text(&text)], |row| {
                let sent_packets = counted(row.required_integer(3)?)?;
                let received_packets = counted(row.required_integer(5)?)?;
                found.joins.push(StoredJoin {
                    sniff: SniffNumber::of(row.required_integer(0)?),
                    first: time(row.required_integer(1)?)?,
                    last: time(row.required_integer(2)?)?,
                    sent: Traffic {
                        packets: sent_packets,
                        bytes: counted(row.required_integer(4)?)?,
                        sizes: stored_sizes(sent_packets, row.integer(19)?, row.integer(20)?)?,
                    },
                    received: Traffic {
                        packets: received_packets,
                        bytes: counted(row.required_integer(6)?)?,
                        sizes: stored_sizes(received_packets, row.integer(21)?, row.integer(22)?)?,
                    },
                    sent_peaks: Peaks {
                        packets: peak(row, 7, 8, 9)?,
                        bytes: peak(row, 10, 11, 12)?,
                    },
                    received_peaks: Peaks {
                        packets: peak(row, 13, 14, 15)?,
                        bytes: peak(row, 16, 17, 18)?,
                    },
                    gaps: stored_gaps(row)?,
                    remote_ports: ports(row, 29, 30, 31, 32, 33)?,
                    local_ports: ports(row, 34, 35, 36, 37, 38)?,
                });
                Ok(())
            })?;
    }
    Ok(found)
}

fn peak(
    row: &Row<'_>,
    packets: usize,
    bytes: usize,
    start: usize,
) -> Result<Option<Peak>, DatabaseError> {
    match (
        row.integer(packets)?,
        row.integer(bytes)?,
        row.integer(start)?,
    ) {
        (None, None, None) => Ok(None),
        (Some(packets), Some(bytes), Some(start)) => Ok(Some(Peak {
            rate: Rate {
                packets: rate_count(packets)?,
                bytes: counted(bytes)?,
            },
            start: time(start)?,
        })),
        _ => Err(DatabaseError::refused("the storage holds half a peak")),
    }
}

fn rate_count(count: i64) -> Result<u32, DatabaseError> {
    u32::try_from(counted(count)?)
        .map_err(|_| DatabaseError::refused("the storage holds a rate above its count"))
}

fn stored_sizes(
    packets: u64,
    smallest: Option<i64>,
    largest: Option<i64>,
) -> Result<Option<Sizes>, DatabaseError> {
    if packets == 0 {
        return match (smallest, largest) {
            (None, None) => Ok(None),
            _ => Err(DatabaseError::refused(
                "the storage holds packet sizes without a packet",
            )),
        };
    }
    match (smallest, largest) {
        (None, None) => Ok(None),
        (Some(smallest), Some(largest)) => {
            let smallest = packet_size(smallest)?;
            let largest = packet_size(largest)?;
            if smallest > largest {
                return Err(DatabaseError::refused(
                    "the storage holds a smallest packet larger than its largest",
                ));
            }
            Ok(Some(Sizes { smallest, largest }))
        }
        _ => Err(DatabaseError::refused(
            "the storage holds only one end of a packet size",
        )),
    }
}

fn ports(
    row: &Row<'_>,
    first: usize,
    last: usize,
    between: usize,
    more: usize,
    changes: usize,
) -> Result<Option<PortTrail>, DatabaseError> {
    let first = row.integer(first)?;
    let last = row.integer(last)?;
    let between = row.text(between)?;
    let more = row.integer(more)?;
    let changes = row.integer(changes)?;
    match (first, last, between, more, changes) {
        (None, None, None, None, None) => Ok(None),
        (Some(first), Some(last), Some(between), Some(more), Some(changes)) => {
            let ports = between
                .split_whitespace()
                .map(|port| {
                    port.parse::<u16>().map_err(|_| {
                        DatabaseError::refused("the storage holds a value that isn't a port")
                    })
                })
                .collect::<Result<Vec<u16>, DatabaseError>>()?;
            let trail = PortTrail::restored(
                port(first)?,
                port(last)?,
                &ports,
                bounded_count(more)? > 0,
                bounded_count(changes)?,
            )
            .ok_or_else(|| {
                DatabaseError::refused("the storage holds ports that do not fit a trail")
            })?;
            Ok(Some(trail))
        }
        _ => Err(DatabaseError::refused(
            "the storage holds half a port trail",
        )),
    }
}

fn stored_gaps(row: &Row<'_>) -> Result<Option<Spread>, DatabaseError> {
    let [
        count,
        smallest,
        lower_quartile,
        median,
        upper_quartile,
        largest,
    ] = [
        row.integer(23)?,
        row.integer(24)?,
        row.integer(25)?,
        row.integer(26)?,
        row.integer(27)?,
        row.integer(28)?,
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
            Some(count),
            Some(smallest),
            Some(lower_quartile),
            Some(median),
            Some(upper_quartile),
            Some(largest),
        ) => {
            let count = usize::try_from(counted(count)?)
                .map_err(|_| DatabaseError::refused("the storage holds too many gaps"))?;
            if count == 0 || count > CAPACITY {
                return Err(DatabaseError::refused(
                    "the storage holds a gap count outside the ring",
                ));
            }
            let [minimum, lower_quartile, median, upper_quartile, maximum] = [
                gap_microseconds(smallest)?,
                gap_microseconds(lower_quartile)?,
                gap_microseconds(median)?,
                gap_microseconds(upper_quartile)?,
                gap_microseconds(largest)?,
            ];
            if !(minimum <= lower_quartile
                && lower_quartile <= median
                && median <= upper_quartile
                && upper_quartile <= maximum)
            {
                return Err(DatabaseError::refused(
                    "the storage holds gap figures out of order",
                ));
            }
            Ok(Some(Spread {
                count,
                minimum,
                lower_quartile,
                median,
                upper_quartile,
                maximum,
            }))
        }
        _ => Err(DatabaseError::refused(
            "the storage holds half a gap spread",
        )),
    }
}

fn packet_size(size: i64) -> Result<u16, DatabaseError> {
    u16::try_from(size)
        .map_err(|_| DatabaseError::refused("the storage holds a size that isn't a packet size"))
}

fn gap_microseconds(saved: i64) -> Result<u64, DatabaseError> {
    u32::try_from(saved)
        .map(u64::from)
        .map_err(|_| DatabaseError::refused("the storage holds a gap that is not a count"))
}

fn port(saved: i64) -> Result<u16, DatabaseError> {
    u16::try_from(saved)
        .map_err(|_| DatabaseError::refused("the storage holds a port above its range"))
}

fn bounded_count(saved: i64) -> Result<u32, DatabaseError> {
    u32::try_from(saved)
        .map_err(|_| DatabaseError::refused("the storage holds a count above its range"))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use super::{PeerHistory, SeenCounts, SniffNumber, StoredJoin};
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
            address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            first_seen: SystemTime::UNIX_EPOCH + Duration::from_secs(10),
            last_seen: SystemTime::UNIX_EPOCH + Duration::from_secs(20),
            sniffs: 1,
            joins: vec![stored_join(1, 10, 20)],
            join_count: 1,
            seen: SeenCounts::default(),
        };
        assert_eq!(found.last_rejoin(), None);
        assert_eq!(found.stayed(), Duration::from_secs(10));
    }

    #[test]
    fn a_stay_whose_last_packet_is_earlier_adds_no_time() {
        let found = PeerHistory {
            address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            first_seen: SystemTime::UNIX_EPOCH + Duration::from_secs(10),
            last_seen: SystemTime::UNIX_EPOCH + Duration::from_secs(20),
            sniffs: 1,
            joins: vec![stored_join(1, 20, 10)],
            join_count: 1,
            seen: SeenCounts::default(),
        };
        assert_eq!(found.stayed(), Duration::ZERO);
    }

    #[test]
    fn words_a_peer_history_with_its_counts_and_dates() {
        let first = SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_527_385);
        let last = first + Duration::from_secs(3_600);
        let found = PeerHistory {
            address: IpAddr::V4(Ipv4Addr::new(74, 125, 250, 129)),
            first_seen: first,
            last_seen: last,
            sniffs: 1,
            joins: Vec::new(),
            join_count: 3,
            seen: SeenCounts::default(),
        };
        assert_eq!(
            found.summary(),
            "Seen in 1 sniff, 3 joins, 2 rejoins, first 2025-11-07 14:56:25 UTC, last 2025-11-07 15:56:25 UTC"
        );
    }
}
