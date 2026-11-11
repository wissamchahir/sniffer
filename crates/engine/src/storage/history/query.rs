use std::fmt;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::database::{Database, DatabaseError, Row, Value};
use crate::peers::Traffic;
use crate::rates::{Peak, Peaks, Rate};
use crate::storage::columns::{address, time};
use crate::text;

use super::counted;
use super::seen::{self, SeenCounts};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
            .prepare("SELECT sniff, first, last, packets_sent, bytes_sent, packets_received, bytes_received, most_packets_sent, most_packets_sent_bytes, most_packets_sent_at, most_bytes_sent_packets, most_bytes_sent, most_bytes_sent_at, most_packets_received, most_packets_received_bytes, most_packets_received_at, most_bytes_received_packets, most_bytes_received, most_bytes_received_at FROM joins WHERE address = ? ORDER BY first, number")?
            .rows(&[Value::Text(&text)], |row| {
                found.joins.push(StoredJoin {
                    sniff: SniffNumber::of(row.required_integer(0)?),
                    first: time(row.required_integer(1)?)?,
                    last: time(row.required_integer(2)?)?,
                    sent: Traffic { packets: counted(row.required_integer(3)?)?, bytes: counted(row.required_integer(4)?)? },
                    received: Traffic { packets: counted(row.required_integer(5)?)?, bytes: counted(row.required_integer(6)?)? },
                    sent_peaks: Peaks {
                        packets: peak(row, 7, 8, 9)?,
                        bytes: peak(row, 10, 11, 12)?,
                    },
                    received_peaks: Peaks {
                        packets: peak(row, 13, 14, 15)?,
                        bytes: peak(row, 16, 17, 18)?,
                    },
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, SystemTime};

    use super::{PeerHistory, SeenCounts};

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
