use std::fmt;
use std::net::IpAddr;
use std::time::SystemTime;

use crate::database::{Database, DatabaseError, Value};
use crate::peers::Traffic;
use crate::storage::columns::{address, time};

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
                    sniff: SniffNumber::of(row.required_integer(0)?),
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

fn counted(count: i64) -> Result<u64, DatabaseError> {
    u64::try_from(count).map_err(|_| DatabaseError::refused("the storage holds a count below zero"))
}
