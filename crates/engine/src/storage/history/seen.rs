use std::net::IpAddr;
use std::time::SystemTime;

use crate::storage::columns::milliseconds;
use crate::storage::database::{Database, DatabaseError, Value};

use super::counted;

const DAY: i64 = 24 * 60 * 60 * 1_000;
const WEEK: i64 = 7 * DAY;
const MONTH: i64 = 30 * DAY;
const YEAR: i64 = 365 * DAY;

const COUNT_SESSIONS: &str = "SELECT count(DISTINCT CASE WHEN last >= ?2 THEN sniff END), count(DISTINCT CASE WHEN last >= ?3 THEN sniff END), count(DISTINCT CASE WHEN last >= ?4 THEN sniff END), count(DISTINCT CASE WHEN last >= ?5 THEN sniff END), count(DISTINCT sniff) FROM joins WHERE address = ?1";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeenCounts {
    pub day: u64,
    pub week: u64,
    pub month: u64,
    pub year: u64,
    pub all_time: u64,
}

pub(super) fn counts(
    history: &Database,
    peer: IpAddr,
    now: SystemTime,
) -> Result<SeenCounts, DatabaseError> {
    let address = peer.to_string();
    let now_milliseconds = milliseconds(now);
    let mut counts = SeenCounts::default();
    history.prepare(COUNT_SESSIONS)?.rows(
        &[
            Value::Text(&address),
            Value::Integer(cutoff(now_milliseconds, DAY)),
            Value::Integer(cutoff(now_milliseconds, WEEK)),
            Value::Integer(cutoff(now_milliseconds, MONTH)),
            Value::Integer(cutoff(now_milliseconds, YEAR)),
        ],
        |row| {
            counts = SeenCounts {
                day: counted(row.required_integer(0)?)?,
                week: counted(row.required_integer(1)?)?,
                month: counted(row.required_integer(2)?)?,
                year: counted(row.required_integer(3)?)?,
                all_time: counted(row.required_integer(4)?)?,
            };
            Ok(())
        },
    )?;
    Ok(counts)
}

fn cutoff(now: i64, period: i64) -> i64 {
    now.saturating_sub(period)
}

#[cfg(test)]
mod tests {
    use crate::storage::database::DatabaseError;
    use crate::storage::database::DatabaseFailure;
    use crate::storage::database::DatabaseRefusal;
    use std::time::SystemTime;

    use crate::storage::files::File;
    use crate::testing::{FRIEND, Scratch};

    #[test]
    fn refuses_to_count_after_sqlite_rolled_the_transaction_back() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        let outcome = history.transaction(|transaction_history| {
            transaction_history.execute("INSERT INTO sniffs(number) VALUES (1);")?;
            let refused = transaction_history
                .execute("INSERT OR ROLLBACK INTO sniffs(number) VALUES (1);")
                .expect_err("SQLite refuses the duplicate");
            assert!(refused.is_constraint(), "{refused:?}");
            super::counts(transaction_history, FRIEND.into(), SystemTime::UNIX_EPOCH)
        });
        assert_eq!(
            outcome.err().map(DatabaseError::into_failure),
            Some(DatabaseFailure::Refused(DatabaseRefusal::EndedTransaction))
        );
    }
}
