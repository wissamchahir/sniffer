use std::net::IpAddr;
use std::time::SystemTime;

use crate::database::{Database, DatabaseError, Value};
use crate::storage::columns::milliseconds;
use crate::text;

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

impl SeenCounts {
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "Seen in {} in the last 24 hours, {} in 7 days, {} in 30 days, {} in 365 days, {} in all",
            text::counted(self.day, "session", "sessions"),
            self.week,
            self.month,
            self.year,
            self.all_time
        )
    }
}

pub(super) fn counts(
    history: &Database,
    peer: IpAddr,
    now: SystemTime,
) -> Result<SeenCounts, DatabaseError> {
    let address = peer.to_string();
    let now = milliseconds(now);
    let mut counts = SeenCounts::default();
    history.prepare(COUNT_SESSIONS)?.rows(
        &[
            Value::Text(&address),
            Value::Integer(cutoff(now, DAY)),
            Value::Integer(cutoff(now, WEEK)),
            Value::Integer(cutoff(now, MONTH)),
            Value::Integer(cutoff(now, YEAR)),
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
    use std::time::SystemTime;

    use super::SeenCounts;
    use crate::storage::files::File;
    use crate::test_support::{FRIEND, Scratch};

    #[test]
    fn words_the_seen_line_with_sessions_and_each_period() {
        assert_eq!(
            SeenCounts {
                day: 2,
                week: 5,
                month: 9,
                year: 9,
                all_time: 14,
            }
            .summary(),
            "Seen in 2 sessions in the last 24 hours, 5 in 7 days, 9 in 30 days, 9 in 365 days, 14 in all"
        );
        assert_eq!(
            SeenCounts {
                day: 1,
                week: 1,
                month: 1,
                year: 1,
                all_time: 1,
            }
            .summary(),
            "Seen in 1 session in the last 24 hours, 1 in 7 days, 1 in 30 days, 1 in 365 days, 1 in all"
        );
    }

    #[test]
    fn refuses_to_count_after_sqlite_rolled_the_transaction_back() {
        let scratch = Scratch::new();
        let history = File::History.open(scratch.path()).expect("it opens");
        let outcome = history.transaction(|history| {
            history.execute("INSERT INTO sniffs(number) VALUES (1);")?;
            assert!(
                history
                    .execute("INSERT OR ROLLBACK INTO sniffs(number) VALUES (1);")
                    .is_err()
            );
            super::counts(history, FRIEND.into(), SystemTime::UNIX_EPOCH)
        });
        assert_eq!(
            outcome.err().map(|error| error.to_string()),
            Some("SQLite ended the transaction after an earlier error".to_owned())
        );
    }
}
