use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use crate::database::DatabaseError;

pub(crate) fn millis(time: SystemTime) -> i64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        })
}

pub(crate) fn time(millis: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(u64::try_from(millis).unwrap_or_default())
}

pub(crate) fn number(peer: Ipv4Addr) -> i64 {
    i64::from(u32::from(peer))
}

pub(crate) fn address(number: Option<i64>) -> Result<Ipv4Addr, DatabaseError> {
    number
        .and_then(|number| u32::try_from(number).ok())
        .map(Ipv4Addr::from)
        .ok_or_else(|| DatabaseError::refused("the storage holds a number that isn't an address"))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{millis, time};

    #[test]
    fn keeps_times_to_the_millisecond_and_clamps_times_before_1970() {
        let moment = SystemTime::UNIX_EPOCH + Duration::from_millis(1_762_524_985_123);
        assert_eq!(millis(moment), 1_762_524_985_123);
        assert_eq!(time(millis(moment)), moment);
        assert_eq!(millis(SystemTime::UNIX_EPOCH - Duration::from_secs(1)), 0);
        assert_eq!(time(-5), SystemTime::UNIX_EPOCH);
    }
}
