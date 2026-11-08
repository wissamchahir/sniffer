use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use crate::database::DatabaseError;

pub(crate) fn millis(time: SystemTime) -> i64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        })
}

pub(crate) fn time(milliseconds: i64) -> Result<SystemTime, DatabaseError> {
    u64::try_from(milliseconds)
        .ok()
        .and_then(|since| SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(since)))
        .ok_or_else(|| DatabaseError::refused("the storage holds a time Sniffer never saved"))
}

pub(crate) fn number(peer: Ipv4Addr) -> i64 {
    i64::from(u32::from(peer))
}

pub(crate) fn address(number: i64) -> Result<Ipv4Addr, DatabaseError> {
    u32::try_from(number)
        .map(Ipv4Addr::from)
        .map_err(|_| DatabaseError::refused("the storage holds a number that isn't an address"))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{millis, time};

    #[test]
    fn keeps_times_to_the_millisecond_and_refuses_a_time_sniffer_never_saved() {
        let moment = SystemTime::UNIX_EPOCH + Duration::from_millis(1_762_524_985_123);
        assert_eq!(millis(moment), 1_762_524_985_123);
        assert_eq!(time(millis(moment)), Ok(moment));
        assert_eq!(millis(SystemTime::UNIX_EPOCH - Duration::from_secs(1)), 0);
        assert!(time(-5).is_err());
    }
}
