use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::database::DatabaseError;

pub(crate) fn milliseconds(time: SystemTime) -> i64 {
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

pub(crate) fn address(text: &str) -> Result<IpAddr, DatabaseError> {
    text.parse()
        .map_err(|_| DatabaseError::refused("the storage holds a value that isn't an address"))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, SystemTime};

    use super::{address, milliseconds, time};

    #[test]
    fn keeps_times_to_the_millisecond_and_refuses_a_time_sniffer_never_saved() {
        let moment = SystemTime::UNIX_EPOCH + Duration::from_millis(1_762_524_985_123);
        assert_eq!(milliseconds(moment), 1_762_524_985_123);
        assert_eq!(time(milliseconds(moment)), Ok(moment));
        assert_eq!(
            milliseconds(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
            0
        );
        assert!(time(-5).is_err());
    }

    #[test]
    fn reads_an_address_of_either_family_and_refuses_anything_else() {
        for address in [
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("2001:4860:4860::8888".parse().expect("an address")),
        ] {
            assert_eq!(super::address(&address.to_string()), Ok(address));
        }
        for text in ["203.0.113.7/24", "nowhere", "2001:db8::/32"] {
            assert_eq!(
                address(text).err().map(|error| error.to_string()),
                Some("the storage holds a value that isn't an address".to_owned())
            );
        }
    }
}
