use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::database::{DatabaseError, DatabaseRefusal};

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
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::UnsavedTime))
}

pub(crate) fn address(text: &str) -> Result<IpAddr, DatabaseError> {
    text.parse()
        .map_err(|_| DatabaseError::refused(DatabaseRefusal::NotAnAddress))
}

#[cfg(test)]
mod tests {
    use crate::database::DatabaseError;
    use crate::database::DatabaseFailure;
    use crate::database::DatabaseRefusal;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, SystemTime};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{address, milliseconds, time};

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    #[test]
    fn keeps_times_to_the_millisecond_and_refuses_a_time_sniffer_never_saved() {
        let moment = SystemTime::UNIX_EPOCH + Duration::from_millis(1_762_524_985_123);
        assert_eq!(milliseconds(moment), 1_762_524_985_123);
        assert_eq!(time(milliseconds(moment)), Ok(moment));
        assert_eq!(
            milliseconds(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
            0
        );
        assert_eq!(
            time(-5),
            Err(DatabaseError::refused(DatabaseRefusal::UnsavedTime))
        );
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
                address(text).err().map(|error| error.failure().clone()),
                Some(DatabaseFailure::Refused(DatabaseRefusal::NotAnAddress))
            );
        }
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_back_every_stored_time_and_address(
            saved in 0_i64..=i64::MAX,
            ipv4 in any::<u32>(),
            ipv6 in any::<u128>(),
        ) {
            if let Ok(moment) = time(saved) {
                prop_assert_eq!(milliseconds(moment), saved);
            }
            for peer in [
                IpAddr::V4(Ipv4Addr::from_bits(ipv4)),
                IpAddr::V6(Ipv6Addr::from_bits(ipv6)),
            ] {
                prop_assert_eq!(address(&peer.to_string()), Ok(peer));
            }
        }

        #[test]
        fn refuses_a_negative_time_without_panicking(saved in i64::MIN..0) {
            prop_assert_eq!(
                time(saved),
                Err(DatabaseError::refused(DatabaseRefusal::UnsavedTime))
            );
        }

        #[test]
        fn reads_any_text_as_an_address_or_refuses_it(text in any::<String>()) {
            let _ = address(&text);
        }
    }
}
