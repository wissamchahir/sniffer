use std::time::{Duration, Instant};

const FIRST_RETRY_DELAY: Duration = Duration::from_mins(1);
pub(crate) const LONGEST_RETRY_DELAY: Duration = Duration::from_hours(6);

pub(crate) fn delay(streak: u32) -> Duration {
    FIRST_RETRY_DELAY
        .saturating_mul(2_u32.saturating_pow(streak.saturating_sub(1)))
        .min(LONGEST_RETRY_DELAY)
}

pub(crate) fn not_before(
    now: Instant,
    own_delay: Duration,
    asked_delay: Option<Duration>,
) -> Instant {
    let own_time = now.checked_add(own_delay).unwrap_or(now);
    asked_delay
        .and_then(|requested| now.checked_add(requested))
        .map_or(own_time, |asked_time| asked_time.max(own_time))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::not_before;
    use crate::testing;

    #[test]
    fn waits_for_the_later_of_its_own_backoff_and_the_server() {
        let now = testing::moment().instant;
        let minute = Duration::from_mins(1);
        let hour = Duration::from_hours(1);
        assert_eq!(not_before(now, minute, None), now + minute);
        assert_eq!(not_before(now, minute, Some(Duration::ZERO)), now + minute);
        assert_eq!(not_before(now, minute, Some(hour)), now + hour);
        assert_eq!(not_before(now, minute, Some(Duration::MAX)), now + minute);
    }
}
