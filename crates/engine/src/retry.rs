use std::time::{Duration, Instant};

const FIRST_RETRY_DELAY: Duration = Duration::from_mins(1);
const LONGEST_RETRY_DELAY: Duration = Duration::from_hours(6);

pub(crate) fn delay(streak: u32) -> Duration {
    FIRST_RETRY_DELAY
        .saturating_mul(2_u32.saturating_pow(streak.saturating_sub(1)))
        .min(LONGEST_RETRY_DELAY)
}

pub(crate) fn not_before(now: Instant, ours: Duration, asked: Option<Duration>) -> Instant {
    let ours = now.checked_add(ours).unwrap_or(now);
    asked
        .and_then(|asked| now.checked_add(asked))
        .map_or(ours, |asked| asked.max(ours))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::not_before;

    #[test]
    fn waits_for_the_later_of_its_own_backoff_and_the_server() {
        let now = crate::test_support::moment().instant;
        let minute = Duration::from_mins(1);
        let hour = Duration::from_hours(1);
        assert_eq!(not_before(now, minute, None), now + minute);
        assert_eq!(not_before(now, minute, Some(Duration::ZERO)), now + minute);
        assert_eq!(not_before(now, minute, Some(hour)), now + hour);
        assert_eq!(not_before(now, minute, Some(Duration::MAX)), now + minute);
    }
}
