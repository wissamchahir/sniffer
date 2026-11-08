use std::time::Duration;

const FIRST_RETRY_DELAY: Duration = Duration::from_mins(1);
const LONGEST_RETRY_DELAY: Duration = Duration::from_hours(6);

pub(crate) fn delay(streak: u32) -> Duration {
    FIRST_RETRY_DELAY
        .saturating_mul(2_u32.saturating_pow(streak.saturating_sub(1)))
        .min(LONGEST_RETRY_DELAY)
}
