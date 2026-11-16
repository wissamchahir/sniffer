use std::time::{SystemTime, UNIX_EPOCH};

use super::{LocalTime, Weekday, ZoneClock};
use crate::location::Zone;
use crate::time::{SECONDS_PER_DAY, SECONDS_PER_HOUR, SECONDS_PER_MINUTE};

#[derive(Clone, Debug, Default)]
pub struct ScriptedZoneClock {
    offsets: Vec<(&'static str, i32)>,
}

impl ScriptedZoneClock {
    #[must_use]
    pub fn keeping(mut self, zone: &'static str, utc_offset_minutes: i32) -> Self {
        self.offsets.push((zone, utc_offset_minutes));
        self
    }
}

impl ZoneClock for ScriptedZoneClock {
    fn read(&self, zone: Zone, at: SystemTime) -> Option<LocalTime> {
        const DAYS_PER_WEEK: i64 = 7;
        const THURSDAY_AFTER_SUNDAY: i64 = 4;

        let (_, utc_offset_minutes) = self
            .offsets
            .iter()
            .find(|(name, _)| *name == zone.as_str())?;
        let seconds = i64::try_from(at.duration_since(UNIX_EPOCH).ok()?.as_secs())
            .ok()?
            .checked_add(i64::from(*utc_offset_minutes).checked_mul(SECONDS_PER_MINUTE)?)?;
        let seconds_of_day = seconds.rem_euclid(SECONDS_PER_DAY);
        Some(LocalTime {
            weekday: Weekday::after_sunday(
                seconds
                    .div_euclid(SECONDS_PER_DAY)
                    .saturating_add(THURSDAY_AFTER_SUNDAY)
                    .rem_euclid(DAYS_PER_WEEK),
            )?,
            hour: u8::try_from(seconds_of_day / SECONDS_PER_HOUR).ok()?,
            minute: u8::try_from(seconds_of_day.rem_euclid(SECONDS_PER_HOUR) / SECONDS_PER_MINUTE)
                .ok()?,
            utc_offset_minutes: *utc_offset_minutes,
        })
    }
}
