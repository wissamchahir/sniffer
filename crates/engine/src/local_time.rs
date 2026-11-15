#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::WindowsZoneClock;

use std::time::SystemTime;

use crate::location::Zone;
use crate::source::Sourced;

const DAYS_PER_WEEK: i64 = 7;
const THURSDAY_AFTER_SUNDAY: i64 = 4;
const SECONDS_PER_MINUTE: i64 = 60;
const MINUTES_PER_HOUR: i64 = 60;
const SECONDS_PER_HOUR: i64 = SECONDS_PER_MINUTE * MINUTES_PER_HOUR;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weekday {
    Sunday,
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
}

impl Weekday {
    const SUNDAY_FIRST: [Self; 7] = [
        Self::Sunday,
        Self::Monday,
        Self::Tuesday,
        Self::Wednesday,
        Self::Thursday,
        Self::Friday,
        Self::Saturday,
    ];

    pub(crate) fn after_sunday(days: i64) -> Option<Self> {
        Self::SUNDAY_FIRST.get(usize::try_from(days).ok()?).copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalTime {
    pub weekday: Weekday,
    pub hour: u8,
    pub minute: u8,
    pub utc_offset_minutes: i32,
}

pub trait ZoneClock: Send + Sync + 'static {
    fn read(&self, zone: Zone, at: SystemTime) -> Option<LocalTime>;
}

pub struct NoZoneClock;

impl ZoneClock for NoZoneClock {
    fn read(&self, _zone: Zone, _at: SystemTime) -> Option<LocalTime> {
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTime {
    pub zone: Sourced<Zone>,
    pub time: Option<LocalTime>,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, Default)]
pub struct ScriptedZoneClock {
    offsets: Vec<(&'static str, i32)>,
}

#[cfg(any(test, feature = "test-support"))]
impl ScriptedZoneClock {
    #[must_use]
    pub fn keeping(mut self, zone: &'static str, utc_offset_minutes: i32) -> Self {
        self.offsets.push((zone, utc_offset_minutes));
        self
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ZoneClock for ScriptedZoneClock {
    fn read(&self, zone: Zone, at: SystemTime) -> Option<LocalTime> {
        use std::time::UNIX_EPOCH;

        use crate::time::SECONDS_PER_DAY;

        let (_, utc_offset_minutes) = self
            .offsets
            .iter()
            .find(|(name, _)| *name == zone.as_str())?;
        let seconds = i64::try_from(at.duration_since(UNIX_EPOCH).ok()?.as_secs())
            .ok()?
            .checked_add(i64::from(*utc_offset_minutes) * SECONDS_PER_MINUTE)?;
        let seconds_of_day = seconds.rem_euclid(SECONDS_PER_DAY);
        Some(LocalTime {
            weekday: Weekday::after_sunday(
                (seconds.div_euclid(SECONDS_PER_DAY) + THURSDAY_AFTER_SUNDAY)
                    .rem_euclid(DAYS_PER_WEEK),
            )?,
            hour: u8::try_from(seconds_of_day / SECONDS_PER_HOUR).ok()?,
            minute: u8::try_from(seconds_of_day % SECONDS_PER_HOUR / SECONDS_PER_MINUTE).ok()?,
            utc_offset_minutes: *utc_offset_minutes,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{LocalTime, NoZoneClock, ScriptedZoneClock, Weekday, ZoneClock};
    use crate::location::Zone;
    use crate::time::{Date, SECONDS_PER_DAY, days_of_date};

    pub(crate) fn utc(year: i64, month: u8, day: u8, hour: u64, minute: u64) -> SystemTime {
        let days = u64::try_from(days_of_date(Date { year, month, day })).expect("after 1970");
        UNIX_EPOCH
            + Duration::from_secs(days * u64::try_from(SECONDS_PER_DAY).expect("a day"))
            + Duration::from_hours(hour)
            + Duration::from_mins(minute)
    }

    pub(crate) fn local(
        weekday: Weekday,
        hour: u8,
        minute: u8,
        utc_offset_minutes: i32,
    ) -> LocalTime {
        LocalTime {
            weekday,
            hour,
            minute,
            utc_offset_minutes,
        }
    }

    #[test]
    fn reads_the_weekday_hour_and_minute_a_zone_keeps_at_an_instant() {
        let clock = ScriptedZoneClock::default()
            .keeping("Europe/Madrid", 60)
            .keeping("America/Chicago", -360)
            .keeping("Asia/Kolkata", 330);
        let at = utc(2026, 11, 15, 20, 40);
        let read = |zone| clock.read(Zone::named(zone), at);
        assert_eq!(
            read("Europe/Madrid"),
            Some(local(Weekday::Sunday, 21, 40, 60))
        );
        assert_eq!(
            read("America/Chicago"),
            Some(local(Weekday::Sunday, 14, 40, -360))
        );
        assert_eq!(
            read("Asia/Kolkata"),
            Some(local(Weekday::Monday, 2, 10, 330))
        );
        assert_eq!(read("Asia/Tokyo"), None);
    }

    #[test]
    fn counts_the_days_from_the_epoch_to_the_weekday() {
        let clock = ScriptedZoneClock::default().keeping("Etc/UTC", 0);
        let zone = Zone::named("Etc/UTC");
        assert_eq!(
            clock.read(zone, UNIX_EPOCH),
            Some(local(Weekday::Thursday, 0, 0, 0))
        );
        assert_eq!(
            clock.read(zone, utc(2026, 11, 14, 23, 59)),
            Some(local(Weekday::Saturday, 23, 59, 0))
        );
        assert_eq!(
            clock.read(zone, utc(2026, 11, 15, 0, 0)),
            Some(local(Weekday::Sunday, 0, 0, 0))
        );
    }

    #[test]
    fn steps_back_a_day_when_the_zone_is_behind_utc() {
        let clock = ScriptedZoneClock::default().keeping("America/Chicago", -360);
        assert_eq!(
            clock.read(Zone::named("America/Chicago"), utc(2026, 11, 15, 1, 0)),
            Some(local(Weekday::Saturday, 19, 0, -360))
        );
    }

    #[test]
    fn reads_nothing_before_the_epoch_or_from_the_no_clock() {
        let clock = ScriptedZoneClock::default().keeping("Etc/UTC", 0);
        let zone = Zone::named("Etc/UTC");
        assert_eq!(clock.read(zone, UNIX_EPOCH - Duration::from_secs(1)), None);
        assert_eq!(NoZoneClock.read(zone, UNIX_EPOCH), None);
    }

    #[test]
    fn names_the_seven_weekdays_from_sunday() {
        let days: Vec<Option<Weekday>> = (0..8).map(Weekday::after_sunday).collect();
        assert_eq!(
            days,
            [
                Some(Weekday::Sunday),
                Some(Weekday::Monday),
                Some(Weekday::Tuesday),
                Some(Weekday::Wednesday),
                Some(Weekday::Thursday),
                Some(Weekday::Friday),
                Some(Weekday::Saturday),
                None,
            ]
        );
        assert_eq!(Weekday::after_sunday(-1), None);
    }
}
