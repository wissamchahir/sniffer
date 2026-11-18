#[cfg(any(test, feature = "testing"))]
mod scripted;
#[cfg(windows)]
mod windows;

#[cfg(any(test, feature = "testing"))]
pub use scripted::ScriptedZoneClock;
#[cfg(windows)]
pub use windows::WindowsZoneClock;

use std::fmt::Debug;
use std::time::SystemTime;

use crate::VariantArray;
use crate::location::Zone;
use crate::source::Sourced;

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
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
    #[cfg(any(windows, test, feature = "testing"))]
    pub(crate) fn after_sunday(days: i64) -> Option<Self> {
        Self::VARIANTS.get(usize::try_from(days).ok()?).copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalTime {
    pub weekday: Weekday,
    pub hour: u8,
    pub minute: u8,
    pub utc_offset_minutes: i32,
}

pub trait ZoneClock: Debug + Send + Sync + 'static {
    fn read(&self, zone: Zone, at: SystemTime) -> Option<LocalTime>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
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

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{LocalTime, NoZoneClock, ScriptedZoneClock, Weekday, ZoneClock as _};
    use crate::location::Zone;
    use crate::test_support::after_epoch;
    use crate::time::{Date, SECONDS_PER_DAY, days_of_date};

    pub(crate) fn utc(year: i64, month: u8, day: u8, hour: u64, minute: u64) -> SystemTime {
        let days = u64::try_from(days_of_date(Date { year, month, day })).expect("after 1970");
        after_epoch(
            Duration::from_secs(
                days.saturating_mul(u64::try_from(SECONDS_PER_DAY).expect("a day")),
            )
            .saturating_add(Duration::from_hours(hour))
            .saturating_add(Duration::from_mins(minute)),
        )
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
