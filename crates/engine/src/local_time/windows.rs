use std::ffi::{c_char, c_void};
use std::ptr::{self, NonNull};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use sniffer_bindings::{
    FreeLibrary, GetProcAddress, HMODULE, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW, PCWSTR, s,
    w,
};

use super::{LocalTime, Weekday, ZoneClock};
use crate::location::Zone;

const NO_ERROR: i32 = 0;
const GREGORIAN: i32 = 1;
const DAY_OF_WEEK: i32 = 7;
const HOUR_OF_DAY: i32 = 11;
const MINUTE: i32 = 12;
const ZONE_OFFSET: i32 = 15;
const DAYLIGHT_SAVING_OFFSET: i32 = 16;
const NAME_CAPACITY: i32 = 64;
const MILLISECONDS_PER_SECOND: f64 = 1_000.0;
const MILLISECONDS_PER_MINUTE: i32 = 60_000;
const SUNDAY: i64 = 1;

type Open = unsafe extern "C" fn(*const u16, i32, *const c_char, i32, *mut i32) -> *mut c_void;
type Close = unsafe extern "C" fn(*mut c_void);
type SetMilliseconds = unsafe extern "C" fn(*mut c_void, f64, *mut i32);
type Get = unsafe extern "C" fn(*const c_void, i32, *mut i32) -> i32;
type Canonical = unsafe extern "C" fn(*const u16, i32, *mut u16, i32, *mut i8, *mut i32) -> i32;

#[derive(Debug)]
struct Icu {
    open: Open,
    close: Close,
    set_milliseconds: SetMilliseconds,
    get: Get,
    canonical: Canonical,
}

struct Calendar<'icu> {
    icu: &'icu Icu,
    handle: NonNull<c_void>,
}

impl Drop for Calendar<'_> {
    fn drop(&mut self) {
        unsafe { (self.icu.close)(self.handle.as_ptr()) };
    }
}

impl Icu {
    fn load(name: PCWSTR) -> Option<Self> {
        let module =
            unsafe { LoadLibraryExW(name, None, LOAD_LIBRARY_SEARCH_SYSTEM32.cast_unsigned()) };
        (!module.0.is_null()).then_some(())?;
        let resolved = unsafe { Self::resolve(module) };
        if resolved.is_none() {
            let _ignored = unsafe { FreeLibrary(module) };
        }
        resolved
    }

    unsafe fn resolve(module: HMODULE) -> Option<Self> {
        macro_rules! export {
            ($name:literal, $type:ty) => {{
                let pointer = unsafe { GetProcAddress(module, s!($name)) }?;
                unsafe {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $type>(pointer)
                }
            }};
        }

        Some(Self {
            open: export!("ucal_open", Open),
            close: export!("ucal_close", Close),
            set_milliseconds: export!("ucal_setMillis", SetMilliseconds),
            get: export!("ucal_get", Get),
            canonical: export!("ucal_getCanonicalTimeZoneID", Canonical),
        })
    }

    fn is_known(&self, name: &[u16], length: i32) -> bool {
        let mut status = NO_ERROR;
        let mut is_system = 0_i8;
        #[expect(
            clippy::as_conversions,
            reason = "an array length is a const, which cannot call From, and this widening never truncates"
        )]
        let mut canonical = [0_u16; NAME_CAPACITY.unsigned_abs() as usize];
        unsafe {
            (self.canonical)(
                name.as_ptr(),
                length,
                canonical.as_mut_ptr(),
                NAME_CAPACITY,
                &raw mut is_system,
                &raw mut status,
            )
        };
        status <= NO_ERROR && is_system != 0
    }

    fn field(&self, calendar: &Calendar<'_>, field: i32, status: &mut i32) -> i32 {
        unsafe { (self.get)(calendar.handle.as_ptr(), field, ptr::from_mut(status)) }
    }

    fn read(&self, zone: &str, at: SystemTime) -> Option<LocalTime> {
        let milliseconds =
            at.duration_since(UNIX_EPOCH).ok()?.as_secs_f64() * MILLISECONDS_PER_SECOND;
        let name: Vec<u16> = zone.encode_utf16().collect();
        let length = i32::try_from(name.len()).ok()?;
        self.is_known(&name, length).then_some(())?;
        let mut status = NO_ERROR;
        let handle = NonNull::new(unsafe {
            (self.open)(
                name.as_ptr(),
                length,
                ptr::null(),
                GREGORIAN,
                &raw mut status,
            )
        })?;
        let calendar = Calendar { icu: self, handle };
        unsafe { (self.set_milliseconds)(handle.as_ptr(), milliseconds, &raw mut status) };
        let weekday = self.field(&calendar, DAY_OF_WEEK, &mut status);
        let hour = self.field(&calendar, HOUR_OF_DAY, &mut status);
        let minute = self.field(&calendar, MINUTE, &mut status);
        let zone_offset = self.field(&calendar, ZONE_OFFSET, &mut status);
        let saving_offset = self.field(&calendar, DAYLIGHT_SAVING_OFFSET, &mut status);
        (status <= NO_ERROR).then_some(())?;
        Some(LocalTime {
            weekday: Weekday::after_sunday(i64::from(weekday).saturating_sub(SUNDAY))?,
            hour: u8::try_from(hour).ok()?,
            minute: u8::try_from(minute).ok()?,
            utc_offset_minutes: zone_offset.checked_add(saving_offset)? / MILLISECONDS_PER_MINUTE,
        })
    }
}

#[derive(Debug, Default)]
pub struct WindowsZoneClock {
    icu: OnceLock<Option<Icu>>,
}

impl ZoneClock for WindowsZoneClock {
    fn read(&self, zone: Zone, at: SystemTime) -> Option<LocalTime> {
        self.icu
            .get_or_init(|| Icu::load(w!("icu.dll")))
            .as_ref()?
            .read(zone.as_str(), at)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use sniffer_bindings::w;

    use super::{Icu, WindowsZoneClock};
    use crate::local_time::tests::{local, utc};
    use crate::local_time::{LocalTime, Weekday, ZoneClock as _};
    use crate::location::{Zone, ZoneCities};

    fn read(zone: &'static str, at: SystemTime) -> Option<LocalTime> {
        WindowsZoneClock::default().read(Zone::named(zone), at)
    }

    #[test]
    fn reads_the_local_time_of_two_zones_from_windows_icu() {
        let at = utc(2026, 11, 15, 20, 40);
        assert_eq!(
            read("Europe/Madrid", at),
            Some(local(Weekday::Sunday, 21, 40, 60))
        );
        assert_eq!(
            read("America/Chicago", at),
            Some(local(Weekday::Sunday, 14, 40, -360))
        );
        assert_eq!(
            read("Asia/Kolkata", at),
            Some(local(Weekday::Monday, 2, 10, 330))
        );
        assert_eq!(
            read("Asia/Kathmandu", at),
            Some(local(Weekday::Monday, 2, 25, 345))
        );
    }

    #[test]
    fn follows_daylight_saving_time_by_the_instant_asked() {
        let summer = utc(2026, 7, 15, 12, 0);
        assert_eq!(
            read("Europe/Madrid", summer),
            Some(local(Weekday::Wednesday, 14, 0, 120))
        );
        assert_eq!(
            read("America/Chicago", summer),
            Some(local(Weekday::Wednesday, 7, 0, -300))
        );
        assert_eq!(
            read("Australia/Lord_Howe", summer),
            Some(local(Weekday::Wednesday, 22, 30, 630))
        );
        assert_eq!(
            read("America/Phoenix", summer),
            Some(local(Weekday::Wednesday, 5, 0, -420))
        );
    }

    #[test]
    fn reads_no_time_for_a_name_windows_does_not_know() {
        assert_eq!(read("Mars/Olympus_Mons", utc(2026, 11, 15, 20, 40)), None);
        assert_eq!(read("", utc(2026, 11, 15, 20, 40)), None);
    }

    #[test]
    fn refuses_a_library_that_is_missing_or_holds_no_calendar_functions() {
        assert!(Icu::load(w!("icu-that-does-not-exist.dll")).is_none());
        assert!(Icu::load(w!("kernel32.dll")).is_none());
        assert!(Icu::load(w!("icu.dll")).is_some());
    }

    #[test]
    fn reads_nothing_for_an_instant_before_the_epoch() {
        assert_eq!(
            read("Europe/Madrid", UNIX_EPOCH - Duration::from_secs(1)),
            None
        );
    }

    const NEWER_THAN_WINDOWS_ICU: [&str; 2] = ["America/Coyhaique", "Asia/Urumqi"];

    #[test]
    fn knows_every_zone_of_the_built_in_cities_but_two_newer_than_windows_icu() {
        let clock = WindowsZoneClock::default();
        let at = utc(2026, 11, 15, 20, 40);
        let unknown: Vec<&str> = ZoneCities::built_in()
            .expect("the built-in cities read")
            .zones()
            .into_iter()
            .filter(|zone| clock.read(*zone, at).is_none())
            .map(Zone::as_str)
            .collect();
        assert!(
            unknown
                .iter()
                .all(|zone| NEWER_THAN_WINDOWS_ICU.contains(zone)),
            "{unknown:?}"
        );
    }
}
