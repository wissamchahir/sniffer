use std::time::{Duration, SystemTime};

use super::{Civil, Locale, Region};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptedLocale {
    region: Region,
    utc_offset_minutes: i32,
}

impl Default for ScriptedLocale {
    fn default() -> Self {
        Self {
            region: Region::fallback(),
            utc_offset_minutes: 0,
        }
    }
}

impl ScriptedLocale {
    #[must_use]
    pub fn keeping(mut self, region: Region) -> Self {
        self.region = region;
        self
    }

    #[must_use]
    pub const fn offset(mut self, utc_offset_minutes: i32) -> Self {
        self.utc_offset_minutes = utc_offset_minutes;
        self
    }
}

impl Locale for ScriptedLocale {
    fn region(&self) -> Region {
        self.region.clone()
    }

    fn civil(&self, at: SystemTime) -> Option<Civil> {
        let shift = Duration::from_mins(u64::from(self.utc_offset_minutes.unsigned_abs()));
        let local = if self.utc_offset_minutes < 0_i32 {
            at.checked_sub(shift)
        } else {
            at.checked_add(shift)
        }?;
        Some(Civil::utc(local))
    }
}
