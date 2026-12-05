mod picture;
#[cfg(any(test, feature = "testing"))]
mod scripted;
#[cfg(test)]
mod tests;
#[cfg(windows)]
mod windows;

use std::cell::RefCell;
use std::fmt::Debug;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

pub use picture::Pattern;
#[cfg(any(test, feature = "testing"))]
pub use scripted::ScriptedLocale;
#[cfg(windows)]
pub use windows::WindowsLocale;

use crate::VariantArray;
use crate::block::Subnet;
use crate::local_time::Weekday;
use crate::sizes::Average;
use crate::text;
use crate::time::{days_of_date, utc_of};

pub const PATTERN_CAPACITY: usize = 80;
pub const MONTHS: usize = 12;
pub const WEEKDAYS: usize = 7;

const BYTES_PER_KILOBYTE: u64 = 1_000;
const COVERED_IPV4: &str = "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}";
const COVERED_IPV6: &str = "\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}";
const HIDDEN_NAME: &str = "Hidden";
const BYTES_PER_MEGABYTE: u64 = 1_000 * BYTES_PER_KILOBYTE;
const BYTES_PER_GIGABYTE: u64 = 1_000 * BYTES_PER_MEGABYTE;
const TENTHS_PER_WHOLE: u64 = 10;
const DIGITS_PER_GROUP: u8 = 3;
const THURSDAY_AFTER_SUNDAY: i64 = 4;
const UTC: &str = "UTC";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub enum Clock {
    #[default]
    Windows,
    TwelveHour,
    TwentyFourHour,
}

impl Clock {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::TwelveHour => "12-hour",
            Self::TwentyFourHour => "24-hour",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        word_of(Self::VARIANTS, text, Self::word)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub enum DateStyle {
    #[default]
    WindowsShort,
    WindowsLong,
    YearMonthDay,
    DayMonthYear,
    MonthDayYear,
    DayMonthName,
    MonthNameDay,
    Weekday,
}

impl DateStyle {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::WindowsShort => "windows-short",
            Self::WindowsLong => "windows-long",
            Self::YearMonthDay => "year-month-day",
            Self::DayMonthYear => "day-month-year",
            Self::MonthDayYear => "month-day-year",
            Self::DayMonthName => "day-month-name",
            Self::MonthNameDay => "month-name-day",
            Self::Weekday => "weekday",
        }
    }

    const fn picture(self) -> Option<&'static str> {
        match self {
            Self::WindowsShort | Self::WindowsLong => None,
            Self::YearMonthDay => Some("yyyy-MM-dd"),
            Self::DayMonthYear => Some("dd/MM/yyyy"),
            Self::MonthDayYear => Some("MM/dd/yyyy"),
            Self::DayMonthName => Some("d MMMM yyyy"),
            Self::MonthNameDay => Some("MMMM d, yyyy"),
            Self::Weekday => Some("dddd, d MMMM yyyy"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dates {
    Style(DateStyle),
    Custom(Pattern),
}

impl Default for Dates {
    fn default() -> Self {
        Self::Style(DateStyle::default())
    }
}

impl Dates {
    #[must_use]
    pub fn word(&self) -> &str {
        match self {
            Self::Style(style) => style.word(),
            Self::Custom(pattern) => pattern.text(),
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        word_of(DateStyle::VARIANTS, text, DateStyle::word)
            .map(Self::Style)
            .or_else(|| Pattern::date(text).map(Self::Custom))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub enum Numbers {
    #[default]
    Windows,
    CommaPoint,
    PointComma,
    SpaceComma,
    ApostrophePoint,
    Plain,
}

impl Numbers {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::CommaPoint => "comma-point",
            Self::PointComma => "point-comma",
            Self::SpaceComma => "space-comma",
            Self::ApostrophePoint => "apostrophe-point",
            Self::Plain => "plain",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        word_of(Self::VARIANTS, text, Self::word)
    }

    fn separators(self) -> Option<Separators> {
        let (decimal, thousands, sizes) = match self {
            Self::Windows => return None,
            Self::CommaPoint => (".", ",", vec![DIGITS_PER_GROUP]),
            Self::PointComma => (",", ".", vec![DIGITS_PER_GROUP]),
            Self::SpaceComma => (",", "\u{a0}", vec![DIGITS_PER_GROUP]),
            Self::ApostrophePoint => (".", "'", vec![DIGITS_PER_GROUP]),
            Self::Plain => (".", "", Vec::new()),
        };
        Some(Separators {
            decimal: decimal.to_owned(),
            thousands: thousands.to_owned(),
            grouping: Grouping {
                sizes,
                is_repeated: true,
            },
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub enum DateZone {
    #[default]
    Local,
    Utc,
}

impl DateZone {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Utc => "utc",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        word_of(Self::VARIANTS, text, Self::word)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub enum Addresses {
    #[default]
    Shown,
    Hidden,
}

impl Addresses {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Shown => "shown",
            Self::Hidden => "hidden",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        word_of(Self::VARIANTS, text, Self::word)
    }

    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Shown => Self::Hidden,
            Self::Hidden => Self::Shown,
        }
    }

    #[must_use]
    pub fn address(self, address: IpAddr) -> String {
        match (self, address) {
            (Self::Shown, _) => address.to_string(),
            (Self::Hidden, IpAddr::V4(_)) => COVERED_IPV4.to_owned(),
            (Self::Hidden, IpAddr::V6(_)) => COVERED_IPV6.to_owned(),
        }
    }

    #[must_use]
    pub fn block(self, block: Subnet) -> String {
        match self {
            Self::Shown => block.to_string(),
            Self::Hidden => format!(
                "{}/{}",
                self.address(block.first_address()),
                block.prefix_length()
            ),
        }
    }

    #[must_use]
    pub fn hostname(self, name: &str) -> String {
        match self {
            Self::Shown => text::shown(name),
            Self::Hidden => HIDDEN_NAME.to_owned(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FormatChoices {
    pub clock: Clock,
    pub dates: Dates,
    pub numbers: Numbers,
    pub zone: DateZone,
    pub addresses: Addresses,
    pub own_addresses: Addresses,
}

impl FormatChoices {
    #[must_use]
    pub const fn own(&self) -> Addresses {
        match (self.addresses, self.own_addresses) {
            (Addresses::Hidden, Addresses::Hidden) => Addresses::Hidden,
            (Addresses::Shown, _) | (_, Addresses::Shown) => Addresses::Shown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grouping {
    pub sizes: Vec<u8>,
    pub is_repeated: bool,
}

impl Grouping {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut sizes = text
            .split(';')
            .map(|size| size.trim().parse::<u8>().ok())
            .collect::<Option<Vec<u8>>>()?;
        let is_repeated = sizes.last() == Some(&0);
        if is_repeated {
            sizes.pop();
        }
        if sizes.first().is_none_or(|&first| first == 0) {
            sizes.clear();
        }
        Some(Self { sizes, is_repeated })
    }

    fn apply(&self, digits: &str, separator: &str) -> String {
        let mut groups = Vec::new();
        let mut end = digits.len();
        let mut sizes = self.sizes.iter().copied();
        let mut last = None;
        while end > 0 {
            let group = sizes
                .next()
                .inspect(|&size| last = Some(size))
                .or(if self.is_repeated { last } else { None })
                .filter(|&size| size > 0);
            let start = group.map_or(0, |size| end.saturating_sub(usize::from(size)));
            groups.push(digits.get(start..end).unwrap_or_default());
            end = start;
        }
        groups.reverse();
        groups.join(separator)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Separators {
    pub decimal: String,
    pub thousands: String,
    pub grouping: Grouping,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonthNames {
    pub full: [String; MONTHS],
    pub full_genitive: [String; MONTHS],
    pub short: [String; MONTHS],
    pub short_genitive: [String; MONTHS],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeekdayNames {
    pub full: [String; WEEKDAYS],
    pub short: [String; WEEKDAYS],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub short_date: Pattern,
    pub long_date: Pattern,
    pub short_time: Pattern,
    pub months: MonthNames,
    pub weekdays: WeekdayNames,
    pub morning: String,
    pub evening: String,
    pub separators: Separators,
}

impl Region {
    #[must_use]
    pub fn fallback() -> Self {
        let months = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ]
        .map(str::to_owned);
        let short_months = months.clone().map(|month| month.chars().take(3).collect());
        let weekdays = [
            "Sunday",
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
        ]
        .map(str::to_owned);
        let short_weekdays = weekdays.clone().map(|day| day.chars().take(3).collect());
        Self {
            short_date: Pattern::read("yyyy-MM-dd"),
            long_date: Pattern::read("dddd, d MMMM yyyy"),
            short_time: Pattern::read("HH:mm"),
            months: MonthNames {
                full_genitive: months.clone(),
                full: months,
                short_genitive: short_months.clone(),
                short: short_months,
            },
            weekdays: WeekdayNames {
                full: weekdays,
                short: short_weekdays,
            },
            morning: "AM".to_owned(),
            evening: "PM".to_owned(),
            separators: Separators {
                decimal: ".".to_owned(),
                thousands: ",".to_owned(),
                grouping: Grouping {
                    sizes: vec![DIGITS_PER_GROUP],
                    is_repeated: true,
                },
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    pub month: u8,
    pub day: u8,
    pub weekday: Weekday,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl Civil {
    #[must_use]
    pub fn utc(at: SystemTime) -> Self {
        let utc = utc_of(at);
        let days = days_of_date(utc.date);
        Self {
            year: utc.date.year,
            month: utc.date.month,
            day: utc.date.day,
            weekday: weekday_after_epoch(days),
            hour: u8::try_from(utc.hour).unwrap_or_default(),
            minute: u8::try_from(utc.minute).unwrap_or_default(),
            second: u8::try_from(utc.second).unwrap_or_default(),
        }
    }
}

pub trait Locale: Debug + Send + Sync + 'static {
    fn region(&self) -> Region;
    fn civil(&self, at: SystemTime) -> Option<Civil>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FallbackLocale;

impl Locale for FallbackLocale {
    fn region(&self) -> Region {
        Region::fallback()
    }

    fn civil(&self, at: SystemTime) -> Option<Civil> {
        Some(Civil::utc(at))
    }
}

#[derive(Clone, Debug)]
pub struct Formats {
    choices: FormatChoices,
    region: Arc<Region>,
    locale: Arc<dyn Locale>,
}

impl Default for Formats {
    fn default() -> Self {
        Self::new(FormatChoices::default(), Arc::new(FallbackLocale))
    }
}

impl PartialEq for Formats {
    fn eq(&self, other: &Self) -> bool {
        self.choices == other.choices && self.region == other.region
    }
}

impl Eq for Formats {}

impl Formats {
    #[must_use]
    pub fn new(choices: FormatChoices, locale: Arc<dyn Locale>) -> Self {
        Self {
            choices,
            region: Arc::new(locale.region()),
            locale,
        }
    }

    #[must_use]
    pub fn with(&self, choices: FormatChoices) -> Self {
        Self {
            choices,
            region: Arc::clone(&self.region),
            locale: Arc::clone(&self.locale),
        }
    }

    #[must_use]
    pub const fn choices(&self) -> &FormatChoices {
        &self.choices
    }

    #[must_use]
    pub fn date(&self, at: SystemTime) -> String {
        self.date_pattern().render(&self.civil(at), &self.region)
    }

    #[must_use]
    pub fn calendar_date(&self, day: SystemTime) -> String {
        self.date_pattern().render(&Civil::utc(day), &self.region)
    }

    #[must_use]
    pub fn date_time(&self, at: SystemTime) -> String {
        let civil = self.civil(at);
        let date = self.date_pattern().render(&civil, &self.region);
        let time = self.time_pattern().render(&civil, &self.region);
        match self.choices.zone {
            DateZone::Local => format!("{date} {time}"),
            DateZone::Utc => format!("{date} {time} {UTC}"),
        }
    }

    #[must_use]
    pub fn time_of_day(&self, hour: u8, minute: u8) -> String {
        let civil = Civil {
            hour,
            minute,
            ..Civil::utc(SystemTime::UNIX_EPOCH)
        };
        self.time_pattern().render(&civil, &self.region)
    }

    #[must_use]
    pub fn weekday(&self, weekday: Weekday) -> &str {
        picture::weekday_name(&self.region.weekdays.full, weekday)
    }

    #[must_use]
    pub fn number(&self, number: u64) -> String {
        let separators = self.separators();
        separators
            .grouping
            .apply(&number.to_string(), &separators.thousands)
    }

    #[must_use]
    pub fn tenths(&self, whole: u64, tenths: u64) -> String {
        let separators = self.separators();
        format!(
            "{}{}{tenths}",
            separators
                .grouping
                .apply(&whole.to_string(), &separators.thousands),
            separators.decimal
        )
    }

    #[must_use]
    pub fn size(&self, bytes: u64) -> String {
        self.larger_than_bytes(bytes)
            .unwrap_or_else(|| format!("{} B", self.number(bytes)))
    }

    #[must_use]
    pub fn average_size(&self, average: Average) -> String {
        self.larger_than_bytes(average.whole).unwrap_or_else(|| {
            format!(
                "{} B",
                self.tenths(average.whole, u64::from(average.tenths))
            )
        })
    }

    fn larger_than_bytes(&self, bytes: u64) -> Option<String> {
        let (unit, name) = match bytes {
            0..BYTES_PER_KILOBYTE => return None,
            BYTES_PER_KILOBYTE..BYTES_PER_MEGABYTE => (BYTES_PER_KILOBYTE, "kB"),
            BYTES_PER_MEGABYTE..BYTES_PER_GIGABYTE => (BYTES_PER_MEGABYTE, "MB"),
            _ => (BYTES_PER_GIGABYTE, "GB"),
        };
        let tenths = bytes.checked_div(unit / TENTHS_PER_WHOLE).unwrap_or(0);
        Some(format!(
            "{} {name}",
            self.tenths(tenths / TENTHS_PER_WHOLE, tenths % TENTHS_PER_WHOLE)
        ))
    }

    fn separators(&self) -> Separators {
        self.choices
            .numbers
            .separators()
            .unwrap_or_else(|| self.region.separators.clone())
    }

    fn civil(&self, at: SystemTime) -> Civil {
        match self.choices.zone {
            DateZone::Utc => Civil::utc(at),
            DateZone::Local => self.locale.civil(at).unwrap_or_else(|| Civil::utc(at)),
        }
    }

    fn date_pattern(&self) -> Pattern {
        match &self.choices.dates {
            Dates::Style(DateStyle::WindowsShort) => self.region.short_date.clone(),
            Dates::Style(DateStyle::WindowsLong) => self.region.long_date.clone(),
            Dates::Style(style) => Pattern::read(style.picture().unwrap_or_default()),
            Dates::Custom(pattern) => pattern.clone(),
        }
    }

    fn time_pattern(&self) -> Pattern {
        match self.choices.clock {
            Clock::Windows => self.region.short_time.clone(),
            Clock::TwelveHour => Pattern::read("h:mm tt"),
            Clock::TwentyFourHour => Pattern::read("HH:mm"),
        }
    }
}

struct Restore(Formats);

impl Drop for Restore {
    fn drop(&mut self) {
        CURRENT.set(self.0.clone());
    }
}

fn word_of<Item, Word>(items: &[Item], text: &str, word: Word) -> Option<Item>
where
    Item: Copy,
    Word: Fn(Item) -> &'static str,
{
    let trimmed = text.trim();
    items
        .iter()
        .copied()
        .find(|&item| word(item).eq_ignore_ascii_case(trimmed))
}

fn weekday_after_epoch(days: i64) -> Weekday {
    Weekday::after_sunday(
        days.saturating_add(THURSDAY_AFTER_SUNDAY)
            .rem_euclid(i64::try_from(WEEKDAYS).unwrap_or(i64::MAX)),
    )
    .unwrap_or(Weekday::Thursday)
}

thread_local! {
    static CURRENT: RefCell<Formats> = RefCell::new(Formats::default());
}

pub fn with_current<Worded>(work: impl FnOnce(&Formats) -> Worded) -> Worded {
    CURRENT.with_borrow(work)
}

pub fn adopt(formats: Formats) {
    CURRENT.set(formats);
}

pub fn speaking<Result>(formats: Formats, work: impl FnOnce() -> Result) -> Result {
    let _restore = Restore(CURRENT.replace(formats));
    work()
}
