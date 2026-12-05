use super::general::{JSON_ONLY, ON_OR_OFF_TAKES};
use crate::command::CommandText;
use sniffer_engine::setting::{Kind, Setting};

use sniffer_engine::VariantArray as _;

pub(crate) const SETTINGS_COMMAND: CommandText = CommandText {
    usage: "sniffer settings [--json]",
    summary: "Lists every setting with its value, its default and whether you set it",
    options: JSON_ONLY,
    examples: &["sniffer settings", "sniffer settings --json"],
};
pub(crate) const SET_COMMAND: CommandText = CommandText {
    usage: "sniffer set NAME VALUE [--json]",
    summary: "Changes one setting that sniffer settings lists",
    options: JSON_ONLY,
    examples: &[
        "sniffer set line.target 8.8.8.8",
        "sniffer set lookups.enabled off",
        "sniffer set lookups.enabled off --json",
    ],
};
pub(crate) const SET_ARGUMENTS: &str = "set takes a setting's name and its value.";
pub(crate) const SETTING_HEADINGS: [&str; 5] = ["Setting", "Value", "Default", "Source", "Does"];

pub(crate) const fn setting_does(setting: Setting) -> &'static str {
    match setting {
        Setting::CaptureAdapter => "The adapter that devices, status, watch, check and record use",
        Setting::CaptureDevice => "The device whose packets count, or every device",
        Setting::LineTarget => "The address your line pings once a second while a capture runs",
        Setting::LookupsEnabled => {
            "Whether Sniffer asks RDAP and reverse DNS about a peer's address"
        }
        Setting::CityColumn => "Shows each peer's city, and downloads DB-IP's city file once",
        Setting::RegionColumn => "Shows each peer's region, and downloads DB-IP's city file once",
        Setting::ZoneColumn => {
            "Shows each peer's time zone and local time, and downloads DB-IP's city file once"
        }
        Setting::Clock => "The clock times use, or the one Windows' Region settings use",
        Setting::Dates => {
            "How dates look, as a style or a Windows date pattern such as dddd d MMMM yyyy"
        }
        Setting::Numbers => {
            "The thousands and decimal separators, or the ones Windows' Region settings use"
        }
        Setting::DateZone => "Whether dates and times are in your time zone or in UTC",
        Setting::Addresses => {
            "Covers every peer's address and hostname, for streaming or sharing a screenshot"
        }
        Setting::OwnAddresses => {
            "Covers this PC's and the console's addresses too, while privacy.addresses is hidden"
        }
    }
}

pub(crate) const fn setting_takes(kind: Kind) -> &'static str {
    match kind {
        Kind::Adapter => "an ID from sniffer adapters, or automatic",
        Kind::Device => "a hardware address, or all",
        Kind::Address => "an IPv4 or IPv6 address",
        Kind::Switch => ON_OR_OFF_TAKES,
        Kind::Clock => "windows, 12-hour or 24-hour",
        Kind::Dates => {
            "windows-short, windows-long, year-month-day, day-month-year, month-day-year, \
             day-month-name, month-name-day, weekday, or a Windows date pattern"
        }
        Kind::Numbers => {
            "windows, comma-point, point-comma, space-comma, apostrophe-point or plain"
        }
        Kind::DateZone => "local or utc",
        Kind::Addresses => "shown or hidden",
    }
}

pub(crate) const fn setting_source(is_default: bool) -> &'static str {
    if is_default { "default" } else { "you" }
}

pub(crate) fn not_a_setting(given: &str) -> String {
    let names: Vec<&str> = Setting::VARIANTS
        .iter()
        .map(|setting| setting.name())
        .collect();
    format!(
        "{} isn't a setting. The settings are {}.",
        super::shown(given),
        names.join(", ")
    )
}

pub(crate) fn wrong_setting_value(setting: Setting, given: &str) -> String {
    format!(
        "{} takes {}, not {}.",
        setting.name(),
        setting_takes(setting.kind()),
        super::shown(given)
    )
}

pub(crate) fn setting_set(setting: Setting, value: &str) -> String {
    format!("{} is now {value}.", setting.name())
}
