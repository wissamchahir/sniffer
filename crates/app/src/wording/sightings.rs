use std::fmt::Display;

use sniffer_engine::hiding::RuleId;
use sniffer_engine::hops::HopTrail;
use sniffer_engine::rates::Factors;
use sniffer_engine::source::Sourced;

use crate::command::SAVE_FLAG;

use super::general::{UNKNOWN, counted, shown, source};

pub(crate) const SIGHTINGS_HEADINGS: [&str; 19] = [
    "Country",
    "City",
    "Address",
    "Network",
    "Sent",
    "Sent rate",
    "Received",
    "Received rate",
    RATE_FACTOR_LABEL,
    "Last packet",
    HOPS_LABEL,
    "Type",
    "Owner",
    "Organization",
    "Label",
    "Seen before",
    "Note",
    "Session",
    "Stayed",
];
pub(crate) const HOPS_LABEL: &str = "Hops";
pub(crate) const HOPS_SOURCE: &str = "from the hop limit of the peer's received packets, against the nearest start value of 64 (IANA's default TTL), 128 (Microsoft's DefaultTTL) or 255, the largest the field holds; a change means the route changed";
pub(crate) const RATE_FACTOR_LABEL: &str = "Rate factor";
pub(crate) const RATE_FACTOR_SOURCE: &str =
    "against the mean of the peers that spoke in the last whole second";
pub(crate) const PLAYERS_LABEL: &str = "Players";
pub(crate) const PLAYERS_SOURCE: &str = "the peer kept sending from more than one port at once";
pub(crate) const PROCESS_HEADING: &str = "Process";
pub(crate) const PROCESS_SOURCE: &str = "from Windows' table of each UDP port's process";
pub(crate) const PEER_DETAIL_LABELS: [&str; 6] = [
    "Country",
    "Region and city",
    "Network",
    "IP type",
    "Organization",
    "Hostname",
];
pub(crate) const LOOKUPS_HEADING: &str = "Lookups";
pub(crate) const UNMEASURED: &str = "Unmeasured";
pub(crate) const NEW_SESSION: &str = "New";
pub(crate) const NEVER: &str = "Never";

pub(crate) fn device(address: impl Display, maker: Option<&Sourced<String>>) -> String {
    match maker {
        Some(present_maker) => format!(
            "Device {address}, {}, {}",
            shown(&present_maker.value),
            source(present_maker.source)
        ),
        None => format!("Device {address}"),
    }
}

pub(crate) fn hidden_count(count: usize) -> String {
    counted(count, "hidden", "hidden")
}

pub(crate) fn hidden_by(row: &str, rule: RuleId, target: &str) -> String {
    format!("{row}, hidden by rule {}: {target}", rule.0)
}

pub(crate) fn sighting_storage_problem(problem: &str) -> String {
    format!("Storage: {problem}")
}

pub(crate) fn rejoins(rejoins: u32) -> String {
    match rejoins {
        0 => String::new(),
        count => format!(", {}", counted(u64::from(count), "rejoin", "rejoins")),
    }
}

pub(crate) fn seen_before(count: Option<u64>) -> String {
    match count {
        None => UNKNOWN.to_owned(),
        Some(0) => NEVER.to_owned(),
        Some(present_count) => counted(present_count, "time", "times"),
    }
}

pub(crate) fn not_a_table_file(path: &str) -> String {
    format!("{SAVE_FLAG} takes a .csv or .json file, not {path}.")
}

pub(crate) fn table_unsaved(path: impl Display, error: impl Display) -> String {
    format!("Sniffer couldn't save the table to {path}: {error}")
}

pub(crate) fn hops(trail: HopTrail) -> String {
    match trail.changes {
        0 => trail.hops().to_string(),
        changes => format!(
            "{}, {}",
            trail.hops(),
            counted(u64::from(changes), "change", "changes")
        ),
    }
}

pub(crate) fn hops_detail(trail: HopTrail) -> String {
    format!(
        "{}, hop limit {} of start {}",
        hops(trail),
        trail.last,
        trail.start()
    )
}

pub(crate) fn rate_factor(factors: Factors) -> Option<String> {
    let parts: Vec<String> = [(factors.packets, "packets"), (factors.bytes, "bytes")]
        .into_iter()
        .filter_map(|(factor, unit)| {
            factor.map(|present_factor| {
                format!("{}.{}x {unit}", present_factor.whole, present_factor.tenths)
            })
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

pub(crate) fn players(count: usize) -> Option<String> {
    (count > 1).then(|| format!("{count} players"))
}

#[cfg(test)]
mod tests {
    use super::{players, seen_before};

    #[test]
    fn words_two_or_more_players_behind_one_address_and_nothing_for_one() {
        assert_eq!(players(0), None);
        assert_eq!(players(1), None);
        assert_eq!(players(2), Some("2 players".to_owned()));
        assert_eq!(players(3), Some("3 players".to_owned()));
    }

    #[test]
    fn words_a_peer_seen_before_this_session_and_one_never_seen() {
        assert_eq!(seen_before(None), "Unknown");
        assert_eq!(seen_before(Some(0)), "Never");
        assert_eq!(seen_before(Some(1)), "1 time");
        assert_eq!(seen_before(Some(4)), "4 times");
    }
}
