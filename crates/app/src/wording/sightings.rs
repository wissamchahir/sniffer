use std::fmt::Display;

use sniffer_engine::source::Sourced;

use crate::command::SAVE_FLAG;

use super::general::{counted, shown, source};

pub(crate) const SIGHTINGS_HEADINGS: [&str; 15] = [
    "Country",
    "City",
    "Address",
    "Network",
    "Sent",
    "Sent rate",
    "Received",
    "Received rate",
    "Last packet",
    "Type",
    "Owner",
    "Organization",
    "Label",
    "Session",
    "Stayed",
];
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

pub(crate) fn device(address: impl Display, maker: Option<&Sourced<String>>) -> String {
    match maker {
        Some(maker) => format!(
            "Device {address}, {}, {}",
            shown(&maker.value),
            source(maker.source)
        ),
        None => format!("Device {address}"),
    }
}

pub(crate) fn hidden_count(count: usize) -> String {
    counted(count, "hidden", "hidden")
}

pub(crate) fn hidden_by(row: &str, rule: u64, target: &str) -> String {
    format!("{row}, hidden by rule {rule}: {target}")
}

pub(crate) fn sighting_storage_problem(problem: &str) -> String {
    format!("Storage: {problem}")
}

pub(crate) fn rejoins(rejoins: u32) -> String {
    match rejoins {
        0 => String::new(),
        rejoins => format!(", {}", counted(u64::from(rejoins), "rejoin", "rejoins")),
    }
}

pub(crate) fn not_a_table_file(path: &str) -> String {
    format!("{SAVE_FLAG} takes a .csv or .json file, not {path}.")
}

pub(crate) fn table_unsaved(path: impl Display, error: impl Display) -> String {
    format!("Sniffer couldn't save the table to {path}: {error}")
}
