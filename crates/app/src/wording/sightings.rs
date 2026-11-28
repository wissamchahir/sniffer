use std::fmt::Display;
use std::time::SystemTime;

use sniffer_engine::hiding::RuleId;
use sniffer_engine::hops::HopTrail;
use sniffer_engine::rates::Factors;
use sniffer_engine::session::State;
use sniffer_engine::source::Sourced;
use unicode_width::{UnicodeWidthChar as _, UnicodeWidthStr as _};

use crate::command::{COLUMNS_FLAG, SAVE_FLAG};

use super::general::{UNKNOWN, counted, elapsed, shown, shown_path, source};
use super::session::peer_state;

pub(crate) const COUNTRY_HEADING: &str = "Country";
pub(crate) const CITY_HEADING: &str = "City";
pub(crate) const ADDRESS_HEADING: &str = "Address";
pub(crate) const NETWORK_HEADING: &str = "Network";
pub(crate) const SENT_HEADING: &str = "Sent";
pub(crate) const SENT_RATE_HEADING: &str = "Sent rate";
pub(crate) const RECEIVED_HEADING: &str = "Received";
pub(crate) const RECEIVED_RATE_HEADING: &str = "Received rate";
pub(crate) const LAST_PACKET_HEADING: &str = "Last packet";
pub(crate) const TYPE_HEADING: &str = "Type";
pub(crate) const ORGANIZATION_HEADING: &str = "Organization";
pub(crate) const LABEL_HEADING: &str = "Label";
pub(crate) const SEEN_BEFORE_HEADING: &str = "Seen before";
pub(crate) const NOTE_HEADING: &str = "Note";
pub(crate) const SESSION_HEADING: &str = "Session";
pub(crate) const STAYED_HEADING: &str = "Stayed";
pub(crate) const OWNER_LABEL: &str = "Owner";
pub(crate) const OWNER_SOURCE: &str = "from the AS list built into sniffer.exe";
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
    COUNTRY_HEADING,
    "Region and city",
    NETWORK_HEADING,
    "IP type",
    ORGANIZATION_HEADING,
    "Hostname",
];
pub(crate) const LOOKUPS_HEADING: &str = "Lookups";
pub(crate) const UNMEASURED: &str = "Unmeasured";
pub(crate) const NEW_SESSION: &str = "New";
pub(crate) const NEVER: &str = "Never";
pub(crate) const PLAYER_HEADINGS: [&str; 8] = [
    "State",
    ADDRESS_HEADING,
    COUNTRY_HEADING,
    NETWORK_HEADING,
    "Packets/s",
    LAST_PACKET_HEADING,
    SEEN_BEFORE_HEADING,
    LABEL_HEADING,
];
pub(crate) const NEW_MARK: &str = "new";
pub(crate) const LEFT_MARK: &str = "left";
pub(crate) const COLUMN_SETS: [&str; 2] = ["players", "all"];
const HIDDEN: &str = "hidden";
const ELLIPSIS: char = '\u{2026}';
const SHORT_UNITS: [(u64, &str); 4] = [(24 * 60 * 60, "d"), (60 * 60, "h"), (60, "min"), (1, "s")];

pub(crate) struct PacketCounts {
    pub(crate) received: u32,
    pub(crate) sent: u32,
}

pub(crate) fn not_a_column_set(given: &str) -> String {
    format!(
        "{COLUMNS_FLAG} takes {}, not {}.",
        COLUMN_SETS.join(" or "),
        shown(given)
    )
}

pub(crate) fn packets_both_ways(counts: &PacketCounts) -> String {
    format!("{} in, {} out", counts.received, counts.sent)
}

pub(crate) fn short_ago(now: SystemTime, then: SystemTime) -> String {
    let seconds = elapsed(now, then).as_secs();
    let (size, symbol) = SHORT_UNITS
        .iter()
        .find(|(size, _)| seconds >= *size)
        .copied()
        .unwrap_or((1, "s"));
    format!("{} {symbol}", seconds.checked_div(size).unwrap_or(0))
}

fn seen_count_or(count: Option<u64>, worded: impl FnOnce(u64) -> String) -> String {
    match count {
        None => UNKNOWN.to_owned(),
        Some(0) => NEVER.to_owned(),
        Some(present_count) => worded(present_count),
    }
}

pub(crate) fn seen_before_count(count: Option<u64>) -> String {
    seen_count_or(count, |present_count| present_count.to_string())
}

pub(crate) fn cut(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_owned();
    }
    let room = width.saturating_sub(ELLIPSIS.width().unwrap_or(1));
    let mut columns = 0_usize;
    let mut kept: String = text
        .chars()
        .take_while(|letter| {
            columns = columns.saturating_add(letter.width().unwrap_or(0));
            columns <= room
        })
        .collect();
    kept.push(ELLIPSIS);
    kept
}

pub(crate) fn group_heading(state: Option<State>) -> String {
    let Some(present_state) = state else {
        return NEW_SESSION.to_owned();
    };
    let word = peer_state(present_state);
    let mut letters = word.chars();
    letters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(letters).collect()
    })
}

pub(crate) fn services(count: usize, addresses: &[String]) -> String {
    let more = count.saturating_sub(addresses.len());
    let listed = addresses.join(", ");
    let named = match (addresses.is_empty(), more) {
        (true, _) => String::new(),
        (false, 0) => format!(": {listed}"),
        (false, _) => format!(": {listed} and {more} more"),
    };
    format!(
        "{}{named}",
        counted(count, "service or relay", "services and relays")
    )
}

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
    counted(count, HIDDEN, HIDDEN)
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
    seen_count_or(count, |present_count| {
        counted(present_count, "time", "times")
    })
}

pub(crate) fn not_a_table_file(path: &str) -> String {
    format!(
        "{SAVE_FLAG} takes a .csv or .json file, not {}.",
        shown_path(path)
    )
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
    use std::time::{Duration, SystemTime};

    use super::{
        COLUMN_SETS, PacketCounts, hidden_count, not_a_column_set, packets_both_ways, players,
        seen_before, seen_before_count, short_ago,
    };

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

    #[test]
    fn words_a_short_age_in_its_largest_whole_unit() {
        let at = |seconds| {
            short_ago(
                SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
                SystemTime::UNIX_EPOCH,
            )
        };
        assert_eq!(at(0), "0 s");
        assert_eq!(at(59), "59 s");
        assert_eq!(at(60), "1 min");
        assert_eq!(at(3_599), "59 min");
        assert_eq!(at(7_200), "2 h");
        assert_eq!(at(86_399), "23 h");
        assert_eq!(at(172_800), "2 d");
        assert_eq!(
            short_ago(
                SystemTime::UNIX_EPOCH,
                SystemTime::UNIX_EPOCH + Duration::from_secs(90)
            ),
            "0 s",
            "a packet stamped after the clock still has an age"
        );
    }

    #[test]
    fn words_a_seen_before_count_as_a_bare_number() {
        assert_eq!(seen_before_count(None), "Unknown");
        assert_eq!(seen_before_count(Some(0)), "Never");
        assert_eq!(seen_before_count(Some(1)), "1");
        assert_eq!(seen_before_count(Some(12)), "12");
    }

    #[test]
    fn words_packets_in_before_packets_out() {
        assert_eq!(
            packets_both_ways(&PacketCounts {
                received: 3,
                sent: 7
            }),
            "3 in, 7 out"
        );
        assert_eq!(
            packets_both_ways(&PacketCounts {
                received: 7,
                sent: 3
            }),
            "7 in, 3 out"
        );
    }

    #[test]
    fn names_every_column_set_in_the_complaint() {
        assert_eq!(COLUMN_SETS, ["players", "all"]);
        assert_eq!(
            not_a_column_set("wide"),
            "--columns takes players or all, not wide."
        );
    }

    #[test]
    fn words_the_hidden_count_with_the_same_word_for_one_and_many() {
        assert_eq!(hidden_count(1), "1 hidden");
        assert_eq!(hidden_count(2), "2 hidden");
    }
}
