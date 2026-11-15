mod capture;
mod general;
mod history;
mod lists;
mod lookups;
mod recording;
mod session;
mod storage;
#[cfg(test)]
mod tests;

pub(crate) use capture::{
    ADAPTER_HEADINGS, ADAPTERS_SUMMARY, ADAPTERS_USAGE, CHECKING_NPCAP, LISTING_ADAPTERS,
    NO_ADAPTER_LISTED, NO_HARDWARE_ADDRESS, NOT_FOLLOWING, STATUS_SUMMARY, STATUS_USAGE,
    THIS_COMPUTER, WATCH_SUMMARY, WATCH_USAGE, absence, adapter, address_watch_failure,
    capture_state, line, neighbour_problem, no_automatic_adapter, npcap, npcap_problem, offer,
    summary, unlisted, watching,
};
pub(crate) use general::{
    UNKNOWN, ago, counted, duration, late, shown, start_failure, stop_error, stopped_text, traffic,
    unknown_option, utc, why,
};
pub(crate) use history::{EMPTY_HISTORY, NEVER_SEEN, join_lines, peer_notes, times_rows};
pub(crate) use lists::{credits, list_failure, lists_problem};
pub(crate) use lookups::{as_number, lookup, lookup_problem, place_text};
pub(crate) use recording::{read_error, recording_error, recording_failure};
pub(crate) use session::refusal;
pub(crate) use storage::{
    CHOOSE_SUMMARY, CHOOSE_USAGE, EXPORT_SUMMARY, EXPORT_USAGE, HISTORY_SUMMARY, HISTORY_USAGE,
    IMPORT_SUMMARY, IMPORT_USAGE, LABEL_SUMMARY, LABEL_USAGE, LIST_SUMMARY, LIST_USAGE,
    MORE_THAN_ONE_IMPORT_FILE, NO_EXPORT_FILE, NO_IMPORT_FILE, NOTE_SUMMARY, NOTE_USAGE,
    PEER_SUMMARY, PEER_USAGE, adapter_chosen, add_and_remove, added, added_from,
    address_list_refused, create_failure, device_chosen, edit_error, export_failure, exported,
    from_with_peer, from_without_add, imported, label_saved, neither_add_nor_remove, no_choice,
    no_peer, not_a_hardware_address, not_an_address, note_saved, notebook_refused, read_failure,
    removed, replace_twice, storage_problem, write_failure,
};
