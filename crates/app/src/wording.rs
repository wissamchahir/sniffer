mod alerts;
mod analysis;
mod capture;
mod check;
mod completion;
mod general;
mod history;
mod lists;
mod lookups;
mod ping;
#[cfg(not(windows))]
mod platform;
mod recording;
mod session;
mod settings;
mod sightings;
mod storage;
#[cfg(test)]
mod tests;
mod traceroute;

pub(crate) use alerts::{
    ALERT_HEADINGS, ALERTS_EXAMPLES, ALERTS_OPTIONS, ALERTS_SUMMARY, ALERTS_USAGE, alert,
    alert_state, alert_switched, alert_when, notice, notice_refused,
};
pub(crate) use analysis::{numbers, owner, report};
pub(crate) use capture::{
    ADAPTER_HEADINGS, ADAPTERS_EXAMPLES, ADAPTERS_SUMMARY, ADAPTERS_USAGE, CHECKING_NPCAP,
    DEVICE_HEADINGS, DEVICES_EXAMPLES, DEVICES_OPTIONS, DEVICES_SUMMARY, DEVICES_USAGE,
    LISTING_ADAPTERS, MIRRORING_ON, NO_ADAPTER_LISTED, NO_HARDWARE_ADDRESS, NO_PROCESS_NAME,
    NOT_FOLLOWING, STATUS_EXAMPLES, STATUS_OPTIONS, STATUS_SUMMARY, STATUS_USAGE, THIS_COMPUTER,
    WATCH_EXAMPLES, WATCH_OPTIONS, WATCH_SUMMARY, WATCH_USAGE, absence, adapter,
    address_watch_failure, arp_warning, capture_state, line, neighbour_problem,
    no_automatic_adapter, npcap, npcap_problem, offer, origin, process_failure, seen_by, summary,
    unlisted, watching, watching_process,
};
pub(crate) use check::{
    CHECK_EXAMPLES, CHECK_OPTIONS, CHECK_SUMMARY, CHECK_USAGE, Captured, check, check_problems,
};
pub(crate) use completion::{
    COMPLETER_HEAD, COMPLETER_TAIL, COMPLETION_ARGUMENTS, COMPLETION_EXAMPLES, COMPLETION_SHELL,
    COMPLETION_SUMMARY, COMPLETION_USAGE, NO_VALUE,
};
pub(crate) use general::{
    ABOUT_EXAMPLES, ABOUT_SUMMARY, ABOUT_USAGE, COMMANDS_HEADING, COPYRIGHT, HELP_EXAMPLES,
    HELP_SUMMARY, HELP_USAGE, INTERRUPTED, JSON_ONLY, LICENSE_ADDRESS, REPORTED, UNKNOWN, about,
    ago, command_help, duration, given_twice, late, no_value, not_text, not_waitable_seconds,
    not_whole_seconds, rate, shown, source, stop_error, stopped_text, too_long, traffic,
    unable_to_start, unknown_command, unknown_option, unwritable, utc, why, with_usage,
};
#[cfg(test)]
pub(crate) use general::{OPTION_HEADINGS, counted, option_cells};
pub(crate) use history::{
    EMPTY_HISTORY, NEVER_SEEN, join_lines, peer_notes, peer_summary, seen, times_rows,
};
pub(crate) use lists::{
    CREDITS_HEADING, LIST_HEADINGS, LISTS_EXAMPLES, LISTS_OPTIONS, LISTS_SUMMARY, LISTS_USAGE,
    NO_ADDRESS_GIVEN, NO_RULES_KEPT, RULES_EXAMPLES, RULES_SUMMARY, RULES_USAGE, TYPE_EXAMPLES,
    TYPE_SUMMARY, TYPE_USAGE, TYPES_EXAMPLES, TYPES_OPTIONS, TYPES_SUMMARY, TYPES_USAGE,
    UNHIDE_ARGUMENTS, UNHIDE_EXAMPLES, UNHIDE_SUMMARY, UNHIDE_USAGE, classification, credits,
    ip_type_named, list_age, list_failure, lists_problem, no_duration, no_rule_hides, not_a_rule,
    not_a_rule_kind, not_an_https_source, not_an_ip_address, not_an_unhide_rule, rule_expects,
    rule_line, rule_target, stray_confirmation, tried, try_without_from, unconfirmed,
    unfinished_trial, unhidden,
};
pub(crate) use lookups::{
    DETAILS_ARGUMENTS, DETAILS_EXAMPLES, DETAILS_LABELS, DETAILS_SUMMARY, DETAILS_USAGE,
    NO_HOSTNAME, NOT_REGISTERED, ZONE_LABEL, address_block, hostname, listed, local_time_detail,
    local_time_text, lookup, lookup_problem, network_name, not_public, place, place_text, zone,
    zone_text,
};
pub(crate) use ping::{
    PING_ARGUMENTS, PING_EXAMPLES, PING_OPTIONS, PING_SUMMARY, PING_USAGE, echo_reply, not_a_count,
    not_a_listed_peer, not_a_timeout, not_an_echo_address, not_one_host, peer_verdict, ping_tally,
    pinging, pinging_peer,
};
#[cfg(not(windows))]
pub(crate) use platform::WINDOWS_ONLY;
pub(crate) use recording::{
    ANALYSE_EXAMPLES, ANALYSE_OPTIONS, ANALYSE_SUMMARY, ANALYSE_USAGE, DRIVE_CANNOT_HOLD,
    FILE_EXISTS, NO_RECORDING_FILE, NO_RECORDING_TO_ANALYSE, RECORD_EXAMPLES, RECORD_OPTIONS,
    RECORD_SUMMARY, RECORD_USAGE, numbers_unsaved, read_error, recording_error, recording_failure,
    recording_to, saved, unanalysable,
};
pub(crate) use session::{peer_kind, peer_state, refused_report, unreadable_report};
#[cfg(test)]
pub(crate) use settings::setting_takes;
pub(crate) use settings::{
    SET_ARGUMENTS, SET_EXAMPLES, SET_SUMMARY, SET_USAGE, SETTING_HEADINGS, SETTINGS_EXAMPLES,
    SETTINGS_SUMMARY, SETTINGS_USAGE, not_a_setting, setting_does, setting_set, setting_source,
    wrong_setting_value,
};
pub(crate) use sightings::{
    LOOKUPS_HEADING, NEW_SESSION, PEER_DETAIL_LABELS, PROCESS_HEADING, PROCESS_SOURCE,
    RATE_FACTOR_LABEL, RATE_FACTOR_SOURCE, SIGHTINGS_HEADINGS, UNMEASURED, device, hidden_by,
    hidden_count, not_a_table_file, rate_factor, rejoins, seen_before, sighting_storage_problem,
    table_unsaved,
};
pub(crate) use storage::{
    CHOOSE_EXAMPLES, CHOOSE_OPTIONS, CHOOSE_SUMMARY, CHOOSE_USAGE, EXPORT_EXAMPLES, EXPORT_SUMMARY,
    EXPORT_USAGE, HISTORY_EXAMPLES, HISTORY_SUMMARY, HISTORY_USAGE, IMPORT_EXAMPLES,
    IMPORT_OPTIONS, IMPORT_SUMMARY, IMPORT_USAGE, LABEL_EXAMPLES, LABEL_OPTIONS, LABEL_SUMMARY,
    LABEL_USAGE, LIST_EXAMPLES, LIST_OPTIONS, LIST_SUMMARY, LIST_USAGE, LOGS_EXAMPLES,
    LOGS_OPTIONS, LOGS_SUMMARY, LOGS_USAGE, MORE_THAN_ONE_IMPORT_FILE, NO_EXPORT_FILE,
    NO_IMPORT_FILE, NOTE_EXAMPLES, NOTE_OPTIONS, NOTE_SUMMARY, NOTE_USAGE, PEER_EXAMPLES,
    PEER_OPTIONS, PEER_SUMMARY, PEER_USAGE, adapter_chosen, add_and_remove, added, added_from,
    address_list_refused, check_twice, check_without_from, create_failure, device_chosen,
    edit_error, export_failure, exported, from_with_peer, from_without_add, imported, label_saved,
    log_problem, mirroring_chosen, neither_add_nor_remove, no_choice, no_peer,
    not_a_hardware_address, not_a_peer, not_an_address, not_on_or_off, note_saved,
    notebook_refused, read_failure, removed, replace_twice, shared_label, storage_problem,
    write_failure,
};
pub(crate) use traceroute::{
    TRACEROUTE_ARGUMENTS, TRACEROUTE_EXAMPLES, TRACEROUTE_OPTIONS, TRACEROUTE_SUMMARY,
    TRACEROUTE_USAGE, not_hops, trace_ending, trace_heading, trace_hop,
};
