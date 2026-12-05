use crate::charts::Metric;
use crate::choices::{
    Addresses, Animation, Bar, Charts, Details, FontRole, Position, Resize, Rows, Sidebar,
    SidebarSide, SidebarSize, SidebarText, Theme, Toward,
};
use crate::clearing::Clear;
use crate::columns::Pin;
use crate::details::{Evidence, Fact, Section};
use crate::engine::{Control, Unstarted};
use crate::filters::Field;
use crate::first_run::{self, Check, Mark};
use crate::keymap::{Keys, Source};
use crate::lists::{Arrange, Attend};
use crate::menu::{Choice, Hiding};
use crate::notices::Answer;
use crate::palette::{Command, Presence, System};
use crate::peers::{Column, Status, Value};
use crate::saved::{self, Group, ListsColumn};
use crate::search::Query;
use crate::settings::{Category, Credit, Key, Level, Lookup};
use crate::sidebar::Place;
use crate::tokens::{Accent, Appearance};
use crate::trail::Way;
use crate::transfer::{Entries, Format, Outcome, Unread};
use sniffer_engine::adapter::{InterfaceAddress, ListFailure, Origin, Sharing};
use sniffer_engine::alerts::{Alert, AlertKind, Delivery, Volume};
use sniffer_engine::arp::Warning;
use sniffer_engine::capture::Fault;
use sniffer_engine::capturing::{CaptureState, PauseReason, Snapshot, StartRefusal};
use sniffer_engine::devices::{DeviceChoice, NeighbourProblem};
use sniffer_engine::folders::FolderError;
use sniffer_engine::formats::{Clock, DateStyle, Formats, Numbers};
use sniffer_engine::hiding::{HideError, Refusal, RuleId, Target};
use sniffer_engine::hops::HopTrail;
use sniffer_engine::line::tenths_of_a_millisecond;
use sniffer_engine::lists::ip_types::IpType;
use sniffer_engine::location::{NetworkName, Place as LocatedPlace};
use sniffer_engine::message::Message;
use sniffer_engine::npcap::{CaptureAccess, Defect, Npcap, Version};
use sniffer_engine::ports::PortTrail;
use sniffer_engine::setting::PlaceColumn;
use sniffer_engine::storage::{
    Contents, Counts, EditError, EntryProblem, ExportFailure, ImportFailure, ImportMode,
    ImportReport, ListColor, Problem, SaveFailure, SavedListProblem, Section as Part, TextKind,
};
use sniffer_engine::text;
use sniffer_engine::toast::{self, Blocker, Notice, Step};
use sniffer_engine::watch::View;
use std::env::consts;
use std::io;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

#[cfg(test)]
mod tests;

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3_600;
const SAMPLE_DAY_SECONDS: u64 = 1_795_824_000;
const SAMPLE_WHOLE: u64 = 1_234_567;
const SAMPLE_TENTHS: u64 = 8;

pub(crate) const NAME: &str = "Sniffer";
pub(crate) const SESSION: &str = "Session";
pub(crate) const SAVED: &str = "Saved";
pub(crate) const BROWSE: &str = "Browse";
pub(crate) const EVERYONE: &str = "Everyone";
pub(crate) const JOINED: &str = "Joined";
pub(crate) const LEFT: &str = "Left";
pub(crate) const HERE_NOW: &str = "Here now";
pub(crate) const NOT_HERE: &str = "Not here";
pub(crate) const NO_DIRECT_LINK: &str = "No direct link";
pub(crate) const SERVICES: &str = "Services and relays";
pub(crate) const HIDDEN: &str = "Hidden";
pub(crate) const ALL_SAVED: &str = "All saved";
pub(crate) const HISTORY: &str = "History";
pub(crate) const DEVICES: &str = "Devices";
pub(crate) const SETTINGS: &str = "Settings";
pub(crate) const SCROLL_COLUMNS: &str = "Scroll the columns";
pub(crate) const SCROLL_SIDEBAR: &str = "Scroll the sidebar";
pub(crate) const NEVER: &str = "Never";
pub(crate) const NOT_IN_THE_CAPTURE: &str = "This address isn't in the current capture.";
pub(crate) const LABEL: &str = "Label";
pub(crate) const NOTE: &str = "Note";
pub(crate) const NEW_LIST: &str = "New list";
pub(crate) const LIST_NAME: &str = "List name";
pub(crate) const CREATE_LIST: &str = "Create list";
pub(crate) const ADD_TO_LIST: &str = "Add to list";
pub(crate) const FILTER_LISTS: &str = "Filter lists";
pub(crate) const SAVE_LISTS: &str = "Save lists";
pub(crate) const NO_CAPTURE_RUNNING: &str = "No capture is running.";
pub(crate) const NO_PEER_YET: &str = "No peer has appeared yet, so join a game on your console.";
pub(crate) const CAPTURE_PAUSED: &str = "The capture is paused.";
pub(crate) const PAUSED_WITHOUT_ADAPTER: &str =
    "The capture is paused until the adapter comes back.";
pub(crate) const PAUSED_WITHOUT_PROGRAM: &str = "The capture is paused until the program starts.";
pub(crate) const ALL_ELSEWHERE: &str =
    "Every address in this session is hidden or belongs to a service or relay.";
pub(crate) const NONE_JOINED: &str = "No peer is joined.";
pub(crate) const NONE_LEFT: &str = "No peer has left.";
pub(crate) const NONE_WITHOUT_DIRECT_LINK: &str = "No peer is without a direct link.";
pub(crate) const NO_SERVICES: &str = "No service or relay has appeared.";
pub(crate) const UNSORTED: &str = "Sniffer sorts peers into this view only with session numbers.";
pub(crate) const NONE_HIDDEN: &str = "Nothing in this session is hidden.";
pub(crate) const NO_ONE_SAVED: &str =
    "No one is saved until you give them a label or a note, or add them to a list.";
pub(crate) const NONE_MET_TWICE: &str = "A peer appears here once you meet them in a second sniff.";
pub(crate) const NO_DEVICES_WITHOUT_ADAPTER: &str =
    "No device is listed because there\u{2019}s no capture adapter.";
const NO_DEVICES_ON_MAC: &str =
    "The capture has heard no device, and on a Mac Sniffer hears only a recording.";
const NO_DEVICES_ON_WINDOWS: &str = "Windows knows no device on the capture adapter\u{2019}s network, and the capture has heard none.";
const DEVICES_UNLISTED: &str = "Windows didn\u{2019}t list every device on the capture adapter\u{2019}s network, and the capture has heard none.";
pub(crate) const CLEAR_SEARCH: &str = "Clear search";
pub(crate) const LOOK_AGAIN: &str = "Look again";
pub(crate) const ADD_FROM_SESSION: &str = "Add from session";
pub(crate) const FILTER_PEOPLE: &str = "Filter people";
pub(crate) const ADD_PEOPLE: &str = "Add people";
pub(crate) const RENAME_LIST: &str = "Rename list";
pub(crate) const DELETE_LIST: &str = "Delete list";
pub(crate) const COPY_ADDRESS: &str = "Copy address";
pub(crate) const MORE_ACTIONS: &str = "More actions";
pub(crate) const CLOSE_DETAILS: &str = "Close details";
pub(crate) const CLOSE_MESSAGE: &str = "Close message";
pub(crate) const NPCAP_VERSION: &str = "Npcap version";
pub(crate) const CAPTURE_ACCESS: &str = "Capture access";
const NPCAP_DOWNLOAD: &str = "https://npcap.com/#download";
pub(crate) const SEARCH: &str = "Search";

pub(crate) const IMPORT: &str = "Import";
pub(crate) const EXPORT: &str = "Export";
pub(crate) const CHOOSE: &str = "Choose";
pub(crate) const IMPORT_TITLE: &str = "Import saved people";
pub(crate) const DIFFERENCES: &str = "Labels, notes and list colors that differ";
pub(crate) const NOTHING_TO_IMPORT: &str = "This file has nothing to add to your saved people.";
pub(crate) const CANCEL: &str = "Cancel";
pub(crate) const HIDE_ANYWAY: &str = "Hide anyway";
pub(crate) const CLOSE: &str = "Close";
pub(crate) const NO_OPEN_WINDOW: &str = "The Open window didn't open.";
pub(crate) const NO_SAVE_WINDOW: &str = "The Save window didn't open.";

pub(crate) const BACK: &str = "Back";
pub(crate) const SEARCH_SETTINGS: &str = "Search settings";
pub(crate) const SEARCH_RESULTS: &str = "Search results";
pub(crate) const NO_SETTINGS_MATCH: &str = "No settings match.";
pub(crate) const ADVANCED: &str = "Advanced";
pub(crate) const ADVANCED_SETTINGS: &str = "Advanced settings";
pub(crate) const NO_RULES: &str =
    "There are no hide rules until you right-click a peer and select Hide this address.";
pub(crate) const CURRENT: &str = "Current";
pub(crate) const FILTER_COLORWAYS: &str = "Filter colorways";
pub(crate) const SHIPPED_FONT: &str = "Ships with Sniffer";
pub(crate) const MONOSPACED: &str = "Monospaced";
pub(crate) const FILTER_FONTS: &str = "Filter fonts";
pub(crate) const CLOCK: &str = "Clock";
pub(crate) const CLOCK_DOES: &str =
    "Sets the clock that times use, or follows Windows\u{2019} Region settings with Windows.";
pub(crate) const DATES: &str = "Dates";
pub(crate) const DATES_DOES: &str = "Sets how dates look, as a style or a Windows date pattern.";
pub(crate) const FILTER_DATES: &str = "Filter date styles";
pub(crate) const CUSTOM_DATES: &str = "Custom pattern";
pub(crate) const CUSTOM_DATES_DOES: &str = "A Windows date pattern you type";
pub(crate) const DATE_PATTERN: &str = "Date pattern";
pub(crate) const DATE_PATTERN_EXAMPLE: &str = "dddd d MMMM yyyy";
pub(crate) const USE_PATTERN: &str = "Use pattern";
pub(crate) const NOT_A_DATE_PATTERN: &str =
    "A date pattern needs a day, a month or a year, holds no time and has at most 79 characters.";
pub(crate) const NUMBERS: &str = "Numbers";
pub(crate) const NUMBERS_DOES: &str =
    "Sets the thousands and decimal separators in counts and sizes.";
pub(crate) const FILTER_NUMBERS: &str = "Filter number styles";
pub(crate) const USE_UTC: &str = "Use UTC";
pub(crate) const USE_UTC_DOES: &str =
    "Shows dates and times in UTC instead of the PC\u{2019}s time zone.";
pub(crate) const FILTER_COMMANDS: &str = "Filter commands";
pub(crate) const ANIMATION: &str = "Animation";
pub(crate) const ANIMATION_DOES: &str = "Sets how the sidebar slides open and its groups fold, and Off also stops notices from sliding in.";
pub(crate) const ANIMATION_REDUCED: &str = "Stays off while Animation effects is off in Windows Settings > Accessibility > Visual effects.";
pub(crate) const POSITION: &str = "Notice position";
pub(crate) const POSITION_DOES: &str = "Places notices at the top or bottom of the window, on the left, in the center or on the right.";
pub(crate) const VOLUME: &str = "Sound volume";
pub(crate) const VOLUME_DOES: &str =
    "Sets how loud alert sounds play, up to the level of your Windows notification sound.";

pub(crate) const TITLE_BAR: &str = "Title bar";
pub(crate) const TITLE_BAR_DOES: &str =
    "Sets when the title bar shows, and Hidden shows it only for Reveal title bar.";
pub(crate) const REVEAL_TITLE_BAR: &str = "Reveal title bar";
pub(crate) const MENU_REVEAL_TITLE_BAR: &str = "Reveal Title Bar";
pub(crate) const TITLE_BAR_STRIP: &str = "Title bar strip";
pub(crate) const STRONGER_RULES: &str = "Stronger rules";
pub(crate) const STRONGER_RULES_DOES: &str = "Draws the lines between panels, rows and fields darker in the light theme and brighter in the dark theme.";
pub(crate) const SIDEBAR_SIDE: &str = "Sidebar position";
pub(crate) const SIDEBAR_SIDE_DOES: &str = "Sets the side of the window that shows the sidebar.";
pub(crate) const SIDEBAR_TEXT: &str = "Sidebar text size";
pub(crate) const SIDEBAR_TEXT_DOES: &str = "Sets the size of the sidebar\u{2019}s text in points, or follows the text size in Windows with System, and its rows and gaps scale to match.";
pub(crate) const WIDER_SCROLLBARS: &str = "Wider scrollbars";
pub(crate) const WIDER_SCROLLBARS_DOES: &str =
    "Doubles the thickness of the table\u{2019}s scrollbar so it\u{2019}s easier to grab.";
pub(crate) const VERSION: &str = "Version";
pub(crate) const THEME: &str = "Theme";
pub(crate) const THEME_DOES: &str =
    "Sets a light or dark theme, or follows the system\u{2019}s theme with System.";
pub(crate) const SIDEBAR: &str = "Sidebar";
pub(crate) const SIDEBAR_DOES: &str = "Shows the sessions, saved lists and pages beside the table.";
pub(crate) const HIDE_SIDEBAR: &str = "Hide sidebar";
pub(crate) const RESIZE_SIDEBAR: &str = "Resize sidebar";
pub(crate) const SHOW_SIDEBAR: &str = "Show sidebar";
pub(crate) const UNSEEN_SIDEBAR: &str = "Unseen in the sidebar";
pub(crate) const MENU_SIDEBAR: &str = "Show or Hide Sidebar";
pub(crate) const DETAILS: &str = "Details";
pub(crate) const DETAILS_DOES: &str =
    "Shows a peer\u{2019}s details to the right of the table or below it.";
pub(crate) const REOPEN: &str = "Restore window position";
pub(crate) const REOPEN_DOES: &str = "Opens the window at the position and size it had when it closed, and maximized or full screen if it was.";
pub(crate) const CHARTS: &str = "Charts";
pub(crate) const CHARTS_DOES: &str = "Shows the packets, players and ping charts above the table.";
pub(crate) const RESET_LAYOUT: &str = "Reset layout";
pub(crate) const RESET_LAYOUT_DOES: &str =
    "Returns the sidebar, details and charts to their defaults.";
pub(crate) const SHOW_SOURCES: &str = "Show sources";
pub(crate) const SHOW_SOURCES_DOES: &str = "Shows where each value in the details came from.";
pub(crate) const HIDE_ADDRESSES: &str = "Hide addresses";
pub(crate) const HIDE_ADDRESSES_DOES: &str = "Covers every peer address and hostname on screen and in exported tables, while Copy address still copies the real address.";
pub(crate) const HIDE_OWN_ADDRESSES: &str = "Hide my own addresses too";
pub(crate) const HIDE_OWN_ADDRESSES_DOES: &str = "Covers the addresses of your adapters and devices too, on the Devices page and in the adapter picker.";
const COVERED_IPV4: &str = "\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}.\u{2022}\u{2022}\u{2022}";
const COVERED_IPV6: &str = "\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}:\u{2022}\u{2022}\u{2022}\u{2022}";
pub(crate) const ROWS: &str = "Rows";
pub(crate) const ROWS_DOES: &str = "Sets the height of the rows in the tables.";
pub(crate) const TEXT_SIZE: &str = "Text size";
pub(crate) const TEXT_SIZE_DOES: &str = "Sets the size of the text in the tables.";
pub(crate) const WHEEL_TEXT: &str = "Text size by wheel";
pub(crate) const WHEEL_TEXT_DOES: &str = if cfg!(target_os = "macos") {
    "Changes the text size of the tables when you scroll with Command held."
} else {
    "Changes the text size of the tables when you scroll with Ctrl held."
};
pub(crate) const LOOK_UP_PEERS: &str = "Look up peers";
pub(crate) const LOOK_UP_PEERS_DOES: &str = "Asks RDAP and reverse DNS about each public address, and a change applies the next time Sniffer starts.";
pub(crate) const MIRRORING: &str = "Port mirroring";
pub(crate) const MIRRORING_DOES: &str = "Captures the devices that a network switch mirrors to the adapter once the next capture starts, and shows only while Developer mode is on.";
pub(crate) const DEVELOPER_MODE: &str = "Developer mode";
pub(crate) const DEVELOPER_MODE_DOES: &str =
    "Shows the settings that can break a capture, such as Port mirroring.";
pub(crate) const LINE_TARGET: &str = "Line target";
pub(crate) const LINE_TARGET_DOES: &str = "Sets the address that Sniffer pings to measure your line, and a change applies the next time Sniffer starts.";
pub(crate) const IMPORT_DOES: &str =
    "Adds the labels, notes and lists in a file to yours without removing an entry.";
pub(crate) const EXPORT_TITLE: &str = "Export saved people";
pub(crate) const EXPORT_DOES: &str = "Saves your labels, notes and lists with their addresses to a JSON file, without hide rules, alerts or settings.";
pub(crate) const DELETE_RULE: &str = "Delete";

pub(crate) const DEVICE: &str = "Device";
pub(crate) const ADAPTER: &str = "Adapter";
pub(crate) const ALL_DEVICES: &str = "All devices";
pub(crate) const COUNTS_EVERY_DEVICE: &str = "Counts every device";
pub(crate) const NO_ADAPTER: &str = "No adapter";
pub(crate) const AUTOMATIC: &str = "Automatic";
pub(crate) const NO_AUTOMATIC_ADAPTER: &str = "Finds no adapter to pick";
pub(crate) const SEARCH_SOURCES: &str = "Search devices and adapters";
pub(crate) const CHANGE_ADAPTER: &str = "Change adapter\u{2026}";
const CHANGE_ADAPTER_SYNONYMS: &str = "choose adapter and device source";
pub(crate) const ADAPTER_AND_DEVICE: &str = "Adapter and device";
pub(crate) const ADAPTER_AND_DEVICE_DOES: &str =
    "Sets the adapter that the next capture opens and the device whose packets count.";

pub(crate) const PALETTE: &str = "Command palette";
pub(crate) const SEARCH_COMMANDS: &str = "Search commands, settings, pages, lists and peers";
pub(crate) const SEARCH_PLACES: &str = "Search peers, lists and pages";
pub(crate) const NO_COMMANDS_MATCH: &str = "No commands match.";
pub(crate) const NOTHING_MATCHES: &str = "Nothing matches.";
pub(crate) const SEARCH_FILTERS: &str = "Search filters";
pub(crate) const RUN: &str = "Run";
pub(crate) const CHANGE_SHORTCUT: &str = "Change shortcut";
pub(crate) const PRESS_SHORTCUT: &str = "Press the new shortcut";
pub(crate) const NO_SHORTCUT: &str = "No shortcut";
pub(crate) const RECORD: &str = "Record";
pub(crate) const REMOVE: &str = "Remove";
pub(crate) const TICK: &str = "Tick";
pub(crate) const MENU_SETTINGS: &str = "Settings\u{2026}";
pub(crate) const MENU_QUIT: &str = "Quit Sniffer";
pub(crate) const MENU_FILE: &str = "File";
pub(crate) const MENU_IMPORT: &str = "Import Saved People\u{2026}";
pub(crate) const MENU_EXPORT_CSV: &str = "Export Table as CSV\u{2026}";
pub(crate) const MENU_EXPORT_JSON: &str = "Export Table as JSON\u{2026}";
pub(crate) const EXPORT_TABLE_DOES: &str =
    "Saves the peers the table shows, with the columns you choose, to a file.";
pub(crate) const FILTER_COLUMNS: &str = "Filter columns";
pub(crate) const NO_COLUMN_TICKED: &str = "Tick at least one column to export.";
pub(crate) const NO_TABLE: &str = "Sniffer can't export the table, because it isn't running.";
pub(crate) const MENU_EXPORT: &str = "Export Saved People\u{2026}";
pub(crate) const MENU_CAPTURE: &str = "Capture";
pub(crate) const MENU_START_OR_STOP: &str = "Start or Stop Capture";
pub(crate) const MENU_PAUSE_OR_RESUME: &str = "Pause or Resume Capture";
pub(crate) const MENU_EDIT: &str = "Edit";
pub(crate) const MENU_COPY_ADDRESS: &str = "Copy Address";
pub(crate) const MENU_UNDO: &str = "Undo";
pub(crate) const MENU_FIND_PEER: &str = "Find Peer";
pub(crate) const MENU_FILTER_PEERS: &str = "Filter Peers";
pub(crate) const MENU_VIEW: &str = "View";
pub(crate) const MENU_PALETTE: &str = "Command Palette\u{2026}";
pub(crate) const MENU_GO_TO: &str = "Go To\u{2026}";
pub(crate) const MENU_DETAILS: &str = "Move Details";
pub(crate) const MENU_CHARTS: &str = "Show or Hide Charts";
pub(crate) const MENU_ADDRESSES: &str = "Show or Hide Addresses";
pub(crate) const MENU_ZOOM: &str = "Zoom Table";
pub(crate) const MENU_LARGER: &str = "Increase Text Size";
pub(crate) const MENU_SMALLER: &str = "Decrease Text Size";
pub(crate) const MENU_RESET_TEXT: &str = "Reset Text Size";
pub(crate) const MENU_BACK: &str = "Navigate Back";
pub(crate) const MENU_FORWARD: &str = "Navigate Forward";

pub(crate) const UNKNOWN: &str = "Unknown";
pub(crate) const TRAFFIC_NOW: &str = "Traffic now";
pub(crate) const NO_TRAFFIC: &str = "No traffic";
pub(crate) const NO_LIST: &str = "No list";
pub(crate) const FILTER: &str = "Filter";
pub(crate) const BACK_TO_FILTERS: &str = "Back to all filters";
pub(crate) const CLEAR_FILTERS: &str = "Clear filters";
pub(crate) const CLEAR: &str = "Clear";
pub(crate) const CLEAR_LEFT: &str = "Clear left peers";
pub(crate) const CLEAR_TABLE: &str = "Clear table";
pub(crate) const NOTHING_TO_CLEAR: &str = "Nothing to clear yet.";
pub(crate) const NO_FILTER_MATCH: &str = "No one in this view matches the filters.";

pub(crate) const COLUMNS: &str = "Columns";
pub(crate) const COLUMNS_DOES: &str = "Shows or hides the columns of the peer table.";
pub(crate) const CHOOSE_COLUMNS: &str = "Choose columns";
pub(crate) const SHOW_ALL: &str = "Show all";
pub(crate) const RESET: &str = "Reset";
pub(crate) const UNPIN_ALL: &str = "Unpin all";
pub(crate) const PIN_LIMIT: &str = "You can pin up to 3 columns.";

pub(crate) const NO_PLAYER_COUNT: &str = "Sniffer counts players only with session numbers.";
pub(crate) const NO_PINGS: &str = "Sniffer pings your line while a capture runs.";
pub(crate) const NO_ANSWER: &str = "No answer";

pub(crate) const CONTINUE: &str = "Continue";
pub(crate) const DONE: &str = "Done";
pub(crate) const SKIP_SETUP: &str = "Skip setup";
pub(crate) const OPEN_FIRST_RUN: &str = "Open first run\u{2026}";
pub(crate) const CHECK_CAPTURE_SETUP: &str = "Check capture setup\u{2026}";
pub(crate) const SETUP_NEEDS_ATTENTION: &str = "Capture setup needs attention";
pub(crate) const MARK_PAUSED: &str = "Mark Paused";
pub(crate) const NOT_RUNNING: &str =
    "Sniffer\u{2019}s engine isn\u{2019}t running, so it can\u{2019}t check the capture.";
pub(crate) const LISTING_ADAPTERS: &str = "Sniffer is listing the network adapters.";
pub(crate) const NO_INTERNET: &str =
    "Sniffer found no adapter with an internet connection. Connect this PC to the internet.";
pub(crate) const UNKNOWN_ADAPTER: &str = "The adapter chosen in Settings > General isn\u{2019}t on this PC. Choose another adapter there.";
pub(crate) const ADAPTER_WITHOUT_ADDRESS: &str = "The adapter chosen in Settings > General has no IPv4 address. Connect it, or choose another adapter there.";
pub(crate) const ONLY_THIS_PC: &str = "No console shares this PC\u{2019}s connection, so Sniffer sees only this PC\u{2019}s own traffic.";
pub(crate) const SHARING_WAITS: &str = "Sniffer checks the sharing once it finds an adapter.";
pub(crate) const SHARING_STEPS: [&str; 3] = [
    "For a console on Wi-Fi, turn on Mobile hotspot in Settings > Network and internet > Mobile hotspot, and connect the console to its network.",
    "For a console on a cable, turn on Internet Connection Sharing in the Properties of the adapter that has internet, under Sharing.",
    "Sniffer never changes either setting.",
];

pub(crate) fn outcome(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Add => "Add",
        Outcome::Keep => "Keep",
        Outcome::Replace => "Replace",
    }
}

pub(crate) fn entries(entries: Entries) -> &'static str {
    match entries {
        Entries::Labels => "Labels",
        Entries::Notes => "Notes",
        Entries::Lists => "Lists",
        Entries::Members => "List entries",
    }
}

pub(crate) fn mode(mode: ImportMode) -> &'static str {
    match mode {
        ImportMode::KeepExisting => "Keep mine",
        ImportMode::Replace => "Use the file\u{2019}s",
    }
}

pub(crate) fn imported(name: &str, report: &ImportReport) -> String {
    let parts = [
        report.labels,
        report.notes,
        report.saved_lists,
        report.lists,
    ];
    let total =
        |of: fn(&Counts) -> usize| parts.iter().map(of).fold(0_usize, usize::saturating_add);
    format!(
        "Imported {name}. Sniffer added {}, kept {} and replaced {}.",
        counted(total(|counts| counts.added), "entry", "entries"),
        total(|counts| counts.kept),
        total(|counts| counts.replaced)
    )
}

pub(crate) fn unread(name: &str, unread: &Unread) -> String {
    match unread {
        Unread::Unopened(error) => format!(
            "Sniffer couldn't open {name}, because the system reported \u{201C}{error}\u{201D}."
        ),
        Unread::Refused(failure) => {
            format!(
                "Sniffer couldn't import {name}, because {}.",
                import_failure(failure)
            )
        }
    }
}

fn import_failure(failure: &ImportFailure) -> String {
    match failure {
        ImportFailure::TooBig { longest } => {
            format!("it's larger than {} bytes", text::grouped(wide(*longest)))
        }
        ImportFailure::Unreadable(_) => "the system couldn't read it".to_owned(),
        ImportFailure::NotJson => "it isn't JSON".to_owned(),
        ImportFailure::Missing(part) => format!("it has no {}", part.name()),
        ImportFailure::NotObject(part) => {
            format!("its {} aren't an object keyed by address", part.name())
        }
        ImportFailure::WrongFormat { .. } => {
            "it isn't a file of saved people from Sniffer".to_owned()
        }
        ImportFailure::WrongVersion => "its version isn't valid".to_owned(),
        ImportFailure::Newer { .. } => "it needs a newer Sniffer".to_owned(),
        ImportFailure::Entry { problem, .. } => {
            format!("one of its entries {}", entry_problem(*problem))
        }
        ImportFailure::SavedListsNotOrdered => "its lists aren't in an array".to_owned(),
        ImportFailure::SavedList { problem, .. } => {
            format!("one of its lists {}", saved_list_problem(*problem))
        }
    }
}

fn saved_list_problem(problem: SavedListProblem) -> &'static str {
    match problem {
        SavedListProblem::NotObject => "isn't an object",
        SavedListProblem::NotText => "has a name that isn't text",
        SavedListProblem::Empty => "has an empty name",
        SavedListProblem::NameTooLong => "has a name that's too long",
        SavedListProblem::UnknownColor => "has a color Sniffer doesn't know",
        SavedListProblem::Twice => "has the name of another list",
    }
}

fn entry_problem(problem: EntryProblem) -> &'static str {
    match problem {
        EntryProblem::NotAnAddress => "isn't an IPv4 or IPv6 address",
        EntryProblem::NotText(Part::Labels) => "has a label that isn't text",
        EntryProblem::NotText(Part::Notes) => "has a note that isn't text",
        EntryProblem::NotText(Part::Lists) => "has a list name that isn't text",
        EntryProblem::NotLists => "doesn't hold a list of list names",
        EntryProblem::Empty(Part::Labels) => "has an empty label",
        EntryProblem::Empty(Part::Notes) => "has an empty note",
        EntryProblem::Empty(Part::Lists) => "has an empty list name",
        EntryProblem::LabelTooLong => "has a label that's too long",
        EntryProblem::NoteTooLong => "has a note that's too long",
        EntryProblem::ListNameTooLong => "has a list name that's too long",
    }
}

pub(crate) fn exported(name: &str, contents: Contents) -> String {
    format!(
        "Exported {}, {}, {} and {} to {name}.",
        counted(contents.labels, "label", "labels"),
        counted(contents.notes, "note", "notes"),
        counted(contents.saved_lists, "list", "lists"),
        counted(contents.lists, "list entry", "list entries")
    )
}

pub(crate) fn unexported(failure: &ExportFailure) -> String {
    match failure {
        ExportFailure::Notebook(problem) => format!(
            "Sniffer couldn't export your saved people. {}",
            notebook_problem(problem)
        ),
        ExportFailure::Refused(refusal) => format!(
            "Sniffer couldn't export your saved people, because {}.",
            import_failure(refusal)
        ),
    }
}

pub(crate) fn unsaved_file(name: &str, failure: &SaveFailure) -> String {
    match failure {
        SaveFailure::DriveCannotHold => {
            format!("Sniffer couldn't save {name}, because the drive can't hold it.")
        }
        SaveFailure::AlreadyExists => {
            format!("Sniffer couldn't save {name}, because a file already has that name.")
        }
        SaveFailure::Other(_) => format!("Sniffer couldn't save {name}."),
    }
}

pub(crate) fn export_table(format: Format) -> &'static str {
    match format {
        Format::Csv => "Export table as CSV",
        Format::Json => "Export table as JSON",
    }
}

pub(crate) fn exported_table(name: &str, peers: usize) -> String {
    format!("Exported {} to {name}.", counted(peers, "peer", "peers"))
}

fn counted(count: usize, one: &str, many: &str) -> String {
    match count {
        1 => format!("1 {one}"),
        _ => format!("{} {many}", text::grouped(wide(count))),
    }
}

fn wide(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

pub(crate) fn no_match(query: &Query) -> String {
    format!("No one matches \u{201C}{}\u{201D}.", query.text())
}

pub(crate) fn group(group: Group) -> &'static str {
    match group {
        Group::HereNow => HERE_NOW,
        Group::NotHere => NOT_HERE,
    }
}

pub(crate) fn saved_heading(column: saved::Column) -> &'static str {
    match column {
        saved::Column::Label => "Label",
        saved::Column::Address => "Address",
        saved::Column::Country => "Country",
        saved::Column::Network => "Network",
        saved::Column::City => "City",
        saved::Column::Lists(ListsColumn::Lists) => "Lists",
        saved::Column::Lists(ListsColumn::AlsoIn) => "Also in",
        saved::Column::Note => "Note",
    }
}

pub(crate) fn section(section: Section) -> &'static str {
    match section {
        Section::Location => "Location",
        Section::Network => "Network",
        Section::Traffic => "Traffic",
        Section::Notes => "Your notes",
        Section::History => "History",
    }
}

pub(crate) fn fact(fact: Fact) -> &'static str {
    match fact {
        Fact::Country => "Country",
        Fact::City => "City",
        Fact::Network => "Network",
        Fact::Organization => "Organization",
        Fact::Type => "IP type",
        Fact::Version => "IP version",
        Fact::Hostname => "Hostname",
        Fact::Port => "Port",
        Fact::Hops => "Hops",
        Fact::Received => "Received",
        Fact::Sent => "Sent",
        Fact::LastPacket => "Last packet",
        Fact::Stayed => "Stayed",
        Fact::SeenBefore => "Seen before",
        Fact::Sniffs => "Sniffs",
        Fact::PastDay => "Past day",
        Fact::PastWeek => "Past week",
        Fact::PastMonth => "Past month",
        Fact::PastYear => "Past year",
        Fact::FirstSeen => "First seen",
        Fact::LastSeen => "Last seen",
    }
}

fn copy_fact(chosen: Fact) -> String {
    let name = fact(chosen);
    if name.starts_with("IP ") {
        format!("Copy {name}")
    } else {
        format!("Copy {}", name.to_lowercase())
    }
}

pub(crate) fn evidence(evidence: Evidence) -> String {
    match evidence {
        Evidence::Looked(source) => {
            format!("From {}, {}", source.origin, text::date(source.as_of))
        }
        Evidence::IpHeader => "From the IP header".to_owned(),
        Evidence::UdpHeader => "From the UDP header of the newest packet".to_owned(),
        Evidence::HopLimit => "From the hop limit of received packets, against the nearest start value of 64, 128 or 255".to_owned(),
    }
}

pub(crate) fn port(trail: PortTrail) -> String {
    match trail.changes {
        0 => format!("UDP {}", trail.last),
        changes => format!("UDP {}, {}", trail.last, changed(changes)),
    }
}

fn changed(changes: u32) -> String {
    counted(
        usize::try_from(changes).unwrap_or(usize::MAX),
        "change",
        "changes",
    )
}

pub(crate) fn hops(trail: HopTrail) -> String {
    match trail.changes {
        0 => trail.hops().to_string(),
        changes => format!("{}, {}", trail.hops(), changed(changes)),
    }
}

pub(crate) fn city_and_region(place: &LocatedPlace) -> Option<String> {
    match (&place.city, &place.region) {
        (Some(city), Some(region)) => {
            Some(format!("{}, {}", text::shown(city), text::shown(region)))
        }
        (Some(alone), None) | (None, Some(alone)) => Some(text::shown(alone)),
        (None, None) => None,
    }
}

pub(crate) fn network(network: &NetworkName) -> String {
    let number = network.number.number();
    if network.name.is_empty() {
        format!("AS{number}")
    } else {
        format!("{} (AS{number})", text::shown(&network.name))
    }
}

pub(crate) fn notebook_problem(problem: &Problem) -> String {
    match problem {
        Problem::NoFolders(FolderError::Unnamed) => {
            "This window runs without Sniffer's folders, so it has no notebook to save labels, notes and lists in.".to_owned()
        }
        Problem::NoFolders(FolderError::Windows(_)) => {
            "Sniffer can't find its folders, so it can't open your notebook.".to_owned()
        }
        Problem::Held => {
            "Another Sniffer is using your notebook. Close it, and then open this window again."
                .to_owned()
        }
        Problem::Newer { .. } => {
            "A newer Sniffer saved your notebook, so this one leaves it as it is.".to_owned()
        }
        Problem::Edit(error) => edit_error(error),
        Problem::Corrupt { file, kept_as } => format!(
            "Sniffer couldn't read {file}, so it kept it as {kept_as} and started a new notebook."
        ),
        Problem::Failed(_) => "Sniffer couldn't use your notebook.".to_owned(),
        Problem::Stopped => "Sniffer's storage stopped, so your notebook is closed.".to_owned(),
    }
}

pub(crate) fn edit_error(error: &EditError) -> String {
    match error {
        EditError::EmptyListName => "A list name needs at least one letter or number.".to_owned(),
        EditError::NotOnList => "That address isn't on that list.".to_owned(),
        EditError::NoSuchList => "That list no longer exists.".to_owned(),
        EditError::ListExists => "A list with that name already exists.".to_owned(),
        EditError::DuplicateRule | EditError::NoSuchRule | EditError::RuleNotReturned => {
            "Sniffer couldn't change the hide rule.".to_owned()
        }
        EditError::TooLong { kind, longest } => {
            format!("The {} is longer than {longest} bytes.", text_kind(*kind))
        }
        EditError::Failed(_) => "Sniffer couldn't write to your notebook.".to_owned(),
    }
}

fn text_kind(kind: TextKind) -> &'static str {
    match kind {
        TextKind::Label => "label",
        TextKind::Note => "note",
        TextKind::ListName => "list name",
    }
}

pub(crate) fn choice(choice: &Choice) -> String {
    match choice {
        Choice::Copy => COPY_ADDRESS.to_owned(),
        Choice::CopyRow => "Copy row".to_owned(),
        Choice::Label => "Label".to_owned(),
        Choice::AddToList => asking(ADD_TO_LIST),
        Choice::ShowOnly(shown, _) => {
            format!("Show only this {}", field(*shown).to_lowercase())
        }
        Choice::Hide => "Hide this address".to_owned(),
        Choice::HideNetwork(_) => "Hide this network".to_owned(),
    }
}

fn hidden_target(target: &Target, addresses: Addresses) -> String {
    match target {
        Target::Address(shown) => address(*shown, addresses),
        Target::Block(_)
        | Target::Network(_)
        | Target::Organization(_)
        | Target::Type(_)
        | Target::Country(_)
        | Target::Port { .. } => rule_target(target, addresses),
    }
}

pub(crate) fn hide_anyway(hiding: &Hiding, addresses: Addresses) -> String {
    let networks = hiding.networks();
    let named: Vec<String> = networks
        .iter()
        .map(|company_network| {
            format!(
                "{} (AS{})",
                text::shown(&company_network.company),
                company_network.network.number()
            )
        })
        .collect();
    let (last, others) = named
        .split_last()
        .map_or((String::new(), &[][..]), |(last, others)| {
            (last.clone(), others)
        });
    let joined = if others.is_empty() {
        last
    } else {
        format!("{} and {last}", others.join(", "))
    };
    let kind = if networks.len() > 1 {
        "Game server networks"
    } else {
        "a Game server network"
    };
    let opening = match (hiding.targets(), hiding.warnings().len()) {
        ([Target::Address(shown)], _) => format!("{} is in", address(*shown, addresses)),
        ([target], _) => format!("{} covers", rule_target(target, addresses)),
        (targets, warned) if warned == targets.len() => {
            format!("The {warned} selected addresses are in")
        }
        (targets, 1) => format!("1 of the {} selected addresses is in", targets.len()),
        (targets, warned) => format!(
            "{warned} of the {} selected addresses are in",
            targets.len()
        ),
    };
    format!(
        "{opening} {joined}, {kind}. Game relays live there, and a player behind a relay shows only as that relay."
    )
}

pub(crate) fn unhidden(targets: &[Target], addresses: Addresses, error: &HideError) -> String {
    let shown = match targets {
        [target] => hidden_target(target, addresses),
        _ => format!("the {} selected addresses", targets.len()),
    };
    match error {
        HideError::Refused(Refusal::Unconfirmed { .. }) => {
            format!("Sniffer didn't hide {shown}, because it covers a Game server network.")
        }
        HideError::Refused(Refusal::Stray(_)) => format!("Sniffer didn't hide {shown}."),
        HideError::Unsaved(problem) => {
            format!("Sniffer didn't hide {shown}. {}", notebook_problem(problem))
        }
    }
}

pub(crate) fn unsaved(problem: &Problem) -> String {
    format!(
        "Sniffer didn't save your change. {}",
        notebook_problem(problem)
    )
}

pub(crate) fn empty_list(name: &str) -> String {
    format!(
        "{name} is empty until you drag someone onto it, or right-click them and select Add to list."
    )
}

pub(crate) fn arrange(arrange: Arrange) -> String {
    match arrange {
        Arrange::Rename => RENAME_LIST.to_owned(),
        Arrange::Color(color) => list_color(color).to_owned(),
        Arrange::MoveUp => "Move list up".to_owned(),
        Arrange::MoveDown => "Move list down".to_owned(),
        Arrange::Attend(attend) => self::attend(attend).to_owned(),
        Arrange::Delete => DELETE_LIST.to_owned(),
    }
}

pub(crate) fn attend(attend: Attend) -> &'static str {
    match attend {
        Attend::MarkSeen => "Mark as seen",
        Attend::MarkUnseen => "Mark as unseen",
        Attend::Mute => "Mute list",
        Attend::Unmute => "Unmute list",
    }
}

fn list_color(color: ListColor) -> &'static str {
    match color {
        ListColor::Blue => "Blue",
        ListColor::Amber => "Amber",
        ListColor::Violet => "Violet",
        ListColor::Red => "Red",
        ListColor::Green => "Green",
        ListColor::Pink => "Pink",
    }
}

pub(crate) fn delete_list(name: &str, people: usize) -> String {
    let shown = text::shown(name);
    match people {
        0 => format!("Delete {shown}? No one is on it."),
        1 => format!("Delete {shown}? The 1 person on it keeps their label, note and other lists."),
        _ => format!(
            "Delete {shown}? The {people} people on it keep their labels, notes and other lists."
        ),
    }
}
pub(crate) fn control(control: Control) -> &'static str {
    match control {
        Control::Start => "Start",
        Control::Pause => "Pause",
        Control::Resume => "Resume",
        Control::Stop => "Stop",
    }
}

pub(crate) fn capture(capture: &Snapshot, left_behind: u64) -> Option<String> {
    let dropped = capture
        .state
        .statistics()
        .map_or(0, |statistics| u64::from(statistics.dropped));
    let mut parts: Vec<String> = state(capture).into_iter().collect();
    if dropped > 0 {
        parts.push(format!("{} dropped", packets(dropped)));
    }
    if left_behind > 0 {
        parts.push(format!("{} left behind", packets(left_behind)));
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

fn packets(count: u64) -> String {
    match count {
        1 => "1 packet".to_owned(),
        _ => format!("{} packets", text::grouped(count)),
    }
}

fn state(capture: &Snapshot) -> Option<String> {
    match &capture.state {
        CaptureState::Stopped => Some(capture.start_refusal.as_ref().map_or_else(
            || "Stopped".to_owned(),
            |refusal| start_refusal(refusal).to_owned(),
        )),
        CaptureState::Capturing { .. } => None,
        CaptureState::Paused { run, reason } => Some(match reason {
            PauseReason::You => format!("Paused on {}", run.adapter.description),
            PauseReason::Adapter => "Paused until the adapter comes back".to_owned(),
            PauseReason::Process => "Paused until the program starts".to_owned(),
        }),
        CaptureState::Failed { reason, .. } => Some(format!("Failed because {}", fault(reason))),
    }
}

pub(crate) fn why_the_capture_failed(reason: &Fault) -> String {
    format!("The capture failed because {}.", fault(reason))
}

pub(crate) fn no_capture_can_start(refusal: &StartRefusal) -> &'static str {
    match refusal {
        StartRefusal::Stopped => "No capture can start because the capture service stopped.",
        StartRefusal::Unchecked => {
            "No capture can start until Sniffer has checked Npcap and the adapters."
        }
        StartRefusal::Npcap(_) => "No capture can start because Npcap isn't ready.",
        StartRefusal::NoAutomaticAdapter => {
            "No capture can start because Sniffer found no adapter to capture on."
        }
        StartRefusal::UnknownAdapter(_) => {
            "No capture can start because the chosen adapter is missing."
        }
        StartRefusal::AdapterWithoutAddress(_) => {
            "No capture can start because the chosen adapter has no address."
        }
        StartRefusal::Unlisted(_) => {
            "No capture can start because Sniffer can't list the adapters."
        }
    }
}

pub(crate) fn no_devices(system: System, problems: &[NeighbourProblem]) -> &'static str {
    match system {
        System::Mac => NO_DEVICES_ON_MAC,
        System::Windows if problems.is_empty() => NO_DEVICES_ON_WINDOWS,
        System::Windows => DEVICES_UNLISTED,
    }
}

fn start_refusal(refusal: &StartRefusal) -> &'static str {
    match refusal {
        StartRefusal::Stopped => "The capture service stopped",
        StartRefusal::Unchecked => "Checking Npcap and the adapters",
        StartRefusal::Npcap(_) => "Npcap isn't ready",
        StartRefusal::NoAutomaticAdapter => "No adapter to capture on",
        StartRefusal::UnknownAdapter(_) => "The chosen adapter is missing",
        StartRefusal::AdapterWithoutAddress(_) => "The chosen adapter has no address",
        StartRefusal::Unlisted(_) => "Sniffer can't list the adapters",
    }
}

fn fault(fault: &Fault) -> &'static str {
    match fault {
        Fault::Npcap(_) => "Npcap reported an error",
        Fault::UnreadableLink(_) => "Npcap can't read the adapter's link type",
        Fault::Unopened(_) => "the adapter didn't open",
        Fault::Panicked(_) | Fault::PanickedUnsaid => "the capture thread panicked",
        Fault::Vanished => "the adapter went away",
        Fault::EndedOnItsOwn => "the capture ended on its own",
    }
}

pub(crate) fn unstarted(unstarted: &Unstarted) -> String {
    match unstarted {
        Unstarted::Usage => "The window takes only --replay FILE and --numbers REPORT.".to_owned(),
        Unstarted::OnlyOnWindows => {
            "Sniffer captures on Windows 11 only. To see a recording, open the window with --replay FILE.".to_owned()
        }
        Unstarted::Unread(path) => format!("Sniffer can't read {}.", path.display()),
        Unstarted::NotARecording(path) => {
            format!("{} isn't a recording that sniffer record saved.", path.display())
        }
        Unstarted::NotNumbers(path) => format!(
            "{} isn't a session numbers report that sniffer analyse saved.",
            path.display()
        ),
        Unstarted::Failed(error) => format!("Sniffer's {} service didn't start.", error.thread),
    }
}

pub(crate) fn heading(column: Column) -> &'static str {
    match column {
        Column::Address => "Address",
        Column::Traffic => "Traffic",
        Column::Label => "Label",
        Column::Country => "Country",
        Column::City => "City",
        Column::Network => "Network",
        Column::Type => "Type",
        Column::ReceivedRate => "Received/s",
        Column::SentRate => "Sent/s",
        Column::Received => "Received",
        Column::Sent => "Sent",
        Column::Stayed => "Stayed",
        Column::LastPacket => "Last packet",
        Column::SeenBefore => "Seen before",
        Column::Note => "Note",
    }
}

pub(crate) fn sorted_heading(column: Column, is_descending: Option<bool>) -> String {
    let name = heading(column);
    match is_descending {
        None => name.to_owned(),
        Some(true) => format!("{name} \u{2193}"),
        Some(false) => format!("{name} \u{2191}"),
    }
}

pub(crate) fn shown_of(shown: usize, all: usize) -> String {
    if shown == all {
        all.to_string()
    } else {
        format!("{shown} of {all}")
    }
}

pub(crate) fn pinned(count: usize) -> String {
    match count {
        1 => "1 column is pinned. Drag the line to pin up to 3.".to_owned(),
        _ => format!("{count} columns are pinned. Drag the line to pin up to 3."),
    }
}

pub(crate) fn resize(column: Column) -> String {
    format!("Resize {}", heading(column))
}

pub(crate) fn sort_by(column: Column) -> String {
    format!("Sort by {}", heading(column))
}

pub(crate) fn cell(value: &Value, addresses: Addresses) -> String {
    match value {
        Value::Blank => String::new(),
        Value::Address(shown) => address(*shown, addresses),
        Value::Text(text) => text.clone().unwrap_or_default(),
        Value::Type(ip_type) => self::ip_type(*ip_type).to_owned(),
        Value::Rate(packets) => packets.map_or_else(String::new, text::grouped),
        Value::Bytes(bytes) => bytes.map_or_else(String::new, text::size),
        Value::Stayed(stayed) => stayed.map_or_else(String::new, minutes_and_seconds),
        Value::Since(since) => since.map_or_else(String::new, since_text),
        Value::SeenBefore(count) => match count {
            None => String::new(),
            Some(0) => NEVER.to_owned(),
            Some(times) => text::grouped(*times),
        },
    }
}

pub(crate) fn ip_type(ip_type: IpType) -> &'static str {
    match ip_type {
        IpType::Local => "Local",
        IpType::GameServer => "Game server",
        IpType::Relay => "Relay",
        IpType::Vpn => "VPN",
        IpType::Satellite => "Satellite",
        IpType::Hosting => "Hosting",
        IpType::Mobile => "Mobile",
        IpType::Education => "Education",
        IpType::Isp => "ISP",
        IpType::Unknown => "Unknown",
    }
}

pub(crate) fn capture_time(time: &str) -> String {
    format!("Capture time {time}")
}

pub(crate) fn minutes_and_seconds(stayed: Duration) -> String {
    let seconds = stayed.as_secs();
    format!(
        "{}:{:02}",
        seconds.checked_div(SECONDS_PER_MINUTE).unwrap_or_default(),
        seconds.checked_rem(SECONDS_PER_MINUTE).unwrap_or_default()
    )
}

pub(crate) fn since_text(since: Duration) -> String {
    match since.as_secs() {
        0 => "now".to_owned(),
        seconds if seconds < SECONDS_PER_MINUTE => format!("{seconds} s"),
        seconds if seconds < SECONDS_PER_HOUR => {
            format!(
                "{} min",
                seconds.checked_div(SECONDS_PER_MINUTE).unwrap_or_default()
            )
        }
        seconds => format!(
            "{} h",
            seconds.checked_div(SECONDS_PER_HOUR).unwrap_or_default()
        ),
    }
}

pub(crate) fn category(category: Category) -> &'static str {
    match category {
        Category::General => "General",
        Category::Appearance => "Appearance",
        Category::Interface => "Interface",
        Category::Layout => "Layout",
        Category::Table => "Table",
        Category::Capture => "Capture",
        Category::Notifications => "Notifications",
        Category::Rules => "Hide rules",
        Category::Privacy => "Privacy",
        Category::Data => "Data",
        Category::Shortcuts => "Shortcuts",
        Category::Developer => "Developer",
        Category::About => "About",
    }
}

pub(crate) fn turn(name: &str, is_on: bool) -> String {
    if is_on {
        format!("Turn on {name}")
    } else {
        format!("Turn off {name}")
    }
}

pub(crate) fn increase(name: &str) -> String {
    format!("Increase {name}")
}

pub(crate) fn decrease(name: &str) -> String {
    format!("Decrease {name}")
}

pub(crate) fn set_to(name: &str, value: &str) -> String {
    format!("Set {name} to {value}")
}

pub(crate) fn searched(command: &Command) -> Vec<String> {
    if let Command::Setting(next) = command {
        [next.name.clone()]
            .into_iter()
            .chain(synonyms(next.key).iter().map(|&synonym| synonym.to_owned()))
            .collect()
    } else if let Command::Peer(person) = command {
        person.searched()
    } else if *command == Command::Source {
        vec![
            CHANGE_ADAPTER.to_owned(),
            CHANGE_ADAPTER_SYNONYMS.to_owned(),
        ]
    } else {
        vec![self::command(command)]
    }
}

pub(crate) fn version_info() -> String {
    let system = match consts::OS {
        "windows" => "Windows",
        "macos" => "macOS",
        other => other,
    };
    format!(
        "{NAME} {} on {system} {}",
        env!("CARGO_PKG_VERSION"),
        consts::ARCH
    )
}

pub(crate) fn debug_info(
    view: Option<&View>,
    (lists, saved): (usize, usize),
    addresses: Addresses,
) -> String {
    let npcap = match view.and_then(|known| known.capture.npcap) {
        None => "Not checked".to_owned(),
        Some(Ok(found)) => found.version.to_string(),
        Some(Err(Defect::Missing)) => "Missing".to_owned(),
        Some(Err(Defect::Broken)) => "Broken".to_owned(),
        Some(Err(Defect::Outdated(version))) => format!("Outdated, {version}"),
    };
    let capture = match view.map(|known| &known.capture.state) {
        None => "Not running",
        Some(CaptureState::Stopped) => "Stopped",
        Some(CaptureState::Capturing { .. }) => "Capturing",
        Some(CaptureState::Paused { .. }) => "Paused",
        Some(CaptureState::Failed { .. }) => "Failed",
    };
    let peers = view.map_or(0, |known| known.capture.peer_count);
    let hidden = match addresses {
        Addresses::Shown => "Off",
        Addresses::Hidden => "On",
    };
    [
        version_info(),
        format!("Npcap: {npcap}"),
        format!("Capture: {capture}"),
        format!("Peers: {}", text::grouped(wide(peers))),
        format!("Lists: {}", text::grouped(wide(lists))),
        format!("Saved people: {}", text::grouped(wide(saved))),
        format!("Hide addresses: {hidden}"),
    ]
    .join("\n")
}

pub(crate) fn presence(presence: Presence) -> &'static str {
    match presence {
        Presence::Here(Status::Unmeasured) => HERE_NOW,
        Presence::Here(Status::Joined) => JOINED,
        Presence::Here(Status::Left) => LEFT,
        Presence::Here(Status::NoDirectLink) => NO_DIRECT_LINK,
        Presence::Here(Status::Service) => "Service or relay",
        Presence::NotHere => NOT_HERE,
    }
}

pub(crate) fn reset_setting(name: &str) -> String {
    format!("Reset {name}")
}

pub(crate) fn lookup(lookup: Lookup) -> &'static str {
    match lookup {
        Lookup::Rdap => "RDAP",
        Lookup::ReverseDns => "Reverse DNS",
        Lookup::Ping => "Ping",
    }
}

pub(crate) fn lookup_does(lookup: Lookup) -> &'static str {
    match lookup {
        Lookup::Rdap => {
            "Sends each new public peer\u{2019}s address once over HTTPS to the registry that IANA lists for it, while Look up peers is on."
        }
        Lookup::ReverseDns => {
            "Sends each new public peer\u{2019}s address once to the DNS server that Windows uses, while Look up peers is on."
        }
        Lookup::Ping => {
            "Sends ICMP echoes to the address you give, only when you run sniffer ping or sniffer traceroute."
        }
    }
}

pub(crate) fn lookup_runs(lookup: Lookup, is_lookups_enabled: bool) -> &'static str {
    match lookup {
        Lookup::Rdap | Lookup::ReverseDns => switch(is_lookups_enabled),
        Lookup::Ping => "When asked",
    }
}

pub(crate) fn place(key: Key) -> String {
    let category = category(key.category());
    match key.level() {
        Level::Basic | Level::Developer => category.to_owned(),
        Level::Advanced => format!("{category} > {ADVANCED}"),
    }
}

pub(crate) fn synonyms(key: Key) -> &'static [&'static str] {
    match key {
        Key::Theme => &[
            "appearance",
            "color scheme",
            "dark mode",
            "light mode",
            "night",
            "system",
            "auto",
        ],
        Key::Colorway(_) => &["accent", "color", "colour", "highlight", "tint", "palette"],
        Key::Clock => &["time", "12-hour", "24-hour", "am", "pm", "region", "format"],
        Key::Dates => &[
            "date format",
            "day",
            "month",
            "year",
            "pattern",
            "region",
            "locale",
        ],
        Key::Numbers => &[
            "thousands",
            "decimal",
            "separator",
            "comma",
            "point",
            "region",
        ],
        Key::DateZone => &["utc", "local time", "time zone", "gmt", "offset"],
        Key::Font(FontRole::Interface) => &[
            "typeface",
            "family",
            "text",
            "ui font",
            "inter",
            "ships with sniffer",
        ],
        Key::Font(FontRole::Figures) => &[
            "typeface",
            "monospace",
            "mono",
            "numbers",
            "jetbrains",
            "ships with sniffer",
        ],
        Key::Animation => &[
            "motion",
            "transitions",
            "snappy",
            "natural",
            "reduce motion",
            "speed",
        ],
        Key::Bar => &[
            "toolbar",
            "always show",
            "show on hover",
            "hidden",
            "auto-hide",
            "reveal",
            "distraction free",
            "pointer",
        ],
        Key::Rules => &[
            "contrast",
            "borders",
            "lines",
            "dividers",
            "accessibility",
            "visibility",
        ],
        Key::Scrollbars => &["scroll bar", "thumb", "thicker", "accessibility", "target"],
        Key::SidebarSide => &["left", "right", "flip", "swap", "navigation"],
        Key::SidebarText => &[
            "font size",
            "system",
            "windows",
            "bigger",
            "smaller",
            "navigation",
            "accessibility",
        ],
        Key::Sidebar => &["navigation", "sessions", "pages", "panel"],
        Key::Details => &["inspector", "pane", "right", "below", "bottom", "info"],
        Key::Charts => &["graphs", "packets", "players", "ping", "plots"],
        Key::Reopen => &[
            "window position",
            "maximized",
            "full screen",
            "monitor",
            "display",
        ],
        Key::ResetLayout => &["restore", "defaults", "default layout"],
        Key::Rows => &["density", "compact", "comfortable", "row height", "spacing"],
        Key::TextSize => &[
            "font size",
            "zoom",
            "bigger",
            "smaller",
            "scale",
            "accessibility",
        ],
        Key::WheelText => &["zoom", "scroll", "font size", "magnify", "pinch"],
        Key::Columns => &["fields", "reorder", "width", "show columns", "hide columns"],
        Key::Sources => &["provenance", "origin", "attribution", "where from"],
        Key::Addresses => &[
            "ip",
            "mask",
            "blur",
            "privacy",
            "streaming",
            "screen share",
            "share your screen",
        ],
        Key::OwnAddresses => &["local", "lan", "my ip", "this pc", "console", "adapter"],
        Key::Place(PlaceColumn::City) => &["location", "geolocation", "town", "db-ip"],
        Key::Place(PlaceColumn::Region) => &["location", "state", "province", "db-ip"],
        Key::Place(PlaceColumn::Zone) => &["timezone", "local time", "clock", "db-ip"],
        Key::Source => &[
            "network",
            "interface",
            "nic",
            "ethernet",
            "wi-fi",
            "console",
            "device",
        ],
        Key::Lookups => &[
            "rdap",
            "whois",
            "reverse dns",
            "hostname",
            "isp",
            "network owner",
            "privacy",
        ],
        Key::Mirroring => &["span", "switch", "mirror port", "monitor port"],
        Key::Npcap => &["driver", "pcap", "winpcap", "version"],
        Key::Access => &["administrator", "admin", "permissions", "rights", "uac"],
        Key::LineTarget => &["ping target", "latency", "line", "connection quality"],
        Key::Alert(AlertKind::NewPeer) => &["notification", "notify", "new player", "join"],
        Key::Alert(AlertKind::ListedPeer) => &["notification", "notify", "friend", "joined"],
        Key::Alert(AlertKind::ListedRejoin) => &[
            "notification",
            "notify",
            "rejoin",
            "reconnect",
            "comes back",
        ],
        Key::Alert(AlertKind::NewDevice) => &["notification", "notify", "network", "arp"],
        Key::Alert(AlertKind::LineLoss) => {
            &["notification", "notify", "packet loss", "lag", "disconnect"]
        }
        Key::Position => &[
            "placement",
            "corner",
            "toast",
            "banner",
            "top",
            "bottom",
            "left",
            "center",
            "right",
        ],
        Key::Delivery(_, Delivery::Mark) => &["dot", "badge", "indicator", "unread", "sidebar"],
        Key::Delivery(_, Delivery::System) => &["toast", "notification center", "background"],
        Key::Delivery(_, Delivery::Badge) => &["count", "unread", "taskbar", "dock", "icon"],
        Key::Delivery(_, Delivery::Sound) => &["audio", "chime", "beep", "mute", "silence"],
        Key::Volume => &["loudness", "louder", "quieter", "mute", "audio", "gain"],
        Key::Rule(_) => &["hide rule", "ignore"],
        Key::Lookup(Lookup::Rdap) => &["whois", "registry", "connection", "telemetry", "sends"],
        Key::Lookup(Lookup::ReverseDns) => &["hostname", "ptr", "dns", "connection", "sends"],
        Key::Lookup(Lookup::Ping) => &["icmp", "echo", "traceroute", "connection", "sends"],
        Key::Import => &["restore", "backup", "json", "notebook", "file"],
        Key::Export => &["backup", "json", "notebook", "file", "save"],
        Key::ExportTable(_) => &["csv", "json", "spreadsheet", "save", "file"],
        Key::Shortcut(_) => &["keys", "keyboard", "hotkey", "binding"],
        Key::Version => &["about", "release", "build", "update"],
        Key::Credit(Credit::Flags) => &["license", "credits", "attribution", "mit", "countries"],
        Key::Credit(Credit::Inter | Credit::JetBrainsMono) => {
            &["license", "credits", "attribution", "ofl", "typeface"]
        }
        Key::Developer => &["debug", "experiments", "experimental", "labs", "risky"],
    }
}

pub(crate) fn theme(theme: Theme) -> &'static str {
    match theme {
        Theme::System => "System",
        Theme::Light => "Light",
        Theme::Dark => "Dark",
    }
}

pub(crate) fn rows(rows: Rows) -> &'static str {
    match rows {
        Rows::Compact => "Compact",
        Rows::Comfortable => "Comfortable",
    }
}

pub(crate) fn credit(credit: Credit) -> &'static str {
    match credit {
        Credit::Flags => "flag-icons",
        Credit::Inter => "Inter",
        Credit::JetBrainsMono => "JetBrains Mono",
    }
}

pub(crate) fn credit_does(credit: Credit) -> &'static str {
    match credit {
        Credit::Flags => {
            "The country flags are made from flag-icons by Panayiotis Lipiridis, under the MIT License."
        }
        Credit::Inter => {
            "The interface font is Inter by the Inter Project Authors, under the SIL Open Font License 1.1."
        }
        Credit::JetBrainsMono => {
            "The figures font is JetBrains Mono by the JetBrains Mono Project Authors, under the SIL Open Font License 1.1."
        }
    }
}

pub(crate) fn bar(bar: Bar) -> &'static str {
    match bar {
        Bar::Always => "Always show",
        Bar::OnHover => "Show on hover",
        Bar::Hidden => "Hidden",
    }
}

pub(crate) fn animation(animation: Animation) -> &'static str {
    match animation {
        Animation::Snappy => "Snappy",
        Animation::Natural => "Natural",
        Animation::Off => "Off",
    }
}

pub(crate) fn font(role: FontRole) -> &'static str {
    match role {
        FontRole::Interface => "Interface font",
        FontRole::Figures => "Figures font",
    }
}

pub(crate) fn font_does(role: FontRole) -> &'static str {
    match role {
        FontRole::Interface => "Sets the font of the window\u{2019}s text.",
        FontRole::Figures => {
            "Sets the font of addresses, counts and other figures, with monospaced fonts listed first."
        }
    }
}

pub(crate) fn font_missing(family: &str, shipped: &str) -> String {
    format!("Uses {shipped} until {family} is installed.")
}

pub(crate) const fn clock(clock: Clock) -> &'static str {
    match clock {
        Clock::Windows => "Windows",
        Clock::TwelveHour => "12-hour",
        Clock::TwentyFourHour => "24-hour",
    }
}

pub(crate) const fn date_style(style: DateStyle) -> &'static str {
    match style {
        DateStyle::WindowsShort => "Windows short date",
        DateStyle::WindowsLong => "Windows long date",
        DateStyle::YearMonthDay => "Year, month and day",
        DateStyle::DayMonthYear => "Day, month and year",
        DateStyle::MonthDayYear => "Month, day and year",
        DateStyle::DayMonthName => "Day and month name",
        DateStyle::MonthNameDay => "Month name and day",
        DateStyle::Weekday => "Weekday",
    }
}

pub(crate) const fn numbers(numbers: Numbers) -> &'static str {
    match numbers {
        Numbers::Windows => "Windows",
        Numbers::CommaPoint => "Comma and point",
        Numbers::PointComma => "Point and comma",
        Numbers::SpaceComma => "Space and comma",
        Numbers::ApostrophePoint => "Apostrophe and point",
        Numbers::Plain => "No separator",
    }
}

pub(crate) fn sample_date(formats: &Formats) -> String {
    formats.calendar_date(
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(SAMPLE_DAY_SECONDS))
            .unwrap_or(SystemTime::UNIX_EPOCH),
    )
}

pub(crate) fn sample_number(formats: &Formats) -> String {
    formats.tenths(SAMPLE_WHOLE, SAMPLE_TENTHS)
}

pub(crate) fn choose_setting(name: &str) -> String {
    format!("Choose {name}")
}

pub(crate) fn appearance(appearance: Appearance) -> &'static str {
    match appearance {
        Appearance::Light => "Light",
        Appearance::Dark => "Dark",
    }
}

pub(crate) fn colorway(appearance: Appearance) -> &'static str {
    match appearance {
        Appearance::Light => "Light colorway",
        Appearance::Dark => "Dark colorway",
    }
}

pub(crate) fn colorway_does(appearance: Appearance) -> &'static str {
    match appearance {
        Appearance::Light => {
            "Sets the color of selected items, joined peers and the Start button in the light theme."
        }
        Appearance::Dark => {
            "Sets the color of selected items, joined peers and the Start button in the dark theme."
        }
    }
}

pub(crate) fn accent(accent: Accent) -> &'static str {
    match accent {
        Accent::Ultramarine => "Ultramarine",
        Accent::Ember => "Ember",
        Accent::Acid => "Acid",
        Accent::Marble => "Marble",
    }
}

pub(crate) fn fold_group(group: &str, is_folded: bool) -> String {
    if is_folded {
        format!("Expand {group}")
    } else {
        format!("Collapse {group}")
    }
}

pub(crate) fn shown(is_shown: bool) -> &'static str {
    if is_shown { "Shown" } else { "Hidden" }
}

pub(crate) fn sidebar(sidebar: Sidebar) -> &'static str {
    match sidebar {
        Sidebar::Shown => HIDE_SIDEBAR,
        Sidebar::Hidden => SHOW_SIDEBAR,
    }
}

pub(crate) fn sidebar_side(side: SidebarSide) -> &'static str {
    match side {
        SidebarSide::Left => "Left",
        SidebarSide::Right => "Right",
    }
}

pub(crate) fn sidebar_text(text: SidebarText) -> &'static str {
    match text {
        SidebarText::System => "System",
        SidebarText::Picked(SidebarSize::Small) => "13",
        SidebarText::Picked(SidebarSize::Medium) => "14",
        SidebarText::Picked(SidebarSize::Large) => "15",
    }
}

pub(crate) fn details(details: Details) -> &'static str {
    match details {
        Details::Right => "Right",
        Details::Below => "Below",
    }
}

pub(crate) fn address(address: IpAddr, addresses: Addresses) -> String {
    match (addresses, address) {
        (Addresses::Shown, _) => address.to_string(),
        (Addresses::Hidden, IpAddr::V4(_)) => COVERED_IPV4.to_owned(),
        (Addresses::Hidden, IpAddr::V6(_)) => COVERED_IPV6.to_owned(),
    }
}

pub(crate) fn interface_address(interface: &InterfaceAddress, addresses: Addresses) -> String {
    format!(
        "{}/{}",
        address(IpAddr::V4(interface.address), addresses),
        interface.network.prefix_length()
    )
}

pub(crate) fn hostname(name: &str, addresses: Addresses) -> String {
    match addresses {
        Addresses::Shown => text::shown(name),
        Addresses::Hidden => HIDDEN.to_owned(),
    }
}

pub(crate) fn switch(is_on: bool) -> &'static str {
    if is_on { "On" } else { "Off" }
}

pub(crate) fn place_column(column: PlaceColumn) -> &'static str {
    match column {
        PlaceColumn::City => "City",
        PlaceColumn::Region => "Region",
        PlaceColumn::Zone => "Time zone",
    }
}

pub(crate) fn place_column_does(column: PlaceColumn) -> &'static str {
    match column {
        PlaceColumn::City => {
            "Shows each peer\u{2019}s city from DB-IP City Lite, which Sniffer downloads the next time it starts."
        }
        PlaceColumn::Region => {
            "Shows each peer\u{2019}s region where its city is unknown, from DB-IP City Lite, which Sniffer downloads the next time it starts."
        }
        PlaceColumn::Zone => {
            "Shows each peer\u{2019}s time zone in sniffer watch from DB-IP City Lite, which Sniffer downloads the next time it starts."
        }
    }
}

pub(crate) fn position(position: Position) -> &'static str {
    match position {
        Position::TopLeft => "Top left",
        Position::TopCenter => "Top center",
        Position::TopRight => "Top right",
        Position::BottomLeft => "Bottom left",
        Position::BottomCenter => "Bottom center",
        Position::BottomRight => "Bottom right",
    }
}

pub(crate) fn volume(volume: Volume) -> gpui::SharedString {
    match volume.percent() {
        0 => "Off".into(),
        percent => format!("{percent}%").into(),
    }
}

pub(crate) fn delivery(kind: AlertKind, delivery: Delivery) -> String {
    let way = match delivery {
        Delivery::Mark => "sidebar mark",
        Delivery::System => "notification",
        Delivery::Badge => "taskbar badge",
        Delivery::Sound => "sound",
    };
    format!("{} {way}", alert(kind))
}

pub(crate) fn delivery_does(kind: AlertKind, delivery: Delivery) -> String {
    match delivery {
        Delivery::Mark => format!(
            "Marks {} in the sidebar until you open it.",
            alert_place(kind)
        ),
        Delivery::System => format!(
            "Sends a Windows notification while Sniffer is in the background, and selecting it opens {}.",
            alert_target(kind)
        ),
        Delivery::Badge => {
            "Counts the alert on Sniffer\u{2019}s taskbar button until you see it.".to_owned()
        }
        Delivery::Sound => "Plays your Windows notification sound at the sound volume.".to_owned(),
    }
}

pub(crate) fn badge(count: usize) -> String {
    if count == 1 {
        "1 unseen alert".to_owned()
    } else {
        format!("{count} unseen alerts")
    }
}

fn alert_place(kind: AlertKind) -> &'static str {
    match kind {
        AlertKind::NewPeer | AlertKind::LineLoss => EVERYONE,
        AlertKind::ListedPeer | AlertKind::ListedRejoin => "the peer\u{2019}s lists",
        AlertKind::NewDevice => DEVICES,
    }
}

fn alert_target(kind: AlertKind) -> &'static str {
    match kind {
        AlertKind::NewPeer | AlertKind::ListedPeer | AlertKind::ListedRejoin => "the peer",
        AlertKind::NewDevice => DEVICES,
        AlertKind::LineLoss => EVERYONE,
    }
}

pub(crate) fn alert(kind: AlertKind) -> &'static str {
    match kind {
        AlertKind::NewPeer => "New peer",
        AlertKind::ListedPeer => "Listed peer",
        AlertKind::ListedRejoin => "Listed peer returns",
        AlertKind::NewDevice => "New device",
        AlertKind::LineLoss => "Line loss",
    }
}

pub(crate) fn alert_does(kind: AlertKind) -> String {
    let when = match kind {
        AlertKind::NewPeer => "a new peer appears",
        AlertKind::ListedPeer => "a peer on one of your lists joins",
        AlertKind::ListedRejoin => "a peer on one of your lists leaves the session and comes back",
        AlertKind::NewDevice => "a new device appears on the console\u{2019}s network",
        AlertKind::LineLoss => "your line starts losing packets",
    };
    format!("Notifies you when {when}.")
}

pub(crate) fn notice(kind: AlertKind, alerts: &[&Alert], addresses: Addresses) -> Notice {
    let count = alerts.len();
    let title = match (kind, count) {
        (AlertKind::NewPeer, 1) => "New peer".to_owned(),
        (AlertKind::NewPeer, _) => format!("{count} new peers"),
        (AlertKind::ListedPeer, 1) => "Listed peer joined".to_owned(),
        (AlertKind::ListedPeer, _) => format!("{count} listed peers joined"),
        (AlertKind::ListedRejoin, 1) => "Listed peer came back".to_owned(),
        (AlertKind::ListedRejoin, _) => format!("{count} listed peers came back"),
        (AlertKind::NewDevice, 1) => "New device".to_owned(),
        (AlertKind::NewDevice, _) => format!("{count} new devices"),
        (AlertKind::LineLoss, _) => "Your line is losing packets".to_owned(),
    };
    let shown: Vec<&Alert> = match kind {
        AlertKind::LineLoss => alerts.last().copied().into_iter().collect(),
        AlertKind::NewPeer
        | AlertKind::ListedPeer
        | AlertKind::ListedRejoin
        | AlertKind::NewDevice => alerts.to_vec(),
    };
    let separator = if kind == AlertKind::NewPeer {
        ", "
    } else {
        "; "
    };
    let lines: Vec<String> = shown
        .into_iter()
        .map(|alert| notice_line(alert, addresses))
        .collect();
    Notice {
        title,
        body: lines.join(separator),
    }
}

fn notice_line(alert: &Alert, addresses: Addresses) -> String {
    match alert {
        Alert::NewPeer { address: peer } => address(*peer, addresses),
        Alert::ListedPeer {
            address: peer,
            lists,
        } => {
            format!("{} ({})", address(*peer, addresses), list_names(lists))
        }
        Alert::ListedRejoin {
            address: peer,
            lists,
            away,
        } => format!(
            "{} ({}), away {}",
            address(*peer, addresses),
            list_names(lists),
            since_text(*away)
        ),
        Alert::NewDevice {
            hardware,
            addresses: held,
            maker,
        } => {
            let place = if held.is_empty() {
                String::new()
            } else {
                let shown: Vec<String> = held
                    .iter()
                    .map(|&held_address| address(held_address, addresses))
                    .collect();
                format!(" at {}", shown.join(", "))
            };
            let mut parts = vec![format!("{}{place}", DeviceChoice::Device(*hardware))];
            parts.extend(maker.as_deref().map(text::shown));
            parts.join(", ")
        }
        Alert::LineLoss {
            target, lost, sent, ..
        } => format!(
            "An echo to {} got no answer, {lost} of {sent} lost.",
            address(*target, addresses)
        ),
    }
}

fn list_names(lists: &[String]) -> String {
    let names: Vec<String> = lists.iter().map(|list| text::shown(list)).collect();
    names.join(", ")
}

pub(crate) fn arp_warning(warning: &Warning, addresses: Addresses) -> Notice {
    let body = match *warning {
        Warning::AddressMoved {
            address: moved,
            was,
            now,
        } => format!(
            "{} was at {} and now answers from {}. Sniffer only listens and changed nothing.",
            address(IpAddr::V4(moved), addresses),
            DeviceChoice::Device(was),
            DeviceChoice::Device(now)
        ),
        Warning::HardwareHoldsTwo { hardware, was, now } => format!(
            "{} claimed {} and now also claims {}. Sniffer only listens and changed nothing.",
            DeviceChoice::Device(hardware),
            address(IpAddr::V4(was), addresses),
            address(IpAddr::V4(now), addresses)
        ),
    };
    Notice {
        title: "Someone on this network may be ARP spoofing".to_owned(),
        body,
    }
}

pub(crate) fn capture_failed(reason: &Fault) -> String {
    format!("The capture stopped because {}.", fault(reason))
}

pub(crate) const fn answer(answer: Answer) -> &'static str {
    match answer {
        Answer::Retry => "Retry",
        Answer::ChooseAdapter => "Choose adapter",
        Answer::OpenNotificationSettings => "Open notification settings",
    }
}

pub(crate) fn notice_refused(refusal: &toast::Refusal) -> String {
    match refusal {
        toast::Refusal::Off(Blocker::ThisApp) => "Windows isn\u{2019}t showing Sniffer\u{2019}s notifications, because you turned them off for Sniffer. Turn them on in Settings > System > Notifications.".to_owned(),
        toast::Refusal::Off(Blocker::YourAccount) => "Windows isn\u{2019}t showing notifications for your account. Turn them on in Settings > System > Notifications.".to_owned(),
        toast::Refusal::Off(Blocker::GroupPolicy) => "Windows isn\u{2019}t showing notifications, because a group policy on this PC turns them off.".to_owned(),
        toast::Refusal::Off(Blocker::Manifest) => "Windows says Sniffer can\u{2019}t show notifications.".to_owned(),
        toast::Refusal::Failed { step, why } => format!(
            "Windows wouldn\u{2019}t show the notification, {}: {}",
            notice_step(*step),
            text::shown(&said(why))
        ),
    }
}

const fn notice_step(step: Step) -> &'static str {
    match step {
        Step::Register => "saving Sniffer\u{2019}s name in the registry",
        Step::Notifier => "opening the notifier",
        Step::Setting => "reading the notification setting",
        Step::Toast => "building the notification",
        Step::Send => "sending it",
    }
}

fn said(message: &Message) -> String {
    match message {
        Message::Code(code) => io::Error::from_raw_os_error(*code).to_string(),
        Message::Kind(kind) => io::Error::from(*kind).to_string(),
        Message::Text(said) => said.clone(),
    }
}

pub(crate) fn npcap_version(npcap: Option<Result<Npcap, Defect>>) -> (String, String) {
    match npcap {
        None => (
            "Checking".to_owned(),
            "Sniffer is checking Npcap.".to_owned(),
        ),
        Some(Ok(found)) => (
            found.version.to_string(),
            format!(
                "Sniffer captures with this Npcap, and it needs Npcap {} or newer.",
                Version::MINIMUM
            ),
        ),
        Some(Err(Defect::Missing)) => (
            "Missing".to_owned(),
            format!(
                "Npcap is missing. Its license doesn\u{2019}t let Sniffer install it for you, so install it from {NPCAP_DOWNLOAD} and then open Sniffer again."
            ),
        ),
        Some(Err(Defect::Outdated(version))) => (
            version.to_string(),
            format!(
                "Npcap {version} is too old. Sniffer needs Npcap {} or newer, so install the newest Npcap from {NPCAP_DOWNLOAD} over this one.",
                Version::MINIMUM
            ),
        ),
        Some(Err(Defect::Broken)) => (
            "Can\u{2019}t load".to_owned(),
            format!(
                "Npcap is installed, but Sniffer can\u{2019}t load it. Repair it with FixInstall.bat in Npcap\u{2019}s folder, or reinstall it from {NPCAP_DOWNLOAD}."
            ),
        ),
    }
}

pub(crate) fn capture_access(npcap: Option<Result<Npcap, Defect>>) -> (&'static str, &'static str) {
    match npcap {
        Some(Ok(Npcap {
            access: CaptureAccess::StandardUser,
            ..
        })) => ("Standard user", "Sniffer captures as a standard user."),
        Some(Ok(Npcap {
            access: CaptureAccess::Administrators,
            ..
        })) => (
            "Administrators only",
            "Npcap was installed for administrators only, so each capture start asks for administrator approval.",
        ),
        None | Some(Err(_)) => (
            "Unknown",
            "Sniffer knows who can capture once it loads Npcap.",
        ),
    }
}

pub(crate) fn rule_target(target: &Target, addresses: Addresses) -> String {
    match target {
        Target::Address(shown) => format!("Address {}", address(*shown, addresses)),
        Target::Block(block) => match addresses {
            Addresses::Shown => format!("Block {block}"),
            Addresses::Hidden => format!(
                "Block {}/{}",
                address(block.first_address(), addresses),
                block.prefix_length()
            ),
        },
        Target::Network(network) => format!("Network AS{}", network.number()),
        Target::Organization(organization) => format!("Organization {}", text::shown(organization)),
        Target::Type(named) => format!("IP type {}", ip_type(*named)),
        Target::Country(country) => format!("Country {}", country.shown_name()),
        Target::Port {
            port,
            protocol: None,
        } => format!("Port {port}"),
        Target::Port {
            port,
            protocol: Some(protocol),
        } => format!("Port {port}/{}", protocol.name()),
    }
}

pub(crate) fn rule_number(id: RuleId) -> String {
    format!("Rule {}", id.0)
}

pub(crate) fn not_an_address(typed: &str) -> String {
    format!(
        "Sniffer didn\u{2019}t save the line target, because \u{201C}{}\u{201D} isn\u{2019}t an IPv4 or IPv6 address. Type an address such as 1.1.1.1.",
        text::shown(typed)
    )
}

pub(crate) fn capture_source(device: &str, adapter: &str) -> String {
    format!("Capture source: {device}, {adapter}")
}

pub(crate) fn picks(name: &str) -> String {
    format!("Picks {name}")
}

pub(crate) fn origin(origin: Origin) -> Option<&'static str> {
    match origin {
        Origin::Console(Sharing::MobileHotspot) => Some("Mobile hotspot"),
        Origin::Console(Sharing::InternetConnectionSharing) => Some("Internet Connection Sharing"),
        Origin::Console(Sharing::Forwarding) => Some("IP forwarding"),
        Origin::ThisComputer => Some("This PC"),
        Origin::Chosen => None,
    }
}

pub(crate) fn adapter_detail(origin: Option<&str>, addresses: &str) -> String {
    let shown = if addresses.is_empty() {
        "No IPv4 address"
    } else {
        addresses
    };
    origin.map_or_else(|| shown.to_owned(), |known| format!("{known}, {shown}"))
}

pub(crate) fn adapter_traffic(adapter: &str, state: &str) -> String {
    format!("Traffic of {adapter}: {state}")
}

pub(crate) fn chosen(is_on: bool) -> &'static str {
    if is_on { "Chosen" } else { "Not chosen" }
}

pub(crate) fn next_adapter(name: &str) -> String {
    format!("Sniffer opens {name} when the next capture starts.")
}

pub(crate) fn add_to_named(list: &str) -> String {
    format!("Add to {}", text::shown(list))
}

pub(crate) fn carried(people: usize) -> String {
    match people {
        1 => "1 person".to_owned(),
        _ => format!("{people} people"),
    }
}

pub(crate) fn new_list_named(typed: &str) -> String {
    format!("New list \u{201C}{}\u{201D}", text::shown(typed))
}

pub(crate) fn asking(name: &str) -> String {
    format!("{name}\u{2026}")
}

pub(crate) fn ticked(count: usize) -> String {
    format!("{} ticked", text::grouped(wide(count)))
}

pub(crate) fn command(command: &Command) -> String {
    match command {
        Command::Palette => PALETTE.to_owned(),
        Command::Capture(chosen) => format!("{} capture", control(*chosen)),
        Command::Find => "Find a peer".to_owned(),
        Command::Filter => "Filter peers".to_owned(),
        Command::ClearFilters => CLEAR_FILTERS.to_owned(),
        Command::Clear(Clear::Left) => CLEAR_LEFT.to_owned(),
        Command::Clear(Clear::Table) => CLEAR_TABLE.to_owned(),
        Command::Columns => CHOOSE_COLUMNS.to_owned(),
        Command::Copy => COPY_ADDRESS.to_owned(),
        Command::DismissNotice => "Dismiss notice".to_owned(),
        Command::Source => CHANGE_ADAPTER.to_owned(),
        Command::Import => IMPORT_TITLE.to_owned(),
        Command::Export => EXPORT_TITLE.to_owned(),
        Command::ExportTable(format) => export_table(*format).to_owned(),
        Command::NewList => NEW_LIST.to_owned(),
        Command::AddToList => ADD_TO_LIST.to_owned(),
        Command::Show(place @ (Place::History | Place::Devices | Place::Settings)) => {
            format!("Open {}", place.name())
        }
        Command::Show(place) => format!("Show {}", place.name()),
        Command::Category(chosen) => format!("{} settings", category(*chosen)),
        Command::Sidebar(Sidebar::Shown) => SHOW_SIDEBAR.to_owned(),
        Command::Sidebar(Sidebar::Hidden) => HIDE_SIDEBAR.to_owned(),
        Command::Details(Details::Right) => "Move details to the right".to_owned(),
        Command::Details(Details::Below) => "Move details below".to_owned(),
        Command::Charts(Charts::Shown) => "Show charts".to_owned(),
        Command::Charts(Charts::Hidden) => "Hide charts".to_owned(),
        Command::Addresses(Addresses::Shown) => "Show addresses".to_owned(),
        Command::Addresses(Addresses::Hidden) => HIDE_ADDRESSES.to_owned(),
        Command::Setting(next) => next.name.clone(),
        Command::Zoom => "Zoom table".to_owned(),
        Command::RowMenu => "Open row menu".to_owned(),
        Command::TextSize(Resize::Increase) => "Increase text size".to_owned(),
        Command::TextSize(Resize::Decrease) => "Decrease text size".to_owned(),
        Command::TextSize(Resize::Reset) => "Reset text size".to_owned(),
        Command::Navigate(Way::Back) => "Navigate back".to_owned(),
        Command::Navigate(Way::Forward) => "Navigate forward".to_owned(),
        Command::SwitchAppearance => "Switch appearance".to_owned(),
        Command::ChangeColorway => "Change colorway".to_owned(),
        Command::OpenFirstRun => OPEN_FIRST_RUN.to_owned(),
        Command::CheckCaptureSetup => CHECK_CAPTURE_SETUP.to_owned(),
        Command::RevealTitleBar => REVEAL_TITLE_BAR.to_owned(),
        Command::Peer(person) => person.title().to_string(),
        Command::GoTo => "Go to".to_owned(),
        Command::GoToPage(page) => format!("Go to page {}", page.number()),
        Command::CopyVersion => "Copy version info".to_owned(),
        Command::CopyDebug => "Copy debug info".to_owned(),
        Command::ChangeShortcut => CHANGE_SHORTCUT.to_owned(),
        Command::Row(chosen) => choice(chosen),
        Command::CopyFact(chosen) => copy_fact(*chosen),
        Command::Pin(Pin::UpTo(_, column)) => pin_up_to(heading(*column)),
        Command::Pin(Pin::None) => UNPIN_ALL.to_owned(),
        Command::Arrange(_, Arrange::Color(color)) => {
            format!("Set list color to {}", list_color(*color))
        }
        Command::Arrange(_, chosen) => arrange(*chosen),
        Command::Undo => MENU_UNDO.to_owned(),
    }
}

pub(crate) fn shortcut(keys: Keys) -> String {
    match (keys, keys.command()) {
        (Keys::Capture, _) => "Start or stop capture".to_owned(),
        (Keys::Pause, _) => "Pause or resume capture".to_owned(),
        (Keys::Sidebar, _) => "Show or hide sidebar".to_owned(),
        (Keys::Details, _) => "Move details".to_owned(),
        (Keys::Charts, _) => "Show or hide charts".to_owned(),
        (Keys::Addresses, _) => "Show or hide addresses".to_owned(),
        (Keys::ListNext, _) => "Highlight the next row in a list".to_owned(),
        (Keys::ListPrevious, _) => "Highlight the previous row in a list".to_owned(),
        (_, Some(command)) => self::command(&command),
        (_, None) => String::new(),
    }
}

pub(crate) fn source(source: Source) -> &'static str {
    match source {
        Source::Default => "Uses its default key.",
        Source::Changed => "Uses the key you set.",
        Source::Removed => "Has no key, because you removed it.",
    }
}

pub(crate) fn shortcut_does(source: Source, sharing: &[String]) -> String {
    let uses = self::source(source);
    if sharing.is_empty() {
        return uses.to_owned();
    }
    format!(
        "{}, and shares it with {}.",
        uses.trim_end_matches('.'),
        sharing.join(", ")
    )
}

pub(crate) fn changing_shortcut(name: &str) -> String {
    format!("Change shortcut for {name}")
}

pub(crate) fn key_name(key: &str, system: System) -> Option<&'static str> {
    let (mac, windows) = match key {
        "enter" => ("\u{21A9}", "Enter"),
        "left" => ("\u{2190}", "Left"),
        "right" => ("\u{2192}", "Right"),
        "up" => ("\u{2191}", "Up"),
        "down" => ("\u{2193}", "Down"),
        "pageup" => ("\u{21DE}", "Page Up"),
        "pagedown" => ("\u{21DF}", "Page Down"),
        "home" => ("\u{2196}", "Home"),
        "end" => ("\u{2198}", "End"),
        "escape" => ("\u{238B}", "Esc"),
        "backspace" => ("\u{232B}", "Backspace"),
        "delete" => ("\u{2326}", "Delete"),
        "tab" => ("\u{21E5}", "Tab"),
        "space" => ("Space", "Space"),
        "menu" => ("Menu", "Menu"),
        _ => return None,
    };
    Some(match system {
        System::Mac => mac,
        System::Windows => windows,
    })
}

pub(crate) fn field(field: Field) -> &'static str {
    match field {
        Field::Country => "Country",
        Field::Network => "Network",
        Field::Type => "IP type",
        Field::Version => "IP version",
        Field::Port => "Port",
        Field::List => "List",
        Field::Seen => "Seen before",
    }
}

pub(crate) fn version(address: IpAddr) -> &'static str {
    match address {
        IpAddr::V4(_) => "IPv4",
        IpAddr::V6(_) => "IPv6",
    }
}

pub(crate) fn seen(has_seen: bool) -> &'static str {
    if has_seen { "Yes" } else { "No" }
}

pub(crate) fn either(values: &[&str]) -> String {
    values.join(" or ")
}

pub(crate) fn change_filter(name: &str, values: &str) -> String {
    format!("Change the {name} filter, which shows {values}")
}

pub(crate) fn remove_filter(name: &str) -> String {
    format!("Remove the {name} filter")
}

pub(crate) fn always_shown(name: &str) -> String {
    format!("{name}, always shown")
}

pub(crate) fn move_column(name: &str, toward: Toward) -> String {
    match toward {
        Toward::Start => format!("Move {name} left"),
        Toward::End => format!("Move {name} right"),
    }
}

pub(crate) fn pin_up_to(name: &str) -> String {
    format!("Pin up to {name}")
}

pub(crate) fn sniffs(count: u64) -> String {
    match count {
        1 => "1 sniff".to_owned(),
        _ => format!("{} sniffs", text::grouped(count)),
    }
}

pub(crate) fn watch(is_on: bool) -> &'static str {
    if is_on { "Watching" } else { "Watch" }
}

pub(crate) fn metric(metric: Metric) -> &'static str {
    match metric {
        Metric::Packets => "Packets/s",
        Metric::Players => "Players",
        Metric::Ping => "Ping",
    }
}

pub(crate) fn packets_in(count: f32) -> String {
    format!("{count:.0} in")
}

pub(crate) fn packets_out(count: f32) -> String {
    format!("{count:.0} out")
}

pub(crate) fn peer_chart((received, sent): (u32, u32)) -> String {
    format!("Packets in and out a second, up to 2 minutes, now {received} in and {sent} out")
}

pub(crate) fn traffic_of(address: IpAddr) -> String {
    format!("Traffic of {address}")
}

pub(crate) fn packets_in_and_out(received: f32, sent: f32) -> String {
    format!("{received:.0} in, {sent:.0} out")
}

pub(crate) fn players(count: usize) -> String {
    match count {
        1 => "1 player".to_owned(),
        _ => format!("{count} players"),
    }
}

pub(crate) fn most(count: usize) -> String {
    format!("Most {count}")
}

pub(crate) fn milliseconds(delay: Duration) -> String {
    format!("{} ms", delay.as_millis())
}

pub(crate) fn delays(least: Duration, most: Duration) -> String {
    if least.as_millis() == most.as_millis() {
        milliseconds(least)
    } else {
        format!("{}\u{2013}{} ms", least.as_millis(), most.as_millis())
    }
}

pub(crate) fn with_lost(text: &str, lost: usize) -> String {
    match lost {
        0 => text.to_owned(),
        _ => format!("{text}, {lost} lost"),
    }
}

pub(crate) fn jitter_and_lost(jitter: Option<Duration>, lost: usize) -> String {
    let tenths = jitter.map_or(0, tenths_of_a_millisecond);
    format!(
        "Jitter {}.{} ms, {lost} lost",
        tenths.checked_div(10).unwrap_or_default(),
        tenths.checked_rem(10).unwrap_or_default()
    )
}

pub(crate) fn status_hint(status: Status, last_packet: Option<Duration>) -> String {
    let named = |name: &str| match last_packet {
        Some(since) if !since.is_zero() => format!("{name}, last packet {}", ago(since)),
        Some(_) | None => name.to_owned(),
    };
    match status {
        Status::Unmeasured => last_packet.map_or_else(
            || NOT_IN_THE_CAPTURE.to_owned(),
            |since| format!("Last packet {}", ago(since)),
        ),
        Status::Joined => named(JOINED),
        Status::Left => last_packet.map_or_else(
            || LEFT.to_owned(),
            |since| format!("{LEFT} {}", ago(since.max(Duration::from_secs(1)))),
        ),
        Status::NoDirectLink => {
            "No direct link. Your console sent packets to this address, but it never replied."
                .to_owned()
        }
        Status::Service => named("Service or relay"),
    }
}

pub(crate) fn ago(since: Duration) -> String {
    match since.as_secs() {
        0 => since_text(since),
        _ => format!("{} ago", since_text(since)),
    }
}

pub(crate) fn chart_label(metric: Metric, value: &str, more: &str) -> String {
    format!(
        "{}, last 10 minutes, now {value}, {more}",
        self::metric(metric)
    )
}

pub(crate) fn step(step: first_run::Step) -> &'static str {
    match step {
        first_run::Step::Welcome => "Welcome",
        first_run::Step::Capture => "Capture",
        first_run::Step::Console => "Console",
        first_run::Step::Appearance => "Appearance",
        first_run::Step::Import => "Import",
        first_run::Step::Finish => "Finish",
    }
}

pub(crate) fn step_text(step: first_run::Step) -> &'static [&'static str] {
    match step {
        first_run::Step::Welcome => &[
            "Sniffer shows who is in your game session, from the console\u{2019}s traffic that passes through this PC.",
            "These pages set up the capture, the console and the look, and you can skip any of them.",
            "Sniffer asks for no account, and first run sends nothing over the network.",
        ],
        first_run::Step::Capture => &[
            "Sniffer captures through Npcap, on the adapter that carries the console\u{2019}s traffic.",
            "Each line below ticks once Sniffer finds it met.",
        ],
        first_run::Step::Console => &[
            "Sniffer counts the traffic of every device on the capture adapter, or only of the device you watch.",
            "The Devices page changes this later.",
        ],
        first_run::Step::Appearance => {
            &["Each choice applies at once, and Settings > Appearance changes it later."]
        }
        first_run::Step::Import => &[
            "Import adds the labels, notes and lists of a notebook file that Sniffer exported.",
            "A new notebook needs no import.",
        ],
        first_run::Step::Finish => &[
            "These keys work anywhere in the window.",
            "Settings > Shortcuts lists every key, and the palette opens first run again.",
        ],
    }
}

pub(crate) fn step_selector(name: &str, is_current: bool) -> String {
    if is_current {
        format!("Current step {name}")
    } else {
        format!("Step {name}")
    }
}

pub(crate) fn check(check: Check) -> &'static str {
    match check {
        Check::Npcap => "Npcap installed",
        Check::Adapter => "Adapter found",
        Check::Sharing => "Console traffic passes through this PC",
    }
}

pub(crate) fn mark(mark: Mark) -> &'static str {
    match mark {
        Mark::Met => "Met",
        Mark::Waiting => "Waiting",
        Mark::Unmet => "Not met",
    }
}

pub(crate) fn npcap_found(version: Version) -> String {
    format!("Npcap {version} is installed.")
}

pub(crate) fn unlisted(failure: &ListFailure) -> String {
    match failure {
        ListFailure::Npcap(_) => format!(
            "Npcap can\u{2019}t list the network adapters. Reinstall Npcap from {NPCAP_DOWNLOAD}, and then open Sniffer again."
        ),
        ListFailure::ConsoleNetmask { adapter, .. } => format!(
            "Sniffer can\u{2019}t read the IPv4 settings of {}. Check them in Windows, and then open Sniffer again.",
            text::shown(adapter)
        ),
    }
}

pub(crate) fn captures_on(adapter: &str) -> String {
    format!("Sniffer captures on {}.", text::shown(adapter))
}

pub(crate) fn shares(adapter: &str, sharing: Sharing) -> String {
    let how = origin(Origin::Console(sharing)).unwrap_or_default();
    format!(
        "{} gets the console\u{2019}s traffic through {how}.",
        text::shown(adapter)
    )
}

pub(crate) fn chosen_adapter(adapter: &str) -> String {
    format!(
        "You chose {}, so Sniffer doesn\u{2019}t check how its traffic reaches this PC.",
        text::shown(adapter)
    )
}
