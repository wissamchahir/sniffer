use crate::engine::{Control, Unstarted};
use crate::peers::{Column, Value};
use sniffer_engine::capture::Fault;
use sniffer_engine::capturing::{CaptureState, PauseReason, Snapshot, StartRefusal};
use sniffer_engine::lists::ip_types::IpType;
use sniffer_engine::text;
use std::time::Duration;

#[cfg(test)]
mod tests;

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3_600;

pub(crate) const NAME: &str = "Sniffer";
pub(crate) const SESSION: &str = "Session";
pub(crate) const SAVED: &str = "Saved";
pub(crate) const BROWSE: &str = "Browse";
pub(crate) const EVERYONE: &str = "Everyone";
pub(crate) const JOINED: &str = "Joined";
pub(crate) const LEFT: &str = "Left";
pub(crate) const NO_DIRECT_LINK: &str = "No direct link";
pub(crate) const SERVICES: &str = "Services and relays";
pub(crate) const HIDDEN: &str = "Hidden";
pub(crate) const ALL_SAVED: &str = "All saved";
pub(crate) const HISTORY: &str = "History";
pub(crate) const DEVICES: &str = "Devices";
pub(crate) const SETTINGS: &str = "Settings";
pub(crate) const READY: &str = "Ready to capture";
pub(crate) const CANT_CAPTURE: &str = "Sniffer can't capture";
pub(crate) const SCROLL_COLUMNS: &str = "Scroll the columns";
pub(crate) const READY_STEPS: &str = "Start a capture, and then join a game on your console.";
pub(crate) const NO_ONE_SAVED: &str = "No one is saved";
pub(crate) const HOW_TO_SAVE: &str =
    "To save someone, give them a label or a note, or add them to a list.";
pub(crate) const HOW_TO_ADD_TO_A_LIST: &str =
    "To add someone, right-click them in another view and select this list.";

pub(crate) fn empty_list(name: &str) -> String {
    format!("{name} is empty")
}
pub(crate) fn control(control: Control) -> &'static str {
    match control {
        Control::Start => "Start",
        Control::Pause => "Pause",
        Control::Resume => "Resume",
        Control::Stop => "Stop",
    }
}

pub(crate) fn capture(capture: &Snapshot) -> String {
    match &capture.state {
        CaptureState::Stopped => capture.start_refusal.as_ref().map_or_else(
            || "Stopped".to_owned(),
            |refusal| start_refusal(refusal).to_owned(),
        ),
        CaptureState::Capturing { run, .. } => format!("Capturing on {}", run.adapter.description),
        CaptureState::Paused { run, reason } => match reason {
            PauseReason::You => format!("Paused on {}", run.adapter.description),
            PauseReason::Adapter => "Paused until the adapter comes back".to_owned(),
            PauseReason::Process => "Paused until the program starts".to_owned(),
        },
        CaptureState::Failed { reason, .. } => format!("Failed because {}", fault(reason)),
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

pub(crate) fn pinned(count: usize) -> String {
    match count {
        1 => "1 column is pinned. Drag the line to pin up to 3.".to_owned(),
        _ => format!("{count} columns are pinned. Drag the line to pin up to 3."),
    }
}

pub(crate) fn sort_by(column: Column) -> String {
    format!("Sort by {}", heading(column))
}

pub(crate) fn cell(value: &Value) -> String {
    match value {
        Value::Blank => String::new(),
        Value::Address(address) => address.to_string(),
        Value::Text(text) => text.clone().unwrap_or_default(),
        Value::Type(ip_type) => self::ip_type(*ip_type).to_owned(),
        Value::Rate(packets) => packets.map_or_else(String::new, text::grouped),
        Value::Bytes(bytes) => bytes.map_or_else(String::new, text::size),
        Value::Stayed(stayed) => stayed.map_or_else(String::new, minutes_and_seconds),
        Value::Since(since) => since.map_or_else(String::new, since_text),
        Value::SeenBefore(count) => match count {
            None => String::new(),
            Some(0) => "Never".to_owned(),
            Some(times) => text::grouped(*times),
        },
    }
}

fn ip_type(ip_type: IpType) -> &'static str {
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

fn minutes_and_seconds(stayed: Duration) -> String {
    let seconds = stayed.as_secs();
    format!(
        "{}:{:02}",
        seconds.checked_div(SECONDS_PER_MINUTE).unwrap_or_default(),
        seconds.checked_rem(SECONDS_PER_MINUTE).unwrap_or_default()
    )
}

fn since_text(since: Duration) -> String {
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
