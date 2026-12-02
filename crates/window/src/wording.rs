use crate::engine::{Control, Unstarted};
use sniffer_engine::capture::Fault;
use sniffer_engine::capturing::{CaptureState, PauseReason, Snapshot, StartRefusal};

#[cfg(test)]
mod tests;

pub(crate) const NAME: &str = "Sniffer";
pub(crate) const SESSION: &str = "Session";
pub(crate) const SAVED: &str = "Saved";
pub(crate) const BROWSE: &str = "Browse";
pub(crate) const EVERYONE: &str = "Everyone";
pub(crate) const JOINED: &str = "Joined";
pub(crate) const LEFT: &str = "Left";
pub(crate) const NO_REPLY: &str = "No reply";
pub(crate) const SERVICES: &str = "Services and relays";
pub(crate) const HIDDEN: &str = "Hidden";
pub(crate) const ALL_SAVED: &str = "All saved";
pub(crate) const HISTORY: &str = "History";
pub(crate) const DEVICES: &str = "Devices";
pub(crate) const SETTINGS: &str = "Settings";
pub(crate) const READY: &str = "Ready to capture";
pub(crate) const CANT_CAPTURE: &str = "Sniffer can't capture";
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
