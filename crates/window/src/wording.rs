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
pub(crate) const READY_STEPS: &str = "Start a capture, and then join a game on your console.";
pub(crate) const NO_ONE_SAVED: &str = "No one is saved";
pub(crate) const HOW_TO_SAVE: &str =
    "To save someone, give them a label or a note, or add them to a list.";
pub(crate) const HOW_TO_ADD_TO_A_LIST: &str =
    "To add someone, right-click them in another view and select this list.";

pub(crate) fn empty_list(name: &str) -> String {
    format!("{name} is empty")
}
