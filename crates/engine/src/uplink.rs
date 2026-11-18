#[cfg(windows)]
mod windows;

use std::fmt::Debug;

use crate::message::Message;

#[cfg(windows)]
pub use windows::WindowsSurvey;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    Enabled,
    GroupPolicy,
    Hardware,
    Operator,
    Sku,
    RequiredAppMissing,
    UnknownCause,
    SystemCapability,
    Unlisted(i32),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Tethering {
    #[default]
    NoInternet,
    Read {
        capability: Capability,
        is_timeout_on: bool,
    },
    Unreadable(Message),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Signal {
    #[default]
    Absent,
    Percent(u8),
    NeedsLocation,
    Unreadable(Message),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uplink {
    pub hotspot: Tethering,
    pub signal: Signal,
}

pub trait Survey: Debug + Send + Sync + 'static {
    fn read(&self) -> Uplink;
}

#[derive(Debug, Clone, Copy)]
pub struct NoSurvey;

impl Survey for NoSurvey {
    fn read(&self) -> Uplink {
        Uplink::default()
    }
}
