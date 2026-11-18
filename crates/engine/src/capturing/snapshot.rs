use std::time::SystemTime;

use crate::adapter::{Adapter, CaptureAdapter, Choice};
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::npcap::{Defect, Npcap};
use crate::processes::ProcessName;
use crate::service::Cause;
use crate::watching::DeviceChoice;

use super::discovery::{Source, StartRefusal};
use super::run::CaptureState;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub npcap: Option<Result<Npcap, Defect>>,
    pub source: Source,
    pub is_following_adapters: bool,
    pub address_watch_failure: Option<Cause>,
    pub offer: Option<CaptureAdapter>,
    pub state: CaptureState,
    pub peer_count: usize,
    pub device_choice: DeviceChoice,
    pub mirroring: Mirroring,
    pub other_devices: u64,
    pub can_tell_devices_apart: bool,
    pub packets_before_console_sent: u64,
    pub addresses_before_console_sent: usize,
    pub left_out: u64,
    pub unread_ipv6: u64,
    pub unread_teredo: u64,
    pub choice: Choice,
    pub start_refusal: Option<StartRefusal>,
    pub process_choice: Option<ProcessName>,
    pub other_processes: u64,
    pub process_failure: Option<Message>,
    pub paused_at: Option<SystemTime>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Adapters {
    pub listed: Vec<Adapter>,
    pub automatic: Option<CaptureAdapter>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Handled {
    pub kept: u64,
    pub before_console_sent: u64,
    pub left_out: u64,
}

impl Handled {
    #[must_use]
    pub fn total(&self) -> u64 {
        self.kept
            .saturating_add(self.before_console_sent)
            .saturating_add(self.left_out)
    }
}

impl Snapshot {
    #[must_use]
    pub fn is_npcap_ready(&self) -> bool {
        matches!(self.npcap, Some(Ok(_)))
    }

    #[must_use]
    pub fn can_start(&self) -> bool {
        self.start_refusal.is_none()
    }

    #[must_use]
    pub fn has_ended(&self) -> bool {
        self.state.is_over()
            && (self.state.failure().is_some() || !self.is_npcap_ready() || !self.source.is_found())
    }

    #[must_use]
    pub fn has_other_traffic(&self) -> bool {
        self.unread_ipv6 > 0
            || self.unread_teredo > 0
            || self.other_devices > 0
            || !self.can_tell_devices_apart
    }
}
