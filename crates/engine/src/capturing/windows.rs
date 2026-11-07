use std::net::IpAddr;

use super::CaptureSystem;
use crate::adapter::{self, Adapter, AddressWatch, CaptureAdapter};
use crate::capture::{self, CaptureEvent};
use crate::npcap::{self, Npcap, NpcapProblem};
use crate::service::Sink;

pub struct WindowsCapture;

impl CaptureSystem for WindowsCapture {
    fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
        npcap::detect()
    }

    fn list_adapters(&self, _npcap: &Npcap) -> Result<Vec<Adapter>, String> {
        adapter::list()
    }

    fn internet_address(&self) -> Option<IpAddr> {
        adapter::internet_address()
    }

    fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>> {
        AddressWatch::start(move || {
            changes.deliver(());
        })
        .map(|watch| Box::new(watch) as Box<dyn Send>)
    }

    fn open(&self, adapter: &CaptureAdapter, events: Sink<CaptureEvent>) -> Result<(), String> {
        capture::start(adapter.name.clone(), adapter.network, move |event| {
            events.deliver(event)
        })
    }
}
