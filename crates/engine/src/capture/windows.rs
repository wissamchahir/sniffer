use std::sync::Arc;

use super::{
    CaptureEnd, CaptureEvent, CaptureFailure, NpcapError, Reporter, STATISTICS_INTERVAL, Unopened,
    filtered, run,
};
use crate::block::AddressBlock;
use crate::libpcap;
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::npcap::NpcapLibrary;
use crate::special::Registry;

fn opened(
    loaded: &NpcapLibrary,
    adapter: &str,
    mirroring: Mirroring,
) -> Result<libpcap::Capture<libpcap::Active>, libpcap::Error> {
    let timeout = i32::try_from(STATISTICS_INTERVAL.as_millis()).unwrap_or(i32::MAX);
    libpcap::Capture::from_device(loaded, adapter).and_then(|inactive| {
        inactive
            .promiscuous(mirroring.is_promiscuous())
            .immediate_mode(true)
            .timeout(timeout)
            .open()
    })
}

pub fn start(
    loaded: &NpcapLibrary,
    adapter: String,
    network: AddressBlock,
    mirroring: Mirroring,
    special: Arc<Registry>,
    send: impl FnMut(CaptureEvent) -> bool + Send + 'static,
) -> Result<(), Unopened> {
    start_on(
        *loaded,
        std::thread::Builder::new().name("capture".to_owned()),
        adapter,
        network,
        mirroring,
        special,
        send,
    )
}

fn start_on(
    loaded: NpcapLibrary,
    thread: std::thread::Builder,
    adapter: String,
    network: AddressBlock,
    mirroring: Mirroring,
    special: Arc<Registry>,
    send: impl FnMut(CaptureEvent) -> bool + Send + 'static,
) -> Result<(), Unopened> {
    thread
        .spawn(move || {
            Reporter::new(send).report(|send| {
                opened(&loaded, &adapter, mirroring)
                    .and_then(|capture| filtered(capture, network))
                    .map_or_else(
                        |error| CaptureEnd::Failed(CaptureFailure::Npcap(NpcapError::from(error))),
                        |mut live| run(&mut live, network, &special, STATISTICS_INTERVAL, send),
                    )
            });
        })
        .map(drop)
        .map_err(|error| Unopened::Thread(Message::new(error.to_string())))
}

#[cfg(test)]
pub(super) mod tests;
