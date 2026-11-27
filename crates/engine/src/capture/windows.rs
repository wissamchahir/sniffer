use std::sync::Arc;
use std::thread::Builder;

use super::{
    Conclusion, Fault, NpcapError, Observation, Reporter, STATISTICS_INTERVAL, Unopened, filtered,
    run,
};
use crate::block::Subnet;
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
    let inactive = libpcap::Capture::from_device(loaded, adapter)?;
    inactive
        .promiscuous(mirroring.is_promiscuous())
        .immediate_mode(true)
        .timeout(STATISTICS_INTERVAL)
        .open()
}

pub fn start(
    loaded: &NpcapLibrary,
    adapter: String,
    network: Subnet,
    mirroring: Mirroring,
    special: Arc<Registry>,
    send: impl FnMut(Vec<Observation>) -> bool + Send + 'static,
) -> Result<(), Unopened> {
    start_on(
        loaded.clone(),
        Builder::new().name("capture".to_owned()),
        adapter,
        network,
        mirroring,
        special,
        send,
    )
}

fn start_on(
    loaded: NpcapLibrary,
    thread: Builder,
    adapter: String,
    network: Subnet,
    mirroring: Mirroring,
    special: Arc<Registry>,
    send: impl FnMut(Vec<Observation>) -> bool + Send + 'static,
) -> Result<(), Unopened> {
    thread
        .spawn(move || {
            Reporter::new(send).report(|report_send| {
                opened(&loaded, &adapter, mirroring)
                    .and_then(|capture| filtered(capture, network))
                    .map_or_else(
                        |error| Conclusion::Failed(Fault::Npcap(NpcapError::from(error))),
                        |mut live| {
                            run(
                                &mut live,
                                network,
                                &special,
                                STATISTICS_INTERVAL,
                                report_send,
                            )
                        },
                    )
            });
        })
        .map(drop)
        .map_err(|error| Unopened::Thread(Message::of_io(&error)))
}

#[cfg(test)]
pub(super) mod tests;
