use std::net::IpAddr;

use iced::futures::StreamExt;
use iced::futures::channel::mpsc::UnboundedReceiver;
use iced::futures::stream::{self, BoxStream};
use sniffer_engine::adapter::Adapter;
use sniffer_engine::block::AddressBlock;
use sniffer_engine::capture::CaptureEvent;
use sniffer_engine::npcap::{Npcap, NpcapProblem};

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) adapter: String,
    pub(crate) network: AddressBlock,
}

#[derive(Clone, Copy)]
pub(crate) struct System {
    pub(crate) detect_npcap: fn() -> Result<Npcap, NpcapProblem>,
    pub(crate) list_adapters: fn() -> Result<Vec<Adapter>, String>,
    pub(crate) internet_address: fn() -> Option<IpAddr>,
    pub(crate) address_changes: fn() -> BoxStream<'static, ()>,
    pub(crate) capture: fn(&Target) -> BoxStream<'static, Vec<CaptureEvent>>,
    pub(crate) open_npcap_download: fn(),
}

pub(crate) fn batched(
    events: UnboundedReceiver<CaptureEvent>,
) -> BoxStream<'static, Vec<CaptureEvent>> {
    stream::unfold(events, |mut events| async move {
        let mut batch = vec![events.next().await?];
        while let Ok(event) = events.try_recv() {
            batch.push(event);
        }
        Some((batch, events))
    })
    .boxed()
}

#[cfg(windows)]
pub(crate) mod windows {
    use iced::futures::channel::mpsc;
    use iced::futures::stream::BoxStream;
    use iced::futures::{SinkExt, StreamExt};
    use sniffer_engine::adapter::AddressWatch;
    use sniffer_engine::capture::CaptureEvent;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::w;

    use super::{Target, batched};

    pub(crate) fn address_changes() -> BoxStream<'static, ()> {
        iced::stream::channel(1, async |mut output| {
            let (sender, mut changes) = mpsc::unbounded();
            let Some(_watch) = AddressWatch::start(move || {
                let _ = sender.unbounded_send(());
            }) else {
                return;
            };
            while changes.next().await.is_some() {
                let _ = output.send(()).await;
            }
        })
        .boxed()
    }

    pub(crate) fn capture(target: &Target) -> BoxStream<'static, Vec<CaptureEvent>> {
        let (sender, events) = mpsc::unbounded();
        sniffer_engine::capture::start(target.adapter.clone(), target.network, move |event| {
            sender.unbounded_send(event).is_ok()
        });
        batched(events)
    }

    pub(crate) fn open_npcap_download() {
        unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                w!("https://npcap.com/#download"),
                None,
                None,
                SW_SHOWNORMAL,
            )
        };
    }
}

#[cfg(test)]
mod tests {
    use iced::futures::StreamExt;
    use iced::futures::channel::mpsc;
    use iced::futures::executor::block_on;
    use sniffer_engine::capture::{CaptureEnd, CaptureEvent, Statistics};

    use super::batched;

    fn statistics(received: u32) -> CaptureEvent {
        CaptureEvent::Statistics(Statistics {
            received,
            dropped: 0,
        })
    }

    #[test]
    fn hands_over_every_waiting_event_at_once() {
        let (sender, events) = mpsc::unbounded();
        for received in 1..=3 {
            sender
                .unbounded_send(statistics(received))
                .expect("the batch is open");
        }
        let mut batches = batched(events);
        assert_eq!(
            block_on(batches.next()),
            Some(vec![statistics(1), statistics(2), statistics(3)])
        );
        sender
            .unbounded_send(CaptureEvent::Ended(CaptureEnd::Stopped))
            .expect("the batch is open");
        drop(sender);
        assert_eq!(
            block_on(batches.next()),
            Some(vec![CaptureEvent::Ended(CaptureEnd::Stopped)])
        );
        assert_eq!(block_on(batches.next()), None);
    }
}
