use super::{
    CaptureEnd, CaptureEvent, Frames, Next, STATISTICS_INTERVAL, Statistics, filtered, run,
};
use crate::block::AddressBlock;

const READ_TIMEOUT_MILLISECONDS: i32 = 1000;

struct Live(pcap::Capture<pcap::Active>);

impl Frames for Live {
    fn next_frame(&mut self) -> Next<'_> {
        self.0.next_frame()
    }

    fn statistics(&mut self) -> Option<Statistics> {
        self.0.stats().ok().map(Statistics::from)
    }
}

fn open(adapter: &str, network: AddressBlock) -> Result<Live, String> {
    pcap::Capture::from_device(adapter)
        .and_then(|inactive| {
            inactive
                .promisc(false)
                .immediate_mode(true)
                .timeout(READ_TIMEOUT_MILLISECONDS)
                .open()
        })
        .and_then(|capture| filtered(capture, network))
        .map(Live)
        .map_err(|error| error.to_string())
}

pub fn start(
    adapter: String,
    network: AddressBlock,
    mut send: impl FnMut(CaptureEvent) -> bool + Send + 'static,
) {
    std::thread::spawn(move || {
        let end = open(&adapter, network).map_or_else(CaptureEnd::Failed, |mut live| {
            run(&mut live, network, STATISTICS_INTERVAL, &mut send)
        });
        send(CaptureEvent::Ended(end));
    });
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{READ_TIMEOUT_MILLISECONDS, start};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEnd, CaptureEvent, STATISTICS_INTERVAL};

    #[test]
    fn reports_why_a_capture_could_not_start() {
        let (sender, receiver) = mpsc::channel();
        start(
            "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}".to_owned(),
            AddressBlock::try_from("192.168.137.0/24").expect("a block"),
            move |event| sender.send(event).is_ok(),
        );
        let event = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("an event");
        assert!(
            matches!(event, CaptureEvent::Ended(CaptureEnd::Failed(_))),
            "{event:?}"
        );
    }

    #[test]
    fn reports_kernel_statistics_every_interval_while_capturing() {
        let (sender, receiver) = mpsc::channel();
        start(
            "\\Device\\NPF_Loopback".to_owned(),
            AddressBlock::try_from("127.0.0.0/8").expect("a block"),
            move |event| sender.send(event).is_ok(),
        );
        let event = receiver
            .recv_timeout(STATISTICS_INTERVAL * 3)
            .expect("an event");
        assert!(matches!(event, CaptureEvent::Statistics(_)), "{event:?}");
        drop(receiver);
    }

    #[test]
    fn wakes_up_as_often_as_it_reports() {
        assert_eq!(
            u128::try_from(READ_TIMEOUT_MILLISECONDS).ok(),
            Some(STATISTICS_INTERVAL.as_millis())
        );
    }
}
