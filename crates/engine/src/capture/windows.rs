use super::{
    CaptureEnd, CaptureEvent, Frames, Next, Reporter, STATISTICS_INTERVAL, Statistics, filtered,
    run,
};
use crate::block::AddressBlock;

const READ_TIMEOUT_MILLISECONDS: i32 = 1000;

struct Live(pcap::Capture<pcap::Active>);

impl Frames for Live {
    fn link_type(&self) -> pcap::Linktype {
        self.0.link_type()
    }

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
    send: impl FnMut(CaptureEvent) -> bool + Send + 'static,
) -> Result<(), String> {
    start_on(
        std::thread::Builder::new().name("capture".to_owned()),
        adapter,
        network,
        send,
    )
}

fn start_on(
    thread: std::thread::Builder,
    adapter: String,
    network: AddressBlock,
    send: impl FnMut(CaptureEvent) -> bool + Send + 'static,
) -> Result<(), String> {
    thread
        .spawn(move || {
            let mut reporter = Reporter::new(send);
            let end = open(&adapter, network).map_or_else(CaptureEnd::Failed, |mut live| {
                run(&mut live, network, STATISTICS_INTERVAL, &mut |event| {
                    reporter.send(event)
                })
            });
            reporter.finish(end);
        })
        .map(drop)
        .map_err(|error| format!("Sniffer couldn't start the capture: {error}"))
}

#[cfg(test)]
pub(super) mod tests {
    use std::ffi::{CStr, c_char, c_void};
    use std::fs::File;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::windows::io::IntoRawHandle;
    use std::path::Path;
    use std::ptr::NonNull;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::{READ_TIMEOUT_MILLISECONDS, start, start_on};
    use crate::adapter::{choose, internet_address, list};
    use crate::block::AddressBlock;
    use crate::capture::{CaptureEnd, CaptureEvent, STATISTICS_INTERVAL};

    const ERROR_BUFFER_BYTES: usize = 256;

    unsafe extern "C" {
        fn pcap_hopen_offline(handle: isize, error: *mut c_char) -> *mut c_void;
    }

    pub(in crate::capture) fn open_recording(path: &Path) -> pcap::Capture<pcap::Offline> {
        let handle = File::open(path)
            .expect("the recording opens")
            .into_raw_handle();
        let mut error = [0_u8; ERROR_BUFFER_BYTES];
        let capture =
            unsafe { pcap_hopen_offline(handle.addr().cast_signed(), error.as_mut_ptr().cast()) };
        let capture = NonNull::new(capture.cast()).unwrap_or_else(|| {
            panic!(
                "libpcap can't read the recording: {:?}",
                CStr::from_bytes_until_nul(&error)
            )
        });
        pcap::Capture::from(capture)
    }

    #[test]
    fn reports_why_a_capture_could_not_start() {
        let (sender, receiver) = mpsc::channel();
        start(
            "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}".to_owned(),
            AddressBlock::try_from("192.168.137.0/24").expect("a block"),
            move |event| sender.send(event).is_ok(),
        )
        .expect("the capture thread starts");
        let event = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("an event");
        assert!(
            matches!(event, CaptureEvent::Ended(CaptureEnd::Failed(_))),
            "{event:?}"
        );
    }

    const DOCUMENTATION_ADDRESS: [u8; 4] = [192, 0, 2, 1];
    const DISCARD_PORT: u16 = 9;

    #[test]
    fn reports_the_kernel_count_of_captured_packets() {
        let adapters = list().expect("the system lists its adapters");
        let adapter = choose(&adapters, internet_address()).expect("an adapter to the internet");
        let (sender, receiver) = mpsc::channel();
        start(adapter.name, adapter.network, move |event| {
            sender.send(event).is_ok()
        })
        .expect("the capture thread starts");
        let probe = UdpSocket::bind("0.0.0.0:0").expect("a socket");
        let deadline = Instant::now() + STATISTICS_INTERVAL * 5;
        let counted = std::iter::from_fn(|| {
            let _ = probe.send_to(
                &[0; 8],
                (Ipv4Addr::from(DOCUMENTATION_ADDRESS), DISCARD_PORT),
            );
            receiver
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .ok()
        })
        .find_map(|event| match event {
            CaptureEvent::Statistics(statistics) if statistics.received > 0 => Some(statistics),
            _ => None,
        });
        assert!(counted.is_some(), "{counted:?}");
    }

    #[test]
    fn refuses_the_loopback_adapter_whose_packets_carry_no_ethernet_or_ip_link() {
        let (sender, receiver) = mpsc::channel();
        start(
            "\\Device\\NPF_Loopback".to_owned(),
            AddressBlock::try_from("127.0.0.0/8").expect("a block"),
            move |event| sender.send(event).is_ok(),
        )
        .expect("the capture thread starts");
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(5)).ok(),
            Some(CaptureEvent::Ended(CaptureEnd::Failed(
                "Sniffer can't read this adapter's packets, whose link type is 0".to_owned()
            )))
        );
    }

    const UNRESERVABLE_STACK_BYTES: usize = 1 << 50;

    #[test]
    fn reports_a_capture_thread_that_windows_cannot_create() {
        let started = start_on(
            std::thread::Builder::new().stack_size(UNRESERVABLE_STACK_BYTES),
            "\\Device\\NPF_Loopback".to_owned(),
            AddressBlock::try_from("127.0.0.0/8").expect("a block"),
            |_| true,
        );
        assert!(
            started
                .as_ref()
                .is_err_and(|reason| reason.starts_with("Sniffer couldn't start the capture: ")),
            "{started:?}"
        );
    }

    #[test]
    fn wakes_up_as_often_as_it_reports() {
        assert_eq!(
            u128::try_from(READ_TIMEOUT_MILLISECONDS).ok(),
            Some(STATISTICS_INTERVAL.as_millis())
        );
    }
}
