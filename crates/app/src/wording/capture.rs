use std::iter;
use std::time::Duration;

use sniffer_engine::adapter::{Absence, CaptureAdapter, ListFailure, NetmaskProblem};
use sniffer_engine::capture::{CaptureFailure, Unopened};
use sniffer_engine::capturing::{CaptureState, PauseReason, Snapshot};
use sniffer_engine::devices::NeighbourProblem;
use sniffer_engine::line::LineState;
use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
use sniffer_engine::peers::PEER_LIMIT;
use sniffer_engine::service::Cause;
use sniffer_engine::watching::DeviceChoice;

use super::general::{cause, counted, counted_grouped, shown};

pub(crate) const ADAPTERS_USAGE: &str = "sniffer adapters";
pub(crate) const ADAPTERS_SUMMARY: &str =
    "Lists every adapter Npcap can capture on, and the one Automatic picks";
pub(crate) const STATUS_USAGE: &str = "sniffer status [--adapter ID]";
pub(crate) const STATUS_SUMMARY: &str =
    "Prints Npcap's state, the adapter Sniffer would capture on and why, and exits";
pub(crate) const WATCH_USAGE: &str =
    "sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--save FILE]";
pub(crate) const WATCH_SUMMARY: &str = "Captures on Automatic's adapter or the one you name, and prints what changes, for N seconds or until you stop it; with an analyser's REPORT, each peer's session kind and state";
pub(crate) const NO_HARDWARE_ADDRESS: &str =
    "This adapter's packets carry no hardware address, so Sniffer can't tell the devices apart.";
pub(crate) const NO_ADAPTER: &str = "No console adapter and no internet connection.";
pub(crate) const CHECKING_NPCAP: &str = "Sniffer is checking Npcap.";
pub(crate) const THIS_COMPUTER: &str = "No console adapter, so Sniffer captures this PC's own traffic. \
                       Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.";
pub(crate) const NOT_FOLLOWING: &str = "Windows doesn't report address changes, \
                             so Sniffer won't see the adapter go away or come back.";
pub(crate) const LISTING_ADAPTERS: &str = "Sniffer is listing the network adapters.";
pub(crate) const NO_ADAPTER_LISTED: &str = "Npcap lists no adapter.";
pub(crate) const ADAPTER_HEADINGS: [&str; 4] = ["ID", "Name", "IPv4 addresses", "Automatic"];
pub(crate) const DEVICES_USAGE: &str = "sniffer devices [--adapter ID]";
pub(crate) const DEVICES_SUMMARY: &str =
    "Lists each device on the adapter's network, with its maker and the sources that named it";
pub(crate) const DEVICE_HEADINGS: [&str; 4] = ["Hardware address", "Address", "Maker", "Seen by"];

const DOWNLOAD: &str = "https://npcap.com/#download";

pub(crate) fn watching(chosen: DeviceChoice, maker: Option<&str>) -> String {
    match maker {
        Some(maker) => format!("Watching {chosen}, {}", shown(maker)),
        None => format!("Watching {chosen}"),
    }
}

pub(crate) fn npcap(npcap: &Npcap) -> String {
    match npcap.access {
        CaptureAccess::StandardUser => {
            format!("Npcap {}, captures as a standard user", npcap.version)
        }
        CaptureAccess::Administrators => format!(
            "Npcap {}, each capture start asks for administrator approval",
            npcap.version
        ),
    }
}

pub(crate) fn npcap_problem(problem: NpcapProblem) -> String {
    match problem {
        NpcapProblem::Missing => format!(
            "Npcap is missing. Its license doesn't let Sniffer install it for you, \
             so install it from {DOWNLOAD}, then run Sniffer again."
        ),
        NpcapProblem::Outdated(version) => format!(
            "Npcap {version} is too old. Sniffer needs Npcap {} or newer, \
             so install the newest Npcap from {DOWNLOAD} over this one.",
            NpcapVersion::MINIMUM
        ),
        NpcapProblem::Broken => format!(
            "Npcap is installed, but Sniffer can't load it. \
             Repair it with FixInstall.bat in Npcap's folder, or reinstall it from {DOWNLOAD}."
        ),
    }
}

pub(crate) fn adapter(adapter: &CaptureAdapter) -> String {
    format!(
        "Adapter: {}, {}, {}",
        adapter.name(),
        adapter.origin,
        adapter.network
    )
}

pub(crate) fn absence(absence: &Absence) -> String {
    match absence {
        Absence::NoAdapter => format!(
            "{NO_ADAPTER} Turn on Mobile Hotspot or Internet Connection Sharing in Windows."
        ),
        Absence::NoAddress(id) => {
            format!("The adapter {id} has no IPv4 address, so Sniffer can't capture on it.")
        }
        Absence::UnknownAdapter(id) => {
            format!("No adapter has the ID {id}. Run sniffer adapters to see every adapter.")
        }
    }
}

pub(crate) fn unlisted(failure: &ListFailure) -> String {
    format!(
        "Sniffer couldn't list the network adapters: {}",
        listing_failure(failure)
    )
}

pub(crate) fn no_automatic_adapter() -> String {
    format!("Automatic picks no adapter. {NO_ADAPTER}")
}

pub(crate) fn offer(console: &CaptureAdapter) -> String {
    format!(
        "{} appeared for a console, with {}. Run sniffer watch again to capture it.",
        console.name(),
        console.origin
    )
}

pub(crate) fn address_watch_failure(failure: &Cause) -> String {
    format!(
        "Following address changes failed: {}. Sniffer keeps capturing.",
        cause(failure)
    )
}

pub(crate) fn capture_state(state: &CaptureState) -> String {
    if let Some(run) = state.live_run() {
        return match state.statistics() {
            Some(statistics) => format!(
                "Capturing, run {}, kernel drops {}",
                run.number, statistics.dropped
            ),
            None => format!("Capturing, run {}", run.number),
        };
    }
    if let (Some(run), Some(reason)) = (state.run(), state.failure()) {
        return format!("Stopped, run {}: {}", run.number, capture_failure(reason));
    }
    if let Some(run) = state.run() {
        return match state.pause_reason() {
            Some(PauseReason::You) => format!("Paused by you, run {}", run.number),
            Some(PauseReason::Adapter) | None => format!(
                "Paused, run {}: the adapter went away, and Sniffer goes on when it comes back",
                run.number
            ),
        };
    }
    "Stopped".to_owned()
}

pub(crate) fn summary(snapshot: &Snapshot, peers: usize) -> String {
    let count = match peers {
        PEER_LIMIT => format!("{PEER_LIMIT} peers, the most Sniffer keeps"),
        count => counted(count, "peer", "peers"),
    };
    let before_console_sent = before_console_sent(
        snapshot.packets_before_console_sent,
        snapshot.addresses_before_console_sent,
    );
    let left_out = (snapshot.left_out > 0).then(|| {
        let addresses = if snapshot.left_out == 1 {
            "a new address"
        } else {
            "new addresses"
        };
        format!(
            "{} to {addresses} left out",
            counted(snapshot.left_out, "packet", "packets")
        )
    });
    let other_devices = (snapshot.other_devices > 0).then(|| {
        format!(
            "{} from other devices left out",
            counted_grouped(snapshot.other_devices, "packet", "packets")
        )
    });
    let unread_ipv6 = (snapshot.unread_ipv6 > 0).then(|| {
        format!(
            "{} Sniffer can't read yet",
            counted(snapshot.unread_ipv6, "IPv6 packet", "IPv6 packets")
        )
    });
    let unread_teredo = (snapshot.unread_teredo > 0).then(|| {
        format!(
            "{} Sniffer can't read yet",
            counted(snapshot.unread_teredo, "Teredo packet", "Teredo packets")
        )
    });
    iter::once(count)
        .chain(before_console_sent)
        .chain(left_out)
        .chain(other_devices)
        .chain(unread_ipv6)
        .chain(unread_teredo)
        .collect::<Vec<_>>()
        .join(", ")
}

fn before_console_sent(packets: u64, addresses: usize) -> Option<String> {
    if packets == 0 {
        return None;
    }
    let them = if addresses == 1 { "it" } else { "them" };
    Some(format!(
        "{} from {} before your console sent to {them}",
        counted(packets, "packet", "packets"),
        counted(addresses, "address", "addresses")
    ))
}

pub(crate) fn line(state: &LineState) -> String {
    if state.sent == 0 {
        return format!("Your line: no echoes sent yet, to {}", state.target);
    }
    let Some(delay) = state.delay else {
        return format!(
            "Your line: no answer yet, {} of {} lost, to {}",
            state.lost, state.sent, state.target
        );
    };
    let jitter = state
        .jitter
        .map_or_else(|| "no jitter yet".to_owned(), millis);
    let lost = if state.lost == 0 {
        "no echoes lost".to_owned()
    } else {
        format!("{} of {} lost", state.lost, state.sent)
    };
    format!(
        "Your line: {} ms delay, {jitter}, {lost}, to {}",
        delay.last.as_millis(),
        state.target
    )
}

fn millis(duration: Duration) -> String {
    let tenths = duration.as_nanos().saturating_add(50_000) / 100_000;
    format!("{}.{} ms jitter", tenths / 10, tenths % 10)
}

pub(crate) fn neighbour_problem(problem: &NeighbourProblem) -> String {
    match problem {
        NeighbourProblem::Table(message) => {
            format!(
                "Sniffer couldn't read Windows' neighbour table: {}",
                message.text()
            )
        }
        NeighbourProblem::Hotspot(message) => format!(
            "Sniffer couldn't read the Mobile Hotspot clients: {}",
            message.text()
        ),
    }
}

pub(crate) fn capture_failure(failure: &CaptureFailure) -> String {
    match failure {
        CaptureFailure::Npcap(message) | CaptureFailure::Panicked(message) => {
            message.text().to_owned()
        }
        CaptureFailure::PanickedUnsaid => "it didn't say why".to_owned(),
        CaptureFailure::UnreadableLink(link_type) => {
            format!("Sniffer can't read this adapter's packets, whose link type is {link_type}")
        }
        CaptureFailure::Unopened(Unopened::NotLoaded) => {
            "Sniffer hasn't loaded Npcap yet".to_owned()
        }
        CaptureFailure::Unopened(Unopened::Thread(message)) => {
            format!("Sniffer couldn't start the capture: {}", message.text())
        }
        CaptureFailure::Vanished => "The capture stopped without saying why".to_owned(),
        CaptureFailure::EndedOnItsOwn => "The capture ended on its own".to_owned(),
    }
}

pub(crate) fn listing_failure(failure: &ListFailure) -> String {
    match failure {
        ListFailure::NotLoaded => "Sniffer hasn't loaded Npcap yet".to_owned(),
        ListFailure::Npcap(message) => message.text().to_owned(),
        ListFailure::ConsoleNetmask {
            adapter,
            host,
            problem,
        } => {
            let problem = match problem {
                NetmaskProblem::Missing => "has no netmask".to_owned(),
                NetmaskProblem::Unreadable(netmask) => format!("has the netmask {netmask}"),
            };
            format!(
                "the console adapter {adapter} has the address {host}, which {problem}, \
                 so Sniffer can't tell the console's traffic from this PC's."
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use sniffer_engine::adapter::{ListFailure, NetmaskProblem};
    use sniffer_engine::capture::{CaptureFailure, Unopened};
    use sniffer_engine::line::{Delay, LineState};
    use sniffer_engine::message::Message;

    use super::{capture_failure, line, listing_failure};

    #[test]
    fn words_the_line_with_the_last_delay_jitter_and_both_loss_counts() {
        let mut state = LineState::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        state.sent = 600;
        state.lost = 3;
        state.delay = Some(Delay {
            last: Duration::from_millis(14),
            smallest: Duration::from_millis(12),
            largest: Duration::from_millis(20),
        });
        state.jitter = Some(Duration::from_micros(1_200));
        assert_eq!(
            line(&state),
            "Your line: 14 ms delay, 1.2 ms jitter, 3 of 600 lost, to 1.1.1.1"
        );
    }

    #[test]
    fn words_an_unanswered_line_without_a_delay_or_a_jitter() {
        let mut state = LineState::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(line(&state), "Your line: no echoes sent yet, to 1.1.1.1");
        state.sent = 1;
        state.lost = 1;
        assert_eq!(
            line(&state),
            "Your line: no answer yet, 1 of 1 lost, to 1.1.1.1"
        );
    }

    #[test]
    fn words_no_loss_without_a_count_that_changes_every_second() {
        let mut state = LineState::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        state.sent = 2;
        state.delay = Some(Delay {
            last: Duration::from_millis(14),
            smallest: Duration::from_millis(14),
            largest: Duration::from_millis(14),
        });
        state.jitter = Some(Duration::ZERO);
        assert_eq!(
            line(&state),
            "Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1"
        );
    }

    #[test]
    fn words_why_a_capture_failed() {
        let sentences = [
            CaptureFailure::Npcap(Message::new("libpcap error: read error")),
            CaptureFailure::UnreadableLink(113),
            CaptureFailure::Unopened(Unopened::NotLoaded),
            CaptureFailure::Unopened(Unopened::Thread(Message::new("no thread"))),
            CaptureFailure::Panicked(Message::new("the capture thread gave up")),
            CaptureFailure::PanickedUnsaid,
            CaptureFailure::Vanished,
            CaptureFailure::EndedOnItsOwn,
        ]
        .map(|failure| capture_failure(&failure));
        assert_eq!(
            sentences,
            [
                "libpcap error: read error",
                "Sniffer can't read this adapter's packets, whose link type is 113",
                "Sniffer hasn't loaded Npcap yet",
                "Sniffer couldn't start the capture: no thread",
                "the capture thread gave up",
                "it didn't say why",
                "The capture stopped without saying why",
                "The capture ended on its own",
            ]
        );
    }

    #[test]
    fn words_why_the_adapter_list_failed() {
        assert_eq!(
            listing_failure(&ListFailure::NotLoaded),
            "Sniffer hasn't loaded Npcap yet"
        );
        assert_eq!(
            listing_failure(&ListFailure::Npcap(Message::new(
                "PacketGetAdapterNames failed"
            ))),
            "PacketGetAdapterNames failed"
        );
        let console = |problem| ListFailure::ConsoleNetmask {
            adapter: "\\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}".to_owned(),
            host: Ipv4Addr::new(192, 168, 137, 1),
            problem,
        };
        assert_eq!(
            listing_failure(&console(NetmaskProblem::Missing)),
            "the console adapter \\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F} has the address 192.168.137.1, which has no netmask, so Sniffer can't tell the console's traffic from this PC's."
        );
        assert_eq!(
            listing_failure(&console(NetmaskProblem::Unreadable(IpAddr::V4(
                Ipv4Addr::new(255, 0, 255, 0)
            )))),
            "the console adapter \\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F} has the address 192.168.137.1, which has the netmask 255.0.255.0, so Sniffer can't tell the console's traffic from this PC's."
        );
    }
}
