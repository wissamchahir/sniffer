use std::iter;
use std::time::Duration;

use sniffer_engine::adapter::{
    Absence, CaptureAdapter, ListFailure, NetmaskProblem, Origin, Sharing,
};
use sniffer_engine::arp::Warning;
use sniffer_engine::capture::{Fault, NpcapError, Unopened};
use sniffer_engine::capturing::{CaptureState, PauseReason, Snapshot};
use sniffer_engine::devices::{NeighbourProblem, SeenBy};
use sniffer_engine::line::{self, Quality};
use sniffer_engine::message::Message;
use sniffer_engine::npcap::{CaptureAccess, Defect, Npcap, Version};
use sniffer_engine::peers::PEER_LIMIT;
use sniffer_engine::processes::ProcessName;
use sniffer_engine::service::Cause;
use sniffer_engine::watching::DeviceChoice;

use super::general::{
    ADAPTER_OPTION, JSON_LINES_OPTION, JSON_ONLY, JSON_OPTION, PROCESS_OPTION, RUN_FOR_OPTION,
    cause, counted, counted_grouped, ipv6_packets, shown, teredo_packets,
};
use super::sightings::COLUMN_SETS;
use crate::command::{COLUMNS_FLAG, CommandOption, CommandText, NUMBERS_FLAG, SAVE_FLAG};

pub(crate) const ADAPTERS_COMMAND: CommandText = CommandText {
    usage: "sniffer adapters [--json]",
    summary: "Lists every adapter Npcap can capture on, and the one Automatic picks",
    options: JSON_ONLY,
    examples: &["sniffer adapters", "sniffer adapters --json"],
};
pub(crate) const STATUS_COMMAND: CommandText = CommandText {
    usage: "sniffer status [--adapter ID] [--json]",
    summary: "Prints Npcap's state, the adapter Sniffer would capture on and why, and exits",
    options: &[ADAPTER_OPTION, JSON_OPTION],
    examples: &[
        "sniffer status",
        "sniffer status --adapter automatic",
        "sniffer status --json",
    ],
};
pub(crate) const WATCH_COMMAND: CommandText = CommandText {
    usage: "sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--columns (players | all)] [--save FILE] [--process NAME] [--json]",
    summary: "Captures on Automatic's adapter or the one you name, and prints what changes, for N seconds or until you stop it; with an analyser's REPORT, each peer's session kind and state",
    options: &[
        ADAPTER_OPTION,
        RUN_FOR_OPTION,
        CommandOption::new(
            NUMBERS_FLAG,
            Some("REPORT"),
            None,
            "Shows each peer's session kind, state and time stayed from this analyser report",
        ),
        CommandOption::new(
            COLUMNS_FLAG,
            Some("players or all"),
            Some("players"),
            "Shows the players' columns, or every column the table holds",
        )
        .with_values(&COLUMN_SETS),
        CommandOption::new(
            SAVE_FLAG,
            Some("FILE"),
            None,
            "Writes the table to this .csv or .json file each time it prints a frame",
        ),
        PROCESS_OPTION,
        JSON_LINES_OPTION,
    ],
    examples: &[
        "sniffer watch",
        "sniffer watch --for 60 --save peers.csv",
        "sniffer watch --columns all",
        "sniffer watch --process cs2.exe",
        "sniffer watch --for 60 --json",
    ],
};
pub(crate) const NO_PROCESS_NAME: &str = "--process takes a process name, such as cs2.exe.";
pub(crate) const NO_HARDWARE_ADDRESS: &str =
    "This adapter's packets carry no hardware address, so Sniffer can't tell the devices apart.";
pub(crate) const NO_ADAPTER: &str = "No console adapter and no internet connection.";
const NPCAP_NOT_LOADED: &str = "Sniffer hasn't loaded Npcap yet";
pub(crate) const CHECKING_NPCAP: &str = "Sniffer is checking Npcap.";
const TURN_ON_SHARING: &str = "Turn on Mobile Hotspot or Internet Connection Sharing in Windows";
pub(crate) const NOT_FOLLOWING: &str = "Windows doesn't report address changes, \
                             so Sniffer won't see the adapter go away or come back.";
pub(crate) const LISTING_ADAPTERS: &str = "Sniffer is listing the network adapters.";
pub(crate) const NO_ADAPTER_LISTED: &str = "Npcap lists no adapter.";
pub(crate) const ADAPTER_HEADINGS: [&str; 4] = ["ID", "Name", "IPv4 addresses", "Automatic"];
pub(crate) const DEVICES_COMMAND: CommandText = CommandText {
    usage: "sniffer devices [--adapter ID] [--json]",
    summary: "Lists each device on the adapter's network, with its maker and the sources that named it",
    options: &[ADAPTER_OPTION, JSON_OPTION],
    examples: &[
        "sniffer devices",
        "sniffer devices --adapter automatic",
        "sniffer devices --json",
    ],
};
pub(crate) const DEVICE_HEADINGS: [&str; 4] = ["Hardware address", "Address", "Maker", "Seen by"];

pub(super) const DOWNLOAD: &str = "https://npcap.com/#download";

pub(crate) const MIRRORING_ON: &str =
    "Mirroring: on, so the adapter hears the devices a switch mirrors to it, not only this PC.";

pub(crate) fn watching(chosen: DeviceChoice, maker: Option<&str>) -> String {
    match maker {
        Some(present_maker) => format!("Watching {chosen}, {}", shown(present_maker)),
        None => format!("Watching {chosen}"),
    }
}

pub(crate) fn watching_process(process: &ProcessName, is_this_computer: bool) -> String {
    let process_text = shown(process.as_str());
    if is_this_computer {
        format!("Watching only {process_text}'s traffic")
    } else {
        format!(
            "Only this PC's own traffic names a process, so Sniffer counts every packet here, not only {process_text}'s"
        )
    }
}

pub(crate) fn process_failure(failure: &Message) -> String {
    format!(
        "Sniffer couldn't read which process owns each port: {}",
        shown(failure.text())
    )
}

pub(crate) fn arp_warning(warning: &Warning) -> String {
    let spoofing =
        "Someone on this network may be ARP spoofing. Sniffer only listens and changed nothing.";
    match *warning {
        Warning::AddressMoved { address, was, now } => format!(
            "Warning: {address} was at {} and now answers from {}. {spoofing}",
            DeviceChoice::Device(was),
            DeviceChoice::Device(now)
        ),
        Warning::HardwareHoldsTwo { hardware, was, now } => format!(
            "Warning: {} claimed {was} and now also claims {now}. {spoofing}",
            DeviceChoice::Device(hardware)
        ),
    }
}

pub(crate) fn npcap(npcap: Npcap) -> String {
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

pub(crate) fn npcap_problem(problem: Defect) -> String {
    match problem {
        Defect::Missing => format!(
            "Npcap is missing. Its license doesn't let Sniffer install it for you, \
             so install it from {DOWNLOAD}, then run Sniffer again."
        ),
        Defect::Outdated(version) => format!(
            "Npcap {version} is too old. Sniffer needs Npcap {} or newer, \
             so install the newest Npcap from {DOWNLOAD} over this one.",
            Version::MINIMUM
        ),
        Defect::Broken => format!(
            "Npcap is installed, but Sniffer can't load it. \
             Repair it with FixInstall.bat in Npcap's folder, or reinstall it from {DOWNLOAD}."
        ),
    }
}

pub(crate) fn origin(origin: Origin) -> &'static str {
    match origin {
        Origin::Console(Sharing::MobileHotspot) => "Mobile Hotspot",
        Origin::Console(Sharing::InternetConnectionSharing) => "Internet Connection Sharing",
        Origin::ThisComputer => "This PC",
        Origin::Chosen => "Your choice",
    }
}

pub(crate) fn seen_by(seen_by: SeenBy) -> String {
    [
        (seen_by.is_mobile_hotspot, "Mobile Hotspot"),
        (seen_by.is_neighbour_table, "neighbour table"),
        (seen_by.is_captured, "captured packets"),
    ]
    .into_iter()
    .filter_map(|(is_named, name)| is_named.then_some(name))
    .collect::<Vec<_>>()
    .join(", ")
}

pub(crate) fn adapter(adapter: &CaptureAdapter) -> String {
    format!(
        "Adapter: {}, {}, {}",
        adapter.name(),
        origin(adapter.origin),
        adapter.network
    )
}

pub(crate) fn this_computer() -> String {
    format!(
        "No console adapter, so Sniffer captures this PC's own traffic. {TURN_ON_SHARING} for a console."
    )
}

pub(crate) fn absence(absence: &Absence) -> String {
    match absence {
        Absence::NoAdapter => format!("{NO_ADAPTER} {TURN_ON_SHARING}."),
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
        origin(console.origin)
    )
}

pub(crate) fn address_watch_failure(failure: &Cause) -> String {
    format!(
        "Following address changes failed: {}. Sniffer keeps capturing.",
        cause(failure)
    )
}

pub(crate) fn capture_state(state: &CaptureState, process: Option<&ProcessName>) -> String {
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
            Some(PauseReason::Process) => match process {
                Some(present_process) => format!(
                    "Paused, run {}: {} isn't running, and Sniffer goes on when it starts",
                    run.number,
                    shown(present_process.as_str())
                ),
                None => format!("Paused, run {}: the process isn't running", run.number),
            },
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
    let other_processes = (snapshot.other_processes > 0).then(|| {
        format!(
            "{} from other processes left out",
            counted_grouped(snapshot.other_processes, "packet", "packets")
        )
    });
    let unread_ipv6 = (snapshot.unread_ipv6 > 0).then(|| {
        format!(
            "{} Sniffer can't read yet",
            ipv6_packets(snapshot.unread_ipv6)
        )
    });
    let unread_teredo = (snapshot.unread_teredo > 0).then(|| {
        format!(
            "{} Sniffer can't read yet",
            teredo_packets(snapshot.unread_teredo)
        )
    });
    iter::once(count)
        .chain(before_console_sent)
        .chain(left_out)
        .chain(other_devices)
        .chain(other_processes)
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

pub(crate) fn line(state: &Quality) -> String {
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
    let tenths = line::tenths_of_a_millisecond(duration);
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

fn npcap_error(error: &NpcapError) -> String {
    match error {
        NpcapError::Said(message) => format!("libpcap error: {}", message.text()),
        NpcapError::NoText => "libpcap returned a null string".to_owned(),
        NpcapError::NulInText => "invalid input string (internal null)".to_owned(),
        NpcapError::TimedOut => "timeout expired while reading from a live capture".to_owned(),
        NpcapError::NoMorePackets => "no more packets to read from the file".to_owned(),
        NpcapError::NoHeader => {
            "libpcap error: wpcap.dll reported a packet without its header".to_owned()
        }
        NpcapError::NoData => {
            "libpcap error: wpcap.dll reported a packet without its data".to_owned()
        }
        NpcapError::NoExport(name) => format!("libpcap error: wpcap.dll has no {name}"),
    }
}

pub(crate) fn capture_failure(failure: &Fault) -> String {
    match failure {
        Fault::Npcap(error) => npcap_error(error),
        Fault::Panicked(message) => message.text().to_owned(),
        Fault::PanickedUnsaid => "it didn't say why".to_owned(),
        Fault::UnreadableLink(link_type) => {
            format!("Sniffer can't read this adapter's packets, whose link type is {link_type}")
        }
        Fault::Unopened(Unopened::NotLoaded) => NPCAP_NOT_LOADED.to_owned(),
        Fault::Unopened(Unopened::Thread(message)) => {
            format!("Sniffer couldn't start the capture: {}", message.text())
        }
        Fault::Vanished => "The capture stopped without saying why".to_owned(),
        Fault::EndedOnItsOwn => "The capture ended on its own".to_owned(),
    }
}

pub(crate) fn listing_failure(failure: &ListFailure) -> String {
    match failure {
        ListFailure::NotLoaded => NPCAP_NOT_LOADED.to_owned(),
        ListFailure::Npcap(error) => npcap_error(error),
        ListFailure::ConsoleNetmask {
            adapter,
            host,
            problem,
        } => {
            let problem_text = match problem {
                NetmaskProblem::Missing => "has no netmask".to_owned(),
                NetmaskProblem::Unreadable(netmask) => format!("has the netmask {netmask}"),
            };
            format!(
                "the console adapter {adapter} has the address {host}, which {problem_text}, \
                 so Sniffer can't tell the console's traffic from this PC's."
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use sniffer_engine::adapter::{ListFailure, NetmaskProblem, Origin, Sharing};
    use sniffer_engine::capture::{Fault, NpcapError, Unopened};
    use sniffer_engine::line::{Delay, Quality};
    use sniffer_engine::message::Message;

    use sniffer_engine::devices::SeenBy;

    use super::{capture_failure, line, listing_failure, origin, seen_by};

    #[test]
    fn words_the_line_with_the_last_delay_jitter_and_both_loss_counts() {
        let mut state = Quality::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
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
        let mut state = Quality::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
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
        let mut state = Quality::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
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
    fn words_what_npcap_said_or_left_out() {
        for (error, text) in [
            (
                NpcapError::Said(Message::new("read error")),
                "libpcap error: read error",
            ),
            (NpcapError::Said(Message::new("")), "libpcap error: "),
            (NpcapError::NoText, "libpcap returned a null string"),
            (
                NpcapError::NulInText,
                "invalid input string (internal null)",
            ),
            (
                NpcapError::TimedOut,
                "timeout expired while reading from a live capture",
            ),
            (
                NpcapError::NoMorePackets,
                "no more packets to read from the file",
            ),
            (
                NpcapError::NoHeader,
                "libpcap error: wpcap.dll reported a packet without its header",
            ),
            (
                NpcapError::NoData,
                "libpcap error: wpcap.dll reported a packet without its data",
            ),
            (
                NpcapError::NoExport("pcap_create"),
                "libpcap error: wpcap.dll has no pcap_create",
            ),
        ] {
            assert_eq!(capture_failure(&Fault::Npcap(error)), text);
        }
    }

    #[test]
    fn words_why_a_capture_failed() {
        let sentences = [
            Fault::Npcap(NpcapError::Said(Message::new("read error"))),
            Fault::UnreadableLink(113),
            Fault::Unopened(Unopened::NotLoaded),
            Fault::Unopened(Unopened::Thread(Message::new("no thread"))),
            Fault::Panicked(Message::new("the capture thread gave up")),
            Fault::PanickedUnsaid,
            Fault::Vanished,
            Fault::EndedOnItsOwn,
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
            listing_failure(&ListFailure::Npcap(NpcapError::Said(Message::new(
                "PacketGetAdapterNames failed"
            )))),
            "libpcap error: PacketGetAdapterNames failed"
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

    #[test]
    fn names_each_origin_as_windows_settings_does() {
        assert_eq!(
            [
                Origin::ThisComputer,
                Origin::Console(Sharing::MobileHotspot),
                Origin::Console(Sharing::InternetConnectionSharing),
                Origin::Chosen,
            ]
            .map(origin),
            [
                "This PC",
                "Mobile Hotspot",
                "Internet Connection Sharing",
                "Your choice",
            ]
        );
    }

    #[test]
    fn names_each_way_a_device_was_seen_in_one_order() {
        let every = SeenBy {
            is_neighbour_table: true,
            is_mobile_hotspot: true,
            is_captured: true,
        };
        assert_eq!(
            seen_by(every),
            "Mobile Hotspot, neighbour table, captured packets"
        );
        assert_eq!(
            seen_by(SeenBy {
                is_neighbour_table: true,
                ..SeenBy::default()
            }),
            "neighbour table"
        );
        assert_eq!(
            seen_by(SeenBy {
                is_mobile_hotspot: false,
                ..every
            }),
            "neighbour table, captured packets"
        );
    }
}
