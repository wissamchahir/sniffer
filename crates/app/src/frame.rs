use std::collections::HashMap;
use std::iter;
use std::net::Ipv4Addr;
use std::time::SystemTime;

use sniffer_engine::adapter::{Adapter, CaptureAdapter, Choice, Origin};
use sniffer_engine::capturing::{CaptureState, Capturing, PEER_LIMIT, Source};
use sniffer_engine::devices::Device;
use sniffer_engine::location::{Location, Network};
use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
use sniffer_engine::peers::{Peer, Peers, Traffic};

use crate::session::{self, Sessions};

const DOWNLOAD: &str = "https://npcap.com/#download";
const THIS_PC: &str = "No console adapter, so Sniffer captures this PC's own traffic. \
                       Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.";
const NO_ADAPTER: &str = "No console adapter and no internet connection. \
                          Turn on Mobile Hotspot or Internet Connection Sharing in Windows.";
const NOT_FOLLOWING: &str = "Windows doesn't report address changes, \
                             so Sniffer won't see the adapter go away or come back.";

pub(crate) struct Frame {
    pub(crate) npcap: Option<Result<Npcap, NpcapProblem>>,
    pub(crate) choice: Choice,
    pub(crate) is_choice_listed: bool,
    pub(crate) source: Source,
    pub(crate) is_following_adapters: bool,
    pub(crate) offer: Option<CaptureAdapter>,
    pub(crate) state: CaptureState,
    pub(crate) peers: Peers,
    pub(crate) packets_before_console_sent: u64,
    pub(crate) addresses_before_console_sent: usize,
    pub(crate) left_out: u64,
    pub(crate) unread_ipv6: u64,
    pub(crate) unread_teredo: u64,
    pub(crate) sessions: Option<Sessions>,
    pub(crate) joined: Option<HashMap<Ipv4Addr, [String; 4]>>,
    pub(crate) devices: Vec<Device>,
    pub(crate) makers: Option<Vec<Option<String>>>,
}

impl Frame {
    pub(crate) fn of(capturing: &Capturing) -> Self {
        Self {
            npcap: capturing.npcap(),
            choice: capturing.choice().clone(),
            is_choice_listed: capturing
                .adapters()
                .iter()
                .any(|adapter| Choice::Named(adapter.id()) == *capturing.choice()),
            source: capturing.source(),
            is_following_adapters: capturing.is_following_adapters(),
            offer: capturing.offer(),
            state: capturing.state().clone(),
            peers: capturing.peers().clone(),
            packets_before_console_sent: capturing.packets_before_console_sent().packets(),
            addresses_before_console_sent: capturing.packets_before_console_sent().addresses(),
            left_out: capturing.left_out(),
            unread_ipv6: capturing.unread_ipv6(),
            unread_teredo: capturing.unread_teredo(),
            sessions: None,
            joined: None,
            devices: capturing.devices().iter().copied().collect(),
            makers: None,
        }
    }

    pub(crate) fn is_settled(&self) -> bool {
        self.npcap
            .is_some_and(|npcap| npcap.is_err() || self.source != Source::Unchecked)
    }

    pub(crate) fn can_capture(&self) -> bool {
        matches!(self.npcap, Some(Ok(_))) && matches!(self.source, Source::Found(_))
    }

    pub(crate) fn render(&self, now: SystemTime, locate: impl Fn(Ipv4Addr) -> Location) -> String {
        self.render_shown(now, locate, |_| true)
    }

    pub(crate) fn render_shown(
        &self,
        now: SystemTime,
        locate: impl Fn(Ipv4Addr) -> Location,
        is_shown: impl Fn(Ipv4Addr) -> bool,
    ) -> String {
        let npcap = match self.npcap {
            None => return "Sniffer is checking Npcap.\n".to_owned(),
            Some(Err(problem)) => return format!("{}\n", trouble(problem)),
            Some(Ok(npcap)) => npcap,
        };
        let mut lines = vec![match npcap.access {
            CaptureAccess::StandardUser => {
                format!("Npcap {}, captures as a standard user", npcap.version)
            }
            CaptureAccess::Administrators => format!(
                "Npcap {}, each capture start asks for administrator approval",
                npcap.version
            ),
        }];
        match self.adapter() {
            Ok(adapter) => {
                lines.push(format!(
                    "Adapter: {}, {}, {}",
                    name(adapter),
                    adapter.origin,
                    adapter.network
                ));
                if adapter.origin == Origin::ThisPc && self.offer.is_none() {
                    lines.push(THIS_PC.to_owned());
                }
            }
            Err(reason) => lines.push(reason),
        }
        if let Some(console) = &self.offer {
            lines.push(format!(
                "{} appeared for a console, with {}. Run sniffer watch again to capture it.",
                name(console),
                console.origin
            ));
        }
        if !self.is_following_adapters {
            lines.push(NOT_FOLLOWING.to_owned());
        }
        lines.push(state(&self.state));
        lines.push(self.summary());
        if let Some(makers) = &self.makers {
            lines.extend(
                self.devices
                    .iter()
                    .zip(makers)
                    .map(|(device, maker)| match maker {
                        Some(maker) => format!("Device {}, {maker}", device.address),
                        None => format!("Device {}", device.address),
                    }),
            );
        }
        let shown: Vec<&Peer> = self
            .peers
            .iter()
            .filter(|peer| is_shown(peer.address))
            .collect();
        let rows = shown.iter().map(|peer| {
            let mut cells = row(peer, now, &locate);
            if let Some(joined) = &self.joined
                && let Some(cells_for_peer) = joined.get(&peer.address)
                && let Some((city, rest)) = cells_for_peer.split_first()
            {
                cells.insert(1, city.clone());
                cells.extend(rest.iter().cloned());
            }
            cells.push(session::column(self.sessions.as_ref(), peer.address));
            cells
        });
        if !shown.is_empty() {
            lines.extend(table(iter::once(self.header()).chain(rows)));
        }
        format!("{}\n", lines.join("\n"))
    }

    fn summary(&self) -> String {
        let count = match self.peers.count() {
            1 => "1 peer".to_owned(),
            PEER_LIMIT => format!("{PEER_LIMIT} peers, the most Sniffer keeps"),
            count => format!("{count} peers"),
        };
        let before_console_sent = before_console_sent(
            self.packets_before_console_sent,
            self.addresses_before_console_sent,
        );
        let left_out = match self.left_out {
            0 => None,
            1 => Some("1 packet to a new address left out".to_owned()),
            packets => Some(format!("{packets} packets to new addresses left out")),
        };
        let unread_ipv6 = match self.unread_ipv6 {
            0 => None,
            1 => Some("1 IPv6 packet Sniffer can't read yet".to_owned()),
            packets => Some(format!("{packets} IPv6 packets Sniffer can't read yet")),
        };
        let unread_teredo = match self.unread_teredo {
            0 => None,
            1 => Some("1 Teredo packet Sniffer can't read yet".to_owned()),
            packets => Some(format!("{packets} Teredo packets Sniffer can't read yet")),
        };
        iter::once(count)
            .chain(before_console_sent)
            .chain(left_out)
            .chain(unread_ipv6)
            .chain(unread_teredo)
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn header(&self) -> Vec<String> {
        let joined = ["Type", "Organization", "Label"];
        let mut header: Vec<String> = vec!["Country".to_owned()];
        if self.joined.is_some() {
            header.push("City".to_owned());
        }
        header.extend(["Address", "Network", "Sent", "Received", "Last packet"].map(str::to_owned));
        if self.joined.is_some() {
            header.extend(joined.map(str::to_owned));
        }
        header.push("Session".to_owned());
        header
    }

    fn adapter(&self) -> Result<&CaptureAdapter, String> {
        match (&self.state, &self.source) {
            (
                CaptureState::Capturing { run, .. }
                | CaptureState::Paused { run }
                | CaptureState::Failed { run, .. },
                _,
            ) => Ok(&run.adapter),
            (CaptureState::Stopped, Source::Found(adapter)) => Ok(adapter),
            (CaptureState::Stopped, Source::Absent) => Err(match &self.choice {
                Choice::Automatic => NO_ADAPTER.to_owned(),
                Choice::Named(id) if self.is_choice_listed => {
                    format!("The adapter {id} has no IPv4 address, so Sniffer can't capture on it.")
                }
                Choice::Named(id) => format!(
                    "No adapter has the ID {id}. Run sniffer adapters to see every adapter."
                ),
            }),
            (CaptureState::Stopped, Source::Unlisted(reason)) => Err(format!(
                "Sniffer couldn't list the network adapters: {reason}"
            )),
            (CaptureState::Stopped, Source::Unchecked) => {
                Err("Sniffer is listing the network adapters.".to_owned())
            }
        }
    }
}

fn trouble(problem: NpcapProblem) -> String {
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

fn name(adapter: &CaptureAdapter) -> String {
    if adapter.description.is_empty() {
        adapter.id().to_string()
    } else {
        adapter.description.clone()
    }
}

fn state(state: &CaptureState) -> String {
    match state {
        CaptureState::Stopped => "Stopped".to_owned(),
        CaptureState::Capturing {
            run,
            statistics: Some(statistics),
        } => format!(
            "Capturing, run {}, kernel drops {}",
            run.number, statistics.dropped
        ),
        CaptureState::Capturing {
            run,
            statistics: None,
        } => format!("Capturing, run {}", run.number),
        CaptureState::Paused { run } => format!(
            "Paused, run {}: the adapter went away, and Sniffer goes on when it comes back",
            run.number
        ),
        CaptureState::Failed { run, reason } => {
            format!("Stopped, run {}: {reason}", run.number)
        }
    }
}

pub(crate) fn adapters(listed: &[Adapter], automatic: Option<&CaptureAdapter>) -> String {
    let header = ["ID", "Name", "IPv4 addresses", "Automatic"];
    let rows = listed.iter().map(|adapter| {
        vec![
            adapter.id().to_string(),
            adapter.description.clone(),
            addresses(adapter),
            automatic
                .filter(|pick| pick.name == adapter.name)
                .map(|pick| pick.origin.to_string())
                .unwrap_or_default(),
        ]
    });
    let mut lines = if listed.is_empty() {
        vec!["Npcap lists no adapter.".to_owned()]
    } else {
        table(iter::once(header.map(str::to_owned).to_vec()).chain(rows))
    };
    if automatic.is_none() {
        lines.push(
            "Automatic picks no adapter: no console adapter and no internet connection.".to_owned(),
        );
    }
    format!("{}\n", lines.join("\n"))
}

fn addresses(adapter: &Adapter) -> String {
    if adapter.addresses.is_empty() {
        return "None".to_owned();
    }
    let written: Vec<String> = adapter
        .addresses
        .iter()
        .map(|interface| {
            format!(
                "{}/{}",
                interface.address,
                interface.network.prefix_length()
            )
        })
        .collect();
    written.join(", ")
}

fn row(peer: &Peer, now: SystemTime, locate: impl Fn(Ipv4Addr) -> Location) -> Vec<String> {
    let location = locate(peer.address);
    vec![
        location
            .country
            .map_or_else(|| "Unknown".to_owned(), |country| country.code),
        peer.address.to_string(),
        location
            .network
            .as_ref()
            .map_or_else(|| "Unknown".to_owned(), network),
        traffic(peer.sent),
        traffic(peer.received),
        since(peer.last_packet, now),
    ]
}

fn network(network: &Network) -> String {
    if network.name.is_empty() {
        format!("AS{}", network.number)
    } else {
        format!("{} (AS{})", network.name, network.number)
    }
}

fn before_console_sent(packets: u64, addresses: usize) -> Option<String> {
    if packets == 0 {
        return None;
    }
    let counted_packets = match packets {
        1 => "1 packet".to_owned(),
        packets => format!("{packets} packets"),
    };
    let counted_addresses = match addresses {
        1 => "1 address".to_owned(),
        addresses => format!("{addresses} addresses"),
    };
    let them = if addresses == 1 { "it" } else { "them" };
    Some(format!(
        "{counted_packets} from {counted_addresses} before your console sent to {them}"
    ))
}

fn traffic(traffic: Traffic) -> String {
    let size = match traffic.bytes {
        0..1_000 => format!("{} B", traffic.bytes),
        1_000..1_000_000 => tenths(traffic.bytes, 1_000, "kB"),
        1_000_000..1_000_000_000 => tenths(traffic.bytes, 1_000_000, "MB"),
        _ => tenths(traffic.bytes, 1_000_000_000, "GB"),
    };
    match traffic.packets {
        1 => format!("{size}, 1 packet"),
        packets => format!("{size}, {packets} packets"),
    }
}

fn tenths(bytes: u64, unit: u64, name: &str) -> String {
    let tenths = bytes / (unit / 10);
    format!("{}.{} {name}", tenths / 10, tenths % 10)
}

fn since(last_packet: SystemTime, now: SystemTime) -> String {
    let seconds = now
        .duration_since(last_packet)
        .map_or(0, |elapsed| elapsed.as_secs());
    format!("{seconds} s ago")
}

fn table(rows: impl Iterator<Item = Vec<String>>) -> Vec<String> {
    let rows: Vec<Vec<String>> = rows.collect();
    let mut widths: Vec<usize> = Vec::new();
    for row in &rows {
        for (column, cell) in row.iter().enumerate() {
            let width = cell.chars().count();
            match widths.get_mut(column) {
                Some(widest) => *widest = (*widest).max(width),
                None => widths.push(width),
            }
        }
    }
    rows.iter()
        .map(|row| {
            let cells: Vec<String> = row
                .iter()
                .zip(&widths)
                .map(|(cell, &width)| format!("{cell:width$}"))
                .collect();
            cells.join("  ").trim_end().to_owned()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use sniffer_engine::adapter::{CaptureAdapter, Choice, Origin};
    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::capturing::{CaptureState, PEER_LIMIT, Source};
    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapInstall, NpcapProblem, NpcapVersion};

    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use sniffer_engine::location::{Location, Network};
    use sniffer_engine::peers::{Peers, Traffic};

    use super::{Frame, network, since, traffic};

    const NOW: SystemTime = SystemTime::UNIX_EPOCH;

    #[test]
    fn says_when_the_peer_table_is_full_and_how_many_packets_it_left_out() {
        let mut frame = stopped(
            Some(Ok(Npcap {
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })),
            Source::Unchecked,
        );
        let limit = u32::try_from(PEER_LIMIT).expect("the limit fits an address count");
        for host in 0..limit {
            frame.peers.record(Datagram {
                ports: sniffer_engine::datagram::Ports {
                    local: 3074,
                    remote: 3074,
                },
                remote: Ipv4Addr::from(0x5100_0000 + host),
                local: Ipv4Addr::new(192, 168, 137, 23),
                hardware: None,
                direction: Direction::Sent,
                bytes: 48,
                time: NOW,
            });
        }
        frame.packets_before_console_sent = 7;
        frame.addresses_before_console_sent = 2;
        frame.left_out = 3;
        let text = frame.render(NOW, |_| Location::default());
        assert_eq!(
            text.lines().find(|line| line.starts_with("20000 peers")),
            Some(
                "20000 peers, the most Sniffer keeps, 7 packets from 2 addresses before your console sent to them, 3 packets to new addresses left out"
            )
        );
        frame.left_out = 1;
        assert!(
            frame
                .render(NOW, |_| Location::default())
                .contains(", 1 packet to a new address left out\n")
        );
    }

    #[test]
    fn says_how_many_packets_came_from_how_many_addresses_before_the_console_sent() {
        let mut frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        frame.packets_before_console_sent = 7;
        frame.addresses_before_console_sent = 2;
        assert!(
            frame
                .render(NOW, |_| Location::default())
                .contains(", 7 packets from 2 addresses before your console sent to them\n")
        );
        frame.packets_before_console_sent = 1;
        frame.addresses_before_console_sent = 1;
        assert!(
            frame
                .render(NOW, |_| Location::default())
                .contains(", 1 packet from 1 address before your console sent to it\n")
        );
        frame.packets_before_console_sent = 0;
        frame.addresses_before_console_sent = 0;
        assert!(
            !frame
                .render(NOW, |_| Location::default())
                .contains("before your console sent")
        );
    }

    #[test]
    fn says_how_many_packets_it_cannot_read_only_when_there_are_some() {
        let mut frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        frame.unread_ipv6 = 1;
        frame.unread_teredo = 120;
        let text = frame.render(NOW, |_| Location::default());
        assert!(
            text.contains(
                "\n0 peers, 1 IPv6 packet Sniffer can't read yet, \
                 120 Teredo packets Sniffer can't read yet\n"
            ),
            "{text}"
        );
        frame.unread_ipv6 = 120;
        frame.unread_teredo = 0;
        let text = frame.render(NOW, |_| Location::default());
        assert!(
            text.contains("\n0 peers, 120 IPv6 packets Sniffer can't read yet\n"),
            "{text}"
        );
    }

    fn stopped(npcap: Option<Result<Npcap, NpcapProblem>>, source: Source) -> Frame {
        Frame {
            npcap,
            choice: Choice::Automatic,
            is_choice_listed: false,
            source,
            is_following_adapters: true,
            offer: None,
            state: CaptureState::Stopped,
            peers: Peers::default(),
            packets_before_console_sent: 0,
            addresses_before_console_sent: 0,
            left_out: 0,
            unread_ipv6: 0,
            unread_teredo: 0,
            sessions: None,
            joined: None,
            devices: Vec::new(),
            makers: None,
        }
    }

    const ADMINISTRATORS: Npcap = Npcap {
        version: NpcapVersion::MINIMUM,
        access: CaptureAccess::Administrators,
    };

    #[test]
    fn says_to_update_an_old_npcap() {
        let outdated = NpcapInstall {
            is_service_registered: true,
            is_admin_only: false,
            library_version: Some("Npcap version 1.85, based on libpcap version 1.10.6".to_owned()),
        }
        .check();
        assert_eq!(
            stopped(Some(outdated), Source::Unchecked).render(NOW, |_| Location::default()),
            "Npcap 1.85 is too old. Sniffer needs Npcap 1.86 or newer, so install the newest Npcap from https://npcap.com/#download over this one.\n"
        );
    }

    #[test]
    fn points_to_the_repair_of_a_broken_npcap() {
        assert_eq!(
            stopped(Some(Err(NpcapProblem::Broken)), Source::Unchecked)
                .render(NOW, |_| Location::default()),
            "Npcap is installed, but Sniffer can't load it. Repair it with FixInstall.bat in Npcap's folder, or reinstall it from https://npcap.com/#download.\n"
        );
    }

    #[test]
    fn says_each_capture_start_asks_for_administrator_approval() {
        let frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Absent);
        assert!(
            frame
                .render(NOW, |_| Location::default())
                .starts_with("Npcap 1.86, each capture start asks for administrator approval\n")
        );
    }

    #[test]
    fn says_what_it_is_still_checking() {
        assert_eq!(
            stopped(None, Source::Unchecked).render(NOW, |_| Location::default()),
            "Sniffer is checking Npcap.\n"
        );
        assert_eq!(
            stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked)
                .render(NOW, |_| Location::default()),
            "Npcap 1.86, each capture start asks for administrator approval\nSniffer is listing the network adapters.\nStopped\n0 peers\n"
        );
    }

    #[test]
    fn names_an_adapter_without_a_description_by_its_windows_id() {
        let address = Ipv4Addr::new(10, 0, 0, 2);
        let adapter = CaptureAdapter {
            name: "\\Device\\NPF_{6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}".to_owned(),
            description: String::new(),
            network: AddressBlock::new(address, 8).expect("a /8 block"),
            origin: Origin::Chosen,
        };
        let frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Found(adapter));
        assert!(frame.render(NOW, |_| Location::default()).ends_with(
            "Adapter: {6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}, Your choice, 10.0.0.0/8\nStopped\n0 peers\n"
        ));
    }

    #[test]
    fn writes_sizes_in_bytes_kilobytes_megabytes_and_gigabytes_with_packets() {
        let written = |bytes, packets| traffic(Traffic { packets, bytes });
        assert_eq!(written(0, 0), "0 B, 0 packets");
        assert_eq!(written(999, 1), "999 B, 1 packet");
        assert_eq!(written(1_000, 2), "1.0 kB, 2 packets");
        assert_eq!(written(11_437, 17), "11.4 kB, 17 packets");
        assert_eq!(written(999_999, 17), "999.9 kB, 17 packets");
        assert_eq!(written(1_000_000, 17), "1.0 MB, 17 packets");
        assert_eq!(written(26_583_120, 17), "26.5 MB, 17 packets");
        assert_eq!(written(1_000_000_000, 17), "1.0 GB, 17 packets");
        assert_eq!(written(4_512_000_000, 17), "4.5 GB, 17 packets");
    }

    #[test]
    fn writes_the_seconds_since_the_last_packet() {
        let ago = |seconds| since(NOW, NOW + Duration::from_secs(seconds));
        assert_eq!(ago(0), "0 s ago");
        assert_eq!(since(NOW + Duration::from_secs(2), NOW), "0 s ago");
        assert_eq!(ago(1), "1 s ago");
        assert_eq!(ago(95), "95 s ago");
        assert_eq!(ago(7_300), "7300 s ago");
    }

    #[test]
    fn names_a_network_without_a_name_by_its_number() {
        assert_eq!(
            network(&Network {
                number: 64_512,
                name: String::new()
            }),
            "AS64512"
        );
        assert_eq!(
            network(&Network {
                number: 15_169,
                name: "Google LLC".to_owned()
            }),
            "Google LLC (AS15169)"
        );
    }
}
