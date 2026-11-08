use std::iter;

use sniffer_engine::adapter::{Absence, Adapter, CaptureAdapter, Origin};
use sniffer_engine::capturing::{CaptureState, Capturing, PEER_LIMIT, Source};
use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};

use crate::table;

const DOWNLOAD: &str = "https://npcap.com/#download";
const THIS_PC: &str = "No console adapter, so Sniffer captures this PC's own traffic. \
                       Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.";
const NO_ADAPTER: &str = "No console adapter and no internet connection. \
                          Turn on Mobile Hotspot or Internet Connection Sharing in Windows.";
const NOT_FOLLOWING: &str = "Windows doesn't report address changes, \
                             so Sniffer won't see the adapter go away or come back.";

pub(crate) struct Frame {
    pub(crate) npcap: Option<Result<Npcap, NpcapProblem>>,
    pub(crate) source: Source,
    pub(crate) is_following_adapters: bool,
    pub(crate) offer: Option<CaptureAdapter>,
    pub(crate) state: CaptureState,
    pub(crate) peer_count: usize,
    pub(crate) packets_before_console_sent: u64,
    pub(crate) addresses_before_console_sent: usize,
    pub(crate) left_out: u64,
    pub(crate) unread_ipv6: u64,
    pub(crate) unread_teredo: u64,
}

impl Frame {
    pub(crate) fn of(capturing: &Capturing) -> Self {
        Self {
            npcap: capturing.npcap(),
            source: capturing.source(),
            is_following_adapters: capturing.is_following_adapters(),
            offer: capturing.offer(),
            state: capturing.state().clone(),
            peer_count: capturing.peers().count(),
            packets_before_console_sent: capturing.packets_before_console_sent().packets(),
            addresses_before_console_sent: capturing.packets_before_console_sent().addresses(),
            left_out: capturing.left_out(),
            unread_ipv6: capturing.unread_ipv6(),
            unread_teredo: capturing.unread_teredo(),
        }
    }

    pub(crate) fn is_over(&self) -> bool {
        match &self.state {
            CaptureState::Failed { .. } => true,
            CaptureState::Stopped => {
                !matches!(self.npcap, Some(Ok(_))) || !matches!(self.source, Source::Found(_))
            }
            CaptureState::Capturing { .. } | CaptureState::Paused { .. } => false,
        }
    }

    pub(crate) fn render(&self, peers: usize) -> String {
        format!("{}\n", self.lines(peers).join("\n"))
    }

    pub(crate) fn lines(&self, peers: usize) -> Vec<String> {
        let npcap = match self.npcap {
            None => return vec!["Sniffer is checking Npcap.".to_owned()],
            Some(Err(problem)) => return vec![trouble(problem)],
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
        lines.push(self.summary(peers));
        lines
    }

    pub(crate) fn is_npcap_ready(&self) -> bool {
        matches!(self.npcap, Some(Ok(_)))
    }

    pub(crate) fn peer_count(&self) -> usize {
        self.peer_count
    }

    fn summary(&self, peers: usize) -> String {
        let count = match peers {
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

    fn adapter(&self) -> Result<&CaptureAdapter, String> {
        match (&self.state, &self.source) {
            (
                CaptureState::Capturing { run, .. }
                | CaptureState::Paused { run }
                | CaptureState::Failed { run, .. },
                _,
            ) => Ok(&run.adapter),
            (CaptureState::Stopped, Source::Found(adapter)) => Ok(adapter),
            (CaptureState::Stopped, Source::Absent(absence)) => Err(match absence {
                Absence::NoAdapter => NO_ADAPTER.to_owned(),
                Absence::NoAddress(id) => {
                    format!("The adapter {id} has no IPv4 address, so Sniffer can't capture on it.")
                }
                Absence::UnknownAdapter(id) => {
                    format!(
                        "No adapter has the ID {id}. Run sniffer adapters to see every adapter."
                    )
                }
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
        table::lines(iter::once(header.map(str::to_owned).to_vec()).chain(rows))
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

#[cfg(test)]
mod tests {
    use sniffer_engine::adapter::{Absence, CaptureAdapter, Origin};
    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::capturing::{CaptureState, PEER_LIMIT, Source};
    use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapInstall, NpcapProblem, NpcapVersion};

    use std::net::Ipv4Addr;

    use super::Frame;

    #[test]
    fn says_when_the_peer_table_is_full_and_how_many_packets_it_left_out() {
        let mut frame = stopped(
            Some(Ok(Npcap {
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })),
            Source::Unchecked,
        );
        frame.packets_before_console_sent = 7;
        frame.addresses_before_console_sent = 2;
        frame.left_out = 3;
        let text = frame.render(PEER_LIMIT);
        assert_eq!(
            text.lines().find(|line| line.starts_with("20000 peers")),
            Some(
                "20000 peers, the most Sniffer keeps, 7 packets from 2 addresses before your console sent to them, 3 packets to new addresses left out"
            )
        );
        frame.left_out = 1;
        assert!(
            frame
                .render(PEER_LIMIT)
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
                .render(0)
                .contains(", 7 packets from 2 addresses before your console sent to them\n")
        );
        frame.packets_before_console_sent = 1;
        frame.addresses_before_console_sent = 1;
        assert!(
            frame
                .render(0)
                .contains(", 1 packet from 1 address before your console sent to it\n")
        );
        frame.packets_before_console_sent = 0;
        frame.addresses_before_console_sent = 0;
        assert!(!frame.render(0).contains("before your console sent"));
    }

    #[test]
    fn says_how_many_packets_it_cannot_read_only_when_there_are_some() {
        let mut frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        frame.unread_ipv6 = 1;
        frame.unread_teredo = 120;
        let text = frame.render(0);
        assert!(
            text.contains(
                "\n0 peers, 1 IPv6 packet Sniffer can't read yet, \
                 120 Teredo packets Sniffer can't read yet\n"
            ),
            "{text}"
        );
        frame.unread_ipv6 = 120;
        frame.unread_teredo = 0;
        let text = frame.render(0);
        assert!(
            text.contains("\n0 peers, 120 IPv6 packets Sniffer can't read yet\n"),
            "{text}"
        );
    }

    fn stopped(npcap: Option<Result<Npcap, NpcapProblem>>, source: Source) -> Frame {
        Frame {
            npcap,
            source,
            is_following_adapters: true,
            offer: None,
            state: CaptureState::Stopped,
            peer_count: 0,
            packets_before_console_sent: 0,
            addresses_before_console_sent: 0,
            left_out: 0,
            unread_ipv6: 0,
            unread_teredo: 0,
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
            stopped(Some(outdated), Source::Unchecked).render(0),
            "Npcap 1.85 is too old. Sniffer needs Npcap 1.86 or newer, so install the newest Npcap from https://npcap.com/#download over this one.\n"
        );
    }

    #[test]
    fn points_to_the_repair_of_a_broken_npcap() {
        assert_eq!(
            stopped(Some(Err(NpcapProblem::Broken)), Source::Unchecked).render(0),
            "Npcap is installed, but Sniffer can't load it. Repair it with FixInstall.bat in Npcap's folder, or reinstall it from https://npcap.com/#download.\n"
        );
    }

    #[test]
    fn says_each_capture_start_asks_for_administrator_approval() {
        let frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Absent(Absence::NoAdapter));
        assert!(
            frame
                .render(0)
                .starts_with("Npcap 1.86, each capture start asks for administrator approval\n")
        );
    }

    #[test]
    fn says_what_it_is_still_checking() {
        assert_eq!(
            stopped(None, Source::Unchecked).render(0),
            "Sniffer is checking Npcap.\n"
        );
        assert_eq!(
            stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked).render(0),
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
        assert!(frame.render(0).ends_with(
            "Adapter: {6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}, Your choice, 10.0.0.0/8\nStopped\n0 peers\n"
        ));
    }

    #[test]
    fn a_stopped_frame_is_over_once_no_adapter_is_left_to_capture() {
        let adapter = CaptureAdapter {
            name: "\\Device\\NPF_{6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}".to_owned(),
            description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
            network: AddressBlock::new(Ipv4Addr::new(192, 168, 18, 17), 24).expect("a /24 block"),
            origin: Origin::ThisPc,
        };
        assert!(!stopped(Some(Ok(ADMINISTRATORS)), Source::Found(adapter.clone())).is_over());
        assert!(stopped(Some(Ok(ADMINISTRATORS)), Source::Absent(Absence::NoAdapter)).is_over());
        assert!(stopped(Some(Err(NpcapProblem::Missing)), Source::Found(adapter)).is_over());
    }
}
