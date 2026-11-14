use std::iter;

use sniffer_engine::adapter::{Absence, Adapter, CaptureAdapter, Origin};
use sniffer_engine::capturing::{CaptureState, PauseReason, Source};
use sniffer_engine::npcap::{CaptureAccess, NpcapProblem, NpcapVersion};
use sniffer_engine::peers::PEER_LIMIT;

use crate::frame::Frame;
use crate::table;
use crate::wording;

const DOWNLOAD: &str = "https://npcap.com/#download";
const THIS_COMPUTER: &str = "No console adapter, so Sniffer captures this PC's own traffic. \
                       Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.";
const NOT_FOLLOWING: &str = "Windows doesn't report address changes, \
                             so Sniffer won't see the adapter go away or come back.";

impl Frame {
    pub(crate) fn render(&self, peers: usize) -> String {
        format!("{}\n", self.lines(peers).join("\n"))
    }

    pub(crate) fn lines(&self, peers: usize) -> Vec<String> {
        let npcap = match self.snapshot.npcap {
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
                    adapter.name(),
                    adapter.origin,
                    adapter.network
                ));
                if adapter.origin == Origin::ThisComputer && self.snapshot.offer.is_none() {
                    lines.push(THIS_COMPUTER.to_owned());
                }
            }
            Err(reason) => lines.push(reason),
        }
        if let Some(console) = &self.snapshot.offer {
            lines.push(format!(
                "{} appeared for a console, with {}. Run sniffer watch again to capture it.",
                console.name(),
                console.origin
            ));
        }
        if let Some(cause) = &self.snapshot.address_watch_failure {
            lines.push(format!(
                "Following address changes failed: {}. Sniffer keeps capturing.",
                wording::cause(cause)
            ));
        }
        if !self.snapshot.is_following_adapters {
            lines.push(NOT_FOLLOWING.to_owned());
        }
        lines.push(state(&self.snapshot.state));
        lines.push(self.summary(peers));
        lines
    }

    fn summary(&self, peers: usize) -> String {
        let count = match peers {
            PEER_LIMIT => format!("{PEER_LIMIT} peers, the most Sniffer keeps"),
            count => wording::counted(count, "peer", "peers"),
        };
        let before_console_sent = before_console_sent(
            self.snapshot.packets_before_console_sent,
            self.snapshot.addresses_before_console_sent,
        );
        let left_out = (self.snapshot.left_out > 0).then(|| {
            let addresses = if self.snapshot.left_out == 1 {
                "a new address"
            } else {
                "new addresses"
            };
            format!(
                "{} to {addresses} left out",
                wording::counted(self.snapshot.left_out, "packet", "packets")
            )
        });
        let other_devices = (self.snapshot.other_devices > 0).then(|| {
            format!(
                "{} from other devices left out",
                wording::counted_grouped(self.snapshot.other_devices, "packet", "packets")
            )
        });
        let unread_ipv6 = (self.snapshot.unread_ipv6 > 0).then(|| {
            format!(
                "{} Sniffer can't read yet",
                wording::counted(self.snapshot.unread_ipv6, "IPv6 packet", "IPv6 packets")
            )
        });
        let unread_teredo = (self.snapshot.unread_teredo > 0).then(|| {
            format!(
                "{} Sniffer can't read yet",
                wording::counted(
                    self.snapshot.unread_teredo,
                    "Teredo packet",
                    "Teredo packets"
                )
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

    fn adapter(&self) -> Result<&CaptureAdapter, String> {
        if let Some(run) = self.snapshot.state.run() {
            return Ok(&run.adapter);
        }
        match &self.snapshot.source {
            Source::Found(adapter) => Ok(adapter),
            Source::Absent(absence) => Err(match absence {
                Absence::NoAdapter => format!(
                    "{} Turn on Mobile Hotspot or Internet Connection Sharing in Windows.",
                    wording::NO_ADAPTER
                ),
                Absence::NoAddress(id) => {
                    format!("The adapter {id} has no IPv4 address, so Sniffer can't capture on it.")
                }
                Absence::UnknownAdapter(id) => {
                    format!(
                        "No adapter has the ID {id}. Run sniffer adapters to see every adapter."
                    )
                }
            }),
            Source::Unlisted(reason) => Err(format!(
                "Sniffer couldn't list the network adapters: {}",
                wording::listing_failure(reason)
            )),
            Source::Unchecked => Err("Sniffer is listing the network adapters.".to_owned()),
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

fn state(state: &CaptureState) -> String {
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
        return format!(
            "Stopped, run {}: {}",
            run.number,
            wording::capture_failure(reason)
        );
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

pub(crate) fn adapters(listed: &[Adapter], automatic: Option<&CaptureAdapter>) -> String {
    let header = ["ID", "Name", "IPv4 addresses", "Automatic"];
    let rows = listed.iter().map(|adapter| {
        vec![
            adapter.id().to_string(),
            adapter.name(),
            adapter.addresses_text(),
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
        lines.push(format!(
            "Automatic picks no adapter. {}",
            wording::NO_ADAPTER
        ));
    }
    format!("{}\n", lines.join("\n"))
}

fn before_console_sent(packets: u64, addresses: usize) -> Option<String> {
    if packets == 0 {
        return None;
    }
    let them = if addresses == 1 { "it" } else { "them" };
    Some(format!(
        "{} from {} before your console sent to {them}",
        wording::counted(packets, "packet", "packets"),
        wording::counted(addresses, "address", "addresses")
    ))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use sniffer_engine::adapter::Absence;
    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::capturing::{CaptureState, PauseReason, Run, RunNumber, Snapshot, Source};
    use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use sniffer_engine::peers::PEER_LIMIT;
    use sniffer_engine::test_support::outdated_npcap;

    use sniffer_engine::adapter::{CaptureAdapter, Origin};

    use super::Frame;

    const ADMINISTRATORS: Npcap = Npcap {
        version: NpcapVersion::MINIMUM,
        access: CaptureAccess::Administrators,
    };

    fn stopped(npcap: Option<Result<Npcap, NpcapProblem>>, source: Source) -> Frame {
        Frame {
            snapshot: Snapshot {
                npcap,
                source,
                is_following_adapters: true,
                address_watch_failure: None,
                offer: None,
                state: CaptureState::Stopped,
                peer_count: 0,
                device_choice: sniffer_engine::watching::DeviceChoice::AllDevices,
                other_devices: 0,
                can_tell_devices_apart: true,
                packets_before_console_sent: 0,
                addresses_before_console_sent: 0,
                left_out: 0,
                unread_ipv6: 0,
                unread_teredo: 0,
            },
        }
    }

    #[test]
    fn says_when_the_peer_table_is_full_and_how_many_packets_it_left_out() {
        let mut frame = stopped(
            Some(Ok(Npcap {
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })),
            Source::Unchecked,
        );
        frame.snapshot.packets_before_console_sent = 7;
        frame.snapshot.addresses_before_console_sent = 2;
        frame.snapshot.left_out = 3;
        let text = frame.render(PEER_LIMIT);
        assert_eq!(
            text.lines().find(|line| line.starts_with("20000 peers")),
            Some(
                "20000 peers, the most Sniffer keeps, 7 packets from 2 addresses before your console sent to them, 3 packets to new addresses left out"
            )
        );
        frame.snapshot.left_out = 1;
        assert!(
            frame
                .render(PEER_LIMIT)
                .contains(", 1 packet to a new address left out\n")
        );
    }

    #[test]
    fn names_the_cause_of_a_failed_address_watch() {
        let mut frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        assert!(!frame.render(0).contains("Following address changes failed"));
        frame.snapshot.address_watch_failure = Some(sniffer_engine::service::Cause::Said(
            sniffer_engine::message::Message::new("an address change that panics"),
        ));
        assert!(frame.render(0).contains(
            "Following address changes failed: an address change that panics. Sniffer keeps capturing.\n"
        ));
        frame.snapshot.address_watch_failure = Some(sniffer_engine::service::Cause::Unsaid);
        assert!(frame.render(0).contains(
            "Following address changes failed: it didn't say why. Sniffer keeps capturing.\n"
        ));
    }

    #[test]
    fn says_how_many_packets_came_from_how_many_addresses_before_the_console_sent() {
        let mut frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        frame.snapshot.packets_before_console_sent = 7;
        frame.snapshot.addresses_before_console_sent = 2;
        assert!(
            frame
                .render(0)
                .contains(", 7 packets from 2 addresses before your console sent to them\n")
        );
        frame.snapshot.packets_before_console_sent = 1;
        frame.snapshot.addresses_before_console_sent = 1;
        assert!(
            frame
                .render(0)
                .contains(", 1 packet from 1 address before your console sent to it\n")
        );
        frame.snapshot.packets_before_console_sent = 0;
        frame.snapshot.addresses_before_console_sent = 0;
        assert!(!frame.render(0).contains("before your console sent"));
    }

    #[test]
    fn says_how_many_packets_came_from_other_devices_only_when_there_are_some() {
        let mut frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        frame.snapshot.other_devices = 1_204;
        assert!(
            frame
                .render(0)
                .contains(", 1,204 packets from other devices left out\n")
        );
        frame.snapshot.other_devices = 1;
        assert!(
            frame
                .render(0)
                .contains(", 1 packet from other devices left out\n")
        );
        frame.snapshot.other_devices = 0;
        assert!(!frame.render(0).contains("from other devices left out"));
    }

    #[test]
    fn says_how_many_packets_it_cannot_read_only_when_there_are_some() {
        let mut frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        frame.snapshot.unread_ipv6 = 1;
        frame.snapshot.unread_teredo = 120;
        let text = frame.render(0);
        assert!(
            text.contains(
                "\n0 peers, 1 IPv6 packet Sniffer can't read yet, \
                 120 Teredo packets Sniffer can't read yet\n"
            ),
            "{text}"
        );
        frame.snapshot.unread_ipv6 = 120;
        frame.snapshot.unread_teredo = 0;
        let text = frame.render(0);
        assert!(
            text.contains("\n0 peers, 120 IPv6 packets Sniffer can't read yet\n"),
            "{text}"
        );
    }

    #[test]
    fn says_to_update_an_old_npcap() {
        let outdated = outdated_npcap(1, 85);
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
    fn says_when_you_paused_the_capture() {
        let address = Ipv4Addr::new(10, 0, 0, 2);
        let mut frame = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        frame.snapshot.state = CaptureState::Paused {
            run: Run {
                number: RunNumber::of(3),
                adapter: CaptureAdapter {
                    name: "\\Device\\NPF_{6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}".to_owned(),
                    description: String::new(),
                    network: AddressBlock::new(address, 8).expect("a /8 block"),
                    origin: Origin::Chosen,
                },
            },
            reason: PauseReason::You,
        };
        assert!(frame.render(0).ends_with("Paused by you, run 3\n0 peers\n"));
    }
}
