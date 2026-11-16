use sniffer_engine::adapter::{Absence, Adapter, CaptureAdapter, ListFailure, Origin};
use sniffer_engine::capturing::{CaptureState, Snapshot, Source};
use sniffer_engine::line::LineState;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::npcap::{CaptureAccess, NpcapProblem, NpcapVersion};

use crate::json::Json;
use crate::table;
use crate::wording;

pub(crate) fn capture(snapshot: &Snapshot, peers: usize) -> String {
    table::text(&capture_lines(snapshot, peers))
}

pub(crate) fn capture_lines(snapshot: &Snapshot, peers: usize) -> Vec<String> {
    let npcap = match snapshot.npcap {
        None => return vec![wording::CHECKING_NPCAP.to_owned()],
        Some(Err(problem)) => return vec![wording::npcap_problem(problem)],
        Some(Ok(npcap)) => npcap,
    };
    let mut lines = vec![wording::npcap(npcap)];
    match adapter(snapshot) {
        Ok(adapter) => {
            lines.push(wording::adapter(adapter));
            if snapshot.mirroring == Mirroring::On {
                lines.push(wording::MIRRORING_ON.to_owned());
            }
            if adapter.origin == Origin::ThisComputer && snapshot.offer.is_none() {
                lines.push(wording::THIS_COMPUTER.to_owned());
            }
        }
        Err(missing) => lines.push(missing.wording()),
    }
    if let Some(console) = &snapshot.offer {
        lines.push(wording::offer(console));
    }
    if let Some(cause) = &snapshot.address_watch_failure {
        lines.push(wording::address_watch_failure(cause));
    }
    if !snapshot.is_following_adapters {
        lines.push(wording::NOT_FOLLOWING.to_owned());
    }
    if let Some(process) = &snapshot.process_choice {
        let is_this_computer =
            adapter(snapshot).is_ok_and(|adapter| adapter.origin == Origin::ThisComputer);
        lines.push(wording::watching_process(process, is_this_computer));
    }
    if let Some(failure) = &snapshot.process_failure {
        lines.push(wording::process_failure(failure));
    }
    lines.push(wording::capture_state(
        &snapshot.state,
        snapshot.process_choice.as_ref(),
    ));
    lines.push(wording::summary(snapshot, peers));
    lines
}

enum MissingAdapter<'snapshot> {
    Absent(&'snapshot Absence),
    Unlisted(&'snapshot ListFailure),
    Unchecked,
}

impl MissingAdapter<'_> {
    fn wording(&self) -> String {
        match self {
            Self::Absent(absence) => wording::absence(absence),
            Self::Unlisted(reason) => wording::unlisted(reason),
            Self::Unchecked => wording::LISTING_ADAPTERS.to_owned(),
        }
    }
}

fn adapter(snapshot: &Snapshot) -> Result<&CaptureAdapter, MissingAdapter<'_>> {
    if let Some(run) = snapshot.state.run() {
        return Ok(&run.adapter);
    }
    match &snapshot.source {
        Source::Found(adapter) => Ok(adapter),
        Source::Absent(absence) => Err(MissingAdapter::Absent(absence)),
        Source::Unlisted(reason) => Err(MissingAdapter::Unlisted(reason)),
        Source::Unchecked => Err(MissingAdapter::Unchecked),
    }
}

pub(crate) fn line_json(line: &LineState) -> Json {
    Json::Object(vec![
        ("target", Json::address(line.target)),
        ("sent", Json::count(line.sent)),
        ("lost", Json::count(line.lost)),
        (
            "delay",
            Json::optional(line.delay, |delay| Json::Seconds(delay.last)),
        ),
        ("jitter", Json::optional(line.jitter, Json::Seconds)),
    ])
}

struct NpcapStatus {
    name: &'static str,
    version: Option<NpcapVersion>,
    access: Option<CaptureAccess>,
}

impl NpcapStatus {
    const fn named(name: &'static str) -> Self {
        Self {
            name,
            version: None,
            access: None,
        }
    }
}

pub(crate) fn capture_json(snapshot: &Snapshot, peers: usize) -> Json {
    let npcap = match snapshot.npcap {
        None => NpcapStatus::named("checking"),
        Some(Ok(npcap)) => NpcapStatus {
            name: "ready",
            version: Some(npcap.version),
            access: Some(npcap.access),
        },
        Some(Err(NpcapProblem::Missing)) => NpcapStatus::named("missing"),
        Some(Err(NpcapProblem::Broken)) => NpcapStatus::named("broken"),
        Some(Err(NpcapProblem::Outdated(version))) => NpcapStatus {
            name: "outdated",
            version: Some(version),
            access: None,
        },
    };
    let state = match snapshot.state {
        CaptureState::Stopped => "stopped",
        CaptureState::Capturing { .. } => "capturing",
        CaptureState::Paused { .. } => "paused",
        CaptureState::Failed { .. } => "failed",
    };
    Json::Object(vec![
        ("npcap", Json::text(npcap.name)),
        (
            "npcap_version",
            Json::optional(npcap.version, |version| Json::text(version.to_string())),
        ),
        (
            "npcap_access",
            Json::optional(npcap.access, |access| {
                Json::text(match access {
                    CaptureAccess::StandardUser => "standard_user",
                    CaptureAccess::Administrators => "administrators",
                })
            }),
        ),
        (
            "adapter",
            Json::optional(adapter(snapshot).ok(), capture_adapter_json),
        ),
        ("mirroring", Json::text(snapshot.mirroring.to_string())),
        ("device", Json::text(snapshot.device_choice.to_string())),
        (
            "process",
            Json::optional(snapshot.process_choice.as_ref(), |process| {
                Json::text(process.as_str())
            }),
        ),
        ("state", Json::text(state)),
        ("peers", Json::count(peers)),
        ("other_devices", Json::count(snapshot.other_devices)),
        ("other_processes", Json::count(snapshot.other_processes)),
        (
            "packets_before_console_sent",
            Json::count(snapshot.packets_before_console_sent),
        ),
        (
            "addresses_before_console_sent",
            Json::count(snapshot.addresses_before_console_sent),
        ),
        ("left_out", Json::count(snapshot.left_out)),
        ("unread_ipv6", Json::count(snapshot.unread_ipv6)),
        ("unread_teredo", Json::count(snapshot.unread_teredo)),
        (
            "lines",
            Json::list(capture_lines(snapshot, peers), Json::text),
        ),
    ])
}

fn capture_adapter_json(adapter: &CaptureAdapter) -> Json {
    Json::Object(vec![
        ("id", Json::text(adapter.id().to_string())),
        ("name", Json::text(adapter.name())),
        ("network", Json::text(adapter.network.to_string())),
        ("origin", Json::text(adapter.origin.word())),
    ])
}

pub(crate) fn adapters_json(
    listed: &[Adapter],
    automatic: Option<&CaptureAdapter>,
    snapshot: &Snapshot,
) -> Json {
    Json::Object(vec![
        (
            "adapters",
            Json::list(listed, |adapter| {
                Json::Object(vec![
                    ("id", Json::text(adapter.id().to_string())),
                    ("name", Json::text(adapter.name())),
                    (
                        "addresses",
                        Json::list(&adapter.addresses, |address| {
                            Json::text(address.to_string())
                        }),
                    ),
                    (
                        "is_automatic",
                        Json::Flag(automatic.is_some_and(|pick| pick.name == adapter.name)),
                    ),
                ])
            }),
        ),
        ("automatic", Json::optional(automatic, capture_adapter_json)),
        ("capture", capture_json(snapshot, snapshot.peer_count)),
    ])
}

pub(crate) fn adapters(listed: &[Adapter], automatic: Option<&CaptureAdapter>) -> String {
    let rows = listed.iter().map(|adapter| {
        vec![
            adapter.id().to_string(),
            adapter.name(),
            adapter.addresses_text(),
            automatic
                .filter(|pick| pick.name == adapter.name)
                .map_or_default(|pick| wording::origin(pick.origin).to_owned()),
        ]
    });
    let mut lines = if listed.is_empty() {
        vec![wording::NO_ADAPTER_LISTED.to_owned()]
    } else {
        table::headed(&wording::ADAPTER_HEADINGS, rows)
    };
    if automatic.is_none() {
        lines.push(wording::no_automatic_adapter());
    }
    table::text(&lines)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use sniffer_engine::adapter::Absence;
    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::capturing::{CaptureState, PauseReason, Run, RunNumber, Snapshot, Source};
    use sniffer_engine::message::Message;
    use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use sniffer_engine::peers::PEER_LIMIT;
    use sniffer_engine::processes::ProcessName;
    use sniffer_engine::test_support::outdated_npcap;

    use sniffer_engine::adapter::{CaptureAdapter, Origin};
    use sniffer_engine::mirroring::Mirroring;

    use super::capture;

    const ADMINISTRATORS: Npcap = Npcap {
        version: NpcapVersion::MINIMUM,
        access: CaptureAccess::Administrators,
    };

    fn stopped(npcap: Option<Result<Npcap, NpcapProblem>>, source: Source) -> Snapshot {
        Snapshot {
            npcap,
            source,
            is_following_adapters: true,
            address_watch_failure: None,
            offer: None,
            state: CaptureState::Stopped,
            peer_count: 0,
            device_choice: sniffer_engine::watching::DeviceChoice::AllDevices,
            mirroring: sniffer_engine::mirroring::Mirroring::Off,
            other_devices: 0,
            can_tell_devices_apart: true,
            packets_before_console_sent: 0,
            addresses_before_console_sent: 0,
            left_out: 0,
            unread_ipv6: 0,
            unread_teredo: 0,
            choice: sniffer_engine::adapter::Choice::Automatic,
            start_refusal: None,
            process_choice: None,
            other_processes: 0,
            process_failure: None,
        }
    }

    #[test]
    fn says_when_the_peer_table_is_full_and_how_many_packets_it_left_out() {
        let mut snapshot = stopped(
            Some(Ok(Npcap {
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })),
            Source::Unchecked,
        );
        snapshot.packets_before_console_sent = 7;
        snapshot.addresses_before_console_sent = 2;
        snapshot.left_out = 3;
        let text = capture(&snapshot, PEER_LIMIT);
        assert_eq!(
            text.lines().find(|line| line.starts_with("20000 peers")),
            Some(
                "20000 peers, the most Sniffer keeps, 7 packets from 2 addresses before your console sent to them, 3 packets to new addresses left out"
            )
        );
        snapshot.left_out = 1;
        assert!(capture(&snapshot, PEER_LIMIT).contains(", 1 packet to a new address left out\n"));
    }

    #[test]
    fn names_the_cause_of_a_failed_address_watch() {
        let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        assert!(!capture(&snapshot, 0).contains("Following address changes failed"));
        snapshot.address_watch_failure = Some(sniffer_engine::service::Cause::Said(
            sniffer_engine::message::Message::new("an address change that panics"),
        ));
        assert!(capture(&snapshot, 0).contains(
            "Following address changes failed: an address change that panics. Sniffer keeps capturing.\n"
        ));
        snapshot.address_watch_failure = Some(sniffer_engine::service::Cause::Unsaid);
        assert!(capture(&snapshot, 0).contains(
            "Following address changes failed: it didn't say why. Sniffer keeps capturing.\n"
        ));
    }

    #[test]
    fn says_how_many_packets_came_from_how_many_addresses_before_the_console_sent() {
        let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        snapshot.packets_before_console_sent = 7;
        snapshot.addresses_before_console_sent = 2;
        assert!(
            capture(&snapshot, 0)
                .contains(", 7 packets from 2 addresses before your console sent to them\n")
        );
        snapshot.packets_before_console_sent = 1;
        snapshot.addresses_before_console_sent = 1;
        assert!(
            capture(&snapshot, 0)
                .contains(", 1 packet from 1 address before your console sent to it\n")
        );
        snapshot.packets_before_console_sent = 0;
        snapshot.addresses_before_console_sent = 0;
        assert!(!capture(&snapshot, 0).contains("before your console sent"));
    }

    #[test]
    fn says_how_many_packets_came_from_other_devices_only_when_there_are_some() {
        let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        snapshot.other_devices = 1_204;
        assert!(capture(&snapshot, 0).contains(", 1,204 packets from other devices left out\n"));
        snapshot.other_devices = 1;
        assert!(capture(&snapshot, 0).contains(", 1 packet from other devices left out\n"));
        snapshot.other_devices = 0;
        assert!(!capture(&snapshot, 0).contains("from other devices left out"));
    }

    #[test]
    fn says_how_many_packets_it_cannot_read_only_when_there_are_some() {
        let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        snapshot.unread_ipv6 = 1;
        snapshot.unread_teredo = 120;
        let text = capture(&snapshot, 0);
        assert!(
            text.contains(
                "\n0 peers, 1 IPv6 packet Sniffer can't read yet, \
                 120 Teredo packets Sniffer can't read yet\n"
            ),
            "{text}"
        );
        snapshot.unread_ipv6 = 120;
        snapshot.unread_teredo = 0;
        let later_text = capture(&snapshot, 0);
        assert!(
            later_text.contains("\n0 peers, 120 IPv6 packets Sniffer can't read yet\n"),
            "{later_text}"
        );
    }

    #[test]
    fn says_to_update_an_old_npcap() {
        let outdated = outdated_npcap(1, 85);
        assert_eq!(
            capture(&stopped(Some(outdated), Source::Unchecked), 0),
            "Npcap 1.85 is too old. Sniffer needs Npcap 1.86 or newer, so install the newest Npcap from https://npcap.com/#download over this one.\n"
        );
    }

    #[test]
    fn points_to_the_repair_of_a_broken_npcap() {
        assert_eq!(
            capture(
                &stopped(Some(Err(NpcapProblem::Broken)), Source::Unchecked),
                0
            ),
            "Npcap is installed, but Sniffer can't load it. Repair it with FixInstall.bat in Npcap's folder, or reinstall it from https://npcap.com/#download.\n"
        );
    }

    #[test]
    fn says_each_capture_start_asks_for_administrator_approval() {
        let snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Absent(Absence::NoAdapter));
        assert!(
            capture(&snapshot, 0)
                .starts_with("Npcap 1.86, each capture start asks for administrator approval\n")
        );
    }

    #[test]
    fn says_what_it_is_still_checking() {
        assert_eq!(
            capture(&stopped(None, Source::Unchecked), 0),
            "Sniffer is checking Npcap.\n"
        );
        assert_eq!(
            capture(&stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked), 0),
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
        let snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Found(adapter));
        assert!(capture(&snapshot, 0).ends_with(
            "Adapter: {6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}, Your choice, 10.0.0.0/8\nStopped\n0 peers\n"
        ));
    }

    #[test]
    fn says_mirroring_is_on_only_when_it_is() {
        let address = Ipv4Addr::new(10, 0, 0, 2);
        let adapter = CaptureAdapter {
            name: "\\Device\\NPF_{6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}".to_owned(),
            description: String::new(),
            network: AddressBlock::new(address, 8).expect("a /8 block"),
            origin: Origin::Chosen,
        };
        let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Found(adapter));
        assert!(!capture(&snapshot, 0).contains("Mirroring"));
        snapshot.mirroring = Mirroring::On;
        assert!(capture(&snapshot, 0).ends_with(
            "Adapter: {6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}, Your choice, 10.0.0.0/8\nMirroring: on, so the adapter hears the devices a switch mirrors to it, not only this PC.\nStopped\n0 peers\n"
        ));
    }

    #[test]
    fn says_when_you_paused_the_capture() {
        let address = Ipv4Addr::new(10, 0, 0, 2);
        let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        snapshot.state = CaptureState::Paused {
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
        assert!(capture(&snapshot, 0).ends_with("Paused by you, run 3\n0 peers\n"));
    }

    fn run_on(origin: Origin) -> Run {
        let address = Ipv4Addr::new(192, 168, 1, 17);
        Run {
            number: RunNumber::of(2),
            adapter: CaptureAdapter {
                name: "\\Device\\NPF_{6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}".to_owned(),
                description: "Wi-Fi".to_owned(),
                network: AddressBlock::new(address, 24).expect("a /24 block"),
                origin,
            },
        }
    }

    #[test]
    fn says_which_process_it_waits_for_what_it_left_out_and_why_it_cannot_read_processes() {
        let mut snapshot = stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked);
        snapshot.process_choice = ProcessName::new("cs2.exe");
        snapshot.other_processes = 1_200;
        snapshot.process_failure = Some(Message::new("Access is denied."));
        snapshot.state = CaptureState::Paused {
            run: run_on(Origin::ThisComputer),
            reason: PauseReason::Process,
        };
        assert!(capture(&snapshot, 0).ends_with(
            "Watching only cs2.exe's traffic\n\
             Sniffer couldn't read which process owns each port: Access is denied.\n\
             Paused, run 2: cs2.exe isn't running, and Sniffer goes on when it starts\n\
             0 peers, 1,200 packets from other processes left out\n"
        ));
        snapshot.process_failure = None;
        snapshot.state = CaptureState::Capturing {
            run: run_on(Origin::Chosen),
            statistics: None,
        };
        assert!(capture(&snapshot, 0).ends_with(
            "Only this PC's own traffic names a process, so Sniffer counts every packet here, not only cs2.exe's\n\
             Capturing, run 2\n0 peers, 1,200 packets from other processes left out\n"
        ));
        snapshot.process_choice = None;
        snapshot.state = CaptureState::Paused {
            run: run_on(Origin::ThisComputer),
            reason: PauseReason::Process,
        };
        assert!(capture(&snapshot, 0).contains("Paused, run 2: the process isn't running\n"));
    }
}
