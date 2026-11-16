use std::time::Duration;

use sniffer_engine::adapter::{CaptureAdapter, ListFailure, Origin, Sharing};
use sniffer_engine::capture::CaptureFailure;
use sniffer_engine::capturing::Snapshot;
use sniffer_engine::check::{
    Check, DeviceFilter, Finding, HidingRule, NoConsole, Players, Servers, UnreadTraffic,
    WrongAdapter,
};
use sniffer_engine::devices::Neighbour;
use sniffer_engine::npcap::{NpcapProblem, NpcapVersion};
use sniffer_engine::watching::DeviceChoice;

use super::capture::{
    DOWNLOAD, NO_HARDWARE_ADDRESS, capture_failure, neighbour_problem, origin, summary, unlisted,
};
use super::general::{ADAPTER_OPTION, JSON_OPTION, counted, duration, shown};
use super::lists::{ip_type, rule_target};
use crate::command::{CommandOption, FOR_FLAG};

pub(crate) const CHECK_USAGE: &str = "sniffer check [--adapter ID] [--for N] [--json]";
pub(crate) const CHECK_OPTIONS: &[CommandOption] = &[
    ADAPTER_OPTION,
    CommandOption::new(
        FOR_FLAG,
        Some("N"),
        None,
        "Also captures this many whole seconds, then checks the console and the peers",
    ),
    JSON_OPTION,
];
pub(crate) const CHECK_EXAMPLES: &[&str] = &[
    "sniffer check",
    "sniffer check --for 30",
    "sniffer check --for 30 --json",
];
pub(crate) const CHECK_SUMMARY: &str = "Checks Npcap, the adapters and console sharing, and with --for N a capture of N seconds, and says what to do about each problem";

const CHECKED: &str = "Checked Npcap, the adapters and console sharing";
const NOTHING_WRONG: &str = "Nothing wrong found.";
const ADD_FOR: &str = "Add --for N to capture N seconds and check the console and the peers too.";
const NO_PLAYERS: &str = "No players show.";
const NOT_CAPTURED: &str = "No capture ran, so the peers weren't checked.";
const START_A_GAME: &str =
    "Start an online game on the console, then run sniffer check --for N again.";
const START_A_GAME_AGAIN: &str =
    "start an online game on the console, then run sniffer check --for N again.";
const HOTSPOT_SETTING: &str =
    "Settings, Network and internet, Mobile hotspot (ms-settings:network-mobilehotspot)";
const SHARING_SETTING: &str = "Network Connections, the adapter with internet, Properties, Sharing";
const NO_CONSOLE_ADAPTER: &str =
    "Windows reports no Mobile Hotspot or Internet Connection Sharing adapter";

struct Problem {
    title: String,
    why: String,
    remedy: String,
}

pub(crate) struct Captured<'snapshot> {
    pub(crate) longest: Duration,
    pub(crate) snapshot: &'snapshot Snapshot,
}

pub(crate) fn check(check: &Check, captured: Option<&Captured<'_>>) -> String {
    let scope = match captured {
        Some(captured) => format!(
            "{CHECKED}, and a capture of {}.",
            duration(captured.longest)
        ),
        None => format!("{CHECKED}."),
    };
    let verdict = match check.findings.len() {
        0 => NOTHING_WRONG.to_owned(),
        count => format!("{} found.", counted(count, "problem", "problems")),
    };
    let players = match captured {
        Some(_) => players_line(check.players),
        None => ADD_FOR.to_owned(),
    };
    let idle = match captured {
        Some(captured) if check.players == Players::NoneShown && check.findings.is_empty() => {
            format!(
                "What the capture kept: {}.\n{START_A_GAME}\n",
                summary(captured.snapshot, captured.snapshot.peer_count)
            )
        }
        Some(_) | None => String::new(),
    };
    let problems: String = check
        .findings
        .iter()
        .enumerate()
        .map(|(position, finding)| numbered(position + 1, &problem(finding)))
        .collect();
    format!("{scope}\n{verdict}\n{players}\n{idle}{problems}")
}

fn players_line(players: Players) -> String {
    match players {
        Players::Shown(1) => "1 peer shows that isn't a known server.".to_owned(),
        Players::Shown(count) => format!("{count} peers show that aren't known servers."),
        Players::NoneShown => NO_PLAYERS.to_owned(),
        Players::NotCaptured => NOT_CAPTURED.to_owned(),
    }
}

pub(crate) fn check_problems(check: &Check) -> Vec<[String; 3]> {
    check
        .findings
        .iter()
        .map(|finding| {
            let Problem { title, why, remedy } = problem(finding);
            [title, why, remedy]
        })
        .collect()
}

fn numbered(number: usize, problem: &Problem) -> String {
    format!(
        "\n{number}. {}\n   {}\n   What to do: {}\n",
        problem.title, problem.why, problem.remedy
    )
}

fn problem(finding: &Finding) -> Problem {
    match finding {
        Finding::Npcap(problem) => npcap(*problem),
        Finding::AdaptersUnlisted(failure) => adapters_unlisted(failure),
        Finding::SharingOff { has_internet } => sharing_off(*has_internet),
        Finding::WrongAdapter(wrong) => wrong_adapter(wrong),
        Finding::AdapterWentAway(adapter) => adapter_went_away(adapter),
        Finding::CaptureFailed(failure) => capture_failed(failure),
        Finding::NoConsoleSeen(none) => no_console(none),
        Finding::UnreadTraffic(unread) => unread_traffic(*unread),
        Finding::DeviceFilter(filter) => device_filter(*filter),
        Finding::EveryPeerHidden(rules) => every_peer_hidden(rules),
        Finding::OnlyServers(servers) => only_servers(servers),
    }
}

fn npcap(problem: NpcapProblem) -> Problem {
    match problem {
        NpcapProblem::Missing => Problem {
            title: "Npcap is missing".to_owned(),
            why: "Sniffer captures through Npcap, and Windows has none.".to_owned(),
            remedy: format!(
                "install it from {DOWNLOAD}, then run Sniffer again. \
                 Npcap's license doesn't let Sniffer install it for you."
            ),
        },
        NpcapProblem::Outdated(version) => Problem {
            title: format!("Npcap {version} is too old"),
            why: format!("Sniffer needs Npcap {} or newer.", NpcapVersion::MINIMUM),
            remedy: format!("install the newest Npcap from {DOWNLOAD} over this one."),
        },
        NpcapProblem::Broken => Problem {
            title: "Npcap is installed, but Sniffer can't load it".to_owned(),
            why: "Its driver service or its library is missing or broken.".to_owned(),
            remedy: format!(
                "run FixInstall.bat in Npcap's folder, or reinstall Npcap from {DOWNLOAD}."
            ),
        },
    }
}

fn adapters_unlisted(failure: &ListFailure) -> Problem {
    let remedy = match failure {
        ListFailure::ConsoleNetmask { .. } => {
            "check the adapter's IPv4 settings in Windows, then run Sniffer again.".to_owned()
        }
        ListFailure::NotLoaded | ListFailure::Npcap(_) => {
            format!("run sniffer check again, and if it stays, reinstall Npcap from {DOWNLOAD}.")
        }
    };
    Problem {
        title: "The network adapters can't be listed".to_owned(),
        why: unlisted(failure),
        remedy,
    }
}

fn sharing_off(has_internet: bool) -> Problem {
    let turn_on = format!(
        "for a console on Wi-Fi, turn on Mobile Hotspot in Windows: {HOTSPOT_SETTING}; \
         for a console on a cable, turn on Internet Connection Sharing in Windows: \
         {SHARING_SETTING}. Sniffer never changes either."
    );
    if has_internet {
        Problem {
            title: "Console sharing is off".to_owned(),
            why: format!(
                "{NO_CONSOLE_ADAPTER}, so Sniffer would capture this PC's own traffic, \
                 never a console's."
            ),
            remedy: turn_on,
        }
    } else {
        Problem {
            title: "Console sharing is off, and this PC has no internet connection".to_owned(),
            why: format!(
                "{NO_CONSOLE_ADAPTER}, and no adapter reaches the internet, \
                 so Sniffer has nothing to capture on."
            ),
            remedy: format!("connect this PC to the internet, then {turn_on}"),
        }
    }
}

fn wrong_adapter(wrong: &WrongAdapter) -> Problem {
    match wrong {
        WrongAdapter::Unknown(id) => Problem {
            title: "The adapter you chose isn't there".to_owned(),
            why: format!("No adapter has the ID {id}."),
            remedy: "run sniffer adapters to see every adapter, then sniffer choose \
                     --adapter ID, or sniffer choose --adapter automatic to go back to Automatic."
                .to_owned(),
        },
        WrongAdapter::NoAddress(id) => Problem {
            title: "The adapter you chose has no IPv4 address".to_owned(),
            why: format!("The adapter {id} has no IPv4 address, so Sniffer can't capture on it."),
            remedy: "pick an adapter with an IPv4 address from sniffer adapters, \
                     or run sniffer choose --adapter automatic."
                .to_owned(),
        },
        WrongAdapter::NotConsole { chosen, console } => Problem {
            title: "The adapter you chose isn't the console's".to_owned(),
            why: format!(
                "You chose {}, but {} is the adapter the console joins, with {}.",
                chosen.name(),
                console.name(),
                origin(console.origin)
            ),
            remedy: format!(
                "run sniffer choose --adapter automatic to capture on the console's adapter, \
                 or sniffer choose --adapter {} to name it.",
                console.id()
            ),
        },
    }
}

fn turn_back_on(origin: Origin) -> String {
    match origin {
        Origin::Console(Sharing::MobileHotspot) => {
            format!("turn Mobile Hotspot back on in Windows: {HOTSPOT_SETTING}")
        }
        Origin::Console(Sharing::InternetConnectionSharing) => {
            format!("turn Internet Connection Sharing back on in Windows: {SHARING_SETTING}")
        }
        Origin::ThisComputer | Origin::Chosen => "reconnect the adapter".to_owned(),
    }
}

fn adapter_went_away(adapter: &CaptureAdapter) -> Problem {
    Problem {
        title: "The adapter went away during the check".to_owned(),
        why: format!(
            "{} stopped being there while Sniffer captured on it, \
             so the peers it shows are incomplete.",
            adapter.name()
        ),
        remedy: format!(
            "{}, then run sniffer check again.",
            turn_back_on(adapter.origin)
        ),
    }
}

fn capture_failed(failure: &CaptureFailure) -> Problem {
    let remedy = match failure {
        CaptureFailure::UnreadableLink(_) => {
            "pick another adapter: run sniffer adapters, then sniffer choose --adapter ID."
        }
        CaptureFailure::Npcap(_)
        | CaptureFailure::Unopened(_)
        | CaptureFailure::Panicked(_)
        | CaptureFailure::PanickedUnsaid
        | CaptureFailure::Vanished
        | CaptureFailure::EndedOnItsOwn => {
            "run sniffer check again, or pick another adapter with sniffer adapters \
             and sniffer choose --adapter ID."
        }
    };
    Problem {
        title: "The capture stopped".to_owned(),
        why: format!("Reason: {}", capture_failure(failure)),
        remedy: remedy.to_owned(),
    }
}

fn device_text(neighbour: &Neighbour) -> String {
    let hardware = DeviceChoice::Device(neighbour.hardware).to_string();
    match &neighbour.maker {
        Some(maker) => format!("{hardware} ({})", shown(&maker.value)),
        None => hardware,
    }
}

fn no_console(none: &NoConsole) -> Problem {
    let adapter = format!("{} ({})", none.adapter.name(), origin(none.adapter.origin));
    let problems = none
        .problems
        .iter()
        .map(|problem| format!(" {}.", neighbour_problem(problem)))
        .collect::<Vec<_>>()
        .concat();
    let (join, join_for_capture) = match none.adapter.origin {
        Origin::Console(Sharing::MobileHotspot) => (
            format!(
                "connect the console to the hotspot's Wi-Fi network, \
                 whose name is under {HOTSPOT_SETTING}"
            ),
            format!(
                "connect the console to the hotspot's Wi-Fi network, \
                 whose name is under {HOTSPOT_SETTING}, and start an online game on it"
            ),
        ),
        Origin::Console(Sharing::InternetConnectionSharing) => (
            "plug the console's cable into the adapter that shares".to_owned(),
            "plug the console's cable into the adapter that shares, \
             and start an online game on the console"
                .to_owned(),
        ),
        Origin::ThisComputer | Origin::Chosen => (
            "make sure the console's traffic passes this adapter".to_owned(),
            "make sure the console's traffic passes this adapter, \
             and start an online game on the console"
                .to_owned(),
        ),
    };
    if !none.has_captured {
        return Problem {
            title: "Windows lists no device on the console's adapter".to_owned(),
            why: format!(
                "Windows names no device on {adapter}, in its neighbour table \
                 or among the Mobile Hotspot's clients.{problems}"
            ),
            remedy: format!("{join}, then run sniffer check again."),
        };
    }
    let connected = if none.connected.is_empty() {
        String::new()
    } else {
        format!(
            " Windows names {}: {}.",
            counted(none.connected.len(), "device", "devices"),
            none.connected
                .iter()
                .map(device_text)
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let before = if none.packets_before_console_sent == 0 {
        String::new()
    } else {
        format!(
            " {} reached the network before any device sent.",
            counted(none.packets_before_console_sent, "packet", "packets")
        )
    };
    Problem {
        title: "No console sent a packet Sniffer keeps".to_owned(),
        why: format!(
            "No device on {adapter} sent a game packet while Sniffer captured.\
             {connected}{before}{problems}"
        ),
        remedy: if none.connected.is_empty() {
            format!("{join_for_capture}, then run sniffer check --for N again.")
        } else {
            START_A_GAME_AGAIN.to_owned()
        },
    }
}

fn unread_traffic(unread: UnreadTraffic) -> Problem {
    let counts: Vec<String> = [
        (unread.teredo, "Teredo packet", "Teredo packets"),
        (unread.ipv6, "IPv6 packet", "IPv6 packets"),
    ]
    .into_iter()
    .filter(|(count, _, _)| *count > 0)
    .map(|(count, singular, plural)| counted(count, singular, plural))
    .collect();
    let remedy = if unread.teredo > 0 {
        "check the console's NAT type in its network settings: Mobile Hotspot and Internet \
         Connection Sharing put the console behind this PC's network address translation, \
         which can make the NAT type stricter, and a stricter type sends the game through \
         a relay or Teredo more often."
    } else {
        "nothing, since Sniffer can't read these peers yet: the count shows the console \
         is talking."
    };
    Problem {
        title: "Sniffer sees traffic it can't turn into a peer".to_owned(),
        why: format!(
            "{} crossed the adapter, and Sniffer can't name a peer for them yet.",
            counts.join(" and ")
        ),
        remedy: remedy.to_owned(),
    }
}

fn device_filter(filter: DeviceFilter) -> Problem {
    let others = if filter.other_packets == 0 {
        String::new()
    } else {
        format!(
            " {} came from other devices, and Sniffer leaves them out.",
            counted(filter.other_packets, "packet", "packets")
        )
    };
    let unreadable = if filter.can_tell_devices_apart {
        String::new()
    } else {
        format!(" {NO_HARDWARE_ADDRESS}")
    };
    Problem {
        title: "You chose to count one device only".to_owned(),
        why: format!(
            "You chose the device {}.{others}{unreadable}",
            DeviceChoice::Device(filter.hardware)
        ),
        remedy: "run sniffer choose --device all to count every device again.".to_owned(),
    }
}

fn every_peer_hidden(rules: &[HidingRule]) -> Problem {
    let total: usize = rules.iter().map(|hiding| hiding.peers).sum();
    let named: Vec<String> = rules
        .iter()
        .map(|hiding| {
            format!(
                "rule {} ({}) hides {}",
                hiding.rule.id.0,
                rule_target(&hiding.rule.target),
                counted(hiding.peers, "peer", "peers")
            )
        })
        .collect();
    let unhide: Vec<String> = rules
        .iter()
        .map(|hiding| {
            format!(
                "sniffer unhide {}",
                hiding.rule.target.entry().replacen(':', " ", 1)
            )
        })
        .collect();
    Problem {
        title: "Your hide rules hide every peer".to_owned(),
        why: format!(
            "Sniffer kept {}, and your rules hide every one: {}.",
            counted(total, "peer", "peers"),
            named.join("; ")
        ),
        remedy: format!(
            "remove the rules you don't want, with {}.",
            unhide.join(" or ")
        ),
    }
}

fn only_servers(servers: &Servers) -> Problem {
    let total: usize = servers.types.iter().map(|(_, count)| count).sum();
    let types: Vec<String> = servers
        .types
        .iter()
        .map(|(named, count)| format!("{count} {}", ip_type(*named)))
        .collect();
    let hidden = if servers.hidden == 0 {
        String::new()
    } else {
        format!(" {} more are hidden by your rules.", servers.hidden)
    };
    Problem {
        title: "Every peer is a server".to_owned(),
        why: format!(
            "{} shown, all servers or relays by type: {}.{hidden}",
            counted(total, "peer", "peers"),
            types.join(", ")
        ),
        remedy: "if the game is peer to peer, a relay carries its players when a direct link \
                 fails, often because of NAT, so check the console's NAT type in its network \
                 settings; a game that runs on servers shows no players at all."
            .to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sniffer_engine::adapter::{CaptureAdapter, Origin, Sharing};
    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::capture::CaptureFailure;
    use sniffer_engine::capturing::Capturing;
    use sniffer_engine::check::{
        Check, DeviceFilter, Finding, HidingRule, NoConsole, Players, Servers, UnreadTraffic,
    };
    use sniffer_engine::devices::{Neighbour, NeighbourProblem, SeenBy};
    use sniffer_engine::hiding::{Rule, RuleId, Target};
    use sniffer_engine::lists::ip_types::IpType;
    use sniffer_engine::message::Message;
    use sniffer_engine::source::{Origin as SourceOrigin, Source, Sourced};
    use sniffer_engine::test_support::clock;

    use super::{Captured, check};

    const HOTSPOT_SETTING: &str =
        "Settings, Network and internet, Mobile hotspot (ms-settings:network-mobilehotspot)";
    const SHARING_SETTING: &str =
        "Network Connections, the adapter with internet, Properties, Sharing";
    const CONSOLE: [u8; 6] = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];

    fn adapter(description: &str, origin: Origin) -> CaptureAdapter {
        CaptureAdapter {
            name: "\\Device\\NPF_{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}".to_owned(),
            description: description.to_owned(),
            network: AddressBlock::try_from("192.168.137.0/24").expect("a block"),
            origin,
        }
    }

    fn only(finding: Finding) -> Check {
        Check {
            findings: vec![finding],
            players: Players::NoneShown,
        }
    }

    fn problem_block(check: &Check) -> String {
        let text = super::check(check, None);
        let (_, block) = text
            .split_once("\n\n")
            .expect("a blank line starts the problems");
        block.to_owned()
    }

    #[test]
    fn counts_many_peers_and_words_a_capture_of_minutes() {
        let snapshot = Capturing::default().snapshot();
        let captured = Captured {
            longest: Duration::from_secs(90),
            snapshot: &snapshot,
        };
        let check = check(
            &Check {
                findings: Vec::new(),
                players: Players::Shown(3),
            },
            Some(&captured),
        );
        assert_eq!(
            check,
            "Checked Npcap, the adapters and console sharing, and a capture of 1 minute 30 seconds.\n\
             Nothing wrong found.\n3 peers show that aren't known servers.\n"
        );
    }

    #[test]
    fn says_what_the_capture_kept_when_no_problem_explains_the_missing_players() {
        let mut snapshot = Capturing::default().snapshot();
        snapshot.packets_before_console_sent = 3;
        snapshot.addresses_before_console_sent = 2;
        let captured = Captured {
            longest: Duration::from_secs(30),
            snapshot: &snapshot,
        };
        let check = check(
            &Check {
                findings: Vec::new(),
                players: Players::NoneShown,
            },
            Some(&captured),
        );
        assert_eq!(
            check,
            "Checked Npcap, the adapters and console sharing, and a capture of 30 seconds.\n\
             Nothing wrong found.\nNo players show.\n\
             What the capture kept: 0 peers, 3 packets from 2 addresses before your console sent to them.\n\
             Start an online game on the console, then run sniffer check --for N again.\n"
        );
    }

    #[test]
    fn says_how_to_bring_back_the_adapter_by_how_it_shared() {
        for (origin, remedy) in [
            (
                Origin::Console(Sharing::MobileHotspot),
                format!("turn Mobile Hotspot back on in Windows: {HOTSPOT_SETTING}"),
            ),
            (
                Origin::Console(Sharing::InternetConnectionSharing),
                format!("turn Internet Connection Sharing back on in Windows: {SHARING_SETTING}"),
            ),
            (Origin::ThisComputer, "reconnect the adapter".to_owned()),
            (Origin::Chosen, "reconnect the adapter".to_owned()),
        ] {
            let went = only(Finding::AdapterWentAway(adapter("Realtek USB GbE", origin)));
            assert_eq!(
                problem_block(&went),
                format!(
                    "1. The adapter went away during the check\n   Realtek USB GbE stopped being \
                     there while Sniffer captured on it, so the peers it shows are incomplete.\n   \
                     What to do: {remedy}, then run sniffer check again.\n"
                )
            );
        }
    }

    #[test]
    fn says_what_to_do_when_the_capture_ends_without_an_unreadable_link() {
        let ended = only(Finding::CaptureFailed(CaptureFailure::EndedOnItsOwn));
        assert_eq!(
            problem_block(&ended),
            "1. The capture stopped\n   Reason: The capture ended on its own\n   What to do: \
             run sniffer check again, or pick another adapter with sniffer adapters \
             and sniffer choose --adapter ID.\n"
        );
    }

    fn no_console(adapter: CaptureAdapter, has_captured: bool) -> NoConsole {
        NoConsole {
            adapter,
            has_captured,
            connected: Vec::new(),
            problems: Vec::new(),
            packets_before_console_sent: 0,
        }
    }

    #[test]
    fn says_how_to_join_each_kind_of_console_adapter() {
        let sharing = adapter(
            "Realtek USB GbE",
            Origin::Console(Sharing::InternetConnectionSharing),
        );
        let chosen = adapter("Realtek USB GbE", Origin::Chosen);
        for (none, why, remedy) in [
            (
                no_console(sharing.clone(), false),
                "Windows names no device on Realtek USB GbE (Internet Connection Sharing), \
                 in its neighbour table or among the Mobile Hotspot's clients.",
                "plug the console's cable into the adapter that shares, \
                 then run sniffer check again.",
            ),
            (
                no_console(sharing, true),
                "No device on Realtek USB GbE (Internet Connection Sharing) sent a game packet \
                 while Sniffer captured.",
                "plug the console's cable into the adapter that shares, and start an online game \
                 on the console, then run sniffer check --for N again.",
            ),
            (
                no_console(chosen, true),
                "No device on Realtek USB GbE (Your choice) sent a game packet while Sniffer \
                 captured.",
                "make sure the console's traffic passes this adapter, and start an online game \
                 on the console, then run sniffer check --for N again.",
            ),
        ] {
            let title = if none.has_captured {
                "No console sent a packet Sniffer keeps"
            } else {
                "Windows lists no device on the console's adapter"
            };
            assert_eq!(
                problem_block(&only(Finding::NoConsoleSeen(none))),
                format!("1. {title}\n   {why}\n   What to do: {remedy}\n")
            );
        }
    }

    #[test]
    fn names_the_devices_and_the_packets_beside_a_console_nobody_saw() {
        let maker = Sourced {
            value: "Nokia Shanghai Bell Co., Ltd.".to_owned(),
            source: Source {
                origin: SourceOrigin::Rdap,
                as_of: clock(),
            },
        };
        let none = NoConsole {
            connected: vec![
                Neighbour {
                    hardware: CONSOLE,
                    addresses: Vec::new(),
                    seen_by: SeenBy::default(),
                    maker: Some(maker),
                },
                Neighbour {
                    hardware: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                    addresses: Vec::new(),
                    seen_by: SeenBy::default(),
                    maker: None,
                },
            ],
            problems: vec![
                NeighbourProblem::Table(Message::new("the table is gone")),
                NeighbourProblem::Hotspot(Message::new("no tethering")),
            ],
            packets_before_console_sent: 5,
            ..no_console(adapter("Realtek USB GbE", Origin::Chosen), true)
        };
        assert_eq!(
            problem_block(&only(Finding::NoConsoleSeen(none))),
            "1. No console sent a packet Sniffer keeps\n   \
             No device on Realtek USB GbE (Your choice) sent a game packet while Sniffer captured. \
             Windows names 2 devices: 28:6F:B9:01:02:03 (Nokia Shanghai Bell Co., Ltd.), \
             02:00:00:00:00:01. 5 packets reached the network before any device sent. \
             Sniffer couldn't read Windows' neighbour table: the table is gone. \
             Sniffer couldn't read the Mobile Hotspot clients: no tethering.\n   \
             What to do: start an online game on the console, then run sniffer check --for N again.\n"
        );
    }

    #[test]
    fn words_unread_traffic_by_its_kind() {
        for (unread, why, remedy) in [
            (
                UnreadTraffic { teredo: 2, ipv6: 0 },
                "2 Teredo packets crossed the adapter, and Sniffer can't name a peer for them yet.",
                "check the console's NAT type in its network settings: Mobile Hotspot and Internet \
                 Connection Sharing put the console behind this PC's network address translation, \
                 which can make the NAT type stricter, and a stricter type sends the game through \
                 a relay or Teredo more often.",
            ),
            (
                UnreadTraffic { teredo: 0, ipv6: 5 },
                "5 IPv6 packets crossed the adapter, and Sniffer can't name a peer for them yet.",
                "nothing, since Sniffer can't read these peers yet: the count shows the console \
                 is talking.",
            ),
        ] {
            assert_eq!(
                problem_block(&only(Finding::UnreadTraffic(unread))),
                format!(
                    "1. Sniffer sees traffic it can't turn into a peer\n   {why}\n   \
                     What to do: {remedy}\n"
                )
            );
        }
    }

    #[test]
    fn words_a_device_filter_by_what_it_left_out() {
        for (filter, why) in [
            (
                DeviceFilter {
                    hardware: CONSOLE,
                    other_packets: 0,
                    can_tell_devices_apart: false,
                },
                "You chose the device 28:6F:B9:01:02:03. This adapter's packets carry no hardware \
                 address, so Sniffer can't tell the devices apart.",
            ),
            (
                DeviceFilter {
                    hardware: CONSOLE,
                    other_packets: 2,
                    can_tell_devices_apart: true,
                },
                "You chose the device 28:6F:B9:01:02:03. 2 packets came from other devices, \
                 and Sniffer leaves them out.",
            ),
        ] {
            assert_eq!(
                problem_block(&only(Finding::DeviceFilter(filter))),
                format!(
                    "1. You chose to count one device only\n   {why}\n   \
                     What to do: run sniffer choose --device all to count every device again.\n"
                )
            );
        }
    }

    #[test]
    fn names_every_rule_that_hides_a_peer_and_how_to_remove_it() {
        let rules = vec![
            HidingRule {
                rule: Rule {
                    id: RuleId(1),
                    target: Target::Type(IpType::Hosting),
                    is_on: true,
                },
                peers: 2,
            },
            HidingRule {
                rule: Rule {
                    id: RuleId(3),
                    target: Target::Block(
                        AddressBlock::try_from("203.0.113.0/24").expect("a block"),
                    ),
                    is_on: true,
                },
                peers: 1,
            },
        ];
        assert_eq!(
            problem_block(&only(Finding::EveryPeerHidden(rules))),
            "1. Your hide rules hide every peer\n   Sniffer kept 3 peers, and your rules hide \
             every one: rule 1 (type Hosting) hides 2 peers; rule 3 (block 203.0.113.0/24) \
             hides 1 peer.\n   What to do: remove the rules you don't want, with \
             sniffer unhide type hosting or sniffer unhide block 203.0.113.0/24.\n"
        );
    }

    #[test]
    fn counts_the_servers_by_type_and_the_peers_a_rule_hides_beside_them() {
        let servers = Servers {
            types: vec![(IpType::GameServer, 2), (IpType::Relay, 1)],
            hidden: 4,
        };
        let block = problem_block(&only(Finding::OnlyServers(servers)));
        assert!(
            block.starts_with(
                "1. Every peer is a server\n   3 peers shown, all servers or relays by type: \
                 2 Game server, 1 Relay. 4 more are hidden by your rules.\n"
            ),
            "{block}"
        );
    }
}
