use std::time::Duration;

use sniffer_engine::adapter::{CaptureAdapter, ListFailure, Origin, Sharing};
use sniffer_engine::capture::Fault;
use sniffer_engine::capturing::Snapshot;
use sniffer_engine::check::{
    Check, DeviceFilter, Finding, HidingRule, NoConsole, Players, Servers, UnreadTraffic,
    WrongAdapter,
};
use sniffer_engine::devices::{DeviceChoice, Neighbour};
use sniffer_engine::npcap::{Defect, Version};
use sniffer_engine::uplink::{Capability, Signal, Tethering};

use super::capture::{
    DOWNLOAD, NO_HARDWARE_ADDRESS, capture_failure, neighbour_problem, origin, summary, unlisted,
};
use super::general::{
    ADAPTER_OPTION, JSON_OPTION, counted, duration, ipv6_packets, packets_text, peers_text, said,
    shown, teredo_packets,
};
use super::lists::{ip_type, rule_target};
use crate::command::{CommandOption, CommandText, FOR_FLAG};

pub(crate) const CHECK_COMMAND: CommandText = CommandText {
    usage: "sniffer check [--adapter ID] [--for N] [--json]",
    summary: "Checks Npcap, the adapters and console sharing, and says what to do about each problem",
    options: &[
        ADAPTER_OPTION,
        CommandOption::new(
            FOR_FLAG,
            Some("N"),
            None,
            "Captures for this many whole seconds, then checks the console and the peers",
        ),
        JSON_OPTION,
    ],
    examples: &[
        "sniffer check",
        "sniffer check --for 30",
        "sniffer check --for 30 --json",
    ],
};
const CHECKED: &str = "Checked Npcap, the adapters and console sharing";
const NOTHING_WRONG: &str = "Nothing wrong found.";
const ADD_FOR: &str = "Add --for N to capture N seconds and check the console and the peers too.";
const NO_PLAYERS: &str = "No players show.";
const NOT_CAPTURED: &str = "No capture ran, so the peers weren't checked.";
const GAME_TAIL: &str = "an online game on the console, then run sniffer check --for N again.";
const HOTSPOT_SETTING: &str =
    "Settings, Network and internet, Mobile hotspot (ms-settings:network-mobilehotspot)";
const SHARING_OFF: &str = "Console sharing is off";
const SHARING_SETTING: &str = "Network Connections, the adapter with internet, Properties, Sharing";
const NO_CONSOLE_ADAPTER: &str =
    "Windows reports no Mobile hotspot or Internet Connection Sharing adapter";

const OWN_TRAFFIC: &str = "so Sniffer would capture this PC's own traffic, never a console's.";
const LOCATION_SETTING: &str =
    "Settings, Privacy & security, Location (ms-settings:privacy-location)";
pub(crate) const SIGNAL_SOURCE: &str = "Windows' Native Wi-Fi API (WlanQueryInterface)";

pub(crate) struct Problem {
    pub(crate) title: String,
    pub(crate) why: String,
    pub(crate) remedy: String,
}

pub(crate) struct Captured<'snapshot> {
    pub(crate) longest: Duration,
    pub(crate) snapshot: &'snapshot Snapshot,
}

struct Blocked {
    reason: String,
    action: String,
}

pub(crate) fn check(check: &Check, captured: Option<&Captured<'_>>) -> String {
    let scope = match captured {
        Some(present_captured) => format!(
            "{CHECKED}, and a capture of {}.",
            duration(present_captured.longest)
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
        Some(present_captured)
            if check.players == Players::NoneShown && check.findings.is_empty() =>
        {
            format!(
                "What the capture kept: {}.\nStart {GAME_TAIL}\n",
                summary(
                    present_captured.snapshot,
                    present_captured.snapshot.peer_count
                )
            )
        }
        Some(_) | None => String::new(),
    };
    let problems: String = check
        .findings
        .iter()
        .enumerate()
        .map(|(position, finding)| numbered(position.saturating_add(1), &check_problem(finding)))
        .collect();
    format!(
        "{scope}\n{verdict}\n{}{players}\n{idle}{problems}",
        signal_line(&check.signal)
    )
}

fn players_line(players: Players) -> String {
    match players {
        Players::Shown(1) => "1 peer shows that isn't a known server.".to_owned(),
        Players::Shown(count) => format!("{count} peers show that aren't known servers."),
        Players::NoneShown => NO_PLAYERS.to_owned(),
        Players::NotCaptured => NOT_CAPTURED.to_owned(),
    }
}

fn numbered(number: usize, problem: &Problem) -> String {
    format!(
        "\n{number}. {}\n   {}\n   What to do: {}\n",
        problem.title, problem.why, problem.remedy
    )
}

pub(crate) fn check_problem(finding: &Finding) -> Problem {
    match finding {
        Finding::Npcap(problem) => npcap(*problem),
        Finding::AdaptersUnlisted(failure) => adapters_unlisted(failure),
        Finding::SharingOff {
            has_internet,
            hotspot,
        } => sharing_off(*has_internet, hotspot),
        Finding::WrongAdapter(wrong) => wrong_adapter(wrong),
        Finding::AdapterWentAway(adapter) => adapter_went_away(adapter),
        Finding::CaptureFailed(failure) => capture_failed(failure),
        Finding::NoConsoleSeen(no_console) => missing_console(no_console),
        Finding::UnreadTraffic(unread) => unread_traffic(*unread),
        Finding::DeviceFilter(filter) => device_filter(*filter),
        Finding::EveryPeerHidden(rules) => every_peer_hidden(rules),
        Finding::OnlyServers(servers) => only_servers(servers),
    }
}

fn npcap(problem: Defect) -> Problem {
    match problem {
        Defect::Missing => Problem {
            title: "Npcap is missing".to_owned(),
            why: "Sniffer captures through Npcap, and Windows has none.".to_owned(),
            remedy: format!(
                "install it from {DOWNLOAD}, then run Sniffer again. \
                 Npcap's license doesn't let Sniffer install it for you."
            ),
        },
        Defect::Outdated(version) => Problem {
            title: format!("Npcap {version} is too old"),
            why: format!("Sniffer needs Npcap {} or newer.", Version::MINIMUM),
            remedy: format!("install the newest Npcap from {DOWNLOAD} over this one."),
        },
        Defect::Broken => Problem {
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
        ListFailure::Npcap(_) => {
            format!("run sniffer check again, and if it stays, reinstall Npcap from {DOWNLOAD}.")
        }
    };
    Problem {
        title: "The network adapters can't be listed".to_owned(),
        why: unlisted(failure),
        remedy,
    }
}

fn sharing_off(has_internet: bool, hotspot: &Tethering) -> Problem {
    let cable = format!(
        "for a console on a cable, turn on Internet Connection Sharing in Windows: \
         {SHARING_SETTING}. Sniffer never changes either."
    );
    let turn_on = format!(
        "for a console on Wi-Fi, turn on Mobile hotspot in Windows: {HOTSPOT_SETTING}; {cable}"
    );
    if !has_internet {
        return Problem {
            title: format!("{SHARING_OFF}, and this PC has no internet connection"),
            why: format!(
                "{NO_CONSOLE_ADAPTER}, and no adapter reaches the internet, \
                 so Sniffer has nothing to capture on."
            ),
            remedy: format!("connect this PC to the internet, then {turn_on}"),
        };
    }
    let why = format!("{NO_CONSOLE_ADAPTER}, {OWN_TRAFFIC}");
    match hotspot {
        Tethering::NoInternet => Problem {
            title: SHARING_OFF.to_owned(),
            why,
            remedy: turn_on,
        },
        Tethering::Unreadable(problem) => Problem {
            title: SHARING_OFF.to_owned(),
            why: format!(
                "{why} Sniffer couldn't read whether Mobile hotspot can start: {}",
                said(problem)
            ),
            remedy: turn_on,
        },
        Tethering::Read {
            capability,
            is_timeout_on,
        } => match blocked(*capability) {
            None => Problem {
                title: SHARING_OFF.to_owned(),
                why: format!(
                    "{why} Windows says Mobile hotspot can start on this PC.{}",
                    timeout(*is_timeout_on)
                ),
                remedy: turn_on,
            },
            Some(Blocked { reason, action }) => Problem {
                title: SHARING_OFF.to_owned(),
                why: format!("{why} Mobile hotspot can't start: {reason}"),
                remedy: format!("{action}; {cable}"),
            },
        },
    }
}

fn timeout(is_timeout_on: bool) -> &'static str {
    if is_timeout_on {
        " Windows' no-connections timeout is on, so Windows turns Mobile hotspot off by itself \
         5 minutes after the last device leaves."
    } else {
        ""
    }
}

fn blocked(capability: Capability) -> Option<Blocked> {
    let open_settings =
        format!("open Mobile hotspot in Windows to see if it says more: {HOTSPOT_SETTING}");
    let (reason, action) = match capability {
        Capability::Enabled => return None,
        Capability::UnknownCause => (
            "Windows says tethering is off and gives no reason.".to_owned(),
            open_settings,
        ),
        Capability::GroupPolicy => (
            "a group policy on this PC turns it off.".to_owned(),
            "ask whoever manages this PC to allow Mobile hotspot".to_owned(),
        ),
        Capability::Hardware => (
            "this PC's hardware limits it.".to_owned(),
            "use a Wi-Fi adapter that can host a hotspot".to_owned(),
        ),
        Capability::Operator => (
            "the mobile network operator turns tethering off for this connection.".to_owned(),
            "ask the operator, or connect this PC to the internet another way".to_owned(),
        ),
        Capability::Sku => (
            "this connection's account services don't support tethering.".to_owned(),
            "connect this PC to the internet another way".to_owned(),
        ),
        Capability::RequiredAppMissing => (
            "an app that tethering needs isn't available on this PC.".to_owned(),
            "install the app tethering needs".to_owned(),
        ),
        Capability::SystemCapability => (
            "Windows blocks Sniffer from using tethering, because Sniffer lacks the device \
             capability Windows asks for."
                .to_owned(),
            format!("turn Mobile hotspot on yourself in Windows: {HOTSPOT_SETTING}"),
        ),
        Capability::Unlisted(value) => (
            format!(
                "Windows reports the tethering capability {value}, \
                 which this version of Sniffer doesn't know."
            ),
            open_settings,
        ),
    };
    Some(Blocked { reason, action })
}

pub(crate) fn signal_percent(signal: &Signal) -> Option<u8> {
    match signal {
        Signal::Percent(percent) => Some(*percent),
        Signal::Absent | Signal::NeedsLocation | Signal::Unreadable(_) => None,
    }
}

pub(crate) fn signal_problem(signal: &Signal) -> Option<String> {
    match signal {
        Signal::Absent | Signal::Percent(_) => None,
        Signal::NeedsLocation => Some(format!(
            "Windows won't give the signal while location access is off: {LOCATION_SETTING}"
        )),
        Signal::Unreadable(problem) => Some(format!(
            "Sniffer couldn't read the signal: {}",
            said(problem)
        )),
    }
}

fn signal_line(signal: &Signal) -> String {
    match (signal_percent(signal), signal_problem(signal)) {
        (Some(percent), _) => format!(
            "Wi-Fi signal: {percent}%, the signal quality of the adapter that reaches the \
             internet, from {SIGNAL_SOURCE}.\n"
        ),
        (None, Some(problem)) => format!("Wi-Fi signal: {problem}\n"),
        (None, None) => String::new(),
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
            format!("turn Mobile hotspot back on in Windows: {HOTSPOT_SETTING}")
        }
        Origin::Console(Sharing::InternetConnectionSharing) => {
            format!("turn Internet Connection Sharing back on in Windows: {SHARING_SETTING}")
        }
        Origin::Console(Sharing::Forwarding) | Origin::ThisComputer | Origin::Chosen => {
            "reconnect the adapter".to_owned()
        }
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

fn capture_failed(failure: &Fault) -> Problem {
    let remedy = match failure {
        Fault::UnreadableLink(_) => {
            "pick another adapter: run sniffer adapters, then sniffer choose --adapter ID."
        }
        Fault::Npcap(_)
        | Fault::Unopened(_)
        | Fault::Panicked(_)
        | Fault::PanickedUnsaid
        | Fault::Vanished
        | Fault::EndedOnItsOwn => {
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

fn missing_console(no_console: &NoConsole) -> Problem {
    let adapter = format!(
        "{} ({})",
        no_console.adapter.name(),
        origin(no_console.adapter.origin)
    );
    let problems = no_console
        .problems
        .iter()
        .map(|problem| format!(" {}.", neighbour_problem(problem)))
        .collect::<Vec<_>>()
        .concat();
    let (join, place) = join_phrases(no_console.adapter.origin);
    if !no_console.has_captured {
        return Problem {
            title: "Windows lists no device on the console's adapter".to_owned(),
            why: format!(
                "Windows names no device on {adapter}, in its neighbour table \
                 or among the Mobile hotspot's clients.{problems}"
            ),
            remedy: format!("{join}, then run sniffer check again."),
        };
    }
    let connected = connected_clause(no_console);
    let before = before_clause(no_console);
    Problem {
        title: "No console sent a packet Sniffer keeps".to_owned(),
        why: format!(
            "No device on {adapter} sent a game packet while Sniffer captured.\
             {connected}{before}{problems}"
        ),
        remedy: if no_console.connected.is_empty() {
            format!(
                "{join}, and start an online game on {place}, then run sniffer check --for N again."
            )
        } else {
            format!("start {GAME_TAIL}")
        },
    }
}

fn join_phrases(origin: Origin) -> (String, &'static str) {
    match origin {
        Origin::Console(Sharing::MobileHotspot) => (
            format!(
                "connect the console to the hotspot's Wi-Fi network, \
                 whose name is under {HOTSPOT_SETTING}"
            ),
            "it",
        ),
        Origin::Console(Sharing::InternetConnectionSharing | Sharing::Forwarding) => (
            "plug the console's cable into the adapter that shares".to_owned(),
            "the console",
        ),
        Origin::ThisComputer | Origin::Chosen => (
            "make sure the console's traffic passes this adapter".to_owned(),
            "the console",
        ),
    }
}

fn connected_clause(no_console: &NoConsole) -> String {
    if no_console.connected.is_empty() {
        return String::new();
    }
    format!(
        " Windows names {}: {}.",
        counted(no_console.connected.len(), "device", "devices"),
        no_console
            .connected
            .iter()
            .map(device_text)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn before_clause(no_console: &NoConsole) -> String {
    if no_console.packets_before_console_sent == 0 {
        return String::new();
    }
    format!(
        " {} came from internet addresses no device had sent to yet.",
        packets_text(no_console.packets_before_console_sent)
    )
}

fn unread_traffic(unread: UnreadTraffic) -> Problem {
    let counts: Vec<String> = [
        (unread.teredo > 0).then(|| teredo_packets(unread.teredo)),
        (unread.ipv6 > 0).then(|| ipv6_packets(unread.ipv6)),
    ]
    .into_iter()
    .flatten()
    .collect();
    let remedy = if unread.teredo > 0 {
        "check the console's NAT type in its network settings: Mobile hotspot and Internet \
         Connection Sharing put the console behind this PC's network address translation, \
         which can make the NAT type stricter, and a stricter type sends the game through \
         a relay or Teredo more often."
    } else {
        "nothing because Sniffer can't read these peers yet: the count shows the console \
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
            packets_text(filter.other_packets)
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
                peers_text(hiding.peers)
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
            peers_text(total),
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
            peers_text(total),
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
    use sniffer_engine::block::Subnet;
    use sniffer_engine::capture::Fault;
    use sniffer_engine::capturing::Capturing;
    use sniffer_engine::check::{
        Check, DeviceFilter, Finding, HidingRule, NoConsole, Players, Servers, UnreadTraffic,
    };
    use sniffer_engine::devices::{Neighbour, NeighbourProblem, SeenBy};
    use sniffer_engine::hiding::{Rule, RuleId, Target};
    use sniffer_engine::lists::ip_types::IpType;
    use sniffer_engine::message::Message;
    use sniffer_engine::source::{Origin as SourceOrigin, Source, Sourced};
    use sniffer_engine::testing::clock;
    use sniffer_engine::uplink::{Capability, Signal, Tethering};

    use super::{Captured, check, signal_percent, signal_problem};

    const HOTSPOT_SETTING: &str =
        "Settings, Network and internet, Mobile hotspot (ms-settings:network-mobilehotspot)";
    const SHARING_SETTING: &str =
        "Network Connections, the adapter with internet, Properties, Sharing";
    const CONSOLE: [u8; 6] = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];

    fn adapter(description: &str, origin: Origin) -> CaptureAdapter {
        CaptureAdapter {
            name: "\\Device\\NPF_{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}".to_owned(),
            description: description.to_owned(),
            network: Subnet::try_from("192.168.137.0/24").expect("a block"),
            origin,
        }
    }

    fn only(finding: Finding) -> Check {
        Check {
            findings: vec![finding],
            players: Players::NoneShown,
            signal: Signal::Absent,
        }
    }

    fn problem_block(check: &Check) -> String {
        let text = super::check(check, None);
        let (_, block) = text
            .split_once("\n\n")
            .expect("a blank line starts the problems");
        block.to_owned()
    }

    fn sharing_off(hotspot: Tethering) -> String {
        problem_block(&only(Finding::SharingOff {
            has_internet: true,
            hotspot,
        }))
    }

    fn off_why() -> String {
        "Windows reports no Mobile hotspot or Internet Connection Sharing adapter, \
         so Sniffer would capture this PC's own traffic, never a console's."
            .to_owned()
    }

    fn cable() -> String {
        format!(
            "for a console on a cable, turn on Internet Connection Sharing in Windows: \
             {SHARING_SETTING}. Sniffer never changes either."
        )
    }

    #[test]
    fn says_why_mobile_hotspot_can_not_start_for_each_capability_windows_names() {
        let open_settings =
            format!("open Mobile hotspot in Windows to see if it says more: {HOTSPOT_SETTING}");
        for (capability, reason, action) in [
            (
                Capability::GroupPolicy,
                "a group policy on this PC turns it off.".to_owned(),
                "ask whoever manages this PC to allow Mobile hotspot".to_owned(),
            ),
            (
                Capability::Hardware,
                "this PC's hardware limits it.".to_owned(),
                "use a Wi-Fi adapter that can host a hotspot".to_owned(),
            ),
            (
                Capability::Operator,
                "the mobile network operator turns tethering off for this connection.".to_owned(),
                "ask the operator, or connect this PC to the internet another way".to_owned(),
            ),
            (
                Capability::Sku,
                "this connection's account services don't support tethering.".to_owned(),
                "connect this PC to the internet another way".to_owned(),
            ),
            (
                Capability::RequiredAppMissing,
                "an app that tethering needs isn't available on this PC.".to_owned(),
                "install the app tethering needs".to_owned(),
            ),
            (
                Capability::UnknownCause,
                "Windows says tethering is off and gives no reason.".to_owned(),
                open_settings.clone(),
            ),
            (
                Capability::SystemCapability,
                "Windows blocks Sniffer from using tethering, because Sniffer lacks the device \
                 capability Windows asks for."
                    .to_owned(),
                format!("turn Mobile hotspot on yourself in Windows: {HOTSPOT_SETTING}"),
            ),
            (
                Capability::Unlisted(9),
                "Windows reports the tethering capability 9, \
                 which this version of Sniffer doesn't know."
                    .to_owned(),
                open_settings,
            ),
        ] {
            assert_eq!(
                sharing_off(Tethering::Read {
                    capability,
                    is_timeout_on: true
                }),
                format!(
                    "1. Console sharing is off\n   {} Mobile hotspot can't start: {reason}\n   \
                     What to do: {action}; {}\n",
                    off_why(),
                    cable()
                ),
                "{capability:?}"
            );
        }
    }

    #[test]
    fn says_when_mobile_hotspot_can_start_and_whether_windows_turns_it_off_by_itself() {
        for (is_timeout_on, timeout) in [
            (false, ""),
            (
                true,
                " Windows' no-connections timeout is on, so Windows turns Mobile hotspot off by \
                 itself 5 minutes after the last device leaves.",
            ),
        ] {
            assert_eq!(
                sharing_off(Tethering::Read {
                    capability: Capability::Enabled,
                    is_timeout_on
                }),
                format!(
                    "1. Console sharing is off\n   {} Windows says Mobile hotspot can start on \
                     this PC.{timeout}\n   What to do: for a console on Wi-Fi, turn on Mobile \
                     hotspot in Windows: {HOTSPOT_SETTING}; {}\n",
                    off_why(),
                    cable()
                )
            );
        }
    }

    #[test]
    fn says_when_sniffer_could_not_read_whether_mobile_hotspot_can_start() {
        assert_eq!(
            sharing_off(Tethering::Unreadable(Message::new("no tethering"))),
            format!(
                "1. Console sharing is off\n   {} Sniffer couldn't read whether Mobile hotspot \
                 can start: no tethering\n   What to do: for a console on Wi-Fi, turn on Mobile \
                 hotspot in Windows: {HOTSPOT_SETTING}; {}\n",
                off_why(),
                cable()
            )
        );
    }

    #[test]
    fn words_the_wi_fi_signal_as_a_percentage_with_its_source_or_says_why_there_is_none() {
        let line = |signal: Signal| {
            check(
                &Check {
                    findings: Vec::new(),
                    players: Players::NotCaptured,
                    signal,
                },
                None,
            )
        };
        let head = "Checked Npcap, the adapters and console sharing.\nNothing wrong found.\n";
        let tail = "Add --for N to capture N seconds and check the console and the peers too.\n";
        for (signal, wording) in [
            (Signal::Absent, String::new()),
            (
                Signal::Percent(72),
                "Wi-Fi signal: 72%, the signal quality of the adapter that reaches the internet, \
                 from Windows' Native Wi-Fi API (WlanQueryInterface).\n"
                    .to_owned(),
            ),
            (
                Signal::NeedsLocation,
                "Wi-Fi signal: Windows won't give the signal while location access is off: \
                 Settings, Privacy & security, Location (ms-settings:privacy-location)\n"
                    .to_owned(),
            ),
            (
                Signal::Unreadable(Message::new("not ready")),
                "Wi-Fi signal: Sniffer couldn't read the signal: not ready\n".to_owned(),
            ),
        ] {
            assert_eq!(line(signal), format!("{head}{wording}{tail}"));
        }
    }

    #[test]
    fn splits_the_signal_into_its_percentage_and_its_problem() {
        assert_eq!(signal_percent(&Signal::Percent(5)), Some(5));
        assert_eq!(signal_percent(&Signal::NeedsLocation), None);
        assert_eq!(signal_problem(&Signal::Percent(5)), None);
        assert_eq!(signal_problem(&Signal::Absent), None);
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
                signal: Signal::Absent,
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
                signal: Signal::Absent,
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
                format!("turn Mobile hotspot back on in Windows: {HOTSPOT_SETTING}"),
            ),
            (
                Origin::Console(Sharing::InternetConnectionSharing),
                format!("turn Internet Connection Sharing back on in Windows: {SHARING_SETTING}"),
            ),
            (
                Origin::Console(Sharing::Forwarding),
                "reconnect the adapter".to_owned(),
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
        let ended = only(Finding::CaptureFailed(Fault::EndedOnItsOwn));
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
                 in its neighbour table or among the Mobile hotspot's clients.",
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
                no_console(
                    adapter("Realtek USB GbE", Origin::Console(Sharing::Forwarding)),
                    true,
                ),
                "No device on Realtek USB GbE (IP forwarding) sent a game packet \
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
             02:00:00:00:00:01. 5 packets came from internet addresses no device had sent to yet. \
             Sniffer couldn't read Windows' neighbour table: the table is gone. \
             Sniffer couldn't read the Mobile hotspot clients: no tethering.\n   \
             What to do: start an online game on the console, then run sniffer check --for N again.\n"
        );
    }

    #[test]
    fn words_unread_traffic_by_its_kind() {
        for (unread, why, remedy) in [
            (
                UnreadTraffic { teredo: 2, ipv6: 0 },
                "2 Teredo packets crossed the adapter, and Sniffer can't name a peer for them yet.",
                "check the console's NAT type in its network settings: Mobile hotspot and Internet \
                 Connection Sharing put the console behind this PC's network address translation, \
                 which can make the NAT type stricter, and a stricter type sends the game through \
                 a relay or Teredo more often.",
            ),
            (
                UnreadTraffic { teredo: 0, ipv6: 5 },
                "5 IPv6 packets crossed the adapter, and Sniffer can't name a peer for them yet.",
                "nothing because Sniffer can't read these peers yet: the count shows the console \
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
                    target: Target::Block(Subnet::try_from("203.0.113.0/24").expect("a block")),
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
