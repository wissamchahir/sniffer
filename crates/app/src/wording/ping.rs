use std::net::IpAddr;
use std::time::Duration;

use sniffer_engine::line::{Reply, Unreachable};
use sniffer_engine::ping::{Request, Tally};

use super::general::{JSON_LINES_OPTION, MICROSECONDS_PER_MILLISECOND, counted};
use crate::command::{COUNT_FLAG, CommandOption, CommandText, PEER_FLAG, TIMEOUT_FLAG};
use crate::table;

pub(crate) const PING_COMMAND: CommandText = CommandText {
    usage: "sniffer ping (ADDRESS | --peer ADDRESS) [--count N] [--timeout MILLISECONDS] [--json]",
    summary: "Sends ICMP echoes to an IPv4 or IPv6 address, or to a peer in your history, one a second, and prints each answer and the times",
    options: &[
        CommandOption::new(
            PEER_FLAG,
            Some("ADDRESS"),
            None,
            "Pings a peer in your history by its address, and refuses an address that is not in it",
        ),
        COUNT_OPTION,
        TIMEOUT_OPTION,
        JSON_LINES_OPTION,
    ],
    examples: &[
        "sniffer ping 1.1.1.1",
        "sniffer ping 1.1.1.1 --count 10 --timeout 1000",
        "sniffer ping --peer 162.159.207.0",
        "sniffer ping 1.1.1.1 --json",
    ],
};
const COUNT_OPTION: CommandOption = CommandOption::new(
    COUNT_FLAG,
    Some("N"),
    Some("4"),
    "Sends this many echoes, a whole number of 1 or more",
);
const TIMEOUT_OPTION: CommandOption = CommandOption::new(
    TIMEOUT_FLAG,
    Some("MILLISECONDS"),
    Some("4000"),
    "Waits up to this many milliseconds for each answer, a whole number of 1 or more",
);
pub(crate) const PING_ADDRESS_OPTIONS: &[CommandOption] = &[COUNT_OPTION, TIMEOUT_OPTION];
pub(crate) const PING_ARGUMENTS: &str =
    "ping takes one IPv4 or IPv6 address, or --peer and the address of one peer.";

const HUNDRED: u64 = 100;

pub(crate) fn not_a_count(given: &str) -> String {
    format!("{COUNT_FLAG} takes a whole number of 1 or more, not {given}.")
}

pub(crate) fn not_a_timeout(given: &str) -> String {
    format!("{TIMEOUT_FLAG} takes a whole number of milliseconds, 1 or more, not {given}.")
}

pub(crate) fn not_an_echo_address(given: &str) -> String {
    format!("{given} is not an IPv4 or IPv6 address.")
}

pub(crate) fn not_one_host(address: IpAddr) -> String {
    format!("{address} is not the address of one host, so Sniffer sends it no echo.")
}

pub(crate) fn not_a_listed_peer(address: IpAddr) -> String {
    format!(
        "{address} is not in your history, so Sniffer has not listed it as a peer. Leave out {PEER_FLAG} to ping any address."
    )
}

fn waiting(request: &Request) -> String {
    format!(
        "with {}, waiting up to {} for each.",
        counted(request.count, "echo", "echoes"),
        milliseconds(request.timeout)
    )
}

pub(crate) fn pinging(request: &Request) -> String {
    format!("Pinging {} {}", request.target, waiting(request))
}

pub(crate) fn pinging_peer(request: &Request) -> String {
    format!("Pinging peer {} {}", request.target, waiting(request))
}

pub(crate) fn peer_verdict(peer: IpAddr, is_answered: bool) -> String {
    if is_answered {
        format!("{peer} answered, so it is still there.")
    } else {
        format!(
            "{peer} did not answer. That doesn't mean it left, since a peer's router or console often ignores echoes, and only an answer proves it is up."
        )
    }
}

fn milliseconds(duration: Duration) -> String {
    format!("{} ms", duration.as_millis())
}

fn elapsed(delay: Duration) -> String {
    if delay.as_millis() == 0 {
        "under 1 ms".to_owned()
    } else {
        milliseconds(delay)
    }
}

pub(super) fn unreachable_part(kind: Unreachable) -> &'static str {
    match kind {
        Unreachable::Network => "the network",
        Unreachable::Host => "the host",
        Unreachable::Protocol => "the protocol",
        Unreachable::Port => "the port",
    }
}

pub(crate) fn echo_reply(reply: &Reply, target: IpAddr, timeout: Duration) -> String {
    match reply {
        Reply::Answered { from, delay } => format!("Reply from {from}: time {}", elapsed(*delay)),
        Reply::HopLimitExceeded { from, .. } => {
            format!("Reply from {from}: the hop limit ran out on the way.")
        }
        Reply::Unreachable { from, kind, .. } => {
            format!(
                "Reply from {from}: {} is unreachable.",
                unreachable_part(*kind)
            )
        }
        Reply::TimedOut => format!("No answer from {target} within {}.", milliseconds(timeout)),
        Reply::Failed { code } => {
            format!("Windows couldn't send the echo to {target}: its code is {code}.")
        }
    }
}

fn percent(part: u32, whole: u32) -> u64 {
    let wide_part = u64::from(part);
    let wide_whole = u64::from(whole);
    wide_part
        .saturating_mul(HUNDRED)
        .saturating_add(wide_whole / 2)
        .checked_div(wide_whole)
        .unwrap_or(0)
}

fn rounded(duration: Duration) -> Duration {
    Duration::from_millis(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)).saturating_add(
        Duration::from_millis(u64::from(
            u64::from(duration.subsec_micros()) % MICROSECONDS_PER_MILLISECOND
                >= MICROSECONDS_PER_MILLISECOND / 2,
        )),
    )
}

pub(crate) fn ping_tally(target: IpAddr, count: u32, tally: &Tally) -> String {
    let mut lines = Vec::new();
    if tally.sent == 0 {
        lines.push(format!("Sent no echo to {target}."));
    } else {
        lines.push(format!(
            "Sent {} to {target}: {} answered, {} lost ({}%).",
            counted(tally.sent, "echo", "echoes"),
            tally.answered,
            tally.lost(),
            percent(tally.lost(), tally.sent)
        ));
    }
    if let (Some(smallest), Some(average), Some(largest)) =
        (tally.smallest, tally.average(), tally.largest)
    {
        lines.push(format!(
            "Time: smallest {}, average {}, largest {}.",
            elapsed(smallest),
            elapsed(rounded(average)),
            elapsed(largest)
        ));
    }
    if tally.is_interrupted {
        lines.push(format!(
            "You stopped it after {} of {}.",
            tally.sent,
            counted(count, "echo", "echoes")
        ));
    }
    table::text(&lines)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sniffer_engine::line::Unreachable;

    use super::{percent, rounded, unreachable_part};

    #[test]
    fn rounds_a_share_to_the_nearest_whole_percent() {
        assert_eq!(percent(1, 4), 25);
        assert_eq!(percent(1, 3), 33);
        assert_eq!(percent(2, 3), 67);
        assert_eq!(percent(0, 4), 0);
        assert_eq!(percent(4, 4), 100);
        assert_eq!(percent(0, 0), 0);
    }

    #[test]
    fn names_each_part_a_router_can_say_it_can_not_reach() {
        assert_eq!(
            [
                Unreachable::Network,
                Unreachable::Host,
                Unreachable::Protocol,
                Unreachable::Port,
            ]
            .map(unreachable_part),
            ["the network", "the host", "the protocol", "the port"]
        );
    }

    #[test]
    fn rounds_an_average_to_the_nearest_millisecond() {
        assert_eq!(
            rounded(Duration::from_micros(12_499)),
            Duration::from_millis(12)
        );
        assert_eq!(
            rounded(Duration::from_micros(12_500)),
            Duration::from_millis(13)
        );
        assert_eq!(rounded(Duration::from_micros(400)), Duration::ZERO);
    }
}
