use std::net::IpAddr;
use std::time::Duration;

use sniffer_engine::line::Reply;
use sniffer_engine::ping::{Ending, Hop};

use super::general::{JSON_LINES_OPTION, counted};
use super::ping::unreachable_part;
use crate::command::{CommandOption, CommandText, HOPS_FLAG, TIMEOUT_FLAG};

pub(crate) const TRACEROUTE_COMMAND: CommandText = CommandText {
    usage: "sniffer traceroute ADDRESS [--hops N] [--timeout MILLISECONDS] [--json]",
    summary: "Sends ICMP echoes to an IPv4 or IPv6 address with a hop limit that rises one hop at a time, and prints each hop's address and times",
    options: &[
        CommandOption::new(
            HOPS_FLAG,
            Some("N"),
            Some("30"),
            "Tries at most this many hops, a whole number from 1 to 255",
        ),
        CommandOption::new(
            TIMEOUT_FLAG,
            Some("MILLISECONDS"),
            Some("4000"),
            "Waits up to this many milliseconds for each probe, a whole number of 1 or more",
        ),
        JSON_LINES_OPTION,
    ],
    examples: &[
        "sniffer traceroute 1.1.1.1",
        "sniffer traceroute 1.1.1.1 --hops 15 --timeout 1000",
        "sniffer traceroute 1.1.1.1 --json",
    ],
};
pub(crate) const TRACEROUTE_ARGUMENTS: &str = "traceroute takes one IPv4 or IPv6 address.";

const TIME_WIDTH: usize = 6;
const NUMBER_WIDTH: usize = 2;

pub(crate) fn not_hops(given: &str) -> String {
    format!("{HOPS_FLAG} takes a whole number from 1 to 255, not {given}.")
}

fn counted_hops(hops: u8) -> String {
    counted(u32::from(hops), "hop", "hops")
}

pub(crate) fn trace_heading(target: IpAddr, maximum_hops: u8, timeout: Duration) -> String {
    format!(
        "Tracing the route to {target} over at most {}, waiting up to {} ms for each probe.",
        counted_hops(maximum_hops),
        timeout.as_millis()
    )
}

fn probe_time(reply: &Reply) -> String {
    match reply.delay() {
        Some(delay) if delay.as_millis() == 0 => "<1 ms".to_owned(),
        Some(delay) => format!("{} ms", delay.as_millis()),
        None => "*".to_owned(),
    }
}

fn hop_responders(hop: &Hop) -> String {
    let mut addresses: Vec<IpAddr> = Vec::new();
    for address in hop.replies.iter().filter_map(Reply::responder) {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        let failure = hop.replies.iter().find_map(|reply| match reply {
            Reply::Failed { code } => Some(*code),
            Reply::Answered { .. }
            | Reply::HopLimitExceeded { .. }
            | Reply::Unreachable { .. }
            | Reply::TimedOut => None,
        });
        return failure.map_or_else(
            || "No answer.".to_owned(),
            |code| format!("Windows couldn't send the echo: its code is {code}."),
        );
    }
    let listed = addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let refusal = hop.replies.iter().find_map(|reply| match reply {
        Reply::Unreachable { kind, .. } => Some(*kind),
        Reply::Answered { .. }
        | Reply::HopLimitExceeded { .. }
        | Reply::TimedOut
        | Reply::Failed { .. } => None,
    });
    match refusal {
        Some(kind) => format!(
            "{listed}, which says {} is unreachable",
            unreachable_part(kind)
        ),
        None => listed,
    }
}

pub(crate) fn trace_hop(hop: &Hop) -> String {
    let times: Vec<String> = hop
        .replies
        .iter()
        .map(|reply| format!("{:>TIME_WIDTH$}", probe_time(reply)))
        .collect();
    format!(
        "{:>NUMBER_WIDTH$}  {}  {}",
        hop.number,
        times.join("  "),
        hop_responders(hop)
    )
}

pub(crate) fn trace_ending(
    target: IpAddr,
    ending: Ending,
    last_hop: Option<u8>,
    maximum_hops: u8,
) -> String {
    let hop = last_hop.unwrap_or_default();
    match ending {
        Ending::Reached => format!("Reached {target} at hop {hop}."),
        Ending::Unreachable { from, kind } => format!(
            "Stopped at hop {hop}: {from} says {} is unreachable.",
            unreachable_part(kind)
        ),
        Ending::Failed { code } => {
            format!("Stopped at hop {hop}: Windows couldn't send the echo, its code is {code}.")
        }
        Ending::OutOfHops => format!(
            "Didn't reach {target} within {}.",
            counted_hops(maximum_hops)
        ),
        Ending::Interrupted => match last_hop {
            None => "You stopped it before the first hop.".to_owned(),
            Some(stopped_hop) => format!("You stopped it at hop {stopped_hop}."),
        },
    }
}
