use std::io::Write;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use sniffer_engine::ping::{DEFAULT_COUNT, DEFAULT_TIMEOUT, NotOneHost, PingRequest};
use sniffer_engine::storage::{PeerHistory, PeerNotes, Query};

use crate::command::{
    COUNT_FLAG, CommandFailure, Host, Options, PEER_FLAG, Subcommand, TIMEOUT_FLAG, flags, options,
    positional, unwritable, with_pinging, with_storage,
};
use crate::storage::{address, histories};
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "ping",
    usage: wording::PING_USAGE,
    summary: wording::PING_SUMMARY,
    options: wording::PING_OPTIONS,
    examples: wording::PING_EXAMPLES,
    run: ping,
}];

pub(crate) fn echo_address(given: &str) -> Result<IpAddr, CommandFailure> {
    given
        .parse()
        .map_err(|_| CommandFailure::Usage(wording::not_an_echo_address(given)))
}

fn count(options: &Options<'_>) -> Result<u32, CommandFailure> {
    options.get(COUNT_FLAG).map_or(Ok(DEFAULT_COUNT), |given| {
        given
            .parse::<NonZeroU32>()
            .map(NonZeroU32::get)
            .map_err(|_| CommandFailure::Usage(wording::not_a_count(given)))
    })
}

pub(crate) fn timeout(options: &Options<'_>) -> Result<Duration, CommandFailure> {
    options
        .get(TIMEOUT_FLAG)
        .map_or(Ok(DEFAULT_TIMEOUT), |given| {
            given
                .parse::<NonZeroU32>()
                .map(|milliseconds| Duration::from_millis(u64::from(milliseconds.get())))
                .map_err(|_| CommandFailure::Usage(wording::not_a_timeout(given)))
        })
}

pub(crate) fn not_one_host(refused: NotOneHost) -> CommandFailure {
    CommandFailure::Usage(wording::not_one_host(refused.0))
}

struct Listed {
    found: PeerHistory,
    notes: PeerNotes,
}

fn listed(peer: IpAddr, host: &Host<'_>) -> Result<Listed, CommandFailure> {
    with_storage(host, |storage| {
        let notes = storage
            .notes(peer)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        let found = histories(storage, Query::Peer(peer))?
            .pop()
            .ok_or_else(|| CommandFailure::Usage(wording::not_a_listed_peer(peer)))?;
        Ok(Listed { found, notes })
    })
}

fn peer_lines(listed: &Listed) -> Vec<String> {
    let [label, ..] = wording::peer_notes(&listed.notes);
    let mut lines = Vec::new();
    if listed.notes.label.is_some() {
        lines.push(label);
    }
    lines.push(wording::peer_summary(&listed.found));
    lines
}

fn request(target: IpAddr, options: &Options<'_>) -> Result<PingRequest, CommandFailure> {
    Ok(PingRequest {
        target,
        count: count(options)?,
        timeout: timeout(options)?,
    })
}

fn ping(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let Some((given, rest)) = positional(arguments) else {
        return ping_peer(arguments, output, host);
    };
    let target = echo_address(given)?;
    let options = options(rest, &[COUNT_FLAG, TIMEOUT_FLAG])?;
    send(request(target, &options)?, None, output, host)
}

fn ping_peer(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::PING_OPTIONS))?;
    if options.get(PEER_FLAG).is_none() {
        return Err(CommandFailure::Usage(wording::PING_ARGUMENTS.to_owned()));
    }
    let peer = address(&options)?;
    let request = request(peer, &options)?;
    let listed = listed(peer, host)?;
    send(request, Some(&listed), output, host)
}

fn send(
    request: PingRequest,
    listed: Option<&Listed>,
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let PingRequest {
        target,
        count,
        timeout,
    } = request;
    with_pinging(host, |pinging| {
        let mut run = pinging.ping(request).map_err(not_one_host)?;
        let heading = if listed.is_some() {
            wording::pinging_peer(target, count, timeout)
        } else {
            wording::pinging(target, count, timeout)
        };
        writeln!(output, "{heading}").map_err(|error| unwritable(&error))?;
        for line in listed.map_or_default(peer_lines) {
            writeln!(output, "{line}").map_err(|error| unwritable(&error))?;
        }
        while let Some(reply) = run.next(host.is_interrupted) {
            writeln!(output, "{}", wording::echo_reply(&reply, target, timeout))
                .map_err(|error| unwritable(&error))?;
        }
        let tally = run.tally();
        write!(output, "\n{}", wording::ping_tally(target, count, &tally))
            .map_err(|error| unwritable(&error))?;
        if listed.is_some() && tally.sent > 0 {
            writeln!(
                output,
                "{}",
                wording::peer_verdict(target, tally.answered > 0)
            )
            .map_err(|error| unwritable(&error))?;
        }
        if tally.answered == 0 {
            Err(CommandFailure::Reported)
        } else {
            Ok(())
        }
    })
}

#[cfg(test)]
mod tests;
