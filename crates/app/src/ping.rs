use std::io::Write;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use sniffer_engine::line::{Reply, Unreachable};
use sniffer_engine::ping::{DEFAULT_COUNT, DEFAULT_TIMEOUT, NotOneHost, PingRequest, Tally};
use sniffer_engine::storage::{PeerNotes, PeerSummary};

use crate::command::{
    COUNT_FLAG, CommandFailure, Format, Host, Options, PEER_FLAG, Subcommand, TIMEOUT_FLAG,
    chosen_format, options, positional, print, with_pinging, with_storage,
};
use crate::json::{Json, KIND_KEY};
use crate::storage::address;
use crate::table;
use crate::wording;

const REPLY: &str = "reply";
const ANSWERED: &str = "answered";

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "ping",
    text: wording::PING_COMMAND,
    run: ping,
}];

pub(crate) fn echo_address(given: &str) -> Result<IpAddr, CommandFailure> {
    given
        .parse()
        .map_err(|_| CommandFailure::Usage(wording::not_an_echo_address(given)))
}

fn count(options: &Options<'_>) -> Result<u32, CommandFailure> {
    Ok(options
        .parsed(COUNT_FLAG, wording::not_a_count)?
        .map_or(DEFAULT_COUNT, NonZeroU32::get))
}

pub(crate) fn timeout(options: &Options<'_>) -> Result<Duration, CommandFailure> {
    Ok(options
        .parsed(TIMEOUT_FLAG, wording::not_a_timeout)?
        .map_or(DEFAULT_TIMEOUT, |milliseconds: NonZeroU32| {
            Duration::from_millis(u64::from(milliseconds.get()))
        }))
}

pub(crate) fn not_one_host(refused: NotOneHost) -> CommandFailure {
    CommandFailure::Usage(wording::not_one_host(refused.0))
}

struct Listed {
    found: PeerSummary,
    notes: PeerNotes,
}

enum Pinged<'listed> {
    Address,
    Peer(&'listed Listed),
}

impl Pinged<'_> {
    fn is_peer(&self) -> bool {
        matches!(self, Self::Peer(_))
    }

    fn label(&self) -> Option<&String> {
        match self {
            Self::Address => None,
            Self::Peer(listed) => listed.notes.label.as_ref(),
        }
    }

    fn heading(&self, target: IpAddr, count: u32, timeout: Duration) -> String {
        match self {
            Self::Address => wording::pinging(target, count, timeout),
            Self::Peer(_) => wording::pinging_peer(target, count, timeout),
        }
    }

    fn lines(&self) -> Vec<String> {
        match self {
            Self::Address => Vec::new(),
            Self::Peer(listed) => peer_lines(listed),
        }
    }
}

fn listed(peer: IpAddr, host: &Host<'_>) -> Result<Listed, CommandFailure> {
    with_storage(host, |storage| {
        let notes = storage.notes(peer)?;
        let found = storage
            .history(peer)?
            .ok_or_else(|| CommandFailure::Usage(wording::not_a_listed_peer(peer)))?;
        Ok(Listed {
            found: found.summary,
            notes,
        })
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
    let (format, arguments) = chosen_format(arguments)?;
    let Some((given, rest)) = positional(&arguments) else {
        return ping_peer(&arguments, output, format, host);
    };
    let target = echo_address(given)?;
    let options = options(rest, wording::PING_ADDRESS_OPTIONS)?;
    send(
        request(target, &options)?,
        &Pinged::Address,
        output,
        format,
        host,
    )
}

fn ping_peer(
    arguments: &[String],
    output: &mut dyn Write,
    format: Format,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, wording::PING_COMMAND.options)?;
    if options.get(PEER_FLAG).is_none() {
        return Err(CommandFailure::Usage(wording::PING_ARGUMENTS.to_owned()));
    }
    let peer = address(&options)?;
    let request = request(peer, &options)?;
    let listed = listed(peer, host)?;
    send(request, &Pinged::Peer(&listed), output, format, host)
}

pub(crate) fn reply_members(reply: &Reply) -> Vec<(&'static str, Json)> {
    let (word, unreachable, code) = match *reply {
        Reply::Answered { .. } => (ANSWERED, None, None),
        Reply::HopLimitExceeded { .. } => ("hop_limit_exceeded", None, None),
        Reply::Unreachable { kind, .. } => ("unreachable", Some(kind), None),
        Reply::TimedOut => ("timed_out", None, None),
        Reply::Failed { code } => ("failed", None, Some(code)),
    };
    vec![
        (REPLY, Json::text(word)),
        ("from", Json::optional(reply.responder(), Json::address)),
        (
            "delay_seconds",
            Json::optional(reply.delay(), Json::Seconds),
        ),
        ("unreachable", Json::optional(unreachable, unreachable_json)),
        ("code", Json::optional(code, Json::count)),
    ]
}

pub(crate) fn unreachable_json(kind: Unreachable) -> Json {
    Json::text(match kind {
        Unreachable::Network => "network",
        Unreachable::Host => "host",
        Unreachable::Protocol => "protocol",
        Unreachable::Port => "port",
    })
}

fn tally_json(tally: &Tally) -> Json {
    Json::Object(vec![
        (KIND_KEY, Json::text("tally")),
        ("sent", Json::count(tally.sent)),
        (ANSWERED, Json::count(tally.answered)),
        ("lost", Json::count(tally.lost())),
        (
            "smallest_seconds",
            Json::optional(tally.smallest, Json::Seconds),
        ),
        (
            "average_seconds",
            Json::optional(tally.average(), Json::Seconds),
        ),
        (
            "largest_seconds",
            Json::optional(tally.largest, Json::Seconds),
        ),
        ("is_interrupted", Json::Flag(tally.is_interrupted)),
    ])
}

fn send(
    request: PingRequest,
    pinged: &Pinged<'_>,
    output: &mut dyn Write,
    format: Format,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let PingRequest {
        target,
        count,
        timeout,
    } = request;
    with_pinging(host, |pinging| {
        let mut run = pinging.ping(request).map_err(not_one_host)?;
        print(
            output,
            format,
            || {
                let mut lines = vec![pinged.heading(target, count, timeout)];
                lines.extend(pinged.lines());
                table::text(&lines)
            },
            || {
                Json::Object(vec![
                    (KIND_KEY, Json::text("start")),
                    ("target", Json::address(target)),
                    ("count", Json::count(count)),
                    ("timeout_seconds", Json::Seconds(timeout)),
                    ("is_peer", Json::Flag(pinged.is_peer())),
                    ("label", Json::optional(pinged.label(), Json::text)),
                ])
            },
        )?;
        while let Some(reply) = run.next(host.is_interrupted) {
            print(
                output,
                format,
                || format!("{}\n", wording::echo_reply(&reply, target, timeout)),
                || {
                    let mut members = vec![(KIND_KEY, Json::text(REPLY))];
                    members.extend(reply_members(&reply));
                    Json::Object(members)
                },
            )?;
        }
        let tally = run.tally();
        print(
            output,
            format,
            || {
                let mut text = format!("\n{}", wording::ping_tally(target, count, &tally));
                if pinged.is_peer() && tally.sent > 0 {
                    text.push_str(&wording::peer_verdict(target, tally.answered > 0));
                    text.push('\n');
                }
                text
            },
            || tally_json(&tally),
        )?;
        if tally.answered == 0 {
            Err(CommandFailure::Reported)
        } else {
            Ok(())
        }
    })
}

#[cfg(test)]
mod tests;
