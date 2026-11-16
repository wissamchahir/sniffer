use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::local_time::PeerTime;
use sniffer_engine::location::Place;
use sniffer_engine::lookups::{Answers, Lookup, Registration};
use sniffer_engine::session::Owner;
use sniffer_engine::sniffer::{Answered, Need, Sniffer};

use crate::command::{CommandFailure, Host, Subcommand, unwritable, with_engine};
use crate::waiting;
use crate::wording;

const LABEL_WIDTH: usize = 18;

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "details",
    usage: wording::DETAILS_USAGE,
    summary: wording::DETAILS_SUMMARY,
    options: wording::NO_OPTIONS,
    examples: wording::DETAILS_EXAMPLES,
    run: details,
}];

fn details(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let [address] = arguments else {
        return Err(CommandFailure::Usage(wording::DETAILS_ARGUMENTS.to_owned()));
    };
    let address: IpAddr = address
        .parse()
        .map_err(|_| CommandFailure::Usage(wording::not_public(address)))?;
    with_engine(host, |sniffer| look_up(sniffer, address, output, host))
}

fn look_up(
    sniffer: &Sniffer,
    address: IpAddr,
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    waiting::ready(
        sniffer,
        host,
        &[Need::Lists, Need::Addresses(vec![address])],
    )?;
    let Some(answered) = sniffer.answers(address) else {
        return Err(CommandFailure::Usage(wording::not_public(address)));
    };
    let Answered {
        answers,
        place,
        problem,
        owner,
    } = answered;
    if let Some(problem) = problem {
        writeln!(output, "{}", wording::lookup_problem(&problem))
            .map_err(|error| unwritable(&error))?;
    }
    let peer_time = sniffer.local_time(address);
    write!(
        output,
        "{}",
        render(address, &answers, place, peer_time.as_ref(), owner)
    )
    .map_err(|error| unwritable(&error))?;
    (is_answered(&answers.registration) && is_answered(&answers.hostname))
        .then_some(())
        .ok_or(CommandFailure::Reported)
}

fn is_answered<T>(lookup: &Lookup<T>) -> bool {
    matches!(lookup, Lookup::Found(_) | Lookup::Nothing)
}

fn render(
    address: IpAddr,
    answers: &Answers,
    place: Option<Place>,
    peer_time: Option<&PeerTime>,
    owner: Owner,
) -> String {
    let registration = |read: fn(&Registration) -> String| {
        wording::lookup(&answers.registration, read, wording::NOT_REGISTERED)
    };
    let values = [
        registration(|found| wording::listed(found.organization())),
        registration(|found| {
            wording::address_block(
                found.first_address,
                found.last_address,
                found.name.as_deref(),
            )
        }),
        registration(|found| wording::listed(found.country.as_deref())),
        wording::place_text(place),
        wording::zone_text(peer_time),
        wording::local_time_text(peer_time),
        registration(|found| wording::listed(found.abuse.as_deref())),
        wording::lookup(&answers.hostname, wording::hostname, wording::NO_HOSTNAME),
        wording::owner(owner).to_owned(),
    ];
    let body: Vec<String> = wording::DETAILS_LABELS
        .iter()
        .zip(values)
        .map(|(label, text)| format!("  {label:<LABEL_WIDTH$}  {text}"))
        .collect();
    format!("{address}\n{}\n", body.join("\n"))
}

#[cfg(test)]
mod tests;
