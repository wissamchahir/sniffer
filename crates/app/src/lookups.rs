#[cfg(test)]
mod tests;

use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::local_time::PeerTime;
use sniffer_engine::location::Place;
use sniffer_engine::lookups::{Answers, Lookup, Registration};
use sniffer_engine::session::Owner;
use sniffer_engine::sniffer::{Answered, Need, Sniffer};

use sniffer_engine::export::owner_key;
use sniffer_engine::lookups::ResolvedHostname;

use crate::command::{CommandFailure, Format, Host, Subcommand, chosen_format, print, with_engine};
use crate::json::Json;
use crate::waiting;
use crate::wording;

const LABEL_WIDTH: usize = 18;

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "details",
    text: wording::DETAILS_COMMAND,
    run: details,
}];

struct Found<'found> {
    answers: &'found Answers,
    place: Option<&'found Place>,
    peer_time: Option<&'found PeerTime>,
    owner: Owner,
}

fn details(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let [address] = remaining_arguments.as_slice() else {
        return Err(CommandFailure::Usage(wording::DETAILS_ARGUMENTS.to_owned()));
    };
    let parsed_address: IpAddr = address
        .parse()
        .ok()
        .ok_or_else(|| CommandFailure::Usage(wording::not_public(address)))?;
    with_engine(host, |sniffer| {
        look_up(sniffer, parsed_address, output, format, host)
    })
}

fn look_up(
    sniffer: &Sniffer,
    address: IpAddr,
    output: &mut dyn Write,
    format: Format,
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
    let peer_time = sniffer.local_time(address);
    let problem_text = problem.map(|present_problem| wording::lookup_problem(&present_problem));
    let found = Found {
        answers: &answers,
        place: place.as_ref(),
        peer_time: peer_time.as_ref(),
        owner,
    };
    print(
        output,
        format,
        || {
            let shown_problem = problem_text
                .as_deref()
                .map_or_default(|present_problem| format!("{present_problem}\n"));
            format!(
                "{shown_problem}{}",
                render(address, &answers, found.place, found.peer_time, owner)
            )
        },
        || details_json(address, &found, problem_text.as_deref()),
    )?;
    (is_answered(&answers.registration) && is_answered(&answers.hostname))
        .then_some(())
        .ok_or(CommandFailure::Reported)
}

fn lookup_state<T>(lookup: &Lookup<T>) -> &'static str {
    match lookup {
        Lookup::Found(_) => "found",
        Lookup::Nothing => "nothing",
        Lookup::Pending(_) => "pending",
        Lookup::Offline => "offline",
        Lookup::Failed(_) => "failed",
    }
}

fn unanswered<T>(lookup: &Lookup<T>) -> Json {
    Json::optional((!is_answered(lookup)).then_some(lookup), |present_lookup| {
        Json::text(wording::lookup(present_lookup, |_| String::new(), ""))
    })
}

fn details_json(address: IpAddr, found: &Found<'_>, problem: Option<&str>) -> Json {
    let registration = found.answers.registration.found();
    let hostname = found.answers.hostname.found();
    let text = |read: fn(&Registration) -> Option<&str>| {
        Json::optional(registration.and_then(read), Json::text)
    };
    let zone = found.peer_time.map(|peer_time| &peer_time.zone);
    Json::Object(vec![
        ("address", Json::address(address)),
        (
            "registration",
            Json::text(lookup_state(&found.answers.registration)),
        ),
        (
            "registration_problem",
            unanswered(&found.answers.registration),
        ),
        ("organization", text(Registration::organization)),
        (
            "first_address",
            Json::optional(registration, |block| Json::address(block.first_address)),
        ),
        (
            "last_address",
            Json::optional(registration, |block| Json::address(block.last_address)),
        ),
        ("block_name", text(|block| block.name.as_deref())),
        ("country", text(|block| block.country.as_deref())),
        ("abuse", text(|block| block.abuse.as_deref())),
        (
            "region",
            Json::optional(
                found.place.and_then(|place| place.region.as_deref()),
                Json::text,
            ),
        ),
        (
            "city",
            Json::optional(
                found.place.and_then(|place| place.city.as_deref()),
                Json::text,
            ),
        ),
        (
            "time_zone",
            Json::optional(zone, |present_zone| Json::text(present_zone.value.as_str())),
        ),
        (
            "time_zone_source",
            Json::optional(zone, |present_zone| {
                Json::text(present_zone.source.origin.to_string())
            }),
        ),
        (
            "time_zone_source_date",
            Json::optional(zone, |present_zone| Json::Time(present_zone.source.as_of)),
        ),
        (
            "hostname_lookup",
            Json::text(lookup_state(&found.answers.hostname)),
        ),
        ("hostname_problem", unanswered(&found.answers.hostname)),
        (
            "hostname",
            Json::optional(hostname, |present_hostname| match present_hostname {
                ResolvedHostname::Verified(name) | ResolvedHostname::Unverified(name) => {
                    Json::text(name)
                }
            }),
        ),
        (
            "is_hostname_verified",
            Json::optional(hostname, |present_hostname| {
                Json::Flag(matches!(present_hostname, ResolvedHostname::Verified(_)))
            }),
        ),
        ("owner", Json::text(owner_key(found.owner))),
        ("lookups_problem", Json::optional(problem, Json::text)),
    ])
}

fn is_answered<T>(lookup: &Lookup<T>) -> bool {
    matches!(lookup, Lookup::Found(_) | Lookup::Nothing)
}

fn render(
    address: IpAddr,
    answers: &Answers,
    place: Option<&Place>,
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
