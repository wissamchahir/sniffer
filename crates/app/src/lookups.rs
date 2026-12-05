#[cfg(test)]
mod tests;

use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::local_time::PeerTime;
use sniffer_engine::location::Place;
use sniffer_engine::lookups::{Answers, Lookup, Registration};
use sniffer_engine::session::Owner;
use sniffer_engine::sniffer::{Answered, Sniffer};
use sniffer_engine::text;

use sniffer_engine::export::owner_key;

use crate::command::{
    CommandFailure, Format, Host, Missing, Shortfall, Subcommand, address_argument, chosen_format,
    print, with_engine,
};
use crate::json::Json;
use crate::sightings::Places;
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
    places: Places,
}

impl Found<'_> {
    fn details_json(&self, address: IpAddr, problem: Option<&str>) -> Json {
        let registration = self.answers.registration.found();
        let hostname = self.answers.hostname.found();
        let text = |read: fn(&Registration) -> Option<&str>| {
            Json::optional(registration.and_then(read), Json::text)
        };
        let zone = self.peer_time.map(|peer_time| &peer_time.zone);
        Json::Object(vec![
            ("address", Json::address(address)),
            (
                "registration",
                Json::text(lookup_state(&self.answers.registration)),
            ),
            (
                "registration_problem",
                unanswered(&self.answers.registration),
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
                    self.place.and_then(|place| place.region.as_deref()),
                    Json::text,
                ),
            ),
            (
                "city",
                Json::optional(
                    self.place.and_then(|place| place.city.as_deref()),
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
                Json::text(lookup_state(&self.answers.hostname)),
            ),
            ("hostname_problem", unanswered(&self.answers.hostname)),
            (
                "hostname",
                Json::optional(hostname, |present_hostname| {
                    Json::text(present_hostname.name())
                }),
            ),
            (
                "is_hostname_verified",
                Json::optional(hostname, |present_hostname| {
                    Json::Flag(present_hostname.is_verified())
                }),
            ),
            ("owner", Json::text(owner_key(self.owner))),
            ("lookups_problem", Json::optional(problem, Json::text)),
        ])
    }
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
    let parsed_address = address_argument(address)?;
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
    waiting::ready_for_addresses(sniffer, host, vec![address])?;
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
        places: Places::of(sniffer),
    };
    print(
        output,
        format,
        || {
            let shown_problem = problem_text
                .as_deref()
                .map_or_default(|present_problem| format!("{present_problem}\n"));
            format!("{shown_problem}{}", render(address, &found))
        },
        || found.details_json(address, problem_text.as_deref()),
    )?;
    Missing::of(&answers.registration, &answers.hostname).map_or(Ok(()), |missing| {
        Err(CommandFailure::Reported(Shortfall::Unlooked {
            address,
            missing,
        }))
    })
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

fn is_answered<T>(lookup: &Lookup<T>) -> bool {
    matches!(lookup, Lookup::Found(_) | Lookup::Nothing)
}

fn render(address: IpAddr, found: &Found<'_>) -> String {
    let registration = |read: fn(&Registration) -> String| {
        wording::lookup(&found.answers.registration, read, wording::NOT_REGISTERED)
    };
    let loading = || wording::LOADING.to_owned();
    let values = [
        Some(registration(|block| wording::listed(block.organization()))),
        Some(registration(|block| {
            wording::address_block(
                block.first_address,
                block.last_address,
                block.name.as_deref(),
            )
        })),
        Some(registration(|block| {
            wording::listed(block.country.as_deref())
        })),
        found.places.place(found.place),
        found
            .places
            .zone(|| wording::zone_text(found.peer_time), loading()),
        found
            .places
            .zone(|| wording::local_time_text(found.peer_time), loading()),
        Some(registration(|block| {
            wording::listed(block.abuse.as_deref())
        })),
        Some(wording::lookup(
            &found.answers.hostname,
            wording::hostname,
            wording::NO_HOSTNAME,
        )),
        Some(wording::owner(found.owner).to_owned()),
    ];
    let body: Vec<String> = wording::DETAILS_LABELS
        .iter()
        .zip(values)
        .filter_map(|(label, text)| Some(format!("  {label:<LABEL_WIDTH$}  {}", text?)))
        .collect();
    format!("{}\n{}\n", text::address(address), body.join("\n"))
}
