use std::io::Write;
use std::net::IpAddr;
use std::time::Duration;

use sniffer_engine::adapter::Choice;
use sniffer_engine::capturing::Snapshot;
use sniffer_engine::location::Locations;
use sniffer_engine::sniffer::{Need, Readiness, Sniffer};

use super::hiding::{approvals, confirmations, hide};
use crate::capture::stopped;
use crate::command::{
    CommandFailure, Format, Host, adapter_choice, chosen_format, deadline_at, flags, options,
    print, seconds, unwritable, with_engine,
};
use crate::json::Json;
use crate::sightings::{self, SightingsLayout};
use crate::waiting;
use crate::wording;
use sniffer_engine::export::{json, json_row};

pub(super) fn classify(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let addresses = arguments
        .iter()
        .map(|argument| {
            argument
                .parse::<IpAddr>()
                .map_err(|_| CommandFailure::Usage(wording::not_an_ip_address(argument)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() {
        return Err(CommandFailure::Usage(wording::NO_ADDRESS_GIVEN.to_owned()));
    }
    let text = with_engine(host, |sniffer| {
        waiting::ready(
            sniffer,
            host,
            &[Need::Lists, Need::Addresses(addresses.clone())],
        )?;
        let sightings = sniffer.sightings_of(&addresses);
        let now = sniffer.now().wall;
        Ok(match format {
            Format::Text => sightings::classification_rows(&sightings),
            Format::Json => format!(
                "{}\n",
                Json::Object(vec![(
                    "peers",
                    Json::list(&sightings.rows, |row| Json::Written(json_row(row, now))),
                )])
            ),
        })
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

pub(crate) fn collect(
    sniffer: &Sniffer,
    choice: &Choice,
    longest: Duration,
    host: &Host<'_>,
) -> Result<Snapshot, CommandFailure> {
    waiting::ready(sniffer, host, &[Need::Started(Some(choice.clone()))])?;
    if !sniffer.capture().state.is_over() {
        let deadline = Some(deadline_at(sniffer.now().instant, longest)?);
        match sniffer.ready(&[Need::Failed], deadline, host.is_interrupted) {
            Readiness::Late(_) => {}
            readiness => waiting::answer(readiness)?,
        }
    }
    stopped(sniffer)?;
    Ok(sniffer.capture())
}

fn report(
    sniffer: &Sniffer,
    capture: &Snapshot,
    locations: &Locations,
    output: &mut dyn Write,
    format: Format,
) -> Result<(), CommandFailure> {
    let sightings = sniffer.sightings();
    let now = sniffer.now().wall;
    print(
        output,
        format,
        || {
            sightings::render(
                capture,
                &sightings,
                now,
                locations,
                SightingsLayout::Types,
                None,
                None,
            )
        },
        || {
            Json::Object(vec![
                (
                    "capture",
                    crate::display::capture_json(capture, sightings.rows.len()),
                ),
                ("peers", Json::Written(json(&sightings, now))),
            ])
        },
    )
}

pub(super) fn capture_types(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let options = options(&arguments, &flags(wording::TYPES_OPTIONS))?;
    let longest =
        seconds(&options)?.ok_or_else(|| CommandFailure::Usage(wording::no_duration()))?;
    let approvals = approvals(&options)?;
    let confirmations = confirmations(&options)?;
    let choice = adapter_choice(&options).unwrap_or(Choice::Automatic);
    with_engine(host, |sniffer| {
        waiting::ready(sniffer, host, &[Need::Notebook, Need::Lists])?;
        let locations = sniffer.locations();
        hide(sniffer, &approvals, &confirmations)?;
        let capture = collect(sniffer, &choice, longest, host)?;
        report(sniffer, &capture, &locations, output, format)?;
        if capture.state.is_over() {
            Err(CommandFailure::Reported)
        } else {
            Ok(())
        }
    })
}
