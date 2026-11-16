use std::io::Write;

use sniffer_engine::sniffer::Need;
use sniffer_engine::storage::Query;

use super::target::resolve;
use super::{histories, render};
use crate::command::{
    CommandFailure, Format, Host, chosen_format, flags, options, unwritable, with_engine,
    with_storage,
};
use crate::wording;

pub(super) fn peer(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let options = options(&arguments, &flags(wording::PEER_OPTIONS))?;
    let peer = resolve(&options, host)?;
    let text = with_engine(host, |sniffer| {
        let notes = sniffer
            .notes(peer)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        let found = sniffer
            .history(Query::Peer(peer))
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?
            .pop();
        crate::waiting::ready(sniffer, host, &[Need::Lists, Need::Addresses(vec![peer])])?;
        let sightings = sniffer.sightings_of(&[peer]);
        let peer_time = sniffer.local_time(peer);
        let sighting = sightings.rows.first();
        Ok(match format {
            Format::Text => {
                let details = sighting
                    .map_or_default(|row| crate::sightings::peer_details(row, peer_time.as_ref()));
                render::peer(peer, &notes, found, &details)
            }
            Format::Json => render::peer_json(
                peer,
                &render::Found {
                    notes: &notes,
                    history: found.as_ref(),
                    sighting,
                    peer_time: peer_time.as_ref(),
                    now: sniffer.now().wall,
                },
            )
            .to_string(),
        })
    })?;
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}

pub(super) fn history(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    options(&arguments, &flags(wording::JSON_ONLY))?;
    let text = with_storage(host, |storage| {
        let found = histories(storage, Query::Everyone)?;
        Ok(match format {
            Format::Text => render::history(&found),
            Format::Json => render::history_list_json(&found).to_string(),
        })
    })?;
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}
