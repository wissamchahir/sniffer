use std::io::Write;

use sniffer_engine::sniffer::Need;
use sniffer_engine::storage::Query;

use super::{address, histories, render};
use crate::command::{CommandFailure, Host, flags, options, unwritable, with_engine, with_storage};
use crate::wording;

pub(super) fn peer(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::PEER_OPTIONS))?;
    let peer = address(&options)?;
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
        let details = sightings
            .rows
            .first()
            .map_or_default(|row| crate::sightings::peer_details(row, peer_time.as_ref()));
        Ok(render::peer(peer, &notes, found, &details))
    })?;
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}

pub(super) fn history(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    let text = with_storage(host, |storage| {
        let found = histories(storage, Query::Everyone)?;
        Ok(render::history(&found))
    })?;
    writeln!(output, "{text}").map_err(|error| unwritable(&error))
}
