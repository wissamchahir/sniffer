use std::io::Write;

use super::render;
use super::target::resolve;
use crate::command::{
    CommandFailure, Host, chosen_format, options, rendered, with_engine, with_storage, write_text,
};
use crate::{sightings, waiting, wording};

pub(super) fn peer(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::PEER_COMMAND.options)?;
    let peer = resolve(&options, host)?;
    let text = with_engine(host, |sniffer| {
        let notes = sniffer.notes(peer)?;
        let found = sniffer.history(peer)?;
        waiting::ready_for_addresses(sniffer, host, vec![peer])?;
        let sightings = sniffer.sightings_of(&[peer]);
        let peer_time = sniffer.local_time(peer);
        let sighting = sightings.rows.first();
        let places = sightings::Places::of(sniffer);
        Ok(rendered(
            format,
            || {
                let details = sighting
                    .map_or_default(|row| sightings::peer_details(row, peer_time.as_ref(), places));
                render::peer(peer, &notes, found.as_ref(), &details)
            },
            || {
                render::peer_json(
                    peer,
                    &render::Found {
                        notes: &notes,
                        history: found.as_ref(),
                        sighting,
                        peer_time: peer_time.as_ref(),
                        now: sniffer.now().wall,
                    },
                )
            },
        ))
    })?;
    write_text(output, &text)
}

pub(super) fn history(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    options(&remaining_arguments, wording::JSON_ONLY)?;
    let text = with_storage(host, |storage| {
        let found = storage.everyone()?;
        Ok(rendered(
            format,
            || render::history(&found),
            || render::history_list_json(&found),
        ))
    })?;
    write_text(output, &text)
}
