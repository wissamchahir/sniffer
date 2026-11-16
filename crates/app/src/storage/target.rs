use std::net::IpAddr;
use std::num::NonZeroUsize;

use sniffer_engine::storage::Query;

use super::histories;
use crate::command::{CommandFailure, Host, Options, PEER_FLAG, with_storage};
use crate::wording;

pub(crate) fn resolve(options: &Options<'_>, host: &Host<'_>) -> Result<IpAddr, CommandFailure> {
    let given = options
        .get(PEER_FLAG)
        .ok_or_else(|| CommandFailure::Usage(wording::no_peer()))?;
    if let Ok(address) = given.parse() {
        return Ok(address);
    }
    with_storage(host, |storage| {
        let wanted = given.to_lowercase();
        let labelled: Vec<IpAddr> = storage
            .labels()
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?
            .into_iter()
            .filter(|(_, label)| label.to_lowercase() == wanted)
            .map(|(peer, _)| peer)
            .collect();
        match labelled.as_slice() {
            [] => {}
            [only] => return Ok(*only),
            shared => {
                return Err(CommandFailure::Ambiguous(wording::shared_label(
                    given, shared,
                )));
            }
        }
        let not_a_peer = || CommandFailure::Usage(wording::not_a_peer(given));
        let row = given.parse::<NonZeroUsize>().map_err(|_| not_a_peer())?;
        histories(storage, Query::Everyone)?
            .get(row.get().saturating_sub(1))
            .map(|found| found.address)
            .ok_or_else(not_a_peer)
    })
}
