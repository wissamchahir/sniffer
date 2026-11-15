use std::fs;

use sniffer_engine::analysis::NetworkOwners;
use sniffer_engine::session::Numbers;
use sniffer_engine::sniffer::SessionParts;

use crate::command::CommandFailure;
use crate::wording;

pub(crate) fn measured(report: &str) -> Result<SessionParts, CommandFailure> {
    let text = fs::read_to_string(report)
        .map_err(|error| CommandFailure::Unable(wording::unreadable_report(report, &error)))?;
    let numbers = Numbers::read(&text)
        .map_err(|refusal| CommandFailure::Unable(wording::refused_report(report, &refusal)))?;
    Ok(SessionParts {
        numbers,
        owners: Box::new(NetworkOwners::built_in()),
    })
}
