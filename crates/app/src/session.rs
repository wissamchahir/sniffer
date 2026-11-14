use std::fs;

use sniffer_engine::session::{EveryAddressUnlisted, Numbers};
use sniffer_engine::sniffer::SessionParts;

use crate::command::CommandFailure;
use crate::wording;

pub(crate) fn measured(report: &str) -> Result<SessionParts, CommandFailure> {
    let text = fs::read_to_string(report).map_err(|error| {
        CommandFailure::Unable(format!(
            "Sniffer couldn't read the report {report}: {error}"
        ))
    })?;
    let numbers = Numbers::read(&text).map_err(|refusal| {
        CommandFailure::Unable(format!(
            "Sniffer won't run the session model on {report}: {}.",
            wording::shown(&refusal.to_string())
        ))
    })?;
    Ok(SessionParts {
        numbers,
        owners: Box::new(EveryAddressUnlisted),
    })
}
