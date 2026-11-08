use std::fs;

use sniffer_engine::session::{EveryAddressUnlisted, Numbers};
use sniffer_engine::sniffer::SessionParts;

use crate::command::Failure;

pub(crate) fn measured(report: &str) -> Result<SessionParts, Failure> {
    let text = fs::read_to_string(report).map_err(|error| {
        Failure::Unable(format!(
            "Sniffer couldn't read the report {report}: {error}"
        ))
    })?;
    let numbers = Numbers::read(&text).map_err(|refusal| {
        Failure::Unable(format!(
            "Sniffer won't run the session model on {report}: {refusal}."
        ))
    })?;
    Ok(SessionParts {
        numbers,
        owners: Box::new(EveryAddressUnlisted),
    })
}
