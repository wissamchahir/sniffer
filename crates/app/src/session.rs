use std::fs;

use sniffer_engine::session::Numbers;

use crate::command::CommandFailure;
use crate::wording;

pub(crate) fn measured(report: &str) -> Result<Numbers, CommandFailure> {
    let text = fs::read_to_string(report)
        .map_err(|error| CommandFailure::Unable(wording::unreadable_report(report, &error)))?;
    Numbers::read(&text)
        .map_err(|refusal| CommandFailure::Unable(wording::refused_report(report, &refusal)))
}
