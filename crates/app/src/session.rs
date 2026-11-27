use std::fs::File;
use std::str;

use sniffer_engine::session::Numbers;
use sniffer_engine::storage::{FileFailure, ReadProblem, read_bounded};

use crate::command::CommandFailure;
use crate::wording;

pub(crate) enum ReportProblem {
    Unread(ReadProblem),
    NotText,
}

pub(crate) fn measured(report: &str) -> Result<Numbers, CommandFailure> {
    let unreadable = |problem| CommandFailure::Unable(wording::unreadable_report(report, &problem));
    let file = File::open(report).map_err(|error| {
        unreadable(ReportProblem::Unread(ReadProblem::Unreadable(
            FileFailure::from(error),
        )))
    })?;
    let bytes = read_bounded(file).map_err(|problem| unreadable(ReportProblem::Unread(problem)))?;
    let text = str::from_utf8(&bytes)
        .ok()
        .ok_or_else(|| unreadable(ReportProblem::NotText))?;
    Numbers::read(text)
        .map_err(|refusal| CommandFailure::Unable(wording::refused_report(report, &refusal)))
}
