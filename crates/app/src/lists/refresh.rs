use std::io::Write;

use sniffer_engine::http::HttpsAddress;
use sniffer_engine::sniffer::{Need, Readiness};

use super::render;
use crate::command::{
    CommandFailure, FROM_FLAG, Host, TRY_FLAG, deadline_at, flags, options, seconds, unwritable,
    with_engine,
};
use crate::waiting;
use crate::wording;

pub(super) fn lists(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::LISTS_OPTIONS))?;
    let longest = seconds(&options)?;
    let asked = match (options.get(TRY_FLAG), options.get(FROM_FLAG)) {
        (Some(key), Some(from)) => Some((
            (*key).to_owned(),
            HttpsAddress::parse_list(from)
                .map_err(|_| CommandFailure::Usage(wording::not_an_https_source(from)))?,
        )),
        (None, None) => None,
        _ => {
            return Err(CommandFailure::Usage(wording::try_without_from()));
        }
    };
    let (text, is_failed) = with_engine(host, |sniffer| {
        let deadline = longest
            .map(|longest| deadline_at(sniffer.now().instant, longest))
            .transpose()?;
        let mut needs = vec![Need::Refreshed];
        needs.extend(asked.iter().map(|(key, from)| Need::Tried {
            key: key.clone(),
            from: from.clone(),
        }));
        let is_tried = match sniffer.ready(&needs, deadline, host.is_interrupted) {
            Readiness::Late(_) => false,
            readiness => {
                waiting::answer(readiness)?;
                true
            }
        };
        let report = sniffer.lists();
        let trial = report
            .trial
            .as_ref()
            .filter(|_| asked.is_none() || is_tried);
        let is_failed = asked.is_some() && trial.is_none_or(|trial| trial.outcome.is_err());
        Ok((
            render::lists(&report, sniffer.now().wall, trial, asked.as_ref()),
            is_failed,
        ))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))?;
    if is_failed {
        Err(CommandFailure::Reported)
    } else {
        Ok(())
    }
}
