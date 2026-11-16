use std::io::Write;

use sniffer_engine::http::HttpsAddress;
use sniffer_engine::sniffer::Need;

use super::render;
use crate::command::{
    CommandFailure, FROM_FLAG, Host, TRY_FLAG, chosen_format, deadline_at, options, rendered,
    seconds, with_engine, write_text,
};
use crate::waiting;
use crate::wording;

pub(super) fn lists(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::LISTS_COMMAND.options)?;
    let longest = seconds(&options)?;
    let asked = match (options.get(TRY_FLAG), options.get(FROM_FLAG)) {
        (Some(key), Some(from)) => Some((
            (*key).to_owned(),
            HttpsAddress::parse_list(from)
                .ok()
                .ok_or_else(|| CommandFailure::Usage(wording::not_an_https_source(from)))?,
        )),
        (None, None) => None,
        _ => {
            return Err(CommandFailure::Usage(wording::try_without_from()));
        }
    };
    let (text, is_failed) = with_engine(host, |sniffer| {
        let deadline = longest
            .map(|present_longest| deadline_at(sniffer.now().instant, present_longest))
            .transpose()?;
        let mut needs = vec![Need::Refreshed];
        needs.extend(asked.iter().map(|(key, from)| Need::Tried {
            key: key.clone(),
            from: from.clone(),
        }));
        let is_tried = matches!(
            waiting::ready_by(sniffer, host, &needs, deadline)?,
            waiting::Reached::Ready
        );
        let report = sniffer.lists();
        let trial = report
            .trial
            .as_ref()
            .filter(|_| asked.is_none() || is_tried);
        let is_failed =
            asked.is_some() && trial.is_none_or(|present_trial| present_trial.outcome.is_err());
        let now = sniffer.now().wall;
        Ok((
            rendered(
                format,
                || render::lists(&report, now, trial, asked.as_ref()),
                || render::lists_json(&report, trial),
            ),
            is_failed,
        ))
    })?;
    write_text(output, &text)?;
    if is_failed {
        Err(CommandFailure::Reported)
    } else {
        Ok(())
    }
}
