use std::io::Write;

use sniffer_engine::sniffer::Need;

use crate::command::{
    CommandFailure, Host, Subcommand, adapter_choice, flags, options, seconds, unwritable,
    with_engine,
};
use crate::lists::types::collect;
use crate::waiting;
use crate::wording::{self, Captured};

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "check",
    usage: wording::CHECK_USAGE,
    summary: wording::CHECK_SUMMARY,
    options: wording::CHECK_OPTIONS,
    examples: wording::CHECK_EXAMPLES,
    run: check,
}];

fn check(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::CHECK_OPTIONS))?;
    let longest = seconds(&options)?;
    let asked = adapter_choice(&options);
    with_engine(host, |sniffer| {
        if let Some(choice) = &asked {
            let _ = sniffer.choose(choice.clone());
        }
        let choice = asked.unwrap_or_else(|| sniffer.choice());
        let snapshot = if let Some(longest) = longest {
            waiting::ready(sniffer, host, &[Need::Notebook, Need::Lists])?;
            collect(sniffer, &choice, longest, host)?
        } else {
            waiting::ready(sniffer, host, &[Need::Settled(Some(choice))])?;
            sniffer.capture()
        };
        let check = sniffer.check();
        let captured = longest.map(|longest| Captured {
            longest,
            snapshot: &snapshot,
        });
        write!(output, "{}", wording::check(&check, captured.as_ref()))
            .map_err(|error| unwritable(&error))?;
        if check.findings.is_empty() {
            Ok(())
        } else {
            Err(CommandFailure::Reported)
        }
    })
}

#[cfg(test)]
mod tests;
