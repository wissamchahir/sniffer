use std::io::Write;

use sniffer_engine::sniffer::Need;

use crate::command::{CommandFailure, Host, Shortfall, chosen_format, options, print, with_engine};
use crate::display;
use crate::waiting;
use crate::wording;
use sniffer_engine::capturing::Adapters;

pub(super) fn adapters(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    options(&remaining_arguments, wording::JSON_ONLY)?;
    with_engine(host, |sniffer| {
        waiting::ready(sniffer, host, &[Need::Settled(None)])?;
        let snapshot = sniffer.capture();
        let is_listed = snapshot.source.is_listed();
        let adapters = if is_listed {
            sniffer.adapters()
        } else {
            Adapters::default()
        };
        print(
            output,
            format,
            || {
                if is_listed {
                    display::adapters(&adapters.listed, adapters.automatic.as_ref())
                } else {
                    display::capture(&snapshot, snapshot.peer_count)
                }
            },
            || display::adapters_json(&adapters.listed, adapters.automatic.as_ref(), &snapshot),
        )?;
        if is_listed {
            Ok(())
        } else {
            Err(CommandFailure::Reported(Shortfall::refused(&snapshot)))
        }
    })
}
