use std::io::Write;

use sniffer_engine::sniffer::Need;

use crate::command::{CommandFailure, Host, options, unwritable, with_engine};
use crate::display;
use crate::waiting;

pub(super) fn adapters(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    with_engine(host, |sniffer| {
        waiting::ready(sniffer, host, &[Need::Settled(None)])?;
        let snapshot = sniffer.capture();
        let is_listed = snapshot.source.is_listed();
        let text = if is_listed {
            let adapters = sniffer.adapters();
            display::adapters(&adapters.listed, adapters.automatic.as_ref())
        } else {
            display::capture(&snapshot, snapshot.peer_count)
        };
        write!(output, "{text}").map_err(|error| unwritable(&error))?;
        if is_listed {
            Ok(())
        } else {
            Err(CommandFailure::Reported)
        }
    })
}
