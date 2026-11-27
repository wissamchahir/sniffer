use std::io::Write;

use sniffer_engine::sniffer::Need;

use crate::command::{
    CommandFailure, Host, Shortfall, adapter_choice, chosen_adapter, chosen_format, options, print,
    with_engine,
};
use crate::display;
use crate::waiting;
use crate::wording;

pub(super) fn status(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::STATUS_COMMAND.options)?;
    with_engine(host, |sniffer| {
        let choice = chosen_adapter(sniffer, adapter_choice(&options));
        waiting::ready(sniffer, host, &[Need::Settled(Some(choice))])?;
        let snapshot = sniffer.capture();
        print(
            output,
            format,
            || display::capture(&snapshot, snapshot.peer_count),
            || display::capture_json(&snapshot, snapshot.peer_count),
        )?;
        if snapshot.can_start() {
            Ok(())
        } else {
            Err(CommandFailure::Reported(Shortfall::refused(&snapshot)))
        }
    })
}
