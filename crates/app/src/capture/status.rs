use std::io::Write;

use sniffer_engine::sniffer::Need;

use crate::command::{
    CommandFailure, Host, adapter_choice, chosen_format, flags, options, print, with_engine,
};
use crate::display;
use crate::waiting;
use crate::wording;

pub(super) fn status(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let options = options(&arguments, &flags(wording::STATUS_OPTIONS))?;
    with_engine(host, |sniffer| {
        let asked = adapter_choice(&options);
        if let Some(choice) = &asked {
            let _ = sniffer.choose(choice.clone());
        }
        let choice = asked.unwrap_or_else(|| sniffer.choice());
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
            Err(CommandFailure::Reported)
        }
    })
}
