use std::io::Write;

use super::follow::{Following, Frames, follow};
use crate::command::{
    COLUMNS_FLAG, CommandFailure, Host, NUMBERS_FLAG, SAVE_FLAG, adapter_choice, chosen_format,
    options, process_choice, seconds, with_session,
};
use crate::export::Save;
use crate::session;
use crate::sightings::ColumnSet;
use crate::wording;

pub(super) fn watch(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::WATCH_COMMAND.options)?;
    let duration = seconds(&options)?;
    let process = process_choice(&options)?;
    let choice = adapter_choice(&options);
    let session = options
        .get(NUMBERS_FLAG)
        .map(session::measured)
        .transpose()?;
    let columns = options
        .get(COLUMNS_FLAG)
        .map(|given| {
            ColumnSet::named(given)
                .ok_or_else(|| CommandFailure::Usage(wording::not_a_column_set(given)))
        })
        .transpose()?
        .unwrap_or_default();
    let mut save = options.get(SAVE_FLAG).map(Save::new).transpose()?;
    with_session(host, session, |sniffer| {
        if process.is_some() {
            let _ignored = sniffer.choose_process(process);
        }
        let frames = Frames {
            format,
            columns,
            save: save.as_mut(),
        };
        follow(
            Following {
                sniffer,
                host,
                frames: &frames,
                recorded: None,
            },
            choice.as_ref(),
            duration,
            output,
        )
    })
}
