use std::io::Write;

use super::follow::{Frames, follow};
use crate::command::{
    CommandFailure, Host, NUMBERS_FLAG, SAVE_FLAG, adapter_choice, chosen_format, options,
    process_choice, seconds, with_session,
};
use crate::export::Save;
use crate::session;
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
    let mut save = options.get(SAVE_FLAG).map(Save::new).transpose()?;
    with_session(host, session, |sniffer| {
        if process.is_some() {
            let _ignored = sniffer.choose_process(process);
        }
        follow(
            sniffer,
            choice.as_ref(),
            duration,
            output,
            host,
            &Frames {
                format,
                save: save.as_mut(),
            },
            None,
        )
    })
}
