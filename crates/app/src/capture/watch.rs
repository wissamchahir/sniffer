use std::io::Write;

use super::follow::follow;
use crate::command::{
    CommandFailure, Host, NUMBERS_FLAG, SAVE_FLAG, adapter_choice, flags, options, process_choice,
    seconds, with_session,
};
use crate::export::Save;
use crate::session;
use crate::wording;

pub(super) fn watch(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::WATCH_OPTIONS))?;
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
            let _ = sniffer.choose_process(process);
        }
        follow(
            sniffer,
            choice.as_ref(),
            duration,
            output,
            host,
            save.as_mut(),
            None,
        )
    })
}
