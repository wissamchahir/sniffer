use std::io::Write;
use std::time::Duration;

use sniffer_engine::adapter::Choice;
use sniffer_engine::recorder::RecordingError;
use sniffer_engine::sniffer::Sniffer;
use sniffer_engine::watch::RecordingProgress;

use crate::capture::follow::{Following, Frames, Recorded, follow};
use crate::command::{
    CommandFailure, Host, adapter_choice, options, process_choice, seconds, unwritable, with_engine,
};
use crate::wording;

pub(super) fn record(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (path, rest) = super::first_path(arguments, wording::NO_RECORDING_FILE)?;
    let options = options(rest, wording::RECORD_COMMAND.options)?;
    let duration = seconds(&options)?;
    let process = process_choice(&options)?;
    let choice = adapter_choice(&options);
    with_engine(host, |sniffer| {
        if process.is_some() {
            let _ignored = sniffer.choose_process(process);
        }
        record_to(sniffer, path, choice.as_ref(), duration, output, host)
    })
}

fn unrecorded(error: &RecordingError) -> CommandFailure {
    CommandFailure::Unable(wording::recording_error(error))
}

fn record_to(
    sniffer: &Sniffer,
    path: &str,
    choice: Option<&Choice>,
    duration: Option<Duration>,
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let recording = sniffer
        .record(path, host.create)
        .map_err(|error| unrecorded(&error))?;
    let followed = follow(
        Following {
            sniffer,
            host,
            frames: &Frames::default(),
            recorded: Some(&Recorded {
                path,
                recording: &recording,
            }),
        },
        choice,
        duration,
        output,
    );
    let left_behind = RecordingProgress::of(&recording, sniffer).left_behind;
    let finished = recording.finish();
    followed?;
    let progress = finished.map_err(|error| unrecorded(&error))?;
    writeln!(
        output,
        "{}",
        wording::saved(
            path,
            &RecordingProgress {
                progress,
                left_behind
            }
        )
    )
    .map_err(|error| unwritable(&error))
}

#[cfg(test)]
mod tests;
