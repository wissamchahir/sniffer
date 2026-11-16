mod analyse;
mod record;

use std::fs::{self, File};
use std::io::{self, Write};

use self::analyse::analyse;
use self::record::record;
use crate::command::{CommandFailure, Subcommand, positional};
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "record",
        usage: wording::RECORD_USAGE,
        summary: wording::RECORD_SUMMARY,
        options: wording::RECORD_OPTIONS,
        examples: wording::RECORD_EXAMPLES,
        run: record,
    },
    Subcommand {
        name: "analyse",
        usage: wording::ANALYSE_USAGE,
        summary: wording::ANALYSE_SUMMARY,
        options: wording::ANALYSE_OPTIONS,
        examples: wording::ANALYSE_EXAMPLES,
        run: analyse,
    },
];

pub(crate) fn create(path: &str) -> io::Result<Box<dyn Write + Send>> {
    Ok(Box::new(File::create_new(path)?))
}

pub(crate) fn link(part: &str, saved: &str) -> io::Result<()> {
    fs::hard_link(part, saved)
}

fn first_path<'file>(
    arguments: &'file [String],
    message: &str,
) -> Result<(&'file str, &'file [String]), CommandFailure> {
    positional(arguments).ok_or_else(|| CommandFailure::Usage(message.to_owned()))
}

#[cfg(test)]
use std::path::PathBuf;

#[cfg(test)]
use sniffer_engine::recording::{Entry, entries};

#[cfg(test)]
pub(crate) struct Recording {
    pub(crate) file: PathBuf,
    _scratch: sniffer_engine::test_support::Scratch,
}

#[cfg(test)]
impl Recording {
    pub(crate) fn new() -> Self {
        let scratch = sniffer_engine::test_support::Scratch::new();
        Self {
            file: scratch.path().join("test.recording"),
            _scratch: scratch,
        }
    }

    pub(crate) fn path(&self) -> &str {
        self.file.to_str().expect("a path in text")
    }

    pub(crate) fn entries(&self) -> Vec<Entry> {
        let text = std::fs::read(&self.file).expect("the recording");
        entries(text.as_slice())
            .collect::<Result<_, _>>()
            .expect("whole entries")
    }
}
